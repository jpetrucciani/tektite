//! SQLite <-> Parquet Bi-Directional Sync & Analytical Hash-Join Pipeline.
//!
//! Streams a Parquet trades fact table with projection pushdown directly into parallel
//! Arrow `RecordBatch` hash-join workers (zero intermediate `ColumnarTable` copy), joins
//! against a SQLite `symbols` dimension table, and persists results back to BOTH SQLite
//! (`sector_summary`) and ZSTD Parquet.

use crate::arrow_df::{Column, ColumnarTable, DataFrameError, NumericColumn, Utf8ViewColumn};
use arrow_array::{
    Array, Float64Array, LargeStringArray, RecordBatch, StringArray, StringViewArray, UInt32Array,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;
use std::time::Instant;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JoinError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("DataFrame/Parquet error: {0}")]
    DataFrame(#[from] DataFrameError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectorJoinReport {
    pub fact_rows: usize,
    pub dim_rows: usize,
    pub sectors_out: usize,
    pub total_notional: f64,
    pub elapsed_ms: f64,
}

/// Seed a SQLite dimension database (`symbols(symbol, sector, tier)`).
pub fn seed_symbol_dimensions(db_path: &Path) -> Result<usize, JoinError> {
    let conn = Connection::open(db_path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS symbols (
            symbol TEXT PRIMARY KEY,
            sector TEXT NOT NULL,
            tier   INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sector_summary (
            sector         TEXT PRIMARY KEY,
            total_qty      INTEGER NOT NULL,
            total_notional REAL NOT NULL,
            trade_count    INTEGER NOT NULL
        );",
    )?;
    let dims = [
        ("AAPL", "ConsumerTech", 1i64),
        ("NVDA", "Semiconductors", 1),
        ("MSFT", "Cloud", 1),
        ("GOOG", "Cloud", 1),
        ("AMZN", "Cloud", 1),
        ("META", "ConsumerTech", 2),
        ("TSLA", "Auto", 2),
        ("AMD", "Semiconductors", 2),
    ];
    for (sym, sec, tier) in dims {
        conn.execute(
            "INSERT OR REPLACE INTO symbols (symbol, sector, tier) VALUES (?1, ?2, ?3)",
            params![sym, sec, tier],
        )?;
    }
    Ok(dims.len())
}

/// Read projected Parquet trades batches directly, run parallel Arrow hash-join against SQLite
/// `symbols`, and persist results to BOTH SQLite `sector_summary` and ZSTD Parquet.
pub fn run_sqlite_parquet_join(
    trades_parquet: &Path,
    db_path: &Path,
    out_parquet: &Path,
) -> Result<SectorJoinReport, JoinError> {
    let t0 = Instant::now();

    // 1. Load SQLite dimension table into compact sector-ID hash map (zero allocations in hot loop)
    let mut conn = Connection::open(db_path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    let mut sectors: Vec<String> = Vec::new();
    let mut sector_to_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut dim_map: HashMap<String, usize> = HashMap::new();
    {
        let mut stmt = conn.prepare_cached("SELECT symbol, sector FROM symbols")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let sym: String = r.get(0)?;
            let sec: String = r.get(1)?;
            let sid = *sector_to_id.entry(sec.clone()).or_insert_with(|| {
                let id = sectors.len();
                sectors.push(sec);
                id
            });
            dim_map.insert(sym, sid);
        }
    }
    let dim_rows = dim_map.len();
    let n_sectors = sectors.len();
    // Fast zero-SipHash lookup table for compact dimension tables (<= 32 symbols).
    let small_dim: Option<Vec<(Vec<u8>, usize)>> = if dim_map.len() <= 32 {
        Some(
            dim_map
                .iter()
                .map(|(k, &v)| (k.as_bytes().to_vec(), v))
                .collect(),
        )
    } else {
        None
    };

    // 2. Inspect Parquet metadata ONCE and decode/join Row Groups across lightweight
    // `std::thread::scope` workers (avoids 48-thread Rayon pool init in short-lived CLIs).
    let file = File::open(trades_parquet).map_err(DataFrameError::from)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(DataFrameError::from)?;
    let arrow_schema = builder.schema().clone();
    let num_row_groups = builder.metadata().num_row_groups();
    let mut proj_indices = Vec::with_capacity(3);
    for col in ["symbol", "px", "qty"] {
        if let Ok(idx) = arrow_schema.index_of(col) {
            proj_indices.push(idx);
        }
    }

    let process_batch =
        |b: &RecordBatch, acc: &mut [(u64, f64, u64)]| -> Result<usize, DataFrameError> {
            let n = b.num_rows();
            let schema = b.schema();
            let sym_idx = schema
                .index_of("symbol")
                .map_err(|_| DataFrameError::Schema("missing symbol column".into()))?;
            let px_idx = schema
                .index_of("px")
                .map_err(|_| DataFrameError::Schema("missing px column".into()))?;
            let qty_idx = schema
                .index_of("qty")
                .map_err(|_| DataFrameError::Schema("missing qty column".into()))?;

            let sym_col = b.column(sym_idx);
            let px_arr = b
                .column(px_idx)
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DataFrameError::Schema("missing Float64 px".into()))?;
            let qty_arr = b
                .column(qty_idx)
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DataFrameError::Schema("missing UInt32 qty".into()))?;
            let px_vals = px_arr.values();
            let qty_vals = qty_arr.values();
            let no_nulls =
                sym_col.null_count() == 0 && px_arr.null_count() == 0 && qty_arr.null_count() == 0;

            #[inline]
            fn lookup_sid(
                s: &str,
                small_dim: &Option<Vec<(Vec<u8>, usize)>>,
                dim_map: &HashMap<String, usize>,
            ) -> Option<usize> {
                if let Some(tbl) = small_dim {
                    let sb = s.as_bytes();
                    for (k, sid) in tbl {
                        if k.len() == sb.len() && k.as_slice() == sb {
                            return Some(*sid);
                        }
                    }
                    None
                } else {
                    dim_map.get(s).copied()
                }
            }

            macro_rules! probe_sym_array {
                ($arr:expr) => {
                    if no_nulls {
                        for row in 0..n {
                            if let Some(sid) = lookup_sid($arr.value(row), &small_dim, &dim_map) {
                                let q = u64::from(qty_vals[row]);
                                let entry = &mut acc[sid];
                                entry.0 += q;
                                entry.1 += px_vals[row] * (q as f64);
                                entry.2 += 1;
                            }
                        }
                    } else {
                        for row in 0..n {
                            if $arr.is_null(row) || px_arr.is_null(row) || qty_arr.is_null(row) {
                                continue;
                            }
                            if let Some(sid) = lookup_sid($arr.value(row), &small_dim, &dim_map) {
                                let q = u64::from(qty_vals[row]);
                                let entry = &mut acc[sid];
                                entry.0 += q;
                                entry.1 += px_vals[row] * (q as f64);
                                entry.2 += 1;
                            }
                        }
                    }
                };
            }

            if let Some(a) = sym_col.as_any().downcast_ref::<StringViewArray>() {
                probe_sym_array!(a);
            } else if let Some(a) = sym_col.as_any().downcast_ref::<StringArray>() {
                probe_sym_array!(a);
            } else if let Some(a) = sym_col.as_any().downcast_ref::<LargeStringArray>() {
                probe_sym_array!(a);
            } else {
                return Err(DataFrameError::Schema("unsupported symbol dtype".into()));
            }
            Ok(n)
        };

    type SectorAgg = (u64, f64, u64);
    let (fact_rows, partials): (usize, Vec<Vec<SectorAgg>>) = if num_row_groups > 1 {
        let n_workers = num_row_groups.min(
            std::thread::available_parallelism()
                .map_or(4, |c| c.get())
                .min(8),
        );
        let chunk_rgs = num_row_groups.div_ceil(n_workers);
        let rg_results: Vec<Result<(usize, Vec<SectorAgg>), DataFrameError>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(n_workers);
                for w in 0..n_workers {
                    let lo = w * chunk_rgs;
                    if lo >= num_row_groups {
                        break;
                    }
                    let hi = (lo + chunk_rgs).min(num_row_groups);
                    let rgs: Vec<usize> = (lo..hi).collect();
                    let proj_ref = &proj_indices;
                    let proc_ref = &process_batch;
                    handles.push(scope.spawn(
                        move || -> Result<(usize, Vec<SectorAgg>), DataFrameError> {
                            let f = File::open(trades_parquet).map_err(DataFrameError::from)?;
                            let bld = ParquetRecordBatchReaderBuilder::try_new(f)
                                .map_err(DataFrameError::from)?;
                            let m = parquet::arrow::ProjectionMask::roots(
                                bld.parquet_schema(),
                                proj_ref.clone(),
                            );
                            let rdr = bld
                                .with_projection(m)
                                .with_row_groups(rgs)
                                .with_batch_size(65_536)
                                .build()
                                .map_err(DataFrameError::from)?;
                            let mut acc = vec![(0u64, 0.0f64, 0u64); n_sectors];
                            let mut rows = 0usize;
                            for batch in rdr {
                                let batch = batch.map_err(DataFrameError::from)?;
                                rows += proc_ref(&batch, &mut acc)?;
                            }
                            Ok((rows, acc))
                        },
                    ));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            Err(DataFrameError::Schema("join worker panicked".into()))
                        })
                    })
                    .collect()
            });
        let mut total_r = 0usize;
        let mut parts = Vec::with_capacity(rg_results.len());
        for res in rg_results {
            let (r, a) = res?;
            total_r += r;
            parts.push(a);
        }
        (total_r, parts)
    } else {
        let mask = parquet::arrow::ProjectionMask::roots(builder.parquet_schema(), proj_indices);
        let reader = builder
            .with_projection(mask)
            .with_batch_size(65_536)
            .build()
            .map_err(DataFrameError::from)?;
        let batches: Vec<RecordBatch> = reader
            .collect::<Result<Vec<_>, _>>()
            .map_err(DataFrameError::from)?;
        let total_r: usize = batches.iter().map(RecordBatch::num_rows).sum();
        let n_workers = batches.len().min(
            std::thread::available_parallelism()
                .map_or(4, |c| c.get())
                .min(8),
        );
        let parts: Vec<Vec<SectorAgg>> = if n_workers <= 1 {
            let mut acc = vec![(0u64, 0.0f64, 0u64); n_sectors];
            for b in &batches {
                process_batch(b, &mut acc)?;
            }
            vec![acc]
        } else {
            let chunk = batches.len().div_ceil(n_workers);
            let res_list: Vec<Result<Vec<SectorAgg>, DataFrameError>> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(n_workers);
                    for slice in batches.chunks(chunk) {
                        let proc_ref = &process_batch;
                        handles.push(scope.spawn(move || {
                            let mut acc = vec![(0u64, 0.0f64, 0u64); n_sectors];
                            for b in slice {
                                proc_ref(b, &mut acc)?;
                            }
                            Ok(acc)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                Err(DataFrameError::Schema("join worker panicked".into()))
                            })
                        })
                        .collect()
                });
            res_list.into_iter().collect::<Result<Vec<_>, _>>()?
        };
        (total_r, parts)
    };

    let mut merged: BTreeMap<String, (u64, f64, u64)> = BTreeMap::new();
    for part in partials {
        for (sid, (q, n, c)) in part.into_iter().enumerate() {
            if c > 0 {
                let e = merged.entry(sectors[sid].clone()).or_insert((0, 0.0, 0));
                e.0 += q;
                e.1 += n;
                e.2 += c;
            }
        }
    }

    // 4. Write results back to SQLite `sector_summary` in one transaction
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM sector_summary", [])?;
    let mut sec_col = Utf8ViewColumn::new(false);
    let mut qty_out = Vec::with_capacity(merged.len());
    let mut not_out = Vec::with_capacity(merged.len());
    let mut cnt_out = Vec::with_capacity(merged.len());
    let mut total_notional = 0.0;
    {
        let mut ins = tx.prepare_cached(
            "INSERT INTO sector_summary (sector, total_qty, total_notional, trade_count) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for (sec, (q, n, c)) in &merged {
            ins.execute(params![sec, *q as i64, *n, *c as i64])?;
            sec_col.push(sec);
            qty_out.push(*q);
            not_out.push(*n);
            cnt_out.push(*c);
            total_notional += *n;
        }
    }
    tx.commit()?;

    // 5. Write aggregated sector summary to ZSTD Parquet
    let out_tbl = ColumnarTable {
        columns: vec![
            ("sector".to_string(), Column::Str(sec_col)),
            (
                "total_qty".to_string(),
                Column::U64(NumericColumn::from_non_null(qty_out)),
            ),
            (
                "total_notional".to_string(),
                Column::F64(NumericColumn::from_non_null(not_out)),
            ),
            (
                "trade_count".to_string(),
                Column::U64(NumericColumn::from_non_null(cnt_out)),
            ),
        ],
    };
    out_tbl.write_parquet(out_parquet, "zstd")?;

    Ok(SectorJoinReport {
        fact_rows,
        dim_rows,
        sectors_out: merged.len(),
        total_notional,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_parquet_join_and_bidirectional_sync() {
        let dir = tempfile::tempdir().expect("tempdir");
        let trades_pq = dir.path().join("trades.parquet");
        let db = dir.path().join("dims.sqlite");
        let out_pq = dir.path().join("sector_summary.parquet");

        ColumnarTable::generate_synthetic_trades(20_000)
            .write_parquet(&trades_pq, "zstd")
            .expect("write trades");
        assert_eq!(seed_symbol_dimensions(&db).expect("seed dims"), 8);

        let rep = run_sqlite_parquet_join(&trades_pq, &db, &out_pq).expect("join");
        assert_eq!(rep.fact_rows, 20_000);
        assert_eq!(rep.dim_rows, 8);
        assert_eq!(rep.sectors_out, 4);
        assert!(rep.total_notional > 0.0);

        let out_tbl = ColumnarTable::read_parquet(&out_pq, None).expect("read out pq");
        assert_eq!(out_tbl.row_count(), 4);

        let conn = Connection::open(&db).expect("open db");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM sector_summary", [], |r| r.get(0))
            .expect("count");
        assert_eq!(count, 4);
    }
}
