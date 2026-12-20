//! High-speed parallel messy-CSV to ZSTD-Parquet ingest engine (`std::csv` + `std::parquet`).
//!
//! Handles real-world dirty CSVs (quoted fields with embedded commas, missing/null values,
//! malformed numeric rows skipped & counted) via `mmap` + `\n`-aligned parallel byte chunks
//! (`memchr`), writing directly into Arrow `RecordBatch` builders with zero per-row `String`
//! heap allocations.

use crate::arrow_df::DataFrameError;
use crate::toolbox::MappedFile;
use arrow_array::builder::StringBuilder;
use arrow_array::{ArrayRef, Float64Array, Int64Array, RecordBatch, UInt32Array};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsvIngestReport {
    pub rows_total: usize,
    pub rows_valid: usize,
    pub rows_malformed: usize,
    pub elapsed_ms: f64,
}

/// Generate a realistic messy CSV file (`ts,symbol,venue,px,qty`) with quoted fields,
/// embedded commas in `venue`, and ~2% malformed rows to test cleaning & ingestion.
pub fn generate_messy_csv(path: &Path, rows: usize) -> std::io::Result<usize> {
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        std::fs::create_dir_all(p)?;
    }
    let file = File::create(path)?;
    let mut w = BufWriter::with_capacity(256 * 1024, file);
    w.write_all(b"ts,symbol,venue,px,qty\n")?;
    let syms = [
        "AAPL", "NVDA", "MSFT", "GOOG", "AMZN", "META", "TSLA", "AMD",
    ];
    let venues = [
        "\"NASDAQ, US\"",
        "\"NYSE, NY\"",
        "\"BATS, CHI\"",
        "\"IEX, NJ\"",
    ];
    let mut buf = String::with_capacity(64 * 1024);
    for i in 0..rows {
        let ts = 1_700_000_000_000i64 + (i as i64) * 10;
        let sym = syms[i & 7];
        let ven = venues[i & 3];
        if i % 50 == 49 {
            // 2% malformed rows (bad price token)
            buf.push_str(&format!("{ts},{sym},{ven},N/A,100\n"));
        } else {
            let px = 85.0 + ((i * 37) % 140) as f64 + (i % 100) as f64 * 0.01;
            let qty = ((i * 13) % 500) + 1;
            buf.push_str(&format!("{ts},{sym},{ven},{px:.2},{qty}\n"));
        }
        if buf.len() >= 60 * 1024 {
            w.write_all(buf.as_bytes())?;
            buf.clear();
        }
    }
    if !buf.is_empty() {
        w.write_all(buf.as_bytes())?;
    }
    w.flush()?;
    Ok(rows)
}

/// Parse one CSV line into 5 fields (`ts, symbol, venue, px, qty`), supporting double-quoted
/// fields containing commas. Returns `None` if malformed.
#[inline]
fn parse_csv_trade_line(line: &[u8]) -> Option<(i64, &str, &str, f64, u32)> {
    let mut fields: [&[u8]; 5] = [&[]; 5];
    let mut fi = 0usize;
    let mut i = 0usize;
    let len = line.len();

    while fi < 5 && i <= len {
        if i < len && line[i] == b'"' {
            i += 1;
            let start = i;
            let rel_end = memchr::memchr(b'"', &line[start..])?;
            fields[fi] = &line[start..start + rel_end];
            i = start + rel_end + 1;
            if i < len {
                if line[i] != b',' {
                    return None;
                }
                i += 1;
            }
        } else {
            let start = i;
            if let Some(rel_comma) = memchr::memchr(b',', &line[start..]) {
                fields[fi] = &line[start..start + rel_comma];
                i = start + rel_comma + 1;
            } else {
                fields[fi] = &line[start..len];
                i = len + 1;
            }
        }
        fi += 1;
    }
    if fi != 5 {
        return None;
    }

    let ts = parse_i64_fast(fields[0])?;
    let sym = std::str::from_utf8(fields[1]).ok()?;
    let venue = std::str::from_utf8(fields[2]).ok()?;
    let px = parse_f64_fast(fields[3])?;
    let qty = parse_u32_fast(fields[4])?;
    Some((ts, sym, venue, px, qty))
}

#[inline]
fn parse_i64_fast(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return None;
    }
    let (neg, start) = if b[0] == b'-' { (true, 1) } else { (false, 0) };
    if start >= b.len() {
        return None;
    }
    let mut val = 0i64;
    for &ch in &b[start..] {
        let d = ch.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(i64::from(d))?;
    }
    Some(if neg { -val } else { val })
}

#[inline]
fn parse_u32_fast(b: &[u8]) -> Option<u32> {
    if b.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &ch in b {
        let d = ch.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(d))?;
    }
    Some(val)
}

/// Fast ASCII decimal float parser for clean fixed-point/decimal prices, falling back to `str::parse`.
#[inline]
fn parse_f64_fast(b: &[u8]) -> Option<f64> {
    if b.is_empty() {
        return None;
    }
    let mut int_part = 0u64;
    let mut frac_part = 0u64;
    let mut frac_div = 1.0f64;
    let mut seen_dot = false;
    let mut digits = 0usize;
    for &ch in b {
        if ch == b'.' && !seen_dot {
            seen_dot = true;
            continue;
        }
        let d = ch.wrapping_sub(b'0');
        if d > 9 {
            // Fallback for scientific notation or negative numbers
            let s = std::str::from_utf8(b).ok()?;
            return s.parse::<f64>().ok().filter(|v| v.is_finite());
        }
        digits += 1;
        if digits > 18 {
            let s = std::str::from_utf8(b).ok()?;
            return s.parse::<f64>().ok().filter(|v| v.is_finite());
        }
        if !seen_dot {
            int_part = int_part * 10 + u64::from(d);
        } else {
            frac_part = frac_part * 10 + u64::from(d);
            frac_div *= 10.0;
        }
    }
    if digits == 0 {
        return None;
    }
    Some(int_part as f64 + (frac_part as f64) / frac_div)
}

/// Parallel `mmap` CSV cleaner & ingestor -> ZSTD-compressed Apache Parquet.
pub fn ingest_csv_to_parquet(
    input_csv: &Path,
    output_parquet: &Path,
    min_px: f64,
) -> Result<CsvIngestReport, DataFrameError> {
    let t0 = Instant::now();
    let mf =
        MappedFile::open_readonly(input_csv).map_err(|e| DataFrameError::Schema(e.to_string()))?;
    let bytes = mf.as_slice();

    // Skip header line
    let data = match memchr::memchr(b'\n', bytes) {
        Some(nl) => &bytes[nl + 1..],
        None => &[],
    };

    // Split into newline-aligned parallel byte chunks
    let n_chunks = (rayon::current_num_threads() * 2).max(1);
    let target = (data.len() / n_chunks).max(128 * 1024);
    let mut slices: Vec<&[u8]> = Vec::with_capacity(n_chunks + 1);
    let mut off = 0usize;
    while off < data.len() {
        let mut end = (off + target).min(data.len());
        if end < data.len() {
            if let Some(nl) = memchr::memchr(b'\n', &data[end..]) {
                end += nl + 1;
            } else {
                end = data.len();
            }
        }
        slices.push(&data[off..end]);
        off = end;
    }

    let schema = Arc::new(Schema::new(vec![
        Field::new("ts", DataType::Int64, false),
        Field::new("symbol", DataType::Utf8, false),
        Field::new("venue", DataType::Utf8, false),
        Field::new("px", DataType::Float64, false),
        Field::new("qty", DataType::UInt32, false),
    ]));

    type ChunkRes = (usize, usize, RecordBatch);
    let parts: Vec<ChunkRes> = slices
        .par_iter()
        .map(|chunk| -> Result<ChunkRes, DataFrameError> {
            let est_rows = (chunk.len() / 36).max(64);
            let mut ts_v = Vec::with_capacity(est_rows);
            let mut sym_b = StringBuilder::with_capacity(est_rows, est_rows * 5);
            let mut ven_b = StringBuilder::with_capacity(est_rows, est_rows * 12);
            let mut px_v = Vec::with_capacity(est_rows);
            let mut qty_v = Vec::with_capacity(est_rows);
            let mut total = 0usize;
            let mut malformed = 0usize;

            let mut start = 0usize;
            for nl in memchr::memchr_iter(b'\n', chunk) {
                let mut line = &chunk[start..nl];
                start = nl + 1;
                if line.ends_with(b"\r") {
                    line = &line[..line.len() - 1];
                }
                if line.is_empty() {
                    continue;
                }
                total += 1;
                match parse_csv_trade_line(line) {
                    Some((ts, sym, ven, px, qty)) => {
                        if px >= min_px {
                            ts_v.push(ts);
                            sym_b.append_value(sym);
                            ven_b.append_value(ven);
                            px_v.push(px);
                            qty_v.push(qty);
                        }
                    }
                    None => malformed += 1,
                }
            }
            if start < chunk.len() {
                let mut line = &chunk[start..];
                if line.ends_with(b"\r") {
                    line = &line[..line.len() - 1];
                }
                if !line.is_empty() {
                    total += 1;
                    match parse_csv_trade_line(line) {
                        Some((ts, sym, ven, px, qty)) => {
                            if px >= min_px {
                                ts_v.push(ts);
                                sym_b.append_value(sym);
                                ven_b.append_value(ven);
                                px_v.push(px);
                                qty_v.push(qty);
                            }
                        }
                        None => malformed += 1,
                    }
                }
            }

            let arrays: Vec<ArrayRef> = vec![
                Arc::new(Int64Array::from(ts_v)),
                Arc::new(sym_b.finish()),
                Arc::new(ven_b.finish()),
                Arc::new(Float64Array::from(px_v)),
                Arc::new(UInt32Array::from(qty_v)),
            ];
            let batch = RecordBatch::try_new(schema.clone(), arrays)?;
            Ok((total, malformed, batch))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut rows_total = 0usize;
    let mut rows_valid = 0usize;
    let mut rows_malformed = 0usize;
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let out_file = File::create(output_parquet)?;
    let mut writer = ArrowWriter::try_new(out_file, schema, Some(props))?;
    for (tot, bad, batch) in parts {
        rows_total += tot;
        rows_malformed += bad;
        rows_valid += batch.num_rows();
        if batch.num_rows() > 0 {
            writer.write(&batch)?;
        }
    }
    writer.close()?;

    Ok(CsvIngestReport {
        rows_total,
        rows_valid,
        rows_malformed,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arrow_df::ColumnarTable;

    #[test]
    fn messy_csv_ingest_cleans_malformed_and_writes_parquet() {
        let dir = tempfile::tempdir().expect("tempdir");
        let csv_p = dir.path().join("dirty.csv");
        let pq_p = dir.path().join("clean.parquet");
        generate_messy_csv(&csv_p, 5_000).expect("gen csv");
        let rep = ingest_csv_to_parquet(&csv_p, &pq_p, 100.0).expect("ingest");
        assert_eq!(rep.rows_total, 5_000);
        assert_eq!(rep.rows_malformed, 100);
        assert!(rep.rows_valid > 0 && rep.rows_valid < 4_900);

        let tbl = ColumnarTable::read_parquet(&pq_p, None).expect("read pq");
        assert_eq!(tbl.row_count(), rep.rows_valid);
    }
}
