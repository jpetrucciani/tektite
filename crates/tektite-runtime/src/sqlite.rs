//! Native bundled SQLite support (`std::sqlite`) — zero external system libsqlite3 dependency.
//!
//! Uses WAL journal mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`),
//! parameterized queries, JSON row serialization, and zero-friction SQLite <-> Parquet bridging.

use crate::arrow_df::{Column, ColumnarTable, DataFrameError, NumericColumn, Utf8ViewColumn};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SqliteError {
    #[error("SQLite error: {0}")]
    Rusqlite(#[from] rusqlite::Error),
    #[error("DataFrame/Parquet error: {0}")]
    DataFrame(#[from] DataFrameError),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemRow {
    pub id: i64,
    pub name: String,
    pub qty: i64,
    pub price: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewItem {
    pub name: String,
    pub qty: i64,
    pub price: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemStats {
    pub item_count: i64,
    pub total_qty: i64,
    pub total_value: f64,
}

/// Embedded SQLite handle backing Tektite's `linear struct SqliteDb`.
pub struct SqliteDb {
    conn: Connection,
}

impl SqliteDb {
    /// Open (or create) a SQLite database with WAL mode tuned for concurrent web + CLI access.
    pub fn open(path: &Path) -> Result<Self, SqliteError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "wal_autocheckpoint", 4000)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "cache_size", -16000)?;
        conn.pragma_update(None, "mmap_size", 67_108_864i64)?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, SqliteError> {
        let conn = Connection::open_in_memory()?;
        Ok(Self { conn })
    }

    pub fn ping(&self) -> Result<bool, SqliteError> {
        let mut stmt = self.conn.prepare_cached("SELECT 1")?;
        let v: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok(v == 1)
    }

    pub fn exec(&self, sql: &str) -> Result<(), SqliteError> {
        self.conn.execute_batch(sql)?;
        Ok(())
    }

    pub fn init_items_schema(&self) -> Result<(), SqliteError> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS items (
                id    INTEGER PRIMARY KEY AUTOINCREMENT,
                name  TEXT NOT NULL,
                qty   INTEGER NOT NULL,
                price REAL NOT NULL
            );",
        )?;
        Ok(())
    }

    pub fn insert_item(&self, item: &NewItem) -> Result<ItemRow, SqliteError> {
        let id = self.insert_item_id(&item.name, item.qty, item.price)?;
        Ok(ItemRow {
            id,
            name: item.name.clone(),
            qty: item.qty,
            price: item.price,
        })
    }

    pub fn insert_item_id(&self, name: &str, qty: i64, price: f64) -> Result<i64, SqliteError> {
        let mut stmt = self
            .conn
            .prepare_cached("INSERT INTO items (name, qty, price) VALUES (?1, ?2, ?3)")?;
        stmt.execute(params![name, qty, price])?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Bulk-insert `count` synthetic items inside a single ACID transaction.
    pub fn bulk_seed_items(&mut self, count: usize) -> Result<usize, SqliteError> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt =
                tx.prepare_cached("INSERT INTO items (name, qty, price) VALUES (?1, ?2, ?3)")?;
            let names = ["widget", "gadget", "sprocket", "bolter", "sensor", "relay"];
            for i in 0..count {
                let name = format!("{}-{}", names[i % names.len()], i);
                let qty = ((i * 7) % 100 + 1) as i64;
                let price = 9.99 + ((i * 13) % 500) as f64 * 0.25;
                stmt.execute(params![name, qty, price])?;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn get_item(&self, id: i64) -> Result<Option<ItemRow>, SqliteError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, name, qty, price FROM items WHERE id = ?1")?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(ItemRow {
                id: row.get(0)?,
                name: row.get(1)?,
                qty: row.get(2)?,
                price: row.get(3)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn list_items(&self, limit: usize) -> Result<Vec<ItemRow>, SqliteError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, name, qty, price FROM items ORDER BY id ASC LIMIT ?1")?;
        let limit_i64 = limit.min(i64::MAX as usize) as i64;
        let mapped = stmt.query_map(params![limit_i64], |row| {
            Ok(ItemRow {
                id: row.get(0)?,
                name: row.get(1)?,
                qty: row.get(2)?,
                price: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in mapped {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_item(&self, id: i64) -> Result<bool, SqliteError> {
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM items WHERE id = ?1")?;
        let changed = stmt.execute(params![id])?;
        Ok(changed > 0)
    }

    pub fn stats(&self) -> Result<ItemStats, SqliteError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(qty), 0), COALESCE(SUM(qty * price), 0.0) FROM items",
        )?;
        let stats = stmt.query_row([], |r| {
            Ok(ItemStats {
                item_count: r.get(0)?,
                total_qty: r.get(1)?,
                total_value: r.get(2)?,
            })
        })?;
        Ok(stats)
    }

    /// Export the `items` table directly to a ZSTD-compressed Parquet file via Arrow/`Utf8View`.
    pub fn export_items_to_parquet(&self, out_path: &Path) -> Result<usize, SqliteError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, qty, price FROM items ORDER BY id ASC")?;
        let mut ids = Vec::new();
        let mut names = Utf8ViewColumn::new(false);
        let mut qtys = Vec::new();
        let mut prices = Vec::new();

        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            ids.push(r.get::<_, i64>(0)?);
            let n: String = r.get(1)?;
            names.push(&n);
            qtys.push(r.get::<_, i64>(2)?);
            prices.push(r.get::<_, f64>(3)?);
        }
        let count = ids.len();
        let tbl = ColumnarTable {
            columns: vec![
                (
                    "id".to_string(),
                    Column::I64(NumericColumn::from_non_null(ids)),
                ),
                ("name".to_string(), Column::Str(names)),
                (
                    "qty".to_string(),
                    Column::I64(NumericColumn::from_non_null(qtys)),
                ),
                (
                    "price".to_string(),
                    Column::F64(NumericColumn::from_non_null(prices)),
                ),
            ],
        };
        tbl.write_parquet(out_path, "zstd")?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_crud_bulk_seed_and_parquet_export() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.sqlite");
        let pq_path = dir.path().join("items.parquet");

        let mut db = SqliteDb::open(&db_path).expect("open");
        assert!(db.ping().expect("ping"));
        db.init_items_schema().expect("schema");

        let created = db
            .insert_item(&NewItem {
                name: "tektite-pro".to_string(),
                qty: 5,
                price: 19.5,
            })
            .expect("insert");
        assert_eq!(created.id, 1);
        assert_eq!(
            db.get_item(1).expect("get").expect("some").name,
            "tektite-pro"
        );

        db.bulk_seed_items(500).expect("seed");
        let stats = db.stats().expect("stats");
        assert_eq!(stats.item_count, 501);

        let exported = db
            .export_items_to_parquet(&pq_path)
            .expect("export parquet");
        assert_eq!(exported, 501);
        let roundtrip = ColumnarTable::read_parquet(&pq_path, None).expect("read parquet");
        assert_eq!(roundtrip.row_count(), 501);
    }
}
