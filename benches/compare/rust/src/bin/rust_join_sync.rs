use arrow_array::{
    Array, ArrayRef, Float64Array, LargeStringArray, RecordBatch, StringArray, StringViewArray,
    UInt32Array, UInt64Array,
};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let trades_pq = &args[1];
    let db_path = &args[2];
    let out_pq = &args[3];

    let t0 = Instant::now();
    let mut conn = Connection::open(db_path).expect("open");
    conn.pragma_update(None, "journal_mode", "WAL").expect("wal");
    let mut dims: BTreeMap<String, String> = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT symbol, sector FROM symbols").expect("prep");
        let mut rows = stmt.query([]).expect("q");
        while let Some(r) = rows.next().expect("next") {
            dims.insert(r.get(0).unwrap(), r.get(1).unwrap());
        }
    }

    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(trades_pq).expect("open"))
        .expect("b")
        .build()
        .expect("r");
    let mut merged: BTreeMap<String, (u64, f64, u64)> = BTreeMap::new();
    for batch in reader {
        let b = batch.expect("batch");
        let sym_col = b.column(1);
        let px = b.column(2).as_any().downcast_ref::<Float64Array>().expect("px");
        let qty = b.column(3).as_any().downcast_ref::<UInt32Array>().expect("qty");
        for i in 0..b.num_rows() {
            let s = if let Some(a) = sym_col.as_any().downcast_ref::<StringArray>() {
                a.value(i)
            } else if let Some(a) = sym_col.as_any().downcast_ref::<LargeStringArray>() {
                a.value(i)
            } else if let Some(a) = sym_col.as_any().downcast_ref::<StringViewArray>() {
                a.value(i)
            } else {
                ""
            };
            if let Some(sec) = dims.get(s) {
                let q = u64::from(qty.value(i));
                let e = merged.entry(sec.clone()).or_insert((0, 0.0, 0));
                e.0 += q;
                e.1 += px.value(i) * (q as f64);
                e.2 += 1;
            }
        }
    }

    let tx = conn.transaction().expect("tx");
    tx.execute("DELETE FROM sector_summary", []).expect("del");
    for (sec, (q, n, c)) in &merged {
        tx.execute(
            "INSERT INTO sector_summary (sector, total_qty, total_notional, trade_count) VALUES (?1, ?2, ?3, ?4)",
            params![sec, *q as i64, *n, *c as i64],
        )
        .expect("ins");
    }
    tx.commit().expect("commit");

    let schema = Arc::new(Schema::new(vec![
        Field::new("sector", DataType::Utf8, false),
        Field::new("total_qty", DataType::UInt64, false),
        Field::new("total_notional", DataType::Float64, false),
        Field::new("trade_count", DataType::UInt64, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(StringArray::from(merged.keys().cloned().collect::<Vec<_>>())) as ArrayRef,
            Arc::new(UInt64Array::from(merged.values().map(|v| v.0).collect::<Vec<_>>())),
            Arc::new(Float64Array::from(merged.values().map(|v| v.1).collect::<Vec<_>>())),
            Arc::new(UInt64Array::from(merged.values().map(|v| v.2).collect::<Vec<_>>())),
        ],
    )
    .expect("batch");
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let mut w = ArrowWriter::try_new(File::create(out_pq).expect("out"), schema, Some(props))
        .expect("w");
    w.write(&batch).expect("write");
    w.close().expect("close");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"sectors_out\":{},\"elapsed_ms\":{ms:.2}}}", merged.len());
}
