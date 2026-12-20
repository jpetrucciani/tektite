use arrow_array::{
    Array, ArrayRef, Float64Array, Int64Array, LargeStringArray, RecordBatch, StringArray,
    StringViewArray, UInt32Array,
};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rayon::prelude::*;
use std::fs::File;
use std::sync::Arc;
use std::time::Instant;

fn arg_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a.strip_prefix(&format!("{flag}=")) {
            return Some(v);
        }
        if a == flag {
            return args.get(i + 1).map(String::as_str);
        }
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input = arg_val(&args, "--input").expect("--input");
    let output = arg_val(&args, "--output").expect("--output");
    let min_px: f64 = arg_val(&args, "--min-px").and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let px_mult: f64 = arg_val(&args, "--px-mult").and_then(|s| s.parse().ok()).unwrap_or(1.0);
    let qty_add: u32 = arg_val(&args, "--qty-add").and_then(|s| s.parse().ok()).unwrap_or(0);
    let rename_from = arg_val(&args, "--rename-from").unwrap_or("");
    let rename_to = arg_val(&args, "--rename-to").unwrap_or("");

    let t0 = Instant::now();
    let file = File::open(input).expect("open");
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("builder")
        .build()
        .expect("reader");

    let mut ts_all = Vec::new();
    let mut sym_all = Vec::new();
    let mut px_all = Vec::new();
    let mut qty_all = Vec::new();

    for batch in reader {
        let b = batch.expect("batch");
        let ts = b.column(0).as_any().downcast_ref::<Int64Array>().expect("ts");
        let sym_col = b.column(1);
        let px = b.column(2).as_any().downcast_ref::<Float64Array>().expect("px");
        let qty = b.column(3).as_any().downcast_ref::<UInt32Array>().expect("qty");
        for i in 0..b.num_rows() {
            let p = px.value(i);
            if p >= min_px {
                ts_all.push(ts.value(i));
                let s = if let Some(a) = sym_col.as_any().downcast_ref::<StringArray>() {
                    a.value(i)
                } else if let Some(a) = sym_col.as_any().downcast_ref::<LargeStringArray>() {
                    a.value(i)
                } else if let Some(a) = sym_col.as_any().downcast_ref::<StringViewArray>() {
                    a.value(i)
                } else {
                    ""
                };
                if !rename_from.is_empty() && s == rename_from {
                    sym_all.push(rename_to.to_string());
                } else {
                    sym_all.push(s.to_string());
                }
                px_all.push(p);
                qty_all.push(qty.value(i));
            }
        }
    }
    px_all.par_iter_mut().for_each(|v| *v *= px_mult);
    qty_all.par_iter_mut().for_each(|v| *v = v.saturating_add(qty_add));

    let rows_out = ts_all.len();
    let schema = Arc::new(Schema::new(vec![
        Field::new("ts", DataType::Int64, false),
        Field::new("symbol", DataType::Utf8, false),
        Field::new("px", DataType::Float64, false),
        Field::new("qty", DataType::UInt32, false),
    ]));
    let arrays: Vec<ArrayRef> = vec![
        Arc::new(Int64Array::from(ts_all)),
        Arc::new(StringArray::from(sym_all)),
        Arc::new(Float64Array::from(px_all)),
        Arc::new(UInt32Array::from(qty_all)),
    ];
    let batch = RecordBatch::try_new(schema.clone(), arrays).expect("batch");
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let out_file = File::create(output).expect("create");
    let mut writer = ArrowWriter::try_new(out_file, schema, Some(props)).expect("writer");
    writer.write(&batch).expect("write");
    writer.close().expect("close");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"rows_out\":{rows_out},\"elapsed_ms\":{elapsed_ms:.2}}}");
}
