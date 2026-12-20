use arrow_array::{ArrayRef, Float64Array, Int64Array, RecordBatch, StringArray, UInt32Array};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::sync::Arc;

fn split_csv5(line: &str) -> Option<(&str, &str, &str, &str, &str)> {
    let bytes = line.as_bytes();
    let mut parts = [""; 5];
    let mut fi = 0;
    let mut i = 0;
    while fi < 5 && i <= bytes.len() {
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            parts[fi] = &line[start..i];
            i += 1;
            if i < bytes.len() {
                if bytes[i] != b',' {
                    return None;
                }
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            parts[fi] = &line[start..i];
            i += 1;
        }
        fi += 1;
    }
    if fi == 5 {
        Some((parts[0], parts[1], parts[2], parts[3], parts[4]))
    } else {
        None
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let inp = &args[1];
    let outp = &args[2];
    let min_px: f64 = args[3].parse().unwrap_or(0.0);

    let rdr = BufReader::with_capacity(256 * 1024, File::open(inp).expect("open"));
    let mut ts_v = Vec::new();
    let mut sym_v = Vec::new();
    let mut ven_v = Vec::new();
    let mut px_v = Vec::new();
    let mut qty_v = Vec::new();

    for (idx, line_res) in rdr.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let Ok(line) = line_res else { continue };
        let Some((ts_s, sym, ven, px_s, qty_s)) = split_csv5(&line) else {
            continue;
        };
        let (Ok(ts), Ok(px), Ok(qty)) = (
            ts_s.parse::<i64>(),
            px_s.parse::<f64>(),
            qty_s.parse::<u32>(),
        ) else {
            continue;
        };
        if px >= min_px {
            ts_v.push(ts);
            sym_v.push(sym.to_string());
            ven_v.push(ven.to_string());
            px_v.push(px);
            qty_v.push(qty);
        }
    }

    let rows_valid = ts_v.len();
    let schema = Arc::new(Schema::new(vec![
        Field::new("ts", DataType::Int64, false),
        Field::new("symbol", DataType::Utf8, false),
        Field::new("venue", DataType::Utf8, false),
        Field::new("px", DataType::Float64, false),
        Field::new("qty", DataType::UInt32, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(ts_v)) as ArrayRef,
            Arc::new(StringArray::from(sym_v)),
            Arc::new(StringArray::from(ven_v)),
            Arc::new(Float64Array::from(px_v)),
            Arc::new(UInt32Array::from(qty_v)),
        ],
    )
    .expect("batch");
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let mut w = ArrowWriter::try_new(File::create(outp).expect("out"), schema, Some(props)).expect("w");
    w.write(&batch).expect("write");
    w.close().expect("close");
    println!("{{\"rows_valid\":{rows_valid}}}");
}
