use arrow_array::{ArrayRef, Float64Array, RecordBatch, StringArray, UInt64Array};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::sync::Arc;
use std::time::Instant;

#[derive(Deserialize)]
struct LogLine<'a> {
    endpoint: &'a str,
    status: u16,
    latency_us: u64,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input = &args[1];
    let output = &args[2];
    let min_status: u16 = args[3].parse().unwrap_or(200);
    let rx = Regex::new(&args[4]).expect("regex");

    let t0 = Instant::now();
    let mut dec = zstd::stream::read::Decoder::new(BufReader::new(File::open(input).expect("open")))
        .expect("dec");
    let mut raw = String::new();
    dec.read_to_string(&mut raw).expect("read");
    let lines: Vec<&str> = raw.lines().collect();

    let partials: Vec<(usize, BTreeMap<String, (u64, u64, u64)>)> = lines
        .par_chunks(4096)
        .map(|chunk| {
            let mut m = 0usize;
            let mut acc: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
            for l in chunk {
                let Ok(rec) = serde_json::from_str::<LogLine<'_>>(l) else {
                    continue;
                };
                if rec.status < min_status || !rx.is_match(rec.endpoint) {
                    continue;
                }
                m += 1;
                let e = acc.entry(rec.endpoint.to_string()).or_insert((0, 0, 0));
                e.0 += 1;
                e.1 += rec.latency_us;
                if rec.status >= 500 {
                    e.2 += 1;
                }
            }
            (m, acc)
        })
        .collect();

    let mut matched = 0usize;
    let mut merged: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for (m, p) in partials {
        matched += m;
        for (k, (c, l, e5)) in p {
            let e = merged.entry(k).or_insert((0, 0, 0));
            e.0 += c;
            e.1 += l;
            e.2 += e5;
        }
    }

    let eps: Vec<String> = merged.keys().cloned().collect();
    let cnts: Vec<u64> = merged.values().map(|v| v.0).collect();
    let avgs: Vec<f64> = merged.values().map(|v| v.1 as f64 / v.0 as f64).collect();
    let errs: Vec<u64> = merged.values().map(|v| v.2).collect();

    let schema = Arc::new(Schema::new(vec![
        Field::new("endpoint", DataType::Utf8, false),
        Field::new("req_count", DataType::UInt64, false),
        Field::new("avg_latency_us", DataType::Float64, false),
        Field::new("error_5xx", DataType::UInt64, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(StringArray::from(eps)) as ArrayRef,
            Arc::new(UInt64Array::from(cnts)),
            Arc::new(Float64Array::from(avgs)),
            Arc::new(UInt64Array::from(errs)),
        ],
    )
    .expect("batch");
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let mut w = ArrowWriter::try_new(File::create(output).expect("out"), schema, Some(props))
        .expect("writer");
    w.write(&batch).expect("write");
    w.close().expect("close");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"lines_matched\":{matched},\"endpoints\":{},\"elapsed_ms\":{ms:.2}}}", merged.len());
}
