//! Streaming `.jsonl.zst` Log-to-Parquet ETL engine.
//!
//! Decompresses ZSTD-compressed NDJSON access logs into a pre-sized byte buffer, partitions on
//! `\n` boundaries across CPU cores without allocating a `Vec<&str>`, extracts JSON fields with
//! zero per-line `String` allocations + per-thread regex caching, aggregates per endpoint, and
//! writes a ZSTD-compressed Parquet summary.

use crate::arrow_df::{Column, ColumnarTable, DataFrameError, NumericColumn, Utf8ViewColumn};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEtlReport {
    pub lines_in: usize,
    pub lines_matched: usize,
    pub endpoints: usize,
    pub elapsed_ms: f64,
}

#[derive(Deserialize)]
struct LogLine<'a> {
    endpoint: &'a str,
    status: u16,
    latency_us: u64,
}

/// Generate a realistic ZSTD-compressed NDJSON access log with `rows` lines.
pub fn generate_jsonl_zst(path: &Path, rows: usize) -> std::io::Result<usize> {
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        std::fs::create_dir_all(p)?;
    }
    let file = File::create(path)?;
    let mut enc = zstd::stream::write::Encoder::new(BufWriter::new(file), 3)?;
    let endpoints = [
        "/api/v1/items",
        "/api/v1/orders",
        "/api/v1/trades",
        "/api/v1/users",
        "/api/v1/stats",
        "/api/v1/quotes",
        "/healthz",
        "/metrics",
    ];
    let statuses = [200u16, 200, 200, 201, 204, 400, 404, 500, 503];
    let mut buf = String::with_capacity(64 * 1024);
    for i in 0..rows {
        let ep = endpoints[i % endpoints.len()];
        let st = statuses[(i * 7) % statuses.len()];
        let lat = 120 + ((i * 31) % 4500) as u64;
        buf.push_str(&format!(
            "{{\"ts\":{},\"endpoint\":\"{ep}\",\"status\":{st},\"latency_us\":{lat}}}\n",
            1_700_000_000_000i64 + (i as i64) * 5
        ));
        if buf.len() >= 60 * 1024 {
            enc.write_all(buf.as_bytes())?;
            buf.clear();
        }
    }
    if !buf.is_empty() {
        enc.write_all(buf.as_bytes())?;
    }
    enc.finish()?;
    Ok(rows)
}

/// Fast zero-allocation extractor for flat NDJSON log lines containing `"endpoint"`, `"status"`,
/// and `"latency_us"`. Uses prebuilt SIMD `memmem::Finder`s and forward scanning (falling back to
/// full-line search if fields are reordered, and `serde_json` if escaped quotes appear).
#[inline]
fn fast_parse_log_line<'a>(
    line: &'a [u8],
    ep_finder: &memchr::memmem::Finder<'_>,
    st_finder: &memchr::memmem::Finder<'_>,
    lat_finder: &memchr::memmem::Finder<'_>,
) -> Option<(&'a str, u16, u64)> {
    let ep_pos = ep_finder.find(line)?;
    let ep_start = ep_pos + 12; // "\"endpoint\":\""
    let ep_rel_end = memchr::memchr(b'"', &line[ep_start..])?;
    let ep_end = ep_start + ep_rel_end;
    let ep_bytes = &line[ep_start..ep_end];
    if memchr::memchr(b'\\', ep_bytes).is_some() {
        return None;
    }
    let endpoint = std::str::from_utf8(ep_bytes).ok()?;

    let tail1 = &line[ep_end + 1..];
    let (st_val_slice, tail2) = if tail1.starts_with(b",\"status\":") {
        let s = &tail1[10..];
        (s, s)
    } else if let Some(rel) = st_finder.find(tail1) {
        let s = &tail1[rel + 9..]; // "\"status\":"
        (s, s)
    } else {
        let st_pos = st_finder.find(line)?;
        (&line[st_pos + 9..], line)
    };
    let (status, st_len) = parse_u64_ascii_len(st_val_slice)?;
    let status = status as u16;
    let after_st = if tail2.len() == st_val_slice.len() {
        &st_val_slice[st_len..]
    } else {
        tail2
    };

    let lat_slice = if after_st.starts_with(b",\"latency_us\":") {
        &after_st[14..]
    } else if let Some(rel) = lat_finder.find(after_st) {
        &after_st[rel + 13..] // "\"latency_us\":"
    } else {
        let lat_pos = lat_finder.find(line)?;
        &line[lat_pos + 13..]
    };
    let (latency_us, _) = parse_u64_ascii_len(lat_slice)?;

    Some((endpoint, status, latency_us))
}

#[inline]
fn parse_u64_ascii_len(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    let start = i;
    let mut val = 0u64;
    while i < bytes.len() {
        let d = bytes[i].wrapping_sub(b'0');
        if d > 9 {
            break;
        }
        val = val * 10 + u64::from(d);
        i += 1;
    }
    if i == start { None } else { Some((val, i)) }
}

/// Stream-decompress `.jsonl.zst`, filter by `min_status` and optional regex on `endpoint`,
/// aggregate per endpoint in parallel, and write ZSTD Parquet.
pub fn run_log_etl(
    input_zst: &Path,
    output_parquet: &Path,
    min_status: u16,
    path_regex: Option<&str>,
) -> Result<LogEtlReport, DataFrameError> {
    let t0 = Instant::now();
    let re = path_regex
        .filter(|s| !s.is_empty())
        .map(Regex::new)
        .transpose()
        .map_err(|e| DataFrameError::Schema(format!("invalid regex: {e}")))?;

    let comp = std::fs::read(input_zst)?;
    let mut dec = zstd::stream::read::Decoder::new(comp.as_slice())?;
    // Pre-size output buffer to avoid repeated reallocations during ZSTD streaming decode.
    let mut raw = Vec::with_capacity((comp.len().saturating_mul(16)).max(64 * 1024));
    dec.read_to_end(&mut raw)?;

    // Split `raw` into newline-aligned byte chunks for lightweight scoped-thread processing
    // (avoids 48-thread Rayon pool init overhead in short-lived CLI processes).
    let n_workers = std::thread::available_parallelism()
        .map_or(4, |c| c.get())
        .clamp(1, 8);
    let target_chunk = (raw.len() / n_workers).max(128 * 1024);
    let mut slices: Vec<&[u8]> = Vec::with_capacity(n_workers + 1);
    let mut offset = 0usize;
    while offset < raw.len() {
        let mut end = (offset + target_chunk).min(raw.len());
        if end < raw.len() {
            if let Some(nl) = memchr::memchr(b'\n', &raw[end..]) {
                end += nl + 1;
            } else {
                end = raw.len();
            }
        }
        slices.push(&raw[offset..end]);
        offset = end;
    }

    type EndpointStats = (u64, u64, u64);
    type ChunkOut<'a> = (usize, usize, Vec<(&'a str, EndpointStats)>);

    let ep_finder = memchr::memmem::Finder::new(b"\"endpoint\":\"");
    let st_finder = memchr::memmem::Finder::new(b"\"status\":");
    let lat_finder = memchr::memmem::Finder::new(b"\"latency_us\":");

    // Parallel chunked byte scan + zero-SipHash inline small-endpoint cache & aggregation
    fn process_log_chunk<'a>(
        chunk: &'a [u8],
        min_status: u16,
        re: &Option<Regex>,
        ep_finder: &memchr::memmem::Finder<'_>,
        st_finder: &memchr::memmem::Finder<'_>,
        lat_finder: &memchr::memmem::Finder<'_>,
    ) -> ChunkOut<'a> {
        let mut lines_in = 0usize;
        let mut matched = 0usize;
        // Inline small-table cache `(endpoint, rx_ok, stats)` avoids SipHash on typical APIs;
        // overflows seamlessly to HashMap when cardinality exceeds 32 distinct endpoints.
        let mut small: Vec<(&'a str, bool, (u64, u64, u64))> = Vec::with_capacity(16);
        let mut overflow_rx: Option<HashMap<&'a str, bool>> = None;
        let mut overflow_acc: Option<HashMap<&'a str, (u64, u64, u64)>> = None;

        let mut record = |endpoint: &'a str, status: u16, latency_us: u64| {
            if status < min_status {
                return;
            }
            if overflow_acc.is_none() {
                let ep_b = endpoint.as_bytes();
                for slot in &mut small {
                    if slot.0.len() == ep_b.len() && slot.0.as_bytes() == ep_b {
                        if slot.1 {
                            matched += 1;
                            slot.2.0 += 1;
                            slot.2.1 += latency_us;
                            if status >= 500 {
                                slot.2.2 += 1;
                            }
                        }
                        return;
                    }
                }
                let rx_ok = match re {
                    Some(rx) => rx.is_match(endpoint),
                    None => true,
                };
                if small.len() < 32 {
                    let st = if rx_ok {
                        matched += 1;
                        (1, latency_us, u64::from(status >= 500))
                    } else {
                        (0, 0, 0)
                    };
                    small.push((endpoint, rx_ok, st));
                    return;
                }
                let mut m_rx = HashMap::with_capacity(64);
                let mut m_acc = HashMap::with_capacity(64);
                for (k, ok, st) in small.drain(..) {
                    m_rx.insert(k, ok);
                    if st.0 > 0 {
                        m_acc.insert(k, st);
                    }
                }
                overflow_rx = Some(m_rx);
                overflow_acc = Some(m_acc);
            }
            let rx_ok = match re {
                Some(rx) => *overflow_rx
                    .as_mut()
                    .unwrap()
                    .entry(endpoint)
                    .or_insert_with(|| rx.is_match(endpoint)),
                None => true,
            };
            if rx_ok {
                matched += 1;
                let entry = overflow_acc
                    .as_mut()
                    .unwrap()
                    .entry(endpoint)
                    .or_insert((0, 0, 0));
                entry.0 += 1;
                entry.1 += latency_us;
                if status >= 500 {
                    entry.2 += 1;
                }
            }
        };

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
            lines_in += 1;
            let parsed =
                fast_parse_log_line(line, ep_finder, st_finder, lat_finder).or_else(|| {
                    let s = std::str::from_utf8(line).ok()?;
                    let rec = serde_json::from_str::<LogLine<'_>>(s).ok()?;
                    Some((rec.endpoint, rec.status, rec.latency_us))
                });
            if let Some((endpoint, status, latency_us)) = parsed {
                record(endpoint, status, latency_us);
            }
        }
        if start < chunk.len() {
            let line = &chunk[start..];
            if !line.is_empty() {
                lines_in += 1;
                if let Some((endpoint, status, latency_us)) =
                    fast_parse_log_line(line, ep_finder, st_finder, lat_finder).or_else(|| {
                        let s = std::str::from_utf8(line).ok()?;
                        let rec = serde_json::from_str::<LogLine<'_>>(s).ok()?;
                        Some((rec.endpoint, rec.status, rec.latency_us))
                    })
                {
                    record(endpoint, status, latency_us);
                }
            }
        }
        let out_vec: Vec<(&'a str, (u64, u64, u64))> = match overflow_acc {
            Some(m) => m.into_iter().collect(),
            None => small
                .into_iter()
                .filter_map(|(k, _, st)| (st.0 > 0).then_some((k, st)))
                .collect(),
        };
        (lines_in, matched, out_vec)
    }

    let partials: Vec<ChunkOut<'_>> = if slices.len() <= 1 {
        slices
            .iter()
            .map(|chunk| {
                process_log_chunk(chunk, min_status, &re, &ep_finder, &st_finder, &lat_finder)
            })
            .collect()
    } else {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(slices.len().saturating_sub(1));
            for &chunk in &slices[1..] {
                let re_ref = &re;
                let ep_ref = &ep_finder;
                let st_ref = &st_finder;
                let lat_ref = &lat_finder;
                handles.push(scope.spawn(move || {
                    process_log_chunk(chunk, min_status, re_ref, ep_ref, st_ref, lat_ref)
                }));
            }
            let mut out = Vec::with_capacity(slices.len());
            out.push(process_log_chunk(
                slices[0],
                min_status,
                &re,
                &ep_finder,
                &st_finder,
                &lat_finder,
            ));
            for h in handles {
                if let Ok(part) = h.join() {
                    out.push(part);
                }
            }
            out
        })
    };

    let mut lines_in = 0usize;
    let mut lines_matched = 0usize;
    let mut merged: BTreeMap<String, EndpointStats> = BTreeMap::new();
    for (li, lm, part) in partials {
        lines_in += li;
        lines_matched += lm;
        for (ep, (cnt, lat_sum, errs)) in part {
            let e = merged.entry(ep.to_string()).or_insert((0, 0, 0));
            e.0 += cnt;
            e.1 += lat_sum;
            e.2 += errs;
        }
    }

    let mut ep_col = Utf8ViewColumn::new(false);
    let mut cnt_col = Vec::with_capacity(merged.len());
    let mut avg_col = Vec::with_capacity(merged.len());
    let mut err_col = Vec::with_capacity(merged.len());
    for (ep, (cnt, lat_sum, errs)) in &merged {
        ep_col.push(ep);
        cnt_col.push(*cnt);
        avg_col.push(if *cnt > 0 {
            *lat_sum as f64 / *cnt as f64
        } else {
            0.0
        });
        err_col.push(*errs);
    }

    let out_tbl = ColumnarTable {
        columns: vec![
            ("endpoint".to_string(), Column::Str(ep_col)),
            (
                "req_count".to_string(),
                Column::U64(NumericColumn::from_non_null(cnt_col)),
            ),
            (
                "avg_latency_us".to_string(),
                Column::F64(NumericColumn::from_non_null(avg_col)),
            ),
            (
                "error_5xx".to_string(),
                Column::U64(NumericColumn::from_non_null(err_col)),
            ),
        ],
    };
    out_tbl.write_parquet(output_parquet, "zstd")?;

    Ok(LogEtlReport {
        lines_in,
        lines_matched,
        endpoints: merged.len(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_zst_to_parquet_etl_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zst = dir.path().join("access.jsonl.zst");
        let pq = dir.path().join("summary.parquet");
        generate_jsonl_zst(&zst, 5_000).expect("gen zst");
        let rep = run_log_etl(&zst, &pq, 200, Some("^/api/")).expect("etl");
        assert_eq!(rep.lines_in, 5_000);
        assert!(rep.lines_matched > 0);
        assert_eq!(rep.endpoints, 6);

        let tbl = ColumnarTable::read_parquet(&pq, None).expect("read pq");
        assert_eq!(tbl.row_count(), 6);
    }
}
