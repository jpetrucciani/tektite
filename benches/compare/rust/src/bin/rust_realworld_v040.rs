use rayon::prelude::*;
use regex::bytes::Regex;
use ring::{digest, hmac};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Instant;

// ---------------------------------------------------------------------------
// 1. Multi-Client Concurrent Tail-Latency (8 keep-alive TCP clients x 4000 reqs = 32k)
//    Protocol: 4-byte LE len + [op(1) | key_len(1) | key | hmac32(32) | val]
//    op=1 SET, op=2 GET; server verifies HMAC-SHA256(secret, op||key||val) and replies 8-byte LE status/sum.
// ---------------------------------------------------------------------------
fn bench_tail_latency_tcp() {
    const N_CLIENTS: usize = 8;
    const REQS_PER_CLIENT: usize = 4000;
    let secret = b"tektite_v040_hmac_secret_key_32b";
    let hkey = Arc::new(hmac::Key::new(hmac::HMAC_SHA256, secret));
    let kv: Arc<RwLock<HashMap<Vec<u8>, Vec<u8>>>> = Arc::new(RwLock::new(HashMap::with_capacity(4096)));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_kv = Arc::clone(&kv);
    let srv_key = Arc::clone(&hkey);
    let srv_handle = thread::spawn(move || {
        let mut workers = Vec::with_capacity(N_CLIENTS);
        for _ in 0..N_CLIENTS {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_nodelay(true);
            let kv_c = Arc::clone(&srv_kv);
            let k_c = Arc::clone(&srv_key);
            workers.push(thread::spawn(move || {
                let mut hdr = [0u8; 4];
                let mut buf = vec![0u8; 256];
                loop {
                    if sock.read_exact(&mut hdr).is_err() {
                        break;
                    }
                    let frame_len = u32::from_le_bytes(hdr) as usize;
                    if frame_len > buf.len() {
                        buf.resize(frame_len, 0);
                    }
                    if sock.read_exact(&mut buf[..frame_len]).is_err() {
                        break;
                    }
                    if frame_len < 34 {
                        break;
                    }
                    let op = buf[0];
                    let klen = buf[1] as usize;
                    let key_end = 2 + klen;
                    let mac_end = key_end + 32;
                    if mac_end > frame_len {
                        break;
                    }
                    let key = &buf[2..key_end];
                    let mac = &buf[key_end..mac_end];
                    let val = &buf[mac_end..frame_len];
                    let mut ctx = hmac::Context::with_key(&k_c);
                    ctx.update(&buf[0..key_end]);
                    ctx.update(val);
                    let tag = ctx.sign();
                    let ok = tag.as_ref() == mac;
                    let resp: i64 = if !ok {
                        -1
                    } else if op == 1 {
                        let mut g = kv_c.write().unwrap();
                        g.insert(key.to_vec(), val.to_vec());
                        val.len() as i64
                    } else {
                        let g = kv_c.read().unwrap();
                        g.get(key).map_or(0, |v| v.len() as i64)
                    };
                    if sock.write_all(&resp.to_le_bytes()).is_err() {
                        break;
                    }
                }
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let all_lats = Arc::new(Mutex::new(Vec::<u64>::with_capacity(N_CLIENTS * REQS_PER_CLIENT)));
    let total_sum = Arc::new(AtomicI64::new(0));

    let t0 = Instant::now();
    let mut clients = Vec::with_capacity(N_CLIENTS);
    for cid in 0..N_CLIENTS {
        let lats_ref = Arc::clone(&all_lats);
        let sum_ref = Arc::clone(&total_sum);
        let k_c = Arc::clone(&hkey);
        clients.push(thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            let _ = sock.set_nodelay(true);
            let mut local_lats = Vec::with_capacity(REQS_PER_CLIENT);
            let mut acc: i64 = 0;
            let mut frame = Vec::with_capacity(128);
            let mut resp = [0u8; 8];
            let val_bytes = b"payload_value_0123456789abcdef0123456789";
            for i in 0..REQS_PER_CLIENT {
                let op: u8 = if (i & 3) == 0 { 1 } else { 2 };
                let key_s = format!("k_{cid}_{}", i & 255);
                let kb = key_s.as_bytes();
                let vb: &[u8] = if op == 1 { val_bytes } else { &[] };
                frame.clear();
                let flen = (2 + kb.len() + 32 + vb.len()) as u32;
                frame.extend_from_slice(&flen.to_le_bytes());
                frame.push(op);
                frame.push(kb.len() as u8);
                frame.extend_from_slice(kb);
                let mut ctx = hmac::Context::with_key(&k_c);
                ctx.update(&frame[4..]);
                ctx.update(vb);
                let tag = ctx.sign();
                frame.extend_from_slice(tag.as_ref());
                frame.extend_from_slice(vb);

                let rt0 = Instant::now();
                sock.write_all(&frame).unwrap();
                sock.read_exact(&mut resp).unwrap();
                let dt_ns = rt0.elapsed().as_nanos() as u64;
                local_lats.push(dt_ns);
                acc += i64::from_le_bytes(resp);
            }
            sum_ref.fetch_add(acc, Ordering::Relaxed);
            lats_ref.lock().unwrap().extend_from_slice(&local_lats);
        }));
    }
    for c in clients {
        c.join().unwrap();
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    srv_handle.join().unwrap();

    let mut lats = all_lats.lock().unwrap();
    lats.sort_unstable();
    let n = lats.len();
    let p50 = lats[n * 50 / 100] as f64 / 1000.0;
    let p99 = lats[n * 99 / 100] as f64 / 1000.0;
    let p999 = lats[n * 999 / 1000] as f64 / 1000.0;
    println!(
        "BENCH tail_latency_tcp ms={elapsed_ms:.3} p50_us={p50:.2} p99_us={p99:.2} p999_us={p999:.2} check={}",
        total_sum.load(Ordering::Relaxed)
    );
}

// ---------------------------------------------------------------------------
// 2. 8-Thread Ripgrep + SHA-256 Merkle Tree (1024 files x 16 KiB = 16 MiB)
// ---------------------------------------------------------------------------
fn bench_ripgrep_merkle_mt(dir: &str) {
    let re = Regex::new(r"ERR-[0-9]{4}").unwrap();
    let n_files = 1024usize;
    let paths: Vec<String> = (0..n_files)
        .map(|i| format!("{dir}/f_{i:04}.log"))
        .collect();

    let t0 = Instant::now();
    let results: Vec<(usize, [u8; 32])> = paths
        .par_iter()
        .map(|p| {
            let data = std::fs::read(p).unwrap();
            let hits = re.find_iter(&data).count();
            let d = digest::digest(&digest::SHA256, &data);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(d.as_ref());
            (hits, arr)
        })
        .collect();

    let mut total_hits: usize = 0;
    let mut ctx = digest::Context::new(&digest::SHA256);
    for (h, d) in &results {
        total_hits += *h;
        ctx.update(d);
    }
    let root = ctx.finish();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mut hex = String::with_capacity(16);
    for b in &root.as_ref()[..8] {
        hex.push_str(&format!("{b:02x}"));
    }
    println!("BENCH ripgrep_merkle_mt ms={elapsed_ms:.3} hits={total_hits} root={hex}");
}

// ---------------------------------------------------------------------------
// 3. L3 Limit Order Book / Matching Engine (500,000 32-byte binary wire frames)
//    Frame layout (32B LE): [kind:u8, side:u8, pad:u16, price:u32, qty:u32, pad2:u32, order_id:u64, ts:u64]
//    Price range: [10000..10256) (256 integer ticks).
// ---------------------------------------------------------------------------
fn bench_orderbook_l3() {
    const N_MSGS: usize = 500_000;
    let mut wire = vec![0u8; N_MSGS * 32];
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_oid: u64 = 1;
    for i in 0..N_MSGS {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let r = rng >> 16;
        let is_cancel = (i > 128) && ((r & 7) == 0);
        let base = i * 32;
        if is_cancel {
            wire[base] = 2; // Cancel
            let target_oid = 1 + ((r >> 4) % (next_oid - 1).max(1));
            wire[base + 16..base + 24].copy_from_slice(&target_oid.to_le_bytes());
        } else {
            let side = ((r >> 3) & 1) as u8;
            let px = 10000u32 + (((r >> 8) & 255) as u32);
            let qty = 1u32 + (((r >> 16) & 63) as u32);
            wire[base] = 1; // Add
            wire[base + 1] = side;
            wire[base + 4..base + 8].copy_from_slice(&px.to_le_bytes());
            wire[base + 8..base + 12].copy_from_slice(&qty.to_le_bytes());
            wire[base + 16..base + 24].copy_from_slice(&next_oid.to_le_bytes());
            next_oid += 1;
        }
    }

    let t0 = Instant::now();
    let mut bid_qty = [0i64; 256];
    let mut ask_qty = [0i64; 256];
    let max_oid = N_MSGS + 2;
    let mut ord_side = vec![0u8; max_oid];
    let mut ord_px = vec![0u16; max_oid];
    let mut ord_qty = vec![0i32; max_oid];
    let mut best_bid: i32 = -1;
    let mut best_ask: i32 = 256;
    let mut trades: i64 = 0;
    let mut volume: i64 = 0;
    let mut checksum: i64 = 0;

    for i in 0..N_MSGS {
        let base = i * 32;
        let kind = wire[base];
        if kind == 1 {
            let side = wire[base + 1];
            let px = (u32::from_le_bytes(wire[base + 4..base + 8].try_into().unwrap()) - 10000) as usize;
            let mut qty = u32::from_le_bytes(wire[base + 8..base + 12].try_into().unwrap()) as i64;
            let oid = u64::from_le_bytes(wire[base + 16..base + 24].try_into().unwrap()) as usize;
            if side == 0 {
                // Buy: match against asks <= px
                while qty > 0 && best_ask <= px as i32 {
                    let a = best_ask as usize;
                    let avail = ask_qty[a];
                    if avail > 0 {
                        let fill = qty.min(avail);
                        ask_qty[a] -= fill;
                        qty -= fill;
                        trades += 1;
                        volume += fill;
                        checksum = checksum.wrapping_add(fill * (10000 + a as i64));
                    }
                    if ask_qty[a] == 0 {
                        best_ask += 1;
                        while best_ask < 256 && ask_qty[best_ask as usize] == 0 {
                            best_ask += 1;
                        }
                    }
                }
                if qty > 0 {
                    bid_qty[px] += qty;
                    if px as i32 > best_bid {
                        best_bid = px as i32;
                    }
                    ord_side[oid] = 1;
                    ord_px[oid] = px as u16;
                    ord_qty[oid] = qty as i32;
                }
            } else {
                // Sell: match against bids >= px
                while qty > 0 && best_bid >= px as i32 {
                    let b = best_bid as usize;
                    let avail = bid_qty[b];
                    if avail > 0 {
                        let fill = qty.min(avail);
                        bid_qty[b] -= fill;
                        qty -= fill;
                        trades += 1;
                        volume += fill;
                        checksum = checksum.wrapping_add(fill * (10000 + b as i64));
                    }
                    if bid_qty[b] == 0 {
                        best_bid -= 1;
                        while best_bid >= 0 && bid_qty[best_bid as usize] == 0 {
                            best_bid -= 1;
                        }
                    }
                }
                if qty > 0 {
                    ask_qty[px] += qty;
                    if (px as i32) < best_ask {
                        best_ask = px as i32;
                    }
                    ord_side[oid] = 2;
                    ord_px[oid] = px as u16;
                    ord_qty[oid] = qty as i32;
                }
            }
        } else if kind == 2 {
            let oid = u64::from_le_bytes(wire[base + 16..base + 24].try_into().unwrap()) as usize;
            if oid < max_oid {
                let rem = ord_qty[oid] as i64;
                if rem > 0 {
                    let s = ord_side[oid];
                    let p = ord_px[oid] as usize;
                    ord_qty[oid] = 0;
                    if s == 1 {
                        let take = rem.min(bid_qty[p]);
                        bid_qty[p] -= take;
                        if p as i32 == best_bid && bid_qty[p] == 0 {
                            best_bid -= 1;
                            while best_bid >= 0 && bid_qty[best_bid as usize] == 0 {
                                best_bid -= 1;
                            }
                        }
                    } else if s == 2 {
                        let take = rem.min(ask_qty[p]);
                        ask_qty[p] -= take;
                        if p as i32 == best_ask && ask_qty[p] == 0 {
                            best_ask += 1;
                            while best_ask < 256 && ask_qty[best_ask as usize] == 0 {
                                best_ask += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH orderbook_l3_500k ms={elapsed_ms:.3} trades={trades} vol={volume} check={checksum}");
}

// ---------------------------------------------------------------------------
// 4. 8-Thread SIMD Vector Search (100,000 x 128-dim f64 + metadata filter, top-10)
// ---------------------------------------------------------------------------
fn bench_vector_search_100k() {
    const N_VECS: usize = 100_000;
    const DIM: usize = 128;
    let mut vecs = vec![0.0f64; N_VECS * DIM];
    let mut cats = vec![0i64; N_VECS];
    let mut q = [0.0f64; DIM];
    for d in 0..DIM {
        q[d] = ((d as i64 * 17 + 3) % 97) as f64 * 0.01;
    }
    for i in 0..N_VECS {
        cats[i] = (i & 7) as i64;
        let base = i * DIM;
        let s = ((i as u64).wrapping_mul(2654435761) >> 16) as i64;
        for d in 0..DIM {
            vecs[base + d] = (((s + d as i64 * 13) & 255) - 128) as f64 * 0.0078125;
        }
    }

    let t0 = Instant::now();
    let chunks = 8usize;
    let per = N_VECS / chunks;
    let partials: Vec<Vec<(f64, usize)>> = (0..chunks)
        .into_par_iter()
        .map(|c| {
            let start = c * per;
            let end = if c + 1 == chunks { N_VECS } else { start + per };
            let mut top: Vec<(f64, usize)> = Vec::with_capacity(11);
            for i in start..end {
                if cats[i] != 3 {
                    continue;
                }
                let row = &vecs[i * DIM..(i + 1) * DIM];
                let mut dot = 0.0f64;
                for d in 0..DIM {
                    dot += row[d] * q[d];
                }
                if top.len() < 10 || dot > top.last().unwrap().0 {
                    top.push((dot, i));
                    top.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    if top.len() > 10 {
                        top.pop();
                    }
                }
            }
            top
        })
        .collect();

    let mut merged: Vec<(f64, usize)> = partials.into_iter().flatten().collect();
    merged.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    merged.truncate(10);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let id_sum: usize = merged.iter().map(|&(_, id)| id).sum();
    let top0_id = merged[0].1;
    let top0_sc = (merged[0].0 * 1000.0).round() as i64;
    println!("BENCH vector_search_100k ms={elapsed_ms:.3} top0={top0_id} sc={top0_sc} check={id_sum}");
}

// ---------------------------------------------------------------------------
// 5. End-to-End Log Compaction Pipeline (250,000 structured lines -> parse + filter + regex -> compact out)
// ---------------------------------------------------------------------------
fn bench_log_compact_250k(path: &str) {
    let re = Regex::new(r"req=[a-f0-9]{8}").unwrap();
    let t0 = Instant::now();
    let data = std::fs::read(path).unwrap();
    let mut out = Vec::with_capacity(data.len() / 4);
    let mut kept: i64 = 0;
    let mut lat_sum_ms: f64 = 0.0;
    let mut pos = 0usize;
    let n = data.len();
    while pos < n {
        let nl = memchr_byte(&data[pos..], b'\n').map_or(n, |p| pos + p);
        let line = &data[pos..nl];
        pos = nl + 1;
        // Format: svc,status,lat_ms,msg (4 comma-separated fields)
        let Some(c1) = memchr_byte(line, b',') else { continue };
        let Some(c2_rel) = memchr_byte(&line[c1 + 1..], b',') else { continue };
        let c2 = c1 + 1 + c2_rel;
        let Some(c3_rel) = memchr_byte(&line[c2 + 1..], b',') else { continue };
        let c3 = c2 + 1 + c3_rel;
        let status: i64 = std::str::from_utf8(&line[c1 + 1..c2])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let lat: f64 = std::str::from_utf8(&line[c2 + 1..c3])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        if status >= 500 || lat >= 50.0 {
            if let Some(m) = re.find(&line[c3 + 1..]) {
                out.extend_from_slice(&line[..c1]);
                out.push(b'|');
                out.extend_from_slice(m.as_bytes());
                out.push(b'\n');
                kept += 1;
                lat_sum_ms += lat;
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "BENCH log_compact_250k ms={elapsed_ms:.3} kept={kept} out_bytes={} lat_sum={}",
        out.len(),
        lat_sum_ms.round() as i64
    );
}

#[inline]
fn memchr_byte(hay: &[u8], b: u8) -> Option<usize> {
    hay.iter().position(|&x| x == b)
}

// ---------------------------------------------------------------------------
// 6. Concurrent API Gateway (200,000 requests across 8 threads: route + HMAC + rate-limit + JSON)
// ---------------------------------------------------------------------------
fn bench_api_gateway_200k() {
    const N_REQS: usize = 200_000;
    let secret = b"gw_signing_key_tektite_v040_32by";
    let hkey = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let paths: Vec<String> = (0..1024)
        .map(|i| {
            let org = i & 15;
            let proj = (i >> 4) & 7;
            match i & 3 {
                0 => format!("/v1/orgs/org{org}/projects/p{proj}/items/{i}"),
                1 => format!("/v1/orgs/org{org}/users/{i}/profile"),
                2 => format!("/v1/orgs/org{org}/billing/invoices/{i}"),
                _ => format!("/v1/health/{org}"),
            }
        })
        .collect();
    let sigs: Vec<[u8; 32]> = paths
        .iter()
        .map(|p| {
            let t = hmac::sign(&hkey, p.as_bytes());
            let mut a = [0u8; 32];
            a.copy_from_slice(t.as_ref());
            a
        })
        .collect();
    let buckets: Vec<AtomicU64> = (0..16).map(|_| AtomicU64::new(0)).collect();

    let t0 = Instant::now();
    let total_bytes: usize = (0..8usize)
        .into_par_iter()
        .map(|tid| {
            let per = N_REQS / 8;
            let mut local_bytes = 0usize;
            let mut resp = Vec::with_capacity(128);
            for k in 0..per {
                let idx = (tid * per + k) & 1023;
                let path = paths[idx].as_bytes();
                let expected = &sigs[idx];
                let tag = hmac::sign(&hkey, path);
                if tag.as_ref() != expected {
                    continue;
                }
                // Parameterized route match (/v1/orgs/:org/...)
                let (rid, org_id) = if let Some(rest) = path.strip_prefix(b"/v1/orgs/org") {
                    let slash = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
                    let oid: usize = std::str::from_utf8(&rest[..slash])
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0)
                        & 15;
                    let after = &rest[slash..];
                    let r = if after.starts_with(b"/projects/") {
                        1
                    } else if after.starts_with(b"/users/") {
                        2
                    } else {
                        3
                    };
                    (r, oid)
                } else {
                    (4, 0)
                };
                let cnt = buckets[org_id].fetch_add(1, Ordering::Relaxed);
                resp.clear();
                let _ = write!(&mut resp, "{{\"r\":{rid},\"o\":{org_id},\"n\":{cnt}}}");
                local_bytes += resp.len();
            }
            local_bytes
        })
        .sum();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH api_gateway_200k ms={elapsed_ms:.3} check={total_bytes}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("all");
    let data_dir = args.get(2).map(String::as_str).unwrap_or("/tmp/tk_v040_bench_data");
    let log_file = format!("{data_dir}/logs_250k.csv");
    match mode {
        "tail_latency_tcp" => bench_tail_latency_tcp(),
        "ripgrep_merkle_mt" => bench_ripgrep_merkle_mt(&format!("{data_dir}/rg_files")),
        "orderbook_l3_500k" => bench_orderbook_l3(),
        "vector_search_100k" => bench_vector_search_100k(),
        "log_compact_250k" => bench_log_compact_250k(&log_file),
        "api_gateway_200k" => bench_api_gateway_200k(),
        _ => {
            bench_tail_latency_tcp();
            bench_ripgrep_merkle_mt(&format!("{data_dir}/rg_files"));
            bench_orderbook_l3();
            bench_vector_search_100k();
            bench_log_compact_250k(&log_file);
            bench_api_gateway_200k();
        }
    }
}
