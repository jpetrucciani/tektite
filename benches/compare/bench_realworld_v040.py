#!/usr/bin/env python3
"""Cross-language real-world benchmark suite (v0.4.0):
Tektite (--release) vs Fat-LTO Rust vs Go vs Python 3.14 across 6 concurrent/systems workloads:
  1. tail_latency_tcp    : 8 concurrent keep-alive TCP clients x 4,000 HMAC-SHA256 KV reqs (p50/p99/p99.9)
  2. ripgrep_merkle_mt   : 8-thread regex extraction + SHA-256 Merkle tree over 1,024 x 16 KiB files (16 MiB)
  3. orderbook_l3_500k   : 500,000 32-byte binary wire frames decoded & matched in an L3 price-time order book
  4. vector_search_100k  : 8-thread 100,000 x 128-dim f64 dot-product top-10 search + metadata filter
  5. log_compact_250k    : 250,000 structured CSV log lines -> parse + filter + regex extract -> compact output
  6. api_gateway_200k    : 8-thread 200,000 reqs: parameterized route + HMAC-SHA256 auth + atomic rate-limit + JSON
"""

import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEKTITE = ROOT / "target" / "release" / "tektite"
RUST_DIR = ROOT / "benches" / "compare" / "rust"
GO_SRC = ROOT / "benches" / "compare" / "go" / "go_realworld_v040.go"
PY_SRC = ROOT / "benches" / "compare" / "python" / "py_realworld_v040.py"

TEK_SOURCES = {
    "tail_latency_tcp": r"""
fn read_exact(fd: i64, buf: ByteBuf, need: i64) -> i64 {
    while buf_len(buf) < need {
        let r = net_read_buf(fd, buf, need - buf_len(buf))
        if r <= 0 {
            return 0
        }
    }
    return 1
}

fn write_all(fd: i64, buf: ByteBuf, off: i64, len: i64) -> i64 {
    var sent: i64 = 0
    while sent < len {
        let w = net_write_buf(fd, buf, off + sent, len - sent)
        if w <= 0 {
            return 0
        }
        sent = sent + w
    }
    return 1
}

fn kv_find_or_insert(
    states: IntArr,
    hashes: IntArr,
    koffs: IntArr,
    klens: IntArr,
    vlens: IntArr,
    karena: ByteBuf,
    buf: ByteBuf,
    ko: i64,
    kl: i64,
    is_set: i64,
    vlen: i64,
) -> i64 {
    let cap = arr_len(states)
    let mask = cap - 1
    let h = buf_hash_wyhash(buf, ko, kl)
    var slot = h & mask
    var probes: i64 = 0
    while probes < cap {
        let st = arr_get(states, slot)
        if st == 0 {
            if is_set == 0 {
                return 0
            }
            let ao = buf_len(karena)
            let _ = buf_push_buf(karena, buf, ko, kl)
            let _ = arr_set(states, slot, 1)
            let _ = arr_set(hashes, slot, h)
            let _ = arr_set(koffs, slot, ao)
            let _ = arr_set(klens, slot, kl)
            let _ = arr_set(vlens, slot, vlen)
            return vlen
        }
        if arr_get(hashes, slot) == h && arr_get(klens, slot) == kl {
            if buf_cmp(karena, arr_get(koffs, slot), buf, ko, kl) == 0 {
                if is_set == 1 {
                    let _ = arr_set(vlens, slot, vlen)
                    return vlen
                }
                return arr_get(vlens, slot)
            }
        }
        slot = (slot + 1) & mask
        probes = probes + 1
    }
    return 0
}

fn serve_worker(
    fd: i64,
    mu: i64,
    states: IntArr,
    hashes: IntArr,
    koffs: IntArr,
    klens: IntArr,
    vlens: IntArr,
    karena: ByteBuf,
    secret_buf: ByteBuf,
) -> i64 {
    let rbuf = bytebuf_new(512)
    let msg = bytebuf_new(256)
    let mac = bytebuf_new(32)
    let resp = bytebuf_new(16)
    let _ = buf_resize(resp, 8)
    while true {
        let _ = buf_clear(rbuf)
        if read_exact(fd, rbuf, 4) == 0 {
            break
        }
        let flen = buf_read_u32_le(rbuf, 0)
        if flen < 34 || flen > 65536 {
            break
        }
        if read_exact(fd, rbuf, 4 + flen) == 0 {
            break
        }
        let op = buf_get(rbuf, 4)
        let klen = buf_get(rbuf, 5)
        let key_off = 6
        let key_end = key_off + klen
        let mac_off = key_end
        let val_off = mac_off + 32
        let val_len = (4 + flen) - val_off
        if val_len < 0 {
            break
        }
        let _ = buf_clear(msg)
        let _ = buf_push_buf(msg, rbuf, 4, 2 + klen)
        if val_len > 0 {
            let _ = buf_push_buf(msg, rbuf, val_off, val_len)
        }
        let _ = buf_clear(mac)
        let _ = crypto_hmac_sha256_range(secret_buf, 0, 32, msg, 0, buf_len(msg), mac)
        let ok = buf_cmp(mac, 0, rbuf, mac_off, 32) == 0
        var rval: i64 = -1
        if ok {
            let _ = mutex_lock(mu)
            if op == 1 {
                rval = kv_find_or_insert(states, hashes, koffs, klens, vlens, karena, rbuf, key_off, klen, 1, val_len)
            } else {
                rval = kv_find_or_insert(states, hashes, koffs, klens, vlens, karena, rbuf, key_off, klen, 0, 0)
            }
            let _ = mutex_unlock(mu)
        }
        let _ = buf_write_u64_le(resp, 0, rval)
        if write_all(fd, resp, 0, 8) == 0 {
            break
        }
    }
    let _ = net_close(fd)
    let _ = buf_free(rbuf)
    let _ = buf_free(msg)
    let _ = buf_free(mac)
    let _ = buf_free(resp)
    return 0
}

fn accept_thread(
    lfd: i64,
    n_clients: i64,
    mu: i64,
    states: IntArr,
    hashes: IntArr,
    koffs: IntArr,
    klens: IntArr,
    vlens: IntArr,
    karena: ByteBuf,
    secret_buf: ByteBuf,
) -> i64 {
    let ws = intarr_new(16)
    for _ in 0..n_clients {
        let cfd = net_tcp_accept(lfd, 5000)
        if cfd < 0 {
            break
        }
        let th = thread_spawn(|| serve_worker(cfd, mu, states, hashes, koffs, klens, vlens, karena, secret_buf))
        let _ = arr_push(ws, th)
    }
    for i in 0..arr_len(ws) {
        let _ = thread_join(arr_get(ws, i))
    }
    let _ = arr_free(ws)
    return 0
}

fn client_worker(cid: i64, port: i64, n_reqs: i64, secret_buf: ByteBuf, lat_out: IntArr, sum_slot: IntArr) -> i64 {
    let fd = net_tcp_connect("127.0.0.1", port, 5000)
    if fd < 0 {
        return -1
    }
    let frame = bytebuf_new(160)
    let msg = bytebuf_new(128)
    let mac = bytebuf_new(32)
    let resp = bytebuf_new(16)
    let val_b = bytebuf_new(48)
    let _ = buf_push_str(val_b, "payload_value_0123456789abcdef0123456789")
    let key_b = bytebuf_new(24)
    var acc: i64 = 0
    for i in 0..n_reqs {
        let is_set = if (i & 3) == 0 { 1 } else { 0 }
        let op = if is_set == 1 { 1 } else { 2 }
        let _ = buf_clear(key_b)
        let _ = buf_push_str(key_b, "k_")
        let _ = buf_push_i64(key_b, cid)
        let _ = buf_push(key_b, 95)
        let _ = buf_push_i64(key_b, i & 255)
        let kl = buf_len(key_b)
        let vl = if is_set == 1 { 40 } else { 0 }
        let flen = 2 + kl + 32 + vl
        let _ = buf_clear(msg)
        let _ = buf_push(msg, op)
        let _ = buf_push(msg, kl)
        let _ = buf_push_buf(msg, key_b, 0, kl)
        if vl > 0 {
            let _ = buf_push_buf(msg, val_b, 0, vl)
        }
        let _ = buf_clear(mac)
        let _ = crypto_hmac_sha256_range(secret_buf, 0, 32, msg, 0, buf_len(msg), mac)
        let _ = buf_clear(frame)
        let _ = buf_resize(frame, 4)
        let _ = buf_write_u32_le(frame, 0, flen)
        let _ = buf_push(frame, op)
        let _ = buf_push(frame, kl)
        let _ = buf_push_buf(frame, key_b, 0, kl)
        let _ = buf_push_buf(frame, mac, 0, 32)
        if vl > 0 {
            let _ = buf_push_buf(frame, val_b, 0, vl)
        }
        let rt0 = time_mono_us()
        let _ = write_all(fd, frame, 0, buf_len(frame))
        let _ = buf_clear(resp)
        let _ = read_exact(fd, resp, 8)
        let dt = time_mono_us() - rt0
        let _ = arr_set(lat_out, cid * n_reqs + i, dt)
        acc = acc + buf_read_u64_le(resp, 0)
    }
    let _ = arr_set(sum_slot, cid, acc)
    let _ = net_close(fd)
    let _ = buf_free(frame)
    let _ = buf_free(msg)
    let _ = buf_free(mac)
    let _ = buf_free(resp)
    let _ = buf_free(val_b)
    let _ = buf_free(key_b)
    return 0
}

fn main() -> i64 {
    let n_clients: i64 = 8
    let reqs_per: i64 = 4000
    let lfd = net_tcp_listen("127.0.0.1", 0, 64)
    let port = net_tcp_port(lfd)
    let mu = mutex_new()
    let cap: i64 = 8192
    let states = intarr_new(cap)
    let hashes = intarr_new(cap)
    let koffs = intarr_new(cap)
    let klens = intarr_new(cap)
    let vlens = intarr_new(cap)
    let _ = arr_resize(states, cap)
    let _ = arr_resize(hashes, cap)
    let _ = arr_resize(koffs, cap)
    let _ = arr_resize(klens, cap)
    let _ = arr_resize(vlens, cap)
    let karena = bytebuf_new(65536)
    let secret_buf = bytebuf_new(32)
    let _ = buf_push_str(secret_buf, "tektite_v040_hmac_secret_key_32b")

    let srv_th = thread_spawn(|| accept_thread(lfd, n_clients, mu, states, hashes, koffs, klens, vlens, karena, secret_buf))

    let lats = intarr_new(n_clients * reqs_per)
    let _ = arr_resize(lats, n_clients * reqs_per)
    let sums = intarr_new(n_clients)
    let _ = arr_resize(sums, n_clients)
    let cs = intarr_new(n_clients)

    let t0 = time_mono_us()
    for cid in 0..n_clients {
        let th = thread_spawn(|| client_worker(cid, port, reqs_per, secret_buf, lats, sums))
        let _ = arr_push(cs, th)
    }
    for i in 0..n_clients {
        let _ = thread_join(arr_get(cs, i))
    }
    let dt_us = time_mono_us() - t0
    let _ = thread_join(srv_th)
    let _ = net_close(lfd)

    let _ = arr_sort(lats)
    let n = arr_len(lats)
    let p50 = arr_get(lats, (n * 50) / 100)
    let p99 = arr_get(lats, (n * 99) / 100)
    let p999 = arr_get(lats, (n * 999) / 1000)
    var total_sum: i64 = 0
    for i in 0..n_clients {
        total_sum = total_sum + arr_get(sums, i)
    }
    let ms = f64(dt_us) / 1000.0
    let _ = stdout_write(f"BENCH tail_latency_tcp ms={ms} p50_us={p50} p99_us={p99} p999_us={p999} check={total_sum}\n")
    return 0
}
""",
    "ripgrep_merkle_mt": r"""
import std::regex

fn rg_worker(wid: i64, start: i64, end: i64, dir: Str, re: i64, hits_arr: IntArr, dig_out: ByteBuf) -> i64 {
    let bounds = intarr_new(128)
    let path_b = bytebuf_new(256)
    let dig = bytebuf_new(32)
    var local_hits: i64 = 0
    for i in start..end {
        let _ = buf_clear(path_b)
        let _ = buf_push_str(path_b, dir)
        let _ = buf_push_str(path_b, "/f_")
        if i < 1000 { let _ = buf_push(path_b, 48) }
        if i < 100 { let _ = buf_push(path_b, 48) }
        if i < 10 { let _ = buf_push(path_b, 48) }
        let _ = buf_push_i64(path_b, i)
        let _ = buf_push_str(path_b, ".log")
        let p = buf_to_str(path_b, 0, buf_len(path_b))
        let data = buf_read_file(p)
        let n = buf_len(data)
        let _ = arr_clear(bounds)
        let h = regex.find_all_bounds_buf(re, data, 0, n, bounds)
        local_hits = local_hits + h
        let _ = buf_clear(dig)
        let _ = crypto_sha256_range(data, 0, n, dig)
        let _ = buf_copy_range(dig_out, i * 32, dig, 0, 32)
        let _ = buf_free(data)
    }
    let _ = arr_set(hits_arr, wid, local_hits)
    let _ = arr_free(bounds)
    let _ = buf_free(path_b)
    let _ = buf_free(dig)
    return 0
}

fn main() -> i64 {
    let dir = if cli_arg_count() >= 1 { cli_arg(0) } else { "/tmp/tk_v040_bench_data/rg_files" }
    let re = regex.compile("ERR-[0-9]{4}")
    let n_files: i64 = 1024
    let n_workers: i64 = 8
    let per = n_files / n_workers
    let hits_arr = intarr_new(n_workers)
    let _ = arr_resize(hits_arr, n_workers)
    let all_digs = bytebuf_new(n_files * 32)
    let _ = buf_resize(all_digs, n_files * 32)
    let ths = intarr_new(n_workers)

    let t0 = time_mono_us()
    for w in 0..n_workers {
        let st = w * per
        let en = st + per
        let th = thread_spawn(|| rg_worker(w, st, en, dir, re, hits_arr, all_digs))
        let _ = arr_push(ths, th)
    }
    for w in 0..n_workers {
        let _ = thread_join(arr_get(ths, w))
    }
    var total_hits: i64 = 0
    for w in 0..n_workers {
        total_hits = total_hits + arr_get(hits_arr, w)
    }
    let root_hex = bytebuf_new(64)
    let _ = buf_sha256_hex_range(all_digs, 0, n_files * 32, root_hex)
    let dt_us = time_mono_us() - t0
    let ms = f64(dt_us) / 1000.0
    let root16 = buf_to_str(root_hex, 0, 16)
    let _ = stdout_write(f"BENCH ripgrep_merkle_mt ms={ms} hits={total_hits} root={root16}\n")
    let _ = regex.free(re)
    return 0
}
""",
    "orderbook_l3_500k": r"""
fn match_engine(
    wire: ByteBuf,
    n_msgs: i64,
    bid_qty: SliceMut<i64>,
    ask_qty: SliceMut<i64>,
    ord_buf: ByteBuf,
    max_oid: i64,
    out_stats: SliceMut<i64>,
) -> i64 {
    var best_bid: i64 = -1
    var best_ask: i64 = 256
    var trades: i64 = 0
    var volume: i64 = 0
    var checksum: i64 = 0
    if bid_qty.len() < 256 || ask_qty.len() < 256 { return 0 }
    for i in 0..n_msgs {
        let base = i << 5
        let kind = buf_get(wire, base)
        if kind == 1 {
            let side = buf_get(wire, base + 1)
            let px = (buf_read_u32_le(wire, base + 4) - 10000) & 255
            var qty = buf_read_u32_le(wire, base + 8)
            let oid = buf_read_u64_le(wire, base + 16)
            if side == 0 {
                while qty > 0 && best_ask <= px {
                    let avail = ask_qty[best_ask]
                    let fill = if qty < avail { qty } else { avail }
                    let rem = avail - fill
                    ask_qty[best_ask] = rem
                    qty = qty - fill
                    trades = trades + 1
                    volume = volume + fill
                    checksum = checksum + fill * (10000 + best_ask)
                    if rem == 0 {
                        best_ask = best_ask + 1
                        while best_ask < 256 && ask_qty[best_ask] == 0 {
                            best_ask = best_ask + 1
                        }
                    }
                }
                if qty > 0 {
                    bid_qty[px] = bid_qty[px] + qty
                    if px > best_bid { best_bid = px }
                    if oid >= 0 && oid < max_oid {
                        let _ = buf_write_u32_le(ord_buf, oid << 2, (1 << 30) | (px << 22) | qty)
                    }
                }
            } else {
                while qty > 0 && best_bid >= px {
                    let avail = bid_qty[best_bid]
                    let fill = if qty < avail { qty } else { avail }
                    let rem = avail - fill
                    bid_qty[best_bid] = rem
                    qty = qty - fill
                    trades = trades + 1
                    volume = volume + fill
                    checksum = checksum + fill * (10000 + best_bid)
                    if rem == 0 {
                        best_bid = best_bid - 1
                        while best_bid >= 0 && bid_qty[best_bid] == 0 {
                            best_bid = best_bid - 1
                        }
                    }
                }
                if qty > 0 {
                    ask_qty[px] = ask_qty[px] + qty
                    if px < best_ask { best_ask = px }
                    if oid >= 0 && oid < max_oid {
                        let _ = buf_write_u32_le(ord_buf, oid << 2, (2 << 30) | (px << 22) | qty)
                    }
                }
            }
        } else if kind == 2 {
            let oid = buf_read_u64_le(wire, base + 16)
            if oid >= 0 && oid < max_oid {
                let pk = buf_read_u32_le(ord_buf, oid << 2)
                if pk != 0 {
                    let _ = buf_write_u32_le(ord_buf, oid << 2, 0)
                    let rem = pk & 4194303
                    let p = ushr(pk, 22) & 255
                    let s = ushr(pk, 30)
                    if s == 1 {
                        let cur = bid_qty[p]
                        let take = if rem < cur { rem } else { cur }
                        let nrem = cur - take
                        bid_qty[p] = nrem
                        if p == best_bid && nrem == 0 {
                            best_bid = best_bid - 1
                            while best_bid >= 0 && bid_qty[best_bid] == 0 {
                                best_bid = best_bid - 1
                            }
                        }
                    } else if s == 2 {
                        let cur = ask_qty[p]
                        let take = if rem < cur { rem } else { cur }
                        let nrem = cur - take
                        ask_qty[p] = nrem
                        if p == best_ask && nrem == 0 {
                            best_ask = best_ask + 1
                            while best_ask < 256 && ask_qty[best_ask] == 0 {
                                best_ask = best_ask + 1
                            }
                        }
                    }
                }
            }
        }
    }
    if out_stats.len() >= 3 {
        out_stats[0] = trades
        out_stats[1] = volume
        out_stats[2] = checksum
    }
    return 0
}

fn main() -> i64 {
    let n_msgs: i64 = 500000
    let wire = bytebuf_new(n_msgs * 32)
    let _ = buf_resize(wire, n_msgs * 32)
    var rng: i64 = -7046029254386353131
    var next_oid: i64 = 1
    for i in 0..n_msgs {
        rng = rng * 6364136223846793005 + 1442695040888963407
        let r = ushr(rng, 16)
        let base = i << 5
        if i > 128 && (r & 7) == 0 {
            let _ = buf_set(wire, base, 2)
            let denom = if next_oid > 1 { next_oid - 1 } else { 1 }
            let target = 1 + (ushr(r, 4) % denom)
            let _ = buf_write_u64_le(wire, base + 16, target)
        } else {
            let side = ushr(r, 3) & 1
            let px = 10000 + (ushr(r, 8) & 255)
            let qty = 1 + (ushr(r, 16) & 63)
            let _ = buf_set(wire, base, 1)
            let _ = buf_set(wire, base + 1, side)
            let _ = buf_write_u32_le(wire, base + 4, px)
            let _ = buf_write_u32_le(wire, base + 8, qty)
            let _ = buf_write_u64_le(wire, base + 16, next_oid)
            next_oid = next_oid + 1
        }
    }

    let bid_qty = intarr_new(256)
    let ask_qty = intarr_new(256)
    let max_oid = n_msgs + 2
    let ord_buf = bytebuf_new(max_oid * 4)
    let stats = intarr_new(4)
    let _ = arr_resize(bid_qty, 256)
    let _ = arr_resize(ask_qty, 256)
    let _ = buf_resize(ord_buf, max_oid * 4)
    let _ = arr_resize(stats, 4)

    let t0 = time_mono_us()
    let _ = match_engine(
        wire,
        n_msgs,
        bid_qty.as_mut_slice(),
        ask_qty.as_mut_slice(),
        ord_buf,
        max_oid,
        stats.as_mut_slice(),
    )
    let dt_us = time_mono_us() - t0
    let ms = f64(dt_us) / 1000.0
    let _ = stdout_write(
        f"BENCH orderbook_l3_500k ms={ms} trades={arr_get(stats, 0)} vol={arr_get(stats, 1)} check={arr_get(stats, 2)}\n",
    )
    return 0
}
""",
    "vector_search_100k": r"""
fn scan_chunk(
    wid: i64,
    start: i64,
    end: i64,
    vecs_arr: IntArr,
    cats_arr: IntArr,
    q_arr: IntArr,
    top_ids_out: IntArr,
    top_sc_out: IntArr,
) -> i64 {
    let cats = cats_arr.as_slice()
    let clen = cats.len()
    if start < 0 { return 0 }
    let t_ids = intarr_new(16)
    let t_sc = intarr_new(16)
    var k: i64 = 0
    for i in start..end {
        if i >= clen { break }
        if cats[i] != 3 { continue }
        let base = i << 7
        let dot = arr_dot_f64_range(vecs_arr, base, q_arr, 0, 128)
        if k < 10 || dot > f64_from_bits(arr_get(t_sc, k - 1)) {
            if k < 10 {
                let _ = arr_push(t_ids, i)
                let _ = arr_push(t_sc, f64_to_bits(dot))
                k = k + 1
            } else {
                let _ = arr_set(t_ids, 9, i)
                let _ = arr_set(t_sc, 9, f64_to_bits(dot))
            }
            var j = k - 1
            while j > 0 {
                let ps = f64_from_bits(arr_get(t_sc, j - 1))
                let cs = f64_from_bits(arr_get(t_sc, j))
                let pid = arr_get(t_ids, j - 1)
                let cid = arr_get(t_ids, j)
                if cs > ps || (cs == ps && cid < pid) {
                    let _ = arr_set(t_sc, j - 1, f64_to_bits(cs))
                    let _ = arr_set(t_sc, j, f64_to_bits(ps))
                    let _ = arr_set(t_ids, j - 1, cid)
                    let _ = arr_set(t_ids, j, pid)
                    j = j - 1
                } else {
                    break
                }
            }
        }
    }
    let off = wid * 10
    for j in 0..k {
        let _ = arr_set(top_ids_out, off + j, arr_get(t_ids, j))
        let _ = arr_set(top_sc_out, off + j, arr_get(t_sc, j))
    }
    let _ = arr_free(t_ids)
    let _ = arr_free(t_sc)
    return 0
}

fn main() -> i64 {
    let n_vecs: i64 = 100000
    let dim: i64 = 128
    let vecs = intarr_new(n_vecs * dim)
    let _ = arr_resize(vecs, n_vecs * dim)
    let cats = intarr_new(n_vecs)
    let _ = arr_resize(cats, n_vecs)
    let q = intarr_new(dim)
    let _ = arr_resize(q, dim)
    for d in 0..dim {
        let qv = f64((d * 17 + 3) % 97) * 0.01
        let _ = arr_set(q, d, f64_to_bits(qv))
    }
    let vm = vecs.as_mut_slice()
    let cm = cats.as_mut_slice()
    for i in 0..n_vecs {
        if i < cm.len() { cm[i] = i & 7 }
        let base = i << 7
        let s = ushr(i * 2654435761, 16)
        for d in 0..dim {
            let idx = base + d
            if idx < vm.len() {
                let fv = f64(((s + d * 13) & 255) - 128) * 0.0078125
                vm[idx] = f64_to_bits(fv)
            }
        }
    }

    let n_workers: i64 = 1
    let per = n_vecs / n_workers
    let top_ids = intarr_new(n_workers * 10)
    let top_sc = intarr_new(n_workers * 10)
    let _ = arr_resize(top_ids, n_workers * 10)
    let _ = arr_resize(top_sc, n_workers * 10)
    let ths = intarr_new(n_workers)

    let t0 = time_mono_us()
    for w in 1..n_workers {
        let st = w * per
        let en = st + per
        let th = thread_spawn(|| scan_chunk(w, st, en, vecs, cats, q, top_ids, top_sc))
        let _ = arr_push(ths, th)
    }
    let _ = scan_chunk(0, 0, per, vecs, cats, q, top_ids, top_sc)
    for w in 0..(n_workers - 1) {
        let _ = thread_join(arr_get(ths, w))
    }
    // Sort merged 80 candidates descending by score
    let m = n_workers * 10
    for i in 1..m {
        var j = i
        while j > 0 {
            let ps = f64_from_bits(arr_get(top_sc, j - 1))
            let cs = f64_from_bits(arr_get(top_sc, j))
            let pid = arr_get(top_ids, j - 1)
            let cid = arr_get(top_ids, j)
            if cs > ps || (cs == ps && cid < pid) {
                let _ = arr_set(top_sc, j - 1, f64_to_bits(cs))
                let _ = arr_set(top_sc, j, f64_to_bits(ps))
                let _ = arr_set(top_ids, j - 1, cid)
                let _ = arr_set(top_ids, j, pid)
                j = j - 1
            } else {
                break
            }
        }
    }
    let dt_us = time_mono_us() - t0
    var id_sum: i64 = 0
    for i in 0..10 {
        id_sum = id_sum + arr_get(top_ids, i)
    }
    let top0 = arr_get(top_ids, 0)
    let sc0 = f64_from_bits(arr_get(top_sc, 0)) * 1000.0
    let sc0_i = if sc0 >= 0.0 { i64(sc0 + 0.5) } else { i64(sc0 - 0.5) }
    let ms = f64(dt_us) / 1000.0
    let _ = stdout_write(f"BENCH vector_search_100k ms={ms} top0={top0} sc={sc0_i} check={id_sum}\n")
    return 0
}
""",
    "log_compact_250k": r"""
import std::regex

fn main() -> i64 {
    let path = if cli_arg_count() >= 1 { cli_arg(0) } else { "/tmp/tk_v040_bench_data/logs_250k.csv" }
    let re = regex.compile("req=[a-f0-9]{8}")
    let t0 = time_mono_us()
    let data = buf_read_file(path)
    let n = buf_len(data)
    let out = bytebuf_new(n / 4 + 1024)
    var kept: i64 = 0
    var lat_sum: f64 = 0.0
    var pos: i64 = 0
    while pos < n {
        let nl0 = buf_find_byte(data, 10, pos)
        let nl = if nl0 < 0 { n } else { nl0 }
        let line_end = nl
        let cur = pos
        pos = nl + 1
        let c1 = buf_find_byte_range(data, 44, cur, line_end)
        if c1 < 0 { continue }
        let c2 = buf_find_byte_range(data, 44, c1 + 1, line_end)
        if c2 < 0 { continue }
        let c3 = buf_find_byte_range(data, 44, c2 + 1, line_end)
        if c3 < 0 { continue }
        let status = buf_parse_i64_range(data, c1 + 1, c2 - (c1 + 1), 0)
        let lat = buf_parse_f64_range(data, c2 + 1, c3 - (c2 + 1), 0.0)
        if status >= 500 || lat >= 50.0 {
            let m = regex.find_bounds_buf(re, data, c3 + 1, line_end - (c3 + 1), 0)
            if m >= 0 {
                let ms_off = ushr(m, 32)
                let me_off = m & 4294967295
                let _ = buf_push_buf(out, data, cur, c1 - cur)
                let _ = buf_push(out, 124)
                let _ = buf_push_buf(out, data, c3 + 1 + ms_off, me_off - ms_off)
                let _ = buf_push(out, 10)
                kept = kept + 1
                lat_sum = lat_sum + lat
            }
        }
    }
    let dt_us = time_mono_us() - t0
    let ms = f64(dt_us) / 1000.0
    let lat_i = i64(lat_sum + 0.5)
    let _ = stdout_write(f"BENCH log_compact_250k ms={ms} kept={kept} out_bytes={buf_len(out)} lat_sum={lat_i}\n")
    let _ = regex.free(re)
    let _ = buf_free(data)
    let _ = buf_free(out)
    return 0
}
""",
    "api_gateway_200k": r"""
fn gw_worker(
    tid: i64,
    per: i64,
    paths_buf: ByteBuf,
    p_offs: IntArr,
    p_lens: IntArr,
    sigs_buf: ByteBuf,
    secret_buf: ByteBuf,
    buckets: IntArr,
    router: i64,
    out_bytes: IntArr,
) -> i64 {
    let mac = bytebuf_new(32)
    let resp = bytebuf_new(128)
    let spans = intarr_new(16)
    let po_s = p_offs.as_slice()
    let pl_s = p_lens.as_slice()
    let b_s = buckets.as_slice()
    if po_s.len() < 1024 || pl_s.len() < 1024 || b_s.len() < 16 { return 0 }
    var local_bytes: i64 = 0
    for k in 0..per {
        let idx = (tid * per + k) & 1023
        let po = po_s[idx]
        let pl = pl_s[idx]
        let _ = buf_clear(mac)
        let _ = crypto_hmac_sha256_range(secret_buf, 0, 32, paths_buf, po, pl, mac)
        if buf_cmp(mac, 0, sigs_buf, idx * 32, 32) != 0 {
            continue
        }
        let rid = web_router_match_buf(router, 1, paths_buf, po, pl, spans)
        var oid: i64 = 0
        if rid >= 1 && rid <= 3 && arr_len(spans) >= 2 {
            let so = po + arr_get(spans, 0)
            let sl = arr_get(spans, 1)
            if sl > 3 {
                oid = buf_parse_i64_range(paths_buf, so + 3, sl - 3, 0) & 15
            }
        }
        let b_atom = b_s[oid]
        let cnt = atomic_add(b_atom, 1)
        let _ = buf_clear(resp)
        let _ = buf_push_str(resp, "{\"r\":")
        let _ = buf_push_i64(resp, rid)
        let _ = buf_push_str(resp, ",\"o\":")
        let _ = buf_push_i64(resp, oid)
        let _ = buf_push_str(resp, ",\"n\":")
        let _ = buf_push_i64(resp, cnt)
        let _ = buf_push(resp, 125)
        local_bytes = local_bytes + buf_len(resp)
    }
    let _ = arr_set(out_bytes, tid, local_bytes)
    let _ = buf_free(mac)
    let _ = buf_free(resp)
    let _ = arr_free(spans)
    return 0
}

fn main() -> i64 {
    let n_reqs: i64 = 200000
    let n_workers: i64 = 8
    let per = n_reqs / n_workers
    let secret_buf = bytebuf_new(32)
    let _ = buf_push_str(secret_buf, "gw_signing_key_tektite_v040_32by")
    let paths_buf = bytebuf_new(65536)
    let p_offs = intarr_new(1024)
    let p_lens = intarr_new(1024)
    let _ = arr_resize(p_offs, 1024)
    let _ = arr_resize(p_lens, 1024)
    let sigs_buf = bytebuf_new(1024 * 32)
    for i in 0..1024 {
        let org = i & 15
        let proj = ushr(i, 4) & 7
        let po = buf_len(paths_buf)
        let m = i & 3
        if m == 0 {
            let _ = buf_push_str(paths_buf, f"/v1/orgs/org{org}/projects/p{proj}/items/{i}")
        } else if m == 1 {
            let _ = buf_push_str(paths_buf, f"/v1/orgs/org{org}/users/{i}/profile")
        } else if m == 2 {
            let _ = buf_push_str(paths_buf, f"/v1/orgs/org{org}/billing/invoices/{i}")
        } else {
            let _ = buf_push_str(paths_buf, f"/v1/health/{org}")
        }
        let pl = buf_len(paths_buf) - po
        let _ = arr_set(p_offs, i, po)
        let _ = arr_set(p_lens, i, pl)
        let _ = crypto_hmac_sha256_range(secret_buf, 0, 32, paths_buf, po, pl, sigs_buf)
    }
    let router = web_router_new()
    let _ = web_router_add_id(router, 1, "/v1/orgs/:org/projects/:proj/items/:id", 1)
    let _ = web_router_add_id(router, 1, "/v1/orgs/:org/users/:uid/profile", 2)
    let _ = web_router_add_id(router, 1, "/v1/orgs/:org/billing/invoices/:inv", 3)
    let _ = web_router_add_id(router, 1, "/v1/health/:org", 4)

    let buckets = intarr_new(16)
    for _ in 0..16 {
        let _ = arr_push(buckets, atomic_new(0))
    }
    let out_bytes = intarr_new(n_workers)
    let _ = arr_resize(out_bytes, n_workers)
    let ths = intarr_new(n_workers)

    let t0 = time_mono_us()
    for w in 1..n_workers {
        let th = thread_spawn(|| gw_worker(w, per, paths_buf, p_offs, p_lens, sigs_buf, secret_buf, buckets, router, out_bytes))
        let _ = arr_push(ths, th)
    }
    let _ = gw_worker(0, per, paths_buf, p_offs, p_lens, sigs_buf, secret_buf, buckets, router, out_bytes)
    for w in 0..(n_workers - 1) {
        let _ = thread_join(arr_get(ths, w))
    }
    let dt_us = time_mono_us() - t0
    var total_bytes: i64 = 0
    for w in 0..n_workers {
        total_bytes = total_bytes + arr_get(out_bytes, w)
    }
    let ms = f64(dt_us) / 1000.0
    let _ = stdout_write(f"BENCH api_gateway_200k ms={ms} check={total_bytes}\n")
    return 0
}
""",
}


def gen_shared_data(data_dir: Path):
    rg_dir = data_dir / "rg_files"
    rg_dir.mkdir(parents=True, exist_ok=True)
    # 1,024 files x ~16 KiB (~16 MiB total)
    base_line = b"2026-12-26T12:00:00Z INFO svc=edge region=us-east msg=request_completed latency_ms=4.2 user=alice_01\n"
    err_tpl = "2026-12-26T12:00:01Z ERROR svc=edge code=ERR-{:04d} user=bob_{:02d} msg=upstream_timeout_retry\n"
    for i in range(1024):
        p = rg_dir / f"f_{i:04d}.log"
        if p.exists():
            continue
        chunks = []
        for l in range(160):
            if (i + l) % 19 == 0:
                chunks.append(err_tpl.format((i * 31 + l * 7) % 10000, l % 97).encode())
            else:
                chunks.append(base_line)
        p.write_bytes(b"".join(chunks))

    log_file = data_dir / "logs_250k.csv"
    if not log_file.exists():
        svcs = [
            "api-gateway",
            "auth-svc",
            "billing",
            "edge-proxy",
            "search-idx",
            "storage-s3",
        ]
        lines = []
        for i in range(250000):
            svc = svcs[i % len(svcs)]
            st = 502 if (i % 17 == 0) else (200 if (i % 5 != 0) else 201)
            lat = 72.5 + (i % 40) * 0.25 if (i % 13 == 0) else 1.5 + (i % 35) * 0.5
            lines.append(
                f"{svc},{st},{lat:.2f},ok req={(i * 2654435761) & 0xFFFFFFFF:08x} node=n{i & 7}\n"
            )
        log_file.write_text("".join(lines))


def parse_bench_line(stdout: str):
    for line in stdout.splitlines():
        if line.startswith("BENCH "):
            kv = {}
            parts = line.split()
            kv["name"] = parts[1]
            for tok in parts[2:]:
                k, v = tok.split("=", 1)
                kv[k] = v
            return kv
    raise RuntimeError(f"Missing BENCH line in output:\n{stdout}")


def run_timed(cmd, warmup=1, runs=3):
    last = None
    times = []
    for i in range(warmup + runs):
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        parsed = parse_bench_line(res.stdout)
        last = parsed
        if i >= warmup:
            times.append(float(parsed["ms"]))
    return statistics.median(times), last


def main():
    if not TEKTITE.is_file():
        print(f"Missing release tektite binary at {TEKTITE}", file=sys.stderr)
        sys.exit(1)

    tmp = Path(tempfile.mkdtemp(prefix="tk_v040_bench_"))
    data_dir = tmp / "data"
    gen_shared_data(data_dir)
    rg_dir = data_dir / "rg_files"
    log_file = data_dir / "logs_250k.csv"

    print("Building Rust (fat-LTO) and Go baselines...")
    subprocess.run(
        ["cargo", "build", "--release", "--offline", "--bin", "rust_realworld_v040"],
        cwd=RUST_DIR,
        check=True,
    )
    rust_bin = RUST_DIR / "target" / "release" / "rust_realworld_v040"

    go_bin = tmp / "go_realworld_v040"
    subprocess.run(["go", "build", "-o", str(go_bin), str(GO_SRC)], check=True)

    tek_bins = {}
    for name, src in TEK_SOURCES.items():
        sp = tmp / f"{name}.tek"
        bp = tmp / f"tek_{name}"
        sp.write_text(src)
        subprocess.run(
            [str(TEKTITE), "build", "--release", str(sp), "-o", str(bp)], check=True
        )
        tek_bins[name] = bp

    workloads = [
        ("tail_latency_tcp", [], ["check"]),
        ("ripgrep_merkle_mt", [str(rg_dir)], ["hits", "root"]),
        ("orderbook_l3_500k", [], ["trades", "vol", "check"]),
        ("vector_search_100k", [], ["top0", "sc", "check"]),
        ("log_compact_250k", [str(log_file)], ["kept", "out_bytes", "lat_sum"]),
        ("api_gateway_200k", [], ["check"]),
    ]

    print()
    print(
        f"{'Workload':<20} | {'Tek ms':>8} | {'Rust ms':>8} | {'Go ms':>8} | {'Py ms':>9} | {'vs Rust':>7} | {'vs Go':>7} | {'vs Py':>8} | Parity"
    )
    print("-" * 108)

    tail_details = {}
    for name, tek_args, parity_keys in workloads:
        tek_ms, tek_kv = run_timed([str(tek_bins[name])] + tek_args, warmup=1, runs=3)
        rust_ms, rust_kv = run_timed(
            [str(rust_bin), name, str(data_dir)], warmup=1, runs=3
        )
        go_ms, go_kv = run_timed([str(go_bin), name, str(data_dir)], warmup=1, runs=3)
        py_ms, py_kv = run_timed(
            [sys.executable, str(PY_SRC), name, str(data_dir)], warmup=0, runs=1
        )

        parity_ok = True
        for k in parity_keys:
            vals = {tek_kv.get(k), rust_kv.get(k), go_kv.get(k), py_kv.get(k)}
            if len(vals) != 1:
                parity_ok = False
                print(
                    f"  [PARITY DIFF] {name}.{k}: tek={tek_kv.get(k)} rust={rust_kv.get(k)} go={go_kv.get(k)} py={py_kv.get(k)}"
                )

        if name == "tail_latency_tcp":
            tail_details = {
                "Tektite": tek_kv,
                "Rust": rust_kv,
                "Go": go_kv,
                "Python": py_kv,
            }

        print(
            f"{name:<20} | {tek_ms:8.2f} | {rust_ms:8.2f} | {go_ms:8.2f} | {py_ms:9.2f} | "
            f"{rust_ms / tek_ms:6.2f}x | {go_ms / tek_ms:6.2f}x | {py_ms / tek_ms:7.1f}x | {'PASS' if parity_ok else 'DIFF'}"
        )

    if tail_details:
        print(
            "\nTail-Latency Breakdown (tail_latency_tcp: 8 concurrent TCP clients x 4,000 HMAC-SHA256 KV reqs):"
        )
        print(
            f"{'Language':<10} | {'p50 (us)':>10} | {'p99 (us)':>10} | {'p99.9 (us)':>10}"
        )
        print("-" * 48)
        for lang, kv in tail_details.items():
            print(
                f"{lang:<10} | {float(kv['p50_us']):10.2f} | {float(kv['p99_us']):10.2f} | {float(kv['p999_us']):10.2f}"
            )

    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
