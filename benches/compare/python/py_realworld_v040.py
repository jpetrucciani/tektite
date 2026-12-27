import hashlib
import hmac
import os
import re
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor


def bench_tail_latency_tcp():
    n_clients = 8
    reqs_per_client = 4000
    secret = b"tektite_v040_hmac_secret_key_32b"
    kv = {}
    kv_lock = threading.Lock()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]

    def read_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def handle_conn(conn):
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while True:
                hdr = read_exact(conn, 4)
                if not hdr:
                    break
                flen = struct.unpack("<I", hdr)[0]
                body = read_exact(conn, flen)
                if not body or flen < 34:
                    break
                op = body[0]
                klen = body[1]
                key_end = 2 + klen
                mac_end = key_end + 32
                key = body[2:key_end]
                got_mac = body[key_end:mac_end]
                val = body[mac_end:flen]
                exp = hmac.new(secret, body[:key_end] + val, hashlib.sha256).digest()
                if not hmac.compare_digest(exp, got_mac):
                    r = -1
                elif op == 1:
                    with kv_lock:
                        kv[key] = val
                    r = len(val)
                else:
                    with kv_lock:
                        v = kv.get(key)
                    r = len(v) if v is not None else 0
                conn.sendall(struct.pack("<q", r))
        finally:
            conn.close()

    def accept_loop():
        workers = []
        for _ in range(n_clients):
            conn, _ = srv.accept()
            t = threading.Thread(target=handle_conn, args=(conn,))
            t.start()
            workers.append(t)
        for t in workers:
            t.join()
        srv.close()

    srv_t = threading.Thread(target=accept_loop)
    srv_t.start()

    all_lats = []
    lat_lock = threading.Lock()
    total_sum = [0]
    val_bytes = b"payload_value_0123456789abcdef0123456789"

    def run_client(cid):
        sock = socket.create_connection(("127.0.0.1", port))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        local_lats = []
        acc = 0
        try:
            for i in range(reqs_per_client):
                op = 1 if (i & 3) == 0 else 2
                kb = f"k_{cid}_{i & 255}".encode()
                vb = val_bytes if op == 1 else b""
                pre = bytes([op, len(kb)]) + kb
                mac = hmac.new(secret, pre + vb, hashlib.sha256).digest()
                payload = pre + mac + vb
                frame = struct.pack("<I", len(payload)) + payload
                rt0 = time.perf_counter_ns()
                sock.sendall(frame)
                resp = read_exact(sock, 8)
                local_lats.append(time.perf_counter_ns() - rt0)
                acc += struct.unpack("<q", resp)[0]
        finally:
            sock.close()
        with lat_lock:
            total_sum[0] += acc
            all_lats.extend(local_lats)

    t0 = time.perf_counter()
    clients = [threading.Thread(target=run_client, args=(c,)) for c in range(n_clients)]
    for c in clients:
        c.start()
    for c in clients:
        c.join()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    srv_t.join()

    all_lats.sort()
    n = len(all_lats)
    p50 = all_lats[n * 50 // 100] / 1000.0
    p99 = all_lats[n * 99 // 100] / 1000.0
    p999 = all_lats[n * 999 // 1000] / 1000.0
    print(
        f"BENCH tail_latency_tcp ms={elapsed_ms:.3f} p50_us={p50:.2f} p99_us={p99:.2f} p999_us={p999:.2f} check={total_sum[0]}"
    )


def bench_ripgrep_merkle_mt(rg_dir):
    pat = re.compile(rb"ERR-[0-9]{4}")
    paths = [f"{rg_dir}/f_{i:04d}.log" for i in range(1024)]

    def scan_one(p):
        with open(p, "rb") as f:
            data = f.read()
        hits = len(pat.findall(data))
        dig = hashlib.sha256(data).digest()
        return hits, dig

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(scan_one, paths))
    total_hits = sum(h for h, _ in res)
    h = hashlib.sha256()
    for _, d in res:
        h.update(d)
    root = h.hexdigest()[:16]
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"BENCH ripgrep_merkle_mt ms={elapsed_ms:.3f} hits={total_hits} root={root}")


def bench_orderbook_l3():
    n_msgs = 500000
    wire = bytearray(n_msgs * 32)
    mask64 = (1 << 64) - 1
    rng = 0x9E3779B97F4A7C15
    next_oid = 1
    pack_add = struct.Struct("<BBHII4xQ8x").pack_into
    pack_can = struct.Struct("<B15xQ8x").pack_into
    for i in range(n_msgs):
        rng = (rng * 6364136223846793005 + 1442695040888963407) & mask64
        r = rng >> 16
        base = i * 32
        if i > 128 and (r & 7) == 0:
            target = 1 + ((r >> 4) % max(1, next_oid - 1))
            pack_can(wire, base, 2, target)
        else:
            side = (r >> 3) & 1
            px = 10000 + ((r >> 8) & 255)
            qty = 1 + ((r >> 16) & 63)
            pack_add(wire, base, 1, side, 0, px, qty, next_oid)
            next_oid += 1

    mv = memoryview(wire)
    unpack_msg = struct.Struct("<BB2xII4xQ").unpack_from
    t0 = time.perf_counter()
    bid_qty = [0] * 256
    ask_qty = [0] * 256
    max_oid = n_msgs + 2
    ord_side = bytearray(max_oid)
    ord_px = [0] * max_oid
    ord_qty = [0] * max_oid
    best_bid = -1
    best_ask = 256
    trades = 0
    volume = 0
    checksum = 0

    for base in range(0, n_msgs * 32, 32):
        kind, side, px_raw, qty, oid = unpack_msg(mv, base)
        if kind == 1:
            px = px_raw - 10000
            if side == 0:
                while qty > 0 and best_ask <= px:
                    avail = ask_qty[best_ask]
                    if avail > 0:
                        fill = qty if qty < avail else avail
                        ask_qty[best_ask] -= fill
                        qty -= fill
                        trades += 1
                        volume += fill
                        checksum += fill * (10000 + best_ask)
                    if ask_qty[best_ask] == 0:
                        best_ask += 1
                        while best_ask < 256 and ask_qty[best_ask] == 0:
                            best_ask += 1
                if qty > 0:
                    bid_qty[px] += qty
                    if px > best_bid:
                        best_bid = px
                    ord_side[oid] = 1
                    ord_px[oid] = px
                    ord_qty[oid] = qty
            else:
                while qty > 0 and best_bid >= px:
                    avail = bid_qty[best_bid]
                    if avail > 0:
                        fill = qty if qty < avail else avail
                        bid_qty[best_bid] -= fill
                        qty -= fill
                        trades += 1
                        volume += fill
                        checksum += fill * (10000 + best_bid)
                    if bid_qty[best_bid] == 0:
                        best_bid -= 1
                        while best_bid >= 0 and bid_qty[best_bid] == 0:
                            best_bid -= 1
                if qty > 0:
                    ask_qty[px] += qty
                    if px < best_ask:
                        best_ask = px
                    ord_side[oid] = 2
                    ord_px[oid] = px
                    ord_qty[oid] = qty
        elif kind == 2:
            if oid < max_oid:
                rem = ord_qty[oid]
                if rem > 0:
                    s = ord_side[oid]
                    p = ord_px[oid]
                    ord_qty[oid] = 0
                    if s == 1:
                        take = rem if rem < bid_qty[p] else bid_qty[p]
                        bid_qty[p] -= take
                        if p == best_bid and bid_qty[p] == 0:
                            best_bid -= 1
                            while best_bid >= 0 and bid_qty[best_bid] == 0:
                                best_bid -= 1
                    elif s == 2:
                        take = rem if rem < ask_qty[p] else ask_qty[p]
                        ask_qty[p] -= take
                        if p == best_ask and ask_qty[p] == 0:
                            best_ask += 1
                            while best_ask < 256 and ask_qty[best_ask] == 0:
                                best_ask += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"BENCH orderbook_l3_500k ms={elapsed_ms:.3f} trades={trades} vol={volume} check={checksum}"
    )


def bench_vector_search_100k():
    n_vecs = 100000
    dim = 128
    try:
        import numpy as np

        q = np.array([((d * 17 + 3) % 97) * 0.01 for d in range(dim)], dtype=np.float64)
        idx = np.arange(n_vecs, dtype=np.uint64)
        cats = (idx & 7).astype(np.int64)
        s = ((idx * np.uint64(2654435761)) >> np.uint64(16)).astype(np.int64)
        d_arr = np.arange(dim, dtype=np.int64) * 13
        vecs = (((s[:, None] + d_arr[None, :]) & 255) - 128).astype(
            np.float64
        ) * 0.0078125

        t0 = time.perf_counter()
        mask = cats == 3
        cand_ids = np.nonzero(mask)[0]
        scores = vecs[mask] @ q
        order = np.lexsort((cand_ids, -scores))[:10]
        top_ids = cand_ids[order]
        top_sc = scores[order]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        print(
            f"BENCH vector_search_100k ms={elapsed_ms:.3f} top0={int(top_ids[0])} sc={round(float(top_sc[0]) * 1000.0)} check={int(top_ids.sum())}"
        )
    except ImportError:
        q = [((d * 17 + 3) % 97) * 0.01 for d in range(dim)]
        vecs = []
        cats = [i & 7 for i in range(n_vecs)]
        for i in range(n_vecs):
            s = ((i * 2654435761) & 0xFFFFFFFFFFFFFFFF) >> 16
            vecs.append([(((s + d * 13) & 255) - 128) * 0.0078125 for d in range(dim)])
        t0 = time.perf_counter()
        top = []
        for i in range(n_vecs):
            if cats[i] != 3:
                continue
            row = vecs[i]
            dot = sum(a * b for a, b in zip(row, q))
            if len(top) < 10 or dot > top[-1][0]:
                top.append((dot, i))
                top.sort(key=lambda x: (-x[0], x[1]))
                if len(top) > 10:
                    top.pop()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        print(
            f"BENCH vector_search_100k ms={elapsed_ms:.3f} top0={top[0][1]} sc={round(top[0][0] * 1000.0)} check={sum(x[1] for x in top)}"
        )


def bench_log_compact_250k(path):
    pat = re.compile(rb"req=[a-f0-9]{8}")
    t0 = time.perf_counter()
    with open(path, "rb") as f:
        data = f.read()
    out = bytearray()
    kept = 0
    lat_sum = 0.0
    for line in data.splitlines():
        parts = line.split(b",", 3)
        if len(parts) < 4:
            continue
        status = int(parts[1])
        lat = float(parts[2])
        if status >= 500 or lat >= 50.0:
            m = pat.search(parts[3])
            if m:
                out.extend(parts[0])
                out.append(124)
                out.extend(m.group(0))
                out.append(10)
                kept += 1
                lat_sum += lat
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"BENCH log_compact_250k ms={elapsed_ms:.3f} kept={kept} out_bytes={len(out)} lat_sum={round(lat_sum)}"
    )


def bench_api_gateway_200k():
    n_reqs = 200000
    secret = b"gw_signing_key_tektite_v040_32by"
    paths = []
    sigs = []
    for i in range(1024):
        org = i & 15
        proj = (i >> 4) & 7
        m = i & 3
        if m == 0:
            s = f"/v1/orgs/org{org}/projects/p{proj}/items/{i}".encode()
        elif m == 1:
            s = f"/v1/orgs/org{org}/users/{i}/profile".encode()
        elif m == 2:
            s = f"/v1/orgs/org{org}/billing/invoices/{i}".encode()
        else:
            s = f"/v1/health/{org}".encode()
        paths.append(s)
        sigs.append(hmac.new(secret, s, hashlib.sha256).digest())
    buckets = [0] * 16
    lock = threading.Lock()

    def worker(tid):
        per = n_reqs // 8
        local = 0
        for k in range(per):
            idx = (tid * per + k) & 1023
            p = paths[idx]
            if hmac.new(secret, p, hashlib.sha256).digest() != sigs[idx]:
                continue
            if p.startswith(b"/v1/orgs/org"):
                rest = p[12:]
                sl = rest.find(b"/")
                oid = int(rest[:sl]) & 15
                after = rest[sl:]
                if after.startswith(b"/projects/"):
                    rid = 1
                elif after.startswith(b"/users/"):
                    rid = 2
                else:
                    rid = 3
            else:
                rid = 4
                oid = 0
            with lock:
                cnt = buckets[oid]
                buckets[oid] = cnt + 1
            resp = f'{{"r":{rid},"o":{oid},"n":{cnt}}}'
            local += len(resp)
        return local

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as ex:
        total = sum(ex.map(worker, range(8)))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"BENCH api_gateway_200k ms={elapsed_ms:.3f} check={total}")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    data_dir = sys.argv[2] if len(sys.argv) > 2 else "/tmp/tk_v040_bench_data"
    log_file = f"{data_dir}/logs_250k.csv"
    funcs = {
        "tail_latency_tcp": bench_tail_latency_tcp,
        "ripgrep_merkle_mt": lambda: bench_ripgrep_merkle_mt(f"{data_dir}/rg_files"),
        "orderbook_l3_500k": bench_orderbook_l3,
        "vector_search_100k": bench_vector_search_100k,
        "log_compact_250k": lambda: bench_log_compact_250k(log_file),
        "api_gateway_200k": bench_api_gateway_200k,
    }
    if mode == "all":
        for fn in funcs.values():
            fn()
    else:
        funcs[mode]()
