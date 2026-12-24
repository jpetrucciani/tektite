use regex::Regex;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Instant;

fn bench_vm_dispatch() {
    // 5M steps, 16-opcode register bytecode VM with heap arrays + byte arena
    let mut kinds = vec![0i64; 256];
    let mut a = vec![0i64; 256];
    let mut b = vec![0i64; 256];
    let mut arena = vec![0u8; 256];
    for i in 0..256usize {
        kinds[i] = (i as i64) * 3 + 1;
        a[i] = (i as i64) * 5 + 2;
        b[i] = (i as i64) * 7 + 3;
        arena[i] = ((i * 13 + 7) & 255) as u8;
    }
    let c0: Vec<i64> = (0..64).map(|i| i % 16).collect();
    let c1: Vec<i64> = (0..64).map(|i| (i + 5) % 16).collect();
    let mut regs = vec![0i64; 16];
    for i in 0..16usize {
        regs[i] = (i + 1) as i64;
    }
    let mut code = &c0;
    let mut acc: i64 = 0;
    let mut pc: usize = 0;

    let t0 = Instant::now();
    for _step in 0..5_000_000i64 {
        let op = code[pc];
        match op {
            0 => {
                let z = regs[0].wrapping_add(regs[1]);
                regs[0] = z;
                acc = acc.wrapping_add(kinds[(z & 255) as usize]);
            }
            1 => {
                let z = regs[1] ^ regs[2];
                regs[1] = z;
                acc = acc.wrapping_add(a[(z & 255) as usize]);
            }
            2 => {
                let z = regs[2].wrapping_add(regs[3]).wrapping_add(1);
                regs[2] = z;
                acc = acc.wrapping_add(b[(z & 255) as usize]);
            }
            3 => {
                let z = (regs[3].wrapping_add(7).wrapping_mul(3)) ^ 19;
                regs[3] = z & 65535;
                acc = acc.wrapping_add(arena[(z & 255) as usize] as i64);
            }
            4 => {
                let z = regs[4].wrapping_add(regs[0] & 1023);
                regs[4] = z;
                acc = acc.wrapping_add(kinds[(z & 255) as usize]);
            }
            5 => {
                let z = regs[5].wrapping_sub(regs[1] & 511);
                regs[5] = z;
                acc = acc.wrapping_add(a[(z & 255) as usize]);
            }
            6 => {
                let z = regs[6].wrapping_add(regs[2] & 255);
                regs[6] = z;
                acc = acc.wrapping_add(b[(z & 255) as usize]);
            }
            7 => {
                let z = regs[7] ^ (regs[3] & 4095);
                regs[7] = z;
                acc = acc.wrapping_add(arena[(z & 255) as usize] as i64);
            }
            8 => {
                code = &c1;
                regs[8] = acc & 1023;
            }
            9 => {
                code = &c0;
                regs[9] = acc & 1023;
            }
            10 => {
                let z = regs[8].wrapping_add(regs[9]).wrapping_add(11);
                regs[10] = z;
                acc = acc.wrapping_add(kinds[(z & 255) as usize]);
            }
            11 => {
                let z = regs[10] ^ regs[4];
                regs[11] = z;
                acc = acc.wrapping_add(a[(z & 255) as usize]);
            }
            12 => {
                let z = regs[11].wrapping_add(regs[5] & 255);
                regs[12] = z;
                acc = acc.wrapping_add(b[(z & 255) as usize]);
            }
            13 => {
                let z = regs[12].wrapping_add(regs[6] & 127);
                regs[13] = z;
                acc = acc.wrapping_add(arena[(z & 255) as usize] as i64);
            }
            14 => {
                let z = regs[13] ^ regs[7];
                regs[14] = z;
                acc = acc.wrapping_add(z & 255);
            }
            15 => {
                let z = regs[14].wrapping_add(regs[15] & 63);
                regs[15] = z;
                acc = acc.wrapping_add(z & 511);
            }
            _ => {
                acc = acc.wrapping_add(regs[0]);
            }
        }
        pc = (pc + 1) & 63;
    }
    let dt_us = t0.elapsed().as_micros();
    println!("{{\"acc\":{acc},\"us\":{dt_us}}}");
}

fn bench_str_regex() {
    let re = Regex::new(r"svc=([a-z]+)\s+lat=([0-9]+)\s+code=([0-9]+)").unwrap();
    let lines = [
        "  2026-12-24 INFO svc=api lat=142 code=200 msg=ok-ok-ok  ",
        "  2026-12-24 WARN svc=auth lat=389 code=429 msg=retry-ok  ",
        "  2026-12-24 ERROR svc=edge lat=912 code=503 msg=timeout-err  ",
        "  2026-12-24 INFO svc=billing lat=55 code=200 msg=charged-ok  ",
    ];
    let t0 = Instant::now();
    let mut total: i64 = 0;
    let mut buf = String::with_capacity(128);
    for i in 0..50_000usize {
        let raw = lines[i & 3];
        let tr = raw.trim();
        let lo = tr.to_ascii_lowercase();
        let cnt = lo.matches("ok").count() as i64;
        let rep = lo.replace("code=", "st=");
        let svc_tok = rep.split(' ').nth(2).unwrap_or("");
        let m_len = re.find(tr).map_or(0, |m| (m.end() - m.start()) as i64);
        buf.clear();
        buf.push_str(svc_tok);
        buf.push(':');
        buf.push_str(&cnt.to_string());
        buf.push(':');
        buf.push_str(&m_len.to_string());
        total += buf.len() as i64;
    }
    let dt_us = t0.elapsed().as_micros();
    println!("{{\"total\":{total},\"us\":{dt_us}}}");
}

fn bench_sqlite_wal() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
         CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, level TEXT NOT NULL, service TEXT NOT NULL, latency INTEGER NOT NULL, msg TEXT NOT NULL);
         CREATE INDEX idx_logs_svc_lvl ON logs(service, level, id DESC);",
    )
    .unwrap();
    let svcs = ["api", "auth", "billing", "edge", "ingest", "search", "storage", "worker"];
    let t0 = Instant::now();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut ins = tx
                .prepare("INSERT INTO logs (ts, level, service, latency, msg) VALUES (?1, ?2, ?3, ?4, ?5)")
                .unwrap();
            let mut seed: i64 = 1337;
            for i in 0..10_000i64 {
                seed = (seed * 1103515245 + 12345) & 2147483647;
                let svc = svcs[(i & 7) as usize];
                let lvl = if (i & 31) == 0 {
                    "ERROR"
                } else if (i & 7) == 0 {
                    "WARN"
                } else {
                    "INFO"
                };
                let lat = 5 + ((seed >> 8) % 600);
                let msg = format!("{svc} req={i} {lvl}");
                ins.execute(params![1760000000i64 + i, lvl, svc, lat, msg])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let mut q = conn
        .prepare("SELECT id, ts, level, service, latency, msg FROM logs WHERE service = ?1 AND level = ?2 ORDER BY id DESC LIMIT ?3")
        .unwrap();
    let mut json_bytes: usize = 0;
    for qi in 0..100usize {
        let svc = svcs[qi & 7];
        let mut rows = q.query(params![svc, "ERROR", 50i64]).unwrap();
        let mut out = String::from("[");
        let mut first = true;
        while let Some(r) = rows.next().unwrap() {
            if !first {
                out.push(',');
            }
            first = false;
            let id: i64 = r.get(0).unwrap();
            let ts: i64 = r.get(1).unwrap();
            let lv: String = r.get(2).unwrap();
            let sv: String = r.get(3).unwrap();
            let lt: i64 = r.get(4).unwrap();
            let ms: String = r.get(5).unwrap();
            out.push_str(&format!(
                "{{\"id\":{id},\"ts\":{ts},\"level\":\"{lv}\",\"service\":\"{sv}\",\"latency\":{lt},\"msg\":\"{ms}\"}}"
            ));
        }
        out.push(']');
        json_bytes += out.len();
    }
    let dt_us = t0.elapsed().as_micros();
    println!("{{\"json_bytes\":{json_bytes},\"us\":{dt_us}}}");
}

fn parse_resp_int(buf: &[u8], pos: usize) -> Result<(usize, usize), i32> {
    let mut i = pos;
    let mut acc = 0usize;
    let mut digits = 0;
    while i < buf.len() {
        let ch = buf[i];
        if ch == b'\r' {
            if i + 1 >= buf.len() {
                return Err(-1);
            }
            if buf[i + 1] != b'\n' || digits == 0 {
                return Err(-2);
            }
            return Ok((acc, i + 2));
        }
        if !ch.is_ascii_digit() {
            return Err(-2);
        }
        acc = acc * 10 + (ch - b'0') as usize;
        digits += 1;
        i += 1;
    }
    Err(-1)
}

fn bench_resp_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_nodelay(true);
        let mut kv: HashMap<String, String> = HashMap::new();
        let mut rbuf: Vec<u8> = Vec::with_capacity(65536);
        let mut out: Vec<u8> = Vec::with_capacity(65536);
        let mut tmp = [0u8; 32768];
        let mut cmds: i64 = 0;
        loop {
            let n = match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            rbuf.extend_from_slice(&tmp[..n]);
            out.clear();
            let mut pos = 0usize;
            let mut quit = false;
            while pos < rbuf.len() {
                if rbuf[pos] != b'*' {
                    break;
                }
                let (argc, mut cur) = match parse_resp_int(&rbuf, pos + 1) {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let mut args: Vec<(usize, usize)> = Vec::with_capacity(argc);
                let mut incomplete = false;
                for _ in 0..argc {
                    if cur >= rbuf.len() || rbuf[cur] != b'$' {
                        incomplete = true;
                        break;
                    }
                    let (blen, next) = match parse_resp_int(&rbuf, cur + 1) {
                        Ok(v) => v,
                        Err(_) => {
                            incomplete = true;
                            break;
                        }
                    };
                    if next + blen + 2 > rbuf.len() {
                        incomplete = true;
                        break;
                    }
                    args.push((next, blen));
                    cur = next + blen + 2;
                }
                if incomplete {
                    break;
                }
                let cmd = &rbuf[args[0].0..args[0].0 + args[0].1];
                if cmd.eq_ignore_ascii_case(b"PING") {
                    out.extend_from_slice(b"+PONG\r\n");
                } else if cmd.eq_ignore_ascii_case(b"SET") && argc >= 3 {
                    let k = std::str::from_utf8(&rbuf[args[1].0..args[1].0 + args[1].1])
                        .unwrap()
                        .to_string();
                    let v = std::str::from_utf8(&rbuf[args[2].0..args[2].0 + args[2].1])
                        .unwrap()
                        .to_string();
                    kv.insert(k, v);
                    out.extend_from_slice(b"+OK\r\n");
                } else if cmd.eq_ignore_ascii_case(b"GET") && argc == 2 {
                    let k = std::str::from_utf8(&rbuf[args[1].0..args[1].0 + args[1].1]).unwrap();
                    if let Some(v) = kv.get(k) {
                        let _ = write!(&mut out, "${}\r\n{}\r\n", v.len(), v);
                    } else {
                        out.extend_from_slice(b"$-1\r\n");
                    }
                } else if cmd.eq_ignore_ascii_case(b"INCR") && argc == 2 {
                    let k = std::str::from_utf8(&rbuf[args[1].0..args[1].0 + args[1].1])
                        .unwrap()
                        .to_string();
                    let nv = kv
                        .get(&k)
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0)
                        + 1;
                    kv.insert(k, nv.to_string());
                    let _ = write!(&mut out, ":{nv}\r\n");
                } else if cmd.eq_ignore_ascii_case(b"QUIT") {
                    out.extend_from_slice(b"+OK\r\n");
                    pos = cur;
                    quit = true;
                    break;
                }
                pos = cur;
                cmds += 1;
            }
            if pos == rbuf.len() {
                rbuf.clear();
            } else if pos > 0 {
                rbuf.drain(..pos);
            }
            if !out.is_empty() && stream.write_all(&out).is_err() {
                break;
            }
            if quit {
                break;
            }
        }
        cmds
    });

    let mut batch = Vec::with_capacity(4096);
    for i in 0..64usize {
        let slot = (i >> 2) & 15;
        match i & 3 {
            0 => write!(&mut batch, "*3\r\n$3\r\nSET\r\n$5\r\nk_{slot:03}\r\n$6\r\nval123\r\n").unwrap(),
            1 => write!(&mut batch, "*2\r\n$3\r\nGET\r\n$5\r\nk_{slot:03}\r\n").unwrap(),
            2 => write!(&mut batch, "*2\r\n$4\r\nINCR\r\n$5\r\nc_{slot:03}\r\n").unwrap(),
            _ => batch.extend_from_slice(b"*1\r\n$4\r\nPING\r\n"),
        }
    }

    let mut client = TcpStream::connect(addr).unwrap();
    let _ = client.set_nodelay(true);
    let mut rtmp = [0u8; 8192];
    let t0 = Instant::now();
    for _ in 0..1000 {
        client.write_all(&batch).unwrap();
        let mut lines = 0usize;
        while lines < 80 {
            let n = client.read(&mut rtmp).unwrap();
            if n == 0 {
                break;
            }
            lines += rtmp[..n].iter().filter(|&&b| b == b'\n').count();
        }
    }
    client.write_all(b"*1\r\n$4\r\nQUIT\r\n").unwrap();
    drop(client);
    let srv_cmds = srv.join().unwrap();
    let dt_us = t0.elapsed().as_micros();
    println!("{{\"srv_cmds\":{srv_cmds},\"us\":{dt_us}}}");
}

fn bench_par_analytics_1m() {
    let n: usize = 1_000_000;
    let q = n / 4;
    let mut svc = vec![0i64; n];
    let mut price = vec![0i64; n];
    let mut qty = vec![0i64; n];
    let mut latency = vec![0i64; n];
    let mut status = vec![0i64; n];
    let mut notional = vec![0i64; n];

    // Generate 4-thread
    thread::scope(|s| {
        for (tid, ((((sv_c, pr_c), qt_c), la_c), st_c)) in svc
            .chunks_mut(q)
            .zip(price.chunks_mut(q))
            .zip(qty.chunks_mut(q))
            .zip(latency.chunks_mut(q))
            .zip(status.chunks_mut(q))
            .enumerate()
        {
            s.spawn(move || {
                let mut seed: i64 = 123456789 + (tid as i64) * 100_000_000;
                let base_i = tid * q;
                for i in 0..sv_c.len() {
                    let gi = base_i + i;
                    seed = (seed * 1103515245 + 12345) & 2147483647;
                    sv_c[i] = (seed >> 16) & 7;
                    seed = (seed * 1103515245 + 12345) & 2147483647;
                    let _r = (seed >> 16) & 3;
                    seed = (seed * 1103515245 + 12345) & 2147483647;
                    pr_c[i] = 500 + ((seed >> 8) % 25000);
                    seed = (seed * 1103515245 + 12345) & 2147483647;
                    qt_c[i] = 1 + ((seed >> 12) % 50);
                    seed = (seed * 1103515245 + 12345) & 2147483647;
                    let base_lat = 250 + ((seed >> 8) % 12000);
                    la_c[i] = if (gi & 63) == 0 { base_lat * 4 } else { base_lat };
                    st_c[i] = if (gi & 127) == 0 {
                        503
                    } else if (gi & 31) == 0 {
                        429
                    } else {
                        200
                    };
                }
            });
        }
    });

    // 4-thread transform + group-by agg
    let t0 = Instant::now();
    let mut agg_total = [0i64; 40];
    let mut breaches_total = 0i64;
    thread::scope(|s| {
        let mut handles = Vec::new();
        for (((((sv_c, pr_c), qt_c), la_c), st_c), no_c) in svc
            .chunks(q)
            .zip(price.chunks(q))
            .zip(qty.chunks(q))
            .zip(latency.chunks(q))
            .zip(status.chunks(q))
            .zip(notional.chunks_mut(q))
        {
            handles.push(s.spawn(move || {
                let mut agg = [0i64; 40];
                let mut br = 0i64;
                for i in 0..sv_c.len() {
                    let sid = sv_c[i] as usize;
                    let notl = pr_c[i] * qt_c[i];
                    let lat = la_c[i];
                    let st = st_c[i];
                    no_c[i] = notl;
                    let is_err = st >= 500 || lat > 15000;
                    if is_err {
                        br += 1;
                    }
                    let b = sid * 5;
                    agg[b] += 1;
                    agg[b + 1] += notl;
                    agg[b + 2] += lat;
                    if lat > agg[b + 3] {
                        agg[b + 3] = lat;
                    }
                    if is_err {
                        agg[b + 4] += 1;
                    }
                }
                (br, agg)
            }));
        }
        for h in handles {
            let (br, agg) = h.join().unwrap();
            breaches_total += br;
            for sid in 0..8 {
                let b = sid * 5;
                agg_total[b] += agg[b];
                agg_total[b + 1] += agg[b + 1];
                agg_total[b + 2] += agg[b + 2];
                if agg[b + 3] > agg_total[b + 3] {
                    agg_total[b + 3] = agg[b + 3];
                }
                agg_total[b + 4] += agg[b + 4];
            }
        }
    });
    let agg_us = t0.elapsed().as_micros();

    let t1 = Instant::now();
    let mut lat_sorted = latency.clone();
    lat_sorted.sort_unstable();
    let sort_us = t1.elapsed().as_micros();
    let p99 = lat_sorted[(n * 99) / 100];
    println!("{{\"agg_us\":{agg_us},\"sort_us\":{sort_us},\"breaches\":{breaches_total},\"p99\":{p99}}}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("vm");
    match mode {
        "vm" => bench_vm_dispatch(),
        "str_regex" => bench_str_regex(),
        "sqlite_wal" => bench_sqlite_wal(),
        "resp_tcp" => bench_resp_tcp(),
        "par_analytics_1m" => bench_par_analytics_1m(),
        other => panic!("unknown mode: {other}"),
    }
}
