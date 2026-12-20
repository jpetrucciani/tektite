use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct Limiter {
    max: u64,
    win: AtomicU64,
    cnt: AtomicU64,
}
impl Limiter {
    fn allow(&self) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let prev = self.win.load(Ordering::Relaxed);
        if now != prev && self.win.compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            self.cnt.store(1, Ordering::Relaxed);
            return true;
        }
        self.cnt.fetch_add(1, Ordering::Relaxed) < self.max
    }
}

fn handle(mut client: TcpStream, upstream: &str, lim: &Limiter) {
    let _ = client.set_nodelay(true);
    let Ok(cl) = client.try_clone() else { return };
    let mut r = BufReader::new(cl);
    let mut up: Option<(TcpStream, BufReader<TcpStream>)> = None;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 { break; }
        let mut parts = line.split_whitespace();
        let Some(method) = parts.next() else { break };
        let Some(target) = parts.next() else { break };
        let mut clen = 0usize;
        let mut hdrs = Vec::new();
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" { break; }
            if let Some((k, v)) = h.split_once(':') && k.eq_ignore_ascii_case("content-length") {
                clen = v.trim().parse().unwrap_or(0);
            }
            hdrs.push(h);
        }
        let mut body = vec![0u8; clen];
        if clen > 0 && r.read_exact(&mut body).is_err() { break; }
        if !lim.allow() {
            let _ = client.write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\n\r\n{}");
            continue;
        }
        if up.is_none() && let Ok(s) = TcpStream::connect(upstream) {
            let _ = s.set_nodelay(true);
            if let Ok(c) = s.try_clone() { up = Some((s, BufReader::new(c))); }
        }
        let Some((uw, ur)) = up.as_mut() else { break };
        let mut req = format!("{method} {target} HTTP/1.1\r\n");
        for h in hdrs { req.push_str(&h); }
        req.push_str("\r\n");
        if uw.write_all(req.as_bytes()).is_err() || uw.write_all(&body).is_err() { break; }
        let mut sl = String::new();
        if ur.read_line(&mut sl).unwrap_or(0) == 0 { break; }
        let mut rlen = 0usize;
        let mut rhdrs = Vec::new();
        loop {
            let mut h = String::new();
            if ur.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" { break; }
            if let Some((k, v)) = h.split_once(':') && k.eq_ignore_ascii_case("content-length") {
                rlen = v.trim().parse().unwrap_or(0);
            }
            rhdrs.push(h);
        }
        let mut rbody = vec![0u8; rlen];
        if rlen > 0 && ur.read_exact(&mut rbody).is_err() { break; }
        let mut out = sl;
        for h in rhdrs { out.push_str(&h); }
        out.push_str("\r\n");
        if client.write_all(out.as_bytes()).is_err() || client.write_all(&rbody).is_err() { break; }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bind = &args[1];
    let upstream = args[2].clone();
    let lim = Arc::new(Limiter { max: 1_000_000, win: AtomicU64::new(0), cnt: AtomicU64::new(0) });
    let listener = TcpListener::bind(bind).expect("bind");
    for s in listener.incoming().flatten() {
        let u = upstream.clone();
        let l = Arc::clone(&lim);
        std::thread::spawn(move || handle(s, &u, &l));
    }
}
