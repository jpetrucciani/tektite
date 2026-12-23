//! Pure-wire zero-dependency database & cache clients for standalone static Tektite binaries:
//! 1. Redis RESP2/RESP3 TCP client (`redis_connect`, `redis_cmd`, `redis_close`)
//! 2. PostgreSQL `pgwire` v3 TCP client (`pg_connect`, `pg_query`, `pg_close`)

use crate::coreutils_core::{sha256_bytes_raw, svec_get, svec_len};
use crate::http_data_core::json_escape;
use crate::swiss_core::{base64_decode, base64_encode};
use crate::toolbox_hash_net::md5_bytes_hex;
use crate::web_auth_core::{const_eq_bytes, fill_csprng, hmac_sha256, pbkdf2_hmac_sha256};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

static NEXT_DB_ID: AtomicI64 = AtomicI64::new(1);
fn next_db_id() -> i64 {
    NEXT_DB_ID.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// 1. Pure-Wire Redis RESP2 / RESP3 Client
// ============================================================================

struct RedisConn {
    reader: BufReader<TcpStream>,
}

static REDIS_CONNS: OnceLock<Mutex<HashMap<i64, RedisConn>>> = OnceLock::new();
fn redis_conns() -> &'static Mutex<HashMap<i64, RedisConn>> {
    REDIS_CONNS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn split_cmd_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = in_q {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else if c == q {
                in_q = None;
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            in_q = Some(c);
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(crate) fn resp_encode_args(args: &[&str]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(64);
    let _ = write!(wire, "*{}\r\n", args.len());
    for a in args {
        let _ = write!(wire, "${}\r\n", a.len());
        wire.extend_from_slice(a.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire
}

pub(crate) fn read_resp_array(r: &mut BufReader<TcpStream>) -> io::Result<Vec<String>> {
    const MAX_RESP_LINE: u64 = 64 * 1024;
    let mut line_buf = Vec::new();
    let n = r.take(MAX_RESP_LINE).read_until(b'\n', &mut line_buf)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
    }
    let line = String::from_utf8_lossy(&line_buf);
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if let Some(rest) = trimmed.strip_prefix('*') {
        let count: i64 = rest.parse().unwrap_or(-1);
        if count <= 0 || count > 64 {
            return Ok(Vec::new());
        }
        let mut items = Vec::with_capacity(count as usize);
        for _ in 0..count {
            items.push(read_resp_value_depth(r, 1)?);
        }
        Ok(items)
    } else {
        Ok(vec![trimmed.to_string()])
    }
}

fn read_resp_value(r: &mut BufReader<TcpStream>) -> io::Result<String> {
    read_resp_value_depth(r, 0)
}

fn read_resp_value_depth(r: &mut BufReader<TcpStream>, depth: usize) -> io::Result<String> {
    const MAX_RESP_DEPTH: usize = 64;
    const MAX_RESP_LINE: u64 = 64 * 1024;
    if depth > MAX_RESP_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RESP nesting depth limit exceeded",
        ));
    }
    let mut line_buf = Vec::new();
    let n = r.take(MAX_RESP_LINE).read_until(b'\n', &mut line_buf)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
    }
    if n as u64 == MAX_RESP_LINE && !line_buf.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RESP line exceeded 64 KiB cap",
        ));
    }
    let line = String::from_utf8_lossy(&line_buf);
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(prefix) = trimmed.as_bytes().first().copied() else {
        return Ok(String::new());
    };
    let rest = &trimmed[1..];
    match prefix {
        b'+' | b':' => Ok(rest.to_string()),
        b'-' => Ok(format!("ERR:{rest}")),
        b'_' => Ok(String::new()),
        b'$' => {
            let len: i64 = rest.parse().unwrap_or(-1);
            if len < 0 {
                return Ok(String::new());
            }
            const MAX_BULK_LEN: i64 = 16 * 1024 * 1024;
            if len > MAX_BULK_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RESP bulk string exceeds 16 MiB cap",
                ));
            }
            let mut buf = vec![0u8; len as usize];
            r.read_exact(&mut buf)?;
            let mut crlf = [0u8; 2];
            let _ = r.read_exact(&mut crlf);
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
        b'*' => {
            let count: i64 = rest.parse().unwrap_or(-1);
            if count < 0 {
                return Ok(String::new());
            }
            const MAX_ARRAY_LEN: i64 = 100_000;
            if count > MAX_ARRAY_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RESP array exceeds 100k cap",
                ));
            }
            let mut items = Vec::with_capacity((count as usize).min(1024));
            for _ in 0..count {
                items.push(read_resp_value_depth(r, depth + 1)?);
            }
            Ok(items.join("\n"))
        }
        _ => Ok(trimmed.to_string()),
    }
}

pub fn redis_connect(addr: &str) -> i64 {
    let Ok(mut addrs) = addr.to_socket_addrs() else {
        return -1;
    };
    let Some(sa) = addrs.next() else {
        return -1;
    };
    let Ok(stream) = TcpStream::connect_timeout(&sa, Duration::from_secs(3)) else {
        return -1;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let id = next_db_id();
    if let Ok(mut m) = redis_conns().lock() {
        m.insert(
            id,
            RedisConn {
                reader: BufReader::new(stream),
            },
        );
    }
    id
}

fn redis_send_tokens(handle: i64, tokens: &[String]) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let mut wire = format!("*{}\r\n", tokens.len());
    for tok in tokens {
        wire.push_str(&format!("${}\r\n{tok}\r\n", tok.len()));
    }
    let Ok(mut m) = redis_conns().lock() else {
        return "ERR:lock".to_string();
    };
    let Some(conn) = m.get_mut(&handle) else {
        return "ERR:invalid_handle".to_string();
    };
    if conn.reader.get_mut().write_all(wire.as_bytes()).is_err()
        || conn.reader.get_mut().flush().is_err()
    {
        return "ERR:write".to_string();
    }
    read_resp_value(&mut conn.reader).unwrap_or_else(|e| format!("ERR:{e}"))
}

pub fn redis_cmd(handle: i64, cmd_line: &str) -> String {
    let tokens = split_cmd_tokens(cmd_line);
    redis_send_tokens(handle, &tokens)
}

/// Injection-proof Redis command executor taking exact argv tokens from a `StrVec` handle
/// (zero whitespace/quote parsing — safe for arbitrary untrusted keys and values!).
pub fn redis_cmd_args(handle: i64, args_svec: i64) -> String {
    let n = svec_len(args_svec).clamp(0, 4096);
    let mut tokens = Vec::with_capacity(n as usize);
    for i in 0..n {
        tokens.push(svec_get(args_svec, i));
    }
    redis_send_tokens(handle, &tokens)
}

pub fn redis_close(handle: i64) -> i64 {
    if let Ok(mut m) = redis_conns().lock() {
        m.remove(&handle);
    }
    0
}

// ============================================================================
// 2. Pure-Wire PostgreSQL v3 (`pgwire`) Client
// ============================================================================

struct PgConn {
    stream: TcpStream,
}

static PG_CONNS: OnceLock<Mutex<HashMap<i64, PgConn>>> = OnceLock::new();
fn pg_conns() -> &'static Mutex<HashMap<i64, PgConn>> {
    PG_CONNS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn pg_read_msg(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    const MAX_PG_MSG_BYTES: usize = 16 * 1024 * 1024;
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr)?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=MAX_PG_MSG_BYTES).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pg message size out of bounds (4..=16 MiB)",
        ));
    }
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body)?;
    Ok((tag, body))
}

pub(crate) fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) -> io::Result<()> {
    let len = (payload.len() + 4) as u32;
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf)?;
    stream.flush()
}

pub(crate) fn pg_open_stream(
    host_port: &str,
    user: &str,
    database: &str,
    password: &str,
) -> Result<TcpStream, i64> {
    let Ok(mut addrs) = host_port.to_socket_addrs() else {
        return Err(-1);
    };
    let Some(sa) = addrs.next() else {
        return Err(-1);
    };
    if user.contains('\0') || database.contains('\0') || password.contains('\0') {
        return Err(-1);
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&sa, Duration::from_secs(3)) else {
        return Err(-1);
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Build PostgreSQL v3.0 StartupMessage (protocol 196608 = 0x00030000)
    let mut payload = Vec::new();
    payload.extend_from_slice(&196_608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0");
    payload.extend_from_slice(user.as_bytes());
    payload.push(0);
    payload.extend_from_slice(b"database\0");
    payload.extend_from_slice(database.as_bytes());
    payload.push(0);
    payload.push(0);

    let total_len = (payload.len() + 4) as u32;
    let mut startup = Vec::with_capacity(total_len as usize);
    startup.extend_from_slice(&total_len.to_be_bytes());
    startup.extend_from_slice(&payload);
    if stream.write_all(&startup).is_err() || stream.flush().is_err() {
        return Err(-2);
    }

    let mut scram_client_nonce = String::new();
    let mut scram_client_first_bare = String::new();
    let mut scram_expected_server_sig: Option<[u8; 32]> = None;

    loop {
        let Ok((tag, body)) = pg_read_msg(&mut stream) else {
            return Err(-3);
        };
        match tag {
            b'R' => {
                if body.len() < 4 {
                    return Err(-4);
                }
                let auth_code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                match auth_code {
                    0 => {} // AuthenticationOk
                    3 => {
                        let mut pw = password.as_bytes().to_vec();
                        pw.push(0);
                        if pg_write_msg(&mut stream, b'p', &pw).is_err() {
                            return Err(-5);
                        }
                    }
                    5 if body.len() >= 8 => {
                        let mut first_in = Vec::with_capacity(password.len() + user.len());
                        first_in.extend_from_slice(password.as_bytes());
                        first_in.extend_from_slice(user.as_bytes());
                        let h1 = md5_bytes_hex(&first_in);
                        let mut second_in = Vec::with_capacity(36);
                        second_in.extend_from_slice(h1.as_bytes());
                        second_in.extend_from_slice(&body[4..8]);
                        let h2 = md5_bytes_hex(&second_in);
                        let mut pw = format!("md5{h2}").into_bytes();
                        pw.push(0);
                        if pg_write_msg(&mut stream, b'p', &pw).is_err() {
                            return Err(-5);
                        }
                    }
                    10 => {
                        let mechs = String::from_utf8_lossy(&body[4..]);
                        if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                            return Err(-6);
                        }
                        let mut nonce_raw = [0u8; 18];
                        fill_csprng(&mut nonce_raw);
                        scram_client_nonce =
                            String::from_utf8_lossy(&base64_encode(&nonce_raw, false)).into_owned();
                        scram_client_first_bare = format!("n=,r={scram_client_nonce}");
                        let initial = format!("n,,{scram_client_first_bare}");
                        let mut resp = Vec::with_capacity(14 + 4 + initial.len());
                        resp.extend_from_slice(b"SCRAM-SHA-256\0");
                        resp.extend_from_slice(&(initial.len() as i32).to_be_bytes());
                        resp.extend_from_slice(initial.as_bytes());
                        if pg_write_msg(&mut stream, b'p', &resp).is_err() {
                            return Err(-5);
                        }
                    }
                    11 => {
                        let server_first = String::from_utf8_lossy(&body[4..]).into_owned();
                        let mut r_full = "";
                        let mut s_b64 = "";
                        let mut iters: u32 = 0;
                        for part in server_first.split(',') {
                            if let Some(v) = part.strip_prefix("r=") {
                                r_full = v;
                            } else if let Some(v) = part.strip_prefix("s=") {
                                s_b64 = v;
                            } else if let Some(v) = part.strip_prefix("i=") {
                                iters = v.parse().unwrap_or(0);
                            }
                        }
                        if scram_client_nonce.is_empty()
                            || !r_full.starts_with(&scram_client_nonce)
                            || iters == 0
                            || iters > 1_000_000
                        {
                            return Err(-6);
                        }
                        let Ok(salt) = base64_decode(s_b64.as_bytes(), true) else {
                            return Err(-6);
                        };
                        let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters);
                        let client_key = hmac_sha256(&salted_pw, b"Client Key");
                        let stored_key = sha256_bytes_raw(&client_key);
                        let client_final_no_proof = format!("c=biws,r={r_full}");
                        let auth_msg = format!(
                            "{scram_client_first_bare},{server_first},{client_final_no_proof}"
                        );
                        let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
                        let mut proof = [0u8; 32];
                        for i in 0..32 {
                            proof[i] = client_key[i] ^ client_sig[i];
                        }
                        let server_key = hmac_sha256(&salted_pw, b"Server Key");
                        scram_expected_server_sig =
                            Some(hmac_sha256(&server_key, auth_msg.as_bytes()));
                        let proof_enc = base64_encode(&proof, false);
                        let proof_b64 = String::from_utf8_lossy(&proof_enc);
                        let client_final = format!("{client_final_no_proof},p={proof_b64}");
                        if pg_write_msg(&mut stream, b'p', client_final.as_bytes()).is_err() {
                            return Err(-5);
                        }
                    }
                    12 => {
                        let server_final = String::from_utf8_lossy(&body[4..]);
                        let Some(v_b64) =
                            server_final.split(',').find_map(|p| p.strip_prefix("v="))
                        else {
                            return Err(-6);
                        };
                        let Ok(got_sig) = base64_decode(v_b64.as_bytes(), true) else {
                            return Err(-6);
                        };
                        let Some(exp_sig) = scram_expected_server_sig else {
                            return Err(-6);
                        };
                        if !const_eq_bytes(&got_sig, &exp_sig) {
                            return Err(-6);
                        }
                    }
                    _ => return Err(-6),
                }
            }
            b'Z' => return Ok(stream),
            b'E' => return Err(-7),
            _ => {}
        }
    }
}

/// SQL-injection-proof parameterized `SELECT pg_notify($1, $2)` over a live `pgwire` stream.
pub(crate) fn pg_notify_send(
    stream: &mut TcpStream,
    channel: &str,
    payload: &str,
) -> io::Result<()> {
    let sql = "SELECT pg_notify($1, $2)";
    let mut parse_msg = Vec::with_capacity(sql.len() + 4);
    parse_msg.push(0);
    parse_msg.extend_from_slice(sql.as_bytes());
    parse_msg.push(0);
    parse_msg.extend_from_slice(&0i16.to_be_bytes());

    let mut bind_msg = Vec::with_capacity(channel.len() + payload.len() + 24);
    bind_msg.push(0);
    bind_msg.push(0);
    bind_msg.extend_from_slice(&0i16.to_be_bytes());
    bind_msg.extend_from_slice(&2i16.to_be_bytes());
    for p in [channel, payload] {
        bind_msg.extend_from_slice(&(p.len() as i32).to_be_bytes());
        bind_msg.extend_from_slice(p.as_bytes());
    }
    bind_msg.extend_from_slice(&0i16.to_be_bytes());

    let exec_msg = [0u8, 0, 0, 0, 0];
    pg_write_msg(stream, b'P', &parse_msg)?;
    pg_write_msg(stream, b'B', &bind_msg)?;
    pg_write_msg(stream, b'E', &exec_msg)?;
    pg_write_msg(stream, b'S', &[])?;
    loop {
        let (tag, _) = pg_read_msg(stream)?;
        if tag == b'Z' {
            return Ok(());
        }
    }
}

pub fn pg_connect(host_port: &str, user: &str, database: &str, password: &str) -> i64 {
    match pg_open_stream(host_port, user, database, password) {
        Ok(stream) => {
            let id = next_db_id();
            if let Ok(mut m) = pg_conns().lock() {
                m.insert(id, PgConn { stream });
            }
            id
        }
        Err(code) => code,
    }
}

fn pg_escape_json(s: &str) -> String {
    json_escape(s)
}

fn pg_read_result_json(stream: &mut TcpStream) -> String {
    let mut cols: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<Option<String>>> = Vec::new();
    let mut err_msg: Option<String> = None;

    loop {
        let Ok((tag, body)) = pg_read_msg(stream) else {
            return "{\"error\":\"read\"}".to_string();
        };
        match tag {
            b'T' => {
                cols.clear();
                if body.len() >= 2 {
                    let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut off = 2usize;
                    for _ in 0..n {
                        let Some(nul) = body[off..].iter().position(|&b| b == 0) else {
                            break;
                        };
                        cols.push(String::from_utf8_lossy(&body[off..off + nul]).into_owned());
                        off += nul + 1 + 18;
                        if off > body.len() {
                            break;
                        }
                    }
                }
            }
            b'D' => {
                if body.len() >= 2 {
                    let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut off = 2usize;
                    let mut row = Vec::with_capacity(n);
                    for _ in 0..n {
                        if off + 4 > body.len() {
                            break;
                        }
                        let flen = i32::from_be_bytes([
                            body[off],
                            body[off + 1],
                            body[off + 2],
                            body[off + 3],
                        ]);
                        off += 4;
                        if flen < 0 {
                            row.push(None);
                        } else {
                            let end = (off + flen as usize).min(body.len());
                            row.push(Some(String::from_utf8_lossy(&body[off..end]).into_owned()));
                            off = end;
                        }
                    }
                    rows.push(row);
                }
            }
            b'E' => {
                let mut off = 0usize;
                while off < body.len() && body[off] != 0 {
                    let code = body[off];
                    off += 1;
                    let nul = body[off..]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(body.len() - off);
                    if code == b'M' {
                        err_msg = Some(String::from_utf8_lossy(&body[off..off + nul]).into_owned());
                    }
                    off += nul + 1;
                }
            }
            b'Z' => break,
            _ => {}
        }
    }

    if let Some(err) = err_msg {
        return format!("{{\"error\":\"{}\"}}", pg_escape_json(&err));
    }
    let mut json = String::from("[");
    for (ri, row) in rows.iter().enumerate() {
        if ri > 0 {
            json.push(',');
        }
        json.push('{');
        for (ci, val) in row.iter().enumerate() {
            if ci > 0 {
                json.push(',');
            }
            let cname = cols.get(ci).map_or("col", String::as_str);
            json.push('"');
            json.push_str(&pg_escape_json(cname));
            json.push_str("\":");
            match val {
                None => json.push_str("null"),
                Some(s) => {
                    json.push('"');
                    json.push_str(&pg_escape_json(s));
                    json.push('"');
                }
            }
        }
        json.push('}');
    }
    json.push(']');
    json
}

pub fn pg_query(handle: i64, sql: &str) -> String {
    if sql.contains('\0') {
        return "{\"error\":\"invalid_sql\"}".to_string();
    }
    let Ok(mut m) = pg_conns().lock() else {
        return "{\"error\":\"lock\"}".to_string();
    };
    let Some(conn) = m.get_mut(&handle) else {
        return "{\"error\":\"invalid_handle\"}".to_string();
    };
    let mut q = sql.as_bytes().to_vec();
    q.push(0);
    if pg_write_msg(&mut conn.stream, b'Q', &q).is_err() {
        return "{\"error\":\"write\"}".to_string();
    }
    pg_read_result_json(&mut conn.stream)
}

/// SQL-injection-proof parameterized PostgreSQL v3 Extended Query (`$1, $2, ...`).
/// Sends `Parse` + `Bind` + `Describe` + `Execute` + `Sync` with parameters bound out-of-band!
pub fn pg_query_params(handle: i64, sql: &str, params_svec: i64) -> String {
    if sql.contains('\0') {
        return "{\"error\":\"invalid_sql\"}".to_string();
    }
    let n = svec_len(params_svec).clamp(0, 1024) as usize;
    let mut params = Vec::with_capacity(n);
    for i in 0..n {
        params.push(svec_get(params_svec, i as i64));
    }
    let Ok(mut m) = pg_conns().lock() else {
        return "{\"error\":\"lock\"}".to_string();
    };
    let Some(conn) = m.get_mut(&handle) else {
        return "{\"error\":\"invalid_handle\"}".to_string();
    };

    let mut parse_msg = Vec::with_capacity(sql.len() + 4);
    parse_msg.push(0);
    parse_msg.extend_from_slice(sql.as_bytes());
    parse_msg.push(0);
    parse_msg.extend_from_slice(&0i16.to_be_bytes());

    let mut bind_msg = Vec::new();
    bind_msg.push(0);
    bind_msg.push(0);
    bind_msg.extend_from_slice(&0i16.to_be_bytes());
    bind_msg.extend_from_slice(&(params.len() as i16).to_be_bytes());
    for p in &params {
        let pb = p.as_bytes();
        bind_msg.extend_from_slice(&(pb.len() as i32).to_be_bytes());
        bind_msg.extend_from_slice(pb);
    }
    bind_msg.extend_from_slice(&0i16.to_be_bytes());

    let desc_msg = [b'P', 0u8];
    let exec_msg = [0u8, 0, 0, 0, 0];

    if pg_write_msg(&mut conn.stream, b'P', &parse_msg).is_err()
        || pg_write_msg(&mut conn.stream, b'B', &bind_msg).is_err()
        || pg_write_msg(&mut conn.stream, b'D', &desc_msg).is_err()
        || pg_write_msg(&mut conn.stream, b'E', &exec_msg).is_err()
        || pg_write_msg(&mut conn.stream, b'S', &[]).is_err()
    {
        return "{\"error\":\"write\"}".to_string();
    }
    pg_read_result_json(&mut conn.stream)
}

pub fn pg_close(handle: i64) -> i64 {
    if let Ok(mut m) = pg_conns().lock()
        && let Some(mut c) = m.remove(&handle)
    {
        let _ = pg_write_msg(&mut c.stream, b'X', &[]);
    }
    0
}

// ============================================================================
// 3. Bounded Auto-Reconnecting Redis & PostgreSQL Connection Pools
// ============================================================================

struct RedisPool {
    addr: String,
    max_size: usize,
    idle: Vec<i64>,
}

struct PgPool {
    addr: String,
    user: String,
    db: String,
    password: String,
    max_size: usize,
    idle: Vec<i64>,
}

static REDIS_POOLS: OnceLock<Mutex<HashMap<i64, RedisPool>>> = OnceLock::new();
static PG_POOLS: OnceLock<Mutex<HashMap<i64, PgPool>>> = OnceLock::new();

fn redis_pools() -> &'static Mutex<HashMap<i64, RedisPool>> {
    REDIS_POOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pg_pools() -> &'static Mutex<HashMap<i64, PgPool>> {
    PG_POOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn redis_pool_new(addr: &str, max_size: i64) -> i64 {
    let id = next_db_id();
    if let Ok(mut m) = redis_pools().lock() {
        m.insert(
            id,
            RedisPool {
                addr: addr.to_string(),
                max_size: max_size.clamp(1, 256) as usize,
                idle: Vec::new(),
            },
        );
    }
    id
}

pub fn redis_pool_cmd(pool_id: i64, cmd: &str) -> String {
    let (addr, existing) = {
        let Ok(mut m) = redis_pools().lock() else {
            return "ERR:pool lock poisoned".to_string();
        };
        let Some(p) = m.get_mut(&pool_id) else {
            return "ERR:invalid pool".to_string();
        };
        (p.addr.clone(), p.idle.pop())
    };
    let mut handle = existing.unwrap_or_else(|| redis_connect(&addr));
    if handle < 0 {
        return "ERR:connect failed".to_string();
    }
    let mut out = redis_cmd(handle, cmd);
    let is_transport_err = |s: &str| {
        s.starts_with("ERR:io ")
            || s.starts_with("ERR:disconnected")
            || s.starts_with("ERR:write")
            || s.starts_with("ERR:eof")
    };
    if is_transport_err(&out) {
        let _ = redis_close(handle);
        handle = redis_connect(&addr);
        if handle < 0 {
            return out;
        }
        out = redis_cmd(handle, cmd);
    }
    let keep = !is_transport_err(&out);
    if keep
        && let Ok(mut m) = redis_pools().lock()
        && let Some(p) = m.get_mut(&pool_id)
        && p.idle.len() < p.max_size
    {
        p.idle.push(handle);
        return out;
    }
    let _ = redis_close(handle);
    out
}

/// Pooled, auto-reconnecting injection-proof Redis command taking exact argv tokens from a `StrVec`.
pub fn redis_pool_cmd_args(pool_id: i64, args_svec: i64) -> String {
    let (addr, existing) = {
        let Ok(mut m) = redis_pools().lock() else {
            return "ERR:pool lock poisoned".to_string();
        };
        let Some(p) = m.get_mut(&pool_id) else {
            return "ERR:invalid pool".to_string();
        };
        (p.addr.clone(), p.idle.pop())
    };
    let mut handle = existing.unwrap_or_else(|| redis_connect(&addr));
    if handle < 0 {
        return "ERR:connect failed".to_string();
    }
    let mut out = redis_cmd_args(handle, args_svec);
    if out.starts_with("ERR:io ") || out.starts_with("ERR:write") || out.starts_with("ERR:eof") {
        let _ = redis_close(handle);
        handle = redis_connect(&addr);
        if handle < 0 {
            return out;
        }
        out = redis_cmd_args(handle, args_svec);
    }
    let keep =
        !out.starts_with("ERR:io ") && !out.starts_with("ERR:write") && !out.starts_with("ERR:eof");
    if keep
        && let Ok(mut m) = redis_pools().lock()
        && let Some(p) = m.get_mut(&pool_id)
        && p.idle.len() < p.max_size
    {
        p.idle.push(handle);
        return out;
    }
    let _ = redis_close(handle);
    out
}

pub fn pg_pool_new(addr: &str, user: &str, db: &str, password: &str, max_size: i64) -> i64 {
    let id = next_db_id();
    if let Ok(mut m) = pg_pools().lock() {
        m.insert(
            id,
            PgPool {
                addr: addr.to_string(),
                user: user.to_string(),
                db: db.to_string(),
                password: password.to_string(),
                max_size: max_size.clamp(1, 256) as usize,
                idle: Vec::new(),
            },
        );
    }
    id
}

pub fn pg_pool_query(pool_id: i64, sql: &str) -> String {
    let (addr, user, db, password, existing) = {
        let Ok(mut m) = pg_pools().lock() else {
            return r#"{"error":"pool lock poisoned"}"#.to_string();
        };
        let Some(p) = m.get_mut(&pool_id) else {
            return r#"{"error":"invalid pool"}"#.to_string();
        };
        (
            p.addr.clone(),
            p.user.clone(),
            p.db.clone(),
            p.password.clone(),
            p.idle.pop(),
        )
    };
    let mut handle = existing.unwrap_or_else(|| pg_connect(&addr, &user, &db, &password));
    if handle < 0 {
        return r#"{"error":"connect failed"}"#.to_string();
    }
    let mut out = pg_query(handle, sql);
    let is_pg_transport_err = |s: &str| {
        s.contains("\"error\":\"io")
            || s.contains("\"error\":\"write")
            || s.contains("\"error\":\"eof")
    };
    if is_pg_transport_err(&out) {
        let _ = pg_close(handle);
        handle = pg_connect(&addr, &user, &db, &password);
        if handle < 0 {
            return out;
        }
        out = pg_query(handle, sql);
    }
    if !is_pg_transport_err(&out)
        && let Ok(mut m) = pg_pools().lock()
        && let Some(p) = m.get_mut(&pool_id)
        && p.idle.len() < p.max_size
    {
        p.idle.push(handle);
        return out;
    }
    let _ = pg_close(handle);
    out
}

/// Pooled, auto-reconnecting SQL-injection-proof parameterized PostgreSQL query (`$1, $2, ...`).
pub fn pg_pool_query_params(pool_id: i64, sql: &str, params_svec: i64) -> String {
    let (addr, user, db, password, existing) = {
        let Ok(mut m) = pg_pools().lock() else {
            return r#"{"error":"pool lock poisoned"}"#.to_string();
        };
        let Some(p) = m.get_mut(&pool_id) else {
            return r#"{"error":"invalid pool"}"#.to_string();
        };
        (
            p.addr.clone(),
            p.user.clone(),
            p.db.clone(),
            p.password.clone(),
            p.idle.pop(),
        )
    };
    let mut handle = existing.unwrap_or_else(|| pg_connect(&addr, &user, &db, &password));
    if handle < 0 {
        return r#"{"error":"connect failed"}"#.to_string();
    }
    let mut out = pg_query_params(handle, sql, params_svec);
    if out.contains("\"error\":\"read") || out.contains("\"error\":\"write") {
        let _ = pg_close(handle);
        handle = pg_connect(&addr, &user, &db, &password);
        if handle < 0 {
            return out;
        }
        out = pg_query_params(handle, sql, params_svec);
    }
    if !out.contains("\"error\":\"read")
        && !out.contains("\"error\":\"write")
        && let Ok(mut m) = pg_pools().lock()
        && let Some(p) = m.get_mut(&pool_id)
        && p.idle.len() < p.max_size
    {
        p.idle.push(handle);
        return out;
    }
    let _ = pg_close(handle);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn redis_resp_and_pgwire_v3_roundtrip_against_in_process_servers() {
        // 1. Live mock Redis RESP server
        let rl = TcpListener::bind("127.0.0.1:0").unwrap();
        let raddr = rl.local_addr().unwrap();
        let rthread = std::thread::spawn(move || {
            let (mut s, _) = rl.accept().unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"+PONG\r\n");
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"$7\r\ntektite\r\n");
        });
        let rh = redis_connect(&raddr.to_string());
        assert!(rh > 0);
        assert_eq!(redis_cmd(rh, "PING"), "PONG");
        assert_eq!(redis_cmd(rh, "GET lang"), "tektite");
        redis_close(rh);
        rthread.join().unwrap();

        // 2. Live mock PostgreSQL v3 (`pgwire`) server
        let pl = TcpListener::bind("127.0.0.1:0").unwrap();
        let paddr = pl.local_addr().unwrap();
        let pthread = std::thread::spawn(move || {
            let (mut s, _) = pl.accept().unwrap();
            let mut len_b = [0u8; 4];
            s.read_exact(&mut len_b).unwrap();
            let slen = u32::from_be_bytes(len_b) as usize;
            let mut sbody = vec![0u8; slen - 4];
            s.read_exact(&mut sbody).unwrap();
            // Send AuthenticationOk + ReadyForQuery
            pg_write_msg(&mut s, b'R', &0u32.to_be_bytes()).unwrap();
            pg_write_msg(&mut s, b'Z', b"I").unwrap();
            // Read Simple Query 'Q'
            let (tag, _qbody) = pg_read_msg(&mut s).unwrap();
            assert_eq!(tag, b'Q');
            // Send RowDescription for 2 columns ("id", "name")
            let mut td = Vec::new();
            td.extend_from_slice(&2u16.to_be_bytes());
            for col in ["id", "name"] {
                td.extend_from_slice(col.as_bytes());
                td.push(0);
                td.extend_from_slice(&[0u8; 18]);
            }
            pg_write_msg(&mut s, b'T', &td).unwrap();
            // Send DataRow ("42", "tektite")
            let mut dr = Vec::new();
            dr.extend_from_slice(&2u16.to_be_bytes());
            for val in ["42", "tektite"] {
                dr.extend_from_slice(&(val.len() as i32).to_be_bytes());
                dr.extend_from_slice(val.as_bytes());
            }
            pg_write_msg(&mut s, b'D', &dr).unwrap();
            pg_write_msg(&mut s, b'C', b"SELECT 1\0").unwrap();
            pg_write_msg(&mut s, b'Z', b"I").unwrap();
            let _ = pg_read_msg(&mut s); // Terminate 'X'
        });
        let ph = pg_connect(&paddr.to_string(), "postgres", "app", "");
        assert!(ph > 0);
        let res = pg_query(ph, "SELECT 42 AS id, 'tektite' AS name");
        assert_eq!(res, r#"[{"id":"42","name":"tektite"}]"#);
        pg_close(ph);
        pthread.join().unwrap();
    }

    #[test]
    fn redis_args_pg_params_scram_and_oom_cap_work() {
        use crate::coreutils_core::{svec_new, svec_push};

        // 1. Safe Redis `redis_cmd_args` sends untrusted spaces/quotes as ONE bulk token!
        let rl = TcpListener::bind("127.0.0.1:0").unwrap();
        let raddr = rl.local_addr().unwrap();
        let rthread = std::thread::spawn(move || {
            let (mut s, _) = rl.accept().unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).unwrap();
            let wire = String::from_utf8_lossy(&buf[..n]);
            assert!(wire.starts_with("*3\r\n$3\r\nSET\r\n"), "got:\n{wire}");
            assert!(wire.contains("$19\r\nfoo \"bar\" EX 1\r\nDEL\r\n"));
            let _ = s.write_all(b"+OK\r\n");
        });
        let rh = redis_connect(&raddr.to_string());
        let args = svec_new();
        let _ = svec_push(args, "SET".to_string());
        let _ = svec_push(args, "k".to_string());
        let _ = svec_push(args, "foo \"bar\" EX 1\r\nDEL".to_string());
        assert_eq!(redis_cmd_args(rh, args), "OK");
        redis_close(rh);
        rthread.join().unwrap();

        // 2. PostgreSQL SCRAM-SHA-256 auth + Extended Query parameterized `pg_query_params`
        let pl = TcpListener::bind("127.0.0.1:0").unwrap();
        let paddr = pl.local_addr().unwrap();
        let pthread = std::thread::spawn(move || {
            let (mut s, _) = pl.accept().unwrap();
            let mut len_b = [0u8; 4];
            s.read_exact(&mut len_b).unwrap();
            let slen = u32::from_be_bytes(len_b) as usize;
            let mut sbody = vec![0u8; slen - 4];
            s.read_exact(&mut sbody).unwrap();

            // Send AuthenticationSASL (10) advertising SCRAM-SHA-256
            let mut sasl = Vec::new();
            sasl.extend_from_slice(&10u32.to_be_bytes());
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            pg_write_msg(&mut s, b'R', &sasl).unwrap();

            // Read SASLInitialResponse ('p')
            let (tag, body) = pg_read_msg(&mut s).unwrap();
            assert_eq!(tag, b'p');
            assert!(body.starts_with(b"SCRAM-SHA-256\0"));
            let init_str = String::from_utf8_lossy(&body[18..]).into_owned();
            let c_bare = init_str.strip_prefix("n,,").unwrap().to_string();
            let c_nonce = c_bare.split("r=").nth(1).unwrap();

            // Send AuthenticationSASLContinue (11)
            let salt = b"0123456789abcdef";
            let salt_b64 = String::from_utf8_lossy(&base64_encode(salt, false)).into_owned();
            let full_nonce = format!("{c_nonce}srvnonce");
            let server_first = format!("r={full_nonce},s={salt_b64},i=4096");
            let mut cont = Vec::new();
            cont.extend_from_slice(&11u32.to_be_bytes());
            cont.extend_from_slice(server_first.as_bytes());
            pg_write_msg(&mut s, b'R', &cont).unwrap();

            // Read SASLResponse ('p') and verify client proof + send ServerSignature
            let (tag2, body2) = pg_read_msg(&mut s).unwrap();
            assert_eq!(tag2, b'p');
            let cf = String::from_utf8_lossy(&body2);
            assert!(cf.contains(&format!("c=biws,r={full_nonce},p=")));
            let salted = pbkdf2_hmac_sha256(b"pg-pass", salt, 4096);
            let server_key = hmac_sha256(&salted, b"Server Key");
            let auth_msg = format!("{c_bare},{server_first},c=biws,r={full_nonce}");
            let srv_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
            let srv_sig_enc = base64_encode(&srv_sig, false);
            let srv_sig_b64 = String::from_utf8_lossy(&srv_sig_enc);
            let mut fin = Vec::new();
            fin.extend_from_slice(&12u32.to_be_bytes());
            fin.extend_from_slice(format!("v={srv_sig_b64}").as_bytes());
            pg_write_msg(&mut s, b'R', &fin).unwrap();
            pg_write_msg(&mut s, b'R', &0u32.to_be_bytes()).unwrap();
            pg_write_msg(&mut s, b'Z', b"I").unwrap();

            // Verify Extended Query sequence: P -> B -> D -> E -> S
            let (tp, _) = pg_read_msg(&mut s).unwrap();
            assert_eq!(tp, b'P');
            let (tb, bbody) = pg_read_msg(&mut s).unwrap();
            assert_eq!(tb, b'B');
            assert!(
                String::from_utf8_lossy(&bbody).contains("'; DROP TABLE users;--"),
                "SQLi payload must travel out-of-band in Bind!"
            );
            assert_eq!(pg_read_msg(&mut s).unwrap().0, b'D');
            assert_eq!(pg_read_msg(&mut s).unwrap().0, b'E');
            assert_eq!(pg_read_msg(&mut s).unwrap().0, b'S');

            // Reply with RowDescription + DataRow + ReadyForQuery
            let mut td = Vec::new();
            td.extend_from_slice(&1u16.to_be_bytes());
            td.extend_from_slice(b"ok\0");
            td.extend_from_slice(&[0u8; 18]);
            pg_write_msg(&mut s, b'T', &td).unwrap();
            let mut dr = Vec::new();
            dr.extend_from_slice(&1u16.to_be_bytes());
            dr.extend_from_slice(&4i32.to_be_bytes());
            dr.extend_from_slice(b"safe");
            pg_write_msg(&mut s, b'D', &dr).unwrap();
            pg_write_msg(&mut s, b'Z', b"I").unwrap();
            let _ = pg_read_msg(&mut s);
        });
        let ph = pg_connect(&paddr.to_string(), "alice", "app", "pg-pass");
        assert!(ph > 0, "SCRAM-SHA-256 connect failed: {ph}");
        let pv = svec_new();
        let _ = svec_push(pv, "'; DROP TABLE users;--".to_string());
        let res = pg_query_params(ph, "SELECT 'safe' AS ok WHERE $1 = $1", pv);
        assert_eq!(res, r#"[{"ok":"safe"}]"#);
        pg_close(ph);
        pthread.join().unwrap();

        // 3. `pg_read_msg` rejects malicious 1 GiB length frame without allocating!
        let ml = TcpListener::bind("127.0.0.1:0").unwrap();
        let maddr = ml.local_addr().unwrap();
        let mt = std::thread::spawn(move || {
            let (mut s, _) = ml.accept().unwrap();
            let mut evil_hdr = [0u8; 5];
            evil_hdr[0] = b'D';
            evil_hdr[1..5].copy_from_slice(&(1024u32 * 1024 * 1024).to_be_bytes());
            let _ = s.write_all(&evil_hdr);
        });
        let mut client = TcpStream::connect(maddr).unwrap();
        assert!(pg_read_msg(&mut client).is_err());
        mt.join().unwrap();
    }
}
