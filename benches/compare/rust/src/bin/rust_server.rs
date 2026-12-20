use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

#[derive(Serialize, Deserialize)]
struct Item {
    id: i64,
    name: String,
    qty: i64,
    price: f64,
}

#[derive(Deserialize)]
struct NewItem {
    name: String,
    qty: i64,
    price: f64,
}

#[derive(Serialize)]
struct Stats {
    item_count: i64,
    total_qty: i64,
    total_value: f64,
}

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

fn handle(mut stream: TcpStream, db: Arc<Mutex<Connection>>) {
    let _ = stream.set_nodelay(true);
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    loop {
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
            break;
        }
        let mut parts = req_line.split_whitespace();
        let Some(method) = parts.next() else { break };
        let Some(target) = parts.next() else { break };
        let path = target.split('?').next().unwrap_or(target);

        let mut content_len = 0usize;
        let mut close_conn = false;
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("connection")
                    && v.trim().eq_ignore_ascii_case("close")
                {
                    close_conn = true;
                }
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            break;
        }

        let (code, reason, resp) = match (method, path) {
            ("GET", "/healthz") => (200, "OK", r#"{"status":"ok"}"#.to_string()),
            ("GET", "/readyz") => {
                let ok = db
                    .lock()
                    .ok()
                    .and_then(|c| c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0)).ok())
                    == Some(1);
                if ok {
                    (200, "OK", r#"{"ready":true,"db":"sqlite"}"#.to_string())
                } else {
                    (503, "Service Unavailable", r#"{"ready":false}"#.to_string())
                }
            }
            ("GET", "/api/v1/stats") => {
                let conn = db.lock().expect("lock");
                let s: Stats = conn
                    .query_row(
                        "SELECT COUNT(*), COALESCE(SUM(qty),0), COALESCE(SUM(qty*price),0.0) FROM items",
                        [],
                        |r| {
                            Ok(Stats {
                                item_count: r.get(0)?,
                                total_qty: r.get(1)?,
                                total_value: r.get(2)?,
                            })
                        },
                    )
                    .expect("stats");
                (200, "OK", serde_json::to_string(&s).unwrap())
            }
            ("POST", "/api/v1/items") => {
                let ni: NewItem = serde_json::from_slice(&body).expect("json");
                let conn = db.lock().expect("lock");
                conn.execute(
                    "INSERT INTO items (name, qty, price) VALUES (?1, ?2, ?3)",
                    params![ni.name, ni.qty, ni.price],
                )
                .expect("insert");
                let id = conn.last_insert_rowid();
                let row = Item {
                    id,
                    name: ni.name,
                    qty: ni.qty,
                    price: ni.price,
                };
                (201, "Created", serde_json::to_string(&row).unwrap())
            }
            ("GET", "/api/v1/items") => {
                let conn = db.lock().expect("lock");
                let mut stmt = conn
                    .prepare_cached("SELECT id, name, qty, price FROM items ORDER BY id ASC LIMIT 100")
                    .expect("prep");
                let rows: Vec<Item> = stmt
                    .query_map([], |r| {
                        Ok(Item {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            qty: r.get(2)?,
                            price: r.get(3)?,
                        })
                    })
                    .expect("q")
                    .map(|r| r.unwrap())
                    .collect();
                (200, "OK", serde_json::to_string(&rows).unwrap())
            }
            _ => (404, "Not Found", r#"{"error":"not found"}"#.to_string()),
        };

        let ch = if close_conn { "close" } else { "keep-alive" };
        let hdr = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {ch}\r\n\r\n",
            resp.len()
        );
        if stream.write_all(hdr.as_bytes()).is_err() || stream.write_all(resp.as_bytes()).is_err() {
            break;
        }
        if close_conn {
            break;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bind = arg_val(&args, "--bind").unwrap_or("127.0.0.1:8080");
    let db_path = arg_val(&args, "--db").unwrap_or("rust_app.sqlite");
    let conn = Connection::open(db_path).expect("open");
    conn.pragma_update(None, "journal_mode", "WAL").expect("wal");
    conn.pragma_update(None, "synchronous", "NORMAL").expect("sync");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, qty INTEGER NOT NULL, price REAL NOT NULL);",
    )
    .expect("schema");
    let shared = Arc::new(Mutex::new(conn));
    let listener = TcpListener::bind(bind).expect("bind");
    for s in listener.incoming().flatten() {
        let d = Arc::clone(&shared);
        std::thread::spawn(move || handle(s, d));
    }
}
