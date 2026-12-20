#!/usr/bin/env python3
"""Python counterpart for examples/04_sqlite_webserver.tek (ThreadingHTTPServer + sqlite3 WAL)."""

import argparse, json, sqlite3, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


def make_handler(conn: sqlite3.Connection, lock: threading.Lock):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            return

        def _send(self, code: int, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/healthz":
                self._send(200, b'{"status":"ok"}')
            elif path == "/readyz":
                with lock:
                    ok = conn.execute("SELECT 1").fetchone()[0] == 1
                self._send(200 if ok else 503, b'{"ready":true,"db":"sqlite"}')
            elif path == "/api/v1/stats":
                with lock:
                    c, q, v = conn.execute(
                        "SELECT COUNT(*), COALESCE(SUM(qty),0), COALESCE(SUM(qty*price),0.0) FROM items"
                    ).fetchone()
                self._send(
                    200,
                    json.dumps(
                        {"item_count": c, "total_qty": q, "total_value": v}
                    ).encode(),
                )
            elif path == "/api/v1/items":
                with lock:
                    rows = conn.execute(
                        "SELECT id, name, qty, price FROM items ORDER BY id ASC LIMIT 100"
                    ).fetchall()
                body = json.dumps(
                    [
                        {"id": r[0], "name": r[1], "qty": r[2], "price": r[3]}
                        for r in rows
                    ]
                ).encode()
                self._send(200, body)
            elif path.startswith("/api/v1/items/"):
                item_id = int(path.removeprefix("/api/v1/items/"))
                with lock:
                    r = conn.execute(
                        "SELECT id, name, qty, price FROM items WHERE id = ?",
                        (item_id,),
                    ).fetchone()
                if r is None:
                    self._send(404, b'{"error":"not found"}')
                else:
                    self._send(
                        200,
                        json.dumps(
                            {"id": r[0], "name": r[1], "qty": r[2], "price": r[3]}
                        ).encode(),
                    )
            else:
                self._send(404, b'{"error":"route not found"}')

        def do_POST(self):
            if self.path != "/api/v1/items":
                self._send(404, b'{"error":"route not found"}')
                return
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length))
            with lock:
                cur = conn.execute(
                    "INSERT INTO items (name, qty, price) VALUES (?, ?, ?)",
                    (data["name"], int(data["qty"]), float(data["price"])),
                )
                conn.commit()
                new_id = cur.lastrowid
            body = json.dumps(
                {
                    "id": new_id,
                    "name": data["name"],
                    "qty": int(data["qty"]),
                    "price": float(data["price"]),
                }
            ).encode()
            self._send(201, body)

    return Handler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="127.0.0.1:8080")
    p.add_argument("--db", default="py_app.sqlite")
    args = p.parse_args()
    host, port = args.bind.rsplit(":", 1)

    conn = sqlite3.connect(args.db, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, qty INTEGER NOT NULL, price REAL NOT NULL);"
    )
    conn.commit()

    srv = ThreadingHTTPServer((host, int(port)), make_handler(conn, threading.Lock()))
    srv.serve_forever()


if __name__ == "__main__":
    main()
