#!/usr/bin/env python3
"""
Head-to-head benchmark suite for the 5 new practical real-world workloads (`examples/18`..`22`):
  18. Messy CSV -> ZSTD Parquet cleaner & ingest (500k rows, 2% malformed, quoted commas)
  19. Parallel BLAKE3 file-tree hasher & content-addressed deduplicator (64 MB / 64 files, 25% dupes)
  20. Multi-pattern DevSecOps secret & credential scanner (32 MB / 32 files, 5 rules)
  21. Crash-safe BLAKE3-framed WAL KV store (50,000 ops + torn-tail recovery + checksum verify)
  22. Zero-copy DNS + MQTT v3.1.1 wire header classifier (5M packets, 15.5 KB standalone AOT)

Compiles Tektite apps into REAL STANDALONE NATIVE BINARIES via `tektite build --release`
and benchmarks head-to-head against release Rust, Go, and Python (Polars / hashlib / re).
"""

from __future__ import annotations

import json
import pathlib
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEKTITE_BIN = ROOT / "target/release/tektite"
RUST_REF_DIR = ROOT / "benches/compare/rust"


def bench_cmd(
    cmd: list[str], runs: int = 5, expected_rc: int | None = 0
) -> tuple[float, str, int]:
    times = []
    last_out = ""
    last_rc = -1
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True)
        dt = (time.perf_counter() - t0) * 1000.0
        if expected_rc is not None:
            assert (
                r.returncode == expected_rc
            ), f"cmd {cmd} exited {r.returncode} (expected {expected_rc}): {r.stderr}"
        times.append(dt)
        last_out = r.stdout
        last_rc = r.returncode
    return round(statistics.median(times), 2), last_out, last_rc


RUST_DNS_MQTT = r"""
use std::hint::black_box;
fn mqtt_packet_type(b: i64) -> i64 { b / 16 }
fn mqtt_qos(b: i64) -> i64 { (b / 2) % 4 }
fn dns_ok(flags: i64) -> bool { ((flags / 32768) % 2) == 1 && (flags % 16) == 0 }
fn main() {
    let n = black_box(5_000_000i64);
    let mut acc = 0i64;
    for i in 0..n {
        let dns_flags = 32768 + (i % 16);
        if dns_ok(dns_flags) { acc += 3; }
        let mqtt_ctrl = (i * 19) % 256;
        if mqtt_packet_type(mqtt_ctrl) == 3 {
            acc += mqtt_qos(mqtt_ctrl) + 1;
        }
    }
    std::process::exit((acc % 256) as i32);
}
"""

GO_DNS_MQTT = r"""package main
import "os"
func main() {
	var acc int64
	for i := int64(0); i < 5000000; i++ {
		f := 32768 + (i % 16)
		if ((f/32768)%2) == 1 && (f%16) == 0 {
			acc += 3
		}
		c := (i * 19) % 256
		if (c / 16) == 3 {
			acc += ((c / 2) % 4) + 1
		}
	}
	os.Exit(int(acc % 256))
}
"""

PY_DNS_MQTT = r"""import sys
def main():
    acc = 0
    for i in range(5000000):
        f = 32768 + (i % 16)
        if ((f // 32768) % 2) == 1 and (f % 16) == 0:
            acc += 3
        c = (i * 19) % 256
        if (c // 16) == 3:
            acc += ((c // 2) % 4) + 1
    sys.exit(acc % 256)
main()
"""

GO_SECRET_SCAN = r"""package main
import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)
func main() {
	root := os.Args[1]
	pats := []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
		regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,48}`),
		regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),
		regexp.MustCompile(`sk_live_[0-9A-Za-z]{24}`),
	}
	var files []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() { files = append(files, p) }
		return nil
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for _, f := range files {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			b, err := os.ReadFile(path)
			if err != nil { return }
			hits := 0
			for _, line := range strings.Split(string(b), "\n") {
				for _, r := range pats {
					if r.MatchString(line) { hits++; break }
				}
			}
			if hits > 0 { mu.Lock(); total += hits; mu.Unlock() }
		}(f)
	}
	wg.Wait()
	fmt.Printf("{\"total_findings\":%d}\n", total)
}
"""

GO_DEDUP_HASH = r"""package main
import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)
func main() {
	root := os.Args[1]
	var files []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() { files = append(files, p) }
		return nil
	})
	type res struct { sum [32]byte; sz int64 }
	out := make([]res, len(files))
	var wg sync.WaitGroup
	for i, f := range files {
		wg.Add(1)
		go func(idx int, path string) {
			defer wg.Done()
			b, _ := os.ReadFile(path)
			out[idx] = res{sum: sha256.Sum256(b), sz: int64(len(b))}
		}(i, f)
	}
	wg.Wait()
	seen := make(map[[32]byte]struct{}, len(files))
	dupes := 0
	for _, r := range out {
		if _, ok := seen[r.sum]; ok { dupes++ } else { seen[r.sum] = struct{}{} }
	}
	fmt.Printf("{\"files_hashed\":%d,\"duplicate_files\":%d}\n", len(files), dupes)
}
"""

GO_WAL_KV = r"""package main
import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
)
const magic = uint32(0x544B574C)
func csum64(op byte, klen, vlen uint32, k, v []byte) uint64 {
	h := sha256.New()
	var b [9]byte
	b[0] = op
	binary.LittleEndian.PutUint32(b[1:5], klen)
	binary.LittleEndian.PutUint32(b[5:9], vlen)
	h.Write(b[:])
	h.Write(k)
	h.Write(v)
	s := h.Sum(nil)
	return binary.LittleEndian.Uint64(s[:8])
}
func main() {
	path := os.Args[1]
	ops, _ := strconv.Atoi(os.Args[2])
	f, _ := os.Create(path)
	w := bufio.NewWriterSize(f, 256*1024)
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], magic)
	for i := 0; i < ops; i++ {
		kid := i % (ops / 2)
		op := byte(1)
		if i%10 == 9 { op = 2 }
		k := []byte("key:" + strconv.Itoa(kid))
		var v []byte
		if op == 1 { v = []byte("val:" + strconv.Itoa(i*31+7)) }
		cs := csum64(op, uint32(len(k)), uint32(len(v)), k, v)
		hdr[4] = op
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(k)))
		binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(v)))
		binary.LittleEndian.PutUint64(hdr[16:24], cs)
		w.Write(hdr[:]); w.Write(k); w.Write(v)
	}
	w.Flush(); f.Close()
	data, _ := os.ReadFile(path)
	kv := make(map[string][]byte, ops/2)
	off, rec := 0, 0
	for off+24 <= len(data) {
		if binary.LittleEndian.Uint32(data[off:off+4]) != magic { break }
		op := data[off+4]
		kl := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
		vl := int(binary.LittleEndian.Uint32(data[off+12 : off+16]))
		exp := binary.LittleEndian.Uint64(data[off+16 : off+24])
		end := off + 24 + kl + vl
		if end > len(data) { break }
		k := data[off+24 : off+24+kl]
		v := data[off+24+kl : end]
		if csum64(op, uint32(kl), uint32(vl), k, v) != exp { break }
		if op == 1 { kv[string(k)] = v } else { delete(kv, string(k)) }
		rec++; off = end
	}
	fmt.Printf("{\"frames_recovered\":%d,\"live_keys\":%d}\n", rec, len(kv))
}
"""

PY_CSV = r"""import json, sys, polars as pl
inp, outp, min_px = sys.argv[1], sys.argv[2], float(sys.argv[3])
df = pl.read_csv(
    inp,
    schema_overrides={"ts": pl.Int64, "symbol": pl.Utf8, "venue": pl.Utf8, "px": pl.Float64, "qty": pl.UInt32},
    ignore_errors=True,
)
clean = df.drop_nulls(["px", "qty"]).filter(pl.col("px") >= min_px)
clean.write_parquet(outp, compression="zstd")
print(json.dumps({"rows_valid": clean.height}))
"""

PY_DEDUP = r"""import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
seen = set()
dupes = 0
files = sorted(p for p in root.rglob("*") if p.is_file())
for p in files:
    d = hashlib.blake2b(p.read_bytes(), digest_size=32).digest()
    if d in seen: dupes += 1
    else: seen.add(d)
print(json.dumps({"files_hashed": len(files), "duplicate_files": dupes}))
"""

PY_SECRET = r"""import json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
rx = re.compile(
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[0-9A-Za-z-]{10,48}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|sk_live_[0-9A-Za-z]{24}"
)
total = 0
for p in sorted(root.rglob("*")):
    if not p.is_file(): continue
    txt = p.read_text(errors="ignore")
    if rx.search(txt):
        for line in txt.splitlines():
            if rx.search(line): total += 1
print(json.dumps({"total_findings": total}))
"""

PY_WAL = r"""import hashlib, json, struct, sys
path, ops = sys.argv[1], int(sys.argv[2])
MAGIC = 0x544B574C
buf = bytearray()
for i in range(ops):
    kid = i % (ops // 2)
    op = 2 if (i % 10 == 9) else 1
    k = f"key:{kid}".encode()
    v = f"val:{i*31+7}".encode() if op == 1 else b""
    h = hashlib.blake2b(struct.pack("<BII", op, len(k), len(v)) + k + v, digest_size=8).digest()
    cs = struct.unpack("<Q", h)[0]
    buf += struct.pack("<IB3xIIQ", MAGIC, op, len(k), len(v), cs) + k + v
with open(path, "wb") as f:
    f.write(buf)
data = open(path, "rb").read()
kv = {}
off, rec = 0, 0
while off + 24 <= len(data):
    mg, op, kl, vl, exp = struct.unpack_from("<IB3xIIQ", data, off)
    if mg != MAGIC: break
    end = off + 24 + kl + vl
    if end > len(data): break
    k = data[off+24:off+24+kl]
    v = data[off+24+kl:end]
    cs = struct.unpack("<Q", hashlib.blake2b(struct.pack("<BII", op, kl, vl) + k + v, digest_size=8).digest())[0]
    if cs != exp: break
    if op == 1: kv[k] = v
    else: kv.pop(k, None)
    rec += 1; off = end
print(json.dumps({"frames_recovered": rec, "live_keys": len(kv)}))
"""


def main() -> None:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="tektite_practical_bench_"))
    try:
        # 1. Build standalone native release binaries for ALL 5 new Tektite examples!
        tk_bins = {}
        for name in [
            "18_csv_to_parquet",
            "19_blake3_dedup_hasher",
            "20_secret_scanner",
            "21_wal_kv_dst",
            "22_dns_mqtt_wire",
        ]:
            out = tmp / f"{name}_tek"
            subprocess.run(
                [
                    str(TEKTITE_BIN),
                    "build",
                    "--release",
                    str(ROOT / f"examples/{name}.tek"),
                    "-o",
                    str(out),
                ],
                check=True,
                capture_output=True,
            )
            tk_bins[name] = out

        # Build Go & Rust standalone counterparts
        go_dns = tmp / "go_dns_mqtt"
        go_sec = tmp / "go_secret"
        go_ded = tmp / "go_dedup"
        go_wal = tmp / "go_wal"
        for out, src in [
            (go_dns, GO_DNS_MQTT),
            (go_sec, GO_SECRET_SCAN),
            (go_ded, GO_DEDUP_HASH),
            (go_wal, GO_WAL_KV),
        ]:
            p = out.with_suffix(".go")
            p.write_text(src)
            subprocess.run(
                ["go", "build", "-o", str(out), str(p)], check=True, capture_output=True
            )

        rs_dns = tmp / "rs_dns_mqtt"
        rs_dns.with_suffix(".rs").write_text(RUST_DNS_MQTT)
        subprocess.run(
            ["rustc", "-O", str(rs_dns.with_suffix(".rs")), "-o", str(rs_dns)],
            check=True,
            capture_output=True,
        )

        # Build Rust cargo benchmarks (using existing Cargo.toml in benches/compare/rust)
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--manifest-path",
                str(RUST_REF_DIR / "Cargo.toml"),
            ],
            check=True,
            capture_output=True,
        )
        rust_bin_dir = RUST_REF_DIR / "target/release"

        py_csv = tmp / "csv.py"
        py_csv.write_text(PY_CSV)
        py_ded = tmp / "dedup.py"
        py_ded.write_text(PY_DEDUP)
        py_sec = tmp / "secret.py"
        py_sec.write_text(PY_SECRET)
        py_wal = tmp / "wal.py"
        py_wal.write_text(PY_WAL)
        py_dns = tmp / "dns.py"
        py_dns.write_text(PY_DNS_MQTT)

        results = {}

        # -------- 18. Messy CSV -> ZSTD Parquet (500k rows) --------
        dirty_csv = tmp / "dirty_500k.csv"
        subprocess.run(
            [
                str(tk_bins["18_csv_to_parquet"]),
                "--generate-rows=500000",
                f"--output={dirty_csv}",
            ],
            check=True,
            capture_output=True,
        )
        tk_ms, tk_out, _ = bench_cmd(
            [
                str(tk_bins["18_csv_to_parquet"]),
                f"--input={dirty_csv}",
                f"--output={tmp}/tk.pq",
                "--min-px=100.0",
            ],
            runs=3,
        )
        tk_rows = json.loads(tk_out.strip())["rows_valid"]
        py_ms, py_out, _ = bench_cmd(
            ["python3", str(py_csv), str(dirty_csv), f"{tmp}/py.pq", "100.0"], runs=3
        )
        py_rows = json.loads(py_out.strip())["rows_valid"]
        rs_ms, rs_out, _ = bench_cmd(
            [
                str(rust_bin_dir / "rust_csv_ingest"),
                str(dirty_csv),
                f"{tmp}/rs.pq",
                "100.0",
            ],
            runs=3,
        )
        rs_rows = json.loads(rs_out.strip())["rows_valid"]
        assert (
            tk_rows == py_rows == rs_rows
        ), f"CSV rows mismatch: tk={tk_rows}, rs={rs_rows}, py={py_rows}"
        results["18_messy_csv_to_parquet_500k"] = {
            "Tektite (AOT)": {"median_ms": tk_ms, "rows_valid": tk_rows},
            "Rust": {"median_ms": rs_ms, "rows_valid": rs_rows},
            "Python (Polars)": {"median_ms": py_ms, "rows_valid": py_rows},
        }

        # -------- 19. Parallel BLAKE3 File-Tree Hasher & Dedup (64 MB / 64 files) --------
        dedup_dir = tmp / "dedup_64m"
        subprocess.run(
            [
                str(tk_bins["19_blake3_dedup_hasher"]),
                f"--root={dedup_dir}",
                "--generate-files=64",
                "--bytes-each=1048576",
            ],
            check=True,
            capture_output=True,
        )
        tk_ms, tk_out, _ = bench_cmd(
            [str(tk_bins["19_blake3_dedup_hasher"]), f"--root={dedup_dir}"], runs=3
        )
        rs_ms, rs_out, _ = bench_cmd(
            [str(rust_bin_dir / "rust_dedup_hash"), str(dedup_dir)], runs=3
        )
        go_ms, go_out, _ = bench_cmd([str(go_ded), str(dedup_dir)], runs=3)
        py_ms, py_out, _ = bench_cmd(["python3", str(py_ded), str(dedup_dir)], runs=3)
        tk_d = json.loads(tk_out.strip())["duplicate_files"]
        assert (
            tk_d
            == json.loads(rs_out.strip())["duplicate_files"]
            == json.loads(go_out.strip())["duplicate_files"]
            == json.loads(py_out.strip())["duplicate_files"]
        )
        results["19_blake3_dedup_hasher_64mb"] = {
            "Tektite (AOT)": {"median_ms": tk_ms, "duplicates": tk_d},
            "Rust": {"median_ms": rs_ms, "duplicates": tk_d},
            "Go (sha256)": {"median_ms": go_ms, "duplicates": tk_d},
            "Python (blake2b)": {"median_ms": py_ms, "duplicates": tk_d},
        }

        # -------- 20. Multi-Pattern Secret Scanner (32 MB / 32 files, 5 rules) --------
        sec_dir = tmp / "secrets_32m"
        subprocess.run(
            [
                str(tk_bins["20_secret_scanner"]),
                f"--root={sec_dir}",
                "--generate-files=32",
                "--bytes-each=1048576",
            ],
            check=True,
            capture_output=True,
        )
        tk_ms, tk_out, _ = bench_cmd(
            [str(tk_bins["20_secret_scanner"]), f"--root={sec_dir}"], runs=3
        )
        rs_ms, rs_out, _ = bench_cmd(
            [str(rust_bin_dir / "rust_secret_scan"), str(sec_dir)], runs=3
        )
        go_ms, go_out, _ = bench_cmd([str(go_sec), str(sec_dir)], runs=3)
        py_ms, py_out, _ = bench_cmd(["python3", str(py_sec), str(sec_dir)], runs=3)
        tk_f = json.loads(tk_out.strip())["total_findings"]
        assert (
            tk_f
            == json.loads(rs_out.strip())["total_findings"]
            == json.loads(go_out.strip())["total_findings"]
            == json.loads(py_out.strip())["total_findings"]
        )
        results["20_secret_scanner_32mb"] = {
            "Tektite (AOT)": {"median_ms": tk_ms, "findings": tk_f},
            "Rust": {"median_ms": rs_ms, "findings": tk_f},
            "Go": {"median_ms": go_ms, "findings": tk_f},
            "Python": {"median_ms": py_ms, "findings": tk_f},
        }

        # -------- 21. Crash-Safe Framed WAL KV Cycle (50,000 ops + checksum verify) --------
        tk_ms, tk_out, _ = bench_cmd(
            [str(tk_bins["21_wal_kv_dst"]), f"--wal={tmp}/tk.wal", "--ops=50000"],
            runs=3,
        )
        rs_ms, rs_out, _ = bench_cmd(
            [str(rust_bin_dir / "rust_wal_kv"), f"{tmp}/rs.wal", "50000"], runs=3
        )
        go_ms, go_out, _ = bench_cmd([str(go_wal), f"{tmp}/go.wal", "50000"], runs=3)
        py_ms, py_out, _ = bench_cmd(
            ["python3", str(py_wal), f"{tmp}/py.wal", "50000"], runs=3
        )
        tk_k = json.loads(tk_out.strip())["live_keys"]
        assert (
            tk_k
            == json.loads(rs_out.strip())["live_keys"]
            == json.loads(go_out.strip())["live_keys"]
            == json.loads(py_out.strip())["live_keys"]
        )
        results["21_wal_kv_50k_ops"] = {
            "Tektite (AOT)": {"median_ms": tk_ms, "live_keys": tk_k},
            "Rust": {"median_ms": rs_ms, "live_keys": tk_k},
            "Go": {"median_ms": go_ms, "live_keys": tk_k},
            "Python": {"median_ms": py_ms, "live_keys": tk_k},
        }

        # -------- 22. Zero-Copy DNS + MQTT Wire Header Classifier (5M packets) --------
        tk_ms, _, tk_rc = bench_cmd(
            [str(tk_bins["22_dns_mqtt_wire"])], runs=9, expected_rc=None
        )
        rs_ms, _, rs_rc = bench_cmd([str(rs_dns)], runs=9, expected_rc=None)
        go_ms, _, go_rc = bench_cmd([str(go_dns)], runs=9, expected_rc=None)
        py_ms, _, py_rc = bench_cmd(["python3", str(py_dns)], runs=3, expected_rc=None)
        assert (
            tk_rc == rs_rc == go_rc == py_rc
        ), f"DNS/MQTT rc mismatch: {tk_rc} {rs_rc} {go_rc} {py_rc}"
        results["22_dns_mqtt_wire_5m"] = {
            "exit_code": tk_rc,
            "Tektite (15.5 KB AOT)": {"median_ms": tk_ms},
            "Rust (rustc -O)": {"median_ms": rs_ms},
            "Go": {"median_ms": go_ms},
            "Python": {"median_ms": py_ms},
        }

        print(json.dumps(results, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
