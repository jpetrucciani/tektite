#!/usr/bin/env python3
"""
Real-world full-runtime & multi-threaded cross-language benchmark suite (`v0.3.1+`):
Compares Tektite (`target/release/tektite build --release`) head-to-head against
fat-LTO Rust, Go, and Python (3.14 + Polars) across 5 production-grade workloads:

  1. Bytecode VM Dispatch (5M steps, 16-opcode `const` jump table, `inout Heap` arrays + ByteBuf arena, RuntimeTier::Full)
  2. Full-Runtime String + Linear-Time Regex Log Pipeline (50k log lines: trim/lower/count/replace/split/sbuf + regex)
  3. SQLite WAL Prepared Ingest (10k rows) + 100 Parameterized JSON Queries (Example 62 pattern)
  4. Loopback Pipelined TCP Protocol Server (RESP2, 64,000 cmds, pipe=64, Example 64)
  5. Multi-Threaded 1M-Row Parallel Columnar Analytics (4-thread transform+groupby & 1M exact sort, Example 65)

Run:
  python3 benches/compare/bench_realworld_full.py
"""

from __future__ import annotations

import json
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEKTITE_BIN = ROOT / "target/release/tektite"
RUST_REF_DIR = ROOT / "benches/compare/rust"


def run_checked(cmd: list[str], cwd: pathlib.Path | None = None) -> str:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(
            f"cmd failed ({r.returncode}): {cmd}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
        )
    return r.stdout.strip()


def median_ms(fn, runs: int = 5) -> float:
    vals = []
    # 1 warmup
    fn()
    for _ in range(runs):
        vals.append(fn())
    return statistics.median(vals)


# ---------------- Tektite benchmark sources ----------------

TEK_VM_SRC = r"""
pub const OP_0: i64 = 0
pub const OP_1: i64 = 1
pub const OP_2: i64 = 2
pub const OP_3: i64 = 3
pub const OP_4: i64 = 4
pub const OP_5: i64 = 5
pub const OP_6: i64 = 6
pub const OP_7: i64 = 7
pub const OP_8: i64 = 8
pub const OP_9: i64 = 9
pub const OP_10: i64 = 10
pub const OP_11: i64 = 11
pub const OP_12: i64 = 12
pub const OP_13: i64 = 13
pub const OP_14: i64 = 14
pub const OP_15: i64 = 15

struct Heap {
    kinds: i64
    a: i64
    b: i64
    arena: i64
}

fn vm_run(inout h: Heap, code0: i64, code1: i64, iters: i64) -> i64 {
    var code = code0
    var regs = arr_new(16)
    for i in 0..16 {
        let _ = arr_push(regs, i + 1)
    }
    var acc: i64 = 0
    var pc: i64 = 0
    var step: i64 = 0
    while step < iters {
        let op = arr_get(code, pc)
        match op {
            OP_0 => {
                let z = arr_get(regs, 0) + arr_get(regs, 1)
                let _ = arr_set(regs, 0, z)
                acc = acc + arr_get(h.kinds, z & 255)
            }
            OP_1 => {
                let z = arr_get(regs, 1) ^ arr_get(regs, 2)
                let _ = arr_set(regs, 1, z)
                acc = acc + arr_get(h.a, z & 255)
            }
            OP_2 => {
                let z = arr_get(regs, 2) + arr_get(regs, 3) + 1
                let _ = arr_set(regs, 2, z)
                acc = acc + arr_get(h.b, z & 255)
            }
            OP_3 => {
                let z = ((arr_get(regs, 3) + 7) * 3) ^ 19
                let _ = arr_set(regs, 3, z & 65535)
                acc = acc + buf_get(h.arena, z & 255)
            }
            OP_4 => {
                let z = arr_get(regs, 4) + (arr_get(regs, 0) & 1023)
                let _ = arr_set(regs, 4, z)
                acc = acc + arr_get(h.kinds, z & 255)
            }
            OP_5 => {
                let z = arr_get(regs, 5) - (arr_get(regs, 1) & 511)
                let _ = arr_set(regs, 5, z)
                acc = acc + arr_get(h.a, z & 255)
            }
            OP_6 => {
                let z = arr_get(regs, 6) + (arr_get(regs, 2) & 255)
                let _ = arr_set(regs, 6, z)
                acc = acc + arr_get(h.b, z & 255)
            }
            OP_7 => {
                let z = arr_get(regs, 7) ^ (arr_get(regs, 3) & 4095)
                let _ = arr_set(regs, 7, z)
                acc = acc + buf_get(h.arena, z & 255)
            }
            OP_8 => {
                code = code1
                let _ = arr_set(regs, 8, acc & 1023)
            }
            OP_9 => {
                code = code0
                let _ = arr_set(regs, 9, acc & 1023)
            }
            OP_10 => {
                let z = arr_get(regs, 8) + arr_get(regs, 9) + 11
                let _ = arr_set(regs, 10, z)
                acc = acc + arr_get(h.kinds, z & 255)
            }
            OP_11 => {
                let z = arr_get(regs, 10) ^ arr_get(regs, 4)
                let _ = arr_set(regs, 11, z)
                acc = acc + arr_get(h.a, z & 255)
            }
            OP_12 => {
                let z = arr_get(regs, 11) + (arr_get(regs, 5) & 255)
                let _ = arr_set(regs, 12, z)
                acc = acc + arr_get(h.b, z & 255)
            }
            OP_13 => {
                let z = arr_get(regs, 12) + (arr_get(regs, 6) & 127)
                let _ = arr_set(regs, 13, z)
                acc = acc + buf_get(h.arena, z & 255)
            }
            OP_14 => {
                let z = arr_get(regs, 13) ^ arr_get(regs, 7)
                let _ = arr_set(regs, 14, z)
                acc = acc + (z & 255)
            }
            OP_15 => {
                let z = arr_get(regs, 14) + (arr_get(regs, 15) & 63)
                let _ = arr_set(regs, 15, z)
                acc = acc + (z & 511)
            }
            _ => {
                acc = acc + arr_get(regs, 0)
            }
        }
        pc = (pc + 1) & 63
        step = step + 1
    }
    let _ = arr_free(regs)
    return acc
}

pub fn main() -> i64 {
    // Force RuntimeTier::Full (same tier as snek)
    let db = sqlite_open_str(":memory:")
    let _ = sqlite_close(db)

    let kinds = arr_new(256)
    let a = arr_new(256)
    let b = arr_new(256)
    let arena = buf_new(256)
    let c0 = arr_new(64)
    let c1 = arr_new(64)
    for i in 0..256 {
        let _ = arr_push(kinds, i * 3 + 1)
        let _ = arr_push(a, i * 5 + 2)
        let _ = arr_push(b, i * 7 + 3)
        let _ = buf_push(arena, (i * 13 + 7) & 255)
    }
    for i in 0..64 {
        let _ = arr_push(c0, i % 16)
        let _ = arr_push(c1, (i + 5) % 16)
    }
    var h = Heap { kinds: kinds, a: a, b: b, arena: arena }
    let t0 = time_mono_us()
    let acc = vm_run(inout h, c0, c1, 5000000)
    let dt = time_mono_us() - t0
    let _ = stdout_write(f"{{\"acc\":{acc},\"us\":{dt}}}\n")
    let _ = arr_free(kinds)
    let _ = arr_free(a)
    let _ = arr_free(b)
    let _ = buf_free(arena)
    let _ = arr_free(c0)
    let _ = arr_free(c1)
    return 0
}
"""

TEK_STR_REGEX_SRC = r"""
import std::regex

pub fn main() -> i64 {
    let re = regex.compile("svc=([a-z]+)\\s+lat=([0-9]+)\\s+code=([0-9]+)")
    let lines = svec_new()
    let _ = svec_push(lines, "  2026-12-24 INFO svc=api lat=142 code=200 msg=ok-ok-ok  ")
    let _ = svec_push(lines, "  2026-12-24 WARN svc=auth lat=389 code=429 msg=retry-ok  ")
    let _ = svec_push(lines, "  2026-12-24 ERROR svc=edge lat=912 code=503 msg=timeout-err  ")
    let _ = svec_push(lines, "  2026-12-24 INFO svc=billing lat=55 code=200 msg=charged-ok  ")

    let t0 = time_mono_us()
    var total: i64 = 0
    for i in 0..50000 {
        let raw = svec_get(lines, i & 3)
        let tr = str_trim(raw)
        let lo = str_to_lower(tr)
        let cnt = str_count(lo, "ok")
        let rep = str_replace(lo, "code=", "st=")
        let svc_tok = str_split_get(rep, " ", 2)
        let bnd = regex.find_bounds(re, tr, 0)
        let m_len = if bnd >= 0 { (bnd & 4294967295) - (bnd >> 32) } else { 0 }
        let _ = sbuf_begin()
        let _ = sbuf_push_str(svc_tok)
        let _ = sbuf_push_str(":")
        let _ = sbuf_push_i64(cnt)
        let _ = sbuf_push_str(":")
        let _ = sbuf_push_i64(m_len)
        let out = sbuf_finish()
        total = total + str_len(out)
    }
    let dt = time_mono_us() - t0
    let _ = stdout_write(f"{{\"total\":{total},\"us\":{dt}}}\n")
    let _ = regex.free(re)
    let _ = svec_free(lines)
    return 0
}
"""

TEK_SQLITE_SRC = r"""
pub fn svc_for(i: i64) -> Str {
    return match i & 7 {
        0 => "api", 1 => "auth", 2 => "billing", 3 => "edge",
        4 => "ingest", 5 => "search", 6 => "storage", _ => "worker",
    }
}

pub fn main() -> i64 {
    let db = sqlite_open_str(":memory:")
    let _ = sqlite_exec_str(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, level TEXT NOT NULL, service TEXT NOT NULL, latency INTEGER NOT NULL, msg TEXT NOT NULL); CREATE INDEX idx_logs_svc_lvl ON logs(service, level, id DESC);")
    let t0 = time_mono_us()
    let _ = sqlite_exec_str(db, "BEGIN TRANSACTION")
    let ins = sqlite_prepare(db, "INSERT INTO logs (ts, level, service, latency, msg) VALUES (?1, ?2, ?3, ?4, ?5)")
    var seed: i64 = 1337
    for i in 0..10000 {
        seed = (seed * 1103515245 + 12345) & 2147483647
        let svc = svc_for(i)
        let lvl = if (i & 31) == 0 { "ERROR" } else if (i & 7) == 0 { "WARN" } else { "INFO" }
        let lat = 5 + ((seed >> 8) % 600)
        let msg = f"{svc} req={i} {lvl}"
        let _ = sqlite_bind_i64(ins, 1, 1760000000 + i)
        let _ = sqlite_bind_str(ins, 2, lvl)
        let _ = sqlite_bind_str(ins, 3, svc)
        let _ = sqlite_bind_i64(ins, 4, lat)
        let _ = sqlite_bind_str(ins, 5, msg)
        let _ = sqlite_step(ins)
        let _ = sqlite_reset(ins)
    }
    let _ = sqlite_finalize(ins)
    let _ = sqlite_exec_str(db, "COMMIT")
    let q = sqlite_prepare(db, "SELECT id, ts, level, service, latency, msg FROM logs WHERE service = ?1 AND level = ?2 ORDER BY id DESC LIMIT ?3")
    var json_bytes: i64 = 0
    for qi in 0..100 {
        let _ = sqlite_bind_str(q, 1, svc_for(qi))
        let _ = sqlite_bind_str(q, 2, "ERROR")
        let _ = sqlite_bind_i64(q, 3, 50)
        json_bytes = json_bytes + str_len(sqlite_stmt_query_json(q))
        let _ = sqlite_reset(q)
    }
    let _ = sqlite_finalize(q)
    let dt = time_mono_us() - t0
    let _ = sqlite_close(db)
    let _ = stdout_write(f"{{\"json_bytes\":{json_bytes},\"us\":{dt}}}\n")
    return 0
}
"""

# ---------------- Go benchmark source ----------------

GO_SRC = r"""package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func benchVM() {
	kinds := make([]int64, 256)
	a := make([]int64, 256)
	b := make([]int64, 256)
	arena := make([]byte, 256)
	for i := 0; i < 256; i++ {
		kinds[i] = int64(i)*3 + 1
		a[i] = int64(i)*5 + 2
		b[i] = int64(i)*7 + 3
		arena[i] = byte((i*13 + 7) & 255)
	}
	c0 := make([]int64, 64)
	c1 := make([]int64, 64)
	for i := 0; i < 64; i++ {
		c0[i] = int64(i % 16)
		c1[i] = int64((i + 5) % 16)
	}
	regs := make([]int64, 16)
	for i := 0; i < 16; i++ {
		regs[i] = int64(i + 1)
	}
	code := c0
	var acc int64
	pc := 0
	t0 := time.Now()
	for step := 0; step < 5000000; step++ {
		op := code[pc]
		switch op {
		case 0:
			z := regs[0] + regs[1]
			regs[0] = z
			acc += kinds[z&255]
		case 1:
			z := regs[1] ^ regs[2]
			regs[1] = z
			acc += a[z&255]
		case 2:
			z := regs[2] + regs[3] + 1
			regs[2] = z
			acc += b[z&255]
		case 3:
			z := ((regs[3] + 7) * 3) ^ 19
			regs[3] = z & 65535
			acc += int64(arena[z&255])
		case 4:
			z := regs[4] + (regs[0] & 1023)
			regs[4] = z
			acc += kinds[z&255]
		case 5:
			z := regs[5] - (regs[1] & 511)
			regs[5] = z
			acc += a[z&255]
		case 6:
			z := regs[6] + (regs[2] & 255)
			regs[6] = z
			acc += b[z&255]
		case 7:
			z := regs[7] ^ (regs[3] & 4095)
			regs[7] = z
			acc += int64(arena[z&255])
		case 8:
			code = c1
			regs[8] = acc & 1023
		case 9:
			code = c0
			regs[9] = acc & 1023
		case 10:
			z := regs[8] + regs[9] + 11
			regs[10] = z
			acc += kinds[z&255]
		case 11:
			z := regs[10] ^ regs[4]
			regs[11] = z
			acc += a[z&255]
		case 12:
			z := regs[11] + (regs[5] & 255)
			regs[12] = z
			acc += b[z&255]
		case 13:
			z := regs[12] + (regs[6] & 127)
			regs[13] = z
			acc += int64(arena[z&255])
		case 14:
			z := regs[13] ^ regs[7]
			regs[14] = z
			acc += z & 255
		case 15:
			z := regs[14] + (regs[15] & 63)
			regs[15] = z
			acc += z & 511
		default:
			acc += regs[0]
		}
		pc = (pc + 1) & 63
	}
	fmt.Printf("{\"acc\":%d,\"us\":%d}\n", acc, time.Since(t0).Microseconds())
}

func benchStrRegex() {
	re := regexp.MustCompile(`svc=([a-z]+)\s+lat=([0-9]+)\s+code=([0-9]+)`)
	lines := [4]string{
		"  2026-12-24 INFO svc=api lat=142 code=200 msg=ok-ok-ok  ",
		"  2026-12-24 WARN svc=auth lat=389 code=429 msg=retry-ok  ",
		"  2026-12-24 ERROR svc=edge lat=912 code=503 msg=timeout-err  ",
		"  2026-12-24 INFO svc=billing lat=55 code=200 msg=charged-ok  ",
	}
	t0 := time.Now()
	var total int64
	var sb strings.Builder
	for i := 0; i < 50000; i++ {
		tr := strings.TrimSpace(lines[i&3])
		lo := strings.ToLower(tr)
		cnt := strings.Count(lo, "ok")
		rep := strings.ReplaceAll(lo, "code=", "st=")
		parts := strings.Split(rep, " ")
		svcTok := ""
		if len(parts) > 2 {
			svcTok = parts[2]
		}
		loc := re.FindStringIndex(tr)
		mLen := 0
		if loc != nil {
			mLen = loc[1] - loc[0]
		}
		sb.Reset()
		sb.WriteString(svcTok)
		sb.WriteByte(':')
		sb.WriteString(strconv.Itoa(cnt))
		sb.WriteByte(':')
		sb.WriteString(strconv.Itoa(mLen))
		total += int64(sb.Len())
	}
	fmt.Printf("{\"total\":%d,\"us\":%d}\n", total, time.Since(t0).Microseconds())
}

func parseRespInt(buf []byte, pos int) (int, int, bool) {
	i := pos
	acc := 0
	digits := 0
	for i < len(buf) {
		ch := buf[i]
		if ch == '\r' {
			if i+1 >= len(buf) || buf[i+1] != '\n' || digits == 0 {
				return 0, 0, false
			}
			return acc, i + 2, true
		}
		if ch < '0' || ch > '9' {
			return 0, 0, false
		}
		acc = acc*10 + int(ch-'0')
		digits++
		i++
	}
	return 0, 0, false
}

func benchRespTCP() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	srvDone := make(chan int64, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvDone <- 0
			return
		}
		defer conn.Close()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		kv := make(map[string]string, 64)
		rbuf := make([]byte, 0, 65536)
		out := make([]byte, 0, 65536)
		tmp := make([]byte, 32768)
		var cmds int64
		for {
			n, err := conn.Read(tmp)
			if n <= 0 || err != nil {
				break
			}
			rbuf = append(rbuf, tmp[:n]...)
			out = out[:0]
			pos := 0
			quit := false
			for pos < len(rbuf) {
				if rbuf[pos] != '*' {
					break
				}
				argc, cur, ok := parseRespInt(rbuf, pos+1)
				if !ok {
					break
				}
				offs := make([]int, argc)
				lens := make([]int, argc)
				inc := false
				for ai := 0; ai < argc; ai++ {
					if cur >= len(rbuf) || rbuf[cur] != '$' {
						inc = true
						break
					}
					bl, nx, ok := parseRespInt(rbuf, cur+1)
					if !ok || nx+bl+2 > len(rbuf) {
						inc = true
						break
					}
					offs[ai] = nx
					lens[ai] = bl
					cur = nx + bl + 2
				}
				if inc {
					break
				}
				cmd := rbuf[offs[0] : offs[0]+lens[0]]
				if bytes.EqualFold(cmd, []byte("PING")) {
					out = append(out, "+PONG\r\n"...)
				} else if bytes.EqualFold(cmd, []byte("SET")) && argc >= 3 {
					k := string(rbuf[offs[1] : offs[1]+lens[1]])
					v := string(rbuf[offs[2] : offs[2]+lens[2]])
					kv[k] = v
					out = append(out, "+OK\r\n"...)
				} else if bytes.EqualFold(cmd, []byte("GET")) && argc == 2 {
					k := string(rbuf[offs[1] : offs[1]+lens[1]])
					if v, ok := kv[k]; ok {
						out = append(out, '$')
						out = strconv.AppendInt(out, int64(len(v)), 10)
						out = append(out, "\r\n"...)
						out = append(out, v...)
						out = append(out, "\r\n"...)
					} else {
						out = append(out, "$-1\r\n"...)
					}
				} else if bytes.EqualFold(cmd, []byte("INCR")) && argc == 2 {
					k := string(rbuf[offs[1] : offs[1]+lens[1]])
					nv, _ := strconv.ParseInt(kv[k], 10, 64)
					nv++
					kv[k] = strconv.FormatInt(nv, 10)
					out = append(out, ':')
					out = strconv.AppendInt(out, nv, 10)
					out = append(out, "\r\n"...)
				} else if bytes.EqualFold(cmd, []byte("QUIT")) {
					out = append(out, "+OK\r\n"...)
					pos = cur
					quit = true
					break
				}
				pos = cur
				cmds++
			}
			if pos == len(rbuf) {
				rbuf = rbuf[:0]
			} else if pos > 0 {
				copy(rbuf, rbuf[pos:])
				rbuf = rbuf[:len(rbuf)-pos]
			}
			if len(out) > 0 {
				if _, err := conn.Write(out); err != nil {
					break
				}
			}
			if quit {
				break
			}
		}
		srvDone <- cmds
	}()

	var batch bytes.Buffer
	for i := 0; i < 64; i++ {
		slot := (i >> 2) & 15
		switch i & 3 {
		case 0:
			fmt.Fprintf(&batch, "*3\r\n$3\r\nSET\r\n$5\r\nk_%03d\r\n$6\r\nval123\r\n", slot)
		case 1:
			fmt.Fprintf(&batch, "*2\r\n$3\r\nGET\r\n$5\r\nk_%03d\r\n", slot)
		case 2:
			fmt.Fprintf(&batch, "*2\r\n$4\r\nINCR\r\n$5\r\nc_%03d\r\n", slot)
		default:
			batch.WriteString("*1\r\n$4\r\nPING\r\n")
		}
	}
	bbytes := batch.Bytes()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	rtmp := make([]byte, 8192)
	t0 := time.Now()
	for bi := 0; bi < 1000; bi++ {
		if _, err := c.Write(bbytes); err != nil {
			panic(err)
		}
		lines := 0
		for lines < 80 {
			n, err := c.Read(rtmp)
			if n <= 0 || err != nil {
				break
			}
			lines += bytes.Count(rtmp[:n], []byte{'\n'})
		}
	}
	_, _ = c.Write([]byte("*1\r\n$4\r\nQUIT\r\n"))
	_ = c.Close()
	srvCmds := <-srvDone
	fmt.Printf("{\"srv_cmds\":%d,\"us\":%d}\n", srvCmds, time.Since(t0).Microseconds())
}

func benchParAnalytics1M() {
	const n = 1000000
	const q = n / 4
	svc := make([]int64, n)
	price := make([]int64, n)
	qty := make([]int64, n)
	latency := make([]int64, n)
	status := make([]int64, n)
	notional := make([]int64, n)

	var wg sync.WaitGroup
	for t := 0; t < 4; t++ {
		wg.Add(1)
		go func(tid int) {
			defer wg.Done()
			seed := int64(123456789 + tid*100000000)
			start := tid * q
			end := start + q
			for i := start; i < end; i++ {
				seed = (seed*1103515245 + 12345) & 2147483647
				svc[i] = (seed >> 16) & 7
				seed = (seed*1103515245 + 12345) & 2147483647
				seed = (seed*1103515245 + 12345) & 2147483647
				price[i] = 500 + ((seed >> 8) % 25000)
				seed = (seed*1103515245 + 12345) & 2147483647
				qty[i] = 1 + ((seed >> 12) % 50)
				seed = (seed*1103515245 + 12345) & 2147483647
				baseLat := 250 + ((seed >> 8) % 12000)
				if (i & 63) == 0 {
					latency[i] = baseLat * 4
				} else {
					latency[i] = baseLat
				}
				if (i & 127) == 0 {
					status[i] = 503
				} else if (i & 31) == 0 {
					status[i] = 429
				} else {
					status[i] = 200
				}
			}
		}(t)
	}
	wg.Wait()

	t0 := time.Now()
	var aggs [4][40]int64
	var brs [4]int64
	for t := 0; t < 4; t++ {
		wg.Add(1)
		go func(tid int) {
			defer wg.Done()
			start := tid * q
			end := start + q
			var agg [40]int64
			var br int64
			for i := start; i < end; i++ {
				sid := svc[i]
				notl := price[i] * qty[i]
				lat := latency[i]
				st := status[i]
				notional[i] = notl
				isErr := st >= 500 || lat > 15000
				if isErr {
					br++
				}
				b := sid * 5
				agg[b]++
				agg[b+1] += notl
				agg[b+2] += lat
				if lat > agg[b+3] {
					agg[b+3] = lat
				}
				if isErr {
					agg[b+4]++
				}
			}
			aggs[tid] = agg
			brs[tid] = br
		}(t)
	}
	wg.Wait()
	var totalBr int64
	var aggTot [40]int64
	for t := 0; t < 4; t++ {
		totalBr += brs[t]
		for sid := 0; sid < 8; sid++ {
			b := sid * 5
			aggTot[b] += aggs[t][b]
			aggTot[b+1] += aggs[t][b+1]
			aggTot[b+2] += aggs[t][b+2]
			if aggs[t][b+3] > aggTot[b+3] {
				aggTot[b+3] = aggs[t][b+3]
			}
			aggTot[b+4] += aggs[t][b+4]
		}
	}
	aggUs := time.Since(t0).Microseconds()

	t1 := time.Now()
	latSorted := make([]int64, n)
	copy(latSorted, latency)
	slices.Sort(latSorted)
	sortUs := time.Since(t1).Microseconds()
	fmt.Printf("{\"agg_us\":%d,\"sort_us\":%d,\"breaches\":%d,\"p99\":%d}\n", aggUs, sortUs, totalBr, latSorted[(n*99)/100])
}

func main() {
	mode := "vm"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "vm":
		benchVM()
	case "str_regex":
		benchStrRegex()
	case "resp_tcp":
		benchRespTCP()
	case "par_analytics_1m":
		benchParAnalytics1M()
	}
}
"""

# ---------------- Python benchmark helpers ----------------


def py_bench_vm() -> float:
    kinds = [i * 3 + 1 for i in range(256)]
    a = [i * 5 + 2 for i in range(256)]
    b = [i * 7 + 3 for i in range(256)]
    arena = bytearray((i * 13 + 7) & 255 for i in range(256))
    c0 = [i % 16 for i in range(64)]
    c1 = [(i + 5) % 16 for i in range(64)]
    regs = [i + 1 for i in range(16)]
    code = c0
    acc = 0
    pc = 0
    # Run 500k steps and scale x10 to avoid multi-second Python loops
    iters = 500_000
    t0 = time.perf_counter()
    for _ in range(iters):
        op = code[pc]
        if op == 0:
            z = regs[0] + regs[1]
            regs[0] = z
            acc += kinds[z & 255]
        elif op == 1:
            z = regs[1] ^ regs[2]
            regs[1] = z
            acc += a[z & 255]
        elif op == 2:
            z = regs[2] + regs[3] + 1
            regs[2] = z
            acc += b[z & 255]
        elif op == 3:
            z = ((regs[3] + 7) * 3) ^ 19
            regs[3] = z & 65535
            acc += arena[z & 255]
        elif op == 4:
            z = regs[4] + (regs[0] & 1023)
            regs[4] = z
            acc += kinds[z & 255]
        elif op == 5:
            z = regs[5] - (regs[1] & 511)
            regs[5] = z
            acc += a[z & 255]
        elif op == 6:
            z = regs[6] + (regs[2] & 255)
            regs[6] = z
            acc += b[z & 255]
        elif op == 7:
            z = regs[7] ^ (regs[3] & 4095)
            regs[7] = z
            acc += arena[z & 255]
        elif op == 8:
            code = c1
            regs[8] = acc & 1023
        elif op == 9:
            code = c0
            regs[9] = acc & 1023
        elif op == 10:
            z = regs[8] + regs[9] + 11
            regs[10] = z
            acc += kinds[z & 255]
        elif op == 11:
            z = regs[10] ^ regs[4]
            regs[11] = z
            acc += a[z & 255]
        elif op == 12:
            z = regs[11] + (regs[5] & 255)
            regs[12] = z
            acc += b[z & 255]
        elif op == 13:
            z = regs[12] + (regs[6] & 127)
            regs[13] = z
            acc += arena[z & 255]
        elif op == 14:
            z = regs[13] ^ regs[7]
            regs[14] = z
            acc += z & 255
        elif op == 15:
            z = regs[14] + (regs[15] & 63)
            regs[15] = z
            acc += z & 511
        pc = (pc + 1) & 63
    return (time.perf_counter() - t0) * 1000.0 * 10.0


def py_bench_str_regex() -> float:
    import re

    pat = re.compile(r"svc=([a-z]+)\s+lat=([0-9]+)\s+code=([0-9]+)")
    lines = [
        "  2026-12-24 INFO svc=api lat=142 code=200 msg=ok-ok-ok  ",
        "  2026-12-24 WARN svc=auth lat=389 code=429 msg=retry-ok  ",
        "  2026-12-24 ERROR svc=edge lat=912 code=503 msg=timeout-err  ",
        "  2026-12-24 INFO svc=billing lat=55 code=200 msg=charged-ok  ",
    ]
    t0 = time.perf_counter()
    total = 0
    for i in range(50_000):
        tr = lines[i & 3].strip()
        lo = tr.lower()
        cnt = lo.count("ok")
        rep = lo.replace("code=", "st=")
        svc_tok = rep.split(" ")[2]
        m = pat.search(tr)
        m_len = (m.end() - m.start()) if m else 0
        out = f"{svc_tok}:{cnt}:{m_len}"
        total += len(out)
    assert total > 0
    return (time.perf_counter() - t0) * 1000.0


def py_bench_sqlite_wal() -> float:
    import sqlite3

    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
        "CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, level TEXT NOT NULL, service TEXT NOT NULL, latency INTEGER NOT NULL, msg TEXT NOT NULL);"
        "CREATE INDEX idx_logs_svc_lvl ON logs(service, level, id DESC);"
    )
    svcs = ["api", "auth", "billing", "edge", "ingest", "search", "storage", "worker"]
    t0 = time.perf_counter()
    seed = 1337
    rows = []
    for i in range(10_000):
        seed = (seed * 1103515245 + 12345) & 2147483647
        svc = svcs[i & 7]
        lvl = "ERROR" if (i & 31) == 0 else ("WARN" if (i & 7) == 0 else "INFO")
        lat = 5 + ((seed >> 8) % 600)
        rows.append((1760000000 + i, lvl, svc, lat, f"{svc} req={i} {lvl}"))
    with conn:
        conn.executemany(
            "INSERT INTO logs (ts, level, service, latency, msg) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
    json_bytes = 0
    for qi in range(100):
        cur = conn.execute(
            "SELECT id, ts, level, service, latency, msg FROM logs WHERE service = ? AND level = ? ORDER BY id DESC LIMIT ?",
            (svcs[qi & 7], "ERROR", 50),
        )
        js = json.dumps(
            [
                {
                    "id": r[0],
                    "ts": r[1],
                    "level": r[2],
                    "service": r[3],
                    "latency": r[4],
                    "msg": r[5],
                }
                for r in cur
            ]
        )
        json_bytes += len(js)
    conn.close()
    assert json_bytes > 0
    return (time.perf_counter() - t0) * 1000.0


def py_bench_polars_1m() -> tuple[float | None, float | None]:
    try:
        import polars as pl
    except ImportError:
        return None, None
    n = 1_000_000
    df = pl.DataFrame({"i": pl.int_range(0, n, eager=True)}).select(
        [
            ((pl.col("i") * 7 + 3) % 8).alias("svc"),
            (500 + ((pl.col("i") * 1103515245 + 12345).abs() % 25000)).alias("price"),
            (1 + (pl.col("i") * 13) % 50).alias("qty"),
            (250 + ((pl.col("i") * 1664525 + 1013904223).abs() % 12000)).alias(
                "latency"
            ),
            pl.when((pl.col("i") % 128) == 0).then(503).otherwise(200).alias("status"),
        ]
    )

    def run_agg() -> float:
        t0 = time.perf_counter()
        _ = (
            df.with_columns((pl.col("price") * pl.col("qty")).alias("notional"))
            .group_by("svc")
            .agg(
                [
                    pl.len(),
                    pl.col("notional").sum().alias("notl_sum"),
                    pl.col("latency").sum().alias("lat_sum"),
                    pl.col("latency").max().alias("lat_max"),
                    ((pl.col("status") >= 500) | (pl.col("latency") > 15000))
                    .sum()
                    .alias("breaches"),
                ]
            )
        )
        return (time.perf_counter() - t0) * 1000.0

    def run_sort() -> float:
        t0 = time.perf_counter()
        s = df["latency"].sort()
        _ = (s[n // 2], s[(n * 95) // 100], s[(n * 99) // 100])
        return (time.perf_counter() - t0) * 1000.0

    return median_ms(run_agg, runs=5), median_ms(run_sort, runs=5)


def main() -> int:
    if not TEKTITE_BIN.exists():
        print(
            f"error: {TEKTITE_BIN} not found; run `cargo build --release -p tektite-cli` first",
            file=sys.stderr,
        )
        return 1

    print(f"Building reference binaries (Tektite={TEKTITE_BIN})...")
    run_checked(
        ["cargo", "build", "--release", "--bin", "rust_realworld_full"],
        cwd=RUST_REF_DIR,
    )
    rust_bin = RUST_REF_DIR / "target/release/rust_realworld_full"

    has_go = shutil.which("go") is not None
    with tempfile.TemporaryDirectory(prefix="tk_bench_rw_") as td_s:
        td = pathlib.Path(td_s)

        # Build Tektite binaries
        tek_vm_src = td / "vm.tek"
        tek_sr_src = td / "str_regex.tek"
        tek_sq_src = td / "sqlite_wal.tek"
        tek_vm_src.write_text(TEK_VM_SRC)
        tek_sr_src.write_text(TEK_STR_REGEX_SRC)
        tek_sq_src.write_text(TEK_SQLITE_SRC)

        tek_vm = td / "tek_vm"
        tek_sr = td / "tek_str_regex"
        tek_sq = td / "tek_sqlite_wal"
        tek_redis = td / "tek_redis"
        tek_par = td / "tek_par_1m"

        run_checked(
            [str(TEKTITE_BIN), "build", "--release", str(tek_vm_src), "-o", str(tek_vm)]
        )
        run_checked(
            [str(TEKTITE_BIN), "build", "--release", str(tek_sr_src), "-o", str(tek_sr)]
        )
        run_checked(
            [str(TEKTITE_BIN), "build", "--release", str(tek_sq_src), "-o", str(tek_sq)]
        )
        run_checked(
            [
                str(TEKTITE_BIN),
                "build",
                "--release",
                str(ROOT / "examples/64_mini_redis_resp_server.tek"),
                "-o",
                str(tek_redis),
            ]
        )
        run_checked(
            [
                str(TEKTITE_BIN),
                "build",
                "--release",
                str(ROOT / "examples/65_parallel_analytics_1m.tek"),
                "-o",
                str(tek_par),
            ]
        )

        go_bin = None
        if has_go:
            go_src = td / "main.go"
            go_src.write_text(GO_SRC)
            go_bin = td / "go_realworld_full"
            run_checked(["go", "build", "-o", str(go_bin), str(go_src)], cwd=td)

        results: list[dict] = []

        # 1. Bytecode VM Dispatch (5M steps, RuntimeTier::Full)
        def tek_vm_run():
            d = json.loads(run_checked([str(tek_vm)]))
            return d["us"] / 1000.0

        def rs_vm_run():
            d = json.loads(run_checked([str(rust_bin), "vm"]))
            return d["us"] / 1000.0

        def go_vm_run():
            d = json.loads(run_checked([str(go_bin), "vm"]))
            return d["us"] / 1000.0

        results.append(
            {
                "name": "Bytecode VM 5M (Full RT)",
                "tek_ms": median_ms(tek_vm_run),
                "rust_ms": median_ms(rs_vm_run),
                "go_ms": median_ms(go_vm_run) if go_bin else None,
                "py_ms": median_ms(py_bench_vm, runs=3),
                "py_label": "Python 3.14",
            }
        )

        # 2. Full-Runtime String + Regex Pipeline (50k lines)
        def tek_sr_run():
            d = json.loads(run_checked([str(tek_sr)]))
            return d["us"] / 1000.0

        def rs_sr_run():
            d = json.loads(run_checked([str(rust_bin), "str_regex"]))
            return d["us"] / 1000.0

        def go_sr_run():
            d = json.loads(run_checked([str(go_bin), "str_regex"]))
            return d["us"] / 1000.0

        results.append(
            {
                "name": "Str + Regex Pipeline (50k)",
                "tek_ms": median_ms(tek_sr_run),
                "rust_ms": median_ms(rs_sr_run),
                "go_ms": median_ms(go_sr_run) if go_bin else None,
                "py_ms": median_ms(py_bench_str_regex, runs=3),
                "py_label": "Python re",
            }
        )

        # 3. SQLite WAL 10k Prepared Ingest + 100 JSON Queries
        sq_ref_bytes = [0]

        def rs_sq_run():
            d = json.loads(run_checked([str(rust_bin), "sqlite_wal"]))
            assert d["json_bytes"] > 10000, f"unexpected rust sqlite json_bytes: {d}"
            sq_ref_bytes[0] = d["json_bytes"]
            return d["us"] / 1000.0

        def tek_sq_run():
            d = json.loads(run_checked([str(tek_sq)]))
            if sq_ref_bytes[0]:
                assert (
                    d["json_bytes"] == sq_ref_bytes[0]
                ), f"sqlite parity mismatch: tek={d['json_bytes']} vs rust={sq_ref_bytes[0]}"
            else:
                assert d["json_bytes"] > 10000, f"unexpected tek sqlite json_bytes: {d}"
            return d["us"] / 1000.0

        rs_sq_ms = median_ms(rs_sq_run)
        tek_sq_ms = median_ms(tek_sq_run)
        results.append(
            {
                "name": "SQLite WAL 10k + 100 JSON",
                "tek_ms": tek_sq_ms,
                "rust_ms": rs_sq_ms,
                "go_ms": None,
                "py_ms": median_ms(py_bench_sqlite_wal, runs=5),
                "py_label": "Py sqlite3",
            }
        )

        # 4. Loopback Pipelined TCP RESP2 Server (64,000 cmds, pipe=64)
        def tek_resp_run():
            out = run_checked([str(tek_redis), "--benchmark"])
            for ln in out.splitlines():
                if "tcp_loopback_pipe64:" in ln:
                    # "... in 119044 us (...)"
                    us = int(ln.split(" in ")[1].split(" us")[0])
                    return us / 1000.0
            raise RuntimeError(f"could not parse mini-redis output:\n{out}")

        def rs_resp_run():
            d = json.loads(run_checked([str(rust_bin), "resp_tcp"]))
            assert d["srv_cmds"] == 64000
            return d["us"] / 1000.0

        def go_resp_run():
            d = json.loads(run_checked([str(go_bin), "resp_tcp"]))
            assert d["srv_cmds"] == 64000
            return d["us"] / 1000.0

        results.append(
            {
                "name": "Mini-Redis TCP (64k pipe)",
                "tek_ms": median_ms(tek_resp_run, runs=3),
                "rust_ms": median_ms(rs_resp_run, runs=3),
                "go_ms": median_ms(go_resp_run, runs=3) if go_bin else None,
                "py_ms": None,
                "py_label": "-",
            }
        )

        # 5. Multi-Threaded 1M-Row Parallel Columnar Analytics (Transform+GroupBy AND Exact Sort)
        tek_par_runs = [
            json.loads(run_checked([str(tek_par), "--rows", "1000000", "--json"]))
            for _ in range(5)
        ]
        rs_par_runs = [
            json.loads(run_checked([str(rust_bin), "par_analytics_1m"]))
            for _ in range(5)
        ]
        go_par_runs = (
            [
                json.loads(run_checked([str(go_bin), "par_analytics_1m"]))
                for _ in range(5)
            ]
            if go_bin
            else None
        )
        pl_agg_ms, pl_sort_ms = py_bench_polars_1m()

        results.append(
            {
                "name": "1M Par4 Transform+GroupBy",
                "tek_ms": statistics.median(
                    d["agg_4t_us"] / 1000.0 for d in tek_par_runs
                ),
                "rust_ms": statistics.median(d["agg_us"] / 1000.0 for d in rs_par_runs),
                "go_ms": (
                    statistics.median(d["agg_us"] / 1000.0 for d in go_par_runs)
                    if go_par_runs
                    else None
                ),
                "py_ms": pl_agg_ms,
                "py_label": "Polars",
            }
        )
        results.append(
            {
                "name": "1M Exact Sort+Percentiles",
                "tek_ms": statistics.median(
                    d["radix_sort_us"] / 1000.0 for d in tek_par_runs
                ),
                "rust_ms": statistics.median(
                    d["sort_us"] / 1000.0 for d in rs_par_runs
                ),
                "go_ms": (
                    statistics.median(d["sort_us"] / 1000.0 for d in go_par_runs)
                    if go_par_runs
                    else None
                ),
                "py_ms": pl_sort_ms,
                "py_label": "Polars",
            }
        )

        print()
        hdr = f"{'Workload':<27} | {'Tek ms':>8} | {'Rust ms':>8} | {'Go ms':>8} | {'Py/Pl ms':>9} | {'vs Rust':>8} | {'vs Go':>8} | {'vs Py/Pl':>9}"
        print(hdr)
        print("-" * len(hdr))
        for r in results:
            tk = r["tek_ms"]
            rs = r["rust_ms"]
            go = r["go_ms"]
            py = r["py_ms"]
            rs_s = f"{rs:8.2f}" if rs is not None else f"{'-':>8}"
            go_s = f"{go:8.2f}" if go is not None else f"{'-':>8}"
            py_s = f"{py:9.2f}" if py is not None else f"{'-':>9}"
            vr = f"{rs / tk:7.2f}x" if rs is not None else f"{'-':>8}"
            vg = f"{go / tk:7.2f}x" if go is not None else f"{'-':>8}"
            vp = f"{py / tk:8.2f}x" if py is not None else f"{'-':>9}"
            print(
                f"{r['name']:<27} | {tk:8.2f} | {rs_s} | {go_s} | {py_s} | {vr} | {vg} | {vp}"
            )
        print()
        print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
