#!/usr/bin/env python3
"""
Comprehensive head-to-head benchmark: Tektite (--release) vs Rust (rustc -O) vs Go (go build).
Verifies identical outputs across all three languages and reports:
  - Runtime (median of 5 runs, ms)
  - Build time (ms)
  - Binary size (KB)
"""

from __future__ import annotations

import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEK = ROOT / "target/release/tektite"
if not TEK.exists():
    TEK = ROOT / "target/debug/tektite"


def build_timed(cmd: list[str]) -> float:
    t0 = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True, text=True)
    dt = (time.perf_counter() - t0) * 1000.0
    if r.returncode != 0:
        raise RuntimeError(
            f"Build failed: {' '.join(cmd)}\nstdout: {r.stdout}\nstderr: {r.stderr}"
        )
    return dt


def bench_bin(
    path: pathlib.Path, runs: int = 5, expected_rc: int | None = 0
) -> tuple[float, str, int]:
    # Warmup
    r0 = subprocess.run([str(path)], capture_output=True, text=True)
    if expected_rc is not None and r0.returncode != expected_rc:
        raise RuntimeError(f"Run failed ({r0.returncode}): {path}\n{r0.stderr}")
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run([str(path)], capture_output=True, text=True)
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(times), r0.stdout.strip(), r0.returncode


# Generate CRC32 lookup table once for all 3 languages
CRC_TBL = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ 0xEDB88320 if (c & 1) else (c >> 1)
    CRC_TBL.append(c)

CRC_TEK_TBL = (
    "const CRC32_TBL: [i64; 256] = [" + ", ".join(str(x) for x in CRC_TBL) + "]\n"
)
CRC_RS_TBL = (
    "const CRC32_TBL: [u32; 256] = [" + ", ".join(str(x) for x in CRC_TBL) + "];\n"
)
CRC_GO_TBL = "var crc32Tbl = [256]uint32{" + ", ".join(str(x) for x in CRC_TBL) + "}\n"


WORKLOADS: list[dict] = [
    {
        "name": "Startup (hello world)",
        "tek": """fn main() -> i64 needs { Stdout } {
    Stdout.writeln(42)
    return 0
}
""",
        "rs": """fn main() {
    println!("42");
}
""",
        "go": """package main
import "fmt"
func main() {
    fmt.Println(42)
}
""",
    },
    {
        "name": "DNS+MQTT Wire (5M pkts)",
        "tek": """fn mqtt_packet_type(b: i64) -> i64 { return b / 16 }
fn mqtt_qos(b: i64) -> i64 { return (b / 2) % 4 }
fn dns_ok(flags: i64) -> bool { return ((flags / 32768) % 2) == 1 && (flags % 16) == 0 }
fn main() -> i64 needs { Stdout } {
    var acc: i64 = 0
    for i in 0..5000000 {
        let dns_flags = 32768 + (i % 16)
        if dns_ok(dns_flags) { acc = acc + 3 }
        let mqtt_ctrl = (i * 19) % 256
        if mqtt_packet_type(mqtt_ctrl) == 3 {
            acc = acc + mqtt_qos(mqtt_ctrl) + 1
        }
    }
    Stdout.writeln(acc)
    return 0
}
""",
        "rs": """use std::hint::black_box;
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
    println!("{acc}");
}
""",
        "go": """package main
import "fmt"
func mqttPacketType(b int64) int64 { return b / 16 }
func mqttQos(b int64) int64 { return (b / 2) % 4 }
func dnsOk(flags int64) bool { return ((flags/32768)%2) == 1 && (flags%16) == 0 }
func main() {
    var acc int64
    for i := int64(0); i < 5000000; i++ {
        f := 32768 + (i % 16)
        if dnsOk(f) { acc += 3 }
        c := (i * 19) % 256
        if mqttPacketType(c) == 3 { acc += mqttQos(c) + 1 }
    }
    fmt.Println(acc)
}
""",
    },
    {
        "name": "SROA struct+enum (2M)",
        "tek": """struct Vec2 { x: i64, y: i64 }
enum Cmd { Add(i64, i64), Sub(i64, i64), Mul(i64, i64), Xor(i64, i64) }
fn step(i: i64) -> i64 {
    let p = Vec2 { x: i + 1, y: (i * 3) + 5 }
    let cmd = match i & 3 {
        0 => Cmd::Add(p.x, p.y),
        1 => Cmd::Sub(p.x, p.y),
        2 => Cmd::Mul(p.x, p.y),
        _ => Cmd::Xor(p.x, p.y),
    }
    let v = match cmd {
        Cmd::Add(a, b) => a + b,
        Cmd::Sub(a, b) => a - b,
        Cmd::Mul(a, b) => a * b,
        Cmd::Xor(a, b) => a ^ b,
    }
    return if v < 0 { -v } else { v }
}
fn main() -> i64 needs { Stdout } {
    var acc: i64 = 0
    for i in 0..2000000 {
        acc = (acc + step(i)) & 0x7FFFFFFFFFFFFFFF
    }
    Stdout.writeln(acc)
    return 0
}
""",
        "rs": """struct Vec2 { x: i64, y: i64 }
enum Cmd { Add(i64, i64), Sub(i64, i64), Mul(i64, i64), Xor(i64, i64) }
fn step(i: i64) -> i64 {
    let p = Vec2 { x: i + 1, y: i * 3 + 5 };
    let cmd = match i & 3 {
        0 => Cmd::Add(p.x, p.y),
        1 => Cmd::Sub(p.x, p.y),
        2 => Cmd::Mul(p.x, p.y),
        _ => Cmd::Xor(p.x, p.y),
    };
    let v = match cmd {
        Cmd::Add(a, b) => a.wrapping_add(b),
        Cmd::Sub(a, b) => a.wrapping_sub(b),
        Cmd::Mul(a, b) => a.wrapping_mul(b),
        Cmd::Xor(a, b) => a ^ b,
    };
    if v < 0 { v.wrapping_neg() } else { v }
}
fn main() {
    let mut acc: i64 = 0;
    for i in 0..2_000_000i64 {
        acc = acc.wrapping_add(step(i)) & 0x7FFF_FFFF_FFFF_FFFF;
    }
    println!("{acc}");
}
""",
        "go": """package main
import "fmt"
type Vec2 struct { x, y int64 }
type Cmd struct { tag int; a, b int64 }
func step(i int64) int64 {
    p := Vec2{x: i + 1, y: i*3 + 5}
    var cmd Cmd
    switch i & 3 {
    case 0: cmd = Cmd{0, p.x, p.y}
    case 1: cmd = Cmd{1, p.x, p.y}
    case 2: cmd = Cmd{2, p.x, p.y}
    default: cmd = Cmd{3, p.x, p.y}
    }
    var v int64
    switch cmd.tag {
    case 0: v = cmd.a + cmd.b
    case 1: v = cmd.a - cmd.b
    case 2: v = cmd.a * cmd.b
    default: v = cmd.a ^ cmd.b
    }
    if v < 0 { return -v }
    return v
}
func main() {
    var acc int64
    for i := int64(0); i < 2000000; i++ {
        acc = (acc + step(i)) & 0x7FFFFFFFFFFFFFFF
    }
    fmt.Println(acc)
}
""",
    },
    {
        "name": "BitStruct+Slice (20M)",
        "tek": """endian(big)
bitstruct WireHdr {
    magic: u16,
    flags: u8,
    pad: u8,
    seq: u32,
    ts: u64,
}
fn parse_batch(s: Slice<u8>, iters: i64) -> i64 where s.len >= 16 {
    var acc: i64 = 0
    for i in 0..iters {
        let h = WireHdr.view(s)
        acc = (acc + h.magic + h.flags + h.seq + (h.ts & 255) + (i & 7)) & 0x7FFFFFFFFFFFFFFF
    }
    return acc
}
fn main() -> i64 needs { Stdout } {
    let b = ByteBuf::new(16)
    let _ = b.resize(16)
    b[0] = 0xCA; b[1] = 0xFE; b[2] = 0x5A; b[3] = 0
    b[4] = 1; b[5] = 2; b[6] = 3; b[7] = 4; b[15] = 0x7F
    let sl = b.as_slice()
    if sl.len >= 16 { Stdout.writeln(parse_batch(sl, 20000000)) }
    return 0
}
""",
        "rs": """#[inline(never)]
fn parse_batch(s: &[u8], iters: i64) -> i64 {
    assert!(s.len() >= 16);
    let mut acc: i64 = 0;
    for i in 0..iters {
        let magic = u16::from_be_bytes([s[0], s[1]]) as i64;
        let flags = s[2] as i64;
        let seq = u32::from_be_bytes([s[4], s[5], s[6], s[7]]) as i64;
        let ts = u64::from_be_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]) as i64;
        acc = acc.wrapping_add(magic + flags + seq + (ts & 255) + (i & 7)) & 0x7FFF_FFFF_FFFF_FFFF;
    }
    acc
}
fn main() {
    let mut b = vec![0u8; 16];
    b[0] = 0xCA; b[1] = 0xFE; b[2] = 0x5A;
    b[4] = 1; b[5] = 2; b[6] = 3; b[7] = 4; b[15] = 0x7F;
    println!("{}", parse_batch(&b, 20_000_000));
}
""",
        "go": """package main
import (
    "encoding/binary"
    "fmt"
)
//go:noinline
func parseBatch(s []byte, iters int64) int64 {
    _ = s[15]
    var acc int64
    for i := int64(0); i < iters; i++ {
        magic := int64(binary.BigEndian.Uint16(s[0:2]))
        flags := int64(s[2])
        seq := int64(binary.BigEndian.Uint32(s[4:8]))
        ts := int64(binary.BigEndian.Uint64(s[8:16]))
        acc = (acc + magic + flags + seq + (ts & 255) + (i & 7)) & 0x7FFFFFFFFFFFFFFF
    }
    return acc
}
func main() {
    b := make([]byte, 16)
    b[0] = 0xCA; b[1] = 0xFE; b[2] = 0x5A
    b[4] = 1; b[5] = 2; b[6] = 3; b[7] = 4; b[15] = 0x7F
    fmt.Println(parseBatch(b, 20000000))
}
""",
    },
    {
        "name": "Scoped Str f-str (200K)",
        "tek": """fn main() -> i64 needs { Stdout } {
    var total: i64 = 0
    for i in 0..200000 {
        let s = f"event-{i}-val-{i * 7}"
        total = total + s.len()
    }
    Stdout.writeln(total)
    return 0
}
""",
        "rs": """fn main() {
    let mut total: i64 = 0;
    for i in 0..200_000i64 {
        let s = format!("event-{}-val-{}", i, i * 7);
        total += s.len() as i64;
    }
    println!("{total}");
}
""",
        "go": """package main
import (
    "fmt"
    "strconv"
)
func main() {
    var total int64
    for i := int64(0); i < 200000; i++ {
        s := "event-" + strconv.FormatInt(i, 10) + "-val-" + strconv.FormatInt(i*7, 10)
        total += int64(len(s))
    }
    fmt.Println(total)
}
""",
    },
    {
        "name": "Vec(2M)+Map(200K+1M)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let v = vec_new()
    var i: i64 = 0
    while i < 2000000 {
        let _ = v.push((i * 1103515245 + 12345) & 65535)
        i = i + 1
    }
    let s = v.sum()
    let m = map_new()
    var k: i64 = 0
    while k < 200000 {
        let _ = m.set(k, k * 3 + 7)
        k = k + 1
    }
    var acc: i64 = s
    var q: i64 = 0
    while q < 1000000 {
        acc = acc + m.get(q & 131071, 0)
        q = q + 1
    }
    Stdout.writeln(acc)
    return 0
}
""",
        "rs": """use std::collections::HashMap;
fn main() {
    let mut v: Vec<i64> = Vec::with_capacity(16);
    for i in 0..2_000_000i64 {
        v.push((i.wrapping_mul(1103515245).wrapping_add(12345)) & 65535);
    }
    let s: i64 = v.iter().sum();
    let mut m: HashMap<i64, i64> = HashMap::with_capacity(16);
    for k in 0..200_000i64 {
        m.insert(k, k * 3 + 7);
    }
    let mut acc: i64 = s;
    for q in 0..1_000_000i64 {
        acc = acc.wrapping_add(*m.get(&(q & 131071)).unwrap_or(&0));
    }
    println!("{acc}");
}
""",
        "go": """package main
import "fmt"
func main() {
    v := make([]int64, 0, 16)
    for i := int64(0); i < 2000000; i++ {
        v = append(v, (i*1103515245+12345)&65535)
    }
    var s int64
    for _, x := range v { s += x }
    m := make(map[int64]int64, 16)
    for k := int64(0); k < 200000; k++ {
        m[k] = k*3 + 7
    }
    acc := s
    for q := int64(0); q < 1000000; q++ {
        acc += m[q&131071]
    }
    fmt.Println(acc)
}
""",
    },
    {
        "name": "ByteBuf CRC32 (16MB)",
        "tek": CRC_TEK_TBL
        + """fn main() -> i64 needs { Stdout } {
    let n: i64 = 16000000
    let buf = ByteBuf::new(n)
    let _ = buf.resize(n)
    var i: i64 = 0
    while i < n {
        buf[i] = (i * 31 + 17) & 255
        i = i + 1
    }
    var crc: i64 = 0xFFFFFFFF
    var j: i64 = 0
    while j < n {
        let b = buf.get(j)
        let idx = (crc ^ b) & 255
        crc = ushr(crc, 8) ^ CRC32_TBL[idx]
        j = j + 1
    }
    crc = (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF
    Stdout.writeln(crc)
    return 0
}
""",
        "rs": CRC_RS_TBL
        + """fn main() {
    let n: usize = 16_000_000;
    let mut buf = vec![0u8; n];
    for i in 0..n {
        buf[i] = ((i.wrapping_mul(31).wrapping_add(17)) & 255) as u8;
    }
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in &buf {
        let idx = ((crc ^ (b as u32)) & 255) as usize;
        crc = (crc >> 8) ^ CRC32_TBL[idx];
    }
    crc ^= 0xFFFF_FFFF;
    println!("{crc}");
}
""",
        "go": """package main
import "fmt"
"""
        + CRC_GO_TBL
        + """func main() {
    const n = 16000000
    buf := make([]byte, n)
    for i := 0; i < n; i++ {
        buf[i] = byte((i*31 + 17) & 255)
    }
    crc := uint32(0xFFFFFFFF)
    for _, b := range buf {
        crc = (crc >> 8) ^ crc32Tbl[(crc^uint32(b))&255]
    }
    crc ^= 0xFFFFFFFF
    fmt.Println(crc)
}
""",
    },
    {
        "name": "Recursive fib(38)",
        "tek": """fn fib(n: i64) -> i64 {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}
fn main() -> i64 needs { Stdout } {
    Stdout.writeln(fib(38))
    return 0
}
""",
        "rs": """fn fib(n: i64) -> i64 {
    if n <= 1 { return n; }
    fib(n - 1) + fib(n - 2)
}
fn main() {
    println!("{}", fib(std::hint::black_box(38)));
}
""",
        "go": """package main
import "fmt"
func fib(n int64) int64 {
    if n <= 1 { return n }
    return fib(n-1) + fib(n-2)
}
func main() {
    fmt.Println(fib(38))
}
""",
    },
    {
        "name": "Prime Sieve (2M)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let n: i64 = 2000000
    let flags = ByteBuf::new(n)
    let _ = flags.resize(n)
    var p: i64 = 2
    while p * p < n {
        if flags[p] == 0 {
            var m = p * p
            while m < n {
                flags[m] = 1
                m = m + p
            }
        }
        p = p + 1
    }
    var count: i64 = 0
    for i in 2..n {
        if flags[i] == 0 { count = count + 1 }
    }
    Stdout.writeln(count)
    return 0
}
""",
        "rs": """fn main() {
    let n: usize = 2_000_000;
    let mut flags = vec![0u8; n];
    let mut p = 2usize;
    while p * p < n {
        if flags[p] == 0 {
            let mut m = p * p;
            while m < n {
                flags[m] = 1;
                m += p;
            }
        }
        p += 1;
    }
    let mut count = 0i64;
    for i in 2..n {
        if flags[i] == 0 { count += 1; }
    }
    println!("{count}");
}
""",
        "go": """package main
import "fmt"
func main() {
    const n = 2000000
    flags := make([]byte, n)
    for p := 2; p*p < n; p++ {
        if flags[p] == 0 {
            for m := p * p; m < n; m += p {
                flags[m] = 1
            }
        }
    }
    var count int64
    for i := 2; i < n; i++ {
        if flags[i] == 0 { count++ }
    }
    fmt.Println(count)
}
""",
    },
    {
        "name": "Vec<Pt> SoA (2M)",
        "tek": """struct Pt { x: i64, y: i64 }
fn main() -> i64 needs { Stdout } {
    var pts: Vec<Pt> = Vec::with_capacity(2000000)
    var i: i64 = 0
    while i < 2000000 {
        let _ = pts.push(Pt { x: i * 3 + 1, y: (i ^ 0x55AA) + 7 })
        i = i + 1
    }
    var sum: i64 = 0
    i = 0
    while i < pts.len() {
        let p = pts[i]
        sum = sum + p.x + p.y
        i = i + 1
    }
    Stdout.writeln(sum)
    return 0
}
""",
        "rs": """struct Pt { x: i64, y: i64 }
fn main() {
    let mut pts: Vec<Pt> = Vec::with_capacity(2_000_000);
    for i in 0..2_000_000i64 {
        pts.push(Pt { x: i * 3 + 1, y: (i ^ 0x55AA) + 7 });
    }
    let mut sum: i64 = 0;
    for p in &pts {
        sum = sum.wrapping_add(p.x).wrapping_add(p.y);
    }
    println!("{sum}");
}
""",
        "go": """package main
import "fmt"
type Pt struct { x, y int64 }
func main() {
    pts := make([]Pt, 0, 2000000)
    for i := int64(0); i < 2000000; i++ {
        pts = append(pts, Pt{x: i*3 + 1, y: (i ^ 0x55AA) + 7})
    }
    var sum int64
    for _, p := range pts {
        sum += p.x + p.y
    }
    fmt.Println(sum)
}
""",
    },
    {
        "name": "Vec+Map with_cap",
        "tek": """fn main() -> i64 needs { Stdout } {
    let v = Vec::with_capacity(2000000)
    var i: i64 = 0
    while i < 2000000 {
        let _ = v.push((i * 1103515245 + 12345) & 65535)
        i = i + 1
    }
    let s = v.sum()
    let m = Map::with_capacity(262144)
    var k: i64 = 0
    while k < 200000 {
        let _ = m.set(k, k * 3 + 7)
        k = k + 1
    }
    var acc: i64 = s
    var q: i64 = 0
    while q < 1000000 {
        acc = acc + m.get(q & 131071, 0)
        q = q + 1
    }
    Stdout.writeln(acc)
    return 0
}
""",
        "rs": """use std::collections::HashMap;
fn main() {
    let mut v: Vec<i64> = Vec::with_capacity(2_000_000);
    for i in 0..2_000_000i64 {
        v.push((i.wrapping_mul(1103515245).wrapping_add(12345)) & 65535);
    }
    let s: i64 = v.iter().sum();
    let mut m: HashMap<i64, i64> = HashMap::with_capacity(262_144);
    for k in 0..200_000i64 {
        m.insert(k, k * 3 + 7);
    }
    let mut acc: i64 = s;
    for q in 0..1_000_000i64 {
        acc = acc.wrapping_add(*m.get(&(q & 131071)).unwrap_or(&0));
    }
    println!("{acc}");
}
""",
        "go": """package main
import "fmt"
func main() {
    v := make([]int64, 0, 2000000)
    for i := int64(0); i < 2000000; i++ {
        v = append(v, (i*1103515245+12345)&65535)
    }
    var s int64
    for _, x := range v { s += x }
    m := make(map[int64]int64, 262144)
    for k := int64(0); k < 200000; k++ {
        m[k] = k*3 + 7
    }
    acc := s
    for q := int64(0); q < 1000000; q++ {
        acc += m[q&131071]
    }
    fmt.Println(acc)
}
""",
    },
    {
        "name": "Fast CRC32 (16MB)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let n: i64 = 16000000
    let buf = ByteBuf::new(n)
    let _ = buf.resize(n)
    var i: i64 = 0
    while i < n {
        buf[i] = (i * 31 + 17) & 255
        i = i + 1
    }
    Stdout.writeln(buf.crc32())
    return 0
}
""",
        "rs": CRC_RS_TBL
        + """fn main() {
    let n: usize = 16_000_000;
    let mut buf = vec![0u8; n];
    for i in 0..n {
        buf[i] = ((i.wrapping_mul(31).wrapping_add(17)) & 255) as u8;
    }
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in &buf {
        let idx = ((crc ^ (b as u32)) & 255) as usize;
        crc = (crc >> 8) ^ CRC32_TBL[idx];
    }
    crc ^= 0xFFFF_FFFF;
    println!("{crc}");
}
""",
        "go": """package main
import (
    "fmt"
    "hash/crc32"
)
func main() {
    const n = 16000000
    buf := make([]byte, n)
    for i := 0; i < n; i++ {
        buf[i] = byte((i*31 + 17) & 255)
    }
    fmt.Println(crc32.ChecksumIEEE(buf))
}
""",
    },
    {
        "name": "StrView parse (1M)",
        "tek": """fn parse_req(sl: Slice<u8>) -> i64 {
    let sp1 = sl.find_byte(32)
    let method = sl[0..sp1]
    var score = 0
    if method.eq_str("GET") { score = 10 }
    let rest = sl.slice(sp1 + 1, sl.len())
    let sp2 = rest.find_byte(32)
    let path = rest[0..sp2]
    if path.starts_with_str("/items/") {
        let q = path.find_byte(63)
        score = score + path[7..q].parse_i64()
    }
    return score
}
fn main() -> i64 needs { Stdout } {
    let req = ByteBuf::from_str("GET /items/42917?ok=1 HTTP/1.1\\r\\nHost: tektite.dev\\r\\n")
    let sl = req.as_slice()
    var acc: i64 = 0
    for i in 0..1000000 {
        acc = acc + parse_req(sl) + (i & 1)
    }
    Stdout.writeln(acc)
    return 0
}
""",
        "rs": """#[inline(never)]
fn parse_req(sl: &[u8]) -> i64 {
    let sp1 = sl.iter().position(|&b| b == b' ').unwrap_or(0);
    let method = &sl[0..sp1];
    let mut score = if method == b"GET" { 10 } else { 0 };
    let rest = &sl[sp1 + 1..];
    let sp2 = rest.iter().position(|&b| b == b' ').unwrap_or(0);
    let path = &rest[0..sp2];
    if path.starts_with(b"/items/") {
        let q = path.iter().position(|&b| b == b'?').unwrap_or(path.len());
        let mut n = 0i64;
        for &b in &path[7..q] {
            if b.is_ascii_digit() { n = n * 10 + (b - b'0') as i64; }
        }
        score += n;
    }
    score
}
fn main() {
    let req = b"GET /items/42917?ok=1 HTTP/1.1\\r\\nHost: tektite.dev\\r\\n";
    let mut acc = 0i64;
    for i in 0..1_000_000i64 {
        acc += parse_req(std::hint::black_box(req)) + (i & 1);
    }
    println!("{acc}");
}
""",
        "go": """package main
import (
    "bytes"
    "fmt"
)
//go:noinline
func parseReq(sl []byte) int64 {
    sp1 := bytes.IndexByte(sl, ' ')
    method := sl[0:sp1]
    var score int64
    if bytes.Equal(method, []byte("GET")) { score = 10 }
    rest := sl[sp1+1:]
    sp2 := bytes.IndexByte(rest, ' ')
    path := rest[0:sp2]
    if bytes.HasPrefix(path, []byte("/items/")) {
        q := bytes.IndexByte(path, '?')
        var n int64
        for _, b := range path[7:q] {
            if b >= '0' && b <= '9' { n = n*10 + int64(b-'0') }
        }
        score += n
    }
    return score
}
func main() {
    req := []byte("GET /items/42917?ok=1 HTTP/1.1\\r\\nHost: tektite.dev\\r\\n")
    var acc int64
    for i := int64(0); i < 1000000; i++ {
        acc += parseReq(req) + (i & 1)
    }
    fmt.Println(acc)
}
""",
    },
    {
        "name": "Buf count_byte (64MB)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let n: i64 = 64000000
    let buf = ByteBuf::new(n)
    let _ = buf.resize(n)
    var i: i64 = 0
    while i < n {
        buf[i] = (i * 31 + 17) & 255
        i = i + 1
    }
    Stdout.writeln(buf.count_byte(42))
    return 0
}
""",
        "rs": """fn main() {
    let n: usize = 64_000_000;
    let mut buf = vec![0u8; n];
    for i in 0..n {
        buf[i] = ((i.wrapping_mul(31).wrapping_add(17)) & 255) as u8;
    }
    let cnt = buf.iter().filter(|&&b| b == 42).count();
    println!("{cnt}");
}
""",
        "go": """package main
import (
    "bytes"
    "fmt"
)
func main() {
    const n = 64000000
    buf := make([]byte, n)
    for i := 0; i < n; i++ {
        buf[i] = byte((i*31 + 17) & 255)
    }
    fmt.Println(bytes.Count(buf, []byte{42}))
}
""",
    },
    {
        "name": "Buf find_sub (64MB)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let n: i64 = 64000000
    let buf = ByteBuf::new(n)
    let _ = buf.resize(n)
    let _ = buf.fill(0, n, 97)
    let nd = ByteBuf::from_str("tektite!")
    let target: i64 = n - 100
    var k: i64 = 0
    while k < 8 {
        buf[target + k] = nd.get(k)
        k = k + 1
    }
    Stdout.writeln(buf.find_sub(0, n, nd, 0, 8))
    return 0
}
""",
        "rs": """fn main() {
    let n: usize = 64_000_000;
    let mut buf = vec![b'a'; n];
    let nd = b"tektite!";
    let target = n - 100;
    buf[target..target + 8].copy_from_slice(nd);
    let pos = buf.windows(8).position(|w| w == nd).map_or(-1i64, |i| i as i64);
    println!("{pos}");
}
""",
        "go": """package main
import (
    "bytes"
    "fmt"
)
func main() {
    const n = 64000000
    buf := bytes.Repeat([]byte{'a'}, n)
    nd := []byte("tektite!")
    copy(buf[n-100:], nd)
    fmt.Println(bytes.Index(buf, nd))
}
""",
    },
    {
        "name": "JSON delim scan (64MB)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let n: i64 = 64000000
    let buf = ByteBuf::new(n)
    let _ = buf.resize(n)
    let _ = buf.fill(0, n, 97)
    var i: i64 = 1023
    while i < n {
        buf[i] = 34
        i = i + 1024
    }
    var cnt: i64 = 0
    var pos: i64 = 0
    while pos < n {
        let hit = buf.find_any3(34, 92, 10, pos)
        if hit < 0 { break }
        cnt = cnt + 1
        pos = hit + 1
    }
    Stdout.writeln(cnt)
    return 0
}
""",
        "rs": """fn main() {
    let n: usize = 64_000_000;
    let mut buf = vec![b'a'; n];
    let mut i = 1023usize;
    while i < n {
        buf[i] = b'"';
        i += 1024;
    }
    let mut cnt = 0i64;
    let mut pos = 0usize;
    while pos < n {
        match buf[pos..].iter().position(|&b| b == b'"' || b == b'\\\\' || b == b'\\n') {
            Some(d) => { cnt += 1; pos += d + 1; }
            None => break,
        }
    }
    println!("{cnt}");
}
""",
        "go": """package main
import (
    "bytes"
    "fmt"
)
func main() {
    const n = 64000000
    buf := bytes.Repeat([]byte{'a'}, n)
    for i := 1023; i < n; i += 1024 {
        buf[i] = '"'
    }
    var cnt int64
    for pos := 0; pos < n; {
        d := bytes.IndexAny(buf[pos:], "\\"\\\\\\n")
        if d < 0 { break }
        cnt++
        pos += d + 1
    }
    fmt.Println(cnt)
}
""",
    },
]


def main() -> None:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="tk_vs_rs_go_"))
    print(f"Using tektite: {TEK}")
    print()
    hdr = f"{'Workload':26s} | {'Tek ms':>8s} | {'Rust ms':>8s} | {'Go ms':>8s} | {'vs Rust':>8s} | {'vs Go':>8s} | {'Tek KB':>7s} | {'Rs KB':>7s} | {'Go KB':>7s} | {'Build Tek/Rs/Go (ms)':>22s}"
    print(hdr)
    print("-" * len(hdr))
    for idx, w in enumerate(WORKLOADS):
        tk_src = tmp / f"w{idx}.tek"
        rs_src = tmp / f"w{idx}.rs"
        go_src = tmp / f"w{idx}.go"
        tk_bin = tmp / f"w{idx}_tek"
        rs_bin = tmp / f"w{idx}_rs"
        go_bin = tmp / f"w{idx}_go"
        tk_src.write_text(w["tek"])
        rs_src.write_text(w["rs"])
        go_src.write_text(w["go"])

        b_tk = build_timed(
            [str(TEK), "build", "--release", str(tk_src), "-o", str(tk_bin)]
        )
        b_rs = build_timed(["rustc", "-O", str(rs_src), "-o", str(rs_bin)])
        b_go = build_timed(["go", "build", "-o", str(go_bin), str(go_src)])

        t_tk, o_tk, _ = bench_bin(tk_bin)
        t_rs, o_rs, _ = bench_bin(rs_bin)
        t_go, o_go, _ = bench_bin(go_bin)

        assert (
            o_tk == o_rs == o_go
        ), f"MISMATCH on {w['name']}: tek={o_tk!r}, rs={o_rs!r}, go={o_go!r}"

        sz_tk = tk_bin.stat().st_size / 1024.0
        sz_rs = rs_bin.stat().st_size / 1024.0
        sz_go = go_bin.stat().st_size / 1024.0

        print(
            f"{w['name']:26s} | {t_tk:8.2f} | {t_rs:8.2f} | {t_go:8.2f} | "
            f"{t_rs / t_tk:7.2f}x | {t_go / t_tk:7.2f}x | "
            f"{sz_tk:7.1f} | {sz_rs:7.1f} | {sz_go:7.1f} | "
            f"{b_tk:6.0f} / {b_rs:6.0f} / {b_go:6.0f}"
        )


if __name__ == "__main__":
    main()
