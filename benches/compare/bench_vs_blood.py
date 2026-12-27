#!/usr/bin/env python3
"""5-way head-to-head benchmark:
  Tektite (v0.1.2+, --release) vs Blood (v0.0.19, --release) vs Rust (rustc -O) vs Go (1.27) vs Python (3.14).

Verifies identical stdout across all 5 languages and reports:
  - Runtime (median of 5 runs, ms)
  - Warm check time (Tektite vs Blood)
  - Release build time (ms)
  - Binary size (KB)
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEK = ROOT / "target/release/tektite"
BLOOD = pathlib.Path(os.environ.get("BLOOD_BIN", "/tmp/blood-bench/blood"))


def find_clang() -> str:
    if env_cc := os.environ.get("BLOOD_CC"):
        return env_cc
    if p := shutil.which("clang"):
        return p
    cands = sorted(pathlib.Path("/nix/store").glob("*clang-wrapper*/bin/clang"))
    if cands:
        return str(cands[-1])
    return "clang"


BLOOD_ENV = {**os.environ, "BLOOD_CC": find_clang()}


def timed(
    cmd: list[str], cwd: pathlib.Path | None = None, env: dict | None = None
) -> tuple[float, str]:
    t0 = time.perf_counter()
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    dt = (time.perf_counter() - t0) * 1000.0
    if r.returncode != 0:
        raise RuntimeError(
            f"Failed ({r.returncode}): {' '.join(cmd)}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
        )
    return dt, r.stdout.strip()


def bench_bin(cmd: list[str], runs: int = 5) -> tuple[float, str]:
    _, out0 = timed(cmd)
    times = [timed(cmd)[0] for _ in range(runs)]
    return round(statistics.median(times), 2), out0


WORKLOADS: list[dict] = [
    {
        "name": "Startup (print 42)",
        "tek": """fn main() -> i64 needs { Stdout } {
    Stdout.writeln(42)
    return 0
}
""",
        "blood": """namespace bench
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    std.sys.Stdio.write_out("42\\n")?
}
""",
        "rs": """fn main() { println!("42"); }""",
        "go": """package main
import "fmt"
func main() { fmt.Println(42) }
""",
        "py": """print(42)""",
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
        "blood": """namespace bench
priv fn mqtt_packet_type(b: i64) -> i64 { b / 16 }
priv fn mqtt_qos(b: i64) -> i64 { (b / 2) % 4 }
priv fn dns_ok(flags: i64) -> bool { ((flags / 32768) % 2) == 1 && (flags % 16) == 0 }
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let acc: i64 = 0
    for i in 0i64..5000000i64 {
        let f = 32768 + (i % 16)
        if dns_ok(f) { acc += 3 }
        let c = (i * 19) % 256
        if mqtt_packet_type(c) == 3 {
            acc += mqtt_qos(c) + 1
        }
    }
    std.sys.Stdio.write_out("${acc}\\n")?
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
        if dns_ok(32768 + (i % 16)) { acc += 3; }
        let c = (i * 19) % 256;
        if mqtt_packet_type(c) == 3 { acc += mqtt_qos(c) + 1; }
    }
    println!("{acc}");
}
""",
        "go": """package main
import "fmt"
func mqttPacketType(b int64) int64 { return b / 16 }
func mqttQos(b int64) int64 { return (b / 2) % 4 }
func dnsOk(f int64) bool { return ((f/32768)%2) == 1 && (f%16) == 0 }
func main() {
    var acc int64
    for i := int64(0); i < 5000000; i++ {
        if dnsOk(32768 + (i % 16)) { acc += 3 }
        c := (i * 19) % 256
        if mqttPacketType(c) == 3 { acc += mqttQos(c) + 1 }
    }
    fmt.Println(acc)
}
""",
        "py": """acc = 0
for i in range(5_000_000):
    f = 32768 + (i % 16)
    if ((f // 32768) % 2) == 1 and (f % 16) == 0:
        acc += 3
    c = (i * 19) % 256
    if (c // 16) == 3:
        acc += ((c // 2) % 4) + 1
print(acc)
""",
    },
    {
        "name": "Struct+Enum Match (2M)",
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
        acc = (acc + step(i)) & 0x7fffffffffffffff
    }
    Stdout.writeln(acc)
    return 0
}
""",
        "blood": """namespace bench
@derive(Copy)
priv struct Vec2 { x: i64, y: i64 }
@derive(Copy)
priv enum Cmd {
    Add { a: i64, b: i64 }
    Sub { a: i64, b: i64 }
    Mul { a: i64, b: i64 }
    Xor { a: i64, b: i64 }
}
priv fn step(i: i64) -> i64 {
    let p = Vec2 { x: i + 1, y: (i * 3) + 5 }
    let cmd = match (i & 3) {
        0 => Cmd.Add { a: p.x, b: p.y }
        1 => Cmd.Sub { a: p.x, b: p.y }
        2 => Cmd.Mul { a: p.x, b: p.y }
        _ => Cmd.Xor { a: p.x, b: p.y }
    }
    let v = match cmd {
        Cmd.Add { a, b } => a + b
        Cmd.Sub { a, b } => a - b
        Cmd.Mul { a, b } => a * b
        Cmd.Xor { a, b } => a ^ b
    }
    if v < 0 { -v } else { v }
}
@overflow(wrap)
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let acc: i64 = 0
    for i in 0i64..2000000i64 {
        acc = (acc + step(i)) & 9223372036854775807i64
    }
    std.sys.Stdio.write_out("${acc}\\n")?
}
""",
        "rs": """use std::hint::black_box;
struct Vec2 { x: i64, y: i64 }
enum Cmd { Add(i64, i64), Sub(i64, i64), Mul(i64, i64), Xor(i64, i64) }
#[inline(never)]
fn step(i: i64) -> i64 {
    let p = Vec2 { x: i + 1, y: (i * 3) + 5 };
    let cmd = match i & 3 {
        0 => Cmd::Add(p.x, p.y),
        1 => Cmd::Sub(p.x, p.y),
        2 => Cmd::Mul(p.x, p.y),
        _ => Cmd::Xor(p.x, p.y),
    };
    let v = match cmd {
        Cmd::Add(a, b) => a + b,
        Cmd::Sub(a, b) => a - b,
        Cmd::Mul(a, b) => a * b,
        Cmd::Xor(a, b) => a ^ b,
    };
    if v < 0 { -v } else { v }
}
fn main() {
    let mut acc = 0i64;
    for i in 0..black_box(2_000_000i64) {
        acc = acc.wrapping_add(step(i)) & 0x7fff_ffff_ffff_ffff;
    }
    println!("{acc}");
}
""",
        "go": """package main
import "fmt"
type Vec2 struct { x, y int64 }
type Cmd struct { tag int; a, b int64 }
func step(i int64) int64 {
    p := Vec2{i + 1, (i * 3) + 5}
    var c Cmd
    switch i & 3 {
    case 0: c = Cmd{0, p.x, p.y}
    case 1: c = Cmd{1, p.x, p.y}
    case 2: c = Cmd{2, p.x, p.y}
    default: c = Cmd{3, p.x, p.y}
    }
    var v int64
    switch c.tag {
    case 0: v = c.a + c.b
    case 1: v = c.a - c.b
    case 2: v = c.a * c.b
    default: v = c.a ^ c.b
    }
    if v < 0 { return -v }
    return v
}
func main() {
    var acc int64
    for i := int64(0); i < 2000000; i++ {
        acc = (acc + step(i)) & 0x7fffffffffffffff
    }
    fmt.Println(acc)
}
""",
        "py": """acc = 0
for i in range(2_000_000):
    x = i + 1
    y = i * 3 + 5
    k = i & 3
    if k == 0: v = x + y
    elif k == 1: v = x - y
    elif k == 2: v = x * y
    else: v = x ^ y
    if v < 0: v = -v
    acc = (acc + v) & 0x7fffffffffffffff
print(acc)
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
        "blood": """namespace bench
priv fn fib(n: i64) -> i64 {
    if n <= 1 { return n }
    fib(n - 1) + fib(n - 2)
}
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let r = fib(38)
    std.sys.Stdio.write_out("${r}\\n")?
}
""",
        "rs": """use std::hint::black_box;
fn fib(n: i64) -> i64 { if n <= 1 { n } else { fib(n - 1) + fib(n - 2) } }
fn main() { println!("{}", fib(black_box(38))); }
""",
        "go": """package main
import "fmt"
func fib(n int64) int64 { if n <= 1 { return n }; return fib(n-1) + fib(n-2) }
func main() { fmt.Println(fib(38)) }
""",
        "py": """def fib(n):
    return n if n <= 1 else fib(n - 1) + fib(n - 2)
print(fib(34))  # skipped for exact match — see fib(38) below
""",
        "skip_py": True,
    },
    {
        "name": "Prime Sieve (2M)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let n = 2000000
    let flags = ByteBuf::new(n)
    let _ = buf_resize(flags, n)
    var p = 2
    while p * p < n {
        if buf_get(flags, p) == 0 {
            var m = p * p
            while m < n {
                let _ = buf_set(flags, m, 1)
                m = m + p
            }
        }
        p = p + 1
    }
    var count = 0
    for i in 2..n {
        if buf_get(flags, i) == 0 { count = count + 1 }
    }
    Stdout.writeln(count)
    return 0
}
""",
        "blood": """namespace bench
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let n: u64 = 2000000
    let flags: Vec<u8> = Vec.with_capacity(n)
    for _ in 0u64..n {
        flags.push(0u8)
    }
    let p: u64 = 2
    while p * p < n {
        if flags[p] == 0u8 {
            let m: u64 = p * p
            while m < n {
                flags[m] = 1u8
                m += p
            }
        }
        p += 1
    }
    let count: u64 = 0
    for i in 2u64..n {
        if flags[i] == 0u8 { count += 1 }
    }
    std.sys.Stdio.write_out("${count}\\n")?
}
""",
        "rs": """fn main() {
    let n = 2_000_000usize;
    let mut flags = vec![0u8; n];
    let mut p = 2usize;
    while p * p < n {
        if flags[p] == 0 {
            let mut m = p * p;
            while m < n { flags[m] = 1; m += p; }
        }
        p += 1;
    }
    let count = flags[2..].iter().filter(|&&b| b == 0).count();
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
            for m := p * p; m < n; m += p { flags[m] = 1 }
        }
    }
    count := 0
    for i := 2; i < n; i++ { if flags[i] == 0 { count++ } }
    fmt.Println(count)
}
""",
        "py": """n = 2_000_000
flags = bytearray(n)
p = 2
while p * p < n:
    if flags[p] == 0:
        flags[p*p:n:p] = b"\\x01" * ((n - 1 - p*p) // p + 1)
    p += 1
print(flags[2:].count(0))
""",
    },
    {
        "name": "Vec(2M)+Map(200K+1M)",
        "tek": """fn main() -> i64 needs { Stdout } {
    let v = Vec::with_capacity(2000000)
    for i in 0..2000000 { let _ = v.push((i * 7 + 3) % 100003) }
    var sum: i64 = 0
    for i in 0..2000000 { sum = sum + v.get(i) }
    let m = Map::with_capacity(200000)
    for i in 0..200000 { let _ = m.set(i, i * 3 + 1) }
    for i in 0..1000000 { sum = sum + m.get(i % 200000, 0) }
    Stdout.writeln(sum)
    return 0
}
""",
        "blood": """namespace bench
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let v: Vec<i64> = Vec.with_capacity(2000000)
    for i in 0i64..2000000i64 {
        v.push((i * 7 + 3) % 100003)
    }
    let sum: i64 = 0
    for i in 0u64..2000000u64 {
        sum += v[i]
    }
    let m: Map<i64, i64> = Map.with_capacity(200000)
    for i in 0i64..200000i64 {
        m.insert(i, i * 3 + 1)
    }
    for i in 0i64..1000000i64 {
        sum += m.get_cloned(i % 200000) ?? 0
    }
    std.sys.Stdio.write_out("${sum}\\n")?
}
""",
        "rs": """use std::collections::HashMap;
fn main() {
    let mut v = Vec::with_capacity(2_000_000);
    for i in 0i64..2_000_000 { v.push((i * 7 + 3) % 100003); }
    let mut sum: i64 = v.iter().sum();
    let mut m: HashMap<i64, i64> = HashMap::with_capacity(200_000);
    for i in 0i64..200_000 { m.insert(i, i * 3 + 1); }
    for i in 0i64..1_000_000 { sum += *m.get(&(i % 200_000)).unwrap(); }
    println!("{sum}");
}
""",
        "go": """package main
import "fmt"
func main() {
    v := make([]int64, 0, 2000000)
    for i := int64(0); i < 2000000; i++ { v = append(v, (i*7+3)%100003) }
    var sum int64
    for _, x := range v { sum += x }
    m := make(map[int64]int64, 200000)
    for i := int64(0); i < 200000; i++ { m[i] = i*3 + 1 }
    for i := int64(0); i < 1000000; i++ { sum += m[i%200000] }
    fmt.Println(sum)
}
""",
        "py": """v = [(i * 7 + 3) % 100003 for i in range(2_000_000)]
s = sum(v)
m = {i: i * 3 + 1 for i in range(200_000)}
for i in range(1_000_000):
    s += m[i % 200_000]
print(s)
""",
    },
    {
        "name": "Scoped f-str (200K)",
        "tek": """fn main() -> i64 needs { Stdout } {
    var total: i64 = 0
    for i in 0..200000 {
        let s = f"req-{i}:ok={i % 7}"
        total = total + str_len(s)
    }
    Stdout.writeln(total)
    return 0
}
""",
        "blood": """namespace bench
pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let total: u64 = 0
    for i in 0i64..200000i64 {
        let s = "req-${i}:ok=${i % 7}"
        total += s.len()
    }
    std.sys.Stdio.write_out("${total}\\n")?
}
""",
        "rs": """use std::hint::black_box;
fn main() {
    let mut total = 0usize;
    for i in 0i64..black_box(200_000) {
        let s = format!("req-{}:ok={}", i, i % 7);
        total += s.len();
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
    total := 0
    for i := int64(0); i < 200000; i++ {
        s := "req-" + strconv.FormatInt(i, 10) + ":ok=" + strconv.FormatInt(i%7, 10)
        total += len(s)
    }
    fmt.Println(total)
}
""",
        "py": """total = 0
for i in range(200_000):
    s = f"req-{i}:ok={i % 7}"
    total += len(s)
print(total)
""",
    },
]


def main() -> None:
    if not BLOOD.exists():
        raise SystemExit(f"Blood binary not found at {BLOOD}")
    rows = []
    with tempfile.TemporaryDirectory(prefix="tektite_vs_blood_") as td:
        tmp = pathlib.Path(td)
        for idx, w in enumerate(WORKLOADS):
            slug = f"w{idx}"
            # 1. Tektite
            tek_src = tmp / f"{slug}.tek"
            tek_bin = tmp / f"{slug}_tek"
            tek_src.write_text(w["tek"])
            timed([str(TEK), "check", str(tek_src)])
            tek_check_ms = round(
                statistics.median(
                    [timed([str(TEK), "check", str(tek_src)])[0] for _ in range(3)]
                ),
                2,
            )
            tek_build_ms, _ = timed(
                [str(TEK), "build", "--release", str(tek_src), "-o", str(tek_bin)]
            )
            tek_ms, tek_out = bench_bin([str(tek_bin)])
            tek_kb = round(tek_bin.stat().st_size / 1024.0, 1)

            # 2. Blood 0.0.19
            bdir = tmp / f"{slug}_blood_pkg"
            bdir.mkdir()
            (bdir / "package.blood").write_text(
                'Package {\n    name: "bench"\n    version: "0.1.0"\n    entry: "bench.main"\n}\n'
            )
            (bdir / "main.blood").write_text(w["blood"])
            blood_bin = tmp / f"{slug}_blood"
            timed([str(BLOOD), "check"], cwd=bdir, env=BLOOD_ENV)
            blood_check_ms = round(
                statistics.median(
                    [
                        timed([str(BLOOD), "check"], cwd=bdir, env=BLOOD_ENV)[0]
                        for _ in range(3)
                    ]
                ),
                2,
            )
            blood_build_ms, _ = timed(
                [str(BLOOD), "build", "--release", "-o", str(blood_bin)],
                cwd=bdir,
                env=BLOOD_ENV,
            )
            blood_ms, blood_out = bench_bin([str(blood_bin)])
            blood_kb = round(blood_bin.stat().st_size / 1024.0, 1)

            # 3. Rust (rustc -O)
            rs_src = tmp / f"{slug}.rs"
            rs_bin = tmp / f"{slug}_rs"
            rs_src.write_text(w["rs"])
            rs_build_ms, _ = timed(["rustc", "-O", str(rs_src), "-o", str(rs_bin)])
            rs_ms, rs_out = bench_bin([str(rs_bin)])
            rs_kb = round(rs_bin.stat().st_size / 1024.0, 1)

            # 4. Go
            go_src = tmp / f"{slug}.go"
            go_bin = tmp / f"{slug}_go"
            go_src.write_text(w["go"])
            go_build_ms, _ = timed(["go", "build", "-o", str(go_bin), str(go_src)])
            go_ms, go_out = bench_bin([str(go_bin)])
            go_kb = round(go_bin.stat().st_size / 1024.0, 1)

            # 5. Python
            py_ms = None
            if not w.get("skip_py"):
                py_src = tmp / f"{slug}.py"
                py_src.write_text(w["py"])
                py_ms, py_out = bench_bin(["python3", str(py_src)], runs=3)
                assert (
                    py_out == tek_out
                ), f"py mismatch on {w['name']}: {py_out!r} vs {tek_out!r}"

            assert (
                blood_out == tek_out
            ), f"blood mismatch on {w['name']}: {blood_out!r} vs {tek_out!r}"
            assert (
                rs_out == tek_out
            ), f"rust mismatch on {w['name']}: {rs_out!r} vs {tek_out!r}"
            assert (
                go_out == tek_out
            ), f"go mismatch on {w['name']}: {go_out!r} vs {tek_out!r}"

            rows.append(
                {
                    "name": w["name"],
                    "output": tek_out,
                    "runtime_ms": {
                        "tektite": tek_ms,
                        "blood": blood_ms,
                        "rust": rs_ms,
                        "go": go_ms,
                        "python": py_ms,
                    },
                    "check_warm_ms": {
                        "tektite": tek_check_ms,
                        "blood": blood_check_ms,
                    },
                    "build_release_ms": {
                        "tektite": round(tek_build_ms, 1),
                        "blood": round(blood_build_ms, 1),
                        "rust": round(rs_build_ms, 1),
                        "go": round(go_build_ms, 1),
                    },
                    "binary_kb": {
                        "tektite": tek_kb,
                        "blood": blood_kb,
                        "rust": rs_kb,
                        "go": go_kb,
                    },
                }
            )
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
