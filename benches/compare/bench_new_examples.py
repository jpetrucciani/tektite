#!/usr/bin/env python3
"""
Head-to-head standalone native release benchmark for Tektite examples 13..17
vs. Rust (`rustc -O`), Go (`go build`), and Python 3.

Verifies identical exit codes across all 4 languages on every workload and measures:
  - Standalone native runtime (median ms)
  - Release compile time (ms)
  - Standalone binary size (KB)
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


RUST_SOURCES = {
    "13_proto_order_router": r"""
use std::hint::black_box;
fn order_notional_cents(qty: i64, limit_px_cents: i64) -> i64 { qty * limit_px_cents }
fn fee_bps(notional_cents: i64, rate_bps: i64) -> i64 { (notional_cents * rate_bps) / 10000 }
fn passes_pretrade_risk(qty: i64, limit_px_cents: i64, max_qty: i64, max_notional_cents: i64) -> bool {
    if qty <= 0 || limit_px_cents <= 0 { return false; }
    if qty > max_qty { return false; }
    qty * limit_px_cents <= max_notional_cents
}
fn route_venue_id(qty: i64, is_urgent: bool) -> i64 {
    if is_urgent { return 1; }
    if qty >= 1000 { return 2; }
    3
}
fn main() {
    let n = black_box(2_000_000i64);
    let mut checksum = 0i64;
    for i in 1..=n {
        let qty = (i % 600) + 1;
        let px = 10000 + (i % 150) * 50;
        if qty > 0 && px > 0 && passes_pretrade_risk(qty, px, 500, 7_500_000) {
            let notional = order_notional_cents(qty, px);
            if notional >= 0 {
                let fee = fee_bps(notional, 5);
                let venue = route_venue_id(qty, i % 7 == 0);
                checksum += fee + venue;
            }
        }
    }
    std::process::exit((checksum % 256) as i32);
}
""",
    "14_flatbuf_tick_engine": r"""
use std::hint::black_box;
fn mid_price_ticks(bid: i64, ask: i64) -> i64 { (bid + ask) / 2 }
fn spread_bps(bid: i64, ask: i64) -> i64 { ((ask - bid) * 10000) / bid }
fn rolling_vwap_ticks(n_ticks: i64, base_px: i64) -> i64 {
    let mut sum_notional = 0i64;
    let mut sum_qty = 0i64;
    for i in 0..n_ticks {
        let px = base_px + (i % 7) * 5;
        let qty = 10 + (i % 5) * 10;
        sum_notional += px * qty;
        sum_qty += qty;
    }
    sum_notional / sum_qty
}
fn main() {
    let n = black_box(2_000_000i64);
    let vwap = rolling_vwap_ticks(n, black_box(10000));
    let mut spread_acc = 0i64;
    for i in 0..n {
        let bid = 10000 + (i % 50) * 10;
        let ask = bid + 5 + (i % 20);
        if bid > 0 && ask >= bid {
            spread_acc += spread_bps(bid, ask) + (mid_price_ticks(bid, ask) % 17);
        }
    }
    std::process::exit(((vwap + spread_acc) % 256) as i32);
}
""",
    "15_network_packet_parser": r"""
use std::hint::black_box;
fn udp_payload_bytes(udp_total_len: i64) -> i64 { udp_total_len - 8 }
fn is_valid_ipv4_ihl(version_ihl: i64) -> bool {
    let version = version_ihl / 16;
    let ihl = version_ihl % 16;
    version == 4 && ihl >= 5
}
fn main() {
    let n = black_box(5_000_000i64);
    let mut total = 0i64;
    for i in 0..n {
        let v_ihl = 64 + (i % 16);
        if is_valid_ipv4_ihl(v_ihl) {
            let udp_len = 8 + (i % 1400);
            if udp_len >= 8 {
                total += udp_payload_bytes(udp_len);
            }
        }
    }
    std::process::exit((total % 256) as i32);
}
""",
    "16_dst_consensus_sim": r"""
use std::hint::black_box;
fn quorum_size(cluster_nodes: i64) -> i64 { (cluster_nodes / 2) + 1 }
fn has_quorum(votes: i64, cluster_nodes: i64) -> bool { votes >= quorum_size(cluster_nodes) }
fn retry_backoff_ms(attempt: i64, base_ms: i64, cap_ms: i64) -> i64 {
    let mut delay = base_ms;
    for _ in 0..attempt {
        delay *= 2;
        if delay >= cap_ms { return cap_ms; }
    }
    delay
}
fn simulate_heartbeat_rounds(rounds: i64) -> i64 {
    let mut acks = 0i64;
    for r in 0..rounds {
        if r % 5 != 0 { acks += 1; }
    }
    acks
}
fn main() {
    let acks = simulate_heartbeat_rounds(black_box(2_000_000));
    let mut score = acks;
    let n = black_box(500_000i64);
    for i in 0..n {
        let nodes = (i % 9) + 1;
        let votes = (i * 3) % (nodes + 1);
        if votes >= 0 && nodes > 0 && has_quorum(votes, nodes) {
            let att = i % 8;
            if att >= 0 {
                score += retry_backoff_ms(att, 10, 500);
            }
        }
    }
    std::process::exit((score % 256) as i32);
}
""",
    "17_mvs_matrix_ops": r"""
use std::hint::black_box;
fn bump_counter(x: &mut i64, delta: i64) { *x += delta; }
fn fibonacci(n: i64) -> i64 {
    if n <= 1 { return n; }
    let (mut a, mut b) = (0i64, 1i64);
    for _ in 2..=n {
        let next = a + b;
        a = b;
        b = next;
    }
    b
}
fn count_primes_up_to(limit: i64) -> i64 {
    let mut count = 0i64;
    for n in 2..=limit {
        let mut is_prime = true;
        let mut d = 2i64;
        while d * d <= n {
            if n % d == 0 { is_prime = false; break; }
            d += 1;
        }
        if is_prime { count += 1; }
    }
    count
}
fn main() {
    let primes = count_primes_up_to(black_box(100_000));
    let mut total = primes;
    let iters = black_box(200_000i64);
    for i in 0..iters {
        let k = 20 + (i % 21);
        if k >= 0 {
            let f = fibonacci(k);
            bump_counter(&mut total, f % 97);
        }
    }
    std::process::exit((total % 256) as i32);
}
""",
}

GO_SOURCES = {
    "13_proto_order_router": r"""package main
import "os"
func orderNotionalCents(qty, px int64) int64 { return qty * px }
func feeBps(notional, rate int64) int64 { return (notional * rate) / 10000 }
func passesPretradeRisk(qty, px, maxQty, maxNotional int64) bool {
	if qty <= 0 || px <= 0 || qty > maxQty { return false }
	return qty*px <= maxNotional
}
func routeVenueID(qty int64, urgent bool) int64 {
	if urgent { return 1 }
	if qty >= 1000 { return 2 }
	return 3
}
func main() {
	var checksum int64
	for i := int64(1); i <= 2000000; i++ {
		qty := (i % 600) + 1
		px := 10000 + (i%150)*50
		if qty > 0 && px > 0 && passesPretradeRisk(qty, px, 500, 7500000) {
			notional := orderNotionalCents(qty, px)
			if notional >= 0 {
				checksum += feeBps(notional, 5) + routeVenueID(qty, i%7 == 0)
			}
		}
	}
	os.Exit(int(checksum % 256))
}
""",
    "14_flatbuf_tick_engine": r"""package main
import "os"
func midPriceTicks(bid, ask int64) int64 { return (bid + ask) / 2 }
func spreadBps(bid, ask int64) int64 { return ((ask - bid) * 10000) / bid }
func rollingVwapTicks(nTicks, basePx int64) int64 {
	var sumNotional, sumQty int64
	for i := int64(0); i < nTicks; i++ {
		px := basePx + (i%7)*5
		qty := 10 + (i%5)*10
		sumNotional += px * qty
		sumQty += qty
	}
	return sumNotional / sumQty
}
func main() {
	vwap := rollingVwapTicks(2000000, 10000)
	var spreadAcc int64
	for i := int64(0); i < 2000000; i++ {
		bid := 10000 + (i%50)*10
		ask := bid + 5 + (i % 20)
		if bid > 0 && ask >= bid {
			spreadAcc += spreadBps(bid, ask) + (midPriceTicks(bid, ask) % 17)
		}
	}
	os.Exit(int((vwap + spreadAcc) % 256))
}
""",
    "15_network_packet_parser": r"""package main
import "os"
func udpPayloadBytes(udpTotalLen int64) int64 { return udpTotalLen - 8 }
func isValidIpv4Ihl(v int64) bool { return (v/16) == 4 && (v%16) >= 5 }
func main() {
	var total int64
	for i := int64(0); i < 5000000; i++ {
		vIhl := 64 + (i % 16)
		if isValidIpv4Ihl(vIhl) {
			udpLen := 8 + (i % 1400)
			if udpLen >= 8 {
				total += udpPayloadBytes(udpLen)
			}
		}
	}
	os.Exit(int(total % 256))
}
""",
    "16_dst_consensus_sim": r"""package main
import "os"
func quorumSize(n int64) int64 { return (n / 2) + 1 }
func hasQuorum(v, n int64) bool { return v >= quorumSize(n) }
func retryBackoffMs(attempt, base, capMs int64) int64 {
	delay := base
	for i := int64(0); i < attempt; i++ {
		delay *= 2
		if delay >= capMs { return capMs }
	}
	return delay
}
func simulateHeartbeatRounds(rounds int64) int64 {
	var acks int64
	for r := int64(0); r < rounds; r++ {
		if r%5 != 0 { acks++ }
	}
	return acks
}
func main() {
	score := simulateHeartbeatRounds(2000000)
	for i := int64(0); i < 500000; i++ {
		nodes := (i % 9) + 1
		votes := (i * 3) % (nodes + 1)
		if votes >= 0 && nodes > 0 && hasQuorum(votes, nodes) {
			att := i % 8
			if att >= 0 {
				score += retryBackoffMs(att, 10, 500)
			}
		}
	}
	os.Exit(int(score % 256))
}
""",
    "17_mvs_matrix_ops": r"""package main
import "os"
func bumpCounter(x *int64, delta int64) { *x += delta }
func fibonacci(n int64) int64 {
	if n <= 1 { return n }
	var a, b int64 = 0, 1
	for i := int64(2); i <= n; i++ {
		a, b = b, a+b
	}
	return b
}
func countPrimesUpTo(limit int64) int64 {
	var count int64
	for n := int64(2); n <= limit; n++ {
		isPrime := true
		for d := int64(2); d*d <= n; d++ {
			if n%d == 0 {
				isPrime = false
				break
			}
		}
		if isPrime { count++ }
	}
	return count
}
func main() {
	total := countPrimesUpTo(100000)
	for i := int64(0); i < 200000; i++ {
		k := 20 + (i % 21)
		if k >= 0 {
			bumpCounter(&total, fibonacci(k)%97)
		}
	}
	os.Exit(int(total % 256))
}
""",
}

PY_SOURCES = {
    "13_proto_order_router": r"""import sys
def main():
    checksum = 0
    for i in range(1, 2000001):
        qty = (i % 600) + 1
        px = 10000 + (i % 150) * 50
        if qty <= 500 and qty * px <= 7500000:
            fee = (qty * px * 5) // 10000
            venue = 1 if (i % 7 == 0) else (2 if qty >= 1000 else 3)
            checksum += fee + venue
    sys.exit(checksum % 256)
main()
""",
    "14_flatbuf_tick_engine": r"""import sys
def main():
    sum_n = 0
    sum_q = 0
    for i in range(2000000):
        px = 10000 + (i % 7) * 5
        qty = 10 + (i % 5) * 10
        sum_n += px * qty
        sum_q += qty
    vwap = sum_n // sum_q
    spread_acc = 0
    for i in range(2000000):
        bid = 10000 + (i % 50) * 10
        ask = bid + 5 + (i % 20)
        spread_acc += ((ask - bid) * 10000) // bid + (((bid + ask) // 2) % 17)
    sys.exit((vwap + spread_acc) % 256)
main()
""",
    "15_network_packet_parser": r"""import sys
def main():
    total = 0
    for i in range(5000000):
        v = 64 + (i % 16)
        if (v // 16) == 4 and (v % 16) >= 5:
            total += i % 1400
    sys.exit(total % 256)
main()
""",
    "16_dst_consensus_sim": r"""import sys
def retry_backoff_ms(attempt, base_ms, cap_ms):
    delay = base_ms
    for _ in range(attempt):
        delay *= 2
        if delay >= cap_ms:
            return cap_ms
    return delay
def main():
    acks = 0
    for r in range(2000000):
        if r % 5 != 0:
            acks += 1
    score = acks
    for i in range(500000):
        nodes = (i % 9) + 1
        votes = (i * 3) % (nodes + 1)
        if votes >= (nodes // 2) + 1:
            score += retry_backoff_ms(i % 8, 10, 500)
    sys.exit(score % 256)
main()
""",
    "17_mvs_matrix_ops": r"""import sys
def fib(n):
    if n <= 1:
        return n
    a, b = 0, 1
    for _ in range(2, n + 1):
        a, b = b, a + b
    return b
def count_primes(limit):
    c = 0
    for n in range(2, limit + 1):
        p = True
        d = 2
        while d * d <= n:
            if n % d == 0:
                p = False
                break
            d += 1
        if p:
            c += 1
    return c
def main():
    total = count_primes(100000)
    for i in range(200000):
        total += fib(20 + (i % 21)) % 97
    sys.exit(total % 256)
main()
""",
}


def timed_exec(cmd: list[str], runs: int = 5) -> tuple[float, int]:
    times = []
    rc = -1
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True)
        dt = (time.perf_counter() - t0) * 1000.0
        rc = r.returncode
        times.append(dt)
    return round(statistics.median(times), 2), rc


def main() -> None:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="tektite_new_bench_"))
    try:
        rows = []
        for name in [
            "13_proto_order_router",
            "14_flatbuf_tick_engine",
            "15_network_packet_parser",
            "16_dst_consensus_sim",
            "17_mvs_matrix_ops",
        ]:
            tek_src = ROOT / f"examples/{name}.tek"
            tek_bin = tmp / f"{name}_tek"
            rs_src = tmp / f"{name}.rs"
            rs_bin = tmp / f"{name}_rs"
            go_src = tmp / f"{name}.go"
            go_bin = tmp / f"{name}_go"
            py_src = tmp / f"{name}.py"

            rs_src.write_text(RUST_SOURCES[name])
            go_src.write_text(GO_SOURCES[name])
            py_src.write_text(PY_SOURCES[name])

            # Compile timings
            t0 = time.perf_counter()
            subprocess.run(
                [
                    str(TEKTITE_BIN),
                    "build",
                    "--release",
                    str(tek_src),
                    "-o",
                    str(tek_bin),
                ],
                check=True,
                capture_output=True,
            )
            tek_build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            t0 = time.perf_counter()
            subprocess.run(
                ["rustc", "-O", str(rs_src), "-o", str(rs_bin)],
                check=True,
                capture_output=True,
            )
            rs_build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            t0 = time.perf_counter()
            subprocess.run(
                ["go", "build", "-o", str(go_bin), str(go_src)],
                check=True,
                capture_output=True,
            )
            go_build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            # Runtime timings (median of 9 for native, 3 for Python)
            tek_ms, tek_rc = timed_exec([str(tek_bin)], runs=9)
            rs_ms, rs_rc = timed_exec([str(rs_bin)], runs=9)
            go_ms, go_rc = timed_exec([str(go_bin)], runs=9)
            py_ms, py_rc = timed_exec(["python3", str(py_src)], runs=3)

            assert (
                tek_rc == rs_rc == go_rc == py_rc
            ), f"Exit code mismatch on {name}: tek={tek_rc}, rs={rs_rc}, go={go_rc}, py={py_rc}"

            rows.append(
                {
                    "example": f"{name}.tek",
                    "exit_code": tek_rc,
                    "runtime_ms": {
                        "tektite_aot": tek_ms,
                        "rust_opt": rs_ms,
                        "go": go_ms,
                        "python": py_ms,
                    },
                    "compile_ms": {
                        "tektite_release": tek_build_ms,
                        "rustc_opt": rs_build_ms,
                        "go_build": go_build_ms,
                    },
                    "binary_kb": {
                        "tektite": round(tek_bin.stat().st_size / 1024.0, 1),
                        "rust": round(rs_bin.stat().st_size / 1024.0, 1),
                        "go": round(go_bin.stat().st_size / 1024.0, 1),
                    },
                }
            )
        print(json.dumps(rows, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
