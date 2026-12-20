# 05. AI-First Developer Experience, DST & Flight Recorder

## 1. Structured JSON Diagnostics (`--error-format=json`)

Conforms to `spec/diagnostics.schema.json` with stable error codes, exact byte/line/col spans, refinement counterexamples, and `machine_applicable` fix-it patches.

## 2. Sub-50ms `tektite check` & Introspection

- BLAKE3 per-item incremental cache skips codegen.
- `tektite bench --json`: First-class `bench` blocks reporting median/p95/p99 latency, throughput, allocations, and baseline regression diffs.
- `tektite inspect <symbol> --json`: Reports memory layout, CoW vs. in-place lowering, DataFrame fusion/pushdown, and SIMD vectorization.
- `tektite fmt`: Single canonical style.

## 3. Deterministic Simulation Testing (`std::sim`)

Because `Clock`, `Rand`, `Fs`, `Net`, and `Async` are explicit typed effects, `tektite test --dst --seed=42` swaps all of them for a deterministic, seeded virtual simulator:

- Injects packet drops, network partitions, clock jumps, and partial disk writes.
- Any failure is 100% reproducible by re-running with the same `--seed`.

## 4. Built-In Flight Recorder (`std::trace`)

A low-overhead, lock-free ring buffer for structured spans and allocation events that dumps Chrome Trace (`perfetto`) JSON or OTLP on demand—allowing both humans and AI agents to inspect tail-latency spikes without external profilers.
