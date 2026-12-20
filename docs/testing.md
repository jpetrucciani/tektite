# Unit & E2E Testing (`tektite test`)

Tektite ships a **batteries-included unit and E2E/integration testing framework** built into the language, runtime, and CLI — engineered specifically for fast developer and AI coding-agent feedback loops.

---

## Quick Start

Every project created with `tektite new my_app` scaffolds both inline unit tests (`src/main.tek`) and black-box E2E tests (`tests/e2e_test.tek`):

```bash
# Auto-discover and run all unit + E2E tests in the project
tektite test

# Filter by suite kind or substring
tektite test --unit
tektite test --e2e
tektite test --filter http_sqlite

# Agent-first JSON output with structured diffs, file:line:col & one-line repros
tektite test --json --fail-fast

# Skip unchanged passing tests using BLAKE3 content hashing
tektite test --changed

# Create or refresh golden snapshots (`assert_snapshot`)
tektite test --update-snapshots

# Deterministic simulation testing (`SimRuntime`)
tektite test --dst --seed 42
```

---

## Built-In Assertions

All assertions automatically capture the exact source byte offset (resolved to `file:line:col` + offending source line) and record structured `expected`, `actual`, and unified `diff` fields without unwinding across Cranelift frames:

| Assertion                           | Semantics                                                                                                   |
| :---------------------------------- | :---------------------------------------------------------------------------------------------------------- |
| `assert(cond)`                      | Fails if `cond == false`                                                                                    |
| `assert_eq(actual, expected)`       | Integer equality with structured `expected` vs `actual`                                                     |
| `assert_ne(actual, unexpected)`     | Integer inequality                                                                                          |
| `assert_gt(lhs, rhs)`               | Strict greater-than (`lhs > rhs`)                                                                           |
| `assert_lt(lhs, rhs)`               | Strict less-than (`lhs < rhs`)                                                                              |
| `assert_str_eq(actual, expected)`   | String equality with line-by-line unified diff                                                              |
| `assert_contains(haystack, needle)` | Substring assertion                                                                                         |
| `assert_snapshot(name, actual)`     | Compares `actual` against `<dir>/__snapshots__/<name>.snap` (auto-updated with `--update-snapshots` / `-u`) |

---

## E2E & Integration Harness (`std::test`)

Every resource created inside a `test "..."` block is tracked in the active test session and **automatically cleaned up when the test exits** (stopping ephemeral HTTP servers and removing temp directories unless `--keep-tmp` is passed on failure):

| Helper                                    | Purpose                                                                           |
| :---------------------------------------- | :-------------------------------------------------------------------------------- |
| `test_tempdir() -> Str`                   | Ephemeral unique temp directory (auto-removed on teardown)                        |
| `test_path_join(dir, rel) -> Str`         | Cross-platform path join                                                          |
| `test_run_cmd(cmd, args) -> i64`          | Run an external command as an isolated child process                              |
| `test_run_tek(path, args) -> i64`         | Black-box E2E: run `tektite run <path> -- <args>` in a child process              |
| `test_build_and_exec(path, args) -> i64`  | Full AOT E2E: compile `<path>` to a temp native ELF and execute it                |
| `test_proc_exit(run_id) -> i64`           | Child process exit code                                                           |
| `test_proc_stdout(run_id) -> Str`         | Captured child stdout                                                             |
| `test_proc_stderr(run_id) -> Str`         | Captured child stderr                                                             |
| `test_http_start() -> i64`                | Spawn an ephemeral SQLite-WAL HTTP server on `127.0.0.1:0` (zero port collisions) |
| `test_http_url(srv_id, path) -> Str`      | Build `http://127.0.0.1:<port><path>`                                             |
| `test_http_post_status(url, json) -> i64` | Send HTTP `POST` with JSON body and return status code                            |
| `test_http_post_body(url, json) -> Str`   | Send HTTP `POST` with JSON body and return response body                          |
| `test_seed() -> i64`                      | Active deterministic `--seed` value                                               |

Combine these directly with Plan 9 `ns_new()` / `ns_write_str()` / `ns_read_str()` and in-memory `sqlite_open_str(":memory:")` for fast, zero-flake integration tests.

---

## Example (`examples/31_testing_showcase.tek`)

```tek
import std::test
import std::ns
import std::sqlite

test "unit_plan9_namespace_and_sqlite_isolation" {
    let ns = ns_new()
    let _ = ns_write_str(ns, "/kv/service", "orders")
    assert_str_eq(ns_read_str(ns, "/kv/service"), "orders")

    let db = sqlite_open_str(":memory:")
    let _ = sqlite_exec_str(db, "CREATE TABLE t (v INT); INSERT INTO t VALUES (10), (32);")
    assert_eq(sqlite_query_i64_str(db, "SELECT SUM(v) FROM t"), 42)
    let _ = sqlite_close(db)
}

test "e2e_http_sqlite_api_roundtrip" {
    let srv = test_http_start()
    let health = test_http_url(srv, "/healthz")
    assert_eq(http_get_status(health), 200)

    let items = test_http_url(srv, "/api/v1/items")
    assert_eq(test_http_post_status(items, "{\"name\":\"tektite\",\"qty\":4,\"price\":19.5}"), 201)
}
```

---

## Machine-Readable JSON Output (`--json`)

Running `tektite test --json` suppresses noisy stdout (capturing it per test) and emits structured JSON ideal for CI and AI coding agents:

```json
{
  "schema_version": "1.0",
  "status": "failed",
  "summary": {
    "total": 1,
    "passed": 0,
    "failed": 1,
    "cached": 0,
    "skipped": 0,
    "compile_errors": 0,
    "duration_ms": 2.41,
    "seed": 42
  },
  "tests": [
    {
      "file": "tests/api_test.tek",
      "name": "e2e_health",
      "kind": "e2e",
      "line": 4,
      "status": "fail",
      "duration_ms": 1.12,
      "failure": {
        "kind": "assert_str_eq",
        "message": "assert_str_eq failed: expected `ok`, got `err`",
        "file": "tests/api_test.tek",
        "line": 6,
        "col": 5,
        "source_line": "assert_str_eq(body, \"ok\")",
        "expected": "ok",
        "actual": "err",
        "diff": "- ok\n+ err"
      },
      "repro": "tektite test tests/api_test.tek --filter e2e_health --seed 42"
    }
  ]
}
```

---

## Advanced Testing Capabilities

### Effect Mocking (`test_mock_http`, `test_mock_fs`, `test_mock_reset`)

Test cloud APIs (such as Kubernetes EphemeralContainers or REST backends) and virtual configs completely offline with zero network sockets or temp files:

```tek
test "offline_api_mock" {
    let _ = test_mock_reset()
    let _ = test_mock_http("https://api.example.test/v1/status", 200, "{\"ok\":true}")
    let _ = test_mock_fs("/etc/app.toml", "env = \"prod\"")
    assert_eq(http_get_status("https://api.example.test/v1/status"), 200)
    assert_contains(fs_read_str("/etc/app.toml"), "prod")
    let _ = test_mock_reset()
}
```

### Deterministic Property / Fuzz Testing, Parallelism, Coverage, Offline Deps & Doctests

| Flag                                         | Purpose                                                                                                                             |
| :------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------- |
| `--fuzz <N>`                                 | Run each test `N` times with deterministic advancing seeds (`test_fuzz_i64(min, max)`), reporting the exact failing seed in `repro` |
| `--jobs <N>` / `-j <N>`                      | Execute discovered `.tek` test files in parallel across `N` worker threads                                                          |
| `--coverage`                                 | Track executed `.tek` statements via instrumented MIR and report line coverage percentage (human & JSON)                            |
| `--doc`                                      | Extract and compile/execute fenced ` ```tek ` doctest blocks from `///` and `//!` doc comments                                      |
| `--dep <name=path>`                          | Map locked dependencies directly for `TEKTITE_OFFLINE=1` and Nix `buildTek` `checkPhase` runs                                       |
| `--list` / `--nocapture` / `--keep-tmp`      | List discovered tests, stream stdout live, or keep temp dirs on failure for inspection                                              |
| `--timeout-ms <ms>` / `--format=human\|json` | Configure per-test wall-clock timeout and human/JSON report format                                                                  |
| `.tek` Call-Stack Backtraces                 | Every failing test automatically includes the `.tek` call stack (`failure.backtrace`) with resolved source line numbers             |
