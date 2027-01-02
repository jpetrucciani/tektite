#!/usr/bin/env bash
# Local pre-push CI parity gate — catches every class of CI regression BEFORE pushing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

echo "==> [1/8] Static CI footgun checks"
if rg -n 'join\("target/release/tektite"\)' crates/*/tests/; then
  echo "error: tests must use tektite_bin(), never hardcoded target/release/tektite" >&2
  exit 1
fi

echo "==> [2/8] Format check (cargo fmt)"
cargo fmt --all -- --check

echo "==> [3/8] 4-config Clippy matrix (-D warnings)"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p tektite-runtime-core --features "c_abi,tls" --all-targets -- -D warnings
cargo clippy -p tektite-runtime-core --no-default-features --features "c_abi,web" --all-targets -- -D warnings
cargo clippy -p tektite-runtime-core --no-default-features --features c_abi --all-targets -- -D warnings

echo "==> [4/8] Fresh host runtime staticlibs (matching CI)"
cargo build --locked -p tektite-runtime -p tektite-jit-rt
cargo build --profile release-core --locked --features "c_abi,tls" -p tektite-runtime-core

echo "==> [5/8] Workspace & core tests (nextest --profile ci)"
cargo nextest run --profile ci --workspace --locked
cargo nextest run --profile ci -p tektite-runtime-core --features "c_abi,tls" --lib --locked

echo "==> [6/8] TLA+ formal verification & mutation kills"
./scripts/verify-tla.sh

echo "==> [7/8] V8 WebAssembly Studio runtime & 0-byte arena leak gate"
node scripts/test-wasm-runtime.mjs docs/public/studio

echo "==> [8/8] VitePress docs build & Cargo.toml/CHANGELOG.md sync check"
pnpm --dir docs build
python3 - <<'PY'
import pathlib, re, sys, tomllib
data = tomllib.loads(pathlib.Path("Cargo.toml").read_text())
version = data.get("workspace", {}).get("package", {}).get("version") or data["package"]["version"]
text = pathlib.Path("CHANGELOG.md").read_text(encoding="utf-8")
m = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", text, re.M | re.S)
if not m or not m.group(1).strip():
    sys.exit(f"error: CHANGELOG.md is missing a non-empty '## [{version}]' section")
print(f"CHANGELOG.md sync OK for v{version}")
PY

echo "ALL LOCAL CI PARITY CHECKS PASSED!"
