#!/usr/bin/env bash
# Build zero-dependency `libtektite_runtime_core.a` archives for cross-compilation targets
# so `tektite build --release --target <triple>` links native executables from Linux, macOS,
# or Windows to any target OS/architecture.
set -euo pipefail

FEATURES="${TEKTITE_CROSS_FEATURES:-c_abi}"
TARGETS=("$@")
if [ "${#TARGETS[@]}" -eq 0 ]; then
  TARGETS=(
    "x86_64-unknown-linux-musl"
    "aarch64-unknown-linux-musl"
    "aarch64-apple-darwin"
    "x86_64-pc-windows-gnu"
  )
fi

# Ensure mingw dlltool is on PATH if present in Nix store (needed for `windows-gnu` build-std)
if ! command -v x86_64-w64-mingw32-dlltool >/dev/null 2>&1; then
  for d in /nix/store/*-x86_64-w64-mingw32-*/bin; do
    if [ -x "$d/x86_64-w64-mingw32-dlltool" ]; then
      export PATH="$d:$PATH"
      break
    fi
  done
fi

SYSROOT="$(rustc --print sysroot)"
HAS_RUST_SRC=0
if [ -d "$SYSROOT/lib/rustlib/src/rust/library" ]; then
  HAS_RUST_SRC=1
fi

for target in "${TARGETS[@]}"; do
  echo "==> Building tektite-runtime-core (${FEATURES}) for ${target}"
  build_core() {
    local feat="$1"
    local no_def="$2"
    local out_name="$3"
    local args=()
    if [ "$no_def" = "1" ]; then
      args+=("--no-default-features")
    fi
    if [ -d "$SYSROOT/lib/rustlib/${target}/lib" ]; then
      cargo build --release --locked "${args[@]}" --features "${feat}" --target "${target}" -p tektite-runtime-core
    elif [ "$HAS_RUST_SRC" -eq 1 ]; then
      RUSTFLAGS="${RUSTFLAGS:-} -C panic=abort" cargo build --release --locked -Z build-std=std,panic_abort "${args[@]}" --features "${feat}" --target "${target}" -p tektite-runtime-core
    else
      echo "error: neither prebuilt rust-std for ${target} nor rust-src is installed." >&2
      echo "       run: rustup target add ${target}   (or install the rust-src component)" >&2
      exit 1
    fi
    if [ "$out_name" != "libtektite_runtime_core.a" ]; then
      cp "target/${target}/release/libtektite_runtime_core.a" "target/${target}/release/${out_name}"
    fi
    ls -lh "target/${target}/release/${out_name}"
  }

  if [ "${TEKTITE_CROSS_SPLIT:-0}" = "1" ]; then
    build_core "c_abi" "1" "libtektite_runtime_core_slim.a"
    build_core "c_abi,web" "1" "libtektite_runtime_core_web.a"
  fi
  build_core "${FEATURES}" "${TEKTITE_CROSS_SLIM:-0}" "libtektite_runtime_core.a"
done

echo "All requested cross-target runtime staticlibs built cleanly."
