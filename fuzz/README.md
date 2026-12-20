# Coverage-Guided `cargo-fuzz` (`libFuzzer`) Harnesses

These targets fuzz Tektite's compiler pipeline, MIR differential oracle, Mach-O ad-hoc code signer, TUI ANSI/mouse/paste parser, gzip decoder, and package manifest parser with `libFuzzer` edge coverage.

## Usage (requires nightly Rust + `cargo-fuzz`)

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_compiler_pipeline -- -max_total_time=300
cargo +nightly fuzz run fuzz_mir_diff -- -max_total_time=120
cargo +nightly fuzz run fuzz_macho_signer -- -max_total_time=120
cargo +nightly fuzz run fuzz_tui_parser -- -max_total_time=120
cargo +nightly fuzz run fuzz_gzip_archive -- -max_total_time=120
cargo +nightly fuzz run fuzz_pkg_manifest -- -max_total_time=120
```

In-process deterministic + evolutionary fuzzing and deep verification also run inside `cargo test --workspace --locked` (set `TEKTITE_REQUIRE_DEEP_VERIFY=1` to require `qemu-aarch64` live cross-arch differential tests and `everystate conform` trace conformance):

- `crates/tektite-cli/tests/compiler_brute_fuzz.rs`
- `crates/tektite-cli/tests/deep_pass2_fuzz.rs`
- `crates/tektite-cli/tests/verification_deep.rs`
- `crates/tektite-runtime-core/tests/runtime_fuzz.rs`
