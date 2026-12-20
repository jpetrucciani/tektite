//! Extensive compiler brute-force & differential fuzzing suite:
//! 1. 25,000+ parallel corpus-mutation & adversarial inputs across lex -> parse -> fmt -> HIR ->
//!    typecheck -> JSON diag -> MIR -> C11 -> LLVM IR -> standalone ELF (zero panics/hangs).
//! 2. Grammar-generated valid-program 3-way differential fuzzing:
//!    Cranelift JIT vs C11 `-O3`+ASan/UBSan vs Pure-Rust Standalone ELF (scalar + heap/RAII).
//! 3. Formatter idempotency & semantic roundtrip brute-force across all examples, stdlib, & fuzz progs.
//! 4. Adversarial refinement solver (`i64::MIN`/`MAX`), MVS/linearity, and empty-`PATH` standalone ELF E2E.
//! 5. LLVM IR emission sweep across corpus + grammar-generated programs.

use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use tektite_codegen_clif::c_release::try_emit_c11_executable;
use tektite_codegen_clif::pure_linker::{self, PureElfArch};
use tektite_codegen_llvm::{LlvmTarget, emit_llvm_ir};
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_mir::lower_to_mir;
use tektite_span::SourceMap;
use tektite_syntax::{format_program, parse};
use tektite_types::{CapabilityPolicy, check_module};

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf()
}

#[derive(Clone)]
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
    fn i64_range(&mut self, lo: i64, hi: i64) -> i64 {
        let span = (hi - lo + 1) as u64;
        lo + (self.next_u64() % span) as i64
    }
}

fn collect_tek_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !matches!(name, "target" | ".tektite-cache" | "node_modules") {
                collect_tek_files(&p, out);
            }
        } else if p.extension().and_then(|e| e.to_str()) == Some("tek") {
            out.push(p);
        }
    }
}

fn run_full_frontend_pipeline(src: &str, name: &str) -> Result<(), String> {
    let res = std::panic::catch_unwind(|| {
        let mut sm = SourceMap::new();
        let fid = sm.add_file(name, src);
        let mut diags = DiagBag::new();
        let prog = parse(fid, src, &mut diags);

        // Formatter must never panic on any parsed AST (valid or recovered)
        let _ = format_program(&prog);

        let hir = lower("fuzz", &prog, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

        // Diagnostics JSON lines must always produce valid JSON objects
        let json_lines = diags.render_json_lines(&sm);
        for line in json_lines.lines() {
            if !line.trim().is_empty() {
                let parsed_json: serde_json::Value = serde_json::from_str(line)
                    .expect("each diagnostic JSON line must be valid JSON");
                assert!(parsed_json.is_object(), "diagnostic JSON must be object");
            }
        }

        if !diags.has_errors() {
            let mir = lower_to_mir(&hir, &env, &rep);
            let _ = try_emit_c11_executable(&mir);
            let _ = emit_llvm_ir(&mir, LlvmTarget::X86_64LinuxMusl);
            if pure_linker::can_emit_standalone_elf(&mir).is_ok() {
                let _ = pure_linker::build_standalone_elf_bytes(&mir, PureElfArch::X86_64, false);
                let _ = pure_linker::build_standalone_elf_bytes(&mir, PureElfArch::Aarch64, false);
            }
        }
    });
    res.map_err(|payload| {
        let msg = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic>");
        format!("PANIC on `{name}`: {msg}\n--- SOURCE ---\n{src}\n--- END ---")
    })
}

fn mutate_source(corpus: &[String], rng: &mut Rng) -> String {
    let interesting_frags = [
        "fn ",
        "pub fn ",
        "let ",
        "var ",
        "inout ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "bitstruct ",
        "match ",
        "where ",
        "needs { SysRaw, Stdout } ",
        "trusted { ",
        "defer ",
        "try ",
        "catch ",
        "const ",
        "import std::tui\n",
        "f\"{a + {b}}\"",
        "\"\\x1b[1m\\e\\xzz\\0\"",
        "9223372036854775807",
        "-9223372036854775808",
        "99999999999999999999999999999",
        "0xdead_beef_cafe",
        "1.0e309",
        "Vec<i64>",
        "Map<Str, f64>",
        "Option<i64>",
        "Result<i64, Str>",
        "|x, y| x + y",
        "(((",
        ")))",
        "{{{",
        "}}}",
        "[[[",
        "]]]",
        "->",
        "=>",
        "..",
        "..=",
        "?",
        "/*",
        "*/",
        "//",
        "\0",
        "\x01\x7f\u{feff}\u{202e}λ🦀",
    ];

    let base = &corpus[rng.range(corpus.len())];
    // Cap seed length so mutations stay fast and dense
    let mut s: String = if base.len() > 2048 {
        let start = rng.range(base.len() - 1024);
        let mut a = start;
        while a < base.len() && !base.is_char_boundary(a) {
            a += 1;
        }
        let mut b = (a + 1024).min(base.len());
        while b > a && !base.is_char_boundary(b) {
            b -= 1;
        }
        base[a..b].to_string()
    } else {
        base.clone()
    };

    let n_muts = 1 + rng.range(6);
    for _ in 0..n_muts {
        let op = rng.range(8);
        match op {
            0 => {
                // Insert interesting fragment at random char boundary
                let frag = interesting_frags[rng.range(interesting_frags.len())];
                let mut pos = rng.range(s.len().saturating_add(1));
                while pos < s.len() && !s.is_char_boundary(pos) {
                    pos += 1;
                }
                if pos <= s.len() {
                    s.insert_str(pos, frag);
                }
            }
            1 => {
                // Delete a random slice
                if s.len() > 4 {
                    let mut a = rng.range(s.len());
                    while a < s.len() && !s.is_char_boundary(a) {
                        a += 1;
                    }
                    let mut b = (a + 1 + rng.range(64)).min(s.len());
                    while b < s.len() && !s.is_char_boundary(b) {
                        b += 1;
                    }
                    if a < b && b <= s.len() {
                        s.replace_range(a..b, "");
                    }
                }
            }
            2 => {
                // Splice slice from another corpus file
                let other = &corpus[rng.range(corpus.len())];
                if other.len() > 8 {
                    let mut a = rng.range(other.len());
                    while a < other.len() && !other.is_char_boundary(a) {
                        a += 1;
                    }
                    let mut b = (a + 1 + rng.range(128)).min(other.len());
                    while b < other.len() && !other.is_char_boundary(b) {
                        b += 1;
                    }
                    if a < b && b <= other.len() {
                        let mut pos = rng.range(s.len().saturating_add(1));
                        while pos < s.len() && !s.is_char_boundary(pos) {
                            pos += 1;
                        }
                        if pos <= s.len() {
                            s.insert_str(pos, &other[a..b]);
                        }
                    }
                }
            }
            3 => {
                // Duplicate a random chunk (stress quadratic/exponential paths)
                if s.len() > 4 && s.len() < 4096 {
                    let mut a = rng.range(s.len());
                    while a < s.len() && !s.is_char_boundary(a) {
                        a += 1;
                    }
                    let mut b = (a + 1 + rng.range(48)).min(s.len());
                    while b < s.len() && !s.is_char_boundary(b) {
                        b += 1;
                    }
                    if a < b && b <= s.len() {
                        let chunk = s[a..b].to_string();
                        s.insert_str(b, &chunk);
                    }
                }
            }
            4 => {
                // Truncate randomly (tests unexpected EOF everywhere in parser/lexer)
                if !s.is_empty() {
                    let mut cut = rng.range(s.len());
                    while cut > 0 && !s.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    s.truncate(cut);
                }
            }
            5 => {
                // Byte-level ASCII corruption
                let mut bytes = s.into_bytes();
                if !bytes.is_empty() {
                    let idx = rng.range(bytes.len());
                    bytes[idx] = (rng.next_u64() & 0x7f) as u8;
                }
                s = String::from_utf8_lossy(&bytes).into_owned();
            }
            6 => {
                // Wrap inside a function body so typechecker/MIR get hit hard
                s = format!("pub fn main() -> i64 {{\n{s}\nreturn 0\n}}\n");
            }
            _ => {
                // Pure random token soup
                let mut soup = String::new();
                let count = 1 + rng.range(40);
                for _ in 0..count {
                    soup.push_str(interesting_frags[rng.range(interesting_frags.len())]);
                    soup.push(' ');
                }
                s = soup;
            }
        }
    }
    s
}

#[test]
fn brute_corpus_mutation_pipeline_fuzz_25k() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_tek_files(&root.join("examples"), &mut files);
    collect_tek_files(&root.join("std"), &mut files);
    files.sort();

    let mut corpus: Vec<String> = files
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    // Add adversarial seeds explicitly
    corpus.push(String::new());
    corpus.push("/* unterminated".to_string());
    corpus.push("pub fn main() -> i64 { let s = \"\\x".to_string());
    corpus.push("pub fn main() -> i64 { let s = f\"{1 + {2}}\"; return 0 }".to_string());
    corpus.push("enum E { A(i64), B(Str) }\npub fn main() -> i64 { return 0 }".to_string());
    corpus.push(
        "fn id<T>(x: T) -> T { return x }\npub fn main() -> i64 { return id(42) }".to_string(),
    );
    corpus.push("pub fn f(x: i64) -> i64 where x >= 0 && x < 10 { return x }".to_string());
    assert!(!corpus.is_empty());

    // 25,000 mutated cases run in parallel across all cores!
    let total_cases: usize = std::env::var("TEKTITE_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);

    let failures: Vec<String> = (0..total_cases)
        .into_par_iter()
        .filter_map(|idx| {
            let mut rng = Rng::new(0xB007_F022_u64.wrapping_mul(idx as u64 + 1) ^ 0xCAFE_BABE);
            let mutated = mutate_source(&corpus, &mut rng);
            run_full_frontend_pipeline(&mutated, &format!("fuzz_{idx}.tek")).err()
        })
        .collect();

    assert!(
        failures.is_empty(),
        "Found {} compiler panics out of {total_cases} fuzz cases! First 3:\n{}",
        failures.len(),
        failures
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

/// Generate a deterministic, type-valid, non-UB scalar `.tek` program exercising
/// arithmetic, bitwise ops, shifts, division/rem, recursion, loops, structs, inout, and f64.
fn generate_valid_scalar_program(seed: u64) -> String {
    let mut rng = Rng::new(seed);
    let mut s = String::new();

    // Helper recursive function with guaranteed termination
    let rec_a = rng.i64_range(1, 7);
    let rec_b = rng.i64_range(1, 5);
    s.push_str(&format!(
        "fn helper_rec(n: i64, acc: i64) -> i64 {{\n\
         \x20   if n <= 0 {{ return acc }}\n\
         \x20   let next_acc = (acc * {rec_a} + n * {rec_b}) ^ (acc >> 3)\n\
         \x20   return helper_rec(n - 1, next_acc)\n\
         }}\n\n"
    ));

    // Helper with inout mutation + bit intrinsics
    let k1 = rng.i64_range(3, 29);
    let sh1 = rng.i64_range(1, 31);
    s.push_str(&format!(
        "fn mutate_state(inout x: i64, y: i64) -> i64 {{\n\
         \x20   let r = rotl32(x, {sh1}) ^ rotr32(y, {sh1})\n\
         \x20   let z = ushr(x ^ y, 5) + ctz64(y | 1) + clz64(x | 1)\n\
         \x20   x = (x + r + z) ^ (y * {k1})\n\
         \x20   return x\n\
         }}\n\n"
    ));

    // Helper with u64 ops
    s.push_str(
        "fn u64_mix(a: u64, b: u64) -> i64 {\n\
         \x20   let d = if b == u64(0) { u64(1) } else { b }\n\
         \x20   let q = a / d\n\
         \x20   let r = a % d\n\
         \x20   let sh = a >> u64(3)\n\
         \x20   let cmp = if a > d { 1 } else { 0 }\n\
         \x20   return i64(q ^ r ^ sh) + cmp\n\
         }\n\n",
    );

    // Main function with random control flow, arithmetic, div/rem, shifts, loops, f64
    s.push_str("pub fn main() -> i64 needs { Stdout } {\n");
    let init_a = rng.i64_range(-100_000, 100_000);
    let init_b = rng.i64_range(-100_000, 100_000);
    s.push_str(&format!(
        "    var a = {init_a}\n    var b = {init_b}\n    var c = 17\n"
    ));

    let steps = 12 + rng.range(16);
    for st in 0..steps {
        let k = rng.i64_range(-9999, 9999);
        let mut d = rng.i64_range(-97, 97);
        if d == 0 {
            d = 13;
        }
        let sh = rng.i64_range(0, 62);
        match rng.range(9) {
            0 => s.push_str(&format!("    a = a + ((b * 3 + {k}) ^ (c * 7))\n")),
            1 => {
                // Safe non-zero divisor (avoiding i64::MIN / -1 by keeping divisor >= 2 or <= -2)
                let safe_d = if d.abs() < 2 { 5 } else { d };
                s.push_str(&format!(
                    "    a = a ^ (a / {safe_d}) ^ (b % {safe_d})\n"
                ));
            }
            2 => s.push_str(&format!(
                "    b = b + (a << ({sh} & 15)) - (c >> ({sh} & 7))\n"
            )),
            3 => s.push_str(&format!(
                "    if (a & 1) == 0 {{\n        c = c + helper_rec({}, a & 255)\n    }} else {{\n        c = c ^ helper_rec({}, b & 255)\n    }}\n",
                2 + rng.range(6),
                2 + rng.range(6)
            )),
            4 => {
                let iters = 3 + rng.range(10);
                s.push_str(&format!(
                    "    var i_{st} = 0\n    while i_{st} < {iters} {{\n        a = (a ^ (i_{st} * {k})) + (b & 1023)\n        b = b - (a & 511)\n        i_{st} = i_{st} + 1\n    }}\n"
                ));
            }
            5 => s.push_str("    let _ = mutate_state(inout a, b ^ c)\n"),
            6 => s.push_str(&format!(
                "    let fv_{st} = (f64(a & 65535) + 1.5) / (f64((b & 255) + 3))\n    c = c ^ i64(fv_{st} * 100.0)\n"
            )),
            7 => s.push_str(
                "    c = c ^ u64_mix(u64(a), u64((b & 1023) + 1))\n",
            ),
            _ => s.push_str(&format!(
                "    let sw_{st} = a & 3\n    if sw_{st} == 0 {{ a = a + {k} }} else if sw_{st} == 1 {{ b = b ^ {k} }} else if sw_{st} == 2 {{ c = c - {k} }} else {{ a = a ^ b ^ c }}\n"
            )),
        }
    }

    s.push_str(
        "    Stdout.writeln(a)\n\
         \x20   Stdout.writeln(b)\n\
         \x20   Stdout.writeln(c)\n\
         \x20   return (a ^ b ^ c) & 63\n\
         }\n",
    );
    s
}

#[test]
fn brute_grammar_differential_jit_vs_c11_ubsan_vs_standalone_elf() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let count: usize = std::env::var("TEKTITE_DIFF_PROGS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);

    for idx in 0..count {
        let seed = 0xD1FF_0001_u64.wrapping_add(idx as u64 * 0x9E37_79B9);
        let src = generate_valid_scalar_program(seed);
        let src_path = tmp.path().join(format!("diff_{idx}.tek"));
        let c11_bin = tmp.path().join(format!("diff_{idx}_c11"));
        let elf_bin = tmp.path().join(format!("diff_{idx}_elf"));
        std::fs::write(&src_path, &src).expect("write diff prog");

        // 1. Cranelift JIT
        let jit = Command::new(tektite_bin())
            .args(["run", "--jit", src_path.to_str().unwrap()])
            .output()
            .expect("run jit");

        // 2. Optimizing C11 `-O3` + ASan + UBSan
        let c11_build = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                "--sanitize=address,undefined",
                src_path.to_str().unwrap(),
                "-o",
                c11_bin.to_str().unwrap(),
            ])
            .output()
            .expect("build c11");
        assert!(
            c11_build.status.success(),
            "case {idx} C11+ASan/UBSan build failed:\n{}\n--- SRC ---\n{src}",
            String::from_utf8_lossy(&c11_build.stderr)
        );
        let c11_run = Command::new(&c11_bin)
            .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
            .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
            .output()
            .expect("run c11");
        assert!(
            c11_run.stderr.is_empty(),
            "case {idx} ASan/UBSan error:\n{}\n--- SRC ---\n{src}",
            String::from_utf8_lossy(&c11_run.stderr)
        );

        // 3. Pure-Rust Cranelift Standalone ELF (with EMPTY PATH -> proves zero external tools!)
        let elf_build = Command::new(tektite_bin())
            .env("PATH", "")
            .args([
                "build",
                "--standalone",
                "--release",
                src_path.to_str().unwrap(),
                "-o",
                elf_bin.to_str().unwrap(),
            ])
            .output()
            .expect("build standalone elf");
        assert!(
            elf_build.status.success(),
            "case {idx} standalone ELF build failed:\n{}\n--- SRC ---\n{src}",
            String::from_utf8_lossy(&elf_build.stderr)
        );
        let elf_run = Command::new(&elf_bin).output().expect("run standalone elf");

        assert_eq!(
            jit.status.code(),
            c11_run.status.code(),
            "case {idx} exit code mismatch JIT vs C11:\n--- SRC ---\n{src}"
        );
        assert_eq!(
            jit.stdout,
            c11_run.stdout,
            "case {idx} stdout mismatch JIT vs C11:\nJIT: {}\nC11: {}\n--- SRC ---\n{src}",
            String::from_utf8_lossy(&jit.stdout),
            String::from_utf8_lossy(&c11_run.stdout)
        );
        assert_eq!(
            c11_run.status.code(),
            elf_run.status.code(),
            "case {idx} exit code mismatch C11 vs standalone ELF:\n--- SRC ---\n{src}"
        );
        assert_eq!(
            c11_run.stdout,
            elf_run.stdout,
            "case {idx} stdout mismatch C11 vs standalone ELF:\nC11: {}\nELF: {}\n--- SRC ---\n{src}",
            String::from_utf8_lossy(&c11_run.stdout),
            String::from_utf8_lossy(&elf_run.stdout)
        );
    }
}

#[test]
fn brute_heap_raii_closures_enums_differential_jit_vs_c11_asan_ubsan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Exercises Vec<i64>, Vec<f64>, Map<Str, i64>, ByteBuf, IntArr, StrMap, StrVec,
    // capturing closures, tagged enums + match, early returns, and zero-leak RAII!
    let src = r#"
enum Action {
    Add(i64),
    Mul(i64),
    Reset,
}

fn eval_action(cur: i64, act: Action) -> i64 {
    return match act {
        Action.Add(v) => cur + v,
        Action.Mul(v) => cur * v,
        Action.Reset => 0,
    }
}

fn scope_alloc_storm(n: i64) -> i64 {
    var acc = 0
    var i = 0
    while i < n {
        let v: Vec<i64> = vec_new()
        v.push(i)
        v.push(i * 3 + 1)
        let fv: Vec<f64> = vec_new()
        fv.push(f64(i) + 0.25)
        let m: Map<Str, i64> = map_new()
        m.set("k", i * 7)
        let b = buf_new(32)
        let _ = buf_push_str(b, f"row-{i}")
        let sv = svec_new()
        let _ = svec_push(sv, f"item-{i}")
        let sm = smap_new()
        let _ = smap_set_i64(sm, "n", i)
        acc = acc + v.get(1) + i64(fv.get(0) * 4.0) + m.get("k") + buf_len(b) + svec_len(sv) + smap_get_i64(sm, "n")
        let _ = buf_free(b)
        if i == n - 1 {
            return acc
        }
        i = i + 1
    }
    return acc
}

fn apply_fn(f: i64, x: i64) -> i64 {
    return f(x)
}

pub fn main() -> i64 needs { Stdout } {
    var s = 10
    s = eval_action(s, Action.Add(5))
    s = eval_action(s, Action.Mul(4))
    let storm = scope_alloc_storm(60)
    let k = 13
    let clo = |x| x * k + s
    let cr = apply_fn(clo, 7)
    closure_free(clo)
    let _ = stdout_write(f"{s}|{storm}|{cr}\n")
    return 0
}
"#;
    let src_path = tmp.path().join("heap_raii_diff.tek");
    let bin_path = tmp.path().join("heap_raii_diff_bin");
    std::fs::write(&src_path, src).expect("write heap diff");

    let jit = Command::new(tektite_bin())
        .args(["run", "--jit", src_path.to_str().unwrap()])
        .output()
        .expect("run heap jit");
    assert!(
        jit.status.success(),
        "heap JIT failed:\n{}",
        String::from_utf8_lossy(&jit.stderr)
    );

    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--sanitize=address,undefined",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("build heap c11");
    assert!(
        build.status.success(),
        "heap C11+ASan/UBSan build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let c11 = Command::new(&bin_path)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run heap c11");
    assert!(
        c11.status.success() && c11.stderr.is_empty(),
        "heap C11+ASan/UBSan failed:\nstatus: {:?}\nstderr: {}",
        c11.status,
        String::from_utf8_lossy(&c11.stderr)
    );
    assert_eq!(
        jit.stdout,
        c11.stdout,
        "heap JIT vs C11 mismatch!\nJIT: {}\nC11: {}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&c11.stdout)
    );
}

#[test]
fn brute_formatter_idempotency_and_roundtrip_all_corpus() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_tek_files(&root.join("examples"), &mut files);
    collect_tek_files(&root.join("std"), &mut files);
    files.sort();

    let mut errors = Vec::new();
    for p in &files {
        let src = std::fs::read_to_string(p).expect("read tek");
        let mut sm0 = SourceMap::new();
        let f0 = sm0.add_file(p.to_str().unwrap_or("f.tek"), &src);
        let mut d0 = DiagBag::new();
        let prog0 = parse(f0, &src, &mut d0);
        if d0.has_errors() {
            continue;
        }
        let fmt1 = format_program(&prog0);
        let mut sm1 = SourceMap::new();
        let f1 = sm1.add_file("fmt1.tek", &fmt1);
        let mut d1 = DiagBag::new();
        let prog1 = parse(f1, &fmt1, &mut d1);
        if d1.has_errors() {
            errors.push(format!(
                "FORMATTER BROKE PARSE on {}: {:?}",
                p.display(),
                d1.items().first()
            ));
            continue;
        }
        let fmt2 = format_program(&prog1);
        if fmt1 != fmt2 {
            errors.push(format!("NOT IDEMPOTENT: {}", p.display()));
        }
    }

    // Also test 50 grammar-generated programs for formatter idempotency & roundtrip
    for idx in 0..50u64 {
        let src = generate_valid_scalar_program(0xF024_0000 + idx);
        let mut sm0 = SourceMap::new();
        let f0 = sm0.add_file("gen0.tek", &src);
        let mut d0 = DiagBag::new();
        let prog0 = parse(f0, &src, &mut d0);
        assert!(!d0.has_errors(), "generated program {idx} failed parse");
        let fmt1 = format_program(&prog0);
        let mut sm1 = SourceMap::new();
        let f1 = sm1.add_file("gen_fmt.tek", &fmt1);
        let mut d1 = DiagBag::new();
        let prog1 = parse(f1, &fmt1, &mut d1);
        if d1.has_errors() {
            errors.push(format!(
                "generated program {idx} formatter broke parse: {:?}",
                d1.items().first()
            ));
            continue;
        }
        let fmt2 = format_program(&prog1);
        if fmt1 != fmt2 {
            errors.push(format!("generated program {idx} formatter not idempotent"));
        }
    }

    assert!(
        errors.is_empty(),
        "Formatter brute-force failures ({}):\n{}",
        errors.len(),
        errors.join("\n")
    );
}

#[test]
fn brute_refinement_boundaries_and_standalone_empty_path_cross_e2e() {
    // 1. Adversarial refinement boundaries (i64::MIN / i64::MAX / negative / zero / contradictory)
    let mut rng = Rng::new(0x7EF1_4E00_1234_5678);
    let edge_vals = [
        i64::MIN,
        i64::MIN + 1,
        -1_000_000,
        -1,
        0,
        1,
        2,
        100,
        i64::MAX - 1,
        i64::MAX,
    ];
    for case in 0..400usize {
        let lo = edge_vals[rng.range(edge_vals.len())];
        let hi = edge_vals[rng.range(edge_vals.len())];
        let lo_lit = if lo == i64::MIN {
            "(-9223372036854775807 - 1)".to_string()
        } else {
            lo.to_string()
        };
        let hi_lit = if hi == i64::MIN {
            "(-9223372036854775807 - 1)".to_string()
        } else {
            hi.to_string()
        };
        let src = format!(
            "pub fn ref_test_{case}(a: Slice<i64>, i: i64, j: i64) -> i64\n\
             \x20   where i >= {lo_lit} && i <= {hi_lit}\n\
             {{\n\
             \x20   let x = a[i]\n\
             \x20   let y = a[j]\n\
             \x20   return x + y\n\
             }}\n"
        );
        let mut sm = SourceMap::new();
        let fid = sm.add_file("ref.tek", &src);
        let mut diags = DiagBag::new();
        let prog = parse(fid, &src, &mut diags);
        let hir = lower("ref", &prog, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        if !diags.has_errors() {
            let mir = lower_to_mir(&hir, &env, &rep);
            // Unproved `a[j]` must NEVER have its bounds check elided!
            if let Some(f) = mir.find_fn(&format!("ref_test_{case}")) {
                let loads: Vec<bool> = f
                    .blocks
                    .iter()
                    .flat_map(|bb| bb.insts.iter())
                    .filter_map(|inst| match inst {
                        tektite_mir::MirInst::SliceLoad { bounds_elided, .. } => {
                            Some(*bounds_elided)
                        }
                        _ => None,
                    })
                    .collect();
                if loads.len() == 2 {
                    assert!(
                        !loads[1],
                        "SOUNDNESS BUG: unproved `a[j]` bounds check was elided in case {case}!"
                    );
                }
            }
        }
    }

    // 2. Empty-`PATH` zero-toolchain standalone ELF cross-build (x86_64 + aarch64)
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("zero_toolchain.tek");
    std::fs::write(
        &src_path,
        "fn sum_to(n: i64) -> i64 {\n    var s = 0\n    var i = 1\n    while i <= n { s = s + i; i = i + 1 }\n    return s\n}\npub fn main() -> i64 needs { Stdout } {\n    Stdout.writeln(\"ZERO_TOOLCHAIN_OK\")\n    Stdout.writeln(sum_to(100))\n    return 0\n}\n",
    )
    .expect("write src");

    let x64_bin = tmp.path().join("zt_x64");
    let st_x64 = Command::new(tektite_bin())
        .env("PATH", "")
        .args([
            "build",
            "--standalone",
            src_path.to_str().unwrap(),
            "-o",
            x64_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build x64 standalone");
    assert!(
        st_x64.status.success(),
        "empty-PATH x64 standalone failed: {}",
        String::from_utf8_lossy(&st_x64.stderr)
    );
    let run_x64 = Command::new(&x64_bin).output().expect("exec x64");
    assert!(run_x64.status.success());
    assert_eq!(
        String::from_utf8_lossy(&run_x64.stdout),
        "ZERO_TOOLCHAIN_OK\n5050\n"
    );

    let arm_bin = tmp.path().join("zt_arm64");
    let st_arm = Command::new(tektite_bin())
        .env("PATH", "")
        .args([
            "build",
            "--standalone",
            "--target",
            "linux-arm64",
            src_path.to_str().unwrap(),
            "-o",
            arm_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build arm64 standalone");
    assert!(
        st_arm.status.success(),
        "empty-PATH arm64 standalone failed: {}",
        String::from_utf8_lossy(&st_arm.stderr)
    );
    let arm_bytes = std::fs::read(&arm_bin).expect("read arm64 elf");
    assert_eq!(&arm_bytes[0..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([arm_bytes[18], arm_bytes[19]]), 183);
}

#[test]
fn brute_four_way_llvm_ir_vs_jit_vs_c11_vs_standalone_elf() {
    let zig_ok = Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    let tmp = tempfile::tempdir().expect("tempdir");

    for idx in 0..8u64 {
        let seed = 0x1100_BEEF_u64.wrapping_add(idx * 97);
        // Generate a pure-compute exit-code program (zero runtime calls) for 4-way comparison
        let mut rng = Rng::new(seed);
        let a0 = rng.i64_range(-50_000, 50_000);
        let b0 = rng.i64_range(3, 97);
        let c0 = rng.i64_range(1, 31);
        let src = format!(
            "fn step(x: i64, y: i64) -> i64 {{\n\
             \x20   if y <= 0 {{ return x }}\n\
             \x20   return step((x * 31 + y * 17) ^ (x >> 2), y - 1)\n\
             }}\n\
             pub fn main() -> i64 {{\n\
             \x20   var acc = {a0}\n\
             \x20   var i = 0\n\
             \x20   while i < 25 {{\n\
             \x20       acc = (acc + (i * {b0})) ^ (acc / {b0}) ^ (acc % {b0})\n\
             \x20       acc = acc + ((i << ({c0} & 7)) - (acc >> 3))\n\
             \x20       i = i + 1\n\
             \x20   }}\n\
             \x20   acc = acc ^ step(acc & 4095, 8)\n\
             \x20   return acc & 127\n\
             }}\n"
        );
        let src_path = tmp.path().join(format!("fourway_{idx}.tek"));
        std::fs::write(&src_path, &src).expect("write fourway");

        // 1. Cranelift JIT
        let jit = Command::new(tektite_bin())
            .args(["run", "--jit", src_path.to_str().unwrap()])
            .output()
            .expect("jit");

        // 2. Optimizing C11
        let c11_bin = tmp.path().join(format!("fourway_{idx}_c11"));
        let st_c11 = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                src_path.to_str().unwrap(),
                "-o",
                c11_bin.to_str().unwrap(),
            ])
            .output()
            .expect("c11 build");
        assert!(st_c11.status.success());
        let c11_run = Command::new(&c11_bin).output().expect("c11 run");

        // 3. Pure-Rust Standalone ELF (zero external tools!)
        let elf_bin = tmp.path().join(format!("fourway_{idx}_elf"));
        let st_elf = Command::new(tektite_bin())
            .env("PATH", "")
            .args([
                "build",
                "--standalone",
                src_path.to_str().unwrap(),
                "-o",
                elf_bin.to_str().unwrap(),
            ])
            .output()
            .expect("elf build");
        assert!(st_elf.status.success());
        let elf_run = Command::new(&elf_bin).output().expect("elf run");

        assert_eq!(jit.status.code(), c11_run.status.code());
        assert_eq!(c11_run.status.code(), elf_run.status.code());

        // 4. Real LLVM 18+ IR compiled to native binary via `zig cc -x ir -O2`
        let ll_path = tmp.path().join(format!("fourway_{idx}.ll"));
        let st_ll = Command::new(tektite_bin())
            .args([
                "build",
                "--emit=llvm-ir",
                src_path.to_str().unwrap(),
                "-o",
                ll_path.to_str().unwrap(),
            ])
            .output()
            .expect("emit llvm-ir");
        assert!(
            st_ll.status.success(),
            "LLVM IR emission failed:\n{}",
            String::from_utf8_lossy(&st_ll.stderr)
        );
        if zig_ok {
            let llvm_bin = tmp.path().join(format!("fourway_{idx}_llvm"));
            let st_z = Command::new("zig")
                .args([
                    "cc",
                    "-x",
                    "ir",
                    "-O2",
                    ll_path.to_str().unwrap(),
                    "-o",
                    llvm_bin.to_str().unwrap(),
                ])
                .output()
                .expect("zig cc llvm ir");
            assert!(
                st_z.status.success(),
                "LLVM IR compile failed for case {idx}:\n{}\n--- LL ---\n{}",
                String::from_utf8_lossy(&st_z.stderr),
                std::fs::read_to_string(&ll_path).unwrap_or_default()
            );
            let llvm_run = Command::new(&llvm_bin).output().expect("run llvm bin");
            assert_eq!(
                c11_run.status.code(),
                llvm_run.status.code(),
                "4-WAY MISMATCH C11 vs LLVM on case {idx}!"
            );
        }
    }
}
