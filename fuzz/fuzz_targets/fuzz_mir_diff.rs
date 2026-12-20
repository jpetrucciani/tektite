#![no_main]

//! Differential MIR optimization & structural verification fuzz target:
//! Generates bounded arithmetic/loop/tail-recursion `.tek` programs from fuzz bytes,
//! verifies structural SSA/CFG validity before and after `optimize_module`, and checks
//! bit-for-bit parity between unoptimized and optimized Cranelift JIT execution.

use libfuzzer_sys::fuzz_target;
use tektite_codegen_clif::ClifJit;
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_mir::{lower_to_mir, lower_to_mir_unoptimized, verify::verify_module};
use tektite_span::SourceMap;
use tektite_syntax::parse;
use tektite_types::{CapabilityPolicy, check_module};

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let trip = i64::from(data[0] % 35);
    let k1 = i64::from(data[1] as i8);
    let k2 = i64::from((data[2] % 15) + 1);
    let rec_n = i64::from(data[3] % 24);
    let init = i64::from(data[4] as i8);
    let mask = i64::from(data[5] | 1);

    let src = format!(
        "fn tail_step(n: i64, acc: i64) -> i64 {{\n\
         \x20   if n <= 0 {{ return acc }}\n\
         \x20   return tail_step(n - 1, (acc + n * {k2}) ^ {mask})\n\
         }}\n\
         pub fn main() -> i64 {{\n\
         \x20   var acc: i64 = {init}\n\
         \x20   var i: i64 = 0\n\
         \x20   while i < {trip} {{\n\
         \x20       let inv = ({k1} * 5) + {k2}\n\
         \x20       acc = (acc + i + inv) ^ {mask}\n\
         \x20       i = i + 1\n\
         \x20   }}\n\
         \x20   return tail_step({rec_n}, acc)\n\
         }}\n"
    );

    let mut sm = SourceMap::new();
    let fid = sm.add_file("fuzz_mir_diff.tek", &src);
    let mut diags = DiagBag::new();
    let ast = parse(fid, &src, &mut diags);
    if diags.has_errors() {
        return;
    }
    let hir = lower("fuzz_mir_diff", &ast, &mut diags);
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
    if diags.has_errors() {
        return;
    }

    let unopt = lower_to_mir_unoptimized(&hir, &env, &rep);
    let opt = lower_to_mir(&hir, &env, &rep);
    assert!(verify_module(&unopt).is_ok(), "unopt MIR verification failed");
    assert!(verify_module(&opt).is_ok(), "opt MIR verification failed");

    if let (Ok(j_unopt), Ok(j_opt)) = (ClifJit::compile(&unopt, false), ClifJit::compile(&opt, true))
    {
        let r1 = j_unopt.call_i64_0("main").expect("exec unopt");
        let r2 = j_opt.call_i64_0("main").expect("exec opt");
        assert_eq!(r1, r2, "MIR differential mismatch: unopt={r1} opt={r2}");
    }
});
