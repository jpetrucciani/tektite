#![no_main]

use libfuzzer_sys::fuzz_target;
use tektite_codegen_clif::c_release::try_emit_c11_executable;
use tektite_codegen_clif::pure_linker::{self, PureElfArch};
use tektite_codegen_llvm::{LlvmTarget, emit_llvm_ir};
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_mir::lower_to_mir;
use tektite_span::SourceMap;
use tektite_syntax::{format_program, parse};
use tektite_types::{CapabilityPolicy, check_module};

fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    let mut sm = SourceMap::new();
    let fid = sm.add_file("fuzz.tek", src);
    let mut diags = DiagBag::new();
    let prog = parse(fid, src, &mut diags);
    let _ = format_program(&prog);
    let hir = lower("fuzz", &prog, &mut diags);
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
    let _ = diags.render_json_lines(&sm);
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
