#![forbid(unsafe_code)]

//! Pure-Rust binary WebAssembly (`.wasm` / `wasm32-wasip2`) emitter directly from Tektite MIR.
//!
//! Emits spec-compliant WebAssembly 1.0 binary modules (`\0asm\x01\0\0\0`) with zero external
//! linker (`wasm-ld` not required) using a compact CFG state-machine loop (`$pc` dispatcher)
//! so arbitrary Tektite control flow (if/else, loops, early returns, function calls) compiles
//! into tiny, capability-sandboxed `.wasm` modules (~200 bytes to ~2 KB).

use std::collections::BTreeMap;
use tektite_mir::{
    MirBinOp, MirFunction, MirInst, MirModule, MirType, MirUnaryOp, Terminator, VReg,
};

const WASM_I32: u8 = 0x7F;
const WASM_I64: u8 = 0x7E;
const WASM_F64: u8 = 0x7C;

/// Compile every scalar function in `mir` into a standalone binary `.wasm` module.
pub fn emit_wasm_module(mir: &MirModule) -> Result<Vec<u8>, String> {
    let mut funcs: Vec<&MirFunction> = Vec::new();
    let mut fn_index: BTreeMap<&str, u32> = BTreeMap::new();
    for f in &mir.functions {
        if is_wasm_scalar(&f.ret_ty)
            && f.params.iter().all(|p| is_wasm_scalar(&p.ty))
            && f.locals.iter().all(|l| is_wasm_scalar(&l.ty))
            && !f.name.starts_with("__test_")
            && !f.name.starts_with("__bench_")
        {
            let idx = funcs.len() as u32;
            fn_index.insert(f.name.as_str(), idx);
            funcs.push(f);
        }
    }
    if funcs.is_empty() {
        return Err("no WASM-compatible scalar functions found in module".to_string());
    }

    let mut out = Vec::with_capacity(512);
    // 1. Magic + version 1
    out.extend_from_slice(&[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

    // 2. Type Section (id = 1): one signature per function
    let mut type_sec = Vec::new();
    push_uleb(&mut type_sec, funcs.len() as u64);
    for f in &funcs {
        type_sec.push(0x60); // functype
        push_uleb(&mut type_sec, f.params.len() as u64);
        for p in &f.params {
            type_sec.push(wasm_valtype(&p.ty));
        }
        if f.ret_ty == MirType::Void {
            push_uleb(&mut type_sec, 0);
        } else {
            push_uleb(&mut type_sec, 1);
            type_sec.push(wasm_valtype(&f.ret_ty));
        }
    }
    push_section(&mut out, 1, &type_sec);

    // 3. Function Section (id = 3): map each function to its type index
    let mut func_sec = Vec::new();
    push_uleb(&mut func_sec, funcs.len() as u64);
    for i in 0..funcs.len() {
        push_uleb(&mut func_sec, i as u64);
    }
    push_section(&mut out, 3, &func_sec);

    // 4. Export Section (id = 7): export every compiled function by name
    let mut export_sec = Vec::new();
    push_uleb(&mut export_sec, funcs.len() as u64);
    for (i, f) in funcs.iter().enumerate() {
        push_str(&mut export_sec, &f.name);
        export_sec.push(0x00); // func export
        push_uleb(&mut export_sec, i as u64);
    }
    push_section(&mut out, 7, &export_sec);

    // 5. Code Section (id = 10)
    let mut code_sec = Vec::new();
    push_uleb(&mut code_sec, funcs.len() as u64);
    for f in &funcs {
        let body = emit_wasm_fn_body(f, &fn_index);
        push_uleb(&mut code_sec, body.len() as u64);
        code_sec.extend_from_slice(&body);
    }
    push_section(&mut out, 10, &code_sec);

    Ok(out)
}

fn is_wasm_scalar(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::Void | MirType::Bool | MirType::I64 | MirType::U64 | MirType::F64
    )
}

fn wasm_valtype(ty: &MirType) -> u8 {
    match ty {
        MirType::F64 => WASM_F64,
        _ => WASM_I64,
    }
}

fn emit_wasm_fn_body(f: &MirFunction, fn_index: &BTreeMap<&str, u32>) -> Vec<u8> {
    // Local layout:
    //   0 .. params.len()               -> function params
    //   next .. +locals.len()           -> MIR locals
    //   next .. +vregs.len()            -> MIR virtual registers
    //   last                            -> i32 `$pc` block dispatcher
    let param_count = f.params.len() as u32;
    let mut local_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut extra_types: Vec<u8> = Vec::new();

    for (idx, p) in f.params.iter().enumerate() {
        local_map.insert(p.local.0, idx as u32);
    }
    for l in &f.locals {
        if let std::collections::btree_map::Entry::Vacant(e) = local_map.entry(l.id.0) {
            let slot = param_count + extra_types.len() as u32;
            e.insert(slot);
            extra_types.push(wasm_valtype(&l.ty));
        }
    }

    let mut vreg_types: BTreeMap<VReg, u8> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, _)
                | MirInst::ConstBool(d, _)
                | MirInst::CastFloatToInt(d, _)
                | MirInst::F64ToBits(d, _) => {
                    vreg_types.insert(*d, WASM_I64);
                }
                MirInst::ConstFloat(d, _)
                | MirInst::CastIntToFloat(d, _)
                | MirInst::I64ToF64Bits(d, _)
                | MirInst::Sqrt(d, _) => {
                    vreg_types.insert(*d, WASM_F64);
                }
                MirInst::LoadLocal(d, lid) => {
                    let ty = f
                        .locals
                        .iter()
                        .find(|l| l.id == *lid)
                        .map_or(WASM_I64, |l| wasm_valtype(&l.ty));
                    vreg_types.insert(*d, ty);
                }
                MirInst::BinOp(d, op, _, _) => {
                    let ty = match op {
                        MirBinOp::FAdd | MirBinOp::FSub | MirBinOp::FMul | MirBinOp::FDiv => {
                            WASM_F64
                        }
                        _ => WASM_I64,
                    };
                    vreg_types.insert(*d, ty);
                }
                MirInst::UnaryOp(d, op, _) => {
                    let ty = match op {
                        MirUnaryOp::FNeg => WASM_F64,
                        _ => WASM_I64,
                    };
                    vreg_types.insert(*d, ty);
                }
                MirInst::Call { dst: Some(d), .. } => {
                    vreg_types.insert(*d, WASM_I64);
                }
                _ => {}
            }
        }
    }

    let mut vreg_map: BTreeMap<VReg, u32> = BTreeMap::new();
    for (&vr, &wty) in &vreg_types {
        let slot = param_count + extra_types.len() as u32;
        vreg_map.insert(vr, slot);
        extra_types.push(wty);
    }
    let pc_local = param_count + extra_types.len() as u32;
    extra_types.push(WASM_I32);

    let mut body = Vec::with_capacity(256);
    // Emit local declarations (one group per local for simplicity and valid WASM)
    push_uleb(&mut body, extra_types.len() as u64);
    for ty in extra_types {
        push_uleb(&mut body, 1);
        body.push(ty);
    }

    // Initialize `$pc = entry_bb`
    let entry_id = f.blocks.first().map_or(0, |b| b.id.0 as i64);
    body.push(0x41); // i32.const
    push_sleb(&mut body, entry_id);
    body.push(0x21); // local.set
    push_uleb(&mut body, pc_local as u64);

    // Outer loop: `(loop $dispatch ... br $dispatch)`
    body.push(0x03); // loop
    body.push(0x40); // void blocktype

    for bb in &f.blocks {
        // if ($pc == bb.id) { ... }
        body.push(0x20); // local.get $pc
        push_uleb(&mut body, pc_local as u64);
        body.push(0x41); // i32.const bb.id
        push_sleb(&mut body, bb.id.0 as i64);
        body.push(0x46); // i32.eq
        body.push(0x04); // if
        body.push(0x40); // void

        for inst in &bb.insts {
            emit_inst(&mut body, inst, &local_map, &vreg_map, fn_index);
        }

        match &bb.term {
            Terminator::Return(val) => {
                if f.ret_ty != MirType::Void {
                    if let Some(vr) = val
                        && let Some(&slot) = vreg_map.get(vr)
                    {
                        body.push(0x20);
                        push_uleb(&mut body, slot as u64);
                    } else if f.ret_ty == MirType::F64 {
                        body.push(0x44);
                        body.extend_from_slice(&0.0f64.to_le_bytes());
                    } else {
                        body.push(0x42);
                        push_sleb(&mut body, 0);
                    }
                }
                body.push(0x0F); // return
            }
            Terminator::Jump(target) => {
                body.push(0x41);
                push_sleb(&mut body, target.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x0C); // br 1 (outer loop)
                push_uleb(&mut body, 1);
            }
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                if let Some(&slot) = vreg_map.get(cond) {
                    body.push(0x20);
                    push_uleb(&mut body, slot as u64);
                    body.push(0x42);
                    push_sleb(&mut body, 0);
                    body.push(0x52); // i64.ne -> i32
                } else {
                    body.push(0x41);
                    push_sleb(&mut body, 0);
                }
                body.push(0x04); // if
                body.push(0x40);
                body.push(0x41);
                push_sleb(&mut body, then_bb.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x05); // else
                body.push(0x41);
                push_sleb(&mut body, else_bb.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x0B); // end if
                body.push(0x0C); // br 1 (outer loop)
                push_uleb(&mut body, 1);
            }
            Terminator::SwitchInt {
                scrutinee,
                targets,
                otherwise,
            } => {
                for &(val, tb) in targets {
                    if let Some(&slot) = vreg_map.get(scrutinee) {
                        body.push(0x20);
                        push_uleb(&mut body, slot as u64);
                        body.push(0x42);
                        push_sleb(&mut body, val);
                        body.push(0x51); // i64.eq -> i32
                    } else {
                        body.push(0x41);
                        push_sleb(&mut body, 0);
                    }
                    body.push(0x04); // if
                    body.push(0x40);
                    body.push(0x41);
                    push_sleb(&mut body, tb.0 as i64);
                    body.push(0x21);
                    push_uleb(&mut body, pc_local as u64);
                    body.push(0x0C); // br 2 (outer loop)
                    push_uleb(&mut body, 2);
                    body.push(0x0B); // end if
                }
                body.push(0x41);
                push_sleb(&mut body, otherwise.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x0C); // br 1 (outer loop)
                push_uleb(&mut body, 1);
            }
        }

        body.push(0x0B); // end if ($pc == bb.id)
    }

    body.push(0x0B); // end loop
    // Default return value for WASM stack validation
    if f.ret_ty == MirType::F64 {
        body.push(0x44);
        body.extend_from_slice(&0.0f64.to_le_bytes());
    } else if f.ret_ty != MirType::Void {
        body.push(0x42);
        push_sleb(&mut body, 0);
    }
    body.push(0x0B); // end function
    body
}

fn emit_inst(
    body: &mut Vec<u8>,
    inst: &MirInst,
    local_map: &BTreeMap<u32, u32>,
    vreg_map: &BTreeMap<VReg, u32>,
    fn_index: &BTreeMap<&str, u32>,
) {
    match inst {
        MirInst::ConstInt(d, c) => {
            if let Some(&slot) = vreg_map.get(d) {
                body.push(0x42); // i64.const
                push_sleb(body, *c);
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::ConstBool(d, b) => {
            if let Some(&slot) = vreg_map.get(d) {
                body.push(0x42);
                push_sleb(body, i64::from(*b));
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::ConstFloat(d, f) => {
            if let Some(&slot) = vreg_map.get(d) {
                body.push(0x44); // f64.const
                body.extend_from_slice(&f.to_le_bytes());
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::LoadLocal(d, lid) => {
            if let (Some(&src), Some(&dst)) = (local_map.get(&lid.0), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, src as u64);
                body.push(0x21);
                push_uleb(body, dst as u64);
            }
        }
        MirInst::StoreLocal(lid, s) => {
            if let (Some(&src), Some(&dst)) = (vreg_map.get(s), local_map.get(&lid.0)) {
                body.push(0x20);
                push_uleb(body, src as u64);
                body.push(0x21);
                push_uleb(body, dst as u64);
            }
        }
        MirInst::BinOp(d, op, a, b) => {
            if let (Some(&sa), Some(&sb), Some(&sd)) =
                (vreg_map.get(a), vreg_map.get(b), vreg_map.get(d))
            {
                body.push(0x20);
                push_uleb(body, sa as u64);
                body.push(0x20);
                push_uleb(body, sb as u64);
                match op {
                    MirBinOp::IAdd | MirBinOp::IAddNsw => body.push(0x7C),
                    MirBinOp::ISub => body.push(0x7D),
                    MirBinOp::IMul => body.push(0x7E),
                    MirBinOp::IDiv => body.push(0x7F),
                    MirBinOp::UDiv => body.push(0x80),
                    MirBinOp::IRem => body.push(0x81),
                    MirBinOp::URem => body.push(0x82),
                    MirBinOp::And | MirBinOp::BitAnd => body.push(0x83),
                    MirBinOp::Or | MirBinOp::BitOr => body.push(0x84),
                    MirBinOp::BitXor => body.push(0x85),
                    MirBinOp::Shl => body.push(0x86),
                    MirBinOp::Shr => body.push(0x87),
                    MirBinOp::UShr => body.push(0x88),
                    MirBinOp::FAdd => body.push(0xA0),
                    MirBinOp::FSub => body.push(0xA1),
                    MirBinOp::FMul => body.push(0xA2),
                    MirBinOp::FDiv => body.push(0xA3),
                    MirBinOp::Eq => {
                        body.push(0x51); // i64.eq -> i32
                        body.push(0xAD); // i64.extend_i32_u
                    }
                    MirBinOp::Ne => {
                        body.push(0x52);
                        body.push(0xAD);
                    }
                    MirBinOp::Lt => {
                        body.push(0x53);
                        body.push(0xAD);
                    }
                    MirBinOp::Gt => {
                        body.push(0x55);
                        body.push(0xAD);
                    }
                    MirBinOp::Le => {
                        body.push(0x57);
                        body.push(0xAD);
                    }
                    MirBinOp::Ge => {
                        body.push(0x59);
                        body.push(0xAD);
                    }
                    MirBinOp::ULt => {
                        body.push(0x54);
                        body.push(0xAD);
                    }
                    MirBinOp::UGt => {
                        body.push(0x56);
                        body.push(0xAD);
                    }
                    MirBinOp::ULe => {
                        body.push(0x58);
                        body.push(0xAD);
                    }
                    MirBinOp::UGe => {
                        body.push(0x5A);
                        body.push(0xAD);
                    }
                    MirBinOp::FEq => {
                        body.push(0x61);
                        body.push(0xAD);
                    }
                    MirBinOp::FNe => {
                        body.push(0x62);
                        body.push(0xAD);
                    }
                    MirBinOp::FLt => {
                        body.push(0x63);
                        body.push(0xAD);
                    }
                    MirBinOp::FGt => {
                        body.push(0x64);
                        body.push(0xAD);
                    }
                    MirBinOp::FLe => {
                        body.push(0x65);
                        body.push(0xAD);
                    }
                    MirBinOp::FGe => {
                        body.push(0x66);
                        body.push(0xAD);
                    }
                }
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::UnaryOp(d, op, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                match op {
                    MirUnaryOp::INeg => {
                        body.push(0x42);
                        push_sleb(body, 0);
                        body.push(0x20);
                        push_uleb(body, ss as u64);
                        body.push(0x7D); // i64.sub
                    }
                    MirUnaryOp::FNeg => {
                        body.push(0x20);
                        push_uleb(body, ss as u64);
                        body.push(0x9A); // f64.neg
                    }
                    MirUnaryOp::Not => {
                        body.push(0x20);
                        push_uleb(body, ss as u64);
                        body.push(0x50); // i64.eqz -> i32
                        body.push(0xAD); // i64.extend_i32_u
                    }
                }
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::Sqrt(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0x9F); // f64.sqrt
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::CastIntToFloat(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xB9); // f64.convert_i64_s
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::CastFloatToInt(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xB0); // i64.trunc_f64_s
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::F64ToBits(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xBC); // i64.reinterpret_f64
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::I64ToF64Bits(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xBF); // f64.reinterpret_i64
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::Call { dst, callee, args } => {
            if let Some(&fidx) = fn_index.get(callee.as_str()) {
                for a in args {
                    if let Some(&slot) = vreg_map.get(a) {
                        body.push(0x20);
                        push_uleb(body, slot as u64);
                    }
                }
                body.push(0x10); // call
                push_uleb(body, fidx as u64);
                if let Some(d) = dst
                    && let Some(&slot) = vreg_map.get(d)
                {
                    body.push(0x21);
                    push_uleb(body, slot as u64);
                }
            }
        }
        _ => {}
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_sleb(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tektite_diag::DiagBag;
    use tektite_hir::lower;
    use tektite_mir::lower_to_mir;
    use tektite_span::SourceMap;
    use tektite_syntax::parse;
    use tektite_types::{CapabilityPolicy, check_module};

    #[test]
    fn emits_valid_wasm_binary_from_tektite_mir() {
        let src = "pub fn add_sq(a: i64, b: i64) -> i64 { return (a * a) + (b * b) }\npub fn main() -> i64 { return add_sq(3, 4) }\n";
        let mut sm = SourceMap::new();
        let fid = sm.add_file("wasm_test.tek", src.to_string());
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("wasm_test", &ast, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors());
        let mir = lower_to_mir(&hir, &env, &rep);
        let wasm = emit_wasm_module(&mir).expect("emit wasm");
        assert_eq!(
            &wasm[0..8],
            &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]
        );
        assert!(wasm.len() < 1024);
    }
}
