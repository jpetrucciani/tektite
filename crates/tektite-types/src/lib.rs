#![forbid(unsafe_code)]

//! Type inference, MVS aliasing, linearity checking, typed effects, SysRaw capability gating,
//! bitstruct layout, built-in derives, and decidable refinement solving.

pub mod checker;
pub mod refinement;
pub mod ty;

pub use checker::{CapabilityPolicy, FnAnalysis, TypeCheckReport, check_module};
pub use refinement::{DEFAULT_FUEL, ProofResult, RefinementSolver};
pub use ty::{BitFieldOffset, BitStructLayout, DerivedMetadata, FnInfo, StructInfo, Ty, TypeEnv};

#[cfg(test)]
mod tests {
    use super::*;
    use tektite_diag::{Category, DiagBag};
    use tektite_hir::lower;
    use tektite_span::SourceMap;
    use tektite_syntax::parse;

    fn check_src(src: &str, policy: CapabilityPolicy) -> (TypeCheckReport, DiagBag, SourceMap) {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("test.tek", src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("test", &ast, &mut diags);
        let (_, report) = check_module(&hir, &policy, &mut diags);
        (report, diags, sm)
    }

    #[test]
    fn all_three_examples_typecheck_cleanly() {
        for (name, src) in [
            (
                "01_cli_grep.tek",
                include_str!("../../../examples/01_cli_grep.tek"),
            ),
            (
                "02_dataframe_parquet.tek",
                include_str!("../../../examples/02_dataframe_parquet.tek"),
            ),
            (
                "03_ffi_and_python.tek",
                include_str!("../../../examples/03_ffi_and_python.tek"),
            ),
        ] {
            let (_rep, diags, sm) = check_src(src, CapabilityPolicy::default());
            assert!(
                !diags.has_errors(),
                "type errors in {name}:\n{}",
                diags.render_human(&sm)
            );
        }
    }

    #[test]
    fn mvs_detects_inout_aliasing() {
        let src = r#"
fn swap(inout a: i64, inout b: i64) {
    let tmp = a
    a = b
    b = tmp
}

fn bad() {
    var x = 1
    swap(inout x, inout x)
}
"#;
        let (_, diags, _) = check_src(src, CapabilityPolicy::default());
        assert!(
            diags
                .items()
                .iter()
                .any(|d| d.code == "E0301" && d.category == Category::Ownership)
        );
    }

    #[test]
    fn linearity_detects_unconsumed_resource() {
        let src = r#"
linear struct FileHandle {
    fd: i32,
}

fn leak_it(sink f: FileHandle) {
    let x = 1
}
"#;
        let (_, diags, _) = check_src(src, CapabilityPolicy::default());
        assert!(
            diags
                .items()
                .iter()
                .any(|d| d.code == "E0401" && d.category == Category::Linearity)
        );
    }

    #[test]
    fn sys_raw_blocked_without_capability_grant() {
        let src = r#"
pub fn dangerous() -> i64
    needs { SysRaw }
{
    trusted {
        return sys.raw_syscall(1, 0)
    }
}
"#;
        let (_, diags_denied, _) = check_src(src, CapabilityPolicy::default());
        assert!(
            diags_denied
                .items()
                .iter()
                .any(|d| d.category == Category::Capability)
        );

        let granted = CapabilityPolicy {
            allow_sys_raw: true,
            ..Default::default()
        };
        let (_, diags_ok, sm) = check_src(src, granted);
        assert!(!diags_ok.has_errors(), "{}", diags_ok.render_human(&sm));
    }

    #[test]
    fn swiss_dispatch_requires_trusted_and_sys_raw() {
        let untrusted_src = r#"
pub fn bad() -> i64
    needs { SysRaw }
{
    let a = svec_new()
    return swiss_dispatch("mount", a)
}
"#;
        let granted = CapabilityPolicy {
            allow_sys_raw: true,
            ..Default::default()
        };
        let (_, diags_untrusted, _) = check_src(untrusted_src, granted.clone());
        assert!(
            diags_untrusted
                .items()
                .iter()
                .any(|d| d.code == "E0602" && d.category == Category::Capability)
        );

        let trusted_src = r#"
pub fn ok_sys() -> i64
    needs { SysRaw }
{
    let a = svec_new()
    trusted {
        return swiss_dispatch("mount", a)
    }
}
"#;
        // Denied without manifest `capabilities = ["sys_raw"]`
        let (_, diags_denied, _) = check_src(trusted_src, CapabilityPolicy::default());
        assert!(
            diags_denied
                .items()
                .iter()
                .any(|d| d.category == Category::Capability)
        );
        // Allowed with manifest grant + `needs { SysRaw }` + `trusted { ... }`
        let (_, diags_ok, sm) = check_src(trusted_src, granted);
        assert!(!diags_ok.has_errors(), "{}", diags_ok.render_human(&sm));
    }

    #[test]
    fn refinement_counterexample_on_port_violation() {
        let src = r#"
type Port = u16 where self >= 1 && self <= 65535

fn make_bad() {
    let p: Port = 0
}
"#;
        let (_, diags, _) = check_src(src, CapabilityPolicy::default());
        let err = diags
            .items()
            .iter()
            .find(|d| d.code == "E0701" && d.category == Category::Refinement)
            .expect("expected refinement error");
        assert!(!err.counterexample.is_empty() || err.message.contains("Port"));
    }

    #[test]
    fn bitstruct_view_elides_bounds_check_when_refined() {
        let src = r#"
endian(little)
bitstruct SbeMessageHeader {
    block_length: u16,
    template_id: u16,
    schema_id: u16,
    version: u16,
}

fn parse_header(buf: Slice<u8>) -> SbeMessageHeader
    where buf.len >= SbeMessageHeader.SIZE
{
    return SbeMessageHeader.view(buf)
}
"#;
        let (rep, diags, sm) = check_src(src, CapabilityPolicy::default());
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        assert_eq!(rep.bitstructs["SbeMessageHeader"].size_bytes, 8);
        assert_eq!(rep.fn_summaries["parse_header"].bounds_checks_elided, 1);
    }

    #[test]
    fn count_matches_range_bounds_check_statically_elided() {
        let src = include_str!("../../../examples/01_cli_grep.tek");
        let (rep, diags, sm) = check_src(src, CapabilityPolicy::default());
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        assert_eq!(rep.fn_summaries["count_matches"].bounds_checks_total, 1);
        assert_eq!(rep.fn_summaries["count_matches"].bounds_checks_elided, 1);
    }

    #[test]
    fn refinement_invalidates_mutated_vars_on_assign_and_while() {
        let src = r#"
fn oob_after_assign(s: Slice<i64>) -> i64 {
    var i: usize = 0
    if i < s.len {
        i = 999999
        return s[i]
    }
    return 0
}

fn oob_after_while_inc(s: Slice<i64>) -> i64 {
    var i: usize = 0
    var acc: i64 = 0
    while i < s.len {
        i = i + 1
        acc = acc + s[i]
    }
    return acc
}

fn safe_before_while_inc(s: Slice<i64>) -> i64 {
    var i: usize = 0
    var acc: i64 = 0
    while i < s.len {
        acc = acc + s[i]
        i = i + 1
    }
    return acc
}
"#;
        let (rep, diags, sm) = check_src(src, CapabilityPolicy::default());
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        assert_eq!(rep.fn_summaries["oob_after_assign"].bounds_checks_elided, 0);
        assert_eq!(
            rep.fn_summaries["oob_after_while_inc"].bounds_checks_elided,
            0
        );
        assert_eq!(
            rep.fn_summaries["safe_before_while_inc"].bounds_checks_elided,
            1
        );
    }

    #[test]
    fn ensures_postconditions_and_old_inout_verified_and_propagated() {
        let src = r#"
pub fn clamp_nonneg(x: i64, hi: i64) -> i64
    where hi >= 0
    ensures result >= 0 && result <= hi
{
    if x < 0 {
        return 0
    }
    if x > hi {
        return hi
    }
    return x
}

pub fn bump(inout x: i64)
    where x >= 0
    ensures x == old(x) + 1
{
    x = x + 1
}

pub fn chained_caller(buf: Slice<i64>, raw: i64) -> i64
    where buf.len >= 1
    ensures result >= 0
{
    let last = buf.len - 1
    let idx = clamp_nonneg(raw, last)
    let _v = buf[idx]
    var c = 0
    bump(inout c)
    return c
}
"#;
        let (rep, diags, sm) = check_src(src, CapabilityPolicy::default());
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        assert!(rep.fn_summaries["clamp_nonneg"].ensures_proved >= 3);
        assert_eq!(rep.fn_summaries["bump"].ensures_proved, 1);
        assert_eq!(rep.fn_summaries["chained_caller"].bounds_checks_elided, 1);
        assert_eq!(rep.fn_summaries["chained_caller"].ensures_proved, 1);
    }

    #[test]
    fn ensures_violation_emits_e0703_with_counterexample() {
        let src = r#"
pub fn bad_abs(x: i64) -> i64
    ensures result >= 0
{
    return x
}
"#;
        let (_, diags, _) = check_src(src, CapabilityPolicy::default());
        let err = diags
            .items()
            .iter()
            .find(|d| d.code == "E0703" && d.category == Category::Refinement)
            .expect("expected E0703 postcondition failure");
        assert!(!err.counterexample.is_empty());
    }

    #[test]
    fn loop_invariants_and_decreases_verify_total_functions() {
        let src = r#"
total
pub fn sum_to(n: i64) -> i64
    where n >= 0
    ensures result >= 0
{
    var i = 0
    var acc = 0
    while i < n invariant 0 <= i && i <= n && acc >= 0 decreases n - i {
        acc = acc + i
        i = i + 1
    }
    return acc
}

total
pub fn countdown(n: i64) -> i64
    where n >= 0
    decreases n
    ensures result == 0
{
    if n == 0 {
        return 0
    }
    return countdown(n - 1)
}
"#;
        let (rep, diags, sm) = check_src(src, CapabilityPolicy::default());
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        assert!(rep.fn_summaries["sum_to"].is_total);
        assert!(rep.fn_summaries["sum_to"].invariants_proved >= 2);
        assert!(rep.fn_summaries["sum_to"].termination_proved >= 2);
        assert_eq!(rep.fn_summaries["sum_to"].ensures_proved, 1);
        assert!(rep.fn_summaries["countdown"].is_total);
        assert!(rep.fn_summaries["countdown"].termination_proved >= 2);
    }

    #[test]
    fn broken_invariant_and_non_decreasing_loop_emit_e0704_and_e0705() {
        let bad_inv = r#"
pub fn broken_inv(n: i64) -> i64
    where n >= 0
{
    var i = 0
    while i < n invariant i <= n {
        i = i + 2
    }
    return i
}
"#;
        let (_, diags1, _) = check_src(bad_inv, CapabilityPolicy::default());
        assert!(
            diags1.items().iter().any(|d| d.code == "E0704"),
            "expected E0704 on broken loop invariant"
        );

        let bad_dec = r#"
total
pub fn non_terminating(n: i64) -> i64
    where n >= 0
{
    var i = 0
    while i < n invariant 0 <= i && i <= n decreases n - i {
        i = i + 0
    }
    return i
}
"#;
        let (_, diags2, _) = check_src(bad_dec, CapabilityPolicy::default());
        assert!(
            diags2.items().iter().any(|d| d.code == "E0705"),
            "expected E0705 on non-decreasing measure"
        );
    }

    #[test]
    fn trusted_requires_and_extern_c_contracts_enforced() {
        let policy = CapabilityPolicy {
            allow_sys_raw: true,
            ..CapabilityPolicy::default()
        };
        let ok_src = r#"
extern "C" fn c_peek(buf: Slice<u8>, idx: i64) -> i64
    where idx >= 0 && idx < buf.len
    ensures result >= 0

pub fn safe_peek(buf: Slice<u8>, idx: i64) -> i64
    needs { SysRaw }
    where idx >= 0 && idx < buf.len
    ensures result >= 0
{
    trusted requires(idx >= 0 && idx < buf.len) {
        let v = c_peek(buf, idx)
        return v
    }
}
"#;
        let (rep, diags, sm) = check_src(ok_src, policy.clone());
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        assert_eq!(rep.fn_summaries["safe_peek"].trusted_contracts_proved, 1);
        assert_eq!(rep.fn_summaries["safe_peek"].bare_trusted_blocks, 0);
        assert_eq!(rep.fn_summaries["safe_peek"].ensures_proved, 1);

        let bad_trusted = r#"
pub fn unproved_trusted(buf: Slice<u8>, idx: i64) -> i64
    needs { SysRaw }
{
    trusted requires(idx >= 0 && idx < buf.len) {
        return idx
    }
}
"#;
        let (_, diags_bad, _) = check_src(bad_trusted, policy.clone());
        assert!(
            diags_bad.items().iter().any(|d| d.code == "E0706"),
            "expected E0706 on unproved trusted requires"
        );

        let bad_extern = r#"
extern "C" fn c_peek(buf: Slice<u8>, idx: i64) -> i64
    where idx >= 0 && idx < buf.len

pub fn unchecked_ffi(buf: Slice<u8>, idx: i64) -> i64
    needs { SysRaw }
{
    trusted {
        return c_peek(buf, idx)
    }
}
"#;
        let (_, diags_ext, _) = check_src(bad_extern, policy);
        assert!(
            diags_ext.items().iter().any(|d| d.code == "E0701"),
            "expected E0701 on unproved extern C precondition"
        );
    }
}
