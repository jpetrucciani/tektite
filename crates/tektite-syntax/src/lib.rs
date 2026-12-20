#![forbid(unsafe_code)]

//! Lexer, Pratt parser, AST, and canonical formatter for Tektite v0.1.

pub mod ast;
pub mod fmt;
pub mod lexer;
pub mod parser;
pub mod token;

pub use ast::Program;
pub use fmt::format_program;
pub use parser::parse;

#[cfg(test)]
mod tests {
    use super::*;
    use tektite_diag::DiagBag;
    use tektite_span::SourceMap;

    fn assert_roundtrip(name: &str, src: &str) {
        let mut sm = SourceMap::new();
        let fid = sm.add_file(name, src);
        let mut diags = DiagBag::new();
        let ast1 = parse(fid, src, &mut diags);
        assert!(
            !diags.has_errors(),
            "parse errors in {name}:\n{}",
            diags.render_human(&sm)
        );
        let formatted1 = format_program(&ast1);

        let fid2 = sm.add_file(format!("{name}.fmt"), formatted1.clone());
        let mut diags2 = DiagBag::new();
        let ast2 = parse(fid2, &formatted1, &mut diags2);
        assert!(
            !diags2.has_errors(),
            "re-parse errors in formatted {name}:\n{}\n---\n{formatted1}",
            diags2.render_human(&sm)
        );
        let formatted2 = format_program(&ast2);
        assert_eq!(formatted1, formatted2, "formatter not idempotent on {name}");
    }

    #[test]
    fn roundtrip_all_three_examples() {
        assert_roundtrip(
            "01_cli_grep.tek",
            include_str!("../../../examples/01_cli_grep.tek"),
        );
        assert_roundtrip(
            "02_dataframe_parquet.tek",
            include_str!("../../../examples/02_dataframe_parquet.tek"),
        );
        assert_roundtrip(
            "03_ffi_and_python.tek",
            include_str!("../../../examples/03_ffi_and_python.tek"),
        );
    }

    #[test]
    fn parse_bitstruct_linear_trusted_and_refinement() {
        let src = r#"
endian(little)
bitstruct SbeMessageHeader {
    block_length: u16,
    template_id: u16,
    schema_id: u16,
    version: u16,
}

linear struct NamespaceHandle {
    fd: i32,
}

type NonEmpty<T> = Slice<T> where self.len > 0
type Port = u16 where self >= 1 && self <= 65535

pub fn unshare_user_ns() -> NamespaceHandle ! OsError
    needs { SysRaw }
{
    trusted {
        let rc = sys.raw_syscall(1, 2)
        if rc < 0 {
            return err(OsError.from_errno(-rc))
        }
        return NamespaceHandle { fd: rc }
    }
}
"#;
        assert_roundtrip("systems.tek", src);
    }

    #[test]
    fn roundtrip_contracts_invariants_decreases_and_trusted_requires() {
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

pub fn bump(inout x: i64)
    where x >= 0
    ensures x == old(x) + 1
{
    x = x + 1
}

extern "C" fn c_read_checked(buf: Slice<u8>, idx: i64) -> i64
    where idx >= 0 && idx < buf.len
    ensures result >= 0

pub fn safe_trusted_read(buf: Slice<u8>, idx: i64) -> i64
    needs { SysRaw }
    where idx >= 0 && idx < buf.len
{
    trusted requires(idx >= 0 && idx < buf.len) {
        return c_read_checked(buf, idx)
    }
}
"#;
        assert_roundtrip("contracts.tek", src);
    }

    #[test]
    fn malformed_inputs_always_terminate_without_infinite_loop() {
        let malformed_cases = [
            "effect Env { fn var(x: Str) -> Str? }",
            "struct Bad { fn let var }",
            "enum Bad { 123 456 }",
            "type Bad = { let : var }",
            "fn f() { match x { => } }",
            "fn f() { let x = S { let: } }",
        ];
        for (idx, src) in malformed_cases.iter().enumerate() {
            let mut sm = SourceMap::new();
            let fid = sm.add_file(format!("bad_{idx}.tek"), *src);
            let mut diags = DiagBag::new();
            let _ = parse(fid, src, &mut diags);
            assert!(
                diags.has_errors(),
                "expected syntax error on malformed case {idx}: {src}"
            );
            assert!(
                diags.len() < 100,
                "diagnostic explosion on case {idx}: {}",
                diags.len()
            );
        }
    }
}
