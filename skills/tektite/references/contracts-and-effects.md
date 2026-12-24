# Tektite Contracts, Effects & Diagnostic Codes Reference

## Contract & Refinement Diagnostic Codes

| Code    | Category     | Meaning                                                                                                       | Typical Fix                                                                                 |
| :------ | :----------- | :------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------ |
| `E0701` | `refinement` | Precondition (`where`), `BitStruct.view`, refinement type alias, or `extern "C" where` not provably satisfied | Add a `where` clause to caller or guard with `if cond { ... }` before the call              |
| `E0702` | `refinement` | Solver fuel limit (`10,000` steps) exceeded                                                                   | Simplify predicate into smaller conjunctions or split helper function                       |
| `E0703` | `refinement` | `ensures` postcondition not provably satisfied at `return` or implicit exit                                   | Strengthen `where`/loop `invariant` or fix return expression (inspect `counterexample`)     |
| `E0704` | `refinement` | Loop `invariant` failed on entry or not preserved at back-edge                                                | Initialize loop variables before loop to satisfy base case; verify body maintains invariant |
| `E0705` | `refinement` | `decreases` not non-negative, not strictly decreasing, or missing in a `total` function                       | Ensure `decreases m` has `m >= 0` and strictly drops on every loop/recursive step           |
| `E0706` | `refinement` | `trusted requires(...)` precondition not provably satisfied                                                   | Add matching `where` clause or runtime guard before entering `trusted`                      |

## Ownership, Linearity, Effect & Capability Codes

| Code                        | Category     | Meaning                                                                     |
| :-------------------------- | :----------- | :-------------------------------------------------------------------------- |
| `E0215`                     | `type`       | Non-exhaustive `match` on enum (missing variants)                           |
| `E0216`                     | `type`       | Missing required `trait` method in `impl Trait for Type`                    |
| `E0217`                     | `type`       | Cross-module call to private function                                       |
| `E0301`                     | `ownership`  | MVS aliasing violation (`inout` + `inout` or `inout` + borrow on same root) |
| `E0302` / `E0303` / `E0304` | `ownership`  | Use of moved value / assign to `let` / pass `let` as `inout`                |
| `E0305`                     | `capability` | `extern "C"` call outside `trusted` block or without `SysRaw`               |
| `E0401` / `E0402` / `E0403` | `linearity`  | Leaked linear resource / double-consume / branch-inconsistent consume       |
| `E0501`                     | `effect`     | Undeclared effect (add to `needs { ... }`)                                  |
| `E0601` / `E0602`           | `capability` | `SysRaw` or `trusted` block without manifest grant in `tektite.toml`        |

## Static Linter Codes (`tektite lint`)

- `W001`: Duplicate import
- `W002`: Empty `test` body
- `W003`: Unelided runtime bounds check (suggests adding `where` refinement)
- `W004`: Non-`snake_case` function name / non-`PascalCase` type name
- `W005`: Unreachable statement after `return`
- `W006`: `SysRaw` audit notice
- `W007` (`--strict-trusted`): Bare `trusted { ... }` block lacking `trusted requires(...)`
- `W008`–`W022`: Unused locals/params/helpers/imports, redundant `var` (`--fix`), shadowing, duplicate branches/match arms, raw handle leaks, quadratic loop string concat, unpaired `sbuf_begin()`, unescaped HTML XSS sinks, constant boolean conditions, unparenthesized bitwise/shift precedence (`--fix`)
- `W023`: Undefined `ALL_CAPS` identifier in a `match` arm pattern acting as a catch-all binding instead of matching a `const`

## Idiomatic `BitStruct` + Zero-Check Wire Parsing Pattern

```tek
endian(big)
pub bitstruct DnsHeader {
    tx_id: u16,
    flags: u16,
    qd_count: u16,
    an_count: u16,
    ns_count: u16,
    ar_count: u16,
}

pub fn dns_questions(buf: Slice<u8>) -> u64
    where buf.len >= DnsHeader.SIZE
    ensures result >= 0
{
    let hdr = DnsHeader.view(buf)   // 0 runtime bounds checks!
    return hdr.qd_count
}
```
