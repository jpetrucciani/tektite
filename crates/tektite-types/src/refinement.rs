#![forbid(unsafe_code)]

//! Decidable, bounded linear-arithmetic / interval / difference-constraint refinement solver.
//!
//! Guarantees termination in microseconds via explicit `fuel` bounds — never calls an unbounded SMT solver.
//! Emits concrete counterexamples when a refinement obligation is not provable.

use std::collections::{BTreeMap, BTreeSet};
use tektite_diag::CounterexampleValue;
use tektite_syntax::ast::{BinaryOp, Expr, ExprKind, UnaryOp};

pub const DEFAULT_FUEL: usize = 10_000;
const ZERO_NODE: &str = "__ZERO__";

#[derive(Debug, Clone, PartialEq)]
pub enum ProofResult {
    Proved,
    Counterexample(BTreeMap<String, CounterexampleValue>),
    FuelExhausted,
}

/// Difference-constraint edge: `to - from <= weight`.
/// Note:
/// - `x <= c` is encoded as `x - ZERO <= c` (edge `ZERO -> x`, weight `c`)
/// - `x >= c` is encoded as `ZERO - x <= -c` (edge `x -> ZERO`, weight `-c`)
/// - `x - y <= c` is encoded as edge `y -> x`, weight `c`
#[derive(Debug, Clone)]
pub struct RefinementSolver {
    edges: Vec<(String, String, i64)>,
    vars: BTreeSet<String>,
    constants: BTreeMap<String, i64>,
    pub fuel: usize,
}

impl Default for RefinementSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl RefinementSolver {
    #[must_use]
    pub fn new() -> Self {
        let mut vars = BTreeSet::new();
        vars.insert(ZERO_NODE.to_string());
        Self {
            edges: Vec::new(),
            vars,
            constants: BTreeMap::new(),
            fuel: DEFAULT_FUEL,
        }
    }

    pub fn register_const(&mut self, name: impl Into<String>, value: i64) {
        let name = name.into();
        self.constants.insert(name.clone(), value);
        self.add_eq_const(&name, value);
    }

    pub fn register_non_negative(&mut self, var: &str) {
        self.add_ge_const(var, 0);
    }

    /// Soundly remove all facts involving `var` (and any compound sum nodes referencing `var`)
    /// whenever `var` is mutated by assignment, `inout` pass, or a loop body.
    pub fn invalidate_var(&mut self, var: &str) {
        self.constants.remove(var);
        let prefix = format!("({var}+");
        let suffix = format!("+{var})");
        let touches =
            |node: &str| node == var || node.starts_with(&prefix) || node.ends_with(&suffix);
        self.edges.retain(|(u, v, _)| !touches(u) && !touches(v));
        self.vars.retain(|v| !touches(v));
    }

    /// Rename `old_name` to `new_name` in all constraints so prior facts are preserved across
    /// self-referential assignments (e.g. `i = i + 1` or `x = x + 1` for `old(x)` postconditions).
    /// Falls back to `invalidate_var` when the constraint graph grows large to preserve fast fuel bounds.
    pub fn rename_var(&mut self, old_name: &str, new_name: &str) -> bool {
        if self.vars.len() > 64 {
            self.invalidate_var(old_name);
            return false;
        }
        let prefix = format!("({old_name}+");
        let suffix = format!("+{old_name})");
        let touches_compound = |node: &str| node.starts_with(&prefix) || node.ends_with(&suffix);
        self.edges
            .retain(|(u, v, _)| !touches_compound(u) && !touches_compound(v));
        self.vars.retain(|v| !touches_compound(v));

        if let Some(c) = self.constants.remove(old_name) {
            self.constants.insert(new_name.to_string(), c);
        }
        let had = self.vars.remove(old_name);
        if had {
            self.vars.insert(new_name.to_string());
        }
        for (u, v, _) in &mut self.edges {
            if u == old_name {
                *u = new_name.to_string();
            }
            if v == old_name {
                *v = new_name.to_string();
            }
        }
        true
    }

    /// Check whether `expr >= 0` is provably satisfied under current assumptions,
    /// including recursive sums/products of non-negative sub-expressions.
    #[must_use]
    pub fn is_provably_non_negative(&self, expr: &Expr) -> bool {
        let zero = Expr {
            kind: ExprKind::Int(0),
            span: expr.span,
        };
        let ge0 = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Ge,
                lhs: Box::new(expr.clone()),
                rhs: Box::new(zero),
            },
            span: expr.span,
        };
        if self.prove_expr(&ge0) == ProofResult::Proved {
            return true;
        }
        if let ExprKind::Binary { op, lhs, rhs } = &expr.kind
            && matches!(
                op,
                BinaryOp::Add | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem
            )
        {
            return self.is_provably_non_negative(lhs) && self.is_provably_non_negative(rhs);
        }
        false
    }

    /// Assume the logical negation of a simple comparison predicate (e.g. loop exit `!cond`).
    pub fn assume_negated_expr(&mut self, expr: &Expr) {
        if let ExprKind::Binary { op, lhs, rhs } = &expr.kind
            && let Some(neg_op) = negate_cmp(*op)
        {
            self.assume_comparison(neg_op, lhs, rhs);
        }
    }

    /// `var <= c`
    pub fn add_le_const(&mut self, var: &str, c: i64) {
        self.vars.insert(var.to_string());
        self.edges.push((ZERO_NODE.to_string(), var.to_string(), c));
    }

    /// `var >= c`
    pub fn add_ge_const(&mut self, var: &str, c: i64) {
        self.vars.insert(var.to_string());
        if let Some(neg) = c.checked_neg() {
            self.edges
                .push((var.to_string(), ZERO_NODE.to_string(), neg));
        }
    }

    /// `var == c`
    pub fn add_eq_const(&mut self, var: &str, c: i64) {
        self.add_le_const(var, c);
        self.add_ge_const(var, c);
    }

    /// `lhs - rhs <= c`
    pub fn add_diff_le(&mut self, lhs: &str, rhs: &str, c: i64) {
        self.vars.insert(lhs.to_string());
        self.vars.insert(rhs.to_string());
        self.edges.push((rhs.to_string(), lhs.to_string(), c));
    }

    /// `lhs == rhs + c`
    pub fn add_diff_eq(&mut self, lhs: &str, rhs: &str, c: i64) {
        self.add_diff_le(lhs, rhs, c);
        if let Some(neg) = c.checked_neg() {
            self.add_diff_le(rhs, lhs, neg);
        }
    }

    /// Assume a Tektite boolean predicate expression (conjunction of linear comparisons).
    pub fn assume_expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::And,
                lhs,
                rhs,
            } => {
                self.assume_expr(lhs);
                self.assume_expr(rhs);
            }
            ExprKind::Binary { op, lhs, rhs } => {
                self.assume_comparison(*op, lhs, rhs);
            }
            _ => {}
        }
    }

    /// Assume a binding `name = expr` if `expr` is a linear integer term.
    pub fn assume_let_binding(&mut self, name: &str, expr: &Expr) {
        if let Some(term) = self.eval_term(expr) {
            match term {
                LinearTerm::Const(c) => self.add_eq_const(name, c),
                LinearTerm::VarOffset(v, c) => self.add_diff_eq(name, &v, c),
                LinearTerm::Diff(a, b, c) => {
                    // name = a - b + c -> if b >= 1 then name <= a + c - 1 etc.
                    if let Some((b_min, _)) = self.var_bounds(&b) {
                        self.add_diff_le(name, &a, c.saturating_sub(b_min));
                    }
                    // Also record symbolic sum `name + b == a + c` for slice-range proofs
                    // (e.g., `limit = haystack.len - needle.len + 1` => `limit + needle.len == haystack.len + 1`)
                    let sum_key = format!("({name}+{b})");
                    self.add_diff_eq(&sum_key, &a, c);
                    self.vars.insert(name.to_string());
                    self.vars.insert(a);
                    self.vars.insert(b);
                }
            }
            return;
        }
        // Sound non-negativity & monotonicity rules for two-variable sums/products:
        // e.g. `acc = acc + i` where `acc >= 0 && i >= 0` => `acc >= 0`, `acc >= old_acc`, `acc >= i`.
        if let ExprKind::Binary { op, lhs, rhs } = &expr.kind {
            match op {
                BinaryOp::Add => {
                    let l_nonneg = self.is_provably_non_negative(lhs);
                    let r_nonneg = self.is_provably_non_negative(rhs);
                    if l_nonneg && r_nonneg {
                        self.add_ge_const(name, 0);
                    }
                    if r_nonneg
                        && let Some(LinearTerm::VarOffset(lv, c)) = self.eval_term(lhs)
                        && let Some(neg_c) = c.checked_neg()
                    {
                        // name = lv + c + rhs >= lv + c  =>  lv - name <= -c
                        self.add_diff_le(&lv, name, neg_c);
                    }
                    if l_nonneg
                        && let Some(LinearTerm::VarOffset(rv, c)) = self.eval_term(rhs)
                        && let Some(neg_c) = c.checked_neg()
                    {
                        self.add_diff_le(&rv, name, neg_c);
                    }
                }
                BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem
                    if self.is_provably_non_negative(lhs) && self.is_provably_non_negative(rhs) =>
                {
                    self.add_ge_const(name, 0);
                }
                _ => {}
            }
        }
    }

    /// Prove slice-range bounds `0 <= start <= end <= arr_len` for `arr[start..end]`.
    #[must_use]
    pub fn prove_range_in_bounds(
        &self,
        arr_len_var: &str,
        start: &Expr,
        end: &Expr,
    ) -> ProofResult {
        // Guard against ex-falso: never elide bounds checks under contradictory/unsat assumptions.
        match self.check_sat() {
            SatResult::Sat(_) => {}
            SatResult::Unsat => return ProofResult::Counterexample(BTreeMap::new()),
            SatResult::FuelExhausted => return ProofResult::FuelExhausted,
        }
        // Check `start >= 0` for all forms of `start`
        match self.eval_term(start) {
            Some(LinearTerm::Const(c)) => {
                if c < 0 {
                    return ProofResult::Counterexample(BTreeMap::new());
                }
            }
            Some(LinearTerm::VarOffset(sv, sc)) => {
                let Some(neg_bound) = (-1i64).checked_sub(sc) else {
                    return ProofResult::Counterexample(BTreeMap::new());
                };
                let mut neg_lo = self.clone();
                neg_lo.add_le_const(&sv, neg_bound);
                match neg_lo.check_sat() {
                    SatResult::Unsat => {}
                    SatResult::Sat(m) => return ProofResult::Counterexample(m),
                    SatResult::FuelExhausted => return ProofResult::FuelExhausted,
                }
                // Special pattern: `i..(i + needle.len)` where `i < limit` and `(limit+needle.len) == arr_len + 1`
                if let ExprKind::Binary {
                    op: BinaryOp::Add,
                    lhs,
                    rhs,
                } = &end.kind
                    && let (Some(LinearTerm::VarOffset(lv, 0)), Some(LinearTerm::VarOffset(rv, 0))) =
                        (self.eval_term(lhs), self.eval_term(rhs))
                    && lv == sv
                {
                    // Must also prove `rv >= 0` so `start <= end`
                    let mut neg_rv = self.clone();
                    neg_rv.add_le_const(&rv, -1);
                    match neg_rv.check_sat() {
                        SatResult::Unsat => {}
                        SatResult::Sat(m) => return ProofResult::Counterexample(m),
                        SatResult::FuelExhausted => return ProofResult::FuelExhausted,
                    }
                    // Find any upper bound `sv <= lim - 1` where `(lim+rv) <= arr_len + 1`
                    let mut check = self.clone();
                    let mut linked = false;
                    for (u, v, w) in &self.edges {
                        if v == &sv && *w <= -1 {
                            let candidate = format!("({u}+{rv})");
                            if self.vars.contains(&candidate) {
                                // sv <= u + w => sv + rv <= (u+rv) + w
                                let sum_node = format!("({sv}+{rv})");
                                check.add_diff_le(&sum_node, &candidate, *w);
                                linked = true;
                            }
                        }
                    }
                    if linked {
                        let sum_node = format!("({sv}+{rv})");
                        // Negate `sum_node <= arr_len_var` => `arr_len_var - sum_node <= -1`
                        check.add_diff_le(arr_len_var, &sum_node, -1);
                        return match check.check_sat() {
                            SatResult::Unsat => ProofResult::Proved,
                            SatResult::Sat(m) => ProofResult::Counterexample(m),
                            SatResult::FuelExhausted => ProofResult::FuelExhausted,
                        };
                    }
                }
            }
            _ => {
                let zero = Expr {
                    kind: ExprKind::Int(0),
                    span: start.span,
                };
                let ge0 = Expr {
                    kind: ExprKind::Binary {
                        op: BinaryOp::Ge,
                        lhs: Box::new(start.clone()),
                        rhs: Box::new(zero),
                    },
                    span: start.span,
                };
                match self.prove_expr(&ge0) {
                    ProofResult::Proved => {}
                    other => return other,
                }
            }
        }
        // Check `start <= end`
        let start_le_end = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Le,
                lhs: Box::new(start.clone()),
                rhs: Box::new(end.clone()),
            },
            span: start.span.merge(end.span),
        };
        match self.prove_expr(&start_le_end) {
            ProofResult::Proved => {}
            other => return other,
        }
        // Check `end <= arr_len`
        let arr_expr = Expr {
            kind: ExprKind::Ident(arr_len_var.to_string()),
            span: end.span,
        };
        let cond = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Le,
                lhs: Box::new(end.clone()),
                rhs: Box::new(arr_expr),
            },
            span: end.span,
        };
        self.prove_expr(&cond)
    }

    /// Prove an AST predicate expression under current facts.
    #[must_use]
    pub fn prove_expr(&self, expr: &Expr) -> ProofResult {
        // Guard against ex-falso: never prove a refinement under contradictory/unsat assumptions.
        match self.check_sat() {
            SatResult::Sat(_) => {}
            SatResult::Unsat => return ProofResult::Counterexample(BTreeMap::new()),
            SatResult::FuelExhausted => return ProofResult::FuelExhausted,
        }
        // Soundly inject linear remainder bounds `0 <= (a % b) < b` when `a >= 0 && b >= 1`.
        let mut with_axioms = None;
        if expr_contains_rem(expr) {
            let mut s = self.clone();
            s.inject_rem_axioms(expr);
            with_axioms = Some(s);
        }
        let solver = with_axioms.as_ref().unwrap_or(self);
        solver.prove_expr_inner(expr)
    }

    fn inject_rem_axioms(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::Rem,
                lhs,
                rhs,
            } => {
                self.inject_rem_axioms(lhs);
                self.inject_rem_axioms(rhs);
                if let Some(key) = rem_node_key(lhs, rhs)
                    && self.is_provably_non_negative(lhs)
                {
                    let one = Expr {
                        kind: ExprKind::Int(1),
                        span: rhs.span,
                    };
                    let ge1 = Expr {
                        kind: ExprKind::Binary {
                            op: BinaryOp::Ge,
                            lhs: rhs.clone(),
                            rhs: Box::new(one),
                        },
                        span: rhs.span,
                    };
                    if self.prove_expr_inner(&ge1) == ProofResult::Proved {
                        self.add_ge_const(&key, 0);
                        match self.eval_term(rhs) {
                            Some(LinearTerm::Const(c)) => {
                                if let Some(ub) = c.checked_sub(1) {
                                    self.add_le_const(&key, ub);
                                }
                            }
                            Some(LinearTerm::VarOffset(rv, c)) => {
                                if let Some(ub) = c.checked_sub(1) {
                                    self.add_diff_le(&key, &rv, ub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.inject_rem_axioms(lhs);
                self.inject_rem_axioms(rhs);
            }
            ExprKind::Unary { expr: inner, .. } => self.inject_rem_axioms(inner),
            _ => {}
        }
    }

    fn prove_expr_inner(&self, expr: &Expr) -> ProofResult {
        match &expr.kind {
            ExprKind::Bool(true) => ProofResult::Proved,
            ExprKind::Binary {
                op: BinaryOp::And,
                lhs,
                rhs,
            } => match self.prove_expr_inner(lhs) {
                ProofResult::Proved => self.prove_expr_inner(rhs),
                other => other,
            },
            ExprKind::Binary { op, lhs, rhs } => {
                // Negate comparison and check satisfiability
                let Some(neg_op) = negate_cmp(*op) else {
                    return ProofResult::Counterexample(BTreeMap::new());
                };
                if neg_op == BinaryOp::Ne {
                    // To prove lhs == rhs, must refute lhs < rhs AND refute lhs > rhs
                    let mut lt_check = self.clone();
                    lt_check.assume_comparison(BinaryOp::Lt, lhs, rhs);
                    match lt_check.check_sat() {
                        SatResult::Unsat => {}
                        SatResult::Sat(model) => return ProofResult::Counterexample(model),
                        SatResult::FuelExhausted => return ProofResult::FuelExhausted,
                    }
                    let mut gt_check = self.clone();
                    gt_check.assume_comparison(BinaryOp::Gt, lhs, rhs);
                    return match gt_check.check_sat() {
                        SatResult::Unsat => ProofResult::Proved,
                        SatResult::Sat(model) => ProofResult::Counterexample(model),
                        SatResult::FuelExhausted => ProofResult::FuelExhausted,
                    };
                }
                let mut negated = self.clone();
                negated.assume_comparison(neg_op, lhs, rhs);
                match negated.check_sat() {
                    SatResult::Unsat => ProofResult::Proved,
                    SatResult::Sat(model) => ProofResult::Counterexample(model),
                    SatResult::FuelExhausted => ProofResult::FuelExhausted,
                }
            }
            // Fail closed on any unsupported/unrecognized predicate (e.g. `false`, `!(...)`, calls)
            _ => ProofResult::Counterexample(BTreeMap::new()),
        }
    }

    /// Prove bounds safety for indexing `arr[idx]`: `0 <= idx && idx < arr.len`.
    #[must_use]
    pub fn prove_index_in_bounds(&self, arr_len_var: &str, idx_var: &str) -> ProofResult {
        // Guard against ex-falso: never elide bounds checks under contradictory/unsat assumptions.
        match self.check_sat() {
            SatResult::Sat(_) => {}
            SatResult::Unsat => return ProofResult::Counterexample(BTreeMap::new()),
            SatResult::FuelExhausted => return ProofResult::FuelExhausted,
        }
        // Check idx >= 0
        let mut neg_lo = self.clone();
        neg_lo.add_le_const(idx_var, -1);
        match neg_lo.check_sat() {
            SatResult::Unsat => {}
            SatResult::Sat(model) => return ProofResult::Counterexample(model),
            SatResult::FuelExhausted => return ProofResult::FuelExhausted,
        }
        // Check idx < arr.len  (negation: idx >= arr.len => arr.len - idx <= 0)
        let mut neg_hi = self.clone();
        neg_hi.add_diff_le(arr_len_var, idx_var, 0);
        match neg_hi.check_sat() {
            SatResult::Unsat => ProofResult::Proved,
            SatResult::Sat(model) => ProofResult::Counterexample(model),
            SatResult::FuelExhausted => ProofResult::FuelExhausted,
        }
    }

    fn assume_comparison(&mut self, op: BinaryOp, lhs: &Expr, rhs: &Expr) {
        let Some(lt) = self.eval_term(lhs) else {
            return;
        };
        let Some(rt) = self.eval_term(rhs) else {
            return;
        };
        match (lt, rt) {
            (LinearTerm::VarOffset(v, c1), LinearTerm::Const(c2)) => {
                // v + c1 <op> c2  =>  v <op> c2 - c1 (skip on overflow to avoid unsound saturation)
                let Some(k) = c2.checked_sub(c1) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_le_const(&v, b);
                        }
                    }
                    BinaryOp::Le => self.add_le_const(&v, k),
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_add(1) {
                            self.add_ge_const(&v, b);
                        }
                    }
                    BinaryOp::Ge => self.add_ge_const(&v, k),
                    BinaryOp::Eq => self.add_eq_const(&v, k),
                    _ => {}
                }
            }
            (LinearTerm::Const(c1), LinearTerm::VarOffset(v, c2)) => {
                // c1 <op> v + c2  =>  v <flip(op)> c1 - c2
                let Some(k) = c1.checked_sub(c2) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_add(1) {
                            self.add_ge_const(&v, b);
                        }
                    }
                    BinaryOp::Le => self.add_ge_const(&v, k),
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_le_const(&v, b);
                        }
                    }
                    BinaryOp::Ge => self.add_le_const(&v, k),
                    BinaryOp::Eq => self.add_eq_const(&v, k),
                    _ => {}
                }
            }
            (LinearTerm::VarOffset(v1, c1), LinearTerm::VarOffset(v2, c2)) => {
                // v1 + c1 <op> v2 + c2  =>  v1 - v2 <op> c2 - c1
                let Some(k) = c2.checked_sub(c1) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_diff_le(&v1, &v2, b);
                        }
                    }
                    BinaryOp::Le => self.add_diff_le(&v1, &v2, k),
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_neg().and_then(|n| n.checked_sub(1)) {
                            self.add_diff_le(&v2, &v1, b);
                        }
                    }
                    BinaryOp::Ge => {
                        if let Some(b) = k.checked_neg() {
                            self.add_diff_le(&v2, &v1, b);
                        }
                    }
                    BinaryOp::Eq => self.add_diff_eq(&v1, &v2, k),
                    _ => {}
                }
            }
            (LinearTerm::Diff(v1, v2, c1), LinearTerm::Const(c2)) => {
                // v1 - v2 + c1 <op> c2  =>  v1 - v2 <op> c2 - c1
                let Some(k) = c2.checked_sub(c1) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_diff_le(&v1, &v2, b);
                        }
                    }
                    BinaryOp::Le => self.add_diff_le(&v1, &v2, k),
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_neg().and_then(|n| n.checked_sub(1)) {
                            self.add_diff_le(&v2, &v1, b);
                        }
                    }
                    BinaryOp::Ge => {
                        if let Some(b) = k.checked_neg() {
                            self.add_diff_le(&v2, &v1, b);
                        }
                    }
                    BinaryOp::Eq => self.add_diff_eq(&v1, &v2, k),
                    _ => {}
                }
            }
            (LinearTerm::Const(c1), LinearTerm::Diff(v1, v2, c2)) => {
                // c1 <op> v1 - v2 + c2  =>  v1 - v2 <flip(op)> c1 - c2
                let Some(k) = c1.checked_sub(c2) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_neg().and_then(|n| n.checked_sub(1)) {
                            self.add_diff_le(&v2, &v1, b);
                        }
                    }
                    BinaryOp::Le => {
                        if let Some(b) = k.checked_neg() {
                            self.add_diff_le(&v2, &v1, b);
                        }
                    }
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_diff_le(&v1, &v2, b);
                        }
                    }
                    BinaryOp::Ge => self.add_diff_le(&v1, &v2, k),
                    BinaryOp::Eq => self.add_diff_eq(&v1, &v2, k),
                    _ => {}
                }
            }
            (LinearTerm::Diff(a1, b1, c1), LinearTerm::Diff(a2, b2, c2)) if a1 == a2 => {
                // (a - b1 + c1) <op> (a - b2 + c2)  =>  b2 - b1 <op> c2 - c1
                let Some(k) = c2.checked_sub(c1) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_diff_le(&b2, &b1, b);
                        }
                    }
                    BinaryOp::Le => self.add_diff_le(&b2, &b1, k),
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_neg().and_then(|n| n.checked_sub(1)) {
                            self.add_diff_le(&b1, &b2, b);
                        }
                    }
                    BinaryOp::Ge => {
                        if let Some(b) = k.checked_neg() {
                            self.add_diff_le(&b1, &b2, b);
                        }
                    }
                    BinaryOp::Eq => self.add_diff_eq(&b2, &b1, k),
                    _ => {}
                }
            }
            (LinearTerm::Diff(a1, b1, c1), LinearTerm::Diff(a2, b2, c2)) if b1 == b2 => {
                // (a1 - b + c1) <op> (a2 - b + c2)  =>  a1 - a2 <op> c2 - c1
                let Some(k) = c2.checked_sub(c1) else {
                    return;
                };
                match op {
                    BinaryOp::Lt => {
                        if let Some(b) = k.checked_sub(1) {
                            self.add_diff_le(&a1, &a2, b);
                        }
                    }
                    BinaryOp::Le => self.add_diff_le(&a1, &a2, k),
                    BinaryOp::Gt => {
                        if let Some(b) = k.checked_neg().and_then(|n| n.checked_sub(1)) {
                            self.add_diff_le(&a2, &a1, b);
                        }
                    }
                    BinaryOp::Ge => {
                        if let Some(b) = k.checked_neg() {
                            self.add_diff_le(&a2, &a1, b);
                        }
                    }
                    BinaryOp::Eq => self.add_diff_eq(&a1, &a2, k),
                    _ => {}
                }
            }
            (LinearTerm::Const(c1), LinearTerm::Const(c2)) => {
                let holds = match op {
                    BinaryOp::Lt => c1 < c2,
                    BinaryOp::Le => c1 <= c2,
                    BinaryOp::Gt => c1 > c2,
                    BinaryOp::Ge => c1 >= c2,
                    BinaryOp::Eq => c1 == c2,
                    BinaryOp::Ne => c1 != c2,
                    _ => true,
                };
                if !holds {
                    // Inject immediate contradiction ZERO - ZERO <= -1
                    self.edges
                        .push((ZERO_NODE.to_string(), ZERO_NODE.to_string(), -1));
                }
            }
            _ => {}
        }
    }

    fn eval_term(&self, expr: &Expr) -> Option<LinearTerm> {
        match &expr.kind {
            ExprKind::Int(v) => i64::try_from(*v).ok().map(LinearTerm::Const),
            ExprKind::Ident(s) => {
                if let Some(&c) = self.constants.get(s) {
                    Some(LinearTerm::Const(c))
                } else {
                    Some(LinearTerm::VarOffset(s.clone(), 0))
                }
            }
            ExprKind::Call { callee, args, .. } => {
                if let ExprKind::Ident(fname) = &callee.kind
                    && fname == "old"
                    && args.len() == 1
                {
                    match &args[0].value.kind {
                        ExprKind::Ident(v) => {
                            let key = format!("__old_{v}");
                            if let Some(&c) = self.constants.get(&key) {
                                return Some(LinearTerm::Const(c));
                            }
                            return Some(LinearTerm::VarOffset(key, 0));
                        }
                        ExprKind::Field { base, field } => {
                            if let ExprKind::Ident(b) = &base.kind {
                                let key = format!("__old_{b}.{field}");
                                if let Some(&c) = self.constants.get(&key) {
                                    return Some(LinearTerm::Const(c));
                                }
                                return Some(LinearTerm::VarOffset(key, 0));
                            }
                        }
                        _ => {}
                    }
                }
                None
            }
            ExprKind::Field { base, field } => {
                if let ExprKind::Ident(b) = &base.kind {
                    let key = format!("{b}.{field}");
                    if let Some(&c) = self.constants.get(&key) {
                        return Some(LinearTerm::Const(c));
                    }
                    return Some(LinearTerm::VarOffset(key, 0));
                }
                None
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
                ..
            } if method == "len" && args.is_empty() => {
                if let ExprKind::Ident(b) = &receiver.kind {
                    let key = format!("{b}.len");
                    if let Some(&c) = self.constants.get(&key) {
                        return Some(LinearTerm::Const(c));
                    }
                    return Some(LinearTerm::VarOffset(key, 0));
                }
                None
            }
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => match self.eval_term(inner)? {
                LinearTerm::Const(c) => c.checked_neg().map(LinearTerm::Const),
                _ => None,
            },
            ExprKind::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            } => match (self.eval_term(lhs)?, self.eval_term(rhs)?) {
                (LinearTerm::Const(a), LinearTerm::Const(b)) => {
                    a.checked_add(b).map(LinearTerm::Const)
                }
                (LinearTerm::VarOffset(v, c1), LinearTerm::Const(c2))
                | (LinearTerm::Const(c2), LinearTerm::VarOffset(v, c1)) => {
                    c1.checked_add(c2).map(|c| LinearTerm::VarOffset(v, c))
                }
                (LinearTerm::Diff(a, b, c1), LinearTerm::Const(c2)) => {
                    c1.checked_add(c2).map(|c| LinearTerm::Diff(a, b, c))
                }
                _ => None,
            },
            ExprKind::Binary {
                op: BinaryOp::Sub,
                lhs,
                rhs,
            } => match (self.eval_term(lhs)?, self.eval_term(rhs)?) {
                (LinearTerm::Const(a), LinearTerm::Const(b)) => {
                    a.checked_sub(b).map(LinearTerm::Const)
                }
                (LinearTerm::VarOffset(v, c1), LinearTerm::Const(c2)) => {
                    c1.checked_sub(c2).map(|c| LinearTerm::VarOffset(v, c))
                }
                (LinearTerm::VarOffset(v1, c1), LinearTerm::VarOffset(v2, c2)) => {
                    c1.checked_sub(c2).map(|c| LinearTerm::Diff(v1, v2, c))
                }
                _ => None,
            },
            ExprKind::Binary {
                op: BinaryOp::Rem,
                lhs,
                rhs,
            } => rem_node_key(lhs, rhs).map(|k| LinearTerm::VarOffset(k, 0)),
            _ => None,
        }
    }

    fn var_bounds(&self, var: &str) -> Option<(i64, i64)> {
        let mut lo = i64::MIN;
        let mut hi = i64::MAX;
        for (u, v, w) in &self.edges {
            if u == ZERO_NODE && v == var {
                hi = hi.min(*w);
            } else if u == var && v == ZERO_NODE {
                lo = lo.max(w.saturating_neg());
            }
        }
        if lo == i64::MIN && hi == i64::MAX {
            None
        } else {
            Some((lo, hi))
        }
    }

    /// Run fuel-bounded Bellman-Ford on the difference constraint graph.
    /// Negative cycle => UNSAT; shortest paths from a super-source => concrete SAT model!
    fn check_sat(&self) -> SatResult {
        let nodes: Vec<&String> = self.vars.iter().collect();
        let n = nodes.len();
        let mut idx_map: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, name) in nodes.iter().enumerate() {
            idx_map.insert(name.as_str(), i);
        }

        let mut dist = vec![0i64; n];
        let mut steps = 0usize;

        for iter in 0..=n {
            let mut updated = false;
            for (u_name, v_name, w) in &self.edges {
                steps += 1;
                if steps > self.fuel {
                    return SatResult::FuelExhausted;
                }
                let u = idx_map[u_name.as_str()];
                let v = idx_map[v_name.as_str()];
                let cand = dist[u].saturating_add(*w);
                if cand < dist[v] {
                    dist[v] = cand;
                    updated = true;
                    if iter == n {
                        return SatResult::Unsat;
                    }
                }
            }
            if !updated {
                break;
            }
        }

        // Shift so ZERO_NODE == 0 -> gives concrete integer witness for every variable
        let zero_idx = idx_map[ZERO_NODE];
        let zero_val = dist[zero_idx];
        let mut model = BTreeMap::new();
        for (i, name) in nodes.iter().enumerate() {
            if name.as_str() == ZERO_NODE
                || self.constants.contains_key(name.as_str())
                || name.starts_with("__prev_")
                || name.starts_with("__loop_entry_")
                || name.starts_with("__fn_entry_")
                || name.starts_with("__rem_")
            {
                continue;
            }
            let display_name = if let Some(rest) = name.strip_prefix("__old_") {
                format!("old({rest})")
            } else {
                (*name).clone()
            };
            model.insert(
                display_name,
                CounterexampleValue::Int(dist[i].saturating_sub(zero_val)),
            );
        }
        SatResult::Sat(model)
    }
}

enum LinearTerm {
    Const(i64),
    VarOffset(String, i64),
    Diff(String, String, i64),
}

fn expr_contains_rem(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Binary {
            op: BinaryOp::Rem, ..
        } => true,
        ExprKind::Binary { lhs, rhs, .. } => expr_contains_rem(lhs) || expr_contains_rem(rhs),
        ExprKind::Unary { expr: inner, .. } => expr_contains_rem(inner),
        _ => false,
    }
}

fn rem_atom(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Ident(s) => Some(s.clone()),
        ExprKind::Int(v) => Some(v.to_string()),
        ExprKind::Field { base, field } => {
            if let ExprKind::Ident(b) = &base.kind {
                Some(format!("{b}.{field}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn rem_node_key(lhs: &Expr, rhs: &Expr) -> Option<String> {
    Some(format!("__rem_{}_{}", rem_atom(lhs)?, rem_atom(rhs)?))
}

enum SatResult {
    Sat(BTreeMap<String, CounterexampleValue>),
    Unsat,
    FuelExhausted,
}

const fn negate_cmp(op: BinaryOp) -> Option<BinaryOp> {
    Some(match op {
        BinaryOp::Lt => BinaryOp::Ge,
        BinaryOp::Le => BinaryOp::Gt,
        BinaryOp::Gt => BinaryOp::Le,
        BinaryOp::Ge => BinaryOp::Lt,
        BinaryOp::Eq => BinaryOp::Ne,
        BinaryOp::Ne => BinaryOp::Eq,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_dot_product_bounds_elision() {
        let mut solver = RefinementSolver::new();
        solver.register_non_negative("a.len");
        solver.register_non_negative("b.len");
        // where a.len == b.len
        solver.add_diff_eq("a.len", "b.len", 0);
        // for i in 0..a.len
        solver.add_ge_const("i", 0);
        solver.add_diff_le("i", "a.len", -1);

        assert_eq!(
            solver.prove_index_in_bounds("a.len", "i"),
            ProofResult::Proved
        );
        assert_eq!(
            solver.prove_index_in_bounds("b.len", "i"),
            ProofResult::Proved
        );
    }

    #[test]
    fn produces_counterexample_when_bounds_unproved() {
        let mut solver = RefinementSolver::new();
        solver.register_non_negative("a.len");
        solver.register_non_negative("b.len");
        // Missing `a.len == b.len`!
        solver.add_ge_const("i", 0);
        solver.add_diff_le("i", "a.len", -1);

        assert_eq!(
            solver.prove_index_in_bounds("a.len", "i"),
            ProofResult::Proved
        );
        match solver.prove_index_in_bounds("b.len", "i") {
            ProofResult::Counterexample(ce) => {
                assert!(ce.contains_key("i"));
                assert!(ce.contains_key("b.len"));
            }
            other => panic!("expected counterexample, got {other:?}"),
        }
    }

    #[test]
    fn port_refinement_counterexample() {
        let mut solver = RefinementSolver::new();
        solver.add_eq_const("self", 0);
        // Check `self >= 1`
        let mut neg = solver.clone();
        neg.add_le_const("self", 0);
        assert!(matches!(neg.check_sat(), SatResult::Sat(_)));
    }
}
