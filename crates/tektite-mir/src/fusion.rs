#![forbid(unsafe_code)]

//! DataFrame compile-time pipeline fusion, projection pushdown, and predicate pushdown.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tektite_syntax::ast::{Block, Expr, ExprKind, Stmt, StmtKind};

pub const MORSEL_ROWS: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFramePlan {
    pub source: String,
    pub schema_name: Option<String>,
    pub morsel_size: usize,
    pub uses_selection_vector: bool,
    pub projected_columns: Vec<String>,
    pub pushed_predicates: Vec<String>,
    pub group_by_columns: Vec<String>,
    pub aggregations: Vec<String>,
    pub sort_columns: Vec<String>,
    pub fused_stage_count: usize,
}

pub fn extract_dataframe_plans(block: &Block) -> Vec<DataFramePlan> {
    let mut plans = Vec::new();
    for stmt in &block.stmts {
        visit_stmt(stmt, &mut plans);
    }
    plans
}

fn visit_stmt(stmt: &Stmt, out: &mut Vec<DataFramePlan>) {
    match &stmt.kind {
        StmtKind::Let { value, .. } | StmtKind::Var { value, .. } | StmtKind::Expr(value) => {
            try_extract_chain(value, out);
        }
        StmtKind::Return(Some(e)) => try_extract_chain(e, out),
        StmtKind::For { body, .. }
        | StmtKind::While { body, .. }
        | StmtKind::With { body, .. }
        | StmtKind::Trusted { body, .. } => {
            for s in &body.stmts {
                visit_stmt(s, out);
            }
        }
        StmtKind::If {
            then_block,
            else_branch,
            ..
        } => {
            for s in &then_block.stmts {
                visit_stmt(s, out);
            }
            if let Some(eb) = else_branch {
                match eb.as_ref() {
                    tektite_syntax::ast::ElseBranch::Block(b) => {
                        for s in &b.stmts {
                            visit_stmt(s, out);
                        }
                    }
                    tektite_syntax::ast::ElseBranch::If(s) => visit_stmt(s, out),
                }
            }
        }
        _ => {}
    }
}

fn try_extract_chain(expr: &Expr, out: &mut Vec<DataFramePlan>) {
    // Unwrap trailing `?`
    let inner = match &expr.kind {
        ExprKind::Try(e) => e.as_ref(),
        _ => expr,
    };

    // Walk method chain from outermost back to root
    let mut stages: Vec<(
        &str,
        &[tektite_syntax::ast::CallArg],
        &[tektite_syntax::ast::TypeExpr],
    )> = Vec::new();
    let mut cur = inner;
    loop {
        match &cur.kind {
            ExprKind::Try(e) => cur = e,
            ExprKind::MethodCall {
                receiver,
                method,
                type_args,
                args,
            } if matches!(
                method.as_str(),
                "filter" | "select" | "group_by" | "agg" | "sort_by" | "collect" | "scan"
            ) =>
            {
                stages.push((method.as_str(), args.as_slice(), type_args.as_slice()));
                cur = receiver;
            }
            _ => break,
        }
    }

    if stages.len() < 2
        && !stages
            .iter()
            .any(|(m, _, _)| matches!(*m, "filter" | "group_by" | "agg" | "select"))
    {
        // Recurse into closure bodies (e.g. `b.iter(|| { df.filter(...) })`)
        if let ExprKind::MethodCall { args, .. } | ExprKind::Call { args, .. } = &inner.kind {
            for a in args {
                if let ExprKind::Closure { body, .. } = &a.value.kind {
                    match body {
                        tektite_syntax::ast::ClosureBody::Expr(e) => try_extract_chain(e, out),
                        tektite_syntax::ast::ClosureBody::Block(b) => {
                            out.extend(extract_dataframe_plans(b));
                        }
                    }
                }
            }
        }
        return;
    }

    stages.reverse();
    let mut projected = BTreeSet::new();
    let mut predicates = Vec::new();
    let mut group_by = Vec::new();
    let mut aggs = Vec::new();
    let mut sort_cols = Vec::new();
    let mut schema_name = None;
    let mut source = match &cur.kind {
        ExprKind::Ident(s) => s.clone(),
        _ => "table".to_string(),
    };

    for (method, args, type_args) in &stages {
        match *method {
            "scan" => {
                source = "parquet.scan".to_string();
                if let Some(ta) = type_args.first()
                    && let tektite_syntax::ast::TypeKind::Named { name, .. } = &ta.kind
                {
                    schema_name = Some(name.clone());
                }
            }
            "filter" => {
                for a in *args {
                    collect_column_refs(&a.value, &mut projected);
                    predicates.push(render_simple_pred(&a.value));
                }
            }
            "select" => {
                for a in *args {
                    collect_column_refs(&a.value, &mut projected);
                }
            }
            "group_by" => {
                for a in *args {
                    let mut cols = BTreeSet::new();
                    collect_column_refs(&a.value, &mut cols);
                    for c in cols {
                        projected.insert(c.clone());
                        group_by.push(c);
                    }
                }
            }
            "agg" => {
                for a in *args {
                    collect_column_refs(&a.value, &mut projected);
                    if let ExprKind::Record(fields) = &a.value.kind {
                        for (k, _) in fields {
                            aggs.push(k.clone());
                        }
                    }
                }
            }
            "sort_by" => {
                if let Some(first) = args.first()
                    && let ExprKind::ColumnRef(c) = &first.value.kind
                {
                    sort_cols.push(c.clone());
                }
            }
            _ => {}
        }
    }

    out.push(DataFramePlan {
        source,
        schema_name,
        morsel_size: MORSEL_ROWS,
        uses_selection_vector: !predicates.is_empty(),
        projected_columns: projected.into_iter().collect(),
        pushed_predicates: predicates,
        group_by_columns: group_by,
        aggregations: aggs,
        sort_columns: sort_cols,
        fused_stage_count: stages.len(),
    });
}

fn collect_column_refs(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::ColumnRef(c) => {
            out.insert(c.clone());
        }
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            collect_column_refs(lhs, out);
            collect_column_refs(rhs, out);
        }
        ExprKind::Unary { expr: e, .. } | ExprKind::Try(e) | ExprKind::Unwrap(e) => {
            collect_column_refs(e, out);
        }
        ExprKind::Call { callee, args, .. } => {
            collect_column_refs(callee, out);
            for a in args {
                collect_column_refs(&a.value, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_column_refs(receiver, out);
            for a in args {
                collect_column_refs(&a.value, out);
            }
        }
        ExprKind::Record(fs) | ExprKind::StructLit { fields: fs, .. } => {
            for (_, v) in fs {
                collect_column_refs(v, out);
            }
        }
        _ => {}
    }
}

fn render_simple_pred(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::ColumnRef(c) => format!(".{c}"),
        ExprKind::Ident(s) => s.clone(),
        ExprKind::Int(v) => v.to_string(),
        ExprKind::Float(v) => format!("{v}"),
        ExprKind::Str(s) => format!("{s:?}"),
        ExprKind::Bool(b) => b.to_string(),
        ExprKind::Binary { op, lhs, rhs } => {
            format!(
                "({} {op:?} {})",
                render_simple_pred(lhs),
                render_simple_pred(rhs)
            )
        }
        _ => "<expr>".to_string(),
    }
}
