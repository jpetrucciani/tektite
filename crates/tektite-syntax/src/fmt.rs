#![forbid(unsafe_code)]

//! Canonical Tektite source formatter (`tektite fmt`).

use crate::ast::*;
use std::fmt::Write as _;

#[must_use]
pub fn format_program(program: &Program) -> String {
    let mut f = Formatter {
        out: String::new(),
        indent: 0,
    };
    f.fmt_program(program);
    f.out
}

struct Formatter {
    out: String,
    indent: usize,
}

impl Formatter {
    fn pad(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn fmt_program(&mut self, p: &Program) {
        if let Some(sb) = &p.shebang {
            let _ = writeln!(self.out, "{sb}");
        }
        for h in &p.headers {
            let _ = writeln!(self.out, "{h}");
        }
        let mut prev_was_import = false;
        for (idx, item) in p.items.iter().enumerate() {
            let is_import = matches!(item.kind, ItemKind::Import(_));
            if idx > 0 && !(is_import && prev_was_import) {
                self.out.push('\n');
            }
            self.fmt_item(item);
            prev_was_import = is_import;
        }
    }

    fn fmt_docs(&mut self, docs: &[String]) {
        for d in docs {
            self.pad();
            let _ = writeln!(self.out, "{d}");
        }
    }

    fn fmt_item(&mut self, item: &TopLevelItem) {
        self.fmt_docs(&item.docs);
        for attr in &item.attrs {
            self.pad();
            self.fmt_attr(attr);
            self.out.push('\n');
        }
        self.pad();
        if item.visibility == Visibility::Pub {
            self.out.push_str("pub ");
        }
        match &item.kind {
            ItemKind::Import(imp) => {
                let _ = write!(self.out, "import {}", imp.path.join("::"));
                if !imp.items.is_empty() {
                    let _ = write!(self.out, "::{{{}}}", imp.items.join(", "));
                }
                if let Some(alias) = &imp.alias {
                    let _ = write!(self.out, " as {alias}");
                }
                self.out.push('\n');
            }
            ItemKind::Const(c) => {
                let _ = write!(self.out, "const {}: ", c.name);
                self.fmt_type(&c.ty);
                self.out.push_str(" = ");
                self.fmt_expr(&c.value);
                self.out.push('\n');
            }
            ItemKind::TypeAlias(ta) => {
                let _ = write!(self.out, "type {}", ta.name);
                self.fmt_generics(&ta.generics);
                self.out.push_str(" = ");
                self.fmt_type(&ta.ty);
                if !ta.where_clauses.is_empty() {
                    self.out.push_str(" where ");
                    self.fmt_expr_list(&ta.where_clauses);
                }
                self.out.push('\n');
            }
            ItemKind::Struct(s) => {
                if s.is_linear {
                    self.out.push_str("linear ");
                }
                let _ = write!(self.out, "struct {}", s.name);
                self.fmt_generics(&s.generics);
                self.out.push_str(" {\n");
                self.indent += 1;
                for field in &s.fields {
                    self.fmt_field(field);
                }
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ItemKind::BitStruct(bs) => {
                let _ = writeln!(self.out, "bitstruct {} {{", bs.name);
                self.indent += 1;
                for field in &bs.fields {
                    self.fmt_field(field);
                }
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ItemKind::Enum(e) => {
                let _ = write!(self.out, "enum {}", e.name);
                self.fmt_generics(&e.generics);
                self.out.push_str(" {\n");
                self.indent += 1;
                for v in &e.variants {
                    self.fmt_docs(&v.docs);
                    self.pad();
                    self.out.push_str(&v.name);
                    match &v.payload {
                        VariantPayload::Unit => {}
                        VariantPayload::Tuple(tys) => {
                            self.out.push('(');
                            for (i, ty) in tys.iter().enumerate() {
                                if i > 0 {
                                    self.out.push_str(", ");
                                }
                                self.fmt_type(ty);
                            }
                            self.out.push(')');
                        }
                        VariantPayload::Struct(fields) => {
                            self.out.push_str(" {\n");
                            self.indent += 1;
                            for f in fields {
                                self.fmt_field(f);
                            }
                            self.indent -= 1;
                            self.pad();
                            self.out.push('}');
                        }
                    }
                    self.out.push_str(",\n");
                }
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ItemKind::Effect(eff) => {
                let _ = writeln!(self.out, "effect {} {{", eff.name);
                self.indent += 1;
                for m in &eff.methods {
                    self.fmt_docs(&m.docs);
                    self.pad();
                    self.fmt_fn_sig(m);
                    self.out.push('\n');
                }
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ItemKind::Trait(tr) => {
                let _ = writeln!(self.out, "trait {} {{", tr.name);
                self.indent += 1;
                for m in &tr.methods {
                    self.fmt_docs(&m.docs);
                    self.pad();
                    self.fmt_fn_sig(m);
                    self.out.push('\n');
                }
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ItemKind::Impl(imp) => {
                if let Some(tr) = &imp.trait_name {
                    let _ = writeln!(self.out, "impl {tr} for {} {{", imp.target_type);
                } else {
                    let _ = writeln!(self.out, "impl {} {{", imp.target_type);
                }
                self.indent += 1;
                for m in &imp.methods {
                    self.fmt_docs(&m.docs);
                    self.pad();
                    self.fmt_fn_sig(&m.sig);
                    self.out.push(' ');
                    self.fmt_block(&m.body);
                    self.out.push('\n');
                }
                self.indent -= 1;
                self.pad();
                self.out.push_str("}\n");
            }
            ItemKind::ExternFn(ext) => {
                let _ = write!(self.out, "extern \"{}\" ", ext.abi);
                self.fmt_fn_sig(&ext.sig);
                self.out.push('\n');
            }
            ItemKind::Fn(f) => {
                self.fmt_fn_sig(&f.sig);
                if !f.sig.needs.is_empty()
                    || !f.sig.where_clauses.is_empty()
                    || !f.sig.ensures_clauses.is_empty()
                    || f.sig.decreases.is_some()
                {
                    self.out.push('\n');
                    self.pad();
                } else {
                    self.out.push(' ');
                }
                self.fmt_block(&f.body);
                self.out.push('\n');
            }
            ItemKind::Test(t) => {
                let _ = write!(self.out, "test {:?} ", t.name);
                self.fmt_block(&t.body);
                self.out.push('\n');
            }
            ItemKind::Bench(b) => {
                let _ = write!(self.out, "bench {:?} ", b.name);
                self.fmt_block(&b.body);
                self.out.push('\n');
            }
        }
    }

    fn fmt_attr(&mut self, attr: &Attr) {
        match attr {
            Attr::Export(ExportTarget::C, _) => self.out.push_str("export(c)"),
            Attr::Export(ExportTarget::Python, _) => self.out.push_str("export(python)"),
            Attr::ReprC(_) => self.out.push_str("repr(C)"),
            Attr::Endian(Endianness::Little, _) => self.out.push_str("endian(little)"),
            Attr::Endian(Endianness::Big, _) => self.out.push_str("endian(big)"),
            Attr::Derive(names, _) => {
                let _ = write!(self.out, "derive({})", names.join(", "));
            }
            Attr::Cmd {
                name,
                version,
                about,
                ..
            } => {
                let mut parts = Vec::new();
                if let Some(n) = name {
                    parts.push(format!("name = \"{n}\""));
                }
                if let Some(v) = version {
                    parts.push(format!("version = \"{v}\""));
                }
                if let Some(a) = about {
                    parts.push(format!("about = \"{a}\""));
                }
                let _ = write!(self.out, "cmd({})", parts.join(", "));
            }
            Attr::Total(_) => self.out.push_str("total"),
            Attr::Budget {
                max_heap_allocs, ..
            } => {
                self.out
                    .push_str(&format!("budget(max_heap_allocs = {max_heap_allocs})"));
            }
            Attr::Inline(InlineHint::Inline | InlineHint::None, _) => {
                self.out.push_str("#[inline]");
            }
            Attr::Inline(InlineHint::Always, _) => {
                self.out.push_str("#[inline(always)]");
            }
            Attr::Inline(InlineHint::Never, _) => {
                self.out.push_str("#[inline(never)]");
            }
            Attr::Hot(_) => self.out.push_str("#[hot]"),
            Attr::Cold(_) => self.out.push_str("#[cold]"),
            Attr::ThreadedDispatch(_) => self.out.push_str("#[threaded_dispatch]"),
        }
    }

    fn fmt_generics(&mut self, generics: &[GenericParam]) {
        if generics.is_empty() {
            return;
        }
        self.out.push('<');
        for (i, g) in generics.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            self.out.push_str(&g.name);
            if let Some(bound) = &g.bound {
                self.out.push_str(": ");
                self.fmt_type(bound);
            }
        }
        self.out.push('>');
    }

    fn fmt_field(&mut self, field: &FieldDecl) {
        self.fmt_docs(&field.docs);
        if let Some(ca) = &field.cli_arg {
            let mut parts = Vec::new();
            if let Some(s) = &ca.short {
                parts.push(format!("short = \"{s}\""));
            }
            if let Some(e) = &ca.env {
                parts.push(format!("env = \"{e}\""));
            }
            if let Some(c) = &ca.choices {
                parts.push(format!("choices = \"{c}\""));
            }
            if let Some(h) = &ca.help {
                parts.push(format!("help = \"{h}\""));
            }
            if ca.required {
                parts.push("required = true".to_string());
            }
            if ca.positional {
                parts.push("positional = true".to_string());
            }
            if ca.count {
                parts.push("count = true".to_string());
            }
            self.pad();
            let _ = writeln!(self.out, "arg({})", parts.join(", "));
        }
        self.pad();
        if field.visibility == Visibility::Pub {
            self.out.push_str("pub ");
        }
        let _ = write!(self.out, "{}: ", field.name);
        self.fmt_type(&field.ty);
        if let Some(def) = &field.default {
            self.out.push_str(" = ");
            self.fmt_expr(def);
        }
        self.out.push_str(",\n");
    }

    fn fmt_fn_sig(&mut self, sig: &FnSig) {
        let _ = write!(self.out, "fn {}", sig.name);
        self.fmt_generics(&sig.generics);
        self.out.push('(');
        for (i, p) in sig.params.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            match p.mode {
                ParamMode::Borrow => {}
                ParamMode::Inout => self.out.push_str("inout "),
                ParamMode::Sink => self.out.push_str("sink "),
            }
            let _ = write!(self.out, "{}: ", p.name);
            self.fmt_type(&p.ty);
        }
        self.out.push(')');
        if let Some(ret) = &sig.ret_ty {
            self.out.push_str(" -> ");
            self.fmt_type(ret);
            if !sig.error_types.is_empty() {
                self.out.push_str(" ! ");
                for (i, et) in sig.error_types.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(" | ");
                    }
                    self.fmt_type(et);
                }
            }
        }
        if !sig.needs.is_empty() {
            self.out.push('\n');
            self.indent += 1;
            self.pad();
            let _ = write!(self.out, "needs {{ {} }}", sig.needs.join(", "));
            self.indent -= 1;
        }
        if !sig.where_clauses.is_empty() {
            self.out.push('\n');
            self.indent += 1;
            self.pad();
            self.out.push_str("where ");
            self.fmt_expr_list(&sig.where_clauses);
            self.indent -= 1;
        }
        if !sig.ensures_clauses.is_empty() {
            self.out.push('\n');
            self.indent += 1;
            self.pad();
            self.out.push_str("ensures ");
            self.fmt_expr_list(&sig.ensures_clauses);
            self.indent -= 1;
        }
        if let Some(dec) = &sig.decreases {
            self.out.push('\n');
            self.indent += 1;
            self.pad();
            self.out.push_str("decreases ");
            self.fmt_expr(dec);
            self.indent -= 1;
        }
    }

    fn fmt_type(&mut self, ty: &TypeExpr) {
        match &ty.kind {
            TypeKind::Named { name, args } => {
                self.out.push_str(name);
                if !args.is_empty() {
                    self.out.push('<');
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.fmt_type(a);
                    }
                    self.out.push('>');
                }
            }
            TypeKind::Table(inner) => {
                self.out.push_str("Table<");
                self.fmt_type(inner);
                self.out.push('>');
            }
            TypeKind::Schema(cols) => {
                self.out.push_str("{ ");
                for (i, (k, v)) in cols.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    let _ = write!(self.out, "{k}: ");
                    self.fmt_type(v);
                }
                self.out.push_str(" }");
            }
            TypeKind::Tuple(elems) => {
                self.out.push('(');
                for (i, e) in elems.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.fmt_type(e);
                }
                self.out.push(')');
            }
            TypeKind::Array { elem, len } => {
                self.out.push('[');
                self.fmt_type(elem);
                let _ = write!(self.out, "; {len}]");
            }
        }
        if ty.nullable {
            self.out.push('?');
        }
    }

    fn fmt_block(&mut self, block: &Block) {
        self.out.push_str("{\n");
        self.indent += 1;
        for stmt in &block.stmts {
            self.pad();
            self.fmt_stmt(stmt);
            self.out.push('\n');
        }
        self.indent -= 1;
        self.pad();
        self.out.push('}');
    }

    fn fmt_stmt(&mut self, stmt: &Stmt) {
        match &stmt.kind {
            StmtKind::Let { name, ty, value } => {
                let _ = write!(self.out, "let {name}");
                if let Some(t) = ty {
                    self.out.push_str(": ");
                    self.fmt_type(t);
                }
                self.out.push_str(" = ");
                self.fmt_expr(value);
            }
            StmtKind::Var { name, ty, value } => {
                let _ = write!(self.out, "var {name}");
                if let Some(t) = ty {
                    self.out.push_str(": ");
                    self.fmt_type(t);
                }
                self.out.push_str(" = ");
                self.fmt_expr(value);
            }
            StmtKind::Return(opt) => {
                self.out.push_str("return");
                if let Some(e) = opt {
                    self.out.push(' ');
                    self.fmt_expr(e);
                }
            }
            StmtKind::Defer(body) => {
                self.out.push_str("defer ");
                match body {
                    DeferBody::Block(b) => self.fmt_block(b),
                    DeferBody::Expr(e) => self.fmt_expr(e),
                }
            }
            StmtKind::With {
                effect,
                handler,
                body,
            } => {
                let _ = write!(self.out, "with {effect} = ");
                self.fmt_expr(handler);
                self.out.push(' ');
                self.fmt_block(body);
            }
            StmtKind::Trusted { requires, body } => {
                self.out.push_str("trusted ");
                if !requires.is_empty() {
                    self.out.push_str("requires(");
                    self.fmt_expr_list(requires);
                    self.out.push_str(") ");
                }
                self.fmt_block(body);
            }
            StmtKind::For {
                parallel,
                binding,
                value_binding,
                iter,
                invariants,
                decreases,
                body,
            } => {
                if *parallel {
                    self.out.push_str("par ");
                }
                if let Some(vb) = value_binding {
                    let _ = write!(self.out, "for ({binding}, {vb}) in ");
                } else {
                    let _ = write!(self.out, "for {binding} in ");
                }
                self.fmt_expr(iter);
                if !invariants.is_empty() {
                    self.out.push_str(" invariant ");
                    self.fmt_expr_list(invariants);
                }
                if let Some(dec) = decreases {
                    self.out.push_str(" decreases ");
                    self.fmt_expr(dec);
                }
                self.out.push(' ');
                self.fmt_block(body);
            }
            StmtKind::While {
                cond,
                invariants,
                decreases,
                body,
            } => {
                self.out.push_str("while ");
                self.fmt_expr(cond);
                if !invariants.is_empty() {
                    self.out.push_str(" invariant ");
                    self.fmt_expr_list(invariants);
                }
                if let Some(dec) = decreases {
                    self.out.push_str(" decreases ");
                    self.fmt_expr(dec);
                }
                self.out.push(' ');
                self.fmt_block(body);
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.out.push_str("if ");
                self.fmt_expr(cond);
                self.out.push(' ');
                self.fmt_block(then_block);
                if let Some(eb) = else_branch {
                    self.out.push_str(" else ");
                    match eb.as_ref() {
                        ElseBranch::Block(b) => self.fmt_block(b),
                        ElseBranch::If(nested) => self.fmt_stmt(nested),
                    }
                }
            }
            StmtKind::Match { scrutinee, arms } => {
                self.out.push_str("match ");
                self.fmt_expr(scrutinee);
                self.out.push_str(" {\n");
                self.indent += 1;
                for arm in arms {
                    self.pad();
                    self.fmt_pattern(&arm.pattern);
                    if let Some(g) = &arm.guard {
                        self.out.push_str(" if ");
                        self.fmt_expr(g);
                    }
                    self.out.push_str(" => ");
                    match &arm.body {
                        MatchArmBody::Expr(e) => self.fmt_expr(e),
                        MatchArmBody::Block(b) => self.fmt_block(b),
                    }
                    self.out.push_str(",\n");
                }
                self.indent -= 1;
                self.pad();
                self.out.push('}');
            }
            StmtKind::Assign { target, op, value } => {
                self.fmt_expr(target);
                let op_s = match op {
                    AssignOp::Assign => " = ",
                    AssignOp::AddAssign => " += ",
                    AssignOp::SubAssign => " -= ",
                    AssignOp::MulAssign => " *= ",
                    AssignOp::DivAssign => " /= ",
                };
                self.out.push_str(op_s);
                self.fmt_expr(value);
            }
            StmtKind::Expr(e) => self.fmt_expr(e),
        }
    }

    fn fmt_pattern(&mut self, pat: &Pattern) {
        match pat {
            Pattern::Wildcard(_) => self.out.push('_'),
            Pattern::Ident(s, _) => self.out.push_str(s),
            Pattern::Int(v, _) => {
                let _ = write!(self.out, "{v}");
            }
            Pattern::Str(s, _) => {
                self.fmt_quoted_str(s);
            }
            Pattern::Bool(b, _) => {
                let _ = write!(self.out, "{b}");
            }
            Pattern::Null(_) => self.out.push_str("null"),
            Pattern::Variant { path, args, .. } => {
                self.out.push_str(&path.join("::"));
                if !args.is_empty() {
                    self.out.push('(');
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.fmt_pattern(a);
                    }
                    self.out.push(')');
                }
            }
        }
    }

    fn push_tek_escaped_char(&mut self, ch: char) {
        match ch {
            '"' => self.out.push_str("\\\""),
            '\\' => self.out.push_str("\\\\"),
            '\n' => self.out.push_str("\\n"),
            '\r' => self.out.push_str("\\r"),
            '\t' => self.out.push_str("\\t"),
            '\0' => self.out.push_str("\\0"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let _ = write!(self.out, "\\x{:02x}", c as u32);
            }
            c => self.out.push(c),
        }
    }

    fn fmt_quoted_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            self.push_tek_escaped_char(ch);
        }
        self.out.push('"');
    }

    fn fmt_expr_list(&mut self, exprs: &[Expr]) {
        for (i, e) in exprs.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            self.fmt_expr(e);
        }
    }

    fn fmt_call_args(&mut self, args: &[CallArg]) {
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            if let Some(name) = &a.name {
                let _ = write!(self.out, "{name}: ");
            }
            self.fmt_expr(&a.value);
        }
    }

    fn fmt_expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Int(v) => {
                let _ = write!(self.out, "{v}");
            }
            ExprKind::Float(v) => {
                if v.fract() == 0.0 {
                    let _ = write!(self.out, "{v:.1}");
                } else {
                    let _ = write!(self.out, "{v}");
                }
            }
            ExprKind::Str(s) => {
                self.fmt_quoted_str(s);
            }
            ExprKind::FStr(parts) => {
                self.out.push_str("f\"");
                for p in parts {
                    match p {
                        FStrPart::Literal(lit) => {
                            for ch in lit.chars() {
                                match ch {
                                    '{' => self.out.push_str("{{"),
                                    '}' => self.out.push_str("}}"),
                                    _ => self.push_tek_escaped_char(ch),
                                }
                            }
                        }
                        FStrPart::Expr(e) => {
                            let mut sub = Formatter {
                                out: String::new(),
                                indent: self.indent,
                            };
                            sub.fmt_expr(e);
                            self.out.push('{');
                            self.out.push_str(&sub.out);
                            self.out.push('}');
                        }
                        FStrPart::Formatted(e, spec) => {
                            let mut sub = Formatter {
                                out: String::new(),
                                indent: self.indent,
                            };
                            sub.fmt_expr(e);
                            self.out.push('{');
                            self.out.push_str(&sub.out);
                            self.out.push(':');
                            self.out.push_str(spec);
                            self.out.push('}');
                        }
                    }
                }
                self.out.push('"');
            }
            ExprKind::Bool(b) => {
                let _ = write!(self.out, "{b}");
            }
            ExprKind::Null => self.out.push_str("null"),
            ExprKind::Ident(s) => self.out.push_str(s),
            ExprKind::ColumnRef(c) => {
                let _ = write!(self.out, ".{c}");
            }
            ExprKind::Continue => self.out.push_str("continue"),
            ExprKind::Break => self.out.push_str("break"),
            ExprKind::MacroCall { name, args } => {
                let _ = write!(self.out, "{name}!(");
                self.fmt_call_args(args);
                self.out.push(')');
            }
            ExprKind::Call {
                callee,
                type_args,
                args,
            } => {
                let needs_parens = needs_postfix_parens(callee);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(callee);
                if needs_parens {
                    self.out.push(')');
                }
                if !type_args.is_empty() {
                    self.out.push('<');
                    for (i, ta) in type_args.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.fmt_type(ta);
                    }
                    self.out.push('>');
                }
                self.out.push('(');
                self.fmt_call_args(args);
                self.out.push(')');
            }
            ExprKind::Field { base, field } => {
                let needs_parens = needs_postfix_parens(base);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(base);
                if needs_parens {
                    self.out.push(')');
                }
                let _ = write!(self.out, ".{field}");
            }
            ExprKind::MethodCall {
                receiver,
                method,
                type_args,
                args,
            } => {
                let needs_parens = needs_postfix_parens(receiver);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(receiver);
                if needs_parens {
                    self.out.push(')');
                }
                let _ = write!(self.out, ".{method}");
                if !type_args.is_empty() {
                    self.out.push('<');
                    for (i, ta) in type_args.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.fmt_type(ta);
                    }
                    self.out.push('>');
                }
                self.out.push('(');
                self.fmt_call_args(args);
                self.out.push(')');
            }
            ExprKind::Index { base, index } => {
                let needs_parens = needs_postfix_parens(base);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(base);
                if needs_parens {
                    self.out.push(')');
                }
                self.out.push('[');
                self.fmt_expr(index);
                self.out.push(']');
            }
            ExprKind::Try(e) => {
                let needs_parens = needs_postfix_parens(e);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(e);
                if needs_parens {
                    self.out.push(')');
                }
                self.out.push('?');
            }
            ExprKind::Unwrap(e) => {
                let needs_parens = needs_postfix_parens(e);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(e);
                if needs_parens {
                    self.out.push(')');
                }
                self.out.push('!');
            }
            ExprKind::Catch {
                expr,
                binding,
                handler,
            } => {
                let needs_parens = needs_postfix_parens(expr);
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(expr);
                if needs_parens {
                    self.out.push(')');
                }
                self.out.push_str(" catch ");
                match handler {
                    CatchHandler::Block(b) => self.fmt_block(b),
                    CatchHandler::Expr(e) => {
                        let b = binding.as_deref().unwrap_or("_");
                        let _ = write!(self.out, "|{b}| ");
                        self.fmt_expr(e);
                    }
                }
            }
            ExprKind::Unary { op, expr } => {
                let prefix = match op {
                    UnaryOp::Not => "!",
                    UnaryOp::Neg => "-",
                    UnaryOp::Inout => "inout ",
                    UnaryOp::Sink => "sink ",
                };
                self.out.push_str(prefix);
                let needs_parens = matches!(op, UnaryOp::Not | UnaryOp::Neg)
                    && (matches!(
                        expr.kind,
                        ExprKind::Binary { .. }
                            | ExprKind::Range { .. }
                            | ExprKind::Closure { .. }
                            | ExprKind::Catch { .. }
                    ) || (matches!(op, UnaryOp::Neg)
                        && matches!(
                            expr.kind,
                            ExprKind::Unary {
                                op: UnaryOp::Neg,
                                ..
                            }
                        )));
                if needs_parens {
                    self.out.push('(');
                }
                self.fmt_expr(expr);
                if needs_parens {
                    self.out.push(')');
                }
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let l_parens = match &lhs.kind {
                    ExprKind::Binary { op: lop, .. } => {
                        prec(*lop) < prec(*op)
                            || needs_clarifying_parens(*op, *lop)
                            || (*op == BinaryOp::Coalesce && *lop == BinaryOp::Coalesce)
                    }
                    ExprKind::Range { .. }
                    | ExprKind::Closure {
                        body: ClosureBody::Expr(_),
                        ..
                    }
                    | ExprKind::Catch {
                        handler: CatchHandler::Expr(_),
                        ..
                    } => true,
                    _ => false,
                };
                let r_parens = match &rhs.kind {
                    ExprKind::Binary { op: rop, .. } => {
                        if *op == BinaryOp::Coalesce && *rop == BinaryOp::Coalesce {
                            false
                        } else {
                            prec(*rop) <= prec(*op) || needs_clarifying_parens(*op, *rop)
                        }
                    }
                    ExprKind::Range { .. }
                    | ExprKind::Closure {
                        body: ClosureBody::Expr(_),
                        ..
                    }
                    | ExprKind::Catch {
                        handler: CatchHandler::Expr(_),
                        ..
                    } => true,
                    _ => false,
                };
                if l_parens {
                    self.out.push('(');
                }
                self.fmt_expr(lhs);
                if l_parens {
                    self.out.push(')');
                }
                let op_s = match op {
                    BinaryOp::Coalesce => " ?? ",
                    BinaryOp::Or => " || ",
                    BinaryOp::And => " && ",
                    BinaryOp::Eq => " == ",
                    BinaryOp::Ne => " != ",
                    BinaryOp::Lt => " < ",
                    BinaryOp::Le => " <= ",
                    BinaryOp::Gt => " > ",
                    BinaryOp::Ge => " >= ",
                    BinaryOp::BitOr => " | ",
                    BinaryOp::BitXor => " ^ ",
                    BinaryOp::BitAnd => " & ",
                    BinaryOp::Shl => " << ",
                    BinaryOp::Shr => " >> ",
                    BinaryOp::Add => " + ",
                    BinaryOp::Sub => " - ",
                    BinaryOp::Mul => " * ",
                    BinaryOp::Div => " / ",
                    BinaryOp::Rem => " % ",
                };
                self.out.push_str(op_s);
                if r_parens {
                    self.out.push('(');
                }
                self.fmt_expr(rhs);
                if r_parens {
                    self.out.push(')');
                }
            }
            ExprKind::Range {
                start,
                end,
                inclusive,
            } => {
                let l_parens = matches!(
                    start.kind,
                    ExprKind::Binary { op, .. } if prec(op) <= 3
                ) || matches!(
                    start.kind,
                    ExprKind::Range { .. }
                        | ExprKind::Closure {
                            body: ClosureBody::Expr(_),
                            ..
                        }
                        | ExprKind::Catch {
                            handler: CatchHandler::Expr(_),
                            ..
                        }
                );
                if l_parens {
                    self.out.push('(');
                }
                self.fmt_expr(start);
                if l_parens {
                    self.out.push(')');
                }
                self.out.push_str(if *inclusive { "..=" } else { ".." });
                let r_parens = matches!(
                    end.kind,
                    ExprKind::Binary { .. }
                        | ExprKind::Range { .. }
                        | ExprKind::Closure {
                            body: ClosureBody::Expr(_),
                            ..
                        }
                        | ExprKind::Catch {
                            handler: CatchHandler::Expr(_),
                            ..
                        }
                );
                if r_parens {
                    self.out.push('(');
                }
                self.fmt_expr(end);
                if r_parens {
                    self.out.push(')');
                }
            }
            ExprKind::Closure { params, body } => {
                if params.is_empty() {
                    self.out.push_str("|| ");
                } else {
                    let _ = write!(self.out, "|{}| ", params.join(", "));
                }
                match body {
                    ClosureBody::Expr(e) => self.fmt_expr(e),
                    ClosureBody::Block(b) => self.fmt_block(b),
                }
            }
            ExprKind::Array(elems) => {
                self.out.push('[');
                self.fmt_expr_list(elems);
                self.out.push(']');
            }
            ExprKind::Record(fields) => {
                self.out.push_str("{ ");
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    let _ = write!(self.out, "{k}: ");
                    self.fmt_expr(v);
                }
                self.out.push_str(" }");
            }
            ExprKind::StructLit { name, fields } => {
                let _ = write!(self.out, "{name} {{ ");
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    let _ = write!(self.out, "{k}: ");
                    self.fmt_expr(v);
                }
                self.out.push_str(" }");
            }
            ExprKind::Tuple(elems) => {
                self.out.push('(');
                self.fmt_expr_list(elems);
                self.out.push(')');
            }
            ExprKind::Block(b) => self.fmt_block(b),
            ExprKind::If {
                cond,
                then_block,
                else_block,
            } => {
                self.out.push_str("if ");
                self.fmt_expr(cond);
                self.out.push(' ');
                self.fmt_block(then_block);
                self.out.push_str(" else ");
                if else_block.stmts.len() == 1
                    && let StmtKind::Expr(
                        inner @ Expr {
                            kind: ExprKind::If { .. },
                            ..
                        },
                    ) = &else_block.stmts[0].kind
                {
                    self.fmt_expr(inner);
                } else {
                    self.fmt_block(else_block);
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.out.push_str("match ");
                self.fmt_expr(scrutinee);
                self.out.push_str(" {\n");
                self.indent += 1;
                for arm in arms {
                    self.pad();
                    self.fmt_pattern(&arm.pattern);
                    if let Some(g) = &arm.guard {
                        self.out.push_str(" if ");
                        self.fmt_expr(g);
                    }
                    self.out.push_str(" => ");
                    match &arm.body {
                        MatchArmBody::Expr(e) => self.fmt_expr(e),
                        MatchArmBody::Block(b) => self.fmt_block(b),
                    }
                    self.out.push_str(",\n");
                }
                self.indent -= 1;
                self.pad();
                self.out.push('}');
            }
        }
    }
}

const fn prec(op: BinaryOp) -> u8 {
    match op {
        BinaryOp::Or => 1,
        BinaryOp::And => 2,
        BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
            3
        }
        BinaryOp::Coalesce => 4,
        BinaryOp::BitOr => 5,
        BinaryOp::BitXor => 6,
        BinaryOp::BitAnd => 7,
        BinaryOp::Shl | BinaryOp::Shr => 8,
        BinaryOp::Add | BinaryOp::Sub => 9,
        BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => 10,
    }
}

/// Parenthesize expressions that bind looser than postfix operators (`.`, `()`, `[]`, `?`, `!`, `catch`).
fn needs_postfix_parens(expr: &Expr) -> bool {
    matches!(
        expr.kind,
        ExprKind::Binary { .. }
            | ExprKind::Unary { .. }
            | ExprKind::Range { .. }
            | ExprKind::Closure { .. }
            | ExprKind::Catch {
                handler: CatchHandler::Expr(_),
                ..
            }
    )
}

/// Parenthesize mixed bitwise and shift/arithmetic combinations so formatted code
/// never conflicts with `tektite lint` (`W022`) and remains unambiguous to readers.
const fn needs_clarifying_parens(parent: BinaryOp, child: BinaryOp) -> bool {
    matches!(
        (parent, child),
        (BinaryOp::Shl | BinaryOp::Shr, BinaryOp::Add | BinaryOp::Sub)
            | (
                BinaryOp::BitOr,
                BinaryOp::BitAnd | BinaryOp::BitXor | BinaryOp::Shl | BinaryOp::Shr
            )
            | (
                BinaryOp::BitXor,
                BinaryOp::BitAnd | BinaryOp::Shl | BinaryOp::Shr
            )
            | (BinaryOp::BitAnd, BinaryOp::Shl | BinaryOp::Shr)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse;
    use tektite_diag::DiagBag;
    use tektite_span::FileId;

    fn fmt_str(src: &str) -> String {
        let mut diags = DiagBag::new();
        let prog = parse(FileId(0), src, &mut diags);
        assert!(!diags.has_errors(), "parse failed for `{src}`");
        format_program(&prog)
    }

    #[test]
    fn gap017_preserves_unary_and_postfix_precedence_parens() {
        let src = r#"fn f(a: i64, b: i64, c: bool) -> bool {
    let x = !(a == 1 && b == 2)
    let y = -(a + b)
    let z = -(-a)
    let w = (a + b) * 3
    let u = !(c || a == 0)
    let v = (a == 1) == (b == 2)
    return x && u && v && y == z + w
}
"#;
        let out1 = fmt_str(src);
        assert!(
            out1.contains("let x = !(a == 1 && b == 2)"),
            "GAP-017 regression: unary ! dropped parens:\n{out1}"
        );
        assert!(
            out1.contains("let y = -(a + b)"),
            "unary - dropped parens:\n{out1}"
        );
        assert!(
            out1.contains("let z = -(-a)"),
            "double unary - dropped parens:\n{out1}"
        );
        assert!(
            out1.contains("let u = !(c || a == 0)"),
            "unary ! around || dropped parens:\n{out1}"
        );
        // Must be strictly idempotent on second pass.
        let out2 = fmt_str(&out1);
        assert_eq!(out1, out2, "formatter not idempotent:\n{out1}\n---\n{out2}");
    }

    #[test]
    fn preserves_doc_comments_and_nested_fstrings() {
        let src = r#"//! Module overview doc.

/// Primary record type.
/// Line two of struct doc.
pub struct Sample {
    /// Timestamp in ms.
    pub ts: i64,
    /// Host label.
    pub host: Str,
}

/// Frame kind enum.
pub enum FrameKind {
    /// UTF-8 text frame.
    Text,
    /// Binary payload frame.
    Binary,
}

/// Format greeting with nested quotes and nested f-string.
pub fn greet(name: Str, n: i64) -> Str {
    return f"hi {str_concat("user:", name)} ({f"n={n}"})"
}
"#;
        let out1 = fmt_str(src);
        assert!(out1.contains("//! Module overview doc."), "{out1}");
        assert!(out1.contains("/// Primary record type."), "{out1}");
        assert!(out1.contains("/// Line two of struct doc."), "{out1}");
        assert!(out1.contains("/// Timestamp in ms."), "{out1}");
        assert!(out1.contains("/// UTF-8 text frame."), "{out1}");
        assert!(
            out1.contains("/// Format greeting with nested quotes"),
            "{out1}"
        );
        assert!(
            out1.contains(r#"f"hi {str_concat("user:", name)} ({f"n={n}"})""#),
            "nested f-string/quotes did not round-trip:\n{out1}"
        );
        let out2 = fmt_str(&out1);
        assert_eq!(
            out1, out2,
            "formatter with docs/nested f-strings not idempotent"
        );
    }
}
