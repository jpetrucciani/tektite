#![forbid(unsafe_code)]

//! High-level IR (HIR), name resolution, desugaring, and per-item BLAKE3 CAS incremental cache.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tektite_diag::{Category, DiagBag, Diagnostic};
use tektite_span::Span;
use tektite_syntax::ast::{
    Attr, BenchDecl, BitStructDecl, Block, ConstDecl, EffectDecl, EnumDecl, Expr, ExprKind,
    ExternFnDecl, FnDecl, FnSig, ImplDecl, ImportDecl, ItemKind, Program, Stmt, StmtKind,
    StructDecl, TestDecl, TopLevelItem, TraitDecl, TypeAlias, TypeKind, Visibility,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DefId(pub u32);

/// Content-addressed BLAKE3 hashes for a single top-level item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemHashes {
    /// BLAKE3 hex hash of the item's public/callable interface (signature, fields, effects, refinements).
    /// Callers depend ONLY on this hash.
    pub interface_hash: String,
    /// BLAKE3 hex hash of the item's body + referenced callees' interface hashes.
    pub body_hash: String,
    /// Names of items referenced in this item's body.
    pub deps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HirItem {
    pub id: DefId,
    pub name: String,
    pub visibility: Visibility,
    pub attrs: Vec<Attr>,
    pub kind: HirItemKind,
    pub hashes: ItemHashes,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HirItemKind {
    Const(ConstDecl),
    Fn(FnDecl),
    Struct(StructDecl),
    BitStruct(BitStructDecl),
    Enum(EnumDecl),
    TypeAlias(TypeAlias),
    Effect(EffectDecl),
    Trait(TraitDecl),
    Impl(ImplDecl),
    ExternFn(ExternFnDecl),
    Test(TestDecl),
    Bench(BenchDecl),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HirModule {
    pub name: String,
    pub shebang: Option<String>,
    pub inline_deps: Vec<String>,
    pub inline_schemas: Vec<String>,
    pub imports: Vec<ImportDecl>,
    pub items: Vec<HirItem>,
    pub symbols: BTreeMap<String, DefId>,
    pub module_hash: String,
}

impl HirModule {
    #[must_use]
    pub fn get_item(&self, id: DefId) -> Option<&HirItem> {
        self.items.get(id.0 as usize)
    }

    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<&HirItem> {
        let id = self.symbols.get(name)?;
        self.get_item(*id)
    }
}

/// Persistent BLAKE3 CAS index for sub-50ms incremental checking & compilation.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasIndex {
    pub items: BTreeMap<String, ItemHashes>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationPlan {
    pub unchanged: Vec<String>,
    pub recheck: Vec<String>,
    pub removed: Vec<String>,
}

impl CasIndex {
    pub fn load(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        std::fs::write(path, json)
    }

    /// Build a fresh index from a lowered [`HirModule`].
    #[must_use]
    pub fn from_module(module: &HirModule) -> Self {
        let mut items = BTreeMap::new();
        for item in &module.items {
            items.insert(item.name.clone(), item.hashes.clone());
        }
        Self { items }
    }

    /// Compute which items need re-checking / re-compiling compared to `self` (the previous cached index).
    /// Editing a function's body only changes its `body_hash`, leaving its `interface_hash` unchanged,
    /// so callers remain in `unchanged`.
    #[must_use]
    pub fn diff(&self, current: &HirModule) -> InvalidationPlan {
        let mut unchanged = Vec::new();
        let mut recheck = Vec::new();
        let mut current_names = BTreeSet::new();

        for item in &current.items {
            current_names.insert(item.name.clone());
            match self.items.get(&item.name) {
                Some(prev)
                    if prev.interface_hash == item.hashes.interface_hash
                        && prev.body_hash == item.hashes.body_hash =>
                {
                    // Also check if any referenced callee's interface hash changed
                    let dep_interface_changed = item.hashes.deps.iter().any(|dep| {
                        let cur_iface = current
                            .lookup(dep)
                            .map(|it| it.hashes.interface_hash.as_str());
                        let prev_iface = self.items.get(dep).map(|h| h.interface_hash.as_str());
                        cur_iface != prev_iface
                    });
                    if dep_interface_changed {
                        recheck.push(item.name.clone());
                    } else {
                        unchanged.push(item.name.clone());
                    }
                }
                _ => recheck.push(item.name.clone()),
            }
        }

        let removed = self
            .items
            .keys()
            .filter(|k| !current_names.contains(*k))
            .cloned()
            .collect();

        InvalidationPlan {
            unchanged,
            recheck,
            removed,
        }
    }
}

/// Lower a parsed AST [`Program`] to a content-addressed [`HirModule`].
pub fn lower(module_name: impl Into<String>, program: &Program, diags: &mut DiagBag) -> HirModule {
    let mut imports = Vec::new();
    let mut raw_items: Vec<(String, &TopLevelItem, HirItemKind)> = Vec::new();
    let mut symbols: BTreeMap<String, DefId> = BTreeMap::new();
    let mut test_counter = 0usize;
    let mut bench_counter = 0usize;

    for item in &program.items {
        match &item.kind {
            ItemKind::Import(imp) => {
                imports.push(imp.clone());
            }
            ItemKind::Const(c) => {
                raw_items.push((c.name.clone(), item, HirItemKind::Const(c.clone())));
            }
            ItemKind::Fn(f) => {
                let mut f_desugared = f.clone();
                desugar_block(&mut f_desugared.body);
                raw_items.push((f.sig.name.clone(), item, HirItemKind::Fn(f_desugared)));
            }
            ItemKind::Struct(s) => {
                raw_items.push((s.name.clone(), item, HirItemKind::Struct(s.clone())));
            }
            ItemKind::BitStruct(bs) => {
                raw_items.push((bs.name.clone(), item, HirItemKind::BitStruct(bs.clone())));
            }
            ItemKind::Enum(e) => {
                raw_items.push((e.name.clone(), item, HirItemKind::Enum(e.clone())));
            }
            ItemKind::TypeAlias(ta) => {
                raw_items.push((ta.name.clone(), item, HirItemKind::TypeAlias(ta.clone())));
            }
            ItemKind::Effect(eff) => {
                raw_items.push((eff.name.clone(), item, HirItemKind::Effect(eff.clone())));
            }
            ItemKind::Trait(tr) => {
                raw_items.push((tr.name.clone(), item, HirItemKind::Trait(tr.clone())));
            }
            ItemKind::Impl(imp) => {
                let impl_key = format!(
                    "__impl_{}_{}_{}",
                    imp.trait_name.as_deref().unwrap_or("inherent"),
                    imp.target_type,
                    raw_items.len()
                );
                raw_items.push((impl_key, item, HirItemKind::Impl(imp.clone())));
                for m in &imp.methods {
                    let mut m_fn = m.clone();
                    desugar_block(&mut m_fn.body);
                    m_fn.sig.name = format!("{}__{}", imp.target_type, m.sig.name);
                    for p in &mut m_fn.sig.params {
                        if let TypeKind::Named { name, .. } = &mut p.ty.kind
                            && name == "Self"
                        {
                            *name = imp.target_type.clone();
                        }
                    }
                    if let Some(rt) = &mut m_fn.sig.ret_ty
                        && let TypeKind::Named { name, .. } = &mut rt.kind
                        && name == "Self"
                    {
                        *name = imp.target_type.clone();
                    }
                    raw_items.push((m_fn.sig.name.clone(), item, HirItemKind::Fn(m_fn)));
                }
            }
            ItemKind::ExternFn(ext) => {
                raw_items.push((
                    ext.sig.name.clone(),
                    item,
                    HirItemKind::ExternFn(ext.clone()),
                ));
            }
            ItemKind::Test(t) => {
                let mut t_desugared = t.clone();
                desugar_block(&mut t_desugared.body);
                let synthetic = format!("__test_{test_counter}_{}", t.name);
                test_counter += 1;
                raw_items.push((synthetic, item, HirItemKind::Test(t_desugared)));
            }
            ItemKind::Bench(b) => {
                let mut b_desugared = b.clone();
                desugar_block(&mut b_desugared.body);
                let synthetic = format!("__bench_{bench_counter}_{}", b.name);
                bench_counter += 1;
                raw_items.push((synthetic, item, HirItemKind::Bench(b_desugared)));
            }
        }
    }

    // Pass 1: register DefIds and compute interface hashes
    let mut iface_hashes: BTreeMap<String, String> = BTreeMap::new();
    for (idx, (name, item, kind)) in raw_items.iter().enumerate() {
        let id = DefId(idx as u32);
        if let Some(&prev_id) = symbols.get(name) {
            let prev_span = raw_items[prev_id.0 as usize].1.span;
            diags.push(
                Diagnostic::error(
                    "E0201",
                    Category::Name,
                    format!("duplicate definition of `{name}`"),
                    item.span,
                )
                .with_secondary(prev_span, "previously defined here"),
            );
        } else {
            symbols.insert(name.clone(), id);
            iface_hashes.insert(name.clone(), compute_interface_hash(item, kind));
        }
    }

    // Pass 2: compute body hashes referencing only callee interface hashes
    let mut items = Vec::with_capacity(raw_items.len());
    let mut mod_hasher = blake3::Hasher::new();
    for (idx, (name, item, kind)) in raw_items.into_iter().enumerate() {
        let id = DefId(idx as u32);
        let interface_hash = iface_hashes.get(&name).cloned().unwrap_or_default();
        let mut dep_set = BTreeSet::new();
        collect_item_deps(&kind, &symbols, &name, &mut dep_set);
        let deps: Vec<String> = dep_set.into_iter().collect();
        let body_hash = compute_body_hash(&kind, &deps, &iface_hashes);

        mod_hasher.update(name.as_bytes());
        mod_hasher.update(interface_hash.as_bytes());
        mod_hasher.update(body_hash.as_bytes());

        items.push(HirItem {
            id,
            name,
            visibility: item.visibility,
            attrs: item.attrs.clone(),
            kind,
            hashes: ItemHashes {
                interface_hash,
                body_hash,
                deps,
            },
            span: item.span,
        });
    }

    let inline_deps = parse_inline_deps(&program.headers);
    let inline_schemas = parse_inline_schemas(&program.headers);

    HirModule {
        name: module_name.into(),
        shebang: program.shebang.clone(),
        inline_deps,
        inline_schemas,
        imports,
        items,
        symbols,
        module_hash: mod_hasher.finalize().to_hex().to_string(),
    }
}

fn parse_inline_schemas(headers: &[String]) -> Vec<String> {
    let mut schemas = Vec::new();
    for h in headers {
        let trimmed = h.trim_start_matches("//!").trim();
        if let Some(rest) = trimmed.strip_prefix("schema:") {
            for s in rest.split(',') {
                let p = s.trim();
                if !p.is_empty() {
                    schemas.push(p.to_string());
                }
            }
        }
    }
    schemas
}

fn parse_inline_deps(headers: &[String]) -> Vec<String> {
    let mut deps = Vec::new();
    for h in headers {
        let trimmed = h.trim_start_matches("//!").trim();
        if let Some(rest) = trimmed.strip_prefix("deps:") {
            for dep in rest.split(',') {
                let d = dep.trim();
                if !d.is_empty() {
                    deps.push(d.to_string());
                }
            }
        }
    }
    deps
}

fn compute_interface_hash(item: &TopLevelItem, kind: &HirItemKind) -> String {
    let mut h = blake3::Hasher::new();
    let vis_bytes = match item.visibility {
        Visibility::Private => b"priv".as_slice(),
        Visibility::Pub => b"pub".as_slice(),
    };
    h.update(vis_bytes);
    for attr in &item.attrs {
        // Hash attr semantics without spans so whitespace edits don't invalidate
        let tag = match attr {
            Attr::Export(t, _) => format!("export({t:?})"),
            Attr::ReprC(_) => "repr(C)".to_string(),
            Attr::Endian(e, _) => format!("endian({e:?})"),
            Attr::Derive(ds, _) => format!("derive({})", ds.join(",")),
            Attr::Cmd {
                name,
                version,
                about,
                ..
            } => format!("cmd({name:?},{version:?},{about:?})"),
            Attr::Total(_) => "total".to_string(),
            Attr::Budget {
                max_heap_allocs, ..
            } => format!("budget:{max_heap_allocs}"),
            Attr::Inline(h, _) => format!("inline({h:?})"),
            Attr::Hot(_) => "hot".to_string(),
            Attr::Cold(_) => "cold".to_string(),
            Attr::ThreadedDispatch(_) => "threaded_dispatch".to_string(),
        };
        h.update(tag.as_bytes());
    }
    match kind {
        HirItemKind::Const(c) => {
            h.update(b"const");
            h.update(c.name.as_bytes());
            hash_type_expr(&mut h, &c.ty);
            hash_expr(&mut h, &c.value);
        }
        HirItemKind::Fn(f) => hash_fn_sig(&mut h, &f.sig),
        HirItemKind::Struct(s) => {
            h.update(if s.is_linear { b"lstruct" } else { b"struct" });
            h.update(s.name.as_bytes());
            hash_generics(&mut h, &s.generics);
            for f in &s.fields {
                hash_field_decl(&mut h, f);
            }
        }
        HirItemKind::BitStruct(bs) => {
            h.update(b"bitstruct");
            h.update(bs.name.as_bytes());
            for f in &bs.fields {
                hash_field_decl(&mut h, f);
            }
        }
        HirItemKind::Enum(e) => {
            h.update(b"enum");
            h.update(e.name.as_bytes());
            hash_generics(&mut h, &e.generics);
            for v in &e.variants {
                h.update(v.name.as_bytes());
                match &v.payload {
                    tektite_syntax::ast::VariantPayload::Unit => {
                        h.update(b":unit");
                    }
                    tektite_syntax::ast::VariantPayload::Tuple(ts) => {
                        h.update(b":tuple(");
                        for t in ts {
                            hash_type_expr(&mut h, t);
                            h.update(b",");
                        }
                        h.update(b")");
                    }
                    tektite_syntax::ast::VariantPayload::Struct(fs) => {
                        h.update(b":struct{");
                        for f in fs {
                            hash_field_decl(&mut h, f);
                        }
                        h.update(b"}");
                    }
                };
            }
        }
        HirItemKind::TypeAlias(ta) => {
            h.update(b"type");
            h.update(ta.name.as_bytes());
            hash_generics(&mut h, &ta.generics);
            hash_type_expr(&mut h, &ta.ty);
            for w in &ta.where_clauses {
                hash_expr(&mut h, w);
            }
        }
        HirItemKind::Effect(eff) => {
            h.update(b"effect");
            h.update(eff.name.as_bytes());
            for m in &eff.methods {
                hash_fn_sig(&mut h, m);
            }
        }
        HirItemKind::Trait(tr) => {
            h.update(b"trait");
            h.update(tr.name.as_bytes());
            hash_generics(&mut h, &tr.generics);
            for m in &tr.methods {
                hash_fn_sig(&mut h, m);
            }
        }
        HirItemKind::Impl(imp) => {
            h.update(b"impl");
            if let Some(tn) = &imp.trait_name {
                h.update(tn.as_bytes());
            }
            h.update(imp.target_type.as_bytes());
            for m in &imp.methods {
                hash_fn_sig(&mut h, &m.sig);
            }
        }
        HirItemKind::ExternFn(ext) => {
            h.update(b"extern");
            h.update(ext.abi.as_bytes());
            hash_fn_sig(&mut h, &ext.sig);
        }
        HirItemKind::Test(t) => {
            h.update(b"test");
            h.update(t.name.as_bytes());
        }
        HirItemKind::Bench(b) => {
            h.update(b"bench");
            h.update(b.name.as_bytes());
        }
    }
    h.finalize().to_hex().to_string()
}

fn hash_generics(h: &mut blake3::Hasher, generics: &[tektite_syntax::ast::GenericParam]) {
    for g in generics {
        h.update(b"<");
        h.update(g.name.as_bytes());
        if let Some(b) = &g.bound {
            h.update(b":");
            hash_type_expr(h, b);
        }
        h.update(b">");
    }
}

fn hash_field_decl(h: &mut blake3::Hasher, f: &tektite_syntax::ast::FieldDecl) {
    h.update(match f.visibility {
        Visibility::Private => b"priv:",
        Visibility::Pub => b"pub:",
    });
    h.update(f.name.as_bytes());
    h.update(b":");
    hash_type_expr(h, &f.ty);
    if let Some(def) = &f.default {
        h.update(b"=");
        hash_expr(h, def);
    }
}

fn hash_fn_sig(h: &mut blake3::Hasher, sig: &FnSig) {
    h.update(b"fn");
    h.update(sig.name.as_bytes());
    hash_generics(h, &sig.generics);
    for p in &sig.params {
        h.update(match p.mode {
            tektite_syntax::ast::ParamMode::Borrow => b"P:B:",
            tektite_syntax::ast::ParamMode::Inout => b"P:I:",
            tektite_syntax::ast::ParamMode::Sink => b"P:S:",
        });
        h.update(p.name.as_bytes());
        h.update(b":");
        hash_type_expr(h, &p.ty);
    }
    if let Some(r) = &sig.ret_ty {
        h.update(b"->");
        hash_type_expr(h, r);
    }
    for e in &sig.error_types {
        h.update(b"!");
        hash_type_expr(h, e);
    }
    for n in &sig.needs {
        h.update(b"needs:");
        h.update(n.as_bytes());
    }
    for w in &sig.where_clauses {
        h.update(b"where:");
        hash_expr(h, w);
    }
    for e in &sig.ensures_clauses {
        h.update(b"ensures:");
        hash_expr(h, e);
    }
    if let Some(d) = &sig.decreases {
        h.update(b"decreases:");
        hash_expr(h, d);
    }
}

fn compute_body_hash(
    kind: &HirItemKind,
    deps: &[String],
    iface_hashes: &BTreeMap<String, String>,
) -> String {
    let mut h = blake3::Hasher::new();
    match kind {
        HirItemKind::Const(c) => hash_expr(&mut h, &c.value),
        HirItemKind::Fn(f) => hash_block(&mut h, &f.body),
        HirItemKind::Test(t) => hash_block(&mut h, &t.body),
        HirItemKind::Bench(b) => hash_block(&mut h, &b.body),
        _ => {
            h.update(b"no-body");
        }
    };
    for dep in deps {
        h.update(dep.as_bytes());
        if let Some(ih) = iface_hashes.get(dep) {
            h.update(ih.as_bytes());
        }
    }
    h.finalize().to_hex().to_string()
}

fn hash_str_len(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u32).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_type_expr(h: &mut blake3::Hasher, ty: &tektite_syntax::ast::TypeExpr) {
    use tektite_syntax::ast::TypeKind;
    match &ty.kind {
        TypeKind::Named { name, args } => {
            h.update(b"TN");
            hash_str_len(h, name);
            h.update(&(args.len() as u32).to_le_bytes());
            for a in args {
                hash_type_expr(h, a);
            }
        }
        TypeKind::Table(inner) => {
            h.update(b"TT");
            hash_type_expr(h, inner);
        }
        TypeKind::Schema(cols) => {
            h.update(b"TS");
            h.update(&(cols.len() as u32).to_le_bytes());
            for (k, v) in cols {
                hash_str_len(h, k);
                hash_type_expr(h, v);
            }
        }
        TypeKind::Tuple(elems) => {
            h.update(b"TU");
            h.update(&(elems.len() as u32).to_le_bytes());
            for e in elems {
                hash_type_expr(h, e);
            }
        }
        TypeKind::Array { elem, len } => {
            h.update(b"TA");
            hash_type_expr(h, elem);
            h.update(&(*len as u64).to_le_bytes());
        }
    }
    h.update(&[u8::from(ty.nullable)]);
}

fn hash_block(h: &mut blake3::Hasher, block: &Block) {
    h.update(b"{");
    h.update(&(block.stmts.len() as u32).to_le_bytes());
    for s in &block.stmts {
        hash_stmt(h, s);
    }
    h.update(b"}");
}

fn hash_stmt(h: &mut blake3::Hasher, stmt: &Stmt) {
    match &stmt.kind {
        StmtKind::Let { name, ty, value } => {
            h.update(b"SL");
            hash_str_len(h, name);
            if let Some(t) = ty {
                h.update(&[1]);
                hash_type_expr(h, t);
            } else {
                h.update(&[0]);
            }
            hash_expr(h, value);
        }
        StmtKind::Var { name, ty, value } => {
            h.update(b"SV");
            hash_str_len(h, name);
            if let Some(t) = ty {
                h.update(&[1]);
                hash_type_expr(h, t);
            } else {
                h.update(&[0]);
            }
            hash_expr(h, value);
        }
        StmtKind::Return(e) => {
            h.update(b"SR");
            if let Some(expr) = e {
                h.update(&[1]);
                hash_expr(h, expr);
            } else {
                h.update(&[0]);
            }
        }
        StmtKind::Defer(d) => {
            h.update(b"SD");
            match d {
                tektite_syntax::ast::DeferBody::Block(b) => {
                    h.update(&[0]);
                    hash_block(h, b);
                }
                tektite_syntax::ast::DeferBody::Expr(e) => {
                    h.update(&[1]);
                    hash_expr(h, e);
                }
            }
        }
        StmtKind::With {
            effect,
            handler,
            body,
        } => {
            h.update(b"SW");
            hash_str_len(h, effect);
            hash_expr(h, handler);
            hash_block(h, body);
        }
        StmtKind::Trusted { requires, body } => {
            h.update(b"ST");
            for r in requires {
                h.update(b"TR");
                hash_expr(h, r);
            }
            hash_block(h, body);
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
            h.update(b"SF");
            h.update(&[u8::from(*parallel)]);
            hash_str_len(h, binding);
            if let Some(vb) = value_binding {
                h.update(&[1]);
                hash_str_len(h, vb);
            } else {
                h.update(&[0]);
            }
            hash_expr(h, iter);
            for inv in invariants {
                h.update(b"FI");
                hash_expr(h, inv);
            }
            if let Some(dec) = decreases {
                h.update(b"FD");
                hash_expr(h, dec);
            }
            hash_block(h, body);
        }
        StmtKind::While {
            cond,
            invariants,
            decreases,
            body,
        } => {
            h.update(b"SH");
            hash_expr(h, cond);
            for inv in invariants {
                h.update(b"WI");
                hash_expr(h, inv);
            }
            if let Some(dec) = decreases {
                h.update(b"WD");
                hash_expr(h, dec);
            }
            hash_block(h, body);
        }
        StmtKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            h.update(b"SI");
            hash_expr(h, cond);
            hash_block(h, then_block);
            match else_branch.as_deref() {
                None => {
                    h.update(&[0]);
                }
                Some(tektite_syntax::ast::ElseBranch::Block(b)) => {
                    h.update(&[1]);
                    hash_block(h, b);
                }
                Some(tektite_syntax::ast::ElseBranch::If(s)) => {
                    h.update(&[2]);
                    hash_stmt(h, s);
                }
            }
        }
        StmtKind::Match { scrutinee, arms } => {
            h.update(b"SM");
            hash_expr(h, scrutinee);
            h.update(&(arms.len() as u32).to_le_bytes());
            for a in arms {
                hash_pattern(h, &a.pattern);
                if let Some(g) = &a.guard {
                    h.update(&[1]);
                    hash_expr(h, g);
                } else {
                    h.update(&[0]);
                }
                match &a.body {
                    tektite_syntax::ast::MatchArmBody::Expr(e) => {
                        h.update(&[0]);
                        hash_expr(h, e);
                    }
                    tektite_syntax::ast::MatchArmBody::Block(bl) => {
                        h.update(&[1]);
                        hash_block(h, bl);
                    }
                }
            }
        }
        StmtKind::Assign { target, op, value } => {
            h.update(b"SA");
            hash_expr(h, target);
            h.update(&[*op as u8]);
            hash_expr(h, value);
        }
        StmtKind::Expr(e) => {
            h.update(b"SE");
            hash_expr(h, e);
        }
    }
}

fn hash_expr(h: &mut blake3::Hasher, expr: &Expr) {
    match &expr.kind {
        ExprKind::Int(v) => {
            h.update(b"EI");
            h.update(&v.to_le_bytes());
        }
        ExprKind::Float(v) => {
            h.update(b"EF");
            h.update(&v.to_bits().to_le_bytes());
        }
        ExprKind::Str(s) => {
            h.update(b"ES");
            hash_str_len(h, s);
        }
        ExprKind::FStr(parts) => {
            h.update(b"E$");
            h.update(&(parts.len() as u32).to_le_bytes());
            for p in parts {
                match p {
                    tektite_syntax::ast::FStrPart::Literal(l) => {
                        h.update(&[0]);
                        hash_str_len(h, l);
                    }
                    tektite_syntax::ast::FStrPart::Expr(e) => {
                        h.update(&[1]);
                        hash_expr(h, e);
                    }
                    tektite_syntax::ast::FStrPart::Formatted(e, spec) => {
                        h.update(&[2]);
                        hash_expr(h, e);
                        hash_str_len(h, spec);
                    }
                }
            }
        }
        ExprKind::Bool(b) => {
            h.update(b"EB");
            h.update(&[u8::from(*b)]);
        }
        ExprKind::Null => {
            h.update(b"EN");
        }
        ExprKind::Ident(s) => {
            h.update(b"ED");
            hash_str_len(h, s);
        }
        ExprKind::ColumnRef(c) => {
            h.update(b"EC");
            hash_str_len(h, c);
        }
        ExprKind::Continue => {
            h.update(b"E>");
        }
        ExprKind::Break => {
            h.update(b"E!");
        }
        ExprKind::MacroCall { name, args } => {
            h.update(b"EM");
            hash_str_len(h, name);
            h.update(&(args.len() as u32).to_le_bytes());
            for x in args {
                if let Some(n) = &x.name {
                    h.update(&[1]);
                    hash_str_len(h, n);
                } else {
                    h.update(&[0]);
                }
                hash_expr(h, &x.value);
            }
        }
        ExprKind::Call {
            callee,
            type_args,
            args,
        } => {
            h.update(b"EK");
            hash_expr(h, callee);
            h.update(&(type_args.len() as u32).to_le_bytes());
            for ta in type_args {
                hash_type_expr(h, ta);
            }
            h.update(&(args.len() as u32).to_le_bytes());
            for x in args {
                if let Some(n) = &x.name {
                    h.update(&[1]);
                    hash_str_len(h, n);
                } else {
                    h.update(&[0]);
                }
                hash_expr(h, &x.value);
            }
        }
        ExprKind::Field { base, field } => {
            h.update(b"E.");
            hash_expr(h, base);
            hash_str_len(h, field);
        }
        ExprKind::MethodCall {
            receiver,
            method,
            type_args,
            args,
        } => {
            h.update(b"E:");
            hash_expr(h, receiver);
            hash_str_len(h, method);
            h.update(&(type_args.len() as u32).to_le_bytes());
            for ta in type_args {
                hash_type_expr(h, ta);
            }
            h.update(&(args.len() as u32).to_le_bytes());
            for x in args {
                if let Some(n) = &x.name {
                    h.update(&[1]);
                    hash_str_len(h, n);
                } else {
                    h.update(&[0]);
                }
                hash_expr(h, &x.value);
            }
        }
        ExprKind::Index { base, index } => {
            h.update(b"E[");
            hash_expr(h, base);
            hash_expr(h, index);
        }
        ExprKind::Try(e) => {
            h.update(b"E?");
            hash_expr(h, e);
        }
        ExprKind::Unwrap(e) => {
            h.update(b"EU");
            hash_expr(h, e);
        }
        ExprKind::Catch {
            expr,
            binding,
            handler,
        } => {
            h.update(b"EH");
            hash_expr(h, expr);
            if let Some(b) = binding {
                h.update(&[1]);
                hash_str_len(h, b);
            } else {
                h.update(&[0]);
            }
            match handler {
                tektite_syntax::ast::CatchHandler::Block(b) => {
                    h.update(&[0]);
                    hash_block(h, b);
                }
                tektite_syntax::ast::CatchHandler::Expr(e) => {
                    h.update(&[1]);
                    hash_expr(h, e);
                }
            }
        }
        ExprKind::Unary { op, expr } => {
            h.update(b"E1");
            h.update(&[*op as u8]);
            hash_expr(h, expr);
        }
        ExprKind::Binary { op, lhs, rhs } => {
            h.update(b"E2");
            h.update(&[*op as u8]);
            hash_expr(h, lhs);
            hash_expr(h, rhs);
        }
        ExprKind::Range {
            start,
            end,
            inclusive,
        } => {
            h.update(b"ER");
            h.update(&[u8::from(*inclusive)]);
            hash_expr(h, start);
            hash_expr(h, end);
        }
        ExprKind::Closure { params, body } => {
            h.update(b"E|");
            h.update(&(params.len() as u32).to_le_bytes());
            for p in params {
                hash_str_len(h, p);
            }
            match body {
                tektite_syntax::ast::ClosureBody::Expr(e) => {
                    h.update(&[0]);
                    hash_expr(h, e);
                }
                tektite_syntax::ast::ClosureBody::Block(bl) => {
                    h.update(&[1]);
                    hash_block(h, bl);
                }
            }
        }
        ExprKind::Array(xs) => {
            h.update(b"EA");
            h.update(&(xs.len() as u32).to_le_bytes());
            for x in xs {
                hash_expr(h, x);
            }
        }
        ExprKind::Record(fs) => {
            h.update(b"E{");
            h.update(&(fs.len() as u32).to_le_bytes());
            for (k, v) in fs {
                hash_str_len(h, k);
                hash_expr(h, v);
            }
        }
        ExprKind::StructLit { name, fields } => {
            h.update(b"EL");
            hash_str_len(h, name);
            h.update(&(fields.len() as u32).to_le_bytes());
            for (k, v) in fields {
                hash_str_len(h, k);
                hash_expr(h, v);
            }
        }
        ExprKind::Tuple(xs) => {
            h.update(b"ET");
            h.update(&(xs.len() as u32).to_le_bytes());
            for x in xs {
                hash_expr(h, x);
            }
        }
        ExprKind::Block(b) => {
            h.update(b"E#");
            hash_block(h, b);
        }
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            h.update(b"E?");
            h.update(&[1]);
            hash_expr(h, cond);
            hash_block(h, then_block);
            hash_block(h, else_block);
        }
        ExprKind::Match { scrutinee, arms } => {
            h.update(b"EX");
            hash_expr(h, scrutinee);
            h.update(&(arms.len() as u32).to_le_bytes());
            for a in arms {
                hash_pattern(h, &a.pattern);
                if let Some(g) = &a.guard {
                    h.update(&[1]);
                    hash_expr(h, g);
                } else {
                    h.update(&[0]);
                }
                match &a.body {
                    tektite_syntax::ast::MatchArmBody::Expr(e) => {
                        h.update(&[0]);
                        hash_expr(h, e);
                    }
                    tektite_syntax::ast::MatchArmBody::Block(b) => {
                        h.update(&[1]);
                        hash_block(h, b);
                    }
                }
            }
        }
    }
}

fn hash_pattern(h: &mut blake3::Hasher, pat: &tektite_syntax::ast::Pattern) {
    use tektite_syntax::ast::Pattern;
    match pat {
        Pattern::Wildcard(_) => {
            h.update(b"P_");
        }
        Pattern::Ident(s, _) => {
            h.update(b"PD");
            hash_str_len(h, s);
        }
        Pattern::Int(v, _) => {
            h.update(b"PI");
            h.update(&v.to_le_bytes());
        }
        Pattern::Str(s, _) => {
            h.update(b"PS");
            hash_str_len(h, s);
        }
        Pattern::Bool(b, _) => {
            h.update(b"PB");
            h.update(&[u8::from(*b)]);
        }
        Pattern::Null(_) => {
            h.update(b"PN");
        }
        Pattern::Variant { path, args, .. } => {
            h.update(b"PV");
            h.update(&(path.len() as u32).to_le_bytes());
            for p in path {
                hash_str_len(h, p);
            }
            h.update(&(args.len() as u32).to_le_bytes());
            for a in args {
                hash_pattern(h, a);
            }
        }
    }
}

fn collect_type_deps(
    ty: &tektite_syntax::ast::TypeExpr,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    use tektite_syntax::ast::TypeKind;
    match &ty.kind {
        TypeKind::Named { name, args } => {
            if name != self_name && symbols.contains_key(name) {
                out.insert(name.clone());
            }
            for a in args {
                collect_type_deps(a, symbols, self_name, out);
            }
        }
        TypeKind::Table(inner) => collect_type_deps(inner, symbols, self_name, out),
        TypeKind::Schema(cols) => {
            for (_, v) in cols {
                collect_type_deps(v, symbols, self_name, out);
            }
        }
        TypeKind::Tuple(elems) => {
            for e in elems {
                collect_type_deps(e, symbols, self_name, out);
            }
        }
        TypeKind::Array { elem, .. } => collect_type_deps(elem, symbols, self_name, out),
    }
}

fn collect_sig_deps(
    sig: &FnSig,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    for g in &sig.generics {
        if let Some(b) = &g.bound {
            collect_type_deps(b, symbols, self_name, out);
        }
    }
    for p in &sig.params {
        collect_type_deps(&p.ty, symbols, self_name, out);
    }
    if let Some(r) = &sig.ret_ty {
        collect_type_deps(r, symbols, self_name, out);
    }
    for e in &sig.error_types {
        collect_type_deps(e, symbols, self_name, out);
    }
    for n in &sig.needs {
        if n != self_name && symbols.contains_key(n) {
            out.insert(n.clone());
        }
    }
    for w in &sig.where_clauses {
        collect_expr_deps(w, symbols, self_name, out);
    }
}

fn collect_pattern_deps(
    pat: &tektite_syntax::ast::Pattern,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    if let tektite_syntax::ast::Pattern::Variant { path, args, .. } = pat {
        if let Some(first) = path.first()
            && first != self_name
            && symbols.contains_key(first)
        {
            out.insert(first.clone());
        }
        for a in args {
            collect_pattern_deps(a, symbols, self_name, out);
        }
    }
}

fn collect_item_deps(
    kind: &HirItemKind,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    match kind {
        HirItemKind::Const(c) => {
            collect_type_deps(&c.ty, symbols, self_name, out);
            collect_expr_deps(&c.value, symbols, self_name, out);
        }
        HirItemKind::Fn(f) => {
            collect_sig_deps(&f.sig, symbols, self_name, out);
            collect_block_deps(&f.body, symbols, self_name, out);
        }
        HirItemKind::Struct(s) => {
            for f in &s.fields {
                collect_type_deps(&f.ty, symbols, self_name, out);
                if let Some(d) = &f.default {
                    collect_expr_deps(d, symbols, self_name, out);
                }
            }
        }
        HirItemKind::BitStruct(bs) => {
            for f in &bs.fields {
                collect_type_deps(&f.ty, symbols, self_name, out);
            }
        }
        HirItemKind::Enum(e) => {
            for v in &e.variants {
                match &v.payload {
                    tektite_syntax::ast::VariantPayload::Unit => {}
                    tektite_syntax::ast::VariantPayload::Tuple(ts) => {
                        for t in ts {
                            collect_type_deps(t, symbols, self_name, out);
                        }
                    }
                    tektite_syntax::ast::VariantPayload::Struct(fs) => {
                        for f in fs {
                            collect_type_deps(&f.ty, symbols, self_name, out);
                        }
                    }
                }
            }
        }
        HirItemKind::TypeAlias(ta) => {
            collect_type_deps(&ta.ty, symbols, self_name, out);
            for w in &ta.where_clauses {
                collect_expr_deps(w, symbols, self_name, out);
            }
        }
        HirItemKind::Effect(eff) => {
            for m in &eff.methods {
                collect_sig_deps(m, symbols, self_name, out);
            }
        }
        HirItemKind::Trait(tr) => {
            for m in &tr.methods {
                collect_sig_deps(m, symbols, self_name, out);
            }
        }
        HirItemKind::Impl(imp) => {
            if let Some(tn) = &imp.trait_name
                && tn != self_name
                && symbols.contains_key(tn)
            {
                out.insert(tn.clone());
            }
            if imp.target_type != self_name && symbols.contains_key(&imp.target_type) {
                out.insert(imp.target_type.clone());
            }
            for m in &imp.methods {
                collect_sig_deps(&m.sig, symbols, self_name, out);
                collect_block_deps(&m.body, symbols, self_name, out);
            }
        }
        HirItemKind::ExternFn(ext) => collect_sig_deps(&ext.sig, symbols, self_name, out),
        HirItemKind::Test(t) => collect_block_deps(&t.body, symbols, self_name, out),
        HirItemKind::Bench(b) => collect_block_deps(&b.body, symbols, self_name, out),
    }
}

fn collect_block_deps(
    block: &Block,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    for stmt in &block.stmts {
        collect_stmt_deps(stmt, symbols, self_name, out);
    }
}

fn collect_stmt_deps(
    stmt: &Stmt,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    match &stmt.kind {
        StmtKind::Let { value, .. } | StmtKind::Var { value, .. } => {
            collect_expr_deps(value, symbols, self_name, out);
        }
        StmtKind::Return(Some(e)) | StmtKind::Expr(e) => {
            collect_expr_deps(e, symbols, self_name, out);
        }
        StmtKind::Return(None) => {}
        StmtKind::Defer(d) => match d {
            tektite_syntax::ast::DeferBody::Block(b) => {
                collect_block_deps(b, symbols, self_name, out)
            }
            tektite_syntax::ast::DeferBody::Expr(e) => {
                collect_expr_deps(e, symbols, self_name, out)
            }
        },
        StmtKind::With {
            effect,
            handler,
            body,
        } => {
            if effect != self_name && symbols.contains_key(effect) {
                out.insert(effect.clone());
            }
            collect_expr_deps(handler, symbols, self_name, out);
            collect_block_deps(body, symbols, self_name, out);
        }
        StmtKind::Trusted { requires, body } => {
            for r in requires {
                collect_expr_deps(r, symbols, self_name, out);
            }
            collect_block_deps(body, symbols, self_name, out);
        }
        StmtKind::For {
            iter,
            invariants,
            decreases,
            body,
            ..
        } => {
            collect_expr_deps(iter, symbols, self_name, out);
            for inv in invariants {
                collect_expr_deps(inv, symbols, self_name, out);
            }
            if let Some(dec) = decreases {
                collect_expr_deps(dec, symbols, self_name, out);
            }
            collect_block_deps(body, symbols, self_name, out);
        }
        StmtKind::While {
            cond,
            invariants,
            decreases,
            body,
        } => {
            collect_expr_deps(cond, symbols, self_name, out);
            for inv in invariants {
                collect_expr_deps(inv, symbols, self_name, out);
            }
            if let Some(dec) = decreases {
                collect_expr_deps(dec, symbols, self_name, out);
            }
            collect_block_deps(body, symbols, self_name, out);
        }
        StmtKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            collect_expr_deps(cond, symbols, self_name, out);
            collect_block_deps(then_block, symbols, self_name, out);
            if let Some(eb) = else_branch {
                match eb.as_ref() {
                    tektite_syntax::ast::ElseBranch::Block(b) => {
                        collect_block_deps(b, symbols, self_name, out)
                    }
                    tektite_syntax::ast::ElseBranch::If(s) => {
                        collect_stmt_deps(s, symbols, self_name, out)
                    }
                }
            }
        }
        StmtKind::Match { scrutinee, arms } => {
            collect_expr_deps(scrutinee, symbols, self_name, out);
            for a in arms {
                collect_pattern_deps(&a.pattern, symbols, self_name, out);
                if let Some(g) = &a.guard {
                    collect_expr_deps(g, symbols, self_name, out);
                }
                match &a.body {
                    tektite_syntax::ast::MatchArmBody::Expr(e) => {
                        collect_expr_deps(e, symbols, self_name, out)
                    }
                    tektite_syntax::ast::MatchArmBody::Block(b) => {
                        collect_block_deps(b, symbols, self_name, out)
                    }
                }
            }
        }
        StmtKind::Assign { target, value, .. } => {
            collect_expr_deps(target, symbols, self_name, out);
            collect_expr_deps(value, symbols, self_name, out);
        }
    }
}

fn collect_expr_deps(
    expr: &Expr,
    symbols: &BTreeMap<String, DefId>,
    self_name: &str,
    out: &mut BTreeSet<String>,
) {
    match &expr.kind {
        ExprKind::Ident(s) => {
            if s != self_name && symbols.contains_key(s) {
                out.insert(s.clone());
            }
        }
        ExprKind::StructLit { name, fields } => {
            if name != self_name && symbols.contains_key(name) {
                out.insert(name.clone());
            }
            for (_, v) in fields {
                collect_expr_deps(v, symbols, self_name, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            collect_expr_deps(callee, symbols, self_name, out);
            for a in args {
                collect_expr_deps(&a.value, symbols, self_name, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_expr_deps(receiver, symbols, self_name, out);
            for a in args {
                collect_expr_deps(&a.value, symbols, self_name, out);
            }
        }
        ExprKind::MacroCall { args, .. } => {
            for a in args {
                collect_expr_deps(&a.value, symbols, self_name, out);
            }
        }
        ExprKind::FStr(parts) => {
            for p in parts {
                if let tektite_syntax::ast::FStrPart::Expr(e)
                | tektite_syntax::ast::FStrPart::Formatted(e, _) = p
                {
                    collect_expr_deps(e, symbols, self_name, out);
                }
            }
        }
        ExprKind::Field { base, .. }
        | ExprKind::Try(base)
        | ExprKind::Unwrap(base)
        | ExprKind::Unary { expr: base, .. } => {
            collect_expr_deps(base, symbols, self_name, out);
        }
        ExprKind::Index { base, index } => {
            collect_expr_deps(base, symbols, self_name, out);
            collect_expr_deps(index, symbols, self_name, out);
        }
        ExprKind::Catch { expr, handler, .. } => {
            collect_expr_deps(expr, symbols, self_name, out);
            match handler {
                tektite_syntax::ast::CatchHandler::Block(b) => {
                    collect_block_deps(b, symbols, self_name, out)
                }
                tektite_syntax::ast::CatchHandler::Expr(e) => {
                    collect_expr_deps(e, symbols, self_name, out)
                }
            }
        }
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            collect_expr_deps(lhs, symbols, self_name, out);
            collect_expr_deps(rhs, symbols, self_name, out);
        }
        ExprKind::Closure { body, .. } => match body {
            tektite_syntax::ast::ClosureBody::Expr(e) => {
                collect_expr_deps(e, symbols, self_name, out)
            }
            tektite_syntax::ast::ClosureBody::Block(b) => {
                collect_block_deps(b, symbols, self_name, out)
            }
        },
        ExprKind::Array(xs) | ExprKind::Tuple(xs) => {
            for x in xs {
                collect_expr_deps(x, symbols, self_name, out);
            }
        }
        ExprKind::Record(fs) => {
            for (_, v) in fs {
                collect_expr_deps(v, symbols, self_name, out);
            }
        }
        ExprKind::Block(b) => collect_block_deps(b, symbols, self_name, out),
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            collect_expr_deps(cond, symbols, self_name, out);
            collect_block_deps(then_block, symbols, self_name, out);
            collect_block_deps(else_block, symbols, self_name, out);
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_expr_deps(scrutinee, symbols, self_name, out);
            for a in arms {
                collect_pattern_deps(&a.pattern, symbols, self_name, out);
                if let Some(g) = &a.guard {
                    collect_expr_deps(g, symbols, self_name, out);
                }
                match &a.body {
                    tektite_syntax::ast::MatchArmBody::Expr(e) => {
                        collect_expr_deps(e, symbols, self_name, out);
                    }
                    tektite_syntax::ast::MatchArmBody::Block(b) => {
                        collect_block_deps(b, symbols, self_name, out);
                    }
                }
            }
        }
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Bool(_)
        | ExprKind::Null
        | ExprKind::ColumnRef(_)
        | ExprKind::Continue
        | ExprKind::Break => {}
    }
}

fn desugar_block(block: &mut Block) {
    for stmt in &mut block.stmts {
        desugar_stmt(stmt);
    }
}

fn desugar_stmt(stmt: &mut Stmt) {
    use tektite_syntax::ast::{AssignOp, BinaryOp, ElseBranch, MatchArmBody};
    match &mut stmt.kind {
        StmtKind::Assign { target, op, value } if *op != AssignOp::Assign => {
            let bin_op = match op {
                AssignOp::AddAssign => BinaryOp::Add,
                AssignOp::SubAssign => BinaryOp::Sub,
                AssignOp::MulAssign => BinaryOp::Mul,
                AssignOp::DivAssign => BinaryOp::Div,
                AssignOp::Assign => unreachable!(),
            };
            let span = target.span.merge(value.span);
            let rhs = Expr {
                kind: ExprKind::Binary {
                    op: bin_op,
                    lhs: Box::new(target.clone()),
                    rhs: Box::new(value.clone()),
                },
                span,
            };
            *op = AssignOp::Assign;
            *value = rhs;
        }
        StmtKind::If {
            then_block,
            else_branch,
            ..
        } => {
            desugar_block(then_block);
            if let Some(eb) = else_branch {
                match eb.as_mut() {
                    ElseBranch::Block(b) => desugar_block(b),
                    ElseBranch::If(s) => desugar_stmt(s),
                }
            }
        }
        StmtKind::For { body, .. }
        | StmtKind::While { body, .. }
        | StmtKind::With { body, .. }
        | StmtKind::Trusted { body, .. } => desugar_block(body),
        StmtKind::Let { value, .. } | StmtKind::Var { value, .. } => desugar_expr(value),
        StmtKind::Return(Some(value)) | StmtKind::Expr(value) => desugar_expr(value),
        StmtKind::Assign { value, .. } => desugar_expr(value),
        StmtKind::Match { arms, .. } => {
            for a in arms {
                match &mut a.body {
                    MatchArmBody::Block(b) => desugar_block(b),
                    MatchArmBody::Expr(e) => desugar_expr(e),
                }
            }
        }
        _ => {}
    }
}

fn desugar_expr(expr: &mut Expr) {
    use tektite_syntax::ast::MatchArmBody;
    match &mut expr.kind {
        ExprKind::Block(b) => desugar_block(b),
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            desugar_expr(cond);
            desugar_block(then_block);
            desugar_block(else_block);
        }
        ExprKind::Match { scrutinee, arms } => {
            desugar_expr(scrutinee);
            for a in arms {
                match &mut a.body {
                    MatchArmBody::Block(b) => desugar_block(b),
                    MatchArmBody::Expr(e) => desugar_expr(e),
                }
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            desugar_expr(lhs);
            desugar_expr(rhs);
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::Try(inner) | ExprKind::Unwrap(inner) => {
            desugar_expr(inner)
        }
        ExprKind::Call { callee, args, .. } => {
            desugar_expr(callee);
            for a in args {
                desugar_expr(&mut a.value);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            desugar_expr(receiver);
            for a in args {
                desugar_expr(&mut a.value);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tektite_span::SourceMap;
    use tektite_syntax::parse;

    #[test]
    fn editing_callee_body_does_not_invalidate_caller() {
        let v1 = r#"
fn helper(x: i64) -> i64 {
    return x + 1
}

pub fn caller(y: i64) -> i64 {
    return helper(y) * 2
}
"#;
        let v2 = r#"
fn helper(x: i64) -> i64 {
    return x + 42
}

pub fn caller(y: i64) -> i64 {
    return helper(y) * 2
}
"#;
        let mut sm = SourceMap::new();
        let f1 = sm.add_file("v1.tek", v1);
        let mut d1 = DiagBag::new();
        let hir1 = lower("m", &parse(f1, v1, &mut d1), &mut d1);
        assert!(!d1.has_errors());
        let cas1 = CasIndex::from_module(&hir1);

        let f2 = sm.add_file("v2.tek", v2);
        let mut d2 = DiagBag::new();
        let hir2 = lower("m", &parse(f2, v2, &mut d2), &mut d2);
        assert!(!d2.has_errors());

        let plan = cas1.diff(&hir2);
        assert_eq!(plan.recheck, vec!["helper".to_string()]);
        assert_eq!(plan.unchanged, vec!["caller".to_string()]);
    }
}
