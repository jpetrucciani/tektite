//! Headless DOM runtime (`std::dom`) & hardened zero-dependency browser WASM loader JS shim.
//!
//! - In the browser (`--target wasm32-wasip2` or `embed_wasm("frontend.tek")`), `dom_*` calls
//!   lower to lightweight `"env"` WebAssembly imports driven by `dom_boot_js(wasm_url)` with:
//!   - Event-scoped linear-memory arena mark/reset (`__tk_arena_mark` / `__tk_arena_reset`) so
//!     long-lived tabs never leak heap memory
//!   - Export allowlisting & dangerous attribute/URL-scheme blocking (`on*`, `javascript:`)
//!   - Explicit `credentials: 'same-origin'`, automatic `X-CSRF-Token` forwarding, `AbortController`
//!     timeouts, HTTP status exposure (`dom_http_status`), and monotonic GET staleness guards
//!   - Offline-first `localStorage` persistence (`dom_storage_get`/`set`) and durable idempotent
//!     outbox sync (`dom_queue_sync` / `dom_sync_pending` / `dom_sync_now`) with exponential backoff
//!     and automatic `window 'online'` reconnect flushing.
//! - In native `tektite test` / JIT / AOT builds, this module provides an in-memory mock DOM so
//!   frontend `.tek` logic (including offline/auth-error flows) can be unit-tested in < 5ms.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

#[allow(dead_code)]
struct OutboxItem {
    url: String,
    body: String,
    callback: String,
}

struct HeadlessDom {
    text: BTreeMap<String, String>,
    html: BTreeMap<String, String>,
    values: BTreeMap<String, String>,
    attrs: BTreeMap<(String, String), String>,
    classes: BTreeMap<String, BTreeSet<String>>,
    handlers: BTreeMap<(String, String), String>,
    delegates: BTreeMap<(String, String), String>,
    storage: BTreeMap<String, String>,
    stores: BTreeMap<String, Vec<(String, String)>>,
    store_views: BTreeMap<String, Vec<String>>,
    outbox: Vec<OutboxItem>,
    route: String,
    event_action: String,
    event_id: String,
    online: bool,
    http_status: i64,
    state_i64: [i64; 64],
    state_str: Vec<String>,
    logs: Vec<String>,
    html_buf: String,
    toast_pos: String,
    toasts: Vec<(String, String, i64)>,
    last_confirm: String,
    clipboard: String,
    sse_url: String,
    sse_cb: String,
    next_timer_id: i64,
    timers: BTreeMap<i64, (i64, String, bool)>,
    checked: BTreeMap<String, bool>,
    event_key: String,
    open_popover: String,
    last_download: String,
    webauthn_last_op: String,
    webauthn_last_opts: String,
    webauthn_last_cb: String,
    theme: String,
    stream_active: bool,
    stream_last_url: String,
}

impl HeadlessDom {
    fn new() -> Self {
        Self {
            text: BTreeMap::new(),
            html: BTreeMap::new(),
            values: BTreeMap::new(),
            attrs: BTreeMap::new(),
            classes: BTreeMap::new(),
            handlers: BTreeMap::new(),
            delegates: BTreeMap::new(),
            storage: BTreeMap::new(),
            stores: BTreeMap::new(),
            store_views: BTreeMap::new(),
            outbox: Vec::new(),
            route: "/".to_string(),
            event_action: String::new(),
            event_id: String::new(),
            online: true,
            http_status: 200,
            state_i64: [0; 64],
            state_str: vec![String::new(); 32],
            logs: Vec::new(),
            html_buf: String::new(),
            toast_pos: "bottom-right".to_string(),
            toasts: Vec::new(),
            last_confirm: String::new(),
            clipboard: String::new(),
            sse_url: String::new(),
            sse_cb: String::new(),
            next_timer_id: 0,
            timers: BTreeMap::new(),
            checked: BTreeMap::new(),
            event_key: String::new(),
            open_popover: String::new(),
            last_download: String::new(),
            webauthn_last_op: String::new(),
            webauthn_last_opts: String::new(),
            webauthn_last_cb: String::new(),
            theme: "dark".to_string(),
            stream_active: false,
            stream_last_url: String::new(),
        }
    }
}

static DOM: OnceLock<Mutex<HeadlessDom>> = OnceLock::new();

fn dom() -> &'static Mutex<HeadlessDom> {
    DOM.get_or_init(|| Mutex::new(HeadlessDom::new()))
}

pub fn dom_reset() -> i64 {
    if let Ok(mut d) = dom().lock() {
        *d = HeadlessDom::new();
    }
    0
}

/// Escape `&`, `<`, `>`, `"`, `'` to HTML entities (identical semantics to pure-WASM `dom_escape_html`).
pub fn dom_escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// RFC 3986 percent-encoding (`[A-Za-z0-9._~-]` unescaped, all other bytes `%XX`).
/// Prevents form-body parameter injection (`&`, `=`, `+`, `%`) in `dom::post` / `dom::queue_sync`.
pub fn dom_url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

pub fn dom_set_text(sel: &str, txt: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.text.insert(sel.to_string(), txt.to_string());
    }
    0
}

pub fn dom_get_text(sel: &str) -> String {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.text.get(sel).cloned())
        .unwrap_or_default()
}

pub fn dom_set_html(sel: &str, html: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.html.insert(sel.to_string(), html.to_string());
    }
    0
}

pub fn dom_get_html(sel: &str) -> String {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.html.get(sel).cloned())
        .unwrap_or_default()
}

pub fn dom_set_attr(sel: &str, attr: &str, val: &str) -> i64 {
    let al = attr.trim().to_ascii_lowercase();
    if al.starts_with("on") {
        return 0;
    }
    if matches!(
        al.as_str(),
        "href" | "src" | "action" | "formaction" | "xlink:href"
    ) {
        let vl = val.trim().to_ascii_lowercase();
        if vl.starts_with("javascript:")
            || vl.starts_with("vbscript:")
            || vl.starts_with("data:text/html")
        {
            return 0;
        }
    }
    if let Ok(mut d) = dom().lock() {
        d.attrs
            .insert((sel.to_string(), attr.to_string()), val.to_string());
    }
    0
}

pub fn dom_set_value(sel: &str, val: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.values.insert(sel.to_string(), val.to_string());
    }
    0
}

pub fn dom_value(sel: &str) -> String {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.values.get(sel).cloned())
        .unwrap_or_default()
}

pub fn dom_add_class(sel: &str, cls: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.classes
            .entry(sel.to_string())
            .or_default()
            .insert(cls.to_string());
    }
    0
}

pub fn dom_remove_class(sel: &str, cls: &str) -> i64 {
    if let Ok(mut d) = dom().lock()
        && let Some(set) = d.classes.get_mut(sel)
    {
        set.remove(cls);
    }
    0
}

pub fn dom_set_class(sel: &str, cls: &str, on: i64) -> i64 {
    if on != 0 {
        dom_add_class(sel, cls)
    } else {
        dom_remove_class(sel, cls)
    }
}

pub fn dom_set_visible(sel: &str, visible: i64) -> i64 {
    dom_set_class(sel, "hidden", i64::from(visible == 0))
}

pub fn dom_on_delegate(sel: &str, event: &str, handler: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.delegates
            .insert((sel.to_string(), event.to_string()), handler.to_string());
    }
    0
}

pub fn dom_event_action() -> String {
    dom()
        .lock()
        .ok()
        .map_or_else(String::new, |d| d.event_action.clone())
}

pub fn dom_event_id() -> String {
    dom()
        .lock()
        .ok()
        .map_or_else(String::new, |d| d.event_id.clone())
}

pub fn dom_set_event(action: &str, id: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.event_action = action.to_string();
        d.event_id = id.to_string();
    }
    0
}

fn normalize_route(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches('#');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

pub fn dom_route() -> String {
    dom()
        .lock()
        .ok()
        .map_or_else(|| "/".to_string(), |d| d.route.clone())
}

pub fn dom_navigate(path: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.route = normalize_route(path);
    }
    0
}

pub fn dom_store_put(table: &str, id: &str, val: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        let rows = d.stores.entry(table.to_string()).or_default();
        if let Some(entry) = rows.iter_mut().find(|(k, _)| k == id) {
            entry.1 = val.to_string();
        } else if rows.len() < 1000 {
            rows.push((id.to_string(), val.to_string()));
        }
        return rows.len() as i64;
    }
    0
}

pub fn dom_store_get(table: &str, id: &str) -> String {
    dom()
        .lock()
        .ok()
        .and_then(|d| {
            d.stores
                .get(table)
                .and_then(|rows| rows.iter().find(|(k, _)| k == id).map(|(_, v)| v.clone()))
        })
        .unwrap_or_default()
}

pub fn dom_store_del(table: &str, id: &str) -> i64 {
    if let Ok(mut d) = dom().lock()
        && let Some(rows) = d.stores.get_mut(table)
    {
        rows.retain(|(k, _)| k != id);
        return rows.len() as i64;
    }
    0
}

pub fn dom_store_len(table: &str) -> i64 {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.stores.get(table).map(|rows| rows.len() as i64))
        .unwrap_or(0)
}

pub fn dom_store_id_at(table: &str, idx: i64) -> String {
    if idx < 0 {
        return String::new();
    }
    dom()
        .lock()
        .ok()
        .and_then(|d| {
            d.stores
                .get(table)
                .and_then(|rows| rows.get(idx as usize).map(|(k, _)| k.clone()))
        })
        .unwrap_or_default()
}

pub fn dom_store_clear(table: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.stores.remove(table);
    }
    0
}

/// Bulk-replace a keyed entity store from a JSON array of objects containing `"id"`.
pub fn dom_store_load_json(table: &str, json_arr: &str) -> i64 {
    let mut parsed: Vec<(String, String)> = Vec::new();
    let bytes = json_arr.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start: Option<usize> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => {
                    if depth == 0 {
                        obj_start = Some(i);
                    }
                    depth += 1;
                }
                b'}' => {
                    depth -= 1;
                    if depth == 0
                        && let Some(st) = obj_start.take()
                    {
                        let obj = &json_arr[st..=i];
                        let id = dom_json_get(obj, "id");
                        if !id.is_empty() && parsed.len() < 10000 {
                            parsed.push((id, obj.to_string()));
                        }
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    let cnt = parsed.len() as i64;
    if let Ok(mut d) = dom().lock() {
        d.stores.insert(table.to_string(), parsed);
    }
    cnt
}

/// Sort a keyed entity store in-place by a JSON field (`asc != 0` ascending, `0` descending).
/// Compares numerically (`f64`) when both values parse as finite numbers (handling integers,
/// floats, and negative values accurately), falling back to case-insensitive lexicographic order.
pub fn dom_store_sort(table: &str, field: &str, asc: i64) -> i64 {
    if let Ok(mut d) = dom().lock()
        && let Some(rows) = d.stores.get_mut(table)
    {
        rows.sort_by(|(ka, va), (kb, vb)| {
            let fa = if field == "id" {
                ka.clone()
            } else {
                dom_json_get(va, field).to_ascii_lowercase()
            };
            let fb = if field == "id" {
                kb.clone()
            } else {
                dom_json_get(vb, field).to_ascii_lowercase()
            };
            let ord = match (fa.trim().parse::<f64>(), fb.trim().parse::<f64>()) {
                (Ok(na), Ok(nb)) if na.is_finite() && nb.is_finite() => {
                    na.total_cmp(&nb).then_with(|| ka.cmp(kb))
                }
                _ => fa.cmp(&fb).then_with(|| ka.cmp(kb)),
            };
            if asc != 0 { ord } else { ord.reverse() }
        });
        return rows.len() as i64;
    }
    0
}

pub fn dom_json_get(json: &str, key: &str) -> String {
    #[cfg(feature = "web")]
    {
        crate::web_auth_core::web_json_get(json, key)
    }
    #[cfg(not(feature = "web"))]
    {
        let pat = format!("\"{key}\"");
        let Some(pos) = json.find(&pat) else {
            return String::new();
        };
        let rest = json[pos + pat.len()..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            return String::new();
        };
        let rest = rest.trim_start();
        if let Some(after_q) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = after_q.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        match esc {
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            _ => out.push(esc),
                        }
                    }
                } else if ch == '"' {
                    break;
                } else {
                    out.push(ch);
                }
            }
            out
        } else {
            rest.split([',', '}', ']'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        }
    }
}

enum QueryOp {
    Text,
    Eq,
    Neq,
    Regex,
    NotRegex,
    Gt,
    Gte,
    Lt,
    Lte,
}

struct QueryClause {
    field: String,
    op: QueryOp,
    val: String,
    val_lc: String,
    num: Option<f64>,
}

fn match_simple_regex(haystack: &str, pattern: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    for branch in pattern.split('|') {
        let mut p = branch.to_ascii_lowercase();
        let anc_start = p.starts_with('^');
        if anc_start {
            p.remove(0);
        }
        let anc_end = p.ends_with('$');
        if anc_end {
            p.pop();
        }
        let ok = if anc_start && anc_end {
            h == p
        } else if anc_start {
            h.starts_with(&p)
        } else if anc_end {
            h.ends_with(&p)
        } else {
            h.contains(&p)
        };
        if ok {
            return true;
        }
    }
    false
}

fn parse_query_clauses(query: &str) -> Vec<QueryClause> {
    let bytes = query.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        // Quoted free-text token
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < n && bytes[i] != q {
                i += 1;
            }
            let val = query[start..i].to_string();
            if i < n {
                i += 1;
            }
            if !val.is_empty() {
                let val_lc = val.to_ascii_lowercase();
                out.push(QueryClause {
                    field: String::new(),
                    op: QueryOp::Text,
                    val,
                    val_lc,
                    num: None,
                });
            }
            continue;
        }
        // Try field + operator + value
        let start = i;
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let mut j = i;
            while j < n
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            let field_end = j;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let op_found = if j + 1 < n && &query[j..j + 2] == "==" {
                Some((QueryOp::Eq, 2))
            } else if j + 1 < n && &query[j..j + 2] == "!=" {
                Some((QueryOp::Neq, 2))
            } else if j + 1 < n && &query[j..j + 2] == "~=" {
                Some((QueryOp::Regex, 2))
            } else if j + 1 < n && &query[j..j + 2] == "!~" {
                Some((QueryOp::NotRegex, 2))
            } else if j + 1 < n && &query[j..j + 2] == ">=" {
                Some((QueryOp::Gte, 2))
            } else if j + 1 < n && &query[j..j + 2] == "<=" {
                Some((QueryOp::Lte, 2))
            } else if j < n && bytes[j] == b'>' {
                Some((QueryOp::Gt, 1))
            } else if j < n && bytes[j] == b'<' {
                Some((QueryOp::Lt, 1))
            } else if j < n && (bytes[j] == b'=' || bytes[j] == b':') {
                Some((QueryOp::Eq, 1))
            } else {
                None
            };
            if let Some((op, op_len)) = op_found {
                j += op_len;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n {
                    let val = if bytes[j] == b'"' || bytes[j] == b'\'' {
                        let q = bytes[j];
                        j += 1;
                        let vs = j;
                        while j < n && bytes[j] != q {
                            j += 1;
                        }
                        let s = query[vs..j].to_string();
                        if j < n {
                            j += 1;
                        }
                        s
                    } else {
                        let vs = j;
                        while j < n && !bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        query[vs..j].to_string()
                    };
                    let field = query[start..field_end].to_ascii_lowercase();
                    let val_lc = val.to_ascii_lowercase();
                    let num = val.parse::<f64>().ok();
                    out.push(QueryClause {
                        field,
                        op,
                        val,
                        val_lc,
                        num,
                    });
                    i = j;
                    continue;
                }
            }
        }
        // Fallback plain whitespace-delimited token
        while i < n && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = query[start..i].to_string();
        if !val.is_empty() {
            let val_lc = val.to_ascii_lowercase();
            out.push(QueryClause {
                field: String::new(),
                op: QueryOp::Text,
                val,
                val_lc,
                num: None,
            });
        }
    }
    out
}

fn resolve_store_field(id: &str, raw: &str, field: &str) -> String {
    if field == "id" {
        return id.to_string();
    }
    let v = dom_json_get(raw, field);
    if !v.is_empty() {
        return v;
    }
    if field == "service" {
        return dom_json_get(raw, "name");
    }
    if field == "latency" {
        return dom_json_get(raw, "p95");
    }
    String::new()
}

/// Filter a keyed entity store in a single O(N) pass. Supports both plain substring search AND
/// structured power-user queries (`service ~= "edge|tls"`, `region == "us-east"`, `region != "ap-tokyo"`,
/// `p95 > 1000`, `rps >= 5000`), plus optional `k1=v1&k2=v2` exact field filters.
pub fn dom_store_filter(table: &str, query: &str, field_filters: &str) -> i64 {
    let clauses = parse_query_clauses(query);
    let pairs: Vec<(&str, &str)> = field_filters
        .split('&')
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            if k.is_empty() || v.is_empty() {
                None
            } else {
                Some((k, v))
            }
        })
        .collect();
    if let Ok(mut d) = dom().lock() {
        let matched: Vec<String> = d
            .stores
            .get(table)
            .map(|rows| {
                rows.iter()
                    .filter(|(id, raw)| {
                        for &(fk, fv) in &pairs {
                            let actual = resolve_store_field(id, raw, fk);
                            if actual != fv {
                                return false;
                            }
                        }
                        for c in &clauses {
                            match c.op {
                                QueryOp::Text => {
                                    if !id.to_ascii_lowercase().contains(&c.val_lc)
                                        && !raw.to_ascii_lowercase().contains(&c.val_lc)
                                    {
                                        return false;
                                    }
                                }
                                QueryOp::Eq => {
                                    let a =
                                        resolve_store_field(id, raw, &c.field).to_ascii_lowercase();
                                    if a != c.val_lc {
                                        return false;
                                    }
                                }
                                QueryOp::Neq => {
                                    let a =
                                        resolve_store_field(id, raw, &c.field).to_ascii_lowercase();
                                    if a == c.val_lc {
                                        return false;
                                    }
                                }
                                QueryOp::Regex => {
                                    let a = resolve_store_field(id, raw, &c.field);
                                    if !match_simple_regex(&a, &c.val) {
                                        return false;
                                    }
                                }
                                QueryOp::NotRegex => {
                                    let a = resolve_store_field(id, raw, &c.field);
                                    if match_simple_regex(&a, &c.val) {
                                        return false;
                                    }
                                }
                                QueryOp::Gt | QueryOp::Gte | QueryOp::Lt | QueryOp::Lte => {
                                    let Some(rhs) = c.num else {
                                        return false;
                                    };
                                    let Ok(lhs) =
                                        resolve_store_field(id, raw, &c.field).parse::<f64>()
                                    else {
                                        return false;
                                    };
                                    let ok = match c.op {
                                        QueryOp::Gt => lhs > rhs,
                                        QueryOp::Gte => lhs >= rhs,
                                        QueryOp::Lt => lhs < rhs,
                                        QueryOp::Lte => lhs <= rhs,
                                        _ => false,
                                    };
                                    if !ok {
                                        return false;
                                    }
                                }
                            }
                        }
                        true
                    })
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        let n = matched.len() as i64;
        d.store_views.insert(table.to_string(), matched);
        return n;
    }
    0
}

pub fn dom_store_view_id_at(table: &str, idx: i64) -> String {
    if idx < 0 {
        return String::new();
    }
    dom()
        .lock()
        .ok()
        .and_then(|d| {
            if let Some(v) = d.store_views.get(table) {
                v.get(idx as usize).cloned()
            } else {
                d.stores
                    .get(table)
                    .and_then(|rows| rows.get(idx as usize).map(|(k, _)| k.clone()))
            }
        })
        .unwrap_or_default()
}

pub fn dom_store_field(table: &str, id: &str, field: &str) -> String {
    if field == "id" {
        return id.to_string();
    }
    dom()
        .lock()
        .ok()
        .and_then(|d| {
            d.stores
                .get(table)
                .and_then(|rows| rows.iter().find(|(k, _)| k == id))
                .map(|(_, raw)| dom_json_get(raw, field))
        })
        .unwrap_or_default()
}

pub fn dom_copy_text(text: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.clipboard = text.to_string();
        return 1;
    }
    0
}

pub fn dom_now_us() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

pub fn dom_on(sel: &str, event: &str, handler: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.handlers
            .insert((sel.to_string(), event.to_string()), handler.to_string());
    }
    0
}

pub fn dom_fetch(_url: &str, _handler: &str) -> i64 {
    0
}

pub fn dom_post(_url: &str, _body: &str, _handler: &str) -> i64 {
    0
}

pub fn dom_focus(_sel: &str) -> i64 {
    0
}

pub fn dom_log(msg: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.logs.push(msg.to_string());
    }
    0
}

pub fn dom_http_status() -> i64 {
    dom().lock().ok().map_or(0, |d| d.http_status)
}

pub fn dom_set_http_status(code: i64) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.http_status = code;
    }
    code
}

pub fn dom_is_online() -> i64 {
    dom().lock().ok().map_or(1, |d| i64::from(d.online))
}

pub fn dom_set_online(flag: i64) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.online = flag != 0;
    }
    if flag != 0 { 1 } else { 0 }
}

pub fn dom_storage_get(key: &str) -> String {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.storage.get(key).cloned())
        .unwrap_or_default()
}

pub fn dom_storage_set(key: &str, val: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.storage.insert(key.to_string(), val.to_string());
    }
    0
}

pub fn dom_queue_sync(url: &str, body: &str, callback: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        if d.outbox.len() < 100 {
            d.outbox.push(OutboxItem {
                url: url.to_string(),
                body: body.to_string(),
                callback: callback.to_string(),
            });
        }
        return d.outbox.len() as i64;
    }
    0
}

pub fn dom_sync_pending() -> i64 {
    dom().lock().ok().map_or(0, |d| d.outbox.len() as i64)
}

pub fn dom_sync_now() -> i64 {
    if let Ok(mut d) = dom().lock() {
        if !d.online {
            d.http_status = 0;
            return d.outbox.len() as i64;
        }
        d.outbox.clear();
        d.http_status = 200;
        return 0;
    }
    0
}

pub fn dom_state_get(slot: i64) -> i64 {
    if !(0..64).contains(&slot) {
        return 0;
    }
    dom().lock().ok().map_or(0, |d| d.state_i64[slot as usize])
}

pub fn dom_state_set(slot: i64, val: i64) -> i64 {
    if (0..64).contains(&slot)
        && let Ok(mut d) = dom().lock()
    {
        d.state_i64[slot as usize] = val;
    }
    val
}

pub fn dom_str_get(slot: i64) -> String {
    if !(0..32).contains(&slot) {
        return String::new();
    }
    dom()
        .lock()
        .ok()
        .and_then(|d| d.state_str.get(slot as usize).cloned())
        .unwrap_or_default()
}

pub fn dom_str_set(slot: i64, val: &str) -> i64 {
    if (0..32).contains(&slot)
        && let Ok(mut d) = dom().lock()
    {
        // Match WASM PERSIST_STR_SLOT_CAP (2048 bytes) for deterministic parity.
        let mut s = val.to_string();
        if s.len() > 2048 {
            let mut end = 2048;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
        d.state_str[slot as usize] = s;
    }
    0
}

pub fn dom_toast(kind: &str, msg: &str, duration_ms: i64) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.toasts
            .push((kind.to_string(), msg.to_string(), duration_ms));
        return d.toasts.len() as i64;
    }
    0
}

pub fn dom_toast_pos(pos: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.toast_pos = if pos == "top-right" {
            "top-right".to_string()
        } else {
            "bottom-right".to_string()
        };
    }
    0
}

pub fn dom_last_toast() -> String {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.toasts.last().map(|(_, m, _)| m.clone()))
        .unwrap_or_default()
}

pub fn dom_confirm(title: &str, msg: &str, ok_label: &str, on_ok: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.last_confirm = format!("{title}|{msg}|{ok_label}|{on_ok}");
        return 1;
    }
    0
}

pub fn dom_html_begin() -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.html_buf.clear();
    }
    0
}

pub fn dom_html_push(chunk: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.html_buf.push_str(chunk);
        return d.html_buf.len() as i64;
    }
    0
}

pub fn dom_html_push_esc(text: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.html_buf.push_str(&dom_escape_html(text));
        return d.html_buf.len() as i64;
    }
    0
}

pub fn dom_html_commit(sel: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        let built = std::mem::take(&mut d.html_buf);
        let n = built.len() as i64;
        d.html.insert(sel.to_string(), built);
        return n;
    }
    0
}

pub fn dom_sse_open(url: &str, cb: &str) -> i64 {
    if url.is_empty()
        || (!url.starts_with('/') && !url.starts_with("http://") && !url.starts_with("https://"))
    {
        return 0;
    }
    if let Ok(mut d) = dom().lock() {
        d.sse_url = url.to_string();
        d.sse_cb = cb.to_string();
        return 1;
    }
    0
}

pub fn dom_sse_close() -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.sse_url.clear();
        d.sse_cb.clear();
    }
    0
}

pub fn dom_set_timeout(ms: i64, cb: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.next_timer_id += 1;
        let id = d.next_timer_id;
        d.timers.insert(id, (ms.max(0), cb.to_string(), false));
        return id;
    }
    0
}

pub fn dom_set_interval(ms: i64, cb: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.next_timer_id += 1;
        let id = d.next_timer_id;
        d.timers.insert(id, (ms.max(16), cb.to_string(), true));
        return id;
    }
    0
}

pub fn dom_clear_timer(id: i64) -> i64 {
    if let Ok(mut d) = dom().lock() {
        return i64::from(d.timers.remove(&id).is_some());
    }
    0
}

pub fn dom_checked(sel: &str) -> i64 {
    dom()
        .lock()
        .ok()
        .and_then(|d| d.checked.get(sel).copied())
        .map_or(0, i64::from)
}

pub fn dom_set_checked(sel: &str, flag: i64) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.checked.insert(sel.to_string(), flag != 0);
        return i64::from(flag != 0);
    }
    0
}

pub fn dom_event_key() -> String {
    dom()
        .lock()
        .ok()
        .map(|d| d.event_key.clone())
        .unwrap_or_default()
}

pub fn dom_popover_open(pop_sel: &str, _anchor_sel: &str, _placement: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.open_popover = pop_sel.to_string();
        return 1;
    }
    0
}

pub fn dom_popover_close() -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.open_popover.clear();
    }
    0
}

pub fn dom_file_bind(sel: &str, on_files: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.handlers
            .insert((sel.to_string(), "file".to_string()), on_files.to_string());
        return 1;
    }
    0
}

pub fn dom_upload(_sel: &str, _url: &str, _on_done: &str) -> i64 {
    1
}

pub fn dom_download_text(filename: &str, _mime: &str, content: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.last_download = format!("{filename}:{}", content.len());
        return content.len() as i64;
    }
    0
}

pub fn dom_dnd_bind(sel: &str, on_drop: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        d.handlers
            .insert((sel.to_string(), "drop".to_string()), on_drop.to_string());
        return 1;
    }
    0
}

pub fn dom_webauthn_supported() -> i64 {
    1
}

pub fn dom_webauthn_create(options_json: &str, callback_export: &str) -> i64 {
    if options_json.trim().is_empty() || callback_export.trim().is_empty() {
        return 0;
    }
    if let Ok(mut d) = dom().lock() {
        d.webauthn_last_op = "create".to_string();
        d.webauthn_last_opts = options_json.to_string();
        d.webauthn_last_cb = callback_export.to_string();
        return 1;
    }
    0
}

pub fn dom_webauthn_get(options_json: &str, callback_export: &str) -> i64 {
    if options_json.trim().is_empty() || callback_export.trim().is_empty() {
        return 0;
    }
    if let Ok(mut d) = dom().lock() {
        d.webauthn_last_op = "get".to_string();
        d.webauthn_last_opts = options_json.to_string();
        d.webauthn_last_cb = callback_export.to_string();
        return 1;
    }
    0
}

pub fn dom_patch_html(selector: &str, html: &str) -> i64 {
    dom_set_html(selector, html)
}

pub fn dom_html_patch(selector: &str) -> i64 {
    dom_html_commit(selector)
}

pub fn dom_append_text(selector: &str, text: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        let entry = d.text.entry(selector.to_string()).or_default();
        entry.push_str(text);
        return entry.len() as i64;
    }
    0
}

pub fn dom_scroll_bottom(_selector: &str, _only_if_near: i64) -> i64 {
    1
}

pub fn dom_is_near_bottom(_selector: &str) -> i64 {
    1
}

pub fn dom_post_stream(
    url: &str,
    _headers_json: &str,
    _body: &str,
    on_chunk_export: &str,
    _on_done_export: &str,
) -> i64 {
    if url.trim().is_empty() || on_chunk_export.trim().is_empty() {
        return 0;
    }
    if let Ok(mut d) = dom().lock() {
        d.stream_active = true;
        d.stream_last_url = url.to_string();
        d.sse_cb = on_chunk_export.to_string();
        return 1;
    }
    0
}

pub fn dom_stream_abort() -> i64 {
    if let Ok(mut d) = dom().lock() {
        let was = d.stream_active;
        d.stream_active = false;
        return i64::from(was);
    }
    0
}

pub fn dom_request_frame(_cb_export: &str) -> i64 {
    1
}

pub fn dom_set_theme(theme: &str) -> i64 {
    if let Ok(mut d) = dom().lock() {
        let t = theme.trim().to_ascii_lowercase();
        d.theme = match t.as_str() {
            "light" => "light".to_string(),
            "dark" => "dark".to_string(),
            "toggle" => {
                if d.theme == "light" {
                    "dark".to_string()
                } else {
                    "light".to_string()
                }
            }
            _ => "dark".to_string(),
        };
        return if d.theme == "light" { 1 } else { 0 };
    }
    0
}

pub fn dom_get_theme() -> String {
    dom()
        .lock()
        .ok()
        .map(|d| d.theme.clone())
        .unwrap_or_else(|| "dark".to_string())
}

/// Emit the hardened ~2.5 KB zero-dependency browser ES loader script that boots a Tektite `.wasm`
/// frontend module (`embed_wasm("frontend.tek")`). Safe to serve as an external CSP-compliant
/// `/boot.js` (`script-src 'self' 'wasm-unsafe-eval'`).
pub fn dom_boot_js(wasm_url: &str) -> String {
    let safe_url = wasm_url.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"(async()=>{{const D=document,W=window,DA=D.addEventListener.bind(D),WA=W.addEventListener.bind(W),dec=new TextDecoder(),enc=new TextEncoder();const ESC_T=/[&<>"']/,ESC_G=/[&<>"']/g,ESC_M={{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}};let mem,memBuf=null,memU8=null,alloc,mark,reset,ex,lastStatus=0,flushing=false,backoff=1000,retryTimer=0,evAct='',evId='',evKey='',toastPos='bottom-right',confirmCb='',lastJ='',lastO=null,es=null,streamAc=null,nextTid=0,activePop=null,activeAnchor=null,dragId='',chartTip=null,ctxX=0,ctxY=0;const hbuf=[];const rafSet=new Set();const timers=new Map();const fileMap=new Map();const fgen=Object.create(null);const stores=Object.create(null);const sObjs=Object.create(null);const sKeys=Object.create(null);const sViews=Object.create(null);const sText=Object.create(null);const INTERNAL=new Set(['memory','__tk_alloc','__tk_arena_mark','__tk_arena_reset']);const isUserFn=n=>typeof n==='string'&&!INTERNAL.has(n)&&ex&&typeof ex[n]==='function';const run=fn=>{{if(!isUserFn(fn))return 0n;const m=mark?mark():0;try{{return ex[fn]();}}finally{{if(reset)reset(m);}}}};const runStr=(fn,s)=>{{if(!isUserFn(fn))return 0n;const m=mark?mark():0;try{{return ex[fn](ws(s));}}finally{{if(reset)reset(m);}}}};const u8=()=>{{if(mem.buffer!==memBuf){{memBuf=mem.buffer;memU8=new Uint8Array(memBuf);}}return memU8;}};const rs=h=>{{const p=Number((BigInt.asUintN(64,h))>>32n),l=Number(BigInt.asUintN(32,h));return l?dec.decode(u8().subarray(p,p+l)):'';}};const ws=s=>{{const b=enc.encode(s),p=alloc(b.length);if(b.length)u8().set(b,p);return(BigInt(p)<<32n)|BigInt(b.length);}};const q=s=>D.querySelector(rs(s));const escH=s=>{{const t=String(s);return ESC_T.test(t)?t.replace(ESC_G,c=>ESC_M[c]):t;}};const csrf=()=>{{const m=D.querySelector('meta[name="csrf-token"]');return m?m.getAttribute('content')||'':'';}};const lsGet=k=>{{try{{return localStorage.getItem('tk:'+k)||'';}}catch{{return '';}}}};const lsSet=(k,v)=>{{try{{localStorage.setItem('tk:'+k,v);}}catch{{}}}};const applyTheme=t=>{{const cur=D.documentElement.getAttribute('data-theme')||'dark';let next=String(t||'').trim().toLowerCase();if(next==='toggle')next=cur==='light'?'dark':'light';else if(next==='system')next=(W.matchMedia&&W.matchMedia('(prefers-color-scheme: light)').matches)?'light':'dark';else if(next!=='light'&&next!=='dark')next=cur;D.documentElement.setAttribute('data-theme',next);lsSet('__theme',next);return next;}};{{const saved=lsGet('__theme');if(saved==='light'||saved==='dark')D.documentElement.setAttribute('data-theme',saved);else if(!D.documentElement.getAttribute('data-theme'))D.documentElement.setAttribute('data-theme','dark');}}const copyClip=txt=>{{try{{if(navigator.clipboard&&navigator.clipboard.writeText){{navigator.clipboard.writeText(txt).catch(()=>{{}});return true;}}}}catch{{}}try{{const ta=D.createElement('textarea');ta.value=txt;ta.style.cssText='position:fixed;opacity:0;pointer-events:none';D.body.appendChild(ta);ta.select();D.execCommand('copy');ta.remove();return true;}}catch{{return false;}}}};const nodeKey=n=>n&&n.nodeType===1?(n.getAttribute('data-key')||n.id||''):'';const syncAttrs=(to,from)=>{{const isDet=to.tagName==='DETAILS',keepDet=isDet&&to._tkUserToggled&&!from.hasAttribute('data-force-open');for(let i=to.attributes.length-1;i>=0;i--){{const a=to.attributes[i].name;if(keepDet&&a==='open')continue;if(!from.hasAttribute(a))to.removeAttribute(a);}}for(let i=0;i<from.attributes.length;i++){{const a=from.attributes[i];if(keepDet&&a.name==='open')continue;if(to.getAttribute(a.name)!==a.value)to.setAttribute(a.name,a.value);}}if(to.tagName==='INPUT'||to.tagName==='TEXTAREA'||to.tagName==='SELECT'){{if(D.activeElement!==to){{const nv=from.getAttribute('value');if(to.tagName==='TEXTAREA'){{if(to.value!==from.textContent)to.value=from.textContent;}}else if(nv!==null&&to.value!==nv)to.value=nv;}}if(to.type==='checkbox'||to.type==='radio'){{const ch=from.hasAttribute('checked');if(to.checked!==ch)to.checked=ch;}}}}}};const morphNode=(to,from)=>{{if(to.nodeType!==from.nodeType)return false;if(to.nodeType===3||to.nodeType===8){{if(to.nodeValue!==from.nodeValue)to.nodeValue=from.nodeValue;return true;}}if(to.nodeType!==1||to.tagName!==from.tagName)return false;syncAttrs(to,from);if(to.tagName==='TEXTAREA')return true;morphKids(to,from);return true;}};const morphKids=(parent,nextParent)=>{{const keyed=new Map();for(let c=parent.firstChild;c;c=c.nextSibling){{const k=nodeKey(c);if(k)keyed.set(k,c);}}const next=[...nextParent.childNodes];for(let i=0;i<next.length;i++){{const n=next[i],k=nodeKey(n);let cur=parent.childNodes[i]||null;if(k&&keyed.has(k)){{const m=keyed.get(k);keyed.delete(k);morphNode(m,n);if(m!==cur){{const ae=D.activeElement;if(!(ae&&(m===ae||m.contains(ae))))parent.insertBefore(m,cur);}}continue;}}if(cur&&!nodeKey(cur)&&morphNode(cur,n))continue;parent.insertBefore(n,cur);}}while(parent.childNodes.length>next.length)parent.removeChild(parent.lastChild);}};const morphHtml=(el,html)=>{{if(!el)return 0n;const tpl=D.createElement('template');tpl.innerHTML=html;morphKids(el,tpl.content);return BigInt(html.length);}};const updateScrollWatch=el=>{{if(!el)return;const near=(el.scrollHeight-el.scrollTop-el.clientHeight)<=120;el.setAttribute('data-at-bottom',near?'1':'0');const jump=D.querySelector('[data-jump-bottom]');if(jump)jump.classList.toggle('hidden',near);}};const isEph=t=>t.charCodeAt(0)===95;const getTbl=t=>{{if(!stores[t]){{const m=new Map(),om=new Map();if(!isEph(t))try{{const raw=localStorage.getItem('tk:__tbl:'+t);if(raw)for(const[k,v]of JSON.parse(raw)){{const ks=String(k),vs=String(v);m.set(ks,vs);try{{om.set(ks,JSON.parse(vs));}}catch{{om.set(ks,null);}}}}}}catch{{}}stores[t]=m;sObjs[t]=om;sKeys[t]=null;sViews[t]=null;sText[t]=null;}}return stores[t];}};const getObjs=t=>{{getTbl(t);return sObjs[t];}};const saveTbl=t=>{{sKeys[t]=null;sViews[t]=null;sText[t]=null;if(!isEph(t))try{{const m=getTbl(t),om=sObjs[t],ents=[];for(const[k,v]of m.entries()){{ents.push([k,v!=null?v:JSON.stringify(om.get(k))]);}}localStorage.setItem('tk:__tbl:'+t,JSON.stringify(ents));}}catch{{}}}};const getKeys=t=>{{if(!sKeys[t])sKeys[t]=[...getTbl(t).keys()];return sKeys[t];}};const normRoute=h=>{{const r=String(h||'').replace(/^#/,'').trim();return !r?'/':(r[0]==='/'?r:'/'+r);}};const closePop=()=>{{if(activePop){{activePop.classList.add('hidden');activePop=null;activeAnchor=null;}}return 0n;}};const openPop=(ps,as,pl)=>{{const p=D.querySelector(ps);if(!p)return 0n;if(as==='@cursor'){{if(activePop&&activePop!==p)activePop.classList.add('hidden');p.classList.remove('hidden');const pr=p.getBoundingClientRect(),vw=W.innerWidth,vh=W.innerHeight;const x=Math.max(8,Math.min(ctxX,vw-pr.width-8)),y=Math.max(8,Math.min(ctxY,vh-pr.height-8));p.style.left=Math.round(x)+'px';p.style.top=Math.round(y)+'px';activePop=p;activeAnchor=null;return 1n;}}const a=D.querySelector(as);if(!a)return 0n;if(activePop===p&&activeAnchor===a){{closePop();return 0n;}}if(activePop&&activePop!==p)activePop.classList.add('hidden');p.classList.remove('hidden');const ar=a.getBoundingClientRect(),pr=p.getBoundingClientRect(),vw=W.innerWidth,vh=W.innerHeight,g=6;let x=ar.left,y=ar.bottom+g;if(pl==='top')y=ar.top-pr.height-g;else if(pl==='left'){{x=ar.left-pr.width-g;y=ar.top;}}else if(pl==='right'){{x=ar.right+g;y=ar.top;}}else if(pl==='bottom-end')x=ar.right-pr.width;if(y+pr.height>vh-8)y=Math.max(8,ar.top-pr.height-g);x=Math.max(8,Math.min(x,vw-pr.width-8));y=Math.max(8,Math.min(y,vh-pr.height-8));p.style.left=Math.round(x)+'px';p.style.top=Math.round(y)+'px';activePop=p;activeAnchor=a;return 1n;}};const bindFiles=(sel,cb)=>{{const el=D.querySelector(sel);if(!el)return 0n;if(el._tkFileBound)return 1n;el._tkFileBound=true;const wantUrl=el.hasAttribute('data-read-dataurl');const emit=async fl=>{{const arr=[...(fl||[])];fileMap.set(sel,arr);if(!wantUrl){{runStr(cb,JSON.stringify(arr.map(f=>({{name:f.name,size:f.size,type:f.type||''}}))));return;}}const out=[];for(const f of arr.slice(0,4)){{let du='';if(f.size<=16*1024*1024){{du=await new Promise(res=>{{const fr=new FileReader();fr.onload=()=>res(String(fr.result||''));fr.onerror=()=>res('');fr.readAsDataURL(f);}});}}out.push({{name:f.name,size:f.size,type:f.type||'',data_url:du}});}}runStr(cb,JSON.stringify(out));}};if(el.tagName==='INPUT'&&el.type==='file'){{el.addEventListener('change',()=>emit(el.files));return 1n;}}let inp=el.querySelector('input[type="file"]');if(!inp){{inp=D.createElement('input');inp.type='file';inp.multiple=true;inp.className='hidden';el.appendChild(inp);}}inp.addEventListener('change',()=>emit(inp.files));el.addEventListener('click',e=>{{if(e.target!==inp)inp.click();}});el.addEventListener('dragover',e=>{{e.preventDefault();el.classList.add('active');}});el.addEventListener('dragleave',()=>el.classList.remove('active'));el.addEventListener('drop',e=>{{e.preventDefault();el.classList.remove('active');if(e.dataTransfer&&e.dataTransfer.files)emit(e.dataTransfer.files);}});return 1n;}};const bindDnd=(sel,cb)=>{{const root=D.querySelector(sel);if(!root)return 0n;root.addEventListener('dragstart',e=>{{const card=e.target&&e.target.closest?e.target.closest('[data-drag-id]'):null;if(!card)return;dragId=card.getAttribute('data-drag-id')||'';card.classList.add('dragging');if(e.dataTransfer){{e.dataTransfer.effectAllowed='move';try{{e.dataTransfer.setData('text/plain',dragId);}}catch{{}}}}}});root.addEventListener('dragend',e=>{{const card=e.target&&e.target.closest?e.target.closest('[data-drag-id]'):null;if(card)card.classList.remove('dragging');root.querySelectorAll('.drag-over').forEach(z=>z.classList.remove('drag-over'));dragId='';}});root.addEventListener('dragover',e=>{{const z=e.target&&e.target.closest?e.target.closest('[data-drop-zone]'):null;if(!z)return;e.preventDefault();if(e.dataTransfer)e.dataTransfer.dropEffect='move';root.querySelectorAll('.drag-over').forEach(o=>{{if(o!==z)o.classList.remove('drag-over');}});z.classList.add('drag-over');}});root.addEventListener('dragleave',e=>{{const z=e.target&&e.target.closest?e.target.closest('[data-drop-zone]'):null;if(z&&!z.contains(e.relatedTarget))z.classList.remove('drag-over');}});root.addEventListener('drop',e=>{{const z=e.target&&e.target.closest?e.target.closest('[data-drop-zone]'):null;if(!z)return;e.preventDefault();z.classList.remove('drag-over');const id=dragId||(e.dataTransfer?e.dataTransfer.getData('text/plain'):'');if(!id)return;evAct=z.getAttribute('data-drop-zone')||'';evId=id;dragId='';run(cb);}});return 1n;}};const ensureChartTip=()=>{{if(!chartTip&&D.body){{chartTip=D.createElement('div');chartTip.id='tk-chart-tip';chartTip.className='tk-chart-tip hidden';D.body.appendChild(chartTip);}}return chartTip;}};const toastStack=()=>{{let s=D.getElementById('tk-toast-stack');if(!s&&D.body){{s=D.createElement('div');s.id='tk-toast-stack';s.setAttribute('aria-live','polite');s.setAttribute('aria-atomic','false');D.body.appendChild(s);}}if(s)s.className='tk-toast-stack '+(toastPos==='top-right'?'tk-toast-top-right':'tk-toast-bottom-right');return s;}};const pushToast=(kind,msg,ms)=>{{const s=toastStack();if(!s)return 0n;const km={{ok:'ok',success:'ok',warn:'warn',warning:'warn',danger:'danger',err:'danger',error:'danger',info:'info',primary:'primary'}};const k=km[String(kind||'primary').toLowerCase()]||'primary';const d=D.createElement('div');d.className='tk-ftoast tk-ftoast-'+k;d.setAttribute('role','status');const dot=D.createElement('span');dot.className='tk-ftoast-dot';const tx=D.createElement('span');tx.className='tk-ftoast-msg';tx.textContent=msg;const bx=D.createElement('button');bx.type='button';bx.className='tk-ftoast-x';bx.setAttribute('aria-label','Dismiss notification');bx.textContent='\u00d7';const dismiss=()=>{{if(d.classList.contains('leaving'))return;d.classList.add('leaving');setTimeout(()=>d.remove(),220);}};bx.addEventListener('click',dismiss);d.appendChild(dot);d.appendChild(tx);d.appendChild(bx);const dur=ms<0?3800:ms;if(dur>0){{const bar=D.createElement('span');bar.className='tk-ftoast-bar';bar.style.animationDuration=dur+'ms';d.appendChild(bar);setTimeout(dismiss,dur);}}while(s.children.length>=5)s.firstElementChild.remove();s.appendChild(d);return BigInt(s.children.length);}};const closeConfirm=()=>{{const w=D.getElementById('tk-confirm-wrap');if(w)w.classList.add('hidden');confirmCb='';}};const showConfirm=(title,msg,okLbl,cb)=>{{if(!D.body)return 0n;let w=D.getElementById('tk-confirm-wrap');if(!w){{w=D.createElement('div');w.id='tk-confirm-wrap';w.className='tk-modal-wrap hidden';w.setAttribute('role','alertdialog');w.setAttribute('aria-modal','true');const bd=D.createElement('div');bd.className='tk-backdrop';bd.addEventListener('click',closeConfirm);const m=D.createElement('div');m.className='tk-modal';const hd=D.createElement('div');hd.className='tk-modal-hd';const h2=D.createElement('h2');h2.id='tk-confirm-title';const x=D.createElement('button');x.type='button';x.className='tk-btn tk-btn-ghost';x.setAttribute('aria-label','Cancel');x.textContent='\u00d7';x.addEventListener('click',closeConfirm);hd.appendChild(h2);hd.appendChild(x);const p=D.createElement('p');p.id='tk-confirm-msg';p.className='tk-modal-sub';const acts=D.createElement('div');acts.className='tk-confirm-acts';const cbtn=D.createElement('button');cbtn.type='button';cbtn.className='tk-btn tk-btn-secondary';cbtn.textContent='Cancel';cbtn.addEventListener('click',closeConfirm);const obtn=D.createElement('button');obtn.type='button';obtn.id='tk-confirm-ok';obtn.className='tk-btn tk-btn-danger';obtn.addEventListener('click',()=>{{const fn=confirmCb;closeConfirm();if(fn)run(fn);}});acts.appendChild(cbtn);acts.appendChild(obtn);m.appendChild(hd);m.appendChild(p);m.appendChild(acts);w.appendChild(bd);w.appendChild(m);D.body.appendChild(w);}}D.getElementById('tk-confirm-title').textContent=title;D.getElementById('tk-confirm-msg').textContent=msg;const okb=D.getElementById('tk-confirm-ok');okb.textContent=okLbl||'Confirm';confirmCb=cb;w.classList.remove('hidden');okb.focus();return 1n;}};let memOutbox=[];const loadBox=()=>{{try{{const r=localStorage.getItem('tk:__outbox');return r?JSON.parse(r):memOutbox;}}catch{{return memOutbox;}}}};const saveBox=b=>{{memOutbox=b;try{{localStorage.setItem('tk:__outbox',JSON.stringify(b));}}catch{{}}}};const nextKey=()=>{{let cid=lsGet('__cid');if(!cid){{cid=Math.random().toString(36).slice(2,10);lsSet('__cid',cid);}}const seq=(parseInt(lsGet('__seq')||'0',10)||0)+1;lsSet('__seq',String(seq));return cid+'-'+seq;}};const timedFetch=(u,opts)=>{{const ac=new AbortController();const t=setTimeout(()=>ac.abort(),60000);return fetch(u,Object.assign({{credentials:'same-origin',signal:ac.signal}},opts)).finally(()=>clearTimeout(t));}};const b64uToU8=s=>{{const t=String(s||'').replace(/-/g,'+').replace(/_/g,'/');const pad=t.length%4?'='.repeat(4-(t.length%4)):'';const raw=atob(t+pad),u=new Uint8Array(raw.length);for(let i=0;i<raw.length;i++)u[i]=raw.charCodeAt(i);return u;}};const u8ToB64u=ab=>{{if(!ab)return '';const u=ab instanceof Uint8Array?ab:new Uint8Array(ab);let s='';for(let i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}};const flushOutbox=async()=>{{if(flushing)return;if(typeof navigator!=='undefined'&&navigator.onLine===false)return;const box=loadBox();if(!box.length)return;flushing=true;clearTimeout(retryTimer);try{{while(box.length){{const it=box[0];try{{const hdrs={{'Content-Type':'application/x-www-form-urlencoded','X-Idempotency-Key':it.k}};const tok=csrf();if(tok)hdrs['X-CSRF-Token']=tok;const r=await timedFetch(it.u,{{method:'POST',headers:hdrs,body:it.b}});lastStatus=r.status;const txt=await r.text();if(r.status>=200&&r.status<300){{box.shift();saveBox(box);backoff=1000;if(it.cb)runStr(it.cb,txt);}}else if(r.status===401){{if(it.cb)runStr(it.cb,txt);break;}}else if(r.status>=400&&r.status<500&&r.status!==408&&r.status!==429){{box.shift();saveBox(box);if(it.cb)runStr(it.cb,txt);}}else{{if(it.cb)runStr(it.cb,txt);retryTimer=setTimeout(flushOutbox,backoff);backoff=Math.min(backoff*2,16000);break;}}}}catch{{lastStatus=0;if(it.cb)runStr(it.cb,'');retryTimer=setTimeout(flushOutbox,backoff);backoff=Math.min(backoff*2,16000);break;}}}}}}finally{{flushing=false;}}}};const env={{dom_set_text:(s,t)=>{{const e=q(s);if(e)e.textContent=rs(t);return 0n;}},dom_set_html:(s,h)=>{{const e=q(s);if(e)e.innerHTML=rs(h);return 0n;}},dom_patch_html:(s,h)=>morphHtml(q(s),rs(h)),dom_html_begin:()=>{{hbuf.length=0;return 0n;}},dom_html_push:s=>{{hbuf.push(rs(s));return BigInt(hbuf.length);}},dom_html_push_esc:s=>{{hbuf.push(escH(rs(s)));return BigInt(hbuf.length);}},dom_html_commit:s=>{{const e=q(s),out=hbuf.join('');hbuf.length=0;if(e)e.innerHTML=out;return BigInt(out.length);}},dom_html_patch:s=>{{const e=q(s),out=hbuf.join('');hbuf.length=0;return morphHtml(e,out);}},dom_append_text:(s,t)=>{{const e=q(s),txt=rs(t);if(!e)return 0n;const lc=e.lastChild;if(lc&&lc.nodeType===3)lc.nodeValue+=txt;else e.appendChild(D.createTextNode(txt));return BigInt(txt.length);}},dom_scroll_bottom:(s,near)=>{{const e=q(s);if(!e)return 0n;const isNear=(e.scrollHeight-e.scrollTop-e.clientHeight)<=120;if(near!==0n&&!isNear){{updateScrollWatch(e);return 0n;}}e.scrollTop=e.scrollHeight;updateScrollWatch(e);return 1n;}},dom_is_near_bottom:s=>{{const e=q(s);if(!e)return 1n;return (e.scrollHeight-e.scrollTop-e.clientHeight)<=120?1n:0n;}},dom_post_stream:(u,hj,b,oc,od)=>{{const url=rs(u),hdrRaw=rs(hj),body=rs(b),onChunk=rs(oc),onDone=rs(od);if(streamAc){{try{{streamAc.abort();}}catch{{}}streamAc=null;}}const ac=new AbortController();streamAc=ac;const hdrs={{'Content-Type':'application/json','Accept':'text/event-stream'}};const tok=csrf();if(tok)hdrs['X-CSRF-Token']=tok;if(hdrRaw){{try{{const extra=JSON.parse(hdrRaw);if(extra&&typeof extra==='object')for(const[k,v]of Object.entries(extra))hdrs[k]=String(v);}}catch{{}}}}(async()=>{{try{{const r=await fetch(url,{{method:'POST',credentials:'same-origin',headers:hdrs,body,signal:ac.signal}});lastStatus=r.status;if(!r.ok||!r.body){{const errTxt=await r.text().catch(()=>'');if(streamAc===ac)streamAc=null;if(onDone)runStr(onDone,'error:'+r.status+':'+errTxt);return;}}const rd=r.body.getReader(),td=new TextDecoder();let buf='',stopped=false;while(!stopped){{const{{done,value}}=await rd.read();if(value)buf+=td.decode(value,{{stream:true}}).replace(/\r\n/g,'\n');let idx;while((idx=buf.indexOf('\n\n'))!==-1){{const blk=buf.slice(0,idx);buf=buf.slice(idx+2);const dl=[];for(const ln of blk.split('\n'))if(ln.startsWith('data:'))dl.push(ln.slice(5).replace(/^ /,''));const payload=dl.join('\n');if(!payload)continue;if(payload==='[DONE]'){{stopped=true;try{{await rd.cancel();}}catch{{}}break;}}if(onChunk)runStr(onChunk,payload);}}if(done)break;}}if(streamAc===ac)streamAc=null;if(onDone)runStr(onDone,'ok');}}catch(err){{if(streamAc===ac)streamAc=null;if(onDone)runStr(onDone,(err&&err.name==='AbortError')?'aborted':('error:'+String((err&&err.message)||err)));}}}})();return 1n;}},dom_stream_abort:()=>{{if(!streamAc)return 0n;try{{streamAc.abort();}}catch{{}}streamAc=null;return 1n;}},dom_request_frame:cb=>{{const hn=rs(cb);if(!hn||rafSet.has(hn))return 0n;rafSet.add(hn);(typeof requestAnimationFrame==='function'?requestAnimationFrame:f=>setTimeout(f,16))(()=>{{rafSet.delete(hn);run(hn);}});return 1n;}},dom_set_theme:t=>applyTheme(rs(t))==='light'?1n:0n,dom_get_theme:()=>ws(D.documentElement.getAttribute('data-theme')||'dark'),dom_toast:(k,m,ms)=>pushToast(rs(k),rs(m),Number(ms)),dom_toast_pos:p=>{{toastPos=rs(p)==='top-right'?'top-right':'bottom-right';toastStack();return 0n;}},dom_confirm:(t,m,o,cb)=>showConfirm(rs(t),rs(m),rs(o),rs(cb)),dom_copy_text:t=>copyClip(rs(t))?1n:0n,dom_now_us:()=>BigInt(Math.round((typeof performance!=='undefined'?performance.now():Date.now())*1000)),dom_sse_open:(u,cb)=>{{const url=rs(u),hn=rs(cb);if(es){{try{{es.close();}}catch{{}}es=null;}}if(!url||(!url.startsWith('/')&&!/^https?:\/\//i.test(url))||typeof EventSource==='undefined')return 0n;es=new EventSource(url);const onEv=e=>runStr(hn,String(e.data||''));es.onmessage=onEv;es.addEventListener('update',onEv);es.addEventListener('note',onEv);return 1n;}},dom_sse_close:()=>{{if(es){{try{{es.close();}}catch{{}}es=null;}}return 0n;}},dom_set_timeout:(ms,cb)=>{{const hn=rs(cb),tid=++nextTid,d=Math.max(0,Number(ms));const h=setTimeout(()=>{{timers.delete(tid);run(hn);}},d);timers.set(tid,{{h,iv:false}});return BigInt(tid);}},dom_set_interval:(ms,cb)=>{{const hn=rs(cb),tid=++nextTid,d=Math.max(16,Number(ms));const h=setInterval(()=>run(hn),d);timers.set(tid,{{h,iv:true}});return BigInt(tid);}},dom_clear_timer:id=>{{const tid=Number(id),t=timers.get(tid);if(!t)return 0n;if(t.iv)clearInterval(t.h);else clearTimeout(t.h);timers.delete(tid);return 1n;}},dom_checked:s=>{{const e=q(s);return e&&e.checked?1n:0n;}},dom_set_checked:(s,v)=>{{const e=q(s);if(e)e.checked=v!==0n;return v!==0n?1n:0n;}},dom_event_key:()=>ws(evKey),dom_popover_open:(p,a,pl)=>openPop(rs(p),rs(a),rs(pl)),dom_popover_close:()=>closePop(),dom_file_bind:(s,cb)=>bindFiles(rs(s),rs(cb)),dom_upload:(s,u,cb)=>{{const sel=rs(s),url=rs(u),hn=rs(cb),files=fileMap.get(sel)||[];const fd=new FormData();for(const f of files)fd.append('file',f,f.name);const hdrs={{}};const tok=csrf();if(tok)hdrs['X-CSRF-Token']=tok;timedFetch(url,{{method:'POST',headers:hdrs,body:fd}}).then(async r=>{{lastStatus=r.status;const t=await r.text();runStr(hn,t);}}).catch(()=>{{lastStatus=0;runStr(hn,'');}});return BigInt(files.length);}},dom_download_text:(fn,mt,ct)=>{{const name=rs(fn),mime=rs(mt)||'text/plain;charset=utf-8',txt=rs(ct);try{{const b=new Blob([txt],{{type:mime}}),u=URL.createObjectURL(b),a=D.createElement('a');a.href=u;a.download=name||'export.txt';D.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),250);return BigInt(txt.length);}}catch{{return 0n;}}}},dom_dnd_bind:(s,cb)=>bindDnd(rs(s),rs(cb)),dom_set_attr:(s,a,v)=>{{const e=q(s),an=rs(a),av=rs(v),al=an.trim().toLowerCase();if(!e||al.startsWith('on'))return 0n;if((al==='href'||al==='src'||al==='action'||al==='formaction'||al==='xlink:href')&&/^\s*(javascript:|vbscript:|data:text\/html)/i.test(av))return 0n;e.setAttribute(an,av);return 0n;}},dom_set_value:(s,v)=>{{const e=q(s);if(e){{e.value=rs(v);if(e.tagName==='TEXTAREA'&&e.classList.contains('tk-chat-input')){{e.style.height='auto';e.style.height=Math.min(180,e.scrollHeight)+'px';}}}}return 0n;}},dom_value:s=>{{const e=q(s);return ws(e&&'value'in e?String(e.value):'');}},dom_add_class:(s,c)=>{{const e=q(s);if(e)e.classList.add(rs(c));return 0n;}},dom_remove_class:(s,c)=>{{const e=q(s);if(e)e.classList.remove(rs(c));return 0n;}},dom_set_class:(s,c,on)=>{{const e=q(s);if(e)e.classList.toggle(rs(c),on!==0n);return 0n;}},dom_set_visible:(s,v)=>{{const e=q(s);if(e)e.classList.toggle('hidden',v===0n);return 0n;}},dom_focus:s=>{{const e=q(s);if(e)e.focus();return 0n;}},dom_log:m=>{{console.log(rs(m));return 0n;}},dom_http_status:()=>BigInt(lastStatus),dom_is_online:()=>(typeof navigator==='undefined'||navigator.onLine!==false)?1n:0n,dom_storage_get:k=>ws(lsGet(rs(k))),dom_storage_set:(k,v)=>{{lsSet(rs(k),rs(v));return 0n;}},dom_queue_sync:(u,b,cb)=>{{const box=loadBox();if(box.length<100){{box.push({{k:nextKey(),u:rs(u),b:rs(b),cb:rs(cb)}});saveBox(box);}}flushOutbox();return BigInt(box.length);}},dom_sync_pending:()=>BigInt(loadBox().length),dom_sync_now:()=>{{flushOutbox();return BigInt(loadBox().length);}},dom_on:(s,ev,fn)=>{{const e=q(s),en=rs(ev),hn=rs(fn);if(!e)return 0n;if(en==='scroll'&&e.hasAttribute('data-vscroll-row-h')){{const syncVs=force=>{{const rh=Number(e.getAttribute('data-vscroll-row-h'))||34,tot=Number(e.getAttribute('data-vscroll-total'))||0,win=Number(e.getAttribute('data-vscroll-win'))||24;const top=Math.max(0,Math.min(Math.max(0,tot-win),Math.floor(e.scrollTop/rh)));const inn=e.querySelector('[data-vscroll-inner]');if(inn){{inn.style.paddingTop=(top*rh)+'px';inn.style.paddingBottom=(Math.max(0,tot-top-win)*rh)+'px';}}if(force||top!==e._tkLastTop){{e._tkLastTop=top;evId=String(top);evAct='vscroll';run(hn);}}}};syncVs(true);e.addEventListener('scroll',()=>syncVs(false),{{passive:true}});return 0n;}}e.addEventListener(en,x=>{{if(en==='submit')x.preventDefault();evKey=x&&typeof x.key==='string'?x.key:'';run(hn);}});return 0n;}},dom_on_delegate:(s,ev,fn)=>{{const e=q(s),en=rs(ev),hn=rs(fn);if(e)e.addEventListener(en,x=>{{const t=x.target&&x.target.closest?x.target.closest('[data-action],[data-id]'):null;if(!t||!e.contains(t))return;evAct=t.getAttribute('data-action')||'';evId=t.getAttribute('data-id')||'';if(en==='contextmenu'){{x.preventDefault();ctxX=x.clientX||0;ctxY=x.clientY||0;}}if(en==='click')evKey=x.shiftKey?'Shift':((x.ctrlKey||x.metaKey)?'Mod':'');else evKey=x&&typeof x.key==='string'?x.key:'';if(en==='submit')x.preventDefault();run(hn);}});return 0n;}},dom_event_action:()=>ws(evAct),dom_event_id:()=>ws(evId),dom_route:()=>ws(normRoute(location.hash)),dom_navigate:p=>{{const nr=normRoute(rs(p)),next='#'+nr,curBase=normRoute(location.hash).split('?')[0],nextBase=nr.split('?')[0];if(curBase===nextBase&&typeof history!=='undefined'&&history.replaceState){{if(location.hash!==next)history.replaceState(null,'',next);return 0n;}}if(location.hash!==next)location.hash=next;else run('on_route_change');return 0n;}},dom_store_put:(t,id,v)=>{{const tn=rs(t),m=getTbl(tn),om=sObjs[tn],k=rs(id),vs=rs(v);if(m.has(k)||m.size<100000){{m.set(k,vs);try{{om.set(k,JSON.parse(vs));}}catch{{om.set(k,null);}}saveTbl(tn);}}return BigInt(m.size);}},dom_store_get:(t,id)=>{{const tn=rs(t),k=rs(id),m=getTbl(tn);let v=m.get(k);if(v===undefined)return ws('');if(v===null){{const o=sObjs[tn].get(k);v=o!=null?JSON.stringify(o):'';m.set(k,v);}}return ws(v);}},dom_store_field:(t,id,f)=>{{const tn=rs(t),k=rs(id),fld=rs(f);if(fld==='id')return ws(k);const o=getObjs(tn).get(k);const v=o&&o[fld]!=null?o[fld]:'';return ws(typeof v==='object'?JSON.stringify(v):String(v));}},dom_store_del:(t,id)=>{{const tn=rs(t),m=getTbl(tn),k=rs(id);m.delete(k);sObjs[tn].delete(k);saveTbl(tn);return BigInt(m.size);}},dom_store_len:t=>BigInt(getTbl(rs(t)).size),dom_store_id_at:(t,i)=>{{const ks=getKeys(rs(t)),n=Number(i);return ws(n>=0&&n<ks.length?ks[n]:'');}},dom_store_view_id_at:(t,i)=>{{const tn=rs(t),ks=sViews[tn]||getKeys(tn),n=Number(i);return ws(n>=0&&n<ks.length?ks[n]:'');}},dom_store_clear:t=>{{const tn=rs(t);getTbl(tn).clear();sObjs[tn].clear();sKeys[tn]=null;sViews[tn]=null;sText[tn]=null;if(!isEph(tn))try{{localStorage.removeItem('tk:__tbl:'+tn);}}catch{{}}return 0n;}},dom_store_load_json:(t,j)=>{{const tn=rs(t),m=getTbl(tn),om=sObjs[tn];m.clear();om.clear();try{{const arr=JSON.parse(rs(j));if(Array.isArray(arr)){{const lim=Math.min(arr.length,100000);for(let i=0;i<lim;i++){{const o=arr[i];if(o&&typeof o==='object'&&o.id!=null){{const k=String(o.id);m.set(k,null);om.set(k,o);}}}}}}}}catch{{}}saveTbl(tn);return BigInt(m.size);}},dom_store_sort:(t,f,asc)=>{{const tn=rs(t),fld=rs(f),dir=asc!==0n?1:-1,om=getObjs(tn),ks=getKeys(tn),n=ks.length,isId=fld==='id';let allNum=true;const vals=new Array(n);for(let i=0;i<n;i++){{const k=ks[i];let raw=k;if(!isId){{const o=om.get(k);raw=o&&o[fld]!=null?o[fld]:'';}}if(typeof raw==='number'&&Number.isFinite(raw)){{vals[i]=raw;}}else{{const s=String(raw).trim(),nv=s!==''?Number(s):NaN;if(Number.isFinite(nv)){{vals[i]=nv;}}else{{allNum=false;vals[i]=s.toLowerCase();}}}}}}const idx=new Int32Array(n);for(let i=0;i<n;i++)idx[i]=i;if(allNum){{idx.sort((a,b)=>{{const d=vals[a]-vals[b];return d!==0?(d<0?-dir:dir):(a-b);}});}}else{{idx.sort((a,b)=>{{const va=vals[a],vb=vals[b],na=typeof va==='number',nb=typeof vb==='number';let c;if(na&&nb)c=va<vb?-1:(va>vb?1:0);else{{const sa=na?String(va):va,sb=nb?String(vb):vb;c=sa<sb?-1:(sa>sb?1:0);}}return c!==0?c*dir:(a-b);}});}}const nks=new Array(n);for(let i=0;i<n;i++)nks[i]=ks[idx[i]];sKeys[tn]=nks;sViews[tn]=null;return BigInt(n);}},dom_store_filter:(t,qStr,fStr)=>{{const tn=rs(t),qraw=rs(qStr).trim(),fs=rs(fStr),ks=getKeys(tn),om=sObjs[tn],m=getTbl(tn);const pairs=[];if(fs)for(const p of fs.split('&')){{const ix=p.indexOf('=');if(ix>0&&ix<p.length-1)pairs.push([p.slice(0,ix),p.slice(ix+1)]);}}const clauses=[];let hasText=false;if(qraw){{const re=/([a-zA-Z_][\w-]*)\s*(==|!=|~=|!~|>=|<=|>|<|=|:)\s*(?:"([^"]*)"|'([^']*)'|(\S+))|"([^"]*)"|'([^']*)'|(\S+)/g;let mt;while((mt=re.exec(qraw))!==null){{if(mt[1]){{const f=mt[1].toLowerCase(),op=mt[2],v=(mt[3]??mt[4]??mt[5]??'');let rx=null;if((op==='~='||op==='!~')&&v.length<=128){{try{{rx=new RegExp(v,'i');}}catch{{rx=/^\b$/;}}}}clauses.push({{f,op,vl:v.toLowerCase(),num:Number(v),rx}});}}else{{const tk=(mt[6]??mt[7]??mt[8]??'').toLowerCase();if(tk){{hasText=true;clauses.push({{f:'',op:'text',vl:tk}});}}}}}}}}if(!clauses.length&&!pairs.length){{sViews[tn]=ks;return BigInt(ks.length);}}let txtMap=null;if(hasText){{txtMap=sText[tn];if(!txtMap){{txtMap=new Map();for(let i=0;i<ks.length;i++){{const k=ks[i],o=om.get(k);let hay=k;if(o){{for(const fk in o){{const v=o[fk];if(v!=null)hay+=' '+v;}}}}else{{const rv=m.get(k);if(rv)hay+=' '+rv;}}txtMap.set(k,hay.toLowerCase());}}sText[tn]=txtMap;}}}}const fldRaw=(k,o,f)=>{{if(f==='id')return k;if(o){{if(o[f]!=null)return o[f];if(f==='service'&&o.name!=null)return o.name;if(f==='latency'&&o.p95!=null)return o.p95;}}return '';}};const out=[];for(let i=0;i<ks.length;i++){{const k=ks[i],o=om.get(k);let ok=true;for(let j=0;j<pairs.length;j++){{const rv=fldRaw(k,o,pairs[j][0]);if(String(rv)!==pairs[j][1]){{ok=false;break;}}}}if(!ok)continue;for(let j=0;j<clauses.length;j++){{const c=clauses[j];if(c.op==='text'){{const hay=txtMap.get(k)||'';if(hay.indexOf(c.vl)===-1){{ok=false;break;}}}}else if(c.op==='>'||c.op==='>='||c.op==='<'||c.op==='<='){{const rv=fldRaw(k,o,c.f),an=typeof rv==='number'?rv:(rv===''?NaN:Number(rv));if(Number.isNaN(an)||Number.isNaN(c.num)){{ok=false;break;}}if((c.op==='>'&&!(an>c.num))||(c.op==='>='&&!(an>=c.num))||(c.op==='<'&&!(an<c.num))||(c.op==='<='&&!(an<=c.num))){{ok=false;break;}}}}else{{const rv=fldRaw(k,o,c.f),av=typeof rv==='string'?rv:String(rv);if(c.op==='~='){{if(!c.rx||!c.rx.test(av)){{ok=false;break;}}}}else if(c.op==='!~'){{if(c.rx&&c.rx.test(av)){{ok=false;break;}}}}else{{const avl=av.toLowerCase();if(c.op==='=='||c.op==='='||c.op===':'){{if(avl!==c.vl){{ok=false;break;}}}}else if(c.op==='!='){{if(avl===c.vl){{ok=false;break;}}}}}}}}}}if(ok)out.push(k);}}sViews[tn]=out;return BigInt(out.length);}},dom_json_get:(j,k)=>{{const raw=rs(j),key=rs(k);try{{if(raw!==lastJ){{lastJ=raw;lastO=JSON.parse(raw);}}const v=lastO&&typeof lastO==='object'?lastO[key]:null;return ws(v==null?'':(typeof v==='object'?JSON.stringify(v):String(v)));}}catch{{return ws('');}}}},dom_fetch:(u,cb)=>{{const url=rs(u),hn=rs(cb);const g=(fgen[url]=(fgen[url]||0)+1);timedFetch(url,{{method:'GET'}}).then(async r=>{{if(fgen[url]!==g)return;lastStatus=r.status;const t=await r.text();if(fgen[url]!==g)return;runStr(hn,t);}}).catch(()=>{{if(fgen[url]!==g)return;lastStatus=0;runStr(hn,'');}});return 0n;}},dom_post:(u,b,cb)=>{{const url=rs(u),body=rs(b),hn=rs(cb);const hdrs={{'Content-Type':'application/x-www-form-urlencoded'}};const tok=csrf();if(tok)hdrs['X-CSRF-Token']=tok;timedFetch(url,{{method:'POST',headers:hdrs,body}}).then(async r=>{{lastStatus=r.status;const t=await r.text();runStr(hn,t);}}).catch(()=>{{lastStatus=0;runStr(hn,'');}});return 0n;}},dom_webauthn_supported:()=>(typeof PublicKeyCredential!=='undefined'&&typeof navigator!=='undefined'&&navigator.credentials&&typeof navigator.credentials.create==='function')?1n:0n,dom_webauthn_create:(o,cb)=>{{const os=rs(o),hn=rs(cb);if(typeof navigator==='undefined'||!navigator.credentials||!navigator.credentials.create){{runStr(hn,'{{"error":"NotSupportedError"}}');return 0n;}}let raw;try{{raw=JSON.parse(os);}}catch{{runStr(hn,'{{"error":"SyntaxError"}}');return 0n;}}const pk=Object.assign({{}},raw&&raw.publicKey?raw.publicKey:raw);if(typeof pk.challenge==='string')pk.challenge=b64uToU8(pk.challenge);if(pk.user&&typeof pk.user.id==='string')pk.user=Object.assign({{}},pk.user,{{id:b64uToU8(pk.user.id)}});if(Array.isArray(pk.excludeCredentials))pk.excludeCredentials=pk.excludeCredentials.map(c=>Object.assign({{}},c,{{id:typeof c.id==='string'?b64uToU8(c.id):c.id}}));navigator.credentials.create({{publicKey:pk}}).then(cred=>{{if(!cred){{runStr(hn,'{{"error":"AbortError"}}');return;}}const r=cred.response||{{}};const out={{id:cred.id||u8ToB64u(cred.rawId),rawId:u8ToB64u(cred.rawId),type:cred.type||'public-key',authenticatorAttachment:cred.authenticatorAttachment||'',response:{{clientDataJSON:u8ToB64u(r.clientDataJSON),attestationObject:u8ToB64u(r.attestationObject),transports:typeof r.getTransports==='function'?r.getTransports():[]}}}};runStr(hn,JSON.stringify(out));}}).catch(e=>{{runStr(hn,JSON.stringify({{error:(e&&e.name)||'Error',message:String((e&&e.message)||e)}}));}});return 1n;}},dom_webauthn_get:(o,cb)=>{{const os=rs(o),hn=rs(cb);if(typeof navigator==='undefined'||!navigator.credentials||!navigator.credentials.get){{runStr(hn,'{{"error":"NotSupportedError"}}');return 0n;}}let raw;try{{raw=JSON.parse(os);}}catch{{runStr(hn,'{{"error":"SyntaxError"}}');return 0n;}}const pk=Object.assign({{}},raw&&raw.publicKey?raw.publicKey:raw);if(typeof pk.challenge==='string')pk.challenge=b64uToU8(pk.challenge);if(Array.isArray(pk.allowCredentials))pk.allowCredentials=pk.allowCredentials.map(c=>Object.assign({{}},c,{{id:typeof c.id==='string'?b64uToU8(c.id):c.id}}));navigator.credentials.get({{publicKey:pk}}).then(cred=>{{if(!cred){{runStr(hn,'{{"error":"AbortError"}}');return;}}const r=cred.response||{{}};const out={{id:cred.id||u8ToB64u(cred.rawId),rawId:u8ToB64u(cred.rawId),type:cred.type||'public-key',authenticatorAttachment:cred.authenticatorAttachment||'',response:{{clientDataJSON:u8ToB64u(r.clientDataJSON),authenticatorData:u8ToB64u(r.authenticatorData),signature:u8ToB64u(r.signature),userHandle:r.userHandle?u8ToB64u(r.userHandle):''}}}};runStr(hn,JSON.stringify(out));}}).catch(e=>{{runStr(hn,JSON.stringify({{error:(e&&e.name)||'Error',message:String((e&&e.message)||e)}}));}});return 1n;}}}};const resp=await fetch("{safe_url}",{{credentials:'same-origin'}});const inst=WebAssembly.instantiateStreaming?(await WebAssembly.instantiateStreaming(resp,{{env}}).catch(async()=>(await WebAssembly.instantiate(await (await fetch("{safe_url}",{{credentials:'same-origin'}})).arrayBuffer(),{{env}})))).instance:(await WebAssembly.instantiate(await resp.arrayBuffer(),{{env}})).instance;ex=inst.exports;mem=ex.memory;alloc=ex.__tk_alloc;mark=ex.__tk_arena_mark;reset=ex.__tk_arena_reset;WA('online',()=>{{flushOutbox();run('on_connectivity_change');}});WA('offline',()=>{{run('on_connectivity_change');}});const hideTip=()=>{{if(chartTip)chartTip.classList.add('hidden');}};WA('hashchange',()=>{{closePop();hideTip();run('on_route_change');}});DA('click',e=>{{const sum=e.target&&e.target.closest?e.target.closest('details>summary'):null;if(sum&&sum.parentElement)sum.parentElement._tkUserToggled=true;const cp=e.target&&e.target.closest?e.target.closest('[data-copy-text],[data-copy-target]'):null;if(cp){{let txt=cp.getAttribute('data-copy-text')||'';const tgt=cp.getAttribute('data-copy-target');if(!txt&&tgt){{const el=D.querySelector(tgt);if(el)txt=el.textContent||'';}}if(txt&&copyClip(txt)){{cp.classList.add('copied');setTimeout(()=>cp.classList.remove('copied'),1600);}}}}const jb=e.target&&e.target.closest?e.target.closest('[data-jump-bottom]'):null;if(jb){{const sel=jb.getAttribute('data-jump-bottom')||'[data-scroll-watch]';const sc=D.querySelector(sel);if(sc){{sc.scrollTo({{top:sc.scrollHeight,behavior:'smooth'}});updateScrollWatch(sc);}}}}const gb=e.target&&e.target.closest?e.target.closest('[data-gpu-bench]'):null;if(gb&&W.TektiteGPU){{gb.disabled=true;W.TektiteGPU.bench(+gb.getAttribute('data-gpu-bench')||262144,gb.getAttribute('data-gpu-wgsl')||'').then(r=>{{gb.disabled=false;runStr(gb.getAttribute('data-gpu-cb')||'on_gpu_bench_done',JSON.stringify(r));}}).catch(()=>{{gb.disabled=false;}});}}}},true);DA('input',e=>{{const ta=e.target;if(ta&&ta.tagName==='TEXTAREA'&&ta.classList.contains('tk-chat-input')){{ta.style.height='auto';ta.style.height=Math.min(180,ta.scrollHeight)+'px';}}}});DA('scroll',e=>{{const t=e.target;if(!t||t.nodeType!==1)return;if(t.hasAttribute('data-scroll-watch'))updateScrollWatch(t);if(t.hasAttribute('data-sync-pre')){{const p=D.querySelector(t.getAttribute('data-sync-pre'));if(p){{p.scrollTop=t.scrollTop;p.scrollLeft=t.scrollLeft;}}}}}},true);DA('mousedown',e=>{{hideTip();if(activePop&&!activePop.contains(e.target)&&(!activeAnchor||!activeAnchor.contains(e.target)))closePop();const cr=e.target&&e.target.closest?e.target.closest('.tk-col-resizer'):null;if(cr){{e.preventDefault();e.stopPropagation();const th=cr.closest('th');if(!th)return;const sx=e.clientX,sw=th.getBoundingClientRect().width;cr.classList.add('resizing');const mv=ev=>{{const nw=Math.max(52,Math.min(520,Math.round(sw+(ev.clientX-sx))));th.style.width=nw+'px';th.style.minWidth=nw+'px';}};const up=()=>{{cr.classList.remove('resizing');W.removeEventListener('mousemove',mv);W.removeEventListener('mouseup',up);}};WA('mousemove',mv);WA('mouseup',up);return;}}const sg=e.target&&e.target.closest?e.target.closest('.tk-split-gutter'):null;if(sg){{e.preventDefault();const sp=sg.closest('.tk-splitter');if(!sp)return;const vert=sp.classList.contains('tk-splitter-v'),p1=sp.children[0];if(!p1)return;const sr=sp.getBoundingClientRect();sg.classList.add('dragging');const mv=ev=>{{const pct=vert?((ev.clientY-sr.top)/sr.height*100):((ev.clientX-sr.left)/sr.width*100);const cl=Math.max(18,Math.min(82,pct));p1.style.flexBasis=cl.toFixed(1)+'%';}};const up=()=>{{sg.classList.remove('dragging');W.removeEventListener('mousemove',mv);W.removeEventListener('mouseup',up);}};WA('mousemove',mv);WA('mouseup',up);}}}});DA('dblclick',e=>{{const sg=e.target&&e.target.closest?e.target.closest('.tk-split-gutter'):null;if(sg){{const sp=sg.closest('.tk-splitter');if(sp&&sp.children[0])sp.children[0].style.flexBasis='50%';}}}});DA('mousemove',e=>{{const el=e.target&&e.target.closest?e.target.closest('[data-chart-tip]'):null;const tip=ensureChartTip();if(!tip)return;if(!el){{tip.classList.add('hidden');return;}}tip.textContent=el.getAttribute('data-chart-tip')||'';tip.classList.remove('hidden');const w=tip.offsetWidth||110,h=tip.offsetHeight||28;const x=Math.min(W.innerWidth-w-10,Math.max(8,e.clientX+12));const y=Math.max(8,e.clientY-h-12);tip.style.left=Math.round(x)+'px';tip.style.top=Math.round(y)+'px';}});DA('mouseleave',hideTip);WA('scroll',hideTip,true);let lastW=W.innerWidth;WA('resize',()=>{{hideTip();if(W.innerWidth!==lastW){{lastW=W.innerWidth;closePop();}}}});WA('keydown',e=>{{if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing&&e.target&&e.target.hasAttribute&&e.target.hasAttribute('data-enter-action')){{e.preventDefault();const act=e.target.getAttribute('data-enter-action')||'';const btn=act?D.querySelector('[data-action="'+act+'"]'):null;if(btn&&!btn.disabled)btn.click();else if(isUserFn(act))run(act);return;}}if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'){{e.preventDefault();closePop();run('on_cmd_k');return;}}if(e.key==='Escape'){{if(activePop){{closePop();return;}}if(confirmCb){{closeConfirm();return;}}run('on_escape');return;}}if(e.key==='Tab'){{const ms=[...D.querySelectorAll('[aria-modal="true"]:not(.hidden)')];if(ms.length){{const top=ms[ms.length-1];const fs=[...top.querySelectorAll('button:not([disabled]),[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter(el=>el.offsetParent!==null);if(fs.length){{const first=fs[0],last=fs[fs.length-1];if(e.shiftKey&&(D.activeElement===first||!top.contains(D.activeElement))){{e.preventDefault();last.focus();}}else if(!e.shiftKey&&(D.activeElement===last||!top.contains(D.activeElement))){{e.preventDefault();first.focus();}}}}}}return;}}if(!e.metaKey&&!e.ctrlKey&&!e.altKey&&isUserFn('on_key')){{const ae=D.activeElement,tag=(ae&&ae.tagName)||'';if(tag!=='INPUT'&&tag!=='TEXTAREA'&&tag!=='SELECT'&&!(ae&&ae.isContentEditable)){{evKey=e.key;if(run('on_key')!==0n)e.preventDefault();}}}}}});run('mount');flushOutbox();const ng=typeof navigator!=='undefined'&&navigator.gpu;W.TektiteGPU={{supported:()=>!!ng,async init(){{const a=ng&&await ng.requestAdapter();return a?a.requestDevice():null;}},async dispatchWGSL(d,code,bufs,n,wg=64){{const pipe=d.createComputePipeline({{layout:'auto',compute:{{module:d.createShaderModule({{code}}),entryPoint:'main'}}}}),u=GPUBufferUsage,gb=bufs.map(b=>{{const g=d.createBuffer({{size:b.byteLength,usage:u.STORAGE|u.COPY_SRC|u.COPY_DST}});d.queue.writeBuffer(g,0,b);return g;}}),bg=d.createBindGroup({{layout:pipe.getBindGroupLayout(0),entries:gb.map((buffer,binding)=>({{binding,resource:{{buffer}}}}))}}),c=d.createCommandEncoder(),p=c.beginComputePass();p.setPipeline(pipe);p.setBindGroup(0,bg);p.dispatchWorkgroups(Math.ceil(n/wg));p.end();const rb=d.createBuffer({{size:bufs[0].byteLength,usage:u.COPY_DST|u.MAP_READ}});c.copyBufferToBuffer(gb[0],0,rb,0,bufs[0].byteLength);d.queue.submit([c.finish()]);await rb.mapAsync(GPUMapMode.READ);const out=new Float32Array(rb.getMappedRange().slice(0));rb.unmap();gb.forEach(g=>g.destroy());rb.destroy();return out;}},async bench(n=262144,code=''){{const o=new Float32Array(n);for(let i=0;i<n;i++)o[i]=i&1023;let t=performance.now(),s=0;for(let i=0;i<n;i++)s+=o[i]*2.5+1;const cm=Math.max(.01,performance.now()-t);let mode='cpu-fallback',adapter='CPU Float32',gm=0,parity='ok';if(ng&&code)try{{const d=await this.init();if(d){{adapter='WebGPU';t=performance.now();const out=await this.dispatchWGSL(d,code,[o],n);gm=Math.max(.01,performance.now()-t);mode='webgpu';let gs=0;for(let i=0;i<n;i++)gs+=out[i];if(Math.abs(gs-s)>1)parity='mismatch';}}}}catch{{}}return{{mode,adapter,n,cpu_ms:+cm.toFixed(2),gpu_ms:+gm.toFixed(2),parity}};}}}};const gp=D.getElementById('gpu-adapter-pill');if(gp)gp.textContent=ng?'WebGPU: Ready':'WebGPU: CPU fallback';}})();"#,
    )
}

/// Compact beveled Obsidian & Crimson interlocking Penrose prism SVG mark matching `docs/public/tektite.svg`.
/// Safe to inline in topbars or serve as `/favicon.svg`.
pub fn dom_brand_svg() -> String {
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="24" height="24" aria-hidden="true"><defs><linearGradient id="tk-obs" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#525866"/><stop offset="55%" stop-color="#262933"/><stop offset="100%" stop-color="#111218"/></linearGradient><linearGradient id="tk-red" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#ff6b6e"/><stop offset="45%" stop-color="#dc3639"/><stop offset="100%" stop-color="#8f1215"/></linearGradient></defs><polygon points="16,2 30,16 25,16 16,7 7,16 2,16" fill="url(#tk-obs)"/><polygon points="2,16 7,16 16,25 16,30" fill="#171920"/><polygon points="16,2 16,7 7,16 2,16" fill="#3a3f4d"/><polygon points="18,9 30,16 16,30 16,25 25,16 18,12" fill="url(#tk-red)"/><polygon points="18,9 18,14 9,23 6,20" fill="#a81b1e"/><line x1="16" y1="2" x2="2" y2="16" stroke="#8b95a3" stroke-width="0.9" stroke-linecap="round"/><line x1="25" y1="16" x2="16" y2="25" stroke="#ffa6a8" stroke-width="1" stroke-linecap="round"/><line x1="18" y1="11.5" x2="25" y2="16" stroke="#ff9ea0" stroke-width="0.9" stroke-linecap="round"/></svg>"##.to_string()
}

/// Curated, zero-dependency, CSP-safe (`style-src 'self'`) Obsidian & Crimson design system stylesheet
/// for Tektite full-stack WASM/HTML webapps. Supports Dark (Satin Obsidian) & Light (Warm Pumice) themes,
/// AppShell (topbar + sticky sidebar + balanced main), buttons, inputs, filter chips, sortable DataTable,
/// inline row edit, key-value lists, dropdown menu, modal dialog, empty states, and reduced-motion hygiene.
pub fn dom_ui_css() -> String {
    r##":root,[data-theme="dark"]{
color-scheme:dark;
--tk-bg:#0b0b0e;
--tk-shell:#111217;
--tk-surface:#16181f;
--tk-surface-2:#1e2029;
--tk-surface-3:#272a36;
--tk-border:#262934;
--tk-border-hi:#3a3e4f;
--tk-specular:rgba(255,255,255,.045);
--tk-crest:#686e7e;
--tk-shadow:rgba(0,0,0,.42);
--tk-shadow-lg:rgba(0,0,0,.62);
--tk-fg:#f3f4f6;
--tk-muted:#9ca3b4;
--tk-subtle:#838a9c;
--tk-accent:#c82328;
--tk-accent-hi:#b01c21;
--tk-accent-lo:#941519;
--tk-accent-soft:rgba(220,54,57,.14);
--tk-accent-bd:#7f1d20;
--tk-accent-fg:#ffb4b6;
--tk-ok-bg:#0a2518;
--tk-ok-bd:#166534;
--tk-ok-fg:#86efac;
--tk-warn-bg:#291b06;
--tk-warn-bd:#854d0e;
--tk-warn-fg:#fde047;
--tk-info-bg:#092130;
--tk-info-bd:#0e7490;
--tk-info-fg:#7dd3fc;
--tk-admin-bg:#241033;
--tk-admin-bd:#6b21a8;
--tk-admin-fg:#e9d5ff;
--tk-err-bg:#2b0d11;
--tk-err-bd:#88131d;
--tk-err-fg:#fca5a5;
--tk-ease:cubic-bezier(0.16,1,0.3,1);
}
[data-theme="light"]{
color-scheme:light;
--tk-bg:#f4f3ef;
--tk-shell:#faf9f6;
--tk-surface:#ffffff;
--tk-surface-2:#eeece6;
--tk-surface-3:#e3e0d7;
--tk-border:#dcd8ce;
--tk-border-hi:#c3beb1;
--tk-specular:rgba(255,255,255,.85);
--tk-crest:#9a9ea8;
--tk-shadow:rgba(15,16,22,.06);
--tk-shadow-lg:rgba(15,16,22,.16);
--tk-fg:#14151a;
--tk-muted:#525663;
--tk-subtle:#646876;
--tk-accent:#c42327;
--tk-accent-hi:#a61b1f;
--tk-accent-lo:#8c1518;
--tk-accent-soft:rgba(196,35,39,.10);
--tk-accent-bd:#e29a9c;
--tk-accent-fg:#99181b;
--tk-ok-bg:#eafaf0;
--tk-ok-bd:#86efac;
--tk-ok-fg:#166534;
--tk-warn-bg:#fef7e0;
--tk-warn-bd:#facc15;
--tk-warn-fg:#854d0e;
--tk-info-bg:#e6f6fe;
--tk-info-bd:#7dd3fc;
--tk-info-fg:#075985;
--tk-admin-bg:#f5ecff;
--tk-admin-bd:#d8b4fe;
--tk-admin-fg:#6b21a8;
--tk-err-bg:#fef0f1;
--tk-err-bd:#fca5a5;
--tk-err-fg:#991b1b;
}
*,*::before,*::after{box-sizing:border-box}
::selection{background:var(--tk-accent);color:#fff}
html{scrollbar-color:var(--tk-border-hi) transparent;scrollbar-width:thin}
body{
margin:0;
min-height:100vh;
display:flex;
flex-direction:column;
background:var(--tk-bg);
color:var(--tk-fg);
font-family:system-ui,-apple-system,'Segoe UI',Inter,Roboto,sans-serif;
font-size:14px;
line-height:1.5;
-webkit-font-smoothing:antialiased;
text-rendering:optimizeLegibility;
}
a,button,input,select{font-family:inherit}
button:focus-visible,input:focus-visible,select:focus-visible,a:focus-visible{
outline:2px solid var(--tk-accent-hi);
outline-offset:2px;
}
code,pre,.tk-mono{font-family:ui-monospace,'SFMono-Regular','JetBrains Mono',Menlo,Consolas,monospace}
.hidden{display:none !important}
.tk-topbar{
position:sticky;top:0;z-index:30;
height:56px;padding:0 22px;
background:var(--tk-shell);
border-bottom:1px solid var(--tk-border);
display:flex;align-items:center;justify-content:space-between;gap:12px;
}
.tk-topbar::after{
content:"";position:absolute;inset:0 0 auto 0;height:1px;pointer-events:none;
background:linear-gradient(90deg,var(--tk-accent) 0%,var(--tk-crest) 32%,transparent 76%);
}
.tk-top-left{display:flex;align-items:center;gap:10px;min-width:0}
.tk-brand{
display:inline-flex;align-items:center;gap:9px;
font-weight:700;font-size:15px;letter-spacing:-0.02em;color:var(--tk-fg);
text-decoration:none;white-space:nowrap;
}
.tk-brand svg{width:22px;height:22px;flex-shrink:0}
.tk-sep{color:var(--tk-border-hi);user-select:none}
.tk-crumb{color:var(--tk-muted);font-size:13.5px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tk-top-right{display:flex;align-items:center;gap:8px;flex-shrink:0}
.tk-tag{
display:inline-flex;align-items:center;gap:5px;white-space:nowrap;
padding:2px 9px;border-radius:999px;
font-size:12px;font-weight:600;line-height:1.4;
border:1px solid var(--tk-border-hi);
background:var(--tk-surface-2);color:var(--tk-fg);
}
.tk-tag-open{background:var(--tk-info-bg);border-color:var(--tk-info-bd);color:var(--tk-info-fg)}
.tk-tag-done{background:var(--tk-ok-bg);border-color:var(--tk-ok-bd);color:var(--tk-ok-fg)}
.tk-pill{
display:inline-flex;align-items:center;gap:6px;
height:30px;padding:0 11px;border-radius:999px;
font-size:12px;font-weight:600;font-variant-numeric:tabular-nums;
background:var(--tk-surface-2);border:1px solid var(--tk-border-hi);color:var(--tk-fg);
cursor:pointer;transition:border-color 150ms var(--tk-ease),background 150ms var(--tk-ease);
}
.tk-pill:hover{border-color:var(--tk-subtle);background:var(--tk-surface-3)}
.tk-pill-static{cursor:default}
.tk-pill-ok{background:var(--tk-ok-bg);border-color:var(--tk-ok-bd);color:var(--tk-ok-fg)}
.tk-pill-warn{background:var(--tk-warn-bg);border-color:var(--tk-warn-bd);color:var(--tk-warn-fg)}
.tk-pill-sync{background:var(--tk-info-bg);border-color:var(--tk-info-bd);color:var(--tk-info-fg)}
.tk-pill-user{background:var(--tk-accent-soft);border-color:var(--tk-accent-bd);color:var(--tk-accent-fg)}
.tk-pill-bob{background:var(--tk-info-bg);border-color:var(--tk-info-bd);color:var(--tk-info-fg)}
.tk-pill-admin{background:var(--tk-admin-bg);border-color:var(--tk-admin-bd);color:var(--tk-admin-fg)}
.tk-btn{
display:inline-flex;align-items:center;justify-content:center;gap:6px;
height:34px;padding:0 13px;border-radius:8px;
font-size:13px;font-weight:600;line-height:1;
border:1px solid transparent;cursor:pointer;white-space:nowrap;
transition:background 140ms var(--tk-ease),border-color 140ms var(--tk-ease),transform 100ms var(--tk-ease);
}
.tk-btn:active{transform:translateY(1px)}
.tk-btn-sm{height:28px;padding:0 9px;font-size:12px;border-radius:7px}
.tk-btn-lg{height:38px;padding:0 16px;font-size:13.5px}
.tk-btn-icon{width:34px;padding:0}
.tk-btn-primary{
background:var(--tk-accent);color:#fff;
box-shadow:inset 0 1px 0 rgba(255,255,255,.18),0 1px 2px var(--tk-shadow);
}
.tk-btn-primary:hover{background:var(--tk-accent-hi)}
.tk-btn-primary:active{background:var(--tk-accent-lo)}
.tk-btn-secondary{
background:var(--tk-surface-2);border-color:var(--tk-border-hi);color:var(--tk-fg);
box-shadow:inset 0 1px 0 var(--tk-specular);
}
.tk-btn-secondary:hover{background:var(--tk-surface-3);border-color:var(--tk-subtle)}
.tk-btn-danger{
background:var(--tk-err-bg);border-color:var(--tk-err-bd);color:var(--tk-err-fg);
}
.tk-btn-danger:hover{background:var(--tk-accent-lo);border-color:var(--tk-accent);color:#fff}
.tk-btn-ghost{background:transparent;color:var(--tk-muted);padding:0 8px}
.tk-btn-ghost:hover{background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-user-trigger{
display:inline-flex;align-items:center;gap:8px;
height:34px;padding:2px 10px 2px 3px;border-radius:999px;
background:var(--tk-surface-2);border:1px solid var(--tk-border-hi);
color:var(--tk-fg);cursor:pointer;font-size:13px;font-weight:600;
transition:background 140ms var(--tk-ease),border-color 140ms var(--tk-ease);
}
.tk-user-trigger:hover{background:var(--tk-surface-3);border-color:var(--tk-subtle)}
.tk-avatar{
width:26px;height:26px;border-radius:999px;
background:var(--tk-accent-soft);border:1px solid var(--tk-accent-bd);color:var(--tk-accent-fg);
display:inline-flex;align-items:center;justify-content:center;
font-size:11px;font-weight:700;letter-spacing:.02em;
}
.tk-avatar-bob{background:var(--tk-info-bg);border-color:var(--tk-info-bd);color:var(--tk-info-fg)}
.tk-avatar-admin{background:var(--tk-admin-bg);border-color:var(--tk-admin-bd);color:var(--tk-admin-fg)}
.tk-role-tag{font-size:12px;font-weight:600;padding:1px 7px;border-radius:999px;border:1px solid var(--tk-border-hi)}
.tk-dropdown{
position:fixed;top:62px;right:22px;z-index:60;width:276px;
background:var(--tk-surface);border:1px solid var(--tk-border-hi);
border-radius:12px;padding:6px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 20px 48px var(--tk-shadow-lg);
animation:tk-pop 160ms var(--tk-ease);
}
.tk-dd-head{padding:10px 10px 9px;border-bottom:1px solid var(--tk-border);margin-bottom:4px}
.tk-dd-name{font-size:13.5px;font-weight:700;color:var(--tk-fg)}
.tk-dd-sub{font-size:12px;color:var(--tk-muted);margin-top:2px;word-break:break-word}
.tk-dd-item{
width:100%;display:flex;align-items:center;gap:9px;
padding:8px 10px;border:0;border-radius:8px;background:transparent;
color:var(--tk-fg);font-size:13px;font-weight:500;text-align:left;cursor:pointer;
transition:background 120ms var(--tk-ease);
}
.tk-dd-item:hover{background:var(--tk-surface-2)}
.tk-dd-item svg{width:15px;height:15px;color:var(--tk-muted);flex-shrink:0}
.tk-dd-sep{height:1px;background:var(--tk-border);margin:5px 4px}
.tk-dd-danger{color:var(--tk-err-fg)}
.tk-dd-danger svg{color:var(--tk-err-fg)}
.tk-dd-danger:hover{background:var(--tk-err-bg)}
.tk-layout{flex:1;display:grid;grid-template-columns:244px minmax(0,1fr);min-height:0}
.tk-sidebar{
position:sticky;top:56px;height:calc(100vh - 56px);
background:var(--tk-shell);border-right:1px solid var(--tk-border);
padding:16px 12px;display:flex;flex-direction:column;justify-content:space-between;gap:16px;
overflow-y:auto;
}
.tk-nav-list{display:flex;flex-direction:column;gap:4px}
.tk-nav-btn{
width:100%;display:flex;align-items:center;justify-content:space-between;gap:8px;
padding:9px 11px;border-radius:8px;border:1px solid transparent;
background:transparent;color:var(--tk-muted);
font-size:13.5px;font-weight:500;cursor:pointer;text-align:left;
transition:background 140ms var(--tk-ease),color 140ms var(--tk-ease),border-color 140ms var(--tk-ease);
}
.tk-nav-btn:hover{background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-nav-btn.active{
background:var(--tk-accent-soft);border-color:var(--tk-accent-bd);
color:var(--tk-accent-fg);font-weight:600;
}
.tk-nav-btn-l{display:inline-flex;align-items:center;gap:9px;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tk-nav-btn svg{width:16px;height:16px;flex-shrink:0}
.tk-nav-count{
flex-shrink:0;font-size:11.5px;font-variant-numeric:tabular-nums;
padding:1px 7px;border-radius:999px;
background:var(--tk-surface-2);color:var(--tk-muted);
}
.tk-nav-btn.active .tk-nav-count{background:var(--tk-accent);color:#fff}
.tk-side-foot{
padding:12px 13px;border-radius:10px;
background:var(--tk-surface);border:1px solid var(--tk-border);
font-size:12px;color:var(--tk-muted);line-height:1.55;
}
.tk-side-foot strong{display:block;color:var(--tk-fg);font-weight:600;margin-bottom:4px}
.tk-side-foot code{font-size:12px;color:var(--tk-fg)}
.tk-main{padding:18px 22px;max-width:1440px;width:100%;min-width:0;margin:0 auto}
.tk-center{flex:1;display:grid;place-items:center;padding:32px 18px}
.tk-page-head{
display:flex;justify-content:space-between;align-items:flex-end;
gap:14px;flex-wrap:wrap;margin-bottom:14px;
}
.tk-page-head h1{
margin:0;font-size:22px;font-weight:700;letter-spacing:-0.025em;
line-height:1.25;color:var(--tk-fg);text-wrap:balance;
}
.tk-page-head p{margin:5px 0 0;font-size:13.5px;color:var(--tk-muted);max-width:66ch}
.tk-toast{
margin-bottom:18px;padding:10px 14px;border-radius:10px;
font-size:13px;font-weight:500;line-height:1.45;
background:var(--tk-surface);border:1px solid var(--tk-border-hi);color:var(--tk-muted);
transition:background 160ms var(--tk-ease),border-color 160ms var(--tk-ease),color 160ms var(--tk-ease);
}
.tk-toast:empty{display:none}
.tk-toast.ok{background:var(--tk-ok-bg);border-color:var(--tk-ok-bd);color:var(--tk-ok-fg)}
.tk-toast.warn{background:var(--tk-warn-bg);border-color:var(--tk-warn-bd);color:var(--tk-warn-fg)}
.tk-toast.err{background:var(--tk-err-bg);border-color:var(--tk-err-bd);color:var(--tk-err-fg)}
.tk-panel{
position:relative;
background:var(--tk-surface);border:1px solid var(--tk-border);
border-radius:12px;padding:16px 18px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 10px 28px var(--tk-shadow);
}
.tk-card-narrow{width:min(540px,100%)}
.tk-composer{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.tk-input{
flex:1;min-width:180px;height:36px;padding:0 12px;border-radius:8px;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);
font-size:13.5px;caret-color:var(--tk-accent-hi);
transition:border-color 140ms var(--tk-ease),box-shadow 140ms var(--tk-ease);
}
.tk-input:hover{border-color:var(--tk-subtle)}
.tk-input:focus{border-color:var(--tk-accent-hi);box-shadow:0 0 0 3px var(--tk-accent-soft);outline:none}
.tk-input::placeholder{color:var(--tk-subtle)}
.tk-input-sm{height:32px;font-size:13px}
.tk-search{max-width:280px}
.tk-toolbar{
display:flex;align-items:center;justify-content:space-between;
gap:10px;flex-wrap:wrap;margin-bottom:14px;
}
.tk-filter-group{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.tk-chip{
height:28px;padding:0 11px;border-radius:999px;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-muted);
font-size:12px;font-weight:600;cursor:pointer;
transition:background 140ms var(--tk-ease),border-color 140ms var(--tk-ease),color 140ms var(--tk-ease);
}
.tk-chip:hover{color:var(--tk-fg);border-color:var(--tk-subtle);background:var(--tk-surface-2)}
.tk-chip.active{background:var(--tk-accent-soft);border-color:var(--tk-accent-bd);color:var(--tk-accent-fg)}
.tk-dt-shell{
border:1px solid var(--tk-border-hi);border-radius:12px;overflow:hidden;
background:var(--tk-surface);box-shadow:inset 0 1px 0 var(--tk-specular),0 12px 32px var(--tk-shadow);
}
.tk-dt-bar{
display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
padding:10px 14px;background:var(--tk-shell);border-bottom:1px solid var(--tk-border);
}
.tk-dt-bar-l,.tk-dt-bar-r{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.tk-dt-bar .tk-seg-btn{height:26px;padding:0 9px;font-size:11.5px}
.tk-dt-search-wrap{position:relative;display:inline-flex;align-items:center;width:280px;max-width:100%}
.tk-dt-search-wrap .tk-input{width:100%;min-width:0;height:32px;padding:0 54px 0 30px;font-size:12.5px}
.tk-dt-search-wrap .tk-icon-l{left:9px}
.tk-dt-search-r{position:absolute;right:6px;display:inline-flex;align-items:center;gap:4px}
.tk-dt-qbtn{
width:20px;height:20px;padding:0;border:1px solid var(--tk-border-hi);border-radius:5px;
background:var(--tk-surface-2);color:var(--tk-muted);font-size:11px;font-weight:700;cursor:pointer;
display:grid;place-items:center;
}
.tk-dt-qbtn:hover{color:var(--tk-fg);border-color:var(--tk-subtle)}
.tk-qhelp-pop{width:308px;padding:8px;display:flex;flex-direction:column;gap:3px}
.tk-qhelp-btn{
width:100%;display:flex;align-items:center;justify-content:space-between;gap:8px;
padding:6px 8px;border:0;border-radius:7px;background:transparent;color:var(--tk-fg);
font-size:12px;cursor:pointer;text-align:left;
}
.tk-qhelp-btn:hover{background:var(--tk-surface-2)}
.tk-qhelp-btn code{font-size:11.5px;color:var(--tk-accent-fg)}
.tk-qhelp-btn span{font-size:11px;color:var(--tk-muted)}
.tk-bulk-dock{
position:fixed;bottom:22px;left:50%;transform:translateX(-50%);z-index:55;
display:inline-flex;align-items:center;gap:10px;flex-wrap:wrap;
padding:7px 10px 7px 14px;border-radius:999px;
background:var(--tk-surface-2);border:1px solid var(--tk-accent-bd);
box-shadow:inset 0 1px 0 var(--tk-specular),0 18px 48px var(--tk-shadow-lg);
color:var(--tk-fg);font-size:13px;font-weight:600;
animation:tk-dock-in 180ms var(--tk-ease);
}
.tk-bulk-dock-cnt{
display:inline-flex;align-items:center;gap:6px;font-variant-numeric:tabular-nums;
color:var(--tk-accent-fg);padding-right:4px;
}
.tk-bulk-dock-sep{width:1px;height:18px;background:var(--tk-border-hi)}
@keyframes tk-dock-in{from{opacity:0;transform:translate(-50%,10px) scale(.97)}to{opacity:1;transform:translate(-50%,0) scale(1)}}
.tk-dt-shell .tk-bulk-bar{
margin:0;border:0;border-bottom:1px solid var(--tk-accent-bd);border-radius:0;padding:8px 14px;
}
.tk-dt-scroll{overflow:auto;max-height:520px;-webkit-overflow-scrolling:touch;background:var(--tk-bg)}
.tk-dt-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border:1px solid var(--tk-border);border-radius:10px}
table.tk-dt{width:100%;min-width:680px;border-collapse:separate;border-spacing:0;font-size:13px;background:var(--tk-bg)}
table.tk-dt th{
position:sticky;top:0;z-index:4;
text-align:left;padding:9px 12px;
font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;
color:var(--tk-muted);background:var(--tk-surface-2);
border-bottom:1px solid var(--tk-border-hi);white-space:nowrap;user-select:none;
}
table.tk-dt th.col-num,table.tk-dt td.col-num{text-align:right}
table.tk-dt th.col-acts{text-align:right}
table.tk-dt th button{
background:transparent;border:0;color:inherit;font:inherit;
letter-spacing:inherit;text-transform:inherit;cursor:pointer;padding:0;
display:inline-flex;align-items:center;gap:5px;
}
table.tk-dt th.col-num button{margin-left:auto}
table.tk-dt th button:hover{color:var(--tk-fg)}
.tk-sort-ico{display:inline-flex;color:var(--tk-subtle);opacity:.65;transition:color 120ms var(--tk-ease),opacity 120ms var(--tk-ease)}
.tk-sort-ico.active{color:var(--tk-accent-fg);opacity:1}
table.tk-dt td{
padding:9px 12px;border-bottom:1px solid var(--tk-border);
vertical-align:middle;
}
table.tk-dt.tk-dt-compact td{padding:5px 12px;font-size:12.5px}
table.tk-dt.tk-dt-compact th{padding:7px 12px}
table.tk-dt.tk-dt-cozy td{padding:13px 14px;font-size:13.5px}
table.tk-dt tr:last-child td{border-bottom:0}
table.tk-dt tbody tr{transition:background 100ms var(--tk-ease)}
table.tk-dt tbody tr.row-alt{background:rgba(255,255,255,.014)}
[data-theme="light"] table.tk-dt tbody tr.row-alt{background:rgba(20,21,26,.02)}
table.tk-dt tbody tr:hover{background:var(--tk-surface)}
table.tk-dt tbody tr.row-selected{background:var(--tk-accent-soft)}
table.tk-dt tbody tr.row-selected:hover{background:rgba(220,54,57,.2)}
table.tk-dt tbody tr.row-active td:first-child{box-shadow:inset 2px 0 0 var(--tk-accent)}
table.tk-dt tbody tr.row-active{background:var(--tk-surface-2)}
table.tk-dt tbody tr.row-editing{background:var(--tk-accent-soft)}
.col-chk{width:34px;padding-right:4px !important}
.col-id{
font-family:ui-monospace,'SFMono-Regular','JetBrains Mono',Menlo,monospace;
font-size:12px;color:var(--tk-muted);font-variant-numeric:tabular-nums;width:54px;white-space:nowrap;
}
.col-num{
font-family:ui-monospace,'SFMono-Regular','JetBrains Mono',Menlo,monospace;
font-size:12px;color:var(--tk-fg);font-variant-numeric:tabular-nums;white-space:nowrap;width:100px;
}
.col-owner{width:100px}
.col-status{width:88px}
.col-acts{width:168px;text-align:right;white-space:nowrap}
.tk-row-acts{display:inline-flex;align-items:center;justify-content:flex-end;gap:4px;opacity:.76;transition:opacity 120ms var(--tk-ease)}
table.tk-dt tbody tr:hover .tk-row-acts,table.tk-dt tbody tr.row-active .tk-row-acts,table.tk-dt tbody tr:focus-within .tk-row-acts{opacity:1}
.tk-exp-btn{
display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;
padding:0;margin-right:6px;border:0;border-radius:5px;background:transparent;color:var(--tk-muted);cursor:pointer;
transition:background 120ms var(--tk-ease),color 120ms var(--tk-ease);
}
.tk-exp-btn:hover{background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-exp-btn svg{transition:transform 140ms var(--tk-ease)}
.tk-exp-btn.open svg{transform:rotate(90deg);color:var(--tk-accent-fg)}
.tk-lat-wrap{display:inline-flex;align-items:center;justify-content:flex-end;gap:8px}
.tk-lat-bar{width:38px;height:4px;border-radius:999px;background:var(--tk-surface-2);overflow:hidden;flex-shrink:0}
.tk-lat-fill{display:block;height:100%;border-radius:999px}
.tk-lat-fill.ok{background:var(--tk-ok-fg)}
.tk-lat-fill.warn{background:var(--tk-warn-fg)}
.tk-lat-fill.err{background:var(--tk-err-fg)}
.tk-lat-fill.w-20{width:20%}.tk-lat-fill.w-40{width:40%}.tk-lat-fill.w-60{width:60%}.tk-lat-fill.w-80{width:80%}.tk-lat-fill.w-100{width:100%}
.tk-dt-detail-grid{
display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;
padding:2px 4px;
}
.tk-dt-detail-item{display:flex;flex-direction:column;gap:2px}
.tk-dt-detail-item span{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--tk-subtle)}
.tk-dt-detail-item strong{font-size:12.5px;font-weight:600;color:var(--tk-fg);font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;font-variant-numeric:tabular-nums}
.tk-dt-status{
display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
padding:10px 14px;background:var(--tk-shell);border-top:1px solid var(--tk-border);
font-size:12px;color:var(--tk-muted);font-variant-numeric:tabular-nums;
}
.tk-dt-status .tk-pager{margin-top:0;width:100%}
.tk-kbd-hints{display:inline-flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:11.5px;color:var(--tk-subtle)}
.tk-kbd-hint{display:inline-flex;align-items:center;gap:4px}
.tk-col-pop{width:210px;padding:8px;display:flex;flex-direction:column;gap:4px}
.tk-col-opt{
display:flex;align-items:center;gap:8px;padding:6px 8px;border-radius:7px;
font-size:12.5px;color:var(--tk-fg);cursor:pointer;
}
.tk-col-opt:hover{background:var(--tk-surface-2)}
.note-done .cell-txt{text-decoration:line-through;color:var(--tk-muted)}
.cell-txt{color:var(--tk-fg);word-break:break-word;font-weight:500}
.tk-cell-main{display:inline-flex;align-items:center;white-space:nowrap}
.tk-edit-input{
width:100%;height:30px;padding:0 10px;border-radius:6px;
border:1px solid var(--tk-accent-hi);background:var(--tk-surface);color:var(--tk-fg);
font-size:13px;caret-color:var(--tk-accent-hi);
}
.tk-dt-foot{
display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
margin-top:12px;font-size:12px;color:var(--tk-muted);font-variant-numeric:tabular-nums;
}
.tk-empty{
padding:36px 24px;text-align:center;color:var(--tk-muted);
display:flex;flex-direction:column;align-items:center;gap:8px;
}
.tk-empty strong{color:var(--tk-fg);font-size:14.5px;font-weight:650}
.tk-empty p{margin:0;font-size:13px;color:var(--tk-muted);max-width:44ch}
.tk-empty-acts{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:8px}
.tk-kv-list{
display:flex;flex-direction:column;
border:1px solid var(--tk-border);border-radius:10px;overflow:hidden;background:var(--tk-bg);
}
.tk-kv-row{
display:flex;justify-content:space-between;align-items:center;gap:12px;
padding:12px 16px;border-bottom:1px solid var(--tk-border);font-size:13.5px;
}
.tk-kv-row:last-child{border-bottom:0}
.tk-kv-k{color:var(--tk-muted)}
.tk-kv-v{color:var(--tk-fg);font-weight:600;font-variant-numeric:tabular-nums;text-align:right}
.tk-danger-panel{border-color:var(--tk-err-bd);background:var(--tk-surface)}
.tk-danger-row{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
.tk-danger-copy h2{margin:0 0 4px;font-size:15px;font-weight:650;color:var(--tk-err-fg)}
.tk-danger-copy p{margin:0;font-size:13px;color:var(--tk-muted);max-width:58ch}
.tk-counter-row{
display:flex;align-items:center;justify-content:space-between;gap:12px;
padding:16px 18px;border-radius:10px;
background:var(--tk-bg);border:1px solid var(--tk-border);margin-bottom:14px;
}
.tk-counter-val{
font-size:36px;font-weight:700;letter-spacing:-0.03em;
font-variant-numeric:tabular-nums;min-width:64px;text-align:center;color:var(--tk-fg);
}
.tk-btn-group{display:flex;gap:8px;align-items:center}
.tk-code-box{
margin:0;background:var(--tk-bg);border:1px solid var(--tk-border);border-radius:9px;
padding:12px 14px;font-size:12.5px;color:var(--tk-info-fg);overflow:auto;
}
.tk-section-bar{
display:flex;align-items:center;justify-content:space-between;gap:10px;margin:18px 0 8px;
}
.tk-section-bar span{font-size:12.5px;font-weight:600;color:var(--tk-muted)}
.tk-modal-wrap{position:fixed;inset:0;z-index:70;display:grid;place-items:center;padding:16px}
.tk-backdrop{position:absolute;inset:0;background:rgba(6,6,10,.72);backdrop-filter:blur(6px)}
.tk-modal{
position:relative;z-index:1;width:min(448px,100%);
background:var(--tk-surface);border:1px solid var(--tk-border-hi);
border-radius:14px;padding:22px 24px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 24px 64px var(--tk-shadow-lg);
animation:tk-pop 180ms var(--tk-ease);
}
.tk-modal-hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px}
.tk-modal-hd h2{margin:0;font-size:17px;font-weight:700;letter-spacing:-0.015em;color:var(--tk-fg)}
.tk-modal-sub{margin:0 0 16px;font-size:13px;color:var(--tk-muted)}
.tk-presets{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:14px}
.tk-field{display:flex;flex-direction:column;gap:5px;margin-bottom:12px}
.tk-field label{font-size:12px;font-weight:600;color:var(--tk-muted)}
.tk-field .tk-input,.tk-field .tk-select{flex:none;width:100%;height:38px}
.tk-field .tk-input-group .tk-input{flex:1;width:auto;height:38px}
.tk-field .tk-num-wrap .tk-input{flex:none;width:68px;height:36px}
.tk-modal-hint{font-size:12.5px;color:var(--tk-info-fg);min-height:18px;margin:4px 0 14px}
.tk-confirm-acts{display:flex;justify-content:flex-end;gap:8px;margin-top:18px}
.tk-full{width:100%;flex:0 0 auto}
.tk-auth-gate{
flex:1;display:grid;place-items:center;padding:36px 18px;
}
.tk-auth-card{
position:relative;width:min(440px,100%);
background:var(--tk-surface);border:1px solid var(--tk-border-hi);
border-radius:14px;padding:28px 26px 24px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 24px 60px var(--tk-shadow-lg);
}
.tk-auth-card::after{
content:"";position:absolute;inset:0 0 auto 0;height:2px;border-radius:14px 14px 0 0;pointer-events:none;
background:linear-gradient(90deg,var(--tk-accent) 0%,var(--tk-crest) 42%,transparent 82%);
}
.tk-auth-brand{display:flex;align-items:center;gap:10px;margin-bottom:14px}
.tk-auth-brand svg{width:28px;height:28px;flex-shrink:0}
.tk-auth-brand span{font-size:17px;font-weight:700;letter-spacing:-0.02em;color:var(--tk-fg)}
.tk-auth-card h1{margin:0 0 6px;font-size:20px;font-weight:700;letter-spacing:-0.02em;color:var(--tk-fg)}
.tk-auth-card p.tk-auth-sub{margin:0 0 18px;font-size:13.5px;color:var(--tk-muted);line-height:1.5}
.tk-auth-pending{
margin-bottom:14px;padding:10px 12px;border-radius:9px;font-size:12.5px;font-weight:600;
background:var(--tk-warn-bg);border:1px solid var(--tk-warn-bd);color:var(--tk-warn-fg);
}
.tk-auth-foot{
margin-top:16px;padding-top:12px;border-top:1px solid var(--tk-border);
display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12px;color:var(--tk-muted);
}
.tk-toast-stack{
position:fixed;z-index:90;display:flex;flex-direction:column;gap:10px;
width:min(380px,calc(100vw - 28px));pointer-events:none;
}
.tk-toast-top-right{top:68px;right:18px}
.tk-toast-bottom-right{bottom:18px;right:18px}
.tk-ftoast{
position:relative;overflow:hidden;pointer-events:auto;
display:flex;align-items:center;gap:10px;
padding:12px 14px;border-radius:10px;
background:var(--tk-surface);border:1px solid var(--tk-border-hi);color:var(--tk-fg);
font-size:13px;font-weight:500;line-height:1.4;
box-shadow:inset 0 1px 0 var(--tk-specular),0 14px 36px var(--tk-shadow-lg);
animation:tk-toast-in 220ms var(--tk-ease);
transition:opacity 200ms var(--tk-ease),transform 200ms var(--tk-ease);
}
.tk-ftoast.leaving{opacity:0;transform:translateX(14px) scale(.97)}
.tk-ftoast-dot{width:8px;height:8px;border-radius:999px;flex-shrink:0;background:var(--tk-accent)}
.tk-ftoast-msg{flex:1;min-width:0;word-break:break-word}
.tk-ftoast-x{
background:transparent;border:0;color:var(--tk-muted);cursor:pointer;
width:24px;height:24px;border-radius:6px;display:grid;place-items:center;
font-size:16px;line-height:1;flex-shrink:0;
}
.tk-ftoast-x:hover{background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-ftoast-bar{
position:absolute;left:0;right:0;bottom:0;height:2px;
background:var(--tk-accent);transform-origin:left center;
animation:tk-toast-bar linear forwards;
}
.tk-ftoast-primary{border-color:var(--tk-accent-bd)}
.tk-ftoast-primary .tk-ftoast-dot,.tk-ftoast-primary .tk-ftoast-bar{background:var(--tk-accent)}
.tk-ftoast-ok{border-color:var(--tk-ok-bd)}
.tk-ftoast-ok .tk-ftoast-dot,.tk-ftoast-ok .tk-ftoast-bar{background:var(--tk-ok-fg)}
.tk-ftoast-warn{border-color:var(--tk-warn-bd)}
.tk-ftoast-warn .tk-ftoast-dot,.tk-ftoast-warn .tk-ftoast-bar{background:var(--tk-warn-fg)}
.tk-ftoast-danger{border-color:var(--tk-err-bd);background:var(--tk-err-bg);color:var(--tk-err-fg)}
.tk-ftoast-danger .tk-ftoast-dot,.tk-ftoast-danger .tk-ftoast-bar{background:var(--tk-err-fg)}
.tk-ftoast-info{border-color:var(--tk-info-bd)}
.tk-ftoast-info .tk-ftoast-dot,.tk-ftoast-info .tk-ftoast-bar{background:var(--tk-info-fg)}
.tk-select{
height:32px;padding:0 28px 0 10px;border-radius:8px;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);
font-size:12.5px;font-weight:500;cursor:pointer;appearance:none;
background-image:linear-gradient(45deg,transparent 50%,var(--tk-muted) 50%),linear-gradient(135deg,var(--tk-muted) 50%,transparent 50%);
background-position:calc(100% - 14px) 50%,calc(100% - 9px) 50%;
background-size:5px 5px,5px 5px;background-repeat:no-repeat;
}
.tk-select:hover{border-color:var(--tk-subtle)}
.tk-textarea{
width:100%;min-height:84px;padding:10px 12px;border-radius:8px;resize:vertical;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);
font-size:13.5px;line-height:1.5;caret-color:var(--tk-accent-hi);
}
.tk-check{
width:16px;height:16px;border-radius:4px;accent-color:var(--tk-accent);cursor:pointer;
}
.tk-switch{
position:relative;display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-size:13px;color:var(--tk-fg);
}
.tk-pager{
display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
margin-top:12px;padding-top:10px;border-top:1px solid var(--tk-border);
font-size:12.5px;color:var(--tk-muted);font-variant-numeric:tabular-nums;
}
.tk-pager-acts{display:flex;align-items:center;gap:8px}
.tk-tabs{display:inline-flex;gap:4px;padding:3px;border-radius:9px;background:var(--tk-bg);border:1px solid var(--tk-border)}
.tk-tab{
height:28px;padding:0 12px;border-radius:7px;border:0;background:transparent;
color:var(--tk-muted);font-size:12.5px;font-weight:600;cursor:pointer;
transition:background 140ms var(--tk-ease),color 140ms var(--tk-ease);
}
.tk-tab.active{background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-skel{
height:14px;border-radius:6px;
background:linear-gradient(90deg,var(--tk-surface-2) 25%,var(--tk-surface-3) 50%,var(--tk-surface-2) 75%);
background-size:200% 100%;animation:tk-shimmer 1.4s infinite linear;
}
.tk-drawer-wrap{position:fixed;inset:0;z-index:75;display:flex;justify-content:flex-end}
.tk-drawer{
position:relative;z-index:1;width:min(420px,100%);height:100%;overflow-y:auto;
background:var(--tk-surface);border-left:1px solid var(--tk-border-hi);padding:22px 24px;
box-shadow:-16px 0 48px var(--tk-shadow-lg);animation:tk-slide-in 200ms var(--tk-ease);
}
.tk-btn:disabled{opacity:.48;cursor:not-allowed;transform:none}
.tk-spinner{
width:14px;height:14px;border-radius:999px;display:inline-block;flex-shrink:0;
border:2px solid rgba(255,255,255,.28);border-top-color:currentColor;
animation:tk-spin 650ms linear infinite;
}
.tk-dot-live{
width:7px;height:7px;border-radius:999px;background:var(--tk-ok-fg);display:inline-block;
box-shadow:0 0 0 3px var(--tk-ok-bg);
}
.tk-input.is-invalid{border-color:var(--tk-err-bd);box-shadow:0 0 0 3px var(--tk-accent-soft)}
.tk-field-err{font-size:12px;color:var(--tk-err-fg);margin-top:2px}
.tk-field-help{font-size:12px;color:var(--tk-muted);margin-top:2px}
.tk-toggle-row{
display:flex;align-items:center;justify-content:space-between;gap:14px;
padding:10px 12px;border-radius:9px;background:var(--tk-bg);border:1px solid var(--tk-border);
}
.tk-toggle-copy strong{display:block;font-size:13.5px;font-weight:600;color:var(--tk-fg)}
.tk-toggle-copy span{display:block;font-size:12px;color:var(--tk-muted)}
.tk-toggle{
position:relative;width:44px;height:24px;border-radius:999px;padding:0;flex-shrink:0;
border:1px solid var(--tk-border-hi);background:var(--tk-surface-2);cursor:pointer;
transition:background 160ms var(--tk-ease),border-color 160ms var(--tk-ease);
}
.tk-toggle::after{
content:"";position:absolute;top:2px;left:2px;width:18px;height:18px;border-radius:999px;
background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.35);
transition:transform 160ms var(--tk-ease);
}
.tk-toggle.on{background:var(--tk-accent);border-color:var(--tk-accent)}
.tk-toggle.on::after{transform:translateX(20px)}
.tk-check-row{display:inline-flex;align-items:center;gap:8px;font-size:13px;color:var(--tk-fg);cursor:pointer}
.tk-radio-group{display:flex;gap:8px;flex-wrap:wrap}
.tk-radio-opt{
display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:8px;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);font-size:13px;color:var(--tk-fg);cursor:pointer;
transition:border-color 140ms var(--tk-ease),background 140ms var(--tk-ease);
}
.tk-radio-opt:hover{border-color:var(--tk-subtle);background:var(--tk-surface-2)}
.tk-radio-opt input{accent-color:var(--tk-accent);margin:0}
.tk-range{
width:100%;height:6px;border-radius:999px;background:var(--tk-surface-3);
accent-color:var(--tk-accent);cursor:pointer;appearance:none;-webkit-appearance:none;
}
.tk-range::-webkit-slider-runnable-track{height:6px;border-radius:999px;background:var(--tk-surface-3);border:1px solid var(--tk-border)}
.tk-range::-webkit-slider-thumb{
-webkit-appearance:none;appearance:none;width:16px;height:16px;border-radius:999px;margin-top:-6px;
background:var(--tk-accent);border:2px solid var(--tk-surface);box-shadow:0 2px 6px var(--tk-shadow-lg);
transition:transform 120ms var(--tk-ease);
}
.tk-range::-webkit-slider-thumb:hover{transform:scale(1.12)}
.tk-range::-moz-range-track{height:6px;border-radius:999px;background:var(--tk-surface-3);border:1px solid var(--tk-border)}
.tk-range::-moz-range-thumb{
width:16px;height:16px;border-radius:999px;background:var(--tk-accent);border:2px solid var(--tk-surface);
}
.tk-progress{
width:100%;height:8px;border-radius:999px;overflow:hidden;
background:var(--tk-surface-2);border:1px solid var(--tk-border);
appearance:none;display:block;
}
.tk-progress::-webkit-progress-bar{background:var(--tk-surface-2);border-radius:999px}
.tk-progress::-webkit-progress-value{background:var(--tk-accent);border-radius:999px;transition:width 180ms var(--tk-ease)}
.tk-progress::-moz-progress-bar{background:var(--tk-accent);border-radius:999px}
.tk-mt-12{margin-top:12px}
.tk-mb-12{margin-bottom:12px}
.tk-kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.tk-kpi{
background:var(--tk-surface);border:1px solid var(--tk-border);border-radius:11px;padding:15px 17px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 4px 14px var(--tk-shadow);
}
.tk-kpi-label{font-size:12px;font-weight:600;color:var(--tk-muted);margin-bottom:6px}
.tk-kpi-val{font-size:22px;font-weight:700;letter-spacing:-0.025em;font-variant-numeric:tabular-nums;color:var(--tk-fg)}
.tk-kpi-sub{font-size:12px;color:var(--tk-muted);margin-top:4px;font-variant-numeric:tabular-nums}
.tk-callout{
display:flex;align-items:flex-start;gap:10px;padding:12px 14px;border-radius:10px;
border:1px solid var(--tk-border-hi);background:var(--tk-surface-2);font-size:13px;color:var(--tk-fg);
}
.tk-callout-ok{background:var(--tk-ok-bg);border-color:var(--tk-ok-bd);color:var(--tk-ok-fg)}
.tk-callout-warn{background:var(--tk-warn-bg);border-color:var(--tk-warn-bd);color:var(--tk-warn-fg)}
.tk-callout-danger{background:var(--tk-err-bg);border-color:var(--tk-err-bd);color:var(--tk-err-fg)}
.tk-callout-info{background:var(--tk-info-bg);border-color:var(--tk-info-bd);color:var(--tk-info-fg)}
details.tk-acc{
border:1px solid var(--tk-border);border-radius:10px;background:var(--tk-bg);overflow:hidden;
}
details.tk-acc+details.tk-acc{margin-top:8px}
details.tk-acc summary{
list-style:none;cursor:pointer;padding:12px 15px;font-size:13.5px;font-weight:600;color:var(--tk-fg);
display:flex;align-items:center;justify-content:space-between;gap:10px;
}
details.tk-acc summary::-webkit-details-marker{display:none}
details.tk-acc summary::after{content:"+";color:var(--tk-muted);font-weight:700}
details.tk-acc[open] summary::after{content:"\2212";color:var(--tk-accent-fg)}
details.tk-acc .tk-acc-body{padding:0 15px 13px;font-size:13px;color:var(--tk-muted);line-height:1.55}
.tk-kbd{
display:inline-flex;align-items:center;gap:2px;height:22px;padding:0 6px;border-radius:6px;
font-size:12px;font-weight:600;font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;
background:var(--tk-surface-2);border:1px solid var(--tk-border-hi);color:var(--tk-muted);
}
[data-tip]{position:relative}
[data-tip]:hover::after,[data-tip]:focus-visible::after{
content:attr(data-tip);position:absolute;left:50%;bottom:calc(100% + 7px);transform:translateX(-50%);
padding:5px 9px;border-radius:7px;font-size:12px;font-weight:500;white-space:nowrap;z-index:80;
background:var(--tk-surface-3);color:var(--tk-fg);border:1px solid var(--tk-border-hi);
box-shadow:0 8px 20px var(--tk-shadow-lg);pointer-events:none;
}
.tk-cmd-wrap{position:fixed;inset:0;z-index:85;display:grid;place-items:start center;padding:12vh 16px 16px}
.tk-cmd-box{
position:relative;z-index:1;width:min(540px,100%);
background:var(--tk-surface);border:1px solid var(--tk-border-hi);border-radius:14px;overflow:hidden;
box-shadow:inset 0 1px 0 var(--tk-specular),0 28px 72px var(--tk-shadow-lg);
animation:tk-pop 150ms var(--tk-ease);
}
.tk-cmd-top{display:flex;align-items:center;gap:10px;padding:12px 14px;border-bottom:1px solid var(--tk-border)}
.tk-cmd-input{
flex:1;border:0;background:transparent;color:var(--tk-fg);font-size:14.5px;outline:none;caret-color:var(--tk-accent-hi);
}
.tk-cmd-input:focus-visible{outline:none}
.tk-cmd-input::placeholder{color:var(--tk-subtle)}
.tk-cmd-list{max-height:300px;overflow-y:auto;padding:6px}
.tk-cmd-item{
width:100%;display:flex;align-items:center;justify-content:space-between;gap:10px;
padding:9px 11px;border:0;border-radius:8px;background:transparent;color:var(--tk-fg);
font-size:13.5px;font-weight:500;text-align:left;cursor:pointer;
}
.tk-cmd-item:hover{background:var(--tk-surface-2)}
.tk-cmd-item span.tk-cmd-hint{font-size:12px;color:var(--tk-muted)}
.tk-bulk-bar{
display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
padding:9px 14px;margin-bottom:12px;border-radius:9px;
background:var(--tk-accent-soft);border:1px solid var(--tk-accent-bd);color:var(--tk-accent-fg);
font-size:13px;font-weight:600;
}
.tk-stack{display:flex;flex-direction:column;gap:12px}
.tk-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.tk-grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.tk-section-title{margin:0 0 10px;font-size:15px;font-weight:650;letter-spacing:-0.015em;color:var(--tk-fg)}
.tk-stack>.tk-section-title:not(:first-child){margin-top:8px}
.tk-row-top{display:flex;align-items:flex-start;gap:14px;flex-wrap:wrap}
.tk-code-head{
display:flex;align-items:center;justify-content:space-between;padding:8px 12px;
background:var(--tk-surface-2);border:1px solid var(--tk-border);border-bottom:0;border-radius:9px 9px 0 0;
font-size:12px;font-weight:600;color:var(--tk-muted);
}
.tk-code-head+.tk-code-box{border-radius:0 0 9px 9px}
.tk-avatar-group{display:inline-flex;align-items:center}
.tk-avatar-group .tk-avatar{margin-left:-6px;border:2px solid var(--tk-surface)}
.tk-avatar-group .tk-avatar:first-child{margin-left:0}
.tk-chart-card{
background:var(--tk-surface);border:1px solid var(--tk-border);border-radius:12px;padding:16px 18px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 6px 18px var(--tk-shadow);
}
.tk-chart-hd{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}
.tk-chart-title{margin:0;font-size:14.5px;font-weight:650;color:var(--tk-fg)}
.tk-chart-sub{font-size:12px;color:var(--tk-muted);font-variant-numeric:tabular-nums}
.tk-chart-svg{display:block;width:100%;height:auto;overflow:visible}
.tk-kpi .tk-chart-svg{height:38px;margin-top:8px}
.tk-chart-tip{
position:fixed;z-index:96;pointer-events:none;
padding:6px 10px;border-radius:8px;font-size:12px;font-weight:600;
font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;font-variant-numeric:tabular-nums;
background:var(--tk-surface-3);color:var(--tk-fg);border:1px solid var(--tk-accent-bd);
box-shadow:0 10px 28px var(--tk-shadow-lg);white-space:nowrap;
}
.tk-chart-dot-pt,.tk-chart-dot-2{cursor:pointer;transition:r 120ms var(--tk-ease),stroke-width 120ms var(--tk-ease)}
.tk-chart-dot-pt:hover,.tk-chart-dot-2:hover{stroke-width:3}
.tk-donut-s0,.tk-donut-s1,.tk-donut-s2,.tk-hbar-fill,.tk-hbar-fill-alt,.tk-hbar-fill-ok{cursor:pointer;transition:opacity 120ms var(--tk-ease)}
.tk-donut-s0:hover,.tk-donut-s1:hover,.tk-donut-s2:hover,.tk-hbar-fill:hover,.tk-hbar-fill-alt:hover,.tk-hbar-fill-ok:hover{opacity:.82}
.tk-chart-grid{stroke:var(--tk-border);stroke-width:1;stroke-dasharray:3 3}
.tk-chart-axis{fill:var(--tk-muted);font-size:11px;font-family:ui-monospace,'SFMono-Regular',Menlo,monospace}
.tk-chart-val{fill:var(--tk-fg);font-size:11px;font-weight:600;font-family:ui-monospace,'SFMono-Regular',Menlo,monospace}
.tk-chart-area{fill:var(--tk-accent);fill-opacity:.16}
.tk-chart-line{fill:none;stroke:var(--tk-accent);stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}
.tk-chart-dot-pt{fill:var(--tk-surface);stroke:var(--tk-accent);stroke-width:2.2}
.tk-chart-bar{fill:var(--tk-accent);transition:opacity 140ms var(--tk-ease)}
.tk-chart-bar:hover{opacity:.84}
.tk-chart-bar-alt{fill:var(--tk-info-fg)}
.tk-chart-bar-ok{fill:var(--tk-ok-fg)}
.tk-donut-wrap{display:flex;align-items:center;gap:20px;flex-wrap:wrap}
.tk-donut-svg{width:148px;height:148px;flex-shrink:0}
.tk-donut-track{fill:none;stroke:var(--tk-surface-2);stroke-width:16}
.tk-donut-s0{fill:none;stroke:var(--tk-accent);stroke-width:16}
.tk-donut-s1{fill:none;stroke:var(--tk-info-fg);stroke-width:16}
.tk-donut-s2{fill:none;stroke:var(--tk-ok-fg);stroke-width:16}
.tk-donut-center{fill:var(--tk-fg);font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}
.tk-donut-label{fill:var(--tk-muted);font-size:11px;font-weight:600}
.tk-chart-legend{display:flex;flex-direction:column;gap:8px;flex:1;min-width:140px}
.tk-legend-row{display:flex;align-items:center;justify-content:space-between;gap:10px;font-size:13px;color:var(--tk-fg)}
.tk-legend-left{display:inline-flex;align-items:center;gap:8px;color:var(--tk-muted)}
.tk-legend-sw{width:10px;height:10px;border-radius:3px;flex-shrink:0}
.tk-legend-sw-0{background:var(--tk-accent)}
.tk-legend-sw-1{background:var(--tk-info-fg)}
.tk-legend-sw-2{background:var(--tk-ok-fg)}
.tk-kanban{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.tk-kanban-col{
background:var(--tk-bg);border:1px solid var(--tk-border);border-radius:11px;padding:12px;
display:flex;flex-direction:column;gap:10px;min-height:210px;
transition:border-color 150ms var(--tk-ease),background 150ms var(--tk-ease),box-shadow 150ms var(--tk-ease);
}
.tk-kanban-col.drag-over{
border-color:var(--tk-accent);background:var(--tk-accent-soft);
box-shadow:inset 0 0 0 1px var(--tk-accent-bd);
}
.tk-kanban-hd{
display:flex;align-items:center;justify-content:space-between;gap:8px;
font-size:12.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--tk-muted);
padding-bottom:6px;border-bottom:1px solid var(--tk-border);
}
.tk-kanban-card{
background:var(--tk-surface);border:1px solid var(--tk-border-hi);border-radius:9px;padding:11px 12px;
box-shadow:inset 0 1px 0 var(--tk-specular),0 4px 12px var(--tk-shadow);
display:flex;flex-direction:column;gap:8px;cursor:grab;
transition:transform 140ms var(--tk-ease),border-color 140ms var(--tk-ease),opacity 140ms var(--tk-ease);
}
.tk-kanban-card:hover{border-color:var(--tk-subtle)}
.tk-kanban-card:active{cursor:grabbing}
.tk-kanban-card.dragging{opacity:.45;transform:scale(.98)}
.tk-kanban-card-top{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}
.tk-grip{color:var(--tk-subtle);flex-shrink:0;margin-top:2px}
.tk-kanban-card-title{font-size:13.5px;font-weight:600;color:var(--tk-fg);line-height:1.35}
.tk-kanban-card-meta{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap}
.tk-timeline{position:relative;display:flex;flex-direction:column;gap:0;padding-left:20px}
.tk-timeline::before{
content:"";position:absolute;left:6px;top:6px;bottom:6px;width:2px;background:var(--tk-border);
}
.tk-tl-item{position:relative;padding:0 0 16px 14px}
.tk-tl-item:last-child{padding-bottom:0}
.tk-tl-dot{
position:absolute;left:-19px;top:4px;width:12px;height:12px;border-radius:999px;
background:var(--tk-accent);border:2px solid var(--tk-surface);box-shadow:0 0 0 1px var(--tk-border-hi);
}
.tk-tl-dot-ok{background:var(--tk-ok-fg)}
.tk-tl-dot-info{background:var(--tk-info-fg)}
.tk-tl-dot-warn{background:var(--tk-warn-fg)}
.tk-tl-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.tk-tl-title{font-size:13.5px;font-weight:600;color:var(--tk-fg)}
.tk-tl-time{font-size:12px;color:var(--tk-muted);font-variant-numeric:tabular-nums}
.tk-tl-desc{margin:3px 0 0;font-size:12.5px;color:var(--tk-muted);line-height:1.45}
.tk-stepper{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.tk-step{
display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:9px;
background:var(--tk-bg);border:1px solid var(--tk-border);color:var(--tk-muted);
font-size:13px;font-weight:600;cursor:pointer;transition:border-color 140ms var(--tk-ease),background 140ms var(--tk-ease);
}
.tk-step:hover{border-color:var(--tk-border-hi);color:var(--tk-fg)}
.tk-step-num{
width:22px;height:22px;border-radius:999px;display:grid;place-items:center;
font-size:12px;font-weight:700;background:var(--tk-surface-2);color:var(--tk-muted);
}
.tk-step.active{border-color:var(--tk-accent-bd);background:var(--tk-accent-soft);color:var(--tk-fg)}
.tk-step.active .tk-step-num{background:var(--tk-accent);color:#fff}
.tk-step.done{border-color:var(--tk-ok-bd);color:var(--tk-ok-fg)}
.tk-step.done .tk-step-num{background:var(--tk-ok-bg);color:var(--tk-ok-fg)}
.tk-combo{position:relative;display:flex;flex-direction:column;gap:6px}
.tk-combo-menu{
border:1px solid var(--tk-border-hi);border-radius:9px;background:var(--tk-bg);
max-height:180px;overflow-y:auto;padding:4px;display:flex;flex-direction:column;gap:2px;
}
.tk-combo-opt{
width:100%;display:flex;align-items:center;justify-content:space-between;gap:8px;
padding:7px 10px;border:0;border-radius:7px;background:transparent;color:var(--tk-fg);
font-size:13px;font-weight:500;text-align:left;cursor:pointer;
}
.tk-combo-opt:hover{background:var(--tk-surface-2)}
.tk-combo-opt.selected{background:var(--tk-accent-soft);color:var(--tk-accent-fg);font-weight:600}
.tk-dropzone{
display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;
padding:22px 16px;border-radius:10px;border:1.5px dashed var(--tk-border-hi);
background:var(--tk-bg);color:var(--tk-muted);text-align:center;cursor:pointer;
transition:border-color 150ms var(--tk-ease),background 150ms var(--tk-ease);
}
.tk-dropzone:hover,.tk-dropzone.active{border-color:var(--tk-accent);background:var(--tk-accent-soft);color:var(--tk-fg)}
.tk-dropzone strong{font-size:13.5px;color:var(--tk-fg)}
.tk-dropzone span{font-size:12px;color:var(--tk-muted)}
.tk-tree{display:flex;flex-direction:column;gap:4px;font-size:13px}
details.tk-tree-node{border-left:1px solid var(--tk-border);padding-left:12px;margin-left:4px}
details.tk-tree-node>summary{
list-style:none;cursor:pointer;padding:4px 6px;border-radius:6px;font-weight:600;color:var(--tk-fg);
display:inline-flex;align-items:center;gap:6px;
}
details.tk-tree-node>summary::-webkit-details-marker{display:none}
details.tk-tree-node>summary::before{content:"\25B8";color:var(--tk-muted);font-size:11px;display:inline-block;transition:transform 120ms var(--tk-ease)}
details.tk-tree-node[open]>summary::before{transform:rotate(90deg);color:var(--tk-accent-fg)}
.tk-tree-leaf{padding:3px 6px 3px 18px;color:var(--tk-muted);font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;font-size:12.5px}
.tk-input-group{display:flex;align-items:stretch;width:100%}
.tk-input-group .tk-input{flex:1;border-radius:0;min-width:0;height:38px}
.tk-input-group .tk-btn{height:38px;border-radius:0;border:1px solid var(--tk-border-hi)}
.tk-input-group>*:first-child{border-top-left-radius:8px;border-bottom-left-radius:8px}
.tk-input-group>*:last-child{border-top-right-radius:8px;border-bottom-right-radius:8px}
.tk-input-group>.tk-btn:last-child{border-left:0}
.tk-addon{
display:inline-flex;align-items:center;height:38px;padding:0 11px;font-size:12.5px;font-weight:600;
color:var(--tk-muted);background:var(--tk-surface-2);border:1px solid var(--tk-border-hi);
white-space:nowrap;user-select:none;
}
.tk-input-group .tk-addon:first-child{border-right:0}
.tk-input-group .tk-addon:last-child{border-left:0}
.tk-icon-field{position:relative;display:flex;align-items:center;width:100%}
.tk-icon-field .tk-input{width:100%;height:38px;padding-left:34px;padding-right:34px}
.tk-icon-l,.tk-icon-r{
position:absolute;top:50%;transform:translateY(-50%);display:inline-flex;align-items:center;justify-content:center;
color:var(--tk-muted);
}
.tk-icon-l{left:10px;pointer-events:none}
.tk-icon-r{right:5px}
.tk-pw-meter{height:5px;border-radius:999px;background:var(--tk-surface-2);overflow:hidden;margin-top:4px}
.tk-pw-bar{height:100%;border-radius:999px;transition:width 180ms var(--tk-ease),background 180ms var(--tk-ease);width:0}
.tk-pw-weak{width:33%;background:var(--tk-err-fg)}
.tk-pw-med{width:66%;background:var(--tk-warn-fg)}
.tk-pw-strong{width:100%;background:var(--tk-ok-fg)}
.tk-num-wrap{display:inline-flex;align-items:stretch}
.tk-num-wrap .tk-btn{
width:36px;height:36px;padding:0;border-radius:0;border:1px solid var(--tk-border-hi);
font-size:15px;font-weight:600;
}
.tk-num-wrap .tk-btn:first-child{border-radius:8px 0 0 8px;border-right:0}
.tk-num-wrap .tk-btn:last-child{border-radius:0 8px 8px 0;border-left:0}
.tk-num-wrap .tk-input{
flex:0 0 auto;min-width:0;width:68px;height:36px;text-align:center;border-radius:0;font-variant-numeric:tabular-nums;font-weight:600;
}
.tk-otp-row{display:inline-flex;gap:8px;align-items:center}
.tk-otp-box{
width:42px;height:44px;text-align:center;border-radius:9px;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);
font-size:18px;font-weight:700;font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;
caret-color:var(--tk-accent);transition:border-color 140ms var(--tk-ease),box-shadow 140ms var(--tk-ease);
}
.tk-otp-box:focus{border-color:var(--tk-accent);box-shadow:0 0 0 3px var(--tk-accent-soft)}
.tk-popover{
position:fixed;z-index:88;min-width:220px;max-width:340px;padding:10px;border-radius:11px;
background:var(--tk-surface);border:1px solid var(--tk-border-hi);
box-shadow:inset 0 1px 0 var(--tk-specular),0 18px 48px var(--tk-shadow-lg);
animation:tk-pop 140ms var(--tk-ease);
}
.tk-pop-confirm{width:280px;padding:14px}
.tk-pop-confirm p{margin:0 0 12px;font-size:13px;color:var(--tk-fg);line-height:1.45}
.tk-split-btn{display:inline-flex;align-items:stretch}
.tk-split-btn>.tk-btn:first-child{border-top-right-radius:0;border-bottom-right-radius:0}
.tk-split-btn>.tk-btn:last-child{
border-top-left-radius:0;border-bottom-left-radius:0;padding:0 9px;border-left:1px solid rgba(255,255,255,.18);
}
.tk-chip-rm{
display:inline-flex;align-items:center;gap:6px;padding:3px 6px 3px 10px;border-radius:999px;
background:var(--tk-accent-soft);border:1px solid var(--tk-accent-bd);color:var(--tk-accent-fg);
font-size:12px;font-weight:600;
}
.tk-chip-x{
background:transparent;border:0;color:inherit;cursor:pointer;padding:0 3px;line-height:1;
font-size:14px;border-radius:999px;
}
.tk-chip-x:hover{background:rgba(255,255,255,.14)}
.tk-ms-box{
display:flex;flex-direction:column;gap:8px;padding:10px;border-radius:10px;
background:var(--tk-bg);border:1px solid var(--tk-border-hi);
}
.tk-ms-tags{display:flex;gap:6px;flex-wrap:wrap;min-height:26px;align-items:center}
[data-tip-pos="bottom"]:hover::after,[data-tip-pos="bottom"]:focus-visible::after{
bottom:auto;top:calc(100% + 7px);
}
[data-tip-pos="left"]:hover::after,[data-tip-pos="left"]:focus-visible::after{
left:auto;right:calc(100% + 8px);bottom:auto;top:50%;transform:translateY(-50%);
}
[data-tip-pos="right"]:hover::after,[data-tip-pos="right"]:focus-visible::after{
left:calc(100% + 8px);bottom:auto;top:50%;transform:translateY(-50%);
}
.tk-block-wrap{position:relative}
.tk-block-veil{
position:absolute;inset:0;z-index:12;border-radius:inherit;
background:rgba(11,11,14,.64);backdrop-filter:blur(3px);
display:flex;align-items:center;justify-content:center;gap:10px;
color:var(--tk-fg);font-size:13.5px;font-weight:600;
}
[data-theme="light"] .tk-block-veil{background:rgba(244,243,239,.72)}
.tk-bc{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px;color:var(--tk-muted)}
.tk-bc a{color:var(--tk-muted);text-decoration:none;font-weight:500}
.tk-bc a:hover{color:var(--tk-fg);text-decoration:underline}
.tk-bc-cur{color:var(--tk-fg);font-weight:600}
.tk-bc-sep{color:var(--tk-border-hi);user-select:none}
.tk-divider{
display:flex;align-items:center;gap:12px;margin:14px 0;color:var(--tk-muted);
font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;
}
.tk-divider::before,.tk-divider::after{content:"";flex:1;height:1px;background:var(--tk-border)}
.tk-divider.empty::after{display:none}
fieldset.tk-fieldset{
border:1px solid var(--tk-border-hi);border-radius:10px;padding:14px 16px;margin:0;background:var(--tk-bg);
}
fieldset.tk-fieldset legend{
padding:0 8px;font-size:12.5px;font-weight:700;color:var(--tk-fg);letter-spacing:.01em;
}
.tk-obadge-wrap{position:relative;display:inline-flex}
.tk-obadge{
position:absolute;top:-6px;right:-7px;min-width:19px;height:19px;padding:0 5px;border-radius:999px;
background:var(--tk-accent);color:#fff;font-size:11px;font-weight:700;font-variant-numeric:tabular-nums;
display:grid;place-items:center;border:2px solid var(--tk-surface);pointer-events:none;
}
.tk-meter{display:flex;flex-direction:column;gap:8px}
.tk-meter-bar{
display:flex;height:10px;border-radius:999px;overflow:hidden;
background:var(--tk-surface-2);border:1px solid var(--tk-border);
}
.tk-meter-seg{height:100%;transition:flex-grow 180ms var(--tk-ease)}
.tk-meter-seg-0{background:var(--tk-accent)}
.tk-meter-seg-1{background:var(--tk-info-fg)}
.tk-meter-seg-2{background:var(--tk-ok-fg)}
.tk-meter-legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12.5px;color:var(--tk-muted)}
.tk-dt-expand td{background:var(--tk-surface-2);font-size:12.5px;color:var(--tk-muted);padding:12px 16px}
.tk-date-input{
height:34px;padding:0 10px;border-radius:8px;border:1px solid var(--tk-border-hi);
background:var(--tk-bg);color:var(--tk-fg);font-size:13px;font-family:inherit;
}
.tk-cal{width:272px;padding:12px;border-radius:11px;background:var(--tk-bg);border:1px solid var(--tk-border-hi)}
.tk-cal-hd{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;font-size:13.5px;font-weight:700;color:var(--tk-fg)}
.tk-cal-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:3px;text-align:center}
.tk-cal-dow{font-size:11px;font-weight:700;color:var(--tk-muted);padding:4px 0}
.tk-cal-day{
height:30px;border:0;border-radius:7px;background:transparent;color:var(--tk-fg);
font-size:12.5px;font-weight:500;font-variant-numeric:tabular-nums;cursor:pointer;
}
.tk-cal-day:hover{background:var(--tk-surface-2)}
.tk-cal-day.sel{background:var(--tk-accent);color:#fff;font-weight:700}
.tk-cal-day.in-range{background:var(--tk-accent-soft);color:var(--tk-accent-fg);font-weight:600}
.tk-gauge-svg{display:block;width:100%;max-width:220px;margin:0 auto}
.tk-gauge-track{fill:none;stroke:var(--tk-surface-2);stroke-width:14;stroke-linecap:round}
.tk-gauge-arc{fill:none;stroke:var(--tk-accent);stroke-width:14;stroke-linecap:round}
.tk-gauge-val{fill:var(--tk-fg);font-size:24px;font-weight:700;font-variant-numeric:tabular-nums}
.tk-gauge-lbl{fill:var(--tk-muted);font-size:11.5px;font-weight:600}
.tk-hbar-track{fill:var(--tk-surface-2)}
.tk-hbar-fill{fill:var(--tk-accent)}
.tk-hbar-fill-alt{fill:var(--tk-info-fg)}
.tk-hbar-fill-ok{fill:var(--tk-ok-fg)}
.tk-chart-line-2{fill:none;stroke:var(--tk-info-fg);stroke-width:2.2;stroke-dasharray:5 3;stroke-linecap:round;stroke-linejoin:round}
.tk-chart-dot-2{fill:var(--tk-surface);stroke:var(--tk-info-fg);stroke-width:2}
.tk-chart-area-2{fill:var(--tk-info-fg);fill-opacity:.11}
.tk-menu-pop{width:256px;padding:6px}
.tk-menu-label{
padding:6px 10px 4px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;
color:var(--tk-subtle);user-select:none;
}
.tk-menu-row{
display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;
}
.tk-dd-item-l{display:inline-flex;align-items:center;gap:8px;min-width:0}
.tk-sel-trigger{
width:100%;height:38px;padding:0 12px;border-radius:8px;
border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);
font-size:13.5px;display:flex;align-items:center;justify-content:space-between;gap:8px;cursor:pointer;
transition:border-color 140ms var(--tk-ease);
}
.tk-sel-trigger:hover{border-color:var(--tk-subtle)}
.tk-sel-opt{
width:100%;display:flex;align-items:center;justify-content:space-between;gap:10px;
padding:8px 10px;border:0;border-radius:7px;background:transparent;color:var(--tk-fg);
text-align:left;cursor:pointer;
}
.tk-sel-opt:hover{background:var(--tk-surface-2)}
.tk-sel-opt.selected{background:var(--tk-accent-soft);color:var(--tk-accent-fg)}
.tk-sel-opt-copy{display:flex;flex-direction:column;gap:1px}
.tk-sel-opt-copy strong{font-size:13px;font-weight:600}
.tk-sel-opt-copy span{font-size:11.5px;color:var(--tk-muted)}
.tk-seg-group{
display:inline-flex;padding:3px;border-radius:9px;background:var(--tk-bg);border:1px solid var(--tk-border-hi);gap:2px;
}
.tk-seg-btn{
height:30px;padding:0 12px;border:0;border-radius:7px;background:transparent;
color:var(--tk-muted);font-size:12.5px;font-weight:600;cursor:pointer;
transition:background 140ms var(--tk-ease),color 140ms var(--tk-ease);
}
.tk-seg-btn:hover{color:var(--tk-fg)}
.tk-seg-btn.active{background:var(--tk-accent);color:#fff}
.tk-btn-toggle.pressed{
background:var(--tk-accent-soft);border-color:var(--tk-accent-bd);color:var(--tk-accent-fg);
}
.tk-rating{display:inline-flex;align-items:center;gap:4px}
.tk-star-btn{
background:transparent;border:0;padding:2px;cursor:pointer;color:var(--tk-border-hi);
display:inline-flex;transition:transform 120ms var(--tk-ease),color 120ms var(--tk-ease);
}
.tk-star-btn:hover{transform:scale(1.16);color:var(--tk-warn-fg)}
.tk-star-btn.on{color:var(--tk-warn-fg)}
.tk-inplace{
display:inline-flex;align-items:center;gap:8px;padding:6px 10px;border-radius:8px;
border:1px dashed var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);
font-size:13.5px;font-weight:500;cursor:pointer;transition:border-color 140ms var(--tk-ease);
}
.tk-inplace:hover{border-color:var(--tk-accent)}
.tk-terminal{
border-radius:10px;overflow:hidden;border:1px solid var(--tk-border-hi);
background:#09090c;color:#e5e7eb;font-family:ui-monospace,'SFMono-Regular','JetBrains Mono',Menlo,monospace;
font-size:12.5px;
}
.tk-term-head{
display:flex;align-items:center;justify-content:space-between;padding:8px 12px;
background:#121319;border-bottom:1px solid #232632;color:#9ca3b4;font-size:11.5px;font-weight:600;
}
.tk-term-body{padding:12px;max-height:170px;overflow-y:auto;display:flex;flex-direction:column;gap:4px}
.tk-term-line{line-height:1.5;word-break:break-word}
.tk-term-ok{color:#86efac}
.tk-term-info{color:#7dd3fc}
.tk-term-warn{color:#fde047}
.tk-term-err{color:#fca5a5}
.tk-term-form{
display:flex;align-items:center;gap:8px;padding:8px 12px;border-top:1px solid #232632;background:#0e0f14;
}
.tk-term-prompt{color:#ff6b6e;font-weight:700;user-select:none}
.tk-term-input{
flex:1;background:transparent;border:0;color:#f3f4f6;font:inherit;outline:none;caret-color:#ff6b6e;
}
.tk-term-input:focus-visible{outline:none}
.tk-surface-box{
padding:14px 16px;border-radius:10px;border:1px solid var(--tk-border);background:var(--tk-bg);
}
table.tk-dt th.tk-th-res{position:sticky;top:0}
.tk-col-resizer{
position:absolute;top:4px;right:0;bottom:4px;width:6px;cursor:col-resize;z-index:5;
border-right:2px solid transparent;transition:border-color 120ms var(--tk-ease);
}
.tk-col-resizer:hover,.tk-col-resizer.resizing{border-right-color:var(--tk-accent)}
.tk-splitter{
display:flex;width:100%;min-height:240px;border:1px solid var(--tk-border-hi);border-radius:11px;
overflow:hidden;background:var(--tk-bg);
}
.tk-splitter-v{flex-direction:column;height:320px}
.tk-split-pane{min-width:0;min-height:0;overflow:auto;padding:14px 16px}
.tk-split-pane:first-child{flex:0 0 50%}
.tk-split-pane:last-child{flex:1 1 0%}
.tk-split-gutter{
flex:0 0 7px;background:var(--tk-surface-2);cursor:col-resize;position:relative;
border-left:1px solid var(--tk-border);border-right:1px solid var(--tk-border);
transition:background 140ms var(--tk-ease);
}
.tk-splitter-v>.tk-split-gutter{
cursor:row-resize;border-left:0;border-right:0;border-top:1px solid var(--tk-border);border-bottom:1px solid var(--tk-border);
}
.tk-split-gutter::after{
content:"";position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
width:2px;height:28px;border-radius:999px;background:var(--tk-border-hi);
}
.tk-splitter-v>.tk-split-gutter::after{width:28px;height:2px}
.tk-split-gutter:hover,.tk-split-gutter.dragging{background:var(--tk-accent-soft)}
.tk-split-gutter:hover::after,.tk-split-gutter.dragging::after{background:var(--tk-accent)}
.tk-vscroll{
height:320px;overflow-y:auto;border:1px solid var(--tk-border-hi);border-radius:10px;
background:var(--tk-bg);position:relative;contain:strict;
}
.tk-vscroll-inner{width:100%}
.tk-vscroll-row{
height:34px;display:grid;grid-template-columns:86px minmax(180px,1fr) 114px 116px 96px 96px;
align-items:center;gap:10px;padding:0 14px;border-bottom:1px solid var(--tk-border);
font-size:12.5px;box-sizing:border-box;white-space:nowrap;
}
.tk-vscroll-row:hover{background:var(--tk-surface)}
.tk-vscroll-row.alt{background:rgba(255,255,255,.015)}
[data-theme="light"] .tk-vscroll-row.alt{background:rgba(20,21,26,.02)}
.tk-vscroll-hd{
display:grid;grid-template-columns:86px minmax(180px,1fr) 114px 116px 96px 96px;
gap:10px;padding:8px 14px;background:var(--tk-surface-2);border:1px solid var(--tk-border-hi);
border-bottom:0;border-radius:10px 10px 0 0;font-size:11px;font-weight:700;
text-transform:uppercase;letter-spacing:.06em;color:var(--tk-muted);white-space:nowrap;
}
.tk-vscroll-hd+.tk-vscroll{border-radius:0 0 10px 10px}
.tk-vscroll-num{text-align:right;font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;font-variant-numeric:tabular-nums}
@keyframes tk-spin{to{transform:rotate(360deg)}}
@media(max-width:780px){.tk-grid-2,.tk-kanban{grid-template-columns:1fr}}
@keyframes tk-toast-in{from{opacity:0;transform:translateY(8px) scale(.97)}to{opacity:1;transform:translateY(0) scale(1)}}
@keyframes tk-toast-bar{from{transform:scaleX(1)}to{transform:scaleX(0)}}
@keyframes tk-shimmer{from{background-position:200% 0}to{background-position:-200% 0}}
@keyframes tk-slide-in{from{transform:translateX(24px);opacity:0}to{transform:translateX(0);opacity:1}}
@keyframes tk-pop{
from{opacity:0;transform:translateY(-6px) scale(.985)}
to{opacity:1;transform:translateY(0) scale(1)}
}
.tk-theme-btn,.tk-icon-btn{width:34px;height:34px;padding:0;border-radius:8px;border:1px solid transparent;background:transparent;color:var(--tk-muted);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;transition:border-color 140ms var(--tk-ease),color 140ms var(--tk-ease),background 140ms var(--tk-ease)}
.tk-theme-btn:hover,.tk-icon-btn:hover{border-color:var(--tk-border);color:var(--tk-fg);background:var(--tk-surface)}
.tk-icon-btn.active{color:var(--tk-fg);background:var(--tk-surface-2);border-color:var(--tk-border-hi)}
.tk-theme-btn .tk-ico-sun,[data-theme="light"] .tk-theme-btn .tk-ico-moon{display:inline-flex}
.tk-theme-btn .tk-ico-moon,[data-theme="light"] .tk-theme-btn .tk-ico-sun{display:none}
.tk-layout-sidebar{display:grid;grid-template-columns:252px minmax(0,1fr);flex:1;min-height:calc(100vh - 56px)}
.tk-layout-split{display:grid;grid-template-columns:minmax(280px,1fr) minmax(320px,1.25fr);gap:16px;width:100%;min-height:0}
.tk-layout-bento{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;width:100%}
.tk-bento-12{grid-column:span 12}.tk-bento-8{grid-column:span 8}.tk-bento-6{grid-column:span 6}.tk-bento-4{grid-column:span 4}.tk-bento-3{grid-column:span 3}
.tk-bento-cell{background:var(--tk-surface);border:1px solid var(--tk-border);border-radius:12px;padding:16px 18px;box-shadow:0 1px 0 var(--tk-specular) inset;min-width:0}
.tk-layout-reader{display:grid;grid-template-columns:minmax(0,72ch) 220px;gap:32px;max-width:1040px;width:100%;margin:0 auto;padding:28px 24px;align-items:start}
.tk-reader-body{min-width:0;line-height:1.7;font-size:15px}
.tk-reader-toc{position:sticky;top:76px;padding-left:14px;border-left:1px solid var(--tk-border);font-size:12.5px;color:var(--tk-muted);display:flex;flex-direction:column;gap:6px}
.tk-layout-kanban{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(272px,1fr);gap:14px;overflow-x:auto;padding-bottom:8px;align-items:start}
.tk-kanban-col{background:var(--tk-shell);border:1px solid var(--tk-border);border-radius:12px;padding:12px;display:flex;flex-direction:column;gap:10px;min-height:240px}
.tk-kanban-col.drag-over{border-color:var(--tk-accent);background:var(--tk-accent-soft)}
.tk-kanban-col-hd{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:2px 4px 6px;border-bottom:1px solid var(--tk-border);font-size:13px;font-weight:700;color:var(--tk-fg)}
.tk-kanban-cnt{font-size:11.5px;font-weight:600;font-variant-numeric:tabular-nums;padding:1px 7px;border-radius:999px;background:var(--tk-surface-2);color:var(--tk-muted)}
.tk-chat-app{display:flex;flex-direction:column;height:100dvh;overflow:hidden;background:var(--tk-bg)}
.tk-chat-shell{display:grid;grid-template-columns:256px minmax(0,1fr) 296px;flex:1;min-height:0;overflow:hidden;transition:grid-template-columns 180ms var(--tk-ease)}
.tk-chat-shell.no-inspector{grid-template-columns:256px minmax(0,1fr)}
.tk-chat-shell.sidebar-collapsed{grid-template-columns:0 minmax(0,1fr) 296px}
.tk-chat-shell.sidebar-collapsed.no-inspector{grid-template-columns:0 minmax(0,1fr)}
.tk-chat-shell.no-inspector .tk-chat-inspector{display:none}
.tk-chat-sidebar{background:var(--tk-shell);border-right:1px solid var(--tk-border);display:flex;flex-direction:column;min-height:0;overflow:hidden}
.tk-chat-shell.sidebar-collapsed .tk-chat-sidebar{border-right:0}
.tk-chat-side-hd{padding:12px 12px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12.5px;color:var(--tk-muted)}
.tk-chat-threads{flex:1;overflow-y:auto;padding:4px 8px 12px;display:flex;flex-direction:column;gap:2px}
.tk-chat-thread{width:100%;text-align:left;padding:9px 10px;border-radius:9px;border:0;background:transparent;color:var(--tk-fg);cursor:pointer;display:flex;flex-direction:column;gap:2px;transition:background 130ms var(--tk-ease)}
.tk-chat-thread:hover{background:var(--tk-surface)}
.tk-chat-thread.active{background:var(--tk-surface-2)}
.tk-chat-thread-top{display:flex;align-items:center;justify-content:space-between;gap:6px}
.tk-chat-thread-title{font-size:13px;font-weight:500;color:var(--tk-fg);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tk-chat-thread.active .tk-chat-thread-title{font-weight:600}
.tk-chat-thread-sub{font-size:11.5px;color:var(--tk-subtle);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tk-chat-thread-badge{font-size:10.5px;font-weight:600;font-variant-numeric:tabular-nums;padding:1px 6px;border-radius:999px;background:var(--tk-accent-soft);color:var(--tk-accent-fg);flex-shrink:0}
.tk-chat-main{position:relative;display:flex;flex-direction:column;min-width:0;min-height:0;background:var(--tk-bg)}
.tk-chat-view{display:flex;flex-direction:column;flex:1;min-height:0}
.tk-chat-showcase{flex:1;min-height:0;overflow-y:auto}
.tk-chat-insp-body{display:flex;flex-direction:column;gap:16px}
.tk-chat-insp-sec{display:flex;flex-direction:column;gap:8px;padding-top:14px;border-top:1px solid var(--tk-border)}
.tk-chat-insp-kv{display:flex;align-items:center;justify-content:space-between;gap:10px;font-size:12.5px;min-width:0}
.tk-chat-insp-kv .tk-kv-k{color:var(--tk-muted);flex-shrink:0}
.tk-chat-insp-kv .tk-kv-v{color:var(--tk-fg);font-weight:500;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:right}
.tk-chat-quick-acts{display:flex;gap:8px;flex-wrap:wrap}
.tk-chat-scroll{flex:1;overflow-y:auto;min-height:0;padding:28px 24px 36px;scroll-behavior:smooth;display:flex;flex-direction:column}
.tk-chat-stream{max-width:740px;width:100%;margin:0 auto;display:flex;flex-direction:column;gap:28px;flex:1}
.tk-chat-inspector{background:var(--tk-shell);border-left:1px solid var(--tk-border);display:flex;flex-direction:column;min-height:0;overflow-y:auto;padding:16px;gap:16px}
.tk-chat-insp-hd{display:flex;align-items:center;justify-content:space-between;gap:8px}
.tk-chat-insp-hd h3{margin:0;font-size:13px;font-weight:600;color:var(--tk-fg)}
.tk-chat-msg{display:flex;flex-direction:column;gap:6px;max-width:100%}
.tk-chat-msg-user{align-items:flex-end}
.tk-chat-user-bubble{max-width:min(78%,560px);padding:11px 16px;border-radius:18px 18px 4px 18px;background:var(--tk-surface-2);color:var(--tk-fg);font-size:14.5px;line-height:1.58;white-space:pre-wrap;word-break:break-word}
[data-theme="light"] .tk-chat-user-bubble{background:var(--tk-surface-2);border:1px solid var(--tk-border)}
.tk-chat-msg-asst{align-items:stretch;gap:8px}
.tk-chat-asst-hd{display:flex;align-items:center;justify-content:space-between;gap:10px}
.tk-chat-asst-id{display:inline-flex;align-items:center;gap:8px;min-width:0}
.tk-chat-avatar{width:22px;height:22px;border-radius:6px;flex-shrink:0;background:var(--tk-surface-2);display:grid;place-items:center;color:var(--tk-accent-fg)}
.tk-chat-model{font-size:12.5px;font-weight:600;color:var(--tk-fg);letter-spacing:-0.01em}
.tk-chat-meta{font-size:11.5px;color:var(--tk-subtle);font-variant-numeric:tabular-nums;display:inline-flex;align-items:center;gap:8px}
.tk-chat-asst-body{padding-left:30px;display:flex;flex-direction:column;gap:10px;min-width:0}
.tk-chat-thinking{display:inline-flex;align-items:center;gap:8px;align-self:flex-start;padding:4px 0;font-size:12.5px;font-weight:500;color:var(--tk-muted)}
.tk-chat-think-dot{width:6px;height:6px;border-radius:50%;background:var(--tk-accent);animation:tk-pulse-dot 1.2s var(--tk-ease) infinite}
.tk-chat-think-txt{animation:tk-think-fade 1.6s ease-in-out infinite}
@keyframes tk-pulse-dot{0%,100%{opacity:.3;transform:scale(.8)}50%{opacity:1;transform:scale(1.18)}}
@keyframes tk-think-fade{0%,100%{opacity:.55}50%{opacity:1}}
details.tk-chat-thought{border:0;background:transparent}
details.tk-chat-thought>summary{list-style:none;cursor:pointer;padding:4px 8px;margin-left:-8px;border-radius:7px;display:inline-flex;align-items:center;gap:10px;font-size:12.5px;font-weight:500;color:var(--tk-muted);user-select:none;transition:color 130ms var(--tk-ease),background 130ms var(--tk-ease)}
details.tk-chat-thought>summary.live{color:var(--tk-fg)}
details.tk-chat-thought>summary:hover{color:var(--tk-fg);background:var(--tk-surface)}
details.tk-chat-thought>summary::-webkit-details-marker,details.tk-chat-tool>summary::-webkit-details-marker{display:none}
.tk-chat-thought-l,.tk-chat-tool-l{display:inline-flex;align-items:center;gap:6px;min-width:0}
.tk-chat-thought-chev{transition:transform 160ms var(--tk-ease);flex-shrink:0;opacity:.7}
details.tk-chat-thought[open] .tk-chat-thought-chev{transform:rotate(90deg)}
.tk-chat-thought-body{margin-top:6px;padding:10px 14px;border-radius:10px;background:var(--tk-shell);font-size:12.5px;line-height:1.62;color:var(--tk-muted);white-space:pre-wrap;word-break:break-word;max-height:240px;overflow-y:auto}
[data-theme="light"] .tk-chat-thought-body{background:var(--tk-surface-2)}
details.tk-chat-tool{border:1px solid var(--tk-border);border-radius:10px;background:var(--tk-shell);overflow:hidden}
details.tk-chat-tool>summary{list-style:none;cursor:pointer;padding:7px 11px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12px;font-weight:600;color:var(--tk-fg);user-select:none}
.tk-chat-prose{font-size:15px;line-height:1.72;color:var(--tk-fg);max-width:68ch;word-break:break-word}
.tk-chat-prose p{margin:0 0 11px}.tk-chat-prose p:last-child{margin-bottom:0}
.tk-chat-prose h2{margin:20px 0 8px;font-size:18px;font-weight:700;letter-spacing:-0.02em;line-height:1.3}
.tk-chat-prose h3{margin:16px 0 6px;font-size:15.5px;font-weight:700;letter-spacing:-0.015em;line-height:1.35}
.tk-chat-prose h4{margin:14px 0 4px;font-size:14.5px;font-weight:600;color:var(--tk-fg)}
.tk-chat-prose ul,.tk-chat-prose ol{margin:6px 0 12px;padding-left:22px;display:flex;flex-direction:column;gap:6px}
.tk-chat-prose li::marker{color:var(--tk-subtle)}
.tk-chat-prose code{font-size:13px;padding:1.5px 5px;border-radius:5px;background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-chat-quote{margin:10px 0;padding:8px 14px;border-radius:8px;background:var(--tk-surface);color:var(--tk-muted);font-style:italic}
.tk-chat-hr{border:0;height:1px;background:var(--tk-border);margin:14px 0}
.tk-chat-code{margin:12px 0;border-radius:11px;overflow:hidden;border:1px solid var(--tk-border);background:#0c0d11;color:#e5e7eb}
[data-theme="light"] .tk-chat-code{background:#181a22;border-color:#2c3040;color:#f3f4f6}
.tk-chat-code-hd{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 12px;background:#13151c;border-bottom:1px solid #222531;font-size:11.5px;font-weight:600;color:#8f96a8}
.tk-chat-code pre{margin:0;padding:13px 15px;overflow-x:auto;font-size:12.5px;line-height:1.6}
.tk-chat-code pre code{background:transparent;border:0;padding:0;color:inherit;font-size:inherit}
.tk-chat-cursor{display:inline-block;width:7px;height:16px;margin-left:2px;vertical-align:-3px;border-radius:2px;background:var(--tk-accent);animation:tk-caret 900ms steps(1) infinite}
@keyframes tk-caret{0%,49%{opacity:1}50%,100%{opacity:0}}
.tk-copy-btn,.tk-chat-act{display:inline-flex;align-items:center;gap:5px;height:26px;padding:0 8px;border-radius:6px;border:0;background:transparent;color:var(--tk-muted);font-size:11.5px;font-weight:500;cursor:pointer;transition:background 130ms var(--tk-ease),color 130ms var(--tk-ease)}
.tk-copy-btn:hover,.tk-chat-act:hover{background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-chat-code-hd .tk-copy-btn{color:#9ca3b4}
.tk-chat-code-hd .tk-copy-btn:hover{background:#232634;color:#f3f4f6}
.tk-copy-btn .tk-ico-check,.tk-copy-btn.copied .tk-ico-copy{display:none}
.tk-copy-btn.copied{color:var(--tk-ok-fg)}
.tk-copy-btn.copied .tk-ico-check{display:inline-flex}
.tk-chat-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;min-height:26px;margin-top:2px}
.tk-chat-foot-user{justify-content:flex-end}
.tk-chat-actions{display:inline-flex;align-items:center;gap:2px;opacity:.48;transition:opacity 140ms var(--tk-ease)}
.tk-chat-msg:hover .tk-chat-actions,.tk-chat-msg:focus-within .tk-chat-actions{opacity:1}
.tk-chat-branch{display:inline-flex;align-items:center;gap:2px;padding:2px;border-radius:7px;background:var(--tk-surface);font-size:11.5px;font-weight:600;font-variant-numeric:tabular-nums;color:var(--tk-muted)}
.tk-chat-branch button{width:22px;height:22px;padding:0;border:0;border-radius:5px;background:transparent;color:var(--tk-muted);display:grid;place-items:center;cursor:pointer}
.tk-chat-branch button:hover:not(:disabled){background:var(--tk-surface-2);color:var(--tk-fg)}
.tk-chat-branch button:disabled{opacity:.35;cursor:not-allowed}
.tk-chat-branch span{padding:0 5px;color:var(--tk-fg)}
.tk-chat-tool-name{font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;font-size:12px}
.tk-chat-tool-body{padding:10px 12px;border-top:1px solid var(--tk-border);background:var(--tk-bg);display:flex;flex-direction:column;gap:8px;font-size:12px}
.tk-chat-tool-pre{margin:0;padding:8px 10px;border-radius:7px;background:var(--tk-shell);overflow-x:auto;font-size:11.5px;color:var(--tk-muted)}
.tk-chat-dec{display:flex;flex-direction:column;gap:10px}
.tk-chat-dec-hd{display:flex;align-items:center;justify-content:space-between;gap:8px}
.tk-chat-dec-title{font-size:12.5px;font-weight:600;color:var(--tk-fg)}
.tk-chat-dec-rows{display:flex;flex-direction:column;gap:7px}
.tk-chat-dec-row{display:flex;flex-direction:column;gap:3px}
.tk-chat-dec-lbl{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12px;color:var(--tk-muted);font-variant-numeric:tabular-nums}
.tk-chat-dec-lbl strong{color:var(--tk-fg);font-weight:500}
.tk-chat-dec-track{display:block;width:100%;height:5px;border-radius:999px;background:var(--tk-surface-2);overflow:hidden}
.tk-chat-dec-fill{height:100%;border-radius:999px;background:var(--tk-border-hi);fill:var(--tk-border-hi);transition:width 240ms var(--tk-ease)}
.tk-chat-dec-fill.hi{background:var(--tk-accent);fill:var(--tk-accent)}
.tk-chat-empty{max-width:600px;width:100%;margin:auto;padding:24px 8px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:12px}
.tk-chat-empty-mark{width:54px;height:54px;border-radius:15px;background:var(--tk-surface);border:1px solid var(--tk-border);display:grid;place-items:center;box-shadow:0 8px 24px var(--tk-shadow)}
.tk-chat-empty h1{margin:4px 0 0;font-size:25px;font-weight:700;letter-spacing:-0.03em;color:var(--tk-fg)}
.tk-chat-empty p{margin:0;font-size:14px;line-height:1.55;color:var(--tk-muted);max-width:46ch}
.tk-chat-starters{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;width:100%;margin-top:12px}
.tk-chat-starter{text-align:left;padding:13px 15px;border-radius:12px;border:1px solid var(--tk-border);background:var(--tk-surface);color:var(--tk-fg);cursor:pointer;display:flex;flex-direction:column;gap:4px;transition:border-color 140ms var(--tk-ease),background 140ms var(--tk-ease),transform 140ms var(--tk-ease)}
.tk-chat-starter:hover{border-color:var(--tk-border-hi);background:var(--tk-surface-2);transform:translateY(-1px)}
.tk-chat-starter-hd{display:flex;align-items:center;justify-content:space-between;gap:8px}
.tk-chat-starter-ico{color:var(--tk-subtle);flex-shrink:0;transition:transform 140ms var(--tk-ease),color 140ms var(--tk-ease)}
.tk-chat-starter:hover .tk-chat-starter-ico{color:var(--tk-fg);transform:translate(1px,-1px)}
.tk-chat-starter strong{font-size:13px;font-weight:600}
.tk-chat-starter span{font-size:12px;line-height:1.45;color:var(--tk-muted)}
.tk-chat-jump{position:absolute;left:50%;bottom:136px;transform:translateX(-50%);z-index:12;display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 13px;border-radius:999px;border:1px solid var(--tk-border-hi);background:var(--tk-surface);color:var(--tk-fg);font-size:12px;font-weight:600;cursor:pointer;box-shadow:0 8px 24px var(--tk-shadow)}
.tk-chat-jump:hover{border-color:var(--tk-accent);transform:translateX(-50%) translateY(-1px)}
.tk-chat-composer-dock{padding:6px 24px 12px;background:linear-gradient(to top,var(--tk-bg) 78%,transparent)}
.tk-chat-composer{max-width:740px;width:100%;margin:0 auto;background:var(--tk-surface);border:1px solid var(--tk-border-hi);border-radius:18px;padding:12px 14px 10px;display:flex;flex-direction:column;gap:8px;box-shadow:0 10px 30px var(--tk-shadow),0 1px 0 var(--tk-specular) inset;transition:border-color 150ms var(--tk-ease),box-shadow 150ms var(--tk-ease)}
.tk-chat-composer:focus-within{border-color:var(--tk-accent-bd);box-shadow:0 10px 32px var(--tk-shadow),0 0 0 2px var(--tk-accent-soft)}
.tk-chat-input{width:100%;min-height:40px;max-height:180px;resize:none;border:0;background:transparent;color:var(--tk-fg);font-family:inherit;font-size:14.5px;line-height:1.52;padding:2px 4px;caret-color:var(--tk-accent);outline:none}
.tk-chat-input::placeholder{color:var(--tk-subtle)}.tk-chat-input:focus-visible{outline:none}
.tk-chat-comp-bar{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.tk-chat-comp-l,.tk-chat-comp-r{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}
.tk-chat-comp-foot{max-width:740px;margin:6px auto 0;text-align:center;font-size:11px;color:var(--tk-subtle)}
.tk-chat-select{height:30px;padding:0 10px;border-radius:8px;border:1px solid var(--tk-border);background:var(--tk-bg);color:var(--tk-fg);font-size:12px;font-weight:500;cursor:pointer}
.tk-chat-pill-btn{height:30px;padding:0 10px;border-radius:8px;border:1px solid var(--tk-border);background:transparent;color:var(--tk-muted);display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:500;cursor:pointer;transition:background 130ms var(--tk-ease),color 130ms var(--tk-ease),border-color 130ms var(--tk-ease)}
.tk-chat-pill-btn:hover{background:var(--tk-surface-2);color:var(--tk-fg);border-color:var(--tk-border-hi)}
.tk-chat-pill-btn.on{background:var(--tk-accent-soft);border-color:var(--tk-accent-bd);color:var(--tk-accent-fg)}
.tk-eff-bars{display:inline-flex;align-items:flex-end;gap:1.5px;height:11px}
.tk-eff-bars span{width:2.5px;border-radius:1px;background:currentColor;opacity:.28}
.tk-eff-bars span.lit{opacity:1}
.tk-eff-bars .b1{height:4px}.tk-eff-bars .b2{height:7px}.tk-eff-bars .b3{height:10px}
.tk-chat-send{height:32px;min-width:32px;padding:0 9px;border-radius:9px;border:0;background:var(--tk-accent);color:#fff;display:inline-flex;align-items:center;justify-content:center;gap:5px;font-size:12px;font-weight:600;cursor:pointer;transition:background 130ms var(--tk-ease),transform 120ms var(--tk-ease)}
.tk-chat-send:hover{background:var(--tk-accent-hi);transform:translateY(-1px)}
.tk-chat-send.stop{background:var(--tk-err-bg);color:var(--tk-err-fg);border:1px solid var(--tk-err-bd);padding:0 11px}
.tk-dec-page{max-width:1240px;width:100%;margin:0 auto;display:flex;flex-direction:column;gap:18px}
.tk-dec-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 16px;border-radius:12px;background:var(--tk-surface);border:1px solid var(--tk-border)}
.tk-dec-sec{background:var(--tk-surface);border:1px solid var(--tk-border);border-radius:12px;padding:16px 18px;display:flex;flex-direction:column;gap:12px}
.tk-dec-sec-hd{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.tk-dec-sec-hd h3{margin:0;font-size:14px;font-weight:700;color:var(--tk-fg)}
.tk-dec-grid-2{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,.85fr);gap:16px;align-items:start}
.tk-dec-qlist{display:flex;flex-direction:column;gap:10px}
.tk-dec-qcard{padding:12px;border-radius:10px;background:var(--tk-shell);border:1px solid var(--tk-border);display:flex;flex-direction:column;gap:8px}
.tk-dec-qrow{display:grid;grid-template-columns:minmax(0,1fr) 136px 28px;gap:8px;align-items:center}
.tk-dec-res-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.tk-dec-drop{border:1px dashed var(--tk-border-hi);border-radius:10px;padding:12px 14px;background:var(--tk-bg);color:var(--tk-muted);font-size:12.5px;cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:10px;transition:border-color 140ms var(--tk-ease),background 140ms var(--tk-ease)}
.tk-dec-drop:hover,.tk-dec-drop.active{border-color:var(--tk-accent);background:var(--tk-accent-soft);color:var(--tk-fg)}
.tk-dec-ta{width:100%;min-height:86px;padding:10px 12px;border-radius:9px;border:1px solid var(--tk-border-hi);background:var(--tk-bg);color:var(--tk-fg);font-family:inherit;font-size:13px;line-height:1.5;resize:vertical}
.tk-dec-ta.tk-mono{font-family:ui-monospace,'SFMono-Regular',Menlo,monospace;font-size:12px;min-height:240px}
.tk-dec-splitter{min-height:340px;background:var(--tk-surface);border-color:var(--tk-border)}
.tk-dec-splitter>.tk-split-pane:first-child{flex:0 0 54%}
.tk-dec-splitter>.tk-split-pane{padding:12px;display:flex;flex-direction:column;gap:12px}
.tk-code-ed{position:relative;flex:1;min-height:260px;border-radius:10px;border:1px solid var(--tk-border-hi);background:#0c0d11;overflow:hidden;transition:border-color 140ms var(--tk-ease),box-shadow 140ms var(--tk-ease)}
[data-theme="light"] .tk-code-ed{background:#181a22;border-color:#2c3040}
.tk-code-ed:focus-within{border-color:var(--tk-accent);box-shadow:0 0 0 2px var(--tk-accent-soft)}
.tk-code-ed-pre,.tk-code-ed-ta{margin:0;padding:12px 14px;width:100%;height:100%;min-height:260px;font-family:ui-monospace,'SFMono-Regular','JetBrains Mono',Menlo,Consolas,monospace;font-size:12.5px;line-height:1.6;tab-size:2;white-space:pre-wrap;word-break:break-word;overflow:auto;box-sizing:border-box}
.tk-code-ed-pre{color:#e5e7eb;pointer-events:none;user-select:none}
.tk-code-ed-pre code{font:inherit;background:transparent;border:0;padding:0;color:inherit}
.tk-code-ed-ta{position:absolute;inset:0;border:0;resize:none;background:transparent;color:transparent;-webkit-text-fill-color:transparent;caret-color:#ff6b6e;outline:none}
.tk-code-ed-ta:focus-visible{outline:none}
.tk-hl-key{color:#93c5fd}.tk-hl-str{color:#86efac}.tk-hl-num{color:#fcd34d}.tk-hl-kw{color:#f472b6;font-weight:600}.tk-hl-punc{color:#7c8599}
.tk-hdr-rows{display:flex;flex-direction:column;gap:7px}
.tk-hdr-row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr) 28px;gap:7px;align-items:center}
.tk-btn-eval{height:44px;width:100%;padding:0 20px;border-radius:10px;font-size:14.5px;font-weight:700;letter-spacing:-0.01em;display:inline-flex;align-items:center;justify-content:center;gap:8px}
.tk-dec-preview{display:flex;align-items:center;gap:12px;padding:8px 10px;border-radius:10px;background:var(--tk-bg);border:1px solid var(--tk-border-hi)}
.tk-dec-thumb{width:54px;height:54px;border-radius:7px;object-fit:cover;flex-shrink:0;background:var(--tk-surface-2);border:1px solid var(--tk-border)}
.tk-dec-audio{height:34px;max-width:240px;flex:1;min-width:140px}
.tk-dec-pmeta{flex:1;min-width:0;display:flex;flex-direction:column;gap:2px}
.tk-dec-pname{font-size:12.5px;font-weight:600;color:var(--tk-fg);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tk-chat-tbl-wrap{overflow-x:auto;margin:10px 0;border:1px solid var(--tk-border);border-radius:10px;background:var(--tk-shell)}
.tk-chat-tbl{width:100%;border-collapse:collapse;font-size:13px;line-height:1.5}
.tk-chat-tbl th,.tk-chat-tbl td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--tk-border);vertical-align:top}
.tk-chat-tbl th{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--tk-muted);background:var(--tk-surface-2)}
.tk-chat-tbl tbody tr:last-child td{border-bottom:0}
.tk-chat-tbl tbody tr:hover{background:var(--tk-surface)}
.tk-ta-c{text-align:center !important}.tk-ta-r{text-align:right !important}
@media(max-width:1080px){.tk-chat-shell{grid-template-columns:236px minmax(0,1fr)}.tk-chat-inspector,.tk-reader-toc{display:none}.tk-layout-reader,.tk-dec-grid-2{grid-template-columns:minmax(0,1fr)}}
@media(max-width:780px){.tk-layout-sidebar,.tk-layout-split,.tk-chat-shell{grid-template-columns:minmax(0,1fr)}.tk-bento-8,.tk-bento-6,.tk-bento-4,.tk-bento-3{grid-column:span 12}.tk-chat-sidebar,.tk-chat-comp-foot{display:none}.tk-chat-starters{grid-template-columns:1fr}.tk-chat-asst-body{padding-left:0}.tk-chat-actions{opacity:1}.tk-chat-scroll{padding:16px 12px 20px}.tk-chat-composer-dock{padding:8px 12px 12px}
.tk-topbar{padding:0 12px;gap:8px}
.tk-brand{font-size:14px;gap:7px}
.tk-crumb,.tk-sep,.tk-role-tag{display:none}
.tk-top-right{gap:6px}
.tk-pill{padding:0 9px;font-size:12px}
.tk-layout{grid-template-columns:minmax(0,1fr)}
.tk-sidebar{position:static;height:auto;border-right:0;border-bottom:1px solid var(--tk-border);padding:10px 12px}
.tk-nav-list{flex-direction:row;overflow-x:auto}
.tk-nav-btn{width:auto;white-space:nowrap}
.tk-side-foot{display:none}
.tk-main{padding:16px 12px;min-width:0}
.tk-panel{padding:14px}
.tk-search{max-width:100%;width:100%}
.tk-dropdown{right:12px;left:12px;width:auto}
}
.tk-layout-stage{border:1px solid var(--tk-border);border-radius:10px;background:var(--tk-bg);overflow:hidden;padding:12px}
.tk-layout-stage .tk-topbar{position:static;height:42px;padding:0 12px}
.tk-layout-stage .tk-layout{min-height:210px}
.tk-layout-stage .tk-sidebar{width:152px;padding:10px}
.tk-layout-stage .tk-main{padding:12px}
.tk-layout-stage .tk-shell-chat{height:240px;min-height:240px}
.tk-chat-demo-feed{max-height:460px;overflow-y:auto;padding:8px 4px;display:flex;flex-direction:column;gap:16px}
@media(max-width:520px){
#net-badge{display:none}
.tk-seg-btn{padding:0 8px;font-size:11.5px}
}
@media(prefers-reduced-motion:reduce){
*,*::before,*::after{animation-duration:0.01ms !important;transition-duration:0.01ms !important}
}
"##.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_numeric_sort_and_query_dsl() {
        let _ = dom_reset();
        let data = r#"[
            {"id":"s1","name":"edge-gateway-us","region":"us-east","p95":320,"rps":8420,"status":"ready"},
            {"id":"s2","name":"tls-mlkem-proxy","region":"eu-central","p95":1420,"rps":3180,"status":"ready"},
            {"id":"s3","name":"vector-ivf-index","region":"ap-tokyo","p95":3120,"rps":960,"status":"degraded"},
            {"id":"s4","name":"wasm-asset-cdn","region":"us-east","p95":190,"rps":9640,"status":"ready"},
            {"id":"s5","name":"delta-offset","region":"us-east","p95":-12.5,"rps":100,"status":"ready"}
        ]"#;
        assert_eq!(dom_store_load_json("_test_svcs", data), 5);

        // Numeric-aware ascending sort: -12.5 < 190 < 320 < 1420 < 3120
        assert_eq!(dom_store_sort("_test_svcs", "p95", 1), 5);
        assert_eq!(dom_store_id_at("_test_svcs", 0), "s5");
        assert_eq!(dom_store_id_at("_test_svcs", 1), "s4");
        assert_eq!(dom_store_id_at("_test_svcs", 4), "s3");

        // Regex (`~=`), negated regex (`!~`), exact (`==`), negated exact (`!=`), numeric (`>`, `<=`), combined
        assert_eq!(
            dom_store_filter("_test_svcs", r#"service ~= "edge|tls""#, ""),
            2
        );
        assert_eq!(
            dom_store_filter("_test_svcs", r#"service !~ "edge|tls""#, ""),
            3
        );
        assert_eq!(
            dom_store_filter("_test_svcs", r#"region == "us-east""#, ""),
            3
        );
        assert_eq!(
            dom_store_filter("_test_svcs", r#"region != "ap-tokyo" p95 > 200"#, ""),
            2
        );
        assert_eq!(dom_store_filter("_test_svcs", "p95 <= 320", ""), 3);

        // Verify boot_js includes ephemeral `_`-prefix check, Shift-select, @cursor contextmenu, and VirtualScroller
        let js = dom_boot_js("/app.wasm");
        assert!(js.contains("isEph"));
        assert!(js.contains("'@cursor'"));
        assert!(js.contains("data-vscroll-row-h"));
    }
}
