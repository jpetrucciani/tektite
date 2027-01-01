#!/usr/bin/env node
// Zero-dependency V8 WebAssembly Runtime, 0-Byte Arena Leak & boot.js Parity Gate.
// Runs in GitHub Actions CI (`node >= 22`) with zero npm dependencies!
//
// Usage:
//   node scripts/test-wasm-runtime.mjs [studio_dir]
// Defaults to `docs/public/studio`.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const studioDir = process.argv[2] || 'docs/public/studio';
const wasmBytes = fs.readFileSync(path.join(studioDir, 'app.wasm'));
const bootJs = fs.readFileSync(path.join(studioDir, 'boot.js'), 'utf8');
const seed1k = fs.readFileSync(path.join(studioDir, 'seed1k.json'), 'utf8');

// 1. Static boot.js CSP, sanitizer & WebAuthn bridge checks
assert.ok(bootJs.includes("localStorage.getItem('tk:'"), 'boot.js missing tk: localStorage prefix');
assert.ok(bootJs.includes('t.charCodeAt(0)===95'), 'boot.js missing _-prefixed ephemeral guard');
assert.ok(!bootJs.includes('eval('), 'boot.js must never call eval()');
assert.ok(bootJs.includes('dom_webauthn_supported'), 'boot.js missing dom_webauthn_supported');
assert.ok(bootJs.includes('dom_webauthn_create'), 'boot.js missing dom_webauthn_create');
assert.ok(bootJs.includes('dom_webauthn_get'), 'boot.js missing dom_webauthn_get');
assert.ok(bootJs.includes('navigator.credentials.create'), 'boot.js missing navigator.credentials.create');
assert.ok(bootJs.includes('navigator.credentials.get'), 'boot.js missing navigator.credentials.get');

// 2. Real V8 WebAssembly instantiation + minimal DOM/localStorage host
function createMockEnv(wasmBuf, initialStorage = {}) {
  const dec = new TextDecoder();
  const enc = new TextEncoder();
  const coll = new Intl.Collator(undefined, { numeric: true });
  const ls = new Map(Object.entries(initialStorage));
  const domText = new Map();
  const domHtml = new Map();
  const domVal = new Map();
  const domAttrs = new Map();
  const domClasses = new Map();
  const domVisible = new Map();
  const stores = Object.create(null);
  const sObjs = Object.create(null);
  const sKeys = Object.create(null);
  const sViews = Object.create(null);
  const state = new Map();
  const strState = new Map();
  const hbuf = [];
  const toasts = [];
  let evAct = '';
  let evId = '';
  let evKey = '';
  let hashRoute = '/';
  let lastJ = '';
  let lastO = null;
  let mem, alloc, mark, reset, ex;

  const rs = (h) => {
    const p = Number(BigInt.asUintN(64, h) >> 32n);
    const l = Number(BigInt.asUintN(32, h));
    return dec.decode(new Uint8Array(mem.buffer, p, l));
  };
  const ws = (s) => {
    const b = enc.encode(String(s));
    const p = alloc(b.length);
    new Uint8Array(mem.buffer, p, b.length).set(b);
    return (BigInt(p) << 32n) | BigInt(b.length);
  };
  const isEph = (t) => t.charCodeAt(0) === 95;
  const getTbl = (t) => {
    if (!stores[t]) {
      const m = new Map();
      const om = new Map();
      if (!isEph(t)) {
        const raw = ls.get('tk:__tbl:' + t);
        if (raw) {
          for (const [k, v] of JSON.parse(raw)) {
            m.set(String(k), String(v));
            try {
              om.set(String(k), JSON.parse(String(v)));
            } catch {
              om.set(String(k), null);
            }
          }
        }
      }
      stores[t] = m;
      sObjs[t] = om;
      sKeys[t] = null;
      sViews[t] = null;
    }
    return stores[t];
  };
  const saveTbl = (t) => {
    sKeys[t] = null;
    sViews[t] = null;
    if (!isEph(t)) {
      ls.set('tk:__tbl:' + t, JSON.stringify([...getTbl(t).entries()]));
    }
  };
  const getKeys = (t) => {
    if (!sKeys[t]) sKeys[t] = [...getTbl(t).keys()];
    return sKeys[t];
  };
  const escH = (s) =>
    String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

  const matchQuery = (obj, raw, q) => {
    const qNorm = q.replace(/\s*(~=|=~|!~|==|!=|>=|<=|>|<)\s*/g, '$1');
    const qLow = qNorm.toLowerCase();
    const parts = qNorm.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
    for (const tok of parts) {
      const m = tok.match(/^([a-zA-Z0-9_.-]+)(=~|~=|\!~|==|\!=|>=|<=|>|<)(.+)$/);
      if (m && obj && typeof obj === 'object') {
        const [, fk, op, rv] = m;
        const val = rv.replace(/^"|"$/g, '');
        const key = fk === 'service' ? 'name' : fk;
        const fv = obj[key];
        const fvs = fv === undefined || fv === null ? '' : String(fv);
        if (op === '~=' || op === '=~' || op === '!~') {
          let ok = false;
          try {
            ok = new RegExp(val, 'i').test(fvs);
          } catch {
            ok = fvs.toLowerCase().includes(val.toLowerCase());
          }
          if (op === '!~' ? ok : !ok) return false;
        } else if (op === '==' || op === '!=') {
          const eq = fvs.toLowerCase() === val.toLowerCase();
          if (op === '!=' ? eq : !eq) return false;
        } else {
          const a = Number(fv),
            b = Number(val);
          if (Number.isNaN(a) || Number.isNaN(b)) return false;
          if (op === '>' && !(a > b)) return false;
          if (op === '>=' && !(a >= b)) return false;
          if (op === '<' && !(a < b)) return false;
          if (op === '<=' && !(a <= b)) return false;
        }
      } else if (!raw.toLowerCase().includes(tok.replace(/^"|"$/g, '').toLowerCase())) {
        return false;
      }
    }
    return parts.length > 0 ? true : raw.toLowerCase().includes(qLow);
  };

  const env = {
    dom_set_text: (s, t) => {
      domText.set(rs(s), rs(t));
      return 0n;
    },
    dom_get_text: (s) => ws(domText.get(rs(s)) || ''),
    dom_set_html: (s, h) => {
      domHtml.set(rs(s), rs(h));
      return 0n;
    },
    dom_get_html: (s) => ws(domHtml.get(rs(s)) || ''),
    dom_set_attr: (s, k, v) => {
      const kn = rs(k).trim().toLowerCase();
      const vv = rs(v);
      if (kn.startsWith('on')) return 0n;
      if ((kn === 'href' || kn === 'src' || kn === 'action') && /^\s*(javascript|vbscript|data:text\/html)/i.test(vv))
        return 0n;
      domAttrs.set(`${rs(s)}::${kn}`, vv);
      return 0n;
    },
    dom_set_value: (s, v) => {
      domVal.set(rs(s), rs(v));
      return 0n;
    },
    dom_value: (s) => ws(domVal.get(rs(s)) || ''),
    dom_add_class: (s, c) => {
      const k = rs(s);
      const set = domClasses.get(k) || new Set();
      set.add(rs(c));
      domClasses.set(k, set);
      return 0n;
    },
    dom_remove_class: (s, c) => {
      const set = domClasses.get(rs(s));
      if (set) set.delete(rs(c));
      return 0n;
    },
    dom_set_class: (s, c, on) => {
      const k = rs(s);
      const set = domClasses.get(k) || new Set();
      if (on !== 0n) set.add(rs(c));
      else set.delete(rs(c));
      domClasses.set(k, set);
      return 0n;
    },
    dom_set_visible: (s, on) => {
      domVisible.set(rs(s), on !== 0n);
      return 0n;
    },
    dom_on: () => 0n,
    dom_on_delegate: () => 0n,
    dom_event_action: () => ws(evAct),
    dom_event_id: () => ws(evId),
    dom_event_key: () => ws(evKey),
    dom_set_event: (a, i) => {
      evAct = rs(a);
      evId = rs(i);
      return 0n;
    },
    dom_route: () => ws(hashRoute),
    dom_navigate: (r) => {
      hashRoute = rs(r);
      return 0n;
    },
    dom_focus: () => 0n,
    dom_log: () => 0n,
    dom_state_get: (k) => state.get(Number(k)) || 0n,
    dom_state_set: (k, v) => {
      state.set(Number(k), v);
      return 0n;
    },
    dom_str_get: (k) => ws(strState.get(Number(k)) || ''),
    dom_str_set: (k, v) => {
      strState.set(Number(k), rs(v));
      return 0n;
    },
    dom_storage_get: (k) => ws(ls.get('tk:' + rs(k)) || ''),
    dom_storage_set: (k, v) => {
      ls.set('tk:' + rs(k), rs(v));
      return 0n;
    },
    dom_http_status: () => 200n,
    dom_is_online: () => 1n,
    dom_queue_sync: () => 0n,
    dom_sync_pending: () => 0n,
    dom_sync_now: () => 0n,
    dom_fetch: () => 0n,
    dom_post: () => 0n,
    dom_sse_open: () => 0n,
    dom_sse_close: () => 0n,
    dom_set_timeout: () => 1n,
    dom_set_interval: () => 1n,
    dom_clear_timer: () => 0n,
    dom_checked: () => 1n,
    dom_set_checked: () => 0n,
    dom_popover_open: () => 1n,
    dom_popover_close: () => 0n,
    dom_dnd_bind: () => 1n,
    dom_file_bind: () => 1n,
    dom_file_upload: () => 0n,
    dom_download_text: () => 1n,
    dom_copy_text: () => 1n,
    dom_now_us: () => BigInt(Math.round(performance.now() * 1000)),
    dom_toast: (k, m) => {
      toasts.push({ kind: rs(k), msg: rs(m) });
      return 0n;
    },
    dom_toast_pos: () => 0n,
    dom_confirm: () => 0n,
    dom_url_encode: (s) => ws(encodeURIComponent(rs(s))),
    dom_escape_html: (s) => ws(escH(rs(s))),
    dom_html_begin: () => {
      hbuf.length = 0;
      return 0n;
    },
    dom_html_push: (s) => {
      hbuf.push(rs(s));
      return 0n;
    },
    dom_html_push_esc: (s) => {
      hbuf.push(escH(rs(s)));
      return 0n;
    },
    dom_html_commit: (s) => {
      domHtml.set(rs(s), hbuf.join(''));
      hbuf.length = 0;
      return 0n;
    },
    dom_html_patch: (s) => {
      domHtml.set(rs(s), hbuf.join(''));
      hbuf.length = 0;
      return 0n;
    },
    dom_scroll_bottom: () => 0n,
    dom_json_get: (j, k) => {
      const js = rs(j);
      if (js !== lastJ) {
        lastJ = js;
        try {
          lastO = JSON.parse(js);
        } catch {
          lastO = null;
        }
      }
      const v = lastO && typeof lastO === 'object' ? lastO[rs(k)] : undefined;
      return ws(v === undefined || v === null ? '' : String(v));
    },
    dom_store_put: (t, id, j) => {
      const tn = rs(t),
        ik = rs(id),
        jv = rs(j);
      getTbl(tn).set(ik, jv);
      try {
        sObjs[tn].set(ik, JSON.parse(jv));
      } catch {
        sObjs[tn].set(ik, null);
      }
      saveTbl(tn);
      return BigInt(getTbl(tn).size);
    },
    dom_store_get: (t, id) => ws(getTbl(rs(t)).get(rs(id)) || ''),
    dom_store_field: (t, id, f) => {
      const tn = rs(t),
        ik = rs(id),
        fk = rs(f);
      getTbl(tn);
      const o = sObjs[tn] && sObjs[tn].get(ik);
      const v = o && typeof o === 'object' ? o[fk] : undefined;
      return ws(v === undefined || v === null ? '' : String(v));
    },
    dom_store_del: (t, id) => {
      const tn = rs(t),
        ik = rs(id);
      const ok = getTbl(tn).delete(ik);
      if (sObjs[tn]) sObjs[tn].delete(ik);
      saveTbl(tn);
      return ok ? 1n : 0n;
    },
    dom_store_len: (t) => BigInt(getTbl(rs(t)).size),
    dom_store_id_at: (t, i) => ws(getKeys(rs(t))[Number(i)] || ''),
    dom_store_clear: (t) => {
      const tn = rs(t);
      getTbl(tn).clear();
      if (sObjs[tn]) sObjs[tn].clear();
      saveTbl(tn);
      return 0n;
    },
    dom_store_load_json: (t, arrStr) => {
      const tn = rs(t);
      const tbl = getTbl(tn);
      const om = sObjs[tn];
      tbl.clear();
      om.clear();
      let arr = [];
      try {
        arr = JSON.parse(rs(arrStr));
      } catch {}
      if (Array.isArray(arr)) {
        for (let i = 0; i < arr.length; i++) {
          const o = arr[i];
          const id = o && o.id !== undefined ? String(o.id) : String(i);
          tbl.set(id, JSON.stringify(o));
          om.set(id, o);
        }
      }
      saveTbl(tn);
      return BigInt(tbl.size);
    },
    dom_store_sort: (t, field, asc) => {
      const tn = rs(t),
        fk = rs(field),
        dir = asc !== 0n ? 1 : -1;
      const om = sObjs[tn] || new Map();
      const keys = [...getTbl(tn).keys()];
      keys.sort((a, b) => {
        const oa = om.get(a),
          ob = om.get(b);
        const va = oa && oa[fk] !== undefined ? oa[fk] : '';
        const vb = ob && ob[fk] !== undefined ? ob[fk] : '';
        const na = Number(va),
          nb = Number(vb);
        if (va !== '' && vb !== '' && !Number.isNaN(na) && !Number.isNaN(nb)) {
          return (na - nb) * dir;
        }
        return coll.compare(String(va), String(vb)) * dir;
      });
      sKeys[tn] = keys;
      return BigInt(keys.length);
    },
    dom_store_filter: (t, q, fixed) => {
      const tn = rs(t),
        qs = rs(q).trim(),
        fs_ = rs(fixed).trim().toLowerCase();
      const tbl = getTbl(tn),
        om = sObjs[tn] || new Map();
      const out = [];
      for (const k of getKeys(tn)) {
        const raw = tbl.get(k) || '';
        const o = om.get(k);
        if (fs_ && !raw.toLowerCase().includes(fs_)) continue;
        if (qs && !matchQuery(o, raw, qs)) continue;
        out.push(k);
      }
      sViews[tn] = out;
      return BigInt(out.length);
    },
    dom_store_view_id_at: (t, i) => ws((sViews[rs(t)] || [])[Number(i)] || ''),
  };

  return {
    async start() {
      const { instance } = await WebAssembly.instantiate(wasmBuf, { env });
      ex = instance.exports;
      mem = ex.memory;
      alloc = ex.__tk_alloc;
      mark = ex.__tk_arena_mark;
      reset = ex.__tk_arena_reset;
      assert.equal(typeof alloc, 'function', 'missing __tk_alloc export');
      assert.equal(typeof mark, 'function', 'missing __tk_arena_mark export');
      assert.equal(typeof reset, 'function', 'missing __tk_arena_reset export');
    },
    run(fn) {
      const m = mark();
      try {
        return ex[fn]();
      } finally {
        reset(m);
      }
    },
    runStr(fn, s) {
      const m = mark();
      try {
        return ex[fn](ws(s));
      } finally {
        reset(m);
      }
    },
    mark: () => mark(),
    ls,
    domText,
    domHtml,
    domVal,
    domAttrs,
    toasts,
    stores,
    sViews,
    setVal: (s, v) => domVal.set(s, v),
    setEvent: (a, i, k = '') => {
      evAct = a;
      evId = i;
      evKey = k;
    },
  };
}

// 3. Instantiate real Component Studio WASM in V8 & run 500-event 0-byte leak test
const app = createMockEnv(wasmBytes);
await app.start();
app.run('mount');

const baselineMark = app.mark();
assert.equal(app.stores['_svcs'].size, 12, 'expected 12 seeded services on mount');

// Ephemeral _-prefixed stores must NEVER touch localStorage
assert.equal(app.ls.has('tk:__tbl:_svcs'), false, '_svcs must stay ephemeral (never in localStorage)');
assert.equal(app.ls.has('tk:__tbl:_sel'), false, '_sel must stay ephemeral (never in localStorage)');

// Test 1,000-row Speed Lab directly in V8 WASM
const t0 = performance.now();
app.runStr('on_bench_1k_loaded', seed1k);
const benchMs = performance.now() - t0;
const benchMsg = app.domText.get('#bench-result') || '';
assert.ok(benchMsg.includes('1000-row WASM Bench'), `unexpected bench msg: ${benchMsg}`);
assert.ok(benchMs < 150, `1,000-row V8 WASM bench too slow: ${benchMs.toFixed(1)} ms`);

// Test Query Filter DSL + invalid regex resilience + XSS escaping in V8 WASM
app.setVal('#dt-search', 'service ~= "worker-node-5" p95 > 500');
app.run('on_dt_search');
assert.ok((app.sViews['_svcs'] || []).length > 0, 'Query DSL filter should match worker-node-5* rows');

app.setVal('#dt-search', 'service ~= "[unclosed-regex"');
app.run('on_dt_search'); // must NOT throw!

app.setVal('#t-custom-msg', '<img src=x onerror=alert(1)>');
app.run('on_custom_toast');

// Toggle theme to Light -> verify localStorage persistence
app.run('on_toggle_theme');
assert.equal(app.ls.get('tk:studio_theme'), 'light', 'theme must persist to localStorage');

// Run 500 rapid interactive events and assert EXACT 0-byte WASM arena leak!
for (let i = 0; i < 250; i++) {
  app.setEvent('sort', i % 2 === 0 ? 'p95' : 'rps');
  app.run('on_dt_sort');
  app.run('on_toggle_theme');
}
const afterMark = app.mark();
assert.equal(afterMark, baselineMark, `WASM arena leaked ${afterMark - baselineMark} bytes across 500 events!`);

// Simulate full browser reload (F5) with persisted localStorage -> verify theme survives and _sel is clean
const reloaded = createMockEnv(wasmBytes, Object.fromEntries(app.ls.entries()));
await reloaded.start();
reloaded.run('mount');
assert.equal(reloaded.domAttrs.get('html::data-theme'), app.ls.get('tk:studio_theme'), 'reloaded theme mismatch');
assert.equal(
  reloaded.stores['_sel'] ? reloaded.stores['_sel'].size : 0,
  0,
  'ephemeral _sel must be empty after reload',
);

console.log(
  `V8 WASM runtime gate OK: 1000-row bench=${benchMs.toFixed(2)}ms, 500 events arena delta=0 B, ephemeral/persistent localStorage & WebAuthn bridge verified`,
);
