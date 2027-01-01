---
layout: home

hero:
  name: tektite
  text: Systems speed, scripting ergonomics
  tagline: A zero-GC, memory-safe systems language with Mutable Value Semantics, decidable contracts, 14.1&nbsp;KB standalone binaries, portable SIMD &amp; GPU compute, and ~1.6&nbsp;ms incremental checks.
  image:
    src: /tektite.svg
    alt: Tektite interlocking obsidian and crimson Penrose prism
  actions:
    - theme: brand
      text: Get Started
      link: /getting-started
    - theme: alt
      text: Live WASM Studio ↗
      link: /studio/index.html
      target: _blank
    - theme: alt
      text: Benchmarks
      link: /BENCHMARKS
---

<div class="tk-workbench">
  <div class="tk-panel">
    <div class="tk-panel-head">
      <h2 class="tk-panel-title">Verified <code>.tek</code> in 24 lines</h2>
      <span class="tk-panel-meta">0.40 ms check · 14.1 KB ELF</span>
    </div>

```tek
total
pub fn clamp_index(x: i64, limit: i64) -> i64
    where limit >= 1
    ensures result >= 0 && result < limit
{
    if x < 0 { return 0 }
    if x >= limit { return limit - 1 }
    return x
}

pub fn safe_avg(sum: i64, count: i64) -> Result<i64, Str> {
    if count == 0 { return Err("empty input") }
    return Ok(sum / count)
}

pub fn main() -> i64 {
    let scores = [12, 48, 75, 91, 64]
    let top = scores.filter(|x| x >= 50).fold(0, |acc, x| acc + x)
    let avg = safe_avg(top, 3).unwrap_or(0)
    let n = scores.len()
    if n >= 1 {
        let slot = clamp_index(avg, n)
        let _ = str_print(f"top={top} avg={avg} slot={slot}")
    }
    return 0
}
```

  </div>

  <div class="tk-panel">
    <div class="tk-panel-head">
      <h2 class="tk-panel-title">Install &amp; run in 30 seconds</h2>
      <span class="tk-panel-meta">Linux · macOS · Windows</span>
    </div>

```bash
# 1. Install prebuilt static binary (Linux x86_64)
mkdir -p ~/.local/bin
REL=https://github.com/jpetrucciani/tektite/releases/latest/download
curl -fsSL "$REL/tektite-x86_64-linux" -o ~/.local/bin/tektite
chmod +x ~/.local/bin/tektite
export PATH="$HOME/.local/bin:$PATH"

# 2. Scaffold, check (~1.6 ms), run, and build
tektite new hello && cd hello
tektite check .
tektite run .
tektite build --release . -o hello && ./hello
```

  <p class="tk-panel-note">
    Also ships <code>aarch64-linux</code>, <code>aarch64-darwin</code>, <code>x86_64-windows.exe</code>, Nix <code>default.nix</code>, and source builds in <a href="/getting-started">Getting Started</a>.
  </p>
  </div>
</div>

<h2 class="tk-section-heading">Built for one-stack systems and application engineering</h2>

<div class="tk-pillars">
  <a class="tk-pillar" href="/BENCHMARKS">
    <div class="tk-pillar-head">
      <svg class="tk-pillar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true">
        <polygon points="13 2 4 14 11 14 11 22 20 10 13 10 13 2"/>
      </svg>
      <span class="tk-pillar-title">Standalone speed &amp; tiny binaries</span>
    </div>
    <p class="tk-pillar-desc">14.1 KB zero-runtime ELFs, 1.59 ms BLAKE3 incremental checks, 5-target <code>--standalone</code> builds, and 16/16 pure-compute wins vs Rust and Go.</p>
    <span class="tk-pillar-link">View 13 benchmark suites →</span>
  </a>

  <a class="tk-pillar" href="/LANGUAGE">
    <div class="tk-pillar-head">
      <svg class="tk-pillar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true">
        <polygon points="12 2 21 7 21 15 12 22 3 15 3 7 12 2"/>
        <polyline points="8.5 12 11 14.5 16 9.5"/>
      </svg>
      <span class="tk-pillar-title">Zero-GC safety &amp; verified contracts</span>
    </div>
    <p class="tk-pillar-desc">Mutable Value Semantics removes lifetime gymnastics, while capability-gated <code>SysRaw</code>, decidable contracts, and 25 TLA+ specs guard critical paths.</p>
    <span class="tk-pillar-link">Read Language Reference →</span>
  </a>

  <a class="tk-pillar" href="/simd-and-gpu">
    <div class="tk-pillar-head">
      <svg class="tk-pillar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true">
        <rect x="6" y="6" width="12" height="12"/>
        <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>
      </svg>
      <span class="tk-pillar-title">Portable SIMD, GPU &amp; native data</span>
    </div>
    <p class="tk-pillar-desc">24 zero-header SIMD kernels, zero-crate Vulkan/SPIR-V/WGSL and WebGPU compute, plus native Arrow/Parquet and SQLite.</p>
    <span class="tk-pillar-link">Explore SIMD &amp; GPU →</span>
  </a>

  <a class="tk-pillar" href="/fullstack-wasm">
    <div class="tk-pillar-head">
      <svg class="tk-pillar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true">
        <polygon points="12 3 21 8 12 13 3 8 12 3"/>
        <polyline points="3 13 12 18 21 13"/>
        <polyline points="3 17 12 22 21 17"/>
      </svg>
      <span class="tk-pillar-title">Full-stack WASM, desktop &amp; Plan 9</span>
    </div>
    <p class="tk-pillar-desc">Zero-JS WASM apps with 55+ Obsidian components, 3-OS native desktop GUIs (<code>std::ui</code>), and per-process Plan 9 namespaces &amp; 9P2000.</p>
    <span class="tk-pillar-link">Read Full-Stack WASM guide →</span>
  </a>
</div>

<h2 class="tk-section-heading">Choose your path</h2>

<div class="tk-paths">
  <div class="tk-path">
    <span class="tk-path-title">Systems &amp; CLI engineers</span>
    <p class="tk-path-desc">Build standalone binaries, wire parsers, Plan 9 tools, and TLA+-verified services without a GC or heavy toolchain.</p>
    <div class="tk-path-links">
      <a href="/getting-started">Getting Started</a>
      <a href="/plan9-and-unix">Plan 9 &amp; Unix</a>
      <a href="/VERIFICATION">Verification</a>
    </div>
  </div>

  <div class="tk-path">
    <span class="tk-path-title">Data, AI &amp; quant builders</span>
    <p class="tk-path-desc">Run columnar Arrow/Parquet pipelines, AVX-512/NEON SIMD, Vulkan WGSL compute, and zero-copy Python <code>abi3</code> wheels.</p>
    <div class="tk-path-links">
      <a href="/simd-and-gpu">SIMD &amp; GPU</a>
      <a href="/python-libraries">Python abi3</a>
      <a href="/BENCHMARKS">Benchmarks</a>
    </div>
  </div>

  <div class="tk-path">
    <span class="tk-path-title">Full-stack &amp; app developers</span>
    <p class="tk-path-desc">Ship pure-<code>.tek</code> WASM webapps, SSE/WebSocket backends, OpenAI &amp; Decisions clients, and desktop UIs.</p>
    <div class="tk-path-links">
      <a href="/fullstack-wasm">Full-Stack WASM</a>
      <a href="/app-platform">App Platform</a>
      <a href="/examples">Examples (01–65)</a>
    </div>
  </div>
</div>
