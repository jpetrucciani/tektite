# Tektite Design System (`DESIGN.md`)

Tektite's default UI system—shared across **Web/WASM (`std::dom`, `dom::ui_css()`, `dom::brand_svg()`)** and **Native Desktop GUI (`std::ui`)**—derives directly from the interlocking **Obsidian & Crimson Penrose Prism** brand mark (`docs/public/tektite.svg`).

---

## 1. Visual World & Mode

- **Surface Mode:** **Operate** — precision tools, admin consoles, reactive data tables, and native desktop utilities. Scanability, familiar platform controls, contrast, and speed come first.
- **Material World:** **Satin Obsidian & Crimson Lacquer** — warm-neutral volcanic glass surfaces (never cold generic blue-slate), crisp 1 px specular bevel edges, and a restrained crimson lacquer primary accent.
- **Signature Move:**
  1. **Beveled Penrose Prism Mark (`dom::brand_svg()`):** Two interlocked obsidian and crimson beveled diamonds used in topbars and favicons (`/favicon.svg`).
  2. **Specular Top-Crest Hairline:** A 1 px top-edge gradient (`linear-gradient(90deg, #dc3639 0%, #6d7382 32%, transparent 78%)`) across the shell header and primary workspaces, echoing the machined specular ridges of `tektite.svg` without adding decorative clutter.

---

## 2. Color Tokens (WCAG AA+ >= 4.5:1 Body Contrast)

### Dark Theme — Satin Obsidian (`[data-theme="dark"]`, default)

| Token              | Hex                       | Role                                                            |
| :----------------- | :------------------------ | :-------------------------------------------------------------- |
| `--tk-bg`          | `#0b0b0e`                 | Obsidian Void — page/window canvas                              |
| `--tk-shell`       | `#111217`                 | Polished Basalt — topbar & sidebar shell                        |
| `--tk-surface`     | `#16181f`                 | Satin Obsidian — panels, cards, modals                          |
| `--tk-surface-2`   | `#1e2029`                 | Beveled Slate — table headers, secondary controls, hover states |
| `--tk-surface-3`   | `#262934`                 | Elevated Hover — active secondary controls                      |
| `--tk-border`      | `#272a35`                 | Hairline structural border                                      |
| `--tk-border-hi`   | `#3a3e4d`                 | Interactive control border / hover outline                      |
| `--tk-fg`          | `#f3f4f6`                 | Primary foreground (`15.6:1` on surface)                        |
| `--tk-muted`       | `#9ca3b4`                 | Secondary text & labels (`6.4:1` on surface)                    |
| `--tk-subtle`      | `#838a9c`                 | Placeholders & captions (`4.9:1` on `#0b0b0e`)                  |
| `--tk-accent`      | `#c82328`                 | Crimson Lacquer — primary CTA fill (`5.4:1` with `#ffffff`)     |
| `--tk-accent-hi`   | `#b01c21`                 | Hover primary CTA (`6.6:1` with `#ffffff`)                      |
| `--tk-accent-lo`   | `#941519`                 | Pressed primary CTA (`7.8:1` with `#ffffff`)                    |
| `--tk-accent-soft` | `rgba(220, 54, 57, 0.14)` | Active nav / selected filter chip tint                          |
| `--tk-accent-fg`   | `#ffb4b6`                 | Active nav / chip foreground on tinted dark surface             |

### Light Theme — Warm Pumice & Porcelain (`[data-theme="light"]` / `prefers-color-scheme: light`)

| Token              | Hex                       | Role                                       |
| :----------------- | :------------------------ | :----------------------------------------- |
| `--tk-bg`          | `#f4f3ef`                 | Warm Pumice — page/window canvas           |
| `--tk-shell`       | `#faf9f6`                 | Alabaster — topbar & sidebar shell         |
| `--tk-surface`     | `#ffffff`                 | Porcelain — cards, panels, modals          |
| `--tk-surface-2`   | `#eeece6`                 | Chalk — table headers, secondary controls  |
| `--tk-surface-3`   | `#e4e1d9`                 | Hover secondary controls                   |
| `--tk-border`      | `#ddd9cf`                 | Hairline structural border                 |
| `--tk-border-hi`   | `#c5c0b4`                 | Interactive control border                 |
| `--tk-fg`          | `#14151a`                 | Obsidian Ink (`17.2:1` on white)           |
| `--tk-muted`       | `#555966`                 | Secondary text (`6.8:1` on white)          |
| `--tk-subtle`      | `#666a78`                 | Placeholders & captions (`5.1:1` on white) |
| `--tk-accent`      | `#c42327`                 | Crimson Lacquer (`5.5:1` with `#ffffff`)   |
| `--tk-accent-hi`   | `#a61b1f`                 | Hover primary CTA (`7.0:1` with `#ffffff`) |
| `--tk-accent-soft` | `rgba(196, 35, 39, 0.10)` | Active nav / filter chip tint              |
| `--tk-accent-fg`   | `#9f191c`                 | Active nav / chip foreground on light tint |

### Semantic State Tokens (Reserved Strictly for State & Role Series)

- **Success / Online / Done:** Jade (`#22c55e` fill / `#0b2618` dark tint / `#86efac` dark fg; `#15803d` light)
- **Warning / Offline / Pending:** Volcanic Amber (`#eab308` fill / `#291c06` dark tint / `#fde047` dark fg; `#b45309` light)
- **Info / Secondary User (`bob`):** Steel Cyan (`#0ea5e9` / `#0a2230` dark tint / `#7dd3fc` dark fg; `#0369a1` light)
- **Admin / Elevated RBAC:** Amethyst (`#a855f7` / `#241033` dark tint / `#e9d5ff` dark fg; `#7e22ce` light)
- **Danger / Destructive:** Outlined crimson-rose surface (`#2a0e12` dark tint, `#fca5a5` fg, `#7f1d1d` border) paired with explicit action labels (`Delete`, `Purge all notes`, `Sign out`) so destructive actions never visually collide with primary creation CTAs.

---

## 3. Typography, Rhythm & Motion

- **Font Stack (Zero-CDN / Offline-First):**
  - UI Sans: `system-ui, -apple-system, 'Segoe UI', Inter, Roboto, sans-serif`
  - Code / IDs / Scopes / Telemetry: `ui-monospace, 'SFMono-Regular', 'JetBrains Mono', Menlo, Consolas, monospace`
- **Scale & Metrics:**
  - Page H1: `22px` / `700` / `-0.025em` / `1.25` (`text-wrap: balance`)
  - Section H2 / Modal Title: `16px` / `650` / `-0.015em`
  - Body: `14px` / `400` / `1.5`, measure capped at `66ch`
  - Table Header: `11px` / `700` / uppercase / `+0.06em`
  - Numeric alignment: `font-variant-numeric: tabular-nums` on every counter, ID, row count, and status code.
- **Motion:**
  - Single authored easing: `--tk-ease: cubic-bezier(0.16, 1, 0.3, 1)` (`160ms` for interactive feedback, `200ms` for modal/dropdown reveal).
  - Fully honors `@media (prefers-reduced-motion: reduce)`.
- **Browser Surface Hygiene:** Custom-themed `::selection`, `caret-color`, `:focus-visible` ring, subtle custom scrollbars, and `color-scheme: dark light`.

---

## 4. Shared Component Catalog

### Web/WASM (`std::dom`)

Serve once with strict CSP (`script-src 'self' 'wasm-unsafe-eval'; style-src 'self'`):

```tek
let _ = web_route_static(router, "GET", "/ui.css", 200, "text/css; charset=utf-8", css_hdrs, dom::ui_css())
let _ = web_route_static(router, "GET", "/favicon.svg", 200, "image/svg+xml", css_hdrs, dom::brand_svg())
```

Key classes: `.tk-topbar`, `.tk-layout`, `.tk-sidebar`, `.tk-main`, `.tk-panel`, `.tk-btn` (`-primary`, `-secondary`, `-danger`, `-ghost`, `-sm`, `-icon`), `.tk-input`, `.tk-toolbar`, `.tk-chip`, `.tk-dt-wrap`, `table.tk-dt`, `.tk-pill`, `.tk-tag`, `.tk-kv-list`, `.tk-toast`, `.tk-dropdown`, `.tk-modal-wrap`, `.tk-empty`.

### Native Desktop GUI (`std::ui`)

Uses the exact same Satin Obsidian (`ui_set_theme(app, 1)`) and Warm Pumice Light (`ui_set_theme(app, 0)`) palettes in `crates/tektite-runtime-core/src/ui_core.rs`, including beveled card surfaces, specular top-edge accent lines, Crimson focus rings and carets, and WCAG-checked badge/button contrast in both RGBA rasterization and vector SVG export.
