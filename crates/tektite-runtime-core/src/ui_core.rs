//! Zero-dependency native Desktop GUI engine (`std::ui`) for Tektite.
//!
//! Architecture:
//! - Elm-style declarative frame builder (`ui_begin_frame` .. widgets .. `ui_end_frame`)
//! - Two-pass Flexbox layout (`Col`, `Row`, `Card`) with gap, padding, and hit-test registry
//! - Anti-aliased SDF rounded-rectangle + shadow + scaled 5x7 bitmap font RGBA rasterizer
//! - Vector SVG export (`ui_export_svg`) and RFC 2083 PNG screenshot export (`ui_save_png` / `ui_encode_png`)
//! - Native OS windowing across all 3 desktop OSes with zero external crates:
//!   - Linux: pure-Rust X11 binary wire protocol over `/tmp/.X11-unix/X<N>` (click, keyboard, wheel, `WM_DELETE_WINDOW`)
//!   - Windows: runtime Win32 FFI (`user32.dll` + `gdi32.dll` via `LoadLibraryA`/`StretchDIBits`)
//!   - macOS: runtime AppKit + CoreGraphics FFI (`dlopen` + `objc_msgSend` + `CGImageCreate`)
//!   - Plus deterministic headless mode for CI & automated UI testing everywhere.

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

static NEXT_UI_ID: AtomicI64 = AtomicI64::new(1);

fn next_ui_id() -> i64 {
    NEXT_UI_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy)]
struct Theme {
    bg: [u8; 4],
    surface: [u8; 4],
    surface_alt: [u8; 4],
    border: [u8; 4],
    text: [u8; 4],
    text_muted: [u8; 4],
    primary: [u8; 4],
    primary_text: [u8; 4],
    success: [u8; 4],
    warn: [u8; 4],
    danger: [u8; 4],
    shadow: [u8; 4],
}

// Tektite Obsidian & Crimson Lacquer Design System (matching `DESIGN.md` & `dom::ui_css()`)
const DARK_THEME: Theme = Theme {
    bg: [11, 11, 14, 255],            // #0b0b0e Obsidian Void
    surface: [22, 24, 31, 255],       // #16181f Satin Obsidian
    surface_alt: [33, 36, 46, 255],   // #21242e Beveled Slate
    border: [54, 58, 74, 255],        // #363a4a Specular Hairline
    text: [243, 244, 246, 255],       // #f3f4f6
    text_muted: [156, 163, 180, 255], // #9ca3b4 (6.4:1 on surface)
    primary: [220, 54, 57, 255],      // #dc3639 Tektite Crimson
    primary_text: [255, 255, 255, 255],
    success: [21, 128, 61, 255], // #15803d Mineral Jade (5.1:1 with white)
    warn: [180, 83, 9, 255],     // #b45309 Volcanic Amber (5.0:1 with white)
    danger: [185, 28, 28, 255],  // #b91c1c Signal Crimson (6.4:1 with white)
    shadow: [2, 2, 5, 130],
};

const LIGHT_THEME: Theme = Theme {
    bg: [244, 243, 239, 255],          // #f4f3ef Warm Pumice
    surface: [255, 255, 255, 255],     // #ffffff Porcelain
    surface_alt: [238, 236, 230, 255], // #eeece6 Chalk
    border: [212, 207, 196, 255],      // #d4cfc4
    text: [20, 21, 26, 255],           // #14151a Obsidian Ink
    text_muted: [82, 86, 99, 255],     // #525663 (6.8:1 on white)
    primary: [196, 35, 39, 255],       // #c42327 Crimson Lacquer (5.5:1 with white)
    primary_text: [255, 255, 255, 255],
    success: [21, 128, 61, 255],
    warn: [180, 83, 9, 255],
    danger: [185, 28, 28, 255],
    shadow: [15, 16, 22, 30],
};

#[derive(Clone)]
struct TableRow {
    id: String,
    cells: Vec<String>,
    selected: bool,
}

#[derive(Clone)]
enum WidgetNode {
    Col {
        gap: i32,
        pad: i32,
        children: Vec<WidgetNode>,
    },
    Row {
        gap: i32,
        pad: i32,
        children: Vec<WidgetNode>,
    },
    Split {
        left_w: i32,
        gap: i32,
        children: Vec<WidgetNode>,
    },
    Card {
        radius: i32,
        pad: i32,
        children: Vec<WidgetNode>,
    },
    Scroll {
        id: String,
        max_h: i32,
        scroll_y: i32,
        content_h: i32,
        children: Vec<WidgetNode>,
    },
    Tabs {
        id: String,
        labels: Vec<String>,
        active: usize,
    },
    Table {
        id: String,
        headers: Vec<String>,
        rows: Vec<TableRow>,
    },
    Heading {
        text: String,
    },
    Label {
        text: String,
    },
    Badge {
        text: String,
        kind: i64,
    },
    Button {
        id: String,
        text: String,
        primary: bool,
    },
    Switch {
        id: String,
        label: String,
        checked: bool,
    },
    Checkbox {
        id: String,
        label: String,
        checked: bool,
    },
    Radio {
        id: String,
        label: String,
        selected: bool,
    },
    Kpi {
        label: String,
        value: String,
        sub: String,
    },
    Sparkline {
        title: String,
        values: Vec<f64>,
        kind: i64,
    },
    Progress {
        val: i64,
        max_val: i64,
    },
    Slider {
        id: String,
        val: i64,
        min_v: i64,
        max_v: i64,
    },
    Input {
        id: String,
        value: String,
        placeholder: String,
    },
    Divider,
    Spacer {
        px: i32,
    },
}

#[derive(Clone, Copy, Debug)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

impl Rect {
    fn intersect(self, other: Rect) -> Rect {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = (self.x + self.w).min(other.x + other.w);
        let y1 = (self.y + self.h).min(other.y + other.h);
        Rect {
            x: x0,
            y: y0,
            w: (x1 - x0).max(0),
            h: (y1 - y0).max(0),
        }
    }
}

#[derive(Clone)]
struct HitBox {
    id: String,
    event_kind: i64, // 1=click, 2=toggle, 3=slider, 4=input, 6=scroll, 7=tab
    rect: Rect,
}

#[derive(Clone)]
struct LaidOut {
    node: WidgetNode,
    rect: Rect,
    children: Vec<LaidOut>,
}

struct UiApp {
    title: String,
    width: u32,
    height: u32,
    dark: bool,
    rgba: Vec<u8>,
    builder_stack: Vec<WidgetNode>,
    root_laid_out: Option<LaidOut>,
    hit_boxes: Vec<HitBox>,
    widget_count: usize,
    last_event_kind: i64,
    last_event_id: String,
    last_key: String,
    focused_id: String,
    hovered_id: String,
    input_values: BTreeMap<String, String>,
    scroll_offsets: BTreeMap<String, i32>,
    slider_values: BTreeMap<String, i64>,
    slider_ranges: BTreeMap<String, (i64, i64)>,
    tab_active: BTreeMap<String, usize>,
    toast: Option<(i64, String)>,
    #[cfg(target_os = "linux")]
    x11: Option<x11_win::X11Window>,
    #[cfg(windows)]
    win32: Option<win32_win::Win32Window>,
    #[cfg(target_os = "macos")]
    macos: Option<macos_win::MacOsWindow>,
}

static UI_APPS: OnceLock<Mutex<BTreeMap<i64, UiApp>>> = OnceLock::new();

fn ui_apps() -> &'static Mutex<BTreeMap<i64, UiApp>> {
    UI_APPS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

// ============================================================================
// 5x7 Crisp ASCII Bitmap Font (printable ASCII 32..=126)
// ============================================================================

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'B' => [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
        'C' => [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
        'D' => [0x1c, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1c],
        'E' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
        'F' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
        'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
        'H' => [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'I' => [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0c],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
        'M' => [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'P' => [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
        'Q' => [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
        'R' => [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
        'S' => [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
        'T' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1b, 0x11],
        'X' => [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
        'a' => [0x00, 0x00, 0x0e, 0x01, 0x0f, 0x11, 0x0f],
        'b' => [0x10, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x1e],
        'c' => [0x00, 0x00, 0x0f, 0x10, 0x10, 0x10, 0x0f],
        'd' => [0x01, 0x01, 0x0f, 0x11, 0x11, 0x11, 0x0f],
        'e' => [0x00, 0x00, 0x0e, 0x11, 0x1f, 0x10, 0x0e],
        'f' => [0x06, 0x09, 0x08, 0x1e, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x00, 0x0f, 0x11, 0x0f, 0x01, 0x0e],
        'h' => [0x10, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0c, 0x04, 0x04, 0x04, 0x0e],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0c],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0c, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
        'm' => [0x00, 0x00, 0x1a, 0x15, 0x15, 0x11, 0x11],
        'n' => [0x00, 0x00, 0x1e, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0e, 0x11, 0x11, 0x11, 0x0e],
        'p' => [0x00, 0x00, 0x1e, 0x11, 0x1e, 0x10, 0x10],
        'q' => [0x00, 0x00, 0x0f, 0x11, 0x0f, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0f, 0x10, 0x0e, 0x01, 0x1e],
        't' => [0x08, 0x08, 0x1e, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x11, 0x0f],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0a, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0a],
        'x' => [0x00, 0x00, 0x11, 0x0a, 0x04, 0x0a, 0x11],
        'y' => [0x00, 0x00, 0x11, 0x11, 0x0f, 0x01, 0x0e],
        'z' => [0x00, 0x00, 0x1f, 0x02, 0x04, 0x08, 0x1f],
        '0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        '1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        '2' => [0x0e, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1f],
        '3' => [0x1e, 0x01, 0x01, 0x0e, 0x01, 0x01, 0x1e],
        '4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        '5' => [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
        '6' => [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
        '7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        '9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '-' => [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1f],
        '/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '?' => [0x0e, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '[' => [0x0e, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0e],
        ']' => [0x0e, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0e],
        '+' => [0x00, 0x04, 0x04, 0x1f, 0x04, 0x04, 0x00],
        '=' => [0x00, 0x00, 0x1f, 0x00, 0x1f, 0x00, 0x00],
        '#' => [0x0a, 0x0a, 0x1f, 0x0a, 0x1f, 0x0a, 0x0a],
        '&' => [0x0c, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0d],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '\'' => [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00],
        '"' => [0x0a, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00],
        '*' => [0x00, 0x0a, 0x04, 0x1f, 0x04, 0x0a, 0x00],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        '@' => [0x0e, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0e],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        ' ' => [0x00; 7],
        _ => [0x00, 0x0e, 0x11, 0x15, 0x11, 0x0e, 0x00],
    }
}

// ============================================================================
// Anti-Aliased SDF Rasterizer
// ============================================================================

#[inline]
#[allow(clippy::too_many_arguments)]
fn blend_px_clipped(rgba: &mut [u8], w: u32, h: u32, clip: Rect, x: i32, y: i32, c: [u8; 4]) {
    if x < clip.x
        || y < clip.y
        || x >= clip.x + clip.w
        || y >= clip.y + clip.h
        || x < 0
        || y < 0
        || x >= w as i32
        || y >= h as i32
        || c[3] == 0
    {
        return;
    }
    let off = ((y as usize) * (w as usize) + (x as usize)) * 4;
    let sa = u32::from(c[3]);
    if sa == 255 {
        rgba[off] = c[0];
        rgba[off + 1] = c[1];
        rgba[off + 2] = c[2];
        rgba[off + 3] = 255;
    } else {
        let inv = 255 - sa;
        rgba[off] = ((u32::from(c[0]) * sa + u32::from(rgba[off]) * inv + 127) / 255) as u8;
        rgba[off + 1] = ((u32::from(c[1]) * sa + u32::from(rgba[off + 1]) * inv + 127) / 255) as u8;
        rgba[off + 2] = ((u32::from(c[2]) * sa + u32::from(rgba[off + 2]) * inv + 127) / 255) as u8;
        rgba[off + 3] = 255;
    }
}

/// Vectorized word-aligned RGBA opaque fill (compiles to AVX/SSE/NEON `stosd`/vector stores).
#[inline]
fn fill_rgba_u32(slice: &mut [u8], fill: [u8; 4]) {
    let word = u32::from_ne_bytes(fill);
    // SAFETY: `slice` length is a multiple of 4 bytes and `Vec<u8>` RGBA buffers are >=4B aligned;
    // `align_to_mut` safely handles any unaligned head/tail automatically.
    let (head, body, tail) = unsafe { slice.align_to_mut::<u32>() };
    for px in head.as_chunks_mut::<4>().0 {
        *px = fill;
    }
    body.fill(word);
    for px in tail.as_chunks_mut::<4>().0 {
        *px = fill;
    }
}

/// Fast horizontal span fill (100% opaque -> word-aligned SIMD fill; translucent -> fast int blend).
#[inline]
fn fill_span(rgba: &mut [u8], fb_w: u32, y: i32, x0: i32, x1: i32, fill: [u8; 4]) {
    if x0 >= x1 || fill[3] == 0 {
        return;
    }
    let row_off = (y as usize) * (fb_w as usize) * 4;
    let start = row_off + (x0 as usize) * 4;
    let end = row_off + (x1 as usize) * 4;
    let sa = u32::from(fill[3]);
    if sa == 255 {
        fill_rgba_u32(&mut rgba[start..end], fill);
    } else {
        let inv = 255 - sa;
        let sr = u32::from(fill[0]) * sa;
        let sg = u32::from(fill[1]) * sa;
        let sb = u32::from(fill[2]) * sa;
        for px in rgba[start..end].as_chunks_mut::<4>().0 {
            px[0] = ((sr + u32::from(px[0]) * inv + 127) / 255) as u8;
            px[1] = ((sg + u32::from(px[1]) * inv + 127) / 255) as u8;
            px[2] = ((sb + u32::from(px[2]) * inv + 127) / 255) as u8;
            px[3] = 255;
        }
    }
}

#[inline]
fn brighten(c: [u8; 4], delta: i16) -> [u8; 4] {
    [
        (i16::from(c[0]) + delta).clamp(0, 255) as u8,
        (i16::from(c[1]) + delta).clamp(0, 255) as u8,
        (i16::from(c[2]) + delta).clamp(0, 255) as u8,
        c[3],
    ]
}

/// Draw an anti-aliased rounded rectangle with optional 1px border using signed distance fields.
/// Uses a fast flat-interior span fill for the ~95% interior pixels (zero `sqrt()`), reserving
/// SDF evaluation strictly for the 1–2px border band and the 4 rounded corner arcs!
#[allow(clippy::too_many_arguments)]
fn draw_rounded_rect(
    rgba: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    clip: Rect,
    rect: Rect,
    radius: f64,
    fill: [u8; 4],
    border: Option<[u8; 4]>,
) {
    if rect.w <= 0 || rect.h <= 0 || clip.w <= 0 || clip.h <= 0 {
        return;
    }
    let hw = (rect.w as f64) * 0.5;
    let hh = (rect.h as f64) * 0.5;
    let r = radius.min(hw).min(hh).max(0.0);
    let cx = (rect.x as f64) + hw;
    let cy = (rect.y as f64) + hh;
    let x0 = (rect.x - 1).max(clip.x).max(0);
    let y0 = (rect.y - 1).max(clip.y).max(0);
    let x1 = (rect.x + rect.w + 1).min(clip.x + clip.w).min(fb_w as i32);
    let y1 = (rect.y + rect.h + 1).min(clip.y + clip.h).min(fb_h as i32);
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    let edge_inset = if border.is_some() { 2 } else { 1 };
    let corner_inset = (r.ceil() as i32).max(edge_inset);
    let mid_y0 = (rect.y + corner_inset).clamp(y0, y1);
    let mid_y1 = (rect.y + rect.h - corner_inset).clamp(mid_y0, y1);
    let inner_x0 = (rect.x + edge_inset).clamp(x0, x1);
    let inner_x1 = (rect.x + rect.w - edge_inset).clamp(inner_x0, x1);

    let eval_sdf_px = |rgba: &mut [u8], px: i32, py: i32, dy: f64| {
        let dx = ((px as f64 + 0.5) - cx).abs() - (hw - r);
        let ox = dx.max(0.0);
        let oy = dy.max(0.0);
        let inside = dx.max(dy).min(0.0);
        let sdf = if ox == 0.0 {
            oy + inside - r
        } else if oy == 0.0 {
            ox + inside - r
        } else {
            (ox * ox + oy * oy).sqrt() + inside - r
        };
        let cov = (0.5 - sdf).clamp(0.0, 1.0);
        if cov > 0.0 {
            let mut col = fill;
            if let Some(bc) = border
                && sdf > -1.25
            {
                let bt = (sdf + 1.25).clamp(0.0, 1.0);
                col = [
                    ((f64::from(fill[0]) * (1.0 - bt) + f64::from(bc[0]) * bt).round()) as u8,
                    ((f64::from(fill[1]) * (1.0 - bt) + f64::from(bc[1]) * bt).round()) as u8,
                    ((f64::from(fill[2]) * (1.0 - bt) + f64::from(bc[2]) * bt).round()) as u8,
                    fill[3],
                ];
            }
            let a = ((f64::from(col[3]) * cov).round() as u32).min(255) as u8;
            blend_px_clipped(rgba, fb_w, fb_h, clip, px, py, [col[0], col[1], col[2], a]);
        }
    };

    // 1. Top corner band (`y0..mid_y0`)
    let corner_x0 = (rect.x + corner_inset).clamp(x0, x1);
    let corner_x1 = (rect.x + rect.w - corner_inset).clamp(corner_x0, x1);
    let flat_y0 = (rect.y + edge_inset).clamp(y0, mid_y0);
    for py in y0..mid_y0 {
        let dy = ((py as f64 + 0.5) - cy).abs() - (hh - r);
        if py >= flat_y0 && corner_x0 < corner_x1 {
            for px in x0..corner_x0 {
                eval_sdf_px(rgba, px, py, dy);
            }
            fill_span(rgba, fb_w, py, corner_x0, corner_x1, fill);
            for px in corner_x1..x1 {
                eval_sdf_px(rgba, px, py, dy);
            }
        } else {
            for px in x0..x1 {
                eval_sdf_px(rgba, px, py, dy);
            }
        }
    }

    // 2. Fast middle band (`mid_y0..mid_y1`): 1–2px SDF border on left/right, vectorized fill inside!
    for py in mid_y0..mid_y1 {
        let dy = ((py as f64 + 0.5) - cy).abs() - (hh - r);
        for px in x0..inner_x0 {
            eval_sdf_px(rgba, px, py, dy);
        }
        fill_span(rgba, fb_w, py, inner_x0, inner_x1, fill);
        for px in inner_x1..x1 {
            eval_sdf_px(rgba, px, py, dy);
        }
    }

    // 3. Bottom corner band (`mid_y1..y1`)
    let flat_y1 = (rect.y + rect.h - edge_inset).clamp(mid_y1, y1);
    for py in mid_y1..y1 {
        let dy = ((py as f64 + 0.5) - cy).abs() - (hh - r);
        if py < flat_y1 && corner_x0 < corner_x1 {
            for px in x0..corner_x0 {
                eval_sdf_px(rgba, px, py, dy);
            }
            fill_span(rgba, fb_w, py, corner_x0, corner_x1, fill);
            for px in corner_x1..x1 {
                eval_sdf_px(rgba, px, py, dy);
            }
        } else {
            for px in x0..x1 {
                eval_sdf_px(rgba, px, py, dy);
            }
        }
    }
}

/// Returns `(min_col, max_col, adv_units)` for proportional glyph metrics.
/// Digits stay tabular (`adv_units = 6`) so numeric columns & KPIs align vertically.
fn glyph_metrics(ch: char, g: &[u8; 7]) -> (i32, i32, i32) {
    if ch == ' ' {
        return (0, 0, 3);
    }
    if ch.is_ascii_digit() {
        return (0, 4, 6);
    }
    let mask = g[0] | g[1] | g[2] | g[3] | g[4] | g[5] | g[6];
    if mask == 0 {
        return (0, 0, 3);
    }
    let mut min_c = 5i32;
    let mut max_c = 0i32;
    for col_i in 0..5 {
        if (mask & (1 << (4 - col_i))) != 0 {
            if col_i < min_c {
                min_c = col_i;
            }
            if col_i > max_c {
                max_c = col_i;
            }
        }
    }
    let adv = (max_c - min_c + 2).max(2);
    (min_c, max_c, adv)
}

#[inline]
fn is_descender(ch: char) -> bool {
    matches!(ch, 'g' | 'j' | 'p' | 'q' | 'y' | ',')
}

fn measure_text_w(text: &str, scale: i32) -> i32 {
    let mut w = 0i32;
    for ch in text.chars() {
        let g = glyph_5x7(ch);
        let (_, _, adv) = glyph_metrics(ch, &g);
        w += adv * scale;
    }
    w
}

/// Draw an anti-aliased line segment using exact point-to-segment SDF coverage.
#[allow(clippy::too_many_arguments)]
fn draw_aa_line(
    rgba: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    clip: Rect,
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
    thickness: f64,
    color: [u8; 4],
) {
    if clip.w <= 0 || clip.h <= 0 || color[3] == 0 {
        return;
    }
    let half_w = (thickness * 0.5).max(0.5);
    let pad = half_w.ceil() as i32 + 1;
    let bx0 = (x0.min(x1).floor() as i32 - pad).max(clip.x).max(0);
    let by0 = (y0.min(y1).floor() as i32 - pad).max(clip.y).max(0);
    let bx1 = (x0.max(x1).ceil() as i32 + pad)
        .min(clip.x + clip.w)
        .min(fb_w as i32);
    let by1 = (y0.max(y1).ceil() as i32 + pad)
        .min(clip.y + clip.h)
        .min(fb_h as i32);
    if bx0 >= bx1 || by0 >= by1 {
        return;
    }
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len2 = dx * dx + dy * dy;
    for py in by0..by1 {
        let fy = py as f64 + 0.5;
        for px in bx0..bx1 {
            let fx = px as f64 + 0.5;
            let t = if len2 > 1e-6 {
                (((fx - x0) * dx + (fy - y0) * dy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let cx = x0 + t * dx;
            let cy = y0 + t * dy;
            let dist = ((fx - cx) * (fx - cx) + (fy - cy) * (fy - cy)).sqrt();
            let cov = (half_w + 0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.0 {
                let a = ((f64::from(color[3]) * cov).round() as u32).min(255) as u8;
                blend_px_clipped(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    px,
                    py,
                    [color[0], color[1], color[2], a],
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    rgba: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    clip: Rect,
    x: i32,
    y: i32,
    text: &str,
    scale: i32,
    color: [u8; 4],
) {
    if clip.w <= 0 || clip.h <= 0 {
        return;
    }
    let mut cx = x;
    for ch in text.chars() {
        let g = glyph_5x7(ch);
        let (min_c, max_c, adv) = glyph_metrics(ch, &g);
        if ch != ' ' {
            let y_off = if is_descender(ch) { scale } else { 0 };
            for (row_i, &bits) in g.iter().enumerate() {
                if bits == 0 {
                    continue;
                }
                for col_i in min_c..=max_c {
                    if (bits & (1 << (4 - col_i))) != 0 {
                        let gx = cx + (col_i - min_c) * scale;
                        let gy = y + y_off + (row_i as i32) * scale;
                        for sy in 0..scale {
                            for sx in 0..scale {
                                blend_px_clipped(rgba, fb_w, fb_h, clip, gx + sx, gy + sy, color);
                            }
                        }
                    }
                }
            }
        }
        cx += adv * scale;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text_ellipsis(
    rgba: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    clip: Rect,
    x: i32,
    y: i32,
    max_w: i32,
    text: &str,
    scale: i32,
    color: [u8; 4],
) {
    if max_w <= 0 || clip.w <= 0 || clip.h <= 0 {
        return;
    }
    let bound = clip.intersect(Rect {
        x,
        y: clip.y,
        w: max_w,
        h: clip.h,
    });
    if measure_text_w(text, scale) <= max_w {
        draw_text(rgba, fb_w, fb_h, bound, x, y, text, scale, color);
        return;
    }
    let ell_w = measure_text_w("...", scale);
    let budget = (max_w - ell_w).max(0);
    let mut used = 0i32;
    let mut cut = 0usize;
    for (idx, ch) in text.char_indices() {
        let g = glyph_5x7(ch);
        let (_, _, adv) = glyph_metrics(ch, &g);
        let cw = adv * scale;
        if used + cw > budget {
            break;
        }
        used += cw;
        cut = idx + ch.len_utf8();
    }
    let mut truncated = String::with_capacity(cut + 3);
    truncated.push_str(&text[..cut]);
    if ell_w <= max_w {
        truncated.push_str("...");
    }
    draw_text(rgba, fb_w, fb_h, bound, x, y, &truncated, scale, color);
}

// ============================================================================
// Two-Pass Flexbox Layout Engine
// ============================================================================

fn measure_node(node: &WidgetNode, avail_w: i32) -> (i32, i32) {
    match node {
        WidgetNode::Col { gap, pad, children } => {
            let inner_w = (avail_w - 2 * pad).max(40);
            let mut h = 2 * pad;
            let mut max_w = 0;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    h += gap;
                }
                let (cw, ch_h) = measure_node(ch, inner_w);
                max_w = max_w.max(cw);
                h += ch_h;
            }
            ((max_w + 2 * pad).min(avail_w), h)
        }
        WidgetNode::Row { gap, pad, children } => {
            let n = children.len().max(1) as i32;
            let slot_w = ((avail_w - 2 * pad - gap * (n - 1)) / n).max(32);
            let mut total_w = 2 * pad;
            let mut max_h = 0;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    total_w += gap;
                }
                let (cw, ch_h) = measure_node(ch, slot_w);
                total_w += cw;
                max_h = max_h.max(ch_h);
            }
            (total_w.min(avail_w), max_h + 2 * pad)
        }
        WidgetNode::Split {
            left_w,
            gap,
            children,
        } => {
            let lw = (*left_w).clamp(100, (avail_w / 2).max(100));
            let rw = (avail_w - lw - *gap).max(80);
            let lh = children.first().map_or(0, |c| measure_node(c, lw).1);
            let rh = children.get(1).map_or(0, |c| measure_node(c, rw).1);
            (avail_w, lh.max(rh).max(120))
        }
        WidgetNode::Card { pad, children, .. } => {
            let inner_w = (avail_w - 2 * pad).max(40);
            let mut h = 2 * pad;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    h += 10;
                }
                let (_, ch_h) = measure_node(ch, inner_w);
                h += ch_h;
            }
            (avail_w, h.max(2 * pad + 24))
        }
        WidgetNode::Scroll {
            max_h, children, ..
        } => {
            let inner_w = (avail_w - 14).max(40);
            let mut content_h = 8;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    content_h += 8;
                }
                let (_, ch_h) = measure_node(ch, inner_w);
                content_h += ch_h;
            }
            (avail_w, (*max_h).max(40).min(content_h.max(40)))
        }
        WidgetNode::Tabs { .. } => (avail_w, 38),
        WidgetNode::Table { rows, .. } => {
            let h = 34 + (rows.len() as i32) * 34;
            (avail_w, h.max(68))
        }
        WidgetNode::Heading { text } => (measure_text_w(text, 3).min(avail_w), 28),
        WidgetNode::Label { text } => (measure_text_w(text, 2).min(avail_w), 20),
        WidgetNode::Badge { text, .. } => ((measure_text_w(text, 2) + 20).min(avail_w), 26),
        WidgetNode::Button { text, .. } => {
            ((measure_text_w(text, 2) + 30).max(96).min(avail_w), 36)
        }
        WidgetNode::Switch { .. } => (avail_w, 32),
        WidgetNode::Checkbox { .. } => (avail_w, 28),
        WidgetNode::Radio { .. } => (avail_w, 28),
        WidgetNode::Kpi { .. } => (avail_w, 86),
        WidgetNode::Sparkline { .. } => (avail_w, 120),
        WidgetNode::Progress { .. } => (avail_w, 14),
        WidgetNode::Slider { .. } => (avail_w, 28),
        WidgetNode::Input { .. } => (avail_w, 36),
        WidgetNode::Divider => (avail_w, 2),
        WidgetNode::Spacer { px } => (avail_w, (*px).max(0)),
    }
}

fn layout_node(
    node: &WidgetNode,
    rect: Rect,
    clip: Rect,
    scroll_offsets: &mut BTreeMap<String, i32>,
    hit_boxes: &mut Vec<HitBox>,
    count: &mut usize,
) -> LaidOut {
    *count += 1;
    let mut laid_children = Vec::new();
    let mut out_node = node.clone();
    match node {
        WidgetNode::Col { gap, pad, children } => {
            let inner_w = (rect.w - 2 * pad).max(0);
            let mut cy = rect.y + pad;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    cy += gap;
                }
                let (cw, ch_h) = measure_node(ch, inner_w);
                let w = match ch {
                    WidgetNode::Button { .. } | WidgetNode::Badge { .. } => cw.min(inner_w),
                    _ => inner_w,
                };
                let cr = Rect {
                    x: rect.x + pad,
                    y: cy,
                    w,
                    h: ch_h,
                };
                laid_children.push(layout_node(ch, cr, clip, scroll_offsets, hit_boxes, count));
                cy += ch_h;
            }
        }
        WidgetNode::Row { gap, pad, children } => {
            let inner_w = (rect.w - 2 * pad).max(0);
            let inner_h = (rect.h - 2 * pad).max(0);
            let mut cx = rect.x + pad;
            let n = children.len().max(1) as i32;
            let equal_w = ((inner_w - gap * (n - 1)) / n).max(24);
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    cx += gap;
                }
                let (cw, ch_h) = measure_node(ch, equal_w);
                let w = match ch {
                    WidgetNode::Badge { .. } | WidgetNode::Button { .. } => cw.min(inner_w),
                    _ => equal_w,
                };
                let cr = Rect {
                    x: cx,
                    y: rect.y + pad + (inner_h - ch_h).max(0) / 2,
                    w,
                    h: ch_h,
                };
                laid_children.push(layout_node(ch, cr, clip, scroll_offsets, hit_boxes, count));
                cx += w;
            }
        }
        WidgetNode::Split {
            left_w,
            gap,
            children,
        } => {
            let lw = (*left_w).clamp(100, (rect.w / 2).max(100));
            let rw = (rect.w - lw - *gap).max(80);
            if let Some(left) = children.first() {
                let (_, lh) = measure_node(left, lw);
                let lr = Rect {
                    x: rect.x,
                    y: rect.y,
                    w: lw,
                    h: lh.max(rect.h),
                };
                laid_children.push(layout_node(
                    left,
                    lr,
                    clip,
                    scroll_offsets,
                    hit_boxes,
                    count,
                ));
            }
            if let Some(right) = children.get(1) {
                let (_, rh) = measure_node(right, rw);
                let rr = Rect {
                    x: rect.x + lw + *gap,
                    y: rect.y,
                    w: rw,
                    h: rh.max(rect.h),
                };
                laid_children.push(layout_node(
                    right,
                    rr,
                    clip,
                    scroll_offsets,
                    hit_boxes,
                    count,
                ));
            }
        }
        WidgetNode::Card { pad, children, .. } => {
            let inner_w = (rect.w - 2 * pad).max(0);
            let mut cy = rect.y + pad;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    cy += 10;
                }
                let (cw, ch_h) = measure_node(ch, inner_w);
                let w = match ch {
                    WidgetNode::Button { .. } | WidgetNode::Badge { .. } => cw.min(inner_w),
                    _ => inner_w,
                };
                let cr = Rect {
                    x: rect.x + pad,
                    y: cy,
                    w,
                    h: ch_h,
                };
                laid_children.push(layout_node(ch, cr, clip, scroll_offsets, hit_boxes, count));
                cy += ch_h;
            }
        }
        WidgetNode::Scroll {
            id,
            max_h,
            scroll_y,
            children,
            ..
        } => {
            let inner_w = (rect.w - 14).max(0);
            let mut total_h = 8;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    total_h += 8;
                }
                let (_, ch_h) = measure_node(ch, inner_w);
                total_h += ch_h;
            }
            let max_scroll = (total_h - rect.h).max(0);
            let eff_scroll = if *scroll_y < 0 {
                let cur = scroll_offsets.get(id).copied().unwrap_or(0);
                let clamped = cur.clamp(0, max_scroll);
                scroll_offsets.insert(id.clone(), clamped);
                clamped
            } else {
                let clamped = (*scroll_y).clamp(0, max_scroll);
                scroll_offsets.insert(id.clone(), clamped);
                clamped
            };
            let vp_clip = clip.intersect(rect);
            if vp_clip.w > 0 && vp_clip.h > 0 {
                hit_boxes.push(HitBox {
                    id: id.clone(),
                    event_kind: 6,
                    rect: vp_clip,
                });
            }
            let mut cy = rect.y + 4 - eff_scroll;
            for (i, ch) in children.iter().enumerate() {
                if i > 0 {
                    cy += 8;
                }
                let (cw, ch_h) = measure_node(ch, inner_w);
                let w = match ch {
                    WidgetNode::Button { .. } | WidgetNode::Badge { .. } => cw.min(inner_w),
                    _ => inner_w,
                };
                let cr = Rect {
                    x: rect.x + 4,
                    y: cy,
                    w,
                    h: ch_h,
                };
                laid_children.push(layout_node(
                    ch,
                    cr,
                    vp_clip,
                    scroll_offsets,
                    hit_boxes,
                    count,
                ));
                cy += ch_h;
            }
            out_node = WidgetNode::Scroll {
                id: id.clone(),
                max_h: *max_h,
                scroll_y: eff_scroll,
                content_h: total_h,
                children: Vec::new(),
            };
        }
        WidgetNode::Button { id, .. } => {
            let hr = rect.intersect(clip);
            if hr.w > 0 && hr.h > 0 {
                hit_boxes.push(HitBox {
                    id: id.clone(),
                    event_kind: 1,
                    rect: hr,
                });
            }
        }
        WidgetNode::Switch { id, .. } | WidgetNode::Checkbox { id, .. } => {
            let hr = rect.intersect(clip);
            if hr.w > 0 && hr.h > 0 {
                hit_boxes.push(HitBox {
                    id: id.clone(),
                    event_kind: 2,
                    rect: hr,
                });
            }
        }
        WidgetNode::Radio { id, .. } => {
            let hr = rect.intersect(clip);
            if hr.w > 0 && hr.h > 0 {
                hit_boxes.push(HitBox {
                    id: id.clone(),
                    event_kind: 1,
                    rect: hr,
                });
            }
        }
        WidgetNode::Tabs { id, labels, .. } => {
            let n = labels.len().max(1) as i32;
            let inner_w = (rect.w - 8).max(24);
            let tab_w = (inner_w / n).max(24);
            for idx in 0..labels.len() {
                let tr = Rect {
                    x: rect.x + 4 + (idx as i32) * tab_w,
                    y: rect.y + 4,
                    w: (tab_w - 2).max(16),
                    h: (rect.h - 8).max(16),
                }
                .intersect(clip);
                if tr.w > 0 && tr.h > 0 {
                    hit_boxes.push(HitBox {
                        id: format!("{id}:{idx}"),
                        event_kind: 7,
                        rect: tr,
                    });
                }
            }
        }
        WidgetNode::Table { rows, .. } => {
            for (idx, row) in rows.iter().enumerate() {
                if row.id.is_empty() {
                    continue;
                }
                let rr = Rect {
                    x: rect.x + 1,
                    y: rect.y + 34 + (idx as i32) * 34,
                    w: (rect.w - 2).max(0),
                    h: 34,
                }
                .intersect(clip);
                if rr.w > 0 && rr.h > 0 {
                    hit_boxes.push(HitBox {
                        id: row.id.clone(),
                        event_kind: 1,
                        rect: rr,
                    });
                }
            }
        }
        WidgetNode::Slider { id, .. } => {
            let hr = rect.intersect(clip);
            if hr.w > 0 && hr.h > 0 {
                hit_boxes.push(HitBox {
                    id: id.clone(),
                    event_kind: 3,
                    rect: hr,
                });
            }
        }
        WidgetNode::Input { id, .. } => {
            let hr = rect.intersect(clip);
            if hr.w > 0 && hr.h > 0 {
                hit_boxes.push(HitBox {
                    id: id.clone(),
                    event_kind: 4,
                    rect: hr,
                });
            }
        }
        _ => {}
    }
    LaidOut {
        node: out_node,
        rect,
        children: laid_children,
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_laid_out(
    rgba: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    clip: Rect,
    lo: &LaidOut,
    theme: &Theme,
    focused_id: &str,
    hovered_id: &str,
    input_values: &BTreeMap<String, String>,
) {
    let r = lo.rect;
    let mut child_clip = clip;
    match &lo.node {
        WidgetNode::Card { radius, .. } => {
            let shadow_r = Rect {
                x: r.x,
                y: r.y + 6,
                w: r.w,
                h: r.h,
            };
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                shadow_r,
                f64::from(*radius),
                theme.shadow,
                None,
            );
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                r,
                f64::from(*radius),
                theme.surface,
                Some(theme.border),
            );
            // Signature Tektite specular top-crest hairline inset across the leading bevel
            let crest_inset = (*radius).max(10);
            let crest_w = ((r.w - 2 * crest_inset) / 3)
                .max(40)
                .min(r.w - 2 * crest_inset);
            if crest_w > 0 {
                let crest = Rect {
                    x: r.x + crest_inset,
                    y: r.y + 1,
                    w: crest_w,
                    h: 2,
                };
                draw_rounded_rect(rgba, fb_w, fb_h, clip, crest, 1.0, theme.primary, None);
            }
            child_clip = clip.intersect(Rect {
                x: r.x + 2,
                y: r.y + 2,
                w: (r.w - 4).max(0),
                h: (r.h - 4).max(0),
            });
        }
        WidgetNode::Scroll {
            scroll_y,
            content_h,
            ..
        } => {
            draw_rounded_rect(rgba, fb_w, fb_h, clip, r, 8.0, theme.bg, Some(theme.border));
            child_clip = clip.intersect(Rect {
                x: r.x + 1,
                y: r.y + 1,
                w: (r.w - 10).max(0),
                h: (r.h - 2).max(0),
            });
            // Draw scrollbar track & proportional thumb when content overflows viewport
            if *content_h > r.h && r.h > 16 {
                let track = Rect {
                    x: r.x + r.w - 8,
                    y: r.y + 4,
                    w: 5,
                    h: r.h - 8,
                };
                draw_rounded_rect(rgba, fb_w, fb_h, clip, track, 2.5, theme.surface_alt, None);
                let ratio = (f64::from(r.h) / f64::from(*content_h)).clamp(0.1, 1.0);
                let thumb_h = ((f64::from(track.h) * ratio).round() as i32).max(14);
                let max_scroll = (*content_h - r.h).max(1);
                let frac = (f64::from(*scroll_y) / f64::from(max_scroll)).clamp(0.0, 1.0);
                let thumb_y = track.y + ((f64::from(track.h - thumb_h) * frac).round() as i32);
                let thumb = Rect {
                    x: track.x,
                    y: thumb_y,
                    w: track.w,
                    h: thumb_h,
                };
                draw_rounded_rect(rgba, fb_w, fb_h, clip, thumb, 2.5, theme.primary, None);
            }
        }
        WidgetNode::Heading { text } => {
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x,
                r.y + 3,
                r.w,
                text,
                3,
                theme.text,
            );
        }
        WidgetNode::Label { text } => {
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x,
                r.y + 3,
                r.w,
                text,
                2,
                theme.text_muted,
            );
        }
        WidgetNode::Badge { text, kind } => {
            let bg = match kind {
                1 => theme.primary,
                2 => theme.success,
                3 => theme.warn,
                4 => theme.danger,
                _ => theme.surface_alt,
            };
            let fg = if *kind == 0 {
                theme.text
            } else {
                theme.primary_text
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, r, 13.0, bg, None);
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 10,
                r.y + 6,
                (r.w - 20).max(0),
                text,
                2,
                fg,
            );
        }
        WidgetNode::Button { id, text, primary } => {
            let is_hov = !hovered_id.is_empty() && hovered_id == id;
            let bg = if *primary {
                if is_hov {
                    brighten(theme.primary, 18)
                } else {
                    theme.primary
                }
            } else if is_hov {
                brighten(theme.surface_alt, 14)
            } else {
                theme.surface_alt
            };
            let fg = if *primary {
                theme.primary_text
            } else {
                theme.text
            };
            let border = if *primary {
                if is_hov {
                    Some(brighten(theme.primary, 40))
                } else {
                    None
                }
            } else if is_hov {
                Some(theme.primary)
            } else {
                Some(theme.border)
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, r, 8.0, bg, border);
            let tw = measure_text_w(text, 2);
            let tx = r.x + ((r.w - tw) / 2).max(10);
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                tx,
                r.y + 11,
                (r.w - 20).max(0),
                text,
                2,
                fg,
            );
        }
        WidgetNode::Switch { label, checked, .. } => {
            let pill = Rect {
                x: r.x,
                y: r.y + 4,
                w: 44,
                h: 24,
            };
            let track = if *checked {
                theme.success
            } else {
                theme.surface_alt
            };
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                pill,
                12.0,
                track,
                Some(theme.border),
            );
            let thumb_x = if *checked { pill.x + 23 } else { pill.x + 3 };
            let thumb = Rect {
                x: thumb_x,
                y: pill.y + 3,
                w: 18,
                h: 18,
            };
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                thumb,
                9.0,
                [255, 255, 255, 255],
                None,
            );
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 54,
                r.y + 9,
                (r.w - 56).max(0),
                label,
                2,
                theme.text,
            );
        }
        WidgetNode::Checkbox { label, checked, .. } => {
            let bx = Rect {
                x: r.x,
                y: r.y + 4,
                w: 20,
                h: 20,
            };
            let (fill, border) = if *checked {
                (theme.primary, None)
            } else {
                (theme.bg, Some(theme.border))
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, bx, 5.0, fill, border);
            if *checked {
                draw_aa_line(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    f64::from(bx.x) + 4.5,
                    f64::from(bx.y) + 10.5,
                    f64::from(bx.x) + 8.5,
                    f64::from(bx.y) + 14.5,
                    2.2,
                    theme.primary_text,
                );
                draw_aa_line(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    f64::from(bx.x) + 8.5,
                    f64::from(bx.y) + 14.5,
                    f64::from(bx.x) + 15.5,
                    f64::from(bx.y) + 6.0,
                    2.2,
                    theme.primary_text,
                );
            }
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 30,
                r.y + 7,
                (r.w - 32).max(0),
                label,
                2,
                theme.text,
            );
        }
        WidgetNode::Radio {
            label, selected, ..
        } => {
            let outer = Rect {
                x: r.x,
                y: r.y + 4,
                w: 20,
                h: 20,
            };
            let border = if *selected {
                theme.primary
            } else {
                theme.border
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, outer, 10.0, theme.bg, Some(border));
            if *selected {
                let dot = Rect {
                    x: outer.x + 5,
                    y: outer.y + 5,
                    w: 10,
                    h: 10,
                };
                draw_rounded_rect(rgba, fb_w, fb_h, clip, dot, 5.0, theme.primary, None);
            }
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 30,
                r.y + 7,
                (r.w - 32).max(0),
                label,
                2,
                theme.text,
            );
        }
        WidgetNode::Tabs { id, labels, active } => {
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                r,
                9.0,
                theme.surface_alt,
                Some(theme.border),
            );
            let n = labels.len().max(1) as i32;
            let inner_w = (r.w - 8).max(24);
            let tab_w = (inner_w / n).max(24);
            for (idx, lbl) in labels.iter().enumerate() {
                let tr = Rect {
                    x: r.x + 4 + (idx as i32) * tab_w,
                    y: r.y + 4,
                    w: (tab_w - 2).max(16),
                    h: (r.h - 8).max(16),
                };
                let is_act = idx == *active;
                let is_hov = !hovered_id.is_empty() && hovered_id == format!("{id}:{idx}");
                if is_act {
                    draw_rounded_rect(
                        rgba,
                        fb_w,
                        fb_h,
                        clip,
                        tr,
                        6.0,
                        theme.surface,
                        Some(theme.border),
                    );
                    let bar = Rect {
                        x: tr.x + 8,
                        y: tr.y + tr.h - 3,
                        w: (tr.w - 16).max(8),
                        h: 2,
                    };
                    draw_rounded_rect(rgba, fb_w, fb_h, clip, bar, 1.0, theme.primary, None);
                } else if is_hov {
                    let hbg = [theme.surface[0], theme.surface[1], theme.surface[2], 140];
                    draw_rounded_rect(rgba, fb_w, fb_h, clip, tr, 6.0, hbg, None);
                }
                let tw = measure_text_w(lbl, 2);
                let tx = tr.x + ((tr.w - tw) / 2).max(6);
                let fg = if is_act || is_hov {
                    theme.text
                } else {
                    theme.text_muted
                };
                draw_text_ellipsis(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    tx,
                    tr.y + 8,
                    (tr.w - 12).max(0),
                    lbl,
                    2,
                    fg,
                );
            }
        }
        WidgetNode::Kpi { label, value, sub } => {
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                r,
                10.0,
                theme.surface,
                Some(theme.border),
            );
            let crest = Rect {
                x: r.x + 12,
                y: r.y + 1,
                w: (r.w / 3).clamp(24, (r.w - 24).max(24)),
                h: 2,
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, crest, 1.0, theme.primary, None);
            let max_w = (r.w - 24).max(0);
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 12,
                r.y + 11,
                max_w,
                label,
                2,
                theme.text_muted,
            );
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 12,
                r.y + 33,
                max_w,
                value,
                3,
                theme.text,
            );
            draw_text_ellipsis(
                rgba,
                fb_w,
                fb_h,
                clip,
                r.x + 12,
                r.y + 62,
                max_w,
                sub,
                2,
                theme.success,
            );
        }
        WidgetNode::Sparkline {
            title,
            values,
            kind,
        } => {
            let accent = match kind {
                2 => theme.success,
                3 => theme.warn,
                4 => theme.danger,
                _ => theme.primary,
            };
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                r,
                10.0,
                theme.surface,
                Some(theme.border),
            );
            if !values.is_empty() {
                let min_v = values.iter().copied().fold(f64::INFINITY, f64::min);
                let max_v = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let last_v = values.last().copied().unwrap_or(0.0);
                let stat = format!("{:.0} / max {:.0}", last_v, max_v);
                let sw = measure_text_w(&stat, 2).min((r.w / 2 - 12).max(40));
                let title_max_w = (r.w - sw - 34).max(40);
                draw_text_ellipsis(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    r.x + 12,
                    r.y + 10,
                    title_max_w,
                    title,
                    2,
                    theme.text,
                );
                draw_text_ellipsis(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    (r.x + r.w - sw - 12).max(r.x + 12 + title_max_w + 10),
                    r.y + 10,
                    sw,
                    &stat,
                    2,
                    accent,
                );
                let plot = Rect {
                    x: r.x + 12,
                    y: r.y + 34,
                    w: (r.w - 24).max(20),
                    h: (r.h - 46).max(24),
                };
                // 3 faint horizontal gridlines
                for g in 0..3 {
                    let gy = plot.y + (plot.h * g) / 2;
                    let gl = Rect {
                        x: plot.x,
                        y: gy,
                        w: plot.w,
                        h: 1,
                    };
                    draw_rounded_rect(
                        rgba,
                        fb_w,
                        fb_h,
                        clip,
                        gl,
                        0.0,
                        [theme.border[0], theme.border[1], theme.border[2], 95],
                        None,
                    );
                }
                let span = (max_v - min_v).abs().max(1e-6);
                let n = values.len();
                let mut pts: Vec<(f64, f64)> = Vec::with_capacity(n);
                for (i, &v) in values.iter().enumerate() {
                    let tx = if n > 1 {
                        i as f64 / (n - 1) as f64
                    } else {
                        0.5
                    };
                    let ty = ((v - min_v) / span).clamp(0.0, 1.0);
                    let px = f64::from(plot.x + 4) + tx * f64::from((plot.w - 8).max(1));
                    let py = f64::from(plot.y + plot.h - 5) - ty * f64::from((plot.h - 10).max(1));
                    pts.push((px, py));
                }
                // Translucent vertical area fill under polyline (exact non-overlapping pixel columns)
                let area_col = [accent[0], accent[1], accent[2], 38];
                let base_y = plot.y + plot.h;
                if pts.len() >= 2 {
                    for seg in pts.windows(2) {
                        let (x0, y0) = seg[0];
                        let (x1, y1) = seg[1];
                        let ix0 = x0.round() as i32;
                        let ix1 = x1.round() as i32;
                        let dx = (x1 - x0).max(1e-6);
                        for px in ix0..ix1 {
                            let t = ((f64::from(px) - x0) / dx).clamp(0.0, 1.0);
                            let top_y = (y0 + t * (y1 - y0)).round() as i32;
                            for py in top_y.max(plot.y)..base_y {
                                blend_px_clipped(rgba, fb_w, fb_h, clip, px, py, area_col);
                            }
                        }
                    }
                    for seg in pts.windows(2) {
                        draw_aa_line(
                            rgba, fb_w, fb_h, clip, seg[0].0, seg[0].1, seg[1].0, seg[1].1, 2.2,
                            accent,
                        );
                    }
                }
                for (idx, &(px, py)) in pts.iter().enumerate() {
                    let is_last = idx + 1 == pts.len();
                    let rad = if is_last { 4 } else { 2 };
                    let dot = Rect {
                        x: px.round() as i32 - rad,
                        y: py.round() as i32 - rad,
                        w: rad * 2,
                        h: rad * 2,
                    };
                    draw_rounded_rect(
                        rgba,
                        fb_w,
                        fb_h,
                        clip,
                        dot,
                        f64::from(rad),
                        if is_last { theme.primary_text } else { accent },
                        if is_last { Some(accent) } else { None },
                    );
                }
            } else {
                draw_text_ellipsis(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    r.x + 12,
                    r.y + 10,
                    (r.w - 24).max(40),
                    title,
                    2,
                    theme.text,
                );
            }
        }
        WidgetNode::Table { headers, rows, .. } => {
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                r,
                8.0,
                theme.surface,
                Some(theme.border),
            );
            let inner_clip = clip.intersect(Rect {
                x: r.x + 1,
                y: r.y + 1,
                w: (r.w - 2).max(0),
                h: (r.h - 2).max(0),
            });
            let cols = headers
                .len()
                .max(rows.first().map_or(1, |row| row.cells.len()))
                .max(1);
            // Content-proportional column sizing so wide name columns never truncate unnecessarily
            let mut weights = vec![48i32; cols];
            for (ci, htxt) in headers.iter().enumerate() {
                if ci < cols {
                    weights[ci] = weights[ci].max(measure_text_w(htxt, 2) + 18);
                }
            }
            for row in rows {
                for (ci, cell) in row.cells.iter().enumerate() {
                    if ci < cols {
                        weights[ci] = weights[ci].max(measure_text_w(cell, 2) + 18);
                    }
                }
            }
            let total_wt: i32 = weights.iter().sum::<i32>().max(1);
            let avail_tbl_w = (r.w - 16).max(40);
            let mut col_xs = Vec::with_capacity(cols);
            let mut col_ws = Vec::with_capacity(cols);
            let mut acc_x = r.x + 10;
            for (ci, &wt) in weights.iter().enumerate() {
                let cw = if ci + 1 == cols {
                    (r.x + r.w - 6 - acc_x).max(36)
                } else {
                    ((avail_tbl_w as i64 * wt as i64) / total_wt as i64).max(36) as i32
                };
                col_xs.push(acc_x);
                col_ws.push(cw);
                acc_x += cw;
            }
            // Header bar
            let hdr_r = Rect {
                x: r.x + 1,
                y: r.y + 1,
                w: (r.w - 2).max(0),
                h: 32,
            };
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                inner_clip,
                hdr_r,
                0.0,
                theme.surface_alt,
                None,
            );
            for (ci, htxt) in headers.iter().enumerate() {
                let cx = col_xs[ci];
                let cw = col_ws[ci];
                draw_text_ellipsis(
                    rgba,
                    fb_w,
                    fb_h,
                    inner_clip,
                    cx,
                    r.y + 10,
                    (cw - 8).max(12),
                    htxt,
                    2,
                    theme.text_muted,
                );
            }
            let hline = Rect {
                x: r.x + 1,
                y: r.y + 33,
                w: (r.w - 2).max(0),
                h: 1,
            };
            draw_rounded_rect(rgba, fb_w, fb_h, inner_clip, hline, 0.0, theme.border, None);
            // Body rows
            for (ri, row) in rows.iter().enumerate() {
                let ry = r.y + 34 + (ri as i32) * 34;
                let row_r = Rect {
                    x: r.x + 1,
                    y: ry,
                    w: (r.w - 2).max(0),
                    h: 34,
                };
                let is_hov = !hovered_id.is_empty() && !row.id.is_empty() && hovered_id == row.id;
                if row.selected {
                    let sel_bg = [theme.primary[0], theme.primary[1], theme.primary[2], 36];
                    draw_rounded_rect(rgba, fb_w, fb_h, inner_clip, row_r, 0.0, sel_bg, None);
                    let rail = Rect {
                        x: r.x + 1,
                        y: ry,
                        w: 3,
                        h: 34,
                    };
                    draw_rounded_rect(rgba, fb_w, fb_h, inner_clip, rail, 0.0, theme.primary, None);
                } else if is_hov {
                    let hov_bg = [
                        theme.surface_alt[0],
                        theme.surface_alt[1],
                        theme.surface_alt[2],
                        185,
                    ];
                    draw_rounded_rect(rgba, fb_w, fb_h, inner_clip, row_r, 0.0, hov_bg, None);
                } else if ri % 2 == 1 {
                    let zebra = [
                        theme.surface_alt[0],
                        theme.surface_alt[1],
                        theme.surface_alt[2],
                        100,
                    ];
                    draw_rounded_rect(rgba, fb_w, fb_h, inner_clip, row_r, 0.0, zebra, None);
                }
                for (ci, cell) in row.cells.iter().enumerate() {
                    if ci >= cols {
                        break;
                    }
                    let cx = col_xs[ci];
                    let cw = col_ws[ci];
                    let col = if ci == 0 || row.selected {
                        theme.text
                    } else if cell == "HEALTHY" {
                        theme.success
                    } else if cell == "DEGRADED" {
                        theme.warn
                    } else {
                        theme.text_muted
                    };
                    draw_text_ellipsis(
                        rgba,
                        fb_w,
                        fb_h,
                        inner_clip,
                        cx,
                        ry + 10,
                        (cw - 8).max(12),
                        cell,
                        2,
                        col,
                    );
                }
                if ri + 1 < rows.len() {
                    let sep = Rect {
                        x: r.x + 1,
                        y: ry + 33,
                        w: (r.w - 2).max(0),
                        h: 1,
                    };
                    draw_rounded_rect(
                        rgba,
                        fb_w,
                        fb_h,
                        inner_clip,
                        sep,
                        0.0,
                        [theme.border[0], theme.border[1], theme.border[2], 120],
                        None,
                    );
                }
            }
        }
        WidgetNode::Progress { val, max_val } => {
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                r,
                8.0,
                theme.surface_alt,
                Some(theme.border),
            );
            let frac = if *max_val > 0 {
                ((*val as f64) / (*max_val as f64)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let fill_w = ((r.w as f64) * frac).round() as i32;
            if fill_w > 0 {
                let fill_r = Rect {
                    x: r.x,
                    y: r.y,
                    w: fill_w.max(10).min(r.w),
                    h: r.h,
                };
                draw_rounded_rect(rgba, fb_w, fb_h, clip, fill_r, 8.0, theme.primary, None);
            }
        }
        WidgetNode::Slider {
            val, min_v, max_v, ..
        } => {
            let track = Rect {
                x: r.x,
                y: r.y + 11,
                w: r.w,
                h: 6,
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, track, 3.0, theme.surface_alt, None);
            let span = (*max_v - *min_v).max(1) as f64;
            let frac = ((*val - *min_v) as f64 / span).clamp(0.0, 1.0);
            let kx = r.x + ((r.w - 18) as f64 * frac).round() as i32;
            let fill = Rect {
                x: r.x,
                y: r.y + 11,
                w: (kx - r.x + 9).max(6),
                h: 6,
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, fill, 3.0, theme.primary, None);
            let knob = Rect {
                x: kx,
                y: r.y + 5,
                w: 18,
                h: 18,
            };
            draw_rounded_rect(
                rgba,
                fb_w,
                fb_h,
                clip,
                knob,
                9.0,
                [255, 255, 255, 255],
                Some(theme.primary),
            );
        }
        WidgetNode::Input {
            id,
            value,
            placeholder,
        } => {
            let is_focused = !focused_id.is_empty() && focused_id == id;
            let border = if is_focused {
                theme.primary
            } else {
                theme.border
            };
            draw_rounded_rect(rgba, fb_w, fb_h, clip, r, 6.0, theme.bg, Some(border));
            if is_focused {
                // Inner 1px primary focus ring highlight
                let inner = Rect {
                    x: r.x + 1,
                    y: r.y + 1,
                    w: (r.w - 2).max(0),
                    h: (r.h - 2).max(0),
                };
                draw_rounded_rect(
                    rgba,
                    fb_w,
                    fb_h,
                    clip,
                    inner,
                    5.0,
                    theme.bg,
                    Some(theme.primary),
                );
            }
            let live = input_values
                .get(id)
                .filter(|s| !s.is_empty())
                .map(String::as_str);
            let eff_val = if value.is_empty() {
                live.unwrap_or("")
            } else {
                value.as_str()
            };
            let (shown, col) = if eff_val.is_empty() {
                (placeholder.as_str(), theme.text_muted)
            } else {
                (eff_val, theme.text)
            };
            let inner_clip = clip.intersect(Rect {
                x: r.x + 6,
                y: r.y + 4,
                w: (r.w - 12).max(0),
                h: (r.h - 8).max(0),
            });
            draw_text(
                rgba,
                fb_w,
                fb_h,
                inner_clip,
                r.x + 10,
                r.y + 12,
                shown,
                2,
                col,
            );
            if is_focused {
                let caret_x = r.x + 10 + measure_text_w(eff_val, 2) + 1;
                let caret = Rect {
                    x: caret_x,
                    y: r.y + 8,
                    w: 2,
                    h: 20,
                };
                draw_rounded_rect(
                    rgba,
                    fb_w,
                    fb_h,
                    inner_clip,
                    caret,
                    1.0,
                    theme.primary,
                    None,
                );
            }
        }
        WidgetNode::Divider => {
            draw_rounded_rect(rgba, fb_w, fb_h, clip, r, 0.0, theme.border, None);
        }
        WidgetNode::Col { .. }
        | WidgetNode::Row { .. }
        | WidgetNode::Split { .. }
        | WidgetNode::Spacer { .. } => {}
    }
    for ch in &lo.children {
        paint_laid_out(
            rgba,
            fb_w,
            fb_h,
            child_clip,
            ch,
            theme,
            focused_id,
            hovered_id,
            input_values,
        );
    }
}

fn rgb_hex(c: [u8; 4]) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

fn emit_svg_node(
    lo: &LaidOut,
    theme: &Theme,
    focused_id: &str,
    input_values: &BTreeMap<String, String>,
    out: &mut String,
) {
    use crate::media_formats::xml_escape;
    use std::fmt::Write as _;
    let r = lo.rect;
    let mut close_clip_group = false;
    match &lo.node {
        WidgetNode::Card { radius, .. } => {
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"{}\" stroke=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                radius,
                rgb_hex(theme.surface),
                rgb_hex(theme.border)
            );
            let crest_inset = (*radius).max(10);
            let crest_w = ((r.w - 2 * crest_inset) / 3)
                .max(40)
                .min(r.w - 2 * crest_inset);
            if crest_w > 0 {
                let _ = writeln!(
                    out,
                    "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"2\" rx=\"1\" fill=\"{}\"/>",
                    r.x + crest_inset,
                    r.y + 1,
                    crest_w,
                    rgb_hex(theme.primary)
                );
            }
        }
        WidgetNode::Scroll { id, .. } => {
            let cid = xml_escape(id);
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\" stroke=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.bg),
                rgb_hex(theme.border)
            );
            let _ = writeln!(
                out,
                "  <clipPath id=\"clip_{cid}\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\"/></clipPath>",
                r.x + 1,
                r.y + 1,
                (r.w - 10).max(0),
                (r.h - 2).max(0)
            );
            let _ = writeln!(out, "  <g clip-path=\"url(#clip_{cid})\">");
            close_clip_group = true;
        }
        WidgetNode::Input {
            id,
            value,
            placeholder,
        } => {
            let is_focused = !focused_id.is_empty() && focused_id == id;
            let stroke = if is_focused {
                rgb_hex(theme.primary)
            } else {
                rgb_hex(theme.border)
            };
            let live = input_values
                .get(id)
                .filter(|s| !s.is_empty())
                .map(String::as_str);
            let eff_val = if value.is_empty() {
                live.unwrap_or("")
            } else {
                value.as_str()
            };
            let (shown, col) = if eff_val.is_empty() {
                (placeholder.as_str(), theme.text_muted)
            } else {
                (eff_val, theme.text)
            };
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{}\" stroke=\"{stroke}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.bg)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-family=\"sans-serif\">{}</text>",
                r.x + 10,
                r.y + 24,
                rgb_hex(col),
                xml_escape(shown)
            );
        }
        WidgetNode::Heading { text } => {
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"22\" font-weight=\"700\" font-family=\"sans-serif\">{}</text>",
                r.x,
                r.y + 22,
                rgb_hex(theme.text),
                xml_escape(text)
            );
        }
        WidgetNode::Label { text } => {
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-family=\"sans-serif\">{}</text>",
                r.x,
                r.y + 15,
                rgb_hex(theme.text_muted),
                xml_escape(text)
            );
        }
        WidgetNode::Badge { text, kind } => {
            let bg = match kind {
                1 => theme.primary,
                2 => theme.success,
                3 => theme.warn,
                4 => theme.danger,
                _ => theme.surface_alt,
            };
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"13\" fill=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(bg)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"#ffffff\" font-size=\"13\" font-family=\"sans-serif\">{}</text>",
                r.x + 10,
                r.y + 18,
                xml_escape(text)
            );
        }
        WidgetNode::Button { text, primary, .. } => {
            let bg = if *primary {
                theme.primary
            } else {
                theme.surface_alt
            };
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(bg)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"#ffffff\" font-size=\"14\" font-weight=\"600\" font-family=\"sans-serif\">{}</text>",
                r.x + 16,
                r.y + 24,
                xml_escape(text)
            );
        }
        WidgetNode::Switch { label, checked, .. } => {
            let track = if *checked {
                theme.success
            } else {
                theme.surface_alt
            };
            let cx = if *checked { r.x + 34 } else { r.x + 12 };
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"46\" height=\"24\" rx=\"12\" fill=\"{}\"/>",
                r.x,
                r.y + 5,
                rgb_hex(track)
            );
            let _ = writeln!(
                out,
                "  <circle cx=\"{cx}\" cy=\"{}\" r=\"9\" fill=\"#ffffff\"/>",
                r.y + 17
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-family=\"sans-serif\">{}</text>",
                r.x + 58,
                r.y + 22,
                rgb_hex(theme.text),
                xml_escape(label)
            );
        }
        WidgetNode::Progress { val, max_val } => {
            let frac = if *max_val > 0 {
                ((*val as f64) / (*max_val as f64)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let fw = ((r.w as f64) * frac).round() as i32;
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.surface_alt)
            );
            if fw > 0 {
                let _ = writeln!(
                    out,
                    "  <rect x=\"{}\" y=\"{}\" width=\"{fw}\" height=\"{}\" rx=\"8\" fill=\"{}\"/>",
                    r.x,
                    r.y,
                    r.h,
                    rgb_hex(theme.primary)
                );
            }
        }
        WidgetNode::Checkbox { label, checked, .. } => {
            let fill = if *checked { theme.primary } else { theme.bg };
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"20\" height=\"20\" rx=\"5\" fill=\"{}\" stroke=\"{}\"/>",
                r.x,
                r.y + 4,
                rgb_hex(fill),
                rgb_hex(theme.border)
            );
            if *checked {
                let _ = writeln!(
                    out,
                    "  <polyline points=\"{},{} {},{} {},{}\" fill=\"none\" stroke=\"#ffffff\" stroke-width=\"2.2\" stroke-linecap=\"round\"/>",
                    r.x + 4,
                    r.y + 14,
                    r.x + 8,
                    r.y + 18,
                    r.x + 15,
                    r.y + 10
                );
            }
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-family=\"sans-serif\">{}</text>",
                r.x + 30,
                r.y + 19,
                rgb_hex(theme.text),
                xml_escape(label)
            );
        }
        WidgetNode::Radio {
            label, selected, ..
        } => {
            let stroke = if *selected {
                theme.primary
            } else {
                theme.border
            };
            let _ = writeln!(
                out,
                "  <circle cx=\"{}\" cy=\"{}\" r=\"10\" fill=\"{}\" stroke=\"{}\"/>",
                r.x + 10,
                r.y + 14,
                rgb_hex(theme.bg),
                rgb_hex(stroke)
            );
            if *selected {
                let _ = writeln!(
                    out,
                    "  <circle cx=\"{}\" cy=\"{}\" r=\"5\" fill=\"{}\"/>",
                    r.x + 10,
                    r.y + 14,
                    rgb_hex(theme.primary)
                );
            }
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-family=\"sans-serif\">{}</text>",
                r.x + 30,
                r.y + 19,
                rgb_hex(theme.text),
                xml_escape(label)
            );
        }
        WidgetNode::Tabs { labels, active, .. } => {
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"9\" fill=\"{}\" stroke=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.surface_alt),
                rgb_hex(theme.border)
            );
            let n = labels.len().max(1) as i32;
            let tab_w = ((r.w - 8) / n).max(24);
            for (idx, lbl) in labels.iter().enumerate() {
                let tx = r.x + 4 + (idx as i32) * tab_w;
                let is_act = idx == *active;
                if is_act {
                    let _ = writeln!(
                        out,
                        "  <rect x=\"{tx}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{}\" stroke=\"{}\"/>",
                        r.y + 4,
                        (tab_w - 2).max(16),
                        (r.h - 8).max(16),
                        rgb_hex(theme.surface),
                        rgb_hex(theme.border)
                    );
                }
                let fg = if is_act { theme.text } else { theme.text_muted };
                let _ = writeln!(
                    out,
                    "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-family=\"sans-serif\">{}</text>",
                    tx + 12,
                    r.y + 24,
                    rgb_hex(fg),
                    xml_escape(lbl)
                );
            }
        }
        WidgetNode::Kpi { label, value, sub } => {
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{}\" stroke=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.surface),
                rgb_hex(theme.border)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"13\" font-family=\"sans-serif\">{}</text>",
                r.x + 12,
                r.y + 22,
                rgb_hex(theme.text_muted),
                xml_escape(label)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"22\" font-weight=\"700\" font-family=\"sans-serif\">{}</text>",
                r.x + 12,
                r.y + 52,
                rgb_hex(theme.text),
                xml_escape(value)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"12\" font-family=\"sans-serif\">{}</text>",
                r.x + 12,
                r.y + 74,
                rgb_hex(theme.success),
                xml_escape(sub)
            );
        }
        WidgetNode::Sparkline {
            title,
            values,
            kind,
        } => {
            let accent = match kind {
                2 => theme.success,
                3 => theme.warn,
                4 => theme.danger,
                _ => theme.primary,
            };
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{}\" stroke=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.surface),
                rgb_hex(theme.border)
            );
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"14\" font-weight=\"600\" font-family=\"sans-serif\">{}</text>",
                r.x + 12,
                r.y + 22,
                rgb_hex(theme.text),
                xml_escape(title)
            );
            if values.len() >= 2 {
                let min_v = values.iter().copied().fold(f64::INFINITY, f64::min);
                let max_v = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let span = (max_v - min_v).abs().max(1e-6);
                let mut pts = String::new();
                for (i, &v) in values.iter().enumerate() {
                    let tx = i as f64 / (values.len() - 1) as f64;
                    let ty = ((v - min_v) / span).clamp(0.0, 1.0);
                    let px = f64::from(r.x + 16) + tx * f64::from((r.w - 32).max(1));
                    let py = f64::from(r.y + r.h - 16) - ty * f64::from((r.h - 54).max(1));
                    let _ = write!(pts, "{px:.1},{py:.1} ");
                }
                let _ = writeln!(
                    out,
                    "  <polyline points=\"{}\" fill=\"none\" stroke=\"{}\" stroke-width=\"2.2\"/>",
                    pts.trim(),
                    rgb_hex(accent)
                );
            }
        }
        WidgetNode::Table { id, headers, rows } => {
            let _ = writeln!(
                out,
                "  <rect data-table=\"{}\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"8\" fill=\"{}\" stroke=\"{}\"/>",
                xml_escape(id),
                r.x,
                r.y,
                r.w,
                r.h,
                rgb_hex(theme.surface),
                rgb_hex(theme.border)
            );
            let cols = headers
                .len()
                .max(rows.first().map_or(1, |row| row.cells.len()))
                .max(1);
            let col_w = ((r.w - 16) / (cols as i32)).max(40);
            for (ci, htxt) in headers.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"13\" font-weight=\"600\" font-family=\"sans-serif\">{}</text>",
                    r.x + 10 + (ci as i32) * col_w,
                    r.y + 22,
                    rgb_hex(theme.text_muted),
                    xml_escape(htxt)
                );
            }
            for (ri, row) in rows.iter().enumerate() {
                let ry = r.y + 34 + (ri as i32) * 34;
                if row.selected {
                    let _ = writeln!(
                        out,
                        "  <rect x=\"{}\" y=\"{ry}\" width=\"{}\" height=\"34\" fill=\"{}\" fill-opacity=\"0.15\"/>",
                        r.x + 1,
                        (r.w - 2).max(0),
                        rgb_hex(theme.primary)
                    );
                }
                for (ci, cell) in row.cells.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"13\" font-family=\"sans-serif\">{}</text>",
                        r.x + 10 + (ci as i32) * col_w,
                        ry + 22,
                        rgb_hex(theme.text),
                        xml_escape(cell)
                    );
                }
            }
        }
        WidgetNode::Divider => {
            let _ = writeln!(
                out,
                "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"1\" fill=\"{}\"/>",
                r.x,
                r.y,
                r.w,
                rgb_hex(theme.border)
            );
        }
        _ => {}
    }
    for ch in &lo.children {
        emit_svg_node(ch, theme, focused_id, input_values, out);
    }
    if close_clip_group {
        out.push_str("  </g>\n");
    }
}

// ============================================================================
// Pure-Rust Zero-Dependency Native OS Window Backends (Linux X11 / Win32 / AppKit)
// ============================================================================

#[allow(dead_code)]
enum OsEvent {
    None,
    Click(i32, i32),
    Hover(i32, i32),
    Scroll(i32, i32, i32), // (x, y, dy)
    Text(char),
    Key(&'static str),
    Backspace,
    Resize(u32, u32),
    Close,
}

#[cfg(target_os = "linux")]
mod x11_win {
    use super::OsEvent;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    pub struct X11Window {
        stream: UnixStream,
        window_id: u32,
        gc_id: u32,
        wm_delete_atom: u32,
        depth: u8,
        width: u16,
        height: u16,
    }

    fn intern_atom(stream: &mut UnixStream, name: &str) -> Option<u32> {
        let nb = name.as_bytes();
        let pad = (4 - (nb.len() % 4)) % 4;
        let words = ((8 + nb.len() + pad) / 4) as u16;
        let mut req = Vec::with_capacity(usize::from(words) * 4);
        req.push(16); // InternAtom
        req.push(0); // only_if_exists = false
        req.extend_from_slice(&words.to_le_bytes());
        req.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        req.extend_from_slice(&[0, 0]);
        req.extend_from_slice(nb);
        req.resize(usize::from(words) * 4, 0);
        stream.write_all(&req).ok()?;
        let _ = stream.flush();
        let mut reply = [0u8; 32];
        for _ in 0..8 {
            stream.read_exact(&mut reply).ok()?;
            if reply[0] == 1 {
                return Some(u32::from_le_bytes([
                    reply[8], reply[9], reply[10], reply[11],
                ]));
            }
        }
        None
    }

    fn decode_x11_keycode(kc: u8, shift: bool) -> Option<char> {
        let c = match kc {
            10 => {
                if shift {
                    '!'
                } else {
                    '1'
                }
            }
            11 => {
                if shift {
                    '@'
                } else {
                    '2'
                }
            }
            12 => {
                if shift {
                    '#'
                } else {
                    '3'
                }
            }
            13 => {
                if shift {
                    '$'
                } else {
                    '4'
                }
            }
            14 => {
                if shift {
                    '%'
                } else {
                    '5'
                }
            }
            15 => {
                if shift {
                    '^'
                } else {
                    '6'
                }
            }
            16 => {
                if shift {
                    '&'
                } else {
                    '7'
                }
            }
            17 => {
                if shift {
                    '*'
                } else {
                    '8'
                }
            }
            18 => {
                if shift {
                    '('
                } else {
                    '9'
                }
            }
            19 => {
                if shift {
                    ')'
                } else {
                    '0'
                }
            }
            20 => {
                if shift {
                    '_'
                } else {
                    '-'
                }
            }
            21 => {
                if shift {
                    '+'
                } else {
                    '='
                }
            }
            24 => {
                if shift {
                    'Q'
                } else {
                    'q'
                }
            }
            25 => {
                if shift {
                    'W'
                } else {
                    'w'
                }
            }
            26 => {
                if shift {
                    'E'
                } else {
                    'e'
                }
            }
            27 => {
                if shift {
                    'R'
                } else {
                    'r'
                }
            }
            28 => {
                if shift {
                    'T'
                } else {
                    't'
                }
            }
            29 => {
                if shift {
                    'Y'
                } else {
                    'y'
                }
            }
            30 => {
                if shift {
                    'U'
                } else {
                    'u'
                }
            }
            31 => {
                if shift {
                    'I'
                } else {
                    'i'
                }
            }
            32 => {
                if shift {
                    'O'
                } else {
                    'o'
                }
            }
            33 => {
                if shift {
                    'P'
                } else {
                    'p'
                }
            }
            34 => {
                if shift {
                    '{'
                } else {
                    '['
                }
            }
            35 => {
                if shift {
                    '}'
                } else {
                    ']'
                }
            }
            38 => {
                if shift {
                    'A'
                } else {
                    'a'
                }
            }
            39 => {
                if shift {
                    'S'
                } else {
                    's'
                }
            }
            40 => {
                if shift {
                    'D'
                } else {
                    'd'
                }
            }
            41 => {
                if shift {
                    'F'
                } else {
                    'f'
                }
            }
            42 => {
                if shift {
                    'G'
                } else {
                    'g'
                }
            }
            43 => {
                if shift {
                    'H'
                } else {
                    'h'
                }
            }
            44 => {
                if shift {
                    'J'
                } else {
                    'j'
                }
            }
            45 => {
                if shift {
                    'K'
                } else {
                    'k'
                }
            }
            46 => {
                if shift {
                    'L'
                } else {
                    'l'
                }
            }
            47 => {
                if shift {
                    ':'
                } else {
                    ';'
                }
            }
            52 => {
                if shift {
                    'Z'
                } else {
                    'z'
                }
            }
            53 => {
                if shift {
                    'X'
                } else {
                    'x'
                }
            }
            54 => {
                if shift {
                    'C'
                } else {
                    'c'
                }
            }
            55 => {
                if shift {
                    'V'
                } else {
                    'v'
                }
            }
            56 => {
                if shift {
                    'B'
                } else {
                    'b'
                }
            }
            57 => {
                if shift {
                    'N'
                } else {
                    'n'
                }
            }
            58 => {
                if shift {
                    'M'
                } else {
                    'm'
                }
            }
            59 => {
                if shift {
                    '<'
                } else {
                    ','
                }
            }
            60 => {
                if shift {
                    '>'
                } else {
                    '.'
                }
            }
            61 => {
                if shift {
                    '?'
                } else {
                    '/'
                }
            }
            65 => ' ',
            _ => return None,
        };
        Some(c)
    }

    impl X11Window {
        pub fn open(title: &str, width: u16, height: u16) -> Option<Self> {
            let display = std::env::var("DISPLAY").ok()?;
            let disp_num: u32 = display.strip_prefix(':')?.split('.').next()?.parse().ok()?;
            let sock_path = format!("/tmp/.X11-unix/X{disp_num}");
            let mut stream = UnixStream::connect(sock_path).ok()?;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

            // X11 Setup Request (LSB-first 'l', protocol 11.0, no auth)
            let req = [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            stream.write_all(&req).ok()?;
            let mut hdr = [0u8; 8];
            stream.read_exact(&mut hdr).ok()?;
            if hdr[0] != 1 {
                return None;
            }
            let extra_words = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
            let mut body = vec![0u8; extra_words * 4];
            stream.read_exact(&mut body).ok()?;
            if body.len() < 40 {
                return None;
            }
            let rid_base = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let vendor_len = u16::from_le_bytes([body[16], body[17]]) as usize;
            let num_formats = usize::from(body[21]);
            let vendor_pad = (vendor_len + 3) & !3;
            let screen_off = 32 + vendor_pad + num_formats * 8;
            if screen_off + 40 > body.len() {
                return None;
            }
            let root = u32::from_le_bytes([
                body[screen_off],
                body[screen_off + 1],
                body[screen_off + 2],
                body[screen_off + 3],
            ]);
            let root_visual = u32::from_le_bytes([
                body[screen_off + 32],
                body[screen_off + 33],
                body[screen_off + 34],
                body[screen_off + 35],
            ]);
            let depth = body[screen_off + 38];
            let window_id = rid_base + 1;
            let gc_id = rid_base + 2;

            // CreateWindow (opcode 1) with EventMask (Exposure | ButtonPress | KeyPress | PointerMotion | StructureNotify)
            let event_mask: u32 =
                0x0000_8000 | 0x0000_0004 | 0x0000_0001 | 0x0000_0040 | 0x0002_0000;
            let mut cw = Vec::with_capacity(36);
            cw.push(1);
            cw.push(depth);
            cw.extend_from_slice(&9u16.to_le_bytes());
            cw.extend_from_slice(&window_id.to_le_bytes());
            cw.extend_from_slice(&root.to_le_bytes());
            cw.extend_from_slice(&0i16.to_le_bytes());
            cw.extend_from_slice(&0i16.to_le_bytes());
            cw.extend_from_slice(&width.to_le_bytes());
            cw.extend_from_slice(&height.to_le_bytes());
            cw.extend_from_slice(&0u16.to_le_bytes());
            cw.extend_from_slice(&1u16.to_le_bytes());
            cw.extend_from_slice(&root_visual.to_le_bytes());
            cw.extend_from_slice(&0x0000_0800u32.to_le_bytes());
            cw.extend_from_slice(&event_mask.to_le_bytes());
            stream.write_all(&cw).ok()?;

            // ChangeProperty WM_NAME (opcode 18, atom 39 = WM_NAME, type 31 = STRING)
            let tb = title.as_bytes();
            let tpad = (4 - (tb.len() % 4)) % 4;
            let cp_words = ((24 + tb.len() + tpad) / 4) as u16;
            let mut cp = Vec::with_capacity(usize::from(cp_words) * 4);
            cp.push(18);
            cp.push(0);
            cp.extend_from_slice(&cp_words.to_le_bytes());
            cp.extend_from_slice(&window_id.to_le_bytes());
            cp.extend_from_slice(&39u32.to_le_bytes());
            cp.extend_from_slice(&31u32.to_le_bytes());
            cp.push(8);
            cp.extend_from_slice(&[0, 0, 0]);
            cp.extend_from_slice(&(tb.len() as u32).to_le_bytes());
            cp.extend_from_slice(tb);
            cp.resize(usize::from(cp_words) * 4, 0);
            stream.write_all(&cp).ok()?;

            // Register WM_DELETE_WINDOW via WM_PROTOCOLS so the window close button works cleanly
            let wm_protocols = intern_atom(&mut stream, "WM_PROTOCOLS").unwrap_or(0);
            let wm_delete_atom = intern_atom(&mut stream, "WM_DELETE_WINDOW").unwrap_or(0);
            if wm_protocols != 0 && wm_delete_atom != 0 {
                let mut wp = Vec::with_capacity(28);
                wp.push(18); // ChangeProperty
                wp.push(0); // Replace
                wp.extend_from_slice(&7u16.to_le_bytes());
                wp.extend_from_slice(&window_id.to_le_bytes());
                wp.extend_from_slice(&wm_protocols.to_le_bytes());
                wp.extend_from_slice(&4u32.to_le_bytes()); // ATOM
                wp.push(32);
                wp.extend_from_slice(&[0, 0, 0]);
                wp.extend_from_slice(&1u32.to_le_bytes());
                wp.extend_from_slice(&wm_delete_atom.to_le_bytes());
                let _ = stream.write_all(&wp);
            }

            // CreateGC (opcode 55)
            let mut gc = Vec::with_capacity(16);
            gc.push(55);
            gc.push(0);
            gc.extend_from_slice(&4u16.to_le_bytes());
            gc.extend_from_slice(&gc_id.to_le_bytes());
            gc.extend_from_slice(&window_id.to_le_bytes());
            gc.extend_from_slice(&0u32.to_le_bytes());
            stream.write_all(&gc).ok()?;

            // MapWindow (opcode 8)
            let mut mw = Vec::with_capacity(8);
            mw.push(8);
            mw.push(0);
            mw.extend_from_slice(&2u16.to_le_bytes());
            mw.extend_from_slice(&window_id.to_le_bytes());
            stream.write_all(&mw).ok()?;
            let _ = stream.flush();

            Some(Self {
                stream,
                window_id,
                gc_id,
                wm_delete_atom,
                depth,
                width,
                height,
            })
        }

        pub fn present(&mut self, rgba: &[u8]) -> bool {
            let w = usize::from(self.width);
            let h = usize::from(self.height);
            if rgba.len() < w * h * 4 {
                return false;
            }
            let rows_per_chunk = (48_000 / (w * 4).max(1)).clamp(1, h);
            let mut y = 0usize;
            while y < h {
                let rh = (h - y).min(rows_per_chunk);
                let data_len = w * rh * 4;
                let words = ((24 + data_len) / 4) as u16;
                let mut pkt = Vec::with_capacity(24 + data_len);
                pkt.push(72); // PutImage
                pkt.push(2); // ZPixmap
                pkt.extend_from_slice(&words.to_le_bytes());
                pkt.extend_from_slice(&self.window_id.to_le_bytes());
                pkt.extend_from_slice(&self.gc_id.to_le_bytes());
                pkt.extend_from_slice(&self.width.to_le_bytes());
                pkt.extend_from_slice(&(rh as u16).to_le_bytes());
                pkt.extend_from_slice(&0i16.to_le_bytes());
                pkt.extend_from_slice(&(y as i16).to_le_bytes());
                pkt.push(0);
                pkt.push(self.depth);
                pkt.extend_from_slice(&[0, 0]);
                for row in y..(y + rh) {
                    let row_off = row * w * 4;
                    for px in rgba[row_off..row_off + w * 4].as_chunks::<4>().0 {
                        pkt.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRX
                    }
                }
                if self.stream.write_all(&pkt).is_err() {
                    return false;
                }
                y += rh;
            }
            self.stream.flush().is_ok()
        }

        pub fn poll_event(&mut self, timeout_ms: i64) -> OsEvent {
            let dur = Duration::from_millis(timeout_ms.clamp(1, 5000) as u64);
            let _ = self.stream.set_read_timeout(Some(dur));
            let mut ev = [0u8; 32];
            match self.stream.read_exact(&mut ev) {
                Ok(()) => {
                    let code = ev[0] & 0x7f;
                    match code {
                        4 => {
                            // ButtonPress: 1=left click, 4=wheel up, 5=wheel down
                            let btn = ev[1];
                            let x = i32::from(i16::from_le_bytes([ev[24], ev[25]]));
                            let y = i32::from(i16::from_le_bytes([ev[26], ev[27]]));
                            match btn {
                                4 => OsEvent::Scroll(x, y, -32),
                                5 => OsEvent::Scroll(x, y, 32),
                                _ => OsEvent::Click(x, y),
                            }
                        }
                        6 => {
                            // MotionNotify
                            let x = i32::from(i16::from_le_bytes([ev[24], ev[25]]));
                            let y = i32::from(i16::from_le_bytes([ev[26], ev[27]]));
                            OsEvent::Hover(x, y)
                        }
                        22 => {
                            // ConfigureNotify (resize)
                            let nw = u16::from_le_bytes([ev[20], ev[21]]);
                            let nh = u16::from_le_bytes([ev[22], ev[23]]);
                            if nw >= 160 && nh >= 120 && (nw != self.width || nh != self.height) {
                                self.width = nw;
                                self.height = nh;
                                OsEvent::Resize(u32::from(nw), u32::from(nh))
                            } else {
                                OsEvent::None
                            }
                        }
                        2 => {
                            // KeyPress: Esc=9, BackSpace=22, Tab=23, Enter=36, Arrows=111/116/113/114
                            let kc = ev[1];
                            let shift = (ev[28] & 0x01) != 0;
                            match kc {
                                9 => OsEvent::Close,
                                22 => OsEvent::Backspace,
                                23 => OsEvent::Key("Tab"),
                                36 => OsEvent::Key("Enter"),
                                111 => OsEvent::Key("Up"),
                                116 => OsEvent::Key("Down"),
                                113 => OsEvent::Key("Left"),
                                114 => OsEvent::Key("Right"),
                                _ => decode_x11_keycode(kc, shift)
                                    .map_or(OsEvent::None, OsEvent::Text),
                            }
                        }
                        33 => {
                            // ClientMessage (WM_DELETE_WINDOW)
                            let atom = u32::from_le_bytes([ev[12], ev[13], ev[14], ev[15]]);
                            if self.wm_delete_atom == 0 || atom == self.wm_delete_atom {
                                OsEvent::Close
                            } else {
                                OsEvent::None
                            }
                        }
                        _ => OsEvent::None,
                    }
                }
                Err(_) => OsEvent::None,
            }
        }
    }
}

#[cfg(windows)]
mod win32_win {
    use super::OsEvent;
    use std::ffi::{CString, c_void};
    use std::ptr;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: Point,
        lprivate: u32,
    }
    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: *mut c_void,
    }
    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }
    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    unsafe extern "system" {
        fn LoadLibraryA(name: *const i8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const i8) -> *const c_void;
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn Sleep(ms: u32);
    }

    type FnRegisterClassExW = unsafe extern "system" fn(*const WndClassExW) -> u16;
    type FnCreateWindowExW = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
    ) -> *mut c_void;
    type FnDefWindowProcW = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;
    type FnShowWindow = unsafe extern "system" fn(*mut c_void, i32) -> i32;
    type FnGetDC = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type FnReleaseDC = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
    type FnPeekMessageW = unsafe extern "system" fn(*mut Msg, *mut c_void, u32, u32, u32) -> i32;
    type FnTranslateMessage = unsafe extern "system" fn(*const Msg) -> i32;
    type FnDispatchMessageW = unsafe extern "system" fn(*const Msg) -> isize;
    type FnDestroyWindow = unsafe extern "system" fn(*mut c_void) -> i32;
    type FnPostQuitMessage = unsafe extern "system" fn(i32);
    type FnStretchDIBits = unsafe extern "system" fn(
        *mut c_void,
        i32,
        i32,
        i32,
        i32,
        i32,
        i32,
        i32,
        i32,
        *const c_void,
        *const BitmapInfo,
        u32,
        u32,
    ) -> i32;

    static DEF_WND_PROC: std::sync::atomic::AtomicPtr<c_void> =
        std::sync::atomic::AtomicPtr::new(ptr::null_mut());
    static POST_QUIT: std::sync::atomic::AtomicPtr<c_void> =
        std::sync::atomic::AtomicPtr::new(ptr::null_mut());

    unsafe extern "system" fn wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        if msg == 0x0010 || msg == 0x0002 {
            // WM_CLOSE / WM_DESTROY
            let pq = POST_QUIT.load(std::sync::atomic::Ordering::Acquire);
            if !pq.is_null() {
                let f: FnPostQuitMessage = unsafe { std::mem::transmute(pq) };
                unsafe { f(0) };
            }
            return 0;
        }
        let def = DEF_WND_PROC.load(std::sync::atomic::Ordering::Acquire);
        if !def.is_null() {
            let f: FnDefWindowProcW = unsafe { std::mem::transmute(def) };
            unsafe { f(hwnd, msg, wparam, lparam) }
        } else {
            0
        }
    }

    pub struct Win32Window {
        hwnd: *mut c_void,
        width: i32,
        height: i32,
        bgra: Vec<u8>,
        get_dc: FnGetDC,
        release_dc: FnReleaseDC,
        stretch_dibits: FnStretchDIBits,
        peek_msg: FnPeekMessageW,
        translate_msg: FnTranslateMessage,
        dispatch_msg: FnDispatchMessageW,
        destroy_win: FnDestroyWindow,
    }

    // SAFETY: Win32Window handle is guarded by the global UI_APPS Mutex.
    unsafe impl Send for Win32Window {}

    fn sym(module: *mut c_void, name: &str) -> Option<*const c_void> {
        let cs = CString::new(name).ok()?;
        let p = unsafe { GetProcAddress(module, cs.as_ptr()) };
        if p.is_null() { None } else { Some(p) }
    }

    impl Win32Window {
        pub fn open(title: &str, width: u32, height: u32) -> Option<Self> {
            let u32_name = CString::new("user32.dll").ok()?;
            let gdi_name = CString::new("gdi32.dll").ok()?;
            let user32 = unsafe { LoadLibraryA(u32_name.as_ptr()) };
            let gdi32 = unsafe { LoadLibraryA(gdi_name.as_ptr()) };
            if user32.is_null() || gdi32.is_null() {
                return None;
            }
            let reg_cls: FnRegisterClassExW =
                unsafe { std::mem::transmute(sym(user32, "RegisterClassExW")?) };
            let create_win: FnCreateWindowExW =
                unsafe { std::mem::transmute(sym(user32, "CreateWindowExW")?) };
            let def_proc = sym(user32, "DefWindowProcW")?;
            let show_win: FnShowWindow = unsafe { std::mem::transmute(sym(user32, "ShowWindow")?) };
            let get_dc: FnGetDC = unsafe { std::mem::transmute(sym(user32, "GetDC")?) };
            let release_dc: FnReleaseDC = unsafe { std::mem::transmute(sym(user32, "ReleaseDC")?) };
            let peek_msg: FnPeekMessageW =
                unsafe { std::mem::transmute(sym(user32, "PeekMessageW")?) };
            let translate_msg: FnTranslateMessage =
                unsafe { std::mem::transmute(sym(user32, "TranslateMessage")?) };
            let dispatch_msg: FnDispatchMessageW =
                unsafe { std::mem::transmute(sym(user32, "DispatchMessageW")?) };
            let destroy_win: FnDestroyWindow =
                unsafe { std::mem::transmute(sym(user32, "DestroyWindow")?) };
            let post_quit = sym(user32, "PostQuitMessage")?;
            let stretch_dibits: FnStretchDIBits =
                unsafe { std::mem::transmute(sym(gdi32, "StretchDIBits")?) };

            DEF_WND_PROC.store(
                def_proc as *mut c_void,
                std::sync::atomic::Ordering::Release,
            );
            POST_QUIT.store(
                post_quit as *mut c_void,
                std::sync::atomic::Ordering::Release,
            );

            let class_w: Vec<u16> = "TektiteUiWindow\0".encode_utf16().collect();
            let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
            let hinst = unsafe { GetModuleHandleW(ptr::null()) };
            let wc = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: 0x0003, // CS_HREDRAW | CS_VREDRAW
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: ptr::null_mut(),
                h_cursor: ptr::null_mut(),
                hbr_background: ptr::null_mut(),
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: class_w.as_ptr(),
                h_icon_sm: ptr::null_mut(),
            };
            unsafe {
                let _ = reg_cls(&wc);
            }
            let hwnd = unsafe {
                create_win(
                    0,
                    class_w.as_ptr(),
                    title_w.as_ptr(),
                    0x00CF_0000 | 0x1000_0000, // WS_OVERLAPPEDWINDOW | WS_VISIBLE
                    100,
                    100,
                    width as i32 + 16,
                    height as i32 + 39,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                )
            };
            if hwnd.is_null() {
                return None;
            }
            unsafe {
                show_win(hwnd, 5); // SW_SHOW
            }
            Some(Self {
                hwnd,
                width: width as i32,
                height: height as i32,
                bgra: vec![0u8; (width as usize) * (height as usize) * 4],
                get_dc,
                release_dc,
                stretch_dibits,
                peek_msg,
                translate_msg,
                dispatch_msg,
                destroy_win,
            })
        }

        pub fn present(&mut self, rgba: &[u8]) -> bool {
            let need = (self.width as usize) * (self.height as usize) * 4;
            if rgba.len() < need {
                return false;
            }
            self.bgra.resize(need, 0);
            for (dst, src) in self
                .bgra
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(rgba[..need].as_chunks::<4>().0.iter())
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = src[3];
            }
            let bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                    bi_width: self.width,
                    bi_height: -self.height, // top-down DIB
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: 0, // BI_RGB
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let hdc = unsafe { (self.get_dc)(self.hwnd) };
            if hdc.is_null() {
                return false;
            }
            unsafe {
                (self.stretch_dibits)(
                    hdc,
                    0,
                    0,
                    self.width,
                    self.height,
                    0,
                    0,
                    self.width,
                    self.height,
                    self.bgra.as_ptr().cast(),
                    &bmi,
                    0,
                    0x00CC_0020, // SRCCOPY
                );
                (self.release_dc)(self.hwnd, hdc);
            }
            true
        }

        pub fn poll_event(&mut self, timeout_ms: i64) -> OsEvent {
            let mut msg = Msg {
                hwnd: ptr::null_mut(),
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt: Point { x: 0, y: 0 },
                lprivate: 0,
            };
            let has = unsafe { (self.peek_msg)(&mut msg, ptr::null_mut(), 0, 0, 1) };
            if has == 0 {
                let wait = timeout_ms.clamp(1, 50) as u32;
                unsafe { Sleep(wait) };
                return OsEvent::None;
            }
            unsafe {
                (self.translate_msg)(&msg);
                (self.dispatch_msg)(&msg);
            }
            match msg.message {
                0x0012 | 0x0010 => OsEvent::Close, // WM_QUIT / WM_CLOSE
                0x0005 => {
                    // WM_SIZE
                    let nw = (msg.lparam & 0xFFFF) as u16 as u32;
                    let nh = ((msg.lparam >> 16) & 0xFFFF) as u16 as u32;
                    if nw >= 160 && nh >= 120 {
                        self.width = nw as i32;
                        self.height = nh as i32;
                        OsEvent::Resize(nw, nh)
                    } else {
                        OsEvent::None
                    }
                }
                0x0200 => {
                    // WM_MOUSEMOVE
                    let x = (msg.lparam & 0xFFFF) as i16 as i32;
                    let y = ((msg.lparam >> 16) & 0xFFFF) as i16 as i32;
                    OsEvent::Hover(x, y)
                }
                0x0201 => {
                    // WM_LBUTTONDOWN
                    let x = (msg.lparam & 0xFFFF) as i16 as i32;
                    let y = ((msg.lparam >> 16) & 0xFFFF) as i16 as i32;
                    OsEvent::Click(x, y)
                }
                0x020A => {
                    // WM_MOUSEWHEEL
                    let delta = ((msg.wparam >> 16) & 0xFFFF) as i16 as i32;
                    let dy = if delta > 0 { -32 } else { 32 };
                    OsEvent::Scroll(msg.pt.x, msg.pt.y, dy)
                }
                0x0100 => {
                    // WM_KEYDOWN (arrows)
                    match msg.wparam as u32 {
                        0x26 => OsEvent::Key("Up"),
                        0x28 => OsEvent::Key("Down"),
                        0x25 => OsEvent::Key("Left"),
                        0x27 => OsEvent::Key("Right"),
                        _ => OsEvent::None,
                    }
                }
                0x0102 => {
                    // WM_CHAR
                    let ch_u = msg.wparam as u32;
                    if ch_u == 27 {
                        OsEvent::Close
                    } else if ch_u == 8 {
                        OsEvent::Backspace
                    } else if ch_u == 9 {
                        OsEvent::Key("Tab")
                    } else if ch_u == 13 {
                        OsEvent::Key("Enter")
                    } else if (32..=126).contains(&ch_u) {
                        OsEvent::Text(char::from(ch_u as u8))
                    } else {
                        OsEvent::None
                    }
                }
                _ => OsEvent::None,
            }
        }
    }

    impl Drop for Win32Window {
        fn drop(&mut self) {
            if !self.hwnd.is_null() {
                unsafe {
                    (self.destroy_win)(self.hwnd);
                }
                self.hwnd = ptr::null_mut();
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_win {
    use super::OsEvent;
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::ptr;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        w: f64,
        h: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    unsafe extern "C" {
        fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    type FnObjcGetClass = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type FnSelRegisterName = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type FnMsg0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type FnMsg1Ptr = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    type FnMsg1Bool = unsafe extern "C" fn(*mut c_void, *mut c_void, bool);
    type FnMsg1Isize = unsafe extern "C" fn(*mut c_void, *mut c_void, isize) -> bool;
    type FnMsgRetBool = unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool;
    type FnMsgRetUsize = unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize;
    type FnMsgRetPoint = unsafe extern "C" fn(*mut c_void, *mut c_void) -> CGPoint;
    type FnMsgRetF64 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64;
    type FnMsgInitWin =
        unsafe extern "C" fn(*mut c_void, *mut c_void, CGRect, usize, usize, bool) -> *mut c_void;
    type FnMsgNextEv = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        u64,
        *mut c_void,
        *mut c_void,
        bool,
    ) -> *mut c_void;
    type FnDateTimeout = unsafe extern "C" fn(*mut c_void, *mut c_void, f64) -> *mut c_void;
    type FnStrUtf8 = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
    type FnCgColorSpace = unsafe extern "C" fn() -> *mut c_void;
    type FnCgRelease = unsafe extern "C" fn(*mut c_void);
    type FnCgProvider =
        unsafe extern "C" fn(*mut c_void, *const c_void, usize, *const c_void) -> *mut c_void;
    type FnCgImageCreate = unsafe extern "C" fn(
        usize,
        usize,
        usize,
        usize,
        usize,
        *mut c_void,
        u32,
        *mut c_void,
        *const f64,
        bool,
        i32,
    ) -> *mut c_void;

    pub struct MacOsWindow {
        ns_app: *mut c_void,
        window: *mut c_void,
        layer: *mut c_void,
        width: usize,
        height: usize,
        msg_send: *mut c_void,
        sel_reg: FnSelRegisterName,
        get_cls: FnObjcGetClass,
        cg_colorspace: FnCgColorSpace,
        cg_provider: FnCgProvider,
        cg_img_create: FnCgImageCreate,
        cg_img_release: FnCgRelease,
        cg_prov_release: FnCgRelease,
        cg_cs_release: FnCgRelease,
        run_loop_mode: *mut c_void,
    }

    // SAFETY: MacOsWindow pointers are accessed exclusively under the global UI_APPS Mutex.
    unsafe impl Send for MacOsWindow {}

    fn dlsym_opt(lib: *mut c_void, name: &str) -> Option<*mut c_void> {
        let cs = CString::new(name).ok()?;
        let p = unsafe { dlsym(lib, cs.as_ptr()) };
        if p.is_null() { None } else { Some(p) }
    }

    fn sel(f: FnSelRegisterName, name: &str) -> *mut c_void {
        let cs = CString::new(name).unwrap_or_default();
        unsafe { f(cs.as_ptr()) }
    }

    fn cls(f: FnObjcGetClass, name: &str) -> *mut c_void {
        let cs = CString::new(name).unwrap_or_default();
        unsafe { f(cs.as_ptr()) }
    }

    impl MacOsWindow {
        pub fn open(title: &str, width: u32, height: u32) -> Option<Self> {
            // Gracefully refuse headless SSH / CI sessions with no Aqua display session
            if std::env::var_os("SSH_CONNECTION").is_some() && std::env::var_os("DISPLAY").is_none()
            {
                return None;
            }
            let objc_p = CString::new("/usr/lib/libobjc.A.dylib").ok()?;
            let appkit_p =
                CString::new("/System/Library/Frameworks/AppKit.framework/AppKit").ok()?;
            let cg_p =
                CString::new("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
                    .ok()?;
            let objc = unsafe { dlopen(objc_p.as_ptr(), 1) };
            let appkit = unsafe { dlopen(appkit_p.as_ptr(), 1) };
            let cg = unsafe { dlopen(cg_p.as_ptr(), 1) };
            if objc.is_null() || appkit.is_null() || cg.is_null() {
                return None;
            }
            let get_cls: FnObjcGetClass =
                unsafe { std::mem::transmute(dlsym_opt(objc, "objc_getClass")?) };
            let sel_reg: FnSelRegisterName =
                unsafe { std::mem::transmute(dlsym_opt(objc, "sel_registerName")?) };
            let msg_send = dlsym_opt(objc, "objc_msgSend")?;
            let cg_colorspace: FnCgColorSpace =
                unsafe { std::mem::transmute(dlsym_opt(cg, "CGColorSpaceCreateDeviceRGB")?) };
            let cg_provider: FnCgProvider =
                unsafe { std::mem::transmute(dlsym_opt(cg, "CGDataProviderCreateWithData")?) };
            let cg_img_create: FnCgImageCreate =
                unsafe { std::mem::transmute(dlsym_opt(cg, "CGImageCreate")?) };
            let cg_img_release: FnCgRelease =
                unsafe { std::mem::transmute(dlsym_opt(cg, "CGImageRelease")?) };
            let cg_prov_release: FnCgRelease =
                unsafe { std::mem::transmute(dlsym_opt(cg, "CGDataProviderRelease")?) };
            let cg_cs_release: FnCgRelease =
                unsafe { std::mem::transmute(dlsym_opt(cg, "CGColorSpaceRelease")?) };

            let m0: FnMsg0 = unsafe { std::mem::transmute(msg_send) };
            let m1_ptr: FnMsg1Ptr = unsafe { std::mem::transmute(msg_send) };
            let m1_bool: FnMsg1Bool = unsafe { std::mem::transmute(msg_send) };
            let m1_isize: FnMsg1Isize = unsafe { std::mem::transmute(msg_send) };
            let m_init_win: FnMsgInitWin = unsafe { std::mem::transmute(msg_send) };
            let m_str: FnStrUtf8 = unsafe { std::mem::transmute(msg_send) };

            let ns_app_cls = cls(get_cls, "NSApplication");
            if ns_app_cls.is_null() {
                return None;
            }
            let ns_app = unsafe { m0(ns_app_cls, sel(sel_reg, "sharedApplication")) };
            if ns_app.is_null() {
                return None;
            }
            unsafe {
                let _ = m1_isize(ns_app, sel(sel_reg, "setActivationPolicy:"), 0);
            }

            let win_cls = cls(get_cls, "NSWindow");
            let win_alloc = unsafe { m0(win_cls, sel(sel_reg, "alloc")) };
            if win_alloc.is_null() {
                return None;
            }
            let rect = CGRect {
                origin: CGPoint { x: 100.0, y: 100.0 },
                size: CGSize {
                    w: f64::from(width),
                    h: f64::from(height),
                },
            };
            // Titled | Closable | Miniaturizable (1 | 2 | 4 = 7), backing = Buffered (2)
            let window = unsafe {
                m_init_win(
                    win_alloc,
                    sel(sel_reg, "initWithContentRect:styleMask:backing:defer:"),
                    rect,
                    7,
                    2,
                    false,
                )
            };
            if window.is_null() {
                return None;
            }
            let ns_str_cls = cls(get_cls, "NSString");
            if let Ok(ct) = CString::new(title) {
                let ns_title = unsafe {
                    m_str(
                        ns_str_cls,
                        sel(sel_reg, "stringWithUTF8String:"),
                        ct.as_ptr(),
                    )
                };
                if !ns_title.is_null() {
                    unsafe {
                        let _ = m1_ptr(window, sel(sel_reg, "setTitle:"), ns_title);
                    }
                }
            }
            let content_view = unsafe { m0(window, sel(sel_reg, "contentView")) };
            if content_view.is_null() {
                return None;
            }
            unsafe {
                m1_bool(content_view, sel(sel_reg, "setWantsLayer:"), true);
            }
            let layer = unsafe { m0(content_view, sel(sel_reg, "layer")) };
            if layer.is_null() {
                return None;
            }
            let mode_cs = CString::new("kCFRunLoopDefaultMode").ok()?;
            let run_loop_mode = unsafe {
                m_str(
                    ns_str_cls,
                    sel(sel_reg, "stringWithUTF8String:"),
                    mode_cs.as_ptr(),
                )
            };
            unsafe {
                let _ = m1_ptr(
                    window,
                    sel(sel_reg, "makeKeyAndOrderFront:"),
                    ptr::null_mut(),
                );
                m1_bool(ns_app, sel(sel_reg, "activateIgnoringOtherApps:"), true);
            }
            Some(Self {
                ns_app,
                window,
                layer,
                width: width as usize,
                height: height as usize,
                msg_send,
                sel_reg,
                get_cls,
                cg_colorspace,
                cg_provider,
                cg_img_create,
                cg_img_release,
                cg_prov_release,
                cg_cs_release,
                run_loop_mode,
            })
        }

        pub fn present(&mut self, rgba: &[u8]) -> bool {
            let need = self.width * self.height * 4;
            if rgba.len() < need {
                return false;
            }
            let cs = unsafe { (self.cg_colorspace)() };
            if cs.is_null() {
                return false;
            }
            let prov = unsafe {
                (self.cg_provider)(ptr::null_mut(), rgba.as_ptr().cast(), need, ptr::null())
            };
            if prov.is_null() {
                unsafe { (self.cg_cs_release)(cs) };
                return false;
            }
            // kCGBitmapByteOrder32Big (4 << 12) | kCGImageAlphaPremultipliedLast (1)
            let img = unsafe {
                (self.cg_img_create)(
                    self.width,
                    self.height,
                    8,
                    32,
                    self.width * 4,
                    cs,
                    (4 << 12) | 1,
                    prov,
                    ptr::null(),
                    false,
                    0,
                )
            };
            if !img.is_null() {
                let m1_ptr: FnMsg1Ptr = unsafe { std::mem::transmute(self.msg_send) };
                unsafe {
                    let _ = m1_ptr(self.layer, sel(self.sel_reg, "setContents:"), img);
                    (self.cg_img_release)(img);
                }
            }
            unsafe {
                (self.cg_prov_release)(prov);
                (self.cg_cs_release)(cs);
            }
            !img.is_null()
        }

        pub fn poll_event(&mut self, timeout_ms: i64) -> OsEvent {
            let m_bool: FnMsgRetBool = unsafe { std::mem::transmute(self.msg_send) };
            let visible = unsafe { m_bool(self.window, sel(self.sel_reg, "isVisible")) };
            if !visible {
                return OsEvent::Close;
            }
            let ns_date_cls = cls(self.get_cls, "NSDate");
            let m_date: FnDateTimeout = unsafe { std::mem::transmute(self.msg_send) };
            let secs = (timeout_ms.clamp(1, 500) as f64) / 1000.0;
            let until = unsafe {
                m_date(
                    ns_date_cls,
                    sel(self.sel_reg, "dateWithTimeIntervalSinceNow:"),
                    secs,
                )
            };
            let m_next: FnMsgNextEv = unsafe { std::mem::transmute(self.msg_send) };
            let ev = unsafe {
                m_next(
                    self.ns_app,
                    sel(
                        self.sel_reg,
                        "nextEventMatchingMask:untilDate:inMode:dequeue:",
                    ),
                    u64::MAX,
                    until,
                    self.run_loop_mode,
                    true,
                )
            };
            if ev.is_null() {
                return OsEvent::None;
            }
            let m_u: FnMsgRetUsize = unsafe { std::mem::transmute(self.msg_send) };
            let etype = unsafe { m_u(ev, sel(self.sel_reg, "type")) };
            let m1_ptr: FnMsg1Ptr = unsafe { std::mem::transmute(self.msg_send) };
            unsafe {
                let _ = m1_ptr(self.ns_app, sel(self.sel_reg, "sendEvent:"), ev);
            }
            match etype {
                1 => {
                    // NSEventTypeLeftMouseDown (flip AppKit bottom-left Y to top-left)
                    let m_pt: FnMsgRetPoint = unsafe { std::mem::transmute(self.msg_send) };
                    let pt = unsafe { m_pt(ev, sel(self.sel_reg, "locationInWindow")) };
                    let x = pt.x.round() as i32;
                    let y = (self.height as i32) - (pt.y.round() as i32);
                    OsEvent::Click(x, y)
                }
                22 => {
                    // NSEventTypeScrollWheel
                    let m_f64: FnMsgRetF64 = unsafe { std::mem::transmute(self.msg_send) };
                    let m_pt: FnMsgRetPoint = unsafe { std::mem::transmute(self.msg_send) };
                    let dy = unsafe { m_f64(ev, sel(self.sel_reg, "scrollingDeltaY")) };
                    let pt = unsafe { m_pt(ev, sel(self.sel_reg, "locationInWindow")) };
                    let x = pt.x.round() as i32;
                    let y = (self.height as i32) - (pt.y.round() as i32);
                    OsEvent::Scroll(x, y, (-dy * 8.0).round() as i32)
                }
                10 => {
                    // NSEventTypeKeyDown
                    let m0: FnMsg0 = unsafe { std::mem::transmute(self.msg_send) };
                    let ns_chars = unsafe { m0(ev, sel(self.sel_reg, "characters")) };
                    if !ns_chars.is_null() {
                        let utf8 = unsafe { m0(ns_chars, sel(self.sel_reg, "UTF8String")) }
                            as *const c_char;
                        if !utf8.is_null() {
                            let s = unsafe { std::ffi::CStr::from_ptr(utf8) }.to_string_lossy();
                            if let Some(ch) = s.chars().next() {
                                if ch == '\x1b' {
                                    return OsEvent::Close;
                                }
                                if ch == '\x7f' || ch == '\x08' {
                                    return OsEvent::Backspace;
                                }
                                if ch.is_ascii_graphic() || ch == ' ' {
                                    return OsEvent::Text(ch);
                                }
                            }
                        }
                    }
                    OsEvent::None
                }
                _ => OsEvent::None,
            }
        }
    }

    impl Drop for MacOsWindow {
        fn drop(&mut self) {
            if !self.window.is_null() {
                let m0: FnMsg0 = unsafe { std::mem::transmute(self.msg_send) };
                unsafe {
                    let _ = m0(self.window, sel(self.sel_reg, "close"));
                }
                self.window = ptr::null_mut();
            }
        }
    }
}

// ============================================================================
// Public `std::ui` Runtime API
// ============================================================================

pub fn ui_app_new(title: &str, w: i64, h: i64) -> i64 {
    let width = w.clamp(160, 4096) as u32;
    let height = h.clamp(120, 4096) as u32;
    let id = next_ui_id();
    let app = UiApp {
        title: title.to_string(),
        width,
        height,
        dark: true,
        rgba: vec![0u8; (width as usize) * (height as usize) * 4],
        builder_stack: Vec::new(),
        root_laid_out: None,
        hit_boxes: Vec::new(),
        widget_count: 0,
        last_event_kind: 0,
        last_event_id: String::new(),
        last_key: String::new(),
        focused_id: String::new(),
        hovered_id: String::new(),
        input_values: BTreeMap::new(),
        scroll_offsets: BTreeMap::new(),
        slider_values: BTreeMap::new(),
        slider_ranges: BTreeMap::new(),
        tab_active: BTreeMap::new(),
        toast: None,
        #[cfg(target_os = "linux")]
        x11: None,
        #[cfg(windows)]
        win32: None,
        #[cfg(target_os = "macos")]
        macos: None,
    };
    if let Ok(mut tbl) = ui_apps().lock() {
        tbl.insert(id, app);
    }
    id
}

pub fn ui_set_theme(app_id: i64, dark: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        app.dark = dark != 0;
        return 0;
    }
    -1
}

pub fn ui_begin_frame(app_id: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        app.builder_stack.clear();
        app.toast = None;
        app.builder_stack.push(WidgetNode::Col {
            gap: 12,
            pad: 20,
            children: Vec::new(),
        });
        return 0;
    }
    -1
}

fn push_widget(app_id: i64, node: WidgetNode) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        if app.builder_stack.is_empty() {
            app.builder_stack.push(WidgetNode::Col {
                gap: 12,
                pad: 20,
                children: Vec::new(),
            });
        }
        if let Some(
            WidgetNode::Col { children, .. }
            | WidgetNode::Row { children, .. }
            | WidgetNode::Split { children, .. }
            | WidgetNode::Card { children, .. }
            | WidgetNode::Scroll { children, .. },
        ) = app.builder_stack.last_mut()
        {
            children.push(node);
            return 0;
        }
    }
    -1
}

fn push_container(app_id: i64, container: WidgetNode) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        app.builder_stack.push(container);
        return 0;
    }
    -1
}

fn pop_container(app_id: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
        && app.builder_stack.len() > 1
        && let Some(done) = app.builder_stack.pop()
        && let Some(
            WidgetNode::Col { children, .. }
            | WidgetNode::Row { children, .. }
            | WidgetNode::Split { children, .. }
            | WidgetNode::Card { children, .. }
            | WidgetNode::Scroll { children, .. },
        ) = app.builder_stack.last_mut()
    {
        children.push(done);
        return 0;
    }
    -1
}

pub fn ui_col_begin(app_id: i64, gap: i64, pad: i64) -> i64 {
    push_container(
        app_id,
        WidgetNode::Col {
            gap: gap.clamp(0, 128) as i32,
            pad: pad.clamp(0, 128) as i32,
            children: Vec::new(),
        },
    )
}

pub fn ui_col_end(app_id: i64) -> i64 {
    pop_container(app_id)
}

pub fn ui_row_begin(app_id: i64, gap: i64, pad: i64) -> i64 {
    push_container(
        app_id,
        WidgetNode::Row {
            gap: gap.clamp(0, 128) as i32,
            pad: pad.clamp(0, 128) as i32,
            children: Vec::new(),
        },
    )
}

pub fn ui_row_end(app_id: i64) -> i64 {
    pop_container(app_id)
}

pub fn ui_card_begin(app_id: i64, radius: i64, pad: i64) -> i64 {
    push_container(
        app_id,
        WidgetNode::Card {
            radius: radius.clamp(0, 48) as i32,
            pad: pad.clamp(0, 64) as i32,
            children: Vec::new(),
        },
    )
}

pub fn ui_card_end(app_id: i64) -> i64 {
    pop_container(app_id)
}

pub fn ui_scroll_begin(app_id: i64, id: &str, max_h: i64, scroll_y: i64) -> i64 {
    push_container(
        app_id,
        WidgetNode::Scroll {
            id: id.to_string(),
            max_h: max_h.clamp(40, 4096) as i32,
            scroll_y: scroll_y.clamp(-1, 1_000_000) as i32,
            content_h: 0,
            children: Vec::new(),
        },
    )
}

pub fn ui_scroll_end(app_id: i64) -> i64 {
    pop_container(app_id)
}

pub fn ui_scroll_by(app_id: i64, id: &str, dy: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        let cur = app.scroll_offsets.get(id).copied().unwrap_or(0);
        let next = cur
            .saturating_add(dy.clamp(-100_000, 100_000) as i32)
            .max(0);
        app.scroll_offsets.insert(id.to_string(), next);
        app.last_event_kind = 6;
        app.last_event_id = id.to_string();
        return i64::from(next);
    }
    -1
}

pub fn ui_focus_id(app_id: i64, id: &str) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        app.focused_id = id.to_string();
        return 0;
    }
    -1
}

pub fn ui_focused_id(app_id: i64) -> String {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| a.focused_id.clone()))
        .unwrap_or_default()
}

pub fn ui_type_text(app_id: i64, text: &str) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
        && !app.focused_id.is_empty()
    {
        let fid = app.focused_id.clone();
        let entry = app.input_values.entry(fid.clone()).or_default();
        for ch in text.chars() {
            if !ch.is_control() {
                entry.push(ch);
            }
        }
        let len = entry.chars().count() as i64;
        app.last_event_kind = 4;
        app.last_event_id = fid;
        return len;
    }
    -1
}

pub fn ui_backspace(app_id: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
        && !app.focused_id.is_empty()
    {
        let fid = app.focused_id.clone();
        let entry = app.input_values.entry(fid.clone()).or_default();
        entry.pop();
        let len = entry.chars().count() as i64;
        app.last_event_kind = 4;
        app.last_event_id = fid;
        return len;
    }
    -1
}

pub fn ui_input_value(app_id: i64, id: &str) -> String {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).and_then(|a| a.input_values.get(id).cloned()))
        .unwrap_or_default()
}

pub fn ui_heading(app_id: i64, text: &str) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Heading {
            text: text.to_string(),
        },
    )
}

pub fn ui_label(app_id: i64, text: &str) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Label {
            text: text.to_string(),
        },
    )
}

pub fn ui_badge(app_id: i64, text: &str, kind: i64) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Badge {
            text: text.to_string(),
            kind,
        },
    )
}

pub fn ui_button(app_id: i64, id: &str, text: &str, primary: i64) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Button {
            id: id.to_string(),
            text: text.to_string(),
            primary: primary != 0,
        },
    )
}

pub fn ui_switch(app_id: i64, id: &str, label: &str, checked: i64) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Switch {
            id: id.to_string(),
            label: label.to_string(),
            checked: checked != 0,
        },
    )
}

pub fn ui_progress(app_id: i64, val: i64, max_val: i64) -> i64 {
    push_widget(app_id, WidgetNode::Progress { val, max_val })
}

pub fn ui_slider(app_id: i64, id: &str, val: i64, min_v: i64, max_v: i64) -> i64 {
    let lo = min_v.min(max_v);
    let hi = max_v.max(min_v);
    let clamped = val.clamp(lo, hi);
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        app.slider_ranges.insert(id.to_string(), (lo, hi));
        app.slider_values.entry(id.to_string()).or_insert(clamped);
    }
    push_widget(
        app_id,
        WidgetNode::Slider {
            id: id.to_string(),
            val: clamped,
            min_v: lo,
            max_v: hi,
        },
    )
}

pub fn ui_slider_value(app_id: i64, id: &str) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&app_id)
                .and_then(|a| a.slider_values.get(id).copied())
        })
        .unwrap_or(0)
}

pub fn ui_split_begin(app_id: i64, left_w: i64, gap: i64) -> i64 {
    push_container(
        app_id,
        WidgetNode::Split {
            left_w: left_w.clamp(100, 1200) as i32,
            gap: gap.clamp(0, 64) as i32,
            children: Vec::new(),
        },
    )
}

pub fn ui_split_end(app_id: i64) -> i64 {
    pop_container(app_id)
}

pub fn ui_tabs(app_id: i64, id: &str, labels_csv: &str, active_idx: i64) -> i64 {
    let labels: Vec<String> = labels_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if labels.is_empty() {
        return -1;
    }
    let active = if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        if active_idx < 0 {
            let cur = app.tab_active.get(id).copied().unwrap_or(0);
            cur.min(labels.len() - 1)
        } else {
            let idx = (active_idx as usize).min(labels.len() - 1);
            app.tab_active.insert(id.to_string(), idx);
            idx
        }
    } else {
        0
    };
    push_widget(
        app_id,
        WidgetNode::Tabs {
            id: id.to_string(),
            labels,
            active,
        },
    )
}

pub fn ui_tab_active(app_id: i64, id: &str) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).and_then(|a| a.tab_active.get(id).copied()))
        .unwrap_or(0) as i64
}

pub fn ui_checkbox(app_id: i64, id: &str, label: &str, checked: i64) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Checkbox {
            id: id.to_string(),
            label: label.to_string(),
            checked: checked != 0,
        },
    )
}

pub fn ui_radio(app_id: i64, id: &str, label: &str, selected: i64) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Radio {
            id: id.to_string(),
            label: label.to_string(),
            selected: selected != 0,
        },
    )
}

pub fn ui_kpi(app_id: i64, label: &str, value: &str, sub: &str) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Kpi {
            label: label.to_string(),
            value: value.to_string(),
            sub: sub.to_string(),
        },
    )
}

pub fn ui_sparkline(app_id: i64, title: &str, vals_csv: &str, kind: i64) -> i64 {
    let values: Vec<f64> = vals_csv
        .split(',')
        .filter_map(|s| s.trim().parse::<f64>().ok())
        .collect();
    push_widget(
        app_id,
        WidgetNode::Sparkline {
            title: title.to_string(),
            values,
            kind,
        },
    )
}

pub fn ui_table_begin(app_id: i64, id: &str, headers_csv: &str) -> i64 {
    let headers: Vec<String> = headers_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    push_container(
        app_id,
        WidgetNode::Table {
            id: id.to_string(),
            headers,
            rows: Vec::new(),
        },
    )
}

pub fn ui_table_row(app_id: i64, row_id: &str, cells_pipe_sep: &str, selected: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
        && let Some(WidgetNode::Table { rows, .. }) = app.builder_stack.last_mut()
    {
        let cells: Vec<String> = cells_pipe_sep
            .split('|')
            .map(|s| s.trim().to_string())
            .collect();
        rows.push(TableRow {
            id: row_id.to_string(),
            cells,
            selected: selected != 0,
        });
        return 0;
    }
    -1
}

pub fn ui_table_end(app_id: i64) -> i64 {
    pop_container(app_id)
}

pub fn ui_toast(app_id: i64, kind: i64, msg: &str) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        app.toast = if msg.is_empty() {
            None
        } else {
            Some((kind, msg.to_string()))
        };
        return 0;
    }
    -1
}

pub fn ui_input(app_id: i64, id: &str, value: &str, placeholder: &str) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Input {
            id: id.to_string(),
            value: value.to_string(),
            placeholder: placeholder.to_string(),
        },
    )
}

pub fn ui_divider(app_id: i64) -> i64 {
    push_widget(app_id, WidgetNode::Divider)
}

pub fn ui_spacer(app_id: i64, px: i64) -> i64 {
    push_widget(
        app_id,
        WidgetNode::Spacer {
            px: px.clamp(0, 512) as i32,
        },
    )
}

pub fn ui_end_frame(app_id: i64) -> i64 {
    let Ok(mut tbl) = ui_apps().lock() else {
        return -1;
    };
    let Some(app) = tbl.get_mut(&app_id) else {
        return -1;
    };
    while app.builder_stack.len() > 1 {
        if let Some(done) = app.builder_stack.pop()
            && let Some(
                WidgetNode::Col { children, .. }
                | WidgetNode::Row { children, .. }
                | WidgetNode::Split { children, .. }
                | WidgetNode::Card { children, .. }
                | WidgetNode::Scroll { children, .. },
            ) = app.builder_stack.last_mut()
        {
            children.push(done);
        }
    }
    let root = app.builder_stack.pop().unwrap_or_else(|| WidgetNode::Col {
        gap: 12,
        pad: 20,
        children: Vec::new(),
    });
    let theme = if app.dark { &DARK_THEME } else { &LIGHT_THEME };
    fill_rgba_u32(&mut app.rgba, theme.bg);
    app.hit_boxes.clear();
    app.widget_count = 0;
    let root_rect = Rect {
        x: 0,
        y: 0,
        w: app.width as i32,
        h: app.height as i32,
    };
    let laid = layout_node(
        &root,
        root_rect,
        root_rect,
        &mut app.scroll_offsets,
        &mut app.hit_boxes,
        &mut app.widget_count,
    );
    paint_laid_out(
        &mut app.rgba,
        app.width,
        app.height,
        root_rect,
        &laid,
        theme,
        &app.focused_id,
        &app.hovered_id,
        &app.input_values,
    );
    if let Some((kind, msg)) = &app.toast {
        let accent = match kind {
            2 => theme.success,
            3 => theme.warn,
            4 => theme.danger,
            _ => theme.primary,
        };
        let tw = (measure_text_w(msg, 2) + 38).clamp(180, (app.width as i32 - 40).min(380));
        let th = 42;
        let tr = Rect {
            x: (app.width as i32 - tw - 18).max(12),
            y: (app.height as i32 - th - 16).max(12),
            w: tw,
            h: th,
        };
        let sh = Rect {
            x: tr.x,
            y: tr.y + 4,
            w: tr.w,
            h: tr.h,
        };
        draw_rounded_rect(
            &mut app.rgba,
            app.width,
            app.height,
            root_rect,
            sh,
            9.0,
            theme.shadow,
            None,
        );
        draw_rounded_rect(
            &mut app.rgba,
            app.width,
            app.height,
            root_rect,
            tr,
            9.0,
            theme.surface,
            Some(theme.border),
        );
        let stripe = Rect {
            x: tr.x + 1,
            y: tr.y + 6,
            w: 4,
            h: tr.h - 12,
        };
        draw_rounded_rect(
            &mut app.rgba,
            app.width,
            app.height,
            root_rect,
            stripe,
            2.0,
            accent,
            None,
        );
        draw_text_ellipsis(
            &mut app.rgba,
            app.width,
            app.height,
            root_rect,
            tr.x + 14,
            tr.y + 14,
            (tr.w - 24).max(0),
            msg,
            2,
            theme.text,
        );
    }
    app.root_laid_out = Some(laid);
    app.widget_count as i64
}

pub fn ui_hover_at(app_id: i64, x: i64, y: i64) -> i64 {
    let Ok(mut tbl) = ui_apps().lock() else {
        return 0;
    };
    let Some(app) = tbl.get_mut(&app_id) else {
        return 0;
    };
    let xi = x as i32;
    let yi = y as i32;
    let mut found = String::new();
    for hb in app.hit_boxes.iter().rev() {
        if hb.event_kind == 6 {
            continue;
        }
        if xi >= hb.rect.x
            && xi < hb.rect.x + hb.rect.w
            && yi >= hb.rect.y
            && yi < hb.rect.y + hb.rect.h
        {
            found = hb.id.clone();
            break;
        }
    }
    if found != app.hovered_id {
        app.hovered_id = found;
        return 1;
    }
    0
}

pub fn ui_hovered_id(app_id: i64) -> String {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| a.hovered_id.clone()))
        .unwrap_or_default()
}

pub fn ui_last_key(app_id: i64) -> String {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| a.last_key.clone()))
        .unwrap_or_default()
}

pub fn ui_resize(app_id: i64, w: i64, h: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        let nw = w.clamp(160, 4096) as u32;
        let nh = h.clamp(120, 4096) as u32;
        if nw != app.width || nh != app.height {
            app.width = nw;
            app.height = nh;
            app.rgba.resize((nw as usize) * (nh as usize) * 4, 0);
        }
        app.last_event_kind = 9;
        app.last_event_id = "window_resize".to_string();
        return 0;
    }
    -1
}

pub fn ui_width(app_id: i64) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| i64::from(a.width)))
        .unwrap_or(0)
}

pub fn ui_height(app_id: i64) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| i64::from(a.height)))
        .unwrap_or(0)
}

pub fn ui_click_at(app_id: i64, x: i64, y: i64) -> i64 {
    let Ok(mut tbl) = ui_apps().lock() else {
        return 0;
    };
    let Some(app) = tbl.get_mut(&app_id) else {
        return 0;
    };
    let xi = x as i32;
    let yi = y as i32;
    for hb in app.hit_boxes.iter().rev() {
        if hb.event_kind == 6 {
            continue; // scroll containers don't swallow clicks on children
        }
        if xi >= hb.rect.x
            && xi < hb.rect.x + hb.rect.w
            && yi >= hb.rect.y
            && yi < hb.rect.y + hb.rect.h
        {
            app.last_event_kind = hb.event_kind;
            if hb.event_kind == 7 {
                if let Some((base_id, idx_str)) = hb.id.rsplit_once(':')
                    && let Ok(idx) = idx_str.parse::<usize>()
                {
                    app.tab_active.insert(base_id.to_string(), idx);
                    app.last_event_id = base_id.to_string();
                } else {
                    app.last_event_id = hb.id.clone();
                }
            } else {
                app.last_event_id = hb.id.clone();
            }
            if hb.event_kind == 3
                && let Some(&(lo, hi)) = app.slider_ranges.get(&hb.id)
            {
                let span_px = (hb.rect.w - 18).max(1) as f64;
                let frac = ((xi - (hb.rect.x + 9)) as f64 / span_px).clamp(0.0, 1.0);
                let val = lo + ((hi - lo) as f64 * frac).round() as i64;
                app.slider_values.insert(hb.id.clone(), val.clamp(lo, hi));
            }
            if hb.event_kind == 4 {
                app.focused_id = hb.id.clone();
            }
            return 1;
        }
    }
    app.last_event_kind = 0;
    app.last_event_id.clear();
    0
}

pub fn ui_click_id(app_id: i64, id: &str) -> i64 {
    let coords = {
        let Ok(tbl) = ui_apps().lock() else {
            return 0;
        };
        let Some(app) = tbl.get(&app_id) else {
            return 0;
        };
        app.hit_boxes.iter().find(|hb| hb.id == id).map(|hb| {
            (
                i64::from(hb.rect.x + hb.rect.w / 2),
                i64::from(hb.rect.y + hb.rect.h / 2),
            )
        })
    };
    if let Some((cx, cy)) = coords {
        ui_click_at(app_id, cx, cy)
    } else {
        0
    }
}

pub fn ui_widget_bounds_x(app_id: i64, id: &str) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&app_id).and_then(|app| {
                app.hit_boxes
                    .iter()
                    .find(|hb| hb.id == id)
                    .map(|hb| i64::from(hb.rect.x + hb.rect.w / 2))
            })
        })
        .unwrap_or(-1)
}

pub fn ui_widget_bounds_y(app_id: i64, id: &str) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&app_id).and_then(|app| {
                app.hit_boxes
                    .iter()
                    .find(|hb| hb.id == id)
                    .map(|hb| i64::from(hb.rect.y + hb.rect.h / 2))
            })
        })
        .unwrap_or(-1)
}

pub fn ui_last_event_kind(app_id: i64) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| a.last_event_kind))
        .unwrap_or(0)
}

pub fn ui_last_event_id(app_id: i64) -> String {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| a.last_event_id.clone()))
        .unwrap_or_default()
}

pub fn ui_widget_count(app_id: i64) -> i64 {
    ui_apps()
        .lock()
        .ok()
        .and_then(|t| t.get(&app_id).map(|a| a.widget_count as i64))
        .unwrap_or(0)
}

pub fn ui_pixel_at(app_id: i64, x: i64, y: i64) -> i64 {
    let Ok(tbl) = ui_apps().lock() else {
        return 0;
    };
    let Some(app) = tbl.get(&app_id) else {
        return 0;
    };
    if x < 0 || y < 0 || x >= i64::from(app.width) || y >= i64::from(app.height) {
        return 0;
    }
    let off = ((y as usize) * (app.width as usize) + (x as usize)) * 4;
    i64::from(
        (u32::from(app.rgba[off]) << 24)
            | (u32::from(app.rgba[off + 1]) << 16)
            | (u32::from(app.rgba[off + 2]) << 8)
            | u32::from(app.rgba[off + 3]),
    )
}

pub fn ui_encode_png(app_id: i64) -> Vec<u8> {
    let Ok(tbl) = ui_apps().lock() else {
        return Vec::new();
    };
    let Some(app) = tbl.get(&app_id) else {
        return Vec::new();
    };
    crate::media_formats::encode_rgba_png(app.width, app.height, &app.rgba)
}

pub fn ui_save_png(app_id: i64, path: &str) -> i64 {
    let png = ui_encode_png(app_id);
    if png.is_empty() {
        return -1;
    }
    if fs::write(path, png).is_ok() { 0 } else { -1 }
}

pub fn ui_export_svg(app_id: i64) -> String {
    let Ok(tbl) = ui_apps().lock() else {
        return String::new();
    };
    let Some(app) = tbl.get(&app_id) else {
        return String::new();
    };
    let theme = if app.dark { &DARK_THEME } else { &LIGHT_THEME };
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\">\n  <title>{}</title>\n  <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" fill=\"{}\"/>\n",
        app.width,
        app.height,
        app.width,
        app.height,
        crate::media_formats::xml_escape(&app.title),
        app.width,
        app.height,
        rgb_hex(theme.bg)
    );
    if let Some(root) = &app.root_laid_out {
        emit_svg_node(root, theme, &app.focused_id, &app.input_values, &mut out);
    }
    if let Some((kind, msg)) = &app.toast {
        use std::fmt::Write as _;
        let accent = match kind {
            2 => theme.success,
            3 => theme.warn,
            4 => theme.danger,
            _ => theme.primary,
        };
        let tw = (measure_text_w(msg, 2) + 38).clamp(180, (app.width as i32 - 40).min(380));
        let tx = (app.width as i32 - tw - 18).max(12);
        let ty = (app.height as i32 - 42 - 16).max(12);
        let _ = writeln!(
            out,
            "  <rect x=\"{tx}\" y=\"{ty}\" width=\"{tw}\" height=\"42\" rx=\"9\" fill=\"{}\" stroke=\"{}\"/>",
            rgb_hex(theme.surface),
            rgb_hex(theme.border)
        );
        let _ = writeln!(
            out,
            "  <rect x=\"{}\" y=\"{}\" width=\"4\" height=\"30\" rx=\"2\" fill=\"{}\"/>",
            tx + 1,
            ty + 6,
            rgb_hex(accent)
        );
        let _ = writeln!(
            out,
            "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-size=\"13\" font-family=\"sans-serif\">{}</text>",
            tx + 14,
            ty + 26,
            rgb_hex(theme.text),
            crate::media_formats::xml_escape(msg)
        );
    }
    out.push_str("</svg>");
    out
}

pub fn ui_window_open(app_id: i64) -> i64 {
    let Ok(mut tbl) = ui_apps().lock() else {
        return -1;
    };
    let Some(app) = tbl.get_mut(&app_id) else {
        return -1;
    };
    #[cfg(target_os = "linux")]
    {
        if let Some(win) = x11_win::X11Window::open(&app.title, app.width as u16, app.height as u16)
        {
            app.x11 = Some(win);
            return 0;
        }
        -1
    }
    #[cfg(windows)]
    {
        if let Some(win) = win32_win::Win32Window::open(&app.title, app.width, app.height) {
            app.win32 = Some(win);
            return 0;
        }
        -1
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(win) = macos_win::MacOsWindow::open(&app.title, app.width, app.height) {
            app.macos = Some(win);
            return 0;
        }
        -1
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = app;
        -1
    }
}

pub fn ui_window_present(app_id: i64) -> i64 {
    let Ok(mut tbl) = ui_apps().lock() else {
        return -1;
    };
    let Some(app) = tbl.get_mut(&app_id) else {
        return -1;
    };
    #[cfg(target_os = "linux")]
    {
        if let Some(win) = &mut app.x11 {
            return if win.present(&app.rgba) { 0 } else { -1 };
        }
        -1
    }
    #[cfg(windows)]
    {
        if let Some(win) = &mut app.win32 {
            return if win.present(&app.rgba) { 0 } else { -1 };
        }
        -1
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(win) = &mut app.macos {
            return if win.present(&app.rgba) { 0 } else { -1 };
        }
        -1
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = app;
        -1
    }
}

fn dispatch_os_event(app_id: i64, ev: OsEvent) -> i64 {
    match ev {
        OsEvent::None => 0,
        OsEvent::Close => {
            if let Ok(mut tbl) = ui_apps().lock()
                && let Some(app) = tbl.get_mut(&app_id)
            {
                app.last_event_kind = 5;
                app.last_event_id = "window_close".to_string();
            }
            5
        }
        OsEvent::Click(x, y) => {
            ui_click_at(app_id, i64::from(x), i64::from(y));
            ui_last_event_kind(app_id)
        }
        OsEvent::Hover(x, y) => {
            if ui_hover_at(app_id, i64::from(x), i64::from(y)) != 0 {
                // Signal a lightweight redraw on hover change without stomping last_event_id
                10
            } else {
                0
            }
        }
        OsEvent::Resize(w, h) => {
            let _ = ui_resize(app_id, i64::from(w), i64::from(h));
            9
        }
        OsEvent::Key(key) => {
            if let Ok(mut tbl) = ui_apps().lock()
                && let Some(app) = tbl.get_mut(&app_id)
            {
                if key == "Tab" {
                    let inputs: Vec<String> = app
                        .hit_boxes
                        .iter()
                        .filter(|hb| hb.event_kind == 4)
                        .map(|hb| hb.id.clone())
                        .collect();
                    if !inputs.is_empty() {
                        let next_idx = inputs
                            .iter()
                            .position(|id| id == &app.focused_id)
                            .map_or(0, |i| (i + 1) % inputs.len());
                        app.focused_id = inputs[next_idx].clone();
                    }
                }
                app.last_event_kind = 8;
                app.last_key = key.to_string();
                app.last_event_id = app.focused_id.clone();
            }
            8
        }
        OsEvent::Text(ch) => {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            if ui_type_text(app_id, s) >= 0 { 4 } else { 0 }
        }
        OsEvent::Backspace => {
            if ui_backspace(app_id) >= 0 {
                4
            } else {
                0
            }
        }
        OsEvent::Scroll(x, y, dy) => {
            let target_id = ui_apps().lock().ok().and_then(|tbl| {
                let app = tbl.get(&app_id)?;
                app.hit_boxes
                    .iter()
                    .rev()
                    .find(|hb| {
                        hb.event_kind == 6
                            && x >= hb.rect.x
                            && x < hb.rect.x + hb.rect.w
                            && y >= hb.rect.y
                            && y < hb.rect.y + hb.rect.h
                    })
                    .or_else(|| app.hit_boxes.iter().find(|hb| hb.event_kind == 6))
                    .map(|hb| hb.id.clone())
            });
            if let Some(sid) = target_id {
                ui_scroll_by(app_id, &sid, i64::from(dy));
                6
            } else {
                0
            }
        }
    }
}

pub fn ui_window_poll_event(app_id: i64, timeout_ms: i64) -> i64 {
    let ev = {
        let Ok(mut tbl) = ui_apps().lock() else {
            return 0;
        };
        let Some(app) = tbl.get_mut(&app_id) else {
            return 0;
        };
        #[cfg(target_os = "linux")]
        {
            app.x11
                .as_mut()
                .map_or(OsEvent::None, |w| w.poll_event(timeout_ms))
        }
        #[cfg(windows)]
        {
            app.win32
                .as_mut()
                .map_or(OsEvent::None, |w| w.poll_event(timeout_ms))
        }
        #[cfg(target_os = "macos")]
        {
            app.macos
                .as_mut()
                .map_or(OsEvent::None, |w| w.poll_event(timeout_ms))
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            let _ = (app, timeout_ms);
            OsEvent::None
        }
    };
    dispatch_os_event(app_id, ev)
}

pub fn ui_window_close(app_id: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && let Some(app) = tbl.get_mut(&app_id)
    {
        #[cfg(target_os = "linux")]
        {
            app.x11 = None;
        }
        #[cfg(windows)]
        {
            app.win32 = None;
        }
        #[cfg(target_os = "macos")]
        {
            app.macos = None;
        }
        return 0;
    }
    -1
}

pub fn ui_app_free(app_id: i64) -> i64 {
    if let Ok(mut tbl) = ui_apps().lock()
        && tbl.remove(&app_id).is_some()
    {
        return 0;
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_checklist_layout_hit_test_png_and_svg() {
        let app = ui_app_new("Release Checklist", 640, 420);
        assert_eq!(ui_set_theme(app, 1), 0);
        assert_eq!(ui_begin_frame(app), 0);
        assert_eq!(ui_card_begin(app, 12, 16), 0);
        assert_eq!(ui_heading(app, "Tektite Release"), 0);
        assert_eq!(ui_label(app, "Zero-dependency native UI"), 0);
        assert_eq!(ui_switch(app, "tests", "All tests green", 1), 0);
        assert_eq!(ui_switch(app, "docs", "Docs updated", 0), 0);
        assert_eq!(ui_progress(app, 50, 100), 0);
        assert_eq!(ui_button(app, "publish", "Publish", 1), 0);
        assert_eq!(ui_card_end(app), 0);
        let n = ui_end_frame(app);
        assert!(n >= 8);

        let bx = ui_widget_bounds_x(app, "docs");
        let by = ui_widget_bounds_y(app, "docs");
        assert!(bx > 0 && by > 0);
        assert_eq!(ui_click_at(app, bx, by), 1);
        assert_eq!(ui_last_event_kind(app), 2);
        assert_eq!(ui_last_event_id(app), "docs");

        assert_eq!(ui_click_id(app, "publish"), 1);
        assert_eq!(ui_last_event_kind(app), 1);
        assert_eq!(ui_last_event_id(app), "publish");

        let png = ui_encode_png(app);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png.len() > 200);
        let svg = ui_export_svg(app);
        assert!(svg.contains("<svg"));
        assert!(svg.contains("Tektite Release"));
        assert!(svg.contains("Publish"));
        assert_eq!(ui_app_free(app), 0);
    }

    #[test]
    fn headless_focus_typing_backspace_and_scroll_clipping() {
        let app = ui_app_new("Interactive Scroll + Input", 520, 360);
        assert_eq!(ui_begin_frame(app), 0);
        assert_eq!(ui_input(app, "search", "", "Type to filter..."), 0);
        assert_eq!(ui_scroll_begin(app, "items", 120, -1), 0);
        for i in 0..8 {
            assert_eq!(
                ui_button(app, &format!("row_{i}"), &format!("Row {i}"), 0),
                0
            );
        }
        assert_eq!(ui_scroll_end(app), 0);
        assert!(ui_end_frame(app) >= 10);

        // Clicking input focuses it, typing appends text, backspace trims last char
        assert_eq!(ui_click_id(app, "search"), 1);
        assert_eq!(ui_last_event_kind(app), 4);
        assert_eq!(ui_focused_id(app), "search");
        assert_eq!(ui_type_text(app, "tektite!"), 8);
        assert_eq!(ui_backspace(app), 7);
        assert_eq!(ui_input_value(app, "search"), "tektite");

        // Scrolling updates offset and shifts lower rows into clipped hit-box viewport
        assert!(ui_widget_bounds_y(app, "row_7") < 0); // clipped out before scroll
        assert_eq!(ui_scroll_by(app, "items", 260), 260);
        assert_eq!(ui_last_event_kind(app), 6);
        assert_eq!(ui_begin_frame(app), 0);
        assert_eq!(ui_input(app, "search", "", "Type to filter..."), 0);
        assert_eq!(ui_scroll_begin(app, "items", 120, -1), 0);
        for i in 0..8 {
            assert_eq!(
                ui_button(app, &format!("row_{i}"), &format!("Row {i}"), 0),
                0
            );
        }
        assert_eq!(ui_scroll_end(app), 0);
        assert!(ui_end_frame(app) >= 10);
        assert!(ui_widget_bounds_y(app, "row_7") > 0); // now visible & clickable!
        let svg = ui_export_svg(app);
        assert!(svg.contains("clip_items"));
        assert!(svg.contains("tektite"));
        assert_eq!(ui_app_free(app), 0);
    }

    #[test]
    fn new_widgets_slider_tabs_table_sparkline_and_toast() {
        let app = ui_app_new("Native GUI Studio", 960, 600);
        assert_eq!(ui_set_theme(app, 1), 0);
        assert_eq!(ui_begin_frame(app), 0);
        assert_eq!(ui_split_begin(app, 220, 14), 0);
        assert_eq!(ui_card_begin(app, 10, 14), 0);
        assert_eq!(ui_heading(app, "Tektite"), 0);
        assert_eq!(ui_checkbox(app, "chk_tls", "PQ TLS 1.3", 1), 0);
        assert_eq!(ui_radio(app, "rad_dark", "Obsidian Dark", 1), 0);
        assert_eq!(ui_radio(app, "rad_light", "Warm Pumice", 0), 0);
        assert_eq!(ui_card_end(app), 0);
        assert_eq!(ui_col_begin(app, 12, 0), 0);
        assert_eq!(ui_tabs(app, "nav", "Overview,Controls,Services", 0), 0);
        assert_eq!(ui_row_begin(app, 12, 0), 0);
        assert_eq!(ui_kpi(app, "Throughput", "4.8M/s", "+18% vs baseline"), 0);
        assert_eq!(ui_kpi(app, "P99 Latency", "0.42ms", "Zero GC pauses"), 0);
        assert_eq!(ui_row_end(app), 0);
        assert_eq!(
            ui_sparkline(app, "Frame Time (us)", "410,395,420,380,360,355", 1),
            0
        );
        assert_eq!(ui_slider(app, "workers", 4, 1, 16), 0);
        assert_eq!(ui_table_begin(app, "svcs", "Service,Region,RPS"), 0);
        assert_eq!(ui_table_row(app, "row_api", "edge-api|us-east|42k", 1), 0);
        assert_eq!(ui_table_row(app, "row_auth", "auth-pqc|eu-west|19k", 0), 0);
        assert_eq!(ui_table_end(app), 0);
        assert_eq!(ui_col_end(app), 0);
        assert_eq!(ui_split_end(app), 0);
        assert_eq!(ui_toast(app, 2, "Snapshot saved cleanly"), 0);
        assert!(ui_end_frame(app) >= 14);

        // Tabs click switches active tab and emits EVENT_TAB (7)
        assert_eq!(ui_tab_active(app, "nav"), 0);
        assert_eq!(ui_click_id(app, "nav:2"), 1);
        assert_eq!(ui_last_event_kind(app), 7);
        assert_eq!(ui_last_event_id(app), "nav");
        assert_eq!(ui_tab_active(app, "nav"), 2);

        // Checkbox & Radio & Table Row hit-testing
        assert_eq!(ui_click_id(app, "chk_tls"), 1);
        assert_eq!(ui_last_event_kind(app), 2);
        assert_eq!(ui_click_id(app, "rad_light"), 1);
        assert_eq!(ui_last_event_kind(app), 1);
        assert_eq!(ui_click_id(app, "row_auth"), 1);
        assert_eq!(ui_last_event_kind(app), 1);
        assert_eq!(ui_last_event_id(app), "row_auth");

        // Interactive slider computes clamped value from click X coordinate
        let sy = ui_widget_bounds_y(app, "workers");
        let sx = ui_widget_bounds_x(app, "workers");
        assert!(sx > 0 && sy > 0);
        assert_eq!(ui_click_at(app, sx, sy), 1);
        assert_eq!(ui_last_event_kind(app), 3);
        let mid_val = ui_slider_value(app, "workers");
        assert!(
            (7..=10).contains(&mid_val),
            "expected midpoint ~8..9, got {mid_val}"
        );

        let png = ui_encode_png(app);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let svg = ui_export_svg(app);
        assert!(svg.contains("<polyline"));
        assert!(svg.contains("Snapshot saved cleanly"));
        assert!(svg.contains("edge-api"));

        // Hover tracking, Tab focus cycling, and live Resize
        let rx = ui_widget_bounds_x(app, "row_api");
        let ry = ui_widget_bounds_y(app, "row_api");
        assert_eq!(ui_hover_at(app, rx, ry), 1);
        assert_eq!(ui_hovered_id(app), "row_api");
        assert_eq!(ui_hover_at(app, rx, ry), 0); // unchanged
        assert_eq!(dispatch_os_event(app, OsEvent::Key("Enter")), 8);
        assert_eq!(ui_last_key(app), "Enter");
        assert_eq!(ui_resize(app, 1280, 720), 0);
        assert_eq!(ui_width(app), 1280);
        assert_eq!(ui_height(app), 720);
        assert_eq!(ui_app_free(app), 0);
    }
}
