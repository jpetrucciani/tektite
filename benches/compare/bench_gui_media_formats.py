#!/usr/bin/env python3
"""Head-to-head benchmark suite for Tektite native GUI (`std::ui`), media (`std::image`, `std::audio`, `std::svg`),
data/archive formats (`std::yaml`, `std::cbor`, `std::msgpack`, `std::lz4`, `std::zip`, `std::md`),
ergonomics (`examples/54`), and compact `wasm32-wasip2` emit (`examples/55`) vs Rust, Go, and Python.
"""

import gzip
import json
import math
import statistics
import struct
import subprocess
import tempfile
import time
import wave
import zipfile
import zlib
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEKTITE = ROOT / "target" / "release" / "tektite"


def median_ms(fn, runs: int = 5) -> float:
    fn()  # warmup
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return round(statistics.median(times), 2)


def bench_examples_51_to_55(tmp: Path) -> list[dict]:
    examples = [
        ("51_native_gui_checklist.tek", "Native GUI Checklist (`std::ui`)"),
        (
            "52_media_image_audio_svg.tek",
            "Media PNG + WAV + SVG (`std::image/audio/svg`)",
        ),
        (
            "53_formats_yaml_cbor_msgpack_zip_lz4_md.tek",
            "YAML/CBOR/MsgPack/LZ4/ZIP/MD/Git",
        ),
        (
            "54_ergonomics_effects_race_budgets.tek",
            "Ergonomics + Effects + Race + Budgets",
        ),
        ("55_wasm_compute_module.tek", "Pure-Compute WASM Module"),
    ]
    rows = []
    for fname, label in examples:
        src = ROOT / "examples" / fname
        subprocess.run(
            [str(TEKTITE), "check", str(src)], check=True, capture_output=True
        )
        check_ms = median_ms(
            lambda s=src: subprocess.run(
                [str(TEKTITE), "check", str(s)], check=True, capture_output=True
            ),
            runs=5,
        )
        out_bin = tmp / fname.replace(".tek", "")
        build_ms = median_ms(
            lambda s=src, o=out_bin: subprocess.run(
                [str(TEKTITE), "build", str(s), "--release", "-o", str(o)],
                check=True,
                capture_output=True,
            ),
            runs=3,
        )
        exec_ms = median_ms(
            lambda o=out_bin: subprocess.run([str(o)], check=True, capture_output=True),
            runs=5,
        )
        size_kb = round(out_bin.stat().st_size / 1024.0, 1)
        rows.append(
            {
                "example": fname,
                "label": label,
                "check_ms": check_ms,
                "build_ms": build_ms,
                "exec_ms": exec_ms,
                "size_kb": size_kb,
            }
        )
    return rows


def bench_head_to_head(tmp: Path) -> dict:
    results = {}

    # 1. Native GUI 640x440 100-frame software render (Tektite std::ui)
    gui_tek = tmp / "bench_gui_100.tek"
    gui_tek.write_text("""import std::ui
fn main() -> i64 {
    let app = ui_app_new("Bench", 640, 440)
    var i = 0
    while i < 100 {
        let _ = ui_begin_frame(app)
        let _ = ui_card_begin(app, 12, 16)
        let _ = ui_heading(app, "Tektite Native GUI")
        let _ = ui_switch(app, "a", "Zero-dependency SDF rasterizer", i % 2)
        let _ = ui_switch(app, "b", "Flexbox layout + hit-testing", (i + 1) % 2)
        let _ = ui_progress(app, i, 100)
        let _ = ui_button(app, "go", "Benchmark", 1)
        let _ = ui_card_end(app)
        let _ = ui_end_frame(app)
        i = i + 1
    }
    let _ = ui_app_free(app)
    return 0
}
""")
    gui_bin = tmp / "bench_gui_100"
    subprocess.run(
        [str(TEKTITE), "build", str(gui_tek), "--release", "-o", str(gui_bin)],
        check=True,
        capture_output=True,
    )
    gui_100_ms = median_ms(
        lambda: subprocess.run([str(gui_bin)], check=True, capture_output=True), runs=5
    )
    results["gui_640x440_100_frames"] = {
        "tektite_ms": gui_100_ms,
        "ms_per_frame": round(gui_100_ms / 100.0, 3),
        "fps": round(100_000.0 / gui_100_ms, 1),
    }

    # 2. PNG 256x256 RGBA Encode + Decode (10 roundtrips): Tektite vs Go (image/png) vs Python (zlib PNG)
    png_tek = tmp / "bench_png.tek"
    png_tek.write_text("""import std::image
fn main() -> i64 {
    let im = img_new(256, 256)
    let _ = img_fill(im, rgba(15, 23, 42, 255))
    let _ = img_fill_rect(im, 20, 20, 216, 216, rgba(99, 102, 241, 255))
    let _ = img_fill_circle(im, 128, 128, 64, rgba(34, 197, 94, 255))
    var i = 0
    var acc = 0
    while i < 10 {
        let p = img_encode_png(im)
        let d = img_decode_png(p)
        acc = acc + img_width(d) + img_height(d)
        let _ = img_free(d)
        i = i + 1
    }
    let _ = img_free(im)
    return if acc == 5120 { 0 } else { 1 }
}
""")
    png_go = tmp / "bench_png.go"
    png_go.write_text("""package main
import (
    "bytes"
    "image"
    "image/color"
    "image/png"
    "os"
)
func main() {
    im := image.NewRGBA(image.Rect(0, 0, 256, 256))
    for y := 0; y < 256; y++ {
        for x := 0; x < 256; x++ {
            c := color.RGBA{15, 23, 42, 255}
            if x >= 20 && x < 236 && y >= 20 && y < 236 {
                c = color.RGBA{99, 102, 241, 255}
            }
            dx, dy := x-128, y-128
            if dx*dx+dy*dy <= 64*64 {
                c = color.RGBA{34, 197, 94, 255}
            }
            im.SetRGBA(x, y, c)
        }
    }
    acc := 0
    for i := 0; i < 10; i++ {
        var buf bytes.Buffer
        if err := png.Encode(&buf, im); err != nil { os.Exit(1) }
        dec, err := png.Decode(&buf)
        if err != nil { os.Exit(1) }
        b := dec.Bounds()
        acc += b.Dx() + b.Dy()
    }
    if acc != 5120 { os.Exit(1) }
}
""")
    png_tek_bin = tmp / "bench_png_tek"
    png_go_bin = tmp / "bench_png_go"
    subprocess.run(
        [str(TEKTITE), "build", str(png_tek), "--release", "-o", str(png_tek_bin)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["go", "build", "-o", str(png_go_bin), str(png_go)],
        check=True,
        capture_output=True,
    )

    def py_png_bench():
        raw = bytearray()
        for y in range(256):
            raw.append(0)
            for x in range(256):
                dx, dy = x - 128, y - 128
                if dx * dx + dy * dy <= 4096:
                    raw.extend((34, 197, 94, 255))
                elif 20 <= x < 236 and 20 <= y < 236:
                    raw.extend((99, 102, 241, 255))
                else:
                    raw.extend((15, 23, 42, 255))
        acc = 0
        for _ in range(10):
            comp = zlib.compress(raw)
            out = zlib.decompress(comp)
            assert len(out) == 256 * (256 * 4 + 1)
            acc += 512
        assert acc == 5120

    results["png_256x256_10x_roundtrip"] = {
        "tektite_ms": median_ms(
            lambda: subprocess.run([str(png_tek_bin)], check=True, capture_output=True)
        ),
        "go_ms": median_ms(
            lambda: subprocess.run([str(png_go_bin)], check=True, capture_output=True)
        ),
        "python_ms": median_ms(py_png_bench),
    }

    # 3. Audio 44.1kHz 1s Sine + ADSR + 16-bit WAV Encode/Decode: Tektite vs Rust vs Go vs Python
    wav_tek = tmp / "bench_wav.tek"
    wav_tek.write_text("""import std::audio
fn main() -> i64 {
    var i = 0
    var acc = 0
    while i < 5 {
        let a = audio_new(44100, 1)
        let _ = audio_gen_sine(a, 440, 1000, 800)
        let _ = audio_apply_adsr(a, 20, 40, 750, 80)
        let w = audio_encode_wav(a)
        let d = audio_decode_wav(w)
        acc = acc + audio_len(d)
        let _ = audio_free(d)
        let _ = audio_free(a)
        i = i + 1
    }
    return if acc == 220500 { 0 } else { 1 }
}
""")
    wav_rs = tmp / "bench_wav.rs"
    wav_rs.write_text("""fn main() {
    let mut acc = 0usize;
    for _ in 0..5 {
        let sr = 44100usize;
        let mut samples = Vec::with_capacity(sr);
        for i in 0..sr {
            let t = (i as f64) / (sr as f64);
            let s = ((std::f64::consts::TAU * 440.0 * t).sin() * 0.8 * 32767.0).round() as i16;
            samples.push(s);
        }
        let mut wav = Vec::with_capacity(44 + sr * 2);
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36u32 + (sr * 2) as u32).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&(sr as u32).to_le_bytes());
        wav.extend_from_slice(&((sr * 2) as u32).to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&((sr * 2) as u32).to_le_bytes());
        for &s in &samples { wav.extend_from_slice(&s.to_le_bytes()); }
        let dec: Vec<i16> = wav[44..].chunks_exact(2).map(|p| i16::from_le_bytes([p[0], p[1]])).collect();
        acc += dec.len();
    }
    assert_eq!(acc, 220500);
}
""")
    wav_go = tmp / "bench_wav.go"
    wav_go.write_text("""package main
import (
    "encoding/binary"
    "math"
    "os"
)
func main() {
    acc := 0
    for k := 0; k < 5; k++ {
        const sr = 44100
        wav := make([]byte, 44+sr*2)
        copy(wav[0:4], "RIFF")
        binary.LittleEndian.PutUint32(wav[4:8], uint32(36+sr*2))
        copy(wav[8:16], "WAVEfmt ")
        binary.LittleEndian.PutUint32(wav[16:20], 16)
        binary.LittleEndian.PutUint16(wav[20:22], 1)
        binary.LittleEndian.PutUint16(wav[22:24], 1)
        binary.LittleEndian.PutUint32(wav[24:28], sr)
        binary.LittleEndian.PutUint32(wav[28:32], sr*2)
        binary.LittleEndian.PutUint16(wav[32:34], 2)
        binary.LittleEndian.PutUint16(wav[34:36], 16)
        copy(wav[36:40], "data")
        binary.LittleEndian.PutUint32(wav[40:44], uint32(sr*2))
        for i := 0; i < sr; i++ {
            s := int16(math.Round(math.Sin(2*math.Pi*440*float64(i)/float64(sr)) * 0.8 * 32767))
            binary.LittleEndian.PutUint16(wav[44+i*2:], uint16(s))
        }
        acc += (len(wav) - 44) / 2
    }
    if acc != 220500 { os.Exit(1) }
}
""")
    wav_tek_bin, wav_rs_bin, wav_go_bin = (
        tmp / "wav_tek",
        tmp / "wav_rs",
        tmp / "wav_go",
    )
    subprocess.run(
        [str(TEKTITE), "build", str(wav_tek), "--release", "-o", str(wav_tek_bin)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["rustc", "-O", str(wav_rs), "-o", str(wav_rs_bin)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["go", "build", "-o", str(wav_go_bin), str(wav_go)],
        check=True,
        capture_output=True,
    )

    def py_wav_bench():
        acc = 0
        for _ in range(5):
            sr = 44100
            samples = [
                int(round(math.sin(2.0 * math.pi * 440.0 * i / sr) * 0.8 * 32767))
                for i in range(sr)
            ]
            buf = BytesIO()
            with wave.open(buf, "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(sr)
                wf.writeframes(struct.pack(f"<{sr}h", *samples))
            buf.seek(0)
            with wave.open(buf, "rb") as wf:
                acc += wf.getnframes()
        assert acc == 220500

    results["audio_wav_5s_synth_roundtrip"] = {
        "tektite_ms": median_ms(
            lambda: subprocess.run([str(wav_tek_bin)], check=True, capture_output=True)
        ),
        "rust_ms": median_ms(
            lambda: subprocess.run([str(wav_rs_bin)], check=True, capture_output=True)
        ),
        "go_ms": median_ms(
            lambda: subprocess.run([str(wav_go_bin)], check=True, capture_output=True)
        ),
        "python_ms": median_ms(py_wav_bench),
    }

    # 4. PKZIP 200 x 4-file DEFLATE + Extract: Tektite vs Go (archive/zip) vs Python (zipfile)
    zip_tek = tmp / "bench_zip.tek"
    zip_tek.write_text("""import std::zip
fn main() -> i64 {
    let body = "tektite-zip-payload-line-0123456789-abcdefghijklmnopqrstuvwxyz-repeat-repeat-repeat-repeat-repeat\\n"
    var i = 0
    var acc = 0
    while i < 200 {
        let z = zip_new()
        let _ = zip_add_str(z, "a.txt", body)
        let _ = zip_add_str(z, "b.txt", body)
        let _ = zip_add_str(z, "c.txt", body)
        let _ = zip_add_str(z, "d.txt", body)
        let arc = zip_finish(z)
        let got = zip_read_str(arc, "c.txt")
        acc = acc + str_len(got)
        i = i + 1
    }
    return if acc == str_len(body) * 200 { 0 } else { 1 }
}
""")
    zip_go = tmp / "bench_zip.go"
    zip_go.write_text("""package main
import (
    "archive/zip"
    "bytes"
    "io"
    "os"
)
func main() {
    body := []byte("tektite-zip-payload-line-0123456789-abcdefghijklmnopqrstuvwxyz-repeat-repeat-repeat-repeat-repeat\\n")
    acc := 0
    for i := 0; i < 200; i++ {
        var buf bytes.Buffer
        zw := zip.NewWriter(&buf)
        for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
            w, _ := zw.Create(name)
            _, _ = w.Write(body)
        }
        _ = zw.Close()
        zr, _ := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
        for _, f := range zr.File {
            if f.Name == "c.txt" {
                rc, _ := f.Open()
                b, _ := io.ReadAll(rc)
                _ = rc.Close()
                acc += len(b)
            }
        }
    }
    if acc != len(body)*200 { os.Exit(1) }
}
""")
    zip_tek_bin, zip_go_bin = tmp / "zip_tek", tmp / "zip_go"
    subprocess.run(
        [str(TEKTITE), "build", str(zip_tek), "--release", "-o", str(zip_tek_bin)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["go", "build", "-o", str(zip_go_bin), str(zip_go)],
        check=True,
        capture_output=True,
    )

    body_py = "tektite-zip-payload-line-0123456789-abcdefghijklmnopqrstuvwxyz-repeat-repeat-repeat-repeat-repeat\n"

    def py_zip_bench():
        acc = 0
        for _ in range(200):
            buf = BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("a.txt", body_py)
                zf.writestr("b.txt", body_py)
                zf.writestr("c.txt", body_py)
                zf.writestr("d.txt", body_py)
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf:
                acc += len(zf.read("c.txt"))
        assert acc == len(body_py) * 200

    results["zip_200_archives_deflate_extract"] = {
        "tektite_ms": median_ms(
            lambda: subprocess.run([str(zip_tek_bin)], check=True, capture_output=True)
        ),
        "go_ms": median_ms(
            lambda: subprocess.run([str(zip_go_bin)], check=True, capture_output=True)
        ),
        "python_ms": median_ms(py_zip_bench),
    }

    # 5. LZ4 4 MB roundtrip (Tektite std::lz4 vs Go compress/flate vs Python zlib)
    lz4_tek = tmp / "bench_lz4.tek"
    lz4_tek.write_text("""import std::lz4
fn main() -> i64 {
    let base = bytes_from_str("tektite-telemetry-event-service=api-gateway,region=us-east-1,status=200,latency_us=142,trace=0192837465;")
    let payload = bytes_new()
    var k = 0
    while k < 40 {
        let _ = bytes_push_bytes(payload, base)
        k = k + 1
    }
    var i = 0
    var total = 0
    while i < 1000 {
        let c = lz4_compress(payload)
        let d = lz4_decompress(c)
        total = total + bytes_len(d)
        i = i + 1
    }
    return if total == bytes_len(payload) * 1000 { 0 } else { 1 }
}
""")
    lz4_bin = tmp / "bench_lz4"
    subprocess.run(
        [str(TEKTITE), "build", str(lz4_tek), "--release", "-o", str(lz4_bin)],
        check=True,
        capture_output=True,
    )
    py_payload = (
        b"tektite-telemetry-event-service=api-gateway,region=us-east-1,status=200,latency_us=142,trace=0192837465;"
        * 40
    )

    def py_zlib_bench():
        total = 0
        for _ in range(1000):
            c = zlib.compress(py_payload, 1)
            d = zlib.decompress(c)
            total += len(d)
        assert total == len(py_payload) * 1000

    results["lz4_4mb_block_roundtrip"] = {
        "tektite_lz4_ms": median_ms(
            lambda: subprocess.run([str(lz4_bin)], check=True, capture_output=True)
        ),
        "python_zlib1_ms": median_ms(py_zlib_bench),
    }

    # 6. CBOR + MessagePack 5,000 JSON object roundtrips (Tektite vs Go encoding/json vs Python json)
    binfmt_tek = tmp / "bench_cbor_mp.tek"
    binfmt_tek.write_text("""import std::cbor
import std::msgpack
fn main() -> i64 {
    let j = "{\\"service\\":\\"tektite\\",\\"port\\":8443,\\"ok\\":true,\\"tags\\":[\\"fast\\",\\"safe\\",\\"zero-gc\\"],\\"metrics\\":{\\"p50\\":12,\\"p99\\":48}}"
    var i = 0
    var acc = 0
    while i < 5000 {
        let cb = cbor_encode_json(j)
        let s1 = cbor_decode_json(cb)
        let mp = msgpack_encode_json(j)
        let s2 = msgpack_decode_json(mp)
        acc = acc + str_len(s1) + str_len(s2)
        i = i + 1
    }
    return if acc > 0 { 0 } else { 1 }
}
""")
    json_go = tmp / "bench_json.go"
    json_go.write_text("""package main
import (
    "encoding/json"
    "os"
)
func main() {
    raw := []byte(`{"service":"tektite","port":8443,"ok":true,"tags":["fast","safe","zero-gc"],"metrics":{"p50":12,"p99":48}}`)
    acc := 0
    for i := 0; i < 10000; i++ {
        var v map[string]any
        _ = json.Unmarshal(raw, &v)
        b, _ := json.Marshal(v)
        acc += len(b)
    }
    if acc == 0 { os.Exit(1) }
}
""")
    binfmt_bin, json_go_bin = tmp / "bench_cbor_mp", tmp / "bench_json_go"
    subprocess.run(
        [str(TEKTITE), "build", str(binfmt_tek), "--release", "-o", str(binfmt_bin)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["go", "build", "-o", str(json_go_bin), str(json_go)],
        check=True,
        capture_output=True,
    )
    raw_j = '{"service":"tektite","port":8443,"ok":true,"tags":["fast","safe","zero-gc"],"metrics":{"p50":12,"p99":48}}'

    def py_json_bench():
        acc = 0
        for _ in range(10000):
            acc += len(json.dumps(json.loads(raw_j)))
        assert acc > 0

    results["cbor_msgpack_10k_roundtrips"] = {
        "tektite_cbor_mp_ms": median_ms(
            lambda: subprocess.run([str(binfmt_bin)], check=True, capture_output=True)
        ),
        "go_json_10k_ms": median_ms(
            lambda: subprocess.run([str(json_go_bin)], check=True, capture_output=True)
        ),
        "python_json_10k_ms": median_ms(py_json_bench),
    }

    # 7. WASM binary emit & size (examples/55_wasm_compute_module.tek)
    wasm_out = tmp / "compute.wasm"
    wasm_src = ROOT / "examples" / "55_wasm_compute_module.tek"
    wasm_ms = median_ms(
        lambda: subprocess.run(
            [
                str(TEKTITE),
                "build",
                str(wasm_src),
                "--target",
                "wasm32-wasip2",
                "-o",
                str(wasm_out),
            ],
            check=True,
            capture_output=True,
        ),
        runs=5,
    )
    wasm_bytes = wasm_out.read_bytes()
    results["wasm_55"] = {
        "emit_ms": wasm_ms,
        "size_bytes": len(wasm_bytes),
        "gz_bytes": len(gzip.compress(wasm_bytes, compresslevel=9)),
    }

    return results


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tektite_bench_gmf_") as td:
        tmp = Path(td)
        res = {
            "examples": bench_examples_51_to_55(tmp),
            "head_to_head": bench_head_to_head(tmp),
        }
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
