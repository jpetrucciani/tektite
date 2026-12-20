//! Canonical stdlib runtime app dispatcher shared by BOTH `tektite run` and standalone AOT
//! executables linked against `libtektite_runtime.a` (`tk_rt_dispatch_cli`).

use crate::arrow_df::{ColumnarTable, ParquetEditSpec, edit_parquet_file};
use crate::bytes_search::{DfaRegexSet, MultiLiteralMatcher};
use crate::crypto::{
    AeadAlgorithm, Ed25519Key, aead_open, aead_seal, blake3_derive_key, blake3_hash, csprng_bytes,
    ed25519_verify, hex_encode, hmac_sha256, hmac_sha256_verify, sha256,
};
use crate::csv_ingest::{generate_messy_csv, ingest_csv_to_parquet};
use crate::dedup_hash::{generate_dedup_corpus, hash_and_dedup_dir};
use crate::dial::{DialAddr, LiveNinePServer, NinePClient, PlumbMessage, PlumbRouter, PlumbRule};
use crate::http_client::{ApiRequestConfig, execute_api_request};
use crate::http_server;
use crate::log_etl::{generate_jsonl_zst, run_log_etl};
use crate::pipeline::{CtlDataPipe, RingPipe, UnixPipeline};
use crate::plan9::{BindMode, CtlStatusFs, MemTreeFs, Namespace, NinePMessage, NinePServer};
use crate::proxy::serve_proxy_blocking;
use crate::rfork::{CapMask, ProcScope, RforkFlags};
use crate::sbe_wire::{decode_sbe_file, generate_sbe_file};
use crate::secret_scan::{generate_secret_corpus, scan_secrets_dir};
use crate::sim::{FaultConfig, run_wal_crash_fuzz};
use crate::simd_json::scan_ndjson_filter_sum;
use crate::sqlite::SqliteDb;
use crate::sqlite_parquet_join::{run_sqlite_parquet_join, seed_symbol_dimensions};
use crate::toolbox::{MappedFile, SubstringFinder, walk_files};
use crate::vec_search::VectorIndex;
use crate::wal_kv::run_wal_kv_cycle;
use rayon::prelude::*;
use serde_json::json;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn parse_flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let prefix = format!("{flag}=");
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a.strip_prefix(&prefix) {
            return Some(v);
        }
        if a == flag {
            return args.get(i + 1).map(String::as_str);
        }
    }
    None
}

/// Dispatch any stdlib-backed Tektite CLI / service application by tag.
pub fn run_app_by_tag(tag: &str, args: &[String]) -> Result<i32, String> {
    match tag {
        "server" => {
            let bind = parse_flag_val(args, "--bind").unwrap_or("127.0.0.1:8080");
            let db = parse_flag_val(args, "--db").unwrap_or("tektite_app.sqlite");
            http_server::serve_blocking(bind, Path::new(db)).map_err(|e| e.to_string())?;
            Ok(0)
        }
        "parquet_edit" => {
            if let Some(gen_s) = parse_flag_val(args, "--generate-rows") {
                let rows: usize = gen_s
                    .parse()
                    .map_err(|e| format!("invalid --generate-rows: {e}"))?;
                let output = parse_flag_val(args, "--output")
                    .ok_or_else(|| "missing --output for --generate-rows".to_string())?;
                let compression = parse_flag_val(args, "--compression").unwrap_or("zstd");
                let tbl = ColumnarTable::generate_synthetic_trades(rows);
                tbl.write_parquet(Path::new(output), compression)
                    .map_err(|e| e.to_string())?;
                println!("{}", json!({ "generated_rows": rows, "output": output }));
                return Ok(0);
            }
            let input = parse_flag_val(args, "--input")
                .ok_or_else(|| "missing required `--input <path>`".to_string())?;
            let output = parse_flag_val(args, "--output")
                .ok_or_else(|| "missing required `--output <path>`".to_string())?;
            let spec = ParquetEditSpec {
                min_px: parse_flag_val(args, "--min-px").and_then(|s| s.parse::<f64>().ok()),
                px_mult: parse_flag_val(args, "--px-mult")
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(1.0),
                qty_add: parse_flag_val(args, "--qty-add")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0),
                rename_from: parse_flag_val(args, "--rename-from")
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                rename_to: parse_flag_val(args, "--rename-to")
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                compression: parse_flag_val(args, "--compression")
                    .unwrap_or("zstd")
                    .to_string(),
            };
            let report = edit_parquet_file(Path::new(input), Path::new(output), &spec)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "sqlite_cli" => {
            let db_path = parse_flag_val(args, "--db").unwrap_or("tektite_items.sqlite");
            let mut db = SqliteDb::open(Path::new(db_path)).map_err(|e| e.to_string())?;
            db.init_items_schema().map_err(|e| e.to_string())?;
            let mut out = serde_json::Map::new();
            out.insert("db".to_string(), json!(db_path));
            if let Some(seed_s) = parse_flag_val(args, "--seed") {
                let count: usize = seed_s.parse().map_err(|e| format!("invalid --seed: {e}"))?;
                let inserted = db.bulk_seed_items(count).map_err(|e| e.to_string())?;
                out.insert("seeded".to_string(), json!(inserted));
            }
            if let Some(pq_path) =
                parse_flag_val(args, "--export-parquet").filter(|s| !s.is_empty())
            {
                let exported = db
                    .export_items_to_parquet(Path::new(pq_path))
                    .map_err(|e| e.to_string())?;
                out.insert("exported_parquet".to_string(), json!(pq_path));
                out.insert("exported_rows".to_string(), json!(exported));
            }
            if args.iter().any(|a| a == "--stats") || out.len() == 1 {
                let stats = db.stats().map_err(|e| e.to_string())?;
                out.insert("stats".to_string(), json!(stats));
            }
            println!("{}", serde_json::Value::Object(out));
            Ok(0)
        }
        "sbe_decoder" => {
            let input = parse_flag_val(args, "--input").unwrap_or("mdp3.sbe");
            if let Some(gen_s) = parse_flag_val(args, "--generate-frames") {
                let count: usize = gen_s
                    .parse()
                    .map_err(|e| format!("invalid --generate-frames: {e}"))?;
                generate_sbe_file(Path::new(input), count).map_err(|e| e.to_string())?;
                println!("{}", json!({ "generated_frames": count, "path": input }));
                return Ok(0);
            }
            let rep = decode_sbe_file(Path::new(input)).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "log_etl" => {
            if let Some(gen_s) = parse_flag_val(args, "--generate-rows") {
                let rows: usize = gen_s
                    .parse()
                    .map_err(|e| format!("invalid --generate-rows: {e}"))?;
                let out = parse_flag_val(args, "--output")
                    .ok_or_else(|| "missing --output for --generate-rows".to_string())?;
                generate_jsonl_zst(Path::new(out), rows).map_err(|e| e.to_string())?;
                println!("{}", json!({ "generated_rows": rows, "output": out }));
                return Ok(0);
            }
            let input = parse_flag_val(args, "--input")
                .ok_or_else(|| "missing required `--input <path>`".to_string())?;
            let output = parse_flag_val(args, "--output")
                .ok_or_else(|| "missing required `--output <path>`".to_string())?;
            let min_status = parse_flag_val(args, "--min-status")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);
            let path_regex = parse_flag_val(args, "--path-regex");
            let rep = run_log_etl(Path::new(input), Path::new(output), min_status, path_regex)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "proxy" => {
            let bind = parse_flag_val(args, "--bind").unwrap_or("127.0.0.1:8081");
            let upstream = parse_flag_val(args, "--upstream").unwrap_or("127.0.0.1:8080");
            let rate_limit = parse_flag_val(args, "--rate-limit")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(100_000);
            serve_proxy_blocking(bind, upstream, rate_limit).map_err(|e| e.to_string())?;
            Ok(0)
        }
        "join_sync" => {
            let db = parse_flag_val(args, "--db")
                .ok_or_else(|| "missing required `--db <path>`".to_string())?;
            if args.iter().any(|a| a == "--seed-dims") {
                let n = seed_symbol_dimensions(Path::new(db)).map_err(|e| e.to_string())?;
                if parse_flag_val(args, "--trades").is_none() {
                    println!("{}", json!({ "seeded_dims": n, "db": db }));
                    return Ok(0);
                }
            }
            let trades = parse_flag_val(args, "--trades")
                .ok_or_else(|| "missing required `--trades <path>`".to_string())?;
            let output = parse_flag_val(args, "--output")
                .ok_or_else(|| "missing required `--output <path>`".to_string())?;
            let rep = run_sqlite_parquet_join(Path::new(trades), Path::new(db), Path::new(output))
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "remote_api" => {
            let base_url = parse_flag_val(args, "--base-url").unwrap_or("https://api.github.com");
            let path = parse_flag_val(args, "--path").unwrap_or("/repos/rust-lang/rust");
            let method = parse_flag_val(args, "--method").unwrap_or("GET");
            let body = parse_flag_val(args, "--body")
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let bearer_token = parse_flag_val(args, "--token")
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let field = parse_flag_val(args, "--field").filter(|s| !s.is_empty());
            let timeout_ms = parse_flag_val(args, "--timeout-ms")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(5000);
            let retries = parse_flag_val(args, "--retries")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1);
            let full_url = if path.starts_with("http://") || path.starts_with("https://") {
                path.to_string()
            } else {
                format!("{}{}", base_url.trim_end_matches('/'), path)
            };
            let cfg = ApiRequestConfig {
                method: method.to_string(),
                url: full_url,
                body,
                bearer_token,
                timeout_ms,
                retries,
                ..ApiRequestConfig::default()
            };
            let rep = execute_api_request(&cfg, field).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "cli_grep" => {
            let Some(pat_str) = args.first() else {
                println!("pattern must not be empty");
                return Ok(0);
            };
            let pattern = pat_str.as_bytes();
            if pattern.is_empty() {
                println!("pattern must not be empty");
                return Ok(0);
            }
            let root = args
                .get(1)
                .map_or_else(|| PathBuf::from("."), PathBuf::from);
            let finder = SubstringFinder::new(pattern);
            let files = walk_files(&root).map_err(|e| e.to_string())?;
            let mut hits: Vec<(PathBuf, usize)> = files
                .par_iter()
                .filter_map(|file| {
                    let mf = MappedFile::open_readonly(file).ok()?;
                    let n = finder.count_in(mf.as_slice());
                    if n > 0 { Some((file.clone(), n)) } else { None }
                })
                .collect();
            hits.sort_by(|a, b| a.0.cmp(&b.0));
            for (file, n) in hits {
                println!("{}: {n}", file.display());
            }
            Ok(0)
        }
        "csv_ingest" => {
            if let Some(gen_s) = parse_flag_val(args, "--generate-rows") {
                let rows: usize = gen_s
                    .parse()
                    .map_err(|e| format!("invalid --generate-rows: {e}"))?;
                let out = parse_flag_val(args, "--output")
                    .ok_or_else(|| "missing --output for --generate-rows".to_string())?;
                generate_messy_csv(Path::new(out), rows).map_err(|e| e.to_string())?;
                println!("{}", json!({ "generated_rows": rows, "output": out }));
                return Ok(0);
            }
            let input = parse_flag_val(args, "--input")
                .ok_or_else(|| "missing required `--input <path>`".to_string())?;
            let output = parse_flag_val(args, "--output")
                .ok_or_else(|| "missing required `--output <path>`".to_string())?;
            let min_px = parse_flag_val(args, "--min-px")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let rep = ingest_csv_to_parquet(Path::new(input), Path::new(output), min_px)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "dedup_hash" => {
            let root = parse_flag_val(args, "--root").unwrap_or(".");
            if let Some(gen_s) = parse_flag_val(args, "--generate-files") {
                let n: usize = gen_s
                    .parse()
                    .map_err(|e| format!("invalid --generate-files: {e}"))?;
                let bytes_each = parse_flag_val(args, "--bytes-each")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1_048_576);
                generate_dedup_corpus(Path::new(root), n, bytes_each).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    json!({ "generated_files": n, "bytes_each": bytes_each, "root": root })
                );
                return Ok(0);
            }
            let rep = hash_and_dedup_dir(Path::new(root)).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "secret_scan" => {
            let root = parse_flag_val(args, "--root").unwrap_or(".");
            if let Some(gen_s) = parse_flag_val(args, "--generate-files") {
                let n: usize = gen_s
                    .parse()
                    .map_err(|e| format!("invalid --generate-files: {e}"))?;
                let bytes_each = parse_flag_val(args, "--bytes-each")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1_048_576);
                generate_secret_corpus(Path::new(root), n, bytes_each)
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    json!({ "generated_files": n, "bytes_each": bytes_each, "root": root })
                );
                return Ok(0);
            }
            let rep = scan_secrets_dir(Path::new(root)).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "wal_kv" => {
            let wal = parse_flag_val(args, "--wal").unwrap_or("tektite.wal");
            let ops = parse_flag_val(args, "--ops")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50_000);
            let torn = args.iter().any(|a| a == "--inject-torn-tail");
            let rep = run_wal_kv_cycle(Path::new(wal), ops, torn).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
            );
            Ok(0)
        }
        "crypto_search_json" => {
            let seed = parse_flag_val(args, "--seed")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(42);
            let ops = parse_flag_val(args, "--fuzz-ops")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(200);

            // 1. Hardware-accelerated Crypto: BLAKE3, SHA-256, HMAC, AEAD, Ed25519, OS CSPRNG
            let b3 = hex_encode(&blake3_hash(b"tektite-3c-suite"));
            let s256 = hex_encode(&sha256(b"tektite-3c-suite"));
            let mac = hmac_sha256(b"tektite-hmac-key", b"payload");
            let hmac_ok = hmac_sha256_verify(b"tektite-hmac-key", b"payload", &mac);

            let key = blake3_derive_key("tektite.3c.aead.v1", b"root-secret");
            let nonce = csprng_bytes(12).map_err(|e| e.to_string())?;
            let ct_chacha = aead_seal(
                AeadAlgorithm::ChaCha20Poly1305,
                &key,
                &nonce,
                b"aad:chacha",
                b"zero-gc authenticated message",
            )
            .map_err(|e| e.to_string())?;
            let pt_chacha = aead_open(
                AeadAlgorithm::ChaCha20Poly1305,
                &key,
                &nonce,
                b"aad:chacha",
                &ct_chacha,
            )
            .map_err(|e| e.to_string())?;
            let ct_aes = aead_seal(
                AeadAlgorithm::Aes256Gcm,
                &key,
                &nonce,
                b"aad:aes",
                b"aes-256-gcm payload",
            )
            .map_err(|e| e.to_string())?;
            let pt_aes = aead_open(AeadAlgorithm::Aes256Gcm, &key, &nonce, b"aad:aes", &ct_aes)
                .map_err(|e| e.to_string())?;

            let ed = Ed25519Key::generate().map_err(|e| e.to_string())?;
            let sig = ed.sign(b"tektite-release-v1");
            let ed_ok = ed25519_verify(&ed.public_key_bytes(), b"tektite-release-v1", &sig).is_ok();

            // 2. SIMD Aho-Corasick + DFA RegexSet
            let ac = MultiLiteralMatcher::new(["ERROR", "CRITICAL", "TIMEOUT"])
                .map_err(|e| e.to_string())?;
            let log_blob = b"INFO ok; ERROR db; WARN slow; CRITICAL disk; TIMEOUT rpc; ERROR net";
            let ac_hits = ac.count_matches(log_blob);
            let re_set = DfaRegexSet::compile([r"ERROR [a-z]+", r"CRITICAL [a-z]+"])
                .map_err(|e| e.to_string())?;
            let re_ids = re_set.matching_ids(log_blob);

            // 3. Zero-copy SIMD structural JSON NDJSON scan
            let mut ndjson = Vec::with_capacity(4096);
            for i in 0..100 {
                let lvl = if i % 4 == 0 { "ERROR" } else { "INFO" };
                ndjson.extend_from_slice(
                    format!("{{\"level\":\"{lvl}\",\"bytes\":{},\"id\":{i}}}\n", i * 10).as_bytes(),
                );
            }
            let (ndjson_errors, ndjson_error_bytes) =
                scan_ndjson_filter_sum(&ndjson, "level", "ERROR", "bytes");

            // 4. Deterministic WAL crash-recovery fuzzing (`std::sim`)
            let dst = run_wal_crash_fuzz(
                seed,
                ops,
                FaultConfig {
                    packet_drop_rate: 0.05,
                    partial_write_rate: 0.12,
                    max_clock_jump_ns: 1_000_000,
                },
            );

            println!(
                "{}",
                json!({
                    "blake3_prefix": &b3[..16],
                    "sha256_prefix": &s256[..16],
                    "hmac_ok": hmac_ok,
                    "chacha20_roundtrip": pt_chacha == b"zero-gc authenticated message",
                    "aes256gcm_roundtrip": pt_aes == b"aes-256-gcm payload",
                    "ed25519_ok": ed_ok,
                    "aho_corasick_hits": ac_hits,
                    "dfa_regex_set_ids": re_ids,
                    "ndjson_errors": ndjson_errors,
                    "ndjson_error_bytes": ndjson_error_bytes,
                    "dst_wal_fuzz": dst,
                })
            );
            Ok(0)
        }
        "plan9_namespace" => {
            let service = parse_flag_val(args, "--service").unwrap_or("tektite-svc");
            let ctl_cmd = parse_flag_val(args, "--ctl").unwrap_or("trace on");

            // Build a Plan 9 per-process union namespace (zero root required)
            let mut ns = Namespace::new();
            ns.mount("/", Arc::new(CtlStatusFs::new(service)), BindMode::Replace);

            let base_cfg = Arc::new(MemTreeFs::new());
            base_cfg.insert("app.toml", b"mode = \"prod\"\n");
            base_cfg.insert("base.conf", b"default=true\n");
            let overlay_cfg = Arc::new(MemTreeFs::new());
            overlay_cfg.insert("app.toml", b"mode = \"canary\"\n");
            ns.mount("/config", base_cfg, BindMode::Replace);
            ns.mount("/config", overlay_cfg, BindMode::Before);

            let kv = Arc::new(MemTreeFs::new());
            kv.insert("region", b"us-west-2");
            ns.mount("/kv", kv, BindMode::Replace);

            let union_root = ns.list("/").map_err(|e| e.to_string())?;
            let union_cfg = ns.list("/config").map_err(|e| e.to_string())?;

            // Drive a live 9P2000.L wire session over the namespace
            let mut srv = NinePServer::new(ns);
            let _ = srv.handle_frame(
                &NinePMessage::Tversion {
                    tag: 1,
                    msize: 65_536,
                    version: "9P2000.L".into(),
                }
                .encode(),
            );
            let _ = srv.handle_frame(
                &NinePMessage::Tattach {
                    tag: 2,
                    fid: 1,
                    aname: "/".into(),
                }
                .encode(),
            );
            let _ = srv.handle_frame(
                &NinePMessage::Twalk {
                    tag: 3,
                    fid: 1,
                    newfid: 2,
                    names: vec!["ctl".into()],
                }
                .encode(),
            );
            let rwrite = NinePMessage::decode(
                &srv.handle_frame(
                    &NinePMessage::Twrite {
                        tag: 4,
                        fid: 2,
                        offset: 0,
                        data: ctl_cmd.as_bytes().to_vec(),
                    }
                    .encode(),
                ),
            )
            .map_err(|e| e.to_string())?;
            let ctl_bytes_written = match rwrite {
                NinePMessage::Rwrite { count, .. } => count,
                other => return Err(format!("unexpected 9P reply: {other:?}")),
            };

            let _ = srv.handle_frame(
                &NinePMessage::Twalk {
                    tag: 5,
                    fid: 1,
                    newfid: 3,
                    names: vec!["status".into()],
                }
                .encode(),
            );
            let status_txt = match NinePMessage::decode(
                &srv.handle_frame(
                    &NinePMessage::Tread {
                        tag: 6,
                        fid: 3,
                        offset: 0,
                        count: 4096,
                    }
                    .encode(),
                ),
            )
            .map_err(|e| e.to_string())?
            {
                NinePMessage::Rread { data, .. } => String::from_utf8_lossy(&data).into_owned(),
                other => return Err(format!("unexpected 9P status reply: {other:?}")),
            };

            let _ = srv.handle_frame(
                &NinePMessage::Twalk {
                    tag: 7,
                    fid: 1,
                    newfid: 4,
                    names: vec!["config".into(), "app.toml".into()],
                }
                .encode(),
            );
            let overlay_val = match NinePMessage::decode(
                &srv.handle_frame(
                    &NinePMessage::Tread {
                        tag: 8,
                        fid: 4,
                        offset: 0,
                        count: 256,
                    }
                    .encode(),
                ),
            )
            .map_err(|e| e.to_string())?
            {
                NinePMessage::Rread { data, .. } => {
                    String::from_utf8_lossy(&data).trim().to_string()
                }
                other => return Err(format!("unexpected 9P config reply: {other:?}")),
            };

            println!(
                "{}",
                json!({
                    "service": service,
                    "ctl_written": ctl_bytes_written,
                    "union_root": union_root,
                    "union_config": union_cfg,
                    "config_overlay_app_toml": overlay_val,
                    "status": status_txt.trim(),
                })
            );
            Ok(0)
        }
        "plan9_unix_toolkit" => {
            let service = parse_flag_val(args, "--service").unwrap_or("tektite-p9");
            let pipe_lines = parse_flag_val(args, "--pipe-lines")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(200_000);

            // 1. Plan 9 `rfork`: monotone capability attenuation + private RFNAMEG namespace + RFNOTEG isolation
            let mut root_ns = Namespace::new();
            let base_cfg = Arc::new(MemTreeFs::new());
            base_cfg.insert("mode", b"prod");
            root_ns.mount("/config", base_cfg, BindMode::Replace);
            root_ns.mount("/", Arc::new(CtlStatusFs::new(service)), BindMode::After);

            let parent = ProcScope::root(CapMask::SAFE_ALL, root_ns.clone());
            let escalation_blocked = parent
                .rfork(
                    RforkFlags::RFNAMEG,
                    CapMask::SAFE_ALL.union(CapMask::SYS_RAW),
                )
                .is_err();

            let (child_mode, child_write_denied) = parent
                .spawn_rfork(
                    RforkFlags::RFNAMEG.union(RforkFlags::RFNOTEG),
                    CapMask::FS_READ.union(CapMask::MOUNT),
                    |scope| {
                        let overlay = Arc::new(MemTreeFs::new());
                        overlay.insert("mode", b"rfork-isolated");
                        scope.mount("/config", overlay, BindMode::Before)?;
                        let mode =
                            String::from_utf8_lossy(&scope.read_file("/config/mode")?).into_owned();
                        let write_denied = scope.write_file("/config/mode", b"nope").is_err();
                        Ok((mode, write_denied))
                    },
                )
                .map_err(|e| e.to_string())?;
            let parent_mode = String::from_utf8_lossy(
                &parent
                    .read_file("/config/mode")
                    .map_err(|e| e.to_string())?,
            )
            .into_owned();

            // 2. Plan 9 `ctl`/`data` stream pair (live LZ4) + RingPipe direct splice
            let mut ring_a = RingPipe::with_capacity(4096);
            let mut ring_b = RingPipe::with_capacity(4096);
            ring_a
                .write(b"zero-copy-ring-splice")
                .map_err(|e| e.to_string())?;
            let spliced_bytes = ring_a
                .splice_to(&mut ring_b, 64)
                .map_err(|e| e.to_string())?;

            let mut ctl_pipe = CtlDataPipe::new(8192);
            ctl_pipe
                .write_ctl("compress lz4")
                .map_err(|e| e.to_string())?;
            let sample_frame = b"plan9 ctl/data zero-ioctl framed stream ".repeat(16);
            ctl_pipe
                .write_frame(&sample_frame)
                .map_err(|e| e.to_string())?;
            let frame_ok = ctl_pipe.read_frame().map_err(|e| e.to_string())?.as_deref()
                == Some(sample_frame.as_slice());

            // 3. Parallel SIMD `UnixPipeline` throughput benchmark
            let mut log_buf = Vec::with_capacity(pipe_lines * 48);
            for i in 0..pipe_lines {
                let lvl = if i % 10 == 0 {
                    "ERROR"
                } else if i % 25 == 0 {
                    "CRITICAL"
                } else {
                    "INFO"
                };
                log_buf.extend_from_slice(
                    format!("seq={i} level={lvl} svc={service} latency_us={}\n", i % 500)
                        .as_bytes(),
                );
            }
            let input_bytes = log_buf.len();
            let t0 = std::time::Instant::now();
            let pipe_out = UnixPipeline::from_bytes(&log_buf)
                .grep_multi_literal(["ERROR", "CRITICAL"])
                .map_err(|e| e.to_string())?;
            let matched_lines = pipe_out.count_lines();
            let pipe_hash = pipe_out.blake3_hex();
            let pipe_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let throughput_gb_s = if pipe_ms > 0.0 {
                (input_bytes as f64 / 1_000_000_000.0) / (pipe_ms / 1000.0)
            } else {
                0.0
            };

            // 4. Live 9P2000 over real TCP socket via Plan 9 dial string (`9p!127.0.0.1!0`)
            let parsed_dial =
                DialAddr::parse("tls!api.github.com!https").map_err(|e| e.to_string())?;
            let live_srv =
                LiveNinePServer::announce("9p!127.0.0.1!0", root_ns).map_err(|e| e.to_string())?;
            let mut live_cli =
                NinePClient::dial(&live_srv.dial_string).map_err(|e| e.to_string())?;
            let live_ctl_bytes = live_cli
                .write_file("/ctl", b"trace on")
                .map_err(|e| e.to_string())?;
            let live_status =
                String::from_utf8_lossy(&live_cli.read_file("/status").map_err(|e| e.to_string())?)
                    .into_owned();
            let live_dial = live_srv.dial_string.clone();
            live_srv.stop();

            // 5. Linear-time DFA Plan 9 `Plumber`
            let mut plumber = PlumbRouter::compile(vec![
                PlumbRule {
                    port: "edit".into(),
                    pattern: r"^[a-zA-Z0-9_./-]+\.tek:[0-9]+$".into(),
                },
                PlumbRule {
                    port: "alert".into(),
                    pattern: r"^CRITICAL:".into(),
                },
            ])
            .map_err(|e| e.to_string())?;
            let r1 = plumber.plumb(PlumbMessage::text(
                "compiler",
                "examples/25_plan9_unix_toolkit.tek:22",
            ));
            let r2 = plumber.plumb(PlumbMessage::text("watch", "CRITICAL: latency spike"));

            println!(
                "{}",
                json!({
                    "rfork": {
                        "escalation_blocked": escalation_blocked,
                        "parent_mode": parent_mode,
                        "child_mode": child_mode,
                        "child_write_denied": child_write_denied,
                    },
                    "pipe": {
                        "ring_spliced_bytes": spliced_bytes,
                        "ctl_lz4_roundtrip": frame_ok,
                        "input_bytes": input_bytes,
                        "matched_lines": matched_lines,
                        "pipe_ms": (pipe_ms * 100.0).round() / 100.0,
                        "throughput_gb_s": (throughput_gb_s * 100.0).round() / 100.0,
                        "blake3_prefix": &pipe_hash[..16],
                    },
                    "dial_9p": {
                        "tls_https_port": parsed_dial.port,
                        "announced": live_dial,
                        "ctl_written": live_ctl_bytes,
                        "trace_enabled_live": live_status.contains("trace=on"),
                    },
                    "plumber": {
                        "routed_code_loc": r1,
                        "routed_alert": r2,
                    }
                })
            );
            Ok(0)
        }
        "vec_search" => {
            let count = parse_flag_val(args, "--count")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50_000);
            let dim = parse_flag_val(args, "--dim")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(128);
            let top_k = parse_flag_val(args, "--top-k")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10);
            let queries = parse_flag_val(args, "--queries")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20);
            let tag = parse_flag_val(args, "--tag").filter(|s| !s.is_empty());
            let use_ivf = args.iter().any(|a| a == "--ivf");

            let t_build = std::time::Instant::now();
            let mut idx = VectorIndex::generate_synthetic(count, dim);
            let target = vec![0.25f32; dim];
            idx.add(999_999, tag.unwrap_or("code"), &target)
                .map_err(|e| e.to_string())?;
            if use_ivf {
                idx.build_ivf(64);
            }
            let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

            let t_search = std::time::Instant::now();
            let mut top1_id = 0u64;
            let mut top1_score = 0.0f32;
            for _ in 0..queries {
                let hits = if use_ivf {
                    idx.search_ivf(&target, top_k, 8, tag)
                } else {
                    idx.search_exact(&target, top_k, tag)
                }
                .map_err(|e| e.to_string())?;
                if let Some(first) = hits.first() {
                    top1_id = first.id;
                    top1_score = first.score;
                }
            }
            let search_ms = t_search.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{}",
                json!({
                    "count": idx.len(),
                    "dim": dim,
                    "top_k": top_k,
                    "queries": queries,
                    "mode": if use_ivf { "ivf" } else { "exact" },
                    "build_ms": (build_ms * 100.0).round() / 100.0,
                    "search_total_ms": (search_ms * 100.0).round() / 100.0,
                    "per_query_ms": ((search_ms / queries.max(1) as f64) * 1000.0).round() / 1000.0,
                    "top1_id": top1_id,
                    "top1_score": top1_score,
                })
            );
            Ok(0)
        }
        other => Err(format!("unknown tektite runtime app tag `{other}`")),
    }
}

/// C-ABI entrypoint linked into standalone AOT executables built against `libtektite_runtime.a`.
///
/// # Safety
/// `tag_ptr` must be valid UTF-8 for `tag_len` bytes, and `argv` must contain `argc` valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_dispatch_cli(
    tag_ptr: *const u8,
    tag_len: usize,
    argc: i32,
    argv: *const *const c_char,
) -> i32 {
    if tag_ptr.is_null() {
        eprintln!("error: null runtime tag");
        return 1;
    }
    // SAFETY: Caller (standalone AOT C entry shim) passes static string literal + process argv.
    let tag_slice = unsafe { std::slice::from_raw_parts(tag_ptr, tag_len) };
    let Ok(tag) = std::str::from_utf8(tag_slice) else {
        eprintln!("error: invalid UTF-8 runtime tag");
        return 1;
    };
    let mut args = Vec::new();
    if argc > 1 && !argv.is_null() {
        for i in 1..argc {
            // SAFETY: `i < argc` and `argv` is the process argument vector.
            let cptr = unsafe { *argv.offset(i as isize) };
            if !cptr.is_null()
                && let Ok(s) = unsafe { CStr::from_ptr(cptr) }.to_str()
            {
                args.push(s.to_string());
            }
        }
    }
    match run_app_by_tag(tag, &args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
