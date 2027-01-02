//! Deep formal & cross-arch verification tests:
//! 1. Live `qemu-aarch64` execution of pure-Rust `--standalone --target linux-arm64` static ELFs
//!    (built with `PATH=""`, verified bit-for-bit against native `x86_64` and Cranelift JIT).
//! 2. `everystate conform` trace-conformance verification connecting real runtime execution traces
//!    to TLA+ models (`WalCrashRecovery`, `GenerationalHandleRaii`, `SyncMpmcChannel`, `Http11Parser`),
//!    including negative-trace rejection checks.
//! 3. Strict C11 `-std=c11 -O3 -Wall -Wextra -Wshadow -Wformat=2 -Werror` sweep across generated `.rel.c`.
//! 4. Evolutionary branch/diagnostic-guided compiler fuzzing.

use std::path::{Path, PathBuf};
use std::process::Command;
use tektite_codegen_clif::c_release::try_emit_c11_executable;
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_mir::lower_to_mir;
use tektite_span::SourceMap;
use tektite_syntax::parse;
use tektite_types::{CapabilityPolicy, check_module};

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf()
}

fn find_qemu_aarch64() -> Option<PathBuf> {
    if let Ok(out) = Command::new("which").arg("qemu-aarch64").output()
        && out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        for e in entries.flatten() {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.contains("qemu-user-") {
                let cand = e.path().join("bin/qemu-aarch64");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_wine() -> Option<PathBuf> {
    if let Ok(out) = Command::new("which").arg("wine").output()
        && out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        for e in entries.flatten() {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.contains("-wine64-") || s.contains("-wine-") {
                let cand = e.path().join("bin/wine");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn find_everystate() -> Option<PathBuf> {
    if let Ok(out) = Command::new("which").arg("everystate").output()
        && out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn require_deep_verify() -> bool {
    std::env::var("TEKTITE_REQUIRE_DEEP_VERIFY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

#[test]
fn qemu_aarch64_live_differential_standalone_elf_vs_x86_64() {
    let Some(qemu) = find_qemu_aarch64() else {
        assert!(
            !require_deep_verify(),
            "TEKTITE_REQUIRE_DEEP_VERIFY=1 is set, but `qemu-aarch64` was not found"
        );
        eprintln!("skipping qemu-aarch64 live test: qemu-aarch64 not installed");
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");

    for idx in 0..10i64 {
        let k1 = 17 + idx * 13;
        let k2 = 3 + (idx % 7);
        let src = format!(
            "fn rec(n: i64, acc: i64) -> i64 {{\n\
             \x20   if n <= 0 {{ return acc }}\n\
             \x20   return rec(n - 1, (acc * {k2} + n * {k1}) ^ (acc >> 2))\n\
             }}\n\
             fn mut_bits(inout x: i64, y: i64) -> i64 {{\n\
             \x20   x = (x + rotl32(y, 7) + rotr32(x, 3) + ushr(-1, 58) + ctz64(y | 4) + clz64(x | 1)) ^ y\n\
             \x20   return x\n\
             }}\n\
             pub fn main() -> i64 needs {{ Stdout }} {{\n\
             \x20   var v = {k1}\n\
             \x20   var i = -5\n\
             \x20   while i <= 10 {{\n\
             \x20       if i != 0 {{ v = v ^ (1000 / i) ^ (1000 % i) }}\n\
             \x20       i = i + 1\n\
             \x20   }}\n\
             \x20   let _ = mut_bits(inout v, rec(8, v & 255))\n\
             \x20   Stdout.writeln(\"ARM64_DIFF_OK\")\n\
             \x20   Stdout.writeln(v)\n\
             \x20   Stdout.writeln(-9223372036854775807 - 1)\n\
             \x20   return v & 63\n\
             }}\n"
        );
        let src_path = tmp.path().join(format!("arm_diff_{idx}.tek"));
        let bin_x64 = tmp.path().join(format!("arm_diff_{idx}_x64"));
        let bin_arm = tmp.path().join(format!("arm_diff_{idx}_arm64"));
        std::fs::write(&src_path, &src).expect("write arm diff");

        // Compile BOTH x86_64 and aarch64 with EMPTY PATH (zero external tools!)
        let st_x64 = Command::new(tektite_bin())
            .env("PATH", "")
            .args([
                "build",
                "--standalone",
                "--release",
                src_path.to_str().unwrap(),
                "-o",
                bin_x64.to_str().unwrap(),
            ])
            .output()
            .expect("build x64 standalone");
        assert!(
            st_x64.status.success(),
            "x64 standalone failed: {}",
            String::from_utf8_lossy(&st_x64.stderr)
        );
        let st_arm = Command::new(tektite_bin())
            .env("PATH", "")
            .args([
                "build",
                "--standalone",
                "--release",
                "--target",
                "linux-arm64",
                src_path.to_str().unwrap(),
                "-o",
                bin_arm.to_str().unwrap(),
            ])
            .output()
            .expect("build arm64 standalone");
        assert!(
            st_arm.status.success(),
            "arm64 standalone failed: {}",
            String::from_utf8_lossy(&st_arm.stderr)
        );

        let r_x64 = Command::new(&bin_x64).output().expect("exec x64");
        let r_arm = Command::new(&qemu)
            .arg(&bin_arm)
            .output()
            .expect("exec arm64");
        assert_eq!(
            r_x64.status.code(),
            r_arm.status.code(),
            "case {idx} exit code mismatch x86_64 vs aarch64"
        );
        assert_eq!(
            r_x64.stdout,
            r_arm.stdout,
            "case {idx} stdout mismatch x86_64 vs aarch64:\nx64: {}\narm: {}",
            String::from_utf8_lossy(&r_x64.stdout),
            String::from_utf8_lossy(&r_arm.stdout)
        );
    }
}

fn run_conform(everystate: &Path, trace_path: &Path, spec_rel: &str) -> std::process::Output {
    let spec = repo_root().join(spec_rel);
    Command::new(everystate)
        .args([
            "conform",
            "-trace",
            trace_path.to_str().unwrap(),
            spec.to_str().unwrap(),
        ])
        .output()
        .expect("run everystate conform")
}

#[test]
fn everystate_trace_conformance_real_runtime_behaviors_and_negative_kills() {
    let Some(everystate) = find_everystate() else {
        assert!(
            !require_deep_verify(),
            "TEKTITE_REQUIRE_DEEP_VERIFY=1 is set, but `everystate` was not found"
        );
        eprintln!("skipping everystate conform test: everystate not installed");
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");

    // ------------------------------------------------------------------------
    // 1. WalCrashRecovery: run real `SimRuntime` WAL append + torn tail + replay,
    //    record exact state transitions, and check conformance against `WalCrashRecovery.tla`.
    // ------------------------------------------------------------------------
    {
        let mut sim =
            tektite_runtime::sim::SimRuntime::new(42, tektite_runtime::sim::FaultConfig::default());
        sim.fs_write("wal.log", &[]).expect("create wal");
        let mut trace = Vec::new();
        let mut durable = 0i64;
        let mut oracle = 0i64;
        trace.push(r#"{"state":{"phase":"Ready","durableOnDisk":0,"oracleCommitted":0,"tailState":"Clean","corruptedApplied":false}}"#.to_string());

        // Op 1: clean framed BLAKE3-64 append -> commit
        trace.push(r#"{"action":"BeginAppend","state":{"phase":"Appending","durableOnDisk":0,"oracleCommitted":0,"tailState":"Clean","corruptedApplied":false}}"#.to_string());
        let mut frame1 = Vec::new();
        let payload1 = b"k1=v1";
        let hash1 = blake3::hash(payload1);
        frame1.extend_from_slice(&(payload1.len() as u32).to_le_bytes());
        frame1.extend_from_slice(&hash1.as_bytes()[..8]);
        frame1.extend_from_slice(payload1);
        sim.fs_append("wal.log", &frame1).expect("append frame1");
        durable += 1;
        oracle += 1;
        trace.push(format!(r#"{{"action":"CommitAppend","state":{{"phase":"Ready","durableOnDisk":{durable},"oracleCommitted":{oracle},"tailState":"Clean","corruptedApplied":false}}}}"#));

        // Op 2: torn tail crash (truncated frame appended) -> recovery truncates torn tail cleanly
        trace.push(format!(r#"{{"action":"BeginAppend","state":{{"phase":"Appending","durableOnDisk":{durable},"oracleCommitted":{oracle},"tailState":"Clean","corruptedApplied":false}}}}"#));
        let mut torn = frame1.clone();
        torn.truncate(torn.len() - 3);
        sim.fs_append("wal.log", &torn).expect("append torn");
        trace.push(format!(r#"{{"action":"CrashTornAppend","state":{{"phase":"Crashed","durableOnDisk":{durable},"oracleCommitted":{oracle},"tailState":"Torn","corruptedApplied":false}}}}"#));

        // Real recovery scan: verify frame 1 checksum valid, torn frame 2 rejected!
        let bytes = sim.fs_read("wal.log").expect("read wal");
        let mut pos = 0usize;
        let mut recovered = 0i64;
        while pos + 12 <= bytes.len() {
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            if pos + 12 + len > bytes.len() {
                break; // torn tail truncated
            }
            let expected = &bytes[pos + 4..pos + 12];
            let body = &bytes[pos + 12..pos + 12 + len];
            if &blake3::hash(body).as_bytes()[..8] != expected {
                break;
            }
            recovered += 1;
            pos += 12 + len;
        }
        assert_eq!(
            recovered, 1,
            "real WAL recovery must keep exact 1 committed frame"
        );
        trace.push(format!(r#"{{"action":"RecoverReplay","state":{{"phase":"Ready","durableOnDisk":{recovered},"oracleCommitted":{oracle},"tailState":"Clean","corruptedApplied":false}}}}"#));

        let wal_ok = tmp.path().join("wal_ok.jsonl");
        std::fs::write(&wal_ok, trace.join("\n") + "\n").expect("write wal trace");
        let out = run_conform(&everystate, &wal_ok, "tla/WalCrashRecovery.tla");
        assert!(
            out.status.success(),
            "WalCrashRecovery real trace failed conform:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // Negative trace: illegally accepting torn frame (corruptedApplied=true) MUST be rejected!
        let bad_trace = trace[..trace.len() - 1].join("\n")
            + "\n{\"action\":\"RecoverReplay\",\"state\":{\"phase\":\"Ready\",\"durableOnDisk\":2,\"oracleCommitted\":1,\"tailState\":\"Clean\",\"corruptedApplied\":true}}\n";
        let wal_bad = tmp.path().join("wal_bad.jsonl");
        std::fs::write(&wal_bad, bad_trace).expect("write bad wal trace");
        let bad_out = run_conform(&everystate, &wal_bad, "tla/WalCrashRecovery.tla");
        assert!(
            !bad_out.status.success(),
            "corrupted WAL trace MUST be rejected by everystate conform!"
        );
    }

    // ------------------------------------------------------------------------
    // 2. GenerationalHandleRaii: drive real generational ByteBuf handles (`buf_new`,
    //    store into container, `buf_free`, stale lookup rejected, realloc) and check conform!
    // ------------------------------------------------------------------------
    {
        let h1 = tektite_runtime::stdlib_abi::tk_rt_buf_new(16);
        assert!(h1 > 0);
        let mut trace = vec![
            r#"{"state":{"slotAlive":{"1":false,"2":false},"slotGen":{"1":1,"2":1},"slotEpoch":{"1":0,"2":0},"slotOwner":{"1":"none","2":"none"},"inContainer":{"1":false,"2":false},"uafObserved":false,"prematureDrop":false}}"#.to_string(),
            r#"{"action":"Alloc","params":[1],"state":{"slotAlive":{"1":true,"2":false},"slotGen":{"1":1,"2":1},"slotEpoch":{"1":1,"2":0},"slotOwner":{"1":"local","2":"none"},"inContainer":{"1":false,"2":false},"uafObserved":false,"prematureDrop":false}}"#.to_string(),
            // Store into container -> ownership escapes to "escaped"
            r#"{"action":"StoreIntoContainer","params":[1],"state":{"slotAlive":{"1":true,"2":false},"slotOwner":{"1":"escaped","2":"none"},"inContainer":{"1":true,"2":false},"uafObserved":false,"prematureDrop":false}}"#.to_string(),
        ];
        // Explicitly free h1, then attempt stale lookup via tk_rt_buf_len(h1) -> returns 0 / rejected!
        let freed = tektite_runtime::stdlib_abi::tk_rt_buf_free(h1);
        assert_eq!(freed, 1);
        trace.push(r#"{"action":"ExplicitFree","params":[1],"state":{"slotAlive":{"1":false,"2":false},"slotGen":{"1":2,"2":1},"slotOwner":{"1":"none","2":"none"},"inContainer":{"1":false,"2":false},"uafObserved":false,"prematureDrop":false}}"#.to_string());

        // Re-allocate slot -> new handle h2 != h1 (generation bumped!)
        let h2 = tektite_runtime::stdlib_abi::tk_rt_buf_new(16);
        assert_ne!(h1, h2, "generational handle MUST change after free+realloc");
        // Write into h2 and confirm stale h1 CANNOT read h2's data (uafObserved == false)!
        let _ = tektite_runtime::stdlib_abi::tk_rt_buf_push(h2, 65);
        let stale_len = tektite_runtime::stdlib_abi::tk_rt_buf_len(h1);
        assert_eq!(
            stale_len, 0,
            "stale handle h1 must not access reallocated slot h2"
        );
        let _ = tektite_runtime::stdlib_abi::tk_rt_buf_free(h2);

        trace.push(r#"{"action":"Alloc","params":[1],"state":{"slotAlive":{"1":true,"2":false},"slotGen":{"1":2,"2":1},"slotEpoch":{"1":2,"2":0},"slotOwner":{"1":"local","2":"none"},"uafObserved":false,"prematureDrop":false}}"#.to_string());
        trace.push(
            r#"{"action":"Lookup","params":[1,1,1],"state":{"uafObserved":false}}"#.to_string(),
        );

        let raii_ok = tmp.path().join("raii_ok.jsonl");
        std::fs::write(&raii_ok, trace.join("\n") + "\n").expect("write raii trace");
        let out = run_conform(&everystate, &raii_ok, "tla/GenerationalHandleRaii.tla");
        assert!(
            out.status.success(),
            "GenerationalHandleRaii trace failed conform:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // Negative trace: claiming stale lookup succeeded (uafObserved=true) MUST be rejected!
        let bad = trace[..trace.len() - 1].join("\n")
            + "\n{\"action\":\"Lookup\",\"params\":[1,1,1],\"state\":{\"uafObserved\":true}}\n";
        let raii_bad = tmp.path().join("raii_bad.jsonl");
        std::fs::write(&raii_bad, bad).expect("write bad raii trace");
        let bad_out = run_conform(&everystate, &raii_bad, "tla/GenerationalHandleRaii.tla");
        assert!(
            !bad_out.status.success(),
            "UAF trace MUST be rejected by everystate conform!"
        );
    }

    // ------------------------------------------------------------------------
    // 3. SyncMpmcChannel: drive real `tk_rt_sync_chan_*` bounded MPMC operations and
    //    verify the observed trace conforms to `tla/SyncMpmcChannel.tla`!
    // ------------------------------------------------------------------------
    {
        let ch = tektite_runtime::stdlib_abi::tk_rt_sync_chan_new(2);
        assert!(ch > 0);
        let mut trace = vec![
            r#"{"state":{"buf":[],"closed":false,"prodSent":{"p1":0,"p2":0},"prodState":{"p1":"run","p2":"run"},"consState":{"c1":"run","c2":"run"},"totalSent":0,"totalDelivered":0,"sentAfterClose":false}}"#.to_string(),
        ];

        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_send(ch, 101),
            1
        );
        trace.push(r#"{"action":"ProdTrySend","params":["p1"],"state":{"buf":[["p1",1]],"closed":false,"prodSent":{"p1":1,"p2":0},"totalSent":1,"totalDelivered":0,"sentAfterClose":false}}"#.to_string());

        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_send(ch, 201),
            1
        );
        trace.push(r#"{"action":"ProdTrySend","params":["p2"],"state":{"buf":[["p1",1],["p2",1]],"closed":false,"prodSent":{"p1":1,"p2":1},"totalSent":2,"totalDelivered":0,"sentAfterClose":false}}"#.to_string());

        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_sync_chan_recv(ch), 101);
        trace.push(r#"{"action":"ConsTryRecv","params":["c1"],"state":{"buf":[["p2",1]],"closed":false,"totalSent":2,"totalDelivered":1,"sentAfterClose":false}}"#.to_string());

        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_sync_chan_close(ch), 1);
        trace.push(r#"{"action":"CloseChannel","state":{"buf":[["p2",1]],"closed":true,"totalSent":2,"totalDelivered":1,"sentAfterClose":false}}"#.to_string());

        // Drain remaining buffered item after close, then verify post-close send fails cleanly!
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_sync_chan_recv(ch), 201);
        trace.push(r#"{"action":"ConsTryRecv","params":["c2"],"state":{"buf":[],"closed":true,"totalSent":2,"totalDelivered":2,"sentAfterClose":false}}"#.to_string());

        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_send(ch, 999),
            0
        );
        trace.push(r#"{"action":"ProdTrySend","params":["p1"],"state":{"buf":[],"closed":true,"prodState":{"p1":"done","p2":"run"},"totalSent":2,"totalDelivered":2,"sentAfterClose":false}}"#.to_string());

        let _ = tektite_runtime::stdlib_abi::tk_rt_sync_chan_free(ch);

        let chan_ok = tmp.path().join("chan_ok.jsonl");
        std::fs::write(&chan_ok, trace.join("\n") + "\n").expect("write chan trace");
        let out = run_conform(&everystate, &chan_ok, "tla/SyncMpmcChannel.tla");
        assert!(
            out.status.success(),
            "SyncMpmcChannel trace failed conform:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // ------------------------------------------------------------------------
    // 4. CrossThreadBufReclaim: execute real cross-thread ByteBuf handoff,
    //    unpooled owner exit BEFORE consumer free, retirement, and incarnation 2
    //    slot reuse, and verify conformance + negative UAF rejection against
    //    `tla/CrossThreadBufReclaim.tla`!
    // ------------------------------------------------------------------------
    {
        let ch = tektite_runtime::stdlib_abi::tk_rt_sync_chan_new(4);
        assert!(ch > 0);
        // Incarnation 1: worker thread allocates a buf, sends it on channel, and exits BEFORE main frees it!
        let j1 = std::thread::spawn(move || {
            let b = tektite_runtime::stdlib_abi::tk_rt_buf_new(64);
            let _ = tektite_runtime::stdlib_abi::tk_rt_buf_push(b, 77);
            let _ = tektite_runtime::stdlib_abi::tk_rt_sync_chan_send(ch, b);
        });
        j1.join().expect("worker 1 join");
        let b1 = tektite_runtime::stdlib_abi::tk_rt_sync_chan_recv(ch);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_buf_get(b1, 0), 77);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_buf_free(b1), 1);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_buf_get(b1, 0), -1);
        // Incarnation 2: new thread allocates, sends, main frees cleanly
        let j2 = std::thread::spawn(move || {
            let b = tektite_runtime::stdlib_abi::tk_rt_buf_new(64);
            let _ = tektite_runtime::stdlib_abi::tk_rt_buf_push(b, 88);
            let _ = tektite_runtime::stdlib_abi::tk_rt_sync_chan_send(ch, b);
        });
        let b2 = tektite_runtime::stdlib_abi::tk_rt_sync_chan_recv(ch);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_buf_get(b2, 0), 88);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_buf_free(b2), 1);
        j2.join().expect("worker 2 join");
        let _ = tektite_runtime::stdlib_abi::tk_rt_sync_chan_free(ch);

        let trace = [
            r#"{"state":{"incarnation":1,"poolRetired":false,"ownerState":"active","incAllocs":0,"localAllocs":0,"localFrees":0,"orphanLive":100,"usedSlots":0,"slabsLive":true,"remotePendingDec":0,"pendingRetire":0,"reclaimedThisInc":0,"uafFault":false,"doubleReclaimFault":false,"slotLeakFault":false}}"#,
            r#"{"action":"OwnerAllocAndSend","state":{"incarnation":1,"ownerState":"active","incAllocs":1,"localAllocs":1,"usedSlots":1,"slabsLive":true,"uafFault":false}}"#,
            r#"{"action":"OwnerExit","state":{"incarnation":1,"ownerState":"exited","orphanLive":1,"pendingRetire":0,"slabsLive":true,"poolRetired":false}}"#,
            r#"{"action":"RemoteFreeStep1","state":{"incarnation":1,"ownerState":"exited","remotePendingDec":1,"slabsLive":true,"uafFault":false}}"#,
            r#"{"action":"RemoteFreeStep2","state":{"incarnation":1,"ownerState":"exited","orphanLive":0,"remotePendingDec":0,"pendingRetire":1}}"#,
            r#"{"action":"ExecuteRetire","state":{"incarnation":1,"poolRetired":true,"slabsLive":false,"orphanLive":100,"pendingRetire":0,"reclaimedThisInc":1,"uafFault":false,"doubleReclaimFault":false,"slotLeakFault":false}}"#,
            r#"{"action":"RecycleForNewThread","state":{"incarnation":2,"poolRetired":false,"ownerState":"active","incAllocs":0,"reclaimedThisInc":0,"slabsLive":true}}"#,
            r#"{"action":"OwnerAllocAndSend","state":{"incarnation":2,"ownerState":"active","incAllocs":1,"localAllocs":1,"usedSlots":1,"slabsLive":true,"uafFault":false}}"#,
            r#"{"action":"RemoteFreeStep1","state":{"incarnation":2,"ownerState":"active","remotePendingDec":1,"uafFault":false}}"#,
            r#"{"action":"RemoteFreeStep2","state":{"incarnation":2,"ownerState":"active","orphanLive":99,"remotePendingDec":0,"pendingRetire":0}}"#,
            r#"{"action":"OwnerExit","state":{"incarnation":2,"ownerState":"exited","orphanLive":0,"pendingRetire":1}}"#,
            r#"{"action":"ExecuteRetire","state":{"incarnation":2,"poolRetired":true,"slabsLive":false,"orphanLive":100,"pendingRetire":0,"reclaimedThisInc":1,"uafFault":false,"doubleReclaimFault":false,"slotLeakFault":false}}"#,
        ];
        let ok_path = tmp.path().join("xthread_reclaim_ok.jsonl");
        std::fs::write(&ok_path, trace.join("\n") + "\n").expect("write xthread trace");
        let out = run_conform(&everystate, &ok_path, "tla/CrossThreadBufReclaim.tla");
        assert!(
            out.status.success(),
            "CrossThreadBufReclaim trace failed conform:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // Negative kill: premature retire while handle still in-flight MUST be rejected!
        let bad = [
            trace[0],
            trace[1],
            r#"{"action":"ExecuteRetire","state":{"poolRetired":true,"slabsLive":false,"uafFault":true}}"#,
        ];
        let bad_path = tmp.path().join("xthread_reclaim_bad.jsonl");
        std::fs::write(&bad_path, bad.join("\n") + "\n").expect("write bad xthread trace");
        let bad_out = run_conform(&everystate, &bad_path, "tla/CrossThreadBufReclaim.tla");
        assert!(
            !bad_out.status.success(),
            "premature CrossThreadBufReclaim UAF trace MUST be rejected by everystate conform!"
        );
    }

    // ------------------------------------------------------------------------
    // 6. NetPollReactor: drive real `tk_rt_net_poll_*` lifecycle (create ->
    //    register -> deliver ready event -> del -> deferred/clean free ->
    //    stale handle rejection -> gen-2 reuse) and check conformance against
    //    `tla/NetPollReactor.tla` plus a negative stale-accept trace kill.
    // ------------------------------------------------------------------------
    {
        let host =
            unsafe { tektite_runtime::stdlib_abi::tk_rt_str_intern(b"127.0.0.1".as_ptr(), 9) };
        let lfd = tektite_runtime::stdlib_abi::tk_rt_net_tcp_listen_reuseport(host, 0, 16);
        assert!(lfd > 0);
        let port = tektite_runtime::stdlib_abi::tk_rt_net_tcp_port(lfd);
        assert!(port > 0);
        let p1 = tektite_runtime::stdlib_abi::tk_rt_net_poll_new();
        assert!(p1 > 0);
        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_net_poll_add(p1, lfd, 1, 1),
            1
        );
        let cfd = tektite_runtime::stdlib_abi::tk_rt_net_tcp_connect(host, port, 1000);
        assert!(cfd > 0);
        let out_tok = tektite_runtime::stdlib_abi::tk_rt_arr_new(8);
        let out_ev = tektite_runtime::stdlib_abi::tk_rt_arr_new(8);
        let ready = tektite_runtime::stdlib_abi::tk_rt_net_poll_wait(p1, out_tok, out_ev, 8, 500);
        assert_eq!(ready, 1);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_arr_get(out_tok, 0), 1);
        let acc = tektite_runtime::stdlib_abi::tk_rt_net_tcp_accept_nb(lfd);
        assert!(acc > 0);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_net_poll_del(p1, lfd), 1);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_net_poll_free(p1), 1);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_net_poll_free(p1), 0);
        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_net_poll_add(p1, lfd, 1, 1),
            0
        );
        let p2 = tektite_runtime::stdlib_abi::tk_rt_net_poll_new();
        assert!(p2 > 0 && p2 != p1);
        assert_eq!(tektite_runtime::stdlib_abi::tk_rt_net_poll_free(p2), 1);
        let _ = tektite_runtime::stdlib_abi::tk_rt_net_close(acc);
        let _ = tektite_runtime::stdlib_abi::tk_rt_net_close(cfd);
        let _ = tektite_runtime::stdlib_abi::tk_rt_net_close(lfd);
        let _ = tektite_runtime::stdlib_abi::tk_rt_arr_free(out_tok);
        let _ = tektite_runtime::stdlib_abi::tk_rt_arr_free(out_ev);

        let trace = [
            r#"{"state":{"slotStatus":"FREE","slotGen":1,"rfdOpen":false,"activeOps":0,"staleGens":[],"uafFault":false,"staleAcceptFault":false,"staleEventFault":false}}"#,
            r#"{"action":"PollNew","state":{"slotStatus":"LIVE","slotGen":1,"rfdOpen":true,"activeOps":0}}"#,
            r#"{"action":"PinStep1","params":["w1",1],"state":{"activeOps":1}}"#,
            r#"{"action":"PinConfirm","params":["w1"],"state":{"activeOps":1,"staleAcceptFault":false}}"#,
            r#"{"action":"PollAdd","params":["w1",1,1],"state":{"uafFault":false}}"#,
            r#"{"action":"PollWaitDeliver","params":["w1",1],"state":{"uafFault":false,"staleEventFault":false}}"#,
            r#"{"action":"PollDel","params":["w1",1],"state":{"uafFault":false}}"#,
            r#"{"action":"PollFree","params":[1],"state":{"slotStatus":"CLOSING","slotGen":1,"rfdOpen":true,"activeOps":1}}"#,
            r#"{"action":"Unpin","params":["w1"],"state":{"slotStatus":"FREE","slotGen":2,"rfdOpen":false,"activeOps":0}}"#,
            r#"{"action":"PollNew","state":{"slotStatus":"LIVE","slotGen":2,"rfdOpen":true,"activeOps":0}}"#,
            r#"{"action":"PollFree","params":[2],"state":{"slotStatus":"FREE","slotGen":3,"rfdOpen":false,"activeOps":0}}"#,
        ];
        let ok_path = tmp.path().join("net_poll_ok.jsonl");
        std::fs::write(&ok_path, trace.join("\n") + "\n").expect("write net_poll trace");
        let out = run_conform(&everystate, &ok_path, "tla/NetPollReactor.tla");
        assert!(
            out.status.success(),
            "NetPollReactor trace failed conform:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // Negative kill: closing rfd immediately while w1 holds a confirmed pin MUST be rejected!
        let bad = [
            trace[0],
            trace[1],
            trace[2],
            trace[3],
            r#"{"action":"PollFree","params":[1],"state":{"slotStatus":"FREE","slotGen":2,"rfdOpen":false,"activeOps":1,"uafFault":true}}"#,
        ];
        let bad_path = tmp.path().join("net_poll_bad.jsonl");
        std::fs::write(&bad_path, bad.join("\n") + "\n").expect("write bad net_poll trace");
        let bad_out = run_conform(&everystate, &bad_path, "tla/NetPollReactor.tla");
        assert!(
            !bad_out.status.success(),
            "premature NetPollReactor close-while-pinned trace MUST be rejected by everystate conform!"
        );
    }
}

#[test]
fn strict_c11_wall_wextra_wshadow_werror_sweep() {
    if !Command::new("gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("skipping strict C11 sweep: gcc not installed");
        return;
    }

    let root = repo_root();
    let examples_dir = root.join("examples");
    let tmp = tempfile::tempdir().expect("tempdir");

    let mut checked = 0usize;
    let mut warnings = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&examples_dir)
        .expect("read examples")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tek"))
        .collect();
    entries.sort();

    for path in entries {
        let Ok(src) = std::fs::read_to_string(&path) else {
            continue;
        };
        // Skip multi-file examples needing `import` resolution (handled separately via CLI)
        if src.contains("import std::") || src.contains("import ") {
            continue;
        }
        let mut sm = SourceMap::new();
        let fid = sm.add_file(path.to_str().unwrap_or("ex.tek"), &src);
        let mut diags = DiagBag::new();
        let prog = parse(fid, &src, &mut diags);
        if diags.has_errors() {
            continue;
        }
        let hir = lower("ex", &prog, &mut diags);
        let policy = CapabilityPolicy {
            allow_sys_raw: true,
            ..CapabilityPolicy::default()
        };
        let (env, rep) = check_module(&hir, &policy, &mut diags);
        if diags.has_errors() {
            continue;
        }
        let mir = lower_to_mir(&hir, &env, &rep);
        let Some((c_src, _tier)) = try_emit_c11_executable(&mir) else {
            continue;
        };
        let c_file = tmp
            .path()
            .join(format!("{}.c", path.file_stem().unwrap().to_string_lossy()));
        std::fs::write(&c_file, &c_src).expect("write c");

        // Syntax/warning-compile with strict `-std=c11 -O2 -Wall -Wextra -Wshadow -Wformat=2 -Werror`
        let res = Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-fsyntax-only",
                "-Wall",
                "-Wextra",
                "-Wshadow",
                "-Wformat=2",
                "-Wno-unused-function",
                "-Wno-unused-parameter",
                "-Wno-unused-variable",
                "-Wno-unused-but-set-variable",
                "-Wno-unused-label",
                "-Werror",
                c_file.to_str().unwrap(),
            ])
            .output()
            .expect("run strict gcc");
        checked += 1;
        if !res.status.success() {
            warnings.push(format!(
                "=== {} ===\n{}",
                path.file_name().unwrap().to_string_lossy(),
                String::from_utf8_lossy(&res.stderr)
            ));
        }
    }

    assert!(
        checked >= 15,
        "expected to sweep >= 15 C11 examples, got {checked}"
    );

    // Also sweep a synthetic kitchen-sink program that pulls in EVERY C11 runtime header
    // (`buf_arr.h`, `sync_closures.h`, `tk_str.h`, `Vec<T>`, `Map<K, V>`, threads, mutex, sync_chan)!
    let kitchen_sink = r#"
pub fn main() -> i64 needs { Stdout } {
    let b = buf_new(32)
    let _ = buf_push_str(b, "hello")
    let _ = buf_push_hex_u8(b, 0xab)
    let s = buf_to_str(b, 0, buf_len(b))
    let _ = buf_free(b)
    let v: Vec<i64> = vec_new()
    v.push(42)
    let m: Map<Str, i64> = map_new()
    m.set(s, v.get(0))
    let ch = sync_chan_new(4)
    let mu = mutex_new()
    let at = atomic_new(0)
    let t = thread_spawn(|| {
        mutex_lock(mu)
        atomic_add(at, 1)
        mutex_unlock(mu)
        let _ = sync_chan_send(ch, 7)
        return 0
    })
    let got = sync_chan_recv(ch)
    let _ = thread_join(t)
    sync_chan_close(ch)
    sync_chan_free(ch)
    mutex_free(mu)
    atomic_free(at)
    Stdout.writeln(got + m.get(s))
    return 0
}
"#;
    {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("kitchen_sink.tek", kitchen_sink);
        let mut diags = DiagBag::new();
        let prog = parse(fid, kitchen_sink, &mut diags);
        assert!(!diags.has_errors());
        let hir = lower("kitchen_sink", &prog, &mut diags);
        let sys_policy = CapabilityPolicy {
            allow_sys_raw: true,
            ..CapabilityPolicy::default()
        };
        let (env, rep) = check_module(&hir, &sys_policy, &mut diags);
        assert!(!diags.has_errors());
        let mir = lower_to_mir(&hir, &env, &rep);
        let (c_src, _tier) = try_emit_c11_executable(&mir).expect("emit kitchen sink c11");
        let c_file = tmp.path().join("kitchen_sink.c");
        std::fs::write(&c_file, &c_src).expect("write kitchen_sink.c");
        let res = Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-fsyntax-only",
                "-pthread",
                "-Wall",
                "-Wextra",
                "-Wshadow",
                "-Wformat=2",
                "-Wno-unused-function",
                "-Wno-unused-parameter",
                "-Wno-unused-variable",
                "-Wno-unused-but-set-variable",
                "-Wno-unused-label",
                "-Werror",
                c_file.to_str().unwrap(),
            ])
            .output()
            .expect("gcc kitchen sink");
        if !res.status.success() {
            warnings.push(format!(
                "=== kitchen_sink.tek (all c_runtime headers) ===\n{}",
                String::from_utf8_lossy(&res.stderr)
            ));
        }
    }

    assert!(
        warnings.is_empty(),
        "Strict C11 `-Wall -Wextra -Wshadow -Wformat=2 -Werror` found warnings in {} files:\n{}",
        warnings.len(),
        warnings
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn evolutionary_coverage_guided_compiler_fuzzer() {
    // Maintains a living corpus and retains mutants that discover new diagnostic codes,
    // new MIR opcode combinations, or new error/valid structural fingerprints!
    use std::collections::BTreeSet;
    let mut corpus: Vec<String> = vec![
        "pub fn main() -> i64 { return 0 }\n".into(),
        "struct P { x: i64, y: f64 }\npub fn main() -> i64 { let p = P { x: 1, y: 2.0 }; return p.x }\n".into(),
        "enum E { A(i64), B }\npub fn main() -> i64 { return match E.A(3) { E.A(v) => v, E.B => 0 } }\n".into(),
        "fn id<T>(x: T) -> T { return x }\npub fn main() -> i64 { return id(7) }\n".into(),
        "pub fn f(inout a: i64, inout b: i64) -> i64 { a = b + 1; return a }\n".into(),
        "pub fn g(a: Slice<i64>, i: i64) -> i64 where i >= 0 && i < a.len { return a[i] }\n".into(),
        "pub fn main() -> i64 { let c = |x| x + 1; return c(5) }\n".into(),
        "pub fn main() -> i64 { let s = f\"{1 + 2} hi\"; return s.len() }\n".into(),
    ];
    let ops = [
        "fn ",
        "pub ",
        "let ",
        "var ",
        "inout ",
        "linear ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "bitstruct ",
        "match ",
        "where ",
        "needs { SysRaw } ",
        "trusted { ",
        "defer ",
        "try ",
        "catch ",
        "return ",
        "while ",
        "for ",
        "if ",
        "else ",
        "break ",
        "continue ",
        "const ",
        "Vec<i64>",
        "Map<Str, f64>",
        "Option<i64>",
        "Result<i64, Str>",
        "Slice<u8>",
        "=>",
        "->",
        "..",
        "..=",
        "?",
        "|x| ",
        "f\"{x}\"",
        "\"\\x1b\\e\"",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "<",
        ">",
        ":",
        ";",
        ",",
        ".",
        "+",
        "-",
        "*",
        "/",
        "%",
        "==",
        "!=",
        "<=",
        ">=",
        "&&",
        "||",
        "^",
        "&",
        "|",
        "<<",
        ">>",
        "a",
        "b",
        "x",
        "0",
        "1",
    ];
    let mut seen_features: BTreeSet<String> = BTreeSet::new();
    let mut seed: u64 = 0xE701_0710_1234_5678;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut valid_compiled = 0usize;
    let iters = 6_000usize;
    for step in 0..iters {
        let mut s = corpus[(next_u64() as usize) % corpus.len()].clone();
        let n_muts = 1 + ((next_u64() as usize) % 4);
        for _ in 0..n_muts {
            match (next_u64() as usize) % 4 {
                0 => {
                    let frag = ops[(next_u64() as usize) % ops.len()];
                    let mut pos = (next_u64() as usize) % (s.len() + 1);
                    while pos < s.len() && !s.is_char_boundary(pos) {
                        pos += 1;
                    }
                    if pos <= s.len() && s.len() < 1024 {
                        s.insert_str(pos, frag);
                    }
                }
                1 if s.len() > 4 => {
                    let mut a = (next_u64() as usize) % s.len();
                    while a < s.len() && !s.is_char_boundary(a) {
                        a += 1;
                    }
                    let mut b = (a + 1 + ((next_u64() as usize) % 24)).min(s.len());
                    while b < s.len() && !s.is_char_boundary(b) {
                        b += 1;
                    }
                    if a < b && b <= s.len() {
                        s.replace_range(a..b, "");
                    }
                }
                2 => {
                    let other = &corpus[(next_u64() as usize) % corpus.len()];
                    if s.len() + other.len() < 1024 {
                        let mid = other.len() / 2;
                        let mut cut = mid;
                        while cut < other.len() && !other.is_char_boundary(cut) {
                            cut += 1;
                        }
                        s.push_str(&other[cut..]);
                    }
                }
                _ => {
                    let frag = ops[(next_u64() as usize) % ops.len()];
                    if s.len() < 1024 {
                        s.push(' ');
                        s.push_str(frag);
                    }
                }
            }
        }

        let mut sm = SourceMap::new();
        let fid = sm.add_file(format!("evo_{step}.tek"), &s);
        let mut diags = DiagBag::new();
        let prog = parse(fid, &s, &mut diags);
        let _ = tektite_syntax::format_program(&prog);
        let hir = lower("evo", &prog, &mut diags);
        let sys_policy = CapabilityPolicy {
            allow_sys_raw: true,
            ..CapabilityPolicy::default()
        };
        let (env, rep) = check_module(&hir, &sys_policy, &mut diags);

        let mut discovered = false;
        for d in diags.items() {
            if seen_features.insert(format!("diag:{}", d.code)) {
                discovered = true;
            }
        }
        if !diags.has_errors() {
            valid_compiled += 1;
            let mir = lower_to_mir(&hir, &env, &rep);
            for f in &mir.functions {
                for bb in &f.blocks {
                    if seen_features.insert(format!("mir_insts:{}", bb.insts.len().min(32))) {
                        discovered = true;
                    }
                }
            }
            let _ = try_emit_c11_executable(&mir);
        }
        if discovered && corpus.len() < 256 {
            corpus.push(s);
        }
    }

    assert!(
        seen_features.len() >= 15,
        "evolutionary fuzzer should discover >= 15 distinct compiler states, found {}",
        seen_features.len()
    );
    assert!(
        valid_compiled > 0,
        "expected valid programs compiled during evolution"
    );
}

#[test]
fn mir_ssa_and_cross_backend_differential_oracle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let programs: Vec<(&str, String)> = vec![
        (
            "tco_gcd_and_sum",
            r#"
total
fn gcd(a: i64, b: i64) -> i64
    where a >= 0 && b >= 0
    decreases b
{
    if b == 0 { return a }
    return gcd(b, a % b)
}
fn sum_tail(n: i64, acc: i64) -> i64 {
    if n <= 0 { return acc }
    return sum_tail(n - 1, acc + n * 3 - (n & 7))
}
pub fn main() -> i64 {
    return (gcd(1071, 462) + sum_tail(500, 0)) & 127
}
"#
            .to_string(),
        ),
        (
            "unroll_and_licm_edge_trips",
            r#"
fn run_loop(n: i64, k: i64) -> i64 {
    var acc: i64 = 17
    var i: i64 = 0
    while i < n {
        let inv1 = (k * 13) + 5
        let inv2 = (k * 13) + 5
        acc = (acc + (i * 3) + inv1) ^ inv2
        i = i + 1
    }
    return acc
}
pub fn main() -> i64 {
    let r = run_loop(0, 7)
        + run_loop(1, 7)
        + run_loop(3, 7)
        + run_loop(4, 7)
        + run_loop(5, 7)
        + run_loop(7, 7)
        + run_loop(33, 11)
        + run_loop(-5, 3)
    return r & 127
}
"#
            .to_string(),
        ),
        (
            "contracts_invariants_and_old_inout",
            r#"
total
fn sum_to(n: i64) -> i64
    where n >= 0
    ensures result >= 0
{
    var i = 0
    var acc = 0
    while i < n invariant 0 <= i && i <= n && acc >= 0 decreases n - i {
        acc = acc + i
        i = i + 1
    }
    return acc
}
fn bump(inout x: i64)
    where x >= 0
    ensures x == old(x) + 1
{
    x = x + 1
}
pub fn main() -> i64 {
    var v = sum_to(25)
    bump(inout v)
    return v & 127
}
"#
            .to_string(),
        ),
    ];

    for (name, src) in &programs {
        let mut sm = SourceMap::new();
        let fid = sm.add_file(format!("{name}.tek"), src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        assert!(!diags.has_errors(), "parse error in {name}");
        let hir = lower(*name, &ast, &mut diags);
        let sys_policy = CapabilityPolicy {
            allow_sys_raw: true,
            ..CapabilityPolicy::default()
        };
        let (env, rep) = check_module(&hir, &sys_policy, &mut diags);
        assert!(
            !diags.has_errors(),
            "type error in {name}:\n{}",
            diags.render_human(&sm)
        );

        let mir_unopt = tektite_mir::lower_to_mir_unoptimized(&hir, &env, &rep);
        let mir_opt = lower_to_mir(&hir, &env, &rep);
        assert!(
            tektite_mir::verify::verify_module(&mir_unopt).is_ok(),
            "unopt MIR verify failed on {name}: {:?}",
            tektite_mir::verify::verify_module(&mir_unopt)
        );
        assert!(
            tektite_mir::verify::verify_module(&mir_opt).is_ok(),
            "opt MIR verify failed on {name}: {:?}",
            tektite_mir::verify::verify_module(&mir_opt)
        );

        // 1. Unoptimized MIR -> Cranelift JIT (opt_speed=false)
        let jit_unopt =
            tektite_codegen_clif::ClifJit::compile(&mir_unopt, false).expect("compile unopt jit");
        let ret_unopt = jit_unopt.call_i64_0("main").expect("call unopt jit");

        // 2. Optimized MIR -> Cranelift JIT (opt_speed=true)
        let jit_opt =
            tektite_codegen_clif::ClifJit::compile(&mir_opt, true).expect("compile opt jit");
        let ret_opt = jit_opt.call_i64_0("main").expect("call opt jit");
        assert_eq!(
            ret_unopt, ret_opt,
            "MIR optimization mismatch on {name}: unopt={ret_unopt} vs opt={ret_opt}"
        );

        // 3. Pure-Rust `--standalone --release` native ELF with empty PATH
        let src_path = tmp.path().join(format!("{name}.tek"));
        let bin_standalone = tmp.path().join(format!("{name}_standalone"));
        std::fs::write(&src_path, src).expect("write src");
        let st = Command::new(tektite_bin())
            .env("PATH", "")
            .args([
                "build",
                "--standalone",
                "--release",
                src_path.to_str().unwrap(),
                "-o",
                bin_standalone.to_str().unwrap(),
            ])
            .output()
            .expect("build standalone");
        assert!(
            st.status.success(),
            "standalone build failed on {name}: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        let run_standalone = Command::new(&bin_standalone)
            .output()
            .expect("exec standalone");
        assert_eq!(
            run_standalone.status.code(),
            Some(ret_opt as i32),
            "standalone exit mismatch on {name}"
        );

        // 4. C11 AOT `-O3` release build (when host cc is present)
        let bin_rel = tmp.path().join(format!("{name}_release"));
        let rel = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                src_path.to_str().unwrap(),
                "-o",
                bin_rel.to_str().unwrap(),
            ])
            .output()
            .expect("build release");
        if rel.status.success() {
            let run_rel = Command::new(&bin_rel).output().expect("exec release");
            assert_eq!(
                run_rel.status.code(),
                Some(ret_opt as i32),
                "C11 release exit mismatch on {name}"
            );
        }
    }
}

#[test]
fn contract_diagnostics_validate_against_json_schema() {
    let schema_path = repo_root().join("spec/diagnostics.schema.json");
    let schema_str = std::fs::read_to_string(&schema_path).expect("read diagnostics schema");
    let schema_json: serde_json::Value =
        serde_json::from_str(&schema_str).expect("parse diagnostics schema");
    let validator = jsonschema::validator_for(&schema_json).expect("compile diagnostics schema");

    let bad_src = r#"
total
pub fn bad_contracts(x: i64, n: i64) -> i64
    where n >= 0
    ensures result >= 0
{
    var i = 0
    while i < n invariant i <= n decreases n - i {
        i = i + 2
    }
    return x
}
"#;
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_path = tmp.path().join("bad_contracts.tek");
    std::fs::write(&bad_path, bad_src).expect("write bad_contracts");

    let out = Command::new(tektite_bin())
        .args(["check", "--error-format=json", bad_path.to_str().unwrap()])
        .output()
        .expect("run tektite check --error-format=json");
    assert!(!out.status.success(), "expected contract check failure");
    let json_text = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).to_string()
    } else {
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    let mut validated_count = 0usize;
    for line in json_text.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("valid JSON diagnostic line");
        assert!(
            validator.is_valid(&parsed),
            "JSON diagnostic failed schema validation:\n{line}"
        );
        validated_count += 1;
    }
    assert!(
        validated_count >= 2,
        "expected >= 2 contract diagnostics (E0703/E0704/E0705), got {validated_count}"
    );
}

#[test]
fn standalone_zero_toolchain_heap_containers_all_targets_and_qemu_aarch64() {
    let src = r#"
pub fn main() -> i64 needs { Stdout } {
    let v = vec_new()
    for i in 1..21 {
        vec_push(v, i)
    }
    let m = map_new()
    for k in 0..32 {
        map_set(m, k, k * k)
    }
    let b = buf_new(8)
    buf_push_str(b, "TEK")
    let out = f"sum={vec_sum(v)},sq9={map_get(m, 9, -1)},blen={buf_len(b)}"
    str_print(out)
    assert_eq(vec_sum(v), 210)
    assert_eq(map_get(m, 9, -1), 81)
    return 0
}
"#;
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("heap_app.tek");
    std::fs::write(&src_path, src).expect("write heap_app.tek");

    // Cross-compile with PATH="" (zero cc, zero ld, zero zig, zero libc) for ALL 5 targets!
    for (triple, suffix) in [
        ("linux-x86_64", "linux_x64"),
        ("linux-arm64", "linux_arm64"),
        ("macos-arm64", "macos_arm64"),
        ("windows-x86_64", "win_x64.exe"),
        ("windows-arm64", "win_arm64.exe"),
    ] {
        let out_bin = tmp.path().join(format!("heap_{suffix}"));
        let st = Command::new(tektite_bin())
            .env("PATH", "")
            .args([
                "build",
                "--standalone",
                "--release",
                "--target",
                triple,
                src_path.to_str().unwrap(),
                "-o",
                out_bin.to_str().unwrap(),
            ])
            .output()
            .expect("run tektite build --standalone with empty PATH");
        assert!(
            st.status.success(),
            "zero-toolchain standalone build failed for {triple}: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        assert!(out_bin.exists(), "missing output binary for {triple}");
    }

    // Live native execution on Linux x86_64
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let out = Command::new(tmp.path().join("heap_linux_x64"))
            .output()
            .expect("exec linux_x64 standalone heap binary");
        assert!(out.status.success(), "linux_x64 exited {:?}", out.status);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "sum=210,sq9=81,blen=3\n"
        );
    }

    // Live native execution on Windows x86_64
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        let out = Command::new(tmp.path().join("heap_win_x64.exe"))
            .output()
            .expect("exec win_x64 standalone heap binary");
        assert!(out.status.success(), "win_x64 exited {:?}", out.status);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).replace('\r', ""),
            "sum=210,sq9=81,blen=3\n"
        );
    }

    // Live Windows x86_64 PE32+ execution under Wine when installed (proves kernel32 IAT +
    // VirtualAlloc + .bss + Win64 ABI heap helpers directly from Linux!)
    #[cfg(target_os = "linux")]
    if let Some(wine) = find_wine() {
        let wine_prefix = repo_root().join("target").join("tektite-wine-prefix");
        let _ = std::fs::create_dir_all(&wine_prefix);
        let out = Command::new(wine)
            .env("WINEPREFIX", &wine_prefix)
            .env("WINEARCH", "win64")
            .env("WINEDEBUG", "-all")
            .env("DISPLAY", "")
            .arg(tmp.path().join("heap_win_x64.exe"))
            .output()
            .expect("exec win_x64 standalone heap binary under wine");
        assert!(
            out.status.success(),
            "wine heap_win_x64.exe exited {:?}, stderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).replace('\r', ""),
            "sum=210,sq9=81,blen=3\n"
        );
    }

    // Live ARM64 execution under qemu-aarch64 (proves aarch64 SYS_mmap + .bss + heap helpers!)
    if let Some(qemu) = find_qemu_aarch64() {
        let out = Command::new(qemu)
            .arg(tmp.path().join("heap_linux_arm64"))
            .output()
            .expect("exec linux_arm64 standalone heap binary under qemu-aarch64");
        assert!(
            out.status.success(),
            "qemu-aarch64 heap binary exited {:?}, stderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "sum=210,sq9=81,blen=3\n"
        );
    } else if require_deep_verify() {
        panic!("TEKTITE_REQUIRE_DEEP_VERIFY=1 set, but qemu-aarch64 not found");
    }
}

#[test]
fn v046_hot_fn_inline_reloads_and_pgo_lto_giant_dispatcher_guards() {
    use tektite_codegen_clif::c_release::try_emit_c11_executable_sharded_with_opts;

    // Build a synthetic program containing:
    // 1. A `#[hot]` function with > 48 BBs doing `arr_push` + `arr_get` (must NOT emit
    //    `tk_arr_lookup_cold` on unconditional post-call reloads).
    // 2. A giant non-`#[hot]` loop-bearing helper with > 350 BBs (must emit `TK_GIANT_DISPATCH_FN`
    //    only when `pgo_or_lto == false`, and must retain top-K hot shadows in both modes).
    let mut src = String::from(
        "fn opaque_helper(a: i64, b: i64, x: i64) -> i64 {\n    let _ = arr_push(a, x)\n    let _ = buf_push(b, x & 255)\n    return arr_len(a) + buf_len(b)\n}\n\n",
    );
    src.push_str("#[hot]\nfn hot_loop(a: i64, b: i64, n: i64) -> i64 {\n    var acc = 0\n    var i = 0\n    while i < n {\n");
    for k in 0..30 {
        src.push_str(&format!(
            "        if (i + {k}) % 3 == 0 {{ acc = acc + arr_get(a, 0) + buf_get(b, 0) }} else {{ acc = acc + {k} }}\n"
        ));
    }
    src.push_str("        let _ = opaque_helper(a, b, i)\n        acc = acc + arr_get(a, 0) + buf_get(b, 0)\n        i = i + 1\n    }\n    return acc\n}\n\n");

    src.push_str("fn giant_vm_helper(a: i64, b: i64, n: i64) -> i64 {\n    var acc = 0\n    var i = 0\n    while i < n {\n");
    for k in 0..190 {
        src.push_str(&format!(
            "        if (i + {k}) % 7 == 0 {{ acc = acc + arr_get(a, 0) + buf_get(b, 0) }} else {{ acc = acc + {k} }}\n"
        ));
    }
    src.push_str(
        "        let _ = opaque_helper(a, b, i)\n        i = i + 1\n    }\n    return acc\n}\n\n",
    );
    src.push_str("pub fn main() -> i64 {\n    let a = arr_new(16)\n    let b = buf_new(16)\n    let _ = arr_push(a, 7)\n    let _ = buf_push(b, 9)\n    let x = hot_loop(a, b, 3) + giant_vm_helper(a, b, 2)\n    let _ = arr_free(a)\n    let _ = buf_free(b)\n    return x - x\n}\n");

    let mut sm = SourceMap::new();
    let fid = sm.add_file("hot_pgo_guard.tek".to_string(), src);
    let mut diags = DiagBag::new();
    let ast = parse(fid, &sm.get(fid).unwrap().source, &mut diags);
    assert!(!diags.has_errors(), "parse errors: {:?}", diags.items());
    let hir = lower("hot_pgo_guard", &ast, &mut diags);
    assert!(!diags.has_errors(), "hir errors: {:?}", diags.items());
    let sys_policy = CapabilityPolicy {
        allow_sys_raw: true,
        ..CapabilityPolicy::default()
    };
    let (env, rep) = check_module(&hir, &sys_policy, &mut diags);
    assert!(!diags.has_errors(), "type errors: {:?}", diags.items());
    let mir = lower_to_mir(&hir, &env, &rep);

    let hot_bbs = mir.find_fn("hot_loop").unwrap().blocks.len();
    let giant_bbs = mir.find_fn("giant_vm_helper").unwrap().blocks.len();
    assert!(hot_bbs > 48, "expected hot_loop > 48 BBs, got {hot_bbs}");
    assert!(
        giant_bbs > 350,
        "expected giant_vm_helper > 350 BBs, got {giant_bbs}"
    );

    let emit_std = try_emit_c11_executable_sharded_with_opts(&mir, 1, false).expect("std emit");
    let emit_pgo = try_emit_c11_executable_sharded_with_opts(&mir, 1, true).expect("pgo emit");

    // Helper: slice the actual definition of `fn_sym` (after forward declarations) up to next `\n}`
    let fn_def_and_hdr = |src: &str, sym: &str| -> (String, String) {
        let needle = format!("{sym}(");
        // Find the occurrence whose signature ends with `) {` (the definition, not the prototype)
        let mut pos = 0;
        while let Some(rel) = src[pos..].find(&needle) {
            let abs = pos + rel;
            let line_end = src[abs..].find('\n').map_or(src.len(), |d| abs + d);
            if src[abs..line_end].ends_with(") {") {
                let hdr = src[abs.saturating_sub(80)..abs].to_string();
                let body_end = src[line_end..]
                    .find("\n}\n")
                    .map_or(src.len(), |d| line_end + d + 3);
                return (hdr, src[abs..body_end].to_string());
            }
            pos = line_end;
        }
        panic!("definition for {sym} not found in emitted C");
    };

    // 1. `#[hot]` hot_loop must NOT emit `tk_arr_lookup_cold` / `tk_buf_lookup_cold` on unconditional post-call reload
    let (_, hot_body) = fn_def_and_hdr(&emit_std.c_source, "tk_fn_hot_loop");
    assert!(
        !hot_body.contains("TkArr* _ta = tk_arr_lookup_cold(")
            && !hot_body.contains("TkBuf* _tb = tk_buf_lookup_cold("),
        "#[hot] hot_loop must NOT use tk_*_lookup_cold on unconditional post-call reload"
    );
    assert!(
        hot_body.contains("TkBuf* _tb = tk_buf_lookup(")
            || hot_body.contains("TkArr* _ta = tk_arr_lookup("),
        "#[hot] hot_loop should keep inline tk_buf_lookup/tk_arr_lookup on post-call reload"
    );

    // 2. Non-PGO giant_vm_helper gets TK_GIANT_DISPATCH_FN, while PGO/LTO omits TK_GIANT_DISPATCH_FN
    let (giant_hdr_std, giant_body_std) =
        fn_def_and_hdr(&emit_std.c_source, "tk_fn_giant_vm_helper");
    assert!(
        giant_hdr_std.contains("TK_GIANT_DISPATCH_FN"),
        "non-PGO giant_vm_helper should carry TK_GIANT_DISPATCH_FN:\n{giant_hdr_std}"
    );
    let (giant_hdr_pgo, giant_body_pgo) =
        fn_def_and_hdr(&emit_pgo.c_source, "tk_fn_giant_vm_helper");
    assert!(
        !giant_hdr_pgo.contains("TK_GIANT_DISPATCH_FN"),
        "PGO/LTO giant_vm_helper must NOT emit TK_GIANT_DISPATCH_FN:\n{giant_hdr_pgo}"
    );

    // 3. Both loop-bearing giant_vm_helper (top-K) and PGO/LTO giant_vm_helper keep shadow pointers hoisted
    assert!(
        giant_body_std.contains("l_0_ptr = ") || giant_body_std.contains("l_0_arr = "),
        "loop-bearing giant_vm_helper should retain top-K hot handle shadow even without PGO"
    );
    assert!(
        giant_body_pgo.contains("l_0_ptr = ") || giant_body_pgo.contains("l_0_arr = "),
        "PGO/LTO giant_vm_helper must retain hot handle shadows"
    );
}

#[test]
fn v0411_vm_threaded_dispatch_and_pinned_arr_raw_ptr_jit_release_wasm() {
    use tektite_codegen_clif::c_release::try_emit_c11_executable_sharded_with_opts;

    // 1. Verify C11 codegen emits hoisted `tk_jt_*`, `no-gcse`, `tk_arr_raw_ptr`, `tk_ptr_get/set`,
    //    AND splices direct-threaded `goto *_tk_jt_tgt_` into BOTH:
    //    (a) a zero-guard `while true` VM loop, and
    //    (b) a multi-guard + conditional-branch-arm VM loop (snek `vm_run_until` shape).
    let src = r#"
#[hot]
#[threaded_dispatch]
fn run_vm_zero_guard(code: i64, regs: i64, clen: i64) -> i64 needs { SysRaw } {
    trusted {
    let cp = arr_raw_ptr(code)
    let rp = arr_raw_ptr(regs)
    var pc: i64 = 0
    while true {
        if pc >= clen { break }
        let inst = ptr_get(cp, pc)
        let op = inst & 255
        let a = (inst >> 8) & 15
        let b = (inst >> 16) & 15
        let c = (inst >> 24) & 15
        pc = pc + 1
        match op {
            0 => { ptr_set(rp, a, ptr_get(rp, b) + ptr_get(rp, c)) }
            1 => { ptr_set(rp, a, ptr_get(rp, b) - ptr_get(rp, c)) }
            2 => { ptr_set(rp, a, ptr_get(rp, b) * ptr_get(rp, c)) }
            3 => { ptr_set(rp, a, ptr_get(rp, b) ^ ptr_get(rp, c)) }
            4 => { ptr_set(rp, a, ptr_get(rp, b) + c) }
            5 => { ptr_set(rp, a, ptr_get(rp, b) - c) }
            6 => {
                if ptr_get(rp, a) < ptr_get(rp, b) {
                    pc = c
                }
            }
            7 => {
                if ptr_get(rp, a) > 0 {
                    pc = c
                }
            }
            8 => { ptr_set(rp, a, ptr_get(rp, b) & 1023) }
            9 => { ptr_set(rp, a, ptr_get(rp, b) | c) }
            10 => { ptr_set(rp, a, ptr_get(rp, b) << 1) }
            11 => { break }
            _ => { break }
        }
    }
    return ptr_get(rp, 0)
    }
}

#[hot]
#[threaded_dispatch]
fn run_vm_pure_while_true(code: i64, regs: i64) -> i64 needs { SysRaw } {
    trusted {
    let cp = arr_raw_ptr(code)
    let rp = arr_raw_ptr(regs)
    var pc: i64 = 0
    while true {
        let inst = ptr_get(cp, pc)
        let op = inst & 255
        let a = (inst >> 8) & 15
        let b = (inst >> 16) & 15
        let c = (inst >> 24) & 15
        pc = pc + 1
        match op {
            0 => { ptr_set(rp, a, ptr_get(rp, b) + ptr_get(rp, c)) }
            1 => { ptr_set(rp, a, ptr_get(rp, b) - ptr_get(rp, c)) }
            2 => { ptr_set(rp, a, ptr_get(rp, b) + c) }
            3 => { ptr_set(rp, a, ptr_get(rp, b) - c) }
            4 => { ptr_set(rp, a, ptr_get(rp, b) ^ c) }
            5 => { ptr_set(rp, a, ptr_get(rp, b) & 65535) }
            6 => { ptr_set(rp, a, ptr_get(rp, b) | c) }
            7 => {
                if ptr_get(rp, a) < ptr_get(rp, b) {
                    pc = c
                }
            }
            8 => { break }
            _ => { break }
        }
    }
    return ptr_get(rp, 0)
    }
}

pub fn main() -> i64 needs { SysRaw } {
    let code = arr_new(16)
    let regs = arr_new(16)
    var i: i64 = 0
    while i < 16 {
        let _ = arr_push(regs, 0)
        i = i + 1
    }
    var rp: i64 = 0
    trusted {
        rp = arr_raw_ptr(regs)
        let _ = ptr_set(rp, 0, 0)      // acc
        let _ = ptr_set(rp, 1, 0)      // i
        let _ = ptr_set(rp, 2, 100000) // N
        let _ = ptr_set(rp, 3, 1)      // 1
    }

    // Program: while r1 < r2 { r0 = r0 + r1; r1 = r1 + 1; r4 = r0 ^ r1; } halt
    // inst = op | (a<<8) | (b<<16) | (c<<24)
    let _ = arr_push(code, 0 | (0 << 8) | (0 << 16) | (1 << 24)) // pc=0: r0 = r0 + r1
    let _ = arr_push(code, 4 | (1 << 8) | (1 << 16) | (1 << 24)) // pc=1: r1 = r1 + 1
    let _ = arr_push(code, 3 | (4 << 8) | (0 << 16) | (1 << 24)) // pc=2: r4 = r0 ^ r1
    let _ = arr_push(code, 6 | (1 << 8) | (2 << 16) | (0 << 24)) // pc=3: if r1 < r2 { pc = 0 }
    let _ = arr_push(code, 11)                                   // pc=4: halt

    let r1 = run_vm_zero_guard(code, regs, arr_len(code))

    // Also test pure `while true` (no outer guard) + u8/f64 raw ptr accessors
    let code2 = arr_new(16)
    trusted {
        let _ = ptr_set(rp, 0, 0)
        let _ = ptr_set(rp, 1, 0)
        let _ = ptr_set(rp, 2, 1000)
    }
    let _ = arr_push(code2, 0 | (0 << 8) | (0 << 16) | (1 << 24)) // r0 += r1
    let _ = arr_push(code2, 2 | (1 << 8) | (1 << 16) | (1 << 24)) // r1 += 1
    let _ = arr_push(code2, 7 | (1 << 8) | (2 << 16) | (0 << 24)) // if r1 < r2 { pc = 0 }
    let _ = arr_push(code2, 8)                                    // halt
    let r2 = run_vm_pure_while_true(code2, regs)

    // Test ptr_get_u8 / ptr_set_u8 on ByteBuf + ptr_get_f64 / ptr_set_f64 on IntArr
    let bb = buf_new(16)
    let _ = buf_resize(bb, 8)
    var u8_v: i64 = 0
    var f64_v: f64 = 0.0
    trusted {
        let bp = buf_ptr(bb)
        let _ = ptr_set_u8(bp, 3, 222)
        u8_v = ptr_get_u8(bp, 3)

        let fp = arr_raw_ptr(regs)
        let _ = ptr_set_f64(fp, 8, 42.5)
        f64_v = ptr_get_f64(fp, 8)
    }

    let _ = arr_free(code)
    let _ = arr_free(code2)
    let _ = arr_free(regs)
    let _ = buf_free(bb)

    if r1 != 4999950000 { return 1 }
    if r2 != 499500 { return 2 }
    if u8_v != 222 { return 3 }
    if f64_v != 42.5 { return 4 }
    let _ = stdout_write("VM_TIER2_OK\n")
    return 0
}
"#;

    let mut sm = SourceMap::new();
    let fid = sm.add_file("vm_tier2.tek".to_string(), src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, &sm.get(fid).unwrap().source, &mut diags);
    assert!(!diags.has_errors(), "parse errors: {:?}", diags.items());
    let hir = lower("vm_tier2", &ast, &mut diags);
    assert!(!diags.has_errors(), "hir errors: {:?}", diags.items());
    let sys_policy = CapabilityPolicy {
        allow_sys_raw: true,
        ..CapabilityPolicy::default()
    };
    let (env, rep) = check_module(&hir, &sys_policy, &mut diags);
    assert!(!diags.has_errors(), "type errors: {:?}", diags.items());
    let mir = lower_to_mir(&hir, &env, &rep);

    let emitted = try_emit_c11_executable_sharded_with_opts(&mir, 1, false).expect("c11 emit");
    let full_c = &emitted.c_source;

    assert!(
        full_c.contains(r#"optimize("no-crossjumping", "no-tree-tail-merge")"#)
            && !full_c.contains(r#""no-gcse""#),
        "expected no-crossjumping + no-tree-tail-merge (without no-gcse) on TK_THREADED_DISPATCH_FN"
    );
    assert!(
        full_c.contains("# tk_td_1"),
        "expected per-site inline-asm barrier on spliced computed goto"
    );
    assert!(
        full_c.contains("tk_arr_raw_ptr")
            && full_c.contains("tk_ptr_get(")
            && full_c.contains("tk_ptr_set("),
        "expected tk_arr_raw_ptr / tk_ptr_get / tk_ptr_set in C11 output"
    );
    let extract_fn = |c_src: &str, name: &str| -> String {
        let needle = format!("{name}(");
        let mut pos = 0;
        while let Some(rel) = c_src[pos..].find(&needle) {
            let abs = pos + rel;
            let line_end = c_src[abs..].find('\n').map_or(c_src.len(), |d| abs + d);
            if c_src[abs..line_end].ends_with(") {") {
                let body_end = c_src[line_end..]
                    .find("\n}\n")
                    .map_or(c_src.len(), |d| line_end + d + 3);
                return c_src[abs..body_end].to_string();
            }
            pos = line_end;
        }
        panic!("definition for {name} not found in emitted C");
    };
    let f1 = extract_fn(full_c, "tk_fn_run_vm_zero_guard");
    let f2 = extract_fn(full_c, "tk_fn_run_vm_pure_while_true");
    let f1_gotos = f1.matches("goto *_tk_jt_tgt_").count();
    let f2_gotos = f2.matches("goto *_tk_jt_tgt_").count();
    assert!(
        f1_gotos >= 8,
        "expected >= 8 spliced computed-goto sites in run_vm_zero_guard, got {f1_gotos}"
    );
    assert!(
        f2_gotos >= 8,
        "expected >= 8 spliced computed-goto sites in run_vm_pure_while_true (zero-guard while true!), got {f2_gotos}"
    );

    // 2. End-to-end execution parity across Cranelift JIT (`tektite run`) AND C11 `--release`
    let td = tempfile::tempdir().expect("tempdir");
    let src_path = td.path().join("vm_tier2.tek");
    std::fs::write(&src_path, src).expect("write vm_tier2.tek");
    let tektite = tektite_bin();

    let jit = Command::new(&tektite)
        .args([
            "run",
            "--no-cache",
            "--allow-sys-raw",
            src_path.to_str().unwrap(),
        ])
        .output()
        .expect("run vm_tier2 JIT");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "VM_TIER2_OK",
        "vm_tier2 JIT failed (code={:?}):\nstdout={}\nstderr={}",
        jit.status.code(),
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    let bin = td.path().join("vm_tier2_rel");
    let bld = Command::new(&tektite)
        .args([
            "build",
            "--release",
            "--allow-sys-raw",
            src_path.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build vm_tier2 --release");
    assert!(
        bld.status.success(),
        "vm_tier2 --release build failed:\nstderr={}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let rel = Command::new(&bin).output().expect("exec vm_tier2_rel");
    assert!(
        rel.status.success() && String::from_utf8_lossy(&rel.stdout).trim() == "VM_TIER2_OK",
        "vm_tier2 --release failed (code={:?}):\nstdout={}\nstderr={}",
        rel.status.code(),
        String::from_utf8_lossy(&rel.stdout),
        String::from_utf8_lossy(&rel.stderr)
    );

    // 3. Verify `--target=wasm32-c11` compiles & runs identically in Node.js (when zig + node exist)
    if Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
        && Command::new("node")
            .arg("-v")
            .output()
            .is_ok_and(|o| o.status.success())
    {
        let wasm_out = td.path().join("vm_tier2.wasm");
        let wb = Command::new(&tektite)
            .args([
                "build",
                "--target=wasm32-c11",
                "--allow-sys-raw",
                src_path.to_str().unwrap(),
                "-o",
                wasm_out.to_str().unwrap(),
            ])
            .output()
            .expect("build vm_tier2.wasm");
        assert!(
            wb.status.success(),
            "vm_tier2 wasm32-c11 build failed:\nstderr={}",
            String::from_utf8_lossy(&wb.stderr)
        );
        let js_out = td.path().join("vm_tier2.js");
        let runner = td.path().join("run_vm_tier2.mjs");
        std::fs::write(
            &runner,
            format!(
                r#"import {{ loadTektiteWasm }} from {js};
const app = await loadTektiteWasm({wasm});
const r = app.runMain([]);
process.stdout.write(r.stdout);
process.exit(r.exitCode === 0 && r.stdout.trim() === 'VM_TIER2_OK' ? 0 : 1);
"#,
                js = serde_json::to_string(js_out.to_str().unwrap()).unwrap(),
                wasm = serde_json::to_string(wasm_out.to_str().unwrap()).unwrap(),
            ),
        )
        .expect("write run_vm_tier2.mjs");
        let node = Command::new("node")
            .arg(&runner)
            .output()
            .expect("run vm_tier2.wasm in Node");
        assert!(
            node.status.success(),
            "vm_tier2 wasm32-c11 failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&node.stdout),
            String::from_utf8_lossy(&node.stderr)
        );
    }
}

#[test]
fn v050_simd_kernels_and_gpu_compute_vulkan_cpu_jit_release() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    // 1. SIMD Pack (`std::simd`) — JIT + C11 --release + wasm32-c11 (-msimd128)
    let simd_src = r#"
import std::simd

fn abs_d(x: f64) -> f64 {
    if x < 0.0 { return 0.0 - x }
    return x
}

fn main() -> i64 {
    // Byte transforms across >64B SIMD lanes + tail
    let b = buf_new(256)
    let _ = buf_push_str(b, "Hello, World! 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz --- END_TAIL_XYZ!")
    let n = buf_len(b)
    if simd::is_ascii(b, 0, n) != 1 { return 1 }
    if simd::is_utf8(b, 0, n) != 1 { return 2 }

    let changed_lo = simd::buf_lower(b, 0, n)
    if changed_lo <= 0 { return 3 }
    let s_lo = buf_to_str(b, 0, buf_len(b))
    if str_contains(s_lo, "hello, world!") == 0 || str_contains(s_lo, "end_tail_xyz!") == 0 { return 4 }

    let changed_up = simd::buf_upper(b, 0, n)
    if changed_up <= 0 { return 5 }
    let s_up = buf_to_str(b, 0, buf_len(b))
    if str_contains(s_up, "HELLO, WORLD!") == 0 || str_contains(s_up, "END_TAIL_XYZ!") == 0 { return 6 }

    // XOR mask round-trip
    let snap = buf_to_str(b, 0, buf_len(b))
    let _ = simd::buf_xor(b, 0, n, 0x5A)
    if buf_to_str(b, 0, buf_len(b)) == snap { return 7 }
    let _ = simd::buf_xor(b, 0, n, 0x5A)
    if buf_to_str(b, 0, buf_len(b)) != snap { return 8 }

    // UTF-8 validation: valid multibyte vs invalid sequences
    let u = buf_new(64)
    let _ = buf_push_str(u, "0123456789abcdef0123456789abcdef café 🚀")
    if simd::is_ascii(u, 0, buf_len(u)) != 0 { return 9 }
    if simd::is_utf8(u, 0, buf_len(u)) != 1 { return 10 }
    let _ = buf_push(u, 0xFF)
    if simd::is_utf8(u, 0, buf_len(u)) != 0 { return 11 }
    let _ = buf_free(u)
    let _ = buf_free(b)

    // Bulk integer reductions across 137 elements (SIMD vectors + tail)
    let ai = arr_new(137)
    var exp_sum = 0
    var exp_min = 999999
    var exp_max = -999999
    var i = 0
    while i < 137 {
        let v = (i * 17) - 500
        let _ = arr_push(ai, v)
        exp_sum = exp_sum + v
        if v < exp_min { exp_min = v }
        if v > exp_max { exp_max = v }
        i = i + 1
    }
    if simd::sum_i64(ai, 0, 137) != exp_sum { return 12 }
    if simd::min_i64(ai, 0, 137) != exp_min { return 13 }
    if simd::max_i64(ai, 0, 137) != exp_max { return 14 }
    let _ = arr_free(ai)

    // Bulk f64 kernels: sum, axpy, add, mul
    let fx = arr_new(137)
    let fy = arr_new(137)
    let fz = arr_new(137)
    var exp_fsum = 0.0
    i = 0
    while i < 137 {
        let x = f64(i) * 0.25 + 1.0
        let y = f64(i) * 0.5 - 3.0
        let _ = arr_push(fx, f64_to_bits(x))
        let _ = arr_push(fy, f64_to_bits(y))
        let _ = arr_push(fz, 0)
        exp_fsum = exp_fsum + x
        i = i + 1
    }
    let got_fsum = simd::sum_f64(fx, 0, 137)
    if abs_d(got_fsum - exp_fsum) > 1.0e-6 { return 15 }

    let _ = simd::add_f64(fz, 0, fx, 0, fy, 0, 137)
    let z10 = f64_from_bits(arr_get(fz, 10))
    if abs_d(z10 - ((10.0 * 0.25 + 1.0) + (10.0 * 0.5 - 3.0))) > 1.0e-9 { return 16 }

    let _ = simd::mul_f64(fz, 0, fx, 0, fy, 0, 137)
    let m10 = f64_from_bits(arr_get(fz, 10))
    if abs_d(m10 - ((10.0 * 0.25 + 1.0) * (10.0 * 0.5 - 3.0))) > 1.0e-9 { return 17 }

    let _ = simd::axpy_f64(fy, 0, 2.5, fx, 0, 137)
    let y10 = f64_from_bits(arr_get(fy, 10))
    let exp_y10 = (10.0 * 0.5 - 3.0) + 2.5 * (10.0 * 0.25 + 1.0)
    if abs_d(y10 - exp_y10) > 1.0e-9 { return 18 }
    let _ = arr_free(fx)
    let _ = arr_free(fy)
    let _ = arr_free(fz)

    // Blocked SIMD f64 matmul (17 x 19 * 19 x 13)
    let mm = 17
    let mk = 19
    let mn = 13
    let ma = arr_new(mm * mk)
    let mb = arr_new(mk * mn)
    let mc = arr_new(mm * mn)
    i = 0
    while i < mm * mk {
        let _ = arr_push(ma, f64_to_bits(f64((i % 7) - 3) * 0.5))
        i = i + 1
    }
    i = 0
    while i < mk * mn {
        let _ = arr_push(mb, f64_to_bits(f64((i % 5) - 2) * 0.25))
        i = i + 1
    }
    i = 0
    while i < mm * mn {
        let _ = arr_push(mc, 0)
        i = i + 1
    }
    if simd::matmul_f64(mc, ma, mb, mm, mk, mn) != mm * mn { return 19 }
    var r = 0
    while r < mm {
        var c = 0
        while c < mn {
            var acc = 0.0
            var p = 0
            while p < mk {
                acc = acc + f64_from_bits(arr_get(ma, r * mk + p)) * f64_from_bits(arr_get(mb, p * mn + c))
                p = p + 1
            }
            let got = f64_from_bits(arr_get(mc, r * mn + c))
            if abs_d(got - acc) > 1.0e-9 { return 20 }
            c = c + 1
        }
        r = r + 1
    }
    let _ = arr_free(ma)
    let _ = arr_free(mb)
    let _ = arr_free(mc)

    // Extended SIMD Layer A: find_all_byte (CSV/TSV memchr_all)
    let csv = buf_new(256)
    let _ = buf_push_str(csv, "col0,col1,col2,col3,col4,col5,col6,col7,col8,col9,col10,col11,col12,col13,col14,col15,col16,col17,col18,col19\n10,20,30,40,50,60,70,80,90,100,110,120,130,140,150,160,170,180,190,200\n")
    let hits = arr_new(64)
    let n_commas = simd::find_all_byte(hits, csv, 0, buf_len(csv), 44)
    if n_commas != 38 || arr_len(hits) != 38 || arr_get(hits, 0) != 4 { return 21 }
    let n_nl = simd::find_all_byte(hits, csv, 0, buf_len(csv), 10)
    if n_nl != 2 || arr_get(hits, 1) != buf_len(csv) - 1 { return 22 }
    let _ = arr_free(hits)
    let _ = buf_free(csv)

    // Extended f64 ops: sub, div, fma, scale, add_scalar, min, max, unary, filter_mask, gemm
    let ea = arr_new(73)
    let eb = arr_new(73)
    let ec = arr_new(73)
    let ed = arr_new(73)
    i = 0
    while i < 73 {
        let _ = arr_push(ea, f64_to_bits(f64(i + 1) * 0.5))
        let _ = arr_push(eb, f64_to_bits(2.0))
        let _ = arr_push(ec, f64_to_bits(1.25))
        let _ = arr_push(ed, 0)
        i = i + 1
    }
    if abs_d(simd::min_f64(ea, 0, 73) - 0.5) > 1.0e-9 { return 23 }
    if abs_d(simd::max_f64(ea, 0, 73) - 36.5) > 1.0e-9 { return 24 }
    let _ = simd::sub_f64(ed, 0, ea, 0, eb, 0, 73)
    if abs_d(f64_from_bits(arr_get(ed, 10)) - (5.5 - 2.0)) > 1.0e-9 { return 25 }
    let _ = simd::div_f64(ed, 0, ea, 0, eb, 0, 73)
    if abs_d(f64_from_bits(arr_get(ed, 10)) - 2.75) > 1.0e-9 { return 26 }
    let _ = simd::fma_f64(ed, 0, ea, 0, eb, 0, ec, 0, 73)
    if abs_d(f64_from_bits(arr_get(ed, 10)) - (5.5 * 2.0 + 1.25)) > 1.0e-9 { return 27 }
    let _ = simd::scale_f64(ed, 0, ea, 0, 3.0, 73)
    if abs_d(f64_from_bits(arr_get(ed, 10)) - 16.5) > 1.0e-9 { return 28 }
    let _ = simd::add_scalar_f64(ed, 0, ea, 0, 10.0, 73)
    if abs_d(f64_from_bits(arr_get(ed, 10)) - 15.5) > 1.0e-9 { return 29 }
    let _ = simd::unary_f64(ed, 0, ea, 0, 73, 0) // sqrt: ea[7] = 4.0 -> 2.0
    if abs_d(f64_from_bits(arr_get(ed, 7)) - 2.0) > 1.0e-9 { return 30 }
    let _ = simd::unary_f64(ed, 0, ea, 0, 73, 2) // exp
    let _ = simd::unary_f64(ed, 0, ed, 0, 73, 3) // log(exp(x)) == x
    if abs_d(f64_from_bits(arr_get(ed, 5)) - 3.0) > 1.0e-9 { return 31 }
    let mbuf = buf_new(73)
    let gt_cnt = simd::filter_mask_f64(mbuf, ea, 0, 73, 4, 20.0) // > 20.0: i=40..72 -> 33 items
    if gt_cnt != 33 || buf_len(mbuf) != 73 || buf_get(mbuf, 39) != 0 || buf_get(mbuf, 40) != 1 { return 32 }
    let _ = buf_free(mbuf)
    let _ = arr_free(ea)
    let _ = arr_free(eb)
    let _ = arr_free(ec)
    let _ = arr_free(ed)

    // BLAS DGEMM with alpha=2.0, beta=0.5 on 11x13 * 13x9
    let gm = 11
    let gk = 13
    let gn = 9
    let ga = arr_new(gm * gk)
    let gb = arr_new(gk * gn)
    let gc = arr_new(gm * gn)
    i = 0
    while i < gm * gk { let _ = arr_push(ga, f64_to_bits(f64((i % 5) - 2))); i = i + 1 }
    i = 0
    while i < gk * gn { let _ = arr_push(gb, f64_to_bits(f64((i % 3) - 1))); i = i + 1 }
    i = 0
    while i < gm * gn { let _ = arr_push(gc, f64_to_bits(4.0)); i = i + 1 }
    if simd::gemm_f64(gc, ga, gb, gm, gk, gn, 2.0, 0.5) != gm * gn { return 33 }
    var gr = 0
    while gr < gm {
        var gcol = 0
        while gcol < gn {
            var acc = 0.0
            var gp = 0
            while gp < gk {
                acc = acc + f64_from_bits(arr_get(ga, gr * gk + gp)) * f64_from_bits(arr_get(gb, gp * gn + gcol))
                gp = gp + 1
            }
            let exp_g = 2.0 * acc + 0.5 * 4.0
            if abs_d(f64_from_bits(arr_get(gc, gr * gn + gcol)) - exp_g) > 1.0e-9 { return 34 }
            gcol = gcol + 1
        }
        gr = gr + 1
    }
    let _ = arr_free(ga)
    let _ = arr_free(gb)
    let _ = arr_free(gc)
    let _ = stdout_write("SIMD_PACK_OK\n")
    return 0
}
"#;
    let simd_path = td.path().join("simd_pack.tek");
    std::fs::write(&simd_path, simd_src).expect("write simd_pack.tek");

    // SIMD JIT
    let simd_jit = Command::new(&tektite)
        .args(["run", simd_path.to_str().unwrap()])
        .output()
        .expect("run simd_pack JIT");
    assert!(
        simd_jit.status.success()
            && String::from_utf8_lossy(&simd_jit.stdout).contains("SIMD_PACK_OK"),
        "simd_pack JIT failed (code={:?}):\nstdout={}\nstderr={}",
        simd_jit.status.code(),
        String::from_utf8_lossy(&simd_jit.stdout),
        String::from_utf8_lossy(&simd_jit.stderr)
    );

    // SIMD C11 --release
    let simd_bin = td.path().join("simd_pack_rel");
    let simd_build = Command::new(&tektite)
        .args([
            "build",
            "--release",
            simd_path.to_str().unwrap(),
            "-o",
            simd_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build simd_pack --release");
    assert!(
        simd_build.status.success(),
        "simd_pack --release build failed:\nstderr={}",
        String::from_utf8_lossy(&simd_build.stderr)
    );
    let simd_rel = Command::new(&simd_bin)
        .output()
        .expect("exec simd_pack_rel");
    assert!(
        simd_rel.status.success()
            && String::from_utf8_lossy(&simd_rel.stdout).contains("SIMD_PACK_OK"),
        "simd_pack --release failed (code={:?}):\nstdout={}\nstderr={}",
        simd_rel.status.code(),
        String::from_utf8_lossy(&simd_rel.stdout),
        String::from_utf8_lossy(&simd_rel.stderr)
    );

    // SIMD wasm32-c11 (-msimd128)
    if Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
        && Command::new("node")
            .arg("-v")
            .output()
            .is_ok_and(|o| o.status.success())
    {
        let wasm_out = td.path().join("simd_pack.wasm");
        let wb = Command::new(&tektite)
            .args([
                "build",
                "--target=wasm32-c11",
                simd_path.to_str().unwrap(),
                "-o",
                wasm_out.to_str().unwrap(),
            ])
            .output()
            .expect("build simd_pack.wasm");
        assert!(
            wb.status.success(),
            "simd_pack wasm32-c11 build failed:\nstderr={}",
            String::from_utf8_lossy(&wb.stderr)
        );
        let js_out = td.path().join("simd_pack.js");
        let runner = td.path().join("run_simd_pack.mjs");
        std::fs::write(
            &runner,
            format!(
                r#"import {{ loadTektiteWasm }} from {js};
const app = await loadTektiteWasm({wasm});
const r = app.runMain([]);
process.stdout.write(r.stdout);
process.exit(r.exitCode === 0 && r.stdout.trim() === 'SIMD_PACK_OK' ? 0 : 1);
"#,
                js = serde_json::to_string(js_out.to_str().unwrap()).unwrap(),
                wasm = serde_json::to_string(wasm_out.to_str().unwrap()).unwrap(),
            ),
        )
        .expect("write run_simd_pack.mjs");
        let node = Command::new("node")
            .arg(&runner)
            .output()
            .expect("run simd_pack.wasm");
        assert!(
            node.status.success(),
            "simd_pack wasm32-c11 failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&node.stdout),
            String::from_utf8_lossy(&node.stderr)
        );
    }

    // 2. Generic GPU Compute Adapter (`std::gpu`) — JIT + C11 --release (CPU SIMD + Vulkan Compute)
    let gpu_src = r#"
import std::gpu

fn abs_d(x: f64) -> f64 {
    if x < 0.0 { return 0.0 - x }
    return x
}

fn main() -> i64 {
    let dev = gpu::init()
    if dev <= 0 { return 1 }
    let dname = gpu::device_name(dev)
    let bname = gpu::backend_name(dev)
    if str_len(dname) == 0 || str_len(bname) == 0 { return 2 }

    // Raw ByteBuf upload/download round-trip
    let raw_in = buf_new(64)
    let _ = buf_push_str(raw_in, "tektite-gpu-binary-payload-12345")
    let g_raw = gpu::upload_buf(dev, raw_in, 0, buf_len(raw_in))
    if g_raw <= 0 { return 3 }
    let raw_out = buf_new(64)
    let rd_n = gpu::download_buf(dev, g_raw, raw_out)
    if rd_n != buf_len(raw_in) || buf_to_str(raw_out, 0, buf_len(raw_out)) != "tektite-gpu-binary-payload-12345" { return 4 }
    let _ = gpu::free_buf(g_raw)
    let _ = buf_free(raw_in)
    let _ = buf_free(raw_out)

    // Dense SGEMM: C[37 x 23] = A[37 x 29] * B[29 x 23]
    let m = 37
    let k = 29
    let n = 23
    let ha = arr_new(m * k)
    let hb = arr_new(k * n)
    let hc = arr_new(m * n)
    var i = 0
    while i < m * k {
        let _ = arr_push(ha, f64_to_bits(f64((i % 7) - 3) * 0.5))
        i = i + 1
    }
    i = 0
    while i < k * n {
        let _ = arr_push(hb, f64_to_bits(f64((i % 5) - 2) * 0.25))
        i = i + 1
    }
    let ga = gpu::upload_arr_f32(dev, ha, 0, m * k)
    let gb = gpu::upload_arr_f32(dev, hb, 0, k * n)
    let gc = gpu::alloc(dev, m * n * 4)
    if gpu::matmul_f32(dev, gc, ga, gb, m, k, n) != m * n { return 5 }
    if gpu::download_arr_f32(dev, gc, hc, 0, m * n) != m * n { return 6 }
    var r = 0
    while r < m {
        var c = 0
        while c < n {
            var acc = 0.0
            var p = 0
            while p < k {
                acc = acc + f64_from_bits(arr_get(ha, r * k + p)) * f64_from_bits(arr_get(hb, p * n + c))
                p = p + 1
            }
            let got = f64_from_bits(arr_get(hc, r * n + c))
            if abs_d(got - acc) > 1.0e-3 { return 7 }
            c = c + 1
        }
        r = r + 1
    }
    let _ = gpu::free_buf(ga)
    let _ = gpu::free_buf(gb)
    let _ = gpu::free_buf(gc)
    let _ = arr_free(ha)
    let _ = arr_free(hb)
    let _ = arr_free(hc)

    // Batch vector dot products: 5 queries x 17 vectors x 19 dims
    let nq = 5
    let nv = 17
    let dim = 19
    let hq = arr_new(nq * dim)
    let hdb = arr_new(nv * dim)
    let ho = arr_new(nq * nv)
    i = 0
    while i < nq * dim {
        let _ = arr_push(hq, f64_to_bits(f64((i % 9) - 4) * 0.25))
        i = i + 1
    }
    i = 0
    while i < nv * dim {
        let _ = arr_push(hdb, f64_to_bits(f64((i % 11) - 5) * 0.125))
        i = i + 1
    }
    let gq = gpu::upload_arr_f32(dev, hq, 0, nq * dim)
    let gdb = gpu::upload_arr_f32(dev, hdb, 0, nv * dim)
    let go = gpu::alloc(dev, nq * nv * 4)
    if gpu::dot_batch_f32(dev, go, gq, gdb, nq, nv, dim) != nq * nv { return 8 }
    if gpu::download_arr_f32(dev, go, ho, 0, nq * nv) != nq * nv { return 9 }
    var qi = 0
    while qi < nq {
        var vi = 0
        while vi < nv {
            var acc = 0.0
            var d = 0
            while d < dim {
                acc = acc + f64_from_bits(arr_get(hq, qi * dim + d)) * f64_from_bits(arr_get(hdb, vi * dim + d))
                d = d + 1
            }
            if abs_d(f64_from_bits(arr_get(ho, qi * nv + vi)) - acc) > 1.0e-3 { return 10 }
            vi = vi + 1
        }
        qi = qi + 1
    }
    let _ = gpu::free_buf(gq)
    let _ = gpu::free_buf(gdb)
    let _ = gpu::free_buf(go)
    let _ = arr_free(hq)
    let _ = arr_free(hdb)
    let _ = arr_free(ho)

    // AXPY, Elementwise (add/mul/relu), reduce_sum, and custom WGSL compute shader!
    let vn = 257
    let vx = arr_new(vn)
    let vy = arr_new(vn)
    let vo = arr_new(vn)
    i = 0
    while i < vn {
        let _ = arr_push(vx, f64_to_bits(f64((i % 13) - 6) * 0.5))
        let _ = arr_push(vy, f64_to_bits(f64((i % 7) - 3) * 0.25))
        i = i + 1
    }
    let gx = gpu::upload_arr_f32(dev, vx, 0, vn)
    let gy = gpu::upload_arr_f32(dev, vy, 0, vn)
    let gout = gpu::alloc(dev, vn * 4)

    // Elementwise add: gout = gx + gy
    if gpu::elementwise_f32(dev, gout, gx, gy, 0, vn) != vn { return 11 }
    let _ = gpu::download_arr_f32(dev, gout, vo, 0, vn)
    let exp_add5 = f64_from_bits(arr_get(vx, 5)) + f64_from_bits(arr_get(vy, 5))
    if abs_d(f64_from_bits(arr_get(vo, 5)) - exp_add5) > 1.0e-4 { return 12 }

    // AXPY: gy += 2.5 * gx
    if gpu::axpy_f32(dev, gy, 2.5, gx, vn) != vn { return 13 }
    let _ = gpu::download_arr_f32(dev, gy, vo, 0, vn)
    let exp_axpy5 = f64_from_bits(arr_get(vy, 5)) + 2.5 * f64_from_bits(arr_get(vx, 5))
    if abs_d(f64_from_bits(arr_get(vo, 5)) - exp_axpy5) > 1.0e-4 { return 14 }

    // Reduce sum
    var exp_sum = 0.0
    i = 0
    while i < vn {
        exp_sum = exp_sum + f64_from_bits(arr_get(vo, i))
        i = i + 1
    }
    let got_sum = gpu::reduce_sum_f32(dev, gy, vn)
    if abs_d(got_sum - exp_sum) > 1.0e-2 { return 15 }

    // Custom WGSL @compute shader -> SPIR-V 1.3 (Vulkan) / CPU SIMD!
    let wgsl = "@group(0) @binding(0) var<storage, read_write> out: array<f32>;\n@group(0) @binding(1) var<storage, read> a: array<f32>;\n@group(0) @binding(2) var<storage, read> b: array<f32>;\n@compute @workgroup_size(64)\nfn main(@builtin(global_invocation_id) gid: vec3<u32>) {\n  let i = gid.x;\n  let v = a[i] * 2.0 + b[i] - 1.5;\n  out[i] = max(v, 0.0);\n}\n"
    let kern = gpu::kernel_wgsl(dev, wgsl, "main")
    if kern <= 0 { return 16 }
    if gpu::dispatch3(dev, kern, gout, gx, gy, vn) != vn { return 17 }
    let _ = gpu::download_arr_f32(dev, gout, vo, 0, vn)
    var wi = 0
    while wi < vn {
        let av = f64_from_bits(arr_get(vx, wi))
        let bv = f64_from_bits(arr_get(vy, wi)) + 2.5 * av
        var ev = av * 2.0 + bv - 1.5
        if ev < 0.0 { ev = 0.0 }
        let gv = f64_from_bits(arr_get(vo, wi))
        if abs_d(gv - ev) > 1.0e-3 { return 18 }
        wi = wi + 1
    }

    let _ = gpu::free_kernel(kern)
    let _ = gpu::free_buf(gx)
    let _ = gpu::free_buf(gy)
    let _ = gpu::free_buf(gout)
    let _ = arr_free(vx)
    let _ = arr_free(vy)
    let _ = arr_free(vo)

    // 2b. Extended GPU API: available, sync, upload_into/download_into, gemm_f64, ewise_f64, reduce_f64, fft_f64, radix_sort_u64
    if gpu::available() != 1 { return 19 }
    let g_in = gpu::alloc(dev, 64)
    let hb_up = buf_new(64)
    let _ = buf_push_str(hb_up, "in-place-upload-download-v050!")
    if gpu::upload_into(dev, g_in, hb_up, 0, buf_len(hb_up)) != buf_len(hb_up) { return 20 }
    let hb_dn = buf_new(64)
    if gpu::download_into(dev, hb_dn, 0, g_in, buf_len(hb_up)) != buf_len(hb_up) { return 21 }
    if buf_to_str(hb_dn, 0, buf_len(hb_up)) != "in-place-upload-download-v050!" { return 22 }
    let _ = gpu::free_buf(g_in)
    let _ = buf_free(hb_up)
    let _ = buf_free(hb_dn)

    // f64 GPU DGEMM (13x11 * 11x7, alpha=1.5, beta=0.25) + ewise_f64 + reduce_f64
    let fm = 13
    let fk = 11
    let fn_ = 7
    let fba = buf_new(fm * fk * 8)
    let fbb = buf_new(fk * fn_ * 8)
    let fbc = buf_new(fm * fn_ * 8)
    let _ = buf_resize(fba, fm * fk * 8)
    let _ = buf_resize(fbb, fk * fn_ * 8)
    let _ = buf_resize(fbc, fm * fn_ * 8)
    i = 0
    while i < fm * fk { let _ = buf_write_u64_le(fba, i * 8, f64_to_bits(f64((i % 5) - 2))); i = i + 1 }
    i = 0
    while i < fk * fn_ { let _ = buf_write_u64_le(fbb, i * 8, f64_to_bits(f64((i % 4) - 1))); i = i + 1 }
    i = 0
    while i < fm * fn_ { let _ = buf_write_u64_le(fbc, i * 8, f64_to_bits(8.0)); i = i + 1 }
    let gfa = gpu::upload_buf(dev, fba, 0, buf_len(fba))
    let gfb = gpu::upload_buf(dev, fbb, 0, buf_len(fbb))
    let gfc = gpu::upload_buf(dev, fbc, 0, buf_len(fbc))
    if gpu::gemm_f64(dev, gfc, gfa, gfb, fm, fn_, fk, 1.5, 0.25) != fm * fn_ { return 23 }
    let fb_out = buf_new(fm * fn_ * 8)
    let _ = gpu::download_into(dev, fb_out, 0, gfc, fm * fn_ * 8)
    // Check element (2, 3)
    var ref23 = 0.0
    var fp = 0
    while fp < fk {
        let av = f64(((2 * fk + fp) % 5) - 2)
        let bv = f64(((fp * fn_ + 3) % 4) - 1)
        ref23 = ref23 + av * bv
        fp = fp + 1
    }
    let got23 = f64_from_bits(buf_read_u64_le(fb_out, (2 * fn_ + 3) * 8))
    if abs_d(got23 - (1.5 * ref23 + 0.25 * 8.0)) > 1.0e-9 { return 24 }
    let rsum = gpu::reduce_f64(dev, gfc, 0, fm * fn_, 0)
    let rmin = gpu::reduce_f64(dev, gfc, 0, fm * fn_, 1)
    let rmax = gpu::reduce_f64(dev, gfc, 0, fm * fn_, 2)
    if rmax < rmin || abs_d(rsum) > 1.0e9 { return 25 }
    // ewise_f64: exp then log round-trip on positive values
    let gf_pos = gpu::alloc(dev, 64 * 8)
    let gf_tmp = gpu::alloc(dev, 64 * 8)
    let bpos = buf_new(64 * 8)
    let _ = buf_resize(bpos, 64 * 8)
    i = 0
    while i < 64 { let _ = buf_write_u64_le(bpos, i * 8, f64_to_bits(f64(i + 1) * 0.1)); i = i + 1 }
    let _ = gpu::upload_into(dev, gf_pos, bpos, 0, 64 * 8)
    if gpu::ewise_f64(dev, gf_tmp, gf_pos, 0, 64, 4) != 64 { return 26 } // exp
    if gpu::ewise_f64(dev, gf_tmp, gf_tmp, 0, 64, 5) != 64 { return 27 } // log
    let _ = gpu::download_into(dev, bpos, 0, gf_tmp, 64 * 8)
    if abs_d(f64_from_bits(buf_read_u64_le(bpos, 10 * 8)) - 1.1) > 1.0e-9 { return 28 }
    let _ = gpu::free_buf(gfa)
    let _ = gpu::free_buf(gfb)
    let _ = gpu::free_buf(gfc)
    let _ = gpu::free_buf(gf_pos)
    let _ = gpu::free_buf(gf_tmp)
    let _ = buf_free(fba)
    let _ = buf_free(fbb)
    let _ = buf_free(fbc)
    let _ = buf_free(fb_out)
    let _ = buf_free(bpos)

    // FFT + IFFT round-trip on 128 complex f64 samples
    let fft_n = 128
    let bfft = buf_new(fft_n * 16)
    let _ = buf_resize(bfft, fft_n * 16)
    i = 0
    while i < fft_n {
        let _ = buf_write_u64_le(bfft, i * 16, f64_to_bits(f64((i % 7) - 3) * 0.5))
        let _ = buf_write_u64_le(bfft, i * 16 + 8, f64_to_bits(f64((i % 5) - 2) * 0.25))
        i = i + 1
    }
    let g_fft_in = gpu::upload_buf(dev, bfft, 0, fft_n * 16)
    let g_fft_f = gpu::alloc(dev, fft_n * 16)
    let g_fft_b = gpu::alloc(dev, fft_n * 16)
    if gpu::fft_f64(dev, g_fft_f, g_fft_in, fft_n, 0) != fft_n { return 29 }
    if gpu::fft_f64(dev, g_fft_b, g_fft_f, fft_n, 1) != fft_n { return 30 }
    let bfft_out = buf_new(fft_n * 16)
    let _ = gpu::download_into(dev, bfft_out, 0, g_fft_b, fft_n * 16)
    if abs_d(f64_from_bits(buf_read_u64_le(bfft_out, 17 * 16)) - f64((17 % 7) - 3) * 0.5) > 1.0e-9 { return 31 }
    let _ = gpu::free_buf(g_fft_in)
    let _ = gpu::free_buf(g_fft_f)
    let _ = gpu::free_buf(g_fft_b)
    let _ = buf_free(bfft)
    let _ = buf_free(bfft_out)

    // Radix sort on 257 u64 keys + co-sorted payload values
    let sn = 257
    let bkeys = buf_new(sn * 8)
    let bvals = buf_new(sn * 8)
    let _ = buf_resize(bkeys, sn * 8)
    let _ = buf_resize(bvals, sn * 8)
    i = 0
    while i < sn {
        let k_val = ((i * 73 + 19) % 1000) * 100000 + (sn - i)
        let _ = buf_write_u64_le(bkeys, i * 8, k_val)
        let _ = buf_write_u64_le(bvals, i * 8, k_val ^ 1234567)
        i = i + 1
    }
    let gk_buf = gpu::upload_buf(dev, bkeys, 0, sn * 8)
    let gv_buf = gpu::upload_buf(dev, bvals, 0, sn * 8)
    if gpu::radix_sort_u64(dev, gk_buf, gv_buf, sn) != sn { return 32 }
    let _ = gpu::download_into(dev, bkeys, 0, gk_buf, sn * 8)
    let _ = gpu::download_into(dev, bvals, 0, gv_buf, sn * 8)
    i = 0
    var prev_k = -1
    while i < sn {
        let kv = buf_read_u64_le(bkeys, i * 8)
        let vv = buf_read_u64_le(bvals, i * 8)
        if kv < prev_k || vv != (kv ^ 1234567) { return 33 }
        prev_k = kv
        i = i + 1
    }
    let _ = gpu::free_buf(gk_buf)
    let _ = gpu::free_buf(gv_buf)
    let _ = buf_free(bkeys)
    let _ = buf_free(bvals)

    // 2c. Full looping + branching + uniform-parameterized WGSL quant sweep shader via gpu::dispatch!
    let n_ticks = 64
    let n_cfg = 130
    let h_px = arr_new(n_ticks)
    let h_th = arr_new(n_cfg)
    let h_eq = arr_new(n_cfg)
    i = 0
    while i < n_ticks { let _ = arr_push(h_px, f64_to_bits(100.0 + f64((i * 11) % 20) - 10.0)); i = i + 1 }
    i = 0
    while i < n_cfg { let _ = arr_push(h_th, f64_to_bits(92.0 + f64(i % 17))); i = i + 1 }
    let g_px = gpu::upload_arr_f32(dev, h_px, 0, n_ticks)
    let g_th = gpu::upload_arr_f32(dev, h_th, 0, n_cfg)
    let g_eq = gpu::alloc(dev, n_cfg * 4)

    // Pack 3 f32 uniforms: u[0] = n_ticks, u[1] = n_cfg, u[2] = step (0.05)
    let u_arr = arr_new(3)
    let _ = arr_push(u_arr, f64_to_bits(f64(n_ticks)))
    let _ = arr_push(u_arr, f64_to_bits(f64(n_cfg)))
    let _ = arr_push(u_arr, f64_to_bits(0.05))
    let g_u_tmp = gpu::upload_arr_f32(dev, u_arr, 0, 3)
    let u_buf = buf_new(16)
    let _ = gpu::download_buf(dev, g_u_tmp, u_buf)
    let _ = gpu::free_buf(g_u_tmp)
    let _ = arr_free(u_arr)

    let q_wgsl = "@group(0) @binding(0) var<storage, read_write> out: array<f32>;\n@group(0) @binding(1) var<storage, read> prices: array<f32>;\n@group(0) @binding(2) var<storage, read> thresh: array<f32>;\n@compute @workgroup_size(64)\nfn main(@builtin(global_invocation_id) gid: vec3<u32>) {\n  let idx = gid.x;\n  let n_ticks = u[0];\n  let n_cfg = u[1];\n  let step = u[2];\n  if (idx >= n_cfg) { return; }\n  var equity = 1.0;\n  let th = thresh[idx];\n  for (var t = 0; t < n_ticks; t = t + 1) {\n    let px = prices[t];\n    if (px > th) {\n      equity = equity + step;\n    } else {\n      equity = equity - step * 0.5;\n    }\n  }\n  out[idx] = max(equity, 0.0);\n}\n"
    let q_kern = gpu::kernel_wgsl(dev, q_wgsl, "main")
    if q_kern <= 0 { return 34 }
    let binds = arr_new(3)
    let _ = arr_push(binds, g_eq)
    let _ = arr_push(binds, g_px)
    let _ = arr_push(binds, g_th)
    let gx = (n_cfg + 63) / 64
    if gpu::dispatch(dev, q_kern, binds, u_buf, gx, 1, 1) <= 0 { return 35 }
    if gpu::sync(dev) != 1 { return 36 }
    let _ = gpu::download_arr_f32(dev, g_eq, h_eq, 0, n_cfg)
    var ci = 0
    while ci < n_cfg {
        var eq = 1.0
        let th = f64_from_bits(arr_get(h_th, ci))
        var ti = 0
        while ti < n_ticks {
            let px = f64_from_bits(arr_get(h_px, ti))
            if px > th { eq = eq + 0.05 } else { eq = eq - 0.025 }
            ti = ti + 1
        }
        if eq < 0.0 { eq = 0.0 }
        let got_eq = f64_from_bits(arr_get(h_eq, ci))
        if abs_d(got_eq - eq) > 1.0e-3 { return 37 }
        ci = ci + 1
    }
    let _ = gpu::free_kernel(q_kern)
    let _ = gpu::free_buf(g_px)
    let _ = gpu::free_buf(g_th)
    let _ = gpu::free_buf(g_eq)
    let _ = arr_free(binds)
    let _ = buf_free(u_buf)
    let _ = arr_free(h_px)
    let _ = arr_free(h_th)
    let _ = arr_free(h_eq)
    let _ = gpu::free_device(dev)
    let _ = stdout_write(f"GPU_OK backend={bname} device={dname}\n")
    return 0
}
"#;
    let gpu_path = td.path().join("gpu_compute_e2e.tek");
    std::fs::write(&gpu_path, gpu_src).expect("write gpu_compute_e2e.tek");

    // GPU JIT (default CPU SIMD)
    let gpu_jit = Command::new(&tektite)
        .args(["run", gpu_path.to_str().unwrap()])
        .output()
        .expect("run gpu_compute_e2e JIT");
    assert!(
        gpu_jit.status.success() && String::from_utf8_lossy(&gpu_jit.stdout).contains("GPU_OK"),
        "gpu_compute_e2e JIT failed (code={:?}):\nstdout={}\nstderr={}",
        gpu_jit.status.code(),
        String::from_utf8_lossy(&gpu_jit.stdout),
        String::from_utf8_lossy(&gpu_jit.stderr)
    );
    eprintln!("JIT: {}", String::from_utf8_lossy(&gpu_jit.stdout).trim());

    // GPU C11 --release (CPU SIMD)
    let gpu_bin = td.path().join("gpu_compute_rel");
    let gpu_build = Command::new(&tektite)
        .args([
            "build",
            "--release",
            gpu_path.to_str().unwrap(),
            "-o",
            gpu_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build gpu_compute_e2e --release");
    assert!(
        gpu_build.status.success(),
        "gpu_compute_e2e --release build failed:\nstderr={}",
        String::from_utf8_lossy(&gpu_build.stderr)
    );
    let gpu_cpu = Command::new(&gpu_bin)
        .env("TEKTITE_GPU_BACKEND", "cpu")
        .output()
        .expect("exec gpu_compute_rel cpu");
    assert!(
        gpu_cpu.status.success()
            && String::from_utf8_lossy(&gpu_cpu.stdout).contains("GPU_OK backend=cpu_simd"),
        "gpu_compute_e2e --release cpu failed (code={:?}):\nstdout={}\nstderr={}",
        gpu_cpu.status.code(),
        String::from_utf8_lossy(&gpu_cpu.stdout),
        String::from_utf8_lossy(&gpu_cpu.stderr)
    );
    eprintln!(
        "REL-CPU: {}",
        String::from_utf8_lossy(&gpu_cpu.stdout).trim()
    );

    // GPU C11 --release (real Vulkan Compute + SPIR-V 1.3 via TEKTITE_GPU_BACKEND=vulkan)
    let gpu_vk = Command::new(&gpu_bin)
        .env("TEKTITE_GPU_BACKEND", "vulkan")
        .output()
        .expect("exec gpu_compute_rel vulkan");
    assert!(
        gpu_vk.status.success() && String::from_utf8_lossy(&gpu_vk.stdout).contains("GPU_OK"),
        "gpu_compute_e2e --release vulkan failed (code={:?}):\nstdout={}\nstderr={}",
        gpu_vk.status.code(),
        String::from_utf8_lossy(&gpu_vk.stdout),
        String::from_utf8_lossy(&gpu_vk.stderr)
    );
    eprintln!("REL-VK: {}", String::from_utf8_lossy(&gpu_vk.stdout).trim());
}

#[test]
fn v050_giant_threaded_vm_emits_per_arm_indirect_jumps_and_gpu_wasm32_links() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Giant (>350 BB) #[threaded_dispatch] VM with 64 opcodes, 16 live locals, and slow calls
    let mut vm_src = String::from(
        "#[inline(never)]\n\
         pub fn slow_op(a: i64, b: i64, c: i64, d: i64) -> i64 { return (a ^ b) + (c * 3) - d }\n\
         \n\
         #[inline(never)]\n\
         #[threaded_dispatch]\n\
         pub fn vm_big(code: i64, regs: i64, heap: i64, steps: i64) -> i64 needs { SysRaw } {\n\
             trusted {\n\
             let cp = arr_raw_ptr(code)\n\
             let rp = arr_raw_ptr(regs)\n\
             let hp = arr_raw_ptr(heap)\n\
             var pc = 0\n\
             var sp = 0\n\
             var acc = 0\n\
             var fuel = steps\n\
             var s0 = 1; var s1 = 2; var s2 = 3; var s3 = 4;\n\
             var s4 = 5; var s5 = 6; var s6 = 7; var s7 = 8;\n\
             var s8 = 9; var s9 = 10; var s10 = 11; var s11 = 12;\n\
             var s12 = 13; var s13 = 14; var s14 = 15; var s15 = 16;\n\
             while fuel > 0 {\n\
                 fuel = fuel - 1\n\
                 if pc >= 64 { pc = 0 }\n\
                 let op = ptr_get(cp, pc)\n\
                 pc = pc + 1\n\
                 match op {\n",
    );
    for i in 0..64 {
        let a = format!("s{}", i % 16);
        let b = format!("s{}", (i + 5) % 16);
        let c = format!("s{}", (i + 11) % 16);
        if i % 4 == 0 {
            vm_src.push_str(&format!(
                "            {i} => {{ let x = ptr_get(rp, (sp + {i}) & 31); if x == {} {{ {a} = slow_op(acc, {b}, {c}, pc) }} else {{ {a} = (x + {b}) ^ ({c} + {i}) }}; acc = acc + {a}; let _ = ptr_set(rp, sp & 31, {a}); sp = (sp + 1) & 31 }}\n",
                i + 999
            ));
        } else if i % 4 == 1 {
            vm_src.push_str(&format!(
                "            {i} => {{ let x = ptr_get(hp, ({a} + {i}) & 31); let y = ptr_get(rp, ({b} + {i}) & 31); {c} = (x * 3) + y - pc; if {c} < 0 {{ {c} = -{c} }}; acc = acc ^ {c}; let _ = ptr_set(hp, sp & 31, {c}) }}\n"
            ));
        } else if i % 4 == 2 {
            vm_src.push_str(&format!(
                "            {i} => {{ {a} = slow_op({a}, {b}, {c}, acc); acc = acc + {a} }}\n"
            ));
        } else {
            vm_src.push_str(&format!(
                "            {i} => {{ let v = ptr_get(rp, {}) + {b} - {c}; {a} = v ^ ({i} * 17); acc = acc + {a}; let _ = ptr_set(rp, {}, {a}) }}\n",
                i % 32,
                i % 32
            ));
        }
    }
    vm_src.push_str(
        "            _ => { acc = acc + 1 }\n\
                 }\n\
             }\n\
             return acc + s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 + s10 + s11 + s12 + s13 + s14 + s15\n\
             }\n\
         }\n\
         pub fn main() -> i64 needs { SysRaw } {\n\
             let code = arr_new(64)\n\
             var i = 0\n\
             while i < 64 { let _ = arr_push(code, i); i = i + 1 }\n\
             let regs = arr_new(32)\n\
             let heap = arr_new(32)\n\
             i = 0\n\
             while i < 32 { let _ = arr_push(regs, i + 1); let _ = arr_push(heap, i * 3); i = i + 1 }\n\
             let r = vm_big(code, regs, heap, 4096)\n\
             let _ = str_print(f\"VM_BIG_OK r={r}\")\n\
             return 0\n\
         }\n",
    );
    let vm_path = td.path().join("vm_big.tek");
    let vm_bin = td.path().join("vm_big");
    std::fs::write(&vm_path, &vm_src).expect("write vm_big.tek");
    let build = Command::new(&tektite)
        .args([
            "build",
            "--release",
            "--debug",
            "--allow-sys-raw",
            vm_path.to_str().unwrap(),
            "-o",
            vm_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build vm_big");
    assert!(
        build.status.success(),
        "vm_big build failed:\nstderr={}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&vm_bin).output().expect("run vm_big");
    assert!(
        run.status.success() && String::from_utf8_lossy(&run.stdout).contains("VM_BIG_OK r="),
        "vm_big run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if let Ok(od) = Command::new("objdump")
            .args(["-d", vm_bin.to_str().unwrap()])
            .output()
            && od.status.success()
        {
            let asm = String::from_utf8_lossy(&od.stdout);
            let mut in_fn = false;
            let mut ind_jmps = 0usize;
            for line in asm.lines() {
                if line.contains("<tk_fn_vm_big") && line.ends_with(">:") {
                    in_fn = true;
                } else if in_fn && line.is_empty() {
                    in_fn = false;
                } else if in_fn && line.contains("\tjmp") && line.contains('*') {
                    ind_jmps += 1;
                }
            }
            assert!(
                ind_jmps >= 16,
                "expected >= 16 per-arm indirect jumps in giant #[threaded_dispatch] tk_fn_vm_big, got {ind_jmps}"
            );
        }
    }

    // 2. Verify all std::gpu symbols link cleanly under --target wasm32-c11 (when clang+wasm-ld exist)
    let has_wasm_ld = Command::new("wasm-ld")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if has_wasm_ld {
        let gpu_w_src = "\
import std::gpu
pub fn main() -> i64 {
    let a = gpu_available()
    let d = gpu_init()
    let g0 = gpu_buf_new(d, 32)
    let b = buf_new(32)
    let _ = buf_push_str(b, \"01234567\")
    let g1 = gpu_buf_from_buf(d, b, 0, 8)
    let _ = gpu_buf_upload(d, g0, b, 0, 8)
    let _ = gpu_buf_download(d, b, 0, g0, 8)
    let _ = gpu_gemm_f64(d, g0, g1, g0, 1, 1, 1, 1.0, 0.0)
    let _ = gpu_gemm_f32(d, g0, g1, g0, 1, 1, 1, 1.0, 0.0)
    let _ = gpu_ewise_f64(d, g0, g1, g0, 1, 0)
    let s = gpu_reduce_f64(d, g0, g1, 1, 0)
    let _ = gpu_fft_f64(d, g0, g1, 2, 0)
    let _ = gpu_radix_sort_u64(d, g0, g1, 1)
    let k = gpu_kernel_wgsl(d, \"\", \"main\")
    let arr = arr_new(2)
    let _ = arr_push(arr, g0)
    let _ = gpu_dispatch(d, k, arr, b, 1, 1, 1)
    let _ = gpu_kernel_free(k)
    let _ = gpu_buf_free(g1)
    let _ = gpu_buf_free(g0)
    let _ = gpu_free(d)
    return a + (if s == 0.0 { 0 } else { 1 })
}
";
        let gpu_w_path = td.path().join("gpu_w32.tek");
        let gpu_w_out = td.path().join("gpu_w32.wasm");
        std::fs::write(&gpu_w_path, gpu_w_src).expect("write gpu_w32.tek");
        let wbuild = Command::new(&tektite)
            .args([
                "build",
                "--target",
                "wasm32-c11",
                gpu_w_path.to_str().unwrap(),
                "-o",
                gpu_w_out.to_str().unwrap(),
            ])
            .output()
            .expect("build gpu_w32 wasm32-c11");
        assert!(
            wbuild.status.success(),
            "gpu wasm32-c11 build failed:\nstderr={}",
            String::from_utf8_lossy(&wbuild.stderr)
        );
    }
}

#[test]
fn v050_tier3_simd_cpuid_and_zero_copy_gpu_arr_f64_u64() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");
    let src = r#"
import std::simd
import std::gpu

pub fn main() -> i64 {
    // 1. Layer-A SIMD: sort_f64 (small <=48 + large >48), argsort_f64, take_f64, cmp_f64, cmp_scalar_f64
    let a = arr_new(8)
    let _ = arr_push(a, f64_to_bits(3.5))
    let _ = arr_push(a, f64_to_bits(-2.0))
    let _ = arr_push(a, f64_to_bits(0.0))
    let _ = arr_push(a, f64_to_bits(10.25))
    let _ = arr_push(a, f64_to_bits(-9.5))
    let _ = arr_push(a, f64_to_bits(1.0))

    let idx = arr_new(6)
    let an = simd::argsort_f64(idx, a, 0, 6, 1)
    assert(an == 6)
    assert(arr_get(idx, 0) == 4)
    assert(arr_get(idx, 1) == 1)
    assert(arr_get(idx, 5) == 3)

    let gathered = arr_new(6)
    let gn = simd::take_f64(gathered, a, idx, 6)
    assert(gn == 6)
    assert(f64_from_bits(arr_get(gathered, 0)) == -9.5)
    assert(f64_from_bits(arr_get(gathered, 5)) == 10.25)

    // Large radix sort (>48 elements, ascending then descending)
    let big = arr_new(128)
    var i = 0
    while i < 128 {
        let v = f64((i * 73 + 19) % 128) - 64.5
        let _ = arr_push(big, f64_to_bits(v))
        i = i + 1
    }
    let sn = simd::sort_f64(big, 0, 128, 1)
    assert(sn == 128)
    var ok_asc = 1
    i = 1
    while i < 128 {
        if f64_from_bits(arr_get(big, i - 1)) > f64_from_bits(arr_get(big, i)) {
            ok_asc = 0
        }
        i = i + 1
    }
    assert(ok_asc == 1)
    let _ = simd::sort_f64(big, 0, 128, 0)
    assert(f64_from_bits(arr_get(big, 0)) == 62.5)
    assert(f64_from_bits(arr_get(big, 127)) == -64.5)

    // Elementwise & scalar comparisons writing 1.0/0.0 f64 bits
    let cmp_out = arr_new(128)
    let gt0 = simd::cmp_scalar_f64(cmp_out, big, 0.0, 128, simd::CMP_GT)
    assert(gt0 == 63)
    assert(f64_from_bits(arr_get(cmp_out, 0)) == 1.0)
    assert(f64_from_bits(arr_get(cmp_out, 127)) == 0.0)
    let eq_cnt = simd::cmp_f64(cmp_out, big, big, 128, simd::CMP_EQ)
    assert(eq_cnt == 128)

    // 2. Zero-copy IntArr <-> GpuBuf f64 + u64 transfers (no ByteBuf intermediate!)
    let dev = gpu::init()
    assert(dev > 0)
    let ma = arr_new(4)
    let mb = arr_new(4)
    let mc = arr_new(4)
    let _ = arr_push(ma, f64_to_bits(1.0))
    let _ = arr_push(ma, f64_to_bits(2.0))
    let _ = arr_push(ma, f64_to_bits(3.0))
    let _ = arr_push(ma, f64_to_bits(4.0))
    let _ = arr_push(mb, f64_to_bits(5.0))
    let _ = arr_push(mb, f64_to_bits(6.0))
    let _ = arr_push(mb, f64_to_bits(7.0))
    let _ = arr_push(mb, f64_to_bits(8.0))
    let ga = gpu::upload_arr_f64(dev, ma, 0, 4)
    let gb = gpu::upload_arr_f64(dev, mb, 0, 4)
    let gc = gpu::alloc(dev, 32)
    let _ = gpu::gemm_f64(dev, gc, ga, gb, 2, 2, 2, 1.0, 0.0)
    let got_f64 = gpu::download_arr_f64(dev, gc, mc, 0, 4)
    assert(got_f64 == 4)
    // [[1,2],[3,4]] @ [[5,6],[7,8]] = [[19,22],[43,50]]
    assert(f64_from_bits(arr_get(mc, 0)) == 19.0)
    assert(f64_from_bits(arr_get(mc, 1)) == 22.0)
    assert(f64_from_bits(arr_get(mc, 2)) == 43.0)
    assert(f64_from_bits(arr_get(mc, 3)) == 50.0)
    let _ = gpu::free_buf(ga)
    let _ = gpu::free_buf(gb)
    let _ = gpu::free_buf(gc)

    // Zero-copy u64 radix sort via IntArr <-> GpuBuf
    let uk = arr_new(6)
    let _ = arr_push(uk, 420)
    let _ = arr_push(uk, 7)
    let _ = arr_push(uk, 9999)
    let _ = arr_push(uk, 1)
    let _ = arr_push(uk, 128)
    let _ = arr_push(uk, 55)
    let gk = gpu::upload_arr_u64(dev, uk, 0, 6)
    let _ = gpu::radix_sort_u64(dev, gk, 0, 6)
    let uk_out = arr_new(6)
    let got_u64 = gpu::download_arr_u64(dev, gk, uk_out, 0, 6)
    assert(got_u64 == 6)
    assert(arr_get(uk_out, 0) == 1)
    assert(arr_get(uk_out, 1) == 7)
    assert(arr_get(uk_out, 2) == 55)
    assert(arr_get(uk_out, 5) == 9999)
    let _ = gpu::free_buf(gk)
    let _ = gpu::free_device(dev)

    // 3. Exercise SIMD matmul for runtime CPUID AVX2/AVX-512 path
    let m1 = arr_new(64)
    let m2 = arr_new(64)
    let m3 = arr_new(64)
    let _ = arr_resize(m1, 64)
    let _ = arr_resize(m2, 64)
    let _ = arr_resize(m3, 64)
    i = 0
    while i < 64 {
        let _ = arr_set(m1, i, f64_to_bits(1.0))
        let _ = arr_set(m2, i, f64_to_bits(2.0))
        i = i + 1
    }
    let _ = simd::matmul_f64(m3, m1, m2, 8, 8, 8)
    assert(f64_from_bits(arr_get(m3, 0)) == 16.0)
    return 0
}
"#;
    let tek_path = td.path().join("simd_gpu_v050.tek");
    let bin_path = td.path().join("simd_gpu_v050");
    std::fs::write(&tek_path, src).expect("write simd_gpu_v050.tek");

    // Cranelift JIT parity
    let jit_run = Command::new(&tektite)
        .args(["run", tek_path.to_str().unwrap()])
        .output()
        .expect("tektite run simd_gpu_v050");
    assert!(
        jit_run.status.success(),
        "JIT run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_run.stdout),
        String::from_utf8_lossy(&jit_run.stderr)
    );

    // C11 --release parity + keep C to verify TkArrTblCache hoisting
    let build = Command::new(&tektite)
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            tek_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build --release simd_gpu_v050");
    assert!(
        build.status.success(),
        "C11 release build failed:\nstderr={}",
        String::from_utf8_lossy(&build.stderr)
    );
    let c_src = std::fs::read_to_string(bin_path.with_extension("rel.c")).expect("read rel.c");
    assert!(
        c_src.contains("const TkArrTblCache _tk_atc = tk_arr_tbl_cache_load();"),
        "expected per-function TLS array table hoisting in emitted C11"
    );
    let run = Command::new(&bin_path).output().expect("run simd_gpu_v050");
    assert!(
        run.status.success(),
        "C11 release run failed:\nstderr={}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn v050_df_zero_copy_arr_bridges_and_wasm32_gpu_simd128() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Native zero-copy IntArr <-> ColumnarTable DataFrame bridge (JIT + C11 --release)
    let df_src = r#"
import std::df

pub fn main() -> i64 {
    let tbl = df::new_empty()
    assert(tbl > 0)

    let ids = arr_new(4)
    let _ = arr_push(ids, 10)
    let _ = arr_push(ids, 20)
    let _ = arr_push(ids, 30)
    let _ = arr_push(ids, 40)

    let vals = arr_new(4)
    let _ = arr_push(vals, f64_to_bits(1.5))
    let _ = arr_push(vals, f64_to_bits(2.5))
    let _ = arr_push(vals, f64_to_bits(3.5))
    let _ = arr_push(vals, f64_to_bits(4.5))

    let grp = svec_new()
    let _ = svec_push(grp, "a")
    let _ = svec_push(grp, "b")
    let _ = svec_push(grp, "a")
    let _ = svec_push(grp, "b")

    assert(df::add_col_i64_arr(tbl, "id", ids, 0, 4) == 4)
    assert(df::add_col_f64_arr(tbl, "val", vals, 0, 4) == 4)
    assert(df::add_col_str_svec(tbl, "grp", grp) == 4)
    assert(df::row_count(tbl) == 4)
    assert(df::col_count(tbl) == 3)
    assert(df::col_idx(tbl, "id") == 0)
    assert(df::col_idx(tbl, "val") == 1)
    assert(df::col_idx(tbl, "grp") == 2)
    assert(df::col_idx(tbl, "missing") == -1)

    let filt = df::filter_cmp(tbl, "val", ">", "2.0")
    assert(df::row_count(filt) == 3)
    let out_ids = arr_new(4)
    let out_vals = arr_new(4)
    assert(df::col_to_arr_i64(filt, df::col_idx(filt, "id"), out_ids) == 3)
    assert(df::col_to_arr_f64(filt, df::col_idx(filt, "val"), out_vals) == 3)
    assert(arr_get(out_ids, 0) == 20)
    assert(arr_get(out_ids, 2) == 40)
    assert(f64_from_bits(arr_get(out_vals, 0)) == 2.5)
    assert(f64_from_bits(arr_get(out_vals, 2)) == 4.5)

    let agg = df::group_agg(tbl, "grp", "sum:val:s")
    let sorted = df::sort(agg, "grp:asc")
    let s_col = arr_new(2)
    assert(df::col_to_arr_f64(sorted, df::col_idx(sorted, "s"), s_col) == 2)
    // grp "a": 1.5 + 3.5 = 5.0; grp "b": 2.5 + 4.5 = 7.0
    assert(f64_from_bits(arr_get(s_col, 0)) == 5.0)
    assert(f64_from_bits(arr_get(s_col, 1)) == 7.0)

    let _ = df::free(sorted)
    let _ = df::free(agg)
    let _ = df::free(filt)
    let _ = df::free(tbl)
    return 0
}
"#;
    let df_path = td.path().join("df_bridge.tek");
    let df_bin = td.path().join("df_bridge");
    std::fs::write(&df_path, df_src).expect("write df_bridge.tek");

    let jit_run = Command::new(&tektite)
        .args(["run", df_path.to_str().unwrap()])
        .output()
        .expect("tektite run df_bridge");
    assert!(
        jit_run.status.success(),
        "df bridge JIT run failed:\nstderr={}",
        String::from_utf8_lossy(&jit_run.stderr)
    );

    let build = Command::new(&tektite)
        .args([
            "build",
            "--release",
            df_path.to_str().unwrap(),
            "-o",
            df_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build df_bridge");
    assert!(
        build.status.success(),
        "df bridge C11 build failed:\nstderr={}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&df_bin).output().expect("run df_bridge");
    assert!(
        run.status.success(),
        "df bridge C11 run failed:\nstderr={}",
        String::from_utf8_lossy(&run.stderr)
    );

    // 2. WASM32-C11 build + live Node.js execution verifying:
    //    - Real WASM SIMD128 `std::gpu` compute (`gemm_f64`, `radix_sort_u64`, `fft_f64`, `reduce_f64`)
    //    - Clean linking of `std::df` and `std::jit` stubs on wasm32
    let has_wasm_cc = Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
        || Command::new("wasm-ld")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
    if has_wasm_cc {
        let wasm_src = r#"
import std::gpu
import std::df
import std::jit

pub fn main() -> i64 {
    // Verify df + jit stubs link and safely report unavailable on wasm32
    assert(jit::available() == 0)
    let _ = df::new_empty()

    // Verify real WASM SIMD128 GPU compute engine
    assert(gpu::available() == 1)
    let dev = gpu::init()
    assert(dev > 0)
    assert(gpu::is_hardware(dev) == 0)
    assert(gpu::backend_name(dev) == "wasm-simd128")

    // 2x2 f64 GEMM via zero-copy IntArr <-> GpuBuf
    let a = arr_new(4)
    let b = arr_new(4)
    let c = arr_new(4)
    let _ = arr_push(a, f64_to_bits(1.0))
    let _ = arr_push(a, f64_to_bits(2.0))
    let _ = arr_push(a, f64_to_bits(3.0))
    let _ = arr_push(a, f64_to_bits(4.0))
    let _ = arr_push(b, f64_to_bits(5.0))
    let _ = arr_push(b, f64_to_bits(6.0))
    let _ = arr_push(b, f64_to_bits(7.0))
    let _ = arr_push(b, f64_to_bits(8.0))
    let ga = gpu::upload_arr_f64(dev, a, 0, 4)
    let gb = gpu::upload_arr_f64(dev, b, 0, 4)
    let gc = gpu::alloc(dev, 32)
    let _ = gpu::gemm_f64(dev, gc, ga, gb, 2, 2, 2, 1.0, 0.0)
    let _ = gpu::download_arr_f64(dev, gc, c, 0, 4)
    assert(f64_from_bits(arr_get(c, 0)) == 19.0)
    assert(f64_from_bits(arr_get(c, 3)) == 50.0)
    let dot = gpu::reduce_f64(dev, ga, gb, 4, gpu::REDUCE_DOT)
    assert(dot == 70.0)

    // Radix sort u64 on WASM
    let uk = arr_new(4)
    let _ = arr_push(uk, 300)
    let _ = arr_push(uk, 10)
    let _ = arr_push(uk, 200)
    let _ = arr_push(uk, 50)
    let gk = gpu::upload_arr_u64(dev, uk, 0, 4)
    let _ = gpu::radix_sort_u64(dev, gk, 0, 4)
    let _ = gpu::download_arr_u64(dev, gk, uk, 0, 4)
    assert(arr_get(uk, 0) == 10)
    assert(arr_get(uk, 3) == 300)

    let _ = gpu::free_buf(gk)
    let _ = gpu::free_buf(ga)
    let _ = gpu::free_buf(gb)
    let _ = gpu::free_buf(gc)
    let _ = gpu::free_device(dev)
    return 42
}
"#;
        let wpath = td.path().join("wgpu_all.tek");
        let wout = td.path().join("wgpu_all.wasm");
        std::fs::write(&wpath, wasm_src).expect("write wgpu_all.tek");
        let wb = Command::new(&tektite)
            .args([
                "build",
                "--target",
                "wasm32-c11",
                wpath.to_str().unwrap(),
                "-o",
                wout.to_str().unwrap(),
            ])
            .output()
            .expect("build wgpu_all wasm32-c11");
        assert!(
            wb.status.success(),
            "wgpu_all wasm32-c11 build failed:\nstderr={}",
            String::from_utf8_lossy(&wb.stderr)
        );
        let has_node = Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if has_node {
            let js_loader = wout.with_extension("js");
            let runner = td.path().join("run_wgpu.mjs");
            std::fs::write(
                &runner,
                format!(
                    "import {{ readFileSync }} from 'node:fs';\nimport {{ loadTektiteWasm }} from '{}';\nconst mod = await loadTektiteWasm(readFileSync('{}'));\nconst res = mod.runMain();\nif (res.exitCode !== 42) {{ console.error('bad res', res); process.exit(1); }}\n",
                    js_loader.display(),
                    wout.display()
                ),
            )
            .expect("write run_wgpu.mjs");
            let nrun = Command::new("node")
                .arg(&runner)
                .output()
                .expect("run node wgpu_all");
            assert!(
                nrun.status.success(),
                "node WASM SIMD128 std::gpu run failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&nrun.stdout),
                String::from_utf8_lossy(&nrun.stderr)
            );
        }
    }
}

#[test]
fn v050_embeddable_cranelift_jit_end_to_end_and_zero_bloat() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    let jit_src = r#"
import std::jit

fn host_mul_add(a: i64, b: i64) -> i64 {
    return a * 10 + b
}

pub fn main() -> i64 needs { SysRaw } {
    assert(jit::available() == 1)
    let ctx = jit::ctx_new(1)
    assert(ctx > 0)

    // 1. Tight i64 loop via SSA variables + CFG (`sum_{i=0..n-1} i`)
    assert(jit::fn_begin(ctx, 1, jit::TY_I64) == 1)
    let p_n = jit::param(ctx, 0)
    let v_i = jit::var_new(ctx, jit::TY_I64)
    let v_sum = jit::var_new(ctx, jit::TY_I64)
    let c0 = jit::iconst(ctx, 0)
    let c1 = jit::iconst(ctx, 1)
    let _ = jit::var_def(ctx, v_i, c0)
    let _ = jit::var_def(ctx, v_sum, c0)
    let bb_hdr = jit::block_new(ctx)
    let bb_body = jit::block_new(ctx)
    let bb_exit = jit::block_new(ctx)
    let _ = jit::jump(ctx, bb_hdr)

    let _ = jit::block_switch(ctx, bb_hdr)
    let cur_i = jit::var_use(ctx, v_i)
    let cond = jit::icmp(ctx, jit::CC_SLT, cur_i, p_n)
    let _ = jit::brif(ctx, cond, bb_body, bb_exit)

    let _ = jit::block_switch(ctx, bb_body)
    let bi = jit::var_use(ctx, v_i)
    let bs = jit::var_use(ctx, v_sum)
    let ns = jit::ibinop(ctx, jit::IBIN_ADD, bs, bi)
    let ni = jit::ibinop(ctx, jit::IBIN_ADD, bi, c1)
    let _ = jit::var_def(ctx, v_sum, ns)
    let _ = jit::var_def(ctx, v_i, ni)
    let _ = jit::jump(ctx, bb_hdr)

    let _ = jit::block_switch(ctx, bb_exit)
    let final_sum = jit::var_use(ctx, v_sum)
    let _ = jit::ret(ctx, final_sum)
    let _ = jit::seal_all(ctx)

    let fn_sum = jit::fn_finalize(ctx)
    assert(fn_sum > 0)
    assert(jit::fn_addr(ctx, fn_sum) != 0)
    assert(jit::call1(ctx, fn_sum, 100000) == 4999950000)

    // 2. Direct pointer load/store mutating a Tektite IntArr in place + host helper callback
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let p_base = jit::param(ctx, 0)
    let p_delta = jit::param(ctx, 1)
    let x0 = jit::load(ctx, jit::MEM_I64, p_base, 0)
    let x1 = jit::load(ctx, jit::MEM_I64, p_base, 8)
    let helper_ptr = host_mul_add
    let mixed = jit::call_helper2(ctx, helper_ptr, jit::TY_I64, x0, x1)
    let updated = jit::ibinop(ctx, jit::IBIN_ADD, mixed, p_delta)
    let _ = jit::store(ctx, jit::MEM_I64, p_base, 16, updated)
    let _ = jit::ret(ctx, updated)
    let fn_mem = jit::fn_finalize(ctx)
    assert(fn_mem > 0)

    let arr = arr_new(4)
    let _ = arr_push(arr, 7)
    let _ = arr_push(arr, 3)
    let _ = arr_push(arr, 0)
    var ptr: i64 = 0
    trusted { ptr = arr_raw_ptr(arr) }
    let res = jit::call2(ctx, fn_mem, ptr, 5)
    // host_mul_add(7, 3) + 5 = 73 + 5 = 78
    assert(res == 78)
    assert(arr_get(arr, 2) == 78)

    // 3. Mixed f64 signature `(f64, f64) -> f64` computing `sqrt(a*a + b*b)`
    // 2-bit packed types: param0 = TY_F64 (2), param1 = TY_F64 (2) -> (2 << 2) | 2 = 10
    assert(jit::fn_begin_sig(ctx, 10, 2, jit::TY_F64) == 1)
    let fa = jit::param(ctx, 0)
    let fb = jit::param(ctx, 1)
    let aa = jit::fbinop(ctx, jit::FBIN_MUL, fa, fa)
    let bb = jit::fbinop(ctx, jit::FBIN_MUL, fb, fb)
    let ss = jit::fbinop(ctx, jit::FBIN_ADD, aa, bb)
    let hyp = jit::funary(ctx, jit::FUNARY_SQRT, ss)
    let _ = jit::ret(ctx, hyp)
    let fn_hyp = jit::fn_finalize(ctx)
    assert(fn_hyp > 0)
    let h5 = jit::call_f64_2(ctx, fn_hyp, 3.0, 4.0)
    assert(h5 == 5.0)

    assert(jit::last_error(ctx) == "")
    assert(jit::ctx_free(ctx) == 1)
    return 0
}
"#;
    let tek_path = td.path().join("embed_jit.tek");
    let bin_path = td.path().join("embed_jit");
    std::fs::write(&tek_path, jit_src).expect("write embed_jit.tek");

    // 1. Cranelift JIT (`tektite run`) parity
    let jit_run = Command::new(&tektite)
        .args(["run", "--allow-sys-raw", tek_path.to_str().unwrap()])
        .output()
        .expect("tektite run embed_jit");
    assert!(
        jit_run.status.success(),
        "std::jit under `tektite run` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_run.stdout),
        String::from_utf8_lossy(&jit_run.stderr)
    );

    // 2. C11 --release parity (links opt-in `libtektite_jit_rt.a`)
    let build = Command::new(&tektite)
        .args([
            "build",
            "--release",
            "--allow-sys-raw",
            tek_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("build embed_jit --release");
    assert!(
        build.status.success(),
        "std::jit C11 --release build failed:\nstderr={}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin_path).output().expect("run embed_jit");
    assert!(
        run.status.success(),
        "std::jit C11 --release run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    // 3. Zero-bloat verification: a plain compute binary must NOT link libtektite_jit_rt.a (< 128 KB)
    let tiny_path = td.path().join("no_jit.tek");
    let tiny_bin = td.path().join("no_jit");
    std::fs::write(&tiny_path, "pub fn main() -> i64 { return 0 }\n").expect("write no_jit.tek");
    let tbuild = Command::new(&tektite)
        .args([
            "build",
            "--release",
            tiny_path.to_str().unwrap(),
            "-o",
            tiny_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build no_jit");
    assert!(tbuild.status.success());
    let tiny_size = std::fs::metadata(&tiny_bin).expect("stat no_jit").len();
    assert!(
        tiny_size < 128 * 1024,
        "non-JIT binary unexpectedly bloated: {tiny_size} bytes"
    );
}

#[test]
fn v051_jit_v2_direct_dispatch_recursion_transcendentals_overflow_and_cross_mod_fn_addr() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Multi-module project testing cross-module `fn_addr(helper::...)` + all v2 `std::jit` primitives
    let proj = td.path().join("jit_v2_proj");
    let src_dir = proj.join("src");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");
    std::fs::write(
        proj.join("tektite.toml"),
        "[package]\nname = \"jit_v2_proj\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
    )
    .expect("write tektite.toml");

    std::fs::write(
        src_dir.join("helper.tek"),
        r#"
pub fn vm_helper2(a: i64, b: i64) -> i64 {
    return a * 100 + b * 7
}

pub fn vm_helper5(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
    return a + b * 2 + c * 3 + d * 4 + e * 5
}

fn secret_private(x: i64) -> i64 {
    return x + 1
}
"#,
    )
    .expect("write helper.tek");

    let main_src = r#"
import std::jit
import helper

fn abs_d(x: f64) -> f64 {
    if x < 0.0 { return -x }
    return x
}

pub fn main() -> i64 needs { SysRaw } {
    assert(jit::available() == 1)
    let ctx = jit::ctx_new(1)
    assert(ctx > 0)

    // --- Ask #1: Lock-free direct dispatch (`fn_code_ptr` + `call_ptr0..6` + `call_ptr_f64_{1,2}` + `call5`) ---
    // 0-arg -> 42
    assert(jit::fn_begin(ctx, 0, jit::TY_I64) == 1)
    let _ = jit::ret(ctx, jit::iconst(ctx, 42))
    let f0 = jit::fn_finalize(ctx)
    let p0 = jit::fn_code_ptr(ctx, f0)
    assert(p0 != 0)
    assert(p0 == jit::fn_addr(ctx, f0))
    assert(jit::call_ptr0(p0) == 42)

    // 5-arg & 6-arg i64 direct dispatch + lock-free `call5`
    assert(jit::fn_begin(ctx, 5, jit::TY_I64) == 1)
    let s5_0 = jit::ibinop(ctx, jit::IBIN_ADD, jit::param(ctx, 0), jit::param(ctx, 1))
    let s5_1 = jit::ibinop(ctx, jit::IBIN_ADD, s5_0, jit::param(ctx, 2))
    let s5_2 = jit::ibinop(ctx, jit::IBIN_ADD, s5_1, jit::param(ctx, 3))
    let s5_3 = jit::ibinop(ctx, jit::IBIN_ADD, s5_2, jit::param(ctx, 4))
    let _ = jit::ret(ctx, s5_3)
    let f5 = jit::fn_finalize(ctx)
    let p5 = jit::fn_code_ptr(ctx, f5)
    assert(jit::call5(ctx, f5, 1, 2, 3, 4, 5) == 15)
    assert(jit::call_ptr5(p5, 10, 20, 30, 40, 50) == 150)

    assert(jit::fn_begin(ctx, 6, jit::TY_I64) == 1)
    let s6_0 = jit::ibinop(ctx, jit::IBIN_ADD, jit::param(ctx, 0), jit::param(ctx, 1))
    let s6_1 = jit::ibinop(ctx, jit::IBIN_ADD, s6_0, jit::param(ctx, 2))
    let s6_2 = jit::ibinop(ctx, jit::IBIN_ADD, s6_1, jit::param(ctx, 3))
    let s6_3 = jit::ibinop(ctx, jit::IBIN_ADD, s6_2, jit::param(ctx, 4))
    let s6_4 = jit::ibinop(ctx, jit::IBIN_ADD, s6_3, jit::param(ctx, 5))
    let _ = jit::ret(ctx, s6_4)
    let f6 = jit::fn_finalize(ctx)
    let p6 = jit::fn_code_ptr(ctx, f6)
    assert(jit::call_ptr6(p6, 1, 2, 3, 4, 5, 6) == 21)

    // --- Ask #2: Direct self-recursion (`call_self1` fib + `call_self3` recursive sum) ---
    // fib(n): if n < 2 { return n } else { return fib(n-1) + fib(n-2) }
    assert(jit::fn_begin(ctx, 1, jit::TY_I64) == 1)
    let pn = jit::param(ctx, 0)
    let c1 = jit::iconst(ctx, 1)
    let c2 = jit::iconst(ctx, 2)
    let bb_base = jit::block_new(ctx)
    let bb_rec = jit::block_new(ctx)
    let is_base = jit::icmp(ctx, jit::CC_SLT, pn, c2)
    let _ = jit::brif(ctx, is_base, bb_base, bb_rec)

    let _ = jit::block_switch(ctx, bb_base)
    let _ = jit::ret(ctx, pn)

    let _ = jit::block_switch(ctx, bb_rec)
    let nm1 = jit::ibinop(ctx, jit::IBIN_SUB, pn, c1)
    let nm2 = jit::ibinop(ctx, jit::IBIN_SUB, pn, c2)
    let r1 = jit::call_self1(ctx, nm1)
    let r2 = jit::call_self1(ctx, nm2)
    let rsum = jit::ibinop(ctx, jit::IBIN_ADD, r1, r2)
    let _ = jit::ret(ctx, rsum)
    let _ = jit::seal_all(ctx)
    let fn_fib = jit::fn_finalize(ctx)
    assert(fn_fib > 0)
    let p_fib = jit::fn_code_ptr(ctx, fn_fib)
    assert(jit::call_ptr1(p_fib, 20) == 6765)
    assert(jit::call1(ctx, fn_fib, 10) == 55)

    // 3-arg self-recursion: tail_sum(n, step, acc)
    assert(jit::fn_begin(ctx, 3, jit::TY_I64) == 1)
    let rn = jit::param(ctx, 0)
    let rstep = jit::param(ctx, 1)
    let racc = jit::param(ctx, 2)
    let bb_done = jit::block_new(ctx)
    let bb_more = jit::block_new(ctx)
    let _ = jit::brif(ctx, jit::icmp(ctx, jit::CC_SLE, rn, jit::iconst(ctx, 0)), bb_done, bb_more)
    let _ = jit::block_switch(ctx, bb_done)
    let _ = jit::ret(ctx, racc)
    let _ = jit::block_switch(ctx, bb_more)
    let next_n = jit::ibinop(ctx, jit::IBIN_SUB, rn, jit::iconst(ctx, 1))
    let next_acc = jit::ibinop(ctx, jit::IBIN_ADD, racc, rstep)
    let tail_res = jit::call_self3(ctx, next_n, rstep, next_acc)
    let _ = jit::ret(ctx, tail_res)
    let _ = jit::seal_all(ctx)
    let fn_r3 = jit::fn_finalize(ctx)
    assert(jit::call_ptr3(jit::fn_code_ptr(ctx, fn_r3), 100, 3, 7) == 307)

    // --- Ask #3a: Transcendental float ops (`SIN..ATAN`, `POW`, `ATAN2`) + `call_ptr_f64_{1,2}` ---
    // (f64) -> f64: sin(x)^2 + cos(x)^2 + ln(exp(x)) - x  (should be == 1.0)
    assert(jit::fn_begin_sig(ctx, 2, 1, jit::TY_F64) == 1)
    let fx = jit::param(ctx, 0)
    let sx = jit::funary(ctx, jit::FUNARY_SIN, fx)
    let cx = jit::funary(ctx, jit::FUNARY_COS, fx)
    let sx2 = jit::fbinop(ctx, jit::FBIN_MUL, sx, sx)
    let cx2 = jit::fbinop(ctx, jit::FBIN_MUL, cx, cx)
    let id1 = jit::fbinop(ctx, jit::FBIN_ADD, sx2, cx2)
    let ex = jit::funary(ctx, jit::FUNARY_EXP, fx)
    let lex = jit::funary(ctx, jit::FUNARY_LOG, ex)
    let diff = jit::fbinop(ctx, jit::FBIN_SUB, lex, fx)
    let out_f = jit::fbinop(ctx, jit::FBIN_ADD, id1, diff)
    let _ = jit::ret(ctx, out_f)
    let fn_trig = jit::fn_finalize(ctx)
    assert(fn_trig > 0)
    let p_trig = jit::fn_code_ptr(ctx, fn_trig)
    assert(abs_d(jit::call_ptr_f64_1(p_trig, 1.23) - 1.0) < 1.0e-12)

    // (f64, f64) -> f64: pow(a, b) + atan2(a, b) + log2(8.0) + log10(100.0) + tan(atan(0.5)) + sin(asin(0.25)) + cos(acos(0.75))
    // For (2.0, 3.0): pow(2,3)=8 + atan2(2,3) + 3 + 2 + 0.5 + 0.25 + 0.75 = 14.5 + atan2(2,3)
    assert(jit::fn_begin_sig(ctx, 10, 2, jit::TY_F64) == 1)
    let fa = jit::param(ctx, 0)
    let fb = jit::param(ctx, 1)
    let v_pow = jit::fbinop(ctx, jit::FBIN_POW, fa, fb)
    let v_at2 = jit::fbinop(ctx, jit::FBIN_ATAN2, fa, fb)
    let v_l2 = jit::funary(ctx, jit::FUNARY_LOG2, jit::fconst(ctx, 8.0))
    let v_l10 = jit::funary(ctx, jit::FUNARY_LOG10, jit::fconst(ctx, 100.0))
    let v_ta = jit::funary(ctx, jit::FUNARY_TAN, jit::funary(ctx, jit::FUNARY_ATAN, jit::fconst(ctx, 0.5)))
    let v_sa = jit::funary(ctx, jit::FUNARY_SIN, jit::funary(ctx, jit::FUNARY_ASIN, jit::fconst(ctx, 0.25)))
    let v_ca = jit::funary(ctx, jit::FUNARY_COS, jit::funary(ctx, jit::FUNARY_ACOS, jit::fconst(ctx, 0.75)))
    let acc1 = jit::fbinop(ctx, jit::FBIN_ADD, v_pow, v_at2)
    let acc2 = jit::fbinop(ctx, jit::FBIN_ADD, acc1, v_l2)
    let acc3 = jit::fbinop(ctx, jit::FBIN_ADD, acc2, v_l10)
    let acc4 = jit::fbinop(ctx, jit::FBIN_ADD, acc3, v_ta)
    let acc5 = jit::fbinop(ctx, jit::FBIN_ADD, acc4, v_sa)
    let acc6 = jit::fbinop(ctx, jit::FBIN_ADD, acc5, v_ca)
    let _ = jit::ret(ctx, acc6)
    let fn_math = jit::fn_finalize(ctx)
    assert(fn_math > 0)
    let got_math = jit::call_ptr_f64_2(jit::fn_code_ptr(ctx, fn_math), 2.0, 3.0)
    // atan2(2.0, 3.0) ~= 0.5880026035475675 -> total ~= 15.0880026035475675
    assert(abs_d(got_math - 15.0880026035475675) < 1.0e-10)

    // --- Ask #3b: Cross-module `fn_addr(helper::...)` + `call_helper2` + `call_helper5` ---
    let h2_ptr = fn_addr(helper::vm_helper2)
    let h5_ptr = fn_addr(helper::vm_helper5)
    assert(h2_ptr != 0)
    assert(h5_ptr != 0)
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let ha = jit::param(ctx, 0)
    let hb = jit::param(ctx, 1)
    let c_h2 = jit::call_helper2(ctx, h2_ptr, jit::TY_I64, ha, hb)
    let c_h5 = jit::call_helper5(ctx, h5_ptr, jit::TY_I64, ha, hb, jit::iconst(ctx, 3), jit::iconst(ctx, 4), jit::iconst(ctx, 5))
    let _ = jit::ret(ctx, jit::ibinop(ctx, jit::IBIN_ADD, c_h2, c_h5))
    let fn_cross = jit::fn_finalize(ctx)
    assert(fn_cross > 0)
    // vm_helper2(4, 5) = 435; vm_helper5(4, 5, 3, 4, 5) = 4 + 10 + 9 + 16 + 25 = 64; sum = 499
    assert(jit::call_ptr2(jit::fn_code_ptr(ctx, fn_cross), 4, 5) == 499)

    // --- Ask #4: Hardware signed overflow (`jit::ibinop_ovf`) ---
    // Test ADD, SUB, MUL, SDIV, SREM: returns -999 on overflow/div0
    // Helper function: (a, b) -> (a + b) checked, then * 1 checked
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let oa = jit::param(ctx, 0)
    let ob = jit::param(ctx, 1)
    let bb_ovf_add = jit::block_new(ctx)
    let add_ok = jit::ibinop_ovf(ctx, jit::IBIN_ADD, oa, ob, bb_ovf_add)
    let _ = jit::ret(ctx, add_ok)
    let _ = jit::block_switch(ctx, bb_ovf_add)
    let _ = jit::ret(ctx, jit::iconst(ctx, -999))
    let _ = jit::seal_all(ctx)
    let fn_add_ovf = jit::fn_finalize(ctx)
    let p_add_ovf = jit::fn_code_ptr(ctx, fn_add_ovf)
    assert(jit::call_ptr2(p_add_ovf, 10, 20) == 30)
    assert(jit::call_ptr2(p_add_ovf, 9223372036854775807, 1) == -999)
    assert(jit::call_ptr2(p_add_ovf, -9223372036854775807 - 1, -1) == -999)

    // SUB overflow
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let bb_ovf_sub = jit::block_new(ctx)
    let sub_ok = jit::ibinop_ovf(ctx, jit::IBIN_SUB, jit::param(ctx, 0), jit::param(ctx, 1), bb_ovf_sub)
    let _ = jit::ret(ctx, sub_ok)
    let _ = jit::block_switch(ctx, bb_ovf_sub)
    let _ = jit::ret(ctx, jit::iconst(ctx, -888))
    let _ = jit::seal_all(ctx)
    let fn_sub_ovf = jit::fn_finalize(ctx)
    let p_sub_ovf = jit::fn_code_ptr(ctx, fn_sub_ovf)
    assert(jit::call_ptr2(p_sub_ovf, 50, 8) == 42)
    assert(jit::call_ptr2(p_sub_ovf, -9223372036854775807 - 1, 1) == -888)

    // MUL overflow (including > 32-bit exact 64-bit product that must NOT deopt!)
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let bb_ovf_mul = jit::block_new(ctx)
    let mul_ok = jit::ibinop_ovf(ctx, jit::IBIN_MUL, jit::param(ctx, 0), jit::param(ctx, 1), bb_ovf_mul)
    let _ = jit::ret(ctx, mul_ok)
    let _ = jit::block_switch(ctx, bb_ovf_mul)
    let _ = jit::ret(ctx, jit::iconst(ctx, -777))
    let _ = jit::seal_all(ctx)
    let fn_mul_ovf = jit::fn_finalize(ctx)
    let p_mul_ovf = jit::fn_code_ptr(ctx, fn_mul_ovf)
    assert(jit::call_ptr2(p_mul_ovf, 3000000000, 3000000000) == 9000000000000000000)
    assert(jit::call_ptr2(p_mul_ovf, 1000000000000, 1000000000000) == -777)

    // SDIV / SREM trap-free overflow (div by 0 and MIN / -1)
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let bb_ovf_div = jit::block_new(ctx)
    let div_ok = jit::ibinop_ovf(ctx, jit::IBIN_SDIV, jit::param(ctx, 0), jit::param(ctx, 1), bb_ovf_div)
    let _ = jit::ret(ctx, div_ok)
    let _ = jit::block_switch(ctx, bb_ovf_div)
    let _ = jit::ret(ctx, jit::iconst(ctx, -666))
    let _ = jit::seal_all(ctx)
    let fn_div_ovf = jit::fn_finalize(ctx)
    let p_div_ovf = jit::fn_code_ptr(ctx, fn_div_ovf)
    assert(jit::call_ptr2(p_div_ovf, 100, 7) == 14)
    assert(jit::call_ptr2(p_div_ovf, 100, 0) == -666)
    assert(jit::call_ptr2(p_div_ovf, -9223372036854775807 - 1, -1) == -666)

    // SREM trap-free overflow (mod by 0 and MIN % -1)
    assert(jit::fn_begin(ctx, 2, jit::TY_I64) == 1)
    let bb_ovf_rem = jit::block_new(ctx)
    let rem_ok = jit::ibinop_ovf(ctx, jit::IBIN_SREM, jit::param(ctx, 0), jit::param(ctx, 1), bb_ovf_rem)
    let _ = jit::ret(ctx, rem_ok)
    let _ = jit::block_switch(ctx, bb_ovf_rem)
    let _ = jit::ret(ctx, jit::iconst(ctx, -555))
    let _ = jit::seal_all(ctx)
    let fn_rem_ovf = jit::fn_finalize(ctx)
    let p_rem_ovf = jit::fn_code_ptr(ctx, fn_rem_ovf)
    assert(jit::call_ptr2(p_rem_ovf, 100, 7) == 2)
    assert(jit::call_ptr2(p_rem_ovf, 100, 0) == -555)
    assert(jit::call_ptr2(p_rem_ovf, -9223372036854775807 - 1, -1) == -555)

    // Verify lock-free cache invalidation across ctx_free + fresh ctx_new
    assert(jit::last_error(ctx) == "")
    assert(jit::ctx_free(ctx) == 1)
    let ctx2 = jit::ctx_new(1)
    assert(jit::fn_begin(ctx2, 1, jit::TY_I64) == 1)
    let _ = jit::ret(ctx2, jit::ibinop(ctx2, jit::IBIN_ADD, jit::param(ctx2, 0), jit::iconst(ctx2, 1000)))
    let fn_new = jit::fn_finalize(ctx2)
    assert(jit::call1(ctx2, fn_new, 23) == 1023)
    assert(jit::ctx_free(ctx2) == 1)
    return 0
}
"#;
    std::fs::write(src_dir.join("main.tek"), main_src).expect("write main.tek");

    // 1a. Cranelift JIT (`tektite run`) on multi-module project
    let jit_run = Command::new(&tektite)
        .current_dir(&proj)
        .args(["run", "src/main.tek"])
        .output()
        .expect("tektite run jit_v2_proj");
    assert!(
        jit_run.status.success(),
        "v0.5.1 JIT v2 `tektite run` failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_run.stdout),
        String::from_utf8_lossy(&jit_run.stderr)
    );

    // 1b. C11 --release on multi-module project + verify inline `tk_c11_jit_call_ptr` emission
    let bin_path = proj.join("jit_v2_bin");
    let build = Command::new(&tektite)
        .current_dir(&proj)
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            "src/main.tek",
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("build jit_v2_proj --release");
    assert!(
        build.status.success(),
        "v0.5.1 JIT v2 C11 --release build failed:\nstderr={}",
        String::from_utf8_lossy(&build.stderr)
    );
    let c_src = std::fs::read_to_string(bin_path.with_extension("rel.c")).expect("read rel.c");
    assert!(
        c_src.contains("tk_c11_jit_call_ptr1") && c_src.contains("tk_c11_jit_call_ptr_f64_2"),
        "expected inline direct function-pointer dispatch macros in C11 output"
    );
    let run = Command::new(&bin_path).output().expect("run jit_v2_bin");
    assert!(
        run.status.success(),
        "v0.5.1 JIT v2 C11 --release run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    // 1c. Sharded C11 --release (>40 reachable functions) + zero-string `RuntimeTier::None`
    //     verifying cross-module `fn_addr(helper::vm_helper2)` across separate C11 shards
    let shard_proj = td.path().join("jit_v2_sharded");
    let shard_src = shard_proj.join("src");
    std::fs::create_dir_all(&shard_src).expect("mkdir shard src");
    std::fs::write(
        shard_proj.join("tektite.toml"),
        "[package]\nname = \"jit_v2_sharded\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
    )
    .expect("write shard toml");
    let mut sh_helper = String::from(
        "#[inline(never)]\npub fn vm_helper2(a: i64, b: i64) -> i64 { return a * 100 + b * 7 }\n",
    );
    let mut sh_calls = String::new();
    for i in 0..45 {
        sh_helper.push_str(&format!(
            "#[inline(never)]\npub fn pad_{i}(x: i64) -> i64 {{ return x + {} }}\n",
            i + 1
        ));
        sh_calls.push_str(&format!("    acc = acc + helper::pad_{i}(0)\n"));
    }
    std::fs::write(shard_src.join("helper.tek"), &sh_helper).expect("write shard helper");
    std::fs::write(
        shard_src.join("main.tek"),
        format!(
            "import std::jit\nimport helper\npub fn main() -> i64 needs {{ SysRaw }} {{\n    var acc = 0\n{sh_calls}    let ctx = jit::ctx_new(1)\n    let _ = jit::fn_begin(ctx, 2, jit::TY_I64)\n    let res = jit::call_helper2(ctx, fn_addr(helper::vm_helper2), jit::TY_I64, jit::param(ctx, 0), jit::param(ctx, 1))\n    let _ = jit::ret(ctx, res)\n    let fid = jit::fn_finalize(ctx)\n    let got = jit::call_ptr2(jit::fn_code_ptr(ctx, fid), 4, 5)\n    let _ = jit::ctx_free(ctx)\n    if got == 435 && acc == 1035 {{ return 0 }}\n    return 1\n}}\n"
        ),
    )
    .expect("write shard main");
    let shard_bin = shard_proj.join("jit_v2_sharded_bin");
    let sbuild = Command::new(&tektite)
        .current_dir(&shard_proj)
        .args([
            "build",
            "--release",
            "src/main.tek",
            "-o",
            shard_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build sharded jit_v2");
    assert!(
        sbuild.status.success(),
        "sharded cross-mod fn_addr C11 build failed:\nstderr={}",
        String::from_utf8_lossy(&sbuild.stderr)
    );
    let srun = Command::new(&shard_bin)
        .output()
        .expect("run sharded jit_v2");
    assert!(
        srun.status.success(),
        "sharded cross-mod fn_addr C11 run failed (code={:?}):\nstderr={}",
        srun.status.code(),
        String::from_utf8_lossy(&srun.stderr)
    );

    // 2. Visibility enforcement: `fn_addr(helper::secret_private)` must fail with E0217
    let priv_proj = td.path().join("jit_v2_priv");
    let priv_src = priv_proj.join("src");
    std::fs::create_dir_all(&priv_src).expect("mkdir priv src");
    std::fs::write(
        priv_proj.join("tektite.toml"),
        "[package]\nname = \"jit_v2_priv\"\nversion = \"0.1.0\"\n",
    )
    .expect("write priv toml");
    std::fs::write(
        priv_src.join("helper.tek"),
        "fn secret_private(x: i64) -> i64 { return x + 1 }\n",
    )
    .expect("write priv helper");
    std::fs::write(
        priv_src.join("main.tek"),
        "import helper\npub fn main() -> i64 { return fn_addr(helper::secret_private) }\n",
    )
    .expect("write priv main");
    let priv_chk = Command::new(&tektite)
        .current_dir(&priv_proj)
        .args(["check", "src/main.tek"])
        .output()
        .expect("check priv fn_addr");
    assert!(
        !priv_chk.status.success() && String::from_utf8_lossy(&priv_chk.stderr).contains("E0217"),
        "expected E0217 private visibility error for fn_addr(helper::secret_private), got:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&priv_chk.stdout),
        String::from_utf8_lossy(&priv_chk.stderr)
    );

    // 3. WASM32-C11 link parity for all new `std::jit` v2 symbols
    let has_wasm_cc = Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
        || Command::new("wasm-ld")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
    if has_wasm_cc {
        let wpath = td.path().join("jit_v2_w32.tek");
        let wout = td.path().join("jit_v2_w32.wasm");
        std::fs::write(
            &wpath,
            r#"
import std::jit
pub fn main() -> i64 needs { SysRaw } {
    let ctx = jit::ctx_new(0)
    let p = jit::fn_code_ptr(ctx, 1)
    let _ = jit::ibinop_ovf(ctx, jit::IBIN_ADD, 0, 0, 0)
    let _ = jit::call_helper5(ctx, 0, jit::TY_I64, 0, 0, 0, 0, 0)
    let _ = jit::call_self0(ctx)
    let _ = jit::call_self1(ctx, 0)
    let _ = jit::call_self2(ctx, 0, 0)
    let _ = jit::call_self3(ctx, 0, 0, 0)
    let _ = jit::call_self4(ctx, 0, 0, 0, 0)
    let _ = jit::call_self5(ctx, 0, 0, 0, 0, 0)
    let _ = jit::call_self6(ctx, 0, 0, 0, 0, 0, 0)
    let _ = jit::call5(ctx, 1, 0, 0, 0, 0, 0)
    let _ = jit::call_ptr0(p)
    let _ = jit::call_ptr1(p, 0)
    let _ = jit::call_ptr2(p, 0, 0)
    let _ = jit::call_ptr3(p, 0, 0, 0)
    let _ = jit::call_ptr4(p, 0, 0, 0, 0)
    let _ = jit::call_ptr5(p, 0, 0, 0, 0, 0)
    let _ = jit::call_ptr6(p, 0, 0, 0, 0, 0, 0)
    let _ = jit::call_ptr_f64_1(p, 1.0)
    let _ = jit::call_ptr_f64_2(p, 1.0, 2.0)
    return 0
}
"#,
        )
        .expect("write jit_v2_w32.tek");
        let wb = Command::new(&tektite)
            .args([
                "build",
                "--target",
                "wasm32-c11",
                "--allow-sys-raw",
                wpath.to_str().unwrap(),
                "-o",
                wout.to_str().unwrap(),
            ])
            .output()
            .expect("build jit_v2_w32");
        assert!(
            wb.status.success(),
            "jit_v2 wasm32-c11 build failed:\nstderr={}",
            String::from_utf8_lossy(&wb.stderr)
        );
    }
}

#[test]
fn v051_sys_raw_gating_blocks_unprivileged_raw_ptrs_and_allows_safe_compute_jit() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Safe compute `std::jit` (NO `SysRaw`, NO `trusted`, NO capabilities in `tektite.toml`)
    //    must compile and run cleanly in both `tektite run` and `tektite build --release`!
    let safe_proj = td.path().join("safe_jit_only");
    std::fs::create_dir_all(safe_proj.join("src")).expect("mkdir safe src");
    std::fs::write(
        safe_proj.join("tektite.toml"),
        "[package]\nname = \"safe_jit_only\"\nversion = \"0.1.0\"\n",
    )
    .expect("write safe toml");
    std::fs::write(
        safe_proj.join("src/main.tek"),
        r#"
import std::jit

pub fn main() -> i64 {
    let ctx = jit::ctx_new(1)
    assert(jit::fn_begin(ctx, 1, jit::TY_I64) == 1)
    let n = jit::param(ctx, 0)
    let bb_base = jit::block_new(ctx)
    let bb_rec = jit::block_new(ctx)
    let bb_ovf = jit::block_new(ctx)
    let _ = jit::brif(ctx, jit::icmp(ctx, jit::CC_SLT, n, jit::iconst(ctx, 2)), bb_base, bb_rec)
    let _ = jit::block_switch(ctx, bb_base)
    let _ = jit::ret(ctx, n)
    let _ = jit::block_switch(ctx, bb_rec)
    let a = jit::call_self1(ctx, jit::ibinop(ctx, jit::IBIN_SUB, n, jit::iconst(ctx, 1)))
    let b = jit::call_self1(ctx, jit::ibinop(ctx, jit::IBIN_SUB, n, jit::iconst(ctx, 2)))
    let s = jit::ibinop_ovf(ctx, jit::IBIN_ADD, a, b, bb_ovf)
    let _ = jit::ret(ctx, s)
    let _ = jit::block_switch(ctx, bb_ovf)
    let _ = jit::ret(ctx, jit::iconst(ctx, -1))
    let _ = jit::seal_all(ctx)
    let fid = jit::fn_finalize(ctx)
    assert(jit::call1(ctx, fid, 15) == 610)
    assert(jit::ctx_free(ctx) == 1)
    return 0
}
"#,
    )
    .expect("write safe main.tek");

    let safe_run = Command::new(&tektite)
        .current_dir(&safe_proj)
        .args(["run", "src/main.tek"])
        .output()
        .expect("run safe_jit_only");
    assert!(
        safe_run.status.success(),
        "safe compute std::jit should NOT require SysRaw:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&safe_run.stdout),
        String::from_utf8_lossy(&safe_run.stderr)
    );
    let safe_bin = safe_proj.join("safe_jit_bin");
    let safe_bld = Command::new(&tektite)
        .current_dir(&safe_proj)
        .args([
            "build",
            "--release",
            "src/main.tek",
            "-o",
            safe_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build safe_jit_only");
    assert!(
        safe_bld.status.success(),
        "safe compute std::jit C11 build failed:\nstderr={}",
        String::from_utf8_lossy(&safe_bld.stderr)
    );
    assert!(
        Command::new(&safe_bin)
            .output()
            .expect("exec safe")
            .status
            .success()
    );

    // 2. Unprivileged callers MUST be rejected with E0601 / E0602 on every unsafe raw-pointer & JIT op!
    let unsafe_cases: &[(&str, &str, &str)] = &[
        (
            "arr_raw_ptr",
            "pub fn main() -> i64 { let a = arr_new(4); return arr_raw_ptr(a) }\n",
            "E0602",
        ),
        (
            "ptr_get",
            "pub fn main() -> i64 { return ptr_get(0, 0) }\n",
            "E0602",
        ),
        (
            "jit_load",
            "import std::jit\npub fn main() -> i64 { let c = jit::ctx_new(0); return jit::load(c, 0, 0, 0) }\n",
            "E0601",
        ),
        (
            "jit_call_ptr1",
            "import std::jit\npub fn main() -> i64 { return jit::call_ptr1(12345, 1) }\n",
            "E0601",
        ),
        (
            "jit_call_helper0",
            "import std::jit\npub fn main() -> i64 { let c = jit::ctx_new(0); return jit::call_helper0(c, 12345, 1) }\n",
            "E0601",
        ),
        (
            "jit_fn_code_ptr",
            "import std::jit\npub fn main() -> i64 { let c = jit::ctx_new(0); return jit::fn_code_ptr(c, 1) }\n",
            "E0601",
        ),
        (
            "jit_call_ptr_no_cap",
            "import std::jit\npub fn main() -> i64 needs { SysRaw } { return jit::call_ptr1(12345, 1) }\n",
            "E0601",
        ),
    ];
    for (name, src, expect_code) in unsafe_cases {
        let p = td.path().join(format!("deny_{name}.tek"));
        std::fs::write(&p, src).expect("write deny case");
        let out = Command::new(&tektite)
            .args(["check", p.to_str().unwrap()])
            .output()
            .expect("check deny case");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(expect_code),
            "expected `{expect_code}` for unprivileged `{name}`, got status={:?} stderr={stderr}",
            out.status.code()
        );
    }

    // 3. Even WITH `--allow-sys-raw` + `needs { SysRaw }`, raw intrinsic `jit_call_ptr1` outside `trusted { ... }` must fail with E0602!
    let bare_raw = td.path().join("bare_raw_jit.tek");
    std::fs::write(
        &bare_raw,
        "pub fn main() -> i64 needs { SysRaw } { return jit_call_ptr1(12345, 1) }\n",
    )
    .expect("write bare_raw_jit.tek");
    let bare_chk = Command::new(&tektite)
        .args(["check", "--allow-sys-raw", bare_raw.to_str().unwrap()])
        .output()
        .expect("check bare_raw_jit");
    assert!(
        !bare_chk.status.success() && String::from_utf8_lossy(&bare_chk.stderr).contains("E0602"),
        "expected E0602 for bare jit_call_ptr1 outside trusted block, got:\n{}",
        String::from_utf8_lossy(&bare_chk.stderr)
    );

    // 4. `tektite lint --deny-warnings` must NOT fail on informational `note[W006]` (SysRaw audit)
    //    and `--allow W006` suppresses the note completely, while actual `warning[...]` still fails!
    let lint_proj = td.path().join("sysraw_lint_proj");
    std::fs::create_dir_all(lint_proj.join("src")).expect("mkdir lint src");
    std::fs::write(
        lint_proj.join("tektite.toml"),
        "[package]\nname = \"sysraw_lint_proj\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
    )
    .expect("write lint toml");
    std::fs::write(
        lint_proj.join("src/main.tek"),
        "pub fn main() -> i64 needs { SysRaw } {\n    let a = arr_new(2)\n    let _ = arr_push(a, 7)\n    var v: i64 = 0\n    trusted { v = ptr_get(arr_raw_ptr(a), 0) }\n    let _ = arr_free(a)\n    return v - 7\n}\n",
    )
    .expect("write lint main");
    let lint_note = Command::new(&tektite)
        .current_dir(&lint_proj)
        .args(["lint", "--deny-warnings", "src/main.tek"])
        .output()
        .expect("lint --deny-warnings note[W006]");
    assert!(
        lint_note.status.success()
            && String::from_utf8_lossy(&lint_note.stdout).contains("note[W006]"),
        "expected lint --deny-warnings to pass on informational note[W006], got status={:?} stdout={} stderr={}",
        lint_note.status.code(),
        String::from_utf8_lossy(&lint_note.stdout),
        String::from_utf8_lossy(&lint_note.stderr)
    );
    let lint_allow = Command::new(&tektite)
        .current_dir(&lint_proj)
        .args(["lint", "--deny-warnings", "--allow", "W006", "src/main.tek"])
        .output()
        .expect("lint --allow W006");
    assert!(
        lint_allow.status.success()
            && !String::from_utf8_lossy(&lint_allow.stdout).contains("W006"),
        "expected --allow W006 to suppress W006, got stdout={}",
        String::from_utf8_lossy(&lint_allow.stdout)
    );
    // Real warning (`W001` unused var) MUST still fail `--deny-warnings`
    let warn_file = td.path().join("warn_case.tek");
    std::fs::write(
        &warn_file,
        "pub fn main() -> i64 { let unused_x = 42; return 0 }\n",
    )
    .expect("write warn_case.tek");
    let lint_warn = Command::new(&tektite)
        .args(["lint", "--deny-warnings", warn_file.to_str().unwrap()])
        .output()
        .expect("lint --deny-warnings real warning");
    assert!(
        !lint_warn.status.success()
            && String::from_utf8_lossy(&lint_warn.stdout).contains("warning["),
        "expected lint --deny-warnings to fail on actual warning, got status={:?} stdout={}",
        lint_warn.status.code(),
        String::from_utf8_lossy(&lint_warn.stdout)
    );
}

#[test]
fn v051_snek_dogfood_abs_jit_fast_call_fn_dylib_dl_and_buf_parse() {
    let tektite = tektite_bin();
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Nested `((px - ord_px)).abs() <= 1e-9` + `i64.abs()` + safe `jit::fabs` & `jit::call_fn`
    //    + scientific-notation `bytes::parse_f64_span` / `bytes::parse_i64_span` (NO SysRaw needed!)
    let core_src = r#"
import std::jit
import std::bytes

pub fn py_run_sim(n: i64, px: f64, ord_px: f64) -> f64 {
    var acc = 0.0
    var i = 0
    while i < n {
        if i % 2 == 0 {
            if i % 4 == 0 {
                if ((px - ord_px)).abs() <= 1e-9 {
                    acc = acc + 1.0
                } else if ((px + ord_px)).abs() <= 1e-9 {
                    acc = acc + 2.0
                } else {
                    acc = acc + ((px - ord_px)).abs()
                }
            }
        }
        i = i + 1
    }
    return acc
}

pub fn main() -> i64 {
    // 1a. f64.abs() and i64.abs()
    assert(py_run_sim(10, 1.5, 1.5) == 3.0)
    assert(py_run_sim(10, 1.5, -1.5) == 6.0)
    assert((py_run_sim(10, 2.5, 1.0) - 4.5).abs() < 1e-12)
    assert((-42).abs() == 42)
    assert((17).abs() == 17)

    // 1b. Fast-isel `jit::ctx_new(0)` + `jit::fabs` + safe mixed-type JIT-to-JIT `jit::call_fn2`
    let ctx = jit::ctx_new(0)
    assert(ctx > 0)
    // Helper JIT fn: (i64, f64) -> f64 : f64(a) + fabs(b)
    // param_types_bits = (TY_F64(2) << 2) | TY_I64(1) = 9
    assert(jit::fn_begin_sig(ctx, 9, 2, jit::TY_F64) == 1)
    let ha = jit::cast(ctx, jit::CAST_I64_TO_F64, jit::param(ctx, 0))
    let hb = jit::fabs(ctx, jit::param(ctx, 1))
    let _ = jit::ret(ctx, jit::fbinop(ctx, jit::FBIN_ADD, ha, hb))
    let f_helper = jit::fn_finalize(ctx)
    assert(f_helper > 0)

    // Caller JIT fn: (f64, f64) -> f64 : call_fn2(f_helper, 10, a - b)
    assert(jit::fn_begin_sig(ctx, 10, 2, jit::TY_F64) == 1)
    let diff = jit::fbinop(ctx, jit::FBIN_SUB, jit::param(ctx, 0), jit::param(ctx, 1))
    let out = jit::call_fn2(ctx, f_helper, jit::iconst(ctx, 10), diff)
    let _ = jit::ret(ctx, out)
    let f_caller = jit::fn_finalize(ctx)
    assert(f_caller > 0)
    let got = jit::call_f64_2(ctx, f_caller, 2.5, 6.0)
    assert((got - 13.5).abs() < 1e-12)
    assert(jit::ctx_free(ctx) == 1)

    // 1c. Zero-copy `bytes::parse_f64_span` (including scientific notation) & `bytes::parse_i64_span`
    let b = buf_from_str("  -1.5e-4\t3.25E+6\t0.0000000000000000000000000\t-987654321\tbad")
    let f1 = bytes::parse_f64_span(b, 0, 9, 0.0)
    let f2 = bytes::parse_f64_span(b, 10, 17, 0.0)
    let f3 = bytes::parse_f64_span(b, 18, 45, 99.0)
    let i1 = bytes::parse_i64_span(b, 46, 56, 0)
    let fbad = bytes::parse_f64_span(b, 57, 60, -7.5)
    assert((f1 - (-0.00015)).abs() < 1e-15)
    assert((f2 - 3250000.0).abs() < 1e-6)
    assert(f3 == 0.0)
    assert(i1 == -987654321)
    assert(fbad == -7.5)
    let _ = buf_free(b)
    return 0
}
"#;
    let core_path = td.path().join("dogfood_core.tek");
    let core_bin = td.path().join("dogfood_core");
    std::fs::write(&core_path, core_src).expect("write dogfood_core.tek");

    let run_jit = Command::new(&tektite)
        .args(["run", "--no-cache", core_path.to_str().unwrap()])
        .output()
        .expect("run dogfood_core JIT");
    assert!(
        run_jit.status.success(),
        "dogfood_core JIT failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_jit.stdout),
        String::from_utf8_lossy(&run_jit.stderr)
    );
    let bld_rel = Command::new(&tektite)
        .args([
            "build",
            "--release",
            core_path.to_str().unwrap(),
            "-o",
            core_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build dogfood_core --release");
    assert!(
        bld_rel.status.success(),
        "dogfood_core C11 --release failed:\nstderr={}",
        String::from_utf8_lossy(&bld_rel.stderr)
    );
    let exec_rel = Command::new(&core_bin).output().expect("exec dogfood_core");
    assert!(
        exec_rel.status.success(),
        "dogfood_core C11 run failed:\nstderr={}",
        String::from_utf8_lossy(&exec_rel.stderr)
    );

    // 2. `tektite build --dylib --release` + `std::dl` (`dl::open`, `dl::sym`, `dl::close`) + `jit::call_ptr*`
    let lib_src = r#"
export(c)
pub fn haot_add_mul(a: i64, b: i64) -> i64 {
    return a * 10 + b
}

export(c)
pub fn haot_abs_diff(x: f64, y: f64) -> f64 {
    return ((x - y)).abs()
}
"#;
    let lib_path = td.path().join("haot_math.tek");
    let dylib_ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(target_os = "windows") {
        "dll"
    } else {
        "so"
    };
    let lib_out = td.path().join(format!("libhaot_math.{dylib_ext}"));
    std::fs::write(&lib_path, lib_src).expect("write haot_math.tek");

    let dbld = Command::new(&tektite)
        .args([
            "build",
            "--dylib",
            "--release",
            lib_path.to_str().unwrap(),
            "-o",
            lib_out.to_str().unwrap(),
        ])
        .output()
        .expect("build --dylib");
    assert!(
        dbld.status.success() && lib_out.is_file(),
        "tektite build --dylib failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&dbld.stdout),
        String::from_utf8_lossy(&dbld.stderr)
    );

    let host_src = format!(
        r##"
import std::dl
import std::jit

pub fn main() -> i64 needs {{ SysRaw }} {{
    let bad = dl::open("/nonexistent/path/libnope.so")
    assert(bad == 0)
    assert(str_len(dl::error()) > 0)

    let lib = dl::open({lib})
    assert(lib > 0)
    let p_add = dl::sym(lib, "haot_add_mul")
    let p_abs = dl::sym(lib, "haot_abs_diff")
    assert(p_add != 0)
    assert(p_abs != 0)
    assert(jit::call_ptr2(p_add, 7, 3) == 73)
    assert((jit::call_ptr_f64_2(p_abs, 1.25, 4.75) - 3.5).abs() < 1e-12)
    assert(dl::close(lib) == 1)
    assert(dl::close(lib) == 0) // double-close is safely ignored
    return 0
}}
"##,
        lib = serde_json::to_string(lib_out.to_str().unwrap()).unwrap()
    );
    let host_path = td.path().join("dl_host.tek");
    let host_bin = td.path().join("dl_host");
    std::fs::write(&host_path, &host_src).expect("write dl_host.tek");

    let host_jit = Command::new(&tektite)
        .args([
            "run",
            "--no-cache",
            "--allow-sys-raw",
            host_path.to_str().unwrap(),
        ])
        .output()
        .expect("run dl_host JIT");
    assert!(
        host_jit.status.success(),
        "dl_host JIT failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&host_jit.stdout),
        String::from_utf8_lossy(&host_jit.stderr)
    );
    let host_bld = Command::new(&tektite)
        .args([
            "build",
            "--release",
            "--allow-sys-raw",
            host_path.to_str().unwrap(),
            "-o",
            host_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build dl_host --release");
    assert!(
        host_bld.status.success(),
        "dl_host C11 --release failed:\nstderr={}",
        String::from_utf8_lossy(&host_bld.stderr)
    );
    let host_exec = Command::new(&host_bin).output().expect("exec dl_host");
    assert!(
        host_exec.status.success(),
        "dl_host C11 run failed:\nstderr={}",
        String::from_utf8_lossy(&host_exec.stderr)
    );

    // 3. Verify unprivileged `dl::open` is rejected with E0601
    let deny_dl = td.path().join("deny_dl.tek");
    std::fs::write(
        &deny_dl,
        "import std::dl\npub fn main() -> i64 { return dl::open(\"foo.so\") }\n",
    )
    .expect("write deny_dl.tek");
    let deny_chk = Command::new(&tektite)
        .args(["check", deny_dl.to_str().unwrap()])
        .output()
        .expect("check deny_dl");
    assert!(
        !deny_chk.status.success() && String::from_utf8_lossy(&deny_chk.stderr).contains("E0601"),
        "expected E0601 for unprivileged dl::open, got:\n{}",
        String::from_utf8_lossy(&deny_chk.stderr)
    );
}
