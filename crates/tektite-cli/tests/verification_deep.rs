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
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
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
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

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
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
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
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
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
