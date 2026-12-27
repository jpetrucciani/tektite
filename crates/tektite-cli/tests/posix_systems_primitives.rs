//! End-to-end tests for Groups 1–7 POSIX, Linux, and binary-encoding systems primitives
//! (pure-`.tek` `back9-mux`, `9P2000.L`, FUSE 7.x, SSH/PTY, K8s TLS/WebSocket, L3 TUN).
//!
//! Verifies every primitive across:
//! 1. Cranelift JIT (`tektite test`)
//! 2. AOT C11 release native binary (`tektite build --release` + execution)
//! 3. `SysRaw` + `trusted` capability enforcement (`tektite check --error-format=json`)

use std::path::PathBuf;
use std::process::Command;

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn build_and_run_both_jit_and_aot(name: &str, tek_src: &str, needs_sys_raw: bool) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let caps = if needs_sys_raw {
        "capabilities = [\"sys_raw\"]\n"
    } else {
        ""
    };
    std::fs::write(
        tmp.path().join("tektite.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n{caps}"),
    )
    .expect("write tektite.toml");

    let src_path = tmp.path().join("main.tek");
    std::fs::write(&src_path, tek_src).expect("write main.tek");

    // 1. Cranelift JIT (`tektite test`)
    let jit = Command::new(tektite_bin())
        .args(["test", &src_path.display().to_string(), "--json"])
        .output()
        .expect("run tektite test");
    assert!(
        jit.status.success(),
        "{name} JIT test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // 2. AOT C11 release binary (`tektite build --release` + execute)
    let bin_path = tmp.path().join(name);
    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            &src_path.display().to_string(),
            "-o",
            &bin_path.display().to_string(),
        ])
        .output()
        .expect("run tektite build --release");
    assert!(
        build.status.success(),
        "{name} AOT build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&bin_path)
        .current_dir(tmp.path())
        .output()
        .expect("execute AOT binary");
    assert!(
        run.status.success(),
        "{name} AOT binary exited with {:?}:\nstdout:\n{}\nstderr:\n{}",
        run.status.code(),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("ALL_OK"),
        "{name} AOT stdout missing ALL_OK:\n{stdout}"
    );
}

#[test]
#[cfg(unix)]
fn fd_read_results_are_dropped_at_scope_exit() {
    let input = tempfile::NamedTempFile::new().expect("tempfile");
    std::fs::write(input.path(), b"abc").expect("write input");
    let src = format!(
        r#"
fn read_bytes(fd: i64) -> i64 needs {{ SysRaw }} {{
    trusted {{
        let first = fd_read(fd, 1)
        let last = fd_pread(fd, 2, 1)
        let rest = fd_read_exact(fd, 2)
        assert_eq(bytes_get_u8(first, 0), 97)
        assert_eq(bytes_get_u8(last, 0), 99)
        assert_eq(bytes_len(rest), 2)
    }}
    return 1
}}

fn check_cleanup() -> i64 needs {{ SysRaw }} {{
    trusted {{
        let fd = fd_open("{path}", 0, 0)
        assert(fd >= 0)
        let baseline = rt_live_handles()
        assert_eq(read_bytes(fd), 1)
        assert_eq(rt_live_handles(), baseline)
        assert_eq(fd_close(fd), 0)
    }}
    return 1
}}

test "fd_read_cleanup" {{
    assert_eq(check_cleanup(), 1)
}}

pub fn main() -> i64 needs {{ SysRaw }} {{
    assert_eq(check_cleanup(), 1)
    let _ = str_print("ALL_OK")
    return 0
}}
"#,
        path = input.path().display(),
    );
    build_and_run_both_jit_and_aot("fd_read_cleanup", &src, true);
}

#[test]
#[cfg(unix)]
fn groups_1_to_7_end_to_end_jit_and_aot() {
    let tmp_work = tempfile::tempdir().expect("work tempdir");
    let work_dir = tmp_work.path().display().to_string();

    let src = format!(
        r#"
fn run_group1_fds(base: Str) -> i64 needs {{ SysRaw }} {{
    let p = str_concat(base, "/g1_file.bin")
    let o_creat = 64
    let o_rdwr = 2
    let o_trunc = 512
    let o_cloexec = 524288
    let flags = o_rdwr | o_creat | o_trunc | o_cloexec

    trusted {{
        // Missing file sets ENOENT (2)
        let bad = fd_open(str_concat(base, "/does_not_exist_999"), 0, 0)
        assert_eq(bad, -1)
        assert_eq(sys_last_errno(), 2)

        // Open, pwrite/pread, write_all/read_exact
        let fd = fd_open(p, flags, 420)
        assert(fd >= 0)
        let hdr = bytes_from_str("BACK9-HDR!")
        assert_eq(fd_write_all(fd, hdr), 10)
        let patch = bytes_from_str("MUX")
        assert_eq(fd_pwrite(fd, 6, patch), 3)
        let got = fd_pread(fd, 0, 10)
        assert_eq(str_eq(bytes_to_str(got), "BACK9-MUX!"), 1)
        assert_eq(fs_fsync(fd), 0)
        assert_eq(fd_close(fd), 0)

        // Re-open read-only and read_exact
        let rfd = fd_open(p, 0, 0)
        assert(rfd >= 0)
        let exact = fd_read_exact(rfd, 10)
        assert_eq(bytes_len(exact), 10)
        assert_eq(str_eq(bytes_to_str(exact), "BACK9-MUX!"), 1)
        assert_eq(fd_close(rfd), 0)

        // Socketpair + nonblocking + multi-FD fd_poll (both IntArr and Vec)
        let pair = fd_socketpair()
        assert(pair > 0)
        let left = fd_pair_left(pair)
        let right = fd_pair_right(pair)
        assert(left >= 0)
        assert(right >= 0)
        assert_eq(fd_set_nonblocking(left, 1), 0)

        let arr_fds = arr_new(2)
        arr_push(arr_fds, left)
        arr_push(arr_fds, right)
        assert_eq(fd_poll(arr_fds, 5), -1)

        let msg = bytes_from_str("ping9")
        assert_eq(fd_write(right, msg), 5)
        assert_eq(fd_poll(arr_fds, 500), 0)

        let vec_fds = vec_new()
        vec_push(vec_fds, right)
        vec_push(vec_fds, left)
        assert_eq(fd_poll(vec_fds, 500), 1)

        let rd = fd_read(left, 64)
        assert_eq(str_eq(bytes_to_str(rd), "ping9"), 1)
        assert_eq(fd_close(left), 0)
        assert_eq(fd_close(right), 0)
    }}
    return 1
}}

fn run_group2_proc_and_pty(base: Str) -> i64 needs {{ SysRaw }} {{
    trusted {{
        // Subprocess with real argv containing spaces, custom cwd, and env override
        let args = svec_new()
        svec_push(args, "-c")
        svec_push(args, "read line; printf '%s|%s|%s' \"$line\" \"$BACK9_TEST_ENV\" \"$1\"")
        svec_push(args, "sh")
        svec_push(args, "arg with spaces")

        let env_kv = svec_new()
        svec_push(env_kv, "BACK9_TEST_ENV=hello world")

        let h = proc_spawn("/bin/sh", args, base, env_kv)
        assert(h > 0)
        assert(proc_pid(h) > 0)

        let in_fd = proc_stdin_fd(h)
        let out_fd = proc_stdout_fd(h)
        let err_fd = proc_stderr_fd(h)
        assert(in_fd >= 0)
        assert(out_fd >= 0)
        assert(err_fd >= 0)

        let payload = bytes_from_str("from-pipe\n")
        assert_eq(fd_write_all(in_fd, payload), 10)
        assert_eq(proc_close_stdin(h), 0)

        let fds = arr_new(1)
        arr_push(fds, out_fd)
        assert_eq(fd_poll(fds, 5000), 0)

        let out_b = fd_read(out_fd, 256)
        let out_s = bytes_to_str(out_b)
        assert_eq(str_eq(out_s, "from-pipe|hello world|arg with spaces"), 1)
        assert_eq(proc_wait(h), 0)

        // Subprocess try_wait (-2 while running) + proc_kill
        let sargs = svec_new()
        svec_push(sargs, "-c")
        svec_push(sargs, "sleep 30")
        let empty_env = svec_new()
        let sh = proc_spawn("/bin/sh", sargs, "", empty_env)
        assert(sh > 0)
        assert_eq(proc_try_wait(sh), -2)
        assert_eq(proc_kill(sh, "KILL"), 0)
        let rc = proc_wait(sh)
        assert(rc >= 128)

        // Real POSIX PTY spawn + resize + read + wait
        let pargs = svec_new()
        svec_push(pargs, "-c")
        svec_push(pargs, "printf 'PTY_READY\\n'")
        let ph = pty_spawn("/bin/sh", pargs, base, 24, 80)
        assert(ph > 0)
        let mfd = pty_master_fd(ph)
        assert(mfd >= 0)
        assert_eq(pty_resize(ph, 40, 120), 0)

        let pfds = arr_new(1)
        arr_push(pfds, mfd)
        assert_eq(fd_poll(pfds, 5000), 0)
        let pout = fd_read(mfd, 256)
        assert_eq(str_contains(bytes_to_str(pout), "PTY_READY"), 1)
        assert_eq(pty_wait(ph), 0)

        // Non-TTY raw mode returns -1 cleanly; TTY geometry always positive
        assert_eq(tty_enter_raw(-1), -1)
        assert_eq(tty_restore(-1), -1)
        assert(sys_tty_cols() > 0)
        assert(sys_tty_rows() > 0)
    }}
    return 1
}}

fn run_group3_fs(base: Str) -> i64 needs {{ SysRaw }} {{
    let sub = str_concat(base, "/sub_dir")
    let _ = fs_remove_dir_all(sub)
    assert_eq(fs_mkdir_all(sub), 1)
    let file_a = str_concat(sub, "/alpha.txt")
    let file_hl = str_concat(sub, "/alpha_hard.txt")
    let link_a = str_concat(sub, "/alpha_sym")
    let empty_dir = str_concat(sub, "/empty_rm")
    assert_eq(fs_mkdir_all(empty_dir), 1)

    assert_eq(fs_write_str(file_a, "0123456789ABCDEF"), 16)
    assert_eq(fs_symlink(file_a, link_a), 1)

    // Symlink-aware lstat: regular file vs symlink (S_IFMT=0o170000=61440, S_IFLNK=0o120000=40960)
    let fmode = fs_lstat_mode(file_a)
    let lmode = fs_lstat_mode(link_a)
    assert_eq(fmode & 61440, 32768)
    assert_eq(lmode & 61440, 40960)
    assert_eq(fs_lstat_size(file_a), 16)
    assert(fs_lstat_ino(file_a) > 0)
    assert(fs_lstat_nlink(file_a) >= 1)
    assert(fs_lstat_uid(file_a) >= 0)
    assert(fs_lstat_gid(file_a) >= 0)

    // Hardlink shares inode and increments nlink
    assert_eq(fs_link(file_a, file_hl), 0)
    assert_eq(fs_lstat_ino(file_a), fs_lstat_ino(file_hl))
    assert(fs_lstat_nlink(file_a) >= 2)

    // Truncate + utimes
    assert_eq(fs_truncate(file_a, 5), 0)
    assert_eq(fs_lstat_size(file_a), 5)
    assert_eq(fs_utimes(file_a, 1700000100, 1700000200), 0)
    assert_eq(fs_lstat_atime(file_a), 1700000100)
    assert_eq(fs_lstat_mtime(file_a), 1700000200)
    assert(fs_lstat_ctime(file_a) > 0)

    // rmdir + chdir + statfs_json
    assert_eq(fs_rmdir(empty_dir), 1)
    let statfs = fs_statfs_json(sub)
    assert_eq(str_contains(statfs, "\"bsize\":"), 1)
    assert_eq(str_contains(statfs, "\"blocks\":"), 1)
    assert_eq(str_contains(statfs, "\"namelen\":"), 1)

    let orig_cwd = fs_realpath(".")
    assert_eq(fs_chdir(sub), 0)
    assert_eq(fs_chdir(orig_cwd), 0)

    // Confined path resolution (safe + escape rejection)
    trusted {{
        let ok_p = sys_resolve_beneath_path(base, "sub_dir/alpha.txt")
        assert_eq(str_ends_with(ok_p, "/sub_dir/alpha.txt"), 1)

        let esc_p = sys_resolve_beneath_path(base, "../../etc/passwd")
        assert_eq(str_len(esc_p), 0)
        assert_eq(sys_last_errno(), 13)
    }}
    return 1
}}

fn run_group4_5_linux_syscalls() -> i64 needs {{ SysRaw }} {{
    // Exercise Groups 4 & 5 entry points safely with invalid/nonexistent targets so both
    // Cranelift JIT and AOT C11 link & verify error-path errno handling without mutating host state.
    trusted {{
        assert_eq(sys_unshare(1), -1)
        assert(sys_last_errno() > 0)

        assert_eq(sys_mount("", "/nonexistent_tektite_back9_mp", "ext4", 0, ""), -1)
        assert(sys_last_errno() > 0)

        assert_eq(sys_umount("/nonexistent_tektite_back9_mp", 2), -1)
        assert(sys_last_errno() > 0)

        assert_eq(sys_fuse_mount("/nonexistent_tektite_back9_mp", ""), -1)
        assert(sys_last_errno() > 0)

        assert_eq(sys_net_if_up("nonexistent_tk99", "10.99.0.2", 24, 1500), -1)
        assert(sys_last_errno() > 0)

        assert_eq(sys_net_route_default("nonexistent_tk99", "10.99.0.1"), -1)
        assert(sys_last_errno() > 0)

        // Ensure write_id_maps & tun_open are linked & reachable (guarded behind false branch
        // so we never mutate /proc/self/uid_map or allocate a host tun device during tests).
        let zero = 0
        if zero == 1 {{
            let _ = sys_write_id_maps(1000, 1000)
            let _ = sys_tun_open("tun99")
        }}
    }}
    return 1
}}

fn run_group6_encoding_and_net() -> i64 needs {{ SysRaw }} {{
    // bytes_push_u64_be / bytes_read_u64_be (both builtin and method syntax)
    let b = bytes_new()
    let val = 72623859790382856
    bytes_push_u64_be(b, val)
    b.push_u64_be(val)
    assert_eq(bytes_len(b), 16)
    assert_eq(bytes_get_u8(b, 0), 1)
    assert_eq(bytes_get_u8(b, 1), 2)
    assert_eq(bytes_get_u8(b, 7), 8)
    assert_eq(bytes_read_u64_be(b, 0), val)
    assert_eq(b.read_u64_be(8), val)

    // Base64 encode/decode round-trip (including 0x00 and 0xFF)
    let raw = bytes_new()
    bytes_push_u8(raw, 0)
    bytes_push_u8(raw, 255)
    bytes_push_u8(raw, 65)
    bytes_push_u8(raw, 66)
    let enc = base64_encode(raw)
    assert_eq(str_eq(enc, "AP9BQg=="), 1)
    let dec = base64_decode(enc)
    assert_eq(bytes_eq(raw, dec), 1)

    // RFC 6455 §1.3 WebSocket Sec-WebSocket-Accept vector via crypto_sha1_buf + base64_encode
    let ws_in = bytes_from_str("dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    let digest = crypto_sha1_buf(ws_in)
    assert_eq(bytes_len(digest), 20)
    let accept = base64_encode(digest)
    assert_eq(str_eq(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), 1)

    // Ephemeral TCP listener + net_tcp_port + net_socket_fd + unified fd_poll + tls_fd(-1)
    assert_eq(tls_fd(-1), -1)
    let lst = net_tcp_listen("127.0.0.1", 0, 16)
    assert(lst >= 0)
    let port = net_tcp_port(lst)
    assert(port > 0)
    let cli = net_tcp_connect("127.0.0.1", port, 2000)
    assert(cli >= 0)

    trusted {{
        let lfd = net_socket_fd(lst)
        assert(lfd >= 0)
        let pfds = arr_new(1)
        arr_push(pfds, lfd)
        assert_eq(fd_poll(pfds, 2000), 0)
    }}

    let srv = net_tcp_accept(lst, 2000)
    assert(srv >= 0)
    let out_buf = buf_from_str("ws-ok")
    assert_eq(net_write_buf(cli, out_buf, 0, 5), 5)

    trusted {{
        let sfd = net_socket_fd(srv)
        assert(sfd >= 0)
        let sfds = arr_new(1)
        arr_push(sfds, sfd)
        assert_eq(fd_poll(sfds, 2000), 0)
    }}

    let in_buf = buf_new(32)
    assert_eq(net_read_buf(srv, in_buf, 32), 5)
    assert_eq(str_eq(buf_to_str(in_buf, 0, 5), "ws-ok"), 1)
    net_close(srv)
    net_close(cli)
    net_close(lst)
    return 1
}}

fn worker_push_bytes(ch: i64) -> i64 {{
    let b = bytes_from_str("cross-thread-bytes")
    chan_send(ch, b)
    return 1
}}

fn run_group7_sync_and_bytes_mt() -> i64 {{
    let mu = mutex_new()
    assert(mu >= 0)
    assert_eq(mutex_lock(mu), 1)
    assert_eq(mutex_unlock(mu), 1)
    mutex_free(mu)

    let ch = chan_new(4)
    let th = thread_spawn(worker_push_bytes, ch)
    let recv_b = chan_recv(ch)
    let _ = thread_join(th)
    assert_eq(str_eq(bytes_to_str(recv_b), "cross-thread-bytes"), 1)
    chan_close(ch)
    return 1
}}

test "groups_1_to_7_posix_systems_primitives" {{
    let base = "{work_dir}"
    assert_eq(run_group1_fds(base), 1)
    assert_eq(run_group2_proc_and_pty(base), 1)
    assert_eq(run_group3_fs(base), 1)
    assert_eq(run_group4_5_linux_syscalls(), 1)
    assert_eq(run_group6_encoding_and_net(), 1)
    assert_eq(run_group7_sync_and_bytes_mt(), 1)
}}

pub fn main() -> i64 needs {{ SysRaw }} {{
    let base = "{work_dir}"
    assert_eq(run_group1_fds(base), 1)
    assert_eq(run_group2_proc_and_pty(base), 1)
    assert_eq(run_group3_fs(base), 1)
    assert_eq(run_group4_5_linux_syscalls(), 1)
    assert_eq(run_group6_encoding_and_net(), 1)
    assert_eq(run_group7_sync_and_bytes_mt(), 1)
    let _ = str_print("ALL_OK")
    return 0
}}
"#
    );

    build_and_run_both_jit_and_aot("posix_sys_all_groups", &src, true);
}

#[test]
fn sys_raw_capability_and_trusted_block_enforced_for_new_primitives() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Missing `capabilities = ["sys_raw"]` in tektite.toml -> E0601
    std::fs::write(
        tmp.path().join("tektite.toml"),
        "[package]\nname = \"no-cap\"\nversion = \"0.1.0\"\n",
    )
    .expect("write manifest");
    let no_cap = tmp.path().join("no_cap.tek");
    std::fs::write(
        &no_cap,
        "pub fn main() -> i64 needs { SysRaw } {\n    trusted {\n        return fd_open(\"/dev/null\", 0, 0)\n    }\n}\n",
    )
    .expect("write no_cap.tek");
    let out1 = Command::new(tektite_bin())
        .args([
            "check",
            &no_cap.display().to_string(),
            "--error-format=json",
        ])
        .output()
        .expect("check no_cap");
    assert!(!out1.status.success(), "must reject missing sys_raw cap");
    let s1 = String::from_utf8_lossy(&out1.stdout);
    assert!(s1.contains("E0601"), "expected E0601, got: {s1}");

    // 2. Capability granted, but missing `trusted { ... }` block -> E0602
    let tmp2 = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp2.path().join("tektite.toml"),
        "[package]\nname = \"with-cap\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
    )
    .expect("write manifest");
    let no_trusted = tmp2.path().join("no_trusted.tek");
    std::fs::write(
        &no_trusted,
        "pub fn main() -> i64 needs { SysRaw } {\n    return sys_tun_open(\"tun0\")\n}\n",
    )
    .expect("write no_trusted.tek");
    let out2 = Command::new(tektite_bin())
        .args([
            "check",
            &no_trusted.display().to_string(),
            "--error-format=json",
        ])
        .output()
        .expect("check no_trusted");
    assert!(!out2.status.success(), "must reject missing trusted block");
    let s2 = String::from_utf8_lossy(&out2.stdout);
    assert!(s2.contains("E0602"), "expected E0602, got: {s2}");
}

#[test]
#[cfg(unix)]
fn std_module_constants_and_wrappers_work_jit_and_aot() {
    let src = r#"
import std::sys_raw
import std::bytes
import std::fs
import std::crypto
import std::net

fn check_std_exports() -> i64 needs { SysRaw } {
    assert_eq(O_RDONLY, 0)
    assert_eq(O_WRONLY, 1)
    assert_eq(O_RDWR, 2)
    assert_eq(O_CREAT, 64)
    assert_eq(O_EXCL, 128)
    assert_eq(O_TRUNC, 512)
    assert_eq(O_APPEND, 1024)
    assert_eq(O_NONBLOCK, 2048)
    assert_eq(O_CLOEXEC, 524288)
    assert_eq(CLONE_NEWNS, 131072)
    assert_eq(CLONE_NEWUTS, 67108864)
    assert_eq(CLONE_NEWUSER, 268435456)
    assert_eq(CLONE_NEWNET, 1073741824)
    assert_eq(MS_BIND, 4096)
    assert_eq(MS_REC, 16384)
    assert_eq(MS_PRIVATE, 262144)
    assert_eq(MNT_DETACH, 2)

    let b = bytes_new()
    let _ = push_u64_be(b, 4242424242)
    assert_eq(read_u64_be(b, 0), 4242424242)
    let enc = encode_base64(b)
    let dec = decode_base64(enc)
    assert_eq(bytes_eq(b, dec), 1)

    let d = sha1_bytes(bytes_from_str("abc"))
    assert_eq(bytes_len(d), 20)
    assert_eq(tls_socket_fd(-1), -1)
    assert(tty_cols() > 0)
    assert(tty_rows() > 0)
    assert_eq(str_contains(statfs_json("/"), "\"bsize\":"), 1)
    return 1
}

test "std_constants_and_wrappers" {
    assert_eq(check_std_exports(), 1)
}

pub fn main() -> i64 needs { SysRaw } {
    assert_eq(check_std_exports(), 1)
    let _ = str_print("ALL_OK")
    return 0
}
"#;

    build_and_run_both_jit_and_aot("posix_sys_std_wrappers", src, true);
}
