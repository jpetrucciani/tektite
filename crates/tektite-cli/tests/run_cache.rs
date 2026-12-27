use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const PACKAGE: &str = "[package]\nname = \"cache_test\"\nversion = \"0.1.0\"\n";

fn package(src: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/main.tek"), src).unwrap();
    fs::write(
        dir.path().join("tektite.toml"),
        format!("{PACKAGE}capabilities = [\"proc_exec\"]\n"),
    )
    .unwrap();
    dir
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tektite"))
        .current_dir(root)
        .env("XDG_CACHE_HOME", root)
        .env_remove("COMPLETE")
        .arg("run")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn revoked_proc_exec_cannot_reuse_cached_binary() {
    let dir = package(
        r#"fn main() -> i64 {
    let s = proc_exec_stdout("echo", "allowed")
    let _ = stdout_write(s)
    return 0
}
"#,
    );
    let root = dir.path();
    let allowed = run(root, &[]);
    assert!(allowed.status.success(), "{allowed:?}");
    assert_eq!(String::from_utf8_lossy(&allowed.stdout).trim(), "allowed");
    assert!(
        fs::read_dir(root.join("tektite/scripts"))
            .unwrap()
            .any(|e| e
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "bin"))
    );

    fs::write(root.join("tektite.toml"), PACKAGE).unwrap();
    let denied = run(root, &[]);
    assert!(!denied.status.success(), "{denied:?}");
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("proc_exec_stdout"),
        "{denied:?}"
    );
    assert!(denied.stdout.is_empty());
}

#[test]
fn dispatch_reuses_stored_tag_only_with_matching_capabilities() {
    let dir = package(include_str!("../../../examples/01_cli_grep.tek"));
    let root = dir.path();
    let args = ["--", "pattern", "src"];
    let dispatch = || run(root, &args);
    let cold = dispatch();
    assert!(cold.status.success(), "{cold:?}");
    let tag = fs::read_dir(root.join("tektite/scripts/dispatch"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(fs::read_to_string(&tag).unwrap(), "cli_grep");

    // Only a cache hit can dispatch this tag instead of detecting cli_grep again.
    fs::write(&tag, "cache_hit_probe").unwrap();
    let warm = dispatch();
    assert!(!warm.status.success(), "{warm:?}");
    assert!(
        String::from_utf8_lossy(&warm.stderr).contains("cache_hit_probe"),
        "{warm:?}"
    );

    fs::write(root.join("tektite.toml"), PACKAGE).unwrap();
    let changed = dispatch();
    assert!(changed.status.success(), "{changed:?}");
    assert_eq!(changed.stdout, cold.stdout);
}
