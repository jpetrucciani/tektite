use std::fs;
use std::process::{Command, Output};
use tempfile::TempDir;

fn project(root_caps: &[&str], dep_caps: &[&str], grants: &[&str]) -> TempDir {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("dep/src")).unwrap();
    fs::write(
        root.join("tektite.toml"),
        format!(
            r#"[package]
name = "app"
version = "0.1.0"
capabilities = {root_caps:?}

[dependencies]
dep = {{ path = "dep", allow_capabilities = {grants:?} }}
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("dep/tektite.toml"),
        format!(
            r#"[package]
name = "dep"
version = "0.1.0"
capabilities = {dep_caps:?}
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("src/main.tek"),
        "import dep\npub fn main() -> i64 { return invoke() }\n",
    )
    .unwrap();
    fs::write(
        root.join("dep/src/lib.tek"),
        "pub fn invoke() -> i64 { return proc_exec_code(\"true\", \"\") }\n",
    )
    .unwrap();
    project
}

fn run(project: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tektite"))
        .current_dir(project.path())
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn sys_raw_dependency_cannot_inherit_root_proc_exec() {
    let app = project(&["proc_exec"], &["sys_raw"], &["sys_raw"]);
    let output = run(&app, &["check", "src/main.tek"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("E0602"),
        "{output:?}"
    );
}

#[test]
fn scoped_proc_exec_grant_works_without_sys_raw() {
    let app = project(&[], &["proc_exec"], &["proc_exec"]);
    let output = run(&app, &["check", "src/main.tek"]);
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn ungranted_proc_exec_is_rejected_without_lockfile() {
    let app = project(&["proc_exec"], &["proc_exec"], &[]);
    for args in [
        &["build", "--deps-only", "."][..],
        &["check", "src/main.tek"],
    ] {
        assert!(!app.path().join("tektite.lock").exists());
        let output = run(&app, args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("dependency `dep` requires `proc_exec`"),
            "{args:?}: {output:?}"
        );
    }
}

#[test]
fn nested_grant_cannot_restore_proc_exec_denied_to_parent() {
    let app = project(&["proc_exec"], &[], &[]);
    let dep = app.path().join("dep");
    let leaf = dep.join("leaf");
    fs::create_dir_all(leaf.join("src")).unwrap();
    fs::rename(dep.join("src/lib.tek"), leaf.join("src/lib.tek")).unwrap();
    fs::write(
        leaf.join("tektite.toml"),
        r#"[package]
name = "leaf"
version = "0.1.0"
capabilities = ["proc_exec"]
"#,
    )
    .unwrap();
    fs::write(
        dep.join("tektite.toml"),
        r#"[package]
name = "dep"
version = "0.1.0"

[dependencies]
leaf = { path = "leaf", allow_capabilities = ["proc_exec"] }
"#,
    )
    .unwrap();
    fs::write(dep.join("src/lib.tek"), "import leaf\n").unwrap();

    let output = run(&app, &["check", "src/main.tek"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("E0602"),
        "{output:?}"
    );
}

#[test]
fn manifestless_dependency_does_not_require_root_capabilities() {
    let app = project(&["proc_exec", "sys_raw"], &[], &[]);
    fs::remove_file(app.path().join("dep/tektite.toml")).unwrap();
    fs::write(
        app.path().join("dep/src/lib.tek"),
        "pub fn invoke() -> i64 { return 1 }\n",
    )
    .unwrap();
    let output = run(&app, &["check", "src/main.tek"]);
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn manifestless_dependency_cannot_use_proc_exec_even_with_a_grant() {
    let app = project(&["proc_exec"], &[], &["proc_exec"]);
    fs::remove_file(app.path().join("dep/tektite.toml")).unwrap();
    let output = run(&app, &["check", "src/main.tek"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("E0602"),
        "{output:?}"
    );
}
