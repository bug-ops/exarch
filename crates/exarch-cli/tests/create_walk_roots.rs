//! Acceptance contract of #1423: the creation walk serves every spelling of the
//! source root (`.`, `..`, a symlink to a directory) with the same entries as
//! the named directory, and a tree deeper than the process descriptor limit
//! allows fails closed with a source error and no output file.

#![cfg(unix)]
#![expect(clippy::expect_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::path::Path;
use std::process::Command;

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

fn tree(root: &Path) {
    std::fs::create_dir_all(root.join("sub")).expect("tree");
    std::fs::write(root.join("f"), "a").expect("file");
    std::fs::write(root.join("sub/g"), "b").expect("file");
}

fn entries(archive: &Path) -> Vec<String> {
    let output = cargo_bin_cmd!("exarch")
        .args(["--json", "list"])
        .arg(archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("json");
    let mut paths: Vec<_> = json["data"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| e["path"].as_str().expect("path").to_owned())
        .collect();
    paths.sort();
    paths
}

fn create_from(cwd: &Path, archive: &Path, source: &str, flags: &[&str]) {
    cargo_bin_cmd!("exarch")
        .current_dir(cwd)
        .arg("create")
        .args(flags)
        .arg(archive)
        .arg(source)
        .assert()
        .success();
}

#[test]
fn test_create_from_dot_lists_the_entries_of_the_named_source() {
    let temp = TempDir::new().expect("temp dir");
    let src = temp.path().join("src");
    tree(&src);
    let named = temp.path().join("named.tar.gz");
    let dot = temp.path().join("dot.tar.gz");

    create_from(temp.path(), &named, "src", &[]);
    create_from(&src, &dot, ".", &[]);

    assert_eq!(entries(&dot), entries(&named));
    assert_eq!(entries(&dot), ["f", "sub", "sub/g"]);
}

#[test]
fn test_create_from_dot_dot_lists_the_entries_of_the_named_source() {
    let temp = TempDir::new().expect("temp dir");
    let src = temp.path().join("src");
    tree(&src);
    let named = temp.path().join("named.tar.gz");
    let parent = temp.path().join("parent.tar.gz");

    create_from(temp.path(), &named, "src", &[]);
    create_from(&src.join("sub"), &parent, "..", &[]);

    assert_eq!(entries(&parent), entries(&named));
}

#[test]
fn test_create_from_a_symlinked_root_follows_it_only_with_follow_symlinks() {
    let temp = TempDir::new().expect("temp dir");
    let src = temp.path().join("src");
    tree(&src);
    std::os::unix::fs::symlink("src", temp.path().join("lnk")).expect("symlink");
    let named = temp.path().join("named.tar.gz");
    let followed = temp.path().join("followed.tar.gz");
    let plain = temp.path().join("plain.tar.gz");

    create_from(temp.path(), &named, "src", &[]);
    create_from(temp.path(), &followed, "lnk", &["--follow-symlinks"]);
    create_from(temp.path(), &plain, "lnk", &[]);

    assert_eq!(entries(&followed), entries(&named));
    assert_eq!(entries(&plain), ["lnk"]);
}

#[test]
fn test_create_from_a_tree_deeper_than_the_descriptor_limit_fails_closed_without_output() {
    let temp = TempDir::new().expect("temp dir");
    let mut deep = temp.path().join("deep");
    for _ in 0..80 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).expect("deep tree");
    std::fs::write(deep.join("f"), "x").expect("file");
    let archive = temp.path().join("out.tar.gz");
    let exarch = cargo_bin_cmd!("exarch");

    let output = Command::new("sh")
        .arg("-c")
        .arg("ulimit -n 64 && exec \"$0\" create \"$1\" \"$2\"")
        .arg(exarch.get_program())
        .arg(&archive)
        .arg(temp.path().join("deep"))
        .output()
        .expect("run");

    assert!(!output.status.success(), "{output:?}");
    assert!(
        !String::from_utf8_lossy(&output.stderr).is_empty(),
        "no error text"
    );
    assert!(!archive.exists(), "an output file was left behind");
}
