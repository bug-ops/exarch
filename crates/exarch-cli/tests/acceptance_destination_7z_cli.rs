//! `exarch extract --force` judges the link targets a 7z archive keeps in entry
//! data before writing (#1651).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
#[path = "../../exarch-core/tests/common/mod.rs"]
mod sevenz;

use std::path::Path;
use std::path::PathBuf;
use std::process::Output;

use assert_cmd::cargo::cargo_bin_cmd;
use sevenz::RawEntry;
use sevenz::solid_copy_7z;
use tempfile::TempDir;

/// A destination holding only `notes.txt`.
fn destination() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("q");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    (dir, dest)
}

fn extract(dir: &Path, dest: &Path, entries: &[RawEntry<'_>], extra: &[&str]) -> Output {
    let archive = dir.join("a.7z");
    std::fs::write(&archive, solid_copy_7z(entries)).unwrap();
    cargo_bin_cmd!("exarch")
        .arg("--json")
        .arg("extract")
        .arg(&archive)
        .arg(dest)
        .args(["--force", "--allow-symlinks", "--allow-solid-archives"])
        .args(extra)
        .output()
        .unwrap()
}

#[track_caller]
fn assert_refused_before_writing(entries: &[RawEntry<'_>]) {
    let (dir, dest) = destination();

    let output = extract(dir.path(), &dest, entries, &[]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(std::fs::read(dest.join("notes.txt")).unwrap(), b"old");
    let names: Vec<_> = std::fs::read_dir(&dest)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["notes.txt"], "{output:?}");
}

#[test]
fn extract_force_refuses_a_7z_path_through_a_dangling_archive_link_before_writing() {
    assert_refused_before_writing(&[
        RawEntry::File("notes.txt", b"new"),
        RawEntry::Link("s", b"nowhere"),
        RawEntry::File("s/x", b"x"),
    ]);
}

#[test]
fn extract_force_takes_a_7z_left_out_link_below_a_directory_link_as_the_tar_does() {
    let (dir, dest) = destination();
    std::fs::create_dir(dest.join("t")).unwrap();
    let entries = [
        RawEntry::Link("d", b"t"),
        RawEntry::Link("d/x", b"y"),
        RawEntry::File("keep", b"k"),
    ];

    let output = extract(dir.path(), &dest, &entries, &["--exclude", "d/x"]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(std::fs::read(dest.join("keep")).unwrap(), b"k");
}
