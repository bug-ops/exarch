//! Holdout case of `acceptance_destination_7z_cli.rs`.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
#[path = "../../exarch-core/tests/common/mod.rs"]
mod sevenz;

use assert_cmd::cargo::cargo_bin_cmd;
use sevenz::RawEntry;
use sevenz::solid_copy_7z;
use tempfile::TempDir;

#[test]
fn extract_force_refuses_a_7z_link_that_leaves_the_destination_before_writing() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("q");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    let archive = dir.path().join("a.7z");
    std::fs::write(
        &archive,
        solid_copy_7z(&[
            RawEntry::File("notes.txt", b"new"),
            RawEntry::Link("lnk", b"../../../out"),
        ]),
    )
    .unwrap();

    let output = cargo_bin_cmd!("exarch")
        .arg("extract")
        .arg(&archive)
        .arg(&dest)
        .args(["--force", "--allow-symlinks", "--allow-solid-archives"])
        .output()
        .unwrap();

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(std::fs::read(dest.join("notes.txt")).unwrap(), b"old");
    assert!(dest.join("lnk").symlink_metadata().is_err());
}
