//! #1536: a ZIP or 7z refused into a missing destination leaves nothing, as a
//! TAR does.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::io::Write as _;

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

#[test]
fn a_refused_zip_leaves_no_destination() {
    let dir = TempDir::new().unwrap();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, len) in [(".git/big", 4096), ("ok", 1)] {
        writer
            .start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&vec![b'y'; len]).unwrap();
    }
    let bytes = writer.finish().unwrap().into_inner();
    std::fs::write(dir.path().join("excl.zip"), bytes).unwrap();

    cargo_bin_cmd!("exarch")
        .current_dir(dir.path())
        .args(["extract", "excl.zip", "out"])
        .args(["--max-file-size", "100", "--exclude", ".git"])
        .assert()
        .failure();

    assert!(!dir.path().join("out").exists());
}
