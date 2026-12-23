//! A ZIP with a refused entry followed by a symlink with an over-long target.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Write as _;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[derive(Clone, Copy)]
pub enum Entry {
    F(&'static str),
    L(&'static str, &'static str),
}

fn write_zip(path: &Path, first: &[Entry]) {
    let options = SimpleFileOptions::default();
    let mut writer = ZipWriter::new(std::fs::File::create(path).unwrap());
    for entry in first {
        match *entry {
            Entry::F(name) => {
                writer.start_file(name, options).unwrap();
                writer.write_all(b"x").unwrap();
            }
            Entry::L(name, target) => writer.add_symlink(name, target, options).unwrap(),
        }
    }
    writer.add_symlink("d", "n".repeat(302), options).unwrap();
    writer.finish().unwrap();
}

/// `extract`, with and without `--force`, refuses with `expected`.
pub fn assert_first_refusal_wins(first: &[Entry], expected: &str) {
    for force in [&[][..], &["--force"][..]] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.zip");
        write_zip(&archive, first);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let output = cargo_bin_cmd!("exarch")
            .arg("extract")
            .arg(&archive)
            .arg(&out)
            .arg("--allow-symlinks")
            .args(force)
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success(), "{force:?}: accepted");
        assert!(stderr.contains(expected), "{force:?}: {stderr}");
        assert!(
            !stderr.contains("file name too long"),
            "{force:?}: {stderr}"
        );
    }
}
