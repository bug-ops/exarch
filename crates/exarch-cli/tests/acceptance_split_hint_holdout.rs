//! Holdout of #1472: any volume number gets the hint, a name without one does
//! not.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

#[test]
fn test_split_hint_follows_the_volume_suffix() {
    let mut writer =
        sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).expect("writer");
    writer
        .push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("r.bin"),
            Some(&[7_u8; 4096][..]),
        )
        .expect("entry");
    let bytes = writer.finish().expect("finish").into_inner();
    let temp = TempDir::new().expect("temp dir");
    for (name, split) in [("v.7z.012", true), ("v.7z.bak", false)] {
        std::fs::write(temp.path().join(name), &bytes[..bytes.len() - 7]).expect("archive");
        let output = cargo_bin_cmd!("exarch")
            .args(["extract", name, "out"])
            .current_dir(temp.path())
            .output()
            .expect("run");
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr).expect("utf-8");
        let hint = stderr
            .lines()
            .find(|line| line.starts_with("HINT: "))
            .expect("a hint line");
        assert_eq!(
            hint.contains("first volume of a split archive"),
            split,
            "{name}: {stderr}"
        );
    }
}
