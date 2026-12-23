//! Acceptance contract of #1472: a truncated 7z named like the first volume of
//! a split archive is hinted at joining the volumes.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

const SPLIT_HINT: &str = "This looks like the first volume of a split archive. Join the volumes \
                          in order into one file (for example: cat name.7z.* > name.7z) and use \
                          that file.";

fn first_volume() -> Vec<u8> {
    let mut writer =
        sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).expect("writer");
    writer
        .push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("r.bin"),
            Some(&[7_u8; 4096][..]),
        )
        .expect("entry");
    let mut bytes = writer.finish().expect("finish").into_inner();
    bytes.truncate(bytes.len() / 2);
    bytes
}

fn stderr_of(name: &str) -> String {
    let temp = TempDir::new().expect("temp dir");
    std::fs::write(temp.path().join(name), first_volume()).expect("archive");
    let output = cargo_bin_cmd!("exarch")
        .args(["list", name])
        .current_dir(temp.path())
        .output()
        .expect("run");
    assert!(!output.status.success(), "{name}");
    String::from_utf8(output.stderr).expect("utf-8")
}

#[test]
fn test_first_volume_of_a_split_7z_is_hinted_at_joining() {
    let split = stderr_of("t.7z.001");
    assert!(split.contains(SPLIT_HINT), "{split}");

    let plain = stderr_of("t.7z");
    assert!(!plain.contains(SPLIT_HINT), "{plain}");
    assert!(plain.contains("past the end of the file"), "{plain}");
}
