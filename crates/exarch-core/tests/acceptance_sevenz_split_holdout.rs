//! Holdout cases of #1472: the shortest truncation, and a damaged start header
//! that keeps today's error.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use exarch_core::SecurityConfig;
use exarch_core::list_archive;
use tempfile::TempDir;

fn sevenz_bytes() -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
    writer
        .push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("a.bin"),
            Some(&[7_u8; 4096][..]),
        )
        .unwrap();
    writer.finish().unwrap().into_inner()
}

fn error_of(bytes: &[u8]) -> String {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.7z");
    std::fs::write(&path, bytes).unwrap();
    list_archive(path, &SecurityConfig::default())
        .unwrap_err()
        .to_string()
}

#[test]
fn truncation_by_one_byte_names_the_end_and_a_bad_checksum_does_not() {
    let whole = sevenz_bytes();
    let short = error_of(&whole[..whole.len() - 1]);
    assert!(
        short.contains(&format!(
            "the header ends at byte {}, past the end of the file ({} bytes)",
            whole.len(),
            whole.len() - 1
        )),
        "{short}"
    );

    let mut damaged = whole;
    damaged[12] ^= 0xff;
    let text = error_of(&damaged);
    assert!(!text.contains("past the end of the file"), "{text}");
}
