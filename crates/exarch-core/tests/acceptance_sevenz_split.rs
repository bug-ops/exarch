//! Acceptance contract of #1472: a 7z whose header lies past the end of the
//! file says so, with the two lengths.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use exarch_core::SecurityConfig;
use exarch_core::SubCode;
use exarch_core::list_archive;
use tempfile::TempDir;

fn sevenz_bytes() -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
    for name in ["a.bin", "b.bin"] {
        let data: Vec<u8> = (0..4096_u32).flat_map(u32::to_le_bytes).collect();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file(name),
                Some(data.as_slice()),
            )
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn listing_of(bytes: &[u8]) -> exarch_core::Result<exarch_core::ArchiveManifest> {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.7z");
    std::fs::write(&path, bytes).unwrap();
    list_archive(path, &SecurityConfig::default())
}

#[test]
fn truncated_7z_reports_where_the_header_ends() {
    let whole = sevenz_bytes();
    let truncated = &whole[..whole.len() / 2];

    let error = listing_of(truncated).expect_err("truncated");

    let message = format!(
        "failed to open 7z archive: the header ends at byte {}, past the end of the file ({} \
         bytes): the file is truncated or is the first volume of a split archive",
        whole.len(),
        truncated.len()
    );
    assert!(error.to_string().contains(&message), "{error}");
    assert_eq!(
        error.ffi_kind().sub_code().map(SubCode::as_str),
        Some("SEVENZ_READER")
    );
}
