//! Acceptance contract of #1522: a zstd TAR that starts with a skippable frame
//! (as `pzstd` writes it) is detected by magic bytes.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ArchiveType;
use exarch_core::SecurityConfig;
use exarch_core::detect_format;
use exarch_core::list_archive;
use sink_support::tar_archive;
use sink_support::tar_file;
use tempfile::TempDir;

fn skippable(magic: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = magic.to_le_bytes().to_vec();
    frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn zstd_tar_after(prefix: &[u8]) -> Vec<u8> {
    let tar = tar_archive(&[tar_file("a.txt", b"alpha")]);
    let mut bytes = prefix.to_vec();
    bytes.extend(zstd::encode_all(tar.as_slice(), 1).unwrap());
    bytes
}

#[test]
fn pzstd_stream_without_an_extension_is_detected_and_listed() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("pz_noext");
    let pzstd_header = skippable(0x184D_2A50, &100_u32.to_le_bytes());
    std::fs::write(&path, zstd_tar_after(&pzstd_header)).unwrap();

    assert_eq!(detect_format(&path).unwrap(), ArchiveType::TarZst);
    let listed = list_archive(&path, &SecurityConfig::default()).unwrap();
    assert_eq!(listed.entries().len(), 1);
}
