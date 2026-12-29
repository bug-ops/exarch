//! #1598: `verify` applies the compression ratio limit to the data of a ZIP
//! symlink entry, as extraction does.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use exarch_core::ArchiveError;
use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use exarch_core::VerificationStatus;
use exarch_core::ratio_limit;
use exarch_core::verify_archive;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::testkit::raw_zip::RawEntry;
use sink_support::testkit::raw_zip::RawZip;

fn config() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_max_compression_ratio(ratio_limit!(10.0))
}

/// One deflated Unix symlink `l` whose 250-byte target is highly compressible.
fn symlink_bomb() -> Vec<u8> {
    let mut link = RawEntry::deflated("l", &[b'a'; 250]).unwrap();
    link.external_attributes = 0o120_777 << 16;
    RawZip::new(vec![link]).build().bytes
}

fn cause_code(error: &ArchiveError) -> ErrorCode {
    match error {
        ArchiveError::PartialExtraction(partial) => cause_code(partial.cause()),
        other => other.error_code(),
    }
}

#[test]
fn verify_refuses_a_zip_symlink_whose_data_is_a_bomb() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.zip");
    std::fs::write(&archive, symlink_bomb()).unwrap();

    let extracted = ExtractRequest::new(&config())
        .extract(&archive, dir.path().join("out"))
        .unwrap_err();
    assert_eq!(cause_code(&extracted), ErrorCode::ZipBomb, "{extracted}");

    let report = verify_archive(&archive, &config()).unwrap();
    assert_eq!(report.status(), VerificationStatus::Fail, "{report:?}");
    let codes: Vec<_> = report
        .issues()
        .iter()
        .filter_map(|issue| issue.ffi_kind())
        .map(exarch_core::FfiKind::code)
        .collect();
    assert!(codes.contains(&ErrorCode::ZipBomb), "{codes:?}");

    // An entry the selection leaves out stays unchecked, as in extraction.
    let excluded = config().with_selection(
        EntrySelection::default()
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, "l").unwrap()),
    );
    let report = verify_archive(&archive, &excluded).unwrap();
    assert_eq!(report.status(), VerificationStatus::Pass, "{report:?}");
}
