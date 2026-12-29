//! #1600: the data of a ZIP directory entry is charged to no size limit, on
//! `list` as on extraction.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use std::num::NonZeroU64;

use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use exarch_core::VerificationStatus;
use exarch_core::ZipConsistencyPolicy;
use exarch_core::list_archive;
use exarch_core::ratio_limit;
use exarch_core::verify_archive;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::testkit::raw_zip::RawEntry;
use sink_support::testkit::raw_zip::RawZip;

const BYTES: usize = 2048;

fn directory(mut entry: RawEntry) -> Vec<u8> {
    entry.external_attributes = 0o040_755 << 16;
    let file = RawEntry::stored("a.txt", b"x");
    RawZip::new(vec![entry, file]).build().bytes
}

fn config() -> SecurityConfig {
    SecurityConfig::default().with_zip_consistency(ZipConsistencyPolicy::Ignore)
}

fn assert_accepted_everywhere(label: &str, config: &SecurityConfig) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.zip");
    let bytes = directory(RawEntry::stored("d/", &[b'z'; BYTES]));
    std::fs::write(&archive, bytes).unwrap();

    ExtractRequest::new(config)
        .extract(&archive, dir.path().join("out"))
        .unwrap_or_else(|error| panic!("{label}: extract: {error}"));
    let report = verify_archive(&archive, config).unwrap();
    assert_eq!(
        report.status(),
        VerificationStatus::Pass,
        "{label}: {report:?}"
    );
    let manifest =
        list_archive(&archive, config).unwrap_or_else(|error| panic!("{label}: list: {error}"));
    assert_eq!(manifest.total_entries(), 2, "{label}");
}

#[test]
fn list_charges_no_total_size_for_a_zip_directory_with_data() {
    let limit = NonZeroU64::new(1024).unwrap();
    assert_accepted_everywhere("total size", &config().with_max_total_size(limit));

    // `verify` and extraction still refuse the ratio of the directory's data.
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.zip");
    let bytes = directory(RawEntry::deflated("d/", &[b'z'; BYTES]).unwrap());
    std::fs::write(&archive, bytes).unwrap();
    let strict = config().with_max_compression_ratio(ratio_limit!(10.0));
    let extracted = ExtractRequest::new(&strict).extract(&archive, dir.path().join("out"));
    let report = verify_archive(&archive, &strict).unwrap();
    assert!(extracted.is_err(), "extract: {extracted:?}");
    assert_eq!(report.status(), VerificationStatus::Fail, "{report:?}");
}
