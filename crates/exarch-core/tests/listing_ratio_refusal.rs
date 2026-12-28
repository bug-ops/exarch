//! The listing that precedes a ZIP extraction reports the compression-ratio
//! refusal extraction raises first, not the error it stops at later (#1577).

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::path::Path;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::ConfigSetting;
use exarch_core::DecodeReuse;
use exarch_core::ExtractRequest;
use exarch_core::ListRequest;
use exarch_core::QuotaResource;
use exarch_core::RatioLimit;
use exarch_core::SecurityConfig;
use exarch_core::ZipConsistencyPolicy;
use sink_support::signature;
use sink_support::testkit::raw_zip::RawEntry;
use sink_support::zip_archive;
use sink_support::zip_dir;
use sink_support::zip_file;
use tempfile::TempDir;

/// Deflated far past the default ratio limit of 100.
const ZEROS: &[u8] = &[0; 1 << 20];

fn bomb(name: &str) -> RawEntry {
    RawEntry::deflated(name, ZEROS).unwrap()
}

/// A symlink whose stored target deflates far past the ratio limit.
fn bomb_link(name: &str, target: &str) -> RawEntry {
    RawEntry {
        external_attributes: 0o120_777 << 16,
        ..RawEntry::deflated(name, target.as_bytes()).unwrap()
    }
}

fn write(entries: Vec<RawEntry>) -> (TempDir, PathBuf) {
    let work = TempDir::new().unwrap();
    let archive = work.path().join("a.zip");
    std::fs::write(&archive, zip_archive(entries)).unwrap();
    (work, archive)
}

fn extraction_error(archive: &Path, out: &Path, config: &SecurityConfig) -> Option<ArchiveError> {
    ExtractRequest::new(config).extract(archive, out).err()
}

/// Asserts that the listing before an extraction refuses `entries` with the
/// error of the extraction itself, and returns that error.
fn assert_same_refusal(entries: Vec<RawEntry>, config: &SecurityConfig) -> ArchiveError {
    let (work, archive) = write(entries);
    let listed = ListRequest::new(config)
        .for_extraction(&archive, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    let extracted = extraction_error(&archive, &work.path().join("out"), config).unwrap();
    assert_eq!(signature(&listed), signature(&extracted), "{listed}");
    listed
}

#[test]
fn a_bomb_wins_over_a_later_refusal() {
    let error = assert_same_refusal(
        vec![bomb("bomb.bin"), zip_file("../evil", b"x")],
        &SecurityConfig::default(),
    );

    assert_matches!(error, ArchiveError::ZipBomb(_));
}

#[test]
fn a_bomb_in_a_symlink_wins_over_a_later_refusal_and_over_the_link_policy() {
    let target = "a/".repeat(500);
    let ratio = RatioLimit::parse(ConfigSetting::MaxCompressionRatio, 10.0).unwrap();
    let strict = SecurityConfig::default().with_max_compression_ratio(ratio);
    let allowing = strict.clone().with_allow_symlinks(true);
    for config in [&strict, &allowing] {
        let error = assert_same_refusal(
            vec![bomb_link("l", &target), zip_file("../evil", b"x")],
            config,
        );

        assert_matches!(error, ArchiveError::ZipBomb(_));
    }
}

#[test]
fn a_bomb_in_the_entry_the_listing_stops_in_is_reported() {
    // Past the longest stored target, so a listing without symlinks stops
    // inside this entry.
    let target = "a/".repeat(10_000);
    let error = assert_same_refusal(vec![bomb_link("l", &target)], &SecurityConfig::default());

    assert_matches!(error, ArchiveError::ZipBomb(_));
}

#[test]
fn a_bomb_in_a_repeated_name_is_refused_before_the_repeat() {
    let error = assert_same_refusal(
        vec![zip_dir("x/"), bomb("x"), zip_file("../evil", b"x")],
        &SecurityConfig::default(),
    );

    assert_matches!(error, ArchiveError::ZipBomb(_));
}

/// A directory entry that carries data, which only
/// [`ZipConsistencyPolicy::Ignore`] admits.
fn bomb_dir(name: &str) -> RawEntry {
    RawEntry {
        external_attributes: 0o040_755 << 16,
        ..bomb(name)
    }
}

#[test]
fn a_bomb_in_a_directory_wins_over_a_later_refusal() {
    let lenient = SecurityConfig::default().with_zip_consistency(ZipConsistencyPolicy::Ignore);
    // Extraction counts no size for a directory, so the size limit the
    // listing meets first does not stand.
    let limited = lenient
        .clone()
        .with_max_file_size(exarch_core::non_zero!(1024));
    for config in [&lenient, &limited] {
        let error = assert_same_refusal(vec![bomb_dir("d/"), zip_file("../evil", b"x")], config);

        assert_matches!(error, ArchiveError::ZipBomb(_));
    }
}

#[test]
fn a_bomb_directory_past_the_entry_limit_is_a_quota_refusal() {
    let config = SecurityConfig::default()
        .with_zip_consistency(ZipConsistencyPolicy::Ignore)
        .with_max_file_count(exarch_core::non_zero!(1));
    let error = assert_same_refusal(vec![zip_file("a", b"x"), bomb_dir("d/")], &config);

    assert_matches!(
        error,
        ArchiveError::QuotaExceeded {
            resource: QuotaResource::FileCount { .. }
        }
    );
}

#[test]
fn a_file_over_the_size_quota_is_a_quota_refusal_not_a_bomb() {
    let config = SecurityConfig::default().with_max_file_size(exarch_core::non_zero!(1024));
    let error = assert_same_refusal(vec![bomb("big")], &config);

    assert_matches!(
        error,
        ArchiveError::QuotaExceeded {
            resource: QuotaResource::FileSize { .. }
        }
    );
}

#[test]
fn a_bomb_the_extension_filter_skips_is_not_refused() {
    let config = SecurityConfig::default()
        .try_add_allowed_extension("txt")
        .unwrap();
    let skipped = || vec![bomb("bomb.bin"), zip_file("a.txt", b"x")];

    let mut refused = skipped();
    refused.push(zip_file("../evil", b"x"));
    let error = assert_same_refusal(refused, &config);
    assert_matches!(error, ArchiveError::PathTraversal { .. });

    let (work, archive) = write(skipped());
    ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();
    assert!(extraction_error(&archive, &work.path().join("out"), &config).is_none());
}
