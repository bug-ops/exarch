//! `list` and `verify` charge a hardlink the size of its target, as extraction
//! does (#1549).

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::ExtractRequest;
use exarch_core::Finding;
use exarch_core::ListRequest;
use exarch_core::QuotaResource;
use exarch_core::SecurityConfig;
use exarch_core::VerificationReport;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use sink_support::tar_archive;
#[cfg(unix)]
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
#[cfg(unix)]
use sink_support::tar_symlink;
use tempfile::TempDir;

const DATA: &[u8] = &[b'x'; 600];

/// Room for one copy of [`DATA`] but not two.
fn config() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_hardlinks(true)
        .with_allow_symlinks(true)
        .with_max_total_size(exarch_core::non_zero!(1000))
}

fn write(entries: &[Vec<u8>]) -> (TempDir, PathBuf) {
    let work = TempDir::new().unwrap();
    let archive = work.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    (work, archive)
}

fn total_size_refused(error: &ArchiveError) -> bool {
    match error {
        ArchiveError::PartialExtraction(partial) => total_size_refused(partial.cause()),
        ArchiveError::QuotaExceeded {
            resource: QuotaResource::TotalSize { .. },
        } => true,
        _ => false,
    }
}

fn quota_issues(report: &VerificationReport) -> usize {
    report
        .issues()
        .iter()
        .filter(|issue| {
            matches!(issue.finding(), Finding::Refusal { message, .. } if message.contains("total size"))
        })
        .count()
}

/// Asserts that `extract`, `list` and `verify` all refuse `entries` over the
/// total size quota.
fn assert_all_refuse(entries: &[Vec<u8>]) {
    let (work, archive) = write(entries);
    let config = config();

    let extracted = ExtractRequest::new(&config)
        .extract(&archive, work.path().join("out"))
        .unwrap_err();
    assert!(total_size_refused(&extracted), "extract: {extracted}");

    let listed = list_archive(&archive, &config).unwrap_err();
    assert!(total_size_refused(&listed), "list: {listed}");

    let report = verify_archive(&archive, &config).unwrap();
    assert!(quota_issues(&report) > 0, "verify: {:?}", report.issues());
}

/// Asserts that `entries` extract and that `list` and `verify` agree.
fn assert_all_accept(entries: &[Vec<u8>], config: &SecurityConfig) {
    let (work, archive) = write(entries);

    ExtractRequest::new(config)
        .extract(&archive, work.path().join("out"))
        .unwrap();
    list_archive(&archive, config).unwrap();
    let report = verify_archive(&archive, config).unwrap();
    assert_eq!(quota_issues(&report), 0, "{:?}", report.issues());
}

#[test]
fn a_hardlink_counts_the_bytes_of_its_target() {
    assert_all_refuse(&[tar_file("big", DATA), tar_hardlink("h", "big")]);
}

#[test]
fn a_hardlink_listed_before_its_target_counts_too() {
    assert_all_refuse(&[tar_hardlink("h", "big"), tar_file("big", DATA)]);
}

#[test]
fn a_chain_of_hardlinks_counts_every_copy() {
    let small = [b'x'; 400];
    assert_all_refuse(&[
        tar_file("f", &small),
        tar_hardlink("h1", "f"),
        tar_hardlink("h2", "h1"),
    ]);
}

#[cfg(unix)]
#[test]
fn a_hardlink_to_a_target_behind_a_symlink_counts_the_file() {
    assert_all_refuse(&[
        tar_dir("d/"),
        tar_file("d/big", DATA),
        tar_symlink("l", "d"),
        tar_hardlink("h", "l/big"),
    ]);
}

#[cfg(unix)]
#[test]
fn a_hardlink_to_a_file_written_through_a_symlink_counts_it() {
    assert_all_refuse(&[
        tar_dir("d/"),
        tar_symlink("l", "d"),
        tar_file("l/big", DATA),
        tar_hardlink("h", "d/big"),
    ]);
}

#[cfg(unix)]
#[test]
fn a_hardlink_to_a_hardlink_written_through_a_symlink_counts_it() {
    let small = [b'x'; 400];
    assert_all_refuse(&[
        tar_dir("d/"),
        tar_symlink("l", "d"),
        tar_file("f", &small),
        tar_hardlink("l/h1", "f"),
        tar_hardlink("h2", "d/h1"),
    ]);
}

#[test]
fn hardlinks_within_the_quota_are_accepted() {
    let small = [b'x'; 400];
    assert_all_accept(&[tar_file("f", &small), tar_hardlink("h", "f")], &config());
}

#[test]
fn a_repeated_hardlink_is_charged_once() {
    let small = [b'x'; 400];
    assert_all_accept(
        &[
            tar_file("f", &small),
            tar_hardlink("h", "f"),
            tar_hardlink("h", "f"),
        ],
        &config(),
    );
}

#[test]
fn a_disallowed_hardlink_is_not_charged() {
    let (_work, archive) = write(&[tar_file("big", DATA), tar_hardlink("h", "big")]);
    let config = config().with_allow_hardlinks(false);

    list_archive(&archive, &config).unwrap();
    let report = verify_archive(&archive, &config).unwrap();

    assert_eq!(quota_issues(&report), 0, "{:?}", report.issues());
}

#[test]
fn the_listing_before_an_extraction_leaves_the_hardlink_charge_to_it() {
    let (_work, archive) = write(&[tar_file("big", DATA), tar_hardlink("h", "big")]);

    let listed = ListRequest::new(&config()).for_extraction(&archive, DecodeReuse::default());

    assert_matches!(listed, Ok(_));
}
