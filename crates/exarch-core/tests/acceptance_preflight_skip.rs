//! A preflight check refuses no `Skip` run that completes without it (#1654).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;

use std::num::NonZeroU64;

use common::RawEntry;
use common::solid_copy_7z;
use exarch_core::DestinationPreflight;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

/// Extracts a 7z of `entries` without and with the check, over a destination
/// that already holds the first entry.
fn assert_completes_with_and_without_the_check(
    entries: &[RawEntry<'_>],
    held: &str,
    config: &SecurityConfig,
) {
    let dir = TempDir::new().unwrap();
    let config = config.clone().with_allow_solid_archives(true);
    let archive = dir.path().join("a.7z");
    std::fs::write(&archive, solid_copy_7z(entries)).unwrap();

    for preflight in [DestinationPreflight::Off, DestinationPreflight::Check] {
        let dest = dir.path().join(format!("{preflight:?}"));
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(dest.join(held), b"old").unwrap();

        let report = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_preflight(preflight))
            .extract(&archive, &dest);

        assert!(report.is_ok(), "{preflight:?}: {report:?}");
        assert_eq!(std::fs::read(dest.join(held)).unwrap(), b"old");
        assert!(dest.join("b").exists(), "{preflight:?}");
    }
}

fn limit(bytes: u64) -> NonZeroU64 {
    NonZeroU64::new(bytes).unwrap()
}

#[test]
fn preflight_does_not_count_a_skipped_7z_file_against_the_total_size() {
    assert_completes_with_and_without_the_check(
        &[
            RawEntry::File("a", &[b'a'; 30]),
            RawEntry::File("b", &[b'b'; 30]),
        ],
        "a",
        &SecurityConfig::default().with_max_total_size(limit(40)),
    );
}

#[test]
fn preflight_does_not_apply_the_file_size_limit_to_a_skipped_7z_file() {
    assert_completes_with_and_without_the_check(
        &[
            RawEntry::File("a", &[b'a'; 30]),
            RawEntry::File("b", &[b'b'; 10]),
        ],
        "a",
        &SecurityConfig::default().with_max_file_size(limit(20)),
    );
}
