//! Holdout cases of `acceptance_preflight.rs`.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::DestinationPreflight;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::SecurityConfig;
use sink_support::tar_archive;
use sink_support::tar_file;
use tempfile::TempDir;

#[test]
fn extract_with_preflight_of_a_refusing_run_names_the_occupied_landing_before_writing() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(
        &archive,
        tar_archive(&[tar_file("y", b"new"), tar_file("x", b"new")]),
    )
    .unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("x"), b"old").unwrap();
    let before = sink_support::walk(&dest);

    let error = ExtractRequest::new(&SecurityConfig::default())
        .with_options(
            ExtractionOptions::default()
                .with_existing_files(ExistingFiles::Refuse)
                .with_preflight(DestinationPreflight::Check),
        )
        .extract(&archive, &dest)
        .expect_err("x is occupied");

    assert_matches!(error, ArchiveError::DestinationOccupied { .. });
    assert_eq!(sink_support::walk(&dest), before);
}
