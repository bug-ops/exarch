//! #1500: a hardlink whose target an archive entry makes a directory is
//! `HardlinkTargetDirectory` on every route, whether or not the destination
//! already holds that directory.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::Malformation;
use link_views::Format;
use link_views::cause;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

fn assert_directory_target(
    label: &str,
    outcome: &Result<exarch_core::ExtractionReport, ArchiveError>,
) {
    let error = outcome.as_ref().unwrap_err();
    assert_matches!(
        cause(error),
        ArchiveError::InvalidArchive(Malformation::HardlinkTargetDirectory { .. }),
        "{label}: {error}"
    );
}

/// The archives whose target `x` an entry makes a directory, named or implied.
fn directory_target_archives() -> [(&'static str, Vec<u8>); 3] {
    [
        (
            "named",
            tar_archive(&[tar_dir("x/"), tar_hardlink("b", "x")]),
        ),
        (
            "implied",
            tar_archive(&[tar_file("x/y", b"data"), tar_hardlink("b", "x")]),
        ),
        (
            "implied by a link",
            tar_archive(&[tar_symlink("x/s", "."), tar_hardlink("b", "x")]),
        ),
    ]
}

#[test]
fn every_route_refuses_a_directory_the_archive_creates() {
    for (label, bytes) in directory_target_archives() {
        let views = run(Format::Tar, &bytes, &config());
        assert_directory_target(&format!("{label} extract"), &views.extract);
        assert_directory_target(&format!("{label} atomic"), &views.atomic);
        assert_directory_target(&format!("{label} sink"), &views.sink);
        assert!(views.list_refused, "{label}: list accepts");
        assert!(!views.verify.is_empty(), "{label}: verify accepts");
    }
}

#[test]
fn a_destination_directory_does_not_change_the_verdict() {
    for (shape, bytes) in directory_target_archives() {
        for policy in [
            ExistingFiles::Skip,
            ExistingFiles::Refuse,
            ExistingFiles::Overwrite,
        ] {
            let dir = TempDir::new().unwrap();
            let archive = dir.path().join("a.tar");
            std::fs::write(&archive, &bytes).unwrap();
            let out = dir.path().join("out");
            std::fs::create_dir_all(out.join("x")).unwrap();
            let outcome = ExtractRequest::new(&config())
                .with_options(ExtractionOptions::default().with_existing_files(policy))
                .extract(&archive, &out);
            assert_directory_target(&format!("{shape} {policy:?}"), &outcome);
        }
    }
}

#[test]
fn a_destination_directory_no_entry_writes_stays_absent() {
    let bytes = tar_archive(&[tar_hardlink("b", "x")]);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, &bytes).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir_all(out.join("x")).unwrap();
    let outcome = ExtractRequest::new(&config()).extract(&archive, &out);
    assert_matches!(
        cause(outcome.as_ref().unwrap_err()),
        ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. })
    );
}
