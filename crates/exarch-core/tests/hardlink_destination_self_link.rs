//! A hardlink that lands on its own target through a symlink already in the
//! destination repeats that file, so it is no collision under
//! `--strip-components` (#1533).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::assert_matches;
use std::num::NonZeroU64;
use std::os::unix::fs::symlink;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::EntrySelection;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::Malformation;
use exarch_core::SecurityConfig;
use exarch_core::Staging;
use exarch_core::StripComponents;
use exarch_core::Violation;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;

fn config() -> SecurityConfig {
    let base = SecurityConfig::default().with_allow_hardlinks(true);
    let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth).unwrap();
    base.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

/// `p/x` holding `body`, then one hardlink per `(name, target)`.
fn archive(links: &[(&str, &str)]) -> Vec<u8> {
    let mut entries = vec![tar_file("p/x", b"body")];
    entries.extend(
        links
            .iter()
            .map(|(name, target)| tar_hardlink(name, target)),
    );
    tar_archive(&entries)
}

/// Extracts `links` into `dir/out`, where `standing` symlinks already are
/// when it is not empty, and returns the outcome.
fn extract_into(
    dir: &TempDir,
    standing: &[(&str, &str)],
    links: &[(&str, &str)],
    staging: Staging,
) -> Result<(), ArchiveError> {
    let source = dir.path().join("a.tar");
    std::fs::write(&source, archive(links)).unwrap();
    let out = dir.path().join("out");
    if !standing.is_empty() {
        std::fs::create_dir(&out).unwrap();
        for (name, target) in standing {
            symlink(target, out.join(name)).unwrap();
        }
    }
    ExtractRequest::new(&config())
        .with_options(ExtractionOptions::default().with_staging(staging))
        .extract(&source, &out)
        .map(drop)
}

fn cause(error: &ArchiveError) -> &ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => cause(partial.cause()),
        other => other,
    }
}

#[track_caller]
fn assert_copies(standing: &[(&str, &str)], links: &[(&str, &str)], copies: &[&str]) {
    let dir = TempDir::new().unwrap();
    extract_into(&dir, standing, links, Staging::InPlace)
        .unwrap_or_else(|error| panic!("{standing:?} {links:?}: {error}"));
    for copy in copies {
        let path = dir.path().join("out").join(Path::new(copy));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"body",
            "{copy} of {links:?}"
        );
    }
}

#[track_caller]
fn refusal_of(standing: &[(&str, &str)], links: &[(&str, &str)], staging: Staging) -> ArchiveError {
    let dir = TempDir::new().unwrap();
    extract_into(&dir, standing, links, staging).unwrap_err()
}

#[test]
fn self_link_through_a_destination_symlink_is_no_collision() {
    let through = ("p/x", "p/s/x");
    let dependent = ("p/h", "p/x");

    for links in [[through, dependent], [dependent, through]] {
        assert_copies(&[("s", ".")], &links, &["x", "h"]);
    }
}

#[test]
fn self_link_over_a_landing_an_earlier_hardlink_wrote_is_no_collision() {
    let writer = ("p/y", "p/x");
    let through = ("p/y", "p/s/y");
    let dependent = ("p/h", "p/y");

    for links in [[writer, through, dependent], [writer, dependent, through]] {
        assert_copies(&[("s", ".")], &links, &["x", "y", "h"]);
    }
}

#[test]
fn self_link_through_a_destination_leaf_symlink_is_no_collision() {
    let through = ("p/x", "p/y");
    let dependent = ("p/h", "p/x");

    for links in [[through, dependent], [dependent, through]] {
        assert_copies(&[("y", "x")], &links, &["x", "h"]);
    }
}

#[test]
fn a_link_through_a_destination_symlink_to_another_place_still_collides() {
    let error = refusal_of(
        &[("s", "other")],
        &[("p/h", "p/x"), ("p/x", "p/s/x")],
        Staging::InPlace,
    );

    assert_matches!(
        cause(&error),
        ArchiveError::SecurityViolation {
            kind: Violation::HardlinkTargetAmbiguous { .. },
            ..
        }
    );
}

#[test]
fn a_link_through_a_destination_symlink_that_leaves_it_is_an_escape() {
    let error = refusal_of(
        &[("s", "..")],
        &[("p/h", "p/x"), ("p/x", "p/s/x")],
        Staging::InPlace,
    );

    assert_matches!(cause(&error), ArchiveError::HardlinkEscape { .. });
}

#[test]
fn self_link_through_a_symlink_the_destination_lacks_has_no_target() {
    for staging in [Staging::InPlace, Staging::Atomic] {
        let error = refusal_of(&[], &[("p/x", "p/s/x"), ("p/h", "p/x")], staging);

        assert_matches!(
            cause(&error),
            ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. }),
            "{staging:?}"
        );
    }
}
