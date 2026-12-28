//! An absolute hardlink target is relocated, selected and stripped like an
//! entry name where absolute paths are allowed, with a selection or without
//! one, and keeps its root, so the validator refuses it, where they are not.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::Disposition;
use exarch_core::ExtractRequest;
use exarch_core::Malformation;
use exarch_core::PathRewrite;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use exarch_core::VerificationStatus;
use exarch_core::Violation;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use tempfile::TempDir;

fn config(allow_absolute: bool) -> SecurityConfig {
    let limits = SecurityConfig::default();
    let strip = StripComponents::new(1.try_into().unwrap(), limits.max_path_depth).unwrap();
    limits
        .with_allow_hardlinks(true)
        .with_allow_absolute_paths(allow_absolute)
        .with_path_rewrite(PathRewrite::Strip(strip))
        .try_add_include("top")
        .unwrap()
}

fn extract(config: &SecurityConfig, target: &str) -> (TempDir, Result<(), ArchiveError>) {
    let work = TempDir::new().unwrap();
    let archive = work.path().join("a.tar");
    let bytes = sink_support::tar_archive(&[
        sink_support::tar_dir("top/"),
        sink_support::tar_file("top/orig", b"payload"),
        sink_support::tar_hardlink("top/l", target),
    ]);
    std::fs::write(&archive, bytes).unwrap();
    let result = ExtractRequest::new(config)
        .extract(&archive, work.path().join("out"))
        .map(|_| ());
    (work, result)
}

fn root(error: &ArchiveError) -> &ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => root(partial.cause()),
        other => other,
    }
}

#[test]
fn an_absolute_target_is_stripped_like_an_entry_name_when_absolute_paths_are_allowed() {
    let (work, result) = extract(&config(true), "/top/orig");

    result.unwrap();
    let out = work.path().join("out");
    assert_eq!(std::fs::read(out.join("l")).unwrap(), b"payload");
    assert_eq!(std::fs::read(out.join("orig")).unwrap(), b"payload");
}

#[test]
fn the_absolute_path_policy_still_refuses_when_disallowed() {
    let (work, result) = extract(&config(false), "/top/orig");

    assert_matches!(
        root(&result.unwrap_err()),
        ArchiveError::HardlinkEscape { .. }
    );
    assert!(!work.path().join("out/l").exists());
}

#[test]
fn an_absolute_target_outside_the_include_is_not_extracted() {
    let (work, result) = extract(&config(true), "/other/orig");

    assert_matches!(
        root(&result.unwrap_err()),
        ArchiveError::SecurityViolation {
            kind: Violation::HardlinkTargetNotExtracted { .. },
            ..
        }
    );
    assert!(!work.path().join("out/l").exists());
}

#[test]
fn a_refused_absolute_target_outside_the_include_is_an_escape_not_an_unselected_target() {
    let (work, result) = extract(&config(false), "/other/orig");

    assert_matches!(
        root(&result.unwrap_err()),
        ArchiveError::HardlinkEscape { .. }
    );
    assert!(!work.path().join("out/l").exists());
}

#[test]
fn an_absolute_target_stripped_away_entirely_is_not_extracted() {
    let (work, result) = extract(&config(true), "/top");

    assert_matches!(
        root(&result.unwrap_err()),
        ArchiveError::SecurityViolation {
            kind: Violation::HardlinkTargetNotExtracted { .. },
            ..
        }
    );
    assert!(!work.path().join("out/l").exists());
}

#[test]
fn verify_judges_an_absolute_target_as_extract_does() {
    for (allow, status) in [
        (true, VerificationStatus::Pass),
        (false, VerificationStatus::Fail),
    ] {
        let work = TempDir::new().unwrap();
        let archive = work.path().join("a.tar");
        std::fs::write(
            &archive,
            sink_support::tar_archive(&[
                sink_support::tar_dir("top/"),
                sink_support::tar_file("top/orig", b"payload"),
                sink_support::tar_hardlink("top/l", "/top/orig"),
            ]),
        )
        .unwrap();

        let report = verify_archive(&archive, &config(allow)).unwrap();

        assert_eq!(report.status(), status, "allow_absolute_paths = {allow}");
    }
}

/// A configuration that allows hardlinks and absolute paths, without a
/// selection or with one that leaves every entry as it was.
fn whole_archive_configs() -> [SecurityConfig; 2] {
    let none = SecurityConfig::default()
        .with_allow_hardlinks(true)
        .with_allow_absolute_paths(true);
    let no_op = none.clone().try_add_exclude("nomatch").unwrap();
    [none, no_op]
}

fn hardlink_to(target: &str) -> (TempDir, std::path::PathBuf) {
    let work = TempDir::new().unwrap();
    let archive = work.path().join("a.tar");
    let bytes = sink_support::tar_archive(&[
        sink_support::tar_file("t", b"x\n"),
        sink_support::tar_hardlink("h", target),
    ]);
    std::fs::write(&archive, bytes).unwrap();
    (work, archive)
}

#[test]
fn a_selection_that_matches_nothing_does_not_change_the_verdict_on_an_absolute_target() {
    for config in whole_archive_configs() {
        let (work, archive) = hardlink_to("/t");
        let out = work.path().join("out");

        ExtractRequest::new(&config)
            .extract(&archive, &out)
            .unwrap();

        assert_eq!(std::fs::read(out.join("h")).unwrap(), b"x\n");
        let manifest = list_archive(&archive, &config).unwrap();
        assert!(
            manifest
                .dispositions(&config)
                .all(|(_, disposition)| matches!(disposition, Disposition::Extract(_)))
        );
        let report = verify_archive(&archive, &config).unwrap();
        assert_eq!(report.status(), VerificationStatus::Pass);
    }
}

#[test]
fn an_absolute_target_outside_the_destination_resolves_inside_it_and_is_missing() {
    for config in whole_archive_configs() {
        let (work, archive) = hardlink_to("/elsewhere/outside.txt");
        let out = work.path().join("out");

        let error = ExtractRequest::new(&config)
            .extract(&archive, &out)
            .unwrap_err();

        assert_matches!(
            root(&error),
            ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. })
        );
        assert!(!out.join("h").exists());
        let report = verify_archive(&archive, &config).unwrap();
        assert_eq!(report.status(), VerificationStatus::Fail);
    }
}
