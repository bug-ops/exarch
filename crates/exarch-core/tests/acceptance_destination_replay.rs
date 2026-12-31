//! `check_destination` and a failed listing into a destination answer as the
//! run does (#1650, #1653, #1657, #1658, #1659, #1662).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;
mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::num::NonZero;
use std::num::NonZeroU64;
use std::os::unix::fs::symlink;
use std::path::Path;

use common::RawEntry;
use common::solid_copy_7z;
use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use refusal_kind::kind;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

/// The verdict of the check and of the extraction that follows it.
struct Run {
    checked: Result<(), ArchiveError>,
    extracted: Result<(), ArchiveError>,
    check_wrote_nothing: bool,
}

fn run_archive(
    name: &str,
    bytes: &[u8],
    config: &SecurityConfig,
    declared: Option<ExistingFiles>,
    extract_as: ExistingFiles,
    occupy: impl Fn(&Path),
) -> Run {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    occupy(&dest);
    let before = sink_support::walk(&dest);

    let options = declared.map_or_else(ListOptions::default, |existing| {
        ListOptions::default().with_existing_files(existing)
    });
    let checked = ListRequest::new(config)
        .with_options(options)
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    let check_wrote_nothing = sink_support::walk(&dest) == before;

    let extracted = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(extract_as))
        .extract(&archive, &dest)
        .map(drop)
        .map_err(|error| match error {
            ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
            other => other,
        });
    Run {
        checked,
        extracted,
        check_wrote_nothing,
    }
}

fn notes(dest: &Path) {
    std::fs::write(dest.join("notes.txt"), b"old").unwrap();
}

/// The check refuses before writing, with the kind of error extraction gives.
#[track_caller]
fn assert_refused(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    occupy: impl Fn(&Path),
) -> ArchiveError {
    let run = run_archive(
        "a.tar",
        &tar_archive(entries),
        config,
        Some(ExistingFiles::Overwrite),
        ExistingFiles::Overwrite,
        |dest| {
            occupy(dest);
            notes(dest);
        },
    );
    let extracted = run.extracted.expect_err("extraction refuses the run");
    let Err(refusal) = run.checked else {
        panic!("the check passed a run extraction refuses with {extracted}");
    };
    assert_eq!(
        kind(&refusal),
        kind(&extracted),
        "check: {refusal}; extraction: {extracted}"
    );
    assert!(run.check_wrote_nothing);
    refusal
}

fn excluding(patterns: &[&str]) -> SecurityConfig {
    let selection = patterns
        .iter()
        .fold(EntrySelection::default(), |selection, pattern| {
            selection.with_exclude(EntryPattern::try_from(*pattern).unwrap())
        });
    SecurityConfig::default().with_selection(selection)
}

fn links() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
}

fn stripping() -> SecurityConfig {
    let strip = StripComponents::new(NonZero::new(1).unwrap(), NonZero::new(32).unwrap()).unwrap();
    links().with_selection(EntrySelection::default().with_strip(Some(strip)))
}

#[test]
fn check_destination_refuses_a_directory_entry_after_a_file_of_its_name() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_file("a", b"x"),
        tar_dir("a/"),
    ];
    assert_refused(&entries, &SecurityConfig::default(), |_| {});
}

#[test]
fn check_destination_refuses_a_hardlink_that_the_policy_does_not_allow() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_hardlink("h", "notes.txt"),
    ];
    assert_refused(&entries, &SecurityConfig::default(), |_| {});
}

#[test]
fn check_destination_refuses_a_name_spelled_as_a_directory_with_the_error_of_extraction() {
    let config = links();
    for name in ["a/", "a/."] {
        let entries = [tar_file("f", b"new"), tar_hardlink(name, "f")];
        let run = run_archive(
            "a.tar",
            &tar_archive(&entries),
            &config,
            Some(ExistingFiles::Skip),
            ExistingFiles::Skip,
            |dest| symlink("..", dest.join("a")).unwrap(),
        );

        assert_matches!(
            run.extracted,
            Err(ArchiveError::PathTraversal { .. }),
            "{name}"
        );
        assert_matches!(
            run.checked,
            Err(ArchiveError::PathTraversal { .. }),
            "{name}"
        );
    }
}

#[test]
fn check_destination_passes_a_skip_run_over_a_directory_at_a_file_landing() {
    let entries = [tar_file("a", b"new"), tar_file("b", b"new")];
    let run = run_archive(
        "a.tar",
        &tar_archive(&entries),
        &SecurityConfig::default(),
        Some(ExistingFiles::Skip),
        ExistingFiles::Skip,
        |dest| std::fs::create_dir(dest.join("a")).unwrap(),
    );

    run.extracted.expect("extraction skips the occupied name");
    run.checked.expect("the check passes what extraction skips");
}

/// Only an overwrite run fails here, so a listing told no policy passes.
#[test]
fn check_destination_without_a_policy_passes_what_a_skip_run_completes() {
    let plain = vec![tar_file("d/f", b"x"), tar_file("d", b"y")];
    let with_link = vec![
        tar_file("d/f", b"x"),
        tar_symlink("l", "d"),
        tar_file("d", b"y"),
    ];
    for entries in [plain, with_link] {
        let run = run_archive(
            "a.tar",
            &tar_archive(&entries),
            &links(),
            None,
            ExistingFiles::Skip,
            |_| {},
        );

        run.extracted.expect("a skip run completes");
        run.checked.expect("the check passes without a policy");
    }
}

#[test]
fn check_destination_refuses_a_skip_run_of_a_7z_that_writes_below_its_own_link() {
    let bytes = solid_copy_7z(&[
        RawEntry::Link("p", b"t"),
        RawEntry::File("p/y", b"x"),
        RawEntry::File("z/b/f", b"x"),
        RawEntry::Link("b", b"c"),
        RawEntry::Link("b/l", b"zz"),
    ]);
    let config = links().with_allow_solid_archives(true);

    let run = run_archive(
        "a.7z",
        &bytes,
        &config,
        Some(ExistingFiles::Skip),
        ExistingFiles::Skip,
        |dest| std::fs::create_dir(dest.join("t")).unwrap(),
    );

    let extracted = run.extracted.expect_err("extraction refuses the link");
    let checked = run.checked.expect_err("the check refuses the link");
    assert_eq!(kind(&checked), kind(&extracted), "{checked} / {extracted}");
    assert!(run.check_wrote_nothing);
}

#[test]
fn check_destination_refuses_a_stripped_hardlink_to_a_name_written_twice() {
    let entries = [
        tar_file("p/notes.txt", b"new"),
        tar_file("p/f", b"x"),
        tar_file("q/f", b"y"),
        tar_hardlink("p/h", "p/f"),
    ];
    let refusal = assert_refused(&entries, &stripping(), |_| {});
    assert!(
        refusal.to_string().contains("several entries map to"),
        "{refusal}"
    );
}

#[test]
fn failed_listing_reports_the_size_limit_past_a_left_out_entry_below_a_link() {
    let config = excluding(&["d/f"])
        .with_allow_symlinks(true)
        .with_max_file_size(NonZeroU64::new(10).unwrap());
    let entries = [
        tar_symlink("d", "c"),
        tar_file("d/f", b"x"),
        tar_file("big", &[0; 64]),
    ];
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir_all(dest.join("c")).unwrap();

    let listed = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction_into(&archive, &dest, DecodeReuse::default())
        .map(drop)
        .expect_err("the listing refuses the oversized file");
    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .expect_err("extraction refuses the oversized file");
    // The link written before the refusal wraps it.
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    assert_eq!(
        kind(&listed),
        kind(&extracted),
        "listing: {listed}; extraction: {extracted}"
    );
}
