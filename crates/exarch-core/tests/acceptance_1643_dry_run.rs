//! `check_destination` agrees with extraction on runs that change the
//! destination while they go (#1639, #1640, #1643, #1644).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;
#[cfg(target_os = "macos")]
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
#[path = "../src/testkit/volume.rs"]
mod volume;

use std::os::unix::fs::symlink;
use std::path::Path;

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
use refusal_kind::kind;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

struct Run {
    checked: Result<(), ArchiveError>,
    extracted: Result<(), ArchiveError>,
    notes_after_check: Option<Vec<u8>>,
}

/// Checks a destination that `occupy` set up, under the declared policy, then
/// extracts into it under the same policy.
fn run(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    check: DestinationCheck,
    declared: Option<ExistingFiles>,
    occupy: impl Fn(&Path),
) -> Run {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    occupy(&dest);

    let options = declared.map_or_else(ListOptions::default, |existing| {
        ListOptions::default().with_existing_files(existing)
    });
    let checked = ListRequest::new(config)
        .with_options(options)
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, check));
    let notes_after_check = std::fs::read(dest.join("notes.txt")).ok();

    let existing = declared.unwrap_or(ExistingFiles::Overwrite);
    let extracted = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, &dest)
        .map(drop)
        .map_err(|error| match error {
            ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
            other => other,
        });
    Run {
        checked,
        extracted,
        notes_after_check,
    }
}

fn links_allowed() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
}

fn excluding(config: SecurityConfig, pattern: &str) -> SecurityConfig {
    config.with_selection(
        EntrySelection::default().with_exclude(EntryPattern::try_from(pattern).unwrap()),
    )
}

/// The check refuses with the kind of error extraction gives, and writes
/// nothing.
#[track_caller]
fn assert_refused(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    declared: Option<ExistingFiles>,
    occupy: impl Fn(&Path),
) {
    let run = run(
        entries,
        config,
        DestinationCheck::Replaceable,
        declared,
        |dest| {
            occupy(dest);
            std::fs::write(dest.join("notes.txt"), b"old").unwrap();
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
    assert_eq!(run.notes_after_check.as_deref(), Some(&b"old"[..]));
}

/// The extraction completes, and so does the check before it.
#[track_caller]
fn assert_completes(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    check: DestinationCheck,
    declared: ExistingFiles,
    occupy: impl Fn(&Path),
) {
    let run = run(entries, config, check, Some(declared), occupy);
    run.extracted.expect("extraction completes");
    run.checked
        .expect("the check passes a run extraction completes");
}

fn dangling_s_to_c(dest: &Path) {
    symlink("c", dest.join("s")).unwrap();
}

#[test]
fn check_refuses_an_archive_symlink_that_conflicts_with_a_directory_link_made_below_it() {
    let entries = [
        tar_dir("d/"),
        tar_file("notes.txt", b"new"),
        tar_symlink("s/l", "x"),
        tar_symlink("s", "d"),
    ];
    assert_refused(
        &entries,
        &links_allowed(),
        Some(ExistingFiles::Overwrite),
        |_| {},
    );
    // With no policy declared, the run may be the one that keeps the directory
    // and completes.
    assert_completes(
        &entries,
        &links_allowed(),
        DestinationCheck::Replaceable,
        ExistingFiles::Skip,
        |_| {},
    );
    let unpoliced = run(
        &entries,
        &links_allowed(),
        DestinationCheck::Replaceable,
        None,
        |_| {},
    );
    unpoliced
        .checked
        .expect("the check passes what one policy completes");
}

#[test]
fn check_refuses_a_file_below_an_archive_symlink_whose_target_does_not_exist() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_symlink("s", "d"),
        tar_file("s/x", b"x"),
    ];
    for declared in [None, Some(ExistingFiles::Overwrite)] {
        assert_refused(&entries, &links_allowed(), declared, |_| {});
    }
}

#[test]
fn check_refuses_the_occupied_parent_of_a_left_out_entry() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_file("f/x", b"x"),
        tar_file("z.txt", b"z"),
    ];
    assert_refused(
        &entries,
        &excluding(SecurityConfig::default(), "f/x"),
        Some(ExistingFiles::Overwrite),
        |dest| std::fs::write(dest.join("f"), b"keep").unwrap(),
    );
}

#[test]
fn check_refuses_a_dangling_destination_link_above_a_left_out_entry_unless_completed() {
    let config = excluding(SecurityConfig::default(), "s/x");
    let refused = [tar_file("notes.txt", b"new"), tar_file("s/x", b"x")];
    let completed = [
        tar_file("notes.txt", b"new"),
        tar_dir("c/"),
        tar_file("s/x", b"x"),
    ];

    assert_completes(
        &completed,
        &config,
        DestinationCheck::Replaceable,
        ExistingFiles::Overwrite,
        dangling_s_to_c,
    );
    assert_refused(
        &refused,
        &config,
        Some(ExistingFiles::Overwrite),
        dangling_s_to_c,
    );
}

/// A case-insensitive volume has one `s/x` where the archive spells two, so
/// only the first landing there meets the destination file.
#[cfg(target_os = "macos")]
#[test]
fn check_judges_a_landing_the_run_has_already_replaced_under_the_declared_policy() {
    if !volume::folds_case(TempDir::new().unwrap().path()) {
        eprintln!("WARNING: the volume is case sensitive; #1643 was not exercised");
        return;
    }
    let entries = [
        tar_dir("d/"),
        tar_symlink("s/x", "."),
        tar_dir("s/"),
        tar_symlink("lib/x", "x"),
        tar_dir("S/x/"),
    ];
    let occupy = |dest: &Path| {
        std::fs::create_dir(dest.join("S")).unwrap();
        std::fs::write(dest.join("S/x"), b"old").unwrap();
    };

    let skip = run(
        &entries,
        &links_allowed(),
        DestinationCheck::Replaceable,
        Some(ExistingFiles::Skip),
        occupy,
    );
    assert_eq!(
        skip.checked.is_ok(),
        skip.extracted.is_ok(),
        "check: {:?}; extraction: {:?}",
        skip.checked,
        skip.extracted
    );

    assert_completes(
        &entries,
        &links_allowed(),
        DestinationCheck::Replaceable,
        ExistingFiles::Overwrite,
        occupy,
    );
}

#[test]
fn check_passes_a_completed_destination_link_beside_an_unrelated_symlink() {
    let entries = [tar_dir("c/"), tar_symlink("u", "c"), tar_file("s/x", b"x")];
    for (check, existing) in [
        (DestinationCheck::Vacant, ExistingFiles::Refuse),
        (DestinationCheck::Replaceable, ExistingFiles::Overwrite),
    ] {
        assert_completes(&entries, &links_allowed(), check, existing, dangling_s_to_c);
    }
}

#[test]
fn check_passes_a_completed_destination_link_beside_a_hardlink() {
    let entries = [
        tar_dir("c/"),
        tar_file("s/x", b"x"),
        tar_hardlink("h", "s/x"),
    ];
    for (check, existing) in [
        (DestinationCheck::Vacant, ExistingFiles::Refuse),
        (DestinationCheck::Replaceable, ExistingFiles::Overwrite),
    ] {
        assert_completes(&entries, &links_allowed(), check, existing, dangling_s_to_c);
    }
}

#[test]
fn check_passes_a_completed_destination_link_beside_an_excluded_entry() {
    let entries = [tar_dir("c/"), tar_file("s/x", b"x"), tar_file("skip", b"x")];
    assert_completes(
        &entries,
        &excluding(links_allowed(), "skip"),
        DestinationCheck::Replaceable,
        ExistingFiles::Overwrite,
        dangling_s_to_c,
    );
}

#[test]
fn check_passes_a_chain_of_destination_links_an_entry_completes() {
    assert_completes(
        &[tar_dir("c/"), tar_file("s/x", b"x")],
        &links_allowed(),
        DestinationCheck::Replaceable,
        ExistingFiles::Overwrite,
        |dest| {
            symlink("s2", dest.join("s")).unwrap();
            symlink("c", dest.join("s2")).unwrap();
        },
    );
}

#[test]
fn check_passes_a_directory_at_a_link_to_a_sibling_directory_the_archive_puts_over_a_file() {
    assert_completes(
        &[tar_dir("t/"), tar_symlink("c", "t"), tar_dir("c/")],
        &links_allowed(),
        DestinationCheck::Replaceable,
        ExistingFiles::Overwrite,
        |dest| std::fs::write(dest.join("c"), b"old").unwrap(),
    );
}
