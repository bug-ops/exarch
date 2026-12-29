//! A hardlink whose target the run does not write is refused before any write,
//! also in an archive without symlinks.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::mem::Discriminant;
use std::mem::discriminant;
use std::num::NonZero;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ExistingFiles;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::Malformation;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use exarch_core::Violation;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use tempfile::TempDir;

fn hardlinks() -> SecurityConfig {
    SecurityConfig::default().with_allow_hardlinks(true)
}

fn stripping_one(config: SecurityConfig) -> SecurityConfig {
    let strip = StripComponents::new(NonZero::new(1).unwrap(), NonZero::new(32).unwrap()).unwrap();
    config.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

/// The variant of a refusal, down to the malformation or violation it names.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Malformed(Discriminant<Malformation>),
    Refused(Discriminant<Violation>),
    Other(Discriminant<ArchiveError>),
}

fn kind(error: &ArchiveError) -> Kind {
    match error {
        ArchiveError::InvalidArchive(malformation) => Kind::Malformed(discriminant(malformation)),
        ArchiveError::SecurityViolation { kind, .. } => Kind::Refused(discriminant(kind)),
        other => Kind::Other(discriminant(other)),
    }
}

/// The check refuses with the kind of error extraction gives, and writes
/// nothing.
#[track_caller]
fn assert_refused_up_front(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    existing: ExistingFiles,
    occupy: impl Fn(&Path),
) {
    let check = match existing {
        ExistingFiles::Refuse => DestinationCheck::Vacant,
        _ => DestinationCheck::Replaceable,
    };
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    occupy(&dest);
    let before = sink_support::walk(&dest);

    let checked = ListRequest::new(config)
        .with_options(ListOptions::default().with_existing_files(existing))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, check));
    let after_check = sink_support::walk(&dest);

    let extracted = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, &dest)
        .expect_err("extraction refuses the run");
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    let Err(refusal) = checked else {
        panic!("{existing:?}: the check passed a run extraction refuses with {extracted}");
    };
    assert_eq!(
        kind(&refusal),
        kind(&extracted),
        "{existing:?}: check: {refusal}; extraction: {extracted}"
    );
    assert_eq!(after_check, before);
}

/// Refused under both checks: a vacant run and an overwrite run.
#[track_caller]
fn assert_refused_by_both_checks(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    occupy: impl Fn(&Path),
) {
    assert_refused_up_front(entries, config, ExistingFiles::Refuse, &occupy);
    assert_refused_up_front(entries, config, ExistingFiles::Overwrite, |dest| {
        occupy(dest);
        std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    });
}

/// `notes.txt` is written before the hardlink is refused.
fn after_notes(rest: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    std::iter::once(tar_file("notes.txt", b"new"))
        .chain(rest)
        .collect()
}

#[test]
fn check_refuses_a_hardlink_to_an_absent_target() {
    let entries = after_notes(vec![tar_hardlink("h", "gone")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_a_target_only_the_destination_holds() {
    let entries = after_notes(vec![tar_hardlink("h", "g")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |dest| {
        std::fs::write(dest.join("g"), b"keep").unwrap();
    });
}

#[test]
fn check_refuses_a_hardlink_to_a_target_below_a_file() {
    let entries = after_notes(vec![tar_file("f", b"x"), tar_hardlink("h", "f/x")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_a_directory() {
    let entries = after_notes(vec![tar_dir("e/"), tar_hardlink("h", "e")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_a_later_hardlink() {
    let entries = after_notes(vec![
        tar_file("f", b"x"),
        tar_hardlink("h2", "h1"),
        tar_hardlink("h1", "f"),
    ]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_an_excluded_target() {
    let entries = after_notes(vec![tar_file("f", b"x"), tar_hardlink("h", "f")]);
    let config = hardlinks().with_selection(
        EntrySelection::default().with_exclude(EntryPattern::try_from("f").unwrap()),
    );
    assert_refused_by_both_checks(&entries, &config, |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_an_absent_target_when_stripping() {
    let entries = vec![
        tar_file("p/notes.txt", b"new"),
        tar_hardlink("p/h", "p/gone"),
    ];
    assert_refused_by_both_checks(&entries, &stripping_one(hardlinks()), |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_a_target_stripped_away() {
    let entries = vec![
        tar_file("p/notes.txt", b"new"),
        tar_file("top", b"x"),
        tar_hardlink("p/h", "top"),
    ];
    assert_refused_by_both_checks(&entries, &stripping_one(hardlinks()), |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_a_target_the_allowlist_drops() {
    let entries = after_notes(vec![
        tar_file("a.bin", b"x"),
        tar_hardlink("h.txt", "a.bin"),
    ]);
    let config = hardlinks().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
    );
    assert_refused_by_both_checks(&entries, &config, |_| {});
}

#[test]
fn check_refuses_a_hardlink_to_a_file_a_skip_run_keeps() {
    let entries = after_notes(vec![tar_file("f", b"x"), tar_hardlink("h", "f")]);
    assert_refused_up_front(&entries, &hardlinks(), ExistingFiles::Skip, |dest| {
        std::fs::write(dest.join("f"), b"keep").unwrap();
    });
}

#[test]
fn check_refuses_an_absent_hardlink_target_when_the_destination_does_not_exist() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    let entries = after_notes(vec![tar_hardlink("h", "gone")]);
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let dest = dir.path().join("dest");
    let listed = ListRequest::new(&hardlinks())
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();
    let extracted = ExtractRequest::new(&hardlinks())
        .extract(&archive, dir.path().join("probe"))
        .expect_err("extraction refuses the run");
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    for check in [DestinationCheck::Vacant, DestinationCheck::Replaceable] {
        let Err(refusal) = listed.check_destination(&dest, check) else {
            panic!("{check:?}: the check passed a run extraction refuses with {extracted}");
        };
        assert_eq!(kind(&refusal), kind(&extracted), "{check:?}: {refusal}");
        assert!(!dest.exists());
    }

    let written = [tar_file("f", b"x"), tar_hardlink("h", "f")];
    std::fs::write(&archive, tar_archive(&written)).unwrap();
    ListRequest::new(&hardlinks())
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Vacant))
        .expect("a written target passes a missing destination");
    ExtractRequest::new(&hardlinks())
        .extract(&archive, &dest)
        .expect("extraction completes");
}

#[test]
fn check_refuses_a_hardlink_to_a_parent_of_an_absent_directory() {
    let entries = after_notes(vec![tar_file("f", b"x"), tar_hardlink("h", "gone/../f")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_through_a_directory_the_archive_makes_later() {
    let entries = after_notes(vec![
        tar_file("f", b"x"),
        tar_hardlink("h", "d/../f"),
        tar_dir("d/"),
    ]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_target_outside_the_destination() {
    let entries = after_notes(vec![tar_hardlink("h", "../x")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_refuses_a_hardlink_target_below_a_banned_component() {
    let entries = after_notes(vec![tar_hardlink("h", ".git/x")]);
    assert_refused_by_both_checks(&entries, &hardlinks(), |_| {});
}

#[test]
fn check_passes_a_left_out_hardlink_and_refuses_it_when_selected() {
    let entries = after_notes(vec![tar_hardlink("h", "gone")]);
    let left_out = hardlinks().with_selection(
        EntrySelection::default().with_exclude(EntryPattern::try_from("h").unwrap()),
    );
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();

    ListRequest::new(&left_out)
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Vacant))
        .expect("a left-out hardlink needs no target");
    ExtractRequest::new(&left_out)
        .extract(&archive, &dest)
        .expect("extraction completes");

    assert_refused_up_front(&entries, &hardlinks(), ExistingFiles::Overwrite, |_| {});
}

/// A passing archive, the refused one beside it, and their config.
type Contrast = (Vec<Vec<u8>>, Vec<Vec<u8>>, SecurityConfig);

/// Each passing shape stands beside the refused one that differs only in what
/// the target names.
#[test]
fn check_passes_a_written_target_and_refuses_the_unwritten_one() {
    let cases: [Contrast; 4] = [
        (
            vec![
                tar_file("f", b"x"),
                tar_dir("d/"),
                tar_hardlink("h", "d/../f"),
            ],
            vec![
                tar_file("f", b"x"),
                tar_dir("d/"),
                tar_hardlink("h", "d/../g"),
            ],
            hardlinks(),
        ),
        (
            vec![
                tar_file("f", b"x"),
                tar_hardlink("h1", "f"),
                tar_hardlink("h2", "h1"),
            ],
            vec![
                tar_file("f", b"x"),
                tar_hardlink("h2", "h1"),
                tar_hardlink("h1", "f"),
            ],
            hardlinks(),
        ),
        (
            vec![tar_file("p/f", b"x"), tar_hardlink("p/h", "p/f")],
            vec![tar_file("p/f", b"x"), tar_hardlink("p/h", "p/g")],
            stripping_one(hardlinks()),
        ),
        (
            vec![tar_file("f", b"x"), tar_hardlink("h", "./f")],
            vec![tar_file("f", b"x"), tar_hardlink("h", "./g")],
            hardlinks(),
        ),
    ];
    for (passing, refused, config) in cases {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, tar_archive(&passing)).unwrap();
        let dest = dir.path().join("dest");
        std::fs::create_dir(&dest).unwrap();

        ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Vacant))
            .expect("a written target passes");
        ExtractRequest::new(&config)
            .extract(&archive, &dest)
            .expect("extraction completes");

        assert_refused_up_front(&refused, &config, ExistingFiles::Overwrite, |_| {});
    }
}

/// The listing alone calls `s/f` absent, but the destination link leads it to
/// the file the archive writes.
#[cfg(unix)]
#[test]
fn check_passes_a_target_through_a_destination_link_and_refuses_an_absent_one() {
    let occupy = |dest: &Path| {
        std::fs::create_dir(dest.join("d")).unwrap();
        std::os::unix::fs::symlink("d", dest.join("s")).unwrap();
    };
    let config = hardlinks();

    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    let entries = [tar_file("d/f", b"x"), tar_hardlink("h", "s/f")];
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    occupy(&dest);
    ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable))
        .expect("the destination link leads to the written file");
    ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .expect("extraction completes");

    let absent = [tar_file("d/f", b"x"), tar_hardlink("h", "s/gone")];
    assert_refused_up_front(&absent, &config, ExistingFiles::Overwrite, occupy);
}
