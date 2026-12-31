//! `ListedArchive::check_destination` refuses what the write phase would
//! refuse.
//!
//! The check and the write phase share the destination walk, so a symlink
//! among the parents gives the same typed error from both, and a path that
//! cannot be inspected is an I/O error rather than a security refusal.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[cfg(unix)]
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;
#[cfg(unix)]
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
#[path = "../src/testkit/volume.rs"]
mod volume;

use std::assert_matches;
#[cfg(unix)]
use std::io::Cursor;
#[cfg(unix)]
use std::num::NonZero;
use std::path::Path;
use std::path::PathBuf;

#[cfg(unix)]
use exarch_core::ArchiveEntry;
use exarch_core::ArchiveError;
use exarch_core::ConflictRole;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
#[cfg(unix)]
use exarch_core::DestinationPreflight;
#[cfg(unix)]
use exarch_core::Disposition;
#[cfg(unix)]
use exarch_core::EntrySelection;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::ListedArchive;
#[cfg(unix)]
use exarch_core::ManifestEntryKind;
use exarch_core::SecurityConfig;
#[cfg(unix)]
use exarch_core::SkipKind;
#[cfg(unix)]
use exarch_core::StoredTargets;
#[cfg(unix)]
use exarch_core::StripComponents;
#[cfg(unix)]
use proptest::prelude::*;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
#[cfg(unix)]
use sink_support::tar_hardlink;
#[cfg(unix)]
use sink_support::tar_symlink;
use tempfile::TempDir;

fn listed(entries: &[Vec<u8>], config: &SecurityConfig) -> (TempDir, PathBuf, ListedArchive) {
    listed_with(entries, config, ListOptions::default())
}

/// The listing of a run that the check is told does `existing` with an occupied
/// path.
#[cfg(unix)]
fn listed_for(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    existing: ExistingFiles,
) -> (TempDir, PathBuf, ListedArchive) {
    let options = ListOptions::default().with_existing_files(existing);
    listed_with(entries, config, options)
}

fn listed_with(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    options: ListOptions,
) -> (TempDir, PathBuf, ListedArchive) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let listed = ListRequest::new(config)
        .with_options(options)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();
    (dir, archive, listed)
}

fn conflicts(error: &ArchiveError) -> Vec<&Path> {
    match error {
        ArchiveError::DestinationOccupied { conflicts, .. } => {
            conflicts.iter().map(|c| c.path.as_path()).collect()
        }
        other => panic!("expected DestinationOccupied, got {other}"),
    }
}

#[test]
fn a_destination_that_does_not_exist_passes() {
    let (dir, _, listed) = listed(&[tar_file("f", b"x")], &SecurityConfig::default());

    for check in [DestinationCheck::Vacant, DestinationCheck::Replaceable] {
        listed
            .check_destination(&dir.path().join("absent"), check)
            .unwrap();
    }
}

#[test]
fn a_vacant_check_names_an_occupied_file_landing() {
    let (_dir, _, listed) = listed(
        &[tar_file("f", b"x"), tar_file("g", b"y")],
        &SecurityConfig::default(),
    );
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("f"), b"keep").unwrap();

    let error = listed
        .check_destination(dest.path(), DestinationCheck::Vacant)
        .unwrap_err();

    assert_eq!(conflicts(&error), [Path::new("f")]);
    assert_eq!(std::fs::read(dest.path().join("f")).unwrap(), b"keep");
}

#[test]
fn a_vacant_check_lists_every_conflict_including_those_below_a_file_parent() {
    for entries in [
        [tar_file("x/a", b"x"), tar_file("z", b"y")],
        [tar_file("z", b"y"), tar_file("x/a", b"x")],
    ] {
        let (_dir, _, listed) = listed(&entries, &SecurityConfig::default());
        let dest = TempDir::new().unwrap();
        std::fs::write(dest.path().join("x"), b"keep").unwrap();
        std::fs::write(dest.path().join("z"), b"keep").unwrap();

        let error = listed
            .check_destination(dest.path(), DestinationCheck::Vacant)
            .unwrap_err();

        assert_eq!(conflicts(&error), [Path::new("x"), Path::new("z")]);
    }
}

#[test]
fn a_conflict_names_whether_it_is_the_landing_or_a_parent_of_the_entry() {
    let (_dir, _, listed) = listed(
        &[tar_file("x/a", b"x"), tar_file("z", b"y")],
        &SecurityConfig::default(),
    );
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("x"), b"keep").unwrap();
    std::fs::write(dest.path().join("z"), b"keep").unwrap();

    let error = listed
        .check_destination(dest.path(), DestinationCheck::Vacant)
        .unwrap_err();

    let ArchiveError::DestinationOccupied { conflicts, .. } = &error else {
        panic!("expected DestinationOccupied, got {error}");
    };
    let roles: Vec<_> = conflicts
        .iter()
        .map(|c| (c.path.as_path(), c.role))
        .collect();
    assert_eq!(
        roles,
        [
            (Path::new("x"), ConflictRole::Parent),
            (Path::new("z"), ConflictRole::Landing),
        ]
    );
}

#[test]
fn a_duplicate_archive_entry_names_its_occupied_landing_once() {
    let (_dir, _, listed) = listed(
        &[tar_file("f", b"x"), tar_file("f", b"y")],
        &SecurityConfig::default(),
    );
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("f"), b"keep").unwrap();

    let error = listed
        .check_destination(dest.path(), DestinationCheck::Vacant)
        .unwrap_err();

    assert_eq!(conflicts(&error), [Path::new("f")]);
}

#[test]
fn a_replaceable_check_ignores_occupied_file_landings() {
    let (_dir, _, listed) = listed(&[tar_file("f", b"x")], &SecurityConfig::default());
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("f"), b"keep").unwrap();

    listed
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap();
}

#[test]
fn an_existing_directory_at_a_directory_landing_is_accepted() {
    let (_dir, _, listed) = listed(
        &[tar_dir("d"), tar_file("d/f", b"x")],
        &SecurityConfig::default(),
    );
    let dest = TempDir::new().unwrap();
    std::fs::create_dir(dest.path().join("d")).unwrap();

    listed
        .check_destination(dest.path(), DestinationCheck::Vacant)
        .unwrap();
}

#[test]
fn a_file_at_an_implied_parent_is_named_there_and_not_below_it() {
    let (_dir, _, listed) = listed(&[tar_file("d/f", b"x")], &SecurityConfig::default());
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("d"), b"a file").unwrap();

    for check in [DestinationCheck::Vacant, DestinationCheck::Replaceable] {
        let error = listed.check_destination(dest.path(), check).unwrap_err();
        assert_eq!(conflicts(&error), [Path::new("d")], "{check:?}");
    }
}

#[test]
fn a_file_destination_is_a_typed_refusal() {
    let (dir, _, listed) = listed(&[tar_file("f", b"x")], &SecurityConfig::default());
    let file = dir.path().join("not_a_dir");
    std::fs::write(&file, b"x").unwrap();

    let error = listed
        .check_destination(&file, DestinationCheck::Vacant)
        .unwrap_err();

    assert_matches!(error, ArchiveError::InvalidConfiguration { .. });
}

#[cfg(unix)]
mod symlinks {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;

    use exarch_core::Violation;

    use super::*;

    #[test]
    fn a_symlink_at_a_file_landing_is_a_conflict_when_vacant_and_a_refusal_when_replaceable() {
        let (_dir, _, listed) = listed(&[tar_file("f", b"x")], &SecurityConfig::default());
        let dest = TempDir::new().unwrap();
        symlink("elsewhere", dest.path().join("f")).unwrap();

        let vacant = listed
            .check_destination(dest.path(), DestinationCheck::Vacant)
            .unwrap_err();
        let replaceable = listed
            .check_destination(dest.path(), DestinationCheck::Replaceable)
            .unwrap_err();

        assert_eq!(conflicts(&vacant), [Path::new("f")]);
        assert_matches!(
            replaceable,
            ArchiveError::SecurityViolation {
                kind: Violation::ReplacesSymlink { .. },
                ..
            }
        );
    }

    #[test]
    fn a_symlink_parent_leading_outside_is_refused_like_extraction_refuses_it() {
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let (_dir, archive, listed) = listed(&[tar_file("d/f", b"x")], &config);
        let root = TempDir::new().unwrap();
        let dest = root.path().join("dest");
        let outside = root.path().join("outside");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, dest.join("d")).unwrap();

        let checked = listed
            .check_destination(&dest, DestinationCheck::Replaceable)
            .unwrap_err();
        let extracted = ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, &dest)
            .unwrap_err();

        assert_matches!(checked, ArchiveError::SymlinkEscape { .. });
        assert_eq!(
            std::mem::discriminant(&checked),
            std::mem::discriminant(&extracted),
            "check: {checked}, extraction: {extracted}"
        );
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn a_symlink_entry_below_an_escaping_symlink_is_a_symlink_parent_refusal_as_in_extraction() {
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let (_dir, archive, listed) = listed(&[sink_support::tar_symlink("s/l", "t")], &config);
        let root = TempDir::new().unwrap();
        let dest = root.path().join("dest");
        let outside = root.path().join("outside");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink("../outside", dest.join("s")).unwrap();

        let checked = listed
            .check_destination(&dest, DestinationCheck::Replaceable)
            .unwrap_err();
        let extracted = ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, &dest)
            .unwrap_err();

        assert_matches!(
            &checked,
            ArchiveError::SecurityViolation {
                kind: Violation::SymlinkParent {
                    by: exarch_core::OccupiedBy::Existing,
                    ..
                },
                ..
            }
        );
        assert_eq!(
            sink_support::signature(&checked),
            sink_support::signature(&extracted),
            "check: {checked}, extraction: {extracted}"
        );
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn a_symlink_parent_is_refused_when_symlinks_are_not_allowed() {
        let (_dir, _, listed) = listed(&[tar_file("d/f", b"x")], &SecurityConfig::default());
        let dest = TempDir::new().unwrap();
        std::fs::create_dir(dest.path().join("real")).unwrap();
        symlink("real", dest.path().join("d")).unwrap();

        let error = listed
            .check_destination(dest.path(), DestinationCheck::Replaceable)
            .unwrap_err();

        assert_matches!(error, ArchiveError::SecurityViolation { .. });
    }

    #[test]
    fn an_uninspectable_parent_is_an_io_error_not_a_symlink_refusal() {
        let (_dir, _, listed) = listed(&[tar_file("d/f", b"x")], &SecurityConfig::default());
        let dest = TempDir::new().unwrap();
        let locked = dest.path().join("d");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let inspectable = std::fs::read_dir(&locked).is_ok();

        let result = listed.check_destination(dest.path(), DestinationCheck::Vacant);

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if inspectable {
            eprintln!("skipping: directory permissions are not enforced (running as root?)");
            return;
        }
        assert_matches!(result, Err(ArchiveError::Io(_)), "{result:?}");
    }
}

#[test]
fn a_passing_vacant_check_means_a_refusing_extraction_succeeds() {
    let (_dir, archive, listed) = listed(
        &[tar_dir("d"), tar_file("d/f", b"x"), tar_file("g", b"y")],
        &SecurityConfig::default(),
    );
    let dest = TempDir::new().unwrap();
    std::fs::create_dir(dest.path().join("d")).unwrap();

    listed
        .check_destination(dest.path(), DestinationCheck::Vacant)
        .unwrap();
    let report = ExtractRequest::new(&SecurityConfig::default())
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Refuse))
        .extract(&archive, dest.path())
        .unwrap();

    assert_eq!(report.files_extracted, 2);
}

#[cfg(unix)]
mod replaceable_matrix {
    use std::os::unix::fs::symlink;

    use exarch_core::Violation;
    use sink_support::tar_hardlink;
    use sink_support::tar_symlink;

    use super::*;

    #[derive(Clone, Copy)]
    enum Arrives {
        File,
        Symlink,
        Hardlink,
    }

    #[derive(Clone, Copy)]
    enum Planted {
        File,
        Dir,
        SameLink,
        OtherLink,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Verdict {
        Free,
        Conflict,
        ReplacesSymlink,
    }

    fn entries(arrives: Arrives) -> Vec<Vec<u8>> {
        match arrives {
            Arrives::File => vec![tar_file("x", b"new")],
            Arrives::Symlink => vec![tar_symlink("x", "same")],
            Arrives::Hardlink => vec![tar_file("t", b"payload"), tar_hardlink("x", "t")],
        }
    }

    fn plant(dest: &Path, planted: Planted) {
        let x = dest.join("x");
        match planted {
            Planted::File => std::fs::write(x, b"keep").unwrap(),
            Planted::Dir => std::fs::create_dir(x).unwrap(),
            Planted::SameLink => symlink("same", x).unwrap(),
            Planted::OtherLink => symlink("other", x).unwrap(),
        }
    }

    fn verdict(result: &Result<(), ArchiveError>) -> Verdict {
        match result {
            Ok(()) => Verdict::Free,
            Err(ArchiveError::DestinationOccupied { .. }) => Verdict::Conflict,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::ReplacesSymlink { .. },
                ..
            }) => Verdict::ReplacesSymlink,
            Err(other) => panic!("unexpected {other}"),
        }
    }

    /// The up-front verdict, with the in-place `Overwrite` extraction that must
    /// agree: it fails exactly when the verdict is not `Free`.
    fn cell(arrives: Arrives, planted: Planted, expected: Verdict) {
        let config = SecurityConfig::default()
            .with_allow_symlinks(true)
            .with_allow_hardlinks(true);
        let (_dir, archive, listed) = listed(&entries(arrives), &config);
        let dest = TempDir::new().unwrap();
        plant(dest.path(), planted);

        let checked = listed.check_destination(dest.path(), DestinationCheck::Replaceable);
        assert_eq!(verdict(&checked), expected);

        let extracted = ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, dest.path());
        assert_eq!(
            extracted.is_ok(),
            expected == Verdict::Free,
            "{extracted:?}"
        );
    }

    #[test]
    fn file_over_file_is_replaced() {
        cell(Arrives::File, Planted::File, Verdict::Free);
    }

    #[test]
    fn file_over_symlink_is_refused_as_a_symlink() {
        cell(Arrives::File, Planted::SameLink, Verdict::ReplacesSymlink);
    }

    #[test]
    fn file_over_another_symlink_is_refused_as_a_symlink() {
        cell(Arrives::File, Planted::OtherLink, Verdict::ReplacesSymlink);
    }

    #[test]
    fn hardlink_over_another_symlink_is_refused_as_a_symlink() {
        cell(
            Arrives::Hardlink,
            Planted::OtherLink,
            Verdict::ReplacesSymlink,
        );
    }

    #[test]
    fn file_over_directory_conflicts() {
        cell(Arrives::File, Planted::Dir, Verdict::Conflict);
    }

    #[test]
    fn symlink_over_file_is_replaced() {
        cell(Arrives::Symlink, Planted::File, Verdict::Free);
    }

    #[test]
    fn symlink_over_the_same_symlink_is_skipped() {
        cell(Arrives::Symlink, Planted::SameLink, Verdict::Free);
    }

    #[test]
    fn symlink_over_another_symlink_is_refused_as_a_symlink() {
        cell(
            Arrives::Symlink,
            Planted::OtherLink,
            Verdict::ReplacesSymlink,
        );
    }

    #[test]
    fn symlink_over_directory_conflicts() {
        cell(Arrives::Symlink, Planted::Dir, Verdict::Conflict);
    }

    #[test]
    fn hardlink_over_file_conflicts() {
        cell(Arrives::Hardlink, Planted::File, Verdict::Conflict);
    }

    #[test]
    fn hardlink_over_symlink_is_refused_as_a_symlink() {
        cell(
            Arrives::Hardlink,
            Planted::SameLink,
            Verdict::ReplacesSymlink,
        );
    }

    #[test]
    fn hardlink_over_directory_conflicts() {
        cell(Arrives::Hardlink, Planted::Dir, Verdict::Conflict);
    }
}

/// The check passes, and the extraction it precedes succeeds.
#[cfg(unix)]
#[track_caller]
fn assert_extractable(
    entries: &[Vec<u8>],
    check: DestinationCheck,
    existing: ExistingFiles,
    occupy: fn(&Path),
) {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    assert_extractable_with(&config, entries, check, existing, occupy);
}

#[cfg(unix)]
#[track_caller]
fn assert_extractable_with(
    config: &SecurityConfig,
    entries: &[Vec<u8>],
    check: DestinationCheck,
    existing: ExistingFiles,
    occupy: fn(&Path),
) {
    let (_dir, archive, listed) = listed(entries, config);
    let dest = TempDir::new().unwrap();
    occupy(dest.path());

    listed.check_destination(dest.path(), check).unwrap();
    ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, dest.path())
        .unwrap();
}

/// The check passes in both modes, and each extraction succeeds.
#[cfg(unix)]
#[track_caller]
fn assert_extractable_in_both_modes(
    config: &SecurityConfig,
    entries: &[Vec<u8>],
    occupy: fn(&Path),
) {
    for (check, existing) in [
        (DestinationCheck::Vacant, ExistingFiles::Refuse),
        (DestinationCheck::Replaceable, ExistingFiles::Overwrite),
    ] {
        assert_extractable_with(config, entries, check, existing, occupy);
    }
}

/// The check refuses before anything is written, with the refusal extraction
/// itself gives.
#[cfg(unix)]
#[track_caller]
fn assert_refused_like_extraction(entries: &[Vec<u8>], occupy: fn(&Path)) {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    assert_refused_like_extraction_with(&config, ListOptions::default(), entries, occupy);
}

#[cfg(unix)]
#[track_caller]
fn assert_refused_like_extraction_with(
    config: &SecurityConfig,
    options: ListOptions,
    entries: &[Vec<u8>],
    occupy: fn(&Path),
) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = TempDir::new().unwrap();
    occupy(dest.path());
    std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();

    let checked = ListRequest::new(config)
        .with_options(options)
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(dest.path(), DestinationCheck::Replaceable));

    let Err(refusal) = checked else {
        panic!("the check passed a run extraction refuses");
    };
    assert_eq!(
        std::fs::read(dest.path().join("notes.txt")).unwrap(),
        b"old"
    );
    let written = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, dest.path())
        .unwrap_err();
    assert!(
        written.to_string().contains(&refusal.to_string()),
        "check: {refusal}; extraction: {written}"
    );
}

#[cfg(unix)]
fn dangling_link_to_c(dest: &Path) {
    std::os::unix::fs::symlink("c", dest.join("s")).unwrap();
}

#[cfg(unix)]
#[test]
fn a_dangling_destination_link_an_earlier_entry_completes_passes() {
    for entries in [
        [tar_dir("c/"), tar_dir("s/")],
        [tar_dir("c/"), tar_file("s/x", b"x")],
        // No `c/` entry: extraction creates `c` as the parent of the file.
        [tar_file("c/a.txt", b"x"), tar_file("s/x", b"x")],
    ] {
        assert_extractable(
            &entries,
            DestinationCheck::Vacant,
            ExistingFiles::Refuse,
            dangling_link_to_c,
        );
        assert_extractable(
            &entries,
            DestinationCheck::Replaceable,
            ExistingFiles::Overwrite,
            dangling_link_to_c,
        );
    }
}

#[cfg(unix)]
#[test]
fn a_completed_link_may_be_spelled_from_its_own_directory() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    assert_extractable_in_both_modes(&config, &[tar_dir("c/"), tar_file("s/x", b"x")], |dest| {
        std::os::unix::fs::symlink("./c", dest.join("s")).unwrap();
    });
}

#[cfg(unix)]
#[test]
fn a_stripped_archive_completes_a_dangling_destination_link() {
    let strip = StripComponents::new(NonZero::new(1).unwrap(), NonZero::new(32).unwrap()).unwrap();
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_selection(EntrySelection::default().with_strip(Some(strip)));

    for entries in [
        vec![tar_dir("p/c/"), tar_file("p/s/x", b"x")],
        vec![
            tar_dir("p/"),
            tar_file("p/c/a", b"x"),
            tar_file("p/s/x", b"x"),
        ],
        vec![tar_file("n", b"x"), tar_dir("p/c/"), tar_dir("p/s/")],
    ] {
        assert_extractable_in_both_modes(&config, &entries, dangling_link_to_c);
    }
}

/// `C` completes the dangling link to `c`, and `S` is the link the archive
/// makes, only on a volume that takes them as one name.
#[cfg(unix)]
#[test]
fn a_completion_or_own_directory_link_in_another_case_follows_the_volume() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let cases: [(_, fn(&Path)); 2] = [
        (
            vec![
                tar_file("notes.txt", b"new"),
                tar_dir("C/"),
                tar_file("s/x", b"x"),
            ],
            dangling_link_to_c,
        ),
        (
            vec![
                tar_file("notes.txt", b"new"),
                tar_symlink("s", "."),
                tar_dir("S/"),
            ],
            |dest| std::fs::write(dest.join("S"), b"old").unwrap(),
        ),
    ];
    for (entries, occupy) in cases {
        let (_dir, archive, listed) = listed_for(&entries, &config, ExistingFiles::Overwrite);
        let dest = TempDir::new().unwrap();
        let folds = volume::folds_case(dest.path());
        occupy(dest.path());
        std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();

        let checked = listed.check_destination(dest.path(), DestinationCheck::Replaceable);
        assert_eq!(checked.is_ok(), folds, "{checked:?}");
        let extracted = ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, dest.path());
        assert_eq!(extracted.is_ok(), folds, "{extracted:?}");
    }
}

/// An entry of a 7z archive written as one solid block: a directory has no
/// data.
#[cfg(unix)]
fn solid_sevenz(names: &[&str]) -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let (entries, readers) = names
        .iter()
        .map(|name| {
            let (entry, data): (_, &[u8]) = if name.ends_with('/') {
                let dir = name.trim_end_matches('/');
                (sevenz_rust2::ArchiveEntry::new_directory(dir), b"")
            } else {
                (sevenz_rust2::ArchiveEntry::new_file(name), b"x")
            };
            (entry, sevenz_rust2::SourceReader::from(Cursor::new(data)))
        })
        .unzip();
    writer.push_archive_entries(entries, readers).unwrap();
    writer.finish().unwrap().into_inner()
}

/// The check follows the listing order, so a solid block must write a
/// directory listed between two of its files between them.
#[cfg(unix)]
#[test]
fn a_solid_sevenz_completes_a_dangling_destination_link_in_listing_order() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    for names in [["n", "c/", "s/x"], ["c/a", "n", "s/x"]] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.7z");
        std::fs::write(&archive, solid_sevenz(&names)).unwrap();
        let listed = ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .unwrap();
        let dest = TempDir::new().unwrap();
        dangling_link_to_c(dest.path());

        listed
            .check_destination(dest.path(), DestinationCheck::Replaceable)
            .unwrap();
        ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, dest.path())
            .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_dangling_destination_link_no_entry_completes_is_still_refused() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let (_dir, _, listed) = listed(&[tar_dir("d/"), tar_file("s/x", b"x")], &config);
    let dest = TempDir::new().unwrap();
    dangling_link_to_c(dest.path());

    listed
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap_err();
}

/// Only a run that overwrites completes: one that skips keeps the file, so a
/// listing told no policy is refused.
#[cfg(unix)]
#[test]
fn a_directory_at_a_link_the_archive_puts_over_a_file_passes_an_overwrite_run() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let entries = [tar_symlink("c", "."), tar_dir("c/")];
    let (_dir, _, untold) = listed(&entries, &config);
    let (_told_dir, archive, told) = listed_for(&entries, &config, ExistingFiles::Overwrite);
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("c"), b"old").unwrap();

    let refused = untold
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap_err();
    assert_eq!(conflicts(&refused), [Path::new("c")]);
    told.check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap();
    ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, dest.path())
        .unwrap();
}

/// Destination links are passable only where a directory completes them and a
/// directory arrives, so the check still refuses before anything is written.
#[cfg(unix)]
#[test]
fn a_dangling_destination_link_passes_only_a_directory_completed_by_one() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    let cases = [
        vec![
            tar_dir("c/"),
            tar_file("notes.txt", b"new"),
            tar_file("s", b"x"),
        ],
        vec![tar_dir("c/"), tar_symlink("s", "z")],
        vec![tar_dir("c/"), tar_file("f", b"x"), tar_hardlink("s", "f")],
        vec![
            tar_file("c", b"x"),
            tar_file("z", b"x"),
            tar_file("s/x", b"x"),
        ],
    ];
    for entries in cases {
        let (_dir, _, listed) = listed(&entries, &config);
        let dest = TempDir::new().unwrap();
        dangling_link_to_c(dest.path());

        listed
            .check_destination(dest.path(), DestinationCheck::Replaceable)
            .unwrap_err();
    }
}

/// The write phase makes no link below a destination symlink, even one it
/// follows for files, so the check refuses such an entry before anything is
/// written.
#[cfg(unix)]
#[test]
fn a_symlink_below_a_destination_link_is_refused_as_extraction_refuses_it() {
    let destination_link: [fn(&Path); 2] = [dangling_link_to_c, |dest| {
        std::fs::create_dir(dest.join("c")).unwrap();
        dangling_link_to_c(dest);
    }];
    let cases = [tar_symlink("s/l", "x"), tar_symlink("s/d/l", "x")];

    for (link, occupy) in cases
        .iter()
        .flat_map(|link| destination_link.map(|occupy| (link, occupy)))
    {
        let entries = [tar_dir("c/"), tar_file("notes.txt", b"new"), link.clone()];
        assert_refused_like_extraction(&entries, occupy);
    }
}

/// The write phase makes no link below a symlink of the archive either.
#[cfg(unix)]
#[test]
fn a_symlink_below_an_archive_symlink_is_refused_as_extraction_refuses_it() {
    let notes = || tar_file("notes.txt", b"new");
    let cases = [
        vec![
            tar_dir("d/"),
            tar_symlink("s", "d"),
            notes(),
            tar_symlink("s/l", "x"),
        ],
        vec![tar_symlink("s", "."), notes(), tar_symlink("s/l", "x")],
        // The link replaces the file only under `Overwrite`.
        vec![
            tar_dir("d/"),
            tar_file("s", b"x"),
            tar_symlink("s", "d"),
            notes(),
            tar_symlink("s/l", "x"),
        ],
        vec![
            tar_dir("d/sub/"),
            tar_symlink("a/s", "../d"),
            notes(),
            tar_symlink("a/s/sub/l", "x"),
        ],
    ];
    for entries in cases {
        assert_refused_like_extraction(&entries, |_| {});
    }
    // Only the destination has `d`, so the listing alone refuses `s/x` first,
    // which extraction writes.
    assert_refused_like_extraction(
        &[
            tar_symlink("s", "d"),
            tar_file("s/x", b"x"),
            notes(),
            tar_symlink("s/l", "x"),
        ],
        |dest| std::fs::create_dir(dest.join("d")).unwrap(),
    );
}

/// An overwrite run puts the link in the place of the file and writes below it,
/// which a listing that keeps the file never lands. The check names where the
/// entry lands, extraction the path through the link that is not there yet.
#[cfg(unix)]
#[test]
fn what_is_written_through_a_link_that_replaced_a_file_is_checked() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let cases: [(_, fn(&Path)); 2] = [
        (tar_file("s/x", b"x"), |dest| {
            std::fs::create_dir_all(dest.join("d/x")).unwrap();
        }),
        (tar_dir("s/x/"), |dest| {
            std::fs::create_dir(dest.join("d")).unwrap();
            std::fs::write(dest.join("d/x"), b"old").unwrap();
        }),
    ];
    for (below, occupy) in cases {
        let entries = [
            tar_dir("d/"),
            tar_file("s", b"x"),
            tar_symlink("s", "d"),
            tar_file("notes.txt", b"new"),
            below,
        ];
        let (_dir, archive, listed) = listed(&entries, &config);
        let dest = TempDir::new().unwrap();
        std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();
        occupy(dest.path());

        let refused = listed
            .check_destination(dest.path(), DestinationCheck::Replaceable)
            .unwrap_err();

        assert_eq!(conflicts(&refused), [Path::new("s/x")]);
        assert_eq!(
            std::fs::read(dest.path().join("notes.txt")).unwrap(),
            b"old"
        );
        ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, dest.path())
            .unwrap_err();
    }
}

/// An overwrite run puts a directory at `d/l` through the link `s`, so only the
/// tree of a skip-existing run has the link `d/l` that `d/l/y` is below. Both
/// runs fail after writing.
#[cfg(unix)]
#[test]
fn a_link_below_a_link_only_a_skip_existing_run_makes_is_refused() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let (_dir, archive, listed) = listed(
        &[
            tar_dir("d/"),
            tar_file("s", b"x"),
            tar_symlink("s", "d"),
            tar_dir("s/l/"),
            tar_symlink("d/l", "x"),
            tar_symlink("d/l/y", "z"),
        ],
        &config,
    );
    let dest = TempDir::new().unwrap();

    listed
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap_err();

    for existing in [ExistingFiles::Skip, ExistingFiles::Overwrite] {
        let dest = TempDir::new().unwrap();
        ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_existing_files(existing))
            .extract(&archive, dest.path())
            .unwrap_err();
    }
}

/// A skip-existing run leaves the directory where the link would go, so a link
/// below it is one below a directory.
#[cfg(unix)]
#[test]
fn a_link_below_a_directory_a_later_link_does_not_replace_passes_a_skip_run() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let entries = [
        tar_dir("d/"),
        tar_dir("s/"),
        tar_symlink("s", "d"),
        tar_symlink("s/l", "x"),
    ];
    let (_dir, archive, listed) = listed_for(&entries, &config, ExistingFiles::Skip);
    let dest = TempDir::new().unwrap();

    listed
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap();
    ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Skip))
        .extract(&archive, dest.path())
        .unwrap();
}

/// Fails unless the check and an extraction into a destination `occupy` set up
/// agree on whether the run succeeds.
#[cfg(unix)]
fn assert_agrees_with_extraction(entries: &[Vec<u8>], occupy: impl Fn(&Path)) {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let (_dir, archive, listed) = listed(entries, &config);
    let dest = TempDir::new().unwrap();
    occupy(dest.path());

    let checked = listed.check_destination(dest.path(), DestinationCheck::Replaceable);
    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, dest.path());

    assert_eq!(
        checked.is_ok(),
        extracted.is_ok(),
        "check: {checked:?}; extraction: {extracted:?}"
    );
}

/// `lib` is below the link `Lib` only on a volume that folds case.
#[cfg(unix)]
#[test]
fn a_link_below_another_case_of_an_archive_link_is_judged_by_the_volume() {
    assert_agrees_with_extraction(
        &[tar_symlink("Lib", "."), tar_symlink("lib/x", "d")],
        |_| {},
    );
    assert_agrees_with_extraction(
        &[
            tar_dir("d/"),
            tar_file("S", b"x"),
            tar_symlink("S", "d"),
            tar_file("s/x", b"x"),
        ],
        |dest| std::fs::create_dir_all(dest.join("d/x")).unwrap(),
    );
}

/// The directory lands where the run has already put the link, not on the file
/// the destination holds there now.
#[cfg(unix)]
#[test]
fn an_overwrite_landing_at_a_listed_path_is_not_judged_again() {
    assert_agrees_with_extraction(
        &[tar_file("s", b"x"), tar_symlink("s", "."), tar_dir("s/s/")],
        |dest| std::fs::write(dest.join("s"), b"old").unwrap(),
    );
}

/// The check looks where the entry itself is written, so it agrees with
/// extraction on a volume that keeps `S` apart from the link `s` and on one
/// that does not.
#[cfg(unix)]
#[test]
fn an_entry_through_another_case_of_an_archive_link_is_judged_as_extraction_writes_it() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_symlink("s", "."),
        tar_file("S/x", b"x"),
    ];
    let (_dir, archive, listed) = listed(&entries, &config);
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();
    std::fs::write(dest.path().join("S"), b"old").unwrap();

    let checked = listed.check_destination(dest.path(), DestinationCheck::Replaceable);
    if checked.is_err() {
        assert_eq!(
            std::fs::read(dest.path().join("notes.txt")).unwrap(),
            b"old"
        );
    }
    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, dest.path());

    assert_eq!(
        checked.is_ok(),
        extracted.is_ok(),
        "check: {checked:?}; extraction: {extracted:?}"
    );
}

/// The entry through the destination link names a file the run already wrote,
/// which it skips as a duplicate or overwrites.
#[cfg(unix)]
#[test]
fn a_second_write_of_a_file_through_a_destination_link_passes() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let entries = [tar_dir("c"), tar_file("c/x", b"x"), tar_file("s/x", b"y")];
    assert_extractable_in_both_modes(&config, &entries, dangling_link_to_c);
}

/// Each run reaches the link before its directory is there, or writes
/// something at or below it that the write phase then refuses.
#[cfg(unix)]
#[test]
fn a_run_the_write_phase_refuses_at_a_completed_link_is_refused_up_front() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    let cases = [
        vec![tar_dir("c/"), tar_symlink("s/x", "t")],
        vec![tar_file("c/s", b"x"), tar_dir("s/x"), tar_file("s", b"x")],
        vec![tar_dir("c/x"), tar_dir("s"), tar_file("s", b"x")],
        vec![tar_dir("c"), tar_file("s/x", b"x"), tar_file("s", b"x")],
        vec![tar_dir("c"), tar_file("s/x", b"x"), tar_symlink("s", "t")],
        vec![tar_dir("c"), tar_file("s/x", b"x"), tar_hardlink("s", "n")],
        vec![tar_hardlink("c/s", "n"), tar_dir("s")],
        vec![tar_dir("c"), tar_file("c/x", b"x"), tar_dir("s/x")],
        vec![tar_file("s/x", b"x"), tar_dir("c")],
    ];
    for rest in cases {
        let entries: Vec<_> = std::iter::once(tar_file("n", b"new")).chain(rest).collect();
        let (_dir, _, listed) = listed(&entries, &config);
        let dest = TempDir::new().unwrap();
        dangling_link_to_c(dest.path());

        for check in [DestinationCheck::Vacant, DestinationCheck::Replaceable] {
            listed.check_destination(dest.path(), check).unwrap_err();
        }
    }
}

/// Entry names around the destination link `s` and its directory `c`.
#[cfg(unix)]
fn name() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "c", "c", "s", "s", "s/x", "s/x", "c/x", "c/s", "s/d/x", "t", "n",
    ])
}

/// An archive entry before the prefix a stripped run takes away is put on it.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
enum Planned {
    Dir(&'static str),
    File(&'static str),
    Symlink(&'static str, &'static str),
    Hardlink(&'static str, &'static str),
}

#[cfg(unix)]
impl Planned {
    fn tar(self, prefix: &str) -> Vec<u8> {
        let under = |name: &str| format!("{prefix}{name}");
        match self {
            Self::Dir(name) => tar_dir(&under(name)),
            Self::File(name) => tar_file(&under(name), b"x"),
            // A symlink target is written as it is; a hardlink target is
            // stripped like a name.
            Self::Symlink(name, to) => tar_symlink(&under(name), to),
            Self::Hardlink(name, to) => tar_hardlink(&under(name), &under(to)),
        }
    }
}

#[cfg(unix)]
fn entry() -> impl Strategy<Value = Planned> {
    let target = prop::sample::select(vec![".", ".", "c", "t", "x", "n", "c/x"]);
    prop_oneof![
        5 => name().prop_map(Planned::Dir),
        4 => name().prop_map(Planned::File),
        1 => Just(Planned::File("c/a")),
        2 => (name(), target.clone()).prop_map(|(name, to)| Planned::Symlink(name, to)),
        1 => (name(), target).prop_map(|(name, to)| Planned::Hardlink(name, to)),
    ]
}

/// Entries that start a run off the way an admitted one does.
#[cfg(unix)]
fn opening() -> impl Strategy<Value = Vec<Planned>> {
    prop::sample::select(vec![
        Vec::new(),
        vec![Planned::Dir("c")],
        vec![Planned::Symlink("c", "."), Planned::Dir("c")],
    ])
}

/// Whether `entry` at `path` is one the destination, as it is, refuses: at or
/// below the dangling `s`, or a directory at the file `c`.
#[cfg(unix)]
fn refused_as_it_is(path: &Path, entry: &ArchiveEntry, dangling: bool) -> bool {
    if dangling {
        path.starts_with("s")
    } else {
        path == Path::new("c") && matches!(entry.kind, ManifestEntryKind::Directory)
    }
}

#[cfg(unix)]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// A passed check over an entry the destination refuses as it is means the
    /// extraction succeeds.
    #[test]
    fn a_check_that_passes_a_refused_entry_precedes_a_successful_extraction(
        mut entries in opening(),
        rest in prop::collection::vec(entry(), 1..5),
        dangling in any::<bool>(),
        overwrite in any::<bool>(),
        dotted in any::<bool>(),
        stripped in any::<bool>(),
    ) {
        let mut config = SecurityConfig::default()
            .with_allow_symlinks(true)
            .with_allow_hardlinks(true);
        let prefix = if stripped {
            let strip = StripComponents::new(NonZero::new(1).unwrap(), NonZero::new(32).unwrap())
                .unwrap();
            config = config.with_selection(EntrySelection::default().with_strip(Some(strip)));
            "p/"
        } else {
            ""
        };
        let (check, existing) = if overwrite {
            (DestinationCheck::Replaceable, ExistingFiles::Overwrite)
        } else {
            (DestinationCheck::Vacant, ExistingFiles::Refuse)
        };
        entries.extend(rest);
        let bytes: Vec<_> = entries.iter().map(|planned| planned.tar(prefix)).collect();
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, tar_archive(&bytes)).unwrap();
        let Ok(listed) = ListRequest::new(&config).for_extraction(&archive, DecodeReuse::default())
        else {
            return Ok(());
        };
        let dest = TempDir::new().unwrap();
        if dangling {
            let target = if dotted { "./c" } else { "c" };
            std::os::unix::fs::symlink(target, dest.path().join("s")).unwrap();
        } else {
            std::fs::write(dest.path().join("c"), b"old").unwrap();
        }
        // The check judges only the entries the listing has extraction write.
        let complete = listed.manifest().dispositions(&config).all(|(_, disposition)| {
            matches!(
                disposition,
                Disposition::Extract(_) | Disposition::Skip(SkipKind::StrippedAway)
            )
        });
        let refused = listed
            .manifest()
            .landing_paths(&config)
            .any(|(entry, path)| refused_as_it_is(path.as_path(), entry, dangling));
        if !complete || !refused || listed.check_destination(dest.path(), check).is_err() {
            return Ok(());
        }

        let outcome = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_existing_files(existing))
            .extract(&archive, dest.path());

        prop_assert!(
            outcome.is_ok(),
            "{dangling} {overwrite} {dotted} {stripped} {entries:?} {:?}",
            outcome.err().map(|e| e.to_string())
        );
    }
}

/// A name the destination holds fails a hardlink for certain, except in a run
/// that skips it.
#[cfg(unix)]
#[test]
fn a_held_hardlink_name_passes_only_a_run_that_skips_it() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    let entries = [tar_file("f", b"new"), tar_hardlink("h", "f")];
    for (existing, passes) in [
        (ExistingFiles::Skip, true),
        (ExistingFiles::Overwrite, false),
    ] {
        let (_dir, archive, listed) = listed_for(&entries, &config, existing);
        let dest = TempDir::new().unwrap();
        std::fs::write(dest.path().join("h"), b"old").unwrap();

        let checked = listed.check_destination(dest.path(), DestinationCheck::Replaceable);
        let extracted = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_existing_files(existing))
            .extract(&archive, dest.path());

        assert_eq!(checked.is_ok(), passes, "{existing:?}: {checked:?}");
        assert_eq!(extracted.is_ok(), passes, "{existing:?}: {extracted:?}");
    }
}

/// A name ending in a separator or `/.` is followed by the host, so it is no
/// occupant to skip when the link leaves the destination.
#[cfg(unix)]
#[test]
fn a_name_spelled_as_a_directory_is_refused_where_its_link_leaves_the_destination() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    for (name, entry) in [
        ("a/", tar_hardlink("a/", "f")),
        ("a/.", tar_hardlink("a/.", "f")),
        ("a/", tar_symlink("a/", "f")),
        ("a/.", tar_symlink("a/.", "f")),
        ("a/.", tar_file("a/.", b"")),
    ] {
        let kind = entry[156];
        let entries = [tar_file("f", b"new"), entry];
        let (_dir, archive, listed) = listed_for(&entries, &config, ExistingFiles::Skip);
        let dest = TempDir::new().unwrap();
        std::os::unix::fs::symlink("..", dest.path().join("a")).unwrap();

        let checked = listed.check_destination(dest.path(), DestinationCheck::Replaceable);
        let extracted = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Skip))
            .extract(&archive, dest.path());

        let extracted = extracted.unwrap_err();
        assert_eq!(
            extracted.to_string(),
            format!("path traversal detected: {name}"),
            "type {kind}"
        );
        assert_matches!(
            extracted,
            ArchiveError::PartialExtraction(partial)
                if matches!(partial.cause(), ArchiveError::PathTraversal { .. }),
            "{name} type {kind}"
        );
        assert_matches!(
            checked,
            Err(ArchiveError::PathTraversal { .. }),
            "{name} type {kind}"
        );
    }
}

/// Names as deep as the limit allows, with link targets that step in and out,
/// take many lookups each; no link stands in the way, so the check decides.
#[cfg(unix)]
#[test]
fn a_check_of_deep_names_does_not_run_out_of_lookups() {
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    let parent = "x/".repeat(29);
    // The longer target is as long as the depth limit lets a hardlink target
    // be.
    for pairs in [15, 30] {
        let target = format!("{}a/f", "a/../".repeat(pairs));
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Directory);
        builder
            .append_data(&mut header, "a/", std::io::empty())
            .unwrap();
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, "a/f", std::io::empty())
            .unwrap();
        header.set_entry_type(tar::EntryType::Link);
        for i in 0..1500 {
            builder
                .append_link(&mut header, format!("{parent}{i}/h"), &target)
                .unwrap();
        }
        builder.append_link(&mut header, "z", "absent").unwrap();
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let listed = ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .unwrap();
        let dest = TempDir::new().unwrap();

        let error = listed
            .check_destination(dest.path(), DestinationCheck::Vacant)
            .unwrap_err();

        assert_matches!(
            error,
            ArchiveError::InvalidArchive(exarch_core::Malformation::HardlinkTargetAbsent { .. }),
            "{pairs}"
        );
    }
}

/// A target the listing cannot decode is left to extraction, which names why.
#[cfg(unix)]
#[test]
fn check_destination_leaves_a_target_that_does_not_decode_to_extraction() {
    let bytes =
        common::solid_copy_7z_with_crcs(&[common::RawEntry::Link("l", b"t")], &[Some(0)], None);
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.7z");
    std::fs::write(&archive, bytes).unwrap();
    let listed = ListRequest::new(&config)
        .with_options(ListOptions::default().with_stored_targets(StoredTargets::Read))
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();
    let dest = TempDir::new().unwrap();

    listed
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap();
    ExtractRequest::new(&config)
        .extract(&archive, dest.path())
        .unwrap_err();
}

#[cfg(unix)]
#[test]
fn a_hardlink_over_another_entry_is_refused_before_any_write() {
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    let (notes, a) = (tar_file("notes.txt", b"new"), tar_file("a", b"x"));
    let link = tar_hardlink("b", "a");
    let overwriting = ListOptions::default().with_existing_files(ExistingFiles::Overwrite);
    for entries in [
        vec![notes.clone(), a.clone(), tar_file("b", b"y"), link.clone()],
        vec![notes.clone(), a.clone(), tar_hardlink("a", "a")],
        vec![notes, a, link.clone(), link],
    ] {
        assert_refused_like_extraction_with(&config, overwriting, &entries, |_| {});
    }
}

/// The destination walk refuses the symlink the landing goes through, which no
/// run reaches: each is refused for the hardlink first.
#[cfg(unix)]
#[test]
fn a_replaced_standing_refusal_names_what_extraction_names() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_hardlink("h", "notes.txt"),
        tar_file("a/f", b"x"),
    ];
    assert_refused_like_extraction_with(
        &SecurityConfig::default(),
        ListOptions::default().with_existing_files(ExistingFiles::Overwrite),
        &entries,
        |dest| std::os::unix::fs::symlink(".", dest.join("a")).unwrap(),
    );
}

/// A TAR of the file `file` holding `x` and the symlink `link` to `target`,
/// under names of any length.
#[cfg(unix)]
fn tar_with_long_names(file: &str, link: &str, target: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(1);
    builder
        .append_data(&mut header, file, b"x".as_slice())
        .unwrap();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    builder.append_link(&mut header, link, target).unwrap();
    builder.into_inner().unwrap()
}

/// A path too long only once joined to the destination is one extraction never
/// resolves, so the check does not refuse for it.
#[cfg(unix)]
#[test]
fn a_path_long_only_below_its_destination_is_not_refused() {
    let limit = if cfg!(target_os = "linux") {
        4096
    } else {
        1024
    };
    let deep: String = ["a", "b", "c"].map(|name| name.repeat(200) + "/").concat();
    let (file, link) = (format!("{deep}f"), format!("{deep}l"));
    let dangling = format!("{deep}g");
    let sevenz = common::solid_copy_7z(&[
        common::RawEntry::File("f", b"x"),
        common::RawEntry::Link("l", dangling.as_bytes()),
    ]);
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    for (name, bytes) in [
        ("deep.tar", tar_with_long_names(&file, &link, "f")),
        ("target.tar", tar_with_long_names("f", "l", &dangling)),
        ("target.7z", sevenz),
    ] {
        for existing in [
            ExistingFiles::Refuse,
            ExistingFiles::Skip,
            ExistingFiles::Overwrite,
        ] {
            let dir = TempDir::new().unwrap();
            let archive = dir.path().join(name);
            std::fs::write(&archive, &bytes).unwrap();
            let mut dest = dir.path().to_path_buf();
            while dest.as_os_str().len() + deep.len() <= limit {
                dest.push("d".repeat(100));
            }
            std::fs::create_dir_all(&dest).unwrap();
            let options = ExtractionOptions::default()
                .with_existing_files(existing)
                .with_preflight(DestinationPreflight::Check);

            let report = ExtractRequest::new(&config)
                .with_options(options)
                .extract(&archive, &dest)
                .unwrap_or_else(|error| panic!("{name} {existing:?}: {error}"));

            assert_eq!(report.symlinks_created, 1, "{name} {existing:?}");
        }
    }
}

/// A 7z link target that decodes and is then refused stays with its entry, so
/// the check raises what extraction raises.
#[cfg(unix)]
#[test]
fn a_refused_7z_link_target_is_refused_before_any_write() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    let long = "x".repeat(300);
    for target in [long.as_bytes(), b"a\0b"] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.7z");
        let entries = [
            common::RawEntry::File("notes.txt", b"new"),
            common::RawEntry::Link("l", target),
        ];
        std::fs::write(&archive, common::solid_copy_7z(&entries)).unwrap();
        let dest = TempDir::new().unwrap();
        std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();

        let options = ListOptions::default()
            .with_stored_targets(StoredTargets::Read)
            .with_existing_files(ExistingFiles::Overwrite);
        let refusal = ListRequest::new(&config)
            .with_options(options)
            .for_extraction(&archive, DecodeReuse::default())
            .and_then(|listed| listed.check_destination(dest.path(), DestinationCheck::Replaceable))
            .unwrap_err();
        assert_eq!(
            std::fs::read(dest.path().join("notes.txt")).unwrap(),
            b"old"
        );
        let written = ExtractRequest::new(&config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, dest.path())
            .unwrap_err();
        assert!(
            written.to_string().contains(&refusal.to_string()),
            "check: {refusal}; extraction: {written}"
        );
    }
}

/// Counts the polls made once every listed entry was announced, which only the
/// link decode that follows makes, and cancels from the `cancel_from`th on.
#[cfg(unix)]
struct LateCancel {
    unannounced: usize,
    polls: usize,
    cancel_from: usize,
}

#[cfg(unix)]
impl exarch_core::ProgressCallback for LateCancel {
    fn on_entry_start(&mut self, _: &Path, _: exarch_core::EntryPosition) {}

    fn on_bytes_written(&mut self, _: u64) {}

    fn on_entry_complete(&mut self, _: &Path) {
        self.unannounced = self.unannounced.saturating_sub(1);
    }

    fn on_complete(&mut self) {}

    fn is_cancelled(&mut self) -> bool {
        if self.unannounced > 0 {
            return false;
        }
        self.polls += 1;
        self.polls >= self.cancel_from
    }
}

/// A link decode drains the files before its link, so it polls as it reads and
/// stops at a cancellation made while it runs.
#[cfg(unix)]
#[test]
fn a_7z_link_decode_notices_a_cancellation() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.7z");
    let drained = vec![0; 1 << 20];
    let entries = [
        common::RawEntry::File("big", &drained),
        common::RawEntry::Link("l", b"big"),
    ];
    std::fs::write(&archive, common::solid_copy_7z(&entries)).unwrap();
    let list = |cancel_from| {
        let mut callback = LateCancel {
            unannounced: entries.len(),
            polls: 0,
            cancel_from,
        };
        let listed = ListRequest::new(&config)
            .with_options(ListOptions::default().with_stored_targets(StoredTargets::Read))
            .with_progress(&mut callback)
            .list(&archive);
        (listed, callback.polls)
    };

    let (listed, polls) = list(usize::MAX);
    assert!(listed.is_ok(), "{listed:?}");
    assert!(polls > 8, "{polls} polls over a 1 MiB decode");
    // The second poll is the first one inside the decode.
    assert_matches!(list(2).0, Err(ArchiveError::Cancelled));
}

/// The listing before an extraction leaves a decoded link target for the run to
/// judge in its turn, after the files 7z extraction writes first.
#[cfg(unix)]
#[test]
fn a_refused_7z_link_target_waits_for_the_files_extraction_writes_first() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.7z");
    let entries = [
        common::RawEntry::Link("l", b"a\0b"),
        common::RawEntry::File("notes.txt", b"new"),
    ];
    std::fs::write(&archive, common::solid_copy_7z(&entries)).unwrap();
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();

    let options = ListOptions::default()
        .with_stored_targets(StoredTargets::Read)
        .with_existing_files(ExistingFiles::Refuse);
    let checked = ListRequest::new(&config)
        .with_options(options)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap()
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap_err();
    let written = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Refuse))
        .extract(&archive, dest.path())
        .unwrap_err();

    assert_matches!(checked, ArchiveError::DestinationOccupied { .. });
    assert!(
        written.to_string().contains(&checked.to_string()),
        "check: {checked}; extraction: {written}"
    );
}

/// No run reads the target of a link the selection leaves out, so the listing
/// before one does not either: a target that is not UTF-8 is no refusal.
#[cfg(unix)]
#[test]
fn preflight_passes_a_7z_run_that_leaves_out_an_unreadable_link_target() {
    let base = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    let link = common::RawEntry::Link("bad", b"\xff");
    let file = common::RawEntry::File("ok", b"x");
    for config in [
        base.clone().try_add_exclude("bad").unwrap(),
        base.try_add_include("ok").unwrap(),
    ] {
        for entries in [[link, file], [file, link]] {
            let dir = TempDir::new().unwrap();
            let archive = dir.path().join("a.7z");
            std::fs::write(&archive, common::solid_copy_7z(&entries)).unwrap();
            for preflight in [DestinationPreflight::Off, DestinationPreflight::Check] {
                let dest = TempDir::new().unwrap();
                let options = ExtractionOptions::default().with_preflight(preflight);

                let report = ExtractRequest::new(&config)
                    .with_options(options)
                    .extract(&archive, dest.path())
                    .unwrap_or_else(|error| panic!("{preflight:?}: {error}"));

                assert_eq!(report.files_extracted, 1, "{preflight:?}");
            }
        }
    }
}

/// The ZIP counterpart: a left-out link whose data fails its checksum or is
/// not UTF-8.
#[cfg(unix)]
#[test]
fn preflight_passes_a_zip_run_that_leaves_out_an_unreadable_link_target() {
    let base = SecurityConfig::default().with_allow_symlinks(true);
    let config = base.try_add_exclude("bad").unwrap();
    let mut corrupt = sink_support::zip_symlink("bad", "x");
    corrupt.data = b"y".to_vec();
    let not_utf8 = sink_support::testkit::raw_zip::RawEntry {
        external_attributes: corrupt.external_attributes,
        ..sink_support::testkit::raw_zip::RawEntry::stored("bad", b"\xff")
    };
    for link in [corrupt, not_utf8] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.zip");
        let entries = vec![link, sink_support::zip_symlink("ok", "x")];
        std::fs::write(&archive, sink_support::zip_archive(entries)).unwrap();
        for preflight in [DestinationPreflight::Off, DestinationPreflight::Check] {
            let dest = TempDir::new().unwrap();
            let options = ExtractionOptions::default().with_preflight(preflight);

            let report = ExtractRequest::new(&config)
                .with_options(options)
                .extract(&archive, dest.path())
                .unwrap_or_else(|error| panic!("{preflight:?}: {error}"));

            assert_eq!(report.symlinks_created, 1, "{preflight:?}");
        }
    }
}

/// 7z extraction charges no size for a file it leaves at an occupied path, so
/// neither does the listing its destination check reads.
#[cfg(unix)]
#[test]
fn preflight_passes_a_7z_run_that_skips_an_oversized_file() {
    let (kept, written) = ([b'k'; 30], [b'w'; 10]);
    let entries = [
        common::RawEntry::File("a", &kept),
        common::RawEntry::File("b", &written),
    ];
    let base = SecurityConfig::default().with_allow_solid_archives(true);
    for config in [
        base.clone()
            .with_max_total_size(NonZero::new(35_u64).unwrap()),
        base.with_max_file_size(NonZero::new(20_u64).unwrap()),
    ] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.7z");
        std::fs::write(&archive, common::solid_copy_7z(&entries)).unwrap();
        for preflight in [DestinationPreflight::Off, DestinationPreflight::Check] {
            let dest = TempDir::new().unwrap();
            std::fs::write(dest.path().join("a"), b"old").unwrap();
            let options = ExtractionOptions::default()
                .with_existing_files(ExistingFiles::Skip)
                .with_preflight(preflight);

            let report = ExtractRequest::new(&config)
                .with_options(options)
                .extract(&archive, dest.path())
                .unwrap();

            assert_eq!(report.files_extracted, 1, "{preflight:?}");
        }
    }
}

/// The reverse of `acceptance_destination_mounts`: a folding volume mounted
/// below a destination that keeps case.
#[cfg(target_os = "macos")]
mod folding_volume_below_a_sensitive_one {
    use super::*;

    /// A disk image attached at a directory, detached on drop.
    struct Mounted(std::path::PathBuf);

    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = hdiutil(
                std::process::Command::new("hdiutil")
                    .args(["detach", "-force"])
                    .arg(&self.0),
            );
        }
    }

    fn hdiutil(command: &mut std::process::Command) -> bool {
        command
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn mount(
        images: &std::path::Path,
        filesystem: &str,
        point: &std::path::Path,
    ) -> Option<Mounted> {
        let image = images.join(format!("{filesystem}.dmg"));
        let attached = hdiutil(
            std::process::Command::new("hdiutil")
                .args([
                    "create", "-size", "8m", "-volname", "exarch", "-fs", filesystem,
                ])
                .arg(&image),
        ) && hdiutil(
            std::process::Command::new("hdiutil")
                .args(["attach", "-nobrowse", "-mountpoint"])
                .arg(point)
                .arg(&image),
        );
        assert!(
            attached || std::env::var_os("EXARCH_REQUIRE_VOLUME_MOUNT").is_none(),
            "EXARCH_REQUIRE_VOLUME_MOUNT is set, but no image can be mounted"
        );
        attached.then(|| Mounted(point.to_path_buf()))
    }

    /// A destination on `outer` with `inner` mounted at its `m`; the inner
    /// volume is detached first.
    struct Destination {
        dest: std::path::PathBuf,
        _inner: Mounted,
        _outer: Mounted,
        _images: tempfile::TempDir,
    }

    fn destination(outer: &str, inner: &str) -> Option<Destination> {
        let images = tempfile::TempDir::new().unwrap();
        let dest = images.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        let outer = mount(images.path(), outer, &dest)?;
        std::fs::create_dir(dest.join("m")).unwrap();
        let inner = mount(images.path(), inner, &dest.join("m"))?;
        Some(Destination {
            dest,
            _inner: inner,
            _outer: outer,
            _images: images,
        })
    }

    /// The check of a run of `entries` into `dest` refuses exactly when the run
    /// does, which is as `refused` says.
    #[track_caller]
    fn assert_check_agrees(
        config: &SecurityConfig,
        entries: &[Vec<u8>],
        dest: &std::path::Path,
        refused: bool,
    ) {
        let (_dir, archive, listed) = listed(entries, config);
        let checked = listed.check_destination(dest, DestinationCheck::Replaceable);
        assert!(!dest.join("m/a").exists(), "the check wrote");
        let extracted = ExtractRequest::new(config)
            .with_options(
                ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite),
            )
            .extract(&archive, dest);

        assert_eq!(extracted.is_err(), refused, "{extracted:?}");
        assert_eq!(
            checked.is_err(),
            refused,
            "{checked:?}; extraction: {extracted:?}"
        );
    }

    fn stripping() -> SecurityConfig {
        let base = SecurityConfig::default().with_allow_hardlinks(true);
        let strip = StripComponents::new(std::num::NonZeroU64::MIN, base.max_path_depth).unwrap();
        base.with_selection(
            EntrySelection::default().with_rewrite(exarch_core::PathRewrite::Strip(strip)),
        )
    }

    #[test]
    fn check_destination_folds_case_on_the_mounted_volume() {
        let Some(mounted) = destination("Case-sensitive HFS+", "HFS+") else {
            return;
        };
        let entries = [tar_file("m/a", b"x"), tar_file("m/A/x", b"y")];
        assert_check_agrees(&SecurityConfig::default(), &entries, &mounted.dest, true);
    }

    #[test]
    fn check_destination_asks_the_volume_below_the_stripped_path() {
        let Some(mounted) = destination("Case-sensitive HFS+", "HFS+") else {
            return;
        };
        let entries = [
            tar_file("p/m/a", b"x"),
            tar_file("q/m/A", b"y"),
            tar_hardlink("p/m/h", "p/m/a"),
        ];
        assert_check_agrees(&stripping(), &entries, &mounted.dest, true);
    }

    #[test]
    fn check_destination_marks_names_apart_on_a_sensitive_mounted_volume() {
        let Some(mounted) = destination("HFS+", "Case-sensitive HFS+") else {
            return;
        };
        let entries = [
            tar_file("p/m/a", b"x"),
            tar_file("p/m/A", b"y"),
            tar_file("q/m/a", b"z"),
            tar_hardlink("p/m/h", "p/m/A"),
        ];
        assert_check_agrees(&stripping(), &entries, &mounted.dest, false);
    }
}
