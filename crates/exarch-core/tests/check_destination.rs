//! `ListedArchive::check_destination` refuses what the write phase would
//! refuse.
//!
//! The check and the write phase share the destination walk, so a symlink
//! among the parents gives the same typed error from both, and a path that
//! cannot be inspected is an I/O error rather than a security refusal.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::path::Path;
use std::path::PathBuf;

#[cfg(unix)]
use exarch_core::ArchiveEntry;
use exarch_core::ArchiveError;
use exarch_core::ConflictRole;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
#[cfg(unix)]
use exarch_core::Disposition;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListRequest;
use exarch_core::ListedArchive;
#[cfg(unix)]
use exarch_core::ManifestEntryKind;
use exarch_core::SecurityConfig;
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
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let listed = ListRequest::new(config)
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
    let (_dir, archive, listed) = listed(entries, &config);
    let dest = TempDir::new().unwrap();
    occupy(dest.path());

    listed.check_destination(dest.path(), check).unwrap();
    ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, dest.path())
        .unwrap();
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
fn a_dangling_destination_link_no_entry_completes_is_still_refused() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let (_dir, _, listed) = listed(&[tar_dir("d/"), tar_file("s/x", b"x")], &config);
    let dest = TempDir::new().unwrap();
    dangling_link_to_c(dest.path());

    listed
        .check_destination(dest.path(), DestinationCheck::Replaceable)
        .unwrap_err();
}

#[cfg(unix)]
#[test]
fn a_directory_at_a_link_the_archive_puts_over_a_file_passes() {
    assert_extractable(
        &[tar_symlink("c", "."), tar_dir("c/")],
        DestinationCheck::Replaceable,
        ExistingFiles::Overwrite,
        |dest| std::fs::write(dest.join("c"), b"old").unwrap(),
    );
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
    let config = SecurityConfig::default().with_allow_symlinks(true);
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
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, tar_archive(&entries)).unwrap();
        let dest = TempDir::new().unwrap();
        occupy(dest.path());
        std::fs::write(dest.path().join("notes.txt"), b"old").unwrap();

        let checked = ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .and_then(|listed| {
                listed.check_destination(dest.path(), DestinationCheck::Replaceable)
            });

        let Err(refusal) = checked else {
            panic!("the check passed a symlink below a symlink");
        };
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
        vec![tar_dir("c"), tar_file("c/x", b"x"), tar_file("s/x", b"y")],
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

#[cfg(unix)]
fn entry() -> impl Strategy<Value = Vec<u8>> {
    let target = prop::sample::select(vec![".", ".", "c", "t", "x", "n", "c/x"]);
    prop_oneof![
        5 => name().prop_map(tar_dir),
        4 => name().prop_map(|name| tar_file(name, b"x")),
        2 => (name(), target.clone()).prop_map(|(name, to)| tar_symlink(name, to)),
        1 => (name(), target).prop_map(|(name, to)| tar_hardlink(name, to)),
    ]
}

/// Entries that start a run off the way an admitted one does.
#[cfg(unix)]
fn opening() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::sample::select(vec![
        Vec::new(),
        vec![tar_dir("c")],
        vec![tar_symlink("c", "."), tar_dir("c")],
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
    ) {
        let config = SecurityConfig::default()
            .with_allow_symlinks(true)
            .with_allow_hardlinks(true);
        let (check, existing) = if overwrite {
            (DestinationCheck::Replaceable, ExistingFiles::Overwrite)
        } else {
            (DestinationCheck::Vacant, ExistingFiles::Refuse)
        };
        entries.extend(rest);
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, tar_archive(&entries)).unwrap();
        let Ok(listed) = ListRequest::new(&config).for_extraction(&archive, DecodeReuse::default())
        else {
            return Ok(());
        };
        let dest = TempDir::new().unwrap();
        if dangling {
            dangling_link_to_c(dest.path());
        } else {
            std::fs::write(dest.path().join("c"), b"old").unwrap();
        }
        // The check judges only the entries the listing has extraction write.
        let complete = listed
            .manifest()
            .dispositions(&config)
            .all(|(_, disposition)| matches!(disposition, Disposition::Extract(_)));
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

        prop_assert!(outcome.is_ok(), "{dangling} {overwrite} {:?} {:?}", listed.manifest().entries().iter().map(|e| (e.path.clone(), format!("{:?}", e.kind))).collect::<Vec<_>>(), outcome.err().map(|e| e.to_string()));
    }
}
