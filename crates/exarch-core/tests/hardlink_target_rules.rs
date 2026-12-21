//! The rules for the target of a hardlink (#1487, #1488, #1489, #1491, #1492,
//! #1495): the target is a file the run itself wrote, and `extract`, `list`,
//! `verify` and the in-memory sink give one verdict.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZeroU64;
use std::num::NonZeroUsize;

use exarch_core::ArchiveError;
use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::Malformation;
use exarch_core::PathRewrite;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use exarch_core::Violation;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

const fn link_target() -> Refusal {
    Refusal {
        code: ErrorCode::InvalidArchive,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    }
}

const fn target_not_extracted() -> Refusal {
    Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    }
}

fn selecting(selection: EntrySelection) -> SecurityConfig {
    config().with_selection(selection)
}

fn excluding(pattern: &str) -> SecurityConfig {
    selecting(
        EntrySelection::default()
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, pattern).unwrap()),
    )
}

fn stripping(count: u64) -> SecurityConfig {
    let config = config();
    let strip =
        StripComponents::new(NonZeroU64::new(count).unwrap(), config.max_path_depth).unwrap();
    config.with_selection(EntrySelection::default().with_rewrite(PathRewrite::Strip(strip)))
}

/// Extracts `bytes` into a destination that holds `existing` files already.
fn extract_over(
    existing: &[(&str, &[u8])],
    bytes: &[u8],
    config: &SecurityConfig,
    policy: ExistingFiles,
) -> (TempDir, Result<(), ArchiveError>) {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    for (name, data) in existing {
        let path = out.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, bytes).unwrap();
    let outcome = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(policy))
        .extract(&archive, &out)
        .map(drop);
    (dir, outcome)
}

fn refused_with(outcome: &Result<(), ArchiveError>) -> Option<&ArchiveError> {
    outcome.as_ref().err().map(link_views::cause)
}

/// What `list` and `verify` say about `bytes`, which they judge without the
/// destination.
fn judged_without_destination(bytes: &[u8], config: &SecurityConfig) -> (bool, Vec<Refusal>) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, bytes).unwrap();
    let listed_refused = list_archive(&archive, config).map_or(true, |manifest| {
        manifest
            .dispositions(config)
            .any(|(_, disposition)| matches!(disposition, exarch_core::Disposition::Refuse))
    });
    let verified = verify_archive(&archive, config).map_or_else(
        |error| vec![link_views::refusal(&error)],
        |report| {
            report
                .issues()
                .iter()
                .filter_map(|issue| issue.ffi_kind())
                .map(|kind| Refusal {
                    code: kind.code(),
                    sub_code: kind.sub_code().map(exarch_core::SubCode::as_str),
                    io_kind: kind.io_kind(),
                })
                .collect()
        },
    );
    (listed_refused, verified)
}

/// The refusal `list` (strict) and the first one `verify` reports for `bytes`.
fn listed_and_verified_first(
    bytes: &[u8],
    config: &SecurityConfig,
) -> (Option<Refusal>, Option<Refusal>) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, bytes).unwrap();
    let listed = list_archive(&archive, config)
        .err()
        .map(|error| link_views::refusal(link_views::cause(&error)));
    let verified = verify_archive(&archive, config).map_or_else(
        |error| Some(link_views::refusal(&error)),
        |report| {
            report
                .issues()
                .first()
                .and_then(|issue| issue.ffi_kind())
                .map(|kind| Refusal {
                    code: kind.code(),
                    sub_code: kind.sub_code().map(exarch_core::SubCode::as_str),
                    io_kind: kind.io_kind(),
                })
        },
    );
    (listed, verified)
}

/// #1488: no entry writes the target.
#[test]
fn a_hardlink_to_a_name_no_entry_writes_is_absent_in_every_view() {
    let bytes = tar_archive(&[tar_hardlink("a", "b")]);
    run(Format::Tar, &bytes, &config()).assert_refused("absent", &link_target());
}

/// #1492: hardlinks land in archive order.
#[test]
fn a_hardlink_target_is_written_before_its_dependent() {
    let backward = tar_archive(&[
        tar_file("c", b"x"),
        tar_hardlink("b", "c"),
        tar_hardlink("a", "b"),
    ]);
    run(Format::Tar, &backward, &config()).assert_accepted("target hardlink first");

    let forward = tar_archive(&[
        tar_file("c", b"x"),
        tar_hardlink("a", "b"),
        tar_hardlink("b", "c"),
    ]);
    run(Format::Tar, &forward, &config()).assert_refused("target hardlink after", &link_target());
}

/// #1492: a symlink between the link and its file is followed, whichever
/// comes first.
#[test]
fn a_hardlink_target_may_be_reached_through_a_symlink_entry() {
    let later = tar_archive(&[
        tar_hardlink("a", "s"),
        tar_symlink("s", "c"),
        tar_file("c", b"x"),
    ]);
    run(Format::Tar, &later, &config()).assert_accepted("symlink later");

    let earlier = tar_archive(&[
        tar_file("c", b"x"),
        tar_symlink("s", "c"),
        tar_hardlink("a", "s"),
    ]);
    run(Format::Tar, &earlier, &config()).assert_accepted("symlink earlier");
}

/// #1489: a target the selection leaves out is refused after every entry was
/// seen, so an entry that fails at its own position is reported first.
#[test]
fn a_hardlink_to_a_left_out_target_is_refused_in_the_second_pass() {
    let config = excluding("c");

    let bytes = tar_archive(&[tar_hardlink("a", "c"), tar_file("z", b"x")]);
    run(Format::Tar, &bytes, &config).assert_refused("left out", &target_not_extracted());

    let bytes = tar_archive(&[
        tar_hardlink("a", "c"),
        tar_file("c", b"x"),
        tar_file("../z", b"x"),
    ]);
    let views = run(Format::Tar, &bytes, &config);
    for (view, outcome) in [("extract", &views.extract), ("sink", &views.sink)] {
        let error = link_views::cause(outcome.as_ref().unwrap_err());
        assert!(
            matches!(error, ArchiveError::PathTraversal { .. }),
            "{view}: {error}"
        );
    }
    let expected = link_views::refusal(link_views::cause(views.extract.as_ref().unwrap_err()));
    let (listed, verified) = listed_and_verified_first(&bytes, &config);
    assert_eq!(listed.as_ref(), Some(&expected), "list");
    assert_eq!(verified.as_ref(), Some(&expected), "verify");
}

/// #1489: an include that matched nothing comes before the refusal of a left
/// out target.
#[test]
fn an_unmatched_include_comes_before_a_left_out_hardlink_target() {
    let config = selecting(
        EntrySelection::default().with_include_list(
            ["a", "zz"]
                .map(|text| EntryPattern::parse_for(ConfigSetting::EntryInclude, text).unwrap())
                .to_vec(),
        ),
    );
    let bytes = tar_archive(&[tar_hardlink("a", "q")]);
    let views = run(Format::Tar, &bytes, &config);
    for (view, outcome) in [("extract", &views.extract), ("sink", &views.sink)] {
        let error = link_views::cause(outcome.as_ref().unwrap_err());
        assert!(
            matches!(error, ArchiveError::UnmatchedInclude { .. }),
            "{view}: {error}"
        );
    }
    let expected = link_views::refusal(link_views::cause(views.extract.as_ref().unwrap_err()));
    let (listed, verified) = listed_and_verified_first(&bytes, &config);
    assert_eq!(listed.as_ref(), Some(&expected), "list");
    assert_eq!(verified.as_ref(), Some(&expected), "verify");
}

/// #1487: a file of the destination is no target below a strip either.
#[test]
fn a_destination_file_is_no_hardlink_target_under_a_strip() {
    let bytes = tar_archive(&[tar_hardlink("a/a", "a/b")]);
    let config = stripping(1);
    let (dir, outcome) = extract_over(&[("b", b"old")], &bytes, &config, ExistingFiles::Skip);
    assert!(
        matches!(
            refused_with(&outcome),
            Some(ArchiveError::InvalidArchive(
                Malformation::HardlinkTargetAbsent { .. }
            ))
        ),
        "{outcome:?}"
    );
    assert!(!dir.path().join("out/a").exists());
    let (listed_refused, verified) = judged_without_destination(&bytes, &config);
    assert!(listed_refused);
    assert_eq!(verified.first(), Some(&link_target()));
}

/// #1491: nor without one.
#[test]
fn a_destination_file_is_no_hardlink_target_without_a_strip() {
    let bytes = tar_archive(&[tar_hardlink("b", "a")]);
    for policy in [
        ExistingFiles::Skip,
        ExistingFiles::Refuse,
        ExistingFiles::Overwrite,
    ] {
        let (dir, outcome) = extract_over(&[("a", b"old")], &bytes, &config(), policy);
        assert!(
            matches!(
                refused_with(&outcome),
                Some(ArchiveError::InvalidArchive(
                    Malformation::HardlinkTargetAbsent { .. }
                ))
            ),
            "{policy:?}: {outcome:?}"
        );
        assert!(!dir.path().join("out/b").exists(), "{policy:?}");
    }
    let (listed_refused, verified) = judged_without_destination(&bytes, &config());
    assert!(listed_refused);
    assert_eq!(verified.first(), Some(&link_target()));
}

/// #1495: an entry that carries the target but was skipped over a file of the
/// destination leaves it not extracted; `list` and `verify`, which cannot see
/// the destination, accept the archive.
#[test]
fn a_target_skipped_over_a_destination_file_is_not_extracted() {
    let bytes = tar_archive(&[tar_file("a", b"new"), tar_hardlink("b", "a")]);
    let (dir, outcome) = extract_over(&[("a", b"old")], &bytes, &config(), ExistingFiles::Skip);
    assert!(
        matches!(
            refused_with(&outcome),
            Some(ArchiveError::SecurityViolation {
                kind: Violation::HardlinkTargetNotExtracted { .. },
                ..
            })
        ),
        "{outcome:?}"
    );
    assert!(!dir.path().join("out/b").exists());
    assert_eq!(std::fs::read(dir.path().join("out/a")).unwrap(), b"old");

    let (listed_refused, verified) = judged_without_destination(&bytes, &config());
    assert!(!listed_refused);
    assert!(verified.is_empty(), "{verified:?}");
}

/// The target the run wrote over a file of the destination is a target.
#[test]
fn a_target_the_run_overwrote_is_a_hardlink_target() {
    let bytes = tar_archive(&[tar_file("a", b"new"), tar_hardlink("b", "a")]);
    let (dir, outcome) = extract_over(
        &[("a", b"old")],
        &bytes,
        &config(),
        ExistingFiles::Overwrite,
    );
    outcome.unwrap();
    assert_eq!(std::fs::read(dir.path().join("out/b")).unwrap(), b"new");
}

/// #1487: the second shape, a link whose own landing is a directory of the
/// destination and whose target is a file below it.
#[test]
fn a_destination_file_below_the_links_directory_is_no_target() {
    let bytes = tar_archive(&[tar_hardlink("a/a", "a/a/b")]);
    let config = stripping(1);
    let (dir, outcome) = extract_over(&[("a/b", b"old")], &bytes, &config, ExistingFiles::Skip);
    assert!(
        matches!(
            refused_with(&outcome),
            Some(ArchiveError::InvalidArchive(
                Malformation::HardlinkTargetAbsent { .. }
            ))
        ),
        "{outcome:?}"
    );
    assert_eq!(std::fs::read(dir.path().join("out/a/b")).unwrap(), b"old");
}

/// A directory of the destination that no entry writes is absent, as in the
/// views that cannot see the destination.
#[test]
fn a_destination_directory_no_entry_writes_is_an_absent_target() {
    let bytes = tar_archive(&[tar_hardlink("h", "d")]);
    for policy in [
        ExistingFiles::Skip,
        ExistingFiles::Refuse,
        ExistingFiles::Overwrite,
    ] {
        let (dir, outcome) = extract_over(&[("d/f", b"old")], &bytes, &config(), policy);
        assert!(
            matches!(
                refused_with(&outcome),
                Some(ArchiveError::InvalidArchive(
                    Malformation::HardlinkTargetAbsent { .. }
                ))
            ),
            "{policy:?}: {outcome:?}"
        );
        assert!(!dir.path().join("out/h").exists(), "{policy:?}");
    }
    run(Format::Tar, &bytes, &config()).assert_refused("absent", &link_target());
}

/// A target spelled with a leading `./` is the file the entry wrote, whichever
/// way the run remembers its files.
#[test]
fn a_dot_slash_target_is_the_file_an_entry_wrote() {
    let bytes = tar_archive(&[tar_file("./x", b"x"), tar_hardlink("./h", "./x")]);
    run(Format::Tar, &bytes, &config()).assert_accepted("dot slash");
    for policy in [ExistingFiles::Skip, ExistingFiles::Refuse] {
        let (dir, outcome) = extract_over(&[], &bytes, &config(), policy);
        outcome.unwrap();
        assert_eq!(std::fs::read(dir.path().join("out/h")).unwrap(), b"x");
    }
}

/// Under `ExistingFiles::Skip` the run remembers its files by name only past
/// a bound, so a `./` target must be found by name.
#[test]
fn a_dot_slash_target_is_found_by_name_past_the_identity_bound() {
    const FILES: usize = 17_000;
    let mut entries: Vec<_> = (0..FILES)
        .map(|n| tar_file(&format!("./x{n}"), b"x"))
        .collect();
    entries.push(tar_hardlink("./h", &format!("./x{}", FILES - 1)));
    let bytes = tar_archive(&entries);
    let config = config().with_max_file_count(NonZeroUsize::new(FILES + 1).unwrap());
    let (dir, outcome) = extract_over(&[], &bytes, &config, ExistingFiles::Skip);
    outcome.unwrap();
    assert_eq!(std::fs::read(dir.path().join("out/h")).unwrap(), b"x");
}

/// A link entry the destination already holds is no carrier: only a file
/// entry is, so the target stays absent (022 FR-032).
#[test]
fn a_skipped_link_entry_is_no_carrier() {
    let bytes = tar_archive(&[
        tar_file("c", b"x"),
        tar_hardlink("b", "c"),
        tar_hardlink("d", "b"),
    ]);
    let (_dir, outcome) = extract_over(&[("b", b"old")], &bytes, &config(), ExistingFiles::Skip);
    assert!(
        matches!(
            refused_with(&outcome),
            Some(ArchiveError::InvalidArchive(
                Malformation::HardlinkTargetAbsent { .. }
            ))
        ),
        "{outcome:?}"
    );
}

/// A carrier file entry skipped over a directory of the destination leaves its
/// target not extracted, as one skipped over a file does.
#[test]
fn a_target_skipped_over_a_destination_directory_is_not_extracted() {
    let bytes = tar_archive(&[tar_file("c", b"new"), tar_hardlink("a", "c")]);
    let (dir, outcome) = extract_over(&[("c/f", b"old")], &bytes, &config(), ExistingFiles::Skip);
    assert!(
        matches!(
            refused_with(&outcome),
            Some(ArchiveError::SecurityViolation {
                kind: Violation::HardlinkTargetNotExtracted { .. },
                ..
            })
        ),
        "{outcome:?}"
    );
    assert!(dir.path().join("out/c").is_dir());
}
