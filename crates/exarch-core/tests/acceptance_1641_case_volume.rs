//! `check_destination` folds names as the destination volume does (#1641).
//!
//! These tests exercise a case-sensitive macOS volume only; point `TMPDIR` at
//! one. On any other volume they return without checking, or fail when
//! `EXARCH_REQUIRE_CASE_SENSITIVE` is set.

#![cfg(target_os = "macos")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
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

fn case_sensitive() -> bool {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("probe"), b"").unwrap();
    let sensitive = !dir.path().join("PROBE").exists();
    if !sensitive {
        assert!(
            std::env::var_os("EXARCH_REQUIRE_CASE_SENSITIVE").is_none(),
            "EXARCH_REQUIRE_CASE_SENSITIVE is set, but the volume of TMPDIR folds case"
        );
        eprintln!("WARNING: the volume folds case; #1641 was not exercised");
    }
    sensitive
}

/// The check and the extraction after it agree on whether the run succeeds,
/// and a refusing check writes nothing.
#[track_caller]
fn assert_agrees(entries: &[Vec<u8>], existing: ExistingFiles, occupy: impl Fn(&Path)) {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    occupy(&dest);
    let before = sink_support::walk(&dest);

    let checked = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(existing))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    let after_check = sink_support::walk(&dest);
    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, &dest)
        .map(drop)
        .map_err(|error| match error {
            ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
            other => other,
        });

    assert_eq!(
        checked.as_ref().err().map(kind),
        extracted.as_ref().err().map(kind),
        "check: {checked:?}; extraction: {extracted:?}"
    );
    assert_eq!(after_check, before);
}

#[test]
fn check_keeps_two_spellings_of_a_file_apart_from_a_directory() {
    if !case_sensitive() {
        return;
    }
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_file("a", b"x"),
        tar_file("A", b"x"),
    ];
    assert_agrees(&entries, ExistingFiles::Overwrite, |dest| {
        std::fs::create_dir(dest.join("A")).unwrap();
    });
}

#[test]
fn check_keeps_an_archive_link_apart_from_another_spelling_of_its_directory() {
    if !case_sensitive() {
        return;
    }
    let entries = [
        tar_dir("s/x/"),
        tar_symlink("S", "lib"),
        tar_file("S/x", b"x"),
        tar_symlink("S/x", "s"),
    ];
    assert_agrees(&entries, ExistingFiles::Overwrite, |_| {});
}

#[test]
fn check_passes_a_skip_run_whose_links_differ_only_in_case() {
    if !case_sensitive() {
        return;
    }
    let entries = [
        tar_symlink("s", "d"),
        tar_symlink("S/s", "d/t"),
        tar_symlink("S", "d/t"),
        tar_file("t", b"x"),
    ];
    assert_agrees(&entries, ExistingFiles::Skip, |_| {});
}

/// `f` names nothing where only `F` is written.
#[test]
fn check_refuses_a_hardlink_to_another_spelling_of_the_written_file() {
    if !case_sensitive() {
        return;
    }
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_file("F", b"x"),
        tar_hardlink("h", "f"),
    ];
    assert_agrees(&entries, ExistingFiles::Overwrite, |_| {});

    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    let dest = dir.path().join("missing");
    let checked = ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    let Err(refusal) = checked else {
        panic!("the check passed a hardlink to a name nothing writes");
    };
    assert_eq!(refusal.error_code(), ErrorCode::InvalidArchive, "{refusal}");
    assert!(!dest.exists());
}

/// An entry the run leaves out under another spelling is not the target: the
/// link names nothing, in the check as in the run.
#[test]
fn a_left_out_entry_of_another_case_is_not_a_hardlink_target() {
    if !case_sensitive() {
        return;
    }
    let entries = [tar_file("cased", b"x"), tar_hardlink("h.txt", "CASED")];
    let config = SecurityConfig::default()
        .with_allow_hardlinks(true)
        .with_allowed_extensions(
            ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
        );
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();

    let checked = ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    let extracted = ExtractRequest::new(&config).extract(&archive, &dest);

    let check = checked.expect_err("the check passed a hardlink to a name nothing writes");
    let run = match extracted.expect_err("the run made a hardlink to a name nothing writes") {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };
    assert_eq!(check.error_code(), ErrorCode::InvalidArchive, "{check}");
    assert_eq!(run.error_code(), ErrorCode::InvalidArchive, "{run}");
}

/// `F/a` makes a directory of `F`, not of the file `f` the run leaves to the
/// directory standing there.
#[test]
fn a_directory_of_another_case_does_not_make_a_hardlink_target_one() {
    if !case_sensitive() {
        return;
    }
    let entries = [
        tar_file("f", b"x"),
        tar_hardlink("h", "f"),
        tar_file("F/a", b"y"),
    ];
    assert_agrees(&entries, ExistingFiles::Skip, |dest| {
        std::fs::create_dir(dest.join("f")).unwrap();
    });
}
