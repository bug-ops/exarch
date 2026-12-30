//! Holdout case of #1641.
//!
//! These tests exercise a case-sensitive macOS volume only; point `TMPDIR` at
//! one. On any other volume they return without checking.

#![cfg(target_os = "macos")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::os::unix::fs::symlink;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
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
    let config = SecurityConfig::default().with_allow_symlinks(true);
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
fn check_passes_a_link_beside_another_spelling_of_a_destination_link() {
    if !case_sensitive() {
        return;
    }
    let entries = [
        tar_file("t/t", b"x"),
        tar_symlink("S/s", "."),
        tar_dir("s/s/"),
    ];
    assert_agrees(&entries, ExistingFiles::Overwrite, |dest| {
        symlink("t", dest.join("s")).unwrap();
    });
}
