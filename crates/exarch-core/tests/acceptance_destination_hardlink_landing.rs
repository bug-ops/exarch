//! `check_destination` refuses, before the first write, a hardlink entry that
//! lands on a file the archive wrote (#1650).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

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
use sink_support::tar_file;
use sink_support::tar_hardlink;
use tempfile::TempDir;

#[track_caller]
fn assert_refused_before_writing(entries: &[Vec<u8>]) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    let before = sink_support::walk(&dest);
    let config = SecurityConfig::default().with_allow_hardlinks(true);

    let checked = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    assert_eq!(sink_support::walk(&dest), before, "the check wrote");

    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .expect_err("extraction refuses the run");
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    let Err(refusal) = checked else {
        panic!("the check passed a run extraction refuses with {extracted}");
    };
    assert_eq!(
        kind(&refusal),
        kind(&extracted),
        "check: {refusal}; extraction: {extracted}"
    );
}

#[test]
fn check_destination_refuses_a_hardlink_that_lands_on_an_earlier_file() {
    assert_refused_before_writing(&[
        tar_file("notes.txt", b"new"),
        tar_file("a", b"x"),
        tar_file("b", b"y"),
        tar_hardlink("b", "a"),
    ]);
}

#[test]
fn check_destination_refuses_a_hardlink_that_lands_on_its_own_target() {
    assert_refused_before_writing(&[
        tar_file("notes.txt", b"new"),
        tar_file("a", b"x"),
        tar_hardlink("a", "a"),
    ]);
}

#[test]
fn check_destination_refuses_a_hardlink_written_twice() {
    assert_refused_before_writing(&[
        tar_file("notes.txt", b"new"),
        tar_file("a", b"x"),
        tar_hardlink("b", "a"),
        tar_hardlink("b", "a"),
    ]);
}
