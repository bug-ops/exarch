//! Holdout cases of `acceptance_destination_replay.rs`.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZero;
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
use exarch_core::StripComponents;
use refusal_kind::kind;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use tempfile::TempDir;

fn run(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    occupy: impl Fn(&Path),
) -> (Result<(), ArchiveError>, Result<(), ArchiveError>, bool) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    occupy(&dest);
    let before = sink_support::walk(&dest);
    let checked = ListRequest::new(config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    let untouched = sink_support::walk(&dest) == before;
    let extracted = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .map(drop)
        .map_err(|error| match error {
            ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
            other => other,
        });
    (checked, extracted, untouched)
}

#[test]
fn check_destination_refuses_a_left_out_entry_below_a_file_entry() {
    let selection = ["f/x", "f/z"]
        .iter()
        .fold(EntrySelection::default(), |selection, pattern| {
            selection.with_exclude(EntryPattern::try_from(*pattern).unwrap())
        });
    let config = SecurityConfig::default().with_selection(selection);
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_file("f/x", b"x"),
        tar_file("f", b"y"),
        tar_file("f/z", b"z"),
    ];

    let (checked, extracted, untouched) = run(&entries, &config, |dest| {
        std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    });

    let extracted = extracted.expect_err("extraction refuses the run");
    let checked = checked.expect_err("the check refuses the run");
    assert_eq!(kind(&checked), kind(&extracted), "{checked} / {extracted}");
    assert!(untouched);
}

#[test]
fn check_destination_passes_a_stripped_hardlink_run_through_a_dangling_link() {
    let strip = StripComponents::new(NonZero::new(1).unwrap(), NonZero::new(32).unwrap()).unwrap();
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
        .with_selection(EntrySelection::default().with_strip(Some(strip)));
    let entries = [
        tar_dir("p/c/"),
        tar_file("p/s/x", b"x"),
        tar_file("p/f", b"y"),
        tar_hardlink("p/h", "p/f"),
    ];

    let (checked, extracted, _) = run(&entries, &config, |dest| {
        symlink("c", dest.join("s")).unwrap();
    });

    extracted.expect("extraction completes");
    checked.expect("the check passes what extraction completes");
}

#[test]
fn check_destination_passes_a_skip_run_over_a_symlink_at_a_file_landing() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(
        &archive,
        tar_archive(&[tar_file("a", b"new"), tar_file("b", b"new")]),
    )
    .unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    symlink("elsewhere", dest.join("a")).unwrap();
    let config = SecurityConfig::default();

    ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Skip))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable))
        .expect("the check passes what extraction skips");
    ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Skip))
        .extract(&archive, &dest)
        .expect("extraction skips the occupied name");
}
