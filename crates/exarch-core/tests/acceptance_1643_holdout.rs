//! Holdout acceptance cases for #1639, #1640, #1644 and hardlinks without a
//! written target.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::io::Cursor;
use std::io::Write as _;
use std::num::NonZero;
use std::os::unix::fs::symlink;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::EntrySelection;
use exarch_core::ExistingFiles;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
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

fn links_allowed() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
}

fn stripping_one(config: SecurityConfig) -> SecurityConfig {
    let strip = StripComponents::new(NonZero::new(1).unwrap(), NonZero::new(32).unwrap()).unwrap();
    config.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

/// The check and the in-place overwrite extraction after it, on one
/// destination.
fn run(
    name: &str,
    bytes: &[u8],
    config: &SecurityConfig,
    occupy: impl Fn(&Path),
) -> (Result<(), ArchiveError>, Result<(), ArchiveError>, bool) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();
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

#[track_caller]
fn assert_refused(name: &str, bytes: &[u8], config: &SecurityConfig, occupy: impl Fn(&Path)) {
    let (checked, extracted, untouched) = run(name, bytes, config, occupy);
    let extracted = extracted.expect_err("extraction refuses the run");
    let Err(refusal) = checked else {
        panic!("the check passed a run extraction refuses with {extracted}");
    };
    assert_eq!(kind(&refusal), kind(&extracted), "{refusal}");
    assert!(untouched);
}

#[track_caller]
fn assert_completes(entries: &[Vec<u8>], config: &SecurityConfig, occupy: impl Fn(&Path)) {
    let (checked, extracted, _) = run("a.tar", &tar_archive(entries), config, occupy);
    extracted.expect("extraction completes");
    checked.expect("the check passes a run extraction completes");
}

#[test]
fn check_refuses_a_zip_file_below_an_archive_symlink_whose_target_does_not_exist() {
    let options = zip::write::SimpleFileOptions::default();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("notes.txt", options).unwrap();
    writer.write_all(b"new").unwrap();
    writer.add_symlink("s", "d", options).unwrap();
    writer.start_file("s/x", options).unwrap();
    writer.write_all(b"x").unwrap();
    let bytes = writer.finish().unwrap().into_inner();

    assert_refused("a.zip", &bytes, &links_allowed(), |_| {});
}

#[test]
fn check_refuses_a_stripped_file_below_an_archive_symlink_whose_target_does_not_exist() {
    let entries = [
        tar_file("p/notes.txt", b"new"),
        tar_symlink("p/s", "d"),
        tar_file("p/s/x", b"x"),
    ];
    assert_refused(
        "a.tar",
        &tar_archive(&entries),
        &stripping_one(links_allowed()),
        |_| {},
    );
}

#[test]
fn check_refuses_the_occupied_parent_of_an_entry_the_allowlist_drops() {
    let config = SecurityConfig::default().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
    );
    let entries = [tar_file("notes.txt", b"new"), tar_file("f/x.bin", b"x")];
    assert_refused("a.tar", &tar_archive(&entries), &config, |dest| {
        std::fs::write(dest.join("f"), b"keep").unwrap();
    });
}

#[test]
fn check_passes_a_completed_destination_link_beside_an_entry_the_allowlist_drops() {
    let config = links_allowed().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
    );
    assert_completes(
        &[
            tar_dir("c/"),
            tar_file("s/x.txt", b"x"),
            tar_file("drop.bin", b"x"),
        ],
        &config,
        |dest| symlink("c", dest.join("s")).unwrap(),
    );
}

#[test]
fn check_passes_a_chain_of_destination_links_beside_a_hardlink() {
    assert_completes(
        &[
            tar_dir("c/"),
            tar_file("s/x", b"x"),
            tar_hardlink("h", "c/x"),
        ],
        &links_allowed(),
        |dest| {
            symlink("s2", dest.join("s")).unwrap();
            symlink("./c", dest.join("s2")).unwrap();
        },
    );
}

#[test]
fn check_refuses_a_hardlink_to_a_target_below_an_archive_directory_it_does_not_hold() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_dir("d/"),
        tar_hardlink("h", "d/gone"),
    ];
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    assert_refused("a.tar", &tar_archive(&entries), &config, |_| {});
}

#[test]
fn check_refuses_a_hardlink_target_in_another_directory_than_the_written_file() {
    let entries = [
        tar_file("notes.txt", b"new"),
        tar_file("d/f", b"x"),
        tar_hardlink("e/h", "e/f"),
    ];
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    assert_refused("a.tar", &tar_archive(&entries), &config, |_| {});
}

fn hardlink_after_notes(target: &str) -> Vec<u8> {
    tar_archive(&[
        tar_file("notes.txt", b"new"),
        tar_file("f", b"x"),
        tar_hardlink("h", target),
    ])
}

#[test]
fn check_refuses_a_hardlink_target_through_a_file_or_from_the_root() {
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    for target in ["f/../f", "/abs/x"] {
        assert_refused("a.tar", &hardlink_after_notes(target), &config, |_| {});
    }
}

#[test]
fn check_refuses_a_hardlink_target_through_a_looping_destination_link() {
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    assert_refused("a.tar", &hardlink_after_notes("l/f"), &config, |dest| {
        symlink("l", dest.join("l")).unwrap();
    });
}

#[test]
fn check_refuses_a_hardlink_target_through_a_destination_link_that_leaves() {
    let config = SecurityConfig::default().with_allow_hardlinks(true);
    assert_refused("a.tar", &hardlink_after_notes("out/f"), &config, |dest| {
        symlink("..", dest.join("out")).unwrap();
    });
}
