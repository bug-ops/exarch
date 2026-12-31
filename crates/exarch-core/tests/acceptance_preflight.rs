//! An extraction asked to check its destination first refuses before writing
//! (#1654).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::path::Path;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationPreflight;
use exarch_core::EntryPosition;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListRequest;
use exarch_core::ListedExtractOptions;
use exarch_core::NoopProgress;
use exarch_core::ProgressCallback;
use exarch_core::SecurityConfig;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use tempfile::TempDir;

fn config() -> SecurityConfig {
    SecurityConfig::default().with_allow_hardlinks(true)
}

/// An archive whose hardlink target is never written, and a destination
/// holding `notes.txt`.
fn doomed() -> (TempDir, PathBuf, PathBuf) {
    fixture(&[tar_file("notes.txt", b"new"), tar_hardlink("h", "gone")])
}

fn fixture(entries: &[Vec<u8>]) -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    (dir, archive, dest)
}

fn checked(existing: ExistingFiles) -> ExtractionOptions {
    ExtractionOptions::default()
        .with_existing_files(existing)
        .with_preflight(DestinationPreflight::Check)
}

#[track_caller]
fn assert_refused_untouched(error: &ArchiveError, dest: &Path, before: &sink_support::Tree) {
    assert!(
        !matches!(error, ArchiveError::PartialExtraction(_)),
        "{error}"
    );
    assert_eq!(&sink_support::walk(dest), before);
}

#[test]
fn extraction_options_default_to_no_preflight() {
    assert_eq!(
        ExtractionOptions::default().preflight,
        DestinationPreflight::Off
    );
    assert_eq!(
        ListedExtractOptions::default().preflight,
        DestinationPreflight::Off
    );
}

#[test]
fn extract_with_preflight_leaves_the_destination_of_a_doomed_run_unchanged() {
    let (_dir, archive, dest) = doomed();
    let before = sink_support::walk(&dest);

    let error = ExtractRequest::new(&config())
        .with_options(checked(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .expect_err("the hardlink target is absent");

    assert_refused_untouched(&error, &dest, &before);
}

#[test]
fn listed_extract_with_preflight_leaves_the_destination_of_a_doomed_run_unchanged() {
    let (_dir, archive, dest) = doomed();
    let before = sink_support::walk(&dest);
    let config = config();
    let options = ListedExtractOptions::default()
        .with_existing_files(ExistingFiles::Overwrite)
        .with_preflight(DestinationPreflight::Check);

    let error = ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap()
        .extract(&dest, &options, &mut NoopProgress)
        .expect_err("the hardlink target is absent");

    assert_refused_untouched(&error, &dest, &before);
}

#[test]
fn extract_with_preflight_of_a_skip_run_passes_over_an_occupied_file_landing() {
    let (_dir, archive, dest) = fixture(&[tar_file("a", b"new"), tar_file("b", b"new")]);
    std::fs::create_dir(dest.join("a")).unwrap();

    ExtractRequest::new(&config())
        .with_options(checked(ExistingFiles::Skip))
        .extract(&archive, &dest)
        .unwrap();

    assert_eq!(std::fs::read(dest.join("b")).unwrap(), b"new");
}

/// Cancels once the run is polled, and records whether an entry was started.
#[derive(Default)]
struct Cancel {
    started: bool,
}

impl ProgressCallback for Cancel {
    fn on_entry_start(&mut self, _path: &Path, _position: EntryPosition) {
        self.started = true;
    }

    fn on_bytes_written(&mut self, _bytes: u64) {}

    fn on_entry_complete(&mut self, _path: &Path) {}

    fn on_complete(&mut self) {}

    fn is_cancelled(&mut self) -> bool {
        true
    }
}

#[test]
fn extract_with_preflight_cancelled_during_the_check_writes_nothing() {
    let (_dir, archive, dest) = fixture(&[tar_file("notes.txt", b"new")]);
    let before = sink_support::walk(&dest);
    let mut progress = Cancel::default();

    let error = ExtractRequest::new(&config())
        .with_options(checked(ExistingFiles::Overwrite))
        .with_progress(&mut progress)
        .extract(&archive, &dest)
        .expect_err("the run is cancelled");

    assert_matches!(error, ArchiveError::Cancelled);
    assert!(!progress.started);
    assert_eq!(sink_support::walk(&dest), before);
}
