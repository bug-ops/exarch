//! The request values cover every combination of optional inputs, including the
//! ones the plain functions never had (progress for a path-based list/verify).

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[cfg(unix)]
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::io::Cursor;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::CreatableFormat;
use exarch_core::CreateRequest;
use exarch_core::CreationConfig;
use exarch_core::DecodeReuse;
use exarch_core::DestinationPreflight;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::ListedExtractOptions;
use exarch_core::MemorySink;
use exarch_core::ProgressCallback;
use exarch_core::SecurityConfig;
use exarch_core::SinkExtractRequest;
use exarch_core::Staging;
use exarch_core::VerificationOptions;
use exarch_core::VerificationStatus;
use exarch_core::VerifyRequest;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::zip_archive;
use sink_support::zip_file;
use tempfile::TempDir;

#[derive(Default)]
struct Count {
    starts: usize,
    completes: usize,
    dones: usize,
}

impl ProgressCallback for Count {
    fn on_entry_start(&mut self, _: &Path, _: exarch_core::EntryPosition) {
        self.starts += 1;
    }

    fn on_bytes_written(&mut self, _: u64) {}

    fn on_entry_complete(&mut self, _: &Path) {
        self.completes += 1;
    }

    fn on_complete(&mut self) {
        self.dones += 1;
    }
}

fn archives() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "a.tar",
            tar_archive(&[tar_file("a.txt", b"alpha"), tar_file("b.txt", b"bravo")]),
        ),
        (
            "a.zip",
            zip_archive(vec![
                zip_file("a.txt", b"alpha"),
                zip_file("b.txt", b"bravo"),
            ]),
        ),
    ]
}

fn write(dir: &TempDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn a_path_based_list_reports_progress() {
    let config = SecurityConfig::default();
    for (name, bytes) in archives() {
        let dir = TempDir::new().unwrap();
        let archive = write(&dir, name, &bytes);
        let mut progress = Count::default();

        let manifest = ListRequest::new(&config)
            .with_options(ListOptions::default())
            .with_progress(&mut progress)
            .list(&archive)
            .unwrap();

        assert_eq!(manifest.total_entries(), 2, "{name}");
        assert_eq!(progress.starts, 2, "{name}");
        assert_eq!(progress.completes, 2, "{name}");
        assert_eq!(progress.dones, 1, "{name}");
        assert_eq!(
            manifest.total_entries(),
            list_archive(&archive, &config).unwrap().total_entries()
        );
    }
}

#[test]
fn a_path_based_verify_reports_progress() {
    let config = SecurityConfig::default();
    for (name, bytes) in archives() {
        let dir = TempDir::new().unwrap();
        let archive = write(&dir, name, &bytes);
        let mut progress = Count::default();

        let report = VerifyRequest::new(&config)
            .with_options(VerificationOptions::default())
            .with_progress(&mut progress)
            .verify(&archive)
            .unwrap();

        assert_eq!(report.status(), VerificationStatus::Pass, "{name}");
        assert_eq!(progress.starts, 2, "{name}");
        assert_eq!(progress.dones, 1, "{name}");
        assert_eq!(
            report.status(),
            verify_archive(&archive, &config).unwrap().status()
        );
    }
}

#[test]
fn reader_requests_list_and_verify_with_progress() {
    let config = SecurityConfig::default();
    let bytes = archives().remove(0).1;
    let mut progress = Count::default();

    let _manifest = ListRequest::new(&config)
        .with_progress(&mut progress)
        .list_reader(ArchiveReader::tar(Cursor::new(bytes.clone()), None))
        .unwrap();
    assert_eq!(progress.dones, 1);

    let mut progress = Count::default();
    let report = VerifyRequest::new(&config)
        .with_progress(&mut progress)
        .verify_reader(ArchiveReader::tar(Cursor::new(bytes), None))
        .unwrap();
    assert_eq!(report.status(), VerificationStatus::Pass);
    assert_eq!(progress.dones, 1);
}

#[test]
fn an_extract_request_applies_its_options_and_progress() {
    let config = SecurityConfig::default();
    for (name, bytes) in archives() {
        let dir = TempDir::new().unwrap();
        let archive = write(&dir, name, &bytes);
        let out = dir.path().join("out");
        let mut progress = Count::default();

        let report = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_staging(Staging::Atomic))
            .with_progress(&mut progress)
            .extract(&archive, &out)
            .unwrap();

        assert_eq!(report.files_extracted, 2, "{name}");
        assert_eq!(progress.starts, 2, "{name}");
        assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"bravo");

        // Atomic extraction refuses an existing destination without touching
        // it.
        assert!(
            ExtractRequest::new(&config)
                .with_options(ExtractionOptions::default().with_staging(Staging::Atomic))
                .extract(&archive, &out)
                .is_err()
        );
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"alpha");
    }
}

#[test]
fn a_sink_request_delivers_the_entries_and_reports_progress() {
    let config = SecurityConfig::default();
    let bytes = archives().remove(0).1;
    let mut sink = MemorySink::default();
    let mut progress = Count::default();

    let report = SinkExtractRequest::new(&config)
        .with_progress(&mut progress)
        .extract(ArchiveReader::tar(Cursor::new(bytes), None), &mut sink)
        .unwrap();

    assert_eq!(report.files_extracted, 2);
    assert_eq!(progress.starts, 2);
}

#[test]
fn a_create_request_writes_to_bytes_and_reports_progress() {
    let src = TempDir::new().unwrap();
    std::fs::write(src.path().join("a.txt"), b"alpha").unwrap();
    let config = CreationConfig::default();

    for format in [CreatableFormat::TarGz, CreatableFormat::Zip] {
        let mut progress = Count::default();
        let (bytes, report) = CreateRequest::new(&config)
            .with_progress(&mut progress)
            .to_bytes(format, &[src.path().join("a.txt")])
            .unwrap();

        assert_eq!(report.bytes_compressed, bytes.len() as u64, "{format:?}");
        assert_eq!(progress.starts, 1, "{format:?}");
        assert_eq!(progress.dones, 1, "{format:?}");
    }
}

#[test]
fn a_preflight_that_passes_reports_only_the_extraction_as_progress() {
    let config = SecurityConfig::default();
    for (name, bytes) in archives() {
        let dir = TempDir::new().unwrap();
        let archive = write(&dir, name, &bytes);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let mut progress = Count::default();

        let report = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_preflight(DestinationPreflight::Check))
            .with_progress(&mut progress)
            .extract(&archive, &out)
            .unwrap();

        assert_eq!(report.files_extracted, 2, "{name}");
        assert_eq!(progress.starts, 2, "{name}");
        assert_eq!(progress.completes, 2, "{name}");
        assert_eq!(progress.dones, 1, "{name}");
    }
}

/// The policy of the run decides what is checked, not the one the listing was
/// told.
#[test]
fn a_preflight_of_a_refuse_run_requires_vacant_landings() {
    let config = SecurityConfig::default();
    let dir = TempDir::new().unwrap();
    let archive = write(&dir, "a.tar", &archives().remove(0).1);
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("b.txt"), b"old").unwrap();
    let before = sink_support::walk(&out);
    let options = ExtractionOptions::default()
        .with_existing_files(ExistingFiles::Refuse)
        .with_preflight(DestinationPreflight::Check);

    let requested = ExtractRequest::new(&config)
        .with_options(options)
        .extract(&archive, &out)
        .unwrap_err();
    let listed = ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap()
        .extract(
            &out,
            &ListedExtractOptions::default()
                .with_existing_files(ExistingFiles::Refuse)
                .with_preflight(DestinationPreflight::Check),
            &mut exarch_core::NoopProgress,
        )
        .unwrap_err();

    for error in [requested, listed] {
        std::assert_matches!(error, ArchiveError::DestinationOccupied { .. });
    }
    assert_eq!(sink_support::walk(&out), before);
}

/// A skip run passes over an occupied link landing as it does a file landing.
#[cfg(unix)]
#[test]
fn a_preflight_of_a_skip_run_passes_over_a_symlink_at_a_file_landing() {
    let config = SecurityConfig::default();
    let dir = TempDir::new().unwrap();
    let archive = write(&dir, "a.tar", &archives().remove(0).1);
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::os::unix::fs::symlink("elsewhere", out.join("a.txt")).unwrap();

    let report = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_preflight(DestinationPreflight::Check))
        .extract(&archive, &out)
        .unwrap();

    assert_eq!(report.files_extracted, 1);
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"bravo");
}

/// A 7z keeps link targets in entry data, so the check has to read them to see
/// that the destination already holds the same link.
#[cfg(unix)]
#[test]
fn a_preflight_reads_the_link_targets_of_a_7z() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_solid_archives(true);
    let dir = TempDir::new().unwrap();
    let archive = write(
        &dir,
        "a.7z",
        &common::solid_copy_7z(&[
            common::RawEntry::File("t", b"x"),
            common::RawEntry::Link("l", b"t"),
        ]),
    );
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::os::unix::fs::symlink("t", out.join("l")).unwrap();

    ExtractRequest::new(&config)
        .with_options(
            ExtractionOptions::default()
                .with_existing_files(ExistingFiles::Overwrite)
                .with_preflight(DestinationPreflight::Check),
        )
        .extract(&archive, &out)
        .unwrap();

    assert_eq!(std::fs::read(out.join("l")).unwrap(), b"x");
}
