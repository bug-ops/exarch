//! What a failed in-place run removes of the destination: only the empty
//! directories it made itself.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::io::Write as _;
use std::num::NonZeroU64;
use std::path::Path;

use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

/// A ZIP of files of `(name, size)`, refused at the first one over 100 bytes.
fn refuse(dir: &Path, entries: &[(&str, usize)], out: &str) {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, len) in entries {
        writer
            .start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&vec![b'y'; len]).unwrap();
    }
    let archive = dir.join("a.zip");
    std::fs::write(&archive, writer.finish().unwrap().into_inner()).unwrap();

    let config = SecurityConfig::default().with_max_file_size(NonZeroU64::new(100).unwrap());
    let outcome = ExtractRequest::new(&config).extract(&archive, dir.join(out));
    assert!(outcome.is_err(), "{outcome:?}");
}

#[test]
fn a_partly_written_destination_stays() {
    let dir = TempDir::new().unwrap();

    refuse(dir.path(), &[("ok", 1), ("big", 200)], "p/out");

    assert!(dir.path().join("p/out/ok").is_file());
}

#[test]
fn an_empty_destination_that_was_there_stays() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("p/out")).unwrap();

    refuse(dir.path(), &[("big", 200)], "p/out");

    assert!(dir.path().join("p/out").is_dir());
}

#[test]
fn only_the_directories_the_run_made_are_removed() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("p")).unwrap();

    refuse(dir.path(), &[("big", 200)], "p/q/out");

    assert!(dir.path().join("p").is_dir());
    assert!(!dir.path().join("p/q").exists());
}
