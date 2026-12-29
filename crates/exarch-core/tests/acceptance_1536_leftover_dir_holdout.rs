//! #1536: a refused in-place extraction of a ZIP or 7z into a missing
//! destination leaves no directory the run made.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::io::Write as _;
use std::num::NonZeroU64;

use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

fn config() -> SecurityConfig {
    SecurityConfig::default().with_max_file_size(NonZeroU64::new(100).unwrap())
}

/// Entries of `(name, size)`.
fn zip_bytes(entries: &[(&str, usize)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, len) in entries {
        writer
            .start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&vec![b'y'; len]).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn sevenz_bytes(entries: &[(&str, usize)]) -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for &(name, len) in entries {
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file(name),
                Some(Cursor::new(vec![b'y'; len])),
            )
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn archives(entries: &[(&str, usize)]) -> [(&'static str, Vec<u8>); 2] {
    [
        ("a.zip", zip_bytes(entries)),
        ("a.7z", sevenz_bytes(entries)),
    ]
}

/// Extracts into `dir/out`, which must fail.
fn refused(dir: &TempDir, name: &str, bytes: &[u8], out: &str) {
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();
    let outcome = ExtractRequest::new(&config()).extract(&archive, dir.path().join(out));
    assert!(outcome.is_err(), "{name}: {outcome:?}");
}

#[test]
fn a_refused_run_keeps_what_it_did_not_make_and_what_it_wrote() {
    for (name, bytes) in archives(&[("big", 200)]) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("out")).unwrap();
        refused(&dir, name, &bytes, "out");
        assert!(dir.path().join("out").is_dir(), "{name}");

        // The part of the path that existed stays, the rest goes.
        refused(&dir, name, &bytes, "out/q/r");
        assert!(dir.path().join("out").is_dir(), "{name}");
        assert!(!dir.path().join("out/q").exists(), "{name}: out/q remains");
    }
}
