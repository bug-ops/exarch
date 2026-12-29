//! #1627: a symlink below an earlier symlink must not stop the 7z pre-pass from
//! judging the unrelated rest of the archive.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::assert_matches;
use std::io::Cursor;

use exarch_core::ArchiveError;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[derive(Clone, Copy)]
enum E {
    Link(&'static str, &'static str),
    File(&'static str),
}

fn sevenz_of(entries: &[E]) -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for entry in entries {
        let (entry, data) = match *entry {
            E::File(name) => (sevenz_rust2::ArchiveEntry::new_file(name), "data"),
            E::Link(name, target) => {
                let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
                entry.has_windows_attributes = true;
                entry.windows_attributes = 0x8000 | (0o120_777 << 16);
                (entry, target)
            }
        };
        writer
            .push_archive_entry(entry, Some(Cursor::new(data.as_bytes())))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn an_unrelated_path_is_refused_before_anything_is_written() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let archive = root.join("a.7z");
    let entries = [E::Link("a", "t"), E::Link("a/b", "t"), E::File("c/d")];
    std::fs::write(&archive, sevenz_of(&entries)).unwrap();
    let out = root.join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("c"), b"mine").unwrap();

    let config = SecurityConfig::default().with_allow_symlinks(true);
    let error = ExtractRequest::new(&config)
        .extract(&archive, &out)
        .unwrap_err();

    assert_matches!(error, ArchiveError::DestinationOccupied { .. });
    assert!(out.join("a").symlink_metadata().is_err(), "a was written");
}
