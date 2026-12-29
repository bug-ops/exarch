//! #1601: under overwrite and symlinks, 7z judges a parent below an earlier
//! symlink as TAR and ZIP do: same outcome and same reported refusal.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_symlink;

#[derive(Clone, Copy)]
enum E {
    D(&'static str),
    F(&'static str),
    S(&'static str, &'static str),
}

fn tar_of(entries: &[E]) -> Vec<u8> {
    let members: Vec<_> = entries
        .iter()
        .map(|entry| match *entry {
            E::D(name) => tar_dir(name),
            E::F(name) => tar_file(name, b"data"),
            E::S(name, target) => tar_symlink(name, target),
        })
        .collect();
    tar_archive(&members)
}

fn sevenz_of(entries: &[E]) -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for entry in entries {
        let (entry, data) = match *entry {
            E::D(name) => (
                sevenz_rust2::ArchiveEntry::new_directory(name.trim_end_matches('/')),
                None,
            ),
            E::F(name) => (
                sevenz_rust2::ArchiveEntry::new_file(name),
                Some(&b"data"[..]),
            ),
            E::S(name, target) => {
                let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
                entry.has_windows_attributes = true;
                entry.windows_attributes = 0x8000 | (0o120_777 << 16);
                (entry, Some(target.as_bytes()))
            }
        };
        writer
            .push_archive_entry(entry, data.map(Cursor::new))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// The refusal message, or `None` when extraction succeeds, with the temporary
/// directory taken out.
fn outcome(
    name: &str,
    bytes: &[u8],
    prepare: fn(&Path),
    existing: ExistingFiles,
) -> Option<String> {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let archive = root.join(name);
    std::fs::write(&archive, bytes).unwrap();
    let out = root.join("out");
    std::fs::create_dir(&out).unwrap();
    prepare(&out);
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let error = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, &out)
        .err()?;
    let error = match error {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };
    Some(error.to_string().replace(root.to_str().unwrap(), ""))
}

#[track_caller]
fn assert_as_tar(label: &str, entries: &[E], prepare: fn(&Path), existing: ExistingFiles) {
    let tar = outcome("a.tar", &tar_of(entries), prepare, existing);
    let sevenz = outcome("a.7z", &sevenz_of(entries), prepare, existing);
    assert_eq!(sevenz, tar, "{label}");
}

fn file_x(out: &Path) {
    std::fs::write(out.join("x"), b"mine").unwrap();
}

#[test]
fn a_file_below_a_link_that_replaces_a_file_extracts() {
    let entries = [E::D("y/"), E::S("x", "y"), E::F("x/f")];
    assert_as_tar("x/f", &entries, file_x, ExistingFiles::Overwrite);
}

#[test]
fn a_directory_over_a_file_after_an_unrelated_link_is_refused_alike() {
    let entries = [E::S("s", "t"), E::D("d/"), E::F("d/f")];
    let file_d: fn(&Path) = |out| std::fs::write(out.join("d"), b"mine").unwrap();
    assert_as_tar("d", &entries, file_d, ExistingFiles::Overwrite);
}
