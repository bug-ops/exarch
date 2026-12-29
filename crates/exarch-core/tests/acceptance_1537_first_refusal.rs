//! #1537: the listing before an extraction reports the refusal extraction
//! raises first, past a replaced entry and for a 7z link it knows by name.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::num::NonZeroU64;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_symlink;

const UNIX_SYMLINK: u32 = 0x8000 | (0o120_777 << 16);

fn small_files() -> SecurityConfig {
    SecurityConfig::default().with_max_file_size(NonZeroU64::new(10).unwrap())
}

#[track_caller]
fn assert_alike(name: &str, bytes: &[u8], config: &SecurityConfig, existing: ExistingFiles) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();

    let listed = ListRequest::new(config)
        .with_options(ListOptions::default().with_existing_files(existing))
        .for_extraction(&archive, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    let extracted = match ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, dir.path().join("out"))
        .unwrap_err()
    {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };
    assert_eq!(listed.to_string(), extracted.to_string(), "{name}");
}

#[test]
fn a_replaced_entry_does_not_hide_a_later_refusal_in_a_tar() {
    let bytes = tar_archive(&[
        tar_file("d/x", b"a"),
        tar_symlink("d/x", "b"),
        tar_symlink("b", ".."),
        tar_file("big", &[b'y'; 100]),
    ]);
    let config = small_files().with_allow_symlinks(true);
    assert_alike("a.tar", &bytes, &config, ExistingFiles::Overwrite);
}

/// A 7z with one Unix symlink `link` holding `target`, then a file over the
/// limit.
fn sevenz_link(target: &[u8]) -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let mut link = sevenz_rust2::ArchiveEntry::new_file("link");
    link.has_windows_attributes = true;
    link.windows_attributes = UNIX_SYMLINK;
    writer
        .push_archive_entry(link, Some(Cursor::new(target.to_vec())))
        .unwrap();
    writer
        .push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("big"),
            Some(Cursor::new(vec![b'y'; 100])),
        )
        .unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn a_disallowed_7z_link_with_an_empty_target_is_refused_for_the_policy() {
    let config = SecurityConfig::default();
    assert_alike("a.7z", &sevenz_link(b""), &config, ExistingFiles::Refuse);
}
