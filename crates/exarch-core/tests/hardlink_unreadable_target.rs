//! A hardlink copies a file the run wrote without owner read.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::Result;
use exarch_core::SecurityConfig;
use sink_support::tar_archive;
use sink_support::tar_entry_mode;
use sink_support::tar_hardlink;
use tempfile::TempDir;

/// How many files without owner read a run keeps open.
const KEPT: usize = 64;

fn sealed(name: &str, content: &[u8], mode: u32) -> Vec<u8> {
    tar_entry_mode(name, tar::EntryType::Regular, content, None, mode)
}

/// A scratch directory, or `None` for a user who reads a file of mode 0, as
/// root does.
fn scratch() -> Option<TempDir> {
    let dir = TempDir::new().unwrap();
    let probe = dir.path().join("probe");
    std::fs::write(&probe, b"").unwrap();
    std::fs::set_permissions(&probe, Permissions::from_mode(0o000)).unwrap();
    std::fs::File::open(probe).is_err().then_some(dir)
}

fn extract(dir: &Path, config: &SecurityConfig, entries: &[Vec<u8>]) -> Result<()> {
    let archive = dir.join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    ExtractRequest::new(&config.clone().with_allow_hardlinks(true))
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, dir.join("out"))
        .map(drop)
}

/// Asserts that `name` holds `content` under `mode`, which lacks owner read.
#[track_caller]
fn assert_sealed(dir: &Path, name: &str, content: &[u8], mode: u32) {
    let path = dir.join("out").join(name);
    let found = path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(found, mode, "{name}");
    std::fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), content, "{name}");
}

#[test]
fn a_link_and_a_link_to_it_copy_a_sealed_file_and_stay_sealed() {
    for (mode, preserve) in [(0o000, false), (0o200, false), (0o000, true)] {
        let Some(dir) = scratch() else { return };
        let config = SecurityConfig::default().with_preserve_permissions(preserve);
        let entries = [
            sealed("z", b"data", mode),
            tar_hardlink("h", "z"),
            tar_hardlink("h2", "h"),
            tar_hardlink("h3", "z"),
        ];

        extract(dir.path(), &config, &entries).unwrap();

        for name in ["z", "h", "h2", "h3"] {
            assert_sealed(dir.path(), name, b"data", mode);
        }
    }
}

#[test]
fn a_replaced_sealed_target_is_not_read_through_the_earlier_file() {
    let Some(dir) = scratch() else { return };
    let entries = [
        sealed("z", b"first", 0),
        sealed("z", b"second", 0),
        tar_hardlink("h", "z"),
    ];

    extract(dir.path(), &SecurityConfig::default(), &entries).unwrap();

    assert_sealed(dir.path(), "h", b"second", 0);
}

#[test]
fn a_run_keeps_a_bounded_number_of_sealed_files() {
    for (target, linked) in [(KEPT - 1, true), (KEPT, false)] {
        let Some(dir) = scratch() else { return };
        let mut entries: Vec<_> = (0..=KEPT)
            .map(|index| sealed(&format!("f{index}"), b"data", 0))
            .collect();
        entries.push(tar_hardlink("h", &format!("f{target}")));

        let extracted = extract(dir.path(), &SecurityConfig::default(), &entries);

        if linked {
            extracted.unwrap();
            assert_sealed(dir.path(), "h", b"data", 0);
        } else {
            let error = extracted.unwrap_err();
            let ArchiveError::PartialExtraction(partial) = &error else {
                panic!("{error:?}");
            };
            assert!(
                partial.cause().to_string().contains("Permission denied"),
                "{error:?}"
            );
        }
    }
}
