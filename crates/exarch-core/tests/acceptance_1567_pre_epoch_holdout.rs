//! #1567: creating a TAR keeps a source time before 1970.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::fs::File;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use exarch_core::CreationConfig;
use exarch_core::SecurityConfig;
use exarch_core::create_archive;
use exarch_core::list_archive;
use tempfile::TempDir;

fn before_epoch() -> SystemTime {
    UNIX_EPOCH - Duration::from_hours(87_672)
}

#[test]
fn a_directory_dated_before_1970_keeps_its_time() {
    let dir = TempDir::new().unwrap();
    let source = dir.path().join("src");
    std::fs::create_dir_all(source.join("d")).unwrap();
    std::fs::write(source.join("d/f"), b"x").unwrap();
    File::open(source.join("d"))
        .unwrap()
        .set_modified(before_epoch())
        .unwrap();
    let archive = dir.path().join("t.tar");
    create_archive(&archive, &[&source], &CreationConfig::default()).unwrap();

    let manifest = list_archive(&archive, &SecurityConfig::default()).unwrap();
    let entry = manifest
        .entries()
        .iter()
        .find(|entry| entry.path.to_string_lossy().trim_end_matches('/') == "d")
        .unwrap();
    assert_eq!(entry.modified, Some(before_epoch()));
}
