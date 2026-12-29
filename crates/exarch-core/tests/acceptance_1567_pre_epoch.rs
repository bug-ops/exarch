//! #1567: creating a TAR keeps a source time before 1970.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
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

fn date(path: &std::path::Path) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(before_epoch())
        .unwrap();
}

#[track_caller]
fn assert_keeps_time(name: &str) {
    let dir = TempDir::new().unwrap();
    let source = dir.path().join(name);
    std::fs::write(&source, b"x\n").unwrap();
    date(&source);
    let archive = dir.path().join("t.tar");
    create_archive(&archive, &[&source], &CreationConfig::default()).unwrap();

    let manifest = list_archive(&archive, &SecurityConfig::default()).unwrap();
    assert_eq!(manifest.entries()[0].modified, Some(before_epoch()));
    assert_eq!(manifest.entries()[0].path.as_os_str(), name);
}

#[test]
fn a_file_dated_before_1970_keeps_its_time() {
    assert_keeps_time("p");
}

#[test]
fn a_long_named_file_dated_before_1970_keeps_its_time_and_name() {
    assert_keeps_time(&"n".repeat(150));
}
