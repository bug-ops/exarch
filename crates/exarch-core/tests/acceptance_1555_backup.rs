//! #1555: replacing an empty destination of mode 000 leaves no backup behind.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::os::unix::fs::PermissionsExt as _;

use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::SecurityConfig;
use exarch_core::Staging;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;

#[test]
fn an_empty_mode_000_destination_leaves_no_backup() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&[tar_file("a.txt", b"data")])).unwrap();
    let out = dir.path().join("dest");
    std::fs::create_dir(&out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o000)).unwrap();

    let options = ExtractionOptions::default()
        .with_staging(Staging::AtomicReplace)
        .with_existing_files(ExistingFiles::Overwrite);
    let report = ExtractRequest::new(&SecurityConfig::default())
        .with_options(options)
        .extract(&archive, &out)
        .unwrap();

    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        !names.iter().any(|name| name.starts_with(".exarch-")),
        "{names:?}: {:?}",
        report.warnings
    );
}
