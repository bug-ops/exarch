//! #1556: the new violation that names a link whose target the extension
//! allowlist left out. Needs `Violation::HardlinkTargetExtensionSkipped`.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use exarch_core::Violation;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;

fn cause(error: &ArchiveError) -> &ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => cause(partial.cause()),
        other => other,
    }
}

#[test]
fn the_violation_names_link_and_target_and_no_setting_relaxes_it() {
    let filter = ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap();
    let config = SecurityConfig::default()
        .with_allow_hardlinks(true)
        .with_allowed_extensions(filter);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    let bytes = tar_archive(&[tar_file("f", b"data"), tar_hardlink("h.txt", "f")]);
    std::fs::write(&archive, bytes).unwrap();

    let error = ExtractRequest::new(&config)
        .extract(&archive, dir.path().join("out"))
        .unwrap_err();

    let ArchiveError::SecurityViolation {
        kind: violation, ..
    } = cause(&error)
    else {
        panic!("{error}");
    };
    assert_matches!(
        violation,
        Violation::HardlinkTargetExtensionSkipped { link, target, .. }
            if link.ends_with("h.txt") && target.ends_with('f')
    );
    assert_eq!(violation.relaxable_by(), None);
}
