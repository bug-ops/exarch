//! A link entry below an existing destination symlink that leads outside: a
//! symlink is refused for its parent (`EXISTING_SYMLINK`) whatever its target
//! is, a hardlink and a file stay `SYMLINK_ESCAPE`, and nothing is written
//! outside.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::os::unix::fs::symlink;

use exarch_core::ArchiveError;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use exarch_core::Violation;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

fn cause(error: &ArchiveError) -> &ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => partial.cause(),
        other => other,
    }
}

fn refusal(link_entry: Vec<u8>) -> ArchiveError {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    symlink("../outside", out.join("s")).unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&[tar_file("k", b"y"), link_entry])).unwrap();
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);

    let error = ExtractRequest::new(&config)
        .extract(&archive, &out)
        .unwrap_err();

    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    error
}

#[test]
fn a_symlink_below_an_escaping_destination_symlink_is_refused_for_its_parent() {
    for target in ["x", "../y", "../../../etc"] {
        let error = refusal(tar_symlink("s/l", target));

        assert_matches!(
            cause(&error),
            ArchiveError::SecurityViolation {
                kind: Violation::SymlinkParent { .. },
                ..
            },
            "{target}"
        );
    }
}

#[test]
fn a_hardlink_below_an_escaping_destination_symlink_stays_a_symlink_escape() {
    let error = refusal(tar_hardlink("s/h", "k"));

    assert_matches!(cause(&error), ArchiveError::SymlinkEscape { .. });
}
