//! Acceptance contract of #1445 item 3 (001 FR-047): a symlink entry below a
//! symlink is refused as `SymlinkParent`, not as a symlink escape.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::os::unix::fs::symlink;

use exarch_core::ArchiveError;
use exarch_core::ErrorCode;
use exarch_core::IssueCategory;
use exarch_core::IssueSeverity;
use exarch_core::OccupiedBy;
use exarch_core::Violation;
use exarch_core::extract_archive;
use exarch_core::verify_archive;
use link_views::Format;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_symlink;
use tempfile::TempDir;

fn below_archive_link() -> Vec<u8> {
    tar_archive(&[
        tar_dir("a/"),
        tar_symlink("l", "a"),
        tar_symlink("l/x", "b"),
    ])
}

#[test]
fn extract_symlink_below_an_archive_symlink_is_a_symlink_parent_refusal() {
    let views = run(Format::Tar, &below_archive_link(), &config());
    views.assert_refused(
        "l/x",
        &Refusal {
            code: ErrorCode::SecurityViolation,
            sub_code: Some("EXISTING_SYMLINK"),
            io_kind: None,
        },
    );
    let error = views.extract.as_ref().unwrap_err();
    assert_matches!(
        cause(error),
        ArchiveError::SecurityViolation {
            kind: Violation::SymlinkParent {
                entry,
                parent,
                by: OccupiedBy::Archive,
            },
            ..
        } if &**entry == "l/x" && &**parent == "l",
        "{error}"
    );
}

#[test]
fn verify_symlink_below_an_archive_symlink_is_a_high_security_policy_issue() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, below_archive_link()).unwrap();
    let report = verify_archive(&archive, &config()).unwrap();
    let issue = report
        .issues()
        .iter()
        .find(|issue| issue.ffi_kind().is_some())
        .unwrap();
    assert_eq!(issue.severity(), IssueSeverity::High);
    assert_eq!(issue.category(), IssueCategory::SecurityPolicy);
}

#[test]
fn extract_symlink_below_a_destination_symlink_is_a_symlink_parent_refusal() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&[tar_symlink("l/x", "b")])).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir_all(out.join("a")).unwrap();
    symlink("a", out.join("l")).unwrap();

    let error = extract_archive(&archive, &out, &config()).unwrap_err();

    assert_matches!(
        cause(&error),
        ArchiveError::SecurityViolation {
            kind: Violation::SymlinkParent {
                by: OccupiedBy::Existing,
                ..
            },
            ..
        },
        "{error}"
    );
    assert!(std::fs::symlink_metadata(out.join("a/x")).is_err());
}
