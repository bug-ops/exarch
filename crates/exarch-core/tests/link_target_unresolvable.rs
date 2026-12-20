//! Acceptance contract of #1453: a link whose target cannot be resolved (a
//! symlink loop) is `Violation::LinkTargetUnresolvable`, a `LINK_TARGET`
//! security violation that no setting relaxes, never a `SYMLINK_ESCAPE`. Every
//! view gives that verdict; `verify` rates it HIGH.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::os::unix::fs::symlink;

use exarch_core::ArchiveError;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::IssueSeverity;
use exarch_core::LinkKind;
use exarch_core::Violation;
use link_views::Format;
use link_views::cause;
use link_views::config;
use link_views::run;
use refusal_support::first_issue;
use sink_support::tar_archive;
use sink_support::tar_symlink;
use tempfile::TempDir;

fn assert_unresolvable(label: &str, error: &ArchiveError) {
    assert_matches!(
        cause(error),
        ArchiveError::SecurityViolation {
            kind: Violation::LinkTargetUnresolvable(LinkKind::Symlink),
            ..
        },
        "{label}: {error}"
    );
}

#[test]
fn symlink_to_a_loop_is_link_target_unresolvable_in_every_view() {
    for (label, links) in [
        ("two link loop", vec![("a", "b"), ("b", "a"), ("l", "a")]),
        ("self loop", vec![("a", "a"), ("l", "a")]),
    ] {
        let entries: Vec<_> = links.iter().map(|(n, t)| tar_symlink(n, t)).collect();
        let views = run(Format::Tar, &tar_archive(&entries), &config());

        for (view, outcome) in [
            ("extract", &views.extract),
            ("atomic", &views.atomic),
            ("sink", &views.sink),
        ] {
            let error = outcome.as_ref().unwrap_err();
            assert_unresolvable(&format!("{label} {view}"), error);
        }
        let issue = first_issue(&views.dir.path().join("a.tar"), &config());
        assert_eq!(issue.refusal.code, ErrorCode::SecurityViolation, "{label}");
        assert_eq!(issue.refusal.sub_code, Some("LINK_TARGET"), "{label}");
        assert_eq!(issue.severity, IssueSeverity::High, "{label}");
    }
}

#[test]
fn unresolvable_violation_is_a_link_target_violation_no_setting_relaxes() {
    let error = ArchiveError::from(Violation::LinkTargetUnresolvable(LinkKind::Symlink));

    assert_eq!(error.error_code(), ErrorCode::SecurityViolation);
    let kind = error.ffi_kind();
    assert_eq!(
        kind.sub_code().map(exarch_core::SubCode::as_str),
        Some("LINK_TARGET")
    );
    assert_eq!(kind.relaxable_by(), None);
    assert_matches!(
        error,
        ArchiveError::SecurityViolation {
            kind: Violation::LinkTargetUnresolvable(LinkKind::Symlink),
            ..
        }
    );
}

#[test]
fn extract_force_through_a_destination_loop_is_link_target_unresolvable() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&[tar_symlink("l", "a")])).unwrap();
    let dest = dir.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    symlink("b", dest.join("a")).unwrap();
    symlink("a", dest.join("b")).unwrap();

    let error = ExtractRequest::new(&config())
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .unwrap_err();

    assert_unresolvable("destination loop", &error);
    assert_ne!(
        cause(&error).error_code(),
        ErrorCode::SymlinkEscape,
        "{error}"
    );
}
