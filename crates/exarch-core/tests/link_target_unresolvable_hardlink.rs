//! #1453 for a hardlink: a target that runs into a symlink loop is
//! `Violation::LinkTargetUnresolvable(LinkKind::Hardlink)`, a `LINK_TARGET`
//! security violation, in every view.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::ErrorCode;
use exarch_core::IssueSeverity;
use exarch_core::LinkKind;
use exarch_core::Violation;
use link_views::Format;
use link_views::cause;
use link_views::config;
use link_views::run;
use refusal_support::first_issue;
use sink_support::tar_archive;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;

#[test]
fn hardlink_to_a_symlink_loop_is_link_target_unresolvable_in_every_view() {
    let entries = [
        tar_symlink("a", "b"),
        tar_symlink("b", "a"),
        tar_hardlink("h", "a"),
    ];
    let views = run(Format::Tar, &tar_archive(&entries), &config());

    for (view, outcome) in [
        ("extract", &views.extract),
        ("atomic", &views.atomic),
        ("sink", &views.sink),
    ] {
        let error = outcome.as_ref().unwrap_err();
        assert_matches!(
            cause(error),
            ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(LinkKind::Hardlink),
                ..
            },
            "{view}: {error}"
        );
    }
    let issue = first_issue(&views.dir.path().join("a.tar"), &config());
    assert_eq!(issue.refusal.code, ErrorCode::SecurityViolation);
    assert_eq!(issue.refusal.sub_code, Some("LINK_TARGET"));
    assert_eq!(issue.severity, IssueSeverity::High);
}
