//! Acceptance contract of #1451 and #1452: for a link entry, name limits,
//! policy and the link target are checked before the parent is vetted, so
//! `verify`, extraction (in place, atomic) and the in-memory sink all report
//! the same first refusal, on every target. Strict `list` accepts these
//! archives and the judged dispositions refuse them.
//!
//! No symlink is created on disk by these tests: every row refuses before a
//! link is written, so they run on every host.

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use exarch_core::IssueSeverity;
use exarch_core::SecurityConfig;
use link_views::Format;
use link_views::Views;
use link_views::config;
use link_views::run;
use refusal_support::assert_issue;
use refusal_support::assert_refusal;
use refusal_support::first_issue;
use refusal_support::list_refusal;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use sink_support::zip_archive;
use sink_support::zip_file;
use sink_support::zip_symlink;

/// Every view reports `code`/`sub_code` first; strict `list` accepts and the
/// judged dispositions refuse.
fn assert_first_refusal(
    label: &str,
    format: Format,
    bytes: &[u8],
    config: &SecurityConfig,
    code: ErrorCode,
    sub_code: Option<&str>,
) -> Views {
    let views = run(format, bytes, config);
    assert_refusal(&format!("{label} extract"), &views.extract, code, sub_code);
    assert_refusal(&format!("{label} atomic"), &views.atomic, code, sub_code);
    assert_refusal(&format!("{label} sink"), &views.sink, code, sub_code);
    let name = match format {
        Format::Tar => "a.tar",
        Format::Zip => "a.zip",
    };
    let archive = views.dir.path().join(name);
    assert_issue(
        &format!("{label} verify"),
        &first_issue(&archive, config),
        code,
        sub_code,
    );
    assert_eq!(list_refusal(&archive, config), None, "{label}: strict list");
    assert!(views.list_refused, "{label}: dispositions accept");
    views
}

#[test]
fn hardlink_to_the_destination_root_is_a_link_target_refusal_in_every_view() {
    for target in [".", "./."] {
        let bytes = tar_archive(&[tar_hardlink("a", target)]);
        let views = assert_first_refusal(
            target,
            Format::Tar,
            &bytes,
            &config(),
            ErrorCode::InvalidArchive,
            Some("LINK_TARGET"),
        );
        let issue = first_issue(&views.dir.path().join("a.tar"), &config());
        assert_eq!(issue.severity, IssueSeverity::High, "{target}");
        assert!(
            issue.message.contains("hardlink target is a directory"),
            "{target}: {}",
            issue.message
        );
    }
}

#[test]
fn symlink_below_a_file_with_an_escaping_target_is_a_symlink_escape_in_every_view() {
    let tar = tar_archive(&[tar_file("a", b"x"), tar_symlink("a/x", "../../out")]);
    let zip = zip_archive(vec![zip_file("a", b"x"), zip_symlink("a/x", "../../out")]);
    for (format, bytes) in [(Format::Tar, tar), (Format::Zip, zip)] {
        let views = assert_first_refusal(
            &format!("{format:?}"),
            format,
            &bytes,
            &config(),
            ErrorCode::SymlinkEscape,
            None,
        );
        let name = match format {
            Format::Tar => "a.tar",
            Format::Zip => "a.zip",
        };
        let issue = first_issue(&views.dir.path().join(name), &config());
        assert_eq!(issue.severity, IssueSeverity::Critical, "{format:?}");
        assert_eq!(
            issue.refusal.code,
            ErrorCode::SymlinkEscape,
            "{format:?}: {}",
            issue.message
        );
    }
}

#[test]
fn hardlink_below_a_file_to_an_absent_target_is_a_link_target_refusal_with_symlinks_on_or_off() {
    let bytes = tar_archive(&[tar_file("a", b"x"), tar_hardlink("a/x", "l")]);
    for (label, config) in [
        ("symlinks on", config()),
        (
            "symlinks off",
            SecurityConfig::default().with_allow_hardlinks(true),
        ),
    ] {
        assert_first_refusal(
            label,
            Format::Tar,
            &bytes,
            &config,
            ErrorCode::InvalidArchive,
            Some("LINK_TARGET"),
        );
    }
}
