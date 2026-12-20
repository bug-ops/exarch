//! Holdout of #1451 and #1452: further spellings of the first-refusal rows.

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use link_views::Format;
use link_views::config;
use link_views::run;
use refusal_support::assert_issue;
use refusal_support::assert_refusal;
use refusal_support::first_issue;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;

#[test]
fn hardlink_to_the_root_through_a_directory_is_a_link_target_refusal_in_every_view() {
    let bytes = tar_archive(&[tar_dir("d/"), tar_hardlink("b", "d/..")]);

    let views = run(Format::Tar, &bytes, &config());

    for (view, outcome) in [
        ("extract", &views.extract),
        ("atomic", &views.atomic),
        ("sink", &views.sink),
    ] {
        assert_refusal(
            view,
            outcome,
            ErrorCode::InvalidArchive,
            Some("LINK_TARGET"),
        );
    }
    assert_issue(
        "verify",
        &first_issue(&views.dir.path().join("a.tar"), &config()),
        ErrorCode::InvalidArchive,
        Some("LINK_TARGET"),
    );
}

#[test]
fn hardlink_below_a_file_to_an_escaping_target_is_a_hardlink_refusal_before_the_parent() {
    let bytes = tar_archive(&[tar_file("a", b"x"), tar_hardlink("a/x", "../../out")]);

    let views = run(Format::Tar, &bytes, &config());

    let verify = first_issue(&views.dir.path().join("a.tar"), &config()).refusal;
    for (view, outcome) in [
        ("extract", &views.extract),
        ("atomic", &views.atomic),
        ("sink", &views.sink),
    ] {
        let seen = link_views::refusal(link_views::cause(outcome.as_ref().unwrap_err()));
        assert_ne!(seen.code, ErrorCode::OutputExists, "{view}");
        assert_eq!(seen, verify, "{view}");
    }
}
