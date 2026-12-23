//! Acceptance contract of #1518: every view judges the length of a hardlink
//! target as the selection maps it, after the checks extraction runs first.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
mod long_hardlink;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use link_views::Format;
use link_views::Refusal;
use link_views::run;
use long_hardlink::archive;
use long_hardlink::included;
use long_hardlink::stripped;

#[test]
fn over_long_hardlink_target_that_stripping_shortens_is_accepted_in_every_view() {
    let parent = vec!["x".repeat(200); 6].join("/");
    let file = format!("{parent}/f");
    let bytes = archive(&file, &format!("{parent}/h"), &file);

    run(Format::Tar, &bytes, &stripped(6)).assert_accepted("short once stripped");
}

#[test]
fn over_long_hardlink_target_left_out_by_the_selection_is_a_link_target_refusal() {
    let bytes = archive("f", "h", &"q/".repeat(600));
    let expected = Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    };

    run(Format::Tar, &bytes, &included(&["f", "h"])).assert_refused("left out", &expected);
}
