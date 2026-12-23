//! Holdout of the #1518 contract.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod long_hardlink;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use link_views::Format;
use link_views::Refusal;
use link_views::run;
use long_hardlink::archive;
use long_hardlink::stripped;

#[test]
fn over_long_hardlink_target_that_climbs_is_a_traversal_refusal_after_stripping() {
    let bytes = archive("a/f", "a/h", &format!("b/../{}", "q/".repeat(600)));
    let expected = Refusal {
        code: ErrorCode::PathTraversal,
        sub_code: None,
        io_kind: None,
    };

    run(Format::Tar, &bytes, &stripped(1)).assert_refused("climbing", &expected);
}
