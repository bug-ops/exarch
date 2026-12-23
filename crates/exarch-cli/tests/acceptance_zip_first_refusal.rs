//! Acceptance contract of #1528: CLI `extract` of a ZIP reports the first
//! refused entry, not a later symlink whose target is too long to read.

#![cfg(unix)]

mod zip_first_refusal;

use zip_first_refusal::Entry::F;
use zip_first_refusal::Entry::L;
use zip_first_refusal::assert_first_refusal_wins;

#[test]
fn zip_extract_reports_the_banned_component_before_a_later_long_target() {
    assert_first_refusal_wins(&[F(".git/config")], "banned path component: .git");
}

#[test]
fn zip_extract_reports_the_symlink_escape_before_a_later_long_target() {
    assert_first_refusal_wins(&[L("f", "../../x")], "symlink target outside");
}
