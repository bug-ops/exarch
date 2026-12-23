//! Holdout rows of the #1517 collision contract.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod collision_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use collision_views::Entry::D;
use collision_views::Entry::F;
use collision_views::Entry::H;
use collision_views::Entry::L;
use collision_views::Except;
use collision_views::assert_ambiguous_except;
use collision_views::assert_same_file_collision;

#[test]
fn hardlink_target_where_different_directory_symlinks_meet_is_ambiguous() {
    assert_ambiguous_except(
        "two symlinks with different targets",
        &[
            D("x/d"),
            D("x/e"),
            F("x/d/f", "1"),
            F("x/e/f", "2"),
            L("x/l", "d"),
            L("y/l", "e"),
            H("z/h", "y/l/f"),
        ],
        &[Except::Earlier {
            view: "overwrite",
            message: "refusing to replace the existing symlink at l",
        }],
    );
}

#[test]
fn hardlink_target_reached_by_a_chain_over_a_collided_link_is_ambiguous() {
    assert_ambiguous_except(
        "chain",
        &[
            F("x/f", "1"),
            L("x/a", "f"),
            F("y/a", "2"),
            L("x/b", "a"),
            H("z/h", "x/b"),
        ],
        &[Except::Earlier {
            view: "overwrite",
            message: "refusing to replace the existing symlink at a",
        }],
    );
}

#[test]
fn hardlink_target_differing_in_normalization_never_holds_the_other_entry() {
    assert_same_file_collision(
        "nfc and nfd",
        &[
            F("x/\u{e9}", "first"),
            F("y/e\u{301}", "second"),
            H("z/h", "y/e\u{301}"),
        ],
        "second",
    );
}
