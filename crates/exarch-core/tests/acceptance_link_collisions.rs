//! Acceptance contract of #1517: under `--strip-components`, a hardlink whose
//! target is a place where several file or link entries land is refused as
//! ambiguous by every view, also when the places meet only through an archive
//! symlink or a name the destination treats as the same.

#![cfg(unix)]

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
use collision_views::assert_every_view_refuses_as_ambiguous;
use collision_views::assert_same_file_collision;

#[test]
fn hardlink_target_reached_through_an_archive_symlink_is_ambiguous() {
    assert_every_view_refuses_as_ambiguous(
        "target through a symlink",
        &[
            F("x/a", "first"),
            F("y/a", "second"),
            L("y/l", "."),
            H("z/h", "y/l/a"),
        ],
    );
}

#[test]
fn hardlink_target_landing_through_an_archive_symlink_is_ambiguous() {
    assert_every_view_refuses_as_ambiguous(
        "landing through a symlink",
        &[
            D("x/d"),
            L("x/l", "d"),
            F("x/l/f", "first"),
            F("y/d/f", "second"),
            H("z/h", "y/d/f"),
        ],
    );
}

#[test]
fn hardlink_target_where_a_file_meets_a_symlink_is_ambiguous() {
    assert_ambiguous_except(
        "file over symlink",
        &[
            F("x/f", "first"),
            L("x/a", "f"),
            F("y/a", "second"),
            H("z/h", "y/a"),
        ],
        &[Except::Earlier {
            view: "overwrite",
            message: "refusing to replace the existing symlink at a",
        }],
    );
    assert_ambiguous_except(
        "symlink over file",
        &[
            F("x/f", "first"),
            F("x/a", "second"),
            L("y/a", "f"),
            H("z/h", "y/a"),
        ],
        &[Except::VerifyLater],
    );
}

#[test]
fn hardlink_target_where_a_hardlink_meets_a_file_is_ambiguous_in_either_order() {
    assert_ambiguous_except(
        "link last",
        &[
            F("x/a", "first"),
            F("x/g", "second"),
            H("q/a", "x/g"),
            H("z/h", "q/a"),
        ],
        &[Except::Earlier {
            view: "overwrite",
            message: "refusing to replace the existing file at a",
        }],
    );
    assert_every_view_refuses_as_ambiguous(
        "link first",
        &[
            F("x/a", "first"),
            F("x/g", "second"),
            H("z/h", "q/a"),
            H("q/a", "x/g"),
        ],
    );
}

#[test]
fn hardlink_target_differing_only_in_case_never_holds_the_other_entry() {
    assert_same_file_collision(
        "case only",
        &[F("x/A", "first"), F("y/a", "second"), H("z/h", "y/a")],
        "second",
    );
}

#[test]
fn hardlink_target_of_three_files_reached_through_a_symlink_is_ambiguous() {
    assert_every_view_refuses_as_ambiguous(
        "three",
        &[
            F("x/a", "1"),
            F("y/a", "2"),
            F("w/a", "3"),
            L("w/l", "."),
            H("z/h", "w/l/a"),
        ],
    );
}
