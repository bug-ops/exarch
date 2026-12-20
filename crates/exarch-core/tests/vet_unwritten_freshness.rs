//! A verdict on the parents of a skipped entry must not outlive a write: a
//! blocker written between two skipped entries with the same parent refuses
//! the second one in every view.

#![cfg(unix)]
#![expect(clippy::expect_used, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::SecurityConfig;
use link_views::Format;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_symlink;
use sink_support::zip_archive;
use sink_support::zip_file;
use sink_support::zip_symlink;

fn excluding_skipped() -> SecurityConfig {
    config().with_selection(EntrySelection::default().with_exclude(
        EntryPattern::parse_for(ConfigSetting::EntryExclude, "*.skip").expect("pattern"),
    ))
}

/// The same parent, skipped before and after `blocker` appears on its path.
fn tar_around(blocker: Vec<u8>) -> Vec<u8> {
    tar_archive(&[
        tar_file("d/keep", b"x"),
        tar_file("d/p/q/one.skip", b"x"),
        blocker,
        tar_file("d/p/q/two.skip", b"x"),
    ])
}

fn assert_each_view_refuses(label: &str, format: Format, bytes: &[u8]) {
    let views = run(format, bytes, &excluding_skipped());
    let Some(expected) = views.verify.first().cloned() else {
        panic!("{label}: verify accepts");
    };
    assert_ne!(expected.code, ErrorCode::IoError, "{label}: {expected:?}");
    views.assert_refused(label, &expected);
}

#[test]
fn tar_blocker_written_between_two_skipped_entries_refuses_the_second() {
    for (label, blocker) in [
        ("file", tar_file("d/p", b"x")),
        ("dangling symlink", tar_symlink("d/p", "absent")),
        ("symlink to a file", tar_symlink("d/p", "keep")),
    ] {
        assert_each_view_refuses(label, Format::Tar, &tar_around(blocker));
    }
}

#[test]
fn zip_blocker_written_between_two_skipped_entries_refuses_the_second() {
    for (label, blocker) in [
        ("file", zip_file("d/p", b"x")),
        ("dangling symlink", zip_symlink("d/p", "absent")),
    ] {
        let bytes = zip_archive(vec![
            zip_file("d/keep", b"x"),
            zip_file("d/p/q/one.skip", b"x"),
            blocker,
            zip_file("d/p/q/two.skip", b"x"),
        ]);
        assert_each_view_refuses(label, Format::Zip, &bytes);
    }
}

#[test]
fn skipped_entries_around_an_unrelated_write_are_accepted() {
    let bytes = tar_around(tar_file("d/other", b"x"));
    run(Format::Tar, &bytes, &excluding_skipped()).assert_accepted("unrelated file");
}

/// Several parents vetted, then the first of them blocked: the write drops
/// every verdict, not only the latest.
#[test]
fn blocker_under_one_of_several_vetted_parents_refuses_the_next_skip_there() {
    for blocked in ["p", "r"] {
        let bytes = tar_archive(&[
            tar_file("d/keep", b"x"),
            tar_file("d/p/q/one.skip", b"x"),
            tar_file("d/r/q/one.skip", b"x"),
            tar_file("d/p/q/two.skip", b"x"),
            tar_file(&format!("d/{blocked}"), b"x"),
            tar_file("d/p/q/three.skip", b"x"),
            tar_file("d/r/q/two.skip", b"x"),
        ]);
        assert_each_view_refuses(blocked, Format::Tar, &bytes);
    }
}
