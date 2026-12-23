//! Acceptance contract of #1443: with symlinks allowed, a link whose target
//! runs through an archive symlink that is still dangling is judged lexically,
//! and every view gives that verdict.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_symlink;
use sink_support::zip_archive;
use sink_support::zip_file;
use sink_support::zip_symlink;

#[test]
fn extract_symlink_chain_through_dangling_link_is_accepted_and_resolves() {
    let tar = tar_archive(&[
        tar_symlink("libfoo.so.1", "libfoo.so.1.2.3"),
        tar_symlink("libfoo.so", "libfoo.so.1"),
        tar_file("libfoo.so.1.2.3", b"x"),
    ]);
    let zip = zip_archive(vec![
        zip_symlink("libfoo.so.1", "libfoo.so.1.2.3"),
        zip_symlink("libfoo.so", "libfoo.so.1"),
        zip_file("libfoo.so.1.2.3", b"x"),
    ]);
    for (format, bytes) in [(Format::Tar, tar), (Format::Zip, zip)] {
        let views = run(format, &bytes, &config());
        views.assert_accepted(&format!("{format:?} libfoo"));
        for out in ["out", "atomic"] {
            assert_eq!(
                std::fs::read(views.dir.path().join(out).join("libfoo.so")).unwrap(),
                b"x",
                "{format:?} {out}"
            );
        }
    }
}

#[test]
fn verify_symlink_to_dangling_symlink_is_accepted() {
    for (label, links) in [
        ("dangling target", [("a", "b"), ("l", "a")]),
        (
            "two link loop inside the destination",
            [("a", "l"), ("l", "a")],
        ),
        ("nested lexical target", [("a", "b/c"), ("l", "a")]),
        ("longer chain", [("a", "missing"), ("l", "a/deeper")]),
    ] {
        let entries: Vec<_> = links.iter().map(|(n, t)| tar_symlink(n, t)).collect();
        run(Format::Tar, &tar_archive(&entries), &config()).assert_accepted(label);
    }
}

#[test]
fn verify_followed_link_does_not_look_up_names_below_a_missing_one() {
    let tar = tar_archive(&[
        tar_file("s", b"x"),
        tar_symlink("a", "m/s/x"),
        tar_symlink("l", "a"),
    ]);
    let zip = zip_archive(vec![
        zip_file("s", b"x"),
        zip_symlink("a", "m/s/x"),
        zip_symlink("l", "a"),
    ]);
    for (format, bytes) in [(Format::Tar, tar), (Format::Zip, zip)] {
        run(format, &bytes, &config()).assert_accepted(&format!("{format:?} m/s/x"));
    }
}

/// Guards: these stay refused, as a target that cannot be resolved.
#[test]
fn extract_symlink_that_cannot_be_resolved_is_refused_as_unresolvable() {
    let escape = Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    };
    for (label, entries) in [
        (
            "a self loop followed",
            vec![tar_symlink("a", "a"), tar_symlink("l", "a")],
        ),
        (
            "a followed link crossing a file",
            vec![
                tar_file("f", b"x"),
                tar_symlink("a", "f/x"),
                tar_symlink("l", "a"),
            ],
        ),
    ] {
        run(Format::Tar, &tar_archive(&entries), &config()).assert_refused(label, &escape);
    }
}

/// A `..` that leaves a name that is not a directory leaves the parent chain.
#[test]
fn extract_dot_dot_over_a_missing_name_off_the_parent_chain_is_unresolvable() {
    let unresolvable = Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    };
    let entries = vec![tar_symlink("a", "b"), tar_symlink("l", "a/..")];
    run(Format::Tar, &tar_archive(&entries), &config())
        .assert_refused("dot dot over a missing name", &unresolvable);
}
