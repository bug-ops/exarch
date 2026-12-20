//! Holdout of #1453: ZIP archives and a loop reached through a directory hop.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::LinkKind;
use exarch_core::Violation;
use link_views::Format;
use link_views::cause;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_symlink;
use sink_support::zip_archive;
use sink_support::zip_symlink;

#[test]
fn zip_symlink_to_a_loop_is_link_target_unresolvable_in_every_view() {
    let bytes = zip_archive(vec![
        zip_symlink("a", "b"),
        zip_symlink("b", "a"),
        zip_symlink("l", "a"),
    ]);

    let views = run(Format::Zip, &bytes, &config());

    for (view, outcome) in [
        ("extract", &views.extract),
        ("atomic", &views.atomic),
        ("sink", &views.sink),
    ] {
        let error = outcome.as_ref().unwrap_err();
        assert_matches!(
            cause(error),
            ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(LinkKind::Symlink),
                ..
            },
            "{view}: {error}"
        );
    }
}

#[test]
fn symlink_through_a_directory_hop_into_a_loop_is_link_target_unresolvable() {
    let bytes = tar_archive(&[
        tar_dir("d/"),
        tar_symlink("d/a", "a"),
        tar_symlink("l", "d/a/x"),
    ]);

    let views = run(Format::Tar, &bytes, &config());

    let error = views.extract.as_ref().unwrap_err();
    assert_matches!(
        cause(error),
        ArchiveError::SecurityViolation {
            kind: Violation::LinkTargetUnresolvable(LinkKind::Symlink),
            ..
        },
        "{error}"
    );
}
