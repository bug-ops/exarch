//! Acceptance contract of #1523 and #1527: every view names one refusal for a
//! hardlink whose target runs through a symlink loop, resolves to the
//! destination root, or is named as a directory by another entry.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZeroU64;

use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::StripComponents;
use link_views::Format;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::refusal;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;

const fn link_target(code: ErrorCode) -> Refusal {
    Refusal {
        code,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    }
}

#[test]
fn hardlink_behind_a_later_symlink_loop_is_unresolvable_in_every_view() {
    let shapes = [
        (
            "one link",
            vec![tar_hardlink("h", "d/f"), tar_symlink("d", "d")],
        ),
        (
            "two links",
            vec![
                tar_hardlink("h", "d/f"),
                tar_symlink("d", "e"),
                tar_symlink("e", "d"),
            ],
        ),
    ];
    for (label, entries) in shapes {
        run(Format::Tar, &tar_archive(&entries), &config())
            .assert_refused(label, &link_target(ErrorCode::SecurityViolation));
    }
}

#[test]
fn hardlink_to_a_symlink_to_the_root_is_a_directory_target_in_every_view() {
    let bytes = tar_archive(&[tar_hardlink("h", "f"), tar_symlink("f", ".")]);

    run(Format::Tar, &bytes, &config())
        .assert_refused("root", &link_target(ErrorCode::InvalidArchive));
}

#[test]
fn hardlink_to_a_directory_entry_sharing_a_file_name_is_a_directory_target() {
    let bytes = tar_archive(&[
        tar_hardlink("a/a", "a/a"),
        tar_dir("a/a/"),
        tar_file("a/a", b"x"),
    ]);
    let base = config();
    let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth);
    let config = base.with_selection(EntrySelection::default().with_strip(strip.ok()));

    let views = run(Format::Tar, &bytes, &config);

    // `Staging::Atomic` lifts `Skip` to `Refuse` (005 FR-131), so the file
    // entry over the directory is refused in the first pass (019, edge cases).
    let expected = link_target(ErrorCode::InvalidArchive);
    for (view, outcome) in [("extract", &views.extract), ("sink", &views.sink)] {
        let error = outcome.as_ref().expect_err(view);
        assert_eq!(refusal(cause(error)), expected, "{view}: {error}");
    }
    let atomic = views.atomic.as_ref().expect_err("atomic");
    assert_eq!(
        refusal(cause(atomic)).code,
        ErrorCode::OutputExists,
        "{atomic}"
    );
    assert!(
        !views.dir.path().join("atomic").exists(),
        "nothing committed"
    );
    assert!(!views.dir.path().join("out/h").exists(), "no hardlink");
    assert_eq!(views.verify.first(), Some(&expected), "{:?}", views.verify);
    assert!(views.list_refused, "list accepts");
}
