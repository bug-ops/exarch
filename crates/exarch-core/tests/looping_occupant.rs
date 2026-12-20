//! Acceptance contract of #1444: an entry that lands on, or below, a looping
//! archive symlink gets the typed occupant outcome, not an untyped I/O error.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::ErrorCode;
use exarch_core::SkipKind;
use exarch_core::Violation;
use link_views::Format;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::refusal;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_symlink;

fn loops() -> [(&'static str, Vec<Vec<u8>>, &'static str); 2] {
    [
        ("self loop", vec![tar_symlink("m", "m")], "m"),
        (
            "two link loop",
            vec![tar_symlink("m", "n"), tar_symlink("n", "m")],
            "m",
        ),
    ]
}

#[test]
fn extract_directory_over_a_looping_symlink_matches_the_dangling_occupant_refusal() {
    let dangling = tar_archive(&[tar_symlink("m", "q"), tar_dir("m/")]);
    let expected = refusal(cause(
        &run(Format::Tar, &dangling, &config()).extract.unwrap_err(),
    ));
    assert_eq!(expected.code, ErrorCode::SecurityViolation);

    for (label, mut entries, at) in loops() {
        entries.push(tar_dir(&format!("{at}/")));
        run(Format::Tar, &tar_archive(&entries), &config()).assert_refused(label, &expected);
    }
}

#[test]
fn extract_file_or_symlink_over_a_looping_symlink_is_skipped_as_a_duplicate() {
    for (label, entries, at) in loops() {
        for (kind, late) in [
            ("file", tar_file(at, b"x")),
            ("symlink", tar_symlink(at, "x")),
        ] {
            let mut entries = entries.clone();
            entries.push(late);
            let views = run(Format::Tar, &tar_archive(&entries), &config());
            let label = format!("{label}, then {kind}");
            views.assert_accepted(&label);
            for report in [&views.extract, &views.atomic, &views.sink] {
                assert_eq!(
                    report.as_ref().unwrap().skipped.count(SkipKind::Duplicate),
                    1,
                    "{label}"
                );
            }
        }
    }
}

#[test]
fn extract_entry_through_a_self_looping_symlink_is_a_symlink_parent_refusal() {
    let bytes = tar_archive(&[tar_symlink("m", "m"), tar_file("m/x", b"x")]);
    let views = run(Format::Tar, &bytes, &config());
    views.assert_refused(
        "m/x",
        &Refusal {
            code: ErrorCode::SecurityViolation,
            sub_code: Some("EXISTING_SYMLINK"),
            io_kind: None,
        },
    );
    let error = views.extract.as_ref().unwrap_err();
    assert_matches!(
        cause(error),
        ArchiveError::SecurityViolation {
            kind: Violation::SymlinkParent { entry, parent, .. },
            ..
        } if &**entry == "m/x" && &**parent == "m",
        "{error}"
    );
}
