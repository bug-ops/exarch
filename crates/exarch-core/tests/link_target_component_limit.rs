//! Acceptance contract of #1433: a symlink target component past the host
//! limit is one `Io` refusal in every view, and only where the component is
//! looked up: below a missing name it is never looked up.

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
use link_views::tar_long_link;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_symlink;

const fn name_too_long() -> Refusal {
    Refusal {
        code: ErrorCode::IoError,
        sub_code: None,
        io_kind: Some(std::io::ErrorKind::InvalidFilename),
    }
}

fn link(target: &str) -> Vec<u8> {
    tar_long_link(tar::EntryType::Symlink, "l", target)
}

#[test]
fn verify_symlink_target_component_past_the_limit_is_refused() {
    for len in [256, 300] {
        let bytes = tar_archive(&[link(&"n".repeat(len))]);
        run(Format::Tar, &bytes, &config()).assert_refused(&format!("{len}"), &name_too_long());
    }
}

#[test]
fn verify_overlong_component_after_a_hop_to_a_directory_is_refused() {
    let bytes = tar_archive(&[
        tar_dir("d/"),
        tar_symlink("s", "d"),
        link(&format!("s/{}", "n".repeat(300))),
    ]);
    run(Format::Tar, &bytes, &config()).assert_refused("s/<300>", &name_too_long());
}

#[test]
fn verify_overlong_component_below_a_missing_name_is_accepted() {
    let long = "n".repeat(300);
    for (label, entries) in [
        ("a/<300>, a missing", vec![link(&format!("a/{long}"))]),
        (
            "s/<300>, s dangling",
            vec![tar_symlink("s", "missing"), link(&format!("s/{long}"))],
        ),
    ] {
        run(Format::Tar, &tar_archive(&entries), &config()).assert_accepted(label);
    }
}

/// Guard: the limit itself is accepted.
#[test]
fn verify_symlink_target_component_at_the_limit_is_accepted() {
    let bytes = tar_archive(&[link(&"n".repeat(255))]);
    run(Format::Tar, &bytes, &config()).assert_accepted("255");
}
