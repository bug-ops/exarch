//! Acceptance contract of #1434 and of the hardlink half of #1443: a hardlink
//! whose target cannot be resolved gets one classification in every view.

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
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;

const fn link_target() -> Refusal {
    Refusal {
        code: ErrorCode::InvalidArchive,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    }
}

const fn name_too_long() -> Refusal {
    Refusal {
        code: ErrorCode::IoError,
        sub_code: None,
        io_kind: Some(std::io::ErrorKind::InvalidFilename),
    }
}

#[test]
fn verify_hardlink_target_past_the_host_path_limit_is_an_io_refusal() {
    // 25 components of 200 bytes are past the limit of every Unix host.
    let target = vec!["p".repeat(200); 25].join("/");
    let bytes = tar_archive(&[tar_long_link(tar::EntryType::Link, "h", &target)]);
    run(Format::Tar, &bytes, &config()).assert_refused("hllong", &name_too_long());
}

#[test]
fn verify_hardlink_target_with_an_overlong_component_is_an_io_refusal() {
    let target = "p".repeat(300);
    let bytes = tar_archive(&[tar_long_link(tar::EntryType::Link, "h", &target)]);
    run(Format::Tar, &bytes, &config()).assert_refused("hlcomp", &name_too_long());
}

#[test]
fn extract_hardlink_target_below_a_file_is_a_missing_target() {
    for target in ["f/x", "f/g/x"] {
        let bytes = tar_archive(&[tar_file("f", b"x"), tar_hardlink("h", target)]);
        let views = run(Format::Tar, &bytes, &config());
        views.assert_refused(target, &link_target());
        let message = views.extract.as_ref().unwrap_err().to_string();
        assert!(
            !message.contains("refusing to create f/"),
            "the target is not an entry being created: {message}"
        );
    }
}

#[test]
fn extract_hardlink_through_a_dangling_chain_is_a_missing_target() {
    let bytes = tar_archive(&[tar_symlink("a", "b"), tar_hardlink("h", "a/x")]);
    run(Format::Tar, &bytes, &config()).assert_refused("dangling chain", &link_target());
}

#[test]
fn extract_hardlink_through_a_chain_filled_later_is_accepted() {
    let bytes = tar_archive(&[
        tar_symlink("a", "b"),
        tar_hardlink("h", "a/x"),
        tar_dir("b/"),
        tar_file("b/x", b"payload"),
    ]);
    let views = run(Format::Tar, &bytes, &config());
    views.assert_accepted("filled chain");
    for out in ["out", "atomic"] {
        assert_eq!(
            std::fs::read(views.dir.path().join(out).join("h")).unwrap(),
            b"payload",
            "{out}"
        );
    }
}
