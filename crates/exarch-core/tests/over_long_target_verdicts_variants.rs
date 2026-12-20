//! Holdout of #1450: a component looked up after a directory hop.

#![cfg(unix)]
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use link_views::tar_long_link;
use refusal_support::list_refusal;
use sink_support::tar_archive;

const fn name_too_long() -> Refusal {
    Refusal {
        code: ErrorCode::IoError,
        sub_code: None,
        io_kind: Some(std::io::ErrorKind::InvalidFilename),
    }
}

#[test]
fn symlink_with_a_component_looked_up_after_a_directory_hop_is_refused_by_strict_list() {
    let bytes = tar_archive(&[
        sink_support::tar_dir("d/"),
        sink_support::tar_symlink("s", "d"),
        tar_long_link(
            tar::EntryType::Symlink,
            "l",
            &format!("s/{}", "p".repeat(300)),
        ),
    ]);

    let views = run(Format::Tar, &bytes, &config());

    assert_eq!(
        list_refusal(
            &views.dir.path().join("a.tar"),
            &exarch_core::SecurityConfig::default()
        ),
        Some(name_too_long())
    );
}
