//! #1556: a hardlink whose target the extension allowlist left out is refused
//! as that, on every surface, and not as an archive missing its target.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use exarch_core::ErrorCode;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::SecurityConfig;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;

const LEFT_OUT: Refusal = Refusal {
    code: ErrorCode::SecurityViolation,
    sub_code: Some("LINK_TARGET"),
    io_kind: None,
};

fn txt_only() -> SecurityConfig {
    let filter = ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap();
    config().with_allowed_extensions(filter)
}

#[test]
fn a_skipped_file_and_an_absent_target_stay_distinct() {
    let absent = tar_archive(&[tar_file("f", b"data"), tar_hardlink("h.txt", "gone")]);
    let views = run(Format::Tar, &absent, &txt_only());
    let error = views.extract.as_ref().unwrap_err();
    assert_eq!(
        link_views::refusal(link_views::cause(error)).code,
        ErrorCode::InvalidArchive,
        "{error}"
    );

    // A skipped file does not turn its parent into an archive directory.
    let parent = tar_archive(&[tar_file("d/f", b"data"), tar_hardlink("h.txt", "d")]);
    let views = run(Format::Tar, &parent, &txt_only());
    let error = views.extract.as_ref().unwrap_err();
    assert!(!error.to_string().contains("extension"), "{error}");

    // The same name under the folding rule of the host is the skipped file.
    let skipped = tar_archive(&[tar_file("d/f", b"data"), tar_hardlink("h.txt", "d/f")]);
    let views = run(Format::Tar, &skipped, &txt_only());
    views.assert_refused("nested skipped target", &LEFT_OUT);
    let error = views.extract.as_ref().unwrap_err();
    assert!(error.to_string().contains("extension"), "{error}");
}
