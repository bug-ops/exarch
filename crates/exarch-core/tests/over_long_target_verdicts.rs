//! Acceptance contract of #1450: a link target past a host limit is one
//! `Io` refusal (`InvalidFilename`) with the same verdict in every view, and
//! only where the limit is hit: a component is refused when resolution looks it
//! up, the total length always, a stored ZIP target past the read cap always
//! unless the entry is left out of the extraction (it is then never read).

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::SecurityConfig;
use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use link_views::tar_long_link;
use refusal_support::list_refusal;
use sink_support::tar_archive;
use sink_support::zip_archive;
use sink_support::zip_file;
use sink_support::zip_symlink;

const fn name_too_long() -> Refusal {
    Refusal {
        code: ErrorCode::IoError,
        sub_code: None,
        io_kind: Some(std::io::ErrorKind::InvalidFilename),
    }
}

/// A target far past every host's symlink limit, in components that are each
/// within the name limit.
fn long_total() -> String {
    vec!["p".repeat(200); 25].join("/")
}

#[test]
fn symlink_target_total_past_the_host_limit_is_one_io_refusal_in_every_view() {
    let bytes = tar_archive(&[tar_long_link(tar::EntryType::Symlink, "l", &long_total())]);

    let views = run(Format::Tar, &bytes, &config());

    views.assert_refused("total", &name_too_long());
    assert_eq!(
        list_refusal(&views.dir.path().join("a.tar"), &config()),
        Some(name_too_long())
    );
}

#[test]
fn symlink_target_component_looked_up_is_refused_by_strict_list_after_the_link_policy() {
    let looked_up = tar_archive(&[tar_long_link(
        tar::EntryType::Symlink,
        "l",
        &"p".repeat(300),
    )]);
    let below_missing = tar_archive(&[tar_long_link(
        tar::EntryType::Symlink,
        "l",
        &format!("missing/{}", "p".repeat(300)),
    )]);

    let views = run(Format::Tar, &looked_up, &config());
    let archive = views.dir.path().join("a.tar");

    views.assert_refused("comp", &name_too_long());
    let link_policy = Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("LINK_POLICY"),
        io_kind: None,
    };
    for (label, config, expected) in [
        ("default", SecurityConfig::default(), link_policy),
        ("links allowed", config(), name_too_long()),
    ] {
        assert_eq!(list_refusal(&archive, &config), Some(expected), "{label}");
    }
    run(Format::Tar, &below_missing, &config()).assert_accepted("below a missing name");
}

#[test]
fn zip_stored_symlink_target_past_the_read_cap_is_one_io_refusal_in_every_view() {
    let bytes = zip_archive(vec![zip_symlink("l", &"p".repeat(100_000))]);

    let views = run(Format::Zip, &bytes, &config());

    views.assert_refused("zip target", &name_too_long());
    assert_eq!(
        list_refusal(&views.dir.path().join("a.zip"), &config()),
        Some(name_too_long())
    );
}

#[test]
fn zip_stored_symlink_target_past_the_read_cap_is_never_read_when_the_entry_is_left_out() {
    let bytes = zip_archive(vec![
        zip_file("f", b"x"),
        zip_symlink("l", &"p".repeat(100_000)),
    ]);
    let config = config().with_selection(
        EntrySelection::default()
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, "l").unwrap()),
    );

    run(Format::Zip, &bytes, &config).assert_accepted("left out");
}
