//! Holdout cases of #1510, #1459 and #1479.

#![cfg(unix)]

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
use link_views::Refusal;
use link_views::config;
use link_views::run;
use link_views::tar_long_link;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use sink_support::zip_archive;
use sink_support::zip_file;
use sink_support::zip_symlink;

const UNRESOLVABLE: Refusal = Refusal {
    code: ErrorCode::SecurityViolation,
    sub_code: Some("LINK_TARGET"),
    io_kind: None,
};

/// #1510: a long target that is also deep through `..` pairs.
#[test]
fn symlink_target_of_dot_dot_pairs_past_depth_and_length_is_name_too_long() {
    let name_too_long = Refusal {
        code: ErrorCode::IoError,
        sub_code: None,
        io_kind: Some(std::io::ErrorKind::InvalidFilename),
    };
    let tar = tar_archive(&[tar_long_link(
        tar::EntryType::Symlink,
        "l",
        &"t/../".repeat(900),
    )]);
    run(Format::Tar, &tar, &config()).assert_refused("tar", &name_too_long);
}

/// #1459: the remaining symlink shapes, in TAR and ZIP.
#[test]
fn symlink_chain_that_loses_its_way_is_unresolvable() {
    let dangling = tar_archive(&[tar_symlink("s", "x"), tar_symlink("l", "s/..")]);
    run(Format::Tar, &dangling, &config()).assert_refused("dangling then ..", &UNRESOLVABLE);
    let chain = tar_archive(&[tar_symlink("s", "m/x"), tar_symlink("l", "s/../../e")]);
    run(Format::Tar, &chain, &config()).assert_refused("chain", &UNRESOLVABLE);
    let zip = zip_archive(vec![zip_file("f", b"x"), zip_symlink("l", "f/..")]);
    run(Format::Zip, &zip, &config()).assert_refused("zip", &UNRESOLVABLE);
}

/// #1479: a target that goes through a symlink of the archive.
#[test]
fn dot_dot_hardlink_target_through_a_link_follows_the_selection() {
    let bytes = tar_archive(&[
        tar_dir("d/"),
        tar_file("d/c", b"x"),
        tar_symlink("s", "d"),
        tar_hardlink("x", "s/../d/c"),
    ]);
    let pattern = |setting, text| EntryPattern::parse_for(setting, text).unwrap();
    let included: SecurityConfig = config().with_selection(
        EntrySelection::default().with_include(pattern(ConfigSetting::EntryInclude, "*")),
    );
    run(Format::Tar, &bytes, &included).assert_accepted("include *");
    let excluded = config().with_selection(
        EntrySelection::default().with_exclude(pattern(ConfigSetting::EntryExclude, "d/c")),
    );
    run(Format::Tar, &bytes, &excluded).assert_refused("exclude d/c", &UNRESOLVABLE);
}
