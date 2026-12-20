//! A skipped entry below a parent the host cannot hold or search is accepted:
//! nothing is written there.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::expect_used, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;

use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::SecurityConfig;
use exarch_core::extract_archive;
use link_views::Format;
use link_views::config;
use link_views::run;
use sink_support::zip_archive;
use sink_support::zip_file;
use tempfile::TempDir;

fn excluding_skipped() -> SecurityConfig {
    config().with_selection(EntrySelection::default().with_exclude(
        EntryPattern::parse_for(ConfigSetting::EntryExclude, "*.skip").expect("pattern"),
    ))
}

fn allowing_txt() -> SecurityConfig {
    config().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("txt").expect("extension")])
            .expect("filter"),
    )
}

/// Names beyond the header field are written as GNU long names.
fn tar_of(names: &[&str]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for name in names {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, &b"x"[..])
            .expect("entry");
    }
    builder.into_inner().expect("archive")
}

#[test]
fn a_skipped_entry_below_an_over_long_parent_is_accepted() {
    let long = "a".repeat(300);
    for parent in [long.clone(), format!("d/{long}"), format!("{long}/d")] {
        let name = format!("{parent}/f.skip");
        for (format, bytes) in [
            (Format::Tar, tar_of(&["d/keep.txt", &name])),
            (
                Format::Zip,
                zip_archive(vec![zip_file("d/keep.txt", b"x"), zip_file(&name, b"x")]),
            ),
        ] {
            for (label, config) in [
                ("excluded", excluding_skipped()),
                ("extension", allowing_txt()),
            ] {
                let label = format!("{label} {format:?} {} bytes", name.len());
                run(format, &bytes, &config).assert_accepted(&label);
            }
        }
    }
}

#[test]
fn a_skipped_entry_is_not_measured_below_a_destination_symlink() {
    let temp = TempDir::new().expect("tempdir");
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("d")).expect("destination");
    symlink("d", out.join("l")).expect("symlink");
    let name = format!("l/{}f.skip", format!("{}/", "a".repeat(200)).repeat(30));
    let archive = temp.path().join("a.zip");
    std::fs::write(&archive, zip_archive(vec![zip_file(&name, b"x")])).expect("archive");

    for config in [excluding_skipped(), allowing_txt()] {
        extract_archive(&archive, &out, &config).expect("skipped entry");
    }
}

#[test]
fn a_skipped_entry_below_an_unreadable_destination_directory_is_accepted() {
    let temp = TempDir::new().expect("tempdir");
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("d")).expect("destination");
    let archive = temp.path().join("a.zip");
    std::fs::write(&archive, zip_archive(vec![zip_file("d/e/f.skip", b"x")])).expect("archive");
    let locked = Permissions::from_mode(0o000);
    std::fs::set_permissions(out.join("d"), locked).expect("lock");

    // Without symlinks, so the vet alone looks below the directory.
    let outcomes = [
        excluding_skipped().with_allow_symlinks(false),
        allowing_txt().with_allow_symlinks(false),
    ]
    .map(|config| extract_archive(&archive, &out, &config));

    std::fs::set_permissions(out.join("d"), Permissions::from_mode(0o755)).expect("unlock");
    for outcome in outcomes {
        outcome.expect("skipped entry");
    }
}
