//! Acceptance contract of #1439 (022 FR-011, 002 FR-054): an entry that
//! selection, the allowlist, stripping or flattening keeps from being written
//! at its original path is still judged by the parents of that path, against
//! the destination as it stands.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZeroU64;
use std::num::NonZeroUsize;
use std::os::unix::fs::symlink;

use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use exarch_core::extract_archive;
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
use sink_support::zip_archive;
use sink_support::zip_file;
use tempfile::TempDir;

fn excluding(name: &str) -> SecurityConfig {
    config().with_selection(
        EntrySelection::default()
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, name).unwrap()),
    )
}

fn flattening() -> SecurityConfig {
    config().with_selection(EntrySelection::default().with_flatten(true))
}

fn stripping_one() -> SecurityConfig {
    let one = StripComponents::new(NonZeroU64::MIN, NonZeroUsize::MAX).unwrap();
    config().with_selection(EntrySelection::default().with_strip(Some(one)))
}

/// The refusal a written path gets for the same archive.
fn written(format: Format, bytes: &[u8]) -> Refusal {
    refusal(cause(&run(format, bytes, &config()).extract.unwrap_err()))
}

#[test]
fn extract_excluded_entry_below_an_earlier_file_is_refused_like_a_selected_one() {
    let tar =
        |names: &[&str]| tar_archive(&names.iter().map(|n| tar_file(n, b"x")).collect::<Vec<_>>());
    let zip = |names: &[&str]| zip_archive(names.iter().map(|n| zip_file(n, b"x")).collect());
    for (label, format, bytes, excluded) in [
        ("tar child", Format::Tar, tar(&["d", "d/a"]), "a"),
        ("tar deep", Format::Tar, tar(&["d", "d/e/b"]), "b"),
        ("zip deep", Format::Zip, zip(&["d", "d/e/b"]), "b"),
        (
            "tar directory",
            Format::Tar,
            tar_archive(&[tar_file("d", b"x"), tar_dir("d/a/")]),
            "a",
        ),
    ] {
        let expected = written(format, &bytes);
        run(format, &bytes, &excluding(excluded)).assert_refused(label, &expected);
    }
}

#[test]
fn extract_allowlist_skipped_entry_below_an_earlier_file_is_refused() {
    let bytes = tar_archive(&[tar_file("d.txt", b"x"), tar_file("d.txt/a.bin", b"x")]);
    let expected = written(Format::Tar, &bytes);
    let allowed = config().try_add_allowed_extension("txt").unwrap();
    run(Format::Tar, &bytes, &allowed).assert_refused("allowlist", &expected);
}

#[test]
fn extract_flattened_entry_below_an_earlier_file_is_refused() {
    let bytes = tar_archive(&[tar_file("d", b"x"), tar_file("d/b", b"x")]);
    let expected = written(Format::Tar, &bytes);
    run(Format::Tar, &bytes, &flattening()).assert_refused("flatten", &expected);
}

#[test]
fn extract_stripped_entry_below_a_landed_file_or_dangling_symlink_is_refused() {
    for (label, first) in [
        ("file", tar_file("top/d", b"x")),
        ("dangling symlink", tar_symlink("top/d", "missing")),
    ] {
        let bytes = tar_archive(&[first, tar_file("d/x", b"x")]);
        let views = run(Format::Tar, &bytes, &stripping_one());
        for (view, outcome) in [
            ("extract", &views.extract),
            ("atomic", &views.atomic),
            ("sink", &views.sink),
        ] {
            assert!(outcome.is_err(), "{label}: {view}: {outcome:?}");
        }
        assert!(!views.verify.is_empty(), "{label}: verify passes");
        assert!(views.list_refused, "{label}: list accepts");
    }
}

#[test]
fn extract_excluded_entry_below_a_destination_file_or_dangling_symlink_is_refused() {
    for dangling in [false, true] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, tar_archive(&[tar_file("d/a", b"x")])).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        if dangling {
            symlink("missing", out.join("d")).unwrap();
        } else {
            std::fs::write(out.join("d"), b"keep").unwrap();
        }

        let written = extract_archive(&archive, &out, &config()).unwrap_err();
        let skipped = extract_archive(&archive, &out, &excluding("a"));

        let error = skipped.expect_err("an excluded entry below an occupant is refused");
        assert_eq!(
            refusal(cause(&error)),
            refusal(cause(&written)),
            "dangling={dangling}: {error}"
        );
    }
}

/// Pins the known NFR-002 gap recorded as a limitation: the parent `a/d` was
/// written at its landing `d`, so nothing stands at `a/d`.
#[test]
fn extract_flattened_entry_below_a_file_that_landed_elsewhere_is_accepted() {
    let bytes = tar_archive(&[tar_file("a/d", b"x"), tar_file("a/d/b", b"y")]);
    run(Format::Tar, &bytes, &flattening()).assert_accepted("a/d/b");
}
