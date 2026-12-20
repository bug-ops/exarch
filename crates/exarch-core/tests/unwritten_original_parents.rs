//! Acceptance contract of #1439 (022 FR-011, 002 FR-054): an entry that
//! selection or the allowlist keeps from being written, or that stripping or
//! flattening renames, is judged by the parents of the landing it has or would
//! have, against the destination as it stands. Parents that the rewrite removes
//! are not judged.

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
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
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
fn extract_flattened_entry_below_a_file_it_no_longer_lands_under_is_accepted() {
    for first in ["d", "a/d"] {
        let second = format!("{first}/b");
        let bytes = tar_archive(&[tar_file(first, b"x"), tar_file(&second, b"y")]);
        run(Format::Tar, &bytes, &flattening()).assert_accepted(first);
    }
}

#[test]
fn extract_stripped_entry_is_not_judged_by_the_parents_stripping_removes() {
    for (label, first) in [
        ("file", tar_file("top/d", b"x")),
        ("dangling symlink", tar_symlink("top/d", "missing")),
    ] {
        let bytes = tar_archive(&[first, tar_file("d/x", b"x")]);
        run(Format::Tar, &bytes, &stripping_one()).assert_accepted(label);
    }
}

#[test]
fn extract_skipped_entry_is_refused_by_the_parents_of_its_would_be_landing() {
    for (label, first) in [
        ("file", tar_file("x/d", b"x")),
        ("dangling symlink", tar_symlink("x/d", "missing")),
    ] {
        let bytes = tar_archive(&[first, tar_file("y/d/a", b"x")]);
        let written = run(Format::Tar, &bytes, &stripping_one());
        let expected = refusal(cause(&written.extract.unwrap_err()));
        let skipping = stripping_one()
            .selection
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, "a").unwrap());
        run(Format::Tar, &bytes, &config().with_selection(skipping))
            .assert_refused(label, &expected);
    }
}

/// `tool/tool` beside a sibling: the binary lands where the removed directory
/// was named.
fn tool_archive(version: &[u8], binary_first: bool) -> Vec<u8> {
    let mut members = [
        tar_file("tool/tool", version),
        tar_file("tool/LICENSE", version),
    ];
    if !binary_first {
        members.reverse();
    }
    let mut all = vec![tar_dir("tool/")];
    all.extend(members);
    tar_archive(&all)
}

#[test]
fn extract_tool_named_like_its_directory_installs_and_upgrades() {
    for (rewrite, rewriting) in [("strip", stripping_one()), ("flatten", flattening())] {
        for binary_first in [true, false] {
            let label = format!("{rewrite}, binary first: {binary_first}");
            let dir = TempDir::new().unwrap();
            let out = dir.path().join("out");
            for (version, existing) in [
                (b"v1".as_slice(), ExistingFiles::Refuse),
                (b"v2".as_slice(), ExistingFiles::Overwrite),
            ] {
                let bytes = tool_archive(version, binary_first);
                run(Format::Tar, &bytes, &rewriting).assert_accepted(&label);

                let archive = dir.path().join("a.tar");
                std::fs::write(&archive, &bytes).unwrap();
                ExtractRequest::new(&rewriting)
                    .with_options(ExtractionOptions::default().with_existing_files(existing))
                    .extract(&archive, &out)
                    .unwrap_or_else(|e| panic!("{label}: {e}"));
                for name in ["tool", "LICENSE"] {
                    assert_eq!(std::fs::read(out.join(name)).unwrap(), version, "{label}");
                }
            }
        }
    }
}

#[test]
fn extract_unselected_sibling_of_an_installed_tool_is_not_refused() {
    let bytes = tar_archive(&[
        tar_file("tool/tool", b"x"),
        tar_file("tool/LICENSE", b"x"),
        tar_file("tool/README", b"x"),
    ]);
    for (rewrite, rewriting) in [("strip", stripping_one()), ("flatten", flattening())] {
        let readme = EntryPattern::parse_for(ConfigSetting::EntryInclude, "tool/README").unwrap();
        let selecting = rewriting.selection.with_include(readme);
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, &bytes).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("tool"), b"installed").unwrap();

        extract_archive(&archive, &out, &config().with_selection(selecting))
            .unwrap_or_else(|e| panic!("{rewrite}: {e}"));
        assert_eq!(
            std::fs::read(out.join("README")).unwrap(),
            b"x",
            "{rewrite}"
        );
    }
}

#[test]
fn extract_skipped_entry_is_judged_against_the_destination_at_its_would_be_landing() {
    for (label, rewriting, name, refused) in [
        ("strip, landing below", stripping_one(), "x/d/a", true),
        ("strip, original below", stripping_one(), "d/a", false),
        ("flatten, original below", flattening(), "d/a", false),
    ] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, tar_archive(&[tar_file(name, b"x")])).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("d"), b"keep").unwrap();
        let exclude = EntryPattern::parse_for(ConfigSetting::EntryExclude, "a").unwrap();
        let selecting = rewriting.selection.with_exclude(exclude);

        let outcome = extract_archive(&archive, &out, &config().with_selection(selecting));

        assert_eq!(outcome.is_err(), refused, "{label}: {outcome:?}");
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

/// Judging only landings does not relax the name checks on the original path.
#[test]
fn extract_rewriting_still_refuses_an_unsafe_original_name() {
    for name in ["../x/a", "top/../a", "/top/../a"] {
        let bytes = zip_archive(vec![zip_file("keep/k", b"x"), zip_file(name, b"x")]);
        for (rewrite, rewriting) in [("strip", stripping_one()), ("flatten", flattening())] {
            let exclude = EntryPattern::parse_for(ConfigSetting::EntryExclude, "a").unwrap();
            let excluded =
                config().with_selection(rewriting.selection.clone().with_exclude(exclude));
            for (label, selection) in [("selected", rewriting), ("excluded", excluded)] {
                let views = run(Format::Zip, &bytes, &selection);
                assert!(
                    views.extract.is_err() && views.sink.is_err() && views.list_refused,
                    "{name} {rewrite} {label}: {:?}",
                    views.extract
                );
                assert!(!views.verify.is_empty(), "{name} {rewrite} {label}");
            }
        }
    }
}
