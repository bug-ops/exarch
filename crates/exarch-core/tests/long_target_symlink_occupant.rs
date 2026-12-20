//! A symlink whose target the host cannot look up (a component past the name
//! limit) leads nowhere, like a dangling one: an entry below it or a directory
//! over it is the same `EXISTING_SYMLINK` refusal in extract, the sinks and
//! `verify`, not an I/O error from the lookup.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use link_views::Format;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::refusal;
use link_views::run;
use link_views::tar_long_link;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;

fn existing_symlink() -> Refusal {
    Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("EXISTING_SYMLINK"),
        io_kind: None,
    }
}

#[test]
fn entries_over_or_below_a_symlink_with_an_unlookable_target_are_refused_alike() {
    let target = "n".repeat(300);
    for (label, last) in [
        ("directory over it", tar_dir("a/y/d")),
        ("file below it", tar_file("a/y/d/x", b"x")),
    ] {
        let bytes = tar_archive(&[
            tar_long_link(tar::EntryType::Symlink, "a/y/d", &target),
            last,
        ]);

        let views = run(Format::Tar, &bytes, &config());

        for (view, outcome) in [
            ("extract", &views.extract),
            ("atomic", &views.atomic),
            ("sink", &views.sink),
        ] {
            let error = outcome.as_ref().unwrap_err();
            assert_eq!(
                refusal(cause(error)),
                existing_symlink(),
                "{label}: {view}: {error}"
            );
        }
        assert_eq!(views.verify.first(), Some(&existing_symlink()), "{label}");
    }
}

#[test]
fn a_pre_existing_destination_symlink_with_an_unlookable_target_is_refused_under_every_policy() {
    use exarch_core::ExistingFiles;
    use exarch_core::ExtractRequest;
    use exarch_core::ExtractionOptions;

    let target = "n".repeat(300);
    for policy in [
        ExistingFiles::Skip,
        ExistingFiles::Refuse,
        ExistingFiles::Overwrite,
    ] {
        for (label, entry) in [
            ("directory over it", tar_dir("a/y/d")),
            ("file below it", tar_file("a/y/d/x", b"x")),
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let archive = dir.path().join("a.tar");
            std::fs::write(&archive, tar_archive(&[entry])).unwrap();
            let out = dir.path().join("out");
            std::fs::create_dir_all(out.join("a/y")).unwrap();
            std::os::unix::fs::symlink(&target, out.join("a/y/d")).unwrap();

            let error = ExtractRequest::new(&config())
                .with_options(ExtractionOptions::default().with_existing_files(policy))
                .extract(&archive, &out)
                .unwrap_err();

            assert_eq!(
                refusal(cause(&error)),
                existing_symlink(),
                "{policy:?} {label}: {error}"
            );
        }
    }
}

#[test]
fn an_archive_symlink_with_an_unlookable_target_is_refused_under_every_policy() {
    use exarch_core::ExistingFiles;
    use exarch_core::ExtractRequest;
    use exarch_core::ExtractionOptions;

    let target = "n".repeat(300);
    for policy in [
        ExistingFiles::Skip,
        ExistingFiles::Refuse,
        ExistingFiles::Overwrite,
    ] {
        for (label, last) in [
            ("directory over it", tar_dir("a/y/d")),
            ("file below it", tar_file("a/y/d/x", b"x")),
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let archive = dir.path().join("a.tar");
            let bytes = tar_archive(&[
                tar_long_link(tar::EntryType::Symlink, "a/y/d", &target),
                last,
            ]);
            std::fs::write(&archive, bytes).unwrap();

            let error = ExtractRequest::new(&config())
                .with_options(ExtractionOptions::default().with_existing_files(policy))
                .extract(&archive, dir.path().join("out"))
                .unwrap_err();

            assert_eq!(
                refusal(cause(&error)),
                existing_symlink(),
                "{policy:?} {label}: {error}"
            );
        }
    }
}
