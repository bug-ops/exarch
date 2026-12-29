//! #1556: a hardlink whose target the run left out, by the extension allowlist
//! or the selection, is refused as that, on every surface, and not as an
//! archive missing its target.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::PathRewrite;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use std::num::NonZeroU64;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use link_views::Format;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::refusal;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_dir;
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
fn a_link_to_an_allowlist_skipped_file_is_refused_alike_everywhere() {
    let bytes = tar_archive(&[tar_file("f", b"data"), tar_hardlink("h.txt", "f")]);

    let views = run(Format::Tar, &bytes, &txt_only());

    views.assert_refused("skipped target", &LEFT_OUT);
    let error = views.extract.as_ref().unwrap_err();
    assert!(error.to_string().contains("extension"), "{error}");
}

/// What already stands at the left-out place does not change the reason
/// (#1619).
#[test]
fn an_occupant_at_a_left_out_target_does_not_change_the_reason() {
    let bytes = tar_archive(&[tar_file("f", b"data"), tar_hardlink("h.txt", "f")]);
    let excluded = config().try_add_exclude("f").unwrap();
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, &bytes).unwrap();
    for (name, config, why) in [
        ("skipped", txt_only(), "extension"),
        ("excluded", excluded, "selection"),
    ] {
        for occupant_is_dir in [false, true] {
            let out = dir.path().join(format!("{name}-{occupant_is_dir}"));
            std::fs::create_dir(&out).unwrap();
            if occupant_is_dir {
                std::fs::create_dir(out.join("f")).unwrap();
            } else {
                std::fs::write(out.join("f"), b"mine").unwrap();
            }

            let error = ExtractRequest::new(&config)
                .extract(&archive, &out)
                .unwrap_err();

            assert_eq!(refusal(cause(&error)), LEFT_OUT, "{why}: {error}");
            assert!(error.to_string().contains(why), "{error}");
            assert!(!out.join("h.txt").exists(), "{why}");
        }
    }
}

/// Every view refuses the archive for a left-out target, naming `why`.
#[track_caller]
fn assert_left_out(entries: &[Vec<u8>], config: &SecurityConfig, why: &str) {
    let views = run(Format::Tar, &tar_archive(entries), config);

    views.assert_refused(why, &LEFT_OUT);
    let error = views.extract.as_ref().unwrap_err();
    assert!(error.to_string().contains(why), "{error}");
}

/// A stripped hardlink or directory the selection leaves out is named as such,
/// like a file (#1632).
#[test]
fn a_stripped_unselected_hardlink_or_directory_names_the_selection() {
    let hardlink = [
        tar_file("x/f", b"data"),
        tar_hardlink("a/d/h1", "x/f"),
        tar_hardlink("b/h2", "b/d/h1"),
    ];
    let directory = [
        tar_dir("a/d/"),
        tar_file("x/f", b"data"),
        tar_hardlink("b/h2", "b/d"),
    ];

    for (entries, excluded) in [(hardlink, "a/d/h1"), (directory, "a/d")] {
        let strip = StripComponents::new(NonZeroU64::MIN, config().max_path_depth).unwrap();
        let config = config()
            .with_selection(EntrySelection::default().with_rewrite(PathRewrite::Strip(strip)))
            .try_add_exclude(excluded)
            .unwrap();

        assert_left_out(&entries, &config, "selection");
    }
}

/// An unselected directory landing where the allowlist skipped the target does
/// not hide the allowlist.
#[test]
fn the_allowlist_is_named_over_an_unselected_entry_at_the_same_landing() {
    let entries = [
        tar_dir("a/x/"),
        tar_file("b/x", b"data"),
        tar_hardlink("c/h.txt", "b/x"),
    ];
    let strip = StripComponents::new(NonZeroU64::MIN, config().max_path_depth).unwrap();
    let config = txt_only()
        .with_selection(EntrySelection::default().with_rewrite(PathRewrite::Strip(strip)))
        .try_add_exclude("a/x")
        .unwrap();

    assert_left_out(&entries, &config, "extension");
}

/// Extraction on a host without symlinks refuses the archive link first.
#[cfg(unix)]
mod through_archive_links {
    use super::*;
    use sink_support::tar_symlink;

    /// A hardlink, symlink or directory left out behind an archive link is
    /// named for the selection, like a file (#1632).
    #[test]
    fn a_link_through_a_symlink_to_an_unselected_link_or_directory_names_the_selection() {
        for (left_out, excluded) in [
            (tar_hardlink("d/h1", "d/f"), "d/h1"),
            (tar_symlink("d/l", "f"), "d/l"),
            (tar_dir("d/sub/"), "d/sub"),
        ] {
            let target = excluded.replacen('d', "s", 1);
            let entries = [
                tar_dir("d/"),
                tar_file("d/f", b"data"),
                left_out,
                tar_symlink("s", "d"),
                tar_hardlink("h2", &target),
            ];
            let config = config().try_add_exclude(excluded).unwrap();

            assert_left_out(&entries, &config, "selection");
        }
    }

    /// The selection is named for a target it leaves out behind an archive link
    /// (#1619).
    #[test]
    fn a_link_through_a_symlink_to_an_unselected_file_names_the_selection() {
        let entries = [
            tar_dir("d/"),
            tar_file("d/f.txt", b"data"),
            tar_symlink("s", "d"),
            tar_hardlink("h.txt", "s/f.txt"),
        ];
        let config = config().try_add_exclude("d/f.txt").unwrap();

        assert_left_out(&entries, &config, "selection");
    }

    /// A target skipped under one spelling of an archive link is found under
    /// the other (#1619).
    #[test]
    fn a_link_to_a_file_skipped_behind_a_symlink_names_the_allowlist() {
        let entries = [
            tar_dir("d/"),
            tar_symlink("s", "d"),
            tar_file("s/f", b"data"),
            tar_hardlink("h.txt", "d/f"),
        ];

        assert_left_out(&entries, &txt_only(), "extension");
    }

    /// A file left out under an archive link's own spelling is found by the
    /// real place of a target (#1619).
    #[test]
    fn a_link_to_a_file_unselected_behind_a_symlink_names_the_selection() {
        let entries = [
            tar_file("a/b", b"data"),
            tar_symlink("a", "c"),
            tar_dir("c/"),
            tar_hardlink("b", "c/b"),
        ];
        let config = config().try_add_exclude("a/b").unwrap();

        assert_left_out(&entries, &config, "selection");
    }
}
