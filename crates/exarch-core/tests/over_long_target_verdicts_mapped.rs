//! A TAR hardlink target over a host limit is judged as the selection maps it
//! (#1518): each way of mapping it gives one verdict in every view, and the
//! targets kept for that judgement share one budget.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
mod long_hardlink;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod refusal_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use link_views::Format;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::refusal;
use link_views::run;
use long_hardlink::archive;
use long_hardlink::included;
use long_hardlink::stripped;
use refusal_support::list_refusal;
use tempfile::TempDir;

/// A target far past every host's path limit.
fn long_total() -> String {
    vec!["p".repeat(200); 25].join("/")
}

/// Components a strip of 6 removes, too long for any path limit together.
fn long_parent() -> String {
    vec!["x".repeat(200); 6].join("/")
}

const fn name_too_long() -> Refusal {
    Refusal {
        code: ErrorCode::IoError,
        sub_code: None,
        io_kind: Some(std::io::ErrorKind::InvalidFilename),
    }
}

const fn link_target() -> Refusal {
    Refusal {
        code: ErrorCode::SecurityViolation,
        sub_code: Some("LINK_TARGET"),
        io_kind: None,
    }
}

const fn path_traversal() -> Refusal {
    Refusal {
        code: ErrorCode::PathTraversal,
        sub_code: None,
        io_kind: None,
    }
}

struct Row {
    label: &'static str,
    bytes: Vec<u8>,
    config: SecurityConfig,
    /// `None` when every view accepts the archive.
    expected: Option<Refusal>,
    /// What a bare listing raises; it leaves the second pass to the other
    /// views.
    listed: Option<Refusal>,
}

fn rows() -> Vec<Row> {
    let parent = long_parent();
    let under_parent = format!("{parent}/f");
    let dotted = format!("x/../{}", long_total());
    let a_long = format!("a/{}", long_total());
    let out = "q/".repeat(600);
    let traversing = format!("b/../{out}");

    vec![
        Row {
            label: "unchanged",
            bytes: archive("f", "h", &long_total()),
            config: config(),
            expected: Some(name_too_long()),
            listed: Some(name_too_long()),
        },
        Row {
            label: "by landing",
            bytes: archive("f", "h", &dotted),
            config: included(&["f", "h"]),
            expected: Some(name_too_long()),
            listed: Some(name_too_long()),
        },
        Row {
            label: "mapped, still too long",
            bytes: archive("a/f", "a/h", &a_long),
            config: stripped(1),
            expected: Some(name_too_long()),
            listed: Some(name_too_long()),
        },
        Row {
            label: "mapped short",
            bytes: archive(&under_parent, &format!("{parent}/h"), &under_parent),
            config: stripped(6),
            expected: None,
            listed: None,
        },
        Row {
            label: "not extracted",
            bytes: archive("f", "h", &out),
            config: included(&["f", "h"]),
            expected: Some(link_target()),
            listed: None,
        },
        Row {
            label: "traversal",
            bytes: archive("a/f", "a/h", &traversing),
            config: stripped(1),
            expected: Some(path_traversal()),
            listed: None,
        },
    ]
}

#[test]
fn every_view_judges_an_over_long_target_as_the_selection_maps_it() {
    for row in rows() {
        let views = run(Format::Tar, &row.bytes, &row.config);
        let listed = list_refusal(&views.dir.path().join("a.tar"), &row.config);
        assert_eq!(listed, row.listed, "{}: list", row.label);

        let existing = views.dir.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        let into_existing = ExtractRequest::new(&row.config)
            .extract(views.dir.path().join("a.tar"), &existing)
            .err()
            .map(|error| refusal(cause(&error)));
        assert_eq!(into_existing, row.expected, "{}: existing", row.label);

        match &row.expected {
            None => views.assert_accepted(row.label),
            Some(expected) => views.assert_refused(row.label, expected),
        }
    }
}

/// A TAR of `f` and two hardlinks to `target`.
fn two_links(target: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "f", b"x".as_slice())
        .unwrap();
    for name in ["h1", "h2"] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        builder.append_link(&mut header, name, target).unwrap();
    }
    builder.into_inner().unwrap()
}

#[test]
fn over_long_targets_kept_for_the_selection_share_one_budget() {
    let target = "q/".repeat(3000);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.tar");
    std::fs::write(&path, two_links(&target)).unwrap();
    let selected = included(&["f", "h1", "h2"]);
    let tight = selected
        .clone()
        .with_max_tar_metadata_bytes(exarch_core::non_zero!(10_000));

    assert_eq!(list_refusal(&path, &selected), None);
    assert_eq!(list_refusal(&path, &tight), Some(name_too_long()));
}
