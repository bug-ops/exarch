//! Acceptance contract of #1510, #1459, #1479, #1501, #1511 and #1513: a link
//! entry gets one verdict from `verify`, `list`, `extract` (in place and
//! atomic) and the in-memory sink.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
#[path = "../src/testkit/volume.rs"]
mod volume;

use std::assert_matches;
use std::num::NonZeroU64;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ExtractionReport;
use exarch_core::IssueSeverity;
use exarch_core::Limit;
use exarch_core::Malformation;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use exarch_core::list_archive;
use exarch_core::non_zero;
use exarch_core::verify_archive;
use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use link_views::tar_long_link;
use proptest::prelude::*;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

const fn refusal(code: ErrorCode, sub_code: Option<&'static str>) -> Refusal {
    Refusal {
        code,
        sub_code,
        io_kind: None,
    }
}

const UNRESOLVABLE: Refusal = refusal(ErrorCode::SecurityViolation, Some("LINK_TARGET"));
const NOT_EXTRACTED: Refusal = UNRESOLVABLE;
const BAD_TARGET: Refusal = refusal(ErrorCode::InvalidArchive, Some("LINK_TARGET"));
const SYMLINK_ESCAPE: Refusal = refusal(ErrorCode::SymlinkEscape, None);
const HARDLINK_ESCAPE: Refusal = refusal(ErrorCode::HardlinkEscape, None);
const NAME_TOO_LONG: Refusal = Refusal {
    code: ErrorCode::IoError,
    sub_code: None,
    io_kind: Some(std::io::ErrorKind::InvalidFilename),
};

/// The first issue `verify` reports, and the outcome of its security check.
fn first_issue(dir: &Path, config: &SecurityConfig) -> (IssueSeverity, String, &'static str) {
    let report = verify_archive(dir.join("a.tar"), config).unwrap();
    let issue = report.issues().first().unwrap();
    (
        issue.severity(),
        issue.message(),
        report.security_status().as_str(),
    )
}

// --- #1510 ---------------------------------------------------------------

/// Past every host's path limit and deeper than the default depth limit.
fn deep_and_long() -> String {
    "t/".repeat(2100)
}

#[test]
fn symlink_target_past_depth_and_length_is_one_name_too_long_refusal() {
    let bytes = tar_archive(&[tar_long_link(
        tar::EntryType::Symlink,
        "l",
        &deep_and_long(),
    )]);

    let views = run(Format::Tar, &bytes, &config());

    views.assert_refused("deep and long symlink", &NAME_TOO_LONG);
    let listed =
        list_archive(views.dir.path().join("a.tar"), &config()).expect_err("strict list refuses");
    assert_eq!(
        link_views::refusal(link_views::cause(&listed)),
        NAME_TOO_LONG
    );

    let hard = tar_archive(&[tar_long_link(tar::EntryType::Link, "h", &deep_and_long())]);
    run(Format::Tar, &hard, &config()).assert_refused("deep and long hardlink", &NAME_TOO_LONG);
}

// --- #1459 ---------------------------------------------------------------

#[derive(Clone, Copy)]
enum E {
    F(&'static str),
    D(&'static str),
    S(&'static str, &'static str),
    H(&'static str, &'static str),
}

fn tar_of(entries: &[E]) -> Vec<u8> {
    let members: Vec<_> = entries
        .iter()
        .map(|entry| match *entry {
            E::F(name) => tar_file(name, b"x"),
            E::D(name) => tar_dir(name),
            E::S(name, target) => tar_symlink(name, target),
            E::H(name, target) => tar_hardlink(name, target),
        })
        .collect();
    tar_archive(&members)
}

/// Every view refuses `entries` with `expected`; `verify` reports HIGH or
/// CRITICAL with `message` in it and fails the security check.
fn assert_link_refusal(
    label: &str,
    entries: &[E],
    expected: &Refusal,
    severity: IssueSeverity,
    message: &str,
) {
    let views = run(Format::Tar, &tar_of(entries), &config());
    views.assert_refused(label, expected);
    let (found, text, security) = first_issue(views.dir.path(), &config());
    assert_eq!(found, severity, "{label}: {text}");
    assert!(text.contains(message), "{label}: {text}");
    assert_eq!(security, "FAILED", "{label}");
}

#[test]
fn symlink_target_leaving_a_file_or_missing_name_is_unresolvable() {
    let shapes: [(&str, &[E]); 5] = [
        ("file then ..", &[E::F("f"), E::S("l", "f/..")]),
        (
            "link to file then ..",
            &[E::F("f"), E::S("s", "f"), E::S("l", "s/..")],
        ),
        ("missing then ..", &[E::S("l", "m/..")]),
        (
            "missing then .. then file",
            &[E::F("f"), E::S("l", "m/../f")],
        ),
        (
            "directory that comes later",
            &[E::F("f"), E::S("l", "d/../f"), E::D("d/")],
        ),
    ];
    for (label, entries) in shapes {
        assert_link_refusal(
            label,
            entries,
            &UNRESOLVABLE,
            IssueSeverity::High,
            "symlink target cannot be resolved",
        );
    }
}

#[test]
fn hardlink_target_leaving_a_file_or_missing_name_is_unresolvable() {
    for (label, target) in [
        ("file then ..", "f/.."),
        ("file then .. then file", "f/../f"),
        ("missing then ..", "m/../f"),
        ("missing twice", "m/../n/../f"),
    ] {
        assert_link_refusal(
            label,
            &[E::F("f"), E::H("h", target)],
            &UNRESOLVABLE,
            IssueSeverity::High,
            "hardlink target cannot be resolved",
        );
    }
}

/// A target that climbs above the root stays an escape, also after it lost
/// its way.
#[test]
fn link_target_climbing_above_the_root_stays_an_escape() {
    // The first row pins the change; the rest guard against overshooting it.
    assert_link_refusal(
        "lost but inside",
        &[E::F("f"), E::S("l", "f/../f")],
        &UNRESOLVABLE,
        IssueSeverity::High,
        "cannot be resolved",
    );
    let symlinks: [(&str, &[E]); 3] = [
        ("missing then above", &[E::S("l", "m/../../x")]),
        ("file then above", &[E::F("f"), E::S("l", "f/../../x")]),
        ("through .", &[E::S("d", "."), E::S("a", "d/..")]),
    ];
    for (label, entries) in symlinks {
        let views = run(Format::Tar, &tar_of(entries), &config());
        views.assert_refused(label, &SYMLINK_ESCAPE);
    }
    let hard = tar_of(&[E::F("f"), E::S("d/s", "../f"), E::H("h", "d/s/../../x")]);
    run(Format::Tar, &hard, &config()).assert_refused("hardlink through link", &HARDLINK_ESCAPE);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

    /// `..` over names that are not there, never climbing above the root, is
    /// "cannot be resolved" and never an escape.
    #[test]
    fn dot_dot_over_missing_names_inside_the_root_is_never_an_escape(
        missing in prop::collection::vec("m[0-9]", 1..4),
        tail in prop::collection::vec("t[0-9]", 0..3),
        ups in 1_usize..4,
    ) {
        let ups = ups.min(missing.len());
        let mut parts = missing;
        parts.extend(std::iter::repeat_n("..".to_owned(), ups));
        parts.extend(tail);
        let bytes = tar_archive(&[tar_symlink("l", &parts.join("/"))]);
        run(Format::Tar, &bytes, &config()).assert_refused(&parts.join("/"), &UNRESOLVABLE);
    }
}

// --- #1479 ---------------------------------------------------------------

fn selecting(include: &[&str], exclude: &[&str]) -> SecurityConfig {
    let mut selection = EntrySelection::default();
    for pattern in include {
        selection = selection
            .with_include(EntryPattern::parse_for(ConfigSetting::EntryInclude, pattern).unwrap());
    }
    for pattern in exclude {
        selection = selection
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, pattern).unwrap());
    }
    config().with_selection(selection)
}

fn dot_dot_hardlink(target: &'static str) -> Vec<u8> {
    tar_of(&[E::F("b/z"), E::F("c"), E::H("x", target)])
}

#[test]
fn dot_dot_hardlink_target_is_accepted_under_an_include_of_everything() {
    let bytes = dot_dot_hardlink("b/../c");
    for (label, config) in [("none", config()), ("include *", selecting(&["*"], &[]))] {
        let views = run(Format::Tar, &bytes, &config);
        views.assert_accepted(label);
        for out in ["out", "atomic"] {
            assert_eq!(
                std::fs::read(views.dir.path().join(out).join("x")).unwrap(),
                b"x",
                "{label} {out}"
            );
        }
    }
}

/// Label, target, include, exclude, refusal and a part of its message.
type Row = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    Refusal,
    &'static str,
);

#[test]
fn dot_dot_hardlink_target_is_judged_where_it_lands() {
    let rows: [Row; 4] = [
        ("target excluded", "b/../c", &[], &["c"], NOT_EXTRACTED, ""),
        (
            "target not included",
            "b/../c",
            &["x"],
            &[],
            NOT_EXTRACTED,
            "",
        ),
        (
            "directory excluded",
            "b/../c",
            &[],
            &["b"],
            UNRESOLVABLE,
            "hardlink target cannot be resolved",
        ),
        (
            "directory not included",
            "b/../c",
            &["x", "c"],
            &[],
            UNRESOLVABLE,
            "hardlink target cannot be resolved",
        ),
    ];
    for (label, target, include, exclude, expected, message) in rows {
        let config = selecting(include, exclude);
        let views = run(Format::Tar, &dot_dot_hardlink(target), &config);
        views.assert_refused(label, &expected);
        let (severity, text, _) = first_issue(views.dir.path(), &config);
        assert_eq!(severity, IssueSeverity::High, "{label}: {text}");
        assert!(text.contains(message), "{label}: {text}");
    }

    let escape = selecting(&[], &["c"]);
    let views = run(Format::Tar, &dot_dot_hardlink("b/../../c"), &escape);
    views.assert_refused("escape wins over the selection", &HARDLINK_ESCAPE);
    assert_eq!(
        first_issue(views.dir.path(), &escape).0,
        IssueSeverity::Critical
    );
}

#[test]
fn dot_dot_hardlink_target_that_is_missing_or_a_directory_passes_the_security_check() {
    for (label, target, message) in [
        ("missing", "b/../nope", "hardlink target does not exist"),
        ("directory", "b/../b", "hardlink target is a directory"),
    ] {
        let config = selecting(&["*"], &[]);
        let views = run(Format::Tar, &dot_dot_hardlink(target), &config);
        views.assert_refused(label, &BAD_TARGET);
        let (severity, text, security) = first_issue(views.dir.path(), &config);
        assert_eq!(severity, IssueSeverity::High, "{label}: {text}");
        assert!(text.contains(message), "{label}: {text}");
        assert_eq!(security, "OK", "{label}");
    }
}

// --- #1513 ---------------------------------------------------------------

#[test]
fn verify_names_the_entry_index_of_a_refused_over_long_link() {
    let long = "n".repeat(300);
    for (label, linkname, config, message) in [
        (
            "no linkname",
            None,
            config(),
            "symlink missing target: entry 0 has a path of 300 bytes",
        ),
        (
            "flattened",
            Some("f"),
            config().with_selection(EntrySelection::default().with_flatten(true)),
            "flattening refuses symlink entries: entry 0 has a path of 300 bytes",
        ),
    ] {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("path", long.as_bytes())])
            .unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o644);
        if let Some(linkname) = linkname {
            header.set_link_name(linkname).unwrap();
        }
        builder
            .append_data(&mut header, "l", std::io::empty())
            .unwrap();
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.tar"), builder.into_inner().unwrap()).unwrap();

        let (_, text, _) = first_issue(dir.path(), &config);

        assert!(text.contains(message), "{label}: {text}");
        assert!(!text.contains(&long), "{label}: the long name appears");
    }
}

// --- #1501, #1511 --------------------------------------------------------

/// Whether the volume of the temporary directory folds the case of names.
fn folds_case() -> bool {
    volume::folds_case(TempDir::new().unwrap().path())
}

/// One more file than the run record keeps under `ExistingFiles::Skip`,
/// followed by `tail`.
fn past_the_run_record(tail: &[E]) -> Vec<u8> {
    let mut members: Vec<Vec<u8>> = (0..16_400)
        .map(|i| tar_file(&format!("n{i}"), b""))
        .collect();
    members.extend(tail.iter().map(|entry| match *entry {
        E::F(name) => tar_file(name, name.as_bytes()),
        E::H(name, target) => tar_hardlink(name, target),
        E::D(name) => tar_dir(name),
        E::S(name, target) => tar_symlink(name, target),
    }));
    tar_archive(&members)
}

#[test]
fn hardlink_to_a_case_variant_past_the_run_record_is_extracted() {
    if !folds_case() {
        eprintln!("WARNING: the volume is case sensitive; #1501 was not exercised");
        return;
    }
    let config = config().with_max_file_count(Limit::Bounded(non_zero!(20_000_usize)));
    let shapes: [(&str, &[E]); 2] = [
        ("A, h->a", &[E::F("A"), E::H("h", "a")]),
        ("A, a, h->a", &[E::F("A"), E::F("a"), E::H("h", "a")]),
    ];
    for (label, tail) in shapes {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, past_the_run_record(tail)).unwrap();

        ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Skip))
            .extract(&archive, dir.path().join("out"))
            .unwrap_or_else(|error| panic!("{label}: {error}"));

        assert_eq!(
            std::fs::read(dir.path().join("out/h")).unwrap(),
            b"A",
            "{label}"
        );
    }
}

#[test]
fn hardlink_to_a_case_variant_of_an_existing_directory_stays_a_directory_target() {
    if !folds_case() {
        eprintln!("WARNING: the volume is case sensitive; #1511 was not exercised");
        return;
    }
    let bytes = tar_of(&[E::F("X/y"), E::H("b", "x")]);
    for policy in [ExistingFiles::Skip, ExistingFiles::Overwrite] {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("out/x")).unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, &bytes).unwrap();

        let error = ExtractRequest::new(&config())
            .with_options(ExtractionOptions::default().with_existing_files(policy))
            .extract(&archive, dir.path().join("out"))
            .expect_err("refused");

        assert_matches!(
            link_views::cause(&error),
            ArchiveError::InvalidArchive(Malformation::HardlinkTargetDirectory { .. }),
            "{policy:?}: {error}"
        );
    }
}

// --- #1517 ---------------------------------------------------------------

const AMBIGUOUS: &str = "which several entries map to";

fn strip_one() -> SecurityConfig {
    let base = config();
    let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth).ok();
    base.with_selection(EntrySelection::default().with_strip(strip))
}

/// A TAR whose files hold their own names.
fn tar_named(entries: &[E]) -> Vec<u8> {
    let members: Vec<_> = entries
        .iter()
        .map(|entry| match *entry {
            E::F(name) => tar_file(name, name.as_bytes()),
            E::D(name) => tar_dir(name),
            E::S(name, target) => tar_symlink(name, target),
            E::H(name, target) => tar_hardlink(name, target),
        })
        .collect();
    tar_archive(&members)
}

fn extract_overwriting(dir: &Path, config: &SecurityConfig) -> Result<(), ArchiveError> {
    ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(dir.join("a.tar"), dir.join("forced"))
        .map(drop)
}

fn assert_reports_ambiguity(
    label: &str,
    outcomes: [(&str, &Result<ExtractionReport, ArchiveError>); 2],
) {
    for (view, outcome) in outcomes {
        let Err(error) = outcome else {
            panic!("{label}: {view} accepts");
        };
        let error = error.to_string();
        assert!(error.contains(AMBIGUOUS), "{label}: {view}: {error}");
    }
}

/// Refused as ambiguous by every view that gets as far as the link: `atomic`
/// and `--force` may refuse the colliding entry first.
fn assert_ambiguous(label: &str, entries: &[E]) {
    let config = strip_one();
    let views = run(Format::Tar, &tar_named(entries), &config);
    assert_reports_ambiguity(label, [("extract", &views.extract), ("sink", &views.sink)]);
    assert!(views.atomic.is_err(), "{label}: atomic accepts");
    assert!(
        extract_overwriting(views.dir.path(), &config).is_err(),
        "{label}: overwrite accepts"
    );
    let report = verify_archive(views.dir.path().join("a.tar"), &config).unwrap();
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.message().contains(AMBIGUOUS)),
        "{label}: verify {:?}",
        report.issues()
    );
    assert!(views.list_refused, "{label}: list accepts");
}

/// Accepted by `extract` (both modes), `list` and the sink, with `h` holding
/// the bytes of the file `source`; `verify` refuses nothing.
fn assert_hardlink_copies(label: &str, entries: &[E], source: &str) {
    let config = strip_one();
    let views = run(Format::Tar, &tar_named(entries), &config);
    views
        .extract
        .as_ref()
        .unwrap_or_else(|e| panic!("{label}: extract: {e}"));
    views
        .sink
        .as_ref()
        .unwrap_or_else(|e| panic!("{label}: sink: {e}"));
    assert!(views.verify.is_empty(), "{label}: {:?}", views.verify);
    assert!(!views.list_refused, "{label}: list refuses");
    let copied = std::fs::read_to_string(views.dir.path().join("out/h")).unwrap();
    assert_eq!(copied, source, "{label}");
}

#[test]
fn hardlink_to_a_collided_place_is_ambiguous() {
    let rows: &[(&str, &[E])] = &[
        (
            "file over symlink",
            &[
                E::F("x/f"),
                E::S("x/a", "f"),
                E::F("y/a"),
                E::H("z/h", "y/a"),
            ],
        ),
        (
            "symlink over file",
            &[
                E::F("x/f"),
                E::F("x/a"),
                E::S("y/a", "f"),
                E::H("z/h", "y/a"),
            ],
        ),
        (
            "hardlink over file",
            &[
                E::F("x/a"),
                E::F("x/g"),
                E::H("q/a", "x/g"),
                E::H("z/h", "q/a"),
            ],
        ),
        (
            "hardlink over file, link first",
            &[
                E::F("x/a"),
                E::F("x/g"),
                E::H("z/h", "q/a"),
                E::H("q/a", "x/g"),
            ],
        ),
        (
            "file under a hardlink",
            &[
                E::F("x/a"),
                E::F("x/b"),
                E::H("y/b", "x/a"),
                E::H("z/h", "x/b"),
            ],
        ),
        (
            "directory symlinks with two targets",
            &[
                E::D("x/d"),
                E::D("x/e"),
                E::F("x/d/f"),
                E::F("x/e/f"),
                E::S("x/l", "d"),
                E::S("y/l", "e"),
                E::H("z/h", "y/l/f"),
            ],
        ),
        (
            "chain through a collided link",
            &[
                E::F("x/f"),
                E::S("x/a", "f"),
                E::F("y/a"),
                E::S("x/b", "a"),
                E::H("z/h", "x/b"),
            ],
        ),
        (
            "target through a symlink",
            &[
                E::F("x/a"),
                E::F("y/a"),
                E::S("y/l", "."),
                E::H("z/h", "y/l/a"),
            ],
        ),
        (
            "landing through a symlink",
            &[
                E::D("x/d"),
                E::S("x/l", "d"),
                E::F("x/l/f"),
                E::F("y/d/f"),
                E::H("z/h", "y/d/f"),
            ],
        ),
    ];
    for (label, entries) in rows {
        assert_ambiguous(label, entries);
    }
}

#[test]
fn hardlink_is_extracted_where_no_two_entries_collided_on_its_way() {
    assert_hardlink_copies(
        "directory symlinks with one target",
        &[
            E::D("x/d"),
            E::F("x/d/f"),
            E::S("x/l", "d"),
            E::S("y/l", "d"),
            E::H("z/h", "y/l/f"),
        ],
        "x/d/f",
    );
    assert_hardlink_copies(
        "snapshot self-link",
        &[E::F("v1/h"), E::H("v2/h", "v1/h"), E::H("v3/b", "v1/h")],
        "v1/h",
    );
    assert_hardlink_copies(
        "snapshot self-link through the second copy",
        &[E::F("v1/h"), E::H("v2/h", "v1/h"), E::H("v3/b", "v2/h")],
        "v1/h",
    );
    assert_hardlink_copies(
        "target reached through a symlink with no collision",
        &[E::F("x/a"), E::S("y/l", "."), E::H("z/h", "y/l/a")],
        "x/a",
    );
}

/// The second hardlink is found over the first one's source only by the
/// volume, after it was copied; the run still refuses it, and `atomic`
/// publishes nothing.
#[test]
fn a_collision_found_after_the_copy_refuses_the_earlier_hardlink() {
    if !folds_case() {
        eprintln!("WARNING: the volume is case sensitive; the late collision was not exercised");
        return;
    }
    let entries = [
        E::F("x/A"),
        E::F("x/g"),
        E::H("z/h", "q/a"),
        E::H("q/a", "x/g"),
    ];
    let views = run(Format::Tar, &tar_named(&entries), &strip_one());
    assert_reports_ambiguity(
        "late collision",
        [("extract", &views.extract), ("atomic", &views.atomic)],
    );
    assert!(
        !views.dir.path().join("atomic").exists(),
        "atomic published"
    );
}

/// Extracts `entries` under a strip of one component into `out` of a fresh
/// directory, after `prepare` filled it.
fn extract_stripped_over(
    entries: &[E],
    existing: ExistingFiles,
    prepare: impl FnOnce(&Path),
) -> (TempDir, Result<ExtractionReport, ArchiveError>) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_named(entries)).unwrap();
    std::fs::create_dir(dir.path().join("out")).unwrap();
    prepare(&dir.path().join("out"));
    let outcome = ExtractRequest::new(&strip_one())
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, dir.path().join("out"));
    (dir, outcome)
}

/// The file is written as `l/f` and replaced as `d/f`, so only the identity of
/// their directory shows the collision.
#[test]
fn a_symlink_replacing_a_file_written_through_a_linked_parent_is_a_collision() {
    let entries = [
        E::D("x/d"),
        E::F("x/d/e"),
        E::S("x/l", "d"),
        E::F("x/l/f"),
        E::S("y/d/f", "e"),
        E::H("z/h", "y/d/f"),
    ];
    let (_dir, outcome) = extract_stripped_over(&entries, ExistingFiles::Overwrite, |_| {});
    let Err(error) = outcome else {
        panic!("extraction accepts");
    };
    let error = error.to_string();
    assert!(error.contains(AMBIGUOUS), "{error}");
}

#[test]
fn replacing_a_file_the_run_did_not_make_is_no_collision() {
    let entries = [E::F("x/f"), E::S("y/a", "f"), E::H("z/h", "y/a")];
    let (dir, outcome) = extract_stripped_over(&entries, ExistingFiles::Overwrite, |out| {
        std::fs::write(out.join("a"), b"old").unwrap();
    });
    outcome.unwrap();
    assert_eq!(std::fs::read(dir.path().join("out/h")).unwrap(), b"x/f");
}

#[test]
fn skipping_over_an_entry_the_run_did_not_make_is_no_collision() {
    let entries = [E::F("x/f"), E::F("y/a"), E::H("z/h", "y/a")];
    let (dir, outcome) = extract_stripped_over(&entries, ExistingFiles::Skip, |out| {
        std::os::unix::fs::symlink("f", out.join("a")).unwrap();
    });
    outcome.unwrap();
    assert_eq!(std::fs::read(dir.path().join("out/h")).unwrap(), b"x/f");
}

#[test]
fn a_hardlink_over_its_own_target_named_through_a_symlink_collides_with_nothing() {
    let self_link = E::H("p/x", "p/s/x");
    let symlink = E::S("p/s", ".");
    let rows: [(&str, &[E]); 3] = [
        (
            "symlink first",
            &[symlink, E::F("p/x"), self_link, E::H("p/h", "p/x")],
        ),
        (
            "symlink after the link",
            &[E::F("p/x"), self_link, symlink, E::H("p/h", "p/x")],
        ),
        (
            "copy before the self-link",
            &[symlink, E::F("p/x"), E::H("p/h", "p/x"), self_link],
        ),
    ];
    for (label, entries) in rows {
        assert_hardlink_copies(label, entries, "p/x");
    }
}

#[test]
fn skipping_over_a_destination_symlink_an_earlier_target_passed_is_no_collision() {
    let entries = [
        E::F("top/sub/f"),
        E::H("top/h1", "top/s/f"),
        E::H("top/s", "top/sub/f"),
    ];
    let (dir, outcome) = extract_stripped_over(&entries, ExistingFiles::Skip, |out| {
        std::os::unix::fs::symlink("sub", out.join("s")).unwrap();
    });
    outcome.unwrap();
    let out = dir.path().join("out");
    assert_eq!(std::fs::read(out.join("h1")).unwrap(), b"top/sub/f");
    assert_eq!(std::fs::read_link(out.join("s")).unwrap(), Path::new("sub"));
}
