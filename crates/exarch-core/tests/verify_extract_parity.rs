//! Acceptance contract of #1436: `verify` and `extract` give one verdict on the
//! same archive under the same configuration, for TAR, ZIP and 7z.
//!
//! For every generated archive, extracted into an empty destination:
//!
//! - extraction that succeeds has no refusal from `verify`, and extraction that
//!   fails never has a passing `verify`;
//! - `list` refuses an entry (or the archive) exactly when extraction fails;
//! - on the shortest prefix that extraction refuses (one faulty entry),
//!   `verify` reports the error code, sub-code and I/O kind of the extraction
//!   error.
//!
//! Every place where this does not hold is a [`Divergence`]: one intended
//! exception and the known defects, each pinned by
//! `every_listed_divergence_still_diverges`, so that a fix removes its entry.
//! Anything else fails the test.
//!
//! The corpus does not reach the host-dependent exceptions, so they need no
//! filter: a host that cannot create symlinks (Unix only), integrity faults
//! `verify` does not decode (every payload is intact), resource exhaustion
//! (a few small entries), names that differ only in case (all lower case),
//! mount points and the download mark (a fresh destination).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::io::Cursor;

use exarch_core::ConfigSetting;
use exarch_core::DecompressionBudget;
use exarch_core::Disposition;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExtractRequest;
use exarch_core::IntegrityCheck;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use exarch_core::StoredTargets;
use exarch_core::SubCode;
use exarch_core::VerificationIssue;
use exarch_core::VerificationOptions;
use exarch_core::VerificationStatus;
use exarch_core::VerifyRequest;
use link_views::Refusal;
use link_views::cause;
use link_views::config;
use link_views::refusal;
use proptest::prelude::*;
use proptest::test_runner::Config;
use sevenz_rust2::ArchiveEntry;
use sevenz_rust2::ArchiveWriter;
use sink_support::tar_archive;
use sink_support::tar_entry;
use sink_support::zip_archive;
use sink_support::zip_dir;
use sink_support::zip_file;
use sink_support::zip_symlink;
use tempfile::TempDir;

/// Longest name or link target a plain TAR header holds.
const TAR_FIELD: usize = 100;

#[derive(Debug, Clone)]
enum Item {
    File(String),
    Dir(String),
    Sym(String, String),
    /// TAR only.
    Hard(String, String),
    /// 7z only.
    Anti(String),
}

#[derive(Debug, Clone, Copy)]
enum Format {
    Tar,
    Zip,
    SevenZ,
}

#[derive(Debug, Clone, Copy)]
enum Setup {
    Defaults,
    Links,
    LinksExcludingB,
    LinksIncludingB,
    LinksFlattened,
}

impl Setup {
    fn config(self) -> SecurityConfig {
        match self {
            Self::Defaults => SecurityConfig::default(),
            Self::Links => config(),
            Self::LinksExcludingB => {
                config().with_selection(EntrySelection::default().with_exclude(
                    EntryPattern::parse_for(ConfigSetting::EntryExclude, "b").unwrap(),
                ))
            }
            Self::LinksIncludingB => {
                config().with_selection(EntrySelection::default().with_include(
                    EntryPattern::parse_for(ConfigSetting::EntryInclude, "b").unwrap(),
                ))
            }
            Self::LinksFlattened => {
                config().with_selection(EntrySelection::default().with_flatten(true))
            }
        }
    }
}

/// One `len key=value\n` PAX record.
fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = key.len() + value.len() + 3;
    let mut len = body + 1;
    while len != body + len.to_string().len() {
        len = body + len.to_string().len();
    }
    format!("{len} {key}={value}\n").into_bytes()
}

/// A TAR member whose name or link target may exceed the header field.
fn tar_member(kind: tar::EntryType, name: &str, data: &[u8], target: Option<&str>) -> Vec<u8> {
    let mut records = Vec::new();
    let mut short_name = name;
    // An empty target is an absent linkname: the header field stays zeroed.
    let mut short_target = target.filter(|target| !target.is_empty());
    if name.len() > TAR_FIELD {
        records.extend(pax_record("path", name));
        short_name = "n";
    }
    if let Some(target) = target
        && target.len() > TAR_FIELD
    {
        records.extend(pax_record("linkpath", target));
        short_target = Some("t");
    }
    let member = tar_entry(short_name, kind, data, short_target);
    if records.is_empty() {
        return member;
    }
    let mut bytes = tar_entry("PaxHeader", tar::EntryType::XHeader, &records, None);
    bytes.extend(member);
    bytes
}

fn tar_bytes(items: &[Item]) -> Vec<u8> {
    let members: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            Item::File(name) => Some(tar_member(tar::EntryType::Regular, name, b"data", None)),
            Item::Dir(name) => Some(tar_member(
                tar::EntryType::Directory,
                &format!("{name}/"),
                b"",
                None,
            )),
            Item::Sym(name, target) => {
                Some(tar_member(tar::EntryType::Symlink, name, b"", Some(target)))
            }
            Item::Hard(name, target) => {
                Some(tar_member(tar::EntryType::Link, name, b"", Some(target)))
            }
            Item::Anti(_) => None,
        })
        .collect();
    tar_archive(&members)
}

fn zip_bytes(items: &[Item]) -> Vec<u8> {
    zip_archive(
        items
            .iter()
            .filter_map(|item| match item {
                Item::File(name) => Some(zip_file(name, b"data")),
                Item::Dir(name) => Some(zip_dir(&format!("{name}/"))),
                Item::Sym(name, target) => Some(zip_symlink(name, target)),
                Item::Hard(..) | Item::Anti(_) => None,
            })
            .collect(),
    )
}

fn sevenz_bytes(items: &[Item]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for item in items {
        let (mut entry, data) = match item {
            Item::File(name) => (ArchiveEntry::new_file(name), Some(&b"data"[..])),
            Item::Dir(name) => (ArchiveEntry::new_directory(name), None),
            Item::Sym(name, target) => {
                let mut entry = ArchiveEntry::new_file(name);
                entry.has_windows_attributes = true;
                entry.windows_attributes = 0x8000 | (0o120_777 << 16);
                (entry, Some(target.as_bytes()))
            }
            Item::Anti(name) => {
                let mut entry = ArchiveEntry::new_file(name);
                entry.is_anti_item = true;
                (entry, None)
            }
            Item::Hard(..) => continue,
        };
        if let Some(data) = data {
            entry.has_stream = true;
            entry.size = data.len() as u64;
        }
        writer
            .push_archive_entry(entry, data.map(Cursor::new))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// What one command said: `None` when it accepts.
struct Verdicts {
    passes: bool,
    verify: Vec<Refusal>,
    extract: Option<Refusal>,
    /// `verify` reported at least one issue, a warning included.
    reported: bool,
    /// `list` refuses the archive or one of its entries.
    list_refuses: bool,
    detail: String,
}

fn verdicts(format: Format, items: &[Item], setup: Setup) -> Verdicts {
    let (name, bytes) = match format {
        Format::Tar => ("a.tar", tar_bytes(items)),
        Format::Zip => ("a.zip", zip_bytes(items)),
        Format::SevenZ => ("a.7z", sevenz_bytes(items)),
    };
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();
    let config = setup.config();

    // With the integrity check, so that 7z link targets are read and judged.
    let checked = VerifyRequest::new(&config).with_options(
        VerificationOptions::default()
            .with_integrity(IntegrityCheck::DecodeToEof(DecompressionBudget::DEFAULT)),
    );
    let (passes, verify, mut detail, reported) = match checked.verify(&archive) {
        Ok(report) => {
            let refusals: Vec<_> = report
                .issues()
                .iter()
                .filter_map(|issue| issue.ffi_kind())
                .map(|kind| Refusal {
                    code: kind.code(),
                    sub_code: kind.sub_code().map(SubCode::as_str),
                    io_kind: kind.io_kind(),
                })
                .collect();
            let messages: Vec<_> = report
                .issues()
                .iter()
                .map(VerificationIssue::message)
                .collect();
            let passes = report.status() == VerificationStatus::Pass;
            (
                passes,
                refusals,
                format!("verify: {messages:?}"),
                !messages.is_empty(),
            )
        }
        Err(error) => (
            false,
            vec![refusal(&error)],
            format!("verify: {error}"),
            true,
        ),
    };
    let out = dir.path().join("out");
    let extract = ExtractRequest::new(&config)
        .extract(&archive, &out)
        .err()
        .map(|error| {
            detail = format!("{detail}; extract: {error}");
            refusal(cause(&error))
        });
    let list_refuses = ListRequest::new(&config)
        .with_options(ListOptions::default().with_stored_targets(StoredTargets::Read))
        .list(&archive)
        .map_or(true, |manifest| {
            manifest
                .dispositions(&config)
                .any(|(_, disposition)| matches!(disposition, Disposition::Refuse))
        });
    Verdicts {
        passes,
        verify,
        extract,
        reported,
        list_refuses,
        detail,
    }
}

/// Where the two commands are known to disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Divergence {
    /// Intended: `verify` warns that a repeated landing fails an extraction
    /// that does not skip duplicates; the default one skips and succeeds.
    RepeatedLandingWarning,
    /// An entry whose own name is past the host limit never reaches the
    /// manifest, so `verify` reports the name where extraction judges the entry
    /// by the selection, or by a missing linkname, first.
    OverLongEntryName,
    /// A TAR link without a linkname, named `../x`: `verify` reports
    /// `PathTraversal` for the name, because the listing refuses the name
    /// before the link is read; extraction reports `InvalidArchive` /
    /// `LINK_TARGET` for the missing linkname, which it reads first.
    TraversalNameWithoutTarget,
}

fn has_traversal_link_without_target(items: &[Item]) -> bool {
    items.iter().any(|item| match item {
        Item::Sym(name, target) | Item::Hard(name, target) => {
            target.is_empty() && name.starts_with("../")
        }
        Item::File(_) | Item::Dir(_) | Item::Anti(_) => false,
    })
}

fn is_over_long(text: &str) -> bool {
    text.len() > 1023 || text.split('/').any(|component| component.len() > 255)
}

fn has_over_long_entry_name(items: &[Item]) -> bool {
    items.iter().any(|item| match item {
        Item::File(name)
        | Item::Dir(name)
        | Item::Anti(name)
        | Item::Sym(name, _)
        | Item::Hard(name, _) => is_over_long(name),
    })
}

/// Which listed divergence explains verdicts that do not agree.
fn listed(items: &[Item], v: &Verdicts) -> Option<Divergence> {
    let sub_code = |r: &Refusal, code: &str| r.sub_code == Some(code);
    if v.extract.is_none() && v.verify.iter().all(|r| sub_code(r, "OUTPUT_CONFLICT")) {
        return Some(Divergence::RepeatedLandingWarning);
    }
    let name_too_long = |r: &Refusal| {
        r.code == ErrorCode::IoError && r.io_kind == Some(std::io::ErrorKind::InvalidFilename)
    };
    // Both refuse: `verify` only for the name, extraction first for a policy
    // the selection decides or for a link without a linkname. Any other
    // extraction outcome is a real mismatch.
    let routed_first = v.extract.as_ref().is_some_and(|r| {
        (r.code == ErrorCode::SecurityViolation && r.sub_code == Some("LINK_POLICY"))
            || (r.code == ErrorCode::InvalidArchive && r.sub_code == Some("LINK_TARGET"))
    });
    let missing_linkname = v
        .extract
        .as_ref()
        .is_some_and(|r| r.code == ErrorCode::InvalidArchive && r.sub_code == Some("LINK_TARGET"));
    if has_traversal_link_without_target(items)
        && missing_linkname
        && v.verify.iter().all(|r| r.code == ErrorCode::PathTraversal)
    {
        return Some(Divergence::TraversalNameWithoutTarget);
    }
    (has_over_long_entry_name(items) && routed_first && v.verify.iter().all(name_too_long))
        .then_some(Divergence::OverLongEntryName)
}

/// The verdicts that do not agree, and the items they were given for.
///
/// Accept and refuse are judged on the whole archive. `verify` reports every
/// faulty entry and extraction stops at one, so the refusals are compared on
/// the shortest prefix that extraction refuses.
fn mismatch(format: Format, items: &[Item], setup: Setup) -> Option<(usize, Verdicts)> {
    mismatch_of(verdicts(format, items, setup), format, items, setup)
}

/// [`mismatch`] given the verdicts on the whole archive.
fn mismatch_of(
    full: Verdicts,
    format: Format,
    items: &[Item],
    setup: Setup,
) -> Option<(usize, Verdicts)> {
    match &full.extract {
        None if full.verify.is_empty() => return None,
        None => return Some((items.len(), full)),
        Some(_) if full.verify.is_empty() && full.passes => return Some((items.len(), full)),
        Some(_) => {}
    }
    for len in 1..=items.len() {
        let v = verdicts(format, &items[..len], setup);
        if let Some(extract) = &v.extract {
            let agrees = v.verify.contains(extract) || v.verify.is_empty() && !v.passes;
            return (!agrees).then_some((len, v));
        }
    }
    None
}

/// Why `verify`, `list` and extraction disagree outside the listed
/// divergences; the verdicts on the whole archive are taken once.
fn disagreement(format: Format, items: &[Item], setup: Setup) -> Option<String> {
    let full = verdicts(format, items, setup);
    let list = list_disagreement(format, items, setup, &full);
    let Some((len, v)) = mismatch_of(full, format, items, setup) else {
        return list;
    };
    if listed(&items[..len], &v).is_some() {
        return list;
    }
    Some(format!(
        "[{format:?} {setup:?}, first {len}] verify={:?} extract={:?} ({})",
        v.verify, v.extract, v.detail
    ))
}

/// Why `list` and extraction disagree on whether the archive is refused.
///
/// Two cases are left out, both divergences of `verify` too: an over-long
/// entry name (`list` fails the listing where extraction judges the entry by
/// the selection first), and a landing an earlier entry already holds, even
/// through a symlink, which `list` refuses under the refusing policy where the
/// default extraction skips it and `verify` warns about it
/// ([`Divergence::RepeatedLandingWarning`], #1484).
///
/// The known rare flake of the TAR property is #1485.
fn list_disagreement(format: Format, items: &[Item], setup: Setup, v: &Verdicts) -> Option<String> {
    let skipped_repeat = v.extract.is_none()
        && v.reported
        && v.verify
            .iter()
            .all(|r| r.sub_code == Some("OUTPUT_CONFLICT"));
    if has_over_long_entry_name(items) || skipped_repeat {
        return None;
    }
    (v.list_refuses != v.extract.is_some()).then(|| {
        format!(
            "[{format:?} {setup:?}] list_refuses={} extract={:?} ({})",
            v.list_refuses, v.extract, v.detail
        )
    })
}

fn short_name() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["a", "b", "d", "l", "f", "a/x", "b/x", "d/x", "a/y/z"])
}

fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        20 => short_name().prop_map(str::to_owned),
        1 => Just("n".repeat(300)),
        1 => Just(format!("a/{}", "n".repeat(300))),
        1 => Just("../x".to_owned()),
    ]
}

/// 25 components of 200 bytes, past every Unix path limit, and varied enough
/// that no compression ratio limit refuses the archive first.
fn long_path() -> String {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut component = || {
        (0..200)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                char::from(b'a' + u8::try_from(state % 26).unwrap())
            })
            .collect::<String>()
    };
    (0..25).map(|_| component()).collect::<Vec<_>>().join("/")
}

fn target() -> impl Strategy<Value = String> {
    prop_oneof![
        12 => short_name().prop_map(str::to_owned),
        4 => prop::sample::select(vec!["x", "missing", "a/..", "b/c", ".", "..", "../a", "/a", ""])
            .prop_map(str::to_owned),
        1 => Just("n".repeat(300)),
        1 => Just(format!("a/{}", "n".repeat(300))),
        1 => Just(long_path()),
    ]
}

fn item(format: Format) -> BoxedStrategy<Item> {
    let common = prop_oneof![
        4 => name().prop_map(Item::File),
        3 => name().prop_map(Item::Dir),
        5 => (name(), target()).prop_map(|(n, t)| Item::Sym(n, t)),
    ];
    match format {
        Format::Tar => prop_oneof![
            3 => common,
            1 => (name(), target()).prop_map(|(n, t)| Item::Hard(n, t)),
        ]
        .boxed(),
        Format::Zip => common.boxed(),
        Format::SevenZ => prop_oneof![8 => common, 1 => name().prop_map(Item::Anti)].boxed(),
    }
}

fn case(format: Format) -> impl Strategy<Value = (Vec<Item>, Setup)> {
    (
        prop::collection::vec(item(format), 1..=6),
        prop::sample::select(vec![
            Setup::Defaults,
            Setup::Links,
            Setup::Links,
            Setup::LinksExcludingB,
            Setup::LinksFlattened,
        ]),
    )
}

fn property() -> Config {
    Config {
        cases: 256,
        failure_persistence: None,
        ..Config::default()
    }
}

proptest! {
    #![proptest_config(property())]

    #[test]
    fn verify_and_extract_agree_on_tar((items, setup) in case(Format::Tar)) {
        let why = disagreement(Format::Tar, &items, setup);
        prop_assert!(why.is_none(), "{}", why.unwrap_or_default());
    }

    #[test]
    fn verify_and_extract_agree_on_zip((items, setup) in case(Format::Zip)) {
        let why = disagreement(Format::Zip, &items, setup);
        prop_assert!(why.is_none(), "{}", why.unwrap_or_default());
    }

    #[test]
    fn verify_and_extract_agree_on_7z((items, setup) in case(Format::SevenZ)) {
        let why = disagreement(Format::SevenZ, &items, setup);
        prop_assert!(why.is_none(), "{}", why.unwrap_or_default());
    }
}

fn file(name: &str) -> Item {
    Item::File(name.to_owned())
}

fn dir(name: &str) -> Item {
    Item::Dir(name.to_owned())
}

fn sym(name: &str, target: &str) -> Item {
    Item::Sym(name.to_owned(), target.to_owned())
}

fn hard(name: &str, target: &str) -> Item {
    Item::Hard(name.to_owned(), target.to_owned())
}

/// The shapes the earlier defects were found with, in every format that can
/// express them.
#[test]
fn verify_and_extract_agree_on_the_regression_shapes() {
    let long = "n".repeat(300);
    let long_path = long_path();
    let shapes: Vec<(&str, Vec<Item>, Setup)> = vec![
        ("#1433", vec![sym("l", &long)], Setup::Links),
        ("#1434 long path", vec![hard("h", &long_path)], Setup::Links),
        (
            "#1434 below a file",
            vec![file("f"), hard("h", "f/x")],
            Setup::Links,
        ),
        (
            "#1439 excluded below a file",
            vec![file("d"), file("d/e/b")],
            Setup::LinksExcludingB,
        ),
        (
            "#1439 flattened below a file",
            vec![file("d"), file("d/b")],
            Setup::LinksFlattened,
        ),
        (
            "#1443 chain through a dangling link",
            vec![sym("a", "x"), sym("l", "a"), file("x")],
            Setup::Links,
        ),
        (
            "#1443 hardlink through a filled chain",
            vec![sym("a", "b"), hard("h", "a/x"), dir("b"), file("b/x")],
            Setup::Links,
        ),
        (
            "directory over an archive symlink",
            vec![sym("a", "x"), dir("a")],
            Setup::Links,
        ),
        (
            "#1444 directory over a loop",
            vec![sym("a", "a"), dir("a")],
            Setup::Links,
        ),
        (
            "#1444 file over a loop",
            vec![sym("a", "a"), file("a")],
            Setup::Links,
        ),
        (
            "#1444 entry through a loop",
            vec![sym("a", "a"), file("a/x")],
            Setup::Links,
        ),
        (
            "left-out symlink with an empty target",
            vec![file("f"), sym("b/x", "")],
            Setup::LinksExcludingB,
        ),
        (
            "#1478 left-out hardlink with an over-long target",
            vec![file("f"), hard("b", &long)],
            Setup::LinksExcludingB,
        ),
        (
            "#1478 left-out hardlink with an over-long path target",
            vec![file("f"), hard("b", &long_path)],
            Setup::LinksExcludingB,
        ),
    ];
    assert_shapes_agree(shapes);
}

fn assert_shapes_agree(shapes: Vec<(&str, Vec<Item>, Setup)>) {
    for (label, items, setup) in shapes {
        let tar_only = items.iter().any(|item| matches!(item, Item::Hard(..)));
        for format in [Format::Tar, Format::Zip, Format::SevenZ] {
            if tar_only && !matches!(format, Format::Tar) {
                continue;
            }
            let why = disagreement(format, &items, setup);
            assert!(why.is_none(), "{label}: {why:?}");
        }
    }
}

/// Hardlink targets that run through an absent component, and links without a
/// target (#1485, #1483).
#[test]
fn verify_and_extract_agree_on_absent_link_targets() {
    assert_shapes_agree(vec![
        (
            "#1485 hardlink target through a hardlink that is a file",
            vec![file("l"), sym("d", "a/x"), hard("a", "l"), hard("a", "d/x")],
            Setup::Links,
        ),
        (
            "#1485 hardlink to a symlink through a file its own landing holds",
            vec![file("d"), sym("l", "d/x"), hard("d", "l")],
            Setup::Links,
        ),
        (
            "#1485 hardlink through a symlink that crosses a file",
            vec![sym("d", "a/x"), file("a"), hard("a", "d/x")],
            Setup::Links,
        ),
        (
            "#1483 left-out symlink without a target",
            vec![file("f"), sym("b", "")],
            Setup::LinksExcludingB,
        ),
        (
            "#1483 left-out hardlink without a target",
            vec![file("f"), hard("b", "")],
            Setup::LinksExcludingB,
        ),
        (
            "#1483 hardlink without a target",
            vec![hard("h", "")],
            Setup::Links,
        ),
    ]);
}

#[test]
fn every_listed_divergence_still_diverges() {
    let long = "n".repeat(300);
    let cases: [(Divergence, Format, Vec<Item>, Setup); 3] = [
        (
            Divergence::RepeatedLandingWarning,
            Format::Tar,
            vec![file("a"), sym("a", "f")],
            Setup::Links,
        ),
        (
            Divergence::OverLongEntryName,
            Format::Tar,
            vec![sym(&long, "f")],
            Setup::LinksFlattened,
        ),
        (
            Divergence::TraversalNameWithoutTarget,
            Format::Tar,
            vec![sym("../x", "")],
            Setup::Defaults,
        ),
    ];
    for (expected, format, items, setup) in cases {
        let found = mismatch(format, &items, setup).map(|(len, v)| listed(&items[..len], &v));
        assert_eq!(
            found,
            Some(Some(expected)),
            "{format:?} {setup:?}: {items:?}"
        );
    }
}

/// Extraction refuses a link without a linkname before the selection runs, so
/// `list` refuses it too when the selection leaves it out.
#[test]
fn list_refuses_a_left_out_link_without_a_target() {
    for link in [hard("b", ""), sym("b", "")] {
        let v = verdicts(Format::Tar, &[file("f"), link], Setup::LinksExcludingB);
        assert!(v.extract.is_some() && v.list_refuses, "{}", v.detail);
    }
}

/// A hardlink whose target runs through a directory-named symlink that crosses
/// a file an earlier hardlink creates is an absent target for extraction and
/// for `verify` alike, not an unresolvable one (#1485).
#[test]
fn hardlink_target_through_an_earlier_hardlink_is_absent() {
    let items = [file("l"), sym("d", "a/x"), hard("a", "l"), hard("a", "d/x")];
    let v = verdicts(Format::Tar, &items, Setup::Links);
    let extract = v.extract.as_ref().expect("extraction refuses the archive");
    assert_eq!(extract.code, ErrorCode::InvalidArchive);
    assert_eq!(extract.sub_code, Some("LINK_TARGET"));
    assert!(v.verify.contains(extract), "{:?}", v.verify);
}

/// `verify` refuses a link without a linkname as extraction does, whatever the
/// selection decides, with the same invalid-archive kind (#1483).
#[test]
fn verify_refuses_a_link_without_a_target_as_extraction_does() {
    for link in [hard("b", ""), sym("b", "")] {
        for setup in [Setup::Links, Setup::LinksExcludingB, Setup::LinksIncludingB] {
            let v = verdicts(Format::Tar, &[file("f"), link.clone()], setup);
            let extract = v.extract.as_ref().expect("extraction refuses the link");
            assert_eq!(extract.code, ErrorCode::InvalidArchive, "{setup:?}");
            assert_eq!(extract.sub_code, Some("LINK_TARGET"), "{setup:?}");
            assert!(!v.passes, "{setup:?}: {}", v.detail);
            assert_eq!(v.verify, std::slice::from_ref(extract), "{setup:?}");
        }
    }
}
