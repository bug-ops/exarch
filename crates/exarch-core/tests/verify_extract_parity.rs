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
#[path = "../src/testkit/volume.rs"]
mod volume;

use std::assert_matches;
use std::fmt::Write as _;
use std::io::Cursor;
use std::num::NonZeroU64;

use exarch_core::ArchiveError;
use exarch_core::ConfigSetting;
use exarch_core::DecompressionBudget;
use exarch_core::Disposition;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::IntegrityCheck;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::Malformation;
use exarch_core::SecurityConfig;
use exarch_core::StoredTargets;
use exarch_core::StripComponents;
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
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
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
    LinksStripped,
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
            Self::LinksStripped => {
                let base = config();
                let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth).ok();
                base.with_selection(EntrySelection::default().with_strip(strip))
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
    /// `list` refuses the archive or one of its entries.
    list_refuses: bool,
    /// The error of a `list` that fails outright.
    list_error: Option<Refusal>,
    /// Extraction that refuses an occupied landing, as `list` models it.
    strict_refuses: bool,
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
    let (passes, verify, mut detail) = match checked.verify(&archive) {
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
            (passes, refusals, format!("verify: {messages:?}"))
        }
        Err(error) => (false, vec![refusal(&error)], format!("verify: {error}")),
    };
    let out = dir.path().join("out");
    let extract = ExtractRequest::new(&config)
        .extract(&archive, &out)
        .err()
        .map(|error| {
            detail = format!("{detail}; extract: {error}");
            refusal(cause(&error))
        });
    let strict_refuses = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Refuse))
        .extract(&archive, dir.path().join("out-refuse"))
        .is_err();
    let listed = ListRequest::new(&config)
        .with_options(ListOptions::default().with_stored_targets(StoredTargets::Read))
        .list(&archive);
    let list_refuses = listed.as_ref().map_or(true, |manifest| {
        manifest
            .dispositions(&config)
            .any(|(_, disposition)| matches!(disposition, Disposition::Refuse))
    });
    let list_error = listed.err().map(|error| refusal(cause(&error)));
    Verdicts {
        passes,
        verify,
        extract,
        list_refuses,
        list_error,
        strict_refuses,
        detail,
    }
}

/// Where the two commands are known to disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Divergence {
    /// Intended: `verify` warns that a repeated landing fails an extraction
    /// that does not skip duplicates; the default one skips and succeeds.
    RepeatedLandingWarning,
}

/// Which listed divergence explains verdicts that do not agree.
fn listed(v: &Verdicts) -> Option<Divergence> {
    let sub_code = |r: &Refusal, code: &str| r.sub_code == Some(code);
    if v.extract.is_none() && v.verify.iter().all(|r| sub_code(r, "OUTPUT_CONFLICT")) {
        return Some(Divergence::RepeatedLandingWarning);
    }
    None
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
    let list = list_disagreement(format, setup, &full);
    let Some((len, v)) = mismatch_of(full, format, items, setup) else {
        return list;
    };
    if listed(&v).is_some() {
        return list;
    }
    Some(format!(
        "[{format:?} {setup:?}, first {len}] verify={:?} extract={:?} ({})",
        v.verify, v.extract, v.detail
    ))
}

/// Why `list` and extraction disagree on whether the archive is refused.
///
/// `list` models extraction that refuses an occupied landing
/// (`ExistingFiles::Refuse`), so it is compared with that extraction, not with
/// the default one that skips a landing an earlier entry already holds
/// ([`Divergence::RepeatedLandingWarning`], #1484).
///
/// The known rare flake of the TAR property is #1485.
fn list_disagreement(format: Format, setup: Setup, v: &Verdicts) -> Option<String> {
    (v.list_refuses != v.strict_refuses).then(|| {
        format!(
            "[{format:?} {setup:?}] list_refuses={} strict_extract_refuses={} ({})",
            v.list_refuses, v.strict_refuses, v.detail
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

/// Names that land on a few places once one component is stripped, some only
/// through a symlink and some only where the volume folds case.
fn stripped_name() -> impl Strategy<Value = &'static str> {
    prop::sample::select(comparable_here(vec![
        "x/a", "y/a", "y/A", "x/g", "y/l", "x/d", "x/d/f", "y/d/f", "z/h",
    ]))
}

/// Whether the temporary volume compares case as verification does.
fn volume_follows_platform_case() -> bool {
    volume::follows_platform_case(TempDir::new().unwrap().path())
}

/// `names` without `y/A` where the volume takes it and `x/a`, stripped, for two
/// places and verification takes them for one: no property holds between the
/// two there.
fn comparable_here(mut names: Vec<&'static str>) -> Vec<&'static str> {
    if !volume_follows_platform_case() {
        names.retain(|name| *name != "y/A");
    }
    names
}

/// An entry whose targets, taken under a strip of one component, name the
/// places of [`stripped_name`].
fn stripped_item() -> impl Strategy<Value = Item> {
    let symlink_target = prop::sample::select(vec![".", "a", "g", "d", "l/a", "h"]);
    let hardlink_target = prop::sample::select(comparable_here(vec![
        "x/a", "y/a", "y/A", "x/g", "y/d/f", "y/l/a", "z/h",
    ]));
    prop_oneof![
        3 => stripped_name().prop_map(|n| Item::File(n.to_owned())),
        1 => stripped_name().prop_map(|n| Item::Dir(n.to_owned())),
        3 => (stripped_name(), symlink_target)
            .prop_map(|(n, t)| Item::Sym(n.to_owned(), t.to_owned())),
        4 => (stripped_name(), hardlink_target)
            .prop_map(|(n, t)| Item::Hard(n.to_owned(), t.to_owned())),
    ]
}

/// Every order of `items`.
fn permutations(items: &[Item]) -> Vec<Vec<Item>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    (0..items.len())
        .flat_map(|first| {
            let mut rest = items.to_vec();
            let head = rest.remove(first);
            permutations(&rest).into_iter().map(move |mut tail| {
                tail.insert(0, head.clone());
                tail
            })
        })
        .collect()
}

/// Why the refusal of extraction under a strip is not one `verify` reports, or
/// `verify` calls ambiguous what extraction accepts.
fn stripped_disagreement(items: &[Item]) -> Option<String> {
    let v = verdicts(Format::Tar, items, Setup::LinksStripped);
    let agrees = match &v.extract {
        Some(extract) => v.verify.contains(extract),
        None => !v.detail.contains("which several entries map to"),
    };
    (!agrees).then(|| {
        format!(
            "{items:?}: verify={:?} extract={:?} ({})",
            v.verify, v.extract, v.detail
        )
    })
}

fn property() -> Config {
    Config {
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
        (
            "#1499 traversal link without a target",
            vec![sym("../x", "")],
            Setup::Defaults,
        ),
        (
            "#1499 traversal hardlink without a target",
            vec![hard("../x", "")],
            Setup::Defaults,
        ),
        (
            "#1460 over-long link name under flatten",
            vec![sym(&long, "f")],
            Setup::LinksFlattened,
        ),
        (
            "#1460 over-long hardlink name under flatten",
            vec![hard(&long, "f")],
            Setup::LinksFlattened,
        ),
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

/// The longest relative path the host accepts, written out per host.
#[cfg(target_os = "macos")]
const HOST_PATH_LIMIT: usize = 1023;
#[cfg(all(unix, not(target_os = "macos")))]
const HOST_PATH_LIMIT: usize = 4095;
#[cfg(windows)]
const HOST_PATH_LIMIT: usize = 32767;

/// A relative path longer than `limit` bytes made of distinct, hash-derived
/// components, so a compressed archive entry holding it stays under the
/// compression ratio limit (a repeated block would trip it).
fn incompressible_path_past(limit: usize) -> String {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut path = String::new();
    while path.len() <= limit + 1 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let _ = write!(path, "{:016x}/", state >> 8);
    }
    path.pop();
    path
}

/// A link entry gets one refusal in `verify`, `list` and extraction, whatever
/// the order its name, target and policy would be judged in (#1458, #1499,
/// #1460).
#[test]
fn every_command_gives_a_link_entry_the_same_refusal() {
    let long = "n".repeat(300);
    let long_target = incompressible_path_past(HOST_PATH_LIMIT);
    // Not a repeated unit: that compresses past the ratio limit in 7z.
    let deep_and_long: String = (0_u32..2100)
        .flat_map(|i| {
            let letter = (i.wrapping_mul(2_654_435_761) >> 27) as u8;
            [char::from(b'a' + letter % 26), '/']
        })
        .collect();
    let shapes: Vec<(&str, Vec<Item>, Setup)> = vec![
        (
            "symlink target past both the depth and the length limit (#1510)",
            vec![sym("l", &deep_and_long)],
            Setup::Links,
        ),
        (
            "hardlink target past both the depth and the length limit (#1510)",
            vec![hard("h", &deep_and_long)],
            Setup::Links,
        ),
        (
            "traversal name, over-long target",
            vec![sym("../x", &long_target)],
            Setup::Defaults,
        ),
        (
            "traversal name, over-long target, links allowed",
            vec![sym("../x", &long_target)],
            Setup::Links,
        ),
        (
            "traversal hardlink name, over-long target",
            vec![hard("../x", &long_target)],
            Setup::Links,
        ),
        (
            "nested traversal name, over-long target",
            vec![sym("a/../../x", &long_target)],
            Setup::Links,
        ),
        (
            "symlink target with a component past the name limit, links off",
            vec![sym("l", &long)],
            Setup::Defaults,
        ),
        (
            "symlink target with a component past the name limit",
            vec![sym("l", &long)],
            Setup::Links,
        ),
        (
            "symlink target past the stored size cap, links off",
            vec![sym("l", &long_target)],
            Setup::Defaults,
        ),
        (
            "over-long link name under flatten",
            vec![sym(&long, "f")],
            Setup::LinksFlattened,
        ),
    ];
    for (label, items, setup) in shapes {
        let tar_only = items.iter().any(|item| matches!(item, Item::Hard(..)));
        for format in [Format::Tar, Format::Zip, Format::SevenZ] {
            if tar_only && !matches!(format, Format::Tar) {
                continue;
            }
            let v = verdicts(format, &items, setup);
            let Some(extract) = &v.extract else {
                panic!("{label} {format:?}: extraction accepts ({})", v.detail);
            };
            assert_eq!(
                v.list_error.as_ref(),
                Some(extract),
                "{label} {format:?}: {}",
                v.detail
            );
            assert!(
                v.verify.contains(extract),
                "{label} {format:?}: {}",
                v.detail
            );
        }
    }
}

#[test]
fn every_listed_divergence_still_diverges() {
    let cases: [(Divergence, Format, Vec<Item>, Setup); 1] = [(
        Divergence::RepeatedLandingWarning,
        Format::Tar,
        vec![file("a"), sym("a", "f")],
        Setup::Links,
    )];
    for (expected, format, items, setup) in cases {
        let found = mismatch(format, &items, setup).map(|(_, v)| listed(&v));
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

/// Under a strip, a case variant of a link's landing is its own target only
/// while no symlink can stand at that name.
#[test]
fn a_case_variant_target_stays_in_step_with_extraction_under_a_strip() {
    let cases = [
        vec![hard("x/a", "x/a"), sym("x/a", "g"), hard("x/a", "y/A")],
        vec![
            hard("x/a", "x/a"),
            hard("x/a", "y/A"),
            sym("y/A", "."),
            file("x/a"),
        ],
    ];
    let agrees = volume_follows_platform_case();
    for items in cases {
        for order in permutations(&items) {
            if agrees {
                assert_eq!(stripped_disagreement(&order), None, "{order:?}");
                continue;
            }
            // Both still refuse the link target, under codes that may differ.
            let v = verdicts(Format::Tar, &order, Setup::LinksStripped);
            let extract = v.extract.expect("extraction refuses the archive");
            assert_eq!(extract.sub_code, Some("LINK_TARGET"), "{order:?}");
            assert!(
                v.verify.iter().any(|one| one.sub_code == extract.sub_code),
                "{order:?}: {}",
                v.detail
            );
        }
    }
}

/// A case variant of a link's landing is its own target also where only other
/// hardlinks fill that landing, or an entry of any kind claims it too.
#[test]
fn a_case_variant_of_a_landing_no_symlink_claims_is_judged_alike_in_every_order() {
    if !volume_follows_platform_case() {
        return;
    }
    let links = [
        hard("x/a", "y/A"),
        hard("x/a", "x/g"),
        hard("x/a", "x/a"),
        file("x/g"),
    ];
    let claims = [file as fn(&str) -> Item, dir, |name| sym(name, "g")]
        .into_iter()
        .flat_map(|claim| ["x/a", "x/A"].map(claim));
    for extra in std::iter::once(None).chain(claims.map(Some)) {
        let items: Vec<Item> = links.iter().cloned().chain(extra).collect();
        for order in permutations(&items) {
            assert_eq!(stripped_disagreement(&order), None, "{order:?}");
        }
    }
}

proptest! {
    #![proptest_config(Config { cases: 96, ..property() })]

    #[test]
    fn extraction_refusals_under_a_strip_are_among_verifys_in_every_order(
        items in prop::collection::vec(stripped_item(), 2..=4)
    ) {
        for order in permutations(&items) {
            let why = stripped_disagreement(&order);
            prop_assert!(why.is_none(), "{}", why.unwrap_or_default());
        }
    }
}

/// Where the host folds names, a target spelled in another case than an archive
/// symlink follows that symlink, in every entry order (#1613).
#[test]
fn a_hardlink_through_a_case_variant_of_a_symlink_is_judged_alike_in_every_order() {
    let entries = [
        tar_file("x/g", b"data"),
        tar_symlink("x/a", "g"),
        tar_hardlink("x/g", "x/g"),
        tar_hardlink("x/g", "y/A"),
    ];
    let strip_one = config().with_path_rewrite(exarch_core::PathRewrite::Strip(
        StripComponents::new(NonZeroU64::MIN, config().max_path_depth).unwrap(),
    ));
    let agrees = volume_follows_platform_case();
    // Every order of four entries, as the digits of a number in base four.
    let orders = (0..256_usize)
        .map(|code| [code / 64, code / 16 % 4, code / 4 % 4, code % 4])
        .filter(|order| (0..4).all(|index| order.contains(&index)));
    for order in orders {
        let bytes = tar_archive(&order.map(|index| entries[index].clone()));

        let views = link_views::run(link_views::Format::Tar, &bytes, &strip_one);

        if !agrees {
            // The volume has no `A`, which verification takes for the link `a`.
            assert!(views.verify.is_empty(), "{order:?}: {:?}", views.verify);
            let error = views.extract.expect_err("the target is absent");
            assert_matches!(
                cause(&error),
                ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. }),
                "{order:?}"
            );
            continue;
        }
        assert_eq!(
            views.extract.is_ok(),
            views.verify.is_empty(),
            "{order:?}: extract {:?}, verify {:?}",
            views.extract,
            views.verify
        );
    }
}
