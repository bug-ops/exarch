//! `verify`, the sink, the destination check and extraction apply one limit to
//! how far a path is resolved through symbolic links.

#![expect(clippy::expect_used, reason = "test assertions")]

use std::io::Cursor;
use std::path::Path;

use tar::EntryType;
use tempfile::TempDir;

use crate::ArchiveError;
use crate::ArchiveReader;
use crate::DecodeReuse;
use crate::DestinationCheck;
use crate::Disposition;
use crate::ExistingFiles;
use crate::ExtractRequest;
use crate::ListOptions;
use crate::ListRequest;
use crate::MemorySink;
use crate::SecurityConfig;
use crate::SinkExtractRequest;
use crate::list_archive;
use crate::security::fs_view::MAX_SYMLINK_HOPS;
use crate::security::fs_view::MIN_LINK_STEPS;
use crate::security::fs_view::injected_link_limit;
use crate::security::fs_view::link_target_steps;
use crate::verify_archive;

/// What the probes are charged for the two short links they follow.
const STEPS: usize = 2 * MIN_LINK_STEPS;

/// Names and `..` of the absolute link's target below the destination, more
/// than the least one link is charged.
const BELOW: &str = "d/../d/../d/../d/../d/../end";

fn config() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
        .with_max_path_depth(crate::non_zero!(200))
}

fn tar_of(members: &[(EntryType, &str, Option<&str>)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for &(kind, name, target) in members {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(0o755);
        header.set_size(0);
        // A PAX record keeps the target as written; a header field would
        // normalize it.
        if let Some(target) = target {
            builder
                .append_pax_extensions([("linkpath", target.as_bytes())])
                .unwrap();
        }
        builder
            .append_data(&mut header, name, std::io::empty())
            .unwrap();
    }
    builder.into_inner().unwrap()
}

/// Two symlinks between sibling directories, both named by `j0/j1`, followed by
/// `probe`.
fn siblings(probe: (EntryType, &str, Option<&str>)) -> Vec<u8> {
    tar_of(&[
        (EntryType::Directory, "s1/", None),
        (EntryType::Directory, "s2/", None),
        (EntryType::Regular, "s2/f", None),
        (EntryType::Symlink, "j0", Some("s1")),
        (EntryType::Symlink, "s1/j1", Some("../s2")),
        probe,
    ])
}

const PARENT: (EntryType, &str, Option<&str>) = (EntryType::Regular, "j0/j1/g", None);

type Refusal = (
    crate::ErrorCode,
    Option<&'static str>,
    Option<std::io::ErrorKind>,
);

fn refusal(error: &ArchiveError) -> Refusal {
    match error {
        ArchiveError::PartialExtraction(partial) => refusal(partial.cause()),
        other => {
            let kind = other.ffi_kind();
            (
                kind.code(),
                kind.sub_code().map(crate::SubCode::as_str),
                kind.io_kind(),
            )
        }
    }
}

struct Outcomes {
    extracted: Option<Refusal>,
    verified: Vec<Refusal>,
    sunk: Option<Refusal>,
    checked: Option<Refusal>,
    list_refused: bool,
}

fn run(bytes: &[u8]) -> Outcomes {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, bytes).unwrap();
    let config = config();

    let extracted = ExtractRequest::new(&config)
        .extract(&archive, dir.path().join("out"))
        .err();
    let verified = verify_archive(&archive, &config)
        .unwrap()
        .issues()
        .iter()
        .filter_map(crate::VerificationIssue::ffi_kind)
        .map(|kind| {
            (
                kind.code(),
                kind.sub_code().map(crate::SubCode::as_str),
                kind.io_kind(),
            )
        })
        .collect();
    let sunk = SinkExtractRequest::new(&config)
        .extract(
            ArchiveReader::tar(Cursor::new(bytes.to_vec()), None),
            &mut MemorySink::default(),
        )
        .err();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    let checked = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable))
        .err();

    let list_refused = list_archive(&archive, &config).map_or(true, |manifest| {
        manifest
            .dispositions(&config)
            .any(|(_, disposition)| matches!(disposition, Disposition::Refuse))
    });

    Outcomes {
        list_refused,
        extracted: extracted.as_ref().map(refusal),
        verified,
        sunk: sunk.as_ref().map(refusal),
        checked: checked.as_ref().map(refusal),
    }
}

/// Every view accepts `bytes` at a limit of `charge` and above, and refuses it
/// alike below.
fn assert_limit(label: &str, bytes: &[u8], charge: usize) {
    for limit in [charge - 1, charge, charge + 1] {
        let outcomes = injected_link_limit::with(limit, || run(bytes));
        let at = format!("{label} at a limit of {limit}");

        assert_eq!(outcomes.list_refused, limit < charge, "{at}: list");
        if limit < charge {
            let expected = outcomes.extracted.expect(&at);
            assert!(
                outcomes.verified.contains(&expected),
                "{at}: verify {:?}, extraction {expected:?}",
                outcomes.verified
            );
            assert_eq!(outcomes.sunk, Some(expected), "{at}: sink");
            assert_eq!(outcomes.checked, Some(expected), "{at}: check");
        } else {
            assert_eq!(outcomes.extracted, None, "{at}: extraction");
            assert_eq!(outcomes.verified, Vec::new(), "{at}: verify");
            assert_eq!(outcomes.sunk, None, "{at}: sink");
            assert_eq!(outcomes.checked, None, "{at}: check");
        }
    }
}

#[test]
fn every_view_limits_resolution_through_symbolic_links_at_the_same_step() {
    let probes = [
        ("parent", PARENT),
        (
            "symlink target",
            (EntryType::Symlink, "probe", Some("j0/j1/f")),
        ),
        (
            "hardlink target",
            (EntryType::Link, "probe", Some("j0/j1/f")),
        ),
    ];
    for (label, probe) in probes {
        assert_limit(label, &siblings(probe), STEPS);
    }
}

#[test]
fn a_followed_link_whose_target_names_nothing_is_charged() {
    let dot_runs = "./".repeat(200);
    for target in [".", dot_runs.as_str()] {
        let bytes = tar_of(&[
            (EntryType::Symlink, "here", Some(target)),
            (EntryType::Regular, "here/here/g", None),
        ]);
        let charge = 2 * link_target_steps(Path::new(target));

        assert_limit(&format!("{} bytes", target.len()), &bytes, charge);
    }
}

#[test]
fn an_entry_after_a_refused_path_resolves_on_its_own_count() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(0);
    builder
        .append_data(&mut header, "after", std::io::empty())
        .unwrap();
    let mut bytes = siblings(PARENT);
    bytes.truncate(bytes.len() - 1024);
    bytes.extend(builder.into_inner().unwrap());

    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, &bytes).unwrap();

    let report =
        injected_link_limit::with(STEPS - 1, || verify_archive(&archive, &config()).unwrap());

    let paths: Vec<&Path> = report
        .issues()
        .iter()
        .filter_map(crate::VerificationIssue::entry_path)
        .collect();
    assert!(!paths.contains(&Path::new("after")), "{paths:?}");
}

/// A link of the destination that names it by an absolute path is charged for
/// the part below the destination, so the destination's own depth is free.
#[test]
fn an_absolute_link_of_the_destination_is_charged_below_the_destination_only() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(0);
    builder
        .append_data(&mut header, "abs/g", std::io::empty())
        .unwrap();
    let bytes = builder.into_inner().unwrap();

    let below = link_target_steps(Path::new(BELOW));
    assert!(below > MIN_LINK_STEPS);
    for (limit, refused) in [(below - 1, true), (below, false), (below + 1, false)] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, &bytes).unwrap();
        let dest = dir.path().canonicalize().unwrap().join("dest");
        std::fs::create_dir_all(dest.join("d")).unwrap();
        std::fs::create_dir(dest.join("end")).unwrap();
        std::os::unix::fs::symlink(dest.join(BELOW), dest.join("abs")).unwrap();
        let config = config();

        let (checked, extracted) = injected_link_limit::with(limit, || {
            let checked = ListRequest::new(&config)
                .for_extraction(&archive, DecodeReuse::default())
                .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
            (
                checked,
                ExtractRequest::new(&config).extract(&archive, &dest),
            )
        });

        assert_eq!(extracted.is_err(), refused, "{limit}: {extracted:?}");
        assert_eq!(
            checked.err().as_ref().map(refusal),
            extracted.err().as_ref().map(refusal),
            "{limit}"
        );
    }
}

#[test]
fn a_target_is_charged_at_least_the_minimum_and_by_its_length() {
    let charge = |target: &str| link_target_steps(Path::new(target));
    assert_eq!(charge("."), MIN_LINK_STEPS);
    assert_eq!(charge("a/../b"), MIN_LINK_STEPS);
    assert!(charge(&"a/".repeat(MIN_LINK_STEPS + 1)) > MIN_LINK_STEPS);
    assert!(charge(&format!("{}a", "./".repeat(100))) > MIN_LINK_STEPS);
}

#[test]
fn a_path_through_as_many_links_as_the_host_follows_is_accepted() {
    let dirs: Vec<String> = (1..=MAX_SYMLINK_HOPS)
        .map(|index| format!("s{index}/"))
        .collect();
    let links: Vec<(String, String)> = (0..MAX_SYMLINK_HOPS)
        .map(|index| match index {
            0 => ("j0".to_owned(), "s1".to_owned()),
            _ => (format!("s{index}/j{index}"), format!("../s{}", index + 1)),
        })
        .collect();
    let through: Vec<String> = (0..MAX_SYMLINK_HOPS)
        .map(|index| format!("j{index}"))
        .collect();
    let through = through.join("/");
    let file = format!("s{MAX_SYMLINK_HOPS}/f");
    let parent = format!("{through}/g");
    let target = format!("{through}/f");

    let mut members: Vec<(EntryType, &str, Option<&str>)> = dirs
        .iter()
        .map(|dir| (EntryType::Directory, dir.as_str(), None))
        .collect();
    members.push((EntryType::Regular, &file, None));
    members.extend(
        links
            .iter()
            .map(|(at, to)| (EntryType::Symlink, at.as_str(), Some(to.as_str()))),
    );
    members.push((EntryType::Regular, &parent, None));
    members.push((EntryType::Link, "probe", Some(&target)));

    let outcomes = run(&tar_of(&members));

    assert_eq!(outcomes.extracted, None, "extraction");
    assert!(!outcomes.list_refused, "list");
    assert_eq!(outcomes.verified, Vec::new(), "verify");
    assert_eq!(outcomes.sunk, None, "sink");
    assert_eq!(outcomes.checked, None, "check");
}
