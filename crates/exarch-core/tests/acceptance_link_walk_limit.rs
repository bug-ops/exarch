//! Extraction limits how far a path is resolved through symbolic links, and
//! `verify`, `list`, the sink and `check_destination` apply the same limit.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZeroUsize;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::DestinationPreflight;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use link_views::Format;
use link_views::cause;
use link_views::refusal;
use tar::EntryType;
use tempfile::TempDir;

/// Components of every directory the links lead through.
const COMPONENTS: usize = 16;

/// Links in one path, just within the limit.
const WITHIN: usize = 16;

/// Links in one path, just past the limit and within the hop limit of every
/// platform.
const PAST: usize = 17;

fn config() -> SecurityConfig {
    link_views::config().with_max_path_depth(NonZeroUsize::new(200).unwrap())
}

fn member(builder: &mut tar::Builder<Vec<u8>>, kind: EntryType, name: &str, link: Option<&str>) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(0o755);
    header.set_size(0);
    match link {
        Some(target) => builder.append_link(&mut header, name, target).unwrap(),
        None => builder
            .append_data(&mut header, name, std::io::empty())
            .unwrap(),
    }
}

fn nested(index: usize) -> String {
    let mut path = PathBuf::from(format!("s{index}"));
    path.extend((1..COMPONENTS).map(|level| format!("c{level}")));
    path.to_str().unwrap().to_owned()
}

/// The path that names all `links` symlinks, each found in the sibling
/// directory the one before it leads to.
fn through(links: usize) -> String {
    let names: Vec<String> = (0..links).map(|index| format!("j{index}")).collect();
    names.join("/")
}

/// `links` symlinks between sibling directories, a file in the last one, and
/// `probe`.
fn archive(links: usize, probe: (EntryType, &str, Option<&str>)) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for index in 1..=links {
        let dir = format!("{}/", nested(index));
        member(&mut builder, EntryType::Directory, &dir, None);
    }
    member(
        &mut builder,
        EntryType::Regular,
        &format!("{}/f", nested(links)),
        None,
    );
    member(&mut builder, EntryType::Symlink, "j0", Some(&nested(1)));
    for index in 1..links {
        let target = format!("{}{}", "../".repeat(COMPONENTS), nested(index + 1));
        member(
            &mut builder,
            EntryType::Symlink,
            &format!("{}/j{index}", nested(index)),
            Some(&target),
        );
    }
    member(&mut builder, probe.0, probe.1, probe.2);
    builder.into_inner().unwrap()
}

/// The check and the extraction that runs it first, neither of which may write.
fn check(bytes: &[u8]) -> [Result<(), ArchiveError>; 2] {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, bytes).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    let config = config();

    let checked = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    assert!(std::fs::read_dir(&dest).unwrap().next().is_none());

    let options = ExtractionOptions::default()
        .with_existing_files(ExistingFiles::Overwrite)
        .with_preflight(DestinationPreflight::Check);
    let preflighted = ExtractRequest::new(&config)
        .with_options(options)
        .extract(&archive, &dest)
        .map(drop);
    if preflighted.is_err() {
        assert!(std::fs::read_dir(&dest).unwrap().next().is_none());
    }
    [checked, preflighted]
}

fn assert_limited(probe: impl Fn(usize) -> (EntryType, String, Option<String>)) {
    let build = |links| {
        let (kind, name, target) = probe(links);
        archive(links, (kind, &name, target.as_deref()))
    };

    let within = build(WITHIN);
    link_views::run(Format::Tar, &within, &config()).assert_accepted("within the limit");
    for outcome in check(&within) {
        outcome.unwrap();
    }

    let past = build(PAST);
    let views = link_views::run(Format::Tar, &past, &config());
    let extracted = views
        .extract
        .as_ref()
        .expect_err("extraction refuses past the limit");
    let expected = refusal(cause(extracted));
    views.assert_refused("past the limit", &expected);
    for outcome in check(&past) {
        let error = outcome.expect_err("the check refuses past the limit");
        assert_eq!(refusal(cause(&error)), expected, "{error}");
    }
}

#[test]
fn resolution_of_an_entry_parent_through_symbolic_links_is_limited() {
    assert_limited(|links| (EntryType::Regular, format!("{}/g", through(links)), None));
}

#[test]
fn resolution_of_a_symlink_target_through_symbolic_links_is_limited() {
    assert_limited(|links| {
        let target = format!("{}/f", through(links));
        (EntryType::Symlink, "probe".to_owned(), Some(target))
    });
}
