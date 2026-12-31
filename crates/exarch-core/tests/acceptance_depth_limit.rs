//! `max_path_depth` holds where an entry lands through a symlink and what a
//! link target spells, in `verify`, extraction, the destination check and the
//! sink alike.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::io::Cursor;
use std::num::NonZeroUsize;
use std::os::unix::fs::symlink;
use std::path::Path;

use common::RawEntry;
use common::solid_copy_7z;
use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::DestinationPreflight;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::MemorySink;
use exarch_core::PathModel;
use exarch_core::PolicySetting;
use exarch_core::SecurityConfig;
use exarch_core::SeekableFormat;
use exarch_core::SinkExtractRequest;
use exarch_core::verify_archive;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use sink_support::zip_archive;
use sink_support::zip_dir;
use sink_support::zip_file;
use sink_support::zip_symlink;
use tempfile::TempDir;

/// The depth limit of the refused runs.
const LIMIT: usize = 3;

/// A limit that admits everything the refused runs spell.
const RAISED: usize = 8;

#[derive(Debug, Clone, Copy)]
enum Entry<'a> {
    Dir(&'a str),
    File(&'a str),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
}

#[derive(Debug, Clone, Copy)]
enum Format {
    Tar,
    Zip,
    SevenZ,
}

const FORMATS: [Format; 3] = [Format::Tar, Format::Zip, Format::SevenZ];

impl Format {
    const fn file_name(self) -> &'static str {
        match self {
            Self::Tar => "a.tar",
            Self::Zip => "a.zip",
            Self::SevenZ => "a.7z",
        }
    }

    fn archive(self, entries: &[Entry<'_>]) -> Vec<u8> {
        match self {
            Self::Tar => tar_archive(
                &entries
                    .iter()
                    .map(|entry| match *entry {
                        Entry::Dir(name) => tar_dir(name),
                        Entry::File(name) => tar_file(name, b"x"),
                        Entry::Symlink(name, target) => tar_symlink(name, target),
                        Entry::Hardlink(name, target) => tar_hardlink(name, target),
                    })
                    .collect::<Vec<_>>(),
            ),
            Self::Zip => zip_archive(
                entries
                    .iter()
                    .map(|entry| match *entry {
                        Entry::Dir(name) => zip_dir(name),
                        Entry::File(name) => zip_file(name, b"x"),
                        Entry::Symlink(name, target) => zip_symlink(name, target),
                        Entry::Hardlink(..) => unreachable!("ZIP has no hardlinks"),
                    })
                    .collect(),
            ),
            Self::SevenZ => solid_copy_7z(
                &entries
                    .iter()
                    .map(|entry| match *entry {
                        Entry::Dir(name) => RawEntry::Dir(name.trim_end_matches('/')),
                        Entry::File(name) => RawEntry::File(name, b"x"),
                        Entry::Symlink(name, target) => RawEntry::Link(name, target.as_bytes()),
                        Entry::Hardlink(..) => unreachable!("7z has no hardlinks"),
                    })
                    .collect::<Vec<_>>(),
            ),
        }
    }
}

fn config(depth: usize) -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
        .with_allow_solid_archives(true)
        .with_max_path_depth(NonZeroUsize::new(depth).unwrap())
}

#[track_caller]
fn assert_depth_refusal(error: &ArchiveError, label: &str) {
    let cause = match error {
        ArchiveError::PartialExtraction(partial) => partial.cause(),
        other => other,
    };
    let kind = cause.ffi_kind();
    assert_eq!(
        kind.sub_code().map(exarch_core::SubCode::as_str),
        Some("PATH_DEPTH"),
        "{label}: {error}"
    );
    assert_eq!(
        kind.relaxable_by(),
        Some(PolicySetting::MaxPathDepth),
        "{label}: {error}"
    );
}

struct Fixture {
    _dir: TempDir,
    archive: std::path::PathBuf,
    dest: std::path::PathBuf,
}

fn fixture(format: Format, bytes: &[u8]) -> Fixture {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(format.file_name());
    std::fs::write(&archive, bytes).unwrap();
    let dest = dir.path().join("dest");
    Fixture {
        _dir: dir,
        archive,
        dest,
    }
}

fn extract(
    fixture: &Fixture,
    config: &SecurityConfig,
    preflight: DestinationPreflight,
) -> Result<(), ArchiveError> {
    let options = ExtractionOptions::default()
        .with_existing_files(ExistingFiles::Overwrite)
        .with_preflight(preflight);
    ExtractRequest::new(config)
        .with_options(options)
        .extract(&fixture.archive, &fixture.dest)
        .map(drop)
}

fn sink(format: Format, bytes: &[u8], config: &SecurityConfig) -> Result<(), ArchiveError> {
    let source = Cursor::new(bytes.to_vec());
    let reader = match format {
        Format::Tar => ArchiveReader::tar(source, None),
        Format::Zip => ArchiveReader::seekable(source, SeekableFormat::Zip),
        Format::SevenZ => ArchiveReader::seekable(source, SeekableFormat::SevenZ),
    };
    let mut memory = MemorySink::default().with_path_model(PathModel::Host);
    SinkExtractRequest::new(config)
        .extract(reader, &mut memory)
        .map(drop)
}

/// Every view accepts `entries` under a depth limit of `depth`. `verify` is not
/// asked about 7z, whose link targets it leaves unread.
#[track_caller]
fn assert_accepted(format: Format, entries: &[Entry<'_>], depth: usize) {
    let bytes = format.archive(entries);
    let config = config(depth);
    let fixture = fixture(format, &bytes);
    let label = format!("{format:?} {entries:?} at {depth}");

    if !matches!(format, Format::SevenZ) {
        let report = verify_archive(&fixture.archive, &config).unwrap();
        assert!(
            report
                .issues()
                .iter()
                .all(|issue| issue.ffi_kind().is_none()),
            "{label}: verify {:?}",
            report.issues()
        );
    }
    sink(format, &bytes, &config).expect(&label);
    // Absent, then existing.
    extract(&fixture, &config, DestinationPreflight::Off).expect(&label);
    std::fs::remove_dir_all(&fixture.dest).unwrap();
    std::fs::create_dir(&fixture.dest).unwrap();
    extract(&fixture, &config, DestinationPreflight::Check).expect(&label);
}

/// Every view refuses `entries` for their depth under [`LIMIT`], a checked run
/// writes nothing, and `below` is never created. `verify` is not asked about
/// 7z, whose link targets it leaves unread.
#[track_caller]
fn assert_refused(format: Format, entries: &[Entry<'_>], below: Option<&str>) {
    let bytes = format.archive(entries);
    let config = config(LIMIT);
    let fixture = fixture(format, &bytes);
    let label = format!("{format:?} {entries:?}");

    if !matches!(format, Format::SevenZ) {
        let report = verify_archive(&fixture.archive, &config).unwrap();
        assert!(
            report.issues().iter().any(|issue| issue
                .ffi_kind()
                .is_some_and(
                    |kind| kind.sub_code().map(exarch_core::SubCode::as_str) == Some("PATH_DEPTH")
                )),
            "{label}: verify {:?}",
            report.issues()
        );
    }
    let sunk = sink(format, &bytes, &config).expect_err(&label);
    assert_depth_refusal(&sunk, &format!("{label}: sink"));

    for existing in [false, true] {
        if existing {
            std::fs::create_dir_all(&fixture.dest).unwrap();
        }
        let extracted = extract(&fixture, &config, DestinationPreflight::Off).expect_err(&label);
        assert_depth_refusal(&extracted, &format!("{label}: extract"));
        if let Some(below) = below {
            assert!(!fixture.dest.join(below).exists(), "{label}: {below}");
        }
        if fixture.dest.exists() {
            std::fs::remove_dir_all(&fixture.dest).unwrap();
        }
    }

    std::fs::create_dir(&fixture.dest).unwrap();
    let checked = extract(&fixture, &config, DestinationPreflight::Check).expect_err(&label);
    assert!(
        !matches!(checked, ArchiveError::PartialExtraction(_)),
        "{label}: {checked}"
    );
    assert_depth_refusal(&checked, &format!("{label}: check"));
    assert!(
        std::fs::read_dir(&fixture.dest).unwrap().next().is_none(),
        "{label}: the checked run wrote"
    );
}

use Entry::Dir;
use Entry::File;
use Entry::Hardlink;
use Entry::Symlink;

/// `ln` leads two levels down.
const LINKED: [Entry<'static>; 3] = [Dir("d1/"), Dir("d1/d2/"), Symlink("ln", "d1/d2")];

fn linked(entry: Entry<'static>) -> Vec<Entry<'static>> {
    LINKED.into_iter().chain([entry]).collect()
}

#[test]
fn entry_landing_at_the_depth_limit_through_a_symlink_is_accepted() {
    for format in FORMATS {
        assert_accepted(format, &linked(File("ln/f")), LIMIT);
        assert_accepted(format, &linked(Dir("ln/a/")), LIMIT);
    }
    assert_accepted(
        Format::Tar,
        &[
            Dir("d1/"),
            Dir("d1/d2/"),
            Symlink("ln", "d1/d2"),
            File("t"),
            Hardlink("ln/h", "t"),
        ],
        LIMIT,
    );
}

#[test]
fn entry_landing_over_the_depth_limit_through_a_symlink_is_refused() {
    for format in FORMATS {
        for entry in [File("ln/a/f"), Dir("ln/a/b/")] {
            let entries = linked(entry);
            assert_refused(format, &entries, Some("d1/d2/a"));
            assert_accepted(format, &entries, RAISED);
        }
    }
    let entries = [
        Dir("d1/"),
        Dir("d1/d2/"),
        Symlink("ln", "d1/d2"),
        File("t"),
        Hardlink("ln/a/h", "t"),
    ];
    assert_refused(Format::Tar, &entries, Some("d1/d2/a"));
    assert_accepted(Format::Tar, &entries, RAISED);
}

#[test]
fn entry_landing_over_the_depth_limit_with_missing_parents_is_refused() {
    for format in FORMATS {
        let entries = [
            Dir("d1/"),
            Dir("d1/d2/"),
            Symlink("ln", "d1/d2"),
            File("ln/a/b"),
        ];
        assert_refused(format, &entries[..], Some("d1/d2/a"));
    }
}

#[test]
fn entry_landing_over_the_depth_limit_through_a_link_stored_before_its_target_is_refused() {
    for format in FORMATS {
        let entries = [
            Symlink("ln", "d1/d2"),
            Dir("d1/"),
            Dir("d1/d2/"),
            File("ln/a/f"),
        ];
        assert_refused(format, &entries, Some("d1/d2/a"));
        assert_accepted(format, &entries, RAISED);
    }
}

#[test]
fn entry_landing_through_a_destination_link_is_held_to_the_depth_limit() {
    for format in FORMATS {
        for (name, refused) in [("ln/f", false), ("ln/a/f", true)] {
            let entries = [File(name)];
            let bytes = format.archive(&entries);
            for preflight in [DestinationPreflight::Off, DestinationPreflight::Check] {
                let fixture = fixture(format, &bytes);
                std::fs::create_dir_all(fixture.dest.join("d1/d2")).unwrap();
                symlink("d1/d2", fixture.dest.join("ln")).unwrap();
                let before = sink_support::walk(&fixture.dest);
                let label = format!("{format:?} {name} {preflight:?}");

                let outcome = extract(&fixture, &config(LIMIT), preflight);

                if refused {
                    assert_depth_refusal(&outcome.expect_err(&label), &label);
                    assert_eq!(sink_support::walk(&fixture.dest), before, "{label}");
                    extract(&fixture, &config(RAISED), preflight).expect(&label);
                } else {
                    outcome.expect(&label);
                }
            }
        }
    }
}

#[test]
fn symlink_target_at_the_depth_limit_is_accepted() {
    for format in FORMATS {
        // Three names.
        assert_accepted(format, &[Symlink("l", "a/b/c")], LIMIT);
        // Three `..`.
        assert_accepted(
            format,
            &[Dir("p/"), Dir("p/q/"), Symlink("p/q/l", "../../p/q/../f")],
            LIMIT,
        );
        // Both at once.
        assert_accepted(
            format,
            &[
                Dir("p/"),
                Dir("p/a/"),
                Dir("p/b/"),
                Dir("p/q/"),
                Symlink("p/q/l", "../a/../b/../../c"),
            ],
            RAISED,
        );
    }
}

#[test]
fn symlink_target_over_the_depth_limit_in_names_is_refused() {
    for format in FORMATS {
        let entries = [Symlink("l", "a/b/c/d")];
        assert_refused(format, &entries, Some("l"));
        assert_accepted(format, &entries, RAISED);
    }
}

#[test]
fn symlink_target_over_the_depth_limit_in_parent_components_is_refused() {
    for format in FORMATS {
        let entries = [
            Dir("p/"),
            Dir("p/q/"),
            Symlink("p/q/l", "../../p/../p/../f"),
        ];
        assert_refused(format, &entries, Some("p/q/l"));
        assert_accepted(format, &entries, RAISED);
    }
}

#[test]
fn hardlink_target_at_the_depth_limit_in_names_is_accepted() {
    assert_accepted(Format::Tar, &[File("a/b/c"), Hardlink("h", "a/b/c")], LIMIT);
}

#[test]
fn hardlink_target_over_the_depth_limit_in_names_is_refused() {
    assert_refused(Format::Tar, &[Hardlink("h", "a/b/c/d")], Some("h"));
    assert_accepted(
        Format::Tar,
        &[File("a/b/c/d"), Hardlink("h", "a/b/c/d")],
        RAISED,
    );
}

fn extraction_cause(format: Format, entries: &[Entry<'_>]) -> ArchiveError {
    let fixture = fixture(format, &format.archive(entries));

    let error = extract(&fixture, &config(LIMIT), DestinationPreflight::Off)
        .expect_err("a link target over the limit or leaving the destination");

    match error {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    }
}

#[test]
fn hardlink_target_parent_components_are_held_to_the_depth_limit() {
    // At the limit the target is still refused, but not for its depth.
    for (target, too_deep) in [("f/../../../f", false), ("f/../../../../f", true)] {
        let error = extraction_cause(Format::Tar, &[File("f"), Hardlink("h", target)]);

        if too_deep {
            assert_depth_refusal(&error, target);
        } else {
            assert_ne!(
                error
                    .ffi_kind()
                    .sub_code()
                    .map(exarch_core::SubCode::as_str),
                Some("PATH_DEPTH"),
                "{error}"
            );
        }
    }
}

#[test]
fn link_target_that_leaves_the_destination_from_its_start_is_an_escape_over_the_depth_limit() {
    for target in ["../../../f", "../../../../f"] {
        let error = extraction_cause(Format::Tar, &[File("f"), Hardlink("h", target)]);
        assert_matches!(error, ArchiveError::HardlinkEscape { .. }, "{target}");
    }
    for format in FORMATS {
        let error = extraction_cause(format, &[Symlink("l", "../../../../f")]);
        assert_matches!(error, ArchiveError::SymlinkEscape { .. }, "{format:?}");
    }
}

#[test]
fn symlink_whose_target_would_land_over_the_depth_limit_is_accepted() {
    for format in FORMATS {
        assert_accepted(
            format,
            &[Dir("p/"), Dir("p/q/"), Symlink("p/q/l", "x/y/z")],
            LIMIT,
        );
    }
}

#[test]
fn archive_without_links_is_judged_as_before_at_the_depth_limit() {
    for format in FORMATS {
        assert_accepted(format, &[File("a/b/c")], LIMIT);
    }
    let bytes = Format::Tar.archive(&[File("a/b/c/d")]);
    let fixture = fixture(Format::Tar, &bytes);
    let error = extract(&fixture, &config(LIMIT), DestinationPreflight::Off)
        .expect_err("a path over the limit");
    assert_depth_refusal(&error, "path");
    assert!(!Path::new(&fixture.dest).join("a/b/c/d").exists());
}
