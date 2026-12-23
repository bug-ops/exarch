//! A listing that precedes an extraction fails as the extraction does (#1532).

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::assert_matches;
use std::io::Cursor;
use std::io::Write as _;
use std::num::NonZeroU64;
use std::num::NonZeroUsize;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::RepeatedPaths;
use exarch_core::SecurityConfig;
use sevenz_rust2::ArchiveWriter;
use sevenz_rust2::SourceReader;
use tar::EntryType;
use tempfile::TempDir;

#[derive(Clone, Copy, Debug)]
enum Entry<'a> {
    Dir(&'a str),
    File(&'a str, usize),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
}

fn tar_archive(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        match *entry {
            Entry::Dir(name) => {
                header.set_entry_type(EntryType::Directory);
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .unwrap();
            }
            Entry::File(name, size) => {
                header.set_size(size as u64);
                builder
                    .append_data(&mut header, name, vec![b'x'; size].as_slice())
                    .unwrap();
            }
            Entry::Symlink(name, target) => {
                header.set_entry_type(EntryType::Symlink);
                builder.append_link(&mut header, name, target).unwrap();
            }
            Entry::Hardlink(name, target) => {
                header.set_entry_type(EntryType::Link);
                builder.append_link(&mut header, name, target).unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn zip_archive(entries: &[Entry<'_>]) -> Vec<u8> {
    let options = zip::write::SimpleFileOptions::default();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for entry in entries {
        match *entry {
            Entry::Dir(name) => writer.add_directory(name, options).unwrap(),
            Entry::File(name, size) => {
                writer.start_file(name, options).unwrap();
                writer.write_all(&vec![b'x'; size]).unwrap();
            }
            Entry::Symlink(name, target) => writer.add_symlink(name, target, options).unwrap(),
            Entry::Hardlink(..) => unreachable!("ZIP has no hardlinks"),
        }
    }
    writer.finish().unwrap().into_inner()
}

const UNIX_SYMLINK: u32 = 0x8000 | (0o120_777 << 16);

fn sevenz_entry(name: &str, attributes: u32) -> sevenz_rust2::ArchiveEntry {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
    entry.has_windows_attributes = attributes != 0;
    entry.windows_attributes = attributes;
    entry
}

/// One block per file.
fn sevenz_archive(entries: &[(&str, u32, usize)]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for &(name, attributes, size) in entries {
        writer
            .push_archive_entry(
                sevenz_entry(name, attributes),
                Some(Cursor::new(vec![b'x'; size])),
            )
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn solid_sevenz_archive(entries: &[(&str, usize)]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let (files, readers) = entries
        .iter()
        .map(|&(name, size)| {
            let reader = SourceReader::from(Cursor::new(vec![b'x'; size]));
            (sevenz_entry(name, 0), reader)
        })
        .unzip();
    writer.push_archive_entries(files, readers).unwrap();
    writer.finish().unwrap().into_inner()
}

/// The refusal of the listing before an extraction, and of the extraction into
/// an empty destination, both under `existing`.
fn refusals(
    name: &str,
    bytes: &[u8],
    config: &SecurityConfig,
    existing: ExistingFiles,
) -> (ArchiveError, ArchiveError) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();

    let listed = ListRequest::new(config)
        .with_options(ListOptions::default().with_existing_files(existing))
        .for_extraction(&archive, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    let extracted = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, dir.path().join("out"))
        .unwrap_err();
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };
    (listed, extracted)
}

/// The listing and the extraction refuse `bytes` alike, with a message holding
/// `expected`.
#[track_caller]
fn assert_alike(
    name: &str,
    bytes: &[u8],
    config: &SecurityConfig,
    existing: ExistingFiles,
    expected: &str,
) {
    let (listed, extracted) = refusals(name, bytes, config, existing);
    assert!(
        extracted.to_string().contains(expected),
        "{name} {existing:?}: extract: {extracted}"
    );
    assert_eq!(
        listed.error_code(),
        extracted.error_code(),
        "{name} {existing:?}: list: {listed}, extract: {extracted}"
    );
    // An occupied path names the destination, which a listing has none of.
    if !matches!(extracted, ArchiveError::DestinationOccupied { .. }) {
        assert_eq!(
            listed.to_string(),
            extracted.to_string(),
            "{name} {existing:?}"
        );
    }
}

fn links_allowed() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
}

fn small_files() -> SecurityConfig {
    SecurityConfig::default().with_max_file_size(NonZeroU64::new(100).unwrap())
}

const BANNED: &str = "banned path component: .git";

#[test]
fn the_entry_the_listing_stops_in_is_refused_by_name_first() {
    let long = "n".repeat(5000);
    let long_name = format!(".git/{}", "n".repeat(300));
    let skip = ExistingFiles::Skip;
    for entries in [
        [Entry::Symlink(".git/d", &long)],
        [Entry::Hardlink(".git/h", &long)],
    ] {
        assert_alike(
            "a.tar",
            &tar_archive(&entries),
            &links_allowed(),
            skip,
            BANNED,
        );
    }
    let big = [Entry::File(".git/big", 200)];
    assert_alike("a.tar", &tar_archive(&big), &small_files(), skip, BANNED);
    assert_alike("a.zip", &zip_archive(&big), &small_files(), skip, BANNED);
    let named = [Entry::File(&long_name, 1)];
    assert_alike(
        "a.tar",
        &tar_archive(&named),
        &SecurityConfig::default(),
        skip,
        BANNED,
    );
    assert_alike(
        "a.zip",
        &zip_archive(&named),
        &SecurityConfig::default(),
        skip,
        BANNED,
    );
    let counted = [Entry::File("ok", 1), Entry::File(".git/c", 1)];
    let one_file = SecurityConfig::default().with_max_file_count(NonZeroUsize::MIN);
    assert_alike("a.tar", &tar_archive(&counted), &one_file, skip, BANNED);
    let sevenz = sevenz_archive(&[(".git/big", 0, 200)]);
    assert_alike("a.7z", &sevenz, &small_files(), skip, BANNED);
}

/// The link policy precedes the quota of a link entry.
#[test]
fn a_disallowed_link_the_listing_stops_in_is_refused_by_the_policy() {
    let long = "n".repeat(5000);
    for (entry, expected) in [
        (Entry::Symlink("l", &long), "symlinks not allowed"),
        (Entry::Hardlink("h", &long), "hardlinks not allowed"),
    ] {
        assert_alike(
            "a.tar",
            &tar_archive(&[entry]),
            &SecurityConfig::default(),
            ExistingFiles::Skip,
            expected,
        );
    }
}

#[test]
fn a_repeat_does_not_end_the_search_for_the_first_refusal() {
    let long = "n".repeat(302);
    let file_over_file = [
        Entry::File("a", 1),
        Entry::File("a", 1),
        Entry::File(".git/config", 1),
        Entry::Symlink("d", &long),
    ];
    for existing in [
        ExistingFiles::Skip,
        ExistingFiles::Refuse,
        ExistingFiles::Overwrite,
    ] {
        let bytes = tar_archive(&file_over_file);
        assert_alike("a.tar", &bytes, &links_allowed(), existing, BANNED);
    }

    let file_over_directory = [
        Entry::Dir("d"),
        Entry::File("d", 1),
        Entry::File(".git/config", 1),
        Entry::Symlink("s", &long),
    ];
    let bytes = tar_archive(&file_over_directory);
    assert_alike(
        "a.tar",
        &bytes,
        &links_allowed(),
        ExistingFiles::Skip,
        BANNED,
    );
    assert_alike(
        "a.tar",
        &bytes,
        &links_allowed(),
        ExistingFiles::Refuse,
        "directory at d",
    );
    let refusing = links_allowed().with_repeated_paths(RepeatedPaths::Refuse);
    assert_alike(
        "a.tar",
        &bytes,
        &refusing,
        ExistingFiles::Skip,
        "named twice",
    );
}

#[cfg(unix)]
#[test]
fn a_repeated_symlink_does_not_end_the_search_for_the_first_refusal() {
    let long = "n".repeat(302);
    let entries = [
        Entry::Symlink("s", "t"),
        Entry::Symlink("s", "t"),
        Entry::File(".git/config", 1),
        Entry::Symlink("d", &long),
    ];
    assert_alike(
        "a.tar",
        &tar_archive(&entries),
        &links_allowed(),
        ExistingFiles::Overwrite,
        BANNED,
    );
}

/// Extraction admits a 7z archive as a whole before it looks at any entry.
#[test]
fn a_solid_seven_zip_is_refused_before_its_entries() {
    let bytes = solid_sevenz_archive(&[(".git/config", 1), ("big", 200)]);
    let skip = ExistingFiles::Skip;
    assert_alike("a.7z", &bytes, &small_files(), skip, "solid");
    let solid = small_files().with_allow_solid_archives(true);
    assert_alike("a.7z", &bytes, &solid, skip, BANNED);
}

/// A reparse point is refused whatever the link policy.
#[test]
fn a_seven_zip_reparse_point_is_refused_where_extraction_refuses_it() {
    const REPARSE_POINT: u32 = 0x400;
    let skip = ExistingFiles::Skip;
    let banned = sevenz_archive(&[(".git/link", REPARSE_POINT, 200)]);
    assert_alike("a.7z", &banned, &small_files(), skip, BANNED);
    let listed = sevenz_archive(&[("link", REPARSE_POINT, 1), ("big", 0, 200)]);
    assert_alike("a.7z", &listed, &small_files(), skip, "reparse");
}

/// An empty link target in the file table is the listing's own refusal, which
/// an earlier refused name still precedes.
#[test]
fn an_empty_seven_zip_link_target_yields_to_an_earlier_refused_name() {
    let skip = ExistingFiles::Skip;
    let banned = sevenz_archive(&[(".git/config", 0, 1), ("link", UNIX_SYMLINK, 0)]);
    assert_alike("a.7z", &banned, &links_allowed(), skip, BANNED);
    let alone = sevenz_archive(&[("link", UNIX_SYMLINK, 0)]);
    let (refused, _) = refusals("a.7z", &alone, &SecurityConfig::default(), skip);
    assert!(
        refused.to_string().contains("symlink target is empty"),
        "{refused}"
    );
}

/// No placement conflict precedes a later refusal of the 7z file table.
#[test]
fn a_seven_zip_placement_conflict_yields_to_a_later_refused_name() {
    let traversal = sevenz_archive(&[("d", 0, 1), ("d/x", 0, 1), ("../evil", 0, 1)]);
    assert_alike(
        "a.7z",
        &traversal,
        &SecurityConfig::default(),
        ExistingFiles::Skip,
        "traversal",
    );
}

/// 7z extraction checks the whole file table, entry by entry, before it places
/// anything.
#[cfg(unix)]
#[test]
fn a_seven_zip_is_judged_in_the_order_of_its_file_table_checks() {
    let skip = ExistingFiles::Skip;
    let big_after = sevenz_archive(&[
        (".alink", UNIX_SYMLINK, 1),
        (".git/config", 0, 1),
        ("zz_big", 0, 200),
    ]);
    let limits = links_allowed().with_max_file_size(NonZeroU64::new(100).unwrap());
    assert_alike("a.7z", &big_after, &limits, skip, BANNED);
    let refusing = SecurityConfig::default().with_max_file_size(NonZeroU64::new(100).unwrap());
    let (listed, _) = refusals("a.7z", &big_after, &refusing, skip);
    assert!(
        listed.to_string().contains("symlinks not allowed"),
        "{listed}"
    );
    let empty_last = sevenz_archive(&[
        ("ok", UNIX_SYMLINK, 1),
        (".git/config", 0, 1),
        ("e", UNIX_SYMLINK, 0),
    ]);
    assert_alike("a.7z", &empty_last, &links_allowed(), skip, BANNED);
    let empty_first = sevenz_archive(&[("e", UNIX_SYMLINK, 0), ("big", 0, 200)]);
    assert_alike("a.7z", &empty_first, &limits, skip, "target is empty");
}

/// The 7z ratio check precedes the quota.
#[test]
fn a_seven_zip_bomb_past_the_size_limit_is_a_bomb() {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer
        .push_archive_entry(
            sevenz_entry("zeros", 0),
            Some(Cursor::new(vec![0_u8; 100_000])),
        )
        .unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    let config = SecurityConfig::default().with_max_file_size(NonZeroU64::new(100).unwrap());
    assert_alike("a.7z", &bytes, &config, ExistingFiles::Skip, "zip bomb");
}

/// The quota of an entry precedes the conflict with what holds its parent.
#[test]
fn an_over_quota_entry_below_a_file_is_a_quota_refusal() {
    let entries = [Entry::File("d", 1), Entry::File("d/x", 200)];
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
        ("a.7z", sevenz_archive(&[("d", 0, 1), ("d/x", 0, 200)])),
    ] {
        assert_alike(
            name,
            &bytes,
            &small_files(),
            ExistingFiles::Skip,
            "single file size",
        );
    }
}

/// `Overwrite` never puts a file over a directory, nor a directory over a
/// file, and `RepeatedPaths::Refuse` refuses every repeat.
#[test]
fn a_repeat_extraction_never_replaces_is_judged() {
    let file_over_directory = [
        Entry::Dir("d"),
        Entry::File("d", 1),
        Entry::File(".git/config", 1),
        Entry::File("big", 200),
    ];
    let directory_over_file = [
        Entry::File("d", 1),
        Entry::Dir("d"),
        Entry::File("big", 200),
    ];
    let file_over_file = [
        Entry::File("a", 1),
        Entry::File("a", 1),
        Entry::File("big", 200),
    ];
    let overwrite = ExistingFiles::Overwrite;
    let bytes = tar_archive(&file_over_directory);
    assert_alike("a.tar", &bytes, &small_files(), overwrite, "directory at d");
    let bytes = tar_archive(&directory_over_file);
    assert_alike("a.tar", &bytes, &small_files(), overwrite, "at d");
    let refusing = small_files().with_repeated_paths(RepeatedPaths::Refuse);
    let bytes = tar_archive(&file_over_file);
    assert_alike("a.tar", &bytes, &refusing, overwrite, "named twice");
}

/// Whatever an earlier entry holds, the listing before an extraction and the
/// extraction agree on the refusal that a later entry raises.
#[cfg(unix)]
#[test]
fn a_repeat_before_a_refusal_is_judged_as_extraction_judges_it() {
    let shapes = [
        Entry::Dir("a"),
        Entry::File("a", 1),
        Entry::Symlink("a", "t"),
        Entry::Symlink("a", "u"),
        Entry::Hardlink("a", "t"),
    ];
    let mut differing = Vec::new();
    for held in shapes {
        for arriving in shapes {
            let entries = [Entry::File("t", 1), held, arriving, Entry::File("big", 200)];
            let bytes = tar_archive(&entries);
            for repeated in [RepeatedPaths::KeepFirst, RepeatedPaths::Refuse] {
                let config = links_allowed()
                    .with_max_file_size(NonZeroU64::new(100).unwrap())
                    .with_repeated_paths(repeated);
                for existing in [
                    ExistingFiles::Skip,
                    ExistingFiles::Refuse,
                    ExistingFiles::Overwrite,
                ] {
                    let (listed, extracted) = refusals("a.tar", &bytes, &config, existing);
                    if listed.error_code() != extracted.error_code() {
                        differing.push(format!(
                            "{held:?} then {arriving:?}, {repeated:?}, {existing:?}: \
                             list: {listed}, extract: {extracted}"
                        ));
                    }
                }
            }
        }
    }
    assert!(differing.is_empty(), "{}", differing.join("\n"));
}

/// `Overwrite` keeps a symlink that already holds the arriving target, under
/// every spelling the volume matches. The temporary directory folds case and
/// normalization, as the default macOS volume does.
#[cfg(target_os = "macos")]
#[test]
fn a_repeated_symlink_under_an_alias_is_unchanged() {
    let config = links_allowed().with_max_file_size(NonZeroU64::new(100).unwrap());
    for (first, again) in [("l", "L"), ("d/l", "D/l"), ("\u{e9}", "e\u{301}")] {
        let entries = [
            Entry::Symlink(first, "x"),
            Entry::Symlink(again, "x"),
            Entry::File("big", 200),
        ];
        assert_alike(
            "a.tar",
            &tar_archive(&entries),
            &config,
            ExistingFiles::Overwrite,
            "single file size",
        );
    }
}

/// The parents of the entry the listing stops in are not vetted: extraction
/// charges its quota before it creates them.
#[test]
fn an_over_quota_entry_below_a_file_is_a_quota_refusal_with_links_allowed() {
    let entries = [Entry::File("d", 1), Entry::File("d/x", 200)];
    let config = links_allowed().with_max_file_size(NonZeroU64::new(100).unwrap());
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
    ] {
        assert_alike(
            name,
            &bytes,
            &config,
            ExistingFiles::Skip,
            "single file size",
        );
    }
}

/// A TAR holding one entry of type `kind` at `name`, without a linkname.
fn bare_tar_entry(name: &str, kind: EntryType) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(0);
    builder
        .append_data(&mut header, name, std::io::empty())
        .unwrap();
    builder.into_inner().unwrap()
}

/// Extraction refuses a special file and a link without a linkname before it
/// judges their names, so a banned name does not replace that refusal.
#[test]
fn an_entry_refused_before_its_name_keeps_that_refusal() {
    for (name, kind, expected) in [
        (".git/x", EntryType::Fifo, "FIFO"),
        (".git/h", EntryType::Link, "target"),
    ] {
        assert_alike(
            "a.tar",
            &bare_tar_entry(name, kind),
            &links_allowed(),
            ExistingFiles::Skip,
            expected,
        );
    }
}

/// With nothing refused ahead of it, the listing keeps its own refusal.
#[test]
fn a_quota_refusal_stays_when_nothing_else_is_refused() {
    let entries = [Entry::File("ok", 1), Entry::File("big", 200)];
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
        ("a.7z", sevenz_archive(&[("ok", 0, 1), ("big", 0, 200)])),
    ] {
        assert_alike(
            name,
            &bytes,
            &small_files(),
            ExistingFiles::Skip,
            "single file size",
        );
    }
}

/// A listing told nothing about the policy leaves a replacement undecided.
#[test]
fn without_a_policy_a_replacement_keeps_the_listing_refusal() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    let entries = [
        Entry::Dir("d"),
        Entry::File("d", 1),
        Entry::File(".git/config", 1),
        Entry::File("big", 200),
    ];
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let listed = ListRequest::new(&small_files())
        .for_extraction(Path::new(&archive), DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    assert_matches!(listed, ArchiveError::QuotaExceeded { .. });
}
