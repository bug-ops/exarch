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
use exarch_core::EntryPosition;
use exarch_core::ExistingFiles;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::ProgressCallback;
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
/// The refusal of a host that cannot create symlinks.
const NO_SYMLINKS: &str = "symlinks are not supported on this platform";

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
/// an earlier refused name and a forbidding link policy still precede.
#[test]
fn an_empty_seven_zip_link_target_yields_to_an_earlier_refused_name() {
    let skip = ExistingFiles::Skip;
    let banned = sevenz_archive(&[(".git/config", 0, 1), ("link", UNIX_SYMLINK, 0)]);
    assert_alike("a.7z", &banned, &links_allowed(), skip, BANNED);
    let alone = sevenz_archive(&[("link", UNIX_SYMLINK, 0)]);
    assert_alike(
        "a.7z",
        &alone,
        &SecurityConfig::default(),
        skip,
        "symlinks not allowed",
    );
    // A host without symlinks refuses the link before it reads the target.
    let expected = if cfg!(unix) {
        "symlink target is empty"
    } else {
        NO_SYMLINKS
    };
    assert_alike("a.7z", &alone, &links_allowed(), skip, expected);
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

/// The listing for an extraction into an `out` that `occupy` filled, and that
/// extraction, refuse `bytes` alike.
#[track_caller]
fn assert_alike_into_under(
    config: &SecurityConfig,
    name: &str,
    bytes: &[u8],
    existing: ExistingFiles,
    occupy: fn(&Path),
    expected: &str,
) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    occupy(&out);

    let listed = ListRequest::new(config)
        .with_options(ListOptions::default().with_existing_files(existing))
        .for_extraction_into(&archive, &out, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    assert!(!out.join("big").exists(), "{name}: the listing wrote");
    let extracted = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, &out)
        .unwrap_err();
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    assert!(
        extracted.to_string().contains(expected),
        "{name} {existing:?}: extract: {extracted}"
    );
    assert_eq!(
        listed.to_string(),
        extracted.to_string(),
        "{name} {existing:?}"
    );
    // An occupied path is reported with the destination, which the text names.
    if !matches!(extracted, ArchiveError::DestinationOccupied { .. }) {
        assert_eq!(
            listed.occupancy(),
            extracted.occupancy(),
            "{name} {existing:?}"
        );
    }
}

#[track_caller]
fn assert_alike_into(
    name: &str,
    bytes: &[u8],
    existing: ExistingFiles,
    occupy: fn(&Path),
    expected: &str,
) {
    assert_alike_into_under(&small_files(), name, bytes, existing, occupy, expected);
}

#[cfg(unix)]
#[track_caller]
fn assert_alike_into_linked(
    name: &str,
    bytes: &[u8],
    existing: ExistingFiles,
    occupy: fn(&Path),
    expected: &str,
) {
    let config = small_files().with_allow_symlinks(true);
    assert_alike_into_under(&config, name, bytes, existing, occupy, expected);
}

fn every_format(files: &[(&str, usize)]) -> [(&'static str, Vec<u8>); 3] {
    let entries: Vec<Entry<'_>> = files
        .iter()
        .map(|&(name, size)| Entry::File(name, size))
        .collect();
    let sevenz: Vec<(&str, u32, usize)> =
        files.iter().map(|&(name, size)| (name, 0, size)).collect();
    [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
        ("a.7z", sevenz_archive(&sevenz)),
    ]
}

fn file_at_a(out: &Path) {
    std::fs::write(out.join("a"), "held").unwrap();
}

fn directory_at_a(out: &Path) {
    std::fs::create_dir(out.join("a")).unwrap();
}

const QUOTA: &str = "quota exceeded";

#[test]
fn an_occupied_path_precedes_the_refusal_the_listing_stopped_on() {
    let before = [("a", 1), ("big", 200)];
    let below = [("a/x", 1), ("big", 200)];
    for (name, bytes) in every_format(&before) {
        assert_alike_into(
            name,
            &bytes,
            ExistingFiles::Refuse,
            file_at_a,
            "refusing to replace",
        );
        assert_alike_into(name, &bytes, ExistingFiles::Skip, file_at_a, QUOTA);
        assert_alike_into(name, &bytes, ExistingFiles::Overwrite, file_at_a, QUOTA);
        // 7z checks every entry before it writes one, so `big` comes first.
        let expected = if name == "a.7z" { QUOTA } else { "directory" };
        assert_alike_into(
            name,
            &bytes,
            ExistingFiles::Overwrite,
            directory_at_a,
            expected,
        );
    }
    for (name, bytes) in every_format(&below) {
        for existing in [ExistingFiles::Skip, ExistingFiles::Overwrite] {
            assert_alike_into(name, &bytes, existing, file_at_a, "existing file at a");
        }
    }
}

#[cfg(unix)]
#[test]
fn an_escaping_destination_symlink_precedes_a_later_refusal() {
    fn link_at_a(out: &Path) {
        std::os::unix::fs::symlink("..", out.join("a")).unwrap();
    }
    for (name, bytes) in every_format(&[("a/x", 1), ("big", 200)]) {
        assert_alike_into(name, &bytes, ExistingFiles::Skip, link_at_a, "outside");
    }
}

/// An entry refused before the occupied path keeps its refusal, and a missing
/// destination holds nothing and is not created.
#[test]
fn a_refusal_before_the_occupied_path_stands() {
    for (name, bytes) in every_format(&[(".git/config", 1), ("a", 1), ("big", 200)]) {
        assert_alike_into(name, &bytes, ExistingFiles::Refuse, file_at_a, BANNED);
    }
    for (name, bytes) in every_format(&[("a", 1), ("big", 200)]) {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join(name);
        std::fs::write(&archive, &bytes).unwrap();
        let out = dir.path().join("out");

        let listed = ListRequest::new(&small_files())
            .for_extraction_into(&archive, &out, DecodeReuse::default())
            .map(drop)
            .unwrap_err();

        assert_matches!(listed, ArchiveError::QuotaExceeded { .. }, "{name}");
        assert!(!out.exists(), "{name}");
    }
}

/// The listing places what lies below an archive link at its target, which
/// says nothing once `Skip` leaves a directory at the link's own path.
#[cfg(unix)]
#[test]
fn a_link_the_destination_keeps_hides_what_lies_below_it() {
    fn directory_at_a_and_file_at_b(out: &Path) {
        std::fs::create_dir(out.join("a")).unwrap();
        std::fs::create_dir(out.join("b")).unwrap();
        std::fs::write(out.join("b/x"), "held").unwrap();
    }
    let archive = tar_archive(&[
        Entry::Dir("b"),
        Entry::Symlink("a", "b"),
        Entry::Dir("a/x"),
        Entry::File("big", 200),
    ]);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.tar");
    std::fs::write(&path, &archive).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    directory_at_a_and_file_at_b(&out);
    let config = small_files().with_allow_symlinks(true);

    let listed = ListRequest::new(&config)
        .for_extraction_into(&path, &out, DecodeReuse::default())
        .map(drop)
        .unwrap_err();

    assert_matches!(listed, ArchiveError::QuotaExceeded { .. });
    let extracted = ExtractRequest::new(&config)
        .extract(&path, &out)
        .unwrap_err();
    assert!(extracted.to_string().contains(QUOTA), "{extracted}");
}

/// A target longer than any link holds is judged like any other link: by the
/// ratio and the policy before its length.
#[test]
fn an_over_long_seven_zip_link_target_is_refused_where_extraction_refuses_it() {
    let skip = ExistingFiles::Skip;
    let archive = sevenz_archive(&[("link", UNIX_SYMLINK, 1_100_000)]);
    let roomy =
        SecurityConfig::default().with_max_compression_ratio(exarch_core::ratio_limit!(1e12));
    for (config, expected) in [
        (SecurityConfig::default(), "zip bomb"),
        (links_allowed(), "zip bomb"),
        (roomy.clone(), "symlinks not allowed"),
        (
            roomy.with_allow_symlinks(true),
            if cfg!(unix) { "too long" } else { NO_SYMLINKS },
        ),
    ] {
        assert_alike("a.7z", &archive, &config, skip, expected);
    }
}

/// The listing for an in-place extraction of a TAR, a ZIP and a 7z of one
/// link, and what lies below it, refuses as the extraction does.
#[cfg(unix)]
#[test]
fn an_archive_link_into_a_destination_directory_is_left_to_the_destination() {
    fn nothing(_: &Path) {}
    fn directory_at_x(out: &Path) {
        std::fs::create_dir(out.join("x")).unwrap();
    }
    fn directory_at_s(out: &Path) {
        std::fs::create_dir(out.join("s")).unwrap();
    }
    fn directory_at_t(out: &Path) {
        std::fs::create_dir(out.join("t")).unwrap();
    }
    let direct = [
        Entry::Symlink("s", "x"),
        Entry::File("s/f", 1),
        Entry::File("big", 200),
    ];
    let chain = [
        Entry::Symlink("t", "x"),
        Entry::Symlink("s", "t"),
        Entry::File("s/f", 1),
        Entry::File("big", 200),
    ];
    // A 7z link holds its target in its data, which is `x` here.
    let sevenz = sevenz_archive(&[("s", UNIX_SYMLINK, 1), ("s/f", 0, 1), ("big", 0, 200)]);
    let every = [
        ExistingFiles::Skip,
        ExistingFiles::Refuse,
        ExistingFiles::Overwrite,
    ];
    let at_the_link = [
        Entry::Symlink("s", "x"),
        Entry::Dir("s/"),
        Entry::File("big", 200),
    ];
    for (name, bytes) in [
        ("a.tar", tar_archive(&at_the_link)),
        ("a.zip", zip_archive(&at_the_link)),
    ] {
        for existing in every {
            assert_alike_into_linked(name, &bytes, existing, directory_at_x, QUOTA);
        }
    }
    let linked = [
        ("a.tar", tar_archive(&direct)),
        ("a.zip", zip_archive(&direct)),
        ("a.7z", sevenz),
    ];
    for (name, bytes) in &linked {
        for existing in every {
            assert_alike_into_linked(name, bytes, existing, directory_at_x, QUOTA);
            // 7z checks every entry before it writes one.
            let unlinked = if *name == "a.7z" { QUOTA } else { "symlink" };
            assert_alike_into_linked(name, bytes, existing, nothing, unlinked);
        }
        assert_alike_into_linked(name, bytes, ExistingFiles::Skip, directory_at_s, QUOTA);
    }
    for (name, bytes) in [
        ("a.tar", tar_archive(&chain)),
        ("a.zip", zip_archive(&chain)),
    ] {
        for existing in every {
            assert_alike_into_linked(name, &bytes, existing, directory_at_x, QUOTA);
        }
        assert_alike_into_linked(name, &bytes, ExistingFiles::Skip, directory_at_t, QUOTA);
    }
}

/// Under `Skip` a link the destination keeps is never made, so the archive
/// alone no longer says where the entries after it land.
#[cfg(unix)]
#[test]
fn nothing_is_judged_after_a_link_the_destination_keeps() {
    fn directory_at_s(out: &Path) {
        std::fs::create_dir(out.join("s")).unwrap();
    }
    fn directory_at_a_b_s(out: &Path) {
        std::fs::create_dir_all(out.join("a/b/s")).unwrap();
    }
    type Case = (&'static [Entry<'static>], fn(&Path));
    let cases: [Case; 4] = [
        (
            &[
                Entry::Dir("c/"),
                Entry::File("c/f", 1),
                Entry::Symlink("s", "c"),
                Entry::File("s/f/x", 1),
                Entry::File("big", 200),
            ],
            directory_at_s,
        ),
        (
            &[
                Entry::Dir("c/"),
                Entry::File("c/f", 1),
                Entry::Symlink("s", "c"),
                Entry::Dir("s/f/"),
                Entry::File("big", 200),
            ],
            directory_at_s,
        ),
        (
            &[
                Entry::Dir("c/"),
                Entry::Symlink("s", "c"),
                Entry::File("s/y", 1),
                Entry::File("c/y/z", 1),
                Entry::File("big", 200),
            ],
            directory_at_s,
        ),
        (
            &[
                Entry::Dir("a/"),
                Entry::Dir("a/b/"),
                Entry::Symlink("a/b/s", "../.."),
                Entry::Symlink("t", "a/b/s/../x"),
                Entry::File("big", 200),
            ],
            directory_at_a_b_s,
        ),
    ];
    for (entries, occupy) in cases {
        for (name, bytes) in [
            ("a.tar", tar_archive(entries)),
            ("a.zip", zip_archive(entries)),
        ] {
            assert_alike_into_linked(name, &bytes, ExistingFiles::Skip, occupy, QUOTA);
        }
    }
}

/// A symlink entry is refused below any symlink of the destination, even one
/// that files are written through.
#[cfg(unix)]
#[test]
fn a_link_below_a_destination_symlink_is_refused_first() {
    fn symlink_at_s(out: &Path) {
        std::fs::create_dir(out.join("c")).unwrap();
        std::os::unix::fs::symlink("c", out.join("s")).unwrap();
    }
    let entries = [Entry::Symlink("s/x", "y"), Entry::File("big", 200)];
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
    ] {
        for existing in [
            ExistingFiles::Skip,
            ExistingFiles::Refuse,
            ExistingFiles::Overwrite,
        ] {
            assert_alike_into_linked(
                name,
                &bytes,
                existing,
                symlink_at_s,
                "under the existing symlink at s",
            );
        }
    }
}

/// What the run has replaced in the destination is not judged as it was.
#[cfg(unix)]
#[test]
fn a_destination_file_the_run_replaces_is_not_judged_again() {
    fn file_at_c(out: &Path) {
        std::fs::write(out.join("c"), b"old").unwrap();
    }
    fn directory_at_c(out: &Path) {
        std::fs::create_dir(out.join("c")).unwrap();
    }
    let overwrite = ExistingFiles::Overwrite;
    let linked = [
        Entry::Symlink("c", "."),
        Entry::Dir("c/"),
        Entry::File("big", 200),
    ];
    let below = [
        Entry::Symlink("c", "."),
        Entry::File("c/x", 1),
        Entry::File("big", 200),
    ];
    for (name, bytes) in [
        ("a.tar", tar_archive(&linked)),
        ("a.zip", zip_archive(&linked)),
        ("a.tar", tar_archive(&below)),
        ("a.zip", zip_archive(&below)),
    ] {
        assert_alike_into_linked(name, &bytes, overwrite, file_at_c, QUOTA);
    }
    // A directory is not replaced, so it is still the first refusal.
    for (name, bytes) in [
        ("a.tar", tar_archive(&below)),
        ("a.zip", zip_archive(&below)),
    ] {
        assert_alike_into_linked(name, &bytes, overwrite, directory_at_c, "at c");
    }
    // The ZIP writer refuses the repeated name.
    let repeated = [
        Entry::File("c", 1),
        Entry::Symlink("c", "."),
        Entry::Dir("c/"),
        Entry::File("big", 200),
    ];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&repeated),
        overwrite,
        file_at_c,
        QUOTA,
    );
}

/// Extraction vets the parents of a file the allowlist skips, so the listing
/// asks the destination about them too.
#[test]
fn a_skipped_file_below_a_destination_file_is_refused_first() {
    fn file_at_p(out: &Path) {
        std::fs::write(out.join("p"), b"old").unwrap();
    }
    let config = small_files().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
    );
    let entries = [Entry::File("p/x.bin", 1), Entry::File("big.txt", 200)];
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
    ] {
        for existing in [
            ExistingFiles::Skip,
            ExistingFiles::Refuse,
            ExistingFiles::Overwrite,
        ] {
            assert_alike_into_under(&config, name, &bytes, existing, file_at_p, "at p");
        }
    }
}

/// Below a link of the archive the destination is not where the write goes, so
/// a skipped file there is not asked about.
#[cfg(unix)]
#[test]
fn a_skipped_file_below_an_archive_link_is_not_asked_of_the_destination() {
    fn file_at_c(out: &Path) {
        std::fs::write(out.join("c"), b"old").unwrap();
    }
    let config = small_files()
        .with_allow_symlinks(true)
        .with_allowed_extensions(
            ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
        );
    let entries = [
        Entry::Symlink("c", "."),
        Entry::File("c/x.bin", 1),
        Entry::File("big.txt", 200),
    ];
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
    ] {
        let overwrite = ExistingFiles::Overwrite;
        assert_alike_into_under(&config, name, &bytes, overwrite, file_at_c, QUOTA);
    }
}

/// A stop request is reported as itself, never as the refusal the destination
/// would give.
#[test]
fn a_cancelled_listing_is_not_replaced_by_a_refusal() {
    #[derive(Default)]
    struct StopAfterOne(usize);
    impl ProgressCallback for StopAfterOne {
        fn on_entry_start(&mut self, _: &Path, _: EntryPosition) {
            self.0 += 1;
        }

        fn on_bytes_written(&mut self, _: u64) {}

        fn on_entry_complete(&mut self, _: &Path) {}

        fn on_complete(&mut self) {}

        fn is_cancelled(&mut self) -> bool {
            self.0 > 0
        }
    }
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("a"), b"old").unwrap();
    let entries = [Entry::File("a", 1), Entry::File("b", 1)];
    for (name, bytes) in [
        ("a.tar", tar_archive(&entries)),
        ("a.zip", zip_archive(&entries)),
    ] {
        let archive = dir.path().join(name);
        std::fs::write(&archive, bytes).unwrap();
        let mut stop = StopAfterOne::default();

        // `a` is in the way, which the refusal would name.
        let refuse = ListOptions::default().with_existing_files(ExistingFiles::Refuse);
        let error = ListRequest::new(&SecurityConfig::default())
            .with_options(refuse)
            .with_progress(&mut stop)
            .for_extraction_into(&archive, &out, DecodeReuse::default())
            .map(drop)
            .unwrap_err();

        assert!(error.is_cancelled(), "{name}: {error}");
    }
}

#[cfg(unix)]
fn dangling_link_to_c(out: &Path) {
    std::os::unix::fs::symlink("c", out.join("s")).unwrap();
}

/// A destination link an earlier entry completes does not refuse what lies
/// below it.
#[cfg(unix)]
#[test]
fn a_completed_destination_link_is_left_to_the_write_phase() {
    let config = small_files().with_allow_symlinks(true);
    let below = [
        Entry::Dir("c/"),
        Entry::File("s/x.txt", 1),
        Entry::File("big.txt", 200),
    ];
    let skipped = [
        Entry::Dir("c/"),
        Entry::File("s/x.bin", 1),
        Entry::File("big.txt", 200),
    ];
    let txt = config.clone().try_add_allowed_extension("txt").unwrap();
    for existing in [ExistingFiles::Skip, ExistingFiles::Overwrite] {
        for (config, entries) in [(&config, &below), (&txt, &skipped)] {
            assert_alike_into_under(
                config,
                "a.tar",
                &tar_archive(entries),
                existing,
                dangling_link_to_c,
                QUOTA,
            );
        }
    }
}

/// Extraction follows a destination link for the parents of an entry it leaves
/// out whether or not archive symlinks are allowed.
#[cfg(unix)]
#[test]
fn a_left_out_entry_below_a_completed_destination_link_is_not_refused() {
    let entries = [
        Entry::Dir("c/"),
        Entry::File("s/x.bin", 1),
        Entry::File("big.txt", 200),
    ];
    let skipped = small_files().try_add_allowed_extension("txt").unwrap();
    let excluded = small_files().try_add_exclude("s/x.bin").unwrap();
    for existing in [ExistingFiles::Skip, ExistingFiles::Overwrite] {
        for config in [&skipped, &excluded] {
            for (name, bytes) in [
                ("a.tar", tar_archive(&entries)),
                ("a.zip", zip_archive(&entries)),
            ] {
                assert_alike_into_under(config, name, &bytes, existing, dangling_link_to_c, QUOTA);
            }
        }
    }
}

/// A destination link that climbs above the destination is no completed link,
/// though an earlier entry creates what its name ends in.
#[cfg(unix)]
#[test]
fn a_destination_link_above_the_destination_is_not_completed() {
    fn above(out: &Path) {
        std::os::unix::fs::symlink("../c", out.join("s")).unwrap();
    }
    fn above_and_back(out: &Path) {
        std::fs::create_dir(out.join("d")).unwrap();
        std::os::unix::fs::symlink("d/../../c", out.join("s")).unwrap();
    }
    let written = [
        Entry::Dir("c/"),
        Entry::File("s/x.txt", 1),
        Entry::File("big.txt", 200),
    ];
    let left_out = [
        Entry::Dir("c/"),
        Entry::File("s/x.bin", 1),
        Entry::File("big.txt", 200),
    ];
    let config = small_files().with_allow_symlinks(true);
    let skipped = config.clone().try_add_allowed_extension("txt").unwrap();
    for (entries, config) in [(written, &config), (left_out, &skipped)] {
        for occupy in [above, above_and_back] {
            assert_alike_into_under(
                config,
                "a.tar",
                &tar_archive(&entries),
                ExistingFiles::Skip,
                occupy,
                "outside",
            );
        }
    }
}

/// A written entry below that link needs symlinks allowed, so the listing still
/// refuses it at the link.
#[cfg(unix)]
#[test]
fn a_written_entry_below_a_destination_link_is_still_refused_at_the_link() {
    let entries = [
        Entry::Dir("c/"),
        Entry::File("s/x.txt", 1),
        Entry::File("big.txt", 200),
    ];
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    dangling_link_to_c(dir.path());

    let listed = ListRequest::new(&small_files())
        .for_extraction_into(&archive, dir.path(), DecodeReuse::default())
        .map(drop)
        .unwrap_err();

    assert!(listed.to_string().contains("symlink at s"), "{listed}");
}

/// A directory entry at an archive link reached through another archive link
/// follows both.
#[cfg(unix)]
#[test]
fn an_archive_link_chain_into_a_destination_directory_is_left_to_the_destination() {
    let entries = [
        Entry::Symlink("b/x", "../c"),
        Entry::Symlink("a", "b"),
        Entry::Dir("a/x/"),
        Entry::File("big", 200),
    ];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&entries),
        ExistingFiles::Skip,
        |out| std::fs::create_dir(out.join("c")).unwrap(),
        QUOTA,
    );
}

#[test]
fn an_unselected_entry_below_a_destination_file_is_refused_first() {
    let config = small_files().try_add_exclude("p/x.bin").unwrap();
    let entries = [Entry::File("p/x.bin", 1), Entry::File("big.txt", 200)];
    assert_alike_into_under(
        &config,
        "a.tar",
        &tar_archive(&entries),
        ExistingFiles::Skip,
        |out| std::fs::write(out.join("p"), "held").unwrap(),
        "existing file at p",
    );
}

/// A link target only the destination can resolve keeps the listing's own
/// error.
#[cfg(unix)]
#[test]
fn a_link_target_through_a_destination_symlink_is_not_called_an_escape() {
    fn nested(out: &Path) {
        std::fs::create_dir_all(out.join("a/b/c")).unwrap();
        std::os::unix::fs::symlink("a/b/c", out.join("x")).unwrap();
    }
    let entries = [Entry::Symlink("t", "x/../../y"), Entry::File("big", 200)];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&entries),
        ExistingFiles::Skip,
        nested,
        QUOTA,
    );
    let escaping = [Entry::Symlink("t", "../../y"), Entry::File("big", 200)];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&escaping),
        ExistingFiles::Skip,
        nested,
        "outside",
    );
    let hardlinks = small_files().with_allow_hardlinks(true);
    // A hardlink target starts at the destination, not beside the link.
    for (link, target, expected) in [
        ("t", "x/../../y", QUOTA),
        ("t", "../y", "outside"),
        ("d/h", "x/../../y", QUOTA),
        ("x/h", "../y", "outside"),
    ] {
        let entries = [Entry::Hardlink(link, target), Entry::File("big", 200)];
        assert_alike_into_under(
            &hardlinks,
            "a.tar",
            &tar_archive(&entries),
            ExistingFiles::Skip,
            nested,
            expected,
        );
    }
}

/// A target only the destination can walk is not called unresolvable.
#[cfg(unix)]
#[test]
fn a_link_target_only_the_destination_resolves_is_not_called_unresolvable() {
    fn nested(out: &Path) {
        std::fs::create_dir_all(out.join("a/b/c")).unwrap();
        std::fs::create_dir(out.join("d")).unwrap();
        std::os::unix::fs::symlink("a/b/c", out.join("x")).unwrap();
    }
    let hardlinks = small_files().with_allow_hardlinks(true);
    let symlinks = small_files().with_allow_symlinks(true);
    for target in ["x/../q", "d/../q"] {
        for (config, link) in [
            (&symlinks, Entry::Symlink("t", target)),
            (&hardlinks, Entry::Hardlink("t", target)),
        ] {
            assert_alike_into_under(
                config,
                "a.tar",
                &tar_archive(&[link, Entry::File("big", 200)]),
                ExistingFiles::Skip,
                nested,
                QUOTA,
            );
        }
    }
    for target in ["gone/../q", "d/gone/../q"] {
        assert_alike_into_linked(
            "a.tar",
            &tar_archive(&[Entry::Symlink("t", target), Entry::File("big", 200)]),
            ExistingFiles::Skip,
            nested,
            "cannot be resolved",
        );
    }
}

/// A destination symlink written with the absolute path of a missing directory
/// leads there for extraction too, so the listing walks it the same way.
#[cfg(unix)]
#[test]
fn a_link_target_through_a_dangling_absolute_destination_link_is_refused_alike() {
    fn dangling(out: &Path) {
        // Spelled as the caller wrote it, not resolved.
        std::os::unix::fs::symlink(out.join("d"), out.join("x")).unwrap();
    }
    let config = small_files().with_allow_hardlinks(true);
    for (target, expected) in [
        ("x/new/../d", "cannot be resolved"),
        ("x/new/../../d", "cannot be resolved"),
        ("x/new", QUOTA),
    ] {
        assert_alike_into_under(
            &config,
            "a.tar",
            &tar_archive(&[Entry::Hardlink("b/s", target), Entry::File("big", 200)]),
            ExistingFiles::Skip,
            dangling,
            expected,
        );
    }
}

/// A target whose walk needs an entry of the archive and one of the destination
/// is resolved through both.
#[cfg(unix)]
#[test]
fn a_link_target_through_archive_and_destination_entries_is_resolved_through_both() {
    fn nested(out: &Path) {
        std::fs::create_dir_all(out.join("a/b/c")).unwrap();
        std::fs::create_dir(out.join("d")).unwrap();
        std::os::unix::fs::symlink("a/b/c", out.join("x")).unwrap();
        std::os::unix::fs::symlink(out.join("a/b"), out.join("abs")).unwrap();
    }
    let hardlinks = small_files().with_allow_hardlinks(true);
    let symlinks = small_files().with_allow_symlinks(true);
    for target in ["new/../d/../y", "new/../x/../q", "new/../abs/../q"] {
        for (config, link) in [
            (&symlinks, Entry::Symlink("t", target)),
            (&hardlinks, Entry::Hardlink("t", target)),
        ] {
            assert_alike_into_under(
                config,
                "a.tar",
                &tar_archive(&[Entry::Dir("new/"), link, Entry::File("big", 200)]),
                ExistingFiles::Skip,
                nested,
                QUOTA,
            );
        }
    }
    let still_unresolvable = [
        Entry::Dir("new/"),
        Entry::Symlink("t", "new/../gone/../y"),
        Entry::File("big", 200),
    ];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&still_unresolvable),
        ExistingFiles::Skip,
        nested,
        "cannot be resolved",
    );
    let below_archive_link = [
        Entry::Dir("new/"),
        Entry::Symlink("l", "new"),
        Entry::Symlink("l/t", "y"),
        Entry::File("big", 200),
    ];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&below_archive_link),
        ExistingFiles::Skip,
        nested,
        "symlink",
    );
}

/// Under `Skip` a directory of the destination stays where the archive holds a
/// file, so a target walks through it.
#[cfg(unix)]
#[test]
fn a_link_target_walks_the_destination_directory_that_keeps_out_an_archive_file() {
    fn directory_at_p(out: &Path) {
        std::fs::create_dir(out.join("p")).unwrap();
    }
    let entries = [
        Entry::File("p", 1),
        Entry::Symlink("t", "p/../y"),
        Entry::File("big", 200),
    ];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&entries),
        ExistingFiles::Skip,
        directory_at_p,
        QUOTA,
    );
}

/// Under `Overwrite` a symlink of the archive replaces a destination file, so a
/// target walks through the symlink.
#[cfg(unix)]
#[test]
fn a_link_target_walks_the_archive_link_that_replaces_a_destination_file() {
    fn file_at_s(out: &Path) {
        std::fs::write(out.join("s"), "held").unwrap();
        std::fs::create_dir(out.join("e")).unwrap();
    }
    let entries = [
        Entry::Symlink("s", "e"),
        Entry::Symlink("t", "s/../y"),
        Entry::File("big", 200),
    ];
    assert_alike_into_linked(
        "a.tar",
        &tar_archive(&entries),
        ExistingFiles::Overwrite,
        file_at_s,
        QUOTA,
    );
}

/// The destination is not asked about an unselected entry below an archive link
/// that replaces what stands there.
#[cfg(unix)]
#[test]
fn an_unselected_entry_below_a_replacing_archive_link_is_not_refused() {
    let config = small_files()
        .with_allow_symlinks(true)
        .try_add_exclude("a/x.bin")
        .unwrap();
    let entries = [
        Entry::Dir("d/"),
        Entry::Symlink("a", "d"),
        Entry::File("a/x.bin", 1),
        Entry::File("big.txt", 200),
    ];

    assert_alike_into_under(
        &config,
        "a.tar",
        &tar_archive(&entries),
        ExistingFiles::Overwrite,
        file_at_a,
        QUOTA,
    );
}

/// The entry the listing stops in is left out, so only the parents of its
/// landing are vetted, before the count it exceeds.
#[test]
fn the_left_out_entry_the_listing_stops_in_is_refused_by_its_parents_first() {
    fn file_at_p(out: &Path) {
        std::fs::write(out.join("p"), b"old").unwrap();
    }
    let one_file = SecurityConfig::default().with_max_file_count(NonZeroUsize::MIN);
    let excluded = one_file.clone().try_add_exclude("p/x.bin").unwrap();
    let skipped = one_file.try_add_allowed_extension("txt").unwrap();
    let entries = [Entry::File("a.txt", 1), Entry::File("p/x.bin", 1)];
    for config in [&excluded, &skipped] {
        assert_alike_into_under(
            config,
            "a.tar",
            &tar_archive(&entries),
            ExistingFiles::Skip,
            file_at_p,
            "existing file at p",
        );
    }
}
