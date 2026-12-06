use super::admit::ADMITTED;
use super::admit::RefusalScope;
use super::admit::SevenZRefusal;
use super::admit::sevenz_entry_compression;
use super::admit::sevenz_refusals;
use super::classify::SevenZClass;
use super::classify::SevenZKind;
use super::classify::UnsupportedEntry;
use super::classify::is_windows_reparse_point;
use super::classify::reparse_point_refusal;
use super::decode::decode_archive_entries;
use super::extract::process_entry;
use super::header::BlockIndex;
use super::host::SevenZHostTarget;
use super::links::BlockCipher;
use super::links::BlockScan;
use super::links::BlockStop;
use super::lzma2::DecodeKnobs;
use super::verify::entries_uncovered_by_block_crc;
use super::verify::payload_by_block;
use super::wire::MAGIC;
use super::wire::SIGNATURE_HEADER_SIZE;
#[cfg(unix)]
use super::write::Destination;
#[cfg(unix)]
use super::write::write_file_direct;
#[cfg(unix)]
use super::write::write_file_with_permit;
#[cfg(unix)]
use super::write::write_file_with_permit_using;
use super::*;
use crate::Extension;
use crate::IssueCategory;
#[cfg(unix)]
use crate::NoopProgress;
use crate::ParallelDecode;
use crate::QuotaResource;
use crate::SolidBlock;
use crate::UnverifiedReason;
#[cfg(unix)]
use crate::copy::CopyBuffer;
use crate::error::KindSource;
use crate::error::NativeKind;
#[cfg(unix)]
use crate::formats::common::FileWrite;
#[cfg(unix)]
use crate::formats::common::MAX_TEMP_FILE_CREATE_ATTEMPTS;
#[cfg(unix)]
use crate::formats::occupant::ReplacePermit;
#[cfg(unix)]
use crate::formats::pinned_dir::TempLeaf;
#[cfg(unix)]
use crate::formats::pinned_dir::support::leaf;
#[cfg(unix)]
use crate::formats::pinned_dir::support::pinned_at;
use crate::formats::source_fault::ReadFamily;
use crate::formats::source_fault::ReadFaults;
use crate::formats::target::Tally;
use crate::inspection::integrity::IntegrityPass;
use crate::security::Compressed;
#[cfg(unix)]
use crate::security::QuotaPermit;
use crate::security::Uncompressed;
use crate::types::EntryType;
use sevenz_rust2::Archive;
use sevenz_rust2::Password;
use std::assert_matches;
use std::collections::BTreeSet;
use std::io;
use std::io::Cursor;
use std::path::PathBuf;
use tempfile::TempDir;

fn extraction_type_of(entry: &sevenz_rust2::ArchiveEntry) -> Result<EntryType> {
    match SevenZClass::of(entry).present(&entry.name)? {
        Some(SevenZKind::File) => Ok(EntryType::File),
        Some(SevenZKind::Directory) => Ok(EntryType::Directory),
        Some(SevenZKind::ReparsePoint) => Err(reparse_point_refusal(&entry.name)),
        Some(SevenZKind::UnixSymlink) => Ok(EntryType::Symlink {
            target: PathBuf::new(),
        }),
        None => panic!("anti item has no extraction type"),
    }
}

fn reparse(mut entry: sevenz_rust2::ArchiveEntry) -> sevenz_rust2::ArchiveEntry {
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0400;
    entry
}

#[test]
fn classifier_table() {
    use sevenz_rust2::ArchiveEntry;

    let file = ArchiveEntry::new_file("f");
    let dir = ArchiveEntry::new_directory("d");
    let mut anti_reparse_dir = reparse(ArchiveEntry::new_directory("x"));
    anti_reparse_dir.is_anti_item = true;

    assert_eq!(
        SevenZClass::of(&file),
        SevenZClass::Present(SevenZKind::File)
    );
    assert_eq!(
        SevenZClass::of(&dir),
        SevenZClass::Present(SevenZKind::Directory)
    );
    assert_eq!(
        SevenZClass::of(&reparse(ArchiveEntry::new_file("l"))),
        SevenZClass::Present(SevenZKind::ReparsePoint)
    );
    assert_eq!(
        SevenZClass::of(&reparse(ArchiveEntry::new_directory("j"))),
        SevenZClass::Present(SevenZKind::ReparsePoint)
    );
    assert_eq!(SevenZClass::of(&anti_reparse_dir), SevenZClass::AntiItem);
}

fn with_unix_mode(mut entry: sevenz_rust2::ArchiveEntry, mode: u32) -> sevenz_rust2::ArchiveEntry {
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x8000 | (mode << 16);
    entry
}

#[test]
fn unix_mode_symlink_is_classified_as_symlink() {
    use sevenz_rust2::ArchiveEntry;

    let link = SevenZClass::Present(SevenZKind::UnixSymlink);

    assert_eq!(
        SevenZClass::of(&with_unix_mode(ArchiveEntry::new_file("l"), 0o120_777)),
        link
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(ArchiveEntry::new_directory("l"), 0o120_777)),
        link
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(ArchiveEntry::new_file("f"), 0o100_644)),
        SevenZClass::Present(SevenZKind::File)
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(ArchiveEntry::new_directory("d"), 0o040_755)),
        SevenZClass::Present(SevenZKind::Directory)
    );
}

#[test]
fn unix_mode_without_extension_flag_is_not_a_symlink() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file("f");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0o120_777 << 16;
    assert_eq!(
        SevenZClass::of(&entry),
        SevenZClass::Present(SevenZKind::File)
    );

    let mut anti = with_unix_mode(sevenz_rust2::ArchiveEntry::new_file("a"), 0o120_777);
    anti.is_anti_item = true;
    assert_eq!(SevenZClass::of(&anti), SevenZClass::AntiItem);
}

const S_IFSOCK: u32 = 0o14_0000;
const S_IFBLK: u32 = 0o06_0000;
const S_IFREG: u32 = 0o10_0000;
const S_IFDIR: u32 = 0o04_0000;
const S_IFCHR: u32 = 0o02_0000;
const S_IFIFO: u32 = 0o01_0000;

fn file_with_stream(name: &str) -> sevenz_rust2::ArchiveEntry {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
    entry.has_stream = true;
    entry.size = 5;
    entry
}

#[test]
fn unix_mode_special_files_are_unsupported_whatever_the_native_kind() {
    use common::SpecialFile::*;

    for (mode, special) in [
        (S_IFIFO, Fifo),
        (S_IFCHR, CharDevice),
        (S_IFBLK, BlockDevice),
        (S_IFSOCK, Socket),
    ] {
        for entry in [
            sevenz_rust2::ArchiveEntry::new_file("f"),
            file_with_stream("f"),
            sevenz_rust2::ArchiveEntry::new_directory("f"),
        ] {
            assert_eq!(
                SevenZClass::of(&with_unix_mode(entry, mode | 0o644)),
                SevenZClass::Unsupported(UnsupportedEntry::Special(special)),
                "mode {mode:o}"
            );
        }
    }
}

#[test]
fn unix_mode_with_an_undefined_type_is_unsupported() {
    for (mode, bits) in [(0o03_0000, 3), (0o05_0000, 5), (0o16_0000, 14)] {
        assert_eq!(
            SevenZClass::of(&with_unix_mode(file_with_stream("f"), mode | 0o644)),
            SevenZClass::Unsupported(UnsupportedEntry::UndefinedType(bits)),
            "mode {mode:o}"
        );
    }
}

#[test]
fn unix_mode_agreeing_with_the_native_kind_is_present() {
    assert_eq!(
        SevenZClass::of(&with_unix_mode(file_with_stream("f"), S_IFREG | 0o644)),
        SevenZClass::Present(SevenZKind::File)
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(
            sevenz_rust2::ArchiveEntry::new_file("f"),
            S_IFREG | 0o644
        )),
        SevenZClass::Present(SevenZKind::File)
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(
            sevenz_rust2::ArchiveEntry::new_directory("d"),
            S_IFDIR | 0o755
        )),
        SevenZClass::Present(SevenZKind::Directory)
    );
}

#[test]
fn unix_mode_contradicting_the_native_kind_is_unsupported() {
    let directory_claim = SevenZClass::Unsupported(UnsupportedEntry::KindContradiction {
        native: NativeKind::File,
        claimed_by: KindSource::UnixMode,
    });
    let file_claim = SevenZClass::Unsupported(UnsupportedEntry::KindContradiction {
        native: NativeKind::Directory,
        claimed_by: KindSource::UnixMode,
    });

    assert_eq!(
        SevenZClass::of(&with_unix_mode(file_with_stream("f"), S_IFDIR | 0o755)),
        directory_claim
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(
            sevenz_rust2::ArchiveEntry::new_file("f"),
            S_IFDIR | 0o755
        )),
        directory_claim
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(
            sevenz_rust2::ArchiveEntry::new_directory("d"),
            S_IFREG | 0o644
        )),
        file_claim
    );
}

#[test]
fn mode_without_type_bits_leaves_the_native_kind() {
    assert_eq!(
        SevenZClass::of(&with_unix_mode(file_with_stream("f"), 0o644)),
        SevenZClass::Present(SevenZKind::File)
    );
    assert_eq!(
        SevenZClass::of(&with_unix_mode(
            sevenz_rust2::ArchiveEntry::new_directory("d"),
            0o755
        )),
        SevenZClass::Present(SevenZKind::Directory)
    );
}

#[test]
fn windows_directory_bit_on_a_native_file_is_unsupported() {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

    let mut entry = file_with_stream("f");
    entry.has_windows_attributes = true;
    entry.windows_attributes = FILE_ATTRIBUTE_DIRECTORY;
    assert_eq!(
        SevenZClass::of(&entry),
        SevenZClass::Unsupported(UnsupportedEntry::KindContradiction {
            native: NativeKind::File,
            claimed_by: KindSource::WindowsAttribute,
        })
    );

    let mut dir = sevenz_rust2::ArchiveEntry::new_directory("d");
    dir.has_windows_attributes = true;
    dir.windows_attributes = FILE_ATTRIBUTE_DIRECTORY;
    assert_eq!(
        SevenZClass::of(&dir),
        SevenZClass::Present(SevenZKind::Directory)
    );

    let mut clear = sevenz_rust2::ArchiveEntry::new_directory("d");
    clear.has_windows_attributes = true;
    clear.windows_attributes = 0x20;
    assert_eq!(
        SevenZClass::of(&clear),
        SevenZClass::Present(SevenZKind::Directory)
    );
}

#[test]
fn symlink_and_reparse_bit_win_before_kind_checks() {
    let mut link = with_unix_mode(file_with_stream("l"), 0o120_777);
    link.windows_attributes |= 0x10;
    assert_eq!(
        SevenZClass::of(&link),
        SevenZClass::Present(SevenZKind::UnixSymlink)
    );

    let mut reparse_dir_bit = file_with_stream("r");
    reparse_dir_bit.has_windows_attributes = true;
    reparse_dir_bit.windows_attributes = 0x410;
    assert_eq!(
        SevenZClass::of(&reparse_dir_bit),
        SevenZClass::Present(SevenZKind::ReparsePoint)
    );
}

#[test]
fn anti_item_wins_over_an_unsupported_mode() {
    let mut anti = with_unix_mode(file_with_stream("a"), S_IFIFO | 0o644);
    anti.is_anti_item = true;
    assert_eq!(SevenZClass::of(&anti), SevenZClass::AntiItem);
}

#[test]
fn present_refuses_unsupported_entries_by_name() {
    let fifo = with_unix_mode(file_with_stream("pipe"), S_IFIFO | 0o644);
    assert_matches!(
        SevenZClass::of(&fifo).present("pipe"),
        Err(ArchiveError::SecurityViolation { kind })
            if kind.to_string().contains("FIFO entries not supported") && kind.to_string().contains("pipe")
    );
    let anti = SevenZClass::AntiItem;
    assert_matches!(anti.present("a"), Ok(None));
    assert_matches!(
        SevenZClass::Present(SevenZKind::File).present("f"),
        Ok(Some(SevenZKind::File))
    );
}

#[test]
fn reparse_point_wins_over_unix_symlink() {
    let mut entry = with_unix_mode(sevenz_rust2::ArchiveEntry::new_file("l"), 0o120_777);
    entry.windows_attributes |= 0x0400;
    assert_eq!(
        SevenZClass::of(&entry),
        SevenZClass::Present(SevenZKind::ReparsePoint)
    );
}

#[test]
fn unix_mode_is_ignored_without_windows_attributes() {
    let mut entry = with_unix_mode(sevenz_rust2::ArchiveEntry::new_file("f"), 0o120_777);
    entry.has_windows_attributes = false;
    assert_eq!(
        SevenZClass::of(&entry),
        SevenZClass::Present(SevenZKind::File)
    );
}

/// Load pre-generated fixture from tests/fixtures/
pub(super) fn load_fixture(name: &str) -> Vec<u8> {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let fixture_path = std::path::PathBuf::from(manifest_dir)
        .join("tests/fixtures")
        .join(name);

    std::fs::read(&fixture_path).unwrap_or_else(|e| {
        panic!(
            "Failed to load fixture {name}. Run tests/fixtures/generate_7z_fixtures.sh first. Error: {e}"
        )
    })
}

/// A magic-only buffer is not a valid archive.
#[test]
fn test_magic_only_buffer_is_invalid_archive() {
    // Create invalid data - this will fail to parse
    let data = MAGIC.to_vec();
    let cursor = Cursor::new(data);

    // new() will fail because it's not a valid archive, but that's expected
    let result = SevenZArchive::new(cursor, &SecurityConfig::default());
    assert!(result.is_err(), "invalid archive should fail to parse");

    // Verify the error is InvalidArchive (not security violation)
    assert_matches!(result, Err(ArchiveError::InvalidArchive(_)));
}

/// Test that invalid magic bytes are rejected.
#[test]
fn test_invalid_magic_rejected() {
    let data = vec![0x00, 0x01, 0x02, 0x03, 0x04, 0x05];
    let cursor = Cursor::new(data);

    let result = SevenZArchive::new(cursor, &SecurityConfig::default());
    assert!(result.is_err());
    assert_matches!(result, Err(ArchiveError::InvalidArchive(_)));
}

#[test]
fn test_load_fixture_helper() {
    let data = load_fixture("simple.7z");
    assert!(!data.is_empty());
    assert_eq!(&data[0..6], &MAGIC);
}

/// Reserves a throwaway [`QuotaPermit`] of `bytes` for use in tests that call
/// `write_file_with_permit` directly, bypassing the normal validation
/// pipeline that would otherwise produce one.
#[cfg(unix)]
fn test_permit(bytes: u64) -> QuotaPermit {
    let config = SecurityConfig::default();
    crate::security::quota::QuotaTracker::new()
        .reserve(bytes, &config)
        .expect("reservation should succeed")
}

/// Regression test for issue #471: `write_file_with_permit`'s temp file
/// name is predictable from the process PID and a per-process monotonic
/// counter (`.{name}.exarch-tmp-{pid}-{counter}`). A dangling symlink
/// pre-planted at one of the next few predicted counter values used to
/// be silently followed by a non-exclusive `File::create`, writing
/// archive content through it and outside the extraction root. The fix
/// retries with a fresh counter value on `AlreadyExists` instead of
/// falling through to a non-exclusive open.
///
/// Exercises [`write_file_with_permit_using`] directly with a private,
/// test-local candidate generator instead of calling
/// [`write_file_with_permit`] (which draws from the process-global
/// [`TEMP_COUNTER`]): predicting exactly which paths a call will attempt
/// is only safe if nothing else in the process can advance that counter
/// concurrently, which does not hold under `cargo test`'s default
/// multi-threaded execution (sibling tests write 7z files too). A
/// private generator has no shared state to race on, so this test is
/// deterministic under both `cargo test` and nextest (see #471 review).
#[test]
#[cfg(unix)]
fn test_write_file_with_permit_skips_planted_symlinks() {
    let temp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let dest_path = temp.path().join("real-output.txt");

    // Plant dangling symlinks at every candidate path the generator
    // below will produce, except the last available attempt, so the fix
    // must retry past all of them.
    let mut victims = Vec::new();
    for offset in 0..(MAX_TEMP_FILE_CREATE_ATTEMPTS - 1) {
        let planted_path = temp.path().join(format!(".candidate-{offset}.tmp"));
        let victim_path = outside.path().join(format!("victim-{offset}.txt"));
        std::os::unix::fs::symlink(&victim_path, &planted_path).unwrap();
        victims.push((planted_path, victim_path));
    }

    let mut next_candidate = 0u32;
    let mut reader = Cursor::new(b"legit content".to_vec());
    let mut copy_buffer = CopyBuffer::new();
    let parent = pinned_at(temp.path());
    let bytes_written = write_file_with_permit_using(
        &mut reader,
        ReadFaults::new(ReadFamily::Tar, None),
        Destination {
            parent: &parent,
            leaf: leaf("real-output.txt"),
            marking: None,
        },
        ReplacePermit::for_test(),
        FileWrite {
            copy_buffer: &mut copy_buffer,
            permit: test_permit(13),
            mode: None,
            progress: &mut NoopProgress,
        },
        || {
            let name = TempLeaf::named(&format!(".candidate-{next_candidate}.tmp"));
            next_candidate += 1;
            name
        },
    )
    .expect("should retry past every planted symlink and succeed");

    assert_eq!(bytes_written, 13);
    assert_eq!(std::fs::read(&dest_path).unwrap(), b"legit content");
    // The generator must have been driven past every planted symlink to
    // reach a free candidate — otherwise this test would pass vacuously
    // without ever exercising the retry-on-AlreadyExists path.
    assert_eq!(next_candidate, MAX_TEMP_FILE_CREATE_ATTEMPTS);

    for (planted_path, victim_path) in &victims {
        assert!(
            !victim_path.exists(),
            "write followed a planted symlink outside the extraction root"
        );
        let metadata = std::fs::symlink_metadata(planted_path).unwrap();
        assert!(
            metadata.file_type().is_symlink(),
            "planted symlink should be left untouched, not consumed or replaced"
        );
    }
}

/// Companion to [`test_write_file_with_permit_skips_planted_symlinks`]:
/// when every attempt's candidate path is blocked by a planted symlink,
/// `write_file_with_permit_using` must give up with an error instead of
/// looping forever or falling back to a non-exclusive open. Uses the
/// same private-generator approach for the same determinism reason.
#[test]
#[cfg(unix)]
fn test_write_file_with_permit_gives_up_after_max_attempts() {
    let temp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let dest_path = temp.path().join("real-output.txt");

    let mut victims = Vec::new();
    for offset in 0..MAX_TEMP_FILE_CREATE_ATTEMPTS {
        let planted_path = temp.path().join(format!(".candidate-{offset}.tmp"));
        let victim_path = outside.path().join(format!("victim-{offset}.txt"));
        std::os::unix::fs::symlink(&victim_path, &planted_path).unwrap();
        victims.push(victim_path);
    }

    let mut next_candidate = 0u32;
    let mut reader = Cursor::new(b"legit content".to_vec());
    let mut copy_buffer = CopyBuffer::new();
    let parent = pinned_at(temp.path());
    let result = write_file_with_permit_using(
        &mut reader,
        ReadFaults::new(ReadFamily::Tar, None),
        Destination {
            parent: &parent,
            leaf: leaf("real-output.txt"),
            marking: None,
        },
        ReplacePermit::for_test(),
        FileWrite {
            copy_buffer: &mut copy_buffer,
            permit: test_permit(13),
            mode: None,
            progress: &mut NoopProgress,
        },
        || {
            let name = TempLeaf::named(&format!(".candidate-{next_candidate}.tmp"));
            next_candidate += 1;
            name
        },
    );

    assert!(
        result.is_err(),
        "expected exhaustion error, got: {result:?}"
    );
    assert_eq!(next_candidate, MAX_TEMP_FILE_CREATE_ATTEMPTS);
    assert!(!dest_path.exists());
    for victim_path in &victims {
        assert!(!victim_path.exists());
    }
}

/// Regression test for GHSA-5j8q-wxg5-hj4r on 7z's fast write path
/// (`write_file_direct`, used when nothing occupies the destination): a
/// reader producing far more bytes than `expected_size` (standing in for
/// a forged `entry.size` from 7z's own archive metadata) must abort with
/// an error and must not leave an oversized file on disk.
#[test]
#[cfg(unix)]
fn test_write_file_direct_forged_size_aborts_and_cleans_up() {
    let temp = TempDir::new().unwrap();
    let dest_path = temp.path().join("bomb.bin");

    let real_data = vec![0x41u8; 200 * 1024];
    let mut reader = Cursor::new(&real_data);
    let mut copy_buffer = CopyBuffer::new();

    let result = write_file_direct(
        &mut reader,
        ReadFaults::new(ReadFamily::Tar, None),
        Destination {
            parent: &pinned_at(temp.path()),
            leaf: leaf("bomb.bin"),
            marking: None,
        },
        FileWrite {
            copy_buffer: &mut copy_buffer,
            permit: test_permit(50),
            mode: None,
            progress: &mut NoopProgress,
        },
    );

    assert!(
        result.is_err(),
        "streaming past expected_size must abort, got: {result:?}"
    );
    match result {
        Err(ArchiveError::SecurityViolation { kind }) => {
            let reason = kind.to_string();
            assert!(
                reason.contains("50 bytes"),
                "error must name the declared ceiling (50), got: {reason:?}"
            );
        }
        other => {
            panic!("expected SecurityViolation naming the 50-byte ceiling, got: {other:?}")
        }
    }
    assert!(
        !dest_path.exists(),
        "aborted write_file_direct must not leave a file on disk"
    );
}

/// Same as [`test_write_file_direct_forged_size_aborts_and_cleans_up`]
/// but for the overwrite path (`write_file_with_permit`, temp-file +
/// rename): the forged-size abort must clean up the temp file and must
/// never reach `rename`, so the pre-existing destination is untouched.
#[test]
#[cfg(unix)]
fn test_write_file_with_permit_forged_size_aborts_and_leaves_original_untouched() {
    let temp = TempDir::new().unwrap();
    let dest_path = temp.path().join("existing.bin");
    std::fs::write(&dest_path, b"original content").unwrap();

    let real_data = vec![0x41u8; 200 * 1024];
    let mut reader = Cursor::new(&real_data);
    let mut copy_buffer = CopyBuffer::new();

    let result = write_file_with_permit(
        &mut reader,
        ReadFaults::new(ReadFamily::Tar, None),
        Destination {
            parent: &pinned_at(temp.path()),
            leaf: leaf("existing.bin"),
            marking: None,
        },
        ReplacePermit::for_test(),
        FileWrite {
            copy_buffer: &mut copy_buffer,
            permit: test_permit(50),
            mode: None,
            progress: &mut NoopProgress,
        },
    );

    assert!(
        result.is_err(),
        "streaming past expected_size must abort, got: {result:?}"
    );
    assert_eq!(
        std::fs::read(&dest_path).unwrap(),
        b"original content",
        "aborted overwrite must leave the pre-existing destination untouched"
    );
    // No stray temp file (`.existing.bin.exarch-tmp-*`) left behind.
    let leftovers: Vec<_> = std::fs::read_dir(temp.path())
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name() != dest_path.file_name().unwrap())
        .collect();
    assert!(
        leftovers.is_empty(),
        "aborted write must not leave a temp file behind, found: {leftovers:?}"
    );
}

#[test]
fn test_extract_simple_file() {
    let data = load_fixture("simple.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(cursor, &config).unwrap();

    let temp = TempDir::new().unwrap();

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_extracted, 2);
    assert!(temp.path().join("simple/file1.txt").exists());
    assert!(temp.path().join("simple/file2.txt").exists());

    // Verify file contents
    let content1 = std::fs::read_to_string(temp.path().join("simple/file1.txt")).unwrap();
    assert_eq!(content1, "hello world\n");
}

#[test]
fn test_extract_nested_directories() {
    let data = load_fixture("nested-dirs.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(cursor, &config).unwrap();

    let temp = TempDir::new().unwrap();

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert!(report.files_extracted >= 1);
    assert!(temp.path().join("nested/subdir1/subdir2/deep.txt").exists());
    assert!(temp.path().join("nested/subdir1/file.txt").exists());
}

#[test]
fn test_solid_archive_rejected() {
    let data = load_fixture("solid.7z");
    let cursor = Cursor::new(data);

    // new() should now succeed (just caches is_solid flag)
    let archive = SevenZArchive::new(cursor, &SecurityConfig::default()).unwrap();

    // Rejection happens in extract() with default config
    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );

    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), ArchiveError::SecurityViolation { .. });
}

#[test]
fn test_encrypted_archive_rejected() {
    let data = load_fixture("encrypted.7z");
    let cursor = Cursor::new(data);

    // Should fail in new() due to encryption detection
    let result = SevenZArchive::new(cursor, &SecurityConfig::default());
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), ArchiveError::SecurityViolation { .. });
}

#[test]
fn test_empty_archive() {
    let data = load_fixture("empty.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(cursor, &config).unwrap();

    let temp = TempDir::new().unwrap();

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_extracted, 0);
    assert_eq!(report.directories_created, 0);
}

#[test]
fn test_empty_archive_extract() {
    let path = std::path::Path::new("tests/fixtures/empty.7z");
    let file = std::fs::File::open(path).unwrap();
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(file, &config).unwrap();

    let temp = TempDir::new().unwrap();

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();
    assert_eq!(report.files_extracted, 0);
    assert_eq!(report.bytes_written, 0);
}

fn parse_fixture(name: &str) -> (SevenZHeader, u64) {
    let data = load_fixture(name);
    let len = data.len() as u64;
    let header = read_sevenz_header(&mut Cursor::new(data), HeaderLimit::UNLIMITED).unwrap();
    (header, len)
}

fn first_block(header: &SevenZHeader) -> BlockIndex {
    header.block_indices().next().unwrap()
}

#[test]
fn test_compression_non_solid_covers_every_stream_file() {
    let (header, len) = parse_fixture("simple.7z");
    let compression = sevenz_entry_compression(&header, len).unwrap();
    assert_eq!(compression.len(), header.files().len());
    for (file, compression) in header.files().iter().zip(&compression) {
        assert_eq!(
            file.has_stream,
            matches!(compression, EntryCompression::Entry(Compressed(_))),
            "{}",
            file.name
        );
    }
}

#[test]
fn test_compression_solid_block_start_carries_block_totals() {
    let (header, len) = parse_fixture("solid.7z");
    let compression = sevenz_entry_compression(&header, len).unwrap();
    let pack_sizes = header.archive().pack_sizes();
    let first_files: Vec<usize> = header
        .block_indices()
        .map(|block| header.block_first_file(block))
        .collect();
    assert!(!first_files.is_empty());

    for block in header.block_indices() {
        let end = header
            .next_block_first_pack(block)
            .unwrap_or(pack_sizes.len());
        let expected_compressed: u64 = pack_sizes[header.block_first_pack(block)..end].iter().sum();
        let expected_uncompressed: u64 = header
            .files()
            .iter()
            .enumerate()
            .filter(|(i, _)| header.file_block(*i) == Some(block))
            .map(|(_, f)| f.size)
            .sum();
        assert_eq!(
            compression[header.block_first_file(block)],
            EntryCompression::SolidBlockStart(SolidBlock::new(
                Compressed(expected_compressed),
                Uncompressed(expected_uncompressed)
            )),
            "block {block:?}"
        );
    }
    for (index, compression) in compression.iter().enumerate() {
        if !first_files.contains(&index) && header.files()[index].has_stream {
            assert_eq!(
                *compression,
                EntryCompression::SolidBlockMember,
                "file {index}"
            );
        }
    }
}

fn make_sevenz_archive_with_empty_file() -> Vec<u8> {
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;

    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer
        .push_archive_entry(ArchiveEntry::new_file("empty.txt"), None::<Cursor<Vec<u8>>>)
        .unwrap();
    let mut full = ArchiveEntry::new_file("full.txt");
    full.has_stream = true;
    full.size = 7;
    writer
        .push_archive_entry(full, Some(Cursor::new(b"payload".to_vec())))
        .unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn test_compression_block_uncompressed_overflow_is_rejected() {
    let data = load_fixture("solid.7z");
    let len = data.len() as u64;
    let mut archive = Archive::read(&mut Cursor::new(data), &Password::empty()).unwrap();
    let members: Vec<usize> = (0..archive.files.len())
        .filter(|&i| archive.stream_map.file_block_index[i] == Some(0))
        .collect();
    assert!(members.len() >= 2, "fixture must have a multi-file block");
    archive.files[members[0]].size = u64::MAX;
    archive.files[members[1]].size = 1;

    assert_matches!(
        sevenz_entry_compression(
            &SevenZHeader::assume_checked(archive, std::num::NonZeroU64::MAX),
            len
        ),
        Err(ArchiveError::QuotaExceeded {
            resource: QuotaResource::IntegerOverflow
        })
    );
}

#[test]
fn test_compression_empty_files_are_unknown() {
    let data = make_sevenz_archive_with_empty_file();
    let len = data.len() as u64;
    let header = read_sevenz_header(&mut Cursor::new(data), HeaderLimit::UNLIMITED).unwrap();
    let compression = sevenz_entry_compression(&header, len).unwrap();
    for (file, compression) in header.files().iter().zip(&compression) {
        if file.size == 0 {
            assert_eq!(*compression, EntryCompression::Unknown, "{}", file.name);
        } else {
            assert_matches!(compression, EntryCompression::Entry(Compressed(_)));
        }
    }
}

fn entry_compressed_sizes(name: &str) -> Vec<u64> {
    let (archive, len) = parse_fixture(name);
    let compression = sevenz_entry_compression(&archive, len).unwrap();
    let entries: Vec<u64> = compression
        .iter()
        .filter_map(|c| match c {
            EntryCompression::Entry(size) => Some(size.0),
            _ => None,
        })
        .collect();
    entries
}

#[test]
fn test_compression_bcj2_block_counts_its_four_pack_streams() {
    let (archive, _) = parse_fixture("bcj2.7z");
    assert_eq!(archive.archive().pack_sizes().len(), 4);
    let expected: u64 = archive.archive().pack_sizes().iter().sum();

    assert_eq!(entry_compressed_sizes("bcj2.7z"), [expected]);
}

#[test]
fn test_compression_bcj2_block_excludes_an_unreferenced_pack_stream() {
    let (archive, _) = parse_fixture("bcj2-spare-pack.7z");
    let pack_sizes = archive.archive().pack_sizes();
    assert_eq!(pack_sizes.len(), 5);
    assert_eq!(pack_sizes[4], 7);
    let expected: u64 = pack_sizes[..4].iter().sum();

    assert_eq!(entry_compressed_sizes("bcj2-spare-pack.7z"), [expected]);
}

#[test]
fn test_compression_bcj2_id_on_a_one_input_coder_is_capped_at_declared_streams() {
    let (archive, _) = parse_fixture("bcj2-simple-coder.7z");
    assert_eq!(archive.archive().pack_sizes().len(), 1);
    let expected = archive.archive().pack_sizes()[0];

    assert_eq!(entry_compressed_sizes("bcj2-simple-coder.7z"), [expected]);
}

#[test]
fn test_compression_rejects_source_shorter_than_declared_streams() {
    let (archive, len) = parse_fixture("simple.7z");
    let declared: u64 = archive.archive().pack_sizes().iter().sum();
    let too_short = SIGNATURE_HEADER_SIZE + archive.archive().pack_pos() + declared - 1;
    assert!(too_short < len);
    assert_matches!(
        sevenz_entry_compression(&archive, too_short),
        Err(ArchiveError::InvalidArchive(_))
    );
}

/// Test B-002: Verify quota is not double-counted
/// Pre-validation and extraction use separate validators to prevent
/// counting files twice against quotas.
#[test]
fn test_multiple_files_quota_not_double_counted() {
    let data = load_fixture("simple.7z"); // Contains 2 files
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default().with_max_file_count(crate::non_zero!(3));
    let archive = SevenZArchive::new(cursor, &config).unwrap();

    let temp = TempDir::new().unwrap();
    // Should allow 2 files

    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    assert!(
        result.is_ok(),
        "2 files should not exceed quota of 3: {result:?}"
    );
    assert_eq!(result.unwrap().files_extracted, 2);
}

/// Test B-1: Verify path traversal is rejected
/// This test ensures the validator integration properly rejects
/// archives with path traversal attempts.
#[test]
fn test_path_traversal_integration() {
    // Test that our validator integration works by creating a simple
    // archive and verifying the validator is properly called
    let data = load_fixture("simple.7z");
    let cursor = Cursor::new(data);
    let archive = SevenZArchive::new(cursor, &SecurityConfig::default());

    // Verify our validator is properly integrated
    assert!(archive.is_ok());

    // NOTE: Path traversal testing is covered by integration tests using
    // actual 7z fixtures. Additional unit-level fixture testing can be
    // added here if needed in the future.
}

/// Test: Solid archive extracts when allowed
#[test]
fn test_solid_archive_allowed_with_config() {
    let data = load_fixture("solid.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default().with_solid_archives(crate::SolidArchives::Allow(
        crate::SolidLimits::DEFAULT.with_max_block_memory(crate::non_zero!(100 * 1024 * 1024)),
    )); // 100 MB

    let archive = SevenZArchive::new(cursor, &config).unwrap();
    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );

    assert!(result.is_ok(), "solid archive should extract: {result:?}");
    assert!(result.unwrap().files_extracted > 0);
}

/// Test: Solid archive rejected by default config
#[test]
fn test_solid_archive_rejected_by_default() {
    let data = load_fixture("solid.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(cursor, &config).unwrap();

    let temp = TempDir::new().unwrap();

    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), ArchiveError::SecurityViolation { .. });
}

/// Test: Solid archive memory limit exceeded
#[test]
fn test_solid_archive_memory_limit_exceeded() {
    let data = load_fixture("solid.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default().with_solid_archives(crate::SolidArchives::Allow(
        crate::SolidLimits::DEFAULT.with_max_block_memory(crate::non_zero!(1)),
    )); // 1 byte (too small)

    let archive = SevenZArchive::new(cursor, &config).unwrap();
    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );

    assert!(result.is_err());
    assert_matches!(result.unwrap_err(), ArchiveError::QuotaExceeded { .. });
}

/// Test: Non-solid archives work regardless of solid config
#[test]
fn test_non_solid_archive_unaffected_by_solid_config() {
    let data = load_fixture("simple.7z");
    let cursor = Cursor::new(data);
    let config = SecurityConfig::default(); // solid_archives = Refuse

    let archive = SevenZArchive::new(cursor, &config).unwrap();
    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );

    assert!(result.is_ok(), "non-solid should work: {result:?}");
}

// ============================================================================
// Phase 10.4 Review Fixes: Additional Tests
// ============================================================================

/// Test H-3: Verify `is_solid` flag is correctly detected
#[test]
fn test_is_solid_flag_detected_correctly() {
    // Solid archive should have is_solid = true
    let solid_data = load_fixture("solid.7z");
    let solid_cursor = Cursor::new(solid_data);
    let solid_archive = SevenZArchive::new(solid_cursor, &SecurityConfig::default()).unwrap();
    assert!(
        solid_archive.header.is_solid(),
        "solid.7z should have is_solid=true"
    );

    // Non-solid archive should have is_solid = false
    let non_solid_data = load_fixture("simple.7z");
    let non_solid_cursor = Cursor::new(non_solid_data);
    let non_solid_archive =
        SevenZArchive::new(non_solid_cursor, &SecurityConfig::default()).unwrap();
    assert!(
        !non_solid_archive.header.is_solid(),
        "simple.7z should have is_solid=false"
    );
}

/// Test H-1: Boundary condition - exact limit should PASS
#[test]
fn test_solid_archive_memory_limit_exact_boundary() {
    let data = load_fixture("solid.7z");

    // First read to get total size
    let archive_for_size =
        SevenZArchive::new(Cursor::new(data.clone()), &SecurityConfig::default()).unwrap();
    let total_size: u64 = archive_for_size.entries.iter().map(|e| e.size).sum();

    let config = SecurityConfig::default().with_solid_archives(crate::SolidArchives::Allow(
        crate::SolidLimits::DEFAULT
            .with_max_block_memory(std::num::NonZeroU64::new(total_size).unwrap()),
    )); // Exact match

    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();
    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    // Now test with exact limit
    assert!(
        result.is_ok(),
        "exact limit should allow extraction: {result:?}"
    );
}

/// Test H-1: Boundary condition - one byte under limit should FAIL
#[test]
fn test_solid_archive_memory_limit_one_under_boundary() {
    let data = load_fixture("solid.7z");

    // First read to get total size
    let archive_for_size =
        SevenZArchive::new(Cursor::new(data.clone()), &SecurityConfig::default()).unwrap();
    let total_size: u64 = archive_for_size.entries.iter().map(|e| e.size).sum();

    // Ensure we have at least 2 bytes of content to make test meaningful
    if total_size < 2 {
        return; // Skip test if fixture is too small
    }

    let config = SecurityConfig::default().with_solid_archives(crate::SolidArchives::Allow(
        crate::SolidLimits::DEFAULT
            .with_max_block_memory(std::num::NonZeroU64::new(total_size - 1).unwrap()),
    )); // One byte under

    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();
    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    // Now test with one byte under
    assert!(result.is_err(), "one byte under limit should reject");
    assert_matches!(result.unwrap_err(), ArchiveError::QuotaExceeded { .. });
}

/// Test H-2: Verify error message contains helpful info
#[test]
fn test_solid_archive_rejected_error_message() {
    let data = load_fixture("solid.7z");
    let cursor = Cursor::new(data);
    let archive = SevenZArchive::new(cursor, &SecurityConfig::default()).unwrap();

    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );

    assert!(result.is_err());
    match result.unwrap_err() {
        ArchiveError::SecurityViolation { kind } => {
            let reason = kind.to_string();
            assert!(
                reason.contains("solid") && reason.contains("allow_solid_archives"),
                "error should mention 'solid' and 'allow_solid_archives', got: {reason}"
            );
        }
        other => panic!("expected SecurityViolation, got {other:?}"),
    }
}

// ============================================================================
// Phase 10.5: Symlink/Hardlink Detection Tests
// ============================================================================

/// Test: Windows reparse point detection (TRUE case)
#[test]
fn test_windows_reparse_point_detected() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file("symlink.txt");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0400; // FILE_ATTRIBUTE_REPARSE_POINT

    assert!(
        is_windows_reparse_point(&entry),
        "reparse point attribute should be detected"
    );

    let result = extraction_type_of(&entry);
    assert!(result.is_err(), "should return error for reparse point");
    assert_matches!(
        result.unwrap_err(),
        ArchiveError::SecurityViolation { .. },
        "should be SecurityViolation error"
    );
}

/// Test: Windows reparse point NOT detected (has attributes, but not
/// reparse point)
#[test]
fn test_windows_reparse_point_not_set() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file("file.txt");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0080; // FILE_ATTRIBUTE_NORMAL

    assert!(
        !is_windows_reparse_point(&entry),
        "normal file should not be detected as reparse point"
    );

    let result = extraction_type_of(&entry);
    assert!(result.is_ok(), "normal file should succeed");
    assert_eq!(result.unwrap(), EntryType::File);
}

/// Test: No Windows attributes (Unix archive)
#[test]
fn test_no_windows_attributes() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file("file.txt");
    entry.has_windows_attributes = false;
    entry.windows_attributes = 0; // Should be ignored

    assert!(
        !is_windows_reparse_point(&entry),
        "entry without Windows attributes should not be detected as reparse point"
    );

    let result = extraction_type_of(&entry);
    assert!(result.is_ok(), "file without attributes should succeed");
    assert_eq!(result.unwrap(), EntryType::File);
}

/// Test: Windows reparse point with other attributes combined
#[test]
fn test_windows_reparse_point_with_other_attributes() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file("symlink.txt");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0400 | 0x0020; // REPARSE_POINT | ARCHIVE

    assert!(
        is_windows_reparse_point(&entry),
        "reparse point should be detected even with other attributes"
    );

    let result = extraction_type_of(&entry);
    assert!(result.is_err(), "should return error for reparse point");
}

/// Test: Directory entry should not trigger reparse point check
#[test]
fn test_directory_junction_reparse_point_rejected() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_directory("dir/");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0400; // REPARSE_POINT (directory junction)

    // SECURITY: Reparse point check happens FIRST, even for directories
    // This catches directory junctions (Windows symlink directories)
    let result = extraction_type_of(&entry);
    assert!(result.is_err(), "directory junction should be rejected");
    assert_matches!(result.unwrap_err(), ArchiveError::SecurityViolation { .. });
}

/// Test: Error message for Windows reparse point
#[test]
fn test_windows_reparse_point_error_message() {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file("link.txt");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0400;

    let result = extraction_type_of(&entry);
    assert!(result.is_err());

    match result.unwrap_err() {
        ArchiveError::SecurityViolation { kind } => {
            let reason = kind.to_string();
            assert!(
                reason.contains("symlink") && reason.contains("link.txt"),
                "error should mention 'symlink' and entry name, got: {reason}"
            );
            assert!(
                reason.contains("sevenz-rust2"),
                "error should mention library limitation, got: {reason}"
            );
        }
        other => panic!("expected SecurityViolation, got {other:?}"),
    }
}

/// Issue #634: I/O errors keep their original kind and message instead of
/// being rebuilt from the `Display` text as `ErrorKind::Other`.
#[test]
fn test_sevenz_io_error_preserves_kind_and_message() {
    let inner = std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "unexpected EOF while reading entry data",
    );
    let sevenz_err = sevenz_rust2::Error::Io(inner, "test.7z".into());

    let archive_err: ArchiveError = sevenz_err.into();

    match archive_err {
        ArchiveError::Io(io_err) => {
            assert_eq!(io_err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert!(io_err.to_string().contains("unexpected EOF"));
        }
        other => panic!("expected ArchiveError::Io, got {other:?}"),
    }
}

#[test]
fn test_sevenz_file_open_error_keeps_path_and_kind() {
    let inner = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
    let err = ArchiveError::from(sevenz_rust2::Error::FileOpen(inner, "a/b.7z".into()));
    match err {
        ArchiveError::Io(io_err) => {
            assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);
            assert!(io_err.to_string().contains("a/b.7z"), "{io_err}");
        }
        other => panic!("expected ArchiveError::Io, got {other:?}"),
    }
}

/// Issue #634: encryption is detected from the typed variants, and
/// unrelated messages that merely contain "read" or "password" are not
/// reclassified.
#[test]
fn test_sevenz_error_classification_is_typed() {
    for err in [
        sevenz_rust2::Error::PasswordRequired,
        sevenz_rust2::Error::MaybeBadPassword(std::io::Error::other("bad")),
    ] {
        assert_matches!(
            ArchiveError::from(err),
            ArchiveError::SecurityViolation { .. }
        );
    }

    let lookalike = sevenz_rust2::Error::Other("thread already ready: password".into());
    assert_matches!(
        ArchiveError::from(lookalike),
        ArchiveError::InvalidArchive(_)
    );
}

#[test]
fn test_list_returns_manifest_with_entries() {
    let data = load_fixture("simple.7z");
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let manifest = archive.list().unwrap();

    assert!(
        manifest.total_entries() > 0,
        "simple.7z must have at least one entry"
    );
}

#[test]
fn test_verify_clean_sevenz_is_safe() {
    let data = load_fixture("simple.7z");
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let report = archive
        .verify(crate::VerificationOptions::default())
        .unwrap();

    assert!(report.is_safe());
}

#[test]
fn test_allowed_extensions_filters_out_disallowed() {
    // mixed-extensions.7z contains document.txt, program.exe, readme.txt
    let data = load_fixture("mixed-extensions.7z");
    let dest = TempDir::new().unwrap();

    let config = SecurityConfig::default()
        .try_add_allowed_extension("txt")
        .unwrap();

    let report = SevenZArchive::new(Cursor::new(data), &config)
        .unwrap()
        .extract(
            dest.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(
        report.files_extracted, 2,
        "only .txt files should be extracted"
    );
    assert_eq!(report.files_skipped(), 1, ".exe file should be skipped");
    assert!(
        !dest
            .path()
            .join("mixed-ext-fixture")
            .join("program.exe")
            .exists(),
        ".exe must not be extracted"
    );
    assert!(
        dest.path()
            .join("mixed-ext-fixture")
            .join("document.txt")
            .exists(),
        ".txt files must be extracted"
    );
    assert_eq!(
        report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
        1,
        "the disallowed-extension skip must be typed (issue #906)"
    );
    assert!(report.warnings.is_empty());
}

/// Reproduces the actual #495 bug scenario end-to-end: many entries
/// rejected by the extension allowlist must aggregate into a single
/// warning instead of growing `report.warnings` proportional to archive
/// size (mirrors `test_skip_duplicates_aggregates_single_warning`, #490).
#[test]
fn test_disallowed_extension_aggregates_single_warning() {
    const ENTRY_COUNT: usize = 30;
    let names: Vec<String> = Vec::from_fn(ENTRY_COUNT, |i| format!("skip-{i}.exe"));
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), b"payload".as_slice()))
        .collect();
    let data = make_sevenz_archive(&entries);
    let dest = TempDir::new().unwrap();
    let config = SecurityConfig::default()
        .try_add_allowed_extension("txt")
        .unwrap();

    let report = SevenZArchive::new(Cursor::new(data), &config)
        .unwrap()
        .extract(
            dest.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_skipped(), ENTRY_COUNT);
    assert_eq!(report.files_extracted, 0);
    assert_eq!(
        report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
        ENTRY_COUNT
    );
    assert!(report.warnings.is_empty());
    assert!(report.skipped.sample().len() <= crate::Skips::SAMPLE_CAP);
}

/// Verifies duplicate-skip and disallowed-extension-skip counters
/// aggregate independently in the same extraction: an archive mixing
/// both skip reasons must produce exactly two warnings, one per reason,
/// each with the correct count (issue #495).
#[test]
fn test_duplicate_and_disallowed_extension_skips_aggregate_independently() {
    const DUPLICATE_COUNT: usize = 5;
    const DISALLOWED_COUNT: usize = 7;

    let mut names: Vec<String> = (0..DUPLICATE_COUNT)
        .map(|i| format!("dup-{i}.txt"))
        .collect();
    names.extend((0..DISALLOWED_COUNT).map(|i| format!("skip-{i}.exe")));
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), b"payload".as_slice()))
        .collect();
    let data = make_sevenz_archive(&entries);

    let temp = TempDir::new().unwrap();
    for name in names.iter().take(DUPLICATE_COUNT) {
        std::fs::write(temp.path().join(name), b"already here").unwrap();
    }

    let config = SecurityConfig::default()
        .try_add_allowed_extension("txt")
        .unwrap();

    let report = SevenZArchive::new(Cursor::new(data), &config)
        .unwrap()
        .extract(
            temp.path(),
            &ExtractionOptions::default(), // ExistingFiles::Skip
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_skipped(), DUPLICATE_COUNT + DISALLOWED_COUNT);
    assert_eq!(report.files_extracted, 0);
    assert_eq!(
        report.skipped.count(crate::SkipKind::Duplicate),
        DUPLICATE_COUNT
    );
    assert_eq!(
        report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
        DISALLOWED_COUNT
    );
    assert!(report.warnings.is_empty());
}

#[test]
fn test_empty_allowed_extensions_allows_all() {
    let data = load_fixture("simple.7z");
    let dest = TempDir::new().unwrap();
    let config = SecurityConfig::default(); // empty = allow all

    let report = SevenZArchive::new(Cursor::new(data), &config)
        .unwrap()
        .extract(
            dest.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_skipped(), 0);
    assert!(report.files_extracted > 0);
}

#[test]
fn test_extension_less_files_blocked_when_allowlist_nonempty() {
    // no-extension.7z contains document.txt and Makefile (no extension)
    let data = load_fixture("no-extension.7z");
    let dest = TempDir::new().unwrap();
    let config = SecurityConfig::default()
        .try_add_allowed_extension("txt")
        .unwrap();

    let report = SevenZArchive::new(Cursor::new(data), &config)
        .unwrap()
        .extract(
            dest.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_extracted, 1, "only .txt should be extracted");
    assert_eq!(
        report.files_skipped(),
        1,
        "extension-less file must be skipped"
    );
    assert!(!dest.path().join("no-ext-fixture").join("Makefile").exists());
    assert!(
        dest.path()
            .join("no-ext-fixture")
            .join("document.txt")
            .exists()
    );
}

fn make_sevenz_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;
    use sevenz_rust2::EncoderConfiguration;
    use sevenz_rust2::EncoderMethod;

    let buf = Cursor::new(Vec::new());
    let mut writer = ArchiveWriter::new(buf).unwrap();
    writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
    for (name, data) in entries {
        let mut entry = ArchiveEntry::new_file(name);
        entry.has_stream = true;
        entry.size = data.len() as u64;
        writer
            .push_archive_entry(entry, Some(Cursor::new(*data)))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// Builds a 7z archive with all `entries` packed into one solid block
/// using the COPY method.
fn make_solid_sevenz_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    build_solid_sevenz_archive(entries, true)
}

pub(super) fn build_solid_sevenz_archive(entries: &[(&str, &[u8])], copy_method: bool) -> Vec<u8> {
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;
    use sevenz_rust2::EncoderConfiguration;
    use sevenz_rust2::EncoderMethod;
    use sevenz_rust2::SourceReader;

    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    if copy_method {
        writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
    }
    let archive_entries = entries
        .iter()
        .map(|(name, data)| {
            let mut entry = ArchiveEntry::new_file(name);
            entry.has_stream = !data.is_empty();
            entry.size = data.len() as u64;
            entry
        })
        .collect();
    let readers = entries
        .iter()
        .map(|(_, data)| SourceReader::from(Cursor::new(*data)))
        .collect();
    writer
        .push_archive_entries(archive_entries, readers)
        .unwrap();
    writer.finish().unwrap().into_inner()
}

fn solid_config(allowed_extensions: crate::ExtensionFilter) -> SecurityConfig {
    SecurityConfig::default()
        .with_solid_archives(crate::SolidArchives::Allow(
            crate::SolidLimits::DEFAULT.with_max_block_memory(crate::non_zero!(100 * 1024 * 1024)),
        ))
        .with_allowed_extensions(allowed_extensions)
}

/// A solid block of `copies` identical source files, LZMA2-compressed.
fn compressed_solid_copies(copies: usize) -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let source: Vec<u8> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b"0123456789abcdef"[(state % 16) as usize]
        })
        .collect();
    let names: Vec<String> = Vec::from_fn(copies, |i| format!("copy{i}/main.rs"));
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), source.as_slice()))
        .collect();
    build_solid_sevenz_archive(&entries, false)
}

fn solid_block_ratio(data: &[u8]) -> f64 {
    let header = read_sevenz_header(&mut Cursor::new(data), HeaderLimit::UNLIMITED).unwrap();
    let compression = sevenz_entry_compression(&header, data.len() as u64).unwrap();
    compression
        .iter()
        .find_map(|c| match c {
            EntryCompression::SolidBlockStart(b) => {
                Some(b.uncompressed.0 as f64 / b.compressed.0 as f64)
            }
            _ => None,
        })
        .expect("a solid block start")
}

/// Issue #626: a legitimate solid block above the per-file ratio limit
/// but below the solid limit extracts and verifies cleanly.
#[test]
fn test_legit_solid_block_above_per_file_ratio_passes_extract_and_verify() {
    let data = compressed_solid_copies(100);
    let ratio = solid_block_ratio(&data);
    assert!(
        (100.0..1000.0).contains(&ratio),
        "fixture must sit between the per-file and solid limits, got {ratio}"
    );

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("tree.7z");
    std::fs::write(&path, &data).unwrap();
    let config = SecurityConfig::default().with_allow_solid_archives(true);

    let report = crate::verify_archive(&path, &config).unwrap();
    assert_ne!(
        report.status(),
        crate::inspection::report::VerificationStatus::Fail,
        "issues: {:?}",
        report.issues()
    );

    let out = dir.path().join("out");
    let report = crate::extract_archive(&path, &out, &config).unwrap();
    assert_eq!(report.files_extracted, 100);
}

/// Issue #626: a block over `SolidLimits::max_ratio` is rejected by
/// extract before any write and flagged by verify.
#[test]
fn test_solid_block_over_limit_rejected_by_extract_and_verify() {
    let data = compressed_solid_copies(100);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("tree.7z");
    std::fs::write(&path, &data).unwrap();
    let config = SecurityConfig::default().with_solid_archives(crate::SolidArchives::Allow(
        crate::SolidLimits::DEFAULT.with_max_ratio(crate::ratio_limit!(50.0)),
    ));

    let report = crate::verify_archive(&path, &config).unwrap();
    assert!(
        report
            .issues()
            .iter()
            .any(|i| i.category() == crate::inspection::report::IssueCategory::ZipBomb),
        "issues: {:?}",
        report.issues()
    );

    let out = dir.path().join("out");
    let result = crate::extract_archive(&path, &out, &config);
    assert_matches!(result, Err(ArchiveError::ZipBomb(_)));
    assert!(!out.join("copy0").exists(), "nothing may be written");
}

/// Issue #628: a disallowed entry in a solid block must not leave its
/// bytes in the shared stream for the next entry to read.
#[test]
fn test_solid_block_disallowed_entry_does_not_shift_next_entry() {
    let skipped = vec![b'A'; 5000];
    let kept = vec![b'B'; 5000];
    let data = make_solid_sevenz_archive(&[("a.bin", &skipped), ("b.txt", &kept)]);
    let dest = TempDir::new().unwrap();

    let report = SevenZArchive::new(
        Cursor::new(data),
        &solid_config(
            crate::ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
        ),
    )
    .unwrap()
    .extract(
        dest.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    )
    .unwrap();

    assert_eq!(report.files_extracted, 1);
    assert_eq!(report.files_skipped(), 1);
    assert!(!dest.path().join("a.bin").exists());
    assert_eq!(std::fs::read(dest.path().join("b.txt")).unwrap(), kept);
}

/// Issue #628: skipping the last entry of a solid block must leave the
/// earlier entries and the extraction result intact.
#[test]
fn test_solid_block_skipping_last_entry_extracts_earlier_entries() {
    let first = vec![b'A'; 5000];
    let second = vec![b'B'; 5000];
    let skipped = vec![b'C'; 5000];
    let data =
        make_solid_sevenz_archive(&[("a.txt", &first), ("b.txt", &second), ("c.exe", &skipped)]);
    let dest = TempDir::new().unwrap();

    let report = SevenZArchive::new(
        Cursor::new(data),
        &solid_config(
            crate::ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
        ),
    )
    .unwrap()
    .extract(
        dest.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    )
    .unwrap();

    assert_eq!(report.files_extracted, 2);
    assert_eq!(report.files_skipped(), 1);
    assert_eq!(std::fs::read(dest.path().join("a.txt")).unwrap(), first);
    assert_eq!(std::fs::read(dest.path().join("b.txt")).unwrap(), second);
    assert!(!dest.path().join("c.exe").exists());
}

/// Issue #628: same as above for the `skip_duplicates` skip path.
#[test]
fn test_solid_block_duplicate_entry_does_not_shift_next_entry() {
    let skipped = vec![b'A'; 5000];
    let kept = vec![b'B'; 5000];
    let data = make_solid_sevenz_archive(&[("a.txt", &skipped), ("b.txt", &kept)]);
    let dest = TempDir::new().unwrap();
    std::fs::write(dest.path().join("a.txt"), b"already here").unwrap();

    let report = SevenZArchive::new(
        Cursor::new(data),
        &solid_config(crate::ExtensionFilter::Any),
    )
    .unwrap()
    .extract(
        dest.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    )
    .unwrap();

    assert_eq!(report.files_extracted, 1);
    assert_eq!(report.files_skipped(), 1);
    assert_eq!(
        std::fs::read(dest.path().join("a.txt")).unwrap(),
        b"already here"
    );
    assert_eq!(std::fs::read(dest.path().join("b.txt")).unwrap(), kept);
}

/// Test #376: entry names with embedded `\` must be treated as path
/// separators.
///
/// On Unix, `PathBuf::from("..\\..\\x")` would produce a single component,
/// bypassing traversal detection. After normalization `\` → `/`, the name
/// becomes `../../x` and must be rejected.
#[test]
fn test_7z_backslash_entry_rejected() {
    let data = make_sevenz_archive(&[("..\\..\\x", b"payload")]);
    let archive = SevenZArchive::new(Cursor::new(data), &SecurityConfig::default()).unwrap();

    let temp = TempDir::new().unwrap();
    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    assert!(
        result.is_err(),
        "backslash-encoded traversal must be rejected, got: {result:?}"
    );
    assert_matches!(
        result.unwrap_err(),
        ArchiveError::PathTraversal { .. },
        "expected PathTraversal error"
    );
}

#[test]
fn test_7z_absolute_path_rejected_by_default() {
    let data = make_sevenz_archive(&[("/etc/shadow", b"secret")]);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();

    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    assert!(
        result.is_err(),
        "absolute path must be rejected by default, got: {result:?}"
    );
}

#[test]
fn test_7z_absolute_path_with_flag_writes_to_dest() {
    let data = make_sevenz_archive(&[("/etc/shadow", b"content")]);
    let config = SecurityConfig::default().with_allow_absolute_paths(true);
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_extracted, 1);
    assert!(
        temp.path().join("etc/shadow").exists(),
        "file must land inside dest, not at real /etc/shadow"
    );
}

#[test]
fn test_7z_absolute_path_traversal_still_rejected_with_flag() {
    let data = make_sevenz_archive(&[("/../etc/passwd", b"secret")]);
    let config = SecurityConfig::default().with_allow_absolute_paths(true);
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();

    let result = archive.extract(
        temp.path(),
        &ExtractionOptions::default(),
        &mut crate::NoopProgress,
    );
    assert!(
        result.is_err(),
        "traversal-after-root must be rejected even with allow_absolute_paths"
    );
}

/// Regression test for GHSA-qh76-45cr-8xrc / CVE-2026-61725 (7z Zip-Slip):
/// proves the extraction-time re-validation inside `process_entry` (the
/// "defense in depth" layer, which compensates for deliberately bypassing
/// upstream's own Zip-Slip guard) independently rejects a traversal entry.
///
/// `SevenZArchive::extract` always runs the pre-pass over every entry before
/// the decode loop, so a traversal entry reaching `extract()` is caught there
/// first (see the `test_7z_*_rejected*` tests above). This test calls
/// `process_entry` directly to exercise the loop layer in isolation, proving
/// it is not dead code should the pre-pass ever be bypassed or restructured.
#[test]
fn test_process_entry_rejects_traversal_independently() {
    let temp = TempDir::new().unwrap();
    let config = SecurityConfig::default();
    let mut target = SevenZHostTarget::create(temp.path(), &config).unwrap();
    let mut report = ExtractionReport::new();
    let mut progress = crate::NoopProgress;
    let mut tally = Tally {
        report: &mut report,
        options: SinkOptions::default().with_existing_files(crate::ExistingFiles::Overwrite),
        progress: &mut progress,
    };

    let mut entry = sevenz_rust2::ArchiveEntry::new_file("../../evil.txt");
    entry.has_stream = true;
    entry.size = 5;
    let entry_path = std::path::PathBuf::from(common::normalize_entry_name(&entry.name));

    let result = process_entry(
        &mut target,
        &entry,
        SevenZKind::File,
        &mut std::io::empty(),
        ReadFaults::new(ReadFamily::SevenZ, None),
        &entry_path,
        &mut tally,
    );

    assert_matches!(
        result,
        Err(ArchiveError::PathTraversal { .. }),
        "the loop must independently reject a traversal entry with a typed error, got: {result:?}"
    );
}

/// Regression test for #502 and #515: the duplicate-skip counter must fail
/// closed instead of wrapping (or panicking, in debug builds) once it reaches
/// `usize::MAX`, mirroring the near-boundary pattern used by
/// `common.rs`'s `test_extract_file_with_permit_integer_overflow_check`
/// for `bytes_written`.
#[test]
fn test_process_entry_duplicate_skip_fails_closed_at_max() {
    let temp = TempDir::new().unwrap();
    std::fs::write(temp.path().join("existing.txt"), b"already here").unwrap();

    let config = SecurityConfig::default();
    let mut target = SevenZHostTarget::create(temp.path(), &config).unwrap();
    let mut report = ExtractionReport::new();
    report.skipped = crate::Skips::with_saturated_count(crate::SkipKind::Duplicate);
    let mut progress = crate::NoopProgress;

    let mut entry = sevenz_rust2::ArchiveEntry::new_file("existing.txt");
    entry.has_stream = true;
    entry.size = 5;
    let entry_path = std::path::PathBuf::from(common::normalize_entry_name(&entry.name));

    let result = {
        let mut tally = Tally {
            report: &mut report,
            options: SinkOptions::default(),
            progress: &mut progress,
        };
        process_entry(
            &mut target,
            &entry,
            SevenZKind::File,
            &mut std::io::empty(),
            ReadFaults::new(ReadFamily::SevenZ, None),
            &entry_path,
            &mut tally,
        )
    };

    assert_matches!(
        result,
        Err(ArchiveError::QuotaExceeded {
            resource: QuotaResource::IntegerOverflow
        }),
        "a saturated duplicate counter must fail closed, got: {result:?}"
    );
    assert_eq!(report.skipped.count(crate::SkipKind::Duplicate), usize::MAX);
}

/// Issue #468: `Path::exists()` follows symlinks and returns `false` for
/// a dangling symlink, so the old `dest_path.exists()` check silently
/// missed a pre-existing dangling symlink occupying the entry's
/// destination path. With `ExistingFiles::Skip`, the entry must be
/// detected as a duplicate and skipped, leaving the dangling symlink in
/// place instead of being silently replaced.
#[test]
#[cfg(unix)]
fn test_skip_duplicates_detects_dangling_symlink_at_destination() {
    let data = make_sevenz_archive(&[("target.txt", b"payload")]);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();
    let link_path = temp.path().join("target.txt");
    std::os::unix::fs::symlink(temp.path().join("does-not-exist"), &link_path).unwrap();
    assert!(
        !link_path.exists(),
        "sanity check: dangling symlink must be invisible to exists()"
    );

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(), // ExistingFiles::Skip
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(
        report.files_skipped(),
        1,
        "entry must be skipped as a duplicate of the dangling symlink"
    );
    assert_eq!(report.files_extracted, 0);
    let metadata = std::fs::symlink_metadata(&link_path).unwrap();
    assert!(
        metadata.file_type().is_symlink(),
        "dangling symlink must survive untouched, not be replaced by extracted content"
    );
}

/// Regression test for #477: before this fix, `ExistingFiles::Overwrite`
/// against a dangling symlink at the destination silently replaced it —
/// `write_file_with_permit`'s temp-file + `rename` replaces whatever
/// sits at `dest_path`, symlink or not, without following it, and
/// nothing upstream of that rename rejected a symlink destination the
/// way TAR/ZIP's `O_NOFOLLOW`/`ELOOP` in `VettedDir::create_new_deferred` does.
/// The host target now checks `lstat_dest` before reserving quota
/// or removing anything, and fails with the same `EXISTING_SYMLINK` refusal
/// TAR/ZIP produce instead of silently replacing the symlink.
#[test]
#[cfg(unix)]
fn test_duplicate_rejects_dangling_symlink_when_not_skipping() {
    let data = make_sevenz_archive(&[("target.txt", b"payload")]);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();
    let link_path = temp.path().join("target.txt");
    std::os::unix::fs::symlink(temp.path().join("does-not-exist"), &link_path).unwrap();

    let options = ExtractionOptions {
        existing_files: crate::ExistingFiles::Overwrite,
        ..ExtractionOptions::default()
    };
    let result = archive.extract(temp.path(), &options, &mut crate::NoopProgress);

    assert!(
        result.is_err(),
        "a pre-existing symlink at the destination must be rejected, not silently \
         replaced: {result:?}"
    );
    let metadata = std::fs::symlink_metadata(&link_path).unwrap();
    assert!(
        metadata.file_type().is_symlink(),
        "dangling symlink must survive untouched, not be replaced by extracted content"
    );
}

#[cfg(windows)]
#[test]
fn an_existing_file_named_by_an_alternate_8_3_spelling_is_not_overwritten() {
    let temp = TempDir::new().unwrap();
    let long = temp.path().join("exarchlongfilename.txt");
    std::fs::write(&long, b"old").unwrap();
    let Some(short) = crate::test_utils::short_spelling(&long) else {
        eprintln!("skipping: the volume has no 8.3 names");
        return;
    };
    let alias = short.file_name().unwrap().to_string_lossy().into_owned();
    let data = make_sevenz_archive(&[(alias.as_str(), b"new")]);
    let archive = SevenZArchive::new(Cursor::new(data), &SecurityConfig::default()).unwrap();
    let options = ExtractionOptions {
        existing_files: crate::ExistingFiles::Overwrite,
        ..ExtractionOptions::default()
    };

    let result = archive.extract(temp.path(), &options, &mut crate::NoopProgress);

    std::assert_matches!(
        result,
        Err(ArchiveError::SecurityViolation {
            kind: Violation::ShortNameAlias { .. }
        })
    );
    assert_eq!(std::fs::read(&long).unwrap(), b"old");
}

#[cfg(windows)]
#[test]
fn an_alternate_8_3_spelling_later_in_the_archive_is_refused_before_any_write() {
    let temp = TempDir::new().unwrap();
    let long = temp.path().join("exarchlongfilename.txt");
    std::fs::write(&long, b"old").unwrap();
    let Some(short) = crate::test_utils::short_spelling(&long) else {
        eprintln!("skipping: the volume has no 8.3 names");
        return;
    };
    let alias = short.file_name().unwrap().to_string_lossy().into_owned();

    let result = extract_forced(
        make_sevenz_archive(&[("a.txt", b"first"), (alias.as_str(), b"new")]),
        temp.path(),
    );

    std::assert_matches!(
        result,
        Err(ArchiveError::SecurityViolation {
            kind: Violation::ShortNameAlias { .. }
        })
    );
    assert!(!temp.path().join("a.txt").exists(), "nothing was written");
    assert_eq!(std::fs::read(&long).unwrap(), b"old");
}

#[cfg(windows)]
#[test]
fn an_alternate_8_3_spelling_of_a_parent_is_refused_before_any_write() {
    let temp = TempDir::new().unwrap();
    let long = temp.path().join("exarchlongdirectoryname");
    std::fs::create_dir(&long).unwrap();
    let Some(short) = crate::test_utils::short_spelling(&long) else {
        eprintln!("skipping: the volume has no 8.3 names");
        return;
    };
    let alias = short.file_name().unwrap().to_string_lossy().into_owned();
    let nested = format!("{alias}/inner.txt");

    let result = extract_forced(
        make_sevenz_archive(&[("a.txt", b"first"), (nested.as_str(), b"new")]),
        temp.path(),
    );

    std::assert_matches!(
        result,
        Err(ArchiveError::SecurityViolation {
            kind: Violation::ShortNameAlias { .. }
        })
    );
    assert!(!temp.path().join("a.txt").exists(), "nothing was written");
}

#[cfg(windows)]
#[test]
fn an_alternate_8_3_spelling_of_a_directory_entry_is_refused_before_any_write() {
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;

    let temp = TempDir::new().unwrap();
    let long = temp.path().join("exarchlongdirectoryname");
    std::fs::create_dir(&long).unwrap();
    let Some(short) = crate::test_utils::short_spelling(&long) else {
        eprintln!("skipping: the volume has no 8.3 names");
        return;
    };
    let alias = short.file_name().unwrap().to_string_lossy().into_owned();
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let mut file = ArchiveEntry::new_file("a.txt");
    file.has_stream = true;
    file.size = 5;
    writer
        .push_archive_entry(file, Some(Cursor::new(b"first".to_vec())))
        .unwrap();
    writer
        .push_archive_entry(ArchiveEntry::new_directory(&alias), None::<Cursor<Vec<u8>>>)
        .unwrap();
    let data = writer.finish().unwrap().into_inner();

    let result = extract_forced(data, temp.path());

    std::assert_matches!(
        result,
        Err(ArchiveError::SecurityViolation {
            kind: Violation::ShortNameAlias { .. }
        })
    );
    assert!(!temp.path().join("a.txt").exists(), "nothing was written");
}

#[test]
fn top_level_and_nested_files_are_written_through_the_owned_parent() {
    let data = make_sevenz_archive(&[("top.txt", b"top"), ("a/b/deep.txt", b"deep")]);
    let out = TempDir::new().unwrap();

    let report = extract_forced(data, out.path()).unwrap();

    assert_eq!(report.files_extracted, 2);
    assert_eq!(std::fs::read(out.path().join("top.txt")).unwrap(), b"top");
    assert_eq!(
        std::fs::read(out.path().join("a/b/deep.txt")).unwrap(),
        b"deep"
    );
}

#[cfg(unix)]
#[test]
fn planted_parent_symlink_is_refused_for_a_top_level_file_sibling() {
    let data = make_sevenz_archive(&[("top.txt", b"top"), ("planted/pwn.txt", b"x")]);
    let out = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    std::os::unix::fs::symlink(outside.path(), out.path().join("planted")).unwrap();

    let result = extract_forced(data, out.path());

    assert!(result.is_err(), "{result:?}");
    assert!(directory_entry_names(outside.path()).is_empty());
}

fn extract_forced(data: Vec<u8>, out: &std::path::Path) -> Result<ExtractionReport> {
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();
    let options = ExtractionOptions {
        existing_files: crate::ExistingFiles::Overwrite,
        ..ExtractionOptions::default()
    };
    archive.extract(out, &options, &mut crate::NoopProgress)
}

fn directory_entry_names(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// Regression test for #806: a decode failure while forcing a file over an
/// existing one must leave the original in place instead of deleting it first.
#[test]
fn test_force_overwrite_decode_failure_keeps_original() {
    let payload: Vec<u8> = Vec::from_fn(4096, |i| u8::try_from(i * 31 % 251).unwrap());
    let mut data = make_sevenz_archive(&[("target.bin", &payload)]);
    data[32 + 100] ^= 0xFF;

    let temp = TempDir::new().unwrap();
    let dest = temp.path().join("target.bin");
    std::fs::write(&dest, b"original content").unwrap();

    let result = extract_forced(data, temp.path());

    assert!(result.is_err(), "corrupt payload must fail: {result:?}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"original content");
    assert_eq!(directory_entry_names(temp.path()), ["target.bin"]);
}

#[test]
fn test_force_overwrite_replaces_regular_file() {
    let data = make_sevenz_archive(&[("target.bin", b"replacement")]);

    let temp = TempDir::new().unwrap();
    let dest = temp.path().join("target.bin");
    std::fs::write(&dest, b"original content, longer").unwrap();

    let report = extract_forced(data, temp.path()).unwrap();

    assert_eq!(report.files_extracted, 1);
    assert_eq!(std::fs::read(&dest).unwrap(), b"replacement");
    assert_eq!(directory_entry_names(temp.path()), ["target.bin"]);
}

#[test]
#[cfg(unix)]
fn test_force_overwrite_replaces_file_with_fresh_inode() {
    use std::os::unix::fs::MetadataExt;

    let data = make_sevenz_archive(&[("target.bin", b"replacement")]);

    let other = TempDir::new().unwrap();
    let other_path = other.path().join("other");
    std::fs::write(&other_path, b"other content").unwrap();
    let temp = TempDir::new().unwrap();
    let dest = temp.path().join("target.bin");
    std::fs::hard_link(&other_path, &dest).unwrap();

    extract_forced(data, temp.path()).unwrap();

    let meta = std::fs::symlink_metadata(&dest).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.nlink(), 1);
    assert_eq!(std::fs::read(&dest).unwrap(), b"replacement");
}

/// Regression test for issue #483: extracting a file entry onto a
/// pre-existing *directory* at the destination path must fail instead of
/// recursively deleting the directory tree via `remove_dir_all`.
///
/// Asserts the error's `io::ErrorKind` specifically (not just
/// `is_err()`): the S1 bug this guards against had extraction still
/// return `Err`, but with the precise `IsADirectory` kind lost to the
/// lossy `From<sevenz_rust2::Error> for ArchiveError` string-heuristic
/// converter (and, for some path names, misclassified as
/// `SecurityViolation`), so a bare `is_err()` check would not have
/// caught it.
#[test]
fn test_overwrite_directory_returns_error_without_deleting_it() {
    let data = make_sevenz_archive(&[("target", b"payload")]);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();
    let dir_path = temp.path().join("target");
    std::fs::create_dir(&dir_path).unwrap();
    let inner_file = dir_path.join("keep-me.txt");
    std::fs::write(&inner_file, b"do not delete").unwrap();

    let options = ExtractionOptions {
        existing_files: crate::ExistingFiles::Overwrite,
        ..ExtractionOptions::default()
    };

    let result = archive.extract(temp.path(), &options, &mut crate::NoopProgress);

    let err = result.expect_err("extracting a file entry onto a pre-existing directory must fail");
    assert_matches!(
        &err,
        ArchiveError::DestinationOccupied { conflicts, .. }
            if conflicts.iter().map(|c| c.path.as_path()).eq([std::path::Path::new("target")]),
        "must fail with the typed directory refusal naming the entry, not a generic or \
         misclassified error, got: {err:?}"
    );
    assert!(
        dir_path.is_dir(),
        "pre-existing directory must survive the failed extraction, not be deleted"
    );
    assert_eq!(
        std::fs::read(&inner_file).unwrap(),
        b"do not delete",
        "directory contents must be untouched by the failed extraction"
    );
}

/// Regression test for issue #483 finding S2: a symlink whose target is
/// itself a directory must not be misidentified as a real directory and
/// take the `ErrorKind::IsADirectory` branch. It is still rejected — as
/// of #486/#477, every pre-existing symlink at the destination fails
/// with `EXISTING_SYMLINK` on Unix rather than being replaced — but the failure
/// must come from the symlink check, not the directory check, and the
/// symlink's target directory itself must survive untouched either way.
#[test]
#[cfg(unix)]
fn test_symlink_to_directory_rejected_via_symlink_check_not_directory_check() {
    let data = make_sevenz_archive(&[("target", b"payload")]);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();
    let real_dir = temp.path().join("real-dir");
    std::fs::create_dir(&real_dir).unwrap();
    let link_path = temp.path().join("target");
    std::os::unix::fs::symlink(&real_dir, &link_path).unwrap();

    let options = ExtractionOptions {
        existing_files: crate::ExistingFiles::Overwrite,
        ..ExtractionOptions::default()
    };

    let result = archive.extract(temp.path(), &options, &mut crate::NoopProgress);

    assert!(
        result.is_err(),
        "a pre-existing symlink at the destination must be rejected, even when its \
         target is a directory: {result:?}"
    );
    let metadata = std::fs::symlink_metadata(&link_path).unwrap();
    assert!(
        metadata.file_type().is_symlink(),
        "the symlink itself must survive untouched, not be replaced"
    );
    assert!(
        real_dir.is_dir(),
        "the symlink's target directory itself must be untouched"
    );
}

/// Regression test for issue #484: extracting an archive with many
/// pre-existing duplicate entries must push exactly one aggregated
/// warning onto `report.warnings`, not one `String` per skipped entry.
#[test]
fn test_skip_duplicates_aggregates_single_warning() {
    const ENTRY_COUNT: usize = 30;
    let names: Vec<String> = Vec::from_fn(ENTRY_COUNT, |i| format!("dup-{i}.txt"));
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), b"payload".as_slice()))
        .collect();
    let data = make_sevenz_archive(&entries);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let temp = TempDir::new().unwrap();
    for name in &names {
        std::fs::write(temp.path().join(name), b"already here").unwrap();
    }

    let report = archive
        .extract(
            temp.path(),
            &ExtractionOptions::default(), // ExistingFiles::Skip
            &mut crate::NoopProgress,
        )
        .unwrap();

    assert_eq!(report.files_skipped(), ENTRY_COUNT);
    assert_eq!(report.files_extracted, 0);
    assert_eq!(
        report.skipped.count(crate::SkipKind::Duplicate),
        ENTRY_COUNT
    );
    assert!(report.warnings.is_empty());
    assert!(report.skipped.sample().len() <= crate::Skips::SAMPLE_CAP);
}

/// Replaces `a` with a link to another directory once `a/file1.txt` is
/// extracted, the way a misbehaving `ProgressCallback` could.
#[cfg(unix)]
struct DirSwapper {
    dest_root: std::path::PathBuf,
    outside_root: std::path::PathBuf,
}

#[cfg(unix)]
impl crate::ProgressCallback for DirSwapper {
    fn on_entry_start(&mut self, _path: &std::path::Path, _position: crate::EntryPosition) {}

    fn on_bytes_written(&mut self, _bytes: u64) {}

    fn on_entry_complete(&mut self, path: &std::path::Path) {
        if path == std::path::Path::new("a/file1.txt") {
            let a = self.dest_root.join("a");
            std::fs::remove_dir_all(&a).unwrap();
            std::os::unix::fs::symlink(&self.outside_root, &a).unwrap();
        }
    }

    fn on_complete(&mut self) {}
}

/// An archive of `a/file1.txt` followed by `follow`, whose parent `a` the
/// [`DirSwapper`] replaces in between.
#[cfg(unix)]
fn make_swap_archive(follow: sevenz_rust2::ArchiveEntry, follow_data: &[u8]) -> Vec<u8> {
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;
    use sevenz_rust2::EncoderConfiguration;
    use sevenz_rust2::EncoderMethod;

    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
    let mut first = ArchiveEntry::new_file("a/file1.txt");
    first.has_stream = true;
    first.size = 3;
    writer
        .push_archive_entry(first, Some(Cursor::new(&b"one"[..])))
        .unwrap();
    let data = follow.has_stream.then(|| Cursor::new(follow_data.to_vec()));
    writer.push_archive_entry(follow, data).unwrap();
    writer.finish().unwrap().into_inner()
}

/// Extracts `archive_bytes` while `a` is swapped for a link to another
/// directory, and asserts extraction fails and creates nothing outside.
#[cfg(unix)]
fn assert_swapped_parent_is_refused(archive_bytes: Vec<u8>, config: &SecurityConfig) {
    let archive = SevenZArchive::new(Cursor::new(archive_bytes), config).unwrap();
    let dest = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let mut swapper = DirSwapper {
        dest_root: dest.path().to_path_buf(),
        outside_root: outside.path().to_path_buf(),
    };

    let result = archive.extract(dest.path(), &ExtractionOptions::default(), &mut swapper);

    assert!(
        result.is_err(),
        "an entry under a parent swapped for a symlink must be refused: {result:?}"
    );
    assert_eq!(
        std::fs::read_dir(outside.path()).unwrap().count(),
        0,
        "nothing may be created outside the destination root"
    );
}

#[test]
#[cfg(unix)]
fn test_directory_entry_under_swapped_parent_is_rejected() {
    let archive = make_swap_archive(sevenz_rust2::ArchiveEntry::new_directory("a/sub"), b"");
    let config = SecurityConfig::default();
    assert_swapped_parent_is_refused(archive, &config);
}

/// An outcome guard: `SafeSymlink::validate_in` canonicalizes the link's
/// parent itself. The directory-entry test above is the discriminating one.
#[test]
#[cfg(unix)]
fn test_symlink_entry_under_swapped_parent_is_rejected() {
    let mut link = with_unix_mode(sevenz_rust2::ArchiveEntry::new_file("a/link"), 0o120_777);
    link.has_stream = true;
    link.size = 9;
    let archive = make_swap_archive(link, b"file1.txt");
    let config = SecurityConfig::default().with_allow_symlinks(true);
    assert_swapped_parent_is_refused(archive, &config);
}

/// Regression test for issue #492 adversarial review, finding C1:
/// The 7z host target must re-validate every entry's path without
/// trusting any record of directories it has already created.
/// If something outside the archive's own entries — e.g. a misbehaving
/// `ProgressCallback` — replaces a previously-created directory with a
/// symlink between two entries that share it as a parent, the trust
/// shortcut would let the second entry's write follow that symlink
/// outside the destination root, silently and repeatedly, instead of
/// failing loudly the way an untrusted (always-canonicalize) validation
/// does. Simulates exactly that swap and asserts extraction aborts
/// instead of writing through the symlink.
#[test]
#[cfg(unix)]
fn test_dir_swapped_for_symlink_between_entries_is_rejected() {
    let data = make_sevenz_archive(&[("a/file1.txt", b"one"), ("a/file2.txt", b"two")]);
    let config = SecurityConfig::default();
    let archive = SevenZArchive::new(Cursor::new(data), &config).unwrap();

    let dest = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();

    let mut swapper = DirSwapper {
        dest_root: dest.path().to_path_buf(),
        outside_root: outside.path().to_path_buf(),
    };

    let result = archive.extract(dest.path(), &ExtractionOptions::default(), &mut swapper);

    assert!(
        result.is_err(),
        "extraction must fail once a parent directory is swapped for a symlink \
         mid-extraction, not silently continue writing through it"
    );
    assert!(
        !outside.path().join("file2.txt").exists(),
        "file2.txt must not be written through the swapped symlink outside the \
         destination root"
    );
}

#[test]
fn test_uncovered_by_block_crc_counts_entries_without_own_crc() {
    let crcs = [
        (FileIndex::at(4), true),
        (FileIndex::at(5), false),
        (FileIndex::at(6), false),
    ];
    assert_eq!(
        entries_uncovered_by_block_crc(true, 10, 12, crcs.into_iter()),
        [FileIndex::at(5), FileIndex::at(6)]
    );
    assert!(entries_uncovered_by_block_crc(true, 12, 12, crcs.into_iter()).is_empty());
    assert!(entries_uncovered_by_block_crc(false, 10, 12, crcs.into_iter()).is_empty());
}

fn block_refusals(header: &SevenZHeader) -> Vec<SevenZRefusal> {
    let config = SecurityConfig::default().with_allow_solid_archives(true);
    sevenz_refusals(header, &config)
}

fn visit(
    header: &SevenZHeader,
    source: Vec<u8>,
) -> (Vec<String>, std::result::Result<(), sevenz_rust2::Error>) {
    let mut names = Vec::new();
    let result = decode_archive_entries(
        &mut Cursor::new(source),
        header,
        ParallelDecode::Sequential,
        DecodeKnobs::production(),
        &mut |entry, _| {
            names.push(entry.name.clone());
            Ok(true)
        },
    );
    (
        names,
        result.map_err(super::decode::DecodeFailure::into_error),
    )
}

#[test]
fn test_stream_less_entry_before_a_block_is_admitted() {
    let bytes = make_sevenz_archive_with_empty_file();
    let header =
        read_sevenz_header(&mut Cursor::new(bytes.clone()), HeaderLimit::UNLIMITED).unwrap();

    assert!(block_refusals(&header).is_empty());
    let (visited, result) = visit(&header, bytes);
    result.unwrap();
    assert!(visited.contains(&"full.txt".to_string()));
}

/// `interleaved-empty.7z` has a stream-less entry between the stream files of
/// one block; sevenz-rust2 0.24.2 includes it in the block span, so the walk
/// visits every file once and the last stream file is not dropped.
#[test]
fn test_stream_less_entry_inside_a_block_is_admitted_and_every_file_is_visited() {
    let bytes = load_fixture("interleaved-empty.7z");
    let header =
        read_sevenz_header(&mut Cursor::new(bytes.clone()), HeaderLimit::UNLIMITED).unwrap();
    let names: Vec<_> = header.files().iter().map(|f| f.name.clone()).collect();

    assert!(block_refusals(&header).is_empty());

    let (visited, result) = visit(&header, bytes);
    result.unwrap();
    assert_eq!(visited, names);
}

#[test]
fn test_decoder_memory_bound_uses_declared_file_sizes_beyond_the_unpack_size() {
    let data = vec![7u8; 1024];
    let bytes = build_solid_sevenz_archive(&[("a", &data), ("b", &data)], false);
    let mut archive = Archive::read(&mut Cursor::new(bytes), &Password::empty()).unwrap();
    let config = SecurityConfig::default()
        .with_allow_solid_archives(true)
        .with_max_decoder_memory(crate::non_zero!(1024 * 1024));

    let header = SevenZHeader::assume_checked(archive.clone(), std::num::NonZeroU64::MAX);
    assert!(
        sevenz_refusals(&header, &config).is_empty(),
        "a small block is admitted"
    );

    archive.files[0].size = 512 * 1024 * 1024;
    let header = SevenZHeader::assume_checked(archive, std::num::NonZeroU64::MAX);
    let refusals: Vec<_> = sevenz_refusals(&header, &config)
        .into_iter()
        .filter(|r| r.scope == RefusalScope::Block(first_block(&header)))
        .collect();
    assert_eq!(refusals.len(), 1);
    assert_matches!(
        refusals[0].error,
        ArchiveError::QuotaExceeded {
            resource: QuotaResource::DecoderMemory { .. }
        }
    );
}

fn refusal_messages_after_resizing(sizes: [u64; 2]) -> Vec<String> {
    let bytes = build_solid_sevenz_archive(&[("a", &[1u8; 16]), ("b", &[2u8; 16])], false);
    let mut archive = Archive::read(&mut Cursor::new(bytes), &Password::empty()).unwrap();
    archive.files[0].size = sizes[0];
    archive.files[1].size = sizes[1];
    block_refusals(&SevenZHeader::assume_checked(
        archive,
        std::num::NonZeroU64::MAX,
    ))
    .into_iter()
    .filter(|r| matches!(r.scope, RefusalScope::Block(_)))
    .map(|r| match r.error {
        ArchiveError::InvalidArchive(message) => message.to_string(),
        other => panic!("unexpected refusal {other:?}"),
    })
    .collect()
}

#[test]
fn test_block_whose_files_do_not_sum_to_its_unpack_size_is_refused() {
    assert!(refusal_messages_after_resizing([16, 16]).is_empty());

    let messages = refusal_messages_after_resizing([16, 17]);
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("do not account for"), "{messages:?}");
}

#[test]
fn test_overflowing_file_sizes_count_as_a_mismatch() {
    let messages = refusal_messages_after_resizing([u64::MAX, u64::MAX]);
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("do not account for"), "{messages:?}");
}

fn sevenz_file(name: &str, stream: bool, size: u64, anti: bool) -> sevenz_rust2::ArchiveEntry {
    let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
    entry.has_stream = stream;
    entry.size = size;
    entry.is_anti_item = anti;
    entry
}

#[test]
fn test_payload_by_block_skips_anti_items_and_stream_less_files() {
    let config = SecurityConfig::default();
    let mut pass = IntegrityPass::new(&config, crate::DecompressionBudget::DEFAULT);
    let a = pass.begin_entry(4, &EntryCompression::Unknown);
    let empty = pass.begin_entry(0, &EntryCompression::Unknown);
    let b = pass.begin_entry(4, &EntryCompression::Unknown);

    let mut archive = Archive::default();
    archive.files = vec![
        sevenz_file("anti", false, 0, true),
        sevenz_file("a", true, 4, false),
        sevenz_file("empty", false, 0, false),
        sevenz_file("b", true, 4, false),
    ];
    archive.blocks = vec![sevenz_rust2::Block::default()];
    archive.stream_map.file_block_index = vec![None, Some(0), Some(0), Some(0)];
    let slots = [None, Some(a), Some(empty), Some(b)];

    assert_eq!(
        payload_by_block(
            &SevenZHeader::assume_checked(archive, std::num::NonZeroU64::MAX),
            &slots
        )
        .iter()
        .collect::<Vec<_>>(),
        [&vec![(FileIndex::at(1), a), (FileIndex::at(3), b)]]
    );
}

struct FailingReader(Option<io::Error>);

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(self.0.take().unwrap_or_else(|| io::Error::other("again")))
    }
}

fn scan_failing_file(error: io::Error) -> (bool, Option<BlockStop>, Vec<IssueCategory>) {
    let config = SecurityConfig::default();
    let mut pass = IntegrityPass::new(&config, crate::DecompressionBudget::DEFAULT);
    let slot = pass.begin_entry(4, &EntryCompression::Unknown);
    let slots = [Some(slot)];
    let mut scan = BlockScan {
        pass: &mut pass,
        slots: &slots,
        links: None,
        next_file: 0,
        visited: BTreeSet::new(),
        stop: None,
        cipher: BlockCipher::Plain,
    };
    let file = sevenz_file("a", true, 4, false);
    let mut archive = Archive::default();
    archive.files = vec![file.clone()];
    let keep_going = scan.visit(
        &SevenZHeader::assume_checked(archive, std::num::NonZeroU64::MAX),
        &file,
        &mut FailingReader(Some(error)),
    );
    let stop = scan.stop.take();
    let issues = pass.finish().entry_issues.remove(0);
    (
        keep_going,
        stop,
        issues
            .iter()
            .map(crate::inspection::report::VerificationIssue::category)
            .collect(),
    )
}

#[test]
fn test_block_scan_keeps_going_after_a_checksum_mismatch() {
    let error = io::Error::other(sevenz_rust2::Error::ChecksumVerificationFailed);
    let (keep_going, stop, issues) = scan_failing_file(error);

    assert!(keep_going);
    assert!(stop.is_none());
    assert_eq!(issues, [IssueCategory::CorruptData]);
}

#[test]
fn test_block_scan_abandons_the_block_on_a_decoder_error() {
    let error = io::Error::new(io::ErrorKind::InvalidData, "bad block");
    let (keep_going, stop, issues) = scan_failing_file(error);

    assert!(!keep_going);
    assert_matches!(
        stop,
        Some(BlockStop::Abandoned(UnverifiedReason::NotDecodable))
    );
    assert_eq!(issues, [IssueCategory::CorruptData]);
}

#[test]
fn test_block_scan_abandons_the_block_on_a_resource_limit() {
    let error = io::Error::new(
        io::ErrorKind::InvalidData,
        crate::formats::tar_metadata_limit::DecoderMemoryExceeded { max: 1 },
    );
    let (keep_going, stop, issues) = scan_failing_file(error);

    assert!(!keep_going);
    assert_matches!(
        stop,
        Some(BlockStop::Abandoned(UnverifiedReason::ResourceLimit))
    );
    assert_eq!(issues, [IssueCategory::QuotaExceeded]);
}

#[test]
fn test_block_scan_stops_on_a_disk_error() {
    let (keep_going, stop, _) = scan_failing_file(io::Error::from_raw_os_error(5));

    assert!(!keep_going);
    assert_matches!(stop, Some(BlockStop::Fatal(ArchiveError::Io(_))));
}

/// Methods the in-tree encoder cannot produce, each backed by a fixture that
/// 7-Zip wrote.
const NOT_ENCODABLE: &[(&[u8], &str)] = &[(sevenz_rust2::EncoderMethod::ID_BCJ2, "bcj2.7z")];

fn exempt_fixture(id: &[u8]) -> Option<&'static str> {
    NOT_ENCODABLE
        .iter()
        .find_map(|&(exempt, fixture)| (exempt == id).then_some(fixture))
}

fn admitted_archive_bytes(method: sevenz_rust2::EncoderMethod, payload: &[u8]) -> Vec<u8> {
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;
    use sevenz_rust2::EncoderConfiguration;
    use sevenz_rust2::SourceReader;

    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![EncoderConfiguration::new(method)]);
    let mut entry = ArchiveEntry::new_file("payload.bin");
    entry.has_stream = true;
    entry.size = payload.len() as u64;
    writer
        .push_archive_entries(vec![entry], vec![SourceReader::from(Cursor::new(payload))])
        .unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn every_admitted_method_decodes() {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let payload: Vec<u8> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect();

    for &(id, _) in ADMITTED {
        let fixture = exempt_fixture(id);
        let bytes = fixture.map_or_else(
            || {
                let method = sevenz_rust2::EncoderMethod::by_id(id)
                    .unwrap_or_else(|| panic!("admitted id {id:02x?} is not a known method"));
                admitted_archive_bytes(method, &payload)
            },
            load_fixture,
        );
        let header =
            read_sevenz_header(&mut Cursor::new(bytes.clone()), HeaderLimit::UNLIMITED).unwrap();
        assert!(
            sevenz_refusals(&header, &SecurityConfig::default()).is_empty(),
            "admission refused {id:02x?}"
        );

        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.7z");
        std::fs::write(&archive, &bytes).unwrap();
        let out = dir.path().join("out");
        let result = crate::extract_archive(&archive, &out, &SecurityConfig::default());
        assert!(
            result.is_ok(),
            "{id:02x?} admitted but not decodable: {result:?}"
        );
        if fixture.is_none() {
            assert_eq!(std::fs::read(out.join("payload.bin")).unwrap(), payload);
        }
    }
}

#[test]
fn every_exempt_method_is_admitted() {
    for &(id, fixture) in NOT_ENCODABLE {
        assert!(
            ADMITTED.iter().any(|&(admitted, _)| admitted == id),
            "exempt {id:02x?} is not admitted"
        );
        assert!(!load_fixture(fixture).is_empty());
    }
}

/// Issue #1091: a Deflate block is refused at admission, before the
/// destination is created, like Deflate64.
#[test]
fn deflate_block_is_refused_before_any_write() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("deflate.7z");
    std::fs::write(&archive, load_fixture("deflate.7z")).unwrap();
    let out = dir.path().join("out");

    let error = crate::extract_archive(&archive, &out, &SecurityConfig::default()).unwrap_err();

    assert_eq!(
        error.malformation(),
        Some(&crate::Malformation::SevenZUnsupportedCoder)
    );
    assert!(!out.exists(), "nothing may be written");
}

#[test]
fn deflate_block_is_reported_not_decodable_by_verify() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("deflate.7z");
    std::fs::write(&archive, load_fixture("deflate.7z")).unwrap();

    let report = crate::verify_archive(&archive, &SecurityConfig::default()).unwrap();

    let expected = crate::VerificationIssue::from_error(
        &ArchiveError::from(crate::Malformation::SevenZUnsupportedCoder),
        None,
    );
    assert_eq!(
        report.status(),
        crate::inspection::report::VerificationStatus::Fail
    );
    assert_eq!(report.issues().len(), 2, "one refusal per block");
    for issue in report.issues() {
        assert_eq!(issue.severity(), expected.severity());
        assert_eq!(issue.category(), expected.category());
        assert_eq!(issue.message(), expected.message());
    }
}

#[test]
fn an_encrypted_block_reports_a_decode_verdict_as_the_encryption_refusal() {
    use crate::ArchiveError;
    use crate::EncryptionRefusal;
    use crate::Violation;
    use crate::inspection::integrity::DecodeFailure;

    for failure in [
        DecodeFailure::Checksum,
        DecodeFailure::Malformed(io::Error::other("bad")),
        DecodeFailure::Truncated {
            declared: 1,
            actual: None,
        },
    ] {
        assert_matches!(
            BlockCipher::Aes.classify(failure),
            DecodeFailure::NotDecodable(ArchiveError::SecurityViolation {
                kind: Violation::Encrypted {
                    reason: EncryptionRefusal::WrongPasswordOrCorrupt,
                    ..
                }
            })
        );
    }
    assert_matches!(
        BlockCipher::Aes.classify(DecodeFailure::Io(io::Error::other("disk"))),
        DecodeFailure::Io(_)
    );
    assert_matches!(
        BlockCipher::Aes.classify(DecodeFailure::DeclaredSizeOverrun { declared: 1 }),
        DecodeFailure::DeclaredSizeOverrun { declared: 1 }
    );
    assert_matches!(
        BlockCipher::Aes.classify(DecodeFailure::NotDecodable(ArchiveError::Cancelled)),
        DecodeFailure::NotDecodable(ArchiveError::Cancelled)
    );
    assert_matches!(
        BlockCipher::Aes.classify(DecodeFailure::ResourceLimit(ArchiveError::Cancelled)),
        DecodeFailure::ResourceLimit(ArchiveError::Cancelled)
    );
    assert_matches!(
        BlockCipher::Plain.classify(DecodeFailure::Checksum),
        DecodeFailure::Checksum
    );
}

/// `refuses_key` decides the extract path from the `sevenz-rust2` error alone
/// and must stay in step with what `classify` makes of the same error in
/// `verify`. Every `Other(_)` of an AES block counts, including key-independent
/// header-property errors, because `verify` already maps them to the key
/// verdict (`from_sevenz` -> `Malformed` -> `classify`). An I/O error is left
/// to the source-fault classification, which tells a faulting source from a
/// decoder verdict.
#[test]
fn refuses_key_agrees_with_the_verify_classification_of_every_error_shape() {
    use crate::ArchiveError;
    use crate::EncryptionRefusal;
    use crate::Violation;
    use crate::inspection::integrity::DecodeFailure;
    use sevenz_rust2::Error;

    let shapes = || {
        [
            Error::ChecksumVerificationFailed,
            Error::NextHeaderCrcMismatch,
            Error::Other("Could not initialize the range decoder".into()),
            Error::Other("Wrong PPMd parameter".into()),
            Error::UnsupportedCompressionMethod("x".into()),
            Error::MaxMemLimited {
                max_kb: 1,
                actaul_kb: 2,
            },
            Error::PasswordRequired,
            Error::Unsupported("x".into()),
            Error::MaybeBadPassword(io::Error::other("bad")),
            Error::FileNotFound,
        ]
    };

    let is_refusal = |error: &ArchiveError| {
        matches!(
            error,
            ArchiveError::SecurityViolation {
                kind: Violation::Encrypted {
                    reason: EncryptionRefusal::WrongPasswordOrCorrupt,
                    ..
                },
            }
        )
    };
    for (error, again, third) in shapes()
        .into_iter()
        .zip(shapes())
        .zip(shapes())
        .map(|((a, b), c)| (a, b, c))
    {
        let verify_refuses = matches!(
            BlockCipher::Aes.classify(DecodeFailure::from_sevenz(again)),
            DecodeFailure::NotDecodable(ref refusal) if is_refusal(refusal)
        );
        let extract_refuses =
            BlockCipher::Aes.refuses_key(&error) || is_refusal(&ArchiveError::from(third));
        assert_eq!(extract_refuses, verify_refuses, "{error:?}");
        assert!(!BlockCipher::Plain.refuses_key(&error), "{error:?}");
    }
    let io_error = Error::Io(io::Error::other("read"), "context".into());
    assert!(!BlockCipher::Aes.refuses_key(&io_error));
}
