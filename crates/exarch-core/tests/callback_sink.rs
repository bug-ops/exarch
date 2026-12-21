//! `CallbackSink`: whole verified entries delivered to a closure.
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::assert_matches;
use std::io;
use std::io::Cursor;
use std::path::Path;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::CallbackEntry;
use exarch_core::CallbackError;
use exarch_core::CallbackSink;
use exarch_core::DecodeReuse;
use exarch_core::ExistingFiles;
use exarch_core::ExtractionOptions;
use exarch_core::MemoryEntry;
use exarch_core::MemoryEntryKind;
use exarch_core::MemoryExtractRequest;
use exarch_core::NoopProgress;
use exarch_core::ReuseLimit;
use exarch_core::SecurityConfig;
use exarch_core::SinkExtractRequest;
use exarch_core::SinkOptions;
use exarch_core::extract_reader_to_callback;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;

type Delivered = Vec<(PathBuf, CallbackEntry)>;

fn links() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
}

fn collect(
    entries: &[Vec<u8>],
    config: &SecurityConfig,
    options: SinkOptions,
) -> (Result<(), ArchiveError>, Delivered) {
    let mut delivered = Delivered::new();
    let mut sink = CallbackSink::new(|path, entry| {
        delivered.push((path.as_path().to_path_buf(), entry));
        Ok(())
    });
    let reader = ArchiveReader::tar(Cursor::new(tar_archive(entries)), None);
    let result = SinkExtractRequest::new(config)
        .with_options(options)
        .extract(reader, &mut sink)
        .map(drop);
    (result, delivered)
}

#[test]
fn every_kind_is_delivered_and_a_hardlink_comes_last_by_reference() {
    let entries = [
        tar_dir("d/"),
        tar_file("d/a.txt", b"hello"),
        tar_symlink("s", "d/a.txt"),
        tar_hardlink("h", "d/a.txt"),
    ];

    let (result, delivered) = collect(&entries, &links(), SinkOptions::default());

    result.unwrap();
    let kinds: Vec<_> = delivered.iter().map(|(_, e)| e.kind()).collect();
    assert_eq!(
        kinds,
        [
            MemoryEntryKind::Directory,
            MemoryEntryKind::File,
            MemoryEntryKind::Symlink,
            MemoryEntryKind::Hardlink
        ]
    );
    assert_matches!(
        &delivered[1].1,
        CallbackEntry::Stored(MemoryEntry::File { data, .. }) if data == b"hello"
    );
    assert_matches!(
        &delivered[2].1,
        CallbackEntry::Stored(MemoryEntry::Symlink { target }) if target == Path::new("d/a.txt")
    );
    assert_eq!(delivered[3].0, Path::new("h"));
    assert_matches!(
        &delivered[3].1,
        CallbackEntry::Hardlink { target } if target.as_path() == Path::new("d/a.txt")
    );
    assert_eq!(MemoryEntryKind::Hardlink.as_str(), "hardlink");
}

#[test]
fn a_hardlink_target_is_the_resolved_path() {
    let entries = [
        tar_file("d/a.txt", b"x"),
        tar_symlink("dl", "d"),
        tar_hardlink("h", "dl/a.txt"),
    ];

    let (result, delivered) = collect(&entries, &links(), SinkOptions::default());

    result.unwrap();
    assert_matches!(
        &delivered.last().unwrap().1,
        CallbackEntry::Hardlink { target } if target.as_path() == Path::new("d/a.txt")
    );
}

#[test]
fn a_hardlink_chain_is_delivered_link_by_link() {
    let entries = [
        tar_file("a", b"x"),
        tar_hardlink("b", "a"),
        tar_hardlink("c", "b"),
    ];

    let (result, delivered) = collect(&entries, &links(), SinkOptions::default());

    result.unwrap();
    let targets: Vec<_> = delivered
        .iter()
        .filter_map(|(path, entry)| match entry {
            CallbackEntry::Hardlink { target } => {
                Some((path.clone(), target.as_path().to_path_buf()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        targets,
        [
            (PathBuf::from("b"), PathBuf::from("a")),
            (PathBuf::from("c"), PathBuf::from("b")),
        ]
    );
}

#[test]
fn under_overwrite_a_path_is_delivered_again() {
    let entries = [tar_file("a", b"one"), tar_file("a", b"two!")];

    let (result, delivered) = collect(
        &entries,
        &SecurityConfig::default(),
        SinkOptions::default().with_existing_files(ExistingFiles::Overwrite),
    );

    result.unwrap();
    let data: Vec<_> = delivered
        .iter()
        .filter_map(|(_, e)| match e {
            CallbackEntry::Stored(MemoryEntry::File { data, .. }) => Some(data.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(data, [b"one".to_vec(), b"two!".to_vec()]);
}

#[test]
fn implicit_parent_directories_are_not_delivered() {
    let (result, delivered) = collect(
        &[tar_file("a/b/c.txt", b"x")],
        &SecurityConfig::default(),
        SinkOptions::default(),
    );

    result.unwrap();
    assert_eq!(delivered.len(), 1);
}

/// #1490: a directory the archive names is delivered once, in either order
/// relative to the entry that implies it.
#[test]
fn a_named_directory_is_delivered_once_whatever_the_entry_order() {
    for entries in [
        [tar_file("a/b", b"x"), tar_dir("a/")],
        [tar_dir("a/"), tar_file("a/b", b"x")],
    ] {
        let (result, delivered) =
            collect(&entries, &SecurityConfig::default(), SinkOptions::default());

        result.unwrap();
        let directories: Vec<_> = delivered
            .iter()
            .filter(|(_, e)| matches!(e, CallbackEntry::Stored(MemoryEntry::Directory)))
            .map(|(path, _)| path.as_path())
            .collect();
        assert_eq!(directories, [Path::new("a")]);
    }
}

#[test]
fn a_directory_named_through_a_symlink_is_delivered_once() {
    let (result, delivered) = collect(
        &[
            tar_dir("d/"),
            tar_symlink("s", "d"),
            tar_file("d/x/y", b"x"),
            tar_dir("s/x/"),
        ],
        &links(),
        SinkOptions::default(),
    );

    result.unwrap();
    let directories: Vec<_> = delivered
        .iter()
        .filter(|(_, e)| matches!(e, CallbackEntry::Stored(MemoryEntry::Directory)))
        .map(|(path, _)| path.as_path())
        .collect();
    assert_eq!(directories, [Path::new("d"), Path::new("d/x")]);
}

#[test]
fn a_directory_named_twice_is_delivered_once() {
    let (result, delivered) = collect(
        &[tar_dir("a/"), tar_dir("a/")],
        &SecurityConfig::default(),
        SinkOptions::default(),
    );

    result.unwrap();
    assert_eq!(delivered.len(), 1);
}

#[test]
fn a_file_over_the_size_limit_is_refused_before_delivery() {
    let config = SecurityConfig::default().with_max_file_size(exarch_core::non_zero!(10));

    let (result, delivered) = collect(
        &[tar_file("big", &[7; 100])],
        &config,
        SinkOptions::default(),
    );

    assert!(result.is_err());
    assert!(delivered.is_empty());
}

#[test]
fn a_callback_error_ends_the_extraction() {
    let entries = [
        tar_file("a", b"1"),
        tar_file("b", b"2"),
        tar_file("c", b"3"),
    ];
    let mut calls = 0;
    let mut sink = CallbackSink::new(|_, _| {
        calls += 1;
        Err(io::Error::other("stop"))
    });
    let reader = ArchiveReader::tar(Cursor::new(tar_archive(&entries)), None);

    let result = SinkExtractRequest::new(&SecurityConfig::default())
        .with_options(SinkOptions::default())
        .extract(reader, &mut sink);

    assert!(result.is_err());
    assert_eq!(calls, 1);
}

#[derive(Debug, PartialEq, Eq)]
struct Stop(u32);

fn callback_request(config: SecurityConfig) -> MemoryExtractRequest {
    MemoryExtractRequest::default().with_config(config)
}

fn tar_reader(entries: &[Vec<u8>]) -> ArchiveReader<'static> {
    ArchiveReader::tar(Cursor::new(tar_archive(entries)), None)
}

#[test]
fn the_callback_entry_point_reports_a_clean_extraction() {
    let mut delivered = Vec::new();

    let report = extract_reader_to_callback(
        tar_reader(&[tar_file("a", b"1"), tar_file("b", b"22")]),
        &callback_request(SecurityConfig::default()),
        |path, entry| {
            delivered.push((path.as_path().to_path_buf(), entry.kind()));
            Ok::<(), Stop>(())
        },
        &mut NoopProgress,
    )
    .unwrap();

    assert_eq!(report.files_extracted, 2);
    assert_eq!(delivered.len(), 2);
}

#[test]
fn the_first_callback_error_is_returned_typed_and_ends_the_extraction() {
    let mut calls = 0;

    let result = extract_reader_to_callback(
        tar_reader(&[
            tar_file("a", b"1"),
            tar_file("b", b"2"),
            tar_file("c", b"3"),
        ]),
        &callback_request(SecurityConfig::default()),
        |_, _| {
            calls += 1;
            Err(Stop(calls))
        },
        &mut NoopProgress,
    );

    assert_matches!(result, Err(CallbackError::Callback(Stop(1))));
    assert_eq!(calls, 1);
}

#[test]
fn an_archive_refusal_is_not_a_callback_error() {
    let config = SecurityConfig::default().with_max_file_size(exarch_core::non_zero!(10));

    let result = extract_reader_to_callback(
        tar_reader(&[tar_file("big", &[7; 100])]),
        &callback_request(config),
        |_, _| Ok::<(), Stop>(()),
        &mut NoopProgress,
    );

    assert_matches!(result, Err(CallbackError::Archive(_)));
}

#[test]
fn the_request_options_are_applied() {
    let request = MemoryExtractRequest::default()
        .with_options(SinkOptions::default().with_existing_files(ExistingFiles::Overwrite));
    let mut names = Vec::new();

    extract_reader_to_callback(
        tar_reader(&[tar_file("a", b"one"), tar_file("a", b"two")]),
        &request,
        |path, _| {
            names.push(path.as_path().to_path_buf());
            Ok::<(), Stop>(())
        },
        &mut NoopProgress,
    )
    .unwrap();

    assert_eq!(names, [PathBuf::from("a"), PathBuf::from("a")]);
}

#[test]
fn a_callback_error_exposes_its_source() {
    use std::error::Error as _;

    let err: CallbackError<io::Error> = CallbackError::Callback(io::Error::other("boom"));

    assert_eq!(err.to_string(), "entry callback failed");
    assert_eq!(
        err.source().map(ToString::to_string).as_deref(),
        Some("boom")
    );
}

#[test]
fn an_archive_error_is_transparent_in_the_chain() {
    use std::error::Error as _;

    let inner = ArchiveError::from(exarch_core::Malformation::PackSizesOverflow);
    let expected = inner.to_string();
    let err: CallbackError<io::Error> = CallbackError::Archive(inner);

    assert_eq!(err.to_string(), expected);
    assert!(err.source().is_none());
}

const ZIP_ENTRIES: usize = 6;
const ZIP_ENTRY_LEN: usize = 30_000;

fn zip_files(reuse: DecodeReuse) -> Vec<(PathBuf, Vec<u8>)> {
    let bytes = common::deflated_zip(ZIP_ENTRIES, ZIP_ENTRY_LEN);
    let reader = ArchiveReader::from_bytes(bytes, None).unwrap();
    let request = MemoryExtractRequest::default()
        .with_options(SinkOptions::default().with_decode_reuse(reuse));
    let mut files = Vec::new();
    extract_reader_to_callback(
        reader,
        &request,
        |path, entry| {
            if let CallbackEntry::Stored(MemoryEntry::File { data, .. }) = entry {
                files.push((path.as_path().to_path_buf(), data));
            }
            Ok::<(), Stop>(())
        },
        &mut NoopProgress,
    )
    .unwrap();
    files
}

#[test]
fn sink_options_never_inherit_decode_reuse_from_path_options() {
    assert_eq!(SinkOptions::default().decode_reuse, DecodeReuse::Off);
    let path_options =
        ExtractionOptions::default().with_decode_reuse(DecodeReuse::Memory(ReuseLimit::MAX));
    let converted = SinkOptions::try_from(&path_options).unwrap();
    assert_eq!(converted.decode_reuse, DecodeReuse::Off);
}

#[test]
fn every_decode_reuse_mode_delivers_the_same_zip_entries() {
    let off = zip_files(DecodeReuse::Off);
    assert_eq!(off.len(), ZIP_ENTRIES);
    for (index, (_, data)) in off.iter().enumerate() {
        assert_eq!(data, &common::wordy(index, ZIP_ENTRY_LEN));
    }
    for reuse in [
        DecodeReuse::Memory(ReuseLimit::DEFAULT),
        DecodeReuse::TempFile(ReuseLimit::DEFAULT),
    ] {
        assert_eq!(zip_files(reuse), off, "{reuse:?}");
    }
}
