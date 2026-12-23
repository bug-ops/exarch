//! Acceptance contract of #1482: an accepted GNU sparse entry is read directly
//! from the archive, so the bytes, the holes and the members that follow come
//! out the same at any number of map slots, over a compressed stream and into a
//! sink.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod tar_sparse_support;

use std::assert_matches;
use std::io::Cursor;
use std::io::Write as _;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::CompressionCodec;
use exarch_core::Malformation;
use exarch_core::MemoryEntry;
use exarch_core::MemorySink;
use exarch_core::SecurityConfig;
use exarch_core::SinkExtractRequest;
use exarch_core::TarSparsePolicy;
use exarch_core::extract_archive;
use tar_sparse_support::Sparse;
use tar_sparse_support::expanded;
use tar_sparse_support::filled;
use tar_sparse_support::regular;
use tar_sparse_support::tar_of;
use tempfile::TempDir;

/// Header slots, then the first extension block, a full one and the most a map
/// may have.
const SLOT_COUNTS: [u64; 5] = [1, 4, 5, 25, 16_384];

type Region = (u64, Vec<u8>);

fn expand() -> SecurityConfig {
    SecurityConfig::default()
        .with_tar_sparse(TarSparsePolicy::Expand)
        .with_max_compression_ratio(exarch_core::ratio_limit!(f64::MAX))
}

/// `count` segments of one block each, a block of hole before every one.
fn regions(count: u64) -> Vec<Region> {
    (0..count)
        .map(|i| (i * 1024 + 512, filled(i.to_le_bytes()[0] | 1, 512)))
        .collect()
}

/// The maps of `slots` used slots: all data, and with the last one marking a
/// trailing hole.
fn layouts(slots: u64) -> Vec<(Vec<Region>, u64)> {
    let mut layouts = vec![(regions(slots), slots * 1024)];
    if slots > 1 {
        layouts.push((regions(slots - 1), slots * 1024 + 7));
    }
    layouts
}

fn member(name: &str, regions: &[Region], realsize: u64) -> Vec<u8> {
    Sparse::well_formed(name, regions, realsize).bytes()
}

fn extract_to_dir(archive: &[u8]) -> (TempDir, Result<(), ArchiveError>) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.tar");
    std::fs::write(&path, archive).unwrap();
    let result = extract_archive(&path, dir.path().join("out"), &expand()).map(drop);
    (dir, result)
}

fn extract_to_sink(
    archive: Vec<u8>,
    codec: Option<CompressionCodec>,
) -> Result<MemorySink, ArchiveError> {
    let mut sink = MemorySink::default();
    SinkExtractRequest::new(&expand())
        .extract(ArchiveReader::tar(Cursor::new(archive), codec), &mut sink)?;
    Ok(sink)
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn sink_file<'a>(sink: &'a MemorySink, name: &str) -> &'a [u8] {
    match sink.get(Path::new(name)) {
        Some(MemoryEntry::File { data, .. }) => data,
        other => panic!("{name} is not a file: {other:?}"),
    }
}

#[test]
fn every_slot_count_expands_to_the_dense_bytes_on_every_path() {
    for slots in SLOT_COUNTS {
        for (regions, realsize) in layouts(slots) {
            let archive = tar_of(&[
                member("sparse.bin", &regions, realsize),
                regular("after.txt", b"tail"),
            ]);
            let dense = expanded(&regions, realsize);
            let label = format!("{slots} slots, real size {realsize}");

            let (dir, result) = extract_to_dir(&archive);
            result.unwrap();
            let out = dir.path().join("out");
            assert!(
                std::fs::read(out.join("sparse.bin")).unwrap() == dense,
                "{label}: host"
            );
            assert_eq!(std::fs::read(out.join("after.txt")).unwrap(), b"tail");

            for (input, codec) in [
                (archive.clone(), None),
                (gzip(&archive), Some(CompressionCodec::Gzip)),
            ] {
                let sink = extract_to_sink(input, codec).unwrap();
                assert!(
                    sink_file(&sink, "sparse.bin") == dense,
                    "{label}: sink, {codec:?}"
                );
                assert_eq!(sink_file(&sink, "after.txt"), b"tail");
            }
        }
    }
}

#[test]
fn sparse_entries_in_a_row_each_start_at_their_own_data() {
    // Archived sizes off a block boundary, on one, and none at all.
    let entries: [(&str, Vec<Region>, u64); 4] = [
        ("a.bin", vec![(1024, filled(b'A', 700))], 4096),
        ("b.bin", vec![(0, filled(b'B', 1024))], 2048),
        ("c.bin", vec![], 1024),
        ("d.bin", vec![(512, filled(b'D', 1))], 513),
    ];
    let mut members: Vec<Vec<u8>> = entries
        .iter()
        .map(|(name, regions, realsize)| member(name, regions, *realsize))
        .collect();
    members.push(regular("after.txt", b"tail"));
    let archive = tar_of(&members);

    let (dir, result) = extract_to_dir(&archive);
    result.unwrap();
    let sink = extract_to_sink(gzip(&archive), Some(CompressionCodec::Gzip)).unwrap();

    let out = dir.path().join("out");
    for (name, regions, realsize) in &entries {
        let dense = expanded(regions, *realsize);
        assert_eq!(std::fs::read(out.join(name)).unwrap(), dense, "{name}");
        assert_eq!(sink_file(&sink, name), dense, "{name}");
    }
    assert_eq!(std::fs::read(out.join("after.txt")).unwrap(), b"tail");
    assert_eq!(sink_file(&sink, "after.txt"), b"tail");
}

#[test]
fn a_segment_cut_short_in_a_compressed_stream_is_a_truncated_entry() {
    let regions = regions(25);
    let full = tar_of(&[member("sparse.bin", &regions, 25 * 1024)]);
    // The header, one extension block and part of the twelfth segment.
    let cut = full[..2 * 512 + 11 * 512 + 100].to_vec();

    let error = extract_to_sink(gzip(&cut), Some(CompressionCodec::Gzip)).map(drop);

    let cause = match &error {
        Err(ArchiveError::PartialExtraction(partial)) => Some(partial.cause()),
        other => other.as_ref().err(),
    };
    assert_matches!(
        cause,
        Some(ArchiveError::InvalidArchive(
            Malformation::TarEntryTruncated { .. }
        )),
        "{error:?}"
    );
}
