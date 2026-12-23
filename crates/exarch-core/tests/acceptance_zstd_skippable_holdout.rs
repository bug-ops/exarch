//! Holdout of the #1522 detection contract.

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::io::Cursor;

use exarch_core::ArchiveReader;
use sink_support::tar_archive;
use sink_support::tar_file;

#[test]
fn two_skippable_frames_before_zstd_are_stepped_over_on_a_stream() {
    let tar = tar_archive(&[tar_file("a.txt", b"alpha")]);
    let mut bytes = Vec::new();
    for magic in [0x184D_2A5F_u32, 0x184D_2A53] {
        bytes.extend_from_slice(&magic.to_le_bytes());
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(b"pad");
    }
    bytes.extend(zstd::encode_all(tar.as_slice(), 1).unwrap());

    let reader = ArchiveReader::detect(Cursor::new(bytes));

    assert!(reader.is_ok(), "{:?}", reader.err());
}
