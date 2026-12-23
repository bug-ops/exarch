//! Acceptance contract of #1474: a listed archive is extracted from the handle
//! the list pass opened, whatever is renamed onto its path afterwards.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::io::Write as _;

use exarch_core::DecodeReuse;
use exarch_core::ListRequest;
use exarch_core::ListedExtractOptions;
use exarch_core::NoopProgress;
use exarch_core::ReuseLimit;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

fn tar_of(content: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    builder.append_data(&mut header, "a.txt", content).unwrap();
    builder.into_inner().unwrap()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn zstd(bytes: &[u8]) -> Vec<u8> {
    zstd::encode_all(bytes, 1).unwrap()
}

fn assert_extracts_the_listed_file(name: &str, encode: fn(&[u8]) -> Vec<u8>, reuse: DecodeReuse) {
    let work = TempDir::new().unwrap();
    let archive = work.path().join(name);
    std::fs::write(&archive, encode(&tar_of(b"listed"))).unwrap();
    let config = SecurityConfig::default();
    let listed = ListRequest::new(&config)
        .for_extraction(&archive, reuse)
        .unwrap();

    let other = work.path().join("other");
    std::fs::write(&other, encode(&tar_of(b"SWAPPED"))).unwrap();
    std::fs::rename(&other, &archive).unwrap();
    let out = TempDir::new().unwrap();
    listed
        .extract(
            out.path(),
            &ListedExtractOptions::default(),
            &mut NoopProgress,
        )
        .unwrap();

    assert_eq!(
        std::fs::read(out.path().join("a.txt")).unwrap(),
        b"listed",
        "{name} {reuse:?}"
    );
}

#[test]
fn listed_plain_tar_is_extracted_from_the_listed_handle() {
    for reuse in [
        DecodeReuse::Off,
        DecodeReuse::Memory(ReuseLimit::DEFAULT),
        DecodeReuse::TempFile(ReuseLimit::DEFAULT),
    ] {
        assert_extracts_the_listed_file("a.tar", <[u8]>::to_vec, reuse);
    }
}

#[test]
fn listed_zstd_tar_is_extracted_from_the_listed_handle() {
    assert_extracts_the_listed_file("a.tar.zst", zstd, DecodeReuse::default());
}

/// A gzip file whose last member is tiny declares a decoded size far below its
/// length, so the list pass keeps no spool of it.
fn gzip_without_a_spool(bytes: &[u8]) -> Vec<u8> {
    let (head, tail) = bytes.split_at(bytes.len() - 1);
    let mut file = gzip(head);
    file.extend(gzip(tail));
    file
}

/// Incompressible, so the compressed file is longer than twice its last
/// member.
fn noise(seed: u64) -> Vec<u8> {
    std::iter::successors(Some(seed), |x| {
        Some(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1))
    })
    .take(65_536)
    .map(|x| x.to_le_bytes()[7])
    .collect()
}

#[test]
fn listed_gzip_tar_without_a_spool_is_extracted_from_the_listed_handle() {
    let work = TempDir::new().unwrap();
    let archive = work.path().join("a.tar.gz");
    let listed_content = noise(1);
    std::fs::write(&archive, gzip_without_a_spool(&tar_of(&listed_content))).unwrap();
    let config = SecurityConfig::default();
    let listed = ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();

    let other = work.path().join("other");
    std::fs::write(&other, gzip_without_a_spool(&tar_of(&noise(2)))).unwrap();
    std::fs::rename(&other, &archive).unwrap();
    let out = TempDir::new().unwrap();
    listed
        .extract(
            out.path(),
            &ListedExtractOptions::default(),
            &mut NoopProgress,
        )
        .unwrap();

    assert!(
        std::fs::read(out.path().join("a.txt")).unwrap() == listed_content,
        "extracted the file renamed onto the path"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn listed_plain_tar_is_marked_from_the_listed_handle() {
    use exarch_core::MarkPropagation;
    use rustix::fs::XattrFlags;

    const NAME: &str = "com.apple.quarantine";
    let work = TempDir::new().unwrap();
    let archive = work.path().join("a.tar");
    std::fs::write(&archive, tar_of(b"listed")).unwrap();
    rustix::fs::setxattr(
        &archive,
        NAME,
        b"0083;5f3c8d11;Safari;3F2D5A10-1111-4222-8333-444455556666",
        XattrFlags::empty(),
    )
    .unwrap();
    let config = SecurityConfig::default();
    let listed = ListRequest::new(&config)
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();

    let other = work.path().join("other");
    std::fs::write(&other, tar_of(b"SWAPPED")).unwrap();
    std::fs::rename(&other, &archive).unwrap();
    let out = TempDir::new().unwrap();
    let options =
        ListedExtractOptions::default().with_mark_propagation(MarkPropagation::WhenMarked);
    listed
        .extract(out.path(), &options, &mut NoopProgress)
        .unwrap();

    let mut mark = [0_u8; 256];
    rustix::fs::getxattr(out.path().join("a.txt"), NAME, &mut mark[..])
        .expect("the mark of the listed file");
}
