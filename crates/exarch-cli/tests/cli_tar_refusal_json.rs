//! Acceptance tests for #1395: the `--json` error object carries `tar_refusal`
//! for a TAR ambiguity refusal, with the same values as Python's
//! `InvalidArchiveError.tar_refusal` and Node's `tarRefusal`.

#![expect(clippy::expect_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

#[cfg_attr(
    unix,
    expect(dead_code, reason = "helpers are used by only some test binaries")
)]
mod common;

use std::io::Write as _;
use std::path::Path;

use common::run_json;
use serde_json::Value;
use tempfile::TempDir;

const BLOCK: usize = 512;

/// A TAR whose single PAX extension header holds `records`, followed by one
/// regular entry.
fn tar_with_pax_records(records: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (key, value) in records {
        let tail = format!(" {key}={value}\n");
        let mut len = tail.len() + 1;
        while len.to_string().len() + tail.len() != len {
            len = len.to_string().len() + tail.len();
        }
        body.extend_from_slice(format!("{len}{tail}").as_bytes());
    }
    let mut builder = tar::Builder::new(Vec::new());
    let mut pax = tar::Header::new_ustar();
    pax.set_entry_type(tar::EntryType::XHeader);
    pax.set_path("pax").expect("pax path");
    pax.set_size(body.len() as u64);
    pax.set_cksum();
    builder.append(&pax, body.as_slice()).expect("append pax");
    let mut file = tar::Header::new_ustar();
    file.set_path("a").expect("path");
    file.set_size(1);
    file.set_cksum();
    builder.append(&file, &b"x"[..]).expect("append file");
    builder.into_inner().expect("finish tar")
}

/// A TAR whose global PAX header is one byte over the default metadata limit.
fn tar_with_oversized_global_header() -> Vec<u8> {
    let size = exarch_core::SecurityConfig::default()
        .max_tar_metadata_bytes
        .get()
        + 1;
    let mut builder = tar::Builder::new(Vec::new());
    let mut global = tar::Header::new_ustar();
    global.set_entry_type(tar::EntryType::XGlobalHeader);
    global.set_path("global").expect("global path");
    global.set_size(size);
    global.set_cksum();
    let body = vec![0_u8; usize::try_from(size).expect("size fits")];
    builder
        .append(&global, body.as_slice())
        .expect("append global");
    builder.into_inner().expect("finish tar")
}

/// A GNU old-format sparse entry: 1024 bytes of hole, then 512 bytes of data.
fn gnu_sparse_tar() -> Vec<u8> {
    let mut h = vec![0u8; BLOCK];
    h[..6].copy_from_slice(b"sparse");
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(b"00000001000\0");
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = b'S';
    h[257..263].copy_from_slice(b"ustar ");
    h[263..265].copy_from_slice(b" \0");
    h[386..398].copy_from_slice(b"00000002000\0");
    h[398..410].copy_from_slice(b"00000001000\0");
    h[483..495].copy_from_slice(b"00000003000\0");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = h;
    out.extend(std::iter::repeat_n(b'D', 512));
    out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
    out
}

fn plain_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut file = tar::Header::new_ustar();
    file.set_path("a.txt").expect("path");
    file.set_size(5);
    file.set_cksum();
    builder.append(&file, &b"alpha"[..]).expect("append file");
    builder.into_inner().expect("finish tar")
}

fn gzip_with_trailing_junk() -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&plain_tar()).expect("gzip");
    let mut bytes = encoder.finish().expect("finish gzip");
    bytes.extend_from_slice(b"\0\0\0garbage");
    bytes
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write archive");
    path
}

fn error_of(command: &str, archive: &Path, out: &Path, flags: &[&str]) -> Value {
    let json = run_json(command, archive, out, flags, 1);
    json["error"].clone()
}

/// Every refusal class reaches `error.tar_refusal` on extract, list and verify.
#[test]
fn test_tar_refusal_json_carries_each_kind() {
    let temp = TempDir::new().expect("temp dir");
    let cases: [(&str, Vec<u8>, &str); 5] = [
        (
            "malformed.tar",
            tar_with_pax_records(&[("", "x")]),
            "MALFORMED",
        ),
        (
            "ambiguous.tar",
            tar_with_pax_records(&[("path", "x"), ("path", "y")]),
            "AMBIGUOUS",
        ),
        (
            "unsupported.tar",
            tar_with_pax_records(&[("GNU.sparse.major", "1")]),
            "UNSUPPORTED",
        ),
        (
            "metadata_limit.tar",
            tar_with_oversized_global_header(),
            "METADATA_LIMIT",
        ),
        ("sparse.tar", gnu_sparse_tar(), "SPARSE_OPT_IN"),
    ];
    for (name, bytes, expected) in cases {
        let archive = write(temp.path(), name, &bytes);
        for command in ["extract", "list", "verify"] {
            let error = error_of(command, &archive, &temp.path().join("out"), &[]);
            assert_eq!(
                error["sub_code"], "TAR_AMBIGUITY",
                "{name} {command}: {error}"
            );
            assert_eq!(error["tar_refusal"], expected, "{name} {command}: {error}");
        }
    }
}

/// `tar_refusal` is a JSON string and the rest of the error keeps its shape.
#[test]
fn test_tar_refusal_json_keeps_the_existing_error_fields() {
    let temp = TempDir::new().expect("temp dir");
    let archive = write(temp.path(), "sparse.tar", &gnu_sparse_tar());

    let error = error_of("extract", &archive, &temp.path().join("out"), &[]);

    assert_eq!(error["kind"], "InvalidArchive", "{error}");
    assert!(error["tar_refusal"].is_string(), "{error}");
    assert!(error["hint"].is_string(), "{error}");
}

/// A refusal that is not a TAR ambiguity carries no `tar_refusal` key at all.
#[test]
fn test_tar_refusal_json_is_absent_for_other_errors() {
    let temp = TempDir::new().expect("temp dir");
    let trailer = write(temp.path(), "trailer.tar.gz", &gzip_with_trailing_junk());
    let corrupt = write(temp.path(), "corrupt.tar", &[b'A'; 2048]);
    let mut zip = b"PK\x03\x04".to_vec();
    zip.resize(64, 0);
    let bad_zip = write(temp.path(), "no_eocd.zip", &zip);

    for (archive, sub_code) in [
        (trailer, "TAR_TRAILER"),
        (corrupt, "TAR_READER"),
        (bad_zip, "ZIP_READER"),
    ] {
        let error = error_of("extract", &archive, &temp.path().join("out"), &[]);
        assert_eq!(error["sub_code"], sub_code, "{error}");
        assert!(
            error.get("tar_refusal").is_none(),
            "{sub_code} must not carry tar_refusal: {error}"
        );
    }
}

/// Opting in to sparse expansion removes the refusal, and with it the field.
#[test]
fn test_tar_refusal_json_is_absent_when_the_archive_is_accepted() {
    let temp = TempDir::new().expect("temp dir");
    let archive = write(temp.path(), "sparse.tar", &gnu_sparse_tar());

    let json = run_json(
        "extract",
        &archive,
        &temp.path().join("out"),
        &["--tar-sparse", "expand"],
        0,
    );

    assert!(json.get("error").is_none(), "{json}");
}
