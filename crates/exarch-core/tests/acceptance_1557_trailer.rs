//! #1557: a damaged gzip trailer is reported as a trailer failure, without a
//! byte count.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use std::io::Write as _;

use exarch_core::DecompressionBudget;
use exarch_core::IntegrityCheck;
use exarch_core::SecurityConfig;
use exarch_core::VerificationOptions;
use exarch_core::VerificationStatus;
use exarch_core::VerifyRequest;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;

fn gzipped() -> Vec<u8> {
    let tar = tar_archive(&[tar_file("a.txt", b"first\n")]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar).unwrap();
    encoder.finish().unwrap()
}

#[track_caller]
fn assert_trailer_message(label: &str, bytes: &[u8]) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar.gz");
    std::fs::write(&archive, bytes).unwrap();
    let config = SecurityConfig::default();
    let report = VerifyRequest::new(&config)
        .with_options(
            VerificationOptions::default()
                .with_integrity(IntegrityCheck::DecodeToEof(DecompressionBudget::default())),
        )
        .verify(&archive)
        .unwrap();

    assert_eq!(report.status(), VerificationStatus::Fail, "{label}");
    let messages: Vec<String> = report
        .issues()
        .iter()
        .map(exarch_core::VerificationIssue::message)
        .collect();
    assert!(
        messages.iter().any(|m| m.contains("trailer")),
        "{label}: {messages:?}"
    );
    assert!(
        !messages.iter().any(|m| m.contains("0 bytes")),
        "{label}: {messages:?}"
    );
}

#[test]
fn a_cut_gzip_trailer_is_named_without_a_byte_count() {
    let mut bytes = gzipped();
    bytes.truncate(bytes.len() - 4);
    assert_trailer_message("cut", &bytes);
}

#[test]
fn garbage_after_the_gzip_stream_is_not_reported_as_a_byte_count() {
    let mut bytes = gzipped();
    bytes.extend_from_slice(b"garbage");
    assert_trailer_message("garbage", &bytes);
}
