//! `list`, `verify` and extraction give one verdict on the data of link and
//! directory entries, and on a hardlink the extension allowlist leaves without
//! its target.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "test fixtures")]

#[cfg(unix)]
use std::io::Cursor;
use std::io::Write as _;
use std::num::NonZeroU64;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::DecompressionBudget;
use exarch_core::ErrorCode;
#[cfg(unix)]
use exarch_core::Extension;
#[cfg(unix)]
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::IntegrityCheck;
use exarch_core::SecurityConfig;
use exarch_core::VerificationOptions;
use exarch_core::VerificationStatus;
use exarch_core::VerifyRequest;
use exarch_core::ZipConsistencyPolicy;
use exarch_core::list_archive;
use exarch_core::ratio_limit;
use exarch_core::verify_archive;
#[cfg(unix)]
use sevenz_rust2::ArchiveEntry;
#[cfg(unix)]
use sevenz_rust2::ArchiveWriter;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

#[cfg(unix)]
use link_views::Format;
#[cfg(unix)]
use link_views::Refusal;
use link_views::cause;
#[cfg(unix)]
use link_views::config;
#[cfg(unix)]
use link_views::run;
use sink_support::tar_archive;
#[cfg(unix)]
use sink_support::tar_dir;
use sink_support::tar_file;
#[cfg(unix)]
use sink_support::tar_hardlink;
#[cfg(unix)]
use sink_support::tar_symlink;
use sink_support::testkit::raw_zip::RawEntry;
use sink_support::testkit::raw_zip::RawZip;

fn archive_of(name: &str, bytes: &[u8]) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();
    (dir, archive)
}

fn verify_codes(archive: &std::path::Path, config: &SecurityConfig) -> Vec<ErrorCode> {
    verify_archive(archive, config)
        .unwrap()
        .issues()
        .iter()
        .filter_map(|issue| issue.ffi_kind())
        .map(exarch_core::FfiKind::code)
        .collect()
}

#[cfg(unix)]
fn sevenz_symlink(target: &str) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let mut entry = ArchiveEntry::new_file("l");
    entry.has_stream = true;
    entry.size = target.len() as u64;
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x8000 | (0o120_777 << 16);
    writer
        .push_archive_entry(entry, Some(target.as_bytes()))
        .unwrap();
    writer.finish().unwrap().into_inner()
}

#[cfg(unix)]
#[test]
fn verify_refuses_a_7z_symlink_whose_data_is_a_bomb() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_max_compression_ratio(ratio_limit!(10.0));
    let (dir, archive) = archive_of("a.7z", &sevenz_symlink(&"a".repeat(1000)));

    let extracted = ExtractRequest::new(&config)
        .extract(&archive, dir.path().join("out"))
        .unwrap_err();

    assert_eq!(
        cause(&extracted).error_code(),
        ErrorCode::ZipBomb,
        "{extracted}"
    );
    assert!(verify_codes(&archive, &config).contains(&ErrorCode::ZipBomb));
}

#[test]
fn a_zip_directory_over_the_ratio_limit_is_still_refused() {
    let config = SecurityConfig::default()
        .with_zip_consistency(ZipConsistencyPolicy::Ignore)
        .with_max_compression_ratio(ratio_limit!(10.0))
        .with_max_total_size(NonZeroU64::new(100).unwrap());
    let mut directory = RawEntry::deflated("d/", &[b'z'; 4096]).unwrap();
    directory.external_attributes = 0o040_755 << 16;
    let (dir, archive) = archive_of("a.zip", &RawZip::new(vec![directory]).build().bytes);

    let extracted = ExtractRequest::new(&config)
        .extract(&archive, dir.path().join("out"))
        .unwrap_err();

    assert_eq!(cause(&extracted).error_code(), ErrorCode::ZipBomb);
    assert!(verify_codes(&archive, &config).contains(&ErrorCode::ZipBomb));
}

#[test]
fn a_tar_directory_over_the_size_limits_is_refused_for_its_payload() {
    let config = SecurityConfig::default().with_max_file_size(NonZeroU64::new(10).unwrap());
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(2048);
    header.set_mode(0o755);
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append_data(&mut header, "d", &[0; 2048][..])
        .unwrap();
    let (dir, archive) = archive_of("a.tar", &builder.into_inner().unwrap());

    let extracted = ExtractRequest::new(&config)
        .extract(&archive, dir.path().join("out"))
        .unwrap_err();
    let listed = list_archive(&archive, &config).unwrap_err();
    let verified = verify_archive(&archive, &config).map(|report| report.status());

    let payload = |error: &ArchiveError| error.to_string().contains("payload");
    assert!(payload(cause(&extracted)), "{extracted}");
    assert!(payload(&listed), "{listed}");
    assert!(payload(&verified.unwrap_err()));
}

#[cfg(unix)]
fn txt_only() -> SecurityConfig {
    let filter = ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap();
    config().with_allowed_extensions(filter)
}

#[cfg(unix)]
#[test]
fn a_skipped_file_reached_through_an_archive_link_is_named_as_left_out() {
    let entries = [
        tar_dir("d"),
        tar_symlink("s", "d"),
        tar_file("d/f", b"data"),
        tar_hardlink("h.txt", "s/f"),
    ];
    for skip in [0, 1] {
        let bytes = tar_archive(&entries[skip..]);

        let views = run(Format::Tar, &bytes, &txt_only());

        views.assert_refused(
            "through a link",
            &Refusal {
                code: ErrorCode::SecurityViolation,
                sub_code: Some("LINK_TARGET"),
                io_kind: None,
            },
        );
        for outcome in [&views.extract, &views.sink] {
            let error = outcome.as_ref().unwrap_err().to_string();
            assert!(
                error.contains("s/f") && error.contains("extension"),
                "{error}"
            );
        }
    }
}

#[test]
fn a_wrong_gzip_checksum_is_reported_as_a_trailer_failure() {
    let tar = tar_archive(&[tar_file("a.txt", b"first\n")]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar).unwrap();
    let mut bytes = encoder.finish().unwrap();
    let crc = bytes.len() - 8;
    bytes[crc] ^= 0xff;
    let (_dir, archive) = archive_of("a.tar.gz", &bytes);
    let config = SecurityConfig::default();

    let report = VerifyRequest::new(&config)
        .with_options(
            VerificationOptions::default()
                .with_integrity(IntegrityCheck::DecodeToEof(DecompressionBudget::default())),
        )
        .verify(&archive)
        .unwrap();

    assert_eq!(report.status(), VerificationStatus::Fail);
    let messages: Vec<String> = report
        .issues()
        .iter()
        .map(exarch_core::VerificationIssue::message)
        .collect();
    assert!(
        messages.iter().any(|m| m.contains("trailer")),
        "{messages:?}"
    );
}
