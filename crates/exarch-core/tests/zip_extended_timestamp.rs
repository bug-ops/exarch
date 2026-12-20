//! A 13-byte extended timestamp field with fewer than three flag bits set is a
//! valid header that every entry point reads (#1432).

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[path = "../src/testkit/mod.rs"]
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod testkit;

use exarch_core::SecurityConfig;
use exarch_core::VerificationStatus;
use exarch_core::extract_archive;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use tempfile::TempDir;
use testkit::raw_zip::RawEntry;
use testkit::raw_zip::RawZip;

const EXTENDED_TIMESTAMP: u16 = 0x5455;

/// The flag byte followed by all three times, whichever flags are set.
fn timestamps(flags: u8) -> [u8; 13] {
    let mut body = [0u8; 13];
    body[0] = flags;
    body
}

#[test]
fn a_full_length_timestamp_field_with_fewer_flags_is_accepted() {
    for flags in [0x01, 0x03] {
        for in_central in [false, true] {
            let label = format!("flags {flags:#04x}, central {in_central}");
            let mut entry = RawEntry::stored("a.txt", b"hello")
                .with_local_extra_field(EXTENDED_TIMESTAMP, &timestamps(flags));
            if in_central {
                entry = entry.with_central_extra_field(EXTENDED_TIMESTAMP, &timestamps(flags));
            }
            let dir = TempDir::new().unwrap();
            let archive = dir.path().join("a.zip");
            std::fs::write(&archive, RawZip::new(vec![entry]).build().bytes).unwrap();
            let config = SecurityConfig::default();

            let manifest = list_archive(&archive, &config).unwrap();
            assert_eq!(manifest.total_entries(), 1, "{label}");
            let report = verify_archive(&archive, &config).unwrap();
            assert_eq!(report.status(), VerificationStatus::Pass, "{label}");
            let out = dir.path().join("out");
            extract_archive(&archive, &out, &config).unwrap();
            assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"hello");
        }
    }
}
