//! #1537: `ListRequest::for_extraction_into` reports the refusal of an
//! occupied destination that comes before the one the listing stops at. Needs
//! the new method.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::num::NonZeroU64;

use exarch_core::DecodeReuse;
use exarch_core::ErrorCode;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;

fn config() -> SecurityConfig {
    SecurityConfig::default().with_max_file_size(NonZeroU64::new(10).unwrap())
}

fn work() -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    let bytes = tar_archive(&[tar_file("d", b"a"), tar_file("big", &[b'y'; 100])]);
    std::fs::write(&archive, bytes).unwrap();
    (dir, archive)
}

#[test]
fn a_missing_destination_counts_as_empty_and_is_not_created() {
    let (dir, archive) = work();
    let out = dir.path().join("missing");

    let listed = ListRequest::new(&config())
        .for_extraction_into(&archive, &out, DecodeReuse::default())
        .map(drop)
        .unwrap_err();

    assert_eq!(listed.error_code(), ErrorCode::QuotaExceeded, "{listed}");
    assert!(!out.exists());
}
