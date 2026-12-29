//! #1537: `ListRequest::for_extraction_into` reports the refusal of an
//! occupied destination that comes before the one the listing stops at. Needs
//! the new method.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::num::NonZeroU64;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::ExtractRequest;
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
fn an_occupied_destination_is_reported_before_a_later_refusal() {
    let (dir, archive) = work();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("d"), b"mine").unwrap();

    let listed = ListRequest::new(&config())
        .for_extraction_into(&archive, &out, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    let extracted = match ExtractRequest::new(&config())
        .extract(&archive, &out)
        .unwrap_err()
    {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    assert_eq!(listed.error_code(), extracted.error_code(), "{listed}");
    assert_eq!(std::fs::read(out.join("d")).unwrap(), b"mine");
    assert!(!out.join("big").exists());
}
