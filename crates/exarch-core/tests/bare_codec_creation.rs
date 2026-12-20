//! Acceptance contract of #1428 (FR-020): creation refuses a bare codec name;
//! only the `tar.*` forms and the short aliases name a TAR archive.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::assert_matches;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::CreationConfig;
use exarch_core::create_archive;
use tempfile::TempDir;

fn source() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let source = dir.path().join("src");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("a.txt"), b"hi").unwrap();
    (dir, source)
}

#[test]
fn create_archive_under_a_bare_codec_name_is_an_unknown_format() {
    let (dir, source) = source();
    for name in ["out.gz", "out.bz2", "out.xz", "out.zst", "out.XZ"] {
        let out = dir.path().join(name);
        let result = create_archive(&out, &[&source], &CreationConfig::default());
        assert_matches!(result, Err(ArchiveError::UnknownFormat { .. }), "{name}");
        assert!(!out.exists(), "{name}");
    }
}

/// Guard: the specified names keep working.
#[test]
fn create_archive_under_a_tar_name_or_short_alias_succeeds() {
    let (dir, source) = source();
    for name in [
        "o.tar.gz",
        "o.tgz",
        "o.tar.bz2",
        "o.tbz",
        "o.tbz2",
        "o.tar.xz",
        "o.txz",
        "o.tar.zst",
        "o.tzst",
        "o.TAR.XZ",
    ] {
        let result = create_archive(
            dir.path().join(name),
            &[&source],
            &CreationConfig::default(),
        );
        assert!(result.is_ok(), "{name}: {result:?}");
    }
}
