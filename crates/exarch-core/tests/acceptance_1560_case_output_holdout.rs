//! #1560: re-creating an archive under another case of its name leaves the
//! previous output out, on a volume that folds case.

#![cfg(target_os = "macos")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::path::PathBuf;

use exarch_core::CreationConfig;
use exarch_core::SecurityConfig;
use exarch_core::create_archive;
use exarch_core::list_archive;
use tempfile::TempDir;

fn names(archive: &std::path::Path) -> Vec<PathBuf> {
    let manifest = list_archive(archive, &SecurityConfig::default()).unwrap();
    let mut names: Vec<_> = manifest
        .entries()
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    names.sort();
    names
}

/// `None` on a volume that keeps case.
fn source() -> Option<(TempDir, PathBuf)> {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("a"), b"a\n").unwrap();
    src.join("A").exists().then_some((dir, src))
}

#[test]
fn another_hard_link_of_the_previous_output_is_still_archived() {
    let Some((_dir, src)) = source() else {
        return;
    };
    let config = CreationConfig::default();
    create_archive(src.join("out.tar"), &[&src], &config).unwrap();
    std::fs::hard_link(src.join("out.tar"), src.join("kept.tar")).unwrap();

    create_archive(src.join("OUT.tar"), &[&src], &config).unwrap();

    assert_eq!(
        names(&src.join("OUT.tar")),
        [PathBuf::from("a"), PathBuf::from("kept.tar")]
    );
}
