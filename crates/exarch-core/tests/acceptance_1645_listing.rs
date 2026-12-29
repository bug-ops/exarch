//! A failed listing for an extraction into a destination names the refusal
//! extraction raises, for a link the destination makes unusable (#1645).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZeroU64;
use std::os::unix::fs::symlink;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;
use tempfile::TempDir;

#[test]
fn listing_names_a_link_target_the_destination_makes_unresolvable() {
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
        .with_max_file_size(NonZeroU64::new(10).unwrap());
    let entries = [
        tar_hardlink("x", "y"),
        tar_symlink("a", "f/y/new"),
        tar_symlink("f/a", "new/../y"),
        tar_file("big", &[0; 20]),
    ];
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&entries)).unwrap();
    let dest = dir.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    symlink("f/new/a", dest.join("f")).unwrap();

    let listed = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction_into(&archive, &dest, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .unwrap_err();
    let extracted = match extracted {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };

    assert!(
        extracted.to_string().contains("cannot be resolved"),
        "extract: {extracted}"
    );
    assert_eq!(listed.to_string(), extracted.to_string());
}
