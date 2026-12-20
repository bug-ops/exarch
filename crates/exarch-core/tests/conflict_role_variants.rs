//! Holdout of #1456: the role of a conflict in ZIP archives and below a deeper
//! chain of directories.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::path::PathBuf;

use exarch_core::ConflictRole;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::OccupancyDetail;
use link_views::cause;
use link_views::config;
use sink_support::zip_archive;
use sink_support::zip_file;
use tempfile::TempDir;

#[test]
fn extract_zip_entry_two_levels_below_an_existing_file_names_the_nearest_blocking_ancestor() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.zip");
    std::fs::write(&archive, zip_archive(vec![zip_file("d/f/g/x", b"x")])).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir_all(out.join("d")).unwrap();
    std::fs::write(out.join("d/f"), b"old").unwrap();

    let error = ExtractRequest::new(&config())
        .extract(&archive, &out)
        .unwrap_err();

    let Some(OccupancyDetail::Occupied { conflicts, .. }) = cause(&error).occupancy() else {
        panic!("not an occupancy refusal: {error}");
    };
    let seen: Vec<_> = conflicts.iter().map(|c| (c.path.clone(), c.role)).collect();
    assert_eq!(
        seen,
        [(PathBuf::from("d/f"), ConflictRole::Parent)],
        "{error}"
    );
}

#[test]
fn extract_zip_entry_over_an_existing_file_at_its_own_landing_is_a_landing_conflict() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.zip");
    std::fs::write(&archive, zip_archive(vec![zip_file("d/f", b"x")])).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir_all(out.join("d")).unwrap();
    std::fs::write(out.join("d/f"), b"old").unwrap();

    let error = ExtractRequest::new(&config())
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Refuse))
        .extract(&archive, &out)
        .unwrap_err();

    let Some(OccupancyDetail::Occupied { conflicts, .. }) = cause(&error).occupancy() else {
        panic!("not an occupancy refusal: {error}");
    };
    let seen: Vec<_> = conflicts.iter().map(|c| (c.path.clone(), c.role)).collect();
    assert_eq!(
        seen,
        [(PathBuf::from("d/f"), ConflictRole::Landing)],
        "{error}"
    );
}
