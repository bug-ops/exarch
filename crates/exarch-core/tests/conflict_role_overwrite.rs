//! `ConflictRole` under `ExistingFiles::Overwrite` and in a preflight that
//! mixes both roles: a directory over an existing file is a landing conflict
//! that `Overwrite` does not relax, a file below an existing file is a parent
//! conflict.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ConflictRole;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListRequest;
use exarch_core::OccupancyDetail;
use link_views::cause;
use link_views::config;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use tempfile::TempDir;

fn roles(error: &ArchiveError) -> Vec<(&Path, ConflictRole)> {
    let Some(OccupancyDetail::Occupied { conflicts, .. }) = cause(error).occupancy() else {
        panic!("not an occupancy refusal: {error}");
    };
    conflicts
        .iter()
        .map(|c| (c.path.as_path(), c.role))
        .collect()
}

#[test]
fn a_directory_over_an_existing_file_stays_a_landing_conflict_under_overwrite() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(&[tar_dir("d/")])).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("d"), b"old").unwrap();

    let error = ExtractRequest::new(&config())
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &out)
        .unwrap_err();

    assert_eq!(
        roles(&error),
        [(Path::new("d"), ConflictRole::Landing)],
        "{error}"
    );
}

#[test]
fn a_preflight_names_a_landing_and_a_parent_conflict_side_by_side() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(
        &archive,
        tar_archive(&[tar_dir("d/"), tar_file("e/x", b"x")]),
    )
    .unwrap();
    let listed = ListRequest::new(&config())
        .for_extraction(&archive, DecodeReuse::default())
        .unwrap();
    let out = TempDir::new().unwrap();
    std::fs::write(out.path().join("d"), b"old").unwrap();
    std::fs::write(out.path().join("e"), b"old").unwrap();

    let error = listed
        .check_destination(out.path(), DestinationCheck::Replaceable)
        .unwrap_err();

    assert_eq!(
        roles(&error),
        [
            (Path::new("d"), ConflictRole::Landing),
            (Path::new("e"), ConflictRole::Parent),
        ],
        "{error}"
    );
}
