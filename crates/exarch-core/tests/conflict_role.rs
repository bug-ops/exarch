//! Acceptance contract of #1456: `OccupiedPath.role` tells whether the
//! occupied path is the landing of the refused entry (`Landing`) or a strict
//! ancestor of it that holds a non-directory (`Parent`). A rerun with
//! `ExistingFiles::Overwrite` refuses the same `Parent` path, which is what
//! lets the CLI say `--force` cannot help.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::io::Cursor;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::ConflictRole;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::MemorySink;
use exarch_core::OccupancyDetail;
use exarch_core::OccupiedPath;
use exarch_core::PathModel;
use exarch_core::SinkExtractRequest;
use link_views::cause;
use link_views::config;
use sink_support::tar_archive;
use sink_support::tar_dir;
use sink_support::tar_file;
use tempfile::TempDir;

fn roles(error: &ArchiveError) -> Vec<(PathBuf, ConflictRole)> {
    let Some(OccupancyDetail::Occupied { conflicts, .. }) = cause(error).occupancy() else {
        panic!("not an occupancy refusal: {error}");
    };
    conflicts.iter().map(|c| (c.path.clone(), c.role)).collect()
}

fn extract(entries: &[Vec<u8>], existing: &[(&str, bool)], policy: ExistingFiles) -> ArchiveError {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    for (name, is_dir) in existing {
        if *is_dir {
            std::fs::create_dir_all(out.join(name)).unwrap();
        } else {
            std::fs::write(out.join(name), b"old").unwrap();
        }
    }
    ExtractRequest::new(&config())
        .with_options(ExtractionOptions::default().with_existing_files(policy))
        .extract(&archive, &out)
        .unwrap_err()
}

#[test]
fn occupied_path_new_is_a_landing_conflict() {
    assert_eq!(
        OccupiedPath::new("a".into(), None).role,
        ConflictRole::Landing
    );
}

#[test]
fn extract_entry_below_an_existing_file_reports_the_file_as_a_parent_conflict() {
    for policy in [ExistingFiles::Refuse, ExistingFiles::Overwrite] {
        let error = extract(&[tar_file("d/x", b"x")], &[("d", false)], policy);

        assert_eq!(
            roles(&error),
            [(PathBuf::from("d"), ConflictRole::Parent)],
            "{policy:?}: {error}"
        );
    }
}

#[test]
fn extract_entry_below_a_file_the_archive_wrote_reports_the_file_as_a_parent_conflict() {
    let error = extract(
        &[tar_file("a", b"x"), tar_file("a/x", b"x")],
        &[],
        ExistingFiles::Refuse,
    );

    assert_eq!(
        roles(&error),
        [(PathBuf::from("a"), ConflictRole::Parent)],
        "{error}"
    );
}

#[test]
fn sink_entry_below_a_file_the_archive_wrote_reports_the_file_as_a_parent_conflict() {
    let bytes = tar_archive(&[tar_file("a", b"x"), tar_file("a/x", b"x")]);
    let mut sink = MemorySink::default().with_path_model(PathModel::Host);

    let error = SinkExtractRequest::new(&config())
        .extract(ArchiveReader::tar(Cursor::new(bytes), None), &mut sink)
        .unwrap_err();

    assert_eq!(
        roles(&error),
        [(PathBuf::from("a"), ConflictRole::Parent)],
        "{error}"
    );
}

#[test]
fn extract_entry_over_an_existing_file_at_its_own_landing_is_a_landing_conflict() {
    for (label, entries) in [
        ("file over file", vec![tar_file("d", b"x")]),
        ("directory over file", vec![tar_dir("d/")]),
    ] {
        let error = extract(&entries, &[("d", false)], ExistingFiles::Refuse);

        assert_eq!(
            roles(&error),
            [(PathBuf::from("d"), ConflictRole::Landing)],
            "{label}: {error}"
        );
    }
}
