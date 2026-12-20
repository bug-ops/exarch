//! An entry whose parent chain an earlier entry (or the destination) turned
//! into a file, a dangling or looping symlink, or a link to a file fails with
//! one entry-naming message and category in extraction and in `verify` (#804).

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::assert_matches;
use std::path::Path;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::IssueCategory;
use exarch_core::IssueSeverity;
use exarch_core::OccupiedBy;
use exarch_core::PathOccupant;
use exarch_core::SecurityConfig;
use exarch_core::extract_archive;
use exarch_core::verify_archive;
use tempfile::TempDir;

fn tar_entry(name: &str, kind: tar::EntryType, data: &[u8], link: Option<&str>) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(0o644);
    header.set_size(data.len() as u64);
    header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
    if let Some(link) = link {
        header.set_link_name(link).unwrap();
    }
    header.set_cksum();
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len().next_multiple_of(512), 0);
    bytes
}

fn file(name: &str) -> Vec<u8> {
    tar_entry(name, tar::EntryType::Regular, b"x", None)
}

fn dir_entry(name: &str) -> Vec<u8> {
    tar_entry(name, tar::EntryType::Directory, b"", None)
}

#[cfg(unix)]
fn symlink(name: &str, target: &str) -> Vec<u8> {
    tar_entry(name, tar::EntryType::Symlink, b"", Some(target))
}

fn write_tar(dir: &TempDir, entries: &[Vec<u8>]) -> PathBuf {
    let mut bytes = entries.concat();
    bytes.resize(bytes.len() + 1024, 0);
    let path = dir.path().join("blocked.tar");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn config() -> SecurityConfig {
    SecurityConfig::default().with_allow_symlinks(true)
}

struct Verified {
    category: IssueCategory,
    severity: IssueSeverity,
    message: String,
}

fn verified(entries: &[Vec<u8>], text: &str) -> Verified {
    let dir = TempDir::new().unwrap();
    let archive = write_tar(&dir, entries);
    let report = verify_archive(&archive, &config()).unwrap();
    let issue = report
        .issues()
        .iter()
        .find(|issue| issue.message().contains(text))
        .unwrap_or_else(|| panic!("no blocked-parent issue: {:?}", report.issues()));
    Verified {
        category: issue.category(),
        severity: issue.severity(),
        message: issue.message(),
    }
}

#[cfg(unix)]
struct Outcome {
    extract_code: ErrorCode,
    extract_message: String,
    verify: Verified,
}

#[cfg(unix)]
fn run(entries: &[Vec<u8>]) -> Outcome {
    let dir = TempDir::new().unwrap();
    let archive = write_tar(&dir, entries);
    let out = TempDir::new().unwrap();
    let error = extract_archive(&archive, out.path(), &config()).unwrap_err();
    Outcome {
        extract_code: error.error_code(),
        extract_message: error.to_string(),
        verify: verified(entries, "refusing to create"),
    }
}

#[cfg(unix)]
fn assert_refusal(outcome: &Outcome, text: &str) {
    assert!(
        outcome.extract_message.replace('\\', "/").contains(text),
        "{}",
        outcome.extract_message
    );
    assert!(
        outcome.verify.message.replace('\\', "/").contains(text),
        "{}",
        outcome.verify.message
    );
}

fn extract_refusing(archive: &Path, out: &Path) -> ArchiveError {
    ExtractRequest::new(&config())
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Refuse))
        .extract(archive, out)
        .unwrap_err()
}

const FILE_PARENT_REFUSAL: &str = "refusing to replace the existing file at x";

fn assert_file_parent_refusal(error: &ArchiveError, expected_by: OccupiedBy) {
    let error = match error {
        ArchiveError::PartialExtraction(partial) => partial.cause(),
        other => other,
    };
    assert_matches!(
        error,
        ArchiveError::DestinationOccupied { destination: Some(_), by, conflicts }
            if *by == expected_by
                && matches!(
                    conflicts.iter().collect::<Vec<_>>().as_slice(),
                    [conflict] if conflict.path == Path::new("x")
                        && conflict.occupant == Some(PathOccupant::File)
                ),
        "{error}"
    );
    assert_eq!(error.error_code(), ErrorCode::OutputExists);
}

#[test]
fn a_file_parent_is_the_typed_occupant_refusal_in_extract_and_verify() {
    for entries in [
        [file("x"), dir_entry("x/y/")],
        [file("x"), file("x/a/b.txt")],
        [file("x"), file("x/a")],
    ] {
        let dir = TempDir::new().unwrap();
        let archive = write_tar(&dir, &entries);
        let out = TempDir::new().unwrap();

        let error = extract_refusing(&archive, out.path());
        let verify = verified(&entries, FILE_PARENT_REFUSAL);

        assert_file_parent_refusal(&error, OccupiedBy::Archive);
        assert!(verify.message.contains(FILE_PARENT_REFUSAL));
        assert_eq!(verify.category, IssueCategory::InvalidArchive);
        assert_eq!(verify.severity, IssueSeverity::High);
    }
}

#[test]
fn a_hardlink_target_below_a_file_is_not_an_occupied_destination() {
    let config = config().with_allow_hardlinks(true);
    for existing_files in [ExistingFiles::Refuse, ExistingFiles::Overwrite] {
        let dir = TempDir::new().unwrap();
        let archive = write_tar(
            &dir,
            &[
                file("x"),
                tar_entry("h", tar::EntryType::Link, b"", Some("x/a")),
            ],
        );
        let out = TempDir::new().unwrap();

        let error = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default().with_existing_files(existing_files))
            .extract(&archive, out.path())
            .unwrap_err();

        let error = match &error {
            ArchiveError::PartialExtraction(partial) => partial.cause(),
            other => other,
        };
        assert_matches!(
            error,
            ArchiveError::InvalidArchive(exarch_core::Malformation::HardlinkTargetAbsent { .. }),
            "{existing_files:?}: {error}"
        );
    }
}

#[cfg(unix)]
#[test]
fn directory_entry_over_a_link_to_a_file_is_refused_alike_in_every_spelling() {
    for spelling in ["l", "l/", "l/.", "l/./", "l/.//"] {
        let work = TempDir::new().unwrap();
        let archive = write_tar(&work, &[file("t"), symlink("l", "t"), dir_entry(spelling)]);
        let out = TempDir::new().unwrap();

        let error = extract_archive(&archive, out.path(), &config()).unwrap_err();

        assert_eq!(
            error.error_code(),
            ErrorCode::SecurityViolation,
            "{spelling}: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("refusing to replace the existing symlink at l"),
            "{spelling}: {error}"
        );
    }
}

#[cfg(unix)]
#[test]
fn dangling_symlink_parent() {
    for entry in [dir_entry("x/sub/"), file("x/f.txt"), file("x/a/f.txt")] {
        let outcome = run(&[symlink("x", "t"), entry]);

        assert_refusal(&outcome, "under the existing symlink at x");
        assert_eq!(outcome.extract_code, ErrorCode::SecurityViolation);
        assert_eq!(outcome.verify.category, IssueCategory::SecurityPolicy);
    }
}

#[cfg(unix)]
#[test]
fn symlink_to_a_file_parent() {
    for entry in [dir_entry("x/sub/"), file("x/f.txt"), file("x/a/f.txt")] {
        let outcome = run(&[file("t"), symlink("x", "t"), entry]);

        assert_refusal(&outcome, "under the existing symlink at x");
        assert_eq!(outcome.extract_code, ErrorCode::SecurityViolation);
        assert_eq!(outcome.verify.category, IssueCategory::SecurityPolicy);
    }
}

#[cfg(unix)]
#[test]
fn looping_symlink_parent() {
    let outcome = run(&[symlink("x", "x"), file("x/f.txt")]);

    assert_refusal(&outcome, "under the existing symlink at x");
    assert_eq!(outcome.extract_code, ErrorCode::SecurityViolation);
    assert_eq!(outcome.verify.category, IssueCategory::SecurityPolicy);
}

#[cfg(unix)]
#[test]
fn blocked_extraction_writes_nothing_below_the_blocker() {
    let archive_dir = TempDir::new().unwrap();
    let archive = write_tar(&archive_dir, &[symlink("x", "t"), file("x/f.txt")]);
    let out = TempDir::new().unwrap();

    extract_archive(&archive, out.path(), &config()).unwrap_err();

    assert!(!out.path().join("t").exists());
}

#[cfg(unix)]
#[test]
fn destination_symlink_to_a_file_is_refused_with_a_category() {
    use std::os::unix::fs::symlink;

    let work = TempDir::new().unwrap();
    let outside = work.path().join("outside.txt");
    std::fs::write(&outside, b"keep").unwrap();
    let out = TempDir::new().unwrap();
    symlink(&outside, out.path().join("l")).unwrap();

    for allow_symlinks in [true, false] {
        for (name, code) in [
            ("l/a/b.txt", ErrorCode::SymlinkEscape),
            ("l/b.txt", ErrorCode::SymlinkEscape),
        ] {
            let archive = write_tar(&work, &[file(name)]);
            let config = SecurityConfig::default().with_allow_symlinks(allow_symlinks);

            let error = extract_archive(&archive, out.path(), &config).unwrap_err();

            let case = format!("{name} allow_symlinks={allow_symlinks}: {error}");
            assert!(!error.to_string().contains("os error"), "{case}");
            assert_eq!(error.error_code(), code, "{case}");
            assert_eq!(std::fs::read(&outside).unwrap(), b"keep", "{case}");
        }
    }
}

#[test]
fn destination_file_parent_is_the_typed_occupant_refusal() {
    let work = TempDir::new().unwrap();
    let archive = write_tar(&work, &[file("x/f")]);
    let out = TempDir::new().unwrap();
    std::fs::write(out.path().join("x"), b"keep").unwrap();

    let error = extract_archive(&archive, out.path(), &config()).unwrap_err();

    assert_file_parent_refusal(&error, OccupiedBy::Existing);
    assert_eq!(std::fs::read(out.path().join("x")).unwrap(), b"keep");
}

#[cfg(unix)]
#[test]
fn destination_self_loop_parent_names_the_entry() {
    let work = TempDir::new().unwrap();
    let archive = write_tar(&work, &[file("x/f")]);
    let out = TempDir::new().unwrap();
    std::os::unix::fs::symlink("x", out.path().join("x")).unwrap();

    let error = extract_archive(&archive, out.path(), &config()).unwrap_err();

    assert_eq!(error.error_code(), ErrorCode::SecurityViolation);
    assert!(
        error
            .to_string()
            .contains("refusing to create x/f under the existing symlink at x"),
        "{error}"
    );
}
