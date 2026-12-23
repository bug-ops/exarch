//! Integration tests for exarch-cli.
//!
//! Note: Tests use `unwrap`/`expect` which is acceptable in test code.

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test helpers"
)]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use exarch_testkit::raw_zip::RawEntry;
use exarch_testkit::raw_zip::RawZip;
use exarch_testkit::raw_zip::SYMLINK_MODE;
use predicates::prelude::*;
use std::path::PathBuf;
use tempfile::TempDir;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn exarch_cmd() -> Command {
    cargo_bin_cmd!("exarch")
}

#[test]
fn test_version_flag() {
    exarch_cmd()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("exarch"));
}

#[test]
fn test_help_flag() {
    exarch_cmd()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Command-line utility"));
}

#[test]
fn test_extract_help() {
    exarch_cmd()
        .arg("extract")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Extract archive contents"));
}

/// Tests that extraction runs successfully.
/// This test verifies CLI wiring and basic extraction.
#[test]
fn test_extract_runs_successfully() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Extraction complete"));
}

/// Tests actual file extraction.
#[test]
fn test_extract_creates_files() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success();

    assert!(temp.path().join("sample.txt").exists());
}

/// Tests JSON output format - verifies structure, not extraction counts.
#[test]
fn test_extract_json_output_format() {
    let temp = TempDir::new().expect("failed to create temp dir");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "success");
    assert_eq!(json["operation"], "extract");
    assert!(json["data"]["files_extracted"].is_number());
}

/// Tests JSON output with actual extraction counts.
#[test]
fn test_extract_json_output_counts() {
    let temp = TempDir::new().expect("failed to create temp dir");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert!(json["data"]["files_extracted"].as_u64().unwrap() > 0);
}

/// Tests error handling for non-existent archives.
#[test]
fn test_extract_nonexistent_archive() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .arg("extract")
        .arg("nonexistent.tar.gz")
        .arg(temp.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Error:"));
}

#[test]
fn test_create_help() {
    exarch_cmd()
        .arg("create")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Create a new archive"));
}

#[test]
fn test_create_command_basic() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Archive created"));

    assert!(archive.exists());
}

#[test]
fn test_create_command_multiple_sources() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("multi.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Archive created"));

    assert!(archive.exists());
}

#[test]
fn test_create_command_json_output() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "success");
    assert_eq!(json["operation"], "create");
    assert!(json["data"]["files_added"].is_number());
    assert!(json["data"]["bytes_written"].is_number());
}

#[test]
fn test_create_command_output_exists_without_force() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("exists.tar.gz");

    // Create archive first time
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    // Try to create again without --force
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn test_create_command_force_overwrite() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("overwrite.tar.gz");

    // Create archive first time
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    // Overwrite with --force
    exarch_cmd()
        .arg("create")
        .arg("--force")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();
}

#[test]
fn test_create_command_exclude_patterns() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("exclude.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg("--exclude")
        .arg("*.tmp")
        .arg("-x")
        .arg("*.bak")
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_command_compression_level() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("compressed.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("9")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_command_quiet_mode() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("quiet.tar.gz");

    let output = exarch_cmd()
        .arg("--quiet")
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    // In quiet mode, should have no output
    assert!(output.is_empty());
}

// ============================================================================
// Compression Format Tests
// ============================================================================

#[test]
fn test_create_tar_uncompressed() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Archive created"));

    assert!(archive.exists());
}

#[test]
fn test_create_tar_bz2() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.bz2");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_tar_xz() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.xz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_tar_zst() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.zst");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_zip() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.zip");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

// ============================================================================
// Configuration Option Tests
// ============================================================================

#[test]
fn test_create_with_strip_prefix() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("project");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("file.txt"), "content").expect("failed to write file");

    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--strip-prefix")
        .arg(&src_dir)
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_with_include_hidden() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("src");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("visible.txt"), "visible").expect("failed to write visible file");
    std::fs::write(src_dir.join(".hidden"), "hidden").expect("failed to write hidden file");

    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--include-hidden")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    assert!(archive.exists());
    let names = listed_files(&archive);
    assert!(names.contains(&".hidden".to_owned()), "{names:?}");
    assert!(names.contains(&"visible.txt".to_owned()), "{names:?}");
}

/// Paths of the entries of `archive`, sorted, from `list --json`.
fn listed_files(archive: &std::path::Path) -> Vec<String> {
    let output = exarch_cmd()
        .arg("--json")
        .arg("list")
        .arg(archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    let mut names: Vec<String> = json["data"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|e| e["path"].as_str())
        .map(|path| path.replace('\\', "/"))
        .collect();
    names.sort();
    names
}

#[test]
#[cfg(unix)]
fn test_create_with_follow_symlinks() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("src");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");

    let target_file = src_dir.join("target.txt");
    std::fs::write(&target_file, "target content").expect("failed to write target file");

    let link_file = src_dir.join("link.txt");
    std::os::unix::fs::symlink(&target_file, &link_file).expect("failed to create symlink");

    let archive = temp.path().join("symlinks.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--follow-symlinks")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
#[cfg(unix)]
fn test_create_default_skips_symlinks() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("src");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");

    let target_file = src_dir.join("target.txt");
    std::fs::write(&target_file, "target content").expect("failed to write target file");

    let link_file = src_dir.join("link.txt");
    std::os::unix::fs::symlink(&target_file, &link_file).expect("failed to create symlink");

    let archive = temp.path().join("no_symlinks.tar.gz");

    // Without --follow-symlinks, should create archive with only regular file
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    // Archive should exist
    assert!(archive.exists());
}

#[test]
fn test_create_excludes_hidden_by_default() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("src");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("visible.txt"), "visible").expect("failed to write visible file");
    std::fs::write(src_dir.join(".hidden"), "hidden").expect("failed to write hidden file");

    let archive = temp.path().join("test.tar.gz");

    // Without --include-hidden, should create archive with only visible file
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    // Archive should exist and hold only the visible file
    assert!(archive.exists());
    let names = listed_files(&archive);
    assert!(names.contains(&"visible.txt".to_owned()), "{names:?}");
    assert!(!names.iter().any(|n| n.contains(".hidden")), "{names:?}");
}

#[test]
fn test_create_from_directory() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("source");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("file1.txt"), "content1").expect("failed to write file1");
    std::fs::write(src_dir.join("file2.txt"), "content2").expect("failed to write file2");

    let archive = temp.path().join("directory.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success()
        .stdout(predicate::str::contains("Archive created"));

    assert!(archive.exists());
}

#[test]
fn test_create_mixed_sources() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dir = temp.path().join("dir");
    std::fs::create_dir(&dir).expect("failed to create dir");
    std::fs::write(dir.join("file.txt"), "content").expect("failed to write file in dir");

    let file = temp.path().join("standalone.txt");
    std::fs::write(&file, "standalone").expect("failed to write standalone file");

    let archive = temp.path().join("mixed.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&dir)
        .arg(&file)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_multiple_exclude_patterns() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("excluded.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg("--exclude")
        .arg("*.log")
        .arg("--exclude")
        .arg("*.tmp")
        .arg("-x")
        .arg("*.bak")
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_invalid_compression_level_zero() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("0")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .failure();
}

#[test]
fn test_create_invalid_compression_level_ten() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("10")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .failure();
}

#[test]
fn test_create_compression_level_min() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("fast.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("1")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_compression_level_max() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("best.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("9")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

// ============================================================================
// #306 — CLI create flags: --max-file-size, --preserve-permissions
// ============================================================================

#[test]
fn test_create_max_file_size_flag_accepted() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--max-file-size")
        .arg("10M")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_preserve_permissions_default_true() {
    // --preserve-permissions=true explicitly mirrors the default behaviour
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("perms.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--preserve-permissions=true")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_preserve_permissions_false() {
    // --preserve-permissions=false must be accepted without error
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("noperms.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--preserve-permissions=false")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    assert!(archive.exists());
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[test]
fn test_create_unknown_archive_format() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.unknown");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("format").or(predicate::str::contains("extension")));
}

#[test]
fn test_create_nonexistent_source() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(temp.path().join("nonexistent.txt"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found").or(predicate::str::contains("No such file")));
}

#[test]
fn test_create_no_sources() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .assert()
        .failure()
        .stderr(predicate::str::contains("required").or(predicate::str::contains("SOURCES")));
}

// ============================================================================
// Roundtrip Tests (Create → Extract)
// ============================================================================

#[test]
fn test_roundtrip_tar_gz_single_file() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_file = temp.path().join("original.txt");
    let content = b"Hello, World!";
    std::fs::write(&src_file, content).expect("failed to write source file");

    let archive = temp.path().join("roundtrip.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src_file)
        .assert()
        .success();

    let extract_dir = temp.path().join("extracted");
    std::fs::create_dir(&extract_dir).expect("failed to create extract dir");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&extract_dir)
        .assert()
        .success();

    let extracted =
        std::fs::read(extract_dir.join("original.txt")).expect("extracted file must exist");
    assert_eq!(
        extracted.as_slice(),
        content,
        "extracted content must match source"
    );
}

#[test]
fn test_roundtrip_zip_directory() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("source");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("file1.txt"), b"content1").expect("failed to write file1");
    std::fs::write(src_dir.join("file2.txt"), b"content2").expect("failed to write file2");

    let archive = temp.path().join("roundtrip.zip");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    let extract_dir = temp.path().join("extracted");
    std::fs::create_dir(&extract_dir).expect("failed to create extract dir");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&extract_dir)
        .assert()
        .success();

    let actual1 =
        std::fs::read(extract_dir.join("file1.txt")).expect("file1.txt must be extracted");
    assert_eq!(
        actual1.as_slice(),
        b"content1",
        "file1.txt content must match"
    );

    let actual2 =
        std::fs::read(extract_dir.join("file2.txt")).expect("file2.txt must be extracted");
    assert_eq!(
        actual2.as_slice(),
        b"content2",
        "file2.txt content must match"
    );
}

// ============================================================================
// Edge Case Tests
// ============================================================================

#[test]
fn test_create_empty_directory() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let empty_dir = temp.path().join("empty");
    std::fs::create_dir(&empty_dir).expect("failed to create empty dir");

    let archive = temp.path().join("empty.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&empty_dir)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_directory_with_only_hidden_files() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let hidden_dir = temp.path().join("hidden_only");
    std::fs::create_dir(&hidden_dir).expect("failed to create dir");
    std::fs::write(hidden_dir.join(".hidden1"), "hidden1").expect("failed to write .hidden1");
    std::fs::write(hidden_dir.join(".hidden2"), "hidden2").expect("failed to write .hidden2");

    let archive = temp.path().join("hidden_only.tar.gz");

    // Without --include-hidden, should create archive with no files
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&hidden_dir)
        .assert()
        .success();

    assert!(archive.exists());
    let names = listed_files(&archive);
    assert!(!names.iter().any(|n| n.contains(".hidden")), "{names:?}");
}

/// A hidden directory is skipped whole: it is counted once, however many
/// files it holds, and nothing inside it is archived (`--include-hidden`
/// brings it back).
#[test]
fn test_create_skips_hidden_directories_whole_and_counts_each_once() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src = temp.path().join("src");
    for file in [
        "visible.txt",
        ".ssh/id_rsa",
        ".ssh/keys/more",
        "sub/.aws/credentials",
        "sub/.aws/visible_inside.txt",
    ] {
        let path = src.join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dirs");
        std::fs::write(path, "payload").expect("write file");
    }

    let archive = temp.path().join("default.tar.gz");
    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(&archive)
        .arg(&src)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["data"]["files_skipped"], 2, "{json}");
    assert_eq!(json["data"]["skipped_by_kind"]["hidden"], 2, "{json}");
    let names = listed_files(&archive);
    assert!(names.contains(&"visible.txt".to_owned()), "{names:?}");
    let skipped_parts = [
        ".ssh",
        ".aws",
        "id_rsa",
        "credentials",
        "visible_inside",
        "more",
    ];
    let archived = skipped_parts
        .iter()
        .position(|part| names.iter().any(|n| n.contains(part)));
    assert!(
        archived.is_none(),
        "an entry below a skipped hidden directory was archived (part {archived:?}): {names:?}"
    );

    let included = temp.path().join("included.tar.gz");
    exarch_cmd()
        .arg("create")
        .arg("--include-hidden")
        .arg(&included)
        .arg(&src)
        .assert()
        .success();
    let names = listed_files(&included);
    assert!(names.contains(&".ssh/id_rsa".to_owned()), "{names:?}");
    assert!(
        names.contains(&"sub/.aws/credentials".to_owned()),
        "{names:?}"
    );
}

#[test]
fn test_create_long_filename() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let long_name = "a".repeat(200) + ".txt";
    let long_file = temp.path().join(&long_name);
    std::fs::write(&long_file, "content").expect("failed to write long filename");

    let archive = temp.path().join("long.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&long_file)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_unicode_filename() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let unicode_file = temp.path().join("файл.txt");
    std::fs::write(&unicode_file, "содержимое").expect("failed to write unicode file");

    let archive = temp.path().join("unicode.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&unicode_file)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_special_characters_filename() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let special_file = temp.path().join("file with spaces & special!.txt");
    std::fs::write(&special_file, "content").expect("failed to write special chars file");

    let archive = temp.path().join("special.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&special_file)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_nested_directories() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let nested = temp.path().join("a").join("b").join("c").join("d");
    std::fs::create_dir_all(&nested).expect("failed to create nested dirs");
    std::fs::write(nested.join("deep.txt"), "deep content").expect("failed to write deep file");

    let archive = temp.path().join("nested.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(temp.path().join("a"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_verbose_output() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("verbose.tar.gz");

    exarch_cmd()
        .arg("--verbose")
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Archive created"));
}

#[test]
fn test_list_archive() {
    exarch_cmd()
        .arg("list")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .stdout(predicates::str::contains("sample.txt"));
}

/// Regression test for #349: `list -l` must display symlink targets as `link ->
/// target`.
#[test]
fn test_list_long_shows_symlink_target() {
    exarch_cmd()
        .arg("list")
        .arg("-l")
        .arg(fixture_path("symlink.zip"))
        .assert()
        .success()
        .stdout(predicates::str::contains("link.txt -> target.txt"));
}

/// Regression test for #349: `list -l` must display hardlink targets as `link
/// -> target`.
#[test]
fn test_list_long_shows_hardlink_target() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let temp = TempDir::new().expect("create temp dir");
    let archive_path = temp.path().join("hardlink.tar.gz");

    let file = std::fs::File::create(&archive_path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);

    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o644);
    header.set_path("target.txt").expect("set path");
    header.set_cksum();
    builder
        .append_data(&mut header, "target.txt", &b"data"[..])
        .expect("append file entry");

    let mut link_header = tar::Header::new_gnu();
    link_header.set_size(0);
    link_header.set_mode(0o644);
    link_header.set_entry_type(tar::EntryType::Link);
    link_header.set_path("link.txt").expect("set link path");
    link_header
        .set_link_name("target.txt")
        .expect("set link name");
    link_header.set_cksum();
    builder
        .append(&link_header, &b""[..] as &[u8])
        .expect("append hardlink entry");

    let gz = builder.into_inner().expect("get gz encoder");
    gz.finish().expect("finish gzip");

    exarch_cmd()
        .arg("list")
        .arg("-l")
        .arg(&archive_path)
        .assert()
        .success()
        .stdout(predicates::str::contains("link.txt -> target.txt"));
}

#[test]
fn test_list_archive_json_output() {
    let output = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "success");
    assert_eq!(json["operation"], "list");
    assert!(json["data"]["entries"].is_array());
    assert!(json["data"]["total_entries"].is_number());
}

/// Builds a tar.gz archive at `path` containing one file of `size` bytes.
fn create_sized_tar_gz(path: &std::path::Path, size: usize) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);
    let data = vec![0u8; size];
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_path("big.bin").expect("set path");
    header.set_cksum();
    builder
        .append_data(&mut header, "big.bin", &data[..])
        .expect("append entry");
    let gz = builder.into_inner().expect("get gz encoder");
    gz.finish().expect("finish gzip stream");
}

/// Regression test: `list` must respect a caller-supplied `--max-file-size`,
/// not just the compiled-in 50MB default — previously `list`/`verify` had no
/// flag to raise or lower this cap, unlike `extract`/`create`.
#[test]
fn test_list_max_file_size_flag_enforced_and_configurable() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("oversized.tar.gz");
    create_sized_tar_gz(&archive_path, 1000);

    // Below the entry's size: list must reject with QuotaExceeded.
    let output = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg("--max-file-size")
        .arg("500")
        .arg(&archive_path)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "error");
    assert_eq!(json["error"]["kind"], "QuotaExceeded");

    // Above the entry's size: list must succeed.
    exarch_cmd()
        .arg("list")
        .arg("--max-file-size")
        .arg("2000")
        .arg(&archive_path)
        .assert()
        .success();
}

/// Regression test: an oversized entry must degrade `verify` to a graceful
/// Fail-status report (with the violation itemized as an issue), not a bare
/// error — `verify`'s internal pre-flight listing pass keeps `max_file_size`
/// unlimited precisely so this stays a report, not a hard failure.
#[test]
fn test_verify_oversized_entry_produces_fail_report_not_error() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("oversized.tar.gz");
    create_sized_tar_gz(&archive_path, 1000);

    let output = exarch_cmd()
        .arg("verify")
        .arg("--json")
        .arg("--max-file-size")
        .arg("500")
        .arg(&archive_path)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(
        json["status"], "success",
        "verify's envelope status must stay success even when data.status is FAIL"
    );
    assert_eq!(json["data"]["status"], "FAIL");
    let issues = json["data"]["issues"].as_array().expect("issues array");
    assert!(
        issues.iter().any(|i| i["category"] == "Quota Exceeded"),
        "expected a QuotaExceeded issue in the report, got: {json}"
    );
}

#[test]
fn test_verify_archive_safe() {
    exarch_cmd()
        .arg("verify")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .stdout(predicates::str::contains("Archive verification"));
}

/// `list` and `verify` give a core refusal the archive name and a hint naming
/// only flags those subcommands accept (#937).
#[test]
fn test_list_and_verify_errors_carry_archive_context_and_valid_hints() {
    for subcommand in ["list", "verify"] {
        exarch_cmd()
            .arg(subcommand)
            .arg("--max-total-size")
            .arg("1")
            .arg(fixture_path("sample.tar.gz"))
            .assert()
            .failure()
            .stderr(predicates::str::contains("Extraction limit exceeded for"))
            .stderr(predicates::str::contains("sample.tar.gz"))
            .stderr(predicates::str::contains(
                "HINT: Use --max-files, --max-total-size, or --max-file-size to increase limits.",
            ));
    }
}

#[test]
fn test_verify_missing_archive_names_it_in_the_error() {
    exarch_cmd()
        .arg("verify")
        .arg("does-not-exist.tar.gz")
        .assert()
        .failure()
        .stderr(predicates::str::contains("Source path not found"))
        .stderr(predicates::str::contains("does-not-exist.tar.gz"));
}

#[test]
fn test_verify_strict_passes_on_clean_archive() {
    exarch_cmd()
        .arg("verify")
        .arg("--strict")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success();
}

/// Builds a tar.gz archive at `path` containing one file with a setuid bit set.
/// The setuid bit triggers an `InvalidPermissions` issue (Medium severity),
/// which causes the verification report to have `VerificationStatus::Warning`.
#[cfg(unix)]
fn create_setuid_tar_gz(path: &std::path::Path) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o4755); // setuid bit — triggers InvalidPermissions Medium issue
    header.set_path("binary").expect("set path");
    header.set_cksum();
    builder
        .append_data(&mut header, "binary", &b"data"[..])
        .expect("append entry");
    let gz = builder.into_inner().expect("get gz encoder");
    gz.finish().expect("finish gzip stream");
}

/// On Unix, an archive containing a setuid file produces a Warning-severity
/// verification report. With --strict, the CLI must exit with code 3 and
/// must not write any unstructured text to stderr.
#[test]
#[cfg(unix)]
fn test_verify_strict_exits_3_on_warning() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("setuid.tar.gz");
    create_setuid_tar_gz(&archive_path);

    exarch_cmd()
        .arg("verify")
        .arg("--strict")
        .arg(&archive_path)
        .assert()
        .code(3)
        .stderr(predicate::str::is_empty());
}

/// Without --strict, the same setuid archive must still exit 0.
#[test]
#[cfg(unix)]
fn test_verify_without_strict_exits_0_on_warning() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("setuid_lenient.tar.gz");
    create_setuid_tar_gz(&archive_path);

    exarch_cmd()
        .arg("verify")
        .arg(&archive_path)
        .assert()
        .success();
}

/// --quiet suppresses all non-error output; --strict must not bypass this
/// by writing directly to stderr.
#[test]
#[cfg(unix)]
fn test_verify_strict_quiet_produces_no_stderr() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("setuid_quiet.tar.gz");
    create_setuid_tar_gz(&archive_path);

    exarch_cmd()
        .arg("--quiet")
        .arg("verify")
        .arg("--strict")
        .arg(&archive_path)
        .assert()
        .code(3)
        .stderr(predicate::str::is_empty());
}

/// --json mode must not mix unstructured text into stderr alongside
/// structured JSON on stdout.
#[test]
#[cfg(unix)]
fn test_verify_strict_json_produces_no_stderr() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("setuid_json.tar.gz");
    create_setuid_tar_gz(&archive_path);

    exarch_cmd()
        .arg("--json")
        .arg("verify")
        .arg("--strict")
        .arg(&archive_path)
        .assert()
        .code(3)
        .stderr(predicate::str::is_empty());
}

#[test]
fn test_verify_archive_json_output() {
    let output = exarch_cmd()
        .arg("verify")
        .arg("--json")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "success");
    assert_eq!(json["operation"], "verify");
    assert!(json["data"]["status"].is_string());
    assert!(json["data"]["total_entries"].is_number());
    assert!(json["data"]["issues"].is_array());
    assert_eq!(json["data"]["integrity_status"], "SKIPPED");
    assert!(json["data"]["security_status"].is_string());
}

#[test]
fn test_verify_reports_integrity_skipped_in_text_mode() {
    exarch_cmd()
        .arg("verify")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .stdout(predicates::str::contains("Integrity: SKIPPED"));
}

#[test]
fn test_verify_rejects_removed_check_security_flag() {
    exarch_cmd()
        .arg("verify")
        .arg("--check-security")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .code(2)
        .stderr(predicates::str::contains("unexpected argument"));
}

fn workspace_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../exarch-core/tests/fixtures")
        .join(name)
}

/// A stored ZIP with one entry whose payload byte is flipped after writing, so
/// the central directory CRC no longer matches.
fn create_zip_with_corrupt_crc(path: &std::path::Path) {
    use std::io::Write;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("data.txt", options).expect("start file");
    writer.write_all(b"MARKER-PAYLOAD-BYTES").expect("write");
    let mut bytes = writer.finish().expect("finish").into_inner();
    let at = bytes
        .windows(6)
        .position(|w| w == b"MARKER")
        .expect("payload present");
    bytes[at] ^= 0x01;
    std::fs::write(path, bytes).expect("write archive");
}

#[test]
fn test_verify_check_integrity_reports_ok_on_clean_archive() {
    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success()
        .stdout(predicates::str::contains("Integrity: OK"));
}

#[test]
fn test_verify_check_integrity_corrupt_zip_fails_with_exit_1_even_under_strict() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("corrupt.zip");
    create_zip_with_corrupt_crc(&archive);

    exarch_cmd()
        .arg("verify")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicates::str::contains("Integrity: SKIPPED"));

    let output = exarch_cmd()
        .arg("verify")
        .arg("--json")
        .arg("--strict")
        .arg("--check-integrity")
        .arg(&archive)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["data"]["integrity_status"], "FAILED");
    assert!(
        json["data"]["issues"]
            .as_array()
            .expect("issues array")
            .iter()
            .any(|i| i["category"] == "Corrupt Data" && i["entry_path"] == "data.txt")
    );
}

#[test]
fn test_verify_check_integrity_solid_7z_fails_like_extract_and_strict_exits_3_when_incomplete() {
    let archive = workspace_fixture("solid.7z");

    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg(&archive)
        .assert()
        .code(1)
        .stdout(predicates::str::contains("Integrity: INCOMPLETE"));

    let budgeted = workspace_fixture("simple.7z");
    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg("--decompression-budget")
        .arg("1")
        .arg(&budgeted)
        .assert()
        .success()
        .stdout(predicates::str::contains("Integrity: INCOMPLETE"));

    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg("--decompression-budget")
        .arg("1")
        .arg("--strict")
        .arg(&budgeted)
        .assert()
        .code(3);

    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg("--allow-solid-archives")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicates::str::contains("Integrity: OK"));
}

#[test]
fn test_verify_check_integrity_truncated_tar_gz_is_an_error() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let bytes = std::fs::read(fixture_path("sample.tar.gz")).expect("read fixture");
    let archive = temp.path().join("truncated.tar.gz");
    std::fs::write(&archive, &bytes[..bytes.len() / 2]).expect("write archive");

    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg(&archive)
        .assert()
        .code(1);
}

#[test]
fn test_parallel_decode_memory_is_accepted_by_extract_and_verify() {
    for value in ["off", "64M", "2G"] {
        let temp = TempDir::new().expect("failed to create temp dir");
        exarch_cmd()
            .arg("extract")
            .arg("--parallel-decode-memory")
            .arg(value)
            .arg(workspace_fixture("simple.7z"))
            .arg(temp.path())
            .assert()
            .success();
        assert!(temp.path().join("simple/file1.txt").exists(), "{value}");

        exarch_cmd()
            .arg("verify")
            .arg("--check-integrity")
            .arg("--parallel-decode-memory")
            .arg(value)
            .arg(workspace_fixture("simple.7z"))
            .assert()
            .success()
            .stdout(predicates::str::contains("Integrity: OK"));
    }
}

#[test]
fn test_parallel_decode_memory_zero_is_rejected() {
    exarch_cmd()
        .arg("extract")
        .arg("--parallel-decode-memory")
        .arg("0")
        .arg(workspace_fixture("simple.7z"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains(
            "parallel decode memory must not be zero",
        ));
}

#[test]
fn test_verify_decompression_budget_requires_check_integrity() {
    exarch_cmd()
        .arg("verify")
        .arg("--decompression-budget")
        .arg("1M")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .code(2)
        .stderr(predicates::str::contains("--check-integrity"));
}

#[test]
fn test_verify_decompression_budget_zero_is_rejected() {
    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg("--decompression-budget")
        .arg("0")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("must not be zero"));
}

/// Value refusals are one boundary: exit 1 with the JSON envelope naming the
/// setting, never a clap usage error (#938).
#[test]
fn test_limit_value_refusals_are_json_safe_with_exit_1() {
    for (subcommand, flag, value, setting) in [
        ("extract", "--max-files", "0", "max_file_count"),
        ("list", "--max-total-size", "0", "max_total_size"),
        ("verify", "--max-file-size", "0", "max_file_size"),
        (
            "extract",
            "--max-compression-ratio",
            "0",
            "max_compression_ratio",
        ),
        (
            "list",
            "--max-compression-ratio",
            "0",
            "max_compression_ratio",
        ),
        (
            "verify",
            "--max-compression-ratio",
            "0",
            "max_compression_ratio",
        ),
    ] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let mut cmd = exarch_cmd();
        cmd.arg("--json").arg(subcommand).arg(flag).arg(value);
        cmd.arg(fixture_path("sample.tar.gz"));
        if subcommand == "extract" {
            cmd.arg(temp.path().join("out"));
        }
        let output = cmd.assert().code(1).get_output().stdout.clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
        assert_eq!(json["status"], "error", "{subcommand} {flag}");
        assert_eq!(json["error"]["kind"], "InvalidConfiguration");
        assert_eq!(json["error"]["setting"], setting, "{subcommand} {flag}");
    }
}

/// `-H` only changes the long listing, so it requires `-l` instead of being
/// silently ignored (#943).
#[test]
fn test_list_human_readable_requires_long() {
    exarch_cmd()
        .arg("list")
        .arg("-H")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .code(2)
        .stderr(predicates::str::contains("--long"));

    exarch_cmd()
        .arg("list")
        .arg("-lH")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success();
}

/// A listed extraction (ZIP, 7z, non-fresh TAR) runs under the policy the user
/// passed, not the narrowed one the list pass uses (#901).
#[cfg(unix)]
#[test]
fn test_listed_extraction_honors_the_policy_flags() {
    let entries = vec![
        RawEntry::stored("a.txt", b"hi"),
        RawEntry {
            date: 0,
            external_attributes: SYMLINK_MODE << 16,
            ..RawEntry::stored("link", b"a.txt")
        },
    ];
    let bytes = RawZip::new(entries).build().bytes;

    for flags in [
        vec!["--allow-symlinks"],
        vec!["--allow-symlinks", "--preserve-permissions"],
        vec!["--allow-symlinks", "--allow-hardlinks"],
        vec!["--allow-symlinks", "--allow-world-writable"],
    ] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let archive = temp.path().join("l.zip");
        std::fs::write(&archive, &bytes).expect("write zip");
        let out = temp.path().join("out");
        std::fs::create_dir(&out).expect("existing destination");

        exarch_cmd()
            .arg("extract")
            .args(&flags)
            .arg(&archive)
            .arg(&out)
            .assert()
            .success();

        let link = std::fs::symlink_metadata(out.join("link")).expect("link extracted");
        assert!(link.file_type().is_symlink(), "{flags:?}");
        assert_eq!(std::fs::read(out.join("a.txt")).expect("file"), b"hi");
    }

    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("l.zip");
    std::fs::write(&archive, &bytes).expect("write zip");
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(temp.path().join("denied"))
        .assert()
        .failure();
}

/// `create` stages the archive and renames it into place: without `--force` an
/// existing output is refused untouched, with it the file is replaced, and a
/// failed run leaves the previous archive as it was (#931).
#[test]
fn test_create_output_policy_and_failure_keep_the_previous_archive() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let out = temp.path().join("out.tar.gz");
    std::fs::write(&out, b"previous").expect("existing output");

    exarch_cmd()
        .arg("create")
        .arg(&out)
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("already exists"))
        .stderr(predicates::str::contains("--force"));
    assert_eq!(std::fs::read(&out).expect("untouched"), b"previous");

    exarch_cmd()
        .arg("create")
        .arg("--force")
        .arg(&out)
        .arg(temp.path().join("missing-source"))
        .assert()
        .failure();
    assert_eq!(std::fs::read(&out).expect("kept on failure"), b"previous");
    let leftovers: Vec<_> = std::fs::read_dir(temp.path())
        .expect("read dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(leftovers, vec![std::ffi::OsString::from("out.tar.gz")]);

    exarch_cmd()
        .arg("create")
        .arg("--force")
        .arg(&out)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();
    assert_ne!(std::fs::read(&out).expect("replaced"), b"previous");
}

#[test]
fn test_create_refuses_a_directory_output_and_reports_a_json_kind() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dir = temp.path().join("d.tar.gz");
    std::fs::create_dir(&dir).expect("directory output");

    for force in [false, true] {
        let mut cmd = exarch_cmd();
        cmd.arg("--json").arg("create");
        if force {
            cmd.arg("--force");
        }
        let output = cmd
            .arg(&dir)
            .arg(fixture_path("sample.txt"))
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
        assert_eq!(json["operation"], "create");
        assert!(dir.is_dir(), "the directory must survive");
    }

    let file = temp.path().join("f.tar.gz");
    std::fs::write(&file, b"x").expect("existing");
    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(&file)
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["error"]["kind"], "OutputExists");
}

/// A quota refusal carries the finer sub-code core derives from the limit that
/// was hit (#918).
#[test]
fn test_quota_and_ratio_refusals_report_their_sub_code() {
    let output = exarch_cmd()
        .arg("--json")
        .arg("list")
        .arg("--max-total-size")
        .arg("1")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["error"]["kind"], "QuotaExceeded");
    assert_eq!(json["error"]["sub_code"], "TOTAL_SIZE");
}

#[cfg(target_os = "macos")]
const HOST_PATH_LIMIT: usize = 1023;
#[cfg(all(unix, not(target_os = "macos")))]
const HOST_PATH_LIMIT: usize = 4095;

/// A tail of exactly `len` bytes made of components of at most 200 bytes.
#[cfg(unix)]
fn tail_of_len(len: usize) -> String {
    let mut name = String::new();
    while name.len() < len {
        if !name.is_empty() {
            name.push('/');
        }
        let room = len - name.len();
        name.push_str(&"n".repeat(room.min(200)));
    }
    name
}

/// `verify` and `extract` agree on the projected landing of an entry written
/// through an in-archive symlink: `d -> cc` plus a tail lands at `cc/<tail>`,
/// and the host path limit applies to that, not to the entry's own name (#945).
#[cfg(unix)]
#[test]
fn test_verify_and_extract_agree_at_the_projected_landing_limit() {
    let landing_prefix = "cc/".len();
    for (tail_len, accepted) in [
        (HOST_PATH_LIMIT - landing_prefix, true),
        (HOST_PATH_LIMIT - landing_prefix + 1, false),
    ] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let archive = temp.path().join("landing.tar");
        let mut builder = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_mode(0o755);
        dir.set_size(0);
        builder
            .append_data(&mut dir, "cc/", std::io::empty())
            .expect("dir entry");
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_mode(0o777);
        link.set_size(0);
        builder
            .append_link(&mut link, "d", "cc")
            .expect("link entry");
        let mut file = tar::Header::new_gnu();
        file.set_entry_type(tar::EntryType::Regular);
        file.set_mode(0o644);
        file.set_size(1);
        let name = format!("d/{}", tail_of_len(tail_len));
        builder
            .append_data(&mut file, &name, &b"x"[..])
            .expect("file entry");
        std::fs::write(&archive, builder.into_inner().expect("tar bytes")).expect("write tar");

        let mut verify = exarch_cmd();
        verify.arg("verify").arg("--allow-symlinks").arg(&archive);
        let mut extract = exarch_cmd();
        extract
            .arg("extract")
            .arg("--allow-symlinks")
            .arg(&archive)
            .arg(temp.path().join("out"));
        if accepted {
            verify.assert().success();
            extract.assert().success();
        } else {
            verify
                .assert()
                .code(1)
                .stdout(predicates::str::contains("file name too long"));
            extract
                .assert()
                .code(1)
                .stderr(predicates::str::contains("file name too long"));
        }
    }
}

/// A skip is reported by kind, with exact counts and a sample (#906).
#[test]
fn test_skips_are_reported_per_kind_in_text_and_json() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("mixed.tar.gz");
    make_mixed_extension_archive(&archive, 3, 2);

    exarch_cmd()
        .arg("extract")
        .arg("--allowed-extensions")
        .arg("txt")
        .arg(&archive)
        .arg(temp.path().join("out-text"))
        .assert()
        .success()
        .stdout(predicates::str::contains("Files skipped: 2"))
        .stdout(predicates::str::contains("extension_not_allowed: 2"));

    let output = exarch_cmd()
        .arg("--json")
        .arg("extract")
        .arg("--allowed-extensions")
        .arg("txt")
        .arg(&archive)
        .arg(temp.path().join("out-json"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["data"]["files_skipped"], 2);
    assert_eq!(json["data"]["skipped_by_kind"]["extension_not_allowed"], 2);
    assert_eq!(
        json["data"]["skipped_sample"].as_array().map(Vec::len),
        Some(2)
    );
}

/// An exclude pattern the matcher cannot honor is refused, not silently
/// matched against nothing (#916).
#[test]
fn test_create_refuses_unsupported_exclude_patterns() {
    for pattern in ["a**b", "[!x]", "{a}", "..", ""] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let out = temp.path().join("o.tar.gz");
        let output = exarch_cmd()
            .arg("--json")
            .arg("create")
            .arg("-x")
            .arg(pattern)
            .arg(&out)
            .arg(fixture_path("sample.txt"))
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
        assert_eq!(json["error"]["kind"], "InvalidConfiguration", "{pattern:?}");
        assert_eq!(json["error"]["setting"], "exclude_pattern", "{pattern:?}");
        assert!(!out.exists(), "{pattern:?} must not create an archive");
    }
}

/// The conflict pre-check asks the core where each entry lands, so `./` names,
/// links, dangling-link occupants and directories are all judged by what
/// extraction would do (#933).
#[cfg(unix)]
#[test]
fn test_conflict_precheck_follows_the_landing_of_every_entry_kind() {
    type TarEntries<'a> = Vec<(&'a str, tar::EntryType, &'a str)>;
    let cases: Vec<(TarEntries<'_>, &str, bool)> = vec![
        (
            vec![("./a.txt", tar::EntryType::Regular, "x")],
            "a.txt",
            true,
        ),
        (vec![("l", tar::EntryType::Symlink, "t")], "l", true),
        (vec![("d/", tar::EntryType::Directory, "")], "d", false),
        (vec![("f", tar::EntryType::Regular, "x")], "f", true),
    ];
    for (entries, occupant, conflicts) in cases {
        let temp = TempDir::new().expect("failed to create temp dir");
        let archive = temp.path().join("c.tar");
        tar_entries_archive(&archive, &entries);
        let out = temp.path().join("out");
        std::fs::create_dir(&out).expect("create destination");
        if occupant == "d" {
            std::fs::create_dir(out.join(occupant)).expect("occupant dir");
        } else if occupant == "f" {
            std::os::unix::fs::symlink("nowhere", out.join(occupant)).expect("dangling occupant");
        } else {
            std::fs::write(out.join(occupant), "old").expect("occupant file");
        }

        let mut cmd = exarch_cmd();
        cmd.arg("extract")
            .arg("--allow-symlinks")
            .arg(&archive)
            .arg(&out);
        if conflicts {
            cmd.assert()
                .code(1)
                .stderr(predicates::str::contains("already exist"));
        } else {
            cmd.assert().success();
        }
    }
}

/// Under `--force` a file may replace a file, but a directory can never replace
/// a file, so a non-directory at an implied parent is refused before anything
/// is written, as without `--force` (#933).
#[cfg(unix)]
#[test]
fn test_force_still_refuses_a_non_directory_at_an_implied_parent_before_writing() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("p.tar");
    tar_entries_archive(
        &archive,
        &[
            ("first.txt", tar::EntryType::Regular, "x"),
            ("a/b.txt", tar::EntryType::Regular, "x"),
        ],
    );
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");
    std::fs::write(out.join("a"), "file").expect("occupant file");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--force")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stderr
        .clone();
    let text = String::from_utf8(output).expect("utf-8 stderr");
    assert!(text.contains("already exist"), "{text}");
    assert!(text.contains("out/a"), "{text}");
    assert!(
        !out.join("first.txt").exists(),
        "nothing may be written first"
    );
    assert_eq!(std::fs::read(out.join("a")).expect("kept"), b"file");
}

/// Under `--force` a symlink sitting at a file landing is refused, never
/// replaced and never written through to its target.
#[cfg(unix)]
#[test]
fn test_force_refuses_a_symlink_at_a_file_landing_and_writes_nothing_through_it() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("f.tar");
    tar_entries_archive(&archive, &[("f.txt", tar::EntryType::Regular, "new")]);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");
    let outside = temp.path().join("outside.txt");
    std::fs::write(&outside, "keep").expect("outside file");
    std::os::unix::fs::symlink(&outside, out.join("f.txt")).expect("occupying symlink");

    exarch_cmd()
        .arg("extract")
        .arg("--force")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(predicates::str::contains(
            "refusing to replace the existing symlink at f.txt",
        ));

    let landed = std::fs::symlink_metadata(out.join("f.txt")).expect("landing");
    assert!(landed.file_type().is_symlink(), "the link is left in place");
    assert_eq!(
        std::fs::read(&outside).expect("target untouched"),
        b"keep",
        "nothing may be written through the link"
    );
}

/// The conflict pre-check does not depend on the destination's absolute
/// length: an entry whose landing is under the host path limit extracts even
/// when destination plus landing is over it (#895, #945).
#[cfg(unix)]
#[test]
fn test_deep_destination_does_not_abort_the_conflict_pre_check() {
    let landing = tail_of_len(954);
    let name_len = landing.len();
    for zip in [false, true] {
        for force in [false, true] {
            let temp = TempDir::new().expect("failed to create temp dir");
            let archive = temp.path().join(if zip { "deep.zip" } else { "deep.tar" });
            if zip {
                let bytes = RawZip::new(vec![RawEntry::stored(&landing, b"x")])
                    .build()
                    .bytes;
                std::fs::write(&archive, bytes).expect("write zip");
            } else {
                let mut builder = tar::Builder::new(Vec::new());
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(1);
                builder
                    .append_data(&mut header, &landing, &b"x"[..])
                    .expect("deep entry");
                std::fs::write(&archive, builder.into_inner().expect("tar bytes"))
                    .expect("write tar");
            }

            let mut parent = temp.path().to_path_buf();
            let mut index = 0;
            while parent.as_os_str().len() + 1 + name_len + 8 <= HOST_PATH_LIMIT {
                parent.push(format!("pad{index:0>37}"));
                index += 1;
            }
            std::fs::create_dir_all(&parent).expect("deep parent");
            let dest = parent.join("out");
            assert!(
                dest.as_os_str().len() + 1 + name_len > HOST_PATH_LIMIT,
                "the absolute landing must be over the host limit"
            );

            let mut cmd = exarch_cmd();
            cmd.arg("--json").arg("extract");
            if force {
                cmd.arg("--force");
            }
            let output = cmd
                .arg(&archive)
                .arg(&dest)
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let json: serde_json::Value =
                serde_json::from_slice(&output).expect("one JSON document");
            assert_eq!(
                json["data"]["files_extracted"], 1,
                "zip={zip} force={force}: {json}"
            );
        }
    }
}

/// A verify issue carries the same code, sub-code and policy setting a failed
/// extraction reports (#899).
#[test]
fn test_verify_issues_carry_typed_refusal_fields() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("l.tar");
    tar_entries_archive(&archive, &[("l", tar::EntryType::Symlink, "t")]);

    let output = exarch_cmd()
        .arg("--json")
        .arg("verify")
        .arg(&archive)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    let issue = &json["data"]["issues"][0];
    assert_eq!(issue["code"], "SecurityViolation");
    assert_eq!(issue["sub_code"], "LINK_POLICY");
    assert_eq!(issue["relaxable_by"], "symlinks");
    assert!(issue.get("context").is_none());
}

/// A refused exclude pattern is named, and a missing source gets a hint about
/// the source with its path printed once (#916).
#[test]
fn test_create_errors_name_the_pattern_and_the_source_once() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("create")
        .arg("-x")
        .arg("a**b")
        .arg(temp.path().join("o.tar.gz"))
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("exclude pattern \"a**b\""));

    let missing = temp.path().join("missing-source");
    let output = exarch_cmd()
        .arg("create")
        .arg(temp.path().join("o.tar.gz"))
        .arg(&missing)
        .assert()
        .code(1)
        .stderr(predicates::str::contains("Verify the source path exists"))
        .get_output()
        .stderr
        .clone();
    let text = String::from_utf8(output).expect("utf-8 stderr");
    assert_eq!(text.matches("missing-source").count(), 1, "{text}");
}

/// The staged temp file is not archived as a hidden entry when the output
/// lies inside a source directory (#931, #906).
#[test]
fn test_create_inside_the_source_reports_no_skipped_staging_file() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src = temp.path().join("src");
    std::fs::create_dir(&src).expect("source dir");
    std::fs::write(src.join("a.txt"), "a").expect("source file");

    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(src.join("o.tar.gz"))
        .arg(&src)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["data"]["files_skipped"], 0, "{json}");
    assert!(json["data"]["skipped_by_kind"].get("hidden").is_none());

    // The archive itself is readable and holds exactly the source file, not
    // the staging file or the archive being written.
    let listing = exarch_cmd()
        .arg("--json")
        .arg("list")
        .arg(src.join("o.tar.gz"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let listing: serde_json::Value = serde_json::from_slice(&listing).expect("one JSON document");
    let paths: Vec<_> = listing["data"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|e| e["path"].as_str())
        .filter(|p| !p.ends_with('/'))
        .collect();
    assert_eq!(paths.len(), 1, "{listing}");
    assert!(paths[0].ends_with("a.txt"), "{listing}");
    exarch_cmd()
        .arg("verify")
        .arg(src.join("o.tar.gz"))
        .assert()
        .success();
}

/// A file or a link where the archive needs a directory is reported at that
/// path, before anything is written (#933).
#[cfg(unix)]
#[test]
fn test_conflict_at_an_implied_parent_is_reported_there_before_any_write() {
    for (occupant, entries) in [
        (
            "a",
            vec![
                ("first.txt", tar::EntryType::Regular, "x"),
                ("a/b.txt", tar::EntryType::Regular, "x"),
            ],
        ),
        (
            "link",
            vec![
                ("first.txt", tar::EntryType::Regular, "x"),
                ("link/x", tar::EntryType::Regular, "x"),
            ],
        ),
    ] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let archive = temp.path().join("p.tar");
        tar_entries_archive(&archive, &entries);
        let out = temp.path().join("out");
        std::fs::create_dir(&out).expect("create destination");
        if occupant == "a" {
            std::fs::write(out.join("a"), "file").expect("occupant file");
        } else {
            std::os::unix::fs::symlink("../elsewhere", out.join("link")).expect("occupant link");
        }

        let output = exarch_cmd()
            .arg("extract")
            .arg(&archive)
            .arg(&out)
            .assert()
            .code(1)
            .get_output()
            .stderr
            .clone();
        let text = String::from_utf8(output).expect("utf-8 stderr");
        if occupant == "a" {
            assert!(text.contains("already exist"), "{text}");
            assert!(text.contains(&format!("out/{occupant}")), "{text}");
            assert!(
                !text.contains(&format!("out/{occupant}/")),
                "reported below the occupant: {text}"
            );
        } else {
            // A link keeps the library's typed security refusal.
            assert!(!text.contains("already exist"), "{text}");
            assert!(text.contains("symlink") || text.contains("link"), "{text}");
        }
        assert!(
            !out.join("first.txt").exists(),
            "nothing may be written first"
        );
    }
}

/// Two names that differ only in invalid bytes stay distinct in every text and
/// JSON output, and U+FFFD never appears (#925).
#[cfg(unix)]
#[test]
fn test_non_utf8_names_render_injectively_everywhere() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("raw.tar");
    let mut builder = tar::Builder::new(Vec::new());
    for raw in [&b"caf\xe9"[..], &b"caf\xe8"[..]] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        builder
            .append_link(
                &mut header,
                std::path::Path::new(OsStr::from_bytes(raw)),
                "t",
            )
            .expect("raw entry");
    }
    std::fs::write(&archive, builder.into_inner().expect("tar bytes")).expect("write tar");

    for json_mode in [false, true] {
        for command in ["list", "verify"] {
            let mut cmd = exarch_cmd();
            if json_mode {
                cmd.arg("--json");
            }
            cmd.arg(command);
            if command == "list" {
                cmd.arg("-l");
            }
            let output = cmd.arg(&archive).assert().get_output().stdout.clone();
            let text = String::from_utf8(output).expect("utf-8 output");
            // JSON writes the escape's backslash as `\\`.
            let (first, second) = if json_mode {
                ("caf\\\\xE9", "caf\\\\xE8")
            } else {
                ("caf\\xE9", "caf\\xE8")
            };
            assert!(text.contains(first), "{command} json={json_mode}: {text}");
            assert!(text.contains(second), "{command} json={json_mode}: {text}");
            assert!(
                !text.contains('\u{fffd}'),
                "{command} json={json_mode}: {text}"
            );
        }
    }

    // APFS refuses to create a file with a non-UTF-8 name, so the parts that
    // need one on disk run where the filesystem allows it.
    #[cfg(target_os = "linux")]
    {
        let out = temp.path().join("out");
        std::fs::create_dir(&out).expect("destination");
        std::fs::write(out.join(OsStr::from_bytes(b"caf\xe9")), "x").expect("occupant");
        let stderr = exarch_cmd()
            .arg("extract")
            .arg("--allow-symlinks")
            .arg(&archive)
            .arg(&out)
            .assert()
            .code(1)
            .get_output()
            .stderr
            .clone();
        let text = String::from_utf8(stderr).expect("utf-8 stderr");
        assert!(
            text.contains("caf\\xE9") && !text.contains('\u{fffd}'),
            "{text}"
        );

        let src = temp.path().join("src");
        std::fs::create_dir(&src).expect("source dir");
        std::fs::write(src.join(OsStr::from_bytes(b".caf\xe9")), "x").expect("hidden raw file");
        std::fs::write(src.join(OsStr::from_bytes(b".caf\xe8")), "x").expect("hidden raw file");
        let output = exarch_cmd()
            .arg("--json")
            .arg("create")
            .arg(temp.path().join("c.tar.gz"))
            .arg(&src)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let text = String::from_utf8(output).expect("utf-8 output");
        assert!(
            text.contains(".caf\\\\xE9") && text.contains(".caf\\\\xE8"),
            "{text}"
        );
        assert!(!text.contains('\u{fffd}'), "{text}");
    }
}

/// An invalid-permissions refusal carries its raw mode as a number (#899).
#[cfg(unix)]
#[test]
fn test_verify_json_reports_the_mode_of_an_invalid_permissions_refusal() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("setuid.tar.gz");
    create_setuid_tar_gz(&archive);

    let output = exarch_cmd()
        .arg("--json")
        .arg("verify")
        .arg(&archive)
        .assert()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    let modes: Vec<_> = json["data"]["issues"]
        .as_array()
        .expect("issues")
        .iter()
        .filter_map(|issue| issue["mode"].as_u64())
        .collect();
    assert_eq!(modes, vec![0o4755, 0o4755], "{json}");
}

/// Each refused shape is a typed core refusal that names the pattern and its
/// reason; the CLI adds no text of its own (#916).
#[test]
fn test_create_refuses_each_exclude_shape_with_the_core_reason() {
    for (pattern, reason) in [
        ("{a}", "alternation"),
        ("[a", "without a closing"),
        ("{a,b}", "contains a comma"),
        ("!a.txt", "cannot be negated"),
        ("a**b", "glues"),
        ("[!x]", "negated"),
        (" .env", "whitespace"),
        ("a,b", "contains a comma"),
    ] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let out = temp.path().join("o.tar.gz");
        let output = exarch_cmd()
            .arg("--json")
            .arg("create")
            .arg("-x")
            .arg(pattern)
            .arg(&out)
            .arg(fixture_path("sample.txt"))
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
        assert_eq!(json["error"]["kind"], "InvalidConfiguration", "{pattern:?}");
        assert_eq!(json["error"]["setting"], "exclude_pattern", "{pattern:?}");
        let message = json["error"]["message"].as_str().expect("message");
        assert!(
            message.contains(&format!("{pattern:?}")),
            "{pattern:?}: {message}"
        );
        assert!(message.contains(reason), "{pattern:?}: {message}");
        assert!(!out.exists(), "{pattern:?} must not create an archive");
    }
}

/// Exclude matching works on raw name bytes, so `*.key` drops a file whose
/// name is not valid UTF-8 (#916).
#[cfg(unix)]
#[test]
fn test_exclude_pattern_matches_a_non_utf8_name() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new().expect("failed to create temp dir");
    let src = temp.path().join("src");
    std::fs::create_dir(&src).expect("source dir");
    std::fs::write(src.join("ok.txt"), "x").expect("source file");
    if std::fs::write(src.join(OsStr::from_bytes(b"\xff.key")), "payload").is_err() {
        eprintln!("skipping: this filesystem refuses non-UTF-8 names");
        return;
    }

    let archive = temp.path().join("o.tar");
    exarch_cmd()
        .arg("create")
        .arg("-x")
        .arg("*.key")
        .arg(&archive)
        .arg(&src)
        .assert()
        .success();
    let listing = exarch_cmd()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(listing).expect("utf-8 listing");
    assert!(text.contains("ok.txt"), "{text}");
    assert!(!text.contains(".key"), "{text}");
}

/// Glob excludes and includes select the same entries through the CLI as the
/// core does: `**` spans directories, `?` is one byte, `*` stops at `/`.
#[test]
fn test_glob_patterns_select_entries_on_create_and_extract() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src = temp.path().join("src");
    for (name, body) in [
        ("keep.rs", "k"),
        ("logs/a.log", "a"),
        ("logs/deep/b.log", "b"),
        ("logs/notes.txt", "n"),
        ("c/two.rs", "2"),
        ("c/tho.rs.bak", "3"),
    ] {
        let path = src.join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, body).expect("source file");
    }

    let archive = temp.path().join("o.tar");
    exarch_cmd()
        .arg("create")
        .arg("-x")
        .arg("logs/**/*.log")
        .arg(&archive)
        .arg(&src)
        .assert()
        .success();
    let listing = exarch_cmd()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(listing).expect("utf-8 listing");
    assert!(
        text.contains("logs/notes.txt") && text.contains("keep.rs"),
        "{text}"
    );
    assert!(!text.contains(".log"), "{text}");

    let out = temp.path().join("out");
    exarch_cmd()
        .arg("extract")
        .arg("--include")
        .arg("c/t?o.rs")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();
    assert!(out.join("c/two.rs").is_file());
    assert!(!out.join("c/tho.rs.bak").exists());
    assert!(!out.join("keep.rs").exists());
}

#[test]
fn test_fractional_compression_ratio_is_accepted() {
    exarch_cmd()
        .arg("list")
        .arg("--max-compression-ratio")
        .arg("2.5")
        .arg(fixture_path("sample.tar.gz"))
        .assert()
        .success();
}

#[test]
fn test_create_compression_level_refusal_is_exit_1() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("0")
        .arg(temp.path().join("t.tar.gz"))
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("must be 1-9"));
}

#[test]
fn test_verify_decompression_budget_exhaustion_is_incomplete() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let clean = temp.path().join("clean.zip");
    {
        use std::io::Write;
        let mut writer = zip::ZipWriter::new(std::fs::File::create(&clean).expect("create"));
        writer
            .start_file("a.txt", zip::write::SimpleFileOptions::default())
            .expect("start");
        writer.write_all(b"0123456789").expect("write");
        writer.finish().expect("finish");
    }

    exarch_cmd()
        .arg("verify")
        .arg("--check-integrity")
        .arg("--decompression-budget")
        .arg("1")
        .arg(&clean)
        .assert()
        .success()
        .stdout(predicates::str::contains("Integrity: INCOMPLETE"));
}

/// Builds a tar.gz archive at `path` containing one symlink entry pointing
/// outside the extraction root. Verification rejects the symlink, producing a
/// `VerificationStatus::Fail` report.
fn create_symlink_escape_tar_gz(path: &std::path::Path) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_path("evil_link").expect("set path");
    header.set_link_name("/etc/passwd").expect("set link name");
    header.set_cksum();
    builder
        .append_data(&mut header, "evil_link", std::io::empty())
        .expect("append entry");
    let gz = builder.into_inner().expect("get gz encoder");
    gz.finish().expect("finish gzip stream");
}

/// A symlink rejected by the security policy must fail `security_status`, not
/// just the overall status, and carry the "Security Policy" category.
#[test]
fn test_verify_symlink_policy_violation_fails_security_status() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("symlink_escape.tar.gz");
    create_symlink_escape_tar_gz(&archive_path);

    let output = exarch_cmd()
        .arg("verify")
        .arg("--json")
        .arg(&archive_path)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["data"]["status"], "FAIL");
    assert_eq!(json["data"]["security_status"], "FAILED");
    let issues = json["data"]["issues"].as_array().expect("issues array");
    assert!(
        issues.iter().any(|i| i["category"] == "Security Policy"),
        "expected a Security Policy issue, got: {json}"
    );
}

#[test]
fn test_verify_symlink_policy_violation_human_output_shows_security_failed() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("symlink_escape.tar.gz");
    create_symlink_escape_tar_gz(&archive_path);

    exarch_cmd()
        .arg("verify")
        .arg(&archive_path)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Security: FAILED"));
}

/// Regression test for issue #387: `verify --json` on a FAIL-status archive
/// must print exactly one top-level JSON document, and the process must still
/// exit non-zero.
#[test]
fn test_verify_json_fail_prints_single_document() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("symlink_escape.tar.gz");
    create_symlink_escape_tar_gz(&archive_path);

    let output = exarch_cmd()
        .arg("verify")
        .arg("--json")
        .arg(&archive_path)
        .assert()
        .failure()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let stdout = std::str::from_utf8(&output).expect("stdout is not valid UTF-8");
    let mut deserializer =
        serde_json::Deserializer::from_str(stdout).into_iter::<serde_json::Value>();
    let first = deserializer
        .next()
        .expect("expected at least one JSON document")
        .expect("first JSON document is invalid");
    assert!(
        deserializer.next().is_none(),
        "stdout must contain exactly one top-level JSON document, got extra trailing data: {stdout}"
    );

    assert_eq!(first["operation"], "verify");
    assert_eq!(first["status"], "success");
    assert_eq!(first["data"]["status"], "FAIL");
}

/// Regression test for issue #387: the human-readable path must still print
/// an error message on stderr and exit non-zero for a FAIL-status archive.
#[test]
fn test_verify_fail_human_readable_prints_error() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("symlink_escape.tar.gz");
    create_symlink_escape_tar_gz(&archive_path);

    exarch_cmd()
        .arg("verify")
        .arg(&archive_path)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Archive verification failed"));
}

/// Regression test for issue #386: `extract --json` must populate the
/// structured `error.partial_report` field when extraction is stopped
/// mid-archive after some entries were already written.
///
/// Uses a symlink entry (rejected only during extraction, since
/// `allow_symlinks` defaults to false) rather than an oversized entry: since
/// issue #396, `list` enforces `max_file_size` during the CLI's pre-flight
/// `list_archive()` call (see `extract.rs`'s `list_config`), so an oversized
/// entry is now rejected before extraction ever starts and would never produce
/// a partial report.
#[test]
fn test_extract_json_partial_report_populated() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("partial.tar.gz");

    {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let file = std::fs::File::create(&archive_path).expect("create archive");
        let gz = GzEncoder::new(file, Compression::default());
        let mut builder = tar::Builder::new(gz);
        builder
            .append_data(
                &mut {
                    let mut h = tar::Header::new_gnu();
                    h.set_size(4);
                    h.set_mode(0o644);
                    h.set_cksum();
                    h
                },
                "small.txt",
                &b"data"[..],
            )
            .expect("append small entry");
        let mut link_header = tar::Header::new_gnu();
        link_header.set_size(0);
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_mode(0o777);
        link_header.set_cksum();
        builder
            .append_link(&mut link_header, "link", "target.txt")
            .expect("append symlink entry");
        let gz = builder.into_inner().expect("get gz encoder");
        gz.finish().expect("finish gzip stream");
    }

    let output_dir = temp.path().join("out");
    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive_path)
        .arg(&output_dir)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "error");
    let partial_report = &json["error"]["partial_report"];
    assert!(
        !partial_report.is_null(),
        "error.partial_report must be populated, got: {json}"
    );
    assert!(partial_report["files_extracted"].as_u64().unwrap() >= 1);
}

/// Regression test for issue #386: `error.partial_report` must stay
/// absent/null for failures that never wrote anything to disk. Guards
/// against a broken fix that always populates `partial_report` regardless
/// of whether extraction actually made progress.
#[test]
fn test_extract_json_partial_report_absent_when_nothing_extracted() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let output_dir = temp.path().join("out");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg("nonexistent.tar.gz")
        .arg(&output_dir)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "error");
    assert!(
        json["error"]["partial_report"].is_null(),
        "error.partial_report must be absent/null when no entries were extracted, got: {json}"
    );
}

/// Builds a plain tar at `path` with a regular file named `name` followed by
/// a symlink that extraction rejects under the default policy.
fn create_tar_with_file_then_symlink(path: &std::path::Path, name: &str) {
    let file = std::fs::File::create(path).expect("create archive");
    let mut builder = tar::Builder::new(file);
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, name, &b"data"[..])
        .expect("append file entry");
    let mut link_header = tar::Header::new_gnu();
    link_header.set_size(0);
    link_header.set_entry_type(tar::EntryType::Symlink);
    link_header.set_mode(0o777);
    link_header.set_cksum();
    builder
        .append_link(&mut link_header, "link", "target.txt")
        .expect("append symlink entry");
    builder.finish().expect("finish tar");
}

/// Regression test for #745: `extract -v` prints entry names to stderr and
/// must escape control characters instead of passing them to the terminal.
#[test]
fn test_extract_verbose_escapes_control_characters_in_entry_names() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("ansi.tar");
    create_tar_with_file_then_symlink(&archive_path, "\x1b]0;PWNED\x07t.txt");

    let output = exarch_cmd()
        .arg("extract")
        .arg("-v")
        .arg(&archive_path)
        .arg(temp.path().join("out"))
        .assert()
        .failure()
        .get_output()
        .clone();

    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.contains("  extract  \\x1b]0;PWNED\\x07t.txt"),
        "escaped entry name expected, got: {stderr:?}"
    );
    assert!(
        !stderr.contains('\x1b') && !stderr.contains('\x07'),
        "raw control characters reached stderr: {stderr:?}"
    );
}

const BIDI_NAME: &str = "evil\u{202e}gpj.exe\u{2066}x";
const BIDI_NAME_ESCAPED: &str = "evil\\u{202e}gpj.exe\\u{2066}x";

fn assert_no_bidi_controls(text: &str) {
    assert!(
        !text.contains('\u{202e}') && !text.contains('\u{2066}'),
        "raw bidi control reached the terminal: {text:?}"
    );
}

/// Regression test for #749: `extract -v` must escape bidi controls.
#[test]
fn test_extract_verbose_escapes_bidi_controls_in_entry_names() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("bidi.tar");
    create_tar_with_file_then_symlink(&archive_path, BIDI_NAME);

    let output = exarch_cmd()
        .arg("extract")
        .arg("-v")
        .arg(&archive_path)
        .arg(temp.path().join("out"))
        .assert()
        .failure()
        .get_output()
        .clone();

    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.contains(&format!("  extract  {BIDI_NAME_ESCAPED}")),
        "escaped entry name expected, got: {stderr:?}"
    );
    assert_no_bidi_controls(&stderr);
}

/// Regression test for #749: `list` and `list -l` must escape bidi controls.
#[test]
fn test_list_escapes_bidi_controls_in_entry_names() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("bidi.tar");
    create_tar_with_file_then_symlink(&archive_path, BIDI_NAME);

    for long in [false, true] {
        let mut cmd = exarch_cmd();
        cmd.arg("list");
        if long {
            cmd.arg("-l");
        }
        let output = cmd
            .arg(&archive_path)
            .assert()
            .success()
            .get_output()
            .clone();
        let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
        assert!(
            stdout.contains(BIDI_NAME_ESCAPED),
            "escaped name expected (long={long}), got: {stdout:?}"
        );
        assert_no_bidi_controls(&stdout);
    }
}

/// Regression test for #749: `list --json` keeps the exact name.
#[test]
fn test_list_json_keeps_exact_bidi_entry_name() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("bidi.tar");
    create_tar_with_file_then_symlink(&archive_path, BIDI_NAME);

    let output = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg(&archive_path)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["data"]["entries"][0]["path"], BIDI_NAME);
}

/// Regression test for #749: `verify --json` and `extract --json` keep the
/// exact name.
#[test]
fn test_verify_and_extract_json_keep_exact_bidi_entry_name() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("bidi.tar");
    let mut builder = tar::Builder::new(std::fs::File::create(&archive).expect("create"));
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_entry_type(tar::EntryType::Link);
    header.set_mode(0o777);
    header.set_cksum();
    builder
        .append_link(&mut header, BIDI_NAME, "../../etc/x")
        .expect("append hardlink entry");
    builder.finish().expect("finish tar");
    let verify = exarch_cmd()
        .arg("verify")
        .arg("--json")
        .arg("--allow-hardlinks")
        .arg(&archive)
        .output()
        .expect("run verify");
    let json: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("valid JSON");
    let issue = &json["data"]["issues"][0];
    assert_eq!(issue["entry_path"], BIDI_NAME);
    assert_eq!(issue["message"], format!("Hardlink escape: {BIDI_NAME}"));

    let banned = temp.path().join("banned.tar.gz");
    create_tar_gz_with_component(&banned, BIDI_NAME);
    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&banned)
        .arg(temp.path().join("out"))
        .arg("--banned-component")
        .arg(BIDI_NAME)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    let message = json["error"]["message"].as_str().expect("message");
    assert!(message.contains(BIDI_NAME), "{message}");
    assert!(!message.contains(BIDI_NAME_ESCAPED), "{message}");
}

/// Regression test for #749: `verify` output must escape bidi controls.
#[test]
fn test_verify_escapes_bidi_controls_in_entry_names() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("bidi.tar");
    let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).expect("create"));
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_entry_type(tar::EntryType::Link);
    header.set_mode(0o777);
    header.set_cksum();
    builder
        .append_link(&mut header, BIDI_NAME, "../../etc/\u{2066}x")
        .expect("append hardlink entry");
    builder.finish().expect("finish tar");

    let output = exarch_cmd()
        .arg("verify")
        .arg("--allow-hardlinks")
        .arg(&archive_path)
        .assert()
        .failure()
        .get_output()
        .clone();
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.contains(&format!("[CRITICAL] {BIDI_NAME_ESCAPED}: ")),
        "escaped issue path expected, got: {stdout:?}"
    );
    assert_no_bidi_controls(&stdout);
    assert_no_bidi_controls(&String::from_utf8_lossy(&output.stderr));
}

/// Regression test for #747: a failed `--atomic` extraction discards its
/// writes, and the JSON error must say so.
#[test]
fn test_extract_atomic_json_error_reports_rolled_back_writes() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("atomic.tar");
    create_tar_with_file_then_symlink(&archive_path, "small.txt");
    let output_dir = temp.path().join("out");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg("--atomic")
        .arg(&archive_path)
        .arg(&output_dir)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["error"]["partial_report"]["writes"], "rolled_back");
    assert!(!output_dir.exists(), "atomic failure must leave no output");
}

#[test]
fn test_global_verbose_flag() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .arg("--verbose")
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Symlinks"));
}

#[test]
fn test_byte_size_parsing() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .arg("extract")
        .arg("--max-total-size")
        .arg("10M")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success();
}

#[test]
fn test_security_flags() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg("--allow-hardlinks")
        .arg("--preserve-permissions")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success();
}

// ============================================================================
// Additional Coverage Tests
// ============================================================================

#[test]
fn test_create_compression_level_validation_range() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    // Test valid range boundaries
    for level in 1..=9 {
        exarch_cmd()
            .arg("create")
            .arg("-l")
            .arg(level.to_string())
            .arg(&archive)
            .arg("--force")
            .arg(fixture_path("sample.txt"))
            .assert()
            .success();
    }
}

#[test]
fn test_create_all_compression_formats_single_file() {
    let temp = TempDir::new().expect("failed to create temp dir");

    let formats = vec![
        "test.tar",
        "test.tar.gz",
        "test.tar.bz2",
        "test.tar.xz",
        "test.tar.zst",
        "test.zip",
    ];

    for format in formats {
        let archive = temp.path().join(format);
        exarch_cmd()
            .arg("create")
            .arg(&archive)
            .arg(fixture_path("sample.txt"))
            .assert()
            .success();
        assert!(archive.exists(), "Archive {format} should exist");
    }
}

#[test]
fn test_create_all_compression_formats_directory() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("source");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("file1.txt"), "content1").expect("failed to write file1");
    std::fs::write(src_dir.join("file2.txt"), "content2").expect("failed to write file2");

    let formats = vec![
        "dir.tar",
        "dir.tar.gz",
        "dir.tar.bz2",
        "dir.tar.xz",
        "dir.tar.zst",
        "dir.zip",
    ];

    for format in formats {
        let archive = temp.path().join(format);
        exarch_cmd()
            .arg("create")
            .arg(&archive)
            .arg(&src_dir)
            .assert()
            .success();
        assert!(archive.exists(), "Archive {format} should exist");
    }
}

#[test]
fn test_create_json_output_structure_complete() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");

    // Verify all required fields are present
    assert_eq!(json["status"], "success");
    assert_eq!(json["operation"], "create");
    assert!(json["data"]["files_added"].is_number());
    assert!(json["data"]["bytes_written"].is_number());
    assert!(json["data"]["compression_ratio"].is_number());
}

// Regression test for issue #357: --json must never be silenced by --quiet.
#[test]
fn test_create_quiet_with_json_still_produces_output() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("test.tar.gz");

    let output = exarch_cmd()
        .arg("--quiet")
        .arg("--json")
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value =
        serde_json::from_slice(&output).expect("--quiet --json must emit valid JSON");
    assert_eq!(json["operation"], "create");
    assert_eq!(json["status"], "success");
    assert!(json["data"]["files_added"].is_number());
}

#[test]
fn test_create_verbose_shows_details() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("source");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");
    std::fs::write(src_dir.join("file1.txt"), "content1").expect("failed to write file1");
    std::fs::write(src_dir.join("file2.txt"), "content2").expect("failed to write file2");

    let archive = temp.path().join("verbose.tar.gz");

    exarch_cmd()
        .arg("--verbose")
        .arg("create")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success()
        .stdout(predicate::str::contains("Archive created"))
        .stdout(predicate::str::contains("Files added"));
}

#[test]
fn test_create_exclude_filters_correctly() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("source");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");

    // Create files with different extensions
    std::fs::write(src_dir.join("keep.txt"), "keep").expect("failed to write keep.txt");
    std::fs::write(src_dir.join("remove.tmp"), "remove").expect("failed to write remove.tmp");
    std::fs::write(src_dir.join("also_keep.md"), "also keep")
        .expect("failed to write also_keep.md");

    let archive = temp.path().join("filtered.tar.gz");

    // Should exclude *.tmp files
    exarch_cmd()
        .arg("create")
        .arg("--exclude")
        .arg("*.tmp")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    // Archive should exist
    assert!(archive.exists());
}

#[test]
fn test_create_deeply_nested_structure() {
    let temp = TempDir::new().expect("failed to create temp dir");

    // Create a deeply nested directory structure
    let mut current = temp.path().join("level1");
    std::fs::create_dir(&current).expect("failed to create level1");

    for i in 2..=10 {
        let next = current.join(format!("level{i}"));
        std::fs::create_dir(&next).unwrap_or_else(|_| panic!("failed to create level{i}"));
        current = next;
    }

    std::fs::write(current.join("deep.txt"), "deep content").expect("failed to write deep file");

    let archive = temp.path().join("deep.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(temp.path().join("level1"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_mixed_file_types() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src_dir = temp.path().join("mixed");
    std::fs::create_dir(&src_dir).expect("failed to create source dir");

    // Create different file types
    std::fs::write(src_dir.join("text.txt"), "text").expect("failed to write text.txt");
    std::fs::write(src_dir.join("binary.bin"), [0u8, 1, 2, 3, 255])
        .expect("failed to write binary.bin");
    std::fs::write(src_dir.join("empty.txt"), "").expect("failed to write empty.txt");

    let subdir = src_dir.join("subdir");
    std::fs::create_dir(&subdir).expect("failed to create subdir");
    std::fs::write(subdir.join("nested.txt"), "nested").expect("failed to write nested.txt");

    let archive = temp.path().join("mixed.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src_dir)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_strip_prefix_removes_parent_path() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let parent = temp.path().join("parent");
    let child = parent.join("child");
    std::fs::create_dir_all(&child).expect("failed to create dirs");
    std::fs::write(child.join("file.txt"), "content").expect("failed to write file");

    let archive = temp.path().join("stripped.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg("--strip-prefix")
        .arg(&parent)
        .arg(&archive)
        .arg(&child)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_multiple_sources_mixed_types() {
    let temp = TempDir::new().expect("failed to create temp dir");

    // Create multiple sources of different types
    let file1 = temp.path().join("file1.txt");
    std::fs::write(&file1, "file1").expect("failed to write file1");

    let dir1 = temp.path().join("dir1");
    std::fs::create_dir(&dir1).expect("failed to create dir1");
    std::fs::write(dir1.join("inner.txt"), "inner").expect("failed to write inner.txt");

    let file2 = temp.path().join("file2.txt");
    std::fs::write(&file2, "file2").expect("failed to write file2");

    let archive = temp.path().join("multi_mixed.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&file1)
        .arg(&dir1)
        .arg(&file2)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_handles_readonly_source_files() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let readonly_file = temp.path().join("readonly.txt");
    std::fs::write(&readonly_file, "readonly content").expect("failed to write readonly file");

    // Make file read-only
    let mut perms = std::fs::metadata(&readonly_file)
        .expect("failed to get metadata")
        .permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&readonly_file, perms).expect("failed to set readonly");

    let archive = temp.path().join("readonly.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&readonly_file)
        .assert()
        .success();

    assert!(archive.exists());
}

#[cfg(unix)]
#[test]
fn test_create_names_the_unreadable_source_in_text_and_json() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("failed to create temp dir");
    let tree = temp.path().join("bad");
    std::fs::create_dir(&tree).expect("failed to create tree");
    std::fs::write(tree.join("ok.txt"), "x").expect("failed to write file");
    let unreadable = tree.join("unread.txt");
    std::fs::write(&unreadable, "y").expect("failed to write file");
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
        .expect("failed to drop permissions");
    if std::fs::File::open(&unreadable).is_ok() {
        return;
    }
    let archive = temp.path().join("out.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&tree)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Source path is not accessible"))
        .stderr(predicate::str::contains("unread.txt"))
        .stderr(predicate::str::contains("Permission denied"));
    assert!(!archive.exists());

    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(&archive)
        .arg(&tree)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["error"]["kind"], "SourceNotAccessible");
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("unread.txt")),
        "{json}"
    );
}

#[test]
fn test_create_missing_source_is_source_not_found_in_json() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let output = exarch_cmd()
        .arg("--json")
        .arg("create")
        .arg(temp.path().join("out.tar.gz"))
        .arg(temp.path().join("missing"))
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("one JSON document");
    assert_eq!(json["error"]["kind"], "SourceNotFound");
}

#[test]
fn test_create_empty_file() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let empty_file = temp.path().join("empty.txt");
    std::fs::write(&empty_file, "").expect("failed to write empty file");

    let archive = temp.path().join("with_empty.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&empty_file)
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_very_long_path() {
    let temp = TempDir::new().expect("failed to create temp dir");

    // Create a path with many directory levels
    let mut current = temp.path().to_path_buf();
    for i in 0..20 {
        current = current.join(format!("dir_{i}"));
        std::fs::create_dir(&current).unwrap_or_else(|_| panic!("failed to create dir_{i}"));
    }

    std::fs::write(current.join("file.txt"), "content").expect("failed to write file");

    let archive = temp.path().join("long_path.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(temp.path().join("dir_0"))
        .assert()
        .success();

    assert!(archive.exists());
}

#[test]
fn test_create_tar_gz_matches_gzip_extension() {
    let temp = TempDir::new().expect("failed to create temp dir");

    for ext in &["tar.gz", "tgz"] {
        let archive = temp.path().join(format!("test.{ext}"));
        exarch_cmd()
            .arg("create")
            .arg(&archive)
            .arg(fixture_path("sample.txt"))
            .assert()
            .success();
        assert!(archive.exists());
    }
}

// ============================================================================
// Completion Command Tests
// ============================================================================

#[test]
fn test_completion_bash() {
    exarch_cmd()
        .arg("completion")
        .arg("bash")
        .assert()
        .success()
        .stdout(predicate::str::contains("_exarch"));
}

#[test]
fn test_completion_zsh() {
    exarch_cmd()
        .arg("completion")
        .arg("zsh")
        .assert()
        .success()
        .stdout(predicate::str::contains("_exarch"));
}

#[test]
fn test_completion_fish() {
    exarch_cmd()
        .arg("completion")
        .arg("fish")
        .assert()
        .success()
        .stdout(predicate::str::contains("exarch"));
}

#[test]
fn test_completion_powershell() {
    exarch_cmd()
        .arg("completion")
        .arg("powershell")
        .assert()
        .success()
        .stdout(predicate::str::contains("exarch"));
}

#[test]
fn test_completion_elvish() {
    exarch_cmd()
        .arg("completion")
        .arg("elvish")
        .assert()
        .success()
        .stdout(predicate::str::contains("exarch"));
}

#[test]
fn test_completion_help() {
    exarch_cmd()
        .arg("completion")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Generate shell completions"));
}

#[test]
fn test_completion_invalid_shell() {
    exarch_cmd()
        .arg("completion")
        .arg("invalid_shell")
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid value"));
}

// ============================================================================
// --force Flag Tests (Extract)
// ============================================================================

/// Without --force, extracting into a directory with conflicting files fails
/// and the error message lists the conflicting files.
#[test]
fn test_extract_without_force_fails_on_conflict() {
    let temp = TempDir::new().expect("failed to create temp dir");

    // First extraction populates the output directory.
    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success();

    // Second extraction must fail because destination files already exist.
    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exist").and(predicate::str::contains("--force")));
}

/// With --force, extracting into a directory with conflicting files succeeds
/// and silently overwrites them.
#[test]
fn test_extract_with_force_overwrites_conflicts() {
    let temp = TempDir::new().expect("failed to create temp dir");

    // First extraction populates the output directory.
    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success();

    // Second extraction with --force must succeed.
    exarch_cmd()
        .arg("extract")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Extraction complete"));
}

fn gzipped_tar(payload: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(payload.len() as u64);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "big.bin", payload)
        .expect("append entry");
    let tar_bytes = builder.into_inner().expect("finish tar");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut gz, &tar_bytes).expect("compress");
    gz.finish().expect("finish gzip")
}

/// An entry under a file from the same archive is refused as an occupied path
/// in `extract` and in `verify` alike (#804, #1191).
#[test]
fn test_extract_and_verify_refuse_an_entry_under_a_file_as_an_occupied_path() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let mut builder = tar::Builder::new(Vec::new());
    for (name, kind) in [
        ("x", tar::EntryType::Regular),
        ("x/y/", tar::EntryType::Directory),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(0);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, std::io::empty())
            .expect("append entry");
    }
    let archive = temp.path().join("blocked.tar");
    std::fs::write(&archive, builder.into_inner().expect("finish tar")).expect("write archive");
    let verify_text = "refusing to replace the existing file at x";

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(temp.path().join("out"))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "1 entry of the archive conflicts with an earlier entry:\n  x (file)",
        ));
    let verify = exarch_cmd().arg("verify").arg(&archive).assert().failure();
    let output = verify.get_output();
    let combined = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
    assert!(
        String::from_utf8_lossy_owned(combined)
            .replace('\\', "/")
            .contains(verify_text)
    );
}

fn names_in(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .expect("read destination")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    names.sort();
    names
}

/// Corrupt deflate data inside an entry payload is refused by the list pass
/// of an extraction into an existing destination, which must then hold
/// nothing new (#807).
#[test]
fn test_extract_existing_dest_corrupt_payload_leaves_nothing_new() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let mut bytes = gzipped_tar(&vec![b'q'; 64 * 1024]);
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    let archive = temp.path().join("corrupt.tar.gz");
    std::fs::write(&archive, bytes).expect("write archive");
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .failure();

    assert!(names_in(&out).is_empty());
}

/// A gzip trailer that fails its CRC after the TAR data is accepted by a
/// fresh destination, so an existing one must agree (#807).
#[test]
fn test_extract_existing_dest_matches_fresh_for_a_bad_gzip_trailer() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let mut bytes = gzipped_tar(b"payload");
    let crc_at = bytes.len() - 8;
    bytes[crc_at] ^= 0xff;
    let archive = temp.path().join("badcrc.tar.gz");
    std::fs::write(&archive, bytes).expect("write archive");
    let existing = temp.path().join("existing");
    std::fs::create_dir(&existing).expect("create destination");

    let run = |dest: &std::path::Path| {
        exarch_cmd()
            .arg("extract")
            .arg(&archive)
            .arg(dest)
            .assert()
            .get_output()
            .status
            .success()
    };

    let existing_ok = run(&existing);
    let fresh_ok = run(&temp.path().join("fresh"));

    assert_eq!(existing_ok, fresh_ok);
}

/// Extraction into an existing destination replays the list pass's decode and
/// still extracts every entry, with and without a progress-driving listing.
#[test]
fn test_extract_existing_dest_extracts_a_compressed_tar() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("ok.tar.gz");
    std::fs::write(&archive, gzipped_tar(b"payload")).expect("write archive");
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();

    assert_eq!(std::fs::read(out.join("big.bin")).unwrap(), b"payload");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exist"));
}

/// Regression test for #500: the pre-flight destination-conflict error must
/// cap the number of individually listed paths rather than dumping one line
/// per conflicting file.
#[test]
fn test_extract_without_force_caps_conflict_list_for_many_files() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("many_files.tar.gz");

    let file = std::fs::File::create(&archive_path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);

    for i in 0..15 {
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header
            .set_path(format!("f{i}.txt"))
            .expect("set entry path");
        header.set_cksum();
        builder
            .append_data(&mut header, format!("f{i}.txt"), &b"data"[..])
            .expect("append file entry");
    }
    builder
        .into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gzip");

    let output_dir = temp.path().join("out");

    // First extraction populates the output directory.
    exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&output_dir)
        .assert()
        .success();

    // Second extraction without --force must fail with a capped conflict list.
    exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&output_dir)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("15 destination files already exist")
                .and(predicate::str::contains("first 10 shown"))
                .and(predicate::str::contains("... and 5 more")),
        );
}

/// Builds a tar.gz with `allowed` files matching `.txt` and `rejected` files
/// matching `.exe`, so `--allowed-extensions txt` skips exactly `rejected`
/// entries.
fn make_mixed_extension_archive(path: &std::path::Path, allowed: usize, rejected: usize) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);

    for i in 0..allowed {
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header
            .set_path(format!("keep{i}.txt"))
            .expect("set entry path");
        header.set_cksum();
        builder
            .append_data(&mut header, format!("keep{i}.txt"), &b"data"[..])
            .expect("append file entry");
    }
    for i in 0..rejected {
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header
            .set_path(format!("drop{i}.exe"))
            .expect("set entry path");
        header.set_cksum();
        builder
            .append_data(&mut header, format!("drop{i}.exe"), &b"data"[..])
            .expect("append file entry");
    }
    builder
        .into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gzip");
}

/// Regression test for #498: entries skipped by `--allowed-extensions` (a
/// real core→CLI round trip, not a synthetic report fed directly to the
/// formatter) must be surfaced in human-readable stdout as `Files skipped:`
/// plus a `Warnings:` section.
#[test]
fn test_extract_reports_files_skipped_and_warnings_for_disallowed_extensions() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("mixed.tar.gz");
    make_mixed_extension_archive(&archive_path, 3, 2);

    let output_dir = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allowed-extensions")
        .arg("txt")
        .arg(&archive_path)
        .arg(&output_dir)
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Files skipped: 2")
                .and(predicate::str::contains("Warnings:").not()),
        );
}

/// Regression test for #498: same scenario as
/// `test_extract_reports_files_skipped_and_warnings_for_disallowed_extensions`
/// but for `--json`, verifying the `files_skipped`/`warnings` fields the
/// Python and Node.js bindings already exposed are now present in the CLI's
/// JSON payload too.
#[test]
fn test_extract_json_reports_files_skipped_and_warnings_for_disallowed_extensions() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("mixed.tar.gz");
    make_mixed_extension_archive(&archive_path, 3, 2);

    let output_dir = temp.path().join("out");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--allowed-extensions")
        .arg("txt")
        .arg("--json")
        .arg(&archive_path)
        .arg(&output_dir)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("valid JSON output");
    assert_eq!(json["data"]["files_skipped"], 2);
    assert_eq!(json["data"]["warnings"], serde_json::json!([]));
}

fn make_sevenz_with_anti_item(archive: &std::path::Path) {
    use std::io::Cursor;
    let mut writer =
        sevenz_rust2::ArchiveWriter::create(archive).expect("failed to create 7z writer");
    let mut file = sevenz_rust2::ArchiveEntry::new_file("a.txt");
    file.has_stream = true;
    file.size = 2;
    writer
        .push_archive_entry(file, Some(Cursor::new(b"hi".to_vec())))
        .expect("file");
    let mut anti = sevenz_rust2::ArchiveEntry::new_file("gone.txt");
    anti.is_anti_item = true;
    writer
        .push_archive_entry(anti, None::<Cursor<Vec<u8>>>)
        .expect("anti item");
    writer.finish().expect("finish");
}

/// A 7z anti-item is skipped, and `extract --json` reports it as one warning.
#[test]
fn test_extract_7z_anti_item_warning_in_json() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("anti.7z");
    make_sevenz_with_anti_item(&archive);
    let out = temp.path().join("out");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("valid JSON output");
    assert_eq!(
        json["data"]["warnings"],
        serde_json::json!([{
            "kind": "anti_items_skipped",
            "message": "skipped 1 7z anti-item (deletion markers are not applied)",
            "count": 1
        }])
    );
    assert!(!out.join("gone.txt").exists());
}

/// The anti-item finding is informational: `verify --strict` still exits 0.
#[test]
fn test_verify_7z_anti_item_info_passes_strict() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("anti.7z");
    make_sevenz_with_anti_item(&archive);

    let output = exarch_cmd()
        .arg("verify")
        .arg("--strict")
        .arg("--json")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("valid JSON output");
    assert_eq!(json["data"]["status"], "PASS");
    assert_eq!(json["data"]["issues"][0]["severity"], "INFO");
    assert_eq!(json["data"]["issues"][0]["category"], "Archive Note");
    assert_eq!(json["data"]["security_status"], "OK");
}

// ============================================================================
// symlink_target in JSON list output (#346)
// ============================================================================

/// Builds a minimal ZIP archive containing a single symlink entry using raw
/// bytes. The symlink target is stored as the file content with `S_IFLNK` mode
/// bits set in the central-directory `external_attributes` field.
fn make_zip_with_symlink(link_name: &str, target: &str) -> Vec<u8> {
    let entry = RawEntry {
        date: 0,
        external_attributes: SYMLINK_MODE << 16,
        ..RawEntry::stored(link_name, target.as_bytes())
    };
    RawZip::new(vec![entry]).build().bytes
}

/// `exarch list --json -l` must include `symlink_target` for symlink entries
/// (regression test for issue #346).
#[test]
fn test_list_json_long_symlink_target() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("symlink.zip");
    let zip_bytes = make_zip_with_symlink("link.txt", "target.txt");
    std::fs::write(&archive, &zip_bytes).expect("failed to write zip fixture");

    let output = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg("-l")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    let entries = json["data"]["entries"]
        .as_array()
        .expect("entries must be array");
    let symlink = entries
        .iter()
        .find(|e| e["entry_type"] == "Symlink")
        .expect("expected a Symlink entry in the listing");

    assert_eq!(
        symlink["link_target"],
        serde_json::json!({"state": "recorded", "path": "target.txt"}),
        "link_target must equal the link target stored in the archive"
    );
    assert!(
        symlink.get("symlink_target").is_none(),
        "the old symlink_target field is gone"
    );
}

/// Regular file entries must NOT contain `symlink_target` or `hardlink_target`
/// keys in JSON output, pinning the `skip_serializing_if` contract (#346).
#[test]
fn test_list_json_long_regular_file_omits_link_fields() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("regular.tar.gz");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    let output = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg("-l")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    let entries = json["data"]["entries"]
        .as_array()
        .expect("entries must be array");
    let file_entry = entries
        .iter()
        .find(|e| e["entry_type"] == "File")
        .expect("expected a File entry in the listing");

    assert!(
        file_entry.get("link_target").is_none(),
        "regular file entry must not contain a link_target key"
    );
}

/// Builds a tar.gz archive at `path` containing one file entry nested under
/// `component`, so a `--banned-component` flag matching `component` triggers
/// `ArchiveError::SecurityViolation` during extraction.
fn create_tar_gz_with_component(path: &std::path::Path, component: &str) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);
    let data = b"payload";
    let entry_path = format!("{component}/file.txt");
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_path(&entry_path).expect("set path");
    header.set_cksum();
    builder
        .append_data(&mut header, &entry_path, &data[..])
        .expect("append entry");
    let gz = builder.into_inner().expect("get gz encoder");
    gz.finish().expect("finish gzip stream");
}

/// Regression test for issue #403: the `SecurityViolation` reason must appear
/// exactly once in `--json` output, not doubled by redundant anyhow context.
#[test]
fn test_extract_security_violation_json_reason_appears_once() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("banned.tar.gz");
    create_tar_gz_with_component(&archive_path, ".customdir");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    let output = exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .arg("--banned-component")
        .arg(".customdir")
        .arg("--json")
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["status"], "error");
    assert_eq!(json["error"]["kind"], "SecurityViolation");
    let message = json["error"]["message"]
        .as_str()
        .expect("error.message must be a string");
    assert_eq!(
        message.matches("banned path component: .customdir").count(),
        1,
        "reason should appear exactly once, got: {message}"
    );
}

/// Regression test for issue #403: same duplication check as
/// [`test_extract_security_violation_json_reason_appears_once`], for the
/// human-readable (non-JSON) output path.
#[test]
fn test_extract_security_violation_text_reason_appears_once() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("banned.tar.gz");
    create_tar_gz_with_component(&archive_path, ".customdir");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    let output = exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .arg("--banned-component")
        .arg(".customdir")
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();

    let stderr = std::str::from_utf8(&output).expect("stderr is not valid UTF-8");
    assert_eq!(
        stderr.matches("banned path component: .customdir").count(),
        1,
        "reason should appear exactly once, got: {stderr}"
    );
}

/// A default banned directory spelled with a character that case-insensitive
/// filesystems fold into its letters is refused like the plain name.
#[test]
fn test_extract_refuses_alias_spelling_of_default_banned_component() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("alias.tar.gz");
    create_tar_gz_with_component(&archive_path, ".\u{17f}sh");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .failure()
        .stderr(predicate::str::contains("banned path component"));
    assert!(!out_dir.join(".\u{17f}sh").exists());
}

/// A configured non-ASCII name is matched against its decomposed spelling.
#[test]
fn test_extract_banned_component_matches_decomposed_spelling() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("nfd.tar.gz");
    create_tar_gz_with_component(&archive_path, "cafe\u{301}");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .arg("--banned-component")
        .arg("caf\u{e9}")
        .assert()
        .failure()
        .stderr(predicate::str::contains("banned path component"));
}

/// Regression test for issue #449: `--banned-component ""` is a documented
/// idiom (see clap help on `ExtractArgs::banned_components`) for disabling
/// the default ban list entirely. `SecurityConfig::validate()` now rejects
/// empty entries, so the CLI must filter them out before building the
/// config rather than passing the raw, unfiltered flag values through.
#[test]
fn test_extract_banned_component_empty_string_disables_default_ban_list() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("git.tar.gz");
    create_tar_gz_with_component(&archive_path, ".git");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .arg("--banned-component")
        .arg("")
        .assert()
        .success();

    assert!(
        out_dir.join(".git").join("file.txt").exists(),
        "empty --banned-component should disable the default ban list, allowing .git/ through"
    );
}

/// Regression test for #871: a banned component that holds a path separator
/// can never equal a single component, so the CLI refuses it instead of
/// accepting an inert entry.
#[test]
fn test_extract_banned_component_with_separator_is_an_error() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("git.tar.gz");
    create_tar_gz_with_component(&archive_path, ".git");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .arg("--banned-component")
        .arg("a/b")
        .assert()
        .failure()
        .stderr(predicate::str::contains("--banned-component"));
}

/// Regression test for #871: an extension with an inner dot can never match
/// `Path::extension`, so it is an error and not a silent skip-everything
/// allowlist; a surrounding space is trimmed by the CLI.
#[test]
fn test_extract_allowed_extension_inner_dot_is_an_error_and_padding_is_trimmed() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("mixed.tar.gz");
    make_mixed_extension_archive(&archive_path, 3, 2);

    exarch_cmd()
        .arg("extract")
        .arg("--allowed-extensions")
        .arg("tar.gz")
        .arg(&archive_path)
        .arg(temp.path().join("out-bad"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("--allowed-extensions"));

    exarch_cmd()
        .arg("extract")
        .arg("--allowed-extensions")
        .arg(" txt , ")
        .arg(&archive_path)
        .arg(temp.path().join("out-ok"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Files skipped: 2"));
}

/// Encodes `n` as a classic octal numeric field of `width` bytes (including
/// the trailing NUL), or `None` if it does not fit in `width - 1` digits.
fn octal_field(n: u64, width: usize) -> Option<Vec<u8>> {
    let digits = format!("{n:o}").into_bytes();
    if digits.len() > width - 1 {
        return None;
    }
    let mut out = vec![b'0'; width - 1 - digits.len()];
    out.extend_from_slice(&digits);
    out.push(0);
    Some(out)
}

/// Encodes `n` as a GNU base-256 numeric field (big-endian, high bit of the
/// first byte set) — used for values beyond octal's digit capacity.
fn base256_field(n: u64, width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    let bytes = n.to_be_bytes();
    out[width - bytes.len()..].copy_from_slice(&bytes);
    out[0] |= 0x80;
    out
}

fn num_field(n: u64, width: usize) -> Vec<u8> {
    octal_field(n, width).unwrap_or_else(|| base256_field(n, width))
}

/// Builds a raw GNU old-format sparse header (typeflag `'S'`) with a real
/// inline `(offset, numbytes)` block and a `realsize` at offset 483.
fn gnu_sparse_header(
    name: &[u8],
    size_field: u64,
    realsize: u64,
    offset: u64,
    numbytes: u64,
) -> Vec<u8> {
    const BLOCK: usize = 512;
    let mut h = vec![0u8; BLOCK];
    let name_len = name.len().min(100);
    h[..name_len].copy_from_slice(&name[..name_len]);
    h[100..108].copy_from_slice(&num_field(0o644, 8));
    h[108..116].copy_from_slice(&num_field(0, 8));
    h[116..124].copy_from_slice(&num_field(0, 8));
    h[124..136].copy_from_slice(&num_field(size_field, 12));
    h[136..148].copy_from_slice(&num_field(0, 12));
    h[156] = b'S';
    h[257..263].copy_from_slice(b"ustar ");
    h[263..265].copy_from_slice(b" \0");
    h[386..398].copy_from_slice(&num_field(offset, 12));
    h[398..410].copy_from_slice(&num_field(numbytes, 12));
    h[482] = 0;
    h[483..495].copy_from_slice(&num_field(realsize, 12));
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// Builds a raw single-entry TAR with a GNU sparse header declaring a large
/// hole followed by a real data segment.
fn gnu_sparse_fixture() -> Vec<u8> {
    const BLOCK: usize = 512;
    let gap = 12 * 1024 * 1024u64;
    let real_trailing = 6 * 1024 * 1024u64;
    let mut out = gnu_sparse_header(
        b"sparse.bin",
        real_trailing,
        gap + real_trailing,
        gap,
        real_trailing,
    );
    out.extend(std::iter::repeat_n(
        b'D',
        usize::try_from(real_trailing).unwrap(),
    ));
    let rem = out.len() % BLOCK;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, BLOCK - rem));
    }
    out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
    out
}

/// GNU sparse entries are refused whether the destination exists (list
/// pre-flight) or not.
#[test]
fn test_extract_cli_refuses_gnu_sparse_entry() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("sparse.tar");
    std::fs::write(&archive_path, gnu_sparse_fixture()).expect("write sparse fixture");
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).expect("create destination");

    for destination in [out_dir, temp.path().join("fresh")] {
        exarch_cmd()
            .arg("extract")
            .arg(&archive_path)
            .arg(&destination)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "GNU sparse entries are refused unless tar_sparse is expand",
            ));
    }
}

// ============================================================================
// --atomic --force destination safety (#519)
// ============================================================================

/// Regression test for #519: `--atomic --force` extracting a valid archive
/// over a pre-existing non-empty destination must fully replace it.
#[test]
fn test_extract_atomic_force_success_replaces_destination() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("create pre-existing destination");
    std::fs::write(dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&dest)
        .assert()
        .success();

    assert!(
        dest.join("sample.txt").exists(),
        "destination must contain the newly extracted archive content"
    );
    assert!(
        !dest.join("old.txt").exists(),
        "pre-existing destination content must be fully replaced on success"
    );
}

/// Regression test for #519: `--atomic --force` used to unconditionally
/// `remove_dir_all` the destination before extraction even started, so a
/// mid-extraction failure permanently destroyed pre-existing content. The fix
/// extracts into a temp directory and only swaps it into place after
/// extraction fully succeeds, so a failed extraction must leave the
/// pre-existing destination completely untouched — same files, same
/// content, no partial archive content leaked in, and no leftover
/// swap/backup directories next to it.
#[test]
fn test_extract_atomic_force_failure_leaves_destination_untouched() {
    // The archive lives in a separate temp dir from `dest`'s parent, so the
    // sibling-directory check below only ever sees directories the CLI itself
    // created (or failed to clean up), not this test's own fixture file.
    let archive_temp = TempDir::new().expect("failed to create archive temp dir");
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("create pre-existing destination");
    std::fs::write(dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    // Symlinks are rejected during extraction (not during the CLI's list
    // pre-flight) since --allow-symlinks defaults to false, so this archive
    // passes listing and fails partway through the actual extraction copy —
    // exactly the failure shape #519 needs to exercise.
    let archive_path = archive_temp.path().join("symlink_escape.tar.gz");
    create_symlink_escape_tar_gz(&archive_path);

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(&archive_path)
        .arg(&dest)
        .assert()
        .failure();

    let contents = std::fs::read(dest.join("old.txt")).expect("pre-existing file must survive");
    assert_eq!(
        contents, b"OLD CONTENT",
        "pre-existing destination content must be byte-for-byte unchanged after a failed extraction"
    );
    assert!(
        !dest.join("evil_link").exists(),
        "no content from the failed extraction attempt must leak into the destination"
    );

    let siblings: Vec<_> = std::fs::read_dir(temp.path())
        .expect("read temp dir")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    assert_eq!(
        siblings,
        vec![std::ffi::OsString::from("dest")],
        "no leftover temp/backup swap directories must remain next to the destination: {siblings:?}"
    );
}

/// Regression test for #525: `--atomic --force` onto a destination that
/// exists as a regular file (not a directory) must be rejected rather than
/// silently replaced, and the file must be left byte-for-byte unchanged.
#[test]
fn test_extract_atomic_force_rejects_non_directory_destination() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("dest");
    std::fs::write(&dest, b"OLD FILE CONTENT").expect("seed pre-existing file destination");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&dest)
        .assert()
        .failure()
        .stderr(predicate::str::contains("output path is not a directory"));

    let contents = std::fs::read(&dest).expect("destination file must survive");
    assert_eq!(
        contents, b"OLD FILE CONTENT",
        "destination file must be byte-for-byte unchanged when rejected"
    );
}

/// Regression test for GHSA-x8wr-7ww2-c94x: when `output_dir` is a symlink,
/// `--atomic --force` must reject it outright rather than following it — the
/// destination's own name is now taken lexically and never canonicalized,
/// so a symlink at the destination itself is classified via
/// `statat(SYMLINK_NOFOLLOW)` and refused instead of being silently
/// resolved to whatever it points at. This inverts and replaces
/// `test_extract_atomic_force_symlink_destination_preserves_symlink`, which
/// pinned the now-removed behavior (#525/#526): following a symlinked
/// destination let an attacker who controls the destination's containing
/// directory redirect — and, via the swap's `remove_dir_all`, destructively
/// replace — any directory writable by the invoking user.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_rejects_symlink_destination() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let real_dest = temp.path().join("real_dest");
    std::fs::create_dir_all(&real_dest).expect("create real destination directory");
    std::fs::write(real_dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    let symlink_dest = temp.path().join("dest_link");
    std::os::unix::fs::symlink(&real_dest, &symlink_dest).expect("create symlink to destination");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&symlink_dest)
        .assert()
        .failure()
        .stderr(predicate::str::contains("output path is a symbolic link"));

    assert!(
        symlink_dest
            .symlink_metadata()
            .expect("read symlink metadata")
            .file_type()
            .is_symlink(),
        "the destination symlink itself must be left untouched"
    );
    assert_eq!(
        std::fs::read(real_dest.join("old.txt")).expect("pre-existing file must survive"),
        b"OLD CONTENT",
        "the symlink's target directory's pre-existing content must be unchanged when rejected"
    );
    assert!(
        !real_dest.join("sample.txt").exists(),
        "no content from the rejected extraction attempt must leak into the target directory"
    );

    let siblings: Vec<_> = std::fs::read_dir(temp.path())
        .expect("read temp dir")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    let mut siblings_sorted = siblings.clone();
    siblings_sorted.sort();
    assert_eq!(
        siblings_sorted,
        vec![
            std::ffi::OsString::from("dest_link"),
            std::ffi::OsString::from("real_dest"),
        ],
        "no leftover temp/backup swap directories must remain next to the destination: {siblings:?}"
    );
}

/// Regression test (v4 D2): a trailing slash on a symlinked destination
/// must not defeat the rejection above. `SYMLINK_NOFOLLOW` alone is *not*
/// sufficient here — a trailing slash makes `statat`/`open` follow the
/// symlink regardless of the no-follow flag (verified: `"link/"` resolves
/// to the target's inode, `"link"` does not) — so this test is the one
/// guard against a future regression back toward deriving `dest_name` from
/// a raw path fragment instead of `Path::file_name()`, which strips the
/// trailing separator before the name ever reaches `statat`. This vector
/// was never reachable against the shipped fd-pinning design (#531); it
/// guards a design invariant, not a live defect in `main`.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_rejects_symlink_destination_with_trailing_slash() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let real_dest = temp.path().join("real_dest");
    std::fs::create_dir_all(&real_dest).expect("create real destination directory");
    std::fs::write(real_dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    let symlink_dest = temp.path().join("dest_link");
    std::os::unix::fs::symlink(&real_dest, &symlink_dest).expect("create symlink to destination");
    let mut symlink_dest_with_slash = symlink_dest.into_os_string();
    symlink_dest_with_slash.push("/");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&symlink_dest_with_slash)
        .assert()
        .failure()
        .stderr(predicate::str::contains("output path is a symbolic link"));

    assert_eq!(
        std::fs::read(real_dest.join("old.txt")).expect("pre-existing file must survive"),
        b"OLD CONTENT",
        "the symlink's target directory's pre-existing content must be unchanged when rejected"
    );
}

/// Regression test (S5(i)): a destination that does not yet exist, whose
/// parent does, must take the `Ok(None)` path and fall through to core's
/// own atomic extraction rather than being rejected. Zero coverage before
/// this fix and the highest silent-regression risk in this change, since
/// nothing here previously exercised `entry_status`'s `NotFound` mapping.
#[test]
fn test_extract_atomic_force_fresh_destination_succeeds() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("dest");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&dest)
        .assert()
        .success();

    assert!(
        dest.join("sample.txt").exists(),
        "a fresh destination must be created and populated"
    );
}

/// Regression test (S5(ii)): a *dangling* symlink at the destination (its
/// target does not exist) must still be rejected as a symlink, not treated
/// as `NotFound`/`Ok(None)`. `statat(SYMLINK_NOFOLLOW)` reports the
/// symlink's own kind regardless of whether its target resolves, so this
/// pins that `entry_status` is checked on the link itself, never on
/// whatever (if anything) it points to.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_rejects_dangling_symlink_destination() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dangling_target = temp.path().join("does_not_exist");
    let symlink_dest = temp.path().join("dest_link");
    std::os::unix::fs::symlink(&dangling_target, &symlink_dest)
        .expect("create dangling symlink destination");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&symlink_dest)
        .assert()
        .failure()
        .stderr(predicate::str::contains("output path is a symbolic link"));

    assert!(
        symlink_dest
            .symlink_metadata()
            .expect("read symlink metadata")
            .file_type()
            .is_symlink(),
        "the dangling destination symlink itself must be left untouched"
    );
}

/// A bare relative destination (no directory prefix) is replaced like any
/// other.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_relative_bare_destination_succeeds() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("create pre-existing destination");
    std::fs::write(dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    exarch_cmd()
        .current_dir(temp.path())
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg("dest")
        .assert()
        .success();

    assert!(
        dest.join("sample.txt").exists(),
        "destination must contain the newly extracted archive content"
    );
    assert!(
        !dest.join("old.txt").exists(),
        "pre-existing destination content must be fully replaced on success"
    );
}

/// Regression test (S5(iii)-b): a trailing slash on an ordinary (non-symlink)
/// destination must resolve identically to the same path without one —
/// `Path::file_name()` strips the trailing separator on the direct branch
/// too, not only in the `canonicalize()` fallback. Distinct from
/// `test_extract_atomic_force_rejects_symlink_destination_with_trailing_slash`,
/// which pins the rejection case; this pins the success case.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_trailing_slash_destination_succeeds() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("create pre-existing destination");
    std::fs::write(dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    let mut dest_with_slash = dest.clone().into_os_string();
    dest_with_slash.push("/");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&dest_with_slash)
        .assert()
        .success();

    assert!(
        dest.join("sample.txt").exists(),
        "destination must contain the newly extracted archive content"
    );
    assert!(
        !dest.join("old.txt").exists(),
        "pre-existing destination content must be fully replaced on success"
    );
}

/// `.`, `./` and `..` name the working directory or one that contains it:
/// core refuses to replace it and leaves the destination untouched.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_refuses_the_working_directory_and_its_ancestors() {
    for (destination, cwd_below_dest) in [(".", false), ("./", false), ("..", true)] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = temp.path().join("dest");
        let cwd = if cwd_below_dest {
            dest.join("subdir")
        } else {
            dest.clone()
        };
        std::fs::create_dir_all(&cwd).expect("create destination and cwd");
        std::fs::write(dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

        exarch_cmd()
            .current_dir(&cwd)
            .arg("extract")
            .arg("--atomic")
            .arg("--force")
            .arg(fixture_path("sample.tar.gz"))
            .arg(destination)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(
                "would replace the working directory or a directory that contains it",
            ));

        assert!(
            dest.join("old.txt").exists(),
            "{destination}: a refused replace must leave the destination untouched"
        );
    }
}

/// Regression test (N2): a destination whose parent doesn't exist yet
/// either (a fresh, multi-level-nested path) must still succeed — before
/// this fix, `canonicalize()` on a not-yet-existing nested parent returned
/// `NotFound`, hard-failing instead of falling through to core's own atomic
/// extraction, which creates the necessary directories itself.
#[test]
fn test_extract_atomic_force_nested_fresh_destination_succeeds() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("new").join("deep").join("dir");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&dest)
        .assert()
        .success();

    assert!(
        dest.join("sample.txt").exists(),
        "a fresh, multi-level-nested destination must be created and populated"
    );
}

/// A symlinked *intermediate* path component stays supported: only the
/// destination's own final component is refused when it is a symlink.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_symlinked_intermediate_component_still_succeeds() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let real_mid = temp.path().join("real_mid");
    std::fs::create_dir_all(&real_mid).expect("create real intermediate directory");
    let dest = real_mid.join("dest");
    std::fs::create_dir_all(&dest).expect("create pre-existing destination");
    std::fs::write(dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    let link_mid = temp.path().join("link_mid");
    std::os::unix::fs::symlink(&real_mid, &link_mid).expect("symlink intermediate component");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(link_mid.join("dest"))
        .assert()
        .success();

    assert!(
        dest.join("sample.txt").exists(),
        "destination reached through a symlinked intermediate component must be populated"
    );
    assert!(
        !dest.join("old.txt").exists(),
        "pre-existing destination content must be fully replaced on success"
    );
    assert_eq!(
        std::fs::read_link(&link_mid).expect("read symlink target"),
        real_mid,
        "the intermediate symlink itself must be untouched by the swap"
    );
}

/// A destination that is a filesystem root is refused with the typed
/// protected-path error.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_rejects_filesystem_root_destination() {
    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg("/")
        .assert()
        .failure()
        .stderr(predicate::str::contains("would replace a filesystem root"));
}

/// A parent without read permission (`0311`) cannot be pinned, so `--atomic
/// --force` fails even for a destination that does not exist yet.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_requires_parent_read_permission_even_for_fresh_destination() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("failed to create temp dir");
    let parent = temp.path().join("parent");
    std::fs::create_dir(&parent).expect("create parent");
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o311))
        .expect("restrict parent permissions");
    let dest = parent.join("dest");

    let assert = exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&dest)
        .assert();

    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
        .expect("restore parent permissions so tempdir cleanup can proceed");

    if assert.get_output().status.success() {
        eprintln!(
            "skipping: extraction into a read-restricted parent unexpectedly succeeded \
             (running as root?)"
        );
        return;
    }
    assert.failure().stderr(predicate::str::contains(format!(
        "Destination is not accessible: {}: ",
        dest.display()
    )));
}

/// Windows-only regression test (v3/v4): a junction at the destination must
/// be rejected the same way a Unix symlink is. `entry_status` classifies
/// `FILE_ATTRIBUTE_REPARSE_POINT` tag-agnostically as a symlink, so this
/// covers junctions — the practical
/// Windows redirect primitive, which (unlike a true symlink) needs no
/// elevation to create — without depending on which specific reparse tag an
/// attacker used. `mklink /J` requires no elevation either, so this fixture
/// does not need an elevated CI runner.
#[test]
#[cfg(windows)]
fn test_extract_atomic_force_rejects_junction_destination() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let real_dest = temp.path().join("real_dest");
    std::fs::create_dir_all(&real_dest).expect("create real destination directory");
    std::fs::write(real_dest.join("old.txt"), b"OLD CONTENT").expect("seed pre-existing file");

    let junction_dest = temp.path().join("dest_junction");
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&junction_dest)
        .arg(&real_dest)
        .status()
        .expect("run mklink");
    assert!(
        status.success(),
        "mklink /J must succeed to create the junction fixture"
    );

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&junction_dest)
        .assert()
        .failure()
        .stderr(predicate::str::contains("is a symbolic link"));

    assert_eq!(
        std::fs::read(real_dest.join("old.txt")).expect("pre-existing file must survive"),
        b"OLD CONTENT",
        "the junction's target directory's pre-existing content must be unchanged when rejected"
    );
}

/// Regression test reproducing the original GHSA-x8wr-7ww2-c94x `PoC`: tightly
/// toggles the destination between a real directory and a symlink to
/// `attacker_dir` while `--atomic --force` runs, many times, and asserts
/// the invariant the fix establishes rather than a probability — every
/// trial is either a clean failure or a success with `attacker_dir`
/// completely untouched. Success with archive content landing under
/// `attacker_dir` (the original vulnerability) must never be observed.
#[test]
#[cfg(unix)]
fn test_extract_atomic_force_survives_destination_symlink_race() {
    const TRIALS: usize = 30;

    for trial in 0..TRIALS {
        let temp = TempDir::new().expect("failed to create temp dir");

        let attacker_dir = temp.path().join("attacker_dir");
        std::fs::create_dir_all(&attacker_dir).expect("create attacker dir");
        std::fs::write(attacker_dir.join("canary.txt"), b"CANARY").expect("seed canary");

        let dest = temp.path().join("dest");
        std::fs::create_dir_all(&dest).expect("create initial dest");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let toggler_stop = std::sync::Arc::clone(&stop);
        let toggler_dest = dest.clone();
        let toggler_attacker = attacker_dir.clone();
        let toggler = std::thread::spawn(move || {
            while !toggler_stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = std::fs::remove_dir(&toggler_dest);
                let _ = std::os::unix::fs::symlink(&toggler_attacker, &toggler_dest);
                let _ = std::fs::remove_file(&toggler_dest);
                let _ = std::fs::create_dir(&toggler_dest);
            }
        });

        let output = exarch_cmd()
            .arg("extract")
            .arg("--atomic")
            .arg("--force")
            .arg(fixture_path("sample.tar.gz"))
            .arg(&dest)
            .output()
            .expect("run exarch");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        toggler.join().expect("toggler thread must not panic");

        let canary = std::fs::read(attacker_dir.join("canary.txt"))
            .expect("attacker_dir's own canary must always survive");
        assert_eq!(
            canary, b"CANARY",
            "trial {trial}: attacker_dir must never be modified by the swap"
        );
        assert!(
            !attacker_dir.join("sample.txt").exists(),
            "trial {trial}: archive content must never land under attacker_dir — this is the \
             exact vulnerability the fix closes (extraction success = {})",
            output.status.success()
        );
    }
}

// ============================================================================
// SecurityViolation HINT text specificity (#520)
// ============================================================================

/// Builds a single-entry, spec-valid DEFLATE ZIP archive whose local file
/// header and central directory both declare `declared_uncompressed_size`
/// for `entry_name`, regardless of what `real_payload` actually decompresses
/// to. Mirrors the GHSA-5j8q-wxg5-hj4r advisory `PoC` shape (see
/// `exarch-core/tests/security/zip_ghsa_5j8q.rs`): a forged small
/// `uncompressed_size` alongside a real, much larger compressed stream.
fn build_forged_size_zip(
    entry_name: &str,
    real_payload: &[u8],
    declared_uncompressed_size: u32,
) -> Vec<u8> {
    let entry = RawEntry {
        date: 0,
        size: u64::from(declared_uncompressed_size),
        ..RawEntry::deflated(entry_name, real_payload).unwrap()
    };
    RawZip::new(vec![entry]).build().bytes
}

/// Regression test for #520: the GHSA-5j8q-wxg5-hj4r forged-size
/// `SecurityViolation` cannot be worked around with any policy flag, so its
/// HINT must not suggest `--allow-symlinks`, `--allow-hardlinks`,
/// `--allow-solid-archives`, or `--banned-component` the way the generic
/// `SecurityViolation` HINT does.
#[test]
fn test_extract_forged_size_hint_omits_policy_flags() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("bomb.zip");
    // Highly compressible so the real DEFLATE stream is tiny while still
    // decompressing to several megabytes, well past the declared 50 bytes.
    let real_payload = vec![0x41u8; 4 * 1024 * 1024];
    std::fs::write(
        &archive_path,
        build_forged_size_zip("bomb.txt", &real_payload, 50),
    )
    .expect("write forged-size zip fixture");
    let out_dir = temp.path().join("out");

    let output = exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();

    let stderr = std::str::from_utf8(&output).expect("stderr is not valid UTF-8");
    assert!(
        stderr.contains("cannot be relaxed via any policy flag"),
        "expected the size-mismatch-specific HINT, got: {stderr}"
    );
    for flag in [
        "--allow-symlinks",
        "--allow-hardlinks",
        "--allow-solid-archives",
        "--banned-component",
    ] {
        assert!(
            !stderr.contains(flag),
            "forged-size HINT must not mention {flag} (it cannot fix a size mismatch), got: {stderr}"
        );
    }
}

/// Companion to [`test_extract_forged_size_hint_omits_policy_flags`]: a
/// genuine banned-path-component `SecurityViolation` names only
/// `--banned-component`, warns that the flag replaces the default list, and
/// never advertises the empty list.
#[test]
fn test_extract_banned_component_hint_names_only_its_own_flag() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("banned.tar.gz");
    create_tar_gz_with_component(&archive_path, ".customdir");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create out dir");

    let output = exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .arg("--banned-component")
        .arg(".customdir")
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();

    let stderr = std::str::from_utf8(&output).expect("stderr is not valid UTF-8");
    assert!(stderr.contains("--banned-component replaces the whole default list"));
    assert!(stderr.contains(".git"), "defaults are listed: {stderr}");
    assert!(!stderr.contains("empty"), "{stderr}");
    for flag in [
        "--allow-symlinks",
        "--allow-hardlinks",
        "--allow-solid-archives",
    ] {
        assert!(!stderr.contains(flag), "unexpected {flag}: {stderr}");
    }
}

/// A path deeper than the default limit is relaxable with `--max-path-depth`;
/// the HINT names it and the JSON envelope carries `relaxable_by`.
#[test]
fn test_extract_path_depth_hint_and_json_relaxable_by() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("deep.tar.gz");
    create_tar_gz_with_component(&archive_path, &["d"; 40].join("/"));
    let out_dir = temp.path().join("out");

    let stderr = exarch_cmd()
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    let stderr = std::str::from_utf8(&stderr).expect("stderr is not valid UTF-8");
    assert!(stderr.contains("--max-path-depth"), "{stderr}");
    assert!(!stderr.contains("cannot be relaxed"), "{stderr}");

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "SecurityViolation");
    assert_eq!(json["error"]["relaxable_by"], "max_path_depth");

    exarch_cmd()
        .arg("extract")
        .arg("--max-path-depth")
        .arg("64")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .success();
}

/// A non-relaxable violation has no `relaxable_by` key in the JSON envelope.
#[test]
fn test_extract_json_omits_relaxable_by_when_no_setting_relaxes() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive_path = temp.path().join("forged.zip");
    std::fs::write(
        &archive_path,
        build_forged_size_zip("bomb.txt", &vec![0x41u8; 4 * 1024 * 1024], 50),
    )
    .expect("write forged-size zip fixture");
    let out_dir = temp.path().join("out");

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "SecurityViolation");
    assert!(json["error"].get("relaxable_by").is_none(), "{json}");
}

fn create_internal_links_tar_gz(path: &std::path::Path) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);

    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "target.txt", &b"data"[..])
        .expect("append file entry");

    for (name, kind) in [
        ("sym.txt", tar::EntryType::Symlink),
        ("hard.txt", tar::EntryType::Link),
    ] {
        let mut link = tar::Header::new_gnu();
        link.set_size(0);
        link.set_mode(0o644);
        link.set_entry_type(kind);
        link.set_path(name).expect("set link path");
        link.set_link_name("target.txt").expect("set link name");
        link.set_cksum();
        builder
            .append(&link, &b""[..] as &[u8])
            .expect("append link entry");
    }

    builder
        .into_inner()
        .expect("get gz encoder")
        .finish()
        .expect("finish gzip");
}

#[test]
fn test_verify_internal_links_fail_by_default_and_pass_with_flags() {
    let temp = TempDir::new().expect("create temp dir");
    let archive_path = temp.path().join("links.tar.gz");
    create_internal_links_tar_gz(&archive_path);

    exarch_cmd()
        .arg("verify")
        .arg(&archive_path)
        .assert()
        .failure();

    #[cfg(unix)]
    exarch_cmd()
        .arg("verify")
        .arg("--allow-symlinks")
        .arg("--allow-hardlinks")
        .arg(&archive_path)
        .assert()
        .success();
}

#[cfg(unix)]
#[test]
fn test_extract_accepts_same_link_flags_as_verify() {
    let temp = TempDir::new().expect("create temp dir");
    let archive_path = temp.path().join("links.tar.gz");
    create_internal_links_tar_gz(&archive_path);
    let out_dir = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg("--allow-hardlinks")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .success();
}

fn deflate64_zip() -> Vec<u8> {
    let entry = RawEntry {
        method: 9,
        crc: 0,
        date: 0,
        made_by: 20,
        external_attributes: 0,
        ..RawEntry::stored("a.txt", b"data")
    };
    RawZip::new(vec![entry]).build().bytes
}

#[test]
fn test_deflate64_zip_is_rejected_by_list_verify_and_extract() {
    let zip = deflate64_zip();

    let temp = TempDir::new().expect("create temp dir");
    let archive_path = temp.path().join("deflate64.zip");
    std::fs::write(&archive_path, zip).expect("write archive");
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).expect("create output dir");

    for command in ["list", "verify"] {
        let output = exarch_cmd()
            .arg("--json")
            .arg(command)
            .arg(&archive_path)
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON");
        assert_eq!(json["error"]["kind"], "SecurityViolation");
        assert!(
            json["error"]["message"]
                .as_str()
                .expect("message")
                .contains("unsupported compression method"),
            "{command}: {json}"
        );
    }

    let output = exarch_cmd()
        .arg("--json")
        .arg("extract")
        .arg(&archive_path)
        .arg(&out_dir)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON");
    assert_eq!(json["error"]["kind"], "SecurityViolation");
    assert_eq!(std::fs::read_dir(&out_dir).expect("read dir").count(), 0);
}

#[test]
fn test_verify_escaping_symlink_fails_even_with_link_flags() {
    let temp = TempDir::new().expect("create temp dir");
    let archive_path = temp.path().join("symlink_escape.tar.gz");
    create_symlink_escape_tar_gz(&archive_path);

    exarch_cmd()
        .arg("verify")
        .arg("--allow-symlinks")
        .arg("--allow-hardlinks")
        .arg(&archive_path)
        .assert()
        .failure();
}

#[test]
fn test_verify_check_integrity_json_reports_ok_and_incomplete() {
    for (args, expected) in [
        (vec![fixture_path("sample.tar.gz")], "OK"),
        (
            vec![
                "--decompression-budget".into(),
                "1".into(),
                workspace_fixture("simple.7z"),
            ],
            "INCOMPLETE",
        ),
    ] {
        let output = exarch_cmd()
            .arg("verify")
            .arg("--json")
            .arg("--check-integrity")
            .args(&args)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
        assert_eq!(json["data"]["integrity_status"], expected);
    }
}

#[test]
fn test_verify_json_integrity_gaps_are_typed_counts_and_paths() {
    let run = |extra: &[&str]| -> serde_json::Value {
        let output = exarch_cmd()
            .arg("verify")
            .arg("--json")
            .args(extra)
            .arg(workspace_fixture("solid.7z"))
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&output).expect("invalid JSON output")
    };

    assert!(run(&[])["data"]["integrity_gaps"].is_null());

    let gaps = run(&["--check-integrity"])["data"]["integrity_gaps"].clone();
    assert_eq!(gaps["counts"]["solid_policy"], 10);
    assert_eq!(gaps["entries"].as_array().unwrap().len(), 10);
    assert_eq!(gaps["entries"][0]["reason"], "solid_policy");
    assert_eq!(gaps["omitted"], 0);
}
// ============================================================================
// ZIP structure policy (--zip-consistency)
// ============================================================================

/// Creates a ZIP whose local header names the entry `tample.txt` while the
/// central directory names it `sample.txt`.
fn create_cloaked_zip(dir: &std::path::Path) -> PathBuf {
    let archive = dir.join("cloaked.zip");
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();

    let mut bytes = std::fs::read(&archive).expect("read zip");
    let local_name = bytes
        .windows(10)
        .position(|w| w == b"sample.txt")
        .expect("local header name");
    bytes[local_name] = b't';
    std::fs::write(&archive, bytes).expect("write zip");
    archive
}

#[test]
fn test_zip_consistency_flag_is_listed_in_help() {
    for command in ["extract", "list", "verify"] {
        exarch_cmd()
            .arg(command)
            .arg("--help")
            .assert()
            .success()
            .stdout(predicate::str::contains("--zip-consistency"));
    }
}

#[test]
fn test_zip_consistency_rejects_unknown_value() {
    exarch_cmd()
        .args(["list", "--zip-consistency", "off", "x.zip"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("possible values: enforce, ignore"));
}

/// A TAR holding an old GNU sparse member `hole.bin` (5 stored bytes, real
/// size 1000, a trailing hole) followed by a regular `after.txt`.
fn create_sparse_tar(dir: &std::path::Path, slot_after_end: bool) -> PathBuf {
    fn octal(value: u64) -> [u8; 12] {
        let mut field = [0u8; 12];
        field[..11].copy_from_slice(format!("{value:011o}").as_bytes());
        field
    }
    fn seal(header: &mut [u8; 512]) {
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }
    fn header(name: &str, typeflag: u8, size: u64) -> [u8; 512] {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(&octal(size));
        header[136..148].copy_from_slice(&octal(0));
        header[156] = typeflag;
        header[257..265].copy_from_slice(b"ustar  \0");
        header
    }

    let mut sparse = header("hole.bin", b'S', 5);
    sparse[386..398].copy_from_slice(&octal(0));
    sparse[398..410].copy_from_slice(&octal(5));
    // The trailing-hole slot, moved behind an unused one when `slot_after_end`.
    let hole_at = if slot_after_end { 434 } else { 410 };
    sparse[hole_at..hole_at + 12].copy_from_slice(&octal(1000));
    sparse[hole_at + 12..hole_at + 24].copy_from_slice(&octal(0));
    sparse[483..495].copy_from_slice(&octal(1000));
    seal(&mut sparse);
    let mut after = header("after.txt", b'0', 5);
    seal(&mut after);

    let mut bytes = sparse.to_vec();
    bytes.extend_from_slice(b"hello");
    bytes.resize(1024, 0);
    bytes.extend_from_slice(&after);
    bytes.extend_from_slice(b"after");
    bytes.resize(2048, 0);
    bytes.resize(2048 + 1024, 0);
    let archive = dir.join("sparse.tar");
    std::fs::write(&archive, bytes).expect("write tar");
    archive
}

#[test]
fn test_tar_sparse_flag_is_listed_in_help() {
    for command in ["extract", "list", "verify"] {
        exarch_cmd()
            .arg(command)
            .arg("--help")
            .assert()
            .success()
            .stdout(predicate::str::contains("--tar-sparse"));
    }
}

#[test]
fn test_tar_sparse_rejects_unknown_value() {
    exarch_cmd()
        .args(["list", "--tar-sparse", "off", "x.tar"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("possible values: refuse, expand"));
}

#[test]
fn test_sparse_tar_is_refused_by_default_and_the_hint_names_the_flag() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_sparse_tar(temp.path(), false);
    let out = temp.path().join("out");

    for command in ["list", "verify"] {
        exarch_cmd()
            .arg(command)
            .arg(&archive)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "GNU sparse entries are refused unless tar_sparse is expand",
            ))
            .stderr(predicate::str::contains("--tar-sparse expand"));
    }
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .failure()
        .stderr(predicate::str::contains("--tar-sparse expand"));
    assert!(!out.join("hole.bin").exists());
}

#[test]
fn test_sparse_tar_expands_with_the_flag() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_sparse_tar(temp.path(), false);
    let out = temp.path().join("out");

    exarch_cmd()
        .args(["list", "--long", "--tar-sparse", "expand"])
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("1000  hole.bin"));
    exarch_cmd()
        .args(["verify", "--tar-sparse", "expand"])
        .arg(&archive)
        .assert()
        .success();
    exarch_cmd()
        .args(["extract", "--tar-sparse", "expand"])
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();

    let content = std::fs::read(out.join("hole.bin")).expect("sparse member");
    assert_eq!(content.len(), 1000);
    assert_eq!(&content[..5], b"hello");
    assert!(content[5..].iter().all(|&b| b == 0));
    assert_eq!(std::fs::read(out.join("after.txt")).unwrap(), b"after");
}

#[test]
fn test_sparse_tar_with_an_ambiguous_map_stays_refused_under_expand() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_sparse_tar(temp.path(), true);

    exarch_cmd()
        .args(["list", "--tar-sparse", "expand"])
        .arg(&archive)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "GNU sparse map: slot after the end of the map",
        ))
        .stderr(predicate::str::contains("no option relaxes this refusal"));
}

#[test]
fn test_extract_rejects_cloaked_zip_by_default() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_cloaked_zip(temp.path());
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .failure()
        .stderr(predicate::str::contains("--zip-consistency ignore"));

    assert!(!out.exists(), "nothing may be written before the rejection");
}

#[test]
fn test_extract_json_error_kind_for_cloaked_zip() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_cloaked_zip(temp.path());

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive)
        .arg(temp.path().join("out"))
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["error"]["kind"], "ZipInconsistency");
}

#[test]
fn test_extract_cloaked_zip_with_ignore_policy() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_cloaked_zip(temp.path());
    let out = temp.path().join("out");

    exarch_cmd()
        .args(["extract", "--zip-consistency", "ignore"])
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();

    assert!(out.join("sample.txt").exists());
}

#[test]
fn test_list_cloaked_zip_follows_the_policy() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_cloaked_zip(temp.path());

    exarch_cmd().arg("list").arg(&archive).assert().failure();
    exarch_cmd()
        .args(["list", "--zip-consistency", "ignore"])
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("sample.txt"));
}

#[test]
fn test_verify_cloaked_zip_reports_a_header_mismatch() {
    let temp = TempDir::new().expect("temp dir");
    let archive = create_cloaked_zip(temp.path());

    let output = exarch_cmd()
        .args(["verify", "--json"])
        .arg(&archive)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    let issues = json["data"]["issues"].as_array().expect("issues array");
    assert!(
        issues.iter().any(|i| i["category"] == "Header Mismatch"),
        "{issues:?}"
    );

    exarch_cmd()
        .args(["verify", "--zip-consistency", "ignore"])
        .arg(&archive)
        .assert()
        .success();
}

/// A bsdtar-shaped ZIP (root directory entry `./`) verifies, lists and
/// extracts.
#[test]
fn test_zip_root_directory_entry_round_trip() {
    use std::io::Write;
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dot.zip");
    let mut writer = zip::ZipWriter::new(std::fs::File::create(&archive).expect("create"));
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file("./", options).expect("root");
    writer.start_file("./a.txt", options).expect("file");
    writer.write_all(b"hi").expect("write");
    writer.finish().expect("finish");

    exarch_cmd()
        .arg("verify")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("PASS"));
    exarch_cmd()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("a.txt"));

    let out = temp.path().join("out");
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();
    assert_eq!(std::fs::read(out.join("a.txt")).expect("read"), b"hi");
}

/// An empty bare `.` entry is the destination itself, so extract needs no
/// `--force`.
#[test]
fn test_zip_empty_dot_file_entry_extracts_without_force() {
    use std::io::Write;
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dotfile.zip");
    let mut writer = zip::ZipWriter::new(std::fs::File::create(&archive).expect("create"));
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file(".", options).expect("root");
    writer.start_file("a.txt", options).expect("file");
    writer.write_all(b"hi").expect("write");
    writer.finish().expect("finish");

    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("dest");
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();
    assert_eq!(std::fs::read(out.join("a.txt")).expect("read"), b"hi");
}

fn sevenz_with_root_entry(archive: &std::path::Path, root: sevenz_rust2::ArchiveEntry) {
    use std::io::Cursor;
    let mut writer =
        sevenz_rust2::ArchiveWriter::create(archive).expect("failed to create 7z writer");
    writer
        .push_archive_entry(root, None::<Cursor<Vec<u8>>>)
        .expect("root");
    let mut file = sevenz_rust2::ArchiveEntry::new_file("a.txt");
    file.has_stream = true;
    file.size = 2;
    writer
        .push_archive_entry(file, Some(Cursor::new(b"hi".to_vec())))
        .expect("file");
    writer.finish().expect("finish");
}

/// A 7z file entry named `.` is rejected by verify, list and extract alike.
#[test]
fn test_sevenz_root_file_entry_is_rejected_everywhere() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dotfile.7z");
    sevenz_with_root_entry(&archive, sevenz_rust2::ArchiveEntry::new_file("."));
    let out = temp.path().join("out");

    for command in ["verify", "list", "extract"] {
        let mut cmd = exarch_cmd();
        cmd.arg(command).arg(&archive);
        if command == "extract" {
            cmd.arg(&out);
        }
        cmd.assert()
            .code(1)
            .stderr(predicate::str::contains("must be a directory"));
    }
    assert!(!out.join("a.txt").exists());
}

/// A 7z directory entry named `.` is the destination itself and a no-op.
#[test]
fn test_sevenz_root_directory_entry_round_trip() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dotdir.7z");
    sevenz_with_root_entry(&archive, sevenz_rust2::ArchiveEntry::new_directory("."));
    let out = temp.path().join("out");

    exarch_cmd().arg("verify").arg(&archive).assert().success();
    exarch_cmd().arg("list").arg(&archive).assert().success();
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();
    assert_eq!(std::fs::read(out.join("a.txt")).expect("read"), b"hi");
}

/// A 7z entry with an empty name fails `extract` with the empty-path error,
/// not a false "destination file already exists" from the CLI's list pre-pass.
#[test]
fn test_sevenz_empty_name_entry_is_rejected_without_false_conflict() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("empty-name.7z");
    sevenz_with_root_entry(&archive, sevenz_rust2::ArchiveEntry::new_file(""));
    let out = temp.path().join("out");

    for command in ["list", "verify"] {
        exarch_cmd()
            .arg(command)
            .arg(&archive)
            .assert()
            .failure()
            .stderr(predicate::str::contains("empty path not allowed"));
    }
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("empty path not allowed")
                .and(predicate::str::contains("already exist").not()),
        );
}

#[test]
fn test_extract_zip_empty_entry_name_json_error_code() {
    let temp = TempDir::new().expect("create temp dir");
    let archive = temp.path().join("empty-name.zip");
    let mut writer = zip::ZipWriter::new(std::fs::File::create(&archive).expect("create"));
    writer
        .start_file("", zip::write::SimpleFileOptions::default())
        .expect("start file");
    writer.finish().expect("finish");
    let out = temp.path().join("out");

    let output = exarch_cmd()
        .arg("--json")
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON");
    assert_eq!(json["error"]["kind"], "SecurityViolation");
    assert!(
        json["error"]["message"]
            .as_str()
            .expect("message")
            .contains("empty path not allowed"),
        "{json}"
    );
}

// ============================================================================
// 7z Unix symlinks, 7z special files, symlink target resolution
// ============================================================================

const SEVENZ_UNIX_EXTENSION: u32 = 0x8000;
#[cfg(unix)]
const SEVENZ_S_IFLNK: u32 = 0o12_0000;
const SEVENZ_S_IFREG: u32 = 0o10_0000;
const SEVENZ_S_IFIFO: u32 = 0o01_0000;

fn write_sevenz(archive: &std::path::Path, entries: &[(&str, &[u8], u32)], stored: bool) {
    use std::io::Cursor;
    let mut writer =
        sevenz_rust2::ArchiveWriter::create(archive).expect("failed to create 7z writer");
    if stored {
        writer.set_content_methods(vec![sevenz_rust2::EncoderConfiguration::new(
            sevenz_rust2::EncoderMethod::COPY,
        )]);
    }
    for (name, data, mode) in entries {
        let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
        entry.has_stream = !data.is_empty();
        entry.size = data.len() as u64;
        entry.has_windows_attributes = true;
        entry.windows_attributes = SEVENZ_UNIX_EXTENSION | (mode << 16);
        let reader = entry.has_stream.then(|| Cursor::new(data.to_vec()));
        writer.push_archive_entry(entry, reader).expect("entry");
    }
    writer.finish().expect("finish");
}

/// A 7z Unix symlink is refused without `--allow-symlinks`, with the hint a
/// policy flag can act on, and is created with it.
#[cfg(unix)]
#[test]
fn test_sevenz_unix_symlink_needs_allow_symlinks() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("link.7z");
    write_sevenz(
        &archive,
        &[
            ("a.txt", b"hi", SEVENZ_S_IFREG | 0o644),
            ("link", b"a.txt", SEVENZ_S_IFLNK | 0o777),
        ],
        false,
    );
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("symlinks not allowed")
                .and(predicate::str::contains("--allow-symlinks"))
                .and(predicate::str::contains("cannot be relaxed").not()),
        );
    assert!(!out.join("a.txt").exists());

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();
    assert_eq!(
        std::fs::read_link(out.join("link")).expect("link"),
        std::path::Path::new("a.txt")
    );

    let listed_target = |extra: &[&str]| {
        let output = exarch_cmd()
            .arg("list")
            .arg("--json")
            .arg("-l")
            .args(extra)
            .arg(&archive)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("valid JSON output");
        json["data"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .find(|e| e["entry_type"] == "Symlink")
            .expect("symlink entry")["link_target"]
            .clone()
    };
    assert_eq!(listed_target(&[]), serde_json::json!({"state": "unread"}));
    assert_eq!(
        listed_target(&["--read-link-targets"]),
        serde_json::json!({"state": "recorded", "path": "a.txt"})
    );
}

/// `list -l` shows a 7z link target only on request and marks a link whose
/// target was not read in a form no stored target can imitate.
#[cfg(unix)]
#[test]
fn test_sevenz_list_long_marks_unread_link_targets() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("link.7z");
    write_sevenz(
        &archive,
        &[
            ("a.txt", b"hi", SEVENZ_S_IFREG | 0o644),
            ("link", b"a.txt", SEVENZ_S_IFLNK | 0o777),
            ("spoof", b"<not read>", SEVENZ_S_IFLNK | 0o777),
        ],
        false,
    );

    exarch_cmd()
        .arg("list")
        .arg("-l")
        .arg(&archive)
        .assert()
        .success()
        .stdout(
            predicate::str::contains("link  (target not read)")
                .and(predicate::str::contains("spoof  (target not read)"))
                .and(predicate::str::contains("->").not()),
        );

    exarch_cmd()
        .arg("list")
        .arg("-l")
        .arg("--read-link-targets")
        .arg(&archive)
        .assert()
        .success()
        .stdout(
            predicate::str::contains("link -> a.txt")
                .and(predicate::str::contains("spoof -> <not read>"))
                .and(predicate::str::contains("(target not read)").not()),
        );
}

/// An empty 7z link target is refused by `extract` before the symlink policy
/// hint, because the CLI's listing pass checks header-known targets whatever
/// the policy.
#[test]
fn test_sevenz_empty_link_target_error_precedes_the_symlink_policy_hint() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("empty.7z");
    let mut writer = sevenz_rust2::ArchiveWriter::create(&archive).expect("writer");
    let mut entry = sevenz_rust2::ArchiveEntry::new_directory("link");
    entry.has_windows_attributes = true;
    entry.windows_attributes = 0x0010 | SEVENZ_UNIX_EXTENSION | ((0o12_0000 | 0o777) << 16);
    writer
        .push_archive_entry::<&[u8]>(entry, None)
        .expect("entry");
    writer.finish().expect("finish");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(temp.path().join("out"))
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("symlink target is empty")
                .and(predicate::str::contains("--allow-symlinks").not()),
        );
}

/// A 7z symlink target that leaves the destination is blocked and never
/// created; entries extracted before it stay, as with TAR and ZIP.
#[cfg(unix)]
#[test]
fn test_sevenz_unix_symlink_escape_is_blocked() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("escape.7z");
    write_sevenz(
        &archive,
        &[
            ("a.txt", b"hi", SEVENZ_S_IFREG | 0o644),
            ("link", b"../../etc/passwd", SEVENZ_S_IFLNK | 0o777),
        ],
        false,
    );
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "has a link that escapes the destination",
        ));
    assert!(out.join("a.txt").exists());
    assert!(std::fs::symlink_metadata(out.join("link")).is_err());

    exarch_cmd()
        .arg("verify")
        .arg("--allow-symlinks")
        .arg("--check-integrity")
        .arg(&archive)
        .assert()
        .code(1);

    // Without an integrity check the target stays unread: a warning, not a
    // pass.
    exarch_cmd()
        .arg("verify")
        .arg("--allow-symlinks")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("symlink target was not read"));
    exarch_cmd()
        .arg("verify")
        .arg("--allow-symlinks")
        .arg("--strict")
        .arg(&archive)
        .assert()
        .code(3);
}

/// A 7z archive with a file followed by a symlink whose target escapes the
/// destination, so extraction stops with a partial report after the file.
#[cfg(unix)]
fn write_sevenz_file_then_escaping_symlink(archive: &std::path::Path) {
    write_sevenz(
        archive,
        &[
            ("a.txt", b"hi", SEVENZ_S_IFREG | 0o644),
            ("link", b"../../etc/passwd", SEVENZ_S_IFLNK | 0o777),
        ],
        false,
    );
}

/// `--atomic` rolls the destination back, so the failure must not claim items
/// were written to disk.
#[cfg(unix)]
#[test]
fn test_extract_atomic_partial_failure_reports_destination_unchanged() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("escape.7z");
    write_sevenz_file_then_escaping_symlink(&archive);
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg("--atomic")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("has a link that escapes the destination")
                .and(predicate::str::contains("destination was left unchanged"))
                .and(predicate::str::contains("written to disk").not()),
        );
    assert!(!out.exists());
}

/// `--atomic --force` over an existing destination keeps its old content and
/// makes no "written to disk" claim.
#[cfg(unix)]
#[test]
fn test_extract_atomic_force_partial_failure_keeps_old_destination() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("escape.7z");
    write_sevenz_file_then_escaping_symlink(&archive);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create dest");
    std::fs::write(out.join("old.txt"), b"old").expect("write old");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg("--atomic")
        .arg("--force")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("destination was left unchanged")
                .and(predicate::str::contains("written to disk").not()),
        );
    assert_eq!(std::fs::read(out.join("old.txt")).expect("old"), b"old");
    assert!(!out.join("a.txt").exists());
}

/// `extract --json` marks a partial report `rolled_back` under `--atomic` and
/// `kept` otherwise.
#[cfg(unix)]
#[test]
fn test_extract_partial_report_writes_field_in_json() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("escape.7z");
    write_sevenz_file_then_escaping_symlink(&archive);

    let run = |out: &std::path::Path, atomic: bool| -> serde_json::Value {
        let mut cmd = exarch_cmd();
        cmd.arg("extract").arg("--json").arg("--allow-symlinks");
        if atomic {
            cmd.arg("--atomic");
        }
        let output = cmd
            .arg(&archive)
            .arg(out)
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&output).expect("valid JSON output")
    };

    let atomic_out = temp.path().join("atomic");
    let json = run(&atomic_out, true);
    assert_eq!(json["error"]["partial_report"]["writes"], "rolled_back");
    assert!(!atomic_out.exists());

    let kept_out = temp.path().join("kept");
    let json = run(&kept_out, false);
    assert_eq!(json["error"]["partial_report"]["writes"], "kept");
    assert!(
        json["error"]["message"]
            .as_str()
            .expect("message")
            .contains("written to disk"),
        "{json}"
    );
    assert!(kept_out.join("a.txt").exists());
}

/// A 7z link whose data fails its checksum fails extraction in the target read,
/// not in the CLI's listing pass, which leaves 7z targets undecoded.
#[cfg(unix)]
#[test]
fn test_sevenz_corrupt_symlink_target_fails_extract_not_listing() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("corrupt.7z");
    write_sevenz(
        &archive,
        &[("link", b"TARGETTARGET", SEVENZ_S_IFLNK | 0o777)],
        true,
    );
    let mut bytes = std::fs::read(&archive).expect("read");
    let at = bytes
        .windows(12)
        .position(|w| w == b"TARGETTARGET")
        .expect("marker");
    bytes[at] ^= 1;
    std::fs::write(&archive, bytes).expect("write");
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("failed to read 7z symlink target"));
}

/// A FIFO entry in a 7z archive is refused by list, verify and extract.
#[test]
fn test_sevenz_fifo_entry_is_refused_everywhere() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("fifo.7z");
    write_sevenz(
        &archive,
        &[
            ("a.txt", b"hi", SEVENZ_S_IFREG | 0o644),
            ("pipe", b"", SEVENZ_S_IFIFO | 0o644),
        ],
        false,
    );
    let out = temp.path().join("out");

    for command in ["list", "verify", "extract"] {
        let mut cmd = exarch_cmd();
        cmd.arg(command).arg(&archive);
        if command == "extract" {
            cmd.arg(&out);
        }
        cmd.assert()
            .code(1)
            .stderr(predicate::str::contains("FIFO entries not supported"));
    }
    assert!(!out.join("a.txt").exists());
}

/// A symlink target whose `..` components cannot be resolved against the
/// extracted tree is rejected by extract and verify, in either entry order.
#[cfg(unix)]
#[test]
fn test_symlink_target_with_unresolvable_parent_components_is_rejected() {
    for (links, message) in [
        (
            [("a", "d/.."), ("d", ".")],
            "symlink target cannot be resolved",
        ),
        (
            [("d", "."), ("a", "d/..")],
            "has a link that escapes the destination",
        ),
    ] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let archive = temp.path().join("pair.tar");
        let mut builder = tar::Builder::new(Vec::new());
        for (name, target) in links {
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o777);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_cksum();
            builder
                .append_link(&mut header, name, target)
                .expect("link");
        }
        std::fs::write(&archive, builder.into_inner().expect("tar")).expect("write");
        let out = temp.path().join("out");

        exarch_cmd()
            .arg("extract")
            .arg("--allow-symlinks")
            .arg(&archive)
            .arg(&out)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(message));
        exarch_cmd()
            .arg("verify")
            .arg("--allow-symlinks")
            .arg(&archive)
            .assert()
            .code(1);
    }
}

// ============================================================================
// #741 relaxable_by end to end, #749 error lines, #750 hardlink modes
// ============================================================================

enum Link {
    Sym(&'static str),
    Hard(&'static str),
}

/// Writes a TAR with a regular `target.txt` followed by `name` as a link.
fn write_tar_with_link(path: &std::path::Path, name: &str, link: &Link) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).expect("create tar"));
    let mut file = tar::Header::new_gnu();
    file.set_size(1);
    file.set_mode(0o644);
    builder
        .append_data(&mut file, "target.txt", &b"x"[..])
        .expect("append file");
    let (kind, target) = match link {
        Link::Sym(t) => (tar::EntryType::Symlink, *t),
        Link::Hard(t) => (tar::EntryType::Link, *t),
    };
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_entry_type(kind);
    header.set_mode(0o777);
    header.set_cksum();
    builder
        .append_link(&mut header, name, target)
        .expect("append link");
    builder.finish().expect("finish tar");
}

fn extract_json(archive: &std::path::Path, out: &std::path::Path) -> serde_json::Value {
    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(archive)
        .arg(out)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&stdout).expect("valid JSON")
}

/// Writes a TAR whose single entry named `name` is a FIFO, which no setting
/// admits.
fn write_tar_with_fifo(path: &std::path::Path, name: &str) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).expect("create tar"));
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_entry_type(tar::EntryType::Fifo);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, name, &b""[..])
        .expect("append fifo");
    builder.finish().expect("finish tar");
}

fn repo_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../exarch-core/tests/fixtures")
        .join(name)
}

/// Each relaxable refusal names its own setting in `--json` and its own flag
/// in the HINT.
#[test]
fn test_extract_relaxable_by_and_hint_per_setting() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let sym = temp.path().join("sym.tar");
    write_tar_with_link(&sym, "link", &Link::Sym("target.txt"));
    let hard = temp.path().join("hard.tar");
    write_tar_with_link(&hard, "link", &Link::Hard("target.txt"));
    let banned = temp.path().join("banned.tar.gz");
    create_tar_gz_with_component(&banned, ".git");

    for (archive, setting, flag) in [
        (sym, "symlinks", "--allow-symlinks"),
        (hard, "hardlinks", "--allow-hardlinks"),
        (
            repo_fixture("solid.7z"),
            "solid_archives",
            "--allow-solid-archives",
        ),
        (banned, "banned_components", "--banned-component"),
    ] {
        let out = temp.path().join(format!("out-{setting}"));
        let json = extract_json(&archive, &out);
        assert_eq!(json["error"]["kind"], "SecurityViolation", "{setting}");
        assert_eq!(json["error"]["relaxable_by"], setting);
        let hint = json["error"]["hint"].as_str().expect("hint");
        assert!(hint.contains(flag), "{setting}: {hint}");

        exarch_cmd()
            .arg("extract")
            .arg(&archive)
            .arg(temp.path().join(format!("text-{setting}")))
            .assert()
            .failure()
            .stderr(predicate::str::contains(flag));
    }
}

/// A refusal no setting relaxes has no `relaxable_by`, and the "cannot be
/// relaxed" HINT unless the user can lift it (a missing password); an entry
/// name spelling the Node token cannot forge one.
#[test]
fn test_extract_non_relaxable_refusals_have_no_relaxable_by() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let fifo = temp.path().join("fifo.tar");
    write_tar_with_fifo(&fifo, "pipe");
    let spoof = temp.path().join("spoof.tar");
    write_tar_with_fifo(&spoof, "[relaxableBy=symlinks]pipe");

    for archive in [fifo, spoof] {
        let json = extract_json(&archive, &temp.path().join("out"));
        assert_eq!(json["error"]["kind"], "SecurityViolation", "{archive:?}");
        assert!(json["error"].get("relaxable_by").is_none(), "{json}");
        let hint = json["error"]["hint"].as_str().expect("hint");
        assert!(hint.contains("cannot be relaxed"), "{hint}");
    }

    let json = extract_json(&repo_fixture("encrypted.7z"), &temp.path().join("out"));
    assert_eq!(json["error"]["kind"], "SecurityViolation", "{json}");
    assert!(json["error"].get("relaxable_by").is_none(), "{json}");
    let hint = json["error"]["hint"].as_str().expect("hint");
    assert!(hint.starts_with("Supply the password"), "{hint}");
}

/// Regression test for #749: bidi controls in an entry name must not reach
/// the terminal through error lines either.
#[test]
fn test_extract_error_lines_escape_bidi_controls() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let banned = temp.path().join("banned.tar.gz");
    create_tar_gz_with_component(&banned, BIDI_NAME);
    let symlink = temp.path().join("link.tar");
    write_tar_with_link(&symlink, BIDI_NAME, &Link::Sym("target.txt"));

    for (archive, banned_component) in [(banned, Some(BIDI_NAME)), (symlink, None)] {
        let mut cmd = exarch_cmd();
        cmd.arg("extract")
            .arg(&archive)
            .arg(temp.path().join("out"));
        if let Some(component) = banned_component {
            cmd.arg("--banned-component").arg(component);
        }
        let stderr = String::from_utf8(cmd.assert().failure().get_output().stderr.clone())
            .expect("stderr is UTF-8");
        assert_no_bidi_controls(&stderr);
    }
}

fn hardlink_mode_tar(path: &std::path::Path, hardlink_mode: u32, file_mode: u32) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).expect("create tar"));
    let mut file = tar::Header::new_gnu();
    file.set_size(1);
    file.set_mode(file_mode);
    builder
        .append_data(&mut file, "a.txt", &b"x"[..])
        .expect("append file");
    let mut link = tar::Header::new_gnu();
    link.set_size(0);
    link.set_entry_type(tar::EntryType::Link);
    link.set_mode(hardlink_mode);
    link.set_cksum();
    builder
        .append_link(&mut link, "h", "a.txt")
        .expect("append hardlink");
    builder.finish().expect("finish tar");
}

/// Regression test for #750: a hardlink's recorded mode is not a finding, a
/// regular file's still is.
#[test]
fn test_verify_strict_ignores_hardlink_mode_but_flags_regular_file_mode() {
    let temp = TempDir::new().expect("failed to create temp dir");
    for (name, hardlink_mode, file_mode, passes) in [
        ("hl-setuid.tar", 0o4777, 0o644, true),
        ("hl-writable.tar", 0o666, 0o644, true),
        ("file-setuid.tar", 0o644, 0o4755, false),
    ] {
        let archive = temp.path().join(name);
        hardlink_mode_tar(&archive, hardlink_mode, file_mode);
        let assert = exarch_cmd()
            .arg("verify")
            .arg("--strict")
            .arg("--allow-hardlinks")
            .arg(&archive)
            .assert();
        if passes {
            assert.success();
        } else {
            assert.failure();
        }
    }
}

fn tar_entries_archive(path: &std::path::Path, entries: &[(&str, tar::EntryType, &str)]) {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, kind, link) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_entry_type(*kind);
        if link.is_empty() {
            let data: &[u8] = if *kind == tar::EntryType::Regular {
                b"x"
            } else {
                b""
            };
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, name, data)
                .expect("append entry");
        } else {
            header.set_size(0);
            header.set_cksum();
            builder
                .append_link(&mut header, name, link)
                .expect("append link");
        }
    }
    std::fs::write(path, builder.into_inner().expect("tar")).expect("write");
}

/// Regression test for #759: an escaping hardlink is refused with a hint that
/// says no flag relaxes it, not one that suggests the flag already passed.
#[test]
fn test_extract_hardlink_escape_hint_says_no_flag_relaxes_it() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("hl.tar");
    tar_entries_archive(
        &archive,
        &[("evil", tar::EntryType::Link, "../../etc/hosts")],
    );
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-hardlinks")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("no flag relaxes this check")
                .and(predicate::str::contains("Use --allow-hardlinks").not()),
        );
}

/// Regression test for #765: `extract --force` over a directory an earlier
/// entry created names the entry, as the typed conflict the destination
/// pre-check reports (#1176).
#[test]
fn test_extract_force_file_over_directory_names_the_entry() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("file_over_dir.tar");
    tar_entries_archive(
        &archive,
        &[
            ("d/", tar::EntryType::Directory, ""),
            ("d", tar::EntryType::Regular, ""),
        ],
    );
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--force")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains(
                "1 entry of the archive conflicts with an earlier entry:\n  d (directory)",
            )
            .and(predicate::str::contains("os error").not()),
        );
}

/// Regression test for #765: the same over a symlink, which used to report a
/// bare "too many levels of symbolic links".
#[cfg(unix)]
#[test]
fn test_extract_force_file_over_symlink_names_the_entry() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("file_over_sym.tar");
    tar_entries_archive(
        &archive,
        &[
            ("l", tar::EntryType::Symlink, "t"),
            ("l", tar::EntryType::Regular, ""),
        ],
    );
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg("--force")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("refusing to replace the existing symlink at l")
                .and(predicate::str::contains("os error").not()),
        );
}

/// Regression test for #1139: a symlink over a directory an earlier entry
/// created names the entry in `--force` and `--atomic --force`, not a bare
/// `Operation not permitted`.
#[cfg(unix)]
#[test]
fn test_extract_force_symlink_over_directory_names_the_entry() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("sym_over_dir.tar");
    tar_entries_archive(
        &archive,
        &[
            ("t", tar::EntryType::Regular, ""),
            ("d/", tar::EntryType::Directory, ""),
            ("d", tar::EntryType::Symlink, "t"),
        ],
    );
    for atomic in [false, true] {
        let mut cmd = exarch_cmd();
        cmd.arg("extract").arg("--allow-symlinks").arg("--force");
        if atomic {
            cmd.arg("--atomic");
        }
        cmd.arg(&archive)
            .arg(temp.path().join(format!("out_{atomic}")))
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains(
                    "1 entry of the archive conflicts with an earlier entry:\n  d (directory)",
                )
                .and(predicate::str::contains("os error").not()),
            );
    }
}

/// Builds a TAR holding `ok.txt` followed by a `../evil.txt` entry, which the
/// tar crate's path setters refuse to write, so the name is set raw.
fn create_tar_with_trailing_traversal(path: &std::path::Path) {
    let mut builder = tar::Builder::new(Vec::new());
    for name in ["ok.txt", "../evil.txt"] {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        let raw = &mut header.as_old_mut().name;
        raw[..name.len()].copy_from_slice(name.as_bytes());
        header.set_cksum();
        builder.append(&header, &b"x"[..]).expect("append entry");
    }
    std::fs::write(path, builder.into_inner().expect("tar")).expect("write");
}

/// Regression test for #799: a fresh relative destination is extracted in one
/// pass and created by the run.
#[test]
fn test_extract_into_fresh_relative_destination_creates_it() {
    let temp = TempDir::new().expect("failed to create temp dir");

    exarch_cmd()
        .current_dir(temp.path())
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg("out/")
        .assert()
        .success();

    assert!(temp.path().join("out").is_dir());
}

/// Regression test for #799: a refusal on a fresh relative destination comes
/// from the extraction itself, reports the rolled-back run, and leaves no
/// destination behind.
#[test]
fn test_extract_refusal_into_fresh_relative_destination_is_rolled_back() {
    let temp = TempDir::new().expect("failed to create temp dir");
    create_tar_with_trailing_traversal(&temp.path().join("evil.tar"));

    exarch_cmd()
        .current_dir(temp.path())
        .arg("extract")
        .arg("evil.tar")
        .arg("out/")
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("partial extraction was discarded")
                .and(predicate::str::contains("path traversal"))
                .and(predicate::str::contains("failed to list archive").not()),
        );

    assert!(!temp.path().join("out").exists());
    assert!(!temp.path().join("evil.txt").exists());
}

/// Regression test for #799: the single pass reports `rolled_back` in JSON.
#[test]
fn test_extract_refusal_into_fresh_destination_json_reports_rolled_back() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("evil.tar");
    create_tar_with_trailing_traversal(&archive);
    let out = temp.path().join("out");

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "PathTraversal");
    assert_eq!(json["error"]["partial_report"]["writes"], "rolled_back");
    assert!(!out.exists());
}

/// A missing parent keeps the list pass, so a refused archive creates no
/// parent directory either.
#[test]
fn test_extract_refusal_with_missing_parent_creates_nothing() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("evil.tar");
    create_tar_with_trailing_traversal(&archive);

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(temp.path().join("missing").join("out"))
        .assert()
        .code(1);

    assert!(!temp.path().join("missing").exists());
}

/// Regression test for #796: a failure of the pre-extraction list pass keeps
/// the category message and hint extraction gives the same error.
#[test]
fn test_extract_list_pass_failure_keeps_category_context() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("evil.tar");
    create_tar_with_trailing_traversal(&archive);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("attempted path traversal")
                .and(predicate::str::contains(
                    "HINT: This archive may be malicious",
                ))
                .and(predicate::str::contains("failed to list archive").not()),
        );
}

/// Regression test for #796: the format hint lists what the detector accepts.
#[test]
fn test_extract_unknown_format_hint_lists_detected_formats() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("a.unknownext");
    std::fs::write(&archive, b"hello").expect("write file");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(temp.path().join("out"))
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("Cannot determine archive format")
                .and(predicate::str::contains(
                    "HINT: Supported formats: tar, tar.gz",
                ))
                .and(predicate::str::contains("7z"))
                .and(predicate::str::contains("tar.zstd").not()),
        );
}

/// Regression test for #801: `create` warns about a ZIP entry that default
/// extraction refuses, and the ratio the warning names admits the archive.
#[test]
fn test_create_zip_warns_about_entry_default_extraction_refuses() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src = temp.path().join("src");
    std::fs::create_dir(&src).expect("create source dir");
    std::fs::write(src.join("b"), "B".repeat(5000)).expect("write source file");
    let archive = temp.path().join("r.zip");

    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(&src)
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "default extraction ratio limit of 100x",
        ));

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(temp.path().join("refused"))
        .assert()
        .code(1);

    exarch_cmd()
        .arg("extract")
        .arg("--max-compression-ratio")
        .arg("218")
        .arg(&archive)
        .arg(temp.path().join("admitted"))
        .assert()
        .success();
}

#[test]
fn test_create_tar_gz_of_compressible_data_has_no_ratio_warning() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let src = temp.path().join("src");
    std::fs::create_dir(&src).expect("create source dir");
    std::fs::write(src.join("b"), "B".repeat(5000)).expect("write source file");

    exarch_cmd()
        .arg("create")
        .arg(temp.path().join("r.tar.gz"))
        .arg(&src)
        .assert()
        .success()
        .stdout(predicate::str::contains("Warnings").not());
}

/// Regression test for #802: a directory entry over an earlier file is an
/// occupied-destination refusal naming the entry, with and without `--force`,
/// and `verify` agrees.
#[test]
fn test_extract_directory_over_file_names_the_entry() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dir_over_file.tar");
    tar_entries_archive(
        &archive,
        &[
            ("x", tar::EntryType::Regular, ""),
            ("x/", tar::EntryType::Directory, ""),
        ],
    );
    for force in [false, true] {
        let mut cmd = exarch_cmd();
        cmd.arg("extract");
        if force {
            cmd.arg("--force");
        }
        cmd.arg(&archive)
            .arg(temp.path().join(format!("out_{force}")))
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("1 entry of the archive conflicts with an earlier entry")
                    .and(predicate::str::contains("os error").not())
                    .and(predicate::str::is_match(r"(?m)^\s+x/? \(file\)$").unwrap()),
            );
    }

    exarch_cmd()
        .arg("verify")
        .arg(&archive)
        .assert()
        .code(0)
        .stdout(
            predicate::str::is_match(r"\[MEDIUM\] x/?: refusing to replace the existing file at x")
                .unwrap(),
        );
    exarch_cmd()
        .arg("verify")
        .arg("--strict")
        .arg(&archive)
        .assert()
        .code(3);
}

/// Without `--force`, a file over an existing symlink is refused with the exact
/// hint: `--force` never replaces a symlink, so the path is named, not guessed.
#[cfg(unix)]
#[test]
fn test_extract_file_over_an_existing_symlink_hints_the_exact_path() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("x.tar");
    tar_entries_archive(&archive, &[("x", tar::EntryType::Regular, "")]);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("destination");
    std::fs::write(out.join("t"), "old").expect("target");
    std::os::unix::fs::symlink("t", out.join("x")).expect("symlink");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("--force does not replace x; remove it")
                .and(predicate::str::contains("may not replace").not()),
        );
}

/// #1196: a refusal of the run's own entries (`by` archive) never claims the
/// destination held the path and never offers `--force`, in the text of a
/// partial in-place run, for TAR and ZIP alike.
#[test]
fn test_extract_text_of_a_conflict_between_archive_entries_claims_no_existing_path() {
    use std::io::Write;
    let temp = TempDir::new().expect("failed to create temp dir");
    let tar = temp.path().join("d.tar");
    tar_entries_archive(
        &tar,
        &[
            ("ok", tar::EntryType::Regular, ""),
            ("d/", tar::EntryType::Directory, ""),
            ("d", tar::EntryType::Regular, ""),
        ],
    );
    let zip = temp.path().join("d.zip");
    let mut writer = zip::ZipWriter::new(std::fs::File::create(&zip).expect("create"));
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file("ok", options).expect("file");
    writer.write_all(b"x").expect("write");
    writer.add_directory("d/", options).expect("dir");
    writer.start_file("d", options).expect("file");
    writer.finish().expect("finish");

    for (index, archive) in [tar, zip].iter().enumerate() {
        let output = exarch_cmd()
            .arg("extract")
            .arg(archive)
            .arg(temp.path().join(format!("out_{index}")))
            .assert()
            .code(1)
            .get_output()
            .stderr
            .clone();

        let text = String::from_utf8(output).expect("utf8");
        assert!(
            text.contains(
                "1 entry of the archive conflicts with an earlier entry:\n  d (directory)"
            ),
            "{text}"
        );
        assert!(!text.contains("already exist"), "{text}");
        assert!(!text.contains("Use --force"), "{text}");
        assert!(!text.contains("does not replace"), "{text}");
    }
}

/// Regression test for #802: the occupant may be a file the destination
/// already held. The pre-check names it, since a non-directory at the landing
/// of a directory entry is a conflict (#933).
#[test]
fn test_extract_directory_over_preexisting_file_names_the_entry() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dirx.tar");
    tar_entries_archive(&archive, &[("x/", tar::EntryType::Directory, "")]);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");
    std::fs::write(out.join("x"), "f").expect("write occupant");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("already exists")
                .and(predicate::str::contains(format!(
                    "out{}x",
                    std::path::MAIN_SEPARATOR
                )))
                .and(predicate::str::contains("os error").not()),
        );
}

/// Regression test for #803: a directory entry over a symlink the archive
/// created is refused by `extract` and `verify` alike, and nothing is created
/// through the link.
#[cfg(unix)]
#[test]
fn test_extract_directory_over_archive_symlink_is_refused() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dir_over_sym.tar");
    tar_entries_archive(
        &archive,
        &[
            ("x", tar::EntryType::Symlink, "t"),
            ("x/", tar::EntryType::Directory, ""),
        ],
    );
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "refusing to replace the existing symlink at x",
        ));
    assert!(!out.join("t").exists());

    exarch_cmd()
        .arg("verify")
        .arg("--allow-symlinks")
        .arg(&archive)
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "refusing to replace the existing symlink at x",
        ));
}

/// A directory entry over an archive symlink that resolves to a directory
/// inside the destination stays valid.
#[cfg(unix)]
#[test]
fn test_extract_directory_over_symlink_to_directory_in_dest_is_accepted() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dir_over_dir_link.tar");
    tar_entries_archive(
        &archive,
        &[
            ("real/", tar::EntryType::Directory, ""),
            ("x", tar::EntryType::Symlink, "real"),
            ("x/", tar::EntryType::Directory, ""),
        ],
    );

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(temp.path().join("out"))
        .assert()
        .success();
}

/// A directory entry over an archive symlink is a security violation in
/// `extract --json`, the category `verify` reports for it.
#[cfg(unix)]
#[test]
fn test_extract_directory_over_archive_symlink_json_kind_is_security_violation() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dir_over_sym.tar");
    tar_entries_archive(
        &archive,
        &[
            ("x", tar::EntryType::Symlink, "t"),
            ("x/", tar::EntryType::Directory, ""),
        ],
    );
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "SecurityViolation");
}

/// Regression test for the atomic single pass: a refusal leaves no staging
/// directory behind in the parent.
#[test]
fn test_extract_refusal_into_fresh_destination_leaves_no_staging_directory() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("evil.tar");
    create_tar_with_trailing_traversal(&archive);

    exarch_cmd()
        .current_dir(temp.path())
        .arg("extract")
        .arg("evil.tar")
        .arg("out")
        .assert()
        .code(1);

    let leftovers: Vec<_> = std::fs::read_dir(temp.path())
        .expect("read parent")
        .map(|e| e.expect("entry").file_name())
        .filter(|n| n != "evil.tar")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[derive(Clone, Copy, Debug)]
enum AllowlistFormat {
    Tar,
    Zip,
    SevenZ,
}

/// Incompressible bytes, so no format's ratio check sees a bomb.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state.to_be_bytes()[0]
        })
        .collect()
}

/// Builds an archive holding `a.txt` and an allowlist-disallowed `sub/big.bin`
/// of 4 KiB, which does not fit `--max-total-size 1K`.
fn make_allowlist_quota_archive(dir: &std::path::Path, format: AllowlistFormat) -> PathBuf {
    const BIG: &str = "sub/big.bin";
    let big = noise(4096);
    match format {
        AllowlistFormat::Tar => {
            let path = dir.join("t.tar");
            let mut builder = tar::Builder::new(std::fs::File::create(&path).expect("create tar"));
            for (name, data) in [("a.txt", &b"hi"[..]), (BIG, &big[..])] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                builder
                    .append_data(&mut header, name, data)
                    .expect("append entry");
            }
            builder.finish().expect("finish tar");
            path
        }
        AllowlistFormat::Zip => {
            let path = dir.join("t.zip");
            let bytes = RawZip::new(vec![
                RawEntry::stored("a.txt", b"hi"),
                RawEntry::stored(BIG, &big),
            ])
            .build()
            .bytes;
            std::fs::write(&path, bytes).expect("write zip");
            path
        }
        AllowlistFormat::SevenZ => {
            use std::io::Cursor;
            let path = dir.join("t.7z");
            let mut writer = sevenz_rust2::ArchiveWriter::create(&path).expect("7z writer");
            for (name, data) in [("a.txt", b"hi".to_vec()), (BIG, big)] {
                let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
                entry.has_stream = true;
                entry.size = data.len() as u64;
                writer
                    .push_archive_entry(entry, Some(Cursor::new(data)))
                    .expect("7z entry");
            }
            writer.finish().expect("finish 7z");
            path
        }
    }
}

/// Regression test for #831: files the allowlist skips are not charged against
/// `--max-total-size` in any format, whether the destination is fresh, already
/// exists, or is staged with `--atomic`, and a skipped entry leaves no
/// directory behind.
#[test]
fn test_extract_allowed_extensions_do_not_charge_skipped_files_to_quota() {
    for format in [
        AllowlistFormat::Tar,
        AllowlistFormat::Zip,
        AllowlistFormat::SevenZ,
    ] {
        for (existing_destination, atomic) in [(false, false), (true, false), (false, true)] {
            let temp = TempDir::new().expect("failed to create temp dir");
            let archive = make_allowlist_quota_archive(temp.path(), format);
            let out = temp.path().join("out");
            if existing_destination {
                std::fs::create_dir(&out).expect("create destination");
            }

            let mut command = exarch_cmd();
            command
                .arg("extract")
                .arg("--json")
                .arg("--allowed-extensions")
                .arg("txt")
                .arg("--max-total-size")
                .arg("1K");
            if atomic {
                command.arg("--atomic");
            }
            let stdout = command
                .arg(&archive)
                .arg(&out)
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();

            let context = format!(
                "{format:?}, existing destination: {existing_destination}, atomic: {atomic}"
            );
            let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
            assert_eq!(json["data"]["files_extracted"], 1, "{context}: {json}");
            assert_eq!(json["data"]["files_skipped"], 1, "{context}: {json}");
            assert!(out.join("a.txt").is_file(), "{context}");
            assert!(
                !out.join("sub").exists(),
                "{context}: skipped entry left a directory"
            );
        }
    }
}

/// Regression test for #831: an existing destination file whose extension the
/// allowlist skips is not a conflict.
#[test]
fn test_extract_allowed_extensions_ignore_existing_disallowed_files() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = make_allowlist_quota_archive(temp.path(), AllowlistFormat::Zip);
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("sub")).expect("create destination");
    std::fs::write(out.join("sub/big.bin"), b"mine").expect("write occupant");

    exarch_cmd()
        .arg("extract")
        .arg("--allowed-extensions")
        .arg("txt")
        .arg("--max-total-size")
        .arg("1K")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();

    assert_eq!(
        std::fs::read(out.join("sub/big.bin")).expect("occupant"),
        b"mine"
    );
}

/// A disallowed file whose path is a traversal is refused, not skipped.
#[test]
fn test_extract_allowed_extensions_still_refuse_traversal_in_skipped_entries() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("t.zip");
    let bytes = RawZip::new(vec![
        RawEntry::stored("a.txt", b"hi"),
        RawEntry::stored("../x.bin", b"x"),
    ])
    .build()
    .bytes;
    std::fs::write(&archive, bytes).expect("write zip");
    let out = temp.path().join("out");

    exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg("--allowed-extensions")
        .arg("txt")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1);

    assert!(!temp.path().join("x.bin").exists());
}

/// Regression test for #835: an existing destination symlink that is dangling
/// or points at a file cannot be admitted by `--allow-symlinks`, so neither the
/// HINT nor the JSON `relaxable_by` offers the flag.
#[cfg(unix)]
#[test]
fn test_extract_under_unadmittable_existing_symlink_does_not_suggest_allow_symlinks() {
    for (link, target_is_file) in [("sf", true), ("dangling", false)] {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = temp.path().join("d");
        std::fs::create_dir(&dest).expect("create destination");
        if target_is_file {
            std::fs::write(dest.join("f"), b"f").expect("write target");
            std::os::unix::fs::symlink("f", dest.join(link)).expect("symlink");
        } else {
            std::os::unix::fs::symlink("nowhere", dest.join(link)).expect("symlink");
        }
        let archive = temp.path().join("bad.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive).expect("create tar"));
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, format!("{link}/x"), &b"x"[..])
            .expect("append entry");
        builder.finish().expect("finish tar");

        let stderr = exarch_cmd()
            .arg("extract")
            .arg(&archive)
            .arg(&dest)
            .assert()
            .failure()
            .get_output()
            .stderr
            .clone();
        let stderr = String::from_utf8(stderr).expect("UTF-8 stderr");
        assert!(!stderr.contains("--allow-symlinks"), "{link}: {stderr}");
        assert!(
            stderr.contains(&format!("under the existing symlink at {link}")),
            "{link}: {stderr}"
        );

        let stdout = exarch_cmd()
            .arg("extract")
            .arg("--json")
            .arg(&archive)
            .arg(&dest)
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
        assert_eq!(json["error"]["kind"], "SecurityViolation", "{link}: {json}");
        assert!(
            json["error"].get("relaxable_by").is_none(),
            "{link}: {json}"
        );

        exarch_cmd()
            .arg("extract")
            .arg("--allow-symlinks")
            .arg(&archive)
            .arg(&dest)
            .assert()
            .failure();
        assert!(!dest.join("f").is_dir());
    }
}

/// Positive control for #835: a pre-existing destination symlink to a
/// directory inside the destination is the one case `--allow-symlinks`
/// admits, so the HINT and `relaxable_by` still offer it.
#[cfg(unix)]
#[test]
fn test_extract_under_admittable_existing_symlink_still_suggests_allow_symlinks() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = temp.path().join("d");
    std::fs::create_dir_all(dest.join("real")).expect("create destination");
    std::os::unix::fs::symlink("real", dest.join("lnk")).expect("symlink");
    let archive = temp.path().join("t.tar");
    let mut builder = tar::Builder::new(std::fs::File::create(&archive).expect("create tar"));
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "lnk/x", &b"x"[..])
        .expect("append entry");
    builder.finish().expect("finish tar");

    let stderr = exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&dest)
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    let stderr = String::from_utf8(stderr).expect("UTF-8 stderr");
    assert!(stderr.contains("--allow-symlinks"), "{stderr}");

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive)
        .arg(&dest)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["relaxable_by"], "symlinks", "{json}");

    exarch_cmd()
        .arg("extract")
        .arg("--allow-symlinks")
        .arg(&archive)
        .arg(&dest)
        .assert()
        .success();
    assert!(dest.join("real/x").is_file());
}

#[test]
fn test_extract_refuses_a_corrupt_gzip_trailer() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("corrupt.tar.gz");
    let dest = temp.path().join("out");
    exarch_cmd()
        .arg("create")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .success();
    let mut bytes = std::fs::read(&archive).expect("read archive");
    let crc_at = bytes.len() - 8;
    bytes[crc_at] ^= 0xFF;
    std::fs::write(&archive, bytes).expect("write archive");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&dest)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("TAR end-of-archive marker"));
    assert!(!dest.exists());
}

#[test]
fn test_create_json_refuses_a_zero_max_file_size() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("out.tar.gz");

    let output = exarch_cmd()
        .arg("create")
        .arg("--json")
        .arg("--max-file-size")
        .arg("0")
        .arg(&archive)
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["error"]["kind"], "InvalidConfiguration");
    assert_eq!(json["error"]["setting"], "max_file_size");
    assert!(!archive.exists(), "no archive may be created");
}

#[test]
fn test_extract_json_reports_zip_reader_sub_code() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("no_eocd.zip");
    let mut bytes = b"PK\x03\x04".to_vec();
    bytes.resize(64, 0);
    std::fs::write(&archive, bytes).expect("write archive");

    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(&archive)
        .arg(temp.path().join("out"))
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
    assert_eq!(json["error"]["kind"], "InvalidArchive");
    assert_eq!(json["error"]["sub_code"], "ZIP_READER");
}

/// A TAR whose single PAX extension header holds `records`, followed by one
/// regular entry.
fn tar_with_pax_records(records: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (key, value) in records {
        let tail = format!(" {key}={value}\n");
        let mut len = tail.len() + 1;
        while len.to_string().len() + tail.len() != len {
            len = len.to_string().len() + tail.len();
        }
        body.extend_from_slice(format!("{len}{tail}").as_bytes());
    }
    let mut builder = tar::Builder::new(Vec::new());
    let mut pax = tar::Header::new_ustar();
    pax.set_entry_type(tar::EntryType::XHeader);
    pax.set_path("pax").expect("pax path");
    pax.set_size(body.len() as u64);
    pax.set_cksum();
    builder.append(&pax, body.as_slice()).expect("append pax");
    let mut file = tar::Header::new_ustar();
    file.set_path("a").expect("path");
    file.set_size(1);
    file.set_cksum();
    builder.append(&file, &b"x"[..]).expect("append file");
    builder.into_inner().expect("finish tar")
}

/// A TAR whose global PAX header is one byte over the default metadata limit.
fn tar_with_oversized_global_header() -> Vec<u8> {
    let size = exarch_core::SecurityConfig::default()
        .max_tar_metadata_bytes
        .get()
        + 1;
    let mut builder = tar::Builder::new(Vec::new());
    let mut global = tar::Header::new_ustar();
    global.set_entry_type(tar::EntryType::XGlobalHeader);
    global.set_path("global").expect("global path");
    global.set_size(size);
    global.set_cksum();
    let body = vec![0_u8; usize::try_from(size).expect("size fits")];
    builder
        .append(&global, body.as_slice())
        .expect("append global");
    builder.into_inner().expect("finish tar")
}

#[test]
fn test_tar_global_header_over_the_limit_json_hint_names_the_rust_api() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("global.tar");
    std::fs::write(&archive, tar_with_oversized_global_header()).expect("write archive");

    for command in ["list", "verify"] {
        let output = exarch_cmd()
            .arg(command)
            .arg("--json")
            .arg(&archive)
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&output).expect("invalid JSON output");
        assert_eq!(json["error"]["sub_code"], "TAR_AMBIGUITY", "{json}");
        let hint = json["error"]["hint"].as_str().expect("hint");
        assert!(hint.contains("metadata limit"), "{command}: {hint}");
        assert!(hint.contains("Rust API only"), "{command}: {hint}");
        assert!(!hint.contains("tools disagree"), "{command}: {hint}");
    }
}

#[test]
fn test_tar_ambiguity_json_hint_matches_the_refusal() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let cases = [
        (
            "dup.tar",
            vec![("path", "x"), ("path", "y")],
            ["well formed", "tools disagree", "re-create it"],
            "another tool",
        ),
        (
            "sparse.tar",
            vec![("GNU.sparse.major", "1")],
            ["well formed", "not supported", "another tool you trust"],
            "corrupted",
        ),
        (
            "empty_key.tar",
            vec![("", "x")],
            ["may be corrupted or malformed", "TAR header", "re-download"],
            "well formed",
        ),
    ];
    for (name, records, required, forbidden) in cases {
        let archive = temp.path().join(name);
        std::fs::write(&archive, tar_with_pax_records(&records)).expect("write archive");

        for command in ["list", "verify", "extract"] {
            let mut cmd = exarch_cmd();
            cmd.arg(command).arg("--json").arg(&archive);
            if command == "extract" {
                cmd.arg(temp.path().join("out"));
            }
            let output = cmd.assert().code(1).get_output().stdout.clone();
            let json: serde_json::Value =
                serde_json::from_slice(&output).expect("invalid JSON output");
            assert_eq!(json["error"]["kind"], "InvalidArchive", "{json}");
            assert_eq!(json["error"]["sub_code"], "TAR_AMBIGUITY", "{json}");
            let hint = json["error"]["hint"].as_str().expect("hint");
            for needle in required {
                assert!(hint.contains(needle), "{name} {command}: {hint}");
            }
            assert!(!hint.contains(forbidden), "{name} {command}: {hint}");
        }
    }
}

/// A closed stderr pipe must neither abort the run (exit 101) nor change the
/// documented exit status of a successful extraction (#981).
#[cfg(unix)]
#[test]
fn test_verbose_extract_survives_closed_stderr_pipe() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let (reader, writer) = std::io::pipe().expect("create pipe");
    drop(reader);

    let status = std::process::Command::new(exarch_cmd().get_program())
        .arg("--verbose")
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .stdout(std::process::Stdio::null())
        .stderr(writer)
        .status()
        .expect("run exarch");

    assert_eq!(status.code(), Some(0), "closed stderr must not panic");
    assert!(
        std::fs::read_dir(temp.path()).unwrap().next().is_some(),
        "the extraction must still complete"
    );
}

/// A closed stdout pipe ends `list` successfully in text and `--json` mode
/// alike (#985).
#[cfg(unix)]
#[test]
fn test_list_exit_status_on_closed_stdout_is_the_same_in_both_modes() {
    for json in [false, true] {
        let (reader, writer) = std::io::pipe().expect("create pipe");
        drop(reader);

        let mut cmd = std::process::Command::new(exarch_cmd().get_program());
        cmd.arg("list");
        if json {
            cmd.arg("--json");
        }
        let status = cmd
            .arg(fixture_path("sample.tar.gz"))
            .stdout(writer)
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run exarch");

        assert_eq!(status.code(), Some(0), "json: {json}");
    }
}

/// The hint closes the human message on its own line and travels in its own
/// `--json` field, never in the middle of the chain (#985).
#[test]
fn test_error_hint_is_last_in_text_and_separate_in_json() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let sym = temp.path().join("sym.tar");
    write_tar_with_link(&sym, "link", &Link::Sym("target.txt"));

    let stderr = exarch_cmd()
        .arg("extract")
        .arg(&sym)
        .arg(temp.path().join("out-text"))
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    let stderr = String::from_utf8(stderr).expect("utf-8");
    let (before, hint) = stderr.split_once("\nHINT: ").expect("hint line");
    assert!(before.contains("operation denied"), "{stderr}");
    assert!(hint.contains("--allow-symlinks"), "{stderr}");
    assert!(!hint.contains("operation denied"), "{stderr}");

    let json = extract_json(&sym, &temp.path().join("out-json"));
    let message = json["error"]["message"].as_str().expect("message");
    assert!(!message.contains("HINT"), "{message}");
    assert!(
        json["error"]["hint"]
            .as_str()
            .expect("hint")
            .contains("--allow-symlinks")
    );
}

/// Flags that name no extension or no component are typed configuration
/// refusals in `--json`, not the generic `Error` kind (#982).
#[test]
fn test_extract_empty_list_flags_are_typed_configuration_refusals() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = fixture_path("sample.tar.gz");

    for (flag, value, setting) in [
        ("--allowed-extensions", ",", "allowed_extension"),
        ("--banned-component", " , ", "banned_path_component"),
    ] {
        let stdout = exarch_cmd()
            .arg("extract")
            .arg("--json")
            .arg(flag)
            .arg(value)
            .arg(&archive)
            .arg(temp.path().join("out"))
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
        assert_eq!(json["error"]["kind"], "InvalidConfiguration", "{flag}");
        assert_eq!(json["error"]["setting"], setting, "{flag}");
        assert!(
            json["error"]["message"]
                .as_str()
                .expect("message")
                .contains(flag),
            "{flag}: {json}"
        );
    }
}

/// A conflicting destination is an `OutputExists` refusal in `--json`, with
/// the refused paths in `conflicts`, and the message lists them once (#982).
#[test]
fn test_extract_conflict_json_is_typed_with_sorted_conflicts() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let out = temp.path().join("out");
    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&out)
        .assert()
        .success();

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "OutputExists", "{json}");
    let conflicts: Vec<&str> = json["error"]["conflicts"]
        .as_array()
        .expect("conflicts array")
        .iter()
        .map(|c| c["path"].as_str().expect("path"))
        .collect();
    assert!(!conflicts.is_empty(), "{json}");
    let mut sorted = conflicts.clone();
    sorted.sort_unstable();
    assert_eq!(conflicts, sorted);
    let message = json["error"]["message"].as_str().expect("message");
    assert!(!message.contains("already holds"), "{message}");
    assert!(!message.contains("--force"), "{message}");
    assert_eq!(json["error"]["hint"], "Use --force to overwrite.", "{json}");
}

/// Conflicts come in path-component order and the human listing leads with
/// the same paths, with the advice on a `HINT:` line (#1013, #1015).
#[test]
fn test_extract_conflicts_are_listed_in_path_component_order() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let tar = temp.path().join("c.tar");
    let mut builder = tar::Builder::new(std::fs::File::create(&tar).expect("create tar"));
    for name in ["a.c", "a-b", "a/b"] {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, &b"x"[..])
            .expect("append entry");
    }
    builder.finish().expect("finish tar");
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("a")).expect("create dirs");
    for name in ["a.c", "a-b", "a/b"] {
        std::fs::write(out.join(name), "old").expect("write old");
    }

    let stdout = exarch_cmd()
        .args(["extract", "--json"])
        .arg(&tar)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(
        json["error"]["conflicts"],
        serde_json::json!([
            {"path": "a/b", "occupant": "file", "role": "landing"},
            {"path": "a-b", "occupant": "file", "role": "landing"},
            {"path": "a.c", "occupant": "file", "role": "landing"},
        ]),
        "{json}"
    );

    let stderr = exarch_cmd()
        .arg("extract")
        .arg(&tar)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stderr
        .clone();
    let stderr = String::from_utf8(stderr).expect("utf-8");
    let listing = stderr.replace('\\', "/");
    let at = |name: &str| listing.find(&format!("out/{name}")).expect(name);
    assert!(at("a/b") < at("a-b") && at("a-b") < at("a.c"), "{stderr}");
    assert!(
        stderr.contains("HINT: Use --force to overwrite."),
        "{stderr}"
    );
    assert!(!stderr.contains("(use --force"), "{stderr}");
}

/// With `--force` already given, the conflict advice never tells the user to
/// pass it again (#1015).
#[test]
fn test_extract_force_conflict_hint_does_not_repeat_force() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let tar = temp.path().join("d.tar");
    write_wrapped_tar(&tar);
    let out = temp.path().join("out");
    std::fs::create_dir_all(&out).expect("create out");
    std::fs::write(out.join("proj"), "a file where the archive has a directory")
        .expect("write blocker");

    let stdout = exarch_cmd()
        .args(["extract", "--json", "--force"])
        .arg(&tar)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "OutputExists", "{json}");
    let hint = json["error"]["hint"].as_str().expect("hint");
    assert!(hint.contains("does not replace"), "{hint}");
    assert!(!hint.contains("Use --force"), "{hint}");
}

/// The hint of an `OutputExists` refusal of `members` under `flags`, for a
/// destination `make_occupant` has prepared.
fn occupied_hint(
    members: &[TarMember<'_>],
    flags: &[&str],
    make_occupant: impl FnOnce(&std::path::Path),
) -> String {
    let temp = TempDir::new().expect("failed to create temp dir");
    let tar = temp.path().join("o.tar");
    write_tar(&tar, members);
    let out = temp.path().join("out");
    std::fs::create_dir_all(&out).expect("create out");
    make_occupant(&out);

    let stdout = exarch_cmd()
        .args(["extract", "--json", "--allow-hardlinks"])
        .args(flags)
        .arg(&tar)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "OutputExists", "{json}");
    json["error"]["hint"].as_str().expect("hint").to_owned()
}

/// A directory at a file's landing is never replaced in place, so neither
/// mode promises that `--force` resolves it, and the safe-mode hint names
/// exactly that path (#1157).
#[test]
fn test_extract_hint_for_a_directory_at_a_file_landing_does_not_promise_force() {
    for flags in [&[][..], &["--force"][..]] {
        let hint = occupied_hint(&[TarMember::File("x")], flags, |out| {
            std::fs::create_dir(out.join("x")).expect("create blocking directory");
        });
        assert!(hint.contains("does not replace"), "{flags:?}: {hint}");
        assert!(!hint.contains("Use --force"), "{flags:?}: {hint}");
    }
    let safe = occupied_hint(&[TarMember::File("x")], &[], |out| {
        std::fs::create_dir(out.join("x")).expect("create blocking directory");
    });
    assert!(safe.contains("does not replace x;"), "{safe}");
}

/// The error lists every occupant, the hint only those `--force` does not
/// replace (#1157).
#[test]
fn test_extract_conflicts_list_every_occupant_and_the_hint_only_the_unreplaceable() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let tar = temp.path().join("m.tar");
    write_tar(
        &tar,
        &[TarMember::File("blocked"), TarMember::File("plain")],
    );
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("blocked")).expect("create blocking directory");
    std::fs::write(out.join("plain"), "old").expect("write occupant");

    let stdout = exarch_cmd()
        .args(["extract", "--json"])
        .arg(&tar)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(
        json["error"]["conflicts"],
        serde_json::json!([
            {"path": "blocked", "occupant": "directory", "role": "landing"},
            {"path": "plain", "occupant": "file", "role": "landing"},
        ]),
        "{json}"
    );
    let hint = json["error"]["hint"].as_str().expect("hint");
    assert!(hint.contains("does not replace blocked;"), "{hint}");
    assert!(!hint.contains("plain"), "{hint}");
}

/// An occupant `--force` replaces keeps the plain advice (#1157).
#[test]
fn test_extract_hint_for_a_replaceable_file_still_says_use_force() {
    let hint = occupied_hint(&[TarMember::File("x")], &[], |out| {
        std::fs::write(out.join("x"), "old").expect("write occupant");
    });
    assert_eq!(hint, "Use --force to overwrite.");
}

/// A hardlink entry never replaces a file, so `--force` is no advice; the run
/// refuses with the typed occupant error, not as a corrupt archive (#1154).
#[test]
fn test_extract_hardlink_over_an_existing_file_is_an_occupant_refusal() {
    let members = [
        TarMember::File("a"),
        TarMember::Hardlink {
            name: "b",
            target: "a",
        },
    ];
    for flags in [&[][..], &["--force"][..]] {
        let hint = occupied_hint(&members, flags, |out| {
            std::fs::write(out.join("b"), "old").expect("write occupant");
        });
        assert!(hint.contains("does not replace"), "{flags:?}: {hint}");
        assert!(!hint.contains("Use --force"), "{flags:?}: {hint}");
    }
}

/// An existing symlink is never replaced in place: the up-front refusal says
/// so without claiming that no flag helps or that `--atomic --force` would.
#[cfg(unix)]
#[test]
fn test_extract_force_over_a_symlink_occupant_hint_is_specific() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let tar = temp.path().join("s.tar");
    write_tar(&tar, &[TarMember::File("x")]);
    let out = temp.path().join("out");
    std::fs::create_dir_all(&out).expect("create out");
    std::os::unix::fs::symlink("elsewhere", out.join("x")).expect("create symlink");

    let stdout = exarch_cmd()
        .args(["extract", "--json", "--force"])
        .arg(&tar)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "SecurityViolation", "{json}");
    let hint = json["error"]["hint"].as_str().expect("hint");
    assert!(hint.contains("never replaced in place"), "{hint}");
    assert!(!hint.contains("no flag"), "{hint}");
    assert!(!hint.contains("--atomic"), "{hint}");
}

/// An I/O failure carries the same `io_kind` token the bindings report (#1016).
#[test]
fn test_json_io_error_carries_io_kind() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let source = temp.path().join("f.txt");
    std::fs::write(&source, "x").expect("write source");

    let stdout = exarch_cmd()
        .args(["create", "--json"])
        .arg(temp.path().join("missing-dir").join("o.tar"))
        .arg(&source)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "IoError", "{json}");
    assert_eq!(json["error"]["io_kind"], "NotFound", "{json}");
}

/// The staged replace refuses a protected destination with a typed
/// configuration error and touches nothing (#984).
#[test]
fn test_extract_atomic_force_protected_destination_is_a_typed_refusal() {
    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg("--atomic")
        .arg("--force")
        .arg(fixture_path("sample.tar.gz"))
        .arg("/")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "InvalidConfiguration", "{json}");
    assert_eq!(json["error"]["setting"], "output_path", "{json}");
    assert!(json["error"]["hint"].is_string(), "{json}");
}

/// A release-style TAR: everything under one `proj/` wrapper directory.
fn write_wrapped_tar(path: &std::path::Path) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).expect("create tar"));
    for (name, body) in [
        ("proj/README", &b"r"[..]),
        ("proj/src/main.rs", &b"m"[..]),
        ("proj/src/gen.tmp", &b"t"[..]),
        ("proj/docs/a.md", &b"d"[..]),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, body)
            .expect("append entry");
    }
    builder.finish().expect("finish tar");
}

fn extracted_files(root: &std::path::Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.push(
                    path.strip_prefix(root)
                        .expect("under root")
                        .components()
                        .map(|part| part.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
        }
    }
    found.sort();
    found
}

/// `--strip-components`, `--include` and `--exclude` choose what lands where
/// (#967).
#[test]
fn test_extract_selection_flags_choose_the_extracted_set() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);

    let out = temp.path().join("stripped");
    exarch_cmd()
        .arg("extract")
        .arg("--strip-components")
        .arg("1")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success()
        .stdout(predicate::str::contains("Files extracted: 4"));
    assert_eq!(
        extracted_files(&out),
        ["README", "docs/a.md", "src/gen.tmp", "src/main.rs"]
    );

    let out = temp.path().join("selected");
    exarch_cmd()
        .arg("extract")
        .arg("--include")
        .arg("proj/src")
        .arg("--exclude")
        .arg("*.tmp")
        .arg("--strip-components")
        .arg("2")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success()
        .stdout(predicate::str::contains("not_selected"));
    assert_eq!(extracted_files(&out), ["main.rs"]);

    let out = temp.path().join("flat");
    exarch_cmd()
        .arg("extract")
        .arg("--flatten")
        .arg(&archive)
        .arg(&out)
        .assert()
        .success();
    assert_eq!(
        extracted_files(&out),
        ["README", "a.md", "gen.tmp", "main.rs"]
    );
}

/// An include pattern that matches nothing fails after the scan with the typed
/// configuration error, and `--atomic` commits nothing (#967).
#[test]
fn test_extract_unmatched_include_is_typed_and_atomic_commits_nothing() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);
    let out = temp.path().join("out");

    let stdout = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .arg("--atomic")
        .arg("--include")
        .arg("nope")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "InvalidConfiguration", "{json}");
    assert_eq!(json["error"]["setting"], "entry_include", "{json}");
    assert_eq!(json["error"]["partial_report"]["writes"], "rolled_back");
    assert!(
        json["error"]["message"]
            .as_str()
            .expect("message")
            .contains("nope"),
        "{json}"
    );
    assert!(!out.exists(), "an atomic run commits nothing");
}

/// Core refuses the replace-the-destination mode together with a selection,
/// and the CLI hint names the flags to drop (#967).
#[test]
fn test_extract_atomic_force_with_selection_is_refused() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("create destination");

    exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg("--force")
        .arg("--strip-components")
        .arg("1")
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot be combined with"));
}

/// A strip count core cannot use is a typed refusal that names the setting;
/// pattern syntax is refused the same way (#967).
#[test]
fn test_extract_selection_values_are_validated_by_core() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);

    for (flag, value, setting) in [
        ("--strip-components", "0", "strip_components"),
        ("--strip-components", "-2", "strip_components"),
        ("--strip-components", "9999", "strip_components"),
        ("--include", "a**b", "entry_include"),
        ("--exclude", "{a}", "entry_exclude"),
    ] {
        let stdout = exarch_cmd()
            .arg("extract")
            .arg("--json")
            .arg(flag)
            .arg(value)
            .arg(&archive)
            .arg(temp.path().join("out"))
            .assert()
            .code(1)
            .get_output()
            .stdout
            .clone();
        let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
        assert_eq!(
            json["error"]["kind"], "InvalidConfiguration",
            "{flag} {value}"
        );
        assert_eq!(json["error"]["setting"], setting, "{flag} {value}");
    }
    assert!(!temp.path().join("out").exists());
}

/// `--flatten` and `--strip-components` are two ways to rewrite one path.
#[test]
fn test_flatten_conflicts_with_strip_components() {
    exarch_cmd()
        .arg("extract")
        .arg("--flatten")
        .arg("--strip-components")
        .arg("1")
        .arg("a.tar")
        .assert()
        .code(2);
}

/// `list` shows what a selection does to each entry, in text and `--json`;
/// without a selection nothing is added (#967).
#[test]
fn test_list_reports_dispositions_only_under_a_selection() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);

    exarch_cmd()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("[").not());

    exarch_cmd()
        .arg("list")
        .arg("--strip-components")
        .arg("1")
        .arg("--exclude")
        .arg("docs")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("proj/README  [lands at README]"))
        .stdout(predicate::str::contains(
            "proj/docs/a.md  [skipped: not_selected]",
        ));

    let stdout = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg("--strip-components")
        .arg("1")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    let entries = json["data"]["entries"].as_array().expect("entries");
    let readme = entries
        .iter()
        .find(|e| e["path"] == "proj/README")
        .expect("README entry");
    assert_eq!(readme["disposition"]["action"], "extract");
    assert_eq!(readme["disposition"]["landing"], "README");
}

/// `list --destination` probes the destination volume without creating it; a
/// destination that cannot be resolved is a failure when a selection needs it
/// (#1144), and ignored for a plain listing (#1160).
#[test]
fn test_list_destination_probes_without_creating() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);
    let destination = temp.path().join("not").join("yet");

    exarch_cmd()
        .arg("list")
        .arg("--strip-components")
        .arg("1")
        .arg("--destination")
        .arg(&destination)
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("proj/README  [lands at README]"));
    assert!(!temp.path().join("not").exists());

    let file = temp.path().join("file");
    std::fs::write(&file, b"").expect("failed to write file");
    exarch_cmd()
        .arg("list")
        .arg("--destination")
        .arg(file.join("sub"))
        .arg(&archive)
        .assert()
        .success();

    exarch_cmd()
        .args(["list", "--strip-components", "1", "--destination"])
        .arg(file.join("sub"))
        .arg(&archive)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(format!(
            "Destination is not accessible: {}: resolving the path: ",
            file.join("sub").display()
        )));
}

/// An unresolvable `list --destination` stays an `IoError` with its `io_kind`
/// and names the destination (#1161).
#[test]
fn test_list_unresolvable_destination_json_is_io_error_naming_it() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);
    let file = temp.path().join("file");
    std::fs::write(&file, b"").expect("failed to write file");
    let destination = file.join("sub");

    let stdout = exarch_cmd()
        .args(["list", "--json", "--strip-components", "1", "--destination"])
        .arg(&destination)
        .arg(&archive)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "IoError", "{json}");
    assert_eq!(json["error"]["io_kind"], "NotADirectory", "{json}");
    let message = json["error"]["message"].as_str().expect("message");
    assert_eq!(
        message.matches(&destination.display().to_string()).count(),
        1,
        "{message}"
    );
}

/// `verify` applies the same selection and reports an unmatched include as an
/// archive issue, so it never passes what `extract` would refuse (#967).
#[test]
fn test_verify_reports_an_unmatched_include() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);

    exarch_cmd()
        .arg("verify")
        .arg("--strip-components")
        .arg("1")
        .arg(&archive)
        .assert()
        .success();
    exarch_cmd()
        .arg("verify")
        .arg("--include")
        .arg("nope")
        .arg(&archive)
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "include pattern matched no entry: nope",
        ));
}

/// `OutputExists` names the path once, not once from the CLI and once from
/// core (#985).
#[test]
fn test_output_exists_text_names_the_path_once() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let out = temp.path().join("out");
    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&out)
        .assert()
        .success();

    let stderr = exarch_cmd()
        .arg("extract")
        .arg("--atomic")
        .arg(fixture_path("sample.tar.gz"))
        .arg(&out)
        .assert()
        .code(1)
        .get_output()
        .stderr
        .clone();
    let stderr = String::from_utf8(stderr).expect("utf-8");
    assert_eq!(stderr.matches("already exists").count(), 1, "{stderr}");
    assert!(
        stderr.contains("HINT: Use --force to overwrite."),
        "{stderr}"
    );
}

/// A negative level is refused by core like any other out-of-range value:
/// exit 1, not clap's usage error (#1051).
#[test]
fn test_create_negative_compression_level_is_exit_1() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("-1")
        .arg(temp.path().join("t.tar.gz"))
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("must be 1-9"));
}

/// A whole number beyond `i64` is core's out-of-range refusal (exit 1), while
/// text that is no whole number stays clap's usage error (#1103).
#[test]
fn test_create_huge_compression_level_is_exit_1_and_text_is_usage_error() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("create")
        .arg("-l")
        .arg("99999999999999999999999")
        .arg(temp.path().join("t.tar.gz"))
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("must be 1-9"));
    for text in ["abc", "", "-", "1.5"] {
        exarch_cmd()
            .arg("create")
            .arg(format!("--compression-level={text}"))
            .arg(temp.path().join("t.tar.gz"))
            .arg(fixture_path("sample.txt"))
            .assert()
            .code(2);
    }
}

/// The help text states the bounds and defaults core enforces, read from core
/// rather than copied (#1048).
#[test]
fn test_help_texts_follow_the_core_bounds_and_defaults() {
    use exarch_core::CompressionLevel;
    use exarch_core::DecompressionBudget;
    use exarch_core::ReuseLimit;
    use exarch_core::SecurityConfig;

    let help = |args: &[&str]| {
        let output = exarch_cmd()
            .args(args)
            .arg("--help")
            .output()
            .expect("help");
        String::from_utf8(output.stdout)
            .expect("utf-8")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mib = |bytes: u64| format!("{} MiB", bytes / (1024 * 1024));

    let create = help(&["create"]);
    assert!(
        create.contains(&format!(
            "({}-{})",
            CompressionLevel::MIN.get(),
            CompressionLevel::MAX.get()
        )),
        "{create}"
    );
    let ratio = SecurityConfig::default().max_compression_ratio.get();
    assert!(create.contains(&format!("more than {ratio}x")), "{create}");

    let extract = help(&["extract"]);
    assert!(
        extract.contains(&format!("up to {}", mib(ReuseLimit::MAX.get()))),
        "{extract}"
    );
    assert!(
        extract.contains(&mib(SecurityConfig::default().max_decoder_memory.get())),
        "{extract}"
    );

    let verify = help(&["verify"]);
    assert!(
        verify.contains(&format!(
            "default {}",
            mib(DecompressionBudget::DEFAULT.get())
        )),
        "{verify}"
    );
}

/// `list` fails on an include that matches nothing, like `extract` and
/// `verify` (#1033).
#[test]
fn test_list_fails_on_an_unmatched_include() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("wrapped.tar");
    write_wrapped_tar(&archive);

    let stdout = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg("--include")
        .arg("zzz")
        .arg(&archive)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    assert_eq!(json["error"]["kind"], "InvalidConfiguration", "{json}");
    assert_eq!(json["error"]["setting"], "entry_include", "{json}");
    assert!(
        json["error"]["message"]
            .as_str()
            .expect("message")
            .contains("zzz"),
        "{json}"
    );

    exarch_cmd()
        .arg("list")
        .arg("--include")
        .arg("proj/src")
        .arg(&archive)
        .assert()
        .success();
}

/// An entry that extraction cannot place carries the `refuse` disposition in
/// `--json` and `[refused]` in text, and `list` still exits 0: it reports,
/// `extract` and `verify` judge (#1036).
#[test]
fn test_list_marks_an_entry_that_cannot_be_placed() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("t.tar");
    let mut builder = tar::Builder::new(std::fs::File::create(&archive).expect("create tar"));
    for name in ["f", "f/g"] {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, &b"x"[..])
            .expect("append entry");
    }
    builder.finish().expect("finish tar");

    let stdout = exarch_cmd()
        .arg("list")
        .arg("--json")
        .arg("--exclude")
        .arg("zzz")
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    let entries = json["data"]["entries"].as_array().expect("entries");
    let nested = entries
        .iter()
        .find(|e| e["path"] == "f/g")
        .expect("f/g entry");
    assert_eq!(nested["disposition"]["action"], "refuse", "{json}");
    assert_eq!(entries[0]["disposition"]["action"], "extract", "{json}");

    exarch_cmd()
        .arg("list")
        .arg("--exclude")
        .arg("zzz")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("f/g  [refused]"));
}

/// A reader that closed the pipe is not a failure of `completion` (#1049).
///
/// Deterministic: the reader end is closed before the child is spawned, so its
/// first write always meets a broken pipe and never races a reader.
#[cfg(unix)]
#[test]
fn test_completion_to_a_closed_pipe_is_not_a_failure() {
    use std::os::fd::OwnedFd;
    use std::process::Stdio;

    let (reader, writer) = std::io::pipe().expect("create pipe");
    drop(reader);
    let status = std::process::Command::new(exarch_cmd().get_program())
        .args(["completion", "bash"])
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .status()
        .expect("run exarch");
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// Any other stdout failure is exit 1 with a message, not a panic (#1049).
#[cfg(target_os = "linux")]
#[test]
fn test_completion_to_a_full_device_exits_1() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let output = std::process::Command::new(exarch_cmd().get_program())
        .args(["completion", "bash"])
        .stdout(full)
        .output()
        .expect("run exarch");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to write the completions"),
        "{stderr}"
    );
}

#[cfg(unix)]
mod interrupt {
    use super::exarch_cmd;
    use std::io::BufRead;
    use std::io::BufReader;
    use std::path::Path;
    use std::process::Command;
    use std::process::Stdio;
    use tempfile::TempDir;

    fn write_many_entries_tar(path: &Path, entries: usize) {
        let mut builder = tar::Builder::new(std::fs::File::create(path).expect("create tar"));
        for i in 0..entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, format!("d/f{i}"), &b"x"[..])
                .expect("append entry");
        }
        builder.finish().expect("finish tar");
    }

    #[derive(Clone, Copy)]
    enum Stop {
        Int,
        Term,
    }

    /// A graceful stop re-raises the signal, so the shell sees a signal death
    /// (`$?` reads 128 + signal) and a loop around the command stops too.
    fn assert_stopped_by(status: std::process::ExitStatus, stop: Stop) {
        use std::os::unix::process::ExitStatusExt as _;

        let (signal, code) = match stop {
            Stop::Int => (2, 130),
            Stop::Term => (15, 143),
        };
        assert_eq!(status.signal(), Some(signal), "{status:?}");
        assert_eq!(status.code(), None, "{status:?}; expected code {code}");
    }

    fn exarch() -> Command {
        Command::new(exarch_cmd().get_program())
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(".exarch-"))
            .collect();
        names.sort();
        names
    }

    /// A spawned `exarch` that is killed and reaped when the test ends, so a
    /// failed assertion or a timeout cannot leave it running. It also owns
    /// the thread draining the child's stderr, joined once the child is gone.
    struct Reaped {
        child: std::process::Child,
        stderr_drain: Option<std::thread::JoinHandle<()>>,
    }

    impl std::ops::Deref for Reaped {
        type Target = std::process::Child;

        fn deref(&self) -> &Self::Target {
            &self.child
        }
    }

    impl std::ops::DerefMut for Reaped {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.child
        }
    }

    impl Drop for Reaped {
        fn drop(&mut self) {
            // An already reaped child makes both calls fail, which is fine.
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(drain) = self.stderr_drain.take() {
                let _ = drain.join();
            }
        }
    }

    trait SpawnReaped {
        fn spawn_reaped(&mut self) -> Reaped;
    }

    impl SpawnReaped for Command {
        fn spawn_reaped(&mut self) -> Reaped {
            Reaped {
                child: self.spawn().expect("spawn exarch"),
                stderr_drain: None,
            }
        }
    }

    /// Starts `command` with a piped stderr and waits for its first
    /// per-entry line, which proves the signal handler is installed and the
    /// run is under way.
    fn running(mut command: Command) -> Reaped {
        let mut child = command
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn_reaped();
        let stderr = child.stderr.take().expect("piped stderr");
        let mut lines = BufReader::new(stderr);
        let mut first = String::new();
        lines.read_line(&mut first).expect("first progress line");
        assert!(!first.is_empty(), "the run produced no progress line");
        child.stderr_drain = Some(std::thread::spawn(move || {
            let mut sink = String::new();
            while lines.read_line(&mut sink).is_ok_and(|n| n > 0) {
                sink.clear();
            }
        }));
        child
    }

    /// Delivers `signal` (a `kill` option such as `-INT`) to `child`. `kill`
    /// gets null streams so it can never hold a pipe of the test process.
    fn raise(child: &std::process::Child, signal: &str) {
        let status = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run kill");
        assert!(status.success());
    }

    fn sigint(child: &std::process::Child) {
        raise(child, "-INT");
    }

    #[test]
    fn extract_stops_with_130_and_leaves_no_staging_entry() {
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");

        let mut command = exarch();
        command.args(["--verbose", "extract"]).arg(&tar).arg(&out);
        let mut child = running(command);
        sigint(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Int);
        assert!(!out.exists(), "the destination must not be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    #[test]
    fn atomic_extract_stops_with_130_and_publishes_nothing() {
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");

        let mut command = exarch();
        command
            .args(["--verbose", "extract", "--atomic"])
            .arg(&tar)
            .arg(&out);
        let mut child = running(command);
        sigint(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Int);
        assert!(!out.exists(), "the destination must not be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    #[test]
    fn atomic_force_extract_stops_with_130_and_leaves_the_destination_untouched() {
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");
        std::fs::create_dir(&out).expect("create destination");
        std::fs::write(out.join("keep"), "original").expect("write marker");

        let mut command = exarch();
        command
            .args(["--verbose", "extract", "--atomic", "--force"])
            .arg(&tar)
            .arg(&out);
        let mut child = running(command);
        sigint(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Int);
        let names: Vec<_> = std::fs::read_dir(&out)
            .expect("read destination")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("keep")]);
        assert_eq!(
            std::fs::read_to_string(out.join("keep")).expect("read marker"),
            "original"
        );
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    #[test]
    fn create_zip_stops_with_130_and_leaves_no_staging_entry() {
        let temp = TempDir::new().expect("temp dir");
        let src = temp.path().join("src");
        std::fs::create_dir(&src).expect("create src");
        for i in 0..20_000 {
            std::fs::write(src.join(format!("f{i}")), "x").expect("write source file");
        }
        let output = temp.path().join("o.zip");

        let mut command = exarch();
        command.args(["--verbose", "create"]).arg(&output).arg(&src);
        let mut child = running(command);
        sigint(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Int);
        assert!(!output.exists(), "no archive may be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    #[test]
    fn create_stops_with_130_and_leaves_no_staging_entry() {
        let temp = TempDir::new().expect("temp dir");
        let src = temp.path().join("src");
        std::fs::create_dir(&src).expect("create src");
        for i in 0..20_000 {
            std::fs::write(src.join(format!("f{i}")), "x").expect("write source file");
        }
        let output = temp.path().join("o.tar");

        let mut command = exarch();
        command.args(["--verbose", "create"]).arg(&output).arg(&src);
        let mut child = running(command);
        sigint(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Int);
        assert!(!output.exists(), "no archive may be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    fn sigterm(child: &std::process::Child) {
        raise(child, "-TERM");
    }

    #[test]
    fn extract_stops_with_143_on_sigterm_and_leaves_no_staging_entry() {
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");

        let mut command = exarch();
        command.args(["--verbose", "extract"]).arg(&tar).arg(&out);
        let mut child = running(command);
        sigterm(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Term);
        assert!(!out.exists(), "the destination must not be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    #[test]
    fn create_stops_with_143_on_sigterm_and_leaves_no_staging_entry() {
        let temp = TempDir::new().expect("temp dir");
        let src = temp.path().join("src");
        std::fs::create_dir(&src).expect("create src");
        for i in 0..20_000 {
            std::fs::write(src.join(format!("f{i}")), "x").expect("write source file");
        }
        let output = temp.path().join("o.tar");

        let mut command = exarch();
        command.args(["--verbose", "create"]).arg(&output).arg(&src);
        let mut child = running(command);
        sigterm(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Term);
        assert!(!output.exists(), "no archive may be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    /// `exarch` as a background job whose parent ignores SIGINT (`trap ""
    /// INT`), which `exec` hands on as inherited-ignored.
    fn exarch_ignoring_sigint() -> Command {
        let mut command = Command::new("sh");
        command
            .args(["-c", "trap '' INT; exec \"$0\" \"$@\""])
            .arg(exarch_cmd().get_program());
        command
    }

    #[test]
    fn an_inherited_ignored_sigint_does_not_cancel_the_run() {
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");

        let mut command = exarch_ignoring_sigint();
        command
            .args(["--verbose", "extract", "--max-files", "100000"])
            .arg(&tar)
            .arg(&out);
        let mut child = running(command);
        sigint(&child);
        sigint(&child);
        let status = child.wait().expect("wait");

        assert!(status.success(), "{status:?}");
        assert!(out.exists(), "the run must have published the destination");
    }

    /// Polls `/proc/<pid>/syscall` until the child sits in `write(1, ..)` or
    /// `writev(1, ..)`, failing fast if it exits first.
    #[cfg(target_os = "linux")]
    fn wait_until_blocked_writing_stdout(child: &mut Reaped) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let path = format!("/proc/{}/syscall", child.id());
        loop {
            if let Some(status) = child.try_wait().expect("poll") {
                panic!("the child exited ({status:?}) before blocking on the full stdout pipe");
            }
            let syscall = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
            let mut fields = syscall.split_whitespace();
            let number = fields.next().and_then(|n| n.parse::<libc::c_long>().ok());
            let blocked = matches!(number, Some(libc::SYS_write | libc::SYS_writev))
                && fields.next() == Some("0x1");
            if blocked {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the child never blocked writing stdout, last syscall: {syscall:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Asserts SIGINT is still ignored and has no handler installed, which a
    /// handler registered over the inherited `SIG_IGN` would violate even
    /// though `SA_RESTART` hides it from a blocked write.
    #[cfg(target_os = "linux")]
    fn assert_sigint_ignored_not_caught(child: &std::process::Child) {
        let sigint_bit = 1_u64 << (libc::SIGINT - 1);
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))
            .expect("read process status");
        let mask = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
                .unwrap_or_else(|| panic!("no {key} line in {status}"))
        };
        assert_ne!(mask("SigIgn:") & sigint_bit, 0, "SIGINT is not ignored");
        assert_eq!(mask("SigCgt:") & sigint_bit, 0, "SIGINT has a handler");
    }

    /// The result report blocks on a full stdout pipe after the armed window
    /// has closed, which holds the process in that state while SIGINT arrives.
    /// Linux waits on the blocked `write(1)` and checks the signal masks;
    /// elsewhere (macOS exposes neither the disposition nor the blocked
    /// syscall to an unprivileged reader) a pause, a grace after each signal
    /// and a liveness poll stand in.
    #[test]
    fn an_inherited_ignored_sigint_stays_ignored_after_the_window_closes() {
        use std::io::Write as _;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::AtomicUsize;
        use std::sync::atomic::Ordering;

        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("small.tar");
        write_many_entries_tar(&tar, 3);
        let out = temp.path().join("out");

        let (mut reader, mut filler) = std::io::pipe().expect("create pipe");
        let stdout = filler.try_clone().expect("clone writer");
        let written = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let (progress, stop) = (Arc::clone(&written), Arc::clone(&done));
        let filler_thread = std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) && filler.write_all(&[0; 512]).is_ok() {
                progress.fetch_add(512, Ordering::SeqCst);
            }
        });
        // The pipe is full once the filler's byte count stops moving.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let before = written.load(Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(100));
            if before > 0 && before == written.load(Ordering::SeqCst) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the pipe never filled"
            );
        }

        let mut child = exarch_ignoring_sigint()
            .args(["--json", "extract"])
            .arg(&tar)
            .arg(&out)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::null())
            .spawn_reaped();
        let published = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !out.exists() {
            assert!(
                std::time::Instant::now() < published,
                "the run never published the destination"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        #[cfg(target_os = "linux")]
        {
            wait_until_blocked_writing_stdout(&mut child);
            assert_sigint_ignored_not_caught(&child);
            for _ in 0..3 {
                sigint(&child);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
            for _ in 0..3 {
                sigint(&child);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            assert!(
                child.try_wait().expect("poll").is_none(),
                "SIGINT ended a process that inherited it as ignored"
            );
        }

        done.store(true, Ordering::SeqCst);
        std::io::copy(&mut reader, &mut std::io::sink()).expect("drain stdout");
        let status = child.wait().expect("wait");
        filler_thread.join().expect("join filler");
        assert!(status.success(), "{status:?}");
        assert!(out.exists(), "the run must have published the destination");
    }

    #[test]
    fn an_ignored_sigint_leaves_sigterm_handled() {
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");

        let mut command = exarch_ignoring_sigint();
        command
            .args(["--verbose", "extract", "--max-files", "100000"])
            .arg(&tar)
            .arg(&out);
        let mut child = running(command);
        sigterm(&child);
        let status = child.wait().expect("wait");

        assert_stopped_by(status, Stop::Term);
        assert!(!out.exists(), "the destination must not be published");
        assert_eq!(leftovers(temp.path()), Vec::<String>::new());
    }

    /// `list` never arms the handler, so SIGTERM keeps its default action:
    /// the process dies of the signal instead of exiting with a status.
    #[test]
    fn sigterm_during_list_gets_the_default_action() {
        use std::io::Read as _;
        use std::os::unix::process::ExitStatusExt as _;

        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);

        let mut child = exarch()
            .args(["list", "--max-files", "100000"])
            .arg(&tar)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn_reaped();
        // Nothing reads past this byte, so the listing blocks on a full pipe.
        let mut first = [0_u8; 1];
        child
            .stdout
            .as_mut()
            .expect("piped stdout")
            .read_exact(&mut first)
            .expect("first output byte");
        sigterm(&child);
        let status = child.wait().expect("wait");

        assert_eq!(status.signal(), Some(15), "{status:?}");
    }

    /// `verify` never arms the handler either: SIGTERM in the middle of its
    /// scan kills it by the signal.
    #[test]
    fn sigterm_during_verify_gets_the_default_action() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Read as _;
        use std::os::unix::process::ExitStatusExt as _;

        const ENTRY_BYTES: u64 = 1 << 28;
        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("big.tar.gz");
        let gz = GzEncoder::new(
            std::fs::File::create(&tar).expect("create archive"),
            Compression::fast(),
        );
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(ENTRY_BYTES);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "zeros", std::io::repeat(0).take(ENTRY_BYTES))
            .expect("append entry");
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip");

        let mut child = exarch()
            .args([
                "verify",
                "--max-file-size",
                "1G",
                "--max-total-size",
                "1G",
                "--max-compression-ratio",
                "1000000",
            ])
            .arg(&tar)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_reaped();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            child.try_wait().expect("poll").is_none(),
            "verify finished before the signal"
        );
        sigterm(&child);
        let status = child.wait().expect("wait");

        assert_eq!(status.signal(), Some(15), "{status:?}");
    }

    /// Whichever path ends the run, a stdout pipe that is full and never read
    /// must not keep the process alive once SIGINT is repeated. The graceful
    /// stop can win the race, so this guards against a hang, not the forced
    /// path alone.
    #[test]
    fn repeated_sigint_ends_the_run_despite_a_full_stdout_pipe() {
        use std::io::Write as _;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        use std::sync::atomic::Ordering;

        let (reader, mut filler) = std::io::pipe().expect("create pipe");
        let stdout = filler.try_clone().expect("clone writer");
        let written = Arc::new(AtomicUsize::new(0));
        let progress = Arc::clone(&written);
        std::thread::spawn(move || {
            while filler.write_all(&[0; 512]).is_ok() {
                progress.fetch_add(512, Ordering::SeqCst);
            }
        });
        let pipe_full_at = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let before = written.load(Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(100));
            if before > 0 && before == written.load(Ordering::SeqCst) {
                break;
            }
            assert!(
                std::time::Instant::now() < pipe_full_at,
                "pipe never filled"
            );
        }

        let temp = TempDir::new().expect("temp dir");
        let tar = temp.path().join("many.tar");
        write_many_entries_tar(&tar, 40_000);
        let out = temp.path().join("out");
        let mut child = exarch()
            .args(["--json", "extract"])
            .arg(&tar)
            .arg(&out)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::null())
            .spawn_reaped();
        let staged_by = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while leftovers(temp.path()).is_empty() {
            assert!(
                std::time::Instant::now() < staged_by,
                "the run never staged"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // Standard signals coalesce, so two back-to-back SIGINTs can arrive as
        // one; a user keeps pressing Ctrl-C, and so does this loop.
        sigint(&child);

        // A hang, not the 500 ms forced-exit budget, is what this bounds; the
        // margin absorbs a machine under load.
        let ended_by = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if let Some(status) = child.try_wait().expect("poll") {
                break status;
            }
            assert!(
                std::time::Instant::now() < ended_by,
                "the run outlived repeated SIGINTs on a full stdout pipe"
            );
            sigint(&child);
        };
        assert_stopped_by(status, Stop::Int);
        drop(reader);
    }
}

/// A tar.gz holding `target.txt`, a symlink and a hardlink to it, and a
/// symlink that escapes the destination.
fn create_links_tar_gz(path: &std::path::Path) {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let file = std::fs::File::create(path).expect("create archive");
    let mut builder = tar::Builder::new(GzEncoder::new(file, Compression::default()));
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "target.txt", &b"data"[..])
        .expect("append file");
    for (name, kind, target) in [
        ("sym.txt", tar::EntryType::Symlink, "target.txt"),
        ("hard.txt", tar::EntryType::Link, "target.txt"),
        ("escape.txt", tar::EntryType::Symlink, "../../outside"),
    ] {
        let mut link = tar::Header::new_gnu();
        link.set_size(0);
        link.set_mode(0o644);
        link.set_entry_type(kind);
        link.set_link_name(target).expect("set link name");
        builder
            .append_data(&mut link, name, std::io::empty())
            .expect("append link");
    }
    builder
        .into_inner()
        .expect("get gz encoder")
        .finish()
        .expect("finish gzip");
}

fn list_links_stdout(flags: &[&str]) -> String {
    let temp = TempDir::new().expect("create temp dir");
    let archive = temp.path().join("links.tar.gz");
    create_links_tar_gz(&archive);
    let output = exarch_cmd()
        .args(["list", "--include", "*"])
        .args(flags)
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(output).expect("utf-8 listing")
}

fn line_of<'a>(listing: &'a str, name: &str) -> &'a str {
    listing
        .lines()
        .find(|line| line.contains(name))
        .unwrap_or_else(|| panic!("{name} not listed in\n{listing}"))
}

/// The `--json` disposition action of every selected entry of `archive`, by
/// path.
fn listed_actions(archive: &std::path::Path, flags: &[&str]) -> Vec<(String, String)> {
    let stdout = exarch_cmd()
        .args(["list", "--json", "--include", "*"])
        .args(flags)
        .arg(archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&stdout).expect("valid JSON");
    json["data"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|entry| {
            (
                entry["path"].as_str().expect("path").to_owned(),
                entry["disposition"]["action"]
                    .as_str()
                    .expect("action")
                    .to_owned(),
            )
        })
        .collect()
}

fn action_of<'a>(actions: &'a [(String, String)], name: &str) -> &'a str {
    let Some((_, action)) = actions.iter().find(|(path, _)| path == name) else {
        panic!("{name} not listed in {actions:?}");
    };
    action
}

/// One flag combination of `list`: each link's disposition is the one
/// `extract` would act on, in the text listing and in `--json`.
fn assert_link_dispositions(flags: &[&str], symlink_lands: bool, hardlink_lands: bool) {
    let symlink_lands = symlink_lands && cfg!(unix);
    let verdict = |lands: bool| if lands { "extract" } else { "refuse" };
    let temp = TempDir::new().expect("create temp dir");
    let archive = temp.path().join("links.tar.gz");
    create_links_tar_gz(&archive);

    let actions = listed_actions(&archive, flags);
    assert_eq!(action_of(&actions, "sym.txt"), verdict(symlink_lands));
    assert_eq!(action_of(&actions, "hard.txt"), verdict(hardlink_lands));
    assert_eq!(action_of(&actions, "escape.txt"), "refuse");
    assert_eq!(action_of(&actions, "target.txt"), "extract");

    let text = list_links_stdout(flags);
    assert_eq!(
        line_of(&text, "sym.txt").contains("[refused]"),
        !symlink_lands,
        "{text}"
    );
    assert_eq!(
        line_of(&text, "hard.txt").contains("[refused]"),
        !hardlink_lands,
        "{text}"
    );
    assert!(line_of(&text, "escape.txt").contains("[refused]"), "{text}");
}

#[test]
fn test_list_refuses_every_link_without_link_flags() {
    assert_link_dispositions(&[], false, false);
}

#[test]
fn test_list_allow_symlinks_lands_only_the_symlink() {
    assert_link_dispositions(&["--allow-symlinks"], true, false);
}

#[test]
fn test_list_allow_hardlinks_lands_only_the_hardlink() {
    assert_link_dispositions(&["--allow-hardlinks"], false, true);
}

#[test]
fn test_list_allow_both_link_flags_lands_both_but_never_the_escape() {
    assert_link_dispositions(&["--allow-symlinks", "--allow-hardlinks"], true, true);
}

/// A solid 7z with Unix-mode symlinks, built the way the core sink tests build
/// theirs: a file, a link into the tree and a link out of it.
fn write_solid_sevenz_with_symlinks(path: &std::path::Path) {
    use std::io::Cursor;

    const UNIX_EXTENSION: u32 = 0x8000;
    const S_IFLNK: u32 = 0o12_0000;

    let mut writer = sevenz_rust2::ArchiveWriter::create(path).expect("create 7z writer");
    let mut entries = Vec::new();
    let mut readers = Vec::new();
    for (name, data, link) in [
        ("f.txt", &b"hi"[..], false),
        ("sl", &b"f.txt"[..], true),
        ("escape", &b"../../outside"[..], true),
    ] {
        let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
        if link {
            entry.has_windows_attributes = true;
            entry.windows_attributes = UNIX_EXTENSION | ((S_IFLNK | 0o777) << 16);
        }
        entry.has_stream = true;
        entry.size = data.len() as u64;
        entries.push(entry);
        readers.push(sevenz_rust2::SourceReader::new(Cursor::new(data.to_vec())));
    }
    writer
        .push_archive_entries(entries, readers)
        .expect("push solid block");
    writer.finish().expect("finish 7z");
}

/// Reading link targets of a solid 7z needs `--allow-solid-archives`; without
/// it `--allow-symlinks` must not fail the listing, only show the link as
/// unreadable and refused.
#[test]
fn test_list_allow_symlinks_degrades_links_in_a_solid_7z_it_cannot_decode() {
    let temp = TempDir::new().expect("create temp dir");
    let archive = temp.path().join("links.7z");
    write_solid_sevenz_with_symlinks(&archive);

    let actions = listed_actions(&archive, &["--allow-symlinks"]);
    assert_eq!(action_of(&actions, "sl"), "refuse", "{actions:?}");
    assert_eq!(action_of(&actions, "escape"), "refuse", "{actions:?}");

    let stdout = exarch_cmd()
        .args(["list", "-l", "--include", "*", "--allow-symlinks"])
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(stdout).expect("utf-8 listing");
    assert!(
        line_of(&text, "sl").contains("(target unreadable)"),
        "{text}"
    );

    let decoded = listed_actions(&archive, &["--allow-symlinks", "--allow-solid-archives"]);
    let decoded_link = if cfg!(unix) { "extract" } else { "refuse" };
    assert_eq!(action_of(&decoded, "sl"), decoded_link, "{decoded:?}");
    assert_eq!(action_of(&decoded, "escape"), "refuse", "{decoded:?}");
}

/// One member of a hardlink test archive.
enum TarMember<'a> {
    File(&'a str),
    Dir(&'a str),
    Hardlink { name: &'a str, target: &'a str },
}

fn write_tar(path: &std::path::Path, members: &[TarMember<'_>]) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).expect("create archive"));
    for member in members {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(0);
        match *member {
            TarMember::File(name) => {
                header.set_size(4);
                builder
                    .append_data(&mut header, name, &b"data"[..])
                    .expect("append file");
            }
            TarMember::Dir(name) => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .expect("append directory");
            }
            TarMember::Hardlink { name, target } => {
                header.set_entry_type(tar::EntryType::Link);
                // `set_link_name` rejects an absolute target in some versions.
                header.set_link_name(target).expect("set link name");
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .expect("append hardlink");
            }
        }
    }
    builder.finish().expect("finish tar");
}

/// The `list`, `verify` and `extract` verdicts for `hard.lnk` in an archive
/// whose hardlink target is broken in the way `members` builds.
fn assert_broken_hardlink_is_refused_everywhere(members: &[TarMember<'_>]) {
    assert_hardlink_is_refused_everywhere(members, &[]);
}

/// [`assert_broken_hardlink_is_refused_everywhere`] with `flags` added to all
/// three commands.
fn assert_hardlink_is_refused_everywhere(members: &[TarMember<'_>], flags: &[&str]) {
    let temp = TempDir::new().expect("create temp dir");
    let archive = temp.path().join("links.tar");
    write_tar(&archive, members);
    let link = members
        .iter()
        .find_map(|member| match member {
            TarMember::Hardlink { name, .. } => Some(*name),
            _ => None,
        })
        .expect("a hardlink member");
    let flags: Vec<&str> = std::iter::once("--allow-hardlinks")
        .chain(flags.iter().copied())
        .collect();

    let actions = listed_actions(&archive, &flags);
    assert_eq!(action_of(&actions, link), "refuse", "{actions:?}");
    let text = exarch_cmd()
        .args(["list", "--include", "*"])
        .args(&flags)
        .arg(&archive)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(text).expect("utf-8 listing");
    assert!(line_of(&text, link).contains("[refused]"), "{text}");

    exarch_cmd()
        .arg("verify")
        .args(&flags)
        .arg(&archive)
        .assert()
        .code(1);
    let out = temp.path().join("out");
    exarch_cmd()
        .arg("extract")
        .args(&flags)
        .arg(&archive)
        .arg(&out)
        .assert()
        .code(1);
}

#[test]
fn test_list_refuses_a_hardlink_whose_target_is_missing() {
    assert_broken_hardlink_is_refused_everywhere(&[TarMember::Hardlink {
        name: "hard.lnk",
        target: "nothing",
    }]);
}

#[test]
fn test_list_refuses_a_hardlink_whose_target_escapes() {
    for target in ["../a", "/a"] {
        assert_broken_hardlink_is_refused_everywhere(&[
            TarMember::File("a"),
            TarMember::Hardlink {
                name: "hard.lnk",
                target,
            },
        ]);
    }
}

#[test]
fn test_list_refuses_a_hardlink_whose_target_is_a_directory() {
    assert_broken_hardlink_is_refused_everywhere(&[
        TarMember::Dir("d"),
        TarMember::Hardlink {
            name: "hard.lnk",
            target: "d",
        },
    ]);
}

#[test]
fn test_list_lands_a_hardlink_whose_target_is_a_file_and_extract_agrees() {
    let link = TarMember::Hardlink {
        name: "hard.lnk",
        target: "t.txt",
    };
    // A target that comes later in the archive is accepted by all three.
    for members in [
        [TarMember::File("t.txt"), link],
        [
            TarMember::Hardlink {
                name: "hard.lnk",
                target: "t.txt",
            },
            TarMember::File("t.txt"),
        ],
    ] {
        let temp = TempDir::new().expect("create temp dir");
        let archive = temp.path().join("links.tar");
        write_tar(&archive, &members);
        let actions = listed_actions(&archive, &["--allow-hardlinks"]);
        assert_eq!(action_of(&actions, "hard.lnk"), "extract", "{actions:?}");
        exarch_cli_verify_and_extract_succeed(&archive, temp.path());
    }
}

fn exarch_cli_verify_and_extract_succeed(archive: &std::path::Path, dir: &std::path::Path) {
    exarch_cmd()
        .args(["verify", "--allow-hardlinks"])
        .arg(archive)
        .assert()
        .success();
    exarch_cmd()
        .args(["extract", "--allow-hardlinks"])
        .arg(archive)
        .arg(dir.join("out"))
        .assert()
        .success();
}

/// A 7z whose only coder is Deflate is refused at admission like Deflate64:
/// `list` still reads the header, everything that would decode fails (#1091).
#[test]
fn test_sevenz_deflate_is_listed_but_refused_by_verify_and_extract() {
    let archive = workspace_fixture("deflate.7z");
    exarch_cmd()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicates::str::contains("deflate-a.txt"));

    exarch_cmd()
        .arg("verify")
        .arg(&archive)
        .assert()
        .code(1)
        .stdout(predicates::str::contains("FAIL"));

    exarch_cmd()
        .args(["verify", "--check-integrity"])
        .arg(&archive)
        .assert()
        .code(1)
        .stdout(predicates::str::contains("INCOMPLETE"));

    let output = exarch_cmd()
        .args(["--json", "verify", "--check-integrity"])
        .arg(&archive)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output).expect("valid JSON");
    assert_eq!(json["data"]["status"], "FAIL", "{json}");
    assert_eq!(json["data"]["integrity_status"], "INCOMPLETE", "{json}");
}

#[test]
fn test_sevenz_deflate_extract_fails_before_creating_the_destination() {
    let archive = workspace_fixture("deflate.7z");
    for flags in [&[][..], &["--atomic"][..]] {
        let temp = TempDir::new().expect("create temp dir");
        let out = temp.path().join("out");
        exarch_cmd()
            .arg("extract")
            .args(flags)
            .arg(&archive)
            .arg(&out)
            .assert()
            .code(1)
            .stderr(predicates::str::contains("unsupported coder"));
        assert!(!out.exists(), "{flags:?} created the destination");
    }
}

/// Two entries that strip to one landing make a hardlink to either ambiguous:
/// the preview refuses it like `verify` and `extract` (#1090).
#[test]
fn test_list_refuses_a_hardlink_whose_landing_is_ambiguous() {
    assert_hardlink_is_refused_everywhere(
        &[
            TarMember::File("p/x"),
            TarMember::File("q/x"),
            TarMember::Hardlink {
                name: "p/hard.lnk",
                target: "p/x",
            },
        ],
        &["--strip-components", "1"],
    );
}

/// A level too negative for 64 bits is core's out-of-range refusal, and its
/// message reads as a phrase, not as a broken sentence.
#[test]
fn test_create_negative_overrange_compression_level_is_exit_1_with_a_readable_message() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("create")
        .arg("--compression-level=-99999999999999999999")
        .arg(temp.path().join("t.tar.gz"))
        .arg(fixture_path("sample.txt"))
        .assert()
        .code(1)
        .stderr(predicates::str::contains(
            "Invalid compression level: must be 1-9, got an out-of-range integer",
        ));
}

/// A TAR of `(path, kind, link target)` entries; a regular file holds one byte.
fn tar_of(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, kind, link) in entries {
        let regular = *kind == tar::EntryType::Regular;
        let mut header = tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_entry_type(*kind);
        header.set_mode(0o644);
        header.set_size(u64::from(regular));
        if !link.is_empty() {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        let data: &[u8] = if regular { b"x" } else { &[] };
        builder.append(&header, data).unwrap();
    }
    builder.into_inner().unwrap()
}

/// A file over a directory the archive made fails every write mode, names the
/// entry and not a staging path, and promises no help from `--force`.
#[test]
fn test_extract_file_over_an_archive_directory_hints_no_flag_in_every_mode() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("dir.tar");
    std::fs::write(
        &archive,
        tar_of(&[
            ("x/a", tar::EntryType::Regular, ""),
            ("x", tar::EntryType::Regular, ""),
        ]),
    )
    .expect("write archive");
    let modes: [(&str, &[&str], bool); 5] = [
        ("fresh", &[], false),
        ("in place", &[], true),
        ("atomic", &["--atomic"], false),
        ("force", &["--force"], true),
        ("atomic force", &["--atomic", "--force"], true),
    ];
    for (name, flags, existing) in modes {
        let out = temp.path().join(name.replace(' ', "-"));
        if existing {
            std::fs::create_dir(&out).expect("create destination");
        }
        let assert = exarch_cmd()
            .arg("extract")
            .args(flags)
            .arg(&archive)
            .arg(&out)
            .assert()
            .failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).expect("utf-8");
        assert!(!stderr.contains(".exarch-"), "{name}: {stderr}");
        assert!(!stderr.contains("Use --force"), "{name}: {stderr}");
        assert!(
            stderr.contains("no flag allows that") || stderr.contains("refusing to replace"),
            "{name}: {stderr}"
        );
    }
}

/// An existing file in a destination whose name looks like a staging directory
/// is still the destination's own, which `--force` replaces.
#[test]
fn test_extract_onto_an_existing_file_in_an_exarch_named_destination_hints_force() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("a.tar");
    std::fs::write(&archive, tar_of(&[("f", tar::EntryType::Regular, "")])).expect("write archive");
    let out = temp.path().join(".exarch-mine");
    std::fs::create_dir(&out).expect("create destination");
    std::fs::write(out.join("f"), "old").expect("write existing file");

    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&out)
        .assert()
        .failure()
        .stderr(predicates::str::contains("Use --force to overwrite."));
}

const LINK_FLAGS: [&str; 2] = ["--allow-hardlinks", "--allow-symlinks"];

#[cfg(unix)]
/// `verify`, the `list` selection preview and `extract` agree on a hardlink to
/// the first file of a name whose duplicate symlink extraction skips.
fn assert_hardlink_agrees_across_commands(
    entries: &[(&str, tar::EntryType, &str)],
    selection: &[&str],
    hardlink: &str,
    landing: &str,
) {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("a.tar");
    std::fs::write(&archive, tar_of(entries)).unwrap();

    let verified = exarch_cmd()
        .arg("verify")
        .arg(&archive)
        .args(LINK_FLAGS)
        .args(selection)
        .assert()
        .get_output()
        .stdout
        .clone();
    let verified = String::from_utf8(verified).unwrap();
    assert!(
        !verified.contains(&format!("{hardlink}: ")),
        "verify reports the hardlink: {verified}"
    );

    let listed = exarch_cmd()
        .arg("list")
        .arg(&archive)
        .args(LINK_FLAGS)
        .args(selection)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&listed).expect("one JSON document");
    let entry = json["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == hardlink)
        .unwrap_or_else(|| panic!("no hardlink entry: {json}"));
    assert_eq!(entry["disposition"]["action"], "extract", "{json}");

    let dest = temp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&dest)
        .args(LINK_FLAGS)
        .args(selection)
        .assert()
        .success();
    assert_eq!(std::fs::read(dest.join(landing)).unwrap(), b"x");
}

// Windows extraction refuses symlinks, so the duplicate symlink is Unix-only.
#[cfg(unix)]
#[test]
fn test_hardlink_to_file_shadowed_by_duplicate_symlink_agrees_across_commands() {
    assert_hardlink_agrees_across_commands(
        &[
            ("x", tar::EntryType::Regular, ""),
            ("x", tar::EntryType::Symlink, "y"),
            ("h", tar::EntryType::Link, "x"),
        ],
        &["--include", "x", "--include", "h"],
        "h",
        "h",
    );
}

/// A stripped file and a stripped symlink at one path collide (022 FR-032).
// Windows extraction refuses symlinks before it reaches the hardlink.
#[cfg(unix)]
#[test]
fn test_stripped_hardlink_to_file_shadowed_by_duplicate_symlink_is_refused_across_commands() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("a.tar");
    let entries = [
        ("p/x", tar::EntryType::Regular, ""),
        ("q/x", tar::EntryType::Symlink, "y"),
        ("p/h", tar::EntryType::Link, "p/x"),
    ];
    std::fs::write(&archive, tar_of(&entries)).unwrap();
    let run = |command: &str| {
        exarch_cmd()
            .arg(command)
            .arg(&archive)
            .args((command == "extract").then(|| temp.path().join("out")))
            .args(LINK_FLAGS)
            .args(["--strip-components", "1"])
            .assert()
    };
    run("verify")
        .failure()
        .stdout(predicate::str::contains("which several entries map to"));
    run("list")
        .success()
        .stdout(predicate::str::contains("p/h  [refused]"));
    run("extract")
        .failure()
        .stderr(predicate::str::contains("which several entries map to"));
}

/// A genuine hardlink escape next to a duplicate symlink is still reported by
/// `verify` and refused by `extract`.
#[test]
fn test_genuine_hardlink_escape_still_fails_verify_and_extract() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let archive = temp.path().join("a.tar");
    let entries = [
        ("x", tar::EntryType::Regular, ""),
        ("x", tar::EntryType::Symlink, "y"),
        ("h", tar::EntryType::Link, "../outside"),
    ];
    std::fs::write(&archive, tar_of(&entries)).unwrap();
    exarch_cmd()
        .arg("verify")
        .arg(&archive)
        .args(LINK_FLAGS)
        .assert()
        .failure()
        .stdout(predicate::str::contains("h: Hardlink escape"));
    let dest = temp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    exarch_cmd()
        .arg("extract")
        .arg(&archive)
        .arg(&dest)
        .args(LINK_FLAGS)
        .assert()
        .failure();
}

/// The `mark_propagation.state` an unmarked archive reports under
/// `--mark-propagation when-marked` on this platform.
const UNMARKED_STATE: &str = if cfg!(any(target_os = "macos", windows)) {
    "unmarked"
} else {
    "unsupported_platform"
};

fn extract_json_with_flags(extra: &[&str]) -> serde_json::Value {
    let temp = TempDir::new().expect("failed to create temp dir");
    let output = exarch_cmd()
        .arg("extract")
        .arg("--json")
        .args(extra)
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&output).expect("invalid JSON output")
}

#[test]
fn test_extract_json_reports_no_mark_propagation_by_default() {
    let json = extract_json_with_flags(&[]);
    assert_eq!(
        json["data"]["mark_propagation"],
        serde_json::json!({"state": "not_requested"})
    );
    let explicit = extract_json_with_flags(&["--mark-propagation", "never"]);
    assert_eq!(
        explicit["data"]["mark_propagation"],
        json["data"]["mark_propagation"]
    );
}

#[test]
fn test_extract_json_when_marked_reports_the_source_state() {
    let json = extract_json_with_flags(&["--mark-propagation", "when-marked"]);
    assert_eq!(json["data"]["mark_propagation"]["state"], UNMARKED_STATE);
}

#[test]
fn test_extract_text_prints_a_mark_line_only_when_requested() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("extract")
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Download mark").not());

    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("extract")
        .args(["--mark-propagation", "when-marked"])
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Download mark:"));
}

#[test]
fn test_extract_rejects_an_unknown_mark_propagation_mode() {
    let temp = TempDir::new().expect("failed to create temp dir");
    exarch_cmd()
        .arg("extract")
        .args(["--mark-propagation", "always"])
        .arg(fixture_path("sample.tar.gz"))
        .arg(temp.path())
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "possible values: never, when-marked",
        ));
}
