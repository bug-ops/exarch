//! `exarch extract --force` refuses before writing what the run would refuse
//! later (#1639, #1643, and hardlinks without a written target).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::path::Path;
use std::process::Output;

use assert_cmd::cargo::cargo_bin_cmd;
use tar::EntryType;
use tempfile::TempDir;

#[derive(Clone, Copy)]
enum Entry {
    Dir(&'static str),
    File(&'static str),
    Symlink(&'static str, &'static str),
    Hardlink(&'static str, &'static str),
}

fn write_tar(path: &Path, entries: &[Entry]) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).unwrap());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        match *entry {
            Entry::Dir(name) => {
                header.set_entry_type(EntryType::Directory);
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .unwrap();
            }
            Entry::File(name) => {
                header.set_size(3);
                builder.append_data(&mut header, name, &b"new"[..]).unwrap();
            }
            Entry::Symlink(name, target) => {
                header.set_entry_type(EntryType::Symlink);
                builder.append_link(&mut header, name, target).unwrap();
            }
            Entry::Hardlink(name, target) => {
                header.set_entry_type(EntryType::Link);
                builder.append_link(&mut header, name, target).unwrap();
            }
        }
    }
    builder.finish().unwrap();
}

/// `exarch --json extract` of `entries` into `dest`.
fn extract(dir: &Path, dest: &Path, entries: &[Entry], flags: &[&str]) -> Output {
    let archive = dir.join("a.tar");
    write_tar(&archive, entries);
    cargo_bin_cmd!("exarch")
        .arg("--json")
        .arg("extract")
        .arg(&archive)
        .arg(dest)
        .args(flags)
        .args(["--allow-symlinks", "--allow-hardlinks"])
        .output()
        .unwrap()
}

fn extract_force(dir: &Path, entries: &[Entry]) -> Output {
    extract(dir, &dir.join("q"), entries, &["--force"])
}

fn error_of(output: &Output) -> serde_json::Value {
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    report["error"].clone()
}

/// A destination holding only `notes.txt`.
fn destination() -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("q");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("notes.txt"), b"old").unwrap();
    (dir, dest)
}

/// The refusal left the destination as it was and reports no written files.
#[track_caller]
fn assert_refused_up_front(entries: &[Entry]) -> serde_json::Value {
    let (dir, dest) = destination();

    let output = extract_force(dir.path(), entries);

    assert!(!output.status.success());
    assert_eq!(std::fs::read(dest.join("notes.txt")).unwrap(), b"old");
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 1);
    let error = error_of(&output);
    assert!(error["partial_report"].is_null(), "{error}");
    assert!(
        !error["message"].as_str().unwrap().contains("were written"),
        "{error}"
    );
    error
}

#[test]
fn extract_force_refuses_a_hardlink_without_a_written_target_before_writing() {
    let error = assert_refused_up_front(&[Entry::File("notes.txt"), Entry::Hardlink("h", "gone")]);

    assert_eq!(error["kind"], "InvalidArchive");
    assert_eq!(error["sub_code"], "LINK_TARGET");
}

#[test]
fn extract_force_refuses_a_file_below_an_archive_symlink_before_writing() {
    assert_refused_up_front(&[
        Entry::File("notes.txt"),
        Entry::Symlink("s", "d"),
        Entry::File("s/x"),
    ]);
}

#[test]
fn extract_force_refuses_a_link_below_an_archive_symlink_before_writing() {
    assert_refused_up_front(&[
        Entry::Dir("d/"),
        Entry::File("notes.txt"),
        Entry::Symlink("s/l", "x"),
        Entry::Symlink("s", "d"),
    ]);
}

const UNWRITTEN_TARGET: [Entry; 2] = [Entry::File("notes.txt"), Entry::Hardlink("h", "gone")];

#[test]
fn extract_force_leaves_nothing_in_a_destination_whose_parent_is_missing() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("p/two");

    let output = extract(dir.path(), &dest, &UNWRITTEN_TARGET, &["--force"]);

    assert!(!output.status.success());
    assert!(!dir.path().join("p").exists());
}

#[test]
fn extract_does_not_advise_force_where_force_would_be_refused() {
    let (dir, dest) = destination();

    let output = extract(dir.path(), &dest, &UNWRITTEN_TARGET, &[]);

    assert!(!output.status.success());
    let error = error_of(&output);
    let hint = error["hint"].as_str().unwrap();
    assert!(!hint.contains("Use --force"), "{hint}");
    assert!(hint.contains("gone"), "the hint gives the refusal: {hint}");
    assert_eq!(std::fs::read(dest.join("notes.txt")).unwrap(), b"old");
}

#[cfg(target_os = "macos")]
#[test]
fn extract_force_extracts_an_archive_that_replaces_an_occupied_landing_once() {
    let (dir, dest) = destination();
    std::fs::create_dir(dest.join("S")).unwrap();
    std::fs::write(dest.join("S/x"), b"old").unwrap();
    if !dest.join("s/x").exists() {
        eprintln!("WARNING: the volume is case sensitive; #1643 was not exercised");
        return;
    }

    let output = extract_force(
        dir.path(),
        &[
            Entry::Dir("d/"),
            Entry::Symlink("s/x", "."),
            Entry::Dir("s/"),
            Entry::Symlink("lib/x", "x"),
            Entry::Dir("S/x/"),
        ],
    );

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
