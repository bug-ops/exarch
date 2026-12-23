//! CLI `extract` reports the refusal of the first refused entry, not the one
//! the listing before extraction stops at (#1528).

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Write as _;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[derive(Clone)]
enum Entry {
    Dir(&'static str),
    File(String),
    Link(&'static str, String),
}

fn file(name: &str) -> Entry {
    Entry::File(name.to_owned())
}

fn link(name: &'static str, target: &str) -> Entry {
    Entry::Link(name, target.to_owned())
}

/// A symlink whose target component is past the name limit, which only the
/// listing judges before every other entry.
fn long_link() -> Entry {
    link("zz", &"n".repeat(302))
}

fn write_zip(path: &Path, entries: &[Entry]) {
    let options = SimpleFileOptions::default();
    let mut writer = ZipWriter::new(std::fs::File::create(path).unwrap());
    for entry in entries {
        match entry {
            Entry::Dir(name) => writer.add_directory(*name, options).unwrap(),
            Entry::File(name) => {
                writer.start_file(name.as_str(), options).unwrap();
                writer.write_all(b"x").unwrap();
            }
            Entry::Link(name, target) => writer.add_symlink(*name, target, options).unwrap(),
        }
    }
    writer.finish().unwrap();
}

fn write_tar(path: &Path, entries: &[Entry]) {
    let mut builder = tar::Builder::new(std::fs::File::create(path).unwrap());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        match entry {
            Entry::Dir(name) => {
                header.set_entry_type(tar::EntryType::Directory);
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .unwrap();
            }
            Entry::File(name) if name.contains("..") => {
                // `append_data` refuses a `..` name.
                header.set_size(1);
                header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
                header.set_cksum();
                builder.append(&header, b"x".as_slice()).unwrap();
            }
            Entry::File(name) => {
                header.set_size(1);
                builder
                    .append_data(&mut header, name, b"x".as_slice())
                    .unwrap();
            }
            Entry::Link(name, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                builder.append_link(&mut header, name, target).unwrap();
            }
        }
    }
    builder.finish().unwrap();
}

/// `extract` into an existing destination, with and without `--force`, refuses
/// `entries` with `expected`.
fn assert_refusal(
    name: &str,
    write: fn(&Path, &[Entry]),
    entries: &[Entry],
    flags: &[&str],
    expected: &str,
) {
    for force in [&[][..], &["--force"][..]] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join(name);
        write(&archive, entries);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let output = cargo_bin_cmd!("exarch")
            .arg("extract")
            .arg(&archive)
            .arg(&out)
            .args(flags)
            .args(force)
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success(), "{name} {force:?}: accepted");
        assert!(stderr.contains(expected), "{name} {force:?}: {stderr}");
    }
}

const SYMLINKS: &[&str] = &["--allow-symlinks"];

#[test]
fn the_first_refusal_wins_over_a_later_long_target() {
    let cases: [(&[Entry], &[&str], &str); 5] = [
        (
            &[file(".git/config"), long_link()],
            SYMLINKS,
            "banned path component: .git",
        ),
        (
            &[file("ok"), file("../evil"), long_link()],
            SYMLINKS,
            "path traversal",
        ),
        (
            &[link("e", "../../x"), long_link()],
            SYMLINKS,
            "symlink target outside",
        ),
        (
            &[link("e", "a"), Entry::File("n".repeat(302))],
            &[],
            "symlinks not allowed",
        ),
        (
            &[file("a"), file("a/x"), long_link()],
            SYMLINKS,
            "conflicts with an earlier entry",
        ),
    ];
    for (entries, flags, expected) in cases {
        assert_refusal("a.zip", write_zip, entries, flags, expected);
        assert_refusal("a.tar", write_tar, entries, flags, expected);
    }
}

/// `--force` replaces the file `a` with the symlink, so `a/x` is no refusal and
/// the long target stays the first one.
#[test]
fn an_entry_behind_an_occupied_path_keeps_the_listing_refusal() {
    let entries = [
        Entry::Dir("d"),
        file("a"),
        link("a", "d"),
        file("a/x"),
        long_link(),
    ];

    assert_refusal("a.tar", write_tar, &entries, SYMLINKS, "file name too long");
}
