//! CLI `extract` reports the refusal of the first refused entry, not the one
//! the listing before extraction stops at (#1528, #1532).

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
    /// A file of 200 bytes, past `SMALL_FILES`.
    Big(&'static str),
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
            Entry::Big(name) => {
                writer.start_file(*name, options).unwrap();
                writer.write_all(&[b'x'; 200]).unwrap();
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
            Entry::Big(name) => {
                header.set_size(200);
                builder
                    .append_data(&mut header, name, [b'x'; 200].as_slice())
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

/// Whether the destination exists before `extract` runs.
#[derive(Clone, Copy, Debug)]
enum Destination {
    Existing,
    Missing,
    /// Holds the directory `c`.
    Holding,
}

/// Runs `extract` in text and `--json` form and asserts it fails with
/// `expected`.
fn assert_refused(
    name: &str,
    write: fn(&Path, &[Entry]),
    entries: &[Entry],
    destination: Destination,
    flags: &[&str],
    expected: &str,
) {
    for json in [&[][..], &["--json"][..]] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join(name);
        write(&archive, entries);
        let out = dir.path().join("out");
        match destination {
            Destination::Missing => {}
            Destination::Existing => std::fs::create_dir(&out).unwrap(),
            Destination::Holding => std::fs::create_dir_all(out.join("c")).unwrap(),
        }

        let output = cargo_bin_cmd!("exarch")
            .arg("extract")
            .arg(&archive)
            .arg(&out)
            .args(flags)
            .args(json)
            .output()
            .unwrap();

        let printed = [output.stdout, output.stderr].concat();
        let printed = String::from_utf8_lossy(&printed);
        let context = format!("{name} {destination:?} {flags:?} {json:?}");
        assert!(!output.status.success(), "{context}: accepted");
        assert!(printed.contains(expected), "{context}: {printed}");
    }
}

/// [`assert_refused`] for both destinations, as TAR and as ZIP.
fn assert_refused_everywhere(entries: &[Entry], flags: &[&str], expected: &str) {
    for destination in [Destination::Existing, Destination::Missing] {
        assert_refused("a.zip", write_zip, entries, destination, flags, expected);
        assert_refused("a.tar", write_tar, entries, destination, flags, expected);
    }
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
        let flags = [flags, force].concat();
        assert_refused(
            name,
            write,
            entries,
            Destination::Existing,
            &flags,
            expected,
        );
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

/// The listing stops inside the refused entry, which never reaches the
/// manifest.
#[test]
fn the_refused_entry_the_listing_stops_in_is_reported() {
    let expected = "banned path component: .git";
    let cases: [(&[Entry], &[&str]); 2] = [
        (&[link(".git/d", &"n".repeat(5000))], SYMLINKS),
        (&[Entry::Big(".git/big")], &["--max-file-size", "100"]),
    ];
    for (entries, flags) in cases {
        assert_refused_everywhere(entries, flags, expected);
    }

    // A TAR only: ZIP refuses its declared entry count before any entry.
    for destination in [Destination::Existing, Destination::Missing] {
        let entries = [file("ok"), file(".git/c")];
        let flags: &[&str] = &["--max-files", "1"];
        assert_refused("a.tar", write_tar, &entries, destination, flags, expected);
    }
}

/// A repeat that leaves the tree as it was does not end the search for the
/// first refusal.
#[test]
fn a_repeated_file_does_not_hide_the_first_refusal() {
    let entries = [file("a"), file("a"), file(".git/config"), long_link()];
    for destination in [Destination::Existing, Destination::Missing] {
        for force in [&[][..], &["--force"][..]] {
            let flags = [SYMLINKS, force].concat();
            let expected = "banned path component: .git";
            assert_refused("a.tar", write_tar, &entries, destination, &flags, expected);
        }
    }
}

/// Only the destination knows that `s` leads to a directory, so what lies
/// below it is not refused for the link.
#[test]
fn a_link_into_a_destination_directory_does_not_hide_the_quota_refusal() {
    let entries = [link("s", "c"), file("s/x"), Entry::Big("big")];
    for force in [&[][..], &["--force"][..]] {
        let flags = [SYMLINKS, &["--max-file-size", "100"], force].concat();
        for (name, write) in [
            ("a.tar", write_tar as fn(&Path, &[Entry])),
            ("a.zip", write_zip),
        ] {
            let expected = "quota exceeded";
            assert_refused(
                name,
                write,
                &entries,
                Destination::Holding,
                &flags,
                expected,
            );
        }
    }
}

/// The listing fails after an occupied path, which is reported with advice
/// only about what `--force` would do there.
#[test]
fn a_refused_listing_suggests_force_only_where_it_replaces_the_occupant() {
    let dir_in_the_way: fn(&Path) = |out| std::fs::create_dir_all(out.join("a")).unwrap();
    let file_in_the_way: fn(&Path) = |out| std::fs::write(out.join("a"), "old").unwrap();
    let cases = [
        (dir_in_the_way, "--force does not replace a;"),
        (file_in_the_way, "Use --force to overwrite."),
    ];
    for (occupy, hint) in cases {
        for (name, write) in [
            ("a.tar", write_tar as fn(&Path, &[Entry])),
            ("a.zip", write_zip),
        ] {
            let dir = TempDir::new().unwrap();
            let archive = dir.path().join(name);
            write(&archive, &[file("a"), file("../evil")]);
            let out = dir.path().join("out");
            std::fs::create_dir(&out).unwrap();
            occupy(&out);

            let output = cargo_bin_cmd!("exarch")
                .arg("extract")
                .arg(&archive)
                .arg(&out)
                .output()
                .unwrap();

            let printed = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{name}: accepted");
            assert!(printed.contains(hint), "{name}: {printed}");
        }
    }
}

/// A symlink over a file is skipped without `--force` and replaces the file
/// with it, and neither ends the judging.
#[test]
fn a_symlink_over_a_file_is_judged_by_the_write_mode() {
    let entries = [
        Entry::Dir("d"),
        file("a"),
        link("a", "d"),
        file(".git/config"),
        long_link(),
    ];
    for destination in [Destination::Existing, Destination::Missing] {
        for force in [&[][..], &["--force"][..]] {
            let flags = [SYMLINKS, force].concat();
            let expected = "banned path component: .git";
            assert_refused("a.tar", write_tar, &entries, destination, &flags, expected);
        }
    }
}

/// Behind a symlink over a file, the entry below that path is refused only
/// where the file stays.
#[test]
fn an_entry_below_a_kept_file_is_the_first_refusal() {
    let entries = [
        Entry::Dir("d"),
        file("a"),
        link("a", "d"),
        file("a/x"),
        long_link(),
    ];
    for (flags, expected) in [
        (SYMLINKS, "conflicts with an earlier entry"),
        (&["--allow-symlinks", "--force"], "file name too long"),
    ] {
        assert_refused(
            "a.tar",
            write_tar,
            &entries,
            Destination::Existing,
            flags,
            expected,
        );
    }
}

/// `--atomic` extracts into a staging directory, which refuses a file over a
/// directory where `extract` in place would skip it.
#[test]
fn atomic_extraction_refuses_a_file_over_a_directory_first() {
    let entries = [Entry::Dir("d"), file("d"), file(".git/config"), long_link()];
    // A ZIP: a TAR into a missing destination extracts without a listing.
    assert_refused(
        "a.zip",
        write_zip,
        &entries,
        Destination::Missing,
        &["--allow-symlinks", "--atomic"],
        "conflicts with an earlier entry",
    );
}

/// The 7z listing reports the first refusal too.
#[test]
fn a_seven_zip_listing_reports_the_first_refusal() {
    let write = |path: &Path, _: &[Entry]| {
        let mut writer =
            sevenz_rust2::ArchiveWriter::new(std::fs::File::create(path).unwrap()).unwrap();
        for (name, size) in [(".git/config", 2), ("zz_big", 4096)] {
            writer
                .push_archive_entry(
                    sevenz_rust2::ArchiveEntry::new_file(name),
                    Some(std::io::Cursor::new(vec![0_u8; size])),
                )
                .unwrap();
        }
        writer.finish().unwrap();
    };
    for destination in [Destination::Existing, Destination::Missing] {
        assert_refused(
            "a.7z",
            write,
            &[],
            destination,
            &["--max-file-size", "100"],
            "banned path component: .git",
        );
    }
}

/// A 1 MiB file of zeros, far past the ratio limit, then a traversal that only
/// the listing reaches first (#1577).
fn write_bomb_then_traversal(path: &Path, _: &[Entry]) {
    let options = SimpleFileOptions::default();
    let mut writer = ZipWriter::new(std::fs::File::create(path).unwrap());
    writer.start_file("bomb.bin", options).unwrap();
    writer.write_all(&vec![0; 1 << 20]).unwrap();
    writer.start_file("../evil", options).unwrap();
    writer.write_all(b"x").unwrap();
    writer.finish().unwrap();
}

#[test]
fn a_zip_bomb_is_reported_ahead_of_a_later_refusal() {
    for destination in [Destination::Existing, Destination::Missing] {
        assert_refused(
            "a.zip",
            write_bomb_then_traversal,
            &[],
            destination,
            &[],
            "potential zip bomb",
        );
    }
}
