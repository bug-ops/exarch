//! `--sandbox` does not change how an unusable destination is reported (#1594,
//! #1563).

#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;

use std::fs::Permissions;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::path::PathBuf;

use assert_cmd::cargo::cargo_bin_cmd;
use common::Member;
use common::write_tar;
use serde_json::Value;
use tempfile::TempDir;

#[derive(Clone, Copy, Debug)]
enum Destination {
    File,
    BelowFile,
    SymlinkToFile,
    DanglingSymlink,
    SymlinkLoop,
    NameTooLong,
    BelowReadOnlyDirectory,
    ReadOnlyDirectory,
    UnsearchableDirectory,
}

impl Destination {
    const ALL: [Self; 9] = [
        Self::File,
        Self::BelowFile,
        Self::SymlinkToFile,
        Self::DanglingSymlink,
        Self::SymlinkLoop,
        Self::NameTooLong,
        Self::BelowReadOnlyDirectory,
        Self::ReadOnlyDirectory,
        Self::UnsearchableDirectory,
    ];

    /// Builds the fixture below `root` and returns the path to extract into.
    fn prepare(self, root: &Path) -> PathBuf {
        let at = |name: &str| root.join(name);
        let directory = |mode: u32| {
            std::fs::create_dir(at("dir")).unwrap();
            std::fs::set_permissions(at("dir"), Permissions::from_mode(mode)).unwrap();
            at("dir")
        };
        std::fs::write(at("file"), "f").unwrap();
        match self {
            Self::File => at("file"),
            Self::BelowFile => at("file").join("sub"),
            Self::SymlinkToFile => {
                symlink("file", at("link")).unwrap();
                at("link")
            }
            Self::DanglingSymlink => {
                symlink("missing", at("link")).unwrap();
                at("link")
            }
            Self::SymlinkLoop => {
                symlink("loop", at("loop")).unwrap();
                at("loop")
            }
            Self::NameTooLong => at(&"n".repeat(302)),
            Self::BelowReadOnlyDirectory => directory(0o555).join("sub"),
            Self::ReadOnlyDirectory => directory(0o555),
            Self::UnsearchableDirectory => directory(0o600),
        }
    }

    /// Whether every user is refused; the others depend on mode bits, which do
    /// not bind root.
    const fn refused_for_root(self) -> bool {
        matches!(
            self,
            Self::File
                | Self::BelowFile
                | Self::SymlinkToFile
                | Self::SymlinkLoop
                | Self::NameTooLong
        )
    }
}

fn write_zip(path: &Path) {
    let mut writer = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    writer
        .start_file("a", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"data").unwrap();
    writer.finish().unwrap();
}

/// The fields a script branches on, or `None` when the run succeeded. Each run
/// gets its own fixture, so its root is spelled `ROOT` in the hint.
fn outcome(archive: &Path, destination: Destination, flags: &[&str]) -> Option<Value> {
    let root = TempDir::new().unwrap();
    let out = destination.prepare(root.path());

    let output = cargo_bin_cmd!("exarch")
        .args(["extract", "--json"])
        .args(flags)
        .arg(archive)
        .arg(&out)
        .output()
        .unwrap();
    let restored = root.path().join("dir");
    if restored.exists() {
        std::fs::set_permissions(restored, Permissions::from_mode(0o755)).unwrap();
    }

    if output.status.success() {
        return None;
    }
    let document: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    let error = &document["error"];
    let hint = error["hint"]
        .as_str()
        .map(|hint| hint.replace(root.path().to_str().unwrap(), "ROOT"));
    Some(serde_json::json!({
        "kind": error["kind"],
        "setting": error["setting"],
        "hint": hint,
        "step": error["step"],
        "io_kind": error["io_kind"],
    }))
}

#[test]
fn every_unusable_destination_is_reported_alike_with_and_without_the_sandbox() {
    let dir = TempDir::new().unwrap();
    let tar = dir.path().join("a.tar");
    write_tar(&tar, &[Member::File("a")]);
    let zip = dir.path().join("a.zip");
    write_zip(&zip);
    let modes: [&[&str]; 4] = [&[], &["--force"], &["--atomic"], &["--atomic", "--force"]];
    let mut differences = Vec::new();

    for archive in [&tar, &zip] {
        for mode in modes {
            for destination in Destination::ALL {
                let confined_flags = [mode, &["--sandbox", "best-effort"]].concat();

                let plain = outcome(archive, destination, mode);
                let confined = outcome(archive, destination, &confined_flags);

                let case = format!(
                    "{} {destination:?} {mode:?}",
                    archive.file_name().unwrap().display()
                );
                if destination.refused_for_root() {
                    assert!(plain.is_some(), "{case}: accepted");
                }
                if plain != confined {
                    differences.push(format!(
                        "{case}\n  plain    {plain:?}\n  confined {confined:?}"
                    ));
                }
            }
        }
    }

    assert!(
        differences.is_empty(),
        "{} differences:\n{}",
        differences.len(),
        differences.join("\n")
    );
}
