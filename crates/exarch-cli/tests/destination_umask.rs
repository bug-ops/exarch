//! #1559: a destination that `extract` creates under an owner-restricting
//! umask gets the owner access it needs, alike for every format. Directories
//! the archive itself holds get none, so such a run fails with the umask
//! explanation.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::process::Output;

use tempfile::TempDir;

const MASKS: [&str; 4] = ["0177", "0277", "0677", "0477"];
const FORMATS: [&str; 3] = ["tar", "zip", "7z"];
const CONTENT: &[u8] = b"data";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Staging {
    InPlace,
    Atomic,
}

const STAGINGS: [Staging; 2] = [Staging::InPlace, Staging::Atomic];

#[derive(Clone, Copy, Debug)]
enum Shape {
    Flat,
    Nested,
}

impl Shape {
    const fn member(self) -> &'static str {
        match self {
            Self::Flat => "f.txt",
            Self::Nested => "d/sub/f.txt",
        }
    }
}

fn write_archive(path: &Path, format: &str, shape: Shape) {
    let name = shape.member();
    let file = std::fs::File::create(path).unwrap();
    match format {
        "tar" => {
            let mut builder = tar::Builder::new(file);
            let mut header = tar::Header::new_gnu();
            header.set_size(CONTENT.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, CONTENT).unwrap();
            builder.finish().unwrap();
        }
        "zip" => {
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(CONTENT).unwrap();
            writer.finish().unwrap();
        }
        _ => {
            let mut writer = sevenz_rust2::ArchiveWriter::new(file).unwrap();
            writer
                .push_archive_entry(
                    sevenz_rust2::ArchiveEntry::new_file(name),
                    Some(Cursor::new(CONTENT)),
                )
                .unwrap();
            writer.finish().unwrap();
        }
    }
}

fn extract_in_umask(umask: &str, work: &Path, archive: &str, out: &str, how: Staging) -> Output {
    let mut command = Command::new("sh");
    command
        .args(["-c", "umask \"$1\"; shift; exec \"$@\"", "sh", umask])
        .arg(assert_cmd::cargo::cargo_bin!("exarch"))
        .args(["extract", "--json", archive, out]);
    if how == Staging::Atomic {
        command.arg("--atomic");
    }
    let output = command.current_dir(work).output().unwrap();
    make_profiles_readable();
    output
}

/// `cargo llvm-cov` children write their profiles under the umask, which
/// would leave them unreadable.
fn make_profiles_readable() {
    let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") else {
        return;
    };
    let Some(dir) = Path::new(&profile).parent() else {
        return;
    };
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.path().extension().is_some_and(|ext| ext == "profraw") {
            let _ = std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600));
        }
    }
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Gives the owner access back to everything below `root`, so it can be
/// inspected and removed, and returns the names of all entries found.
fn restore_access(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        names.push(entry.file_name().to_string_lossy().into_owned());
        let kind = entry.file_type().unwrap();
        if kind.is_symlink() {
            continue;
        }
        let owner = if kind.is_dir() { 0o700 } else { 0o600 };
        let mode = entry.metadata().unwrap().permissions().mode();
        std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(mode | owner))
            .unwrap();
        if kind.is_dir() {
            names.extend(restore_access(&entry.path()));
        }
    }
    names
}

fn work_dir(format: &str, shape: Shape) -> (TempDir, String) {
    let work = TempDir::new().unwrap();
    let archive = format!("a.{format}");
    write_archive(&work.path().join(&archive), format, shape);
    (work, archive)
}

fn json_message(output: &Output) -> String {
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    json["error"]["message"].as_str().unwrap().to_owned()
}

fn assert_no_leftovers(names: &[String], context: &str) {
    assert!(
        !names.iter().any(|name| name.starts_with(".exarch-")),
        "{context}: {names:?}"
    );
}

#[test]
fn a_flat_archive_extracts_into_a_missing_destination() {
    for format in FORMATS {
        for mask in MASKS {
            for how in STAGINGS {
                for out in ["out", "p/q/r"] {
                    let context = format!("{format} umask {mask} {how:?} {out}");
                    let (work, archive) = work_dir(format, Shape::Flat);

                    let output = extract_in_umask(mask, work.path(), &archive, out, how);

                    assert!(output.status.success(), "{context}: {output:?}");
                    let out_dir = work.path().join(out);
                    // A published stage takes the mode of a new directory
                    // under the umask; a TAR into a fresh destination is
                    // staged without `--atomic`.
                    let staged = how == Staging::Atomic || (format == "tar" && out == "out");
                    let created = Path::new(out)
                        .ancestors()
                        .filter(|p| !p.as_os_str().is_empty());
                    for component in created.skip(usize::from(staged)) {
                        let mode = mode_of(&work.path().join(component));
                        assert_eq!(mode & 0o300, 0o300, "{context}: {component:?} {mode:o}");
                    }
                    let names = restore_access(work.path());
                    assert_no_leftovers(&names, &context);
                    assert_eq!(std::fs::read(out_dir.join("f.txt")).unwrap(), CONTENT);
                }
            }
        }
    }
}

/// Root writes into a directory whatever its mode says, so no umask stops it.
fn bypasses_mode_bits() -> bool {
    let dir = TempDir::new().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let created = std::fs::create_dir(dir.path().join("probe")).is_ok();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    created
}

#[test]
fn an_archive_with_a_subdirectory_extracts_or_explains_the_umask() {
    let privileged = bypasses_mode_bits();
    for format in FORMATS {
        for mask in MASKS {
            for how in STAGINGS {
                for out in ["out", "p/q/r"] {
                    let context = format!("{format} umask {mask} {how:?} {out}");
                    let (work, archive) = work_dir(format, Shape::Nested);

                    let output = extract_in_umask(mask, work.path(), &archive, out, how);

                    if mask == "0477" || privileged {
                        assert!(output.status.success(), "{context}: {output:?}");
                        restore_access(work.path());
                        let file = work.path().join(out).join("d/sub/f.txt");
                        assert_eq!(std::fs::read(file).unwrap(), CONTENT, "{context}");
                    } else {
                        assert!(!output.status.success(), "{context}: {output:?}");
                        let message = json_message(&output);
                        assert!(message.contains("umask"), "{context}: {message}");
                        let names = restore_access(work.path());
                        assert_no_leftovers(&names, &context);
                        if how == Staging::Atomic {
                            assert!(!work.path().join(out).exists(), "{context}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn an_existing_destination_keeps_its_mode() {
    for format in FORMATS {
        for mask in MASKS {
            let (work, archive) = work_dir(format, Shape::Flat);
            let out = work.path().join("out");
            std::fs::create_dir(&out).unwrap();
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();

            let output = extract_in_umask(mask, work.path(), &archive, "out", Staging::InPlace);

            assert!(output.status.success(), "{format} umask {mask}: {output:?}");
            assert_eq!(mode_of(&out), 0o700, "{format} umask {mask}");
            restore_access(work.path());
        }
    }
}

#[test]
fn a_destination_named_through_dot_dot_or_a_symlink_is_created() {
    for format in FORMATS {
        for out in ["x/y/../z", "link/new/deeper"] {
            let (work, archive) = work_dir(format, Shape::Flat);
            std::fs::create_dir(work.path().join("real")).unwrap();
            std::os::unix::fs::symlink("real", work.path().join("link")).unwrap();

            let output = extract_in_umask("0177", work.path(), &archive, out, Staging::InPlace);

            assert!(output.status.success(), "{format} {out}: {output:?}");
            restore_access(work.path());
            let file = work.path().join(out).join("f.txt");
            assert_eq!(std::fs::read(file).unwrap(), CONTENT, "{format} {out}");
        }
    }
}

/// Under a umask that leaves no owner access at all, a platform without a
/// handle that can change such a directory fails; nothing it created stays.
#[test]
fn a_destination_that_cannot_be_made_usable_leaves_nothing() {
    for format in FORMATS {
        for how in STAGINGS {
            let context = format!("{format} {how:?}");
            let (work, archive) = work_dir(format, Shape::Flat);

            let output = extract_in_umask("0777", work.path(), &archive, "p/q/r", how);

            if output.status.success() {
                restore_access(work.path());
            } else {
                let message = json_message(&output);
                assert!(message.contains("umask"), "{context}: {message}");
                assert!(!work.path().join("p").exists(), "{context}");
            }
        }
    }
}
