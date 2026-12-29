//! #1597, #1614: extraction and ZIP creation on a small thread stack return
//! instead of crashing the process. Each case runs in a child process, so a
//! stack overflow fails one test with a message.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use exarch_core::CreationConfig;
use exarch_core::SecurityConfig;
use exarch_core::create_archive;
use exarch_core::extract_archive;
use tempfile::TempDir;

const ARCHIVE: &str = "EXARCH_SMALL_STACK_ARCHIVE";
const SOURCE: &str = "EXARCH_SMALL_STACK_SOURCE";
const STACK: &str = "EXARCH_SMALL_STACK_BYTES";
const CONTENT: &[u8] = b"data";

fn tar_bytes() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(CONTENT.len() as u64);
    header.set_mode(0o644);
    builder.append_data(&mut header, "a.txt", CONTENT).unwrap();
    builder.into_inner().unwrap()
}

fn archive_bytes(name: &str) -> Vec<u8> {
    match name {
        "a.tar" => tar_bytes(),
        "a.tar.gz" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&tar_bytes()).unwrap();
            e.finish().unwrap()
        }
        "a.tar.xz" => {
            let mut e = liblzma::write::XzEncoder::new(Vec::new(), 6);
            e.write_all(&tar_bytes()).unwrap();
            e.finish().unwrap()
        }
        "a.tar.zst" => zstd::encode_all(tar_bytes().as_slice(), 3).unwrap(),
        "a.zip" => {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file("a.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(CONTENT).unwrap();
            writer.finish().unwrap().into_inner()
        }
        _ => {
            let mut writer =
                sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
            writer
                .push_archive_entry(
                    sevenz_rust2::ArchiveEntry::new_file("a.txt"),
                    Some(std::io::Cursor::new(CONTENT)),
                )
                .unwrap();
            writer.finish().unwrap().into_inner()
        }
    }
}

fn on_stack_of(bytes: &str, work: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(bytes.parse().unwrap())
        .spawn(work)
        .unwrap()
        .join()
        .unwrap();
}

/// The body of the child: extracts on a thread of the requested size.
#[test]
fn child_extracts_on_a_small_stack() {
    let (Ok(archive), Ok(bytes)) = (std::env::var(ARCHIVE), std::env::var(STACK)) else {
        return;
    };
    let out = Path::new(&archive).with_file_name("out");
    on_stack_of(&bytes, move || {
        extract_archive(&archive, &out, &SecurityConfig::default()).unwrap();
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), CONTENT);
    });
}

/// The body of the child: creates an archive on a thread of the requested size.
#[test]
fn child_creates_on_a_small_stack() {
    let (Ok(archive), Ok(source), Ok(bytes)) = (
        std::env::var(ARCHIVE),
        std::env::var(SOURCE),
        std::env::var(STACK),
    ) else {
        return;
    };
    on_stack_of(&bytes, move || {
        let report = create_archive(&archive, &[&source], &CreationConfig::default()).unwrap();
        assert_eq!(report.files_added, 1);
    });
}

#[track_caller]
fn assert_child_succeeds(child: &str, envs: &[(&str, &Path)], what: &str, kib: usize) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([child, "--exact", "--nocapture"])
        .envs(envs.iter().copied())
        .env(STACK, (kib * 1024).to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{what} on {kib} KiB: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[track_caller]
fn assert_extracts_on(name: &str, kib: usize) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, archive_bytes(name)).unwrap();
    assert_child_succeeds(
        "child_extracts_on_a_small_stack",
        &[(ARCHIVE, &archive)],
        name,
        kib,
    );
}

#[test]
fn tar_extracts_on_a_192_kib_stack() {
    assert_extracts_on("a.tar", 192);
}

#[test]
fn zip_extracts_on_a_192_kib_stack() {
    assert_extracts_on("a.zip", 192);
}

#[test]
fn sevenz_extracts_on_a_384_kib_stack() {
    assert_extracts_on("a.7z", 384);
}

/// Guards against a large frame or stack buffer on the creation path. The #1614
/// overflow itself shows only with the inlining of the Python extension on
/// glibc aarch64; unoptimized frames need the larger stack.
#[test]
fn zip_is_created_on_a_small_stack() {
    let kib = if cfg!(debug_assertions) { 512 } else { 128 };
    let dir = TempDir::new().unwrap();
    let source = dir.path().join("src");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("a.txt"), CONTENT).unwrap();
    let archive = dir.path().join("out.zip");
    assert_child_succeeds(
        "child_creates_on_a_small_stack",
        &[(ARCHIVE, &archive), (SOURCE, &source)],
        "zip creation",
        kib,
    );
}
