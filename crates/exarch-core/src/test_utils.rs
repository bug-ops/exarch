//! Test utilities for archive creation and validation.
//!
//! This module provides reusable helpers for creating in-memory test archives,
//! reducing code duplication across format-specific tests.
//!
//! # Panics
//!
//! All functions in this module may panic on I/O errors since they are
//! designed for test use only where panics are acceptable.

use std::io::Cursor;
use std::io::Write;

use crate::testkit::raw_tar::RawHeader;

/// Creates a FIFO at `path` with the host `mkfifo`.
#[cfg(unix)]
pub(crate) fn make_fifo(path: &std::path::Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed");
}

/// The 8.3 spelling of `path`, or `None` when the volume has no short names
/// (they can be disabled per volume).
#[cfg(windows)]
pub(crate) fn short_spelling(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::windows::process::CommandExt;

    let output = std::process::Command::new("cmd")
        .raw_arg(format!(
            "/C for %I in (\"{}\") do @echo %~sI",
            path.display()
        ))
        .output()
        .ok()?;
    let short = std::path::PathBuf::from(String::from_utf8(output.stdout).ok()?.trim());
    (short.exists() && short != path).then_some(short)
}

/// The host's relative path limit, written out per host and independent of the
/// production constant so a wrong value there is caught.
#[cfg(target_os = "linux")]
pub(crate) const HOST_PATH_LIMIT: usize = 4095;
#[cfg(target_os = "windows")]
pub(crate) const HOST_PATH_LIMIT: usize = 32767;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(crate) const HOST_PATH_LIMIT: usize = 1023;

/// The most bytes a symlink target may take on the host, written out per host
/// like [`HOST_PATH_LIMIT`]: on Windows 4091 UTF-16 units of at most 3 bytes.
#[cfg(target_os = "windows")]
pub(crate) const HOST_SYMLINK_TARGET_BYTES: usize = 4091 * 3;
#[cfg(not(target_os = "windows"))]
pub(crate) const HOST_SYMLINK_TARGET_BYTES: usize = HOST_PATH_LIMIT;

/// Flips the low bit of the first byte of `marker` found in `bytes`, so stored
/// data fails its checksum.
pub(crate) fn flip_first(bytes: &mut [u8], marker: &[u8]) {
    let at = bytes
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    bytes[at] ^= 0x01;
}

/// A reader that breaks the `Read` contract by reporting one byte more than
/// the buffer it was given.
pub(crate) struct OverReporting;

impl std::io::Read for OverReporting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(buf.len() + 1)
    }
}

/// Appends to the file when its entry starts, which is after the walk and
/// before the source is opened.
pub(crate) struct GrowOnStart(pub(crate) std::path::PathBuf);

impl crate::ProgressCallback for GrowOnStart {
    fn on_entry_start(&mut self, _path: &std::path::Path, _position: crate::EntryPosition) {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.0)
            .unwrap()
            .write_all(&[0u8; 4096])
            .unwrap();
    }

    fn on_bytes_written(&mut self, _bytes: u64) {}

    fn on_entry_complete(&mut self, _path: &std::path::Path) {}

    fn on_complete(&mut self) {}
}

/// A relative path of exactly `len` bytes made of 100-byte components.
#[must_use]
pub(crate) fn path_of_len(len: usize) -> String {
    let mut parts = Vec::new();
    let mut left = len;
    while left > 0 {
        let take = left.min(100);
        parts.push("a".repeat(take));
        left = left.saturating_sub(take + 1);
    }
    parts.join("/")
}

/// Creates an in-memory TAR archive from a list of `(path, content)` entries.
///
/// All files are created with mode `0o644`.
#[must_use]
pub(crate) fn create_test_tar(entries: Vec<(&str, &[u8])>) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        ar.append_data(&mut header, path, data).unwrap();
    }
    ar.into_inner().unwrap()
}

/// Creates an in-memory ZIP archive from a list of `(path, content)` entries.
///
/// Files are stored uncompressed with mode `0o644`.
#[must_use]
pub(crate) fn create_test_zip(entries: Vec<(&str, &[u8])>) -> Vec<u8> {
    use zip::write::SimpleFileOptions;
    use zip::write::ZipWriter;

    let buffer = Vec::new();
    let mut zip = ZipWriter::new(Cursor::new(buffer));

    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .unix_permissions(0o644);

    for (path, data) in entries {
        zip.start_file(path, options).unwrap();
        zip.write_all(data).unwrap();
    }

    zip.finish().unwrap().into_inner()
}

/// Creates a raw in-memory ZIP with a single entry whose name is written
/// verbatim into the local file header and central directory, bypassing any
/// normalization that the `zip` crate applies via `start_file`. Use this to
/// craft entries with absolute paths or traversal sequences that
/// the `zip` crate's own writer refuses to produce.
#[must_use]
pub(crate) fn create_raw_zip_entry(entry_name: &str, content: &[u8]) -> Vec<u8> {
    use crate::testkit::raw_zip::RawEntry;
    use crate::testkit::raw_zip::RawZip;

    let entry = RawEntry {
        crc: 0,
        date: 0,
        ..RawEntry::stored(entry_name, content)
    };
    RawZip::new(vec![entry]).build().bytes
}

/// Builder for creating TAR test archives with files, directories, symlinks,
/// and hardlinks.
pub(crate) struct TarTestBuilder {
    builder: tar::Builder<Vec<u8>>,
}

impl TarTestBuilder {
    /// Creates a new TAR test builder.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            builder: tar::Builder::new(Vec::new()),
        }
    }

    /// Adds a regular file to the archive.
    #[must_use]
    pub(crate) fn add_file(mut self, path: &str, data: &[u8]) -> Self {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        self.builder.append_data(&mut header, path, data).unwrap();
        self
    }

    /// Adds a directory to the archive.
    #[must_use]
    pub(crate) fn add_directory(mut self, path: &str) -> Self {
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o755);
        header.set_entry_type(tar::EntryType::Directory);
        header.set_cksum();
        self.builder
            .append_data(&mut header, path, std::io::empty())
            .unwrap();
        self
    }

    /// Builds and returns the TAR archive data.
    #[must_use]
    pub(crate) fn build(self) -> Vec<u8> {
        self.builder.into_inner().unwrap()
    }
}

impl Default for TarTestBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Creates a raw ZIP archive containing a single symlink entry.
///
/// The ZIP spec encodes symlink targets as uncompressed file data, with
/// `S_IFLNK` mode bits stored in the high 16 bits of the central directory's
/// external attributes field. This bypasses the zip crate writer's
/// `unix_permissions()` path, which does not set external attributes reliably.
#[must_use]
pub(crate) fn create_zip_with_symlink(link_path: &str, target: &str) -> Vec<u8> {
    use crate::testkit::raw_zip::RawEntry;
    use crate::testkit::raw_zip::RawZip;
    use crate::testkit::raw_zip::SYMLINK_MODE;

    let entry = RawEntry {
        date: 0,
        external_attributes: SYMLINK_MODE << 16,
        ..RawEntry::stored(link_path, target.as_bytes())
    };
    RawZip::new(vec![entry]).build().bytes
}

/// Builder for creating ZIP test archives with files, directories, and
/// symlinks.
pub(crate) struct ZipTestBuilder {
    zip: zip::ZipWriter<Cursor<Vec<u8>>>,
}

impl ZipTestBuilder {
    /// Creates a new ZIP test builder.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            zip: zip::ZipWriter::new(Cursor::new(Vec::new())),
        }
    }

    /// Adds a regular file to the archive.
    #[must_use]
    pub(crate) fn add_file(mut self, path: &str, data: &[u8]) -> Self {
        use zip::write::SimpleFileOptions;

        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o644);

        self.zip.start_file(path, options).unwrap();
        self.zip.write_all(data).unwrap();
        self
    }

    /// Adds a directory to the archive.
    #[must_use]
    pub(crate) fn add_directory(mut self, path: &str) -> Self {
        use zip::write::SimpleFileOptions;

        let options = SimpleFileOptions::default().unix_permissions(0o755);
        self.zip.add_directory(path, options).unwrap();
        self
    }

    /// Builds and returns the ZIP archive data.
    #[must_use]
    pub(crate) fn build(self) -> Vec<u8> {
        self.zip.finish().unwrap().into_inner()
    }
}

impl Default for ZipTestBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// A raw ustar header, which takes the NUL bytes and other values that
/// `tar::Header::set_path` refuses.
fn raw_tar_header(name: &[u8], size: usize, typeflag: u8) -> [u8; 512] {
    RawHeader::new(name, typeflag.into())
        .size(size as u64)
        .finish()
}

/// Pads `data` to a 512-byte TAR block boundary and appends it to `out`.
fn pad_tar_block(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, 512 - rem));
    }
}

/// Builds a raw ustar-format TAR archive with a PAX extended header record
/// (`{pax_key}={pax_value}`) followed by one entry of type `typeflag` named
/// `entry_name` with body `data`.
///
/// Writes headers directly rather than through `tar::Header`'s safe setters,
/// so adversarial PAX overrides — e.g. an embedded NUL byte or an empty
/// value in a `path`/`linkpath` record — can be constructed for security
/// regression tests.
#[must_use]
pub(crate) fn tar_with_pax_record(
    pax_key: &str,
    pax_value: &[u8],
    entry_name: &[u8],
    typeflag: u8,
    data: &[u8],
) -> Vec<u8> {
    let record = crate::testkit::pax::record(pax_key.as_bytes(), pax_value);

    let mut tar = Vec::new();
    tar.extend_from_slice(&raw_tar_header(b"PaxHeaders/entry", record.len(), b'x'));
    pad_tar_block(&mut tar, &record);
    tar.extend_from_slice(&raw_tar_header(entry_name, data.len(), typeflag));
    pad_tar_block(&mut tar, data);
    tar.extend(std::iter::repeat_n(0u8, 1024));
    tar
}

/// Builds a raw ustar-format TAR archive with a PAX `path` record embedding
/// `pax_path` (which may contain a NUL byte) as the effective path of a
/// regular-file entry with body `data`.
#[must_use]
pub(crate) fn tar_with_pax_nul_path(pax_path: &[u8], data: &[u8]) -> Vec<u8> {
    tar_with_pax_record("path", pax_path, b"ustar_name.txt", b'0', data)
}

/// Builds a raw ustar-format TAR archive with a PAX `linkpath` record
/// embedding `pax_linkpath` (which may be empty or contain a NUL byte) as
/// the effective link target of a symlink/hardlink entry. `typeflag` is
/// `b'2'` for a symlink entry, `b'1'` for a hardlink entry.
#[must_use]
pub(crate) fn tar_with_pax_linkpath(pax_linkpath: &[u8], typeflag: u8) -> Vec<u8> {
    tar_with_pax_record("linkpath", pax_linkpath, b"link_entry", typeflag, b"")
}

/// Builds a raw ustar-format TAR archive with a single regular-file entry
/// whose `name` field is `name_bytes`, which may not be valid UTF-8.
///
/// Writes the header directly rather than through `tar::Header::set_path`
/// (which requires a `Path`), so arbitrary non-UTF8 byte sequences can be
/// used as the entry name for extractability regression tests.
#[must_use]
pub(crate) fn tar_with_nonutf8_name(name_bytes: &[u8], data: &[u8]) -> Vec<u8> {
    let mut tar = Vec::new();
    tar.extend_from_slice(&raw_tar_header(name_bytes, data.len(), b'0'));
    pad_tar_block(&mut tar, data);
    tar.extend(std::iter::repeat_n(0u8, 1024));
    tar
}

/// What a `ZipCrypto` entry is refused as: too weak where decryption is built
/// in, password-required where it is not.
pub(crate) const fn legacy_cipher_refusal() -> crate::EncryptionRefusal {
    if cfg!(feature = "encryption") {
        crate::EncryptionRefusal::WeakEncryptionRefused
    } else {
        crate::EncryptionRefusal::PasswordRequired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw_zip::RawEntry;
    use crate::raw_zip::RawZip;
    use crate::raw_zip::Signature;
    use crate::raw_zip::Sizes;

    #[test]
    fn test_create_test_tar() {
        let tar_data = create_test_tar(vec![("file.txt", b"hello")]);
        assert!(!tar_data.is_empty());
    }

    #[test]
    fn test_create_test_zip() {
        let zip_data = create_test_zip(vec![("file.txt", b"hello")]);
        assert!(!zip_data.is_empty());
    }

    #[test]
    fn test_tar_builder() {
        let tar_data = TarTestBuilder::new()
            .add_file("file.txt", b"content")
            .add_directory("dir/")
            .build();
        assert!(!tar_data.is_empty());
    }

    #[test]
    fn test_zip_builder() {
        let zip_data = ZipTestBuilder::new()
            .add_file("file.txt", b"content")
            .add_directory("dir/")
            .build();
        assert!(!zip_data.is_empty());
    }

    /// ZIP archives whose structure different readers interpret differently.
    fn structural_zip_seeds() -> Vec<(&'static str, RawZip)> {
        let hidden = RawZip::new(vec![RawEntry::stored("evil.sh", b"echo pwned\n")]).build();
        let gap = hidden.bytes[..hidden.directory_start].to_vec();

        let mut hidden_local = RawZip::new(vec![RawEntry::stored("benign.txt", b"hello")]);
        hidden_local.before_directory.clone_from(&gap);
        let mut uncounted = RawZip::new(vec![
            RawEntry::stored("benign.txt", b"hello"),
            RawEntry::stored("hidden.sh", b"echo pwned\n"),
        ]);
        uncounted.end_count = Some(1);
        let mut descriptor_gap = RawZip::new(vec![
            RawEntry::stored("a.txt", b"hello").with_descriptor(Signature::Present, Sizes::Zip64),
        ]);
        descriptor_gap.before_directory = gap;

        vec![
            (
                "header-name-mismatch.bin",
                RawZip::new(vec![
                    RawEntry::stored("cron_worker.sh", b"payload")
                        .with_central_name("doc_report.pdf"),
                ]),
            ),
            (
                "duplicate-names.bin",
                RawZip::new(vec![
                    RawEntry::stored("a.txt", b"first"),
                    RawEntry::stored("a.txt", b"EVIL"),
                ]),
            ),
            ("hidden-local-header.bin", hidden_local),
            ("uncounted-central-record.bin", uncounted),
            ("descriptor-gap.bin", descriptor_gap),
        ]
    }

    /// Dumps the adversarial archives built by this module's generators into
    /// `$EXARCH_FUZZ_SEEDS_DIR/<target>/` so `fuzz/seed-corpus.sh` can assemble
    /// them into the fuzz corpus. `test_utils` is `pub(crate)`, so this is the
    /// only place that can reach these generators without widening crate
    /// visibility for a dev-only need. Not run by default; invoked via
    /// `EXARCH_FUZZ_SEEDS_DIR=<dir> cargo test -p exarch-core --lib --
    /// --ignored dump_fuzz_seeds`; the test fails with a message when the
    /// variable is unset.
    #[test]
    #[ignore = "generates fuzz seeds on demand; not part of the default test run"]
    fn dump_fuzz_seeds() {
        let Some(dir) = std::env::var_os("EXARCH_FUZZ_SEEDS_DIR") else {
            panic!("set EXARCH_FUZZ_SEEDS_DIR to the directory that receives the seeds");
        };
        let seeds = std::path::PathBuf::from(dir);

        let write_seed = |target: &str, name: &str, data: &[u8]| {
            let dir = seeds.join(target);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name), data).unwrap();
        };

        write_seed(
            "tar",
            "basic.bin",
            &create_test_tar(vec![("file.txt", b"hello world")]),
        );
        write_seed(
            "tar",
            "builder.bin",
            &TarTestBuilder::new()
                .add_file("file.txt", b"content")
                .add_directory("dir/")
                .build(),
        );
        write_seed(
            "tar",
            "pax-record.bin",
            &tar_with_pax_record(
                "path",
                b"pax/override/path.txt",
                b"ustar_name.txt",
                b'0',
                b"data",
            ),
        );
        write_seed(
            "tar",
            "pax-nul-path.bin",
            &tar_with_pax_nul_path(b"path/with\0nul", b"data"),
        );
        write_seed(
            "tar",
            "pax-linkpath-symlink.bin",
            &tar_with_pax_linkpath(b"../../etc/passwd", b'2'),
        );
        write_seed(
            "tar",
            "pax-linkpath-hardlink.bin",
            &tar_with_pax_linkpath(b"../../etc/passwd", b'1'),
        );
        write_seed(
            "tar",
            "nonutf8-name.bin",
            &tar_with_nonutf8_name(&[0xff, 0xfe, b'/', b'x'], b"data"),
        );

        write_seed(
            "zip",
            "basic.bin",
            &create_test_zip(vec![("file.txt", b"hello world")]),
        );
        write_seed(
            "zip",
            "builder.bin",
            &ZipTestBuilder::new()
                .add_file("file.txt", b"content")
                .add_directory("dir/")
                .build(),
        );
        write_seed(
            "zip",
            "raw-traversal.bin",
            &create_raw_zip_entry("../../etc/passwd", b"data"),
        );
        write_seed(
            "zip",
            "symlink-escape.bin",
            &create_zip_with_symlink("link", "../../etc/passwd"),
        );

        for (name, zip) in structural_zip_seeds() {
            write_seed("zip", name, &zip.build().bytes);
        }
    }
}

#[cfg(test)]
mod raw_tar_tests {
    use crate::testkit::raw_tar::Magic;
    use crate::testkit::raw_tar::RawHeader;
    use crate::testkit::raw_tar::TypeFlag;
    use crate::testkit::raw_tar::number;

    fn parsed(block: &[u8; 512]) -> tar::Header {
        let mut header = tar::Header::new_old();
        header.as_mut_bytes().copy_from_slice(block);
        header
    }

    fn checksum_holds(block: &[u8; 512]) -> bool {
        let header = parsed(block);
        let mut blank = *block;
        blank[148..156].fill(b' ');
        let sum: u32 = blank.iter().map(|&byte| u32::from(byte)).sum();
        header.cksum().is_ok_and(|stored| stored == sum)
    }

    #[test]
    fn a_header_reads_back_with_a_valid_checksum() {
        let block = RawHeader::new(b"a.txt", TypeFlag::Symlink)
            .magic(Magic::Gnu)
            .size(5)
            .link_name(b"target")
            .finish();
        let header = parsed(&block);

        assert!(checksum_holds(&block));
        assert_eq!(header.path_bytes().as_ref(), b"a.txt");
        assert_eq!(header.link_name_bytes().unwrap().as_ref(), b"target");
        assert_eq!(header.entry_size().unwrap(), 5);
        assert!(header.as_gnu().is_some());
    }

    #[test]
    fn long_names_are_cut_at_the_field() {
        let block = RawHeader::new(&[b'n'; 120], TypeFlag::Regular)
            .link_name(&[b't'; 120])
            .finish();
        let header = parsed(&block);

        assert_eq!(header.path_bytes().len(), 100);
        assert_eq!(header.link_name_bytes().unwrap().len(), 100);
    }

    #[test]
    fn a_wrong_checksum_is_only_written_on_request() {
        let block = RawHeader::new(b"a", TypeFlag::Regular)
            .checksum_field(*b"000000\0 ")
            .finish();

        assert!(!checksum_holds(&block));
    }

    #[test]
    fn a_value_past_eleven_octal_digits_is_base_256() {
        assert_eq!(&number(0o777_7777_7777), b"77777777777\0");
        assert_eq!(number(1 << 33), [0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]);
    }
}

#[cfg(test)]
mod pax_record_tests {
    use crate::testkit::pax::record;

    #[test]
    fn the_length_prefix_counts_its_own_digits_at_every_rollover() {
        for value_len in (0..1200).chain(999_980..1_000_020) {
            let built = record(b"k", &vec![b'v'; value_len]);
            let space = built.iter().position(|&b| b == b' ').unwrap();
            let declared: usize = std::str::from_utf8(&built[..space])
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(declared, built.len(), "value length {value_len}");
        }
    }
}
