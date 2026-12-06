//! Acceptance contract of #1394: rebinding a 7z handle to a configuration its
//! header does not serve re-opens the archive under that configuration, in
//! every build profile, instead of asserting in debug builds only.

#![cfg(feature = "encryption")]

use std::io::Cursor;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use sevenz_rust2::ArchiveEntry;
use sevenz_rust2::ArchiveWriter;
use sevenz_rust2::EncoderMethod;
use sevenz_rust2::SourceReader;
use sevenz_rust2::encoder_options::AesEncoderOptions;

use super::SevenZArchive;
use crate::ArchiveError;
use crate::EncryptionRefusal;
use crate::Password;
use crate::SecurityConfig;
use crate::Violation;
use crate::encryption::Credentials;

const POWER: u8 = 10;
/// What an encrypted header reserves for its key before its power is known.
const HEADER_RESERVE: u64 = 1 << 24;
const SECRET: &[u8] = b"correct-horse";

/// One AES-encrypted file under an encrypted header.
fn encrypted_header_archive() -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
    writer.set_encrypt_header(true);
    let mut options = AesEncoderOptions::new(sevenz_rust2::Password::new("correct-horse"));
    options.salt = [3; 16];
    options.num_cycles_power = POWER;
    writer.set_content_methods(vec![options.into(), EncoderMethod::COPY.into()]);
    let mut entry = ArchiveEntry::new_file("a.bin");
    entry.has_stream = true;
    entry.size = 64;
    writer
        .push_archive_entry(entry, Some(SourceReader::from(Cursor::new(vec![7u8; 64]))))
        .expect("push entry");
    writer.finish().expect("finish").into_inner()
}

fn credentials() -> Credentials {
    Credentials::new(Some(Arc::new(
        Password::new(SECRET.to_vec()).expect("password"),
    )))
}

fn with_kdf_work(work: u64) -> SecurityConfig {
    SecurityConfig::default().with_max_kdf_work(NonZeroU64::new(work).expect("non-zero"))
}

/// A source that counts the bytes it hands out and its seeks.
struct Counted {
    inner: Cursor<Vec<u8>>,
    touched: Arc<AtomicUsize>,
}

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.touched.fetch_add(n.max(1), Ordering::SeqCst);
        Ok(n)
    }
}

impl Seek for Counted {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.touched.fetch_add(1, Ordering::SeqCst);
        self.inner.seek(pos)
    }
}

fn counted_archive() -> (SevenZArchive<Counted>, Arc<AtomicUsize>) {
    let touched = Arc::new(AtomicUsize::new(0));
    let source = Counted {
        inner: Cursor::new(encrypted_header_archive()),
        touched: Arc::clone(&touched),
    };
    let archive =
        SevenZArchive::open(source, &SecurityConfig::default(), &credentials()).expect("open");
    (archive, touched)
}

#[test]
fn rebind_to_a_smaller_kdf_limit_is_refused_in_every_build_profile() {
    let (archive, _) = counted_archive();
    let stricter = with_kdf_work(HEADER_RESERVE - 1);
    assert!(!archive.serves(&stricter));

    let Err(error) = archive.rebind(&stricter, &credentials()) else {
        panic!("a handle opened under a looser KDF limit was rebound to a stricter one");
    };

    assert!(
        matches!(
            error,
            ArchiveError::SecurityViolation {
                kind: Violation::Encrypted {
                    reason: EncryptionRefusal::KdfCostExceeded,
                    ..
                },
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn rebind_to_a_config_the_header_serves_reads_nothing() {
    let (archive, touched) = counted_archive();
    let same_limits =
        SecurityConfig::default().with_max_file_size(NonZeroU64::new(7).expect("non-zero"));
    assert!(archive.serves(&same_limits));
    touched.store(0, Ordering::SeqCst);

    let rebound = archive
        .rebind(&same_limits, &credentials())
        .expect("a served config rebinds");

    assert_eq!(touched.load(Ordering::SeqCst), 0, "no source access");
    assert!(rebound.serves(&same_limits));
}

#[test]
fn rebind_to_a_larger_kdf_limit_equals_a_fresh_open_under_it() {
    let (archive, touched) = counted_archive();
    let looser = with_kdf_work(HEADER_RESERVE * 2);
    assert!(!archive.serves(&looser));
    touched.store(0, Ordering::SeqCst);

    let rebound = archive
        .rebind(&looser, &credentials())
        .expect("a looser limit re-opens");

    assert!(
        touched.load(Ordering::SeqCst) > 0,
        "the header is read again"
    );
    assert!(rebound.serves(&looser));
}
