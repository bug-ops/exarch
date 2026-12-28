//! The one place a 7z header is opened.
//!
//! `sevenz-rust2` 0.25 builds `Archive::stream_map` with every per-block
//! table sized to the blocks, every per-file table sized to the files, and
//! pack-stream and file spans that lie within the archive, and rejects a header
//! with streams info and no files info. [`SevenZHeader`] can only be obtained
//! from [`open_sevenz_header`], so the accessors below index without a bounds
//! check at the call site. The one gap upstream leaves, pack streams without
//! blocks, is closed in `SevenZHeader::check`.

use super::header_probe::DeclaredHeader;
use super::header_probe::EncryptedHeader;
use super::header_probe::FetchFailure;
use super::header_probe::HeaderEntries;
use super::header_probe::Refusal;
use super::header_probe::header_beyond_end;
use super::header_probe::header_entries;
use super::header_probe::prefetch_encoded_header;
use super::header_probe::probe;
use super::raw_key::DecodeArchive;
use super::wire::MAGIC;
use super::wire::METHOD_AES;
use super::wire::SIGNATURE_HEADER_SIZE;
use crate::ArchiveError;
use crate::EncryptionRefusal;
use crate::Malformation;
use crate::QuotaResource;
use crate::Result;
use crate::Violation;
use crate::encryption::Credentials;
use crate::encryption::kdf::AesParams;
use crate::encryption::kdf::KdfBudget;
use crate::encryption::kdf::KdfRuns;
use crate::encryption::kdf::KeyMode;
use crate::encryption::kdf::KeySource;
use crate::encryption::kdf::SevenZKey;
use crate::encryption::kdf::SevenZSecret;
use crate::formats::common;
use crate::formats::source_fault::SourceRead;
use crate::formats::source_fault::SourceTap;
use sevenz_rust2::Archive;
use sevenz_rust2::Block;
use sevenz_rust2::Password;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::num::NonZeroU64;
use std::sync::OnceLock;

/// A valid empty 7z archive is exactly 32 bytes: signature (6) + version (2) +
/// start header CRC (4) + start header (20). Shorter files are truncated.
const EMPTY_ARCHIVE_SIZE: u64 = SIGNATURE_HEADER_SIZE;

/// Index of a block of a [`SevenZHeader`], in range for that header.
///
/// Only [`SevenZHeader`] mints one, so an accessor that takes it needs no
/// bounds check. It is only meaningful for the header that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockIndex(usize);

impl BlockIndex {
    /// The first block, for tests.
    #[cfg(test)]
    pub(crate) const fn first() -> Self {
        Self(0)
    }

    /// The position of the block in the archive's block list.
    pub(crate) const fn get(self) -> usize {
        self.0
    }
}

/// Index of a file of a [`SevenZHeader`], in range for that header.
///
/// Only [`SevenZHeader`] mints one, so [`SevenZHeader::file`] needs no bounds
/// check. It is only meaningful for the header that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileIndex(usize);

impl FileIndex {
    /// The file at `position`, for tests that build tables without a header.
    #[cfg(test)]
    pub(crate) const fn at(position: usize) -> Self {
        Self(position)
    }

    /// The position of the file in the archive's file list.
    pub(crate) const fn get(self) -> usize {
        self.0
    }
}

/// One `T` per block of a [`SevenZHeader`], indexed by [`BlockIndex`].
///
/// Only [`SevenZHeader::per_block`] builds one, sized to that header's blocks,
/// so indexing it with a [`BlockIndex`] of the same header cannot go out of
/// range.
#[derive(Debug, Clone)]
pub(crate) struct PerBlock<T>(Vec<T>);

impl<T> PerBlock<T> {
    /// The entries in block order.
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }

    /// Sets every entry to `value`.
    pub(crate) fn fill(&mut self, value: T)
    where
        T: Clone,
    {
        self.0.fill(value);
    }
}

impl<T> std::ops::Index<BlockIndex> for PerBlock<T> {
    type Output = T;

    #[expect(
        clippy::indexing_slicing,
        reason = "the table is sized to the header whose blocks mint the index"
    )]
    fn index(&self, block: BlockIndex) -> &T {
        &self.0[block.0]
    }
}

impl<T> std::ops::IndexMut<BlockIndex> for PerBlock<T> {
    #[expect(
        clippy::indexing_slicing,
        reason = "the table is sized to the header whose blocks mint the index"
    )]
    fn index_mut(&mut self, block: BlockIndex) -> &mut T {
        &mut self.0[block.0]
    }
}

/// A parsed 7z header whose stream map is consistent with its blocks and files.
///
/// Holds, for every block, an entry in `block_first_pack_stream_index` and
/// `block_first_file_index`, for every file an entry in `file_block_index`, and
/// for every pack stream an offset; every mapped block and every block's file
/// span lies within the archive. Obtained only from [`open_sevenz_header`].
#[derive(Debug)]
pub(crate) struct SevenZHeader {
    archive: Archive,
    decode: OnceLock<DecodeArchive>,
    credentials: Credentials,
    kdf_work: NonZeroU64,
    header_key: Option<HeaderKey>,
}

/// The key an encrypted header was opened with: kept so the data blocks that
/// share its (power, salt) reuse it instead of deriving it again.
#[derive(Debug)]
pub(super) struct HeaderKey {
    pub(super) params: AesParams,
    pub(super) key: SevenZKey,
}

impl SevenZHeader {
    /// Checks that `archive`'s stream map holds an offset for every pack
    /// stream, and keeps what the decoding and admission that follow need: the
    /// password the archive was opened with, the key of its encrypted header
    /// and the `max_kdf_work` it was opened under.
    ///
    /// Upstream leaves the offsets empty when the header lists pack streams
    /// but no blocks; no block then reads them, but the accessor promises one
    /// offset per pack stream, so such a header is refused.
    fn check(
        archive: Archive,
        credentials: Credentials,
        header_key: Option<HeaderKey>,
        kdf_work: NonZeroU64,
    ) -> Result<Self> {
        let offsets = archive.stream_map.pack_stream_offsets().len();
        let pack_streams = archive.pack_sizes().len();
        if offsets != pack_streams {
            return Err(ArchiveError::from(
                Malformation::SevenZPackStreamOffsetMismatch {
                    offsets,
                    pack_streams,
                },
            ));
        }
        Ok(Self {
            archive,
            decode: OnceLock::new(),
            credentials,
            kdf_work,
            header_key,
        })
    }

    /// The header of the valid empty archive.
    fn empty(kdf_work: NonZeroU64) -> Self {
        Self {
            archive: Archive::default(),
            decode: OnceLock::new(),
            credentials: Credentials::default(),
            kdf_work,
            header_key: None,
        }
    }

    /// The key the encrypted header was opened with, `None` for a plain header.
    pub(super) const fn header_key(&self) -> Option<&HeaderKey> {
        self.header_key.as_ref()
    }

    /// The key derivation budget the archive was opened under: its
    /// `max_kdf_work`, the reservation of an encrypted header, and that
    /// header's pair, whose derivation is already paid.
    pub(super) fn kdf_budget(&self) -> KdfBudget {
        self.header_key.as_ref().map_or_else(
            || KdfBudget::plain(self.kdf_work),
            |key| KdfBudget::encrypted_header(self.kdf_work, Some(key.params)),
        )
    }

    /// The password the archive was opened with.
    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Whether the block holds AES-encrypted content.
    pub(crate) fn is_block_encrypted(&self, index: BlockIndex) -> bool {
        block_is_encrypted(self.block(index))
    }

    /// Wraps a hand-built archive without checking it, for tests that
    /// construct inconsistent-looking archives on purpose, with no password,
    /// a plain header and `kdf_work` as its `max_kdf_work`.
    #[cfg(test)]
    pub(crate) fn assume_checked(archive: Archive, kdf_work: NonZeroU64) -> Self {
        Self {
            archive,
            decode: OnceLock::new(),
            credentials: Credentials::default(),
            kdf_work,
            header_key: None,
        }
    }

    /// Keeps `credentials` on a hand-built archive, for tests that decode it.
    #[cfg(all(test, feature = "encryption"))]
    pub(crate) fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// The parsed archive, for `sevenz-rust2` calls that take it whole.
    pub(crate) const fn archive(&self) -> &Archive {
        &self.archive
    }

    /// The archive as `sevenz-rust2` block decoding sees it, with the password
    /// of each block (see [`DecodeArchive`]).
    ///
    /// File checksums are marked absent: since 0.25 the block decoder keeps
    /// failing every read of an entry after a checksum mismatch and ends the
    /// block, so entries after a corrupt one would go unchecked. Decoding
    /// through this view lets the caller verify each entry's checksum itself
    /// and carry on, as the parallel path does; the block checksum and the
    /// declared-size checks stay with the decoder. Every AES coder is a
    /// raw-key donor and no key is derived until a block asks for its
    /// password.
    ///
    /// Built once per header, on first use. A block that cannot be handed over
    /// fails alone when it is decoded.
    pub(super) fn decode_archive(&self) -> &DecodeArchive {
        self.decode.get_or_init(|| DecodeArchive::build(self))
    }

    /// The archive's file entries.
    pub(crate) fn files(&self) -> &[sevenz_rust2::ArchiveEntry] {
        &self.archive.files
    }

    /// Every file index, ascending.
    pub(crate) fn file_indices(&self) -> impl Iterator<Item = FileIndex> + use<> {
        (0..self.archive.files.len()).map(FileIndex)
    }

    /// The index of the file at `position`, or `None` past the file list.
    pub(crate) fn file_index(&self, position: usize) -> Option<FileIndex> {
        (position < self.archive.files.len()).then_some(FileIndex(position))
    }

    /// The file at `index`.
    #[expect(
        clippy::indexing_slicing,
        reason = "a FileIndex is minted only by this header from its own file list and never crosses headers"
    )]
    pub(crate) fn file(&self, index: FileIndex) -> &sevenz_rust2::ArchiveEntry {
        &self.archive.files[index.0]
    }

    /// Whether the archive is solid.
    pub(crate) const fn is_solid(&self) -> bool {
        self.archive.is_solid
    }

    /// Number of blocks.
    pub(crate) fn block_count(&self) -> usize {
        self.archive.blocks.len()
    }

    /// A table with `value` for every block.
    pub(crate) fn per_block<T: Clone>(&self, value: T) -> PerBlock<T> {
        PerBlock(vec![value; self.block_count()])
    }

    /// Every block index, ascending.
    pub(crate) fn block_indices(&self) -> impl Iterator<Item = BlockIndex> + use<> {
        (0..self.archive.blocks.len()).map(BlockIndex)
    }

    /// The block at `index`.
    #[expect(
        clippy::indexing_slicing,
        reason = "sevenz-rust2 >= 0.24.2 sizes its block tables to the blocks"
    )]
    pub(crate) fn block(&self, index: BlockIndex) -> &Block {
        &self.archive.blocks[index.0]
    }

    /// The block holding the data of `file`, or `None` for a file without data
    /// or an index past the file list.
    pub(crate) fn file_block(&self, file: usize) -> Option<BlockIndex> {
        self.archive
            .stream_map
            .file_block_index
            .get(file)
            .copied()
            .flatten()
            .map(BlockIndex)
    }

    /// The index of the first file `block` decodes.
    #[expect(
        clippy::indexing_slicing,
        reason = "sevenz-rust2 >= 0.24.2 sizes its block tables to the blocks"
    )]
    pub(crate) fn block_first_file(&self, block: BlockIndex) -> usize {
        self.archive.stream_map.block_first_file_index[block.0]
    }

    /// The index of the first pack stream of `block`.
    #[expect(
        clippy::indexing_slicing,
        reason = "sevenz-rust2 >= 0.24.2 sizes its block tables to the blocks"
    )]
    pub(crate) fn block_first_pack(&self, block: BlockIndex) -> usize {
        self.archive.stream_map.block_first_pack_stream_index()[block.0]
    }

    /// The first pack stream of the block after `block`, if there is one.
    pub(crate) fn next_block_first_pack(&self, block: BlockIndex) -> Option<usize> {
        self.archive
            .stream_map
            .block_first_pack_stream_index()
            .get(block.0.saturating_add(1))
            .copied()
    }

    /// Offset of each pack stream from the first one.
    pub(crate) fn pack_stream_offsets(&self) -> &[u64] {
        self.archive.stream_map.pack_stream_offsets()
    }
}

/// Header bytes a 7z archive may spend per permitted entry (`max_file_count`).
///
/// 7-Zip, py7zr and the sevenz-rust2 writer spend about `2 * (path length + 1)`
/// plus 20 to 45 bytes per entry, so 256 admits an average path of about 120
/// characters in an archive that holds exactly `max_file_count` entries (an
/// archive with fewer entries gets proportionally more room per entry). This
/// bounds the buffer that holds the header; the number of entries the header
/// declares, which sizes the entry table, is held to `max_file_count`
/// separately.
const HEADER_BYTES_PER_ENTRY: u64 = 256;

/// Header bytes allowed on top of the per-entry budget: stream and folder
/// descriptions.
const HEADER_BYTES_BASE: u64 = 64 * 1024;

pub(super) fn is_aes_coder(coder: &sevenz_rust2::Coder) -> bool {
    coder.encoder_method_id() == METHOD_AES
}

fn block_is_encrypted(block: &Block) -> bool {
    block.coders.iter().any(is_aes_coder)
}

/// Header entries allowed on top of `max_file_count`: entries extraction does
/// not count against it (anti items) and small archives.
///
/// The table bounds are relative to the declared entry count, which an
/// unbounded `max_file_count` leaves free; only the header length and the
/// decoder memory limit bound the tables then.
pub(super) const HEADER_ENTRIES_BASE: u64 = 1024;

/// What the parse of a 7z header may use.
///
/// `memory` is what sevenz-rust2 holds the raw and decoded header sizes and
/// the header coder's declared dictionary or model to, in whole KiB.
/// `entry_bytes` additionally caps the plain or decoded header, which bounds
/// the entry table; it is checked here from the declared sizes ([`probe`]) so
/// that it does not also cap the header dictionary, which some writers set to
/// 8 MiB or more for small archives. `entries` caps the number of entries the
/// header declares, which the header size alone does not bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeaderLimit {
    memory: NonZeroU64,
    entry_bytes: NonZeroU64,
    entries: u64,
    kdf_work: NonZeroU64,
}

impl HeaderLimit {
    /// A limit that never refuses, for tests of other behaviour.
    #[cfg(test)]
    pub(crate) const UNLIMITED: Self = Self {
        memory: NonZeroU64::MAX,
        entry_bytes: NonZeroU64::MAX,
        entries: u64::MAX,
        kdf_work: NonZeroU64::MAX,
    };

    /// The limit of `config`: `max_decoder_memory`, and the header bytes its
    /// `max_file_count` entries may take.
    pub(crate) fn from_config(config: &crate::SecurityConfig) -> Self {
        let files = config
            .max_file_count
            .bound()
            .and_then(|max| u64::try_from(max.get()).ok())
            .unwrap_or(u64::MAX);
        Self {
            kdf_work: config.max_kdf_work,
            ..Self::from_limits(config.max_decoder_memory, files)
        }
    }

    fn from_limits(max_decoder_memory: NonZeroU64, max_file_count: u64) -> Self {
        let entry_bytes = max_file_count
            .saturating_mul(HEADER_BYTES_PER_ENTRY)
            .saturating_add(HEADER_BYTES_BASE);
        Self {
            memory: max_decoder_memory,
            entry_bytes: NonZeroU64::new(entry_bytes).unwrap_or(NonZeroU64::MAX),
            entries: max_file_count.saturating_add(HEADER_ENTRIES_BASE),
            kdf_work: NonZeroU64::MAX,
        }
    }

    /// The most a plain or decoded header may take, and the limit it comes
    /// from.
    fn header_cap(self) -> HeaderCap {
        if self.entry_bytes < self.memory {
            HeaderCap::EntryBudget(self.entry_bytes)
        } else {
            HeaderCap::Memory(self.memory)
        }
    }
}

/// The limit a header size is held to, named by where it comes from so that a
/// refusal says which limit was exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderCap {
    /// `max_decoder_memory`.
    Memory(NonZeroU64),
    /// The header bytes `max_file_count` entries may take.
    EntryBudget(NonZeroU64),
}

impl HeaderCap {
    const fn bytes(self) -> NonZeroU64 {
        match self {
            Self::Memory(bytes) | Self::EntryBudget(bytes) => bytes,
        }
    }

    fn refusal(self) -> ArchiveError {
        let resource = match self {
            Self::Memory(bytes) => QuotaResource::DecoderMemory { max: bytes.get() },
            Self::EntryBudget(bytes) => QuotaResource::HeaderSize { max: bytes.get() },
        };
        ArchiveError::QuotaExceeded { resource }
    }
}

/// `limit` in KiB, rounded down so a limit below 1 KiB refuses every header,
/// and saturated where `usize` is narrower than the limit.
fn kib(limit: NonZeroU64) -> usize {
    usize::try_from(limit.get() / 1024).unwrap_or(usize::MAX)
}

/// Opens the 7z header of `source`, the only place one is parsed.
///
/// A plain header, or an encoded header's declared decoded size, over
/// [`HeaderLimit`]'s entry cap is refused before the parse. The entry table
/// sevenz-rust2 builds has one slot per entry the header declares, so the
/// declared count is read first (a plain header, or an encoded header with one
/// copy, LZMA or LZMA2 coder) and a header that declares more entries than
/// `max_file_count` plus a small allowance is refused whatever its size. A
/// header that is present but whose count cannot be read (another coder, a
/// layout the probe does not follow, a zeroed start header on a file longer
/// than an empty archive) is refused as unreadable rather than parsed. The
/// parse itself is held to `max_decoder_memory` on the raw header size, the
/// decoded header size and the header coder's declared dictionary or model
/// (not the output-bounded window that blocks are charged). Not bounded: the
/// buffer that receives the decoded header (about twice its limit at most) and
/// block decoding, whose windows admission estimates separately.
///
/// An encrypted header needs `credentials`: without a password the error is
/// [`common::encrypted_archive_error`]; the key derivation it costs is
/// reserved against `max_kdf_work` before the parse. The raw record and every
/// unpack size the encoded header declares are held to the entry cap before
/// the parse, which then runs under `max_decoder_memory`. The entry count of
/// such a header cannot be probed, so it is held to `max_file_count` after the
/// parse. A parse that fails on the memory limit is the quota refusal; any
/// other failure is a wrong password or corrupt data. The valid 32-byte empty
/// archive, which `sevenz-rust2` reports as `UnexpectedEof`, opens as an empty
/// header.
///
/// # Errors
///
/// Returns [`ArchiveError::InvalidArchive`] for a header that does not parse
/// or that lists pack streams without a stream-map offset for each or whose
/// entry count cannot be read, and
/// [`ArchiveError::QuotaExceeded`] with [`QuotaResource::HeaderSize`] when the
/// header is larger than `max_file_count` permits,
/// [`QuotaResource::HeaderEntryCount`] when it declares more entries than
/// `max_file_count` plus a small allowance and
/// [`QuotaResource::DecoderMemory`] when it needs more than
/// `max_decoder_memory`. A header whose block, sub-stream or pack-stream
/// table is longer than its entries and blocks account for is refused as
/// [`Malformation::SevenZHeaderTableTooLarge`] before the parse.
pub(crate) fn open_sevenz_header<R: Read + Seek>(
    source: &mut R,
    limit: HeaderLimit,
    credentials: &Credentials,
) -> Result<SevenZHeader> {
    let cap = limit.header_cap();
    let parse_limit = match probe(source, cap.bytes().get()) {
        DeclaredHeader::Plain { bytes: size } | DeclaredHeader::Encoded { decoded: size } => {
            if size > cap.bytes().get() {
                return Err(cap.refusal());
            }
            HeaderCap::Memory(limit.memory)
        }
        DeclaredHeader::Unrecognized => cap,
    };
    let mut encrypted = None;
    match header_entries(source, cap.bytes().get(), kib(limit.memory)) {
        HeaderEntries::Declared(tables) if tables.entries() > limit.entries => {
            return Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::HeaderEntryCount {
                    declared: tables.entries(),
                    max: limit.entries,
                },
            });
        }
        HeaderEntries::Declared(tables) => {
            tables
                .within_bounds(HEADER_ENTRIES_BASE)
                .map_err(ArchiveError::from)?;
        }
        HeaderEntries::Unmodelled => {
            return Err(ArchiveError::from(Malformation::SevenZHeaderUnreadable {
                detail: "unsupported header layout: the number of entries cannot be read".into(),
            }));
        }
        HeaderEntries::Refused(Refusal::Encrypted(mode, _)) => {
            // Refuse early, before any more of the source is read.
            drop(admit_encrypted_header(credentials, limit, mode)?);
            let fetched = prefetch_encoded_header(source, cap.bytes().get(), limit.memory.get())
                .map_err(|failure| fetch_failure(failure, cap, limit))?;
            // The parse runs on these bytes, so the key admitted is the one
            // they declare, not the one the probe saw on its own read.
            let secret = admit_encrypted_header(credentials, limit, fetched.mode)?;
            encrypted = Some((fetched, secret));
        }
        HeaderEntries::Refused(Refusal::Memory) => {
            return Err(HeaderCap::Memory(limit.memory).refusal());
        }
        HeaderEntries::NotApplicable => {}
    }
    let header_encrypted = encrypted.is_some();
    source.seek(SeekFrom::Start(0)).map_err(ArchiveError::Io)?;
    let tap = SourceTap::default();
    let memory_kib = kib(parse_limit.bytes());
    let (parsed, header_key) = match encrypted {
        None => (
            Archive::read_with_memory_limit(
                &mut SourceRead::new(&mut *source, tap.clone()),
                &Password::empty(),
                memory_kib,
            ),
            None,
        ),
        Some((fetched, secret)) => match read_encrypted_header(fetched, &secret, memory_kib) {
            Ok((parsed, key)) => (parsed, Some(key)),
            Err(HeaderReadFailure::Refused(error)) => return Err(error),
            Err(HeaderReadFailure::Checksum(error)) => {
                return header_failure(&error, &tap, source, parse_limit, limit.kdf_work, true);
            }
        },
    };
    match parsed {
        Ok(archive) => {
            let declared = u64::try_from(archive.files.len()).unwrap_or(u64::MAX);
            if header_encrypted && declared > limit.entries {
                return Err(ArchiveError::QuotaExceeded {
                    resource: QuotaResource::HeaderEntryCount {
                        declared,
                        max: limit.entries,
                    },
                });
            }
            SevenZHeader::check(archive, credentials.clone(), header_key, limit.kdf_work)
        }
        Err(error) => header_failure(
            &error,
            &tap,
            source,
            parse_limit,
            limit.kdf_work,
            header_encrypted,
        ),
    }
}

/// Why an encrypted header could not be handed to the parser.
enum HeaderReadFailure {
    /// A refusal of the header's key or layout.
    Refused(ArchiveError),
    /// A checksum of the fetched bytes does not hold.
    Checksum(sevenz_rust2::Error),
}

/// Parses the encrypted header in `fetched` under a key exarch derived.
///
/// The order is: both checksums of the fetched bytes, then the key (derived
/// once, for the pair the header declares), then the raw-key patch of the
/// record the parser reads. A corrupt archive therefore costs no derivation,
/// and the patch recomputing the checksums cannot turn a corrupt header into an
/// accepted one. Returns the parse result with the key, which the data blocks
/// that share its (power, salt) reuse.
fn read_encrypted_header(
    fetched: EncryptedHeader,
    secret: &SevenZSecret,
    memory_kib: usize,
) -> std::result::Result<
    (std::result::Result<Archive, sevenz_rust2::Error>, HeaderKey),
    HeaderReadFailure,
> {
    fetched
        .verify_checksums()
        .map_err(HeaderReadFailure::Checksum)?;
    let unreadable = || {
        HeaderReadFailure::Refused(ArchiveError::from(Malformation::SevenZHeaderUnreadable {
            detail: "unsupported header layout: the encrypted header cannot be read".into(),
        }))
    };
    let params = fetched.params.ok_or_else(unreadable)?;
    let derivable = params
        .derivable()
        .map_err(|refusal| HeaderReadFailure::Refused(refusal.into()))?;
    let key = SevenZKey::derive(derivable, secret);
    let (mut bytes, password) = fetched.into_raw_key(&key).ok_or_else(unreadable)?;
    let parsed = Archive::read_with_memory_limit(&mut bytes, &password, memory_kib);
    Ok((parsed, HeaderKey { params, key }))
}

/// Opens the header with no password, for tests of the header itself.
#[cfg(test)]
pub(crate) fn read_sevenz_header<R: Read + Seek>(
    source: &mut R,
    limit: HeaderLimit,
) -> Result<SevenZHeader> {
    open_sevenz_header(source, limit, &Credentials::default())
}

/// The error for an encrypted header whose bytes could not be fetched before
/// the parse.
fn fetch_failure(failure: FetchFailure, cap: HeaderCap, limit: HeaderLimit) -> ArchiveError {
    match failure {
        FetchFailure::Io(error) => ArchiveError::Io(error),
        FetchFailure::TooLarge => cap.refusal(),
        FetchFailure::Memory => HeaderCap::Memory(limit.memory).refusal(),
        FetchFailure::Unmodelled => ArchiveError::from(Malformation::SevenZHeaderUnreadable {
            detail: "unsupported header layout: the encrypted header cannot be read".into(),
        }),
    }
}

fn encryption_refusal(reason: EncryptionRefusal) -> ArchiveError {
    Violation::Encrypted { reason, name: None }.into()
}

/// Admits an encrypted header and returns the secret its key is derived from.
///
/// The refusal order is [`KdfRuns::admit_key`]'s; the key derivation is
/// reserved at its worst case because the header's own power is not visible.
fn admit_encrypted_header(
    credentials: &Credentials,
    limit: HeaderLimit,
    key: KeyMode,
) -> Result<SevenZSecret> {
    Ok(
        KdfRuns::new(KdfBudget::encrypted_header(limit.kdf_work, None))
            .admit_key(credentials, KeySource::Header(key))?,
    )
}

/// The result of a header parse that failed with `error`: a fault the source
/// raised is I/O, never a verdict on the header. A memory-limit failure is the
/// quota refusal, whether or not the header is encrypted. Any other failed
/// parse of an encrypted header is a wrong password or corrupt data: 7z has no
/// verifier. A header that ends past the source is reported with both lengths,
/// unless the parse stopped before the start header checksum held.
fn header_failure<R: Read + Seek>(
    error: &sevenz_rust2::Error,
    tap: &SourceTap,
    source: &mut R,
    limit: HeaderCap,
    kdf_work: NonZeroU64,
    header_encrypted: bool,
) -> Result<SevenZHeader> {
    if let Some(fault) = tap.fault() {
        return Err(ArchiveError::Io(fault));
    }
    if matches!(error, sevenz_rust2::Error::MaxMemLimited { .. }) {
        return Err(limit.refusal());
    }
    if header_encrypted {
        return Err(encryption_refusal(
            EncryptionRefusal::WrongPasswordOrCorrupt,
        ));
    }
    if super::is_password_error(error) {
        return Err(common::encrypted_archive_error());
    }
    if is_empty_sevenz_archive(error, source) {
        return Ok(SevenZHeader::empty(kdf_work));
    }
    let unverified = matches!(
        error,
        sevenz_rust2::Error::ChecksumVerificationFailed
            | sevenz_rust2::Error::UnsupportedVersion { .. }
    );
    if !unverified && let Some((end, len)) = header_beyond_end(source) {
        return Err(ArchiveError::from(Malformation::SevenZHeaderBeyondEnd {
            end,
            len,
        }));
    }
    Err(ArchiveError::from(Malformation::SevenZHeaderUnreadable {
        detail: error.to_string().into(),
    }))
}

/// Whether a `sevenz-rust2` parse failure is a valid empty 7z archive: an
/// `UnexpectedEof` on a 32-byte source that starts with the 7z signature.
fn is_empty_sevenz_archive<R: Read + Seek>(err: &sevenz_rust2::Error, source: &mut R) -> bool {
    let is_eof = matches!(err, sevenz_rust2::Error::Io(io_err, _) if io_err.kind() == ErrorKind::UnexpectedEof);
    if !is_eof {
        return false;
    }
    let Ok(size) = source.seek(SeekFrom::End(0)) else {
        return false;
    };
    if size != EMPTY_ARCHIVE_SIZE {
        return false;
    }
    if source.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    let mut magic = [0u8; 6];
    source.read_exact(&mut magic).is_ok() && magic == MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "encryption")]
    use crate::formats::sevenz::wire::SIGNATURE_HEADER_LEN;
    use crate::formats::sevenz::wire::crc32;
    #[cfg(feature = "encryption")]
    use crate::formats::sevenz::wire::start_header;
    use std::assert_matches;
    use std::io::Cursor;

    const NO_FILES_INFO: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/streams-without-files-info.7z"
    ));
    const SIMPLE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/simple.7z"
    ));

    fn header_with_blocks(count: usize) -> SevenZHeader {
        let mut archive = Archive::default();
        archive.blocks = vec![Block::default(); count];
        SevenZHeader::assume_checked(archive, std::num::NonZeroU64::MAX)
    }

    #[cfg(feature = "encryption")]
    fn aes_methods(salt: u8, power: u8) -> Vec<sevenz_rust2::EncoderConfiguration> {
        use sevenz_rust2::EncoderMethod;
        use sevenz_rust2::encoder_options::AesEncoderOptions;

        let mut options = AesEncoderOptions::new(sevenz_rust2::Password::new("pw"));
        options.salt = [salt; 16];
        options.num_cycles_power = power;
        vec![options.into(), EncoderMethod::COPY.into()]
    }

    #[cfg(feature = "encryption")]
    fn push_file(writer: &mut sevenz_rust2::ArchiveWriter<Cursor<Vec<u8>>>, name: &str) {
        let mut entry = sevenz_rust2::ArchiveEntry::new_file(name);
        entry.has_stream = true;
        entry.size = 4;
        writer
            .push_archive_entry(entry, Some(Cursor::new(b"data".to_vec())))
            .unwrap();
    }

    #[cfg(feature = "encryption")]
    fn archive_of(
        methods: Vec<sevenz_rust2::EncoderConfiguration>,
        encrypt_header: bool,
        names: &[&str],
    ) -> Vec<u8> {
        let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_encrypt_header(encrypt_header);
        writer.set_content_methods(methods);
        for name in names {
            push_file(&mut writer, name);
        }
        writer.finish().unwrap().into_inner()
    }

    #[cfg(feature = "encryption")]
    fn credentials_for(secret: &str) -> Credentials {
        Credentials::new(Some(std::sync::Arc::new(
            crate::Password::new(secret.as_bytes().to_vec()).unwrap(),
        )))
    }

    #[cfg(feature = "encryption")]
    fn open_with_pw(bytes: Vec<u8>) -> Result<SevenZHeader> {
        open_sevenz_header(
            &mut Cursor::new(bytes),
            HeaderLimit::UNLIMITED,
            &credentials_for("pw"),
        )
    }

    #[cfg(feature = "encryption")]
    fn derivations() -> usize {
        crate::encryption::kdf::DERIVATIONS.with(std::cell::Cell::get)
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn each_distinct_pair_is_derived_once_and_only_when_a_block_asks() {
        let header = open_with_pw(archive_of(aes_methods(3, 4), false, &["a", "b", "c"])).unwrap();
        let before = derivations();
        let decoded = header.decode_archive();
        assert_eq!(derivations(), before, "building the view derives nothing");
        for block in header.block_indices() {
            decoded.block_password(block).unwrap();
        }
        assert_eq!(derivations(), before + 1, "three blocks, one pair");
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn a_selective_walk_derives_only_the_pairs_of_the_blocks_it_decodes() {
        let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_encrypt_header(false);
        for (salt, name) in [(1, "a"), (2, "b")] {
            writer.set_content_methods(aes_methods(salt, 4));
            push_file(&mut writer, name);
        }
        let header = open_with_pw(writer.finish().unwrap().into_inner()).unwrap();
        let before = derivations();
        let decoded = header.decode_archive();
        let second = header.block_indices().nth(1).unwrap();

        decoded.block_password(second).unwrap();

        assert_eq!(derivations(), before + 1);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn a_pair_over_the_budget_is_refused_and_stays_refused() {
        use crate::formats::io_marker::IoMarker;

        let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_encrypt_header(false);
        for (salt, name) in [(1, "a"), (2, "b")] {
            writer.set_content_methods(aes_methods(salt, 6));
            push_file(&mut writer, name);
        }
        let limit = HeaderLimit {
            kdf_work: NonZeroU64::new(1 << 6).unwrap(),
            ..HeaderLimit::UNLIMITED
        };
        let header = open_sevenz_header(
            &mut Cursor::new(writer.finish().unwrap().into_inner()),
            limit,
            &credentials_for("pw"),
        )
        .unwrap();
        let decoded = header.decode_archive();
        let blocks: Vec<_> = header.block_indices().collect();
        assert_eq!(blocks.len(), 2);

        assert!(decoded.block_password(blocks[0]).is_ok());
        for _ in 0..2 {
            let Err(refused) = decoded.block_password(blocks[1]) else {
                panic!("a second derivation for the same block must be refused");
            };
            let sevenz_rust2::Error::Io(error, _) = refused else {
                panic!("expected an I/O error carrying the marker, got {refused:?}");
            };
            assert!(crate::encryption::kdf::KdfRepeatExceeded::find(&error).is_some());
        }
        assert!(decoded.block_password(blocks[0]).is_ok());
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn an_encrypted_header_archive_derives_its_key_once_for_header_and_blocks() {
        let before = derivations();

        let header = open_with_pw(archive_of(aes_methods(5, 6), true, &["a", "b"])).unwrap();
        let decoded = header.decode_archive();
        for block in header.block_indices() {
            decoded.block_password(block).unwrap();
        }

        assert!(header.header_key().is_some());
        assert_eq!(header.files().len(), 2);
        assert_eq!(derivations(), before + 1);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn a_corrupt_checksum_of_an_encrypted_header_derives_nothing_and_fails_as_before() {
        let good = archive_of(aes_methods(5, 6), true, &["a"]);
        let mut start_flipped = good.clone();
        start_flipped[10] ^= 1;
        let mut record_flipped = good;
        record_flipped[28] ^= 1;
        let start_crc = crc32(&record_flipped[start_header::COVERED]);
        record_flipped[start_header::START_CRC..start_header::NEXT_OFFSET]
            .copy_from_slice(&start_crc.to_le_bytes());

        for bytes in [start_flipped, record_flipped] {
            let before = derivations();
            let refused = open_with_pw(bytes).unwrap_err();
            assert_matches!(
                refused,
                ArchiveError::SecurityViolation {
                    kind: Violation::Encrypted {
                        reason: EncryptionRefusal::WrongPasswordOrCorrupt,
                        ..
                    },
                    ..
                }
            );
            assert_eq!(derivations(), before);
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn an_encrypted_header_power_between_the_cap_and_raw_key_is_a_cost_refusal() {
        let mut bytes = archive_of(aes_methods(5, 6), true, &["a"]);
        let field = |at: usize| {
            usize::try_from(u64::from_le_bytes(*bytes[at..at + 8].as_array().unwrap())).unwrap()
        };
        let record_at = SIGNATURE_HEADER_LEN + field(start_header::NEXT_OFFSET);
        let record_len = field(start_header::NEXT_SIZE);
        let id_at = bytes[record_at..]
            .windows(METHOD_AES.len())
            .position(|window| window == METHOD_AES)
            .unwrap()
            + record_at;
        let power_at = id_at + 5;
        bytes[power_at] = (bytes[power_at] & 0xC0) | 0x1E;
        let record_crc = crc32(&bytes[record_at..record_at + record_len]);
        bytes[start_header::NEXT_CRC..SIGNATURE_HEADER_LEN]
            .copy_from_slice(&record_crc.to_le_bytes());
        let start_crc = crc32(&bytes[start_header::COVERED]);
        bytes[start_header::START_CRC..start_header::NEXT_OFFSET]
            .copy_from_slice(&start_crc.to_le_bytes());
        let before = derivations();

        let refused = open_with_pw(bytes).unwrap_err();

        assert_matches!(
            refused,
            ArchiveError::SecurityViolation {
                kind: Violation::Encrypted {
                    reason: EncryptionRefusal::KdfCostExceeded,
                    ..
                },
                ..
            }
        );
        assert_eq!(derivations(), before);
    }

    /// Admission of AES blocks: one charge per distinct pair, in listed order.
    #[cfg(feature = "encryption")]
    mod admission {
        use super::*;
        use crate::encryption::kdf::KdfBudget;
        use crate::encryption::kdf::KdfRuns;
        use crate::formats::sevenz::admit::admit_aes_coders;
        use crate::formats::sevenz::admit::iter_sevenz_refusals;
        use sevenz_rust2::ArchiveEntry;
        use sevenz_rust2::ArchiveWriter;
        use sevenz_rust2::Coder;
        use sevenz_rust2::EncoderMethod;
        use sevenz_rust2::encoder_options::AesEncoderOptions;
        use std::sync::Arc;

        const POWER: u8 = 10;

        fn aes(salt: u8) -> Coder {
            let mut options = AesEncoderOptions::new(sevenz_rust2::Password::new("pw"));
            options.salt = [salt; 16];
            options.num_cycles_power = POWER;
            let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
            writer.set_encrypt_header(false);
            writer.set_content_methods(vec![options.into(), EncoderMethod::COPY.into()]);
            let mut entry = ArchiveEntry::new_file("a");
            entry.has_stream = true;
            entry.size = 4;
            writer
                .push_archive_entry(entry, Some(Cursor::new(b"data".to_vec())))
                .unwrap();
            let bytes = writer.finish().unwrap().into_inner();
            let header =
                read_sevenz_header(&mut Cursor::new(bytes), HeaderLimit::UNLIMITED).unwrap();
            header
                .block(BlockIndex::first())
                .coders
                .iter()
                .find(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
                .cloned()
                .unwrap()
        }

        fn first_salt() -> u8 {
            std::process::id().to_le_bytes()[0]
        }

        fn second_salt() -> u8 {
            !first_salt()
        }

        fn block_of(coders: Vec<Coder>) -> Block {
            let mut block = Block::default();
            block.coders = coders;
            block
        }

        fn credentials() -> Credentials {
            Credentials::new(Some(Arc::new(
                crate::Password::new(b"pw".to_vec()).unwrap(),
            )))
        }

        fn runs(rounds: u64) -> KdfRuns {
            KdfRuns::new(KdfBudget::plain(NonZeroU64::new(rounds).unwrap()))
        }

        #[test]
        fn a_block_whose_aes_coders_declare_different_keys_is_refused_at_admission() {
            let mut runs = runs(u64::MAX);
            let mixed = block_of(vec![aes(first_salt()), aes(second_salt())]);
            let refused = admit_aes_coders(&mixed, &credentials(), &mut runs).unwrap_err();
            assert_matches!(
                refused.error,
                ArchiveError::InvalidArchive(Malformation::SevenZUnsupportedCoder)
            );
            let same = block_of(vec![aes(first_salt()), aes(first_salt())]);
            admit_aes_coders(&same, &credentials(), &mut runs).unwrap();
        }

        #[test]
        fn coders_and_blocks_that_share_a_pair_charge_it_once() {
            let mut runs = runs(u64::MAX);
            let shared = block_of(vec![aes(first_salt()), aes(first_salt())]);
            admit_aes_coders(&shared, &credentials(), &mut runs).unwrap();
            admit_aes_coders(&shared, &credentials(), &mut runs).unwrap();
            assert_eq!(runs.spent(), 1 << POWER);
        }

        #[test]
        fn alternating_pairs_cost_one_derivation_each() {
            let mut runs = runs(2 << POWER);
            let a = block_of(vec![aes(first_salt())]);
            let b = block_of(vec![aes(second_salt())]);
            for block in [&a, &b, &a] {
                admit_aes_coders(block, &credentials(), &mut runs).unwrap();
            }
            assert_eq!(runs.spent(), 2 << POWER);
        }

        fn two_coders_one_pair(salt: u8) -> Vec<sevenz_rust2::EncoderConfiguration> {
            let mut methods = aes_methods(salt, POWER);
            methods.splice(0..0, aes_methods(salt, POWER).into_iter().take(1));
            methods
        }

        fn open_under(bytes: Vec<u8>, kdf_work: u64) -> SevenZHeader {
            let limit = HeaderLimit {
                kdf_work: NonZeroU64::new(kdf_work).unwrap(),
                ..HeaderLimit::UNLIMITED
            };
            open_sevenz_header(&mut Cursor::new(bytes), limit, &credentials_for("pw")).unwrap()
        }

        #[test]
        fn decoding_never_charges_more_than_admission_for_multi_coder_blocks() {
            let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
            writer.set_encrypt_header(false);
            for (salt, name) in [(1, "a"), (2, "b"), (1, "c")] {
                writer.set_content_methods(two_coders_one_pair(salt));
                push_file(&mut writer, name);
            }
            let header = open_under(writer.finish().unwrap().into_inner(), 2 << POWER);
            let config = crate::SecurityConfig::default();

            assert_eq!(iter_sevenz_refusals(&header, &config).count(), 0);
            let decoded = header.decode_archive();
            for block in header.block_indices() {
                assert!(decoded.block_password(block).is_ok());
            }
        }

        #[test]
        fn the_budget_of_a_header_is_plain_or_carries_its_pair() {
            let limit = NonZeroU64::new(1 << 30).unwrap();
            let plain = open_under(archive_of(aes_methods(3, POWER), false, &["a"]), 1 << 30);
            assert!(plain.header_key().is_none());
            assert_eq!(plain.kdf_budget(), KdfBudget::plain(limit));

            let encrypted = open_under(archive_of(aes_methods(3, POWER), true, &["a"]), 1 << 30);
            let pair = encrypted.header_key().unwrap().params;
            assert_eq!(
                encrypted.kdf_budget(),
                KdfBudget::encrypted_header(limit, Some(pair))
            );
        }

        #[test]
        fn admission_is_held_to_the_limit_the_header_was_opened_under() {
            let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
            writer.set_encrypt_header(false);
            for (salt, name) in [(1, "a"), (2, "b")] {
                writer.set_content_methods(aes_methods(salt, POWER));
                push_file(&mut writer, name);
            }
            let limit = HeaderLimit {
                kdf_work: NonZeroU64::new(1 << POWER).unwrap(),
                ..HeaderLimit::UNLIMITED
            };
            let header = open_sevenz_header(
                &mut Cursor::new(writer.finish().unwrap().into_inner()),
                limit,
                &credentials_for("pw"),
            )
            .unwrap();
            let looser = crate::SecurityConfig::default()
                .with_max_kdf_work(NonZeroU64::new(1 << 20).unwrap());

            assert_eq!(iter_sevenz_refusals(&header, &looser).count(), 1);
        }
    }

    #[cfg(feature = "encryption")]
    fn encrypted_header_archive(power: u8) -> Vec<u8> {
        use sevenz_rust2::ArchiveEntry;
        use sevenz_rust2::ArchiveWriter;
        use sevenz_rust2::EncoderMethod;
        use sevenz_rust2::encoder_options::AesEncoderOptions;

        let mut options = AesEncoderOptions::new(sevenz_rust2::Password::new("pw"));
        options.num_cycles_power = power;
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_encrypt_header(true);
        writer.set_content_methods(vec![options.into(), EncoderMethod::COPY.into()]);
        let mut entry = ArchiveEntry::new_file("a");
        entry.has_stream = true;
        entry.size = 4;
        writer
            .push_archive_entry(entry, Some(Cursor::new(b"data".to_vec())))
            .unwrap();
        writer.finish().unwrap().into_inner()
    }

    /// The writer refuses the raw-key power, so the header's AES property is
    /// patched afterwards.
    #[cfg(feature = "encryption")]
    fn with_raw_key_header(mut bytes: Vec<u8>) -> Vec<u8> {
        const AES_METHOD_ID: [u8; 4] = [0x06, 0xF1, 0x07, 0x01];
        let offset = u64::from_le_bytes(*bytes[12..20].as_array().unwrap());
        let start = SIGNATURE_HEADER_LEN + usize::try_from(offset).unwrap();
        let coder = start
            + bytes[start..]
                .windows(AES_METHOD_ID.len())
                .position(|window| window == AES_METHOD_ID)
                .unwrap();
        // Method ID, property size, then the byte holding the power.
        bytes[coder + AES_METHOD_ID.len() + 1] |= 0x3F;
        let next_crc = crc32(&bytes[start..]);
        bytes[28..32].copy_from_slice(&next_crc.to_le_bytes());
        let start_crc = crc32(&bytes[12..32]);
        bytes[8..12].copy_from_slice(&start_crc.to_le_bytes());
        bytes
    }

    /// Serves one archive until the second seek to the end, which is where the
    /// prefetch starts, and another one after it.
    #[cfg(feature = "encryption")]
    struct ChangingSource {
        first: Cursor<Vec<u8>>,
        later: Cursor<Vec<u8>>,
        end_seeks: usize,
    }

    #[cfg(feature = "encryption")]
    impl ChangingSource {
        fn active(&mut self) -> &mut Cursor<Vec<u8>> {
            if self.end_seeks >= 2 {
                &mut self.later
            } else {
                &mut self.first
            }
        }
    }

    #[cfg(feature = "encryption")]
    impl Read for ChangingSource {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.active().read(buf)
        }
    }

    #[cfg(feature = "encryption")]
    impl Seek for ChangingSource {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            if matches!(to, SeekFrom::End(_)) {
                self.end_seeks += 1;
            }
            self.active().seek(to)
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn the_key_admitted_is_the_one_the_parsed_bytes_declare() {
        let credentials = Credentials::new(Some(std::sync::Arc::new(
            crate::Password::new(b"pw".to_vec()).unwrap(),
        )));
        let mut source = ChangingSource {
            first: Cursor::new(encrypted_header_archive(8)),
            later: Cursor::new(with_raw_key_header(encrypted_header_archive(8))),
            end_seeks: 0,
        };

        let refused = open_sevenz_header(&mut source, HeaderLimit::UNLIMITED, &credentials);

        assert_matches!(
            refused,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::Encrypted {
                    reason: EncryptionRefusal::WeakEncryptionRefused,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn per_block_is_sized_to_the_header_blocks() {
        let header = header_with_blocks(3);
        let table = header.per_block(0u8);
        assert_eq!(table.iter().count(), header.block_count());
        assert!(header.block_indices().all(|block| table[block] == 0));
    }

    #[test]
    fn per_block_index_mut_writes_only_the_addressed_block() {
        let header = header_with_blocks(3);
        let mut table = header.per_block(0u8);
        let second = header.block_indices().nth(1).unwrap();
        table[second] = 1;
        let expected: Vec<u8> = header
            .block_indices()
            .map(|block| u8::from(block == second))
            .collect();
        assert_eq!(table.iter().copied().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn per_block_fill_sets_every_entry() {
        let header = header_with_blocks(3);
        let mut table = header.per_block(false);
        table.fill(true);
        assert!(table.iter().all(|&set| set));
    }

    fn parsed(bytes: &[u8]) -> Archive {
        Archive::read(&mut Cursor::new(bytes), &Password::empty()).unwrap()
    }

    /// A plain header that lists one pack stream and no blocks or files.
    fn archive_with_pack_stream_and_no_blocks() -> Vec<u8> {
        let header = [0x01, 0x04, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x00, 0x00];
        let mut start = Vec::new();
        start.extend_from_slice(&0u64.to_le_bytes());
        start.extend_from_slice(&(header.len() as u64).to_le_bytes());
        start.extend_from_slice(&crc32(&header).to_le_bytes());
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[0, 4]);
        bytes.extend_from_slice(&crc32(&start).to_le_bytes());
        bytes.extend_from_slice(&start);
        bytes.extend_from_slice(&header);
        bytes
    }

    #[test]
    fn the_entry_cap_follows_max_file_count_and_leaves_the_memory_limit() {
        let memory = NonZeroU64::new(1 << 30).unwrap();
        let limit = HeaderLimit::from_limits(memory, 1000);
        assert_eq!(
            limit.entry_bytes.get(),
            1000 * HEADER_BYTES_PER_ENTRY + HEADER_BYTES_BASE
        );
        assert_eq!(limit.memory, memory);
        assert_eq!(
            limit.header_cap(),
            HeaderCap::EntryBudget(limit.entry_bytes)
        );
        let zero = HeaderLimit::from_limits(memory, 0);
        assert_eq!(zero.entry_bytes.get(), HEADER_BYTES_BASE);
    }

    #[test]
    fn the_entry_limit_is_max_file_count_plus_the_allowance_and_saturates() {
        let memory = NonZeroU64::new(1 << 30).unwrap();
        assert_eq!(
            HeaderLimit::from_limits(memory, 1000).entries,
            1000 + HEADER_ENTRIES_BASE
        );
        assert_eq!(HeaderLimit::from_limits(memory, u64::MAX).entries, u64::MAX);
    }

    #[test]
    fn the_header_cap_is_the_lower_of_memory_and_entry_bytes() {
        let small = NonZeroU64::new(100 * 1024).unwrap();
        let limit = HeaderLimit::from_limits(small, 1_000_000);
        assert_eq!(limit.header_cap(), HeaderCap::Memory(small));
    }

    #[test]
    fn an_unbounded_entry_count_saturates_instead_of_overflowing() {
        let memory = NonZeroU64::new(256 << 20).unwrap();
        let limit = HeaderLimit::from_limits(memory, u64::MAX);
        assert_eq!(limit.entry_bytes, NonZeroU64::MAX);
        assert_eq!(limit.header_cap(), HeaderCap::Memory(memory));
    }

    #[test]
    fn header_limit_rounds_down_to_whole_kib_and_saturates() {
        let kib = |bytes| kib(NonZeroU64::new(bytes).unwrap());
        assert_eq!(kib(1), 0);
        assert_eq!(kib(1023), 0);
        assert_eq!(kib(1024), 1);
        assert_eq!(kib(2047), 1);
        assert_eq!(
            kib(u64::MAX),
            usize::try_from(u64::MAX / 1024).unwrap_or(usize::MAX)
        );
    }

    #[test]
    fn upstream_rejects_streams_without_files_info() {
        let err = Archive::read(&mut Cursor::new(NO_FILES_INFO), &Password::empty()).unwrap_err();
        assert!(err.to_string().contains("no files info"), "{err}");
    }

    #[test]
    fn upstream_leaves_pack_offsets_empty_without_blocks() {
        let bytes = archive_with_pack_stream_and_no_blocks();
        let archive = parsed(&bytes);
        assert!(archive.blocks.is_empty());
        assert_eq!(archive.pack_sizes().len(), 1);
        assert!(archive.stream_map.pack_stream_offsets().is_empty());
    }

    #[test]
    fn a_header_past_the_end_is_reported_only_behind_a_verified_start_header() {
        let open = |bytes: &[u8]| {
            read_sevenz_header(&mut Cursor::new(bytes), HeaderLimit::UNLIMITED).unwrap_err()
        };
        let truncated = &SIMPLE[..SIMPLE.len() - 1];
        assert_matches!(
            open(truncated),
            ArchiveError::InvalidArchive(Malformation::SevenZHeaderBeyondEnd { .. })
        );
        for (at, flip) in [(6, 1), (12, 1)] {
            let mut bytes = truncated.to_vec();
            bytes[at] ^= flip;
            assert_matches!(
                open(&bytes),
                ArchiveError::InvalidArchive(Malformation::SevenZHeaderUnreadable { .. }),
                "byte {at}"
            );
        }
    }

    #[test]
    fn check_rejects_pack_streams_without_blocks() {
        let bytes = archive_with_pack_stream_and_no_blocks();
        let err = read_sevenz_header(&mut Cursor::new(bytes), HeaderLimit::UNLIMITED).unwrap_err();
        assert_matches!(&err, ArchiveError::InvalidArchive(m) if m.to_string().starts_with("failed to open 7z archive: "),
            "{err:?}"
        );
    }

    #[test]
    fn check_accepts_a_valid_archive() {
        let header = SevenZHeader::check(
            parsed(SIMPLE),
            Credentials::default(),
            None,
            NonZeroU64::MAX,
        )
        .unwrap();
        assert!(header.block_indices().count() > 0);
        assert!(
            header
                .files()
                .iter()
                .enumerate()
                .all(|(i, f)| { header.file_block(i).is_some() == f.has_stream })
        );
    }

    #[test]
    fn check_accepts_an_archive_without_blocks() {
        assert!(
            SevenZHeader::check(
                Archive::default(),
                Credentials::default(),
                None,
                NonZeroU64::MAX
            )
            .is_ok()
        );
    }

    #[test]
    fn file_block_ignores_an_index_past_the_files() {
        let header = SevenZHeader::check(
            parsed(SIMPLE),
            Credentials::default(),
            None,
            NonZeroU64::MAX,
        )
        .unwrap();
        assert_eq!(header.file_block(usize::MAX), None);
    }

    #[test]
    fn read_header_rejects_the_vector_as_invalid_archive() {
        let err = read_sevenz_header(&mut Cursor::new(NO_FILES_INFO), HeaderLimit::UNLIMITED)
            .unwrap_err();
        assert_matches!(&err, ArchiveError::InvalidArchive(m) if m.to_string().starts_with("failed to open 7z archive: "),
            "{err:?}"
        );
    }

    #[test]
    fn read_header_opens_the_empty_archive() {
        let bytes = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/empty.7z"
        ));
        let header =
            read_sevenz_header(&mut Cursor::new(&bytes[..]), HeaderLimit::UNLIMITED).unwrap();
        assert!(header.files().is_empty());
        assert_eq!(header.block_count(), 0);
    }
}
