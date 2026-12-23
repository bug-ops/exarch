//! Structural census of a ZIP archive.
//!
//! The `zip` crate follows the central directory, collapses records that share
//! a name, trusts the end record's entry count and ignores bytes between
//! entries. A streaming reader follows the local headers instead, so any of
//! those gaps lets two readers disagree about what an archive contains. This
//! module finds them once, when the archive is opened, and records them as
//! [`ZipInconsistency`] findings; whether a finding is fatal is decided per
//! operation by the caller's
//! [`ZipConsistencyPolicy`].
//!
//! The census runs on one parse of the central directory:
//!
//! 1. every entry is opened with the crate's header-consistency check, which
//!    also yields each entry's byte layout and fills the crate's offset cache;
//! 2. the raw central directory is walked from its start through a second
//!    handle on the same reader, which exposes duplicate names and records
//!    beyond the end record's count, and must agree with the crate's map;
//! 3. the bytes before the archive start, between entries and before the
//!    directory are searched for local headers no record maps and for central
//!    directory signatures before an entry;
//! 4. the end of the file is searched for end records the crate rejected before
//!    settling on the one it used.
//!
//! The archive handed back is the one that was admitted, so no later
//! operation can see a directory the admission checks did not.
//!
//! # Limitations
//!
//! The checks cover what a streaming reader would find outside the entries the
//! central directory maps. Not covered:
//!
//! - a descriptor, local header and data hidden inside the declared range of a
//!   compressed data-descriptor entry (streaming readers end such an entry at
//!   the end of its compressed stream, the central directory at the declared
//!   size). Only an integrity check finds it, because that takes decoding the
//!   entry (see `zip_tail`), and only under the enforcing policy; plain
//!   `verify`, `list` and `extract` do not. A tail that cannot be decided
//!   (budget, a raw decode that disagrees with the crate's) is counted as
//!   unverified. A stored descriptor entry needs no decoding: its declared
//!   range is searched from its first descriptor signature on, as a gap, since
//!   that is where a streaming reader resumes. A compressed entry whose local
//!   header states its sizes is decoded to the end of its stream within the
//!   same per-archive budget, and the bytes from there to the declared end are
//!   searched as a gap.
//!
//! The bytes before the first entry (the stub of a self-extractor, whether or
//! not its offsets were rewritten) are searched with a stricter judge than the
//! gaps, because stubs embed the signature as code: a hit counts only when the
//! header looks like a producer wrote it and its whole entry fits inside the
//! prefix; central directory signatures are not searched there at all, which is
//! a residual. A stub never starts with a local header, so one at offset 0 is
//! judged like a header in a gap. The end of the file is searched back as far
//! as the `zip` crate looks for end records; if the record the crate used
//! cannot be identified and others exist, the archive is reported as
//! ambiguous.
//!
//! Pre-ZIP64 archives with more than 65535 entries wrap the end record's count
//! and are reported as uncounted records, as are orphaned local headers left
//! behind by in-place updaters. A central directory signature before an entry,
//! in the gaps or in a prefix that starts with `PK`, is reported as a stray
//! record: a streaming reader that stops listing at the first central record
//! never sees the entries after it. The signature alone counts, because that
//! reader reads no field of the record; one behind the last entry hides
//! nothing to such a reader and is not reported, unless it lies between the
//! end record's directory offset and the directory the `zip` crate uses (a
//! prefixed archive): readers up to `zip` 9.0.5 take the first central record
//! from that offset, so it can replace the directory. An end of central
//! directory or ZIP64 end record signature stops such a reader the same way and
//! is reported as a stray end record.
//!
//! The bytes of a data descriptor are searched like any other gap, and the
//! position where a streaming reader resumes after the entry's data is
//! modelled (see the `resume` module): an entry whose descriptor makes that
//! reader continue past the next header is reported as a descriptor overrun. A
//! descriptor field that happens to equal a stop signature is reported like
//! any other signature in a gap, an accepted false positive.
//!
//! An `xl` extra field with external attributes, in the local header or the
//! central record, gives a streaming or seekable reader the entry's file type
//! (see the `xl_type` module); when that differs from the type the central
//! attributes give, the entry is reported as a type divergence. Entries
//! without such a field are not compared.
//!
//! A local header with an empty name counts as hidden when its compressed size
//! is not zero, since a streaming reader skips that many bytes after it.
//!
//! A Unicode Path extra field, in either header, that does not state version 1
//! is reported as a header mismatch: the `zip` crate applies its name whatever
//! it states, while some other readers ignore it.
//!
//! With duplicate names the local headers are not compared with the central
//! directory and the gaps are not searched. Each kind of finding keeps a
//! bounded number of entries; the rest are counted.

use std::collections::HashSet;
use std::io::BufReader;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;

use zip::CompressionMethod;
use zip::ZipArchive as ZipReader;
use zip::ZipReadOptions;
use zip::result::ZipError;

use super::bounded_read::copy_prefix;
use super::bounded_read::invalid_data;
use super::bounded_read::read_prefix;
use super::chunk_search::ChunkEnd;
use super::chunk_search::ChunkPlan;
use super::chunk_search::ChunkSource;
use super::chunk_search::Flow;
use super::chunk_search::search_chunks;
use super::le::le16;
use super::le::le32;
use super::le::le64;
use super::le::u16_at;
use super::le::u32_at;
use super::le::u64_at;
use super::source_fault::FaultSlot;
use super::source_fault::SourceTap;
use super::zip::ZipMethod;
use super::zip::admit_zip_entry;
use super::zip::encryption_refusal;
use super::zip_reuse::RetainKey;
use super::zip_reuse::ReusePlan;
use super::zip_reuse::ReuseStore;
use super::zip_tail::Compressed;
use super::zip_tail::StreamEnd;
use super::zip_tail::holds_reader_record;
use super::zip_tail::is_reachable_header;
use super::zip_tail::judge_first_signature;
use super::zip_tail::scan;
use super::zip_tail::stream_end;
use super::zstd_window::ZstdRange;
use super::zstd_window::ZstdWindowLog;
use super::zstd_window::ZstdWindows;
use super::zstd_window::walk as walk_zstd_windows;
use crate::ArchiveError;
use crate::Limit;
use crate::Malformation;
use crate::Result;
use crate::ZipConsistencyPolicy;
use crate::encryption::Credentials;
use crate::error::CentralRecordOrdinal;
use crate::error::EndRecordKind;
use crate::error::HiddenRegion;
use crate::error::ZipEntryIndex;
use crate::error::ZipHeaderField;
use crate::error::ZipInconsistency;
use crate::error::ZipNonRegularKind;
use crate::error::ZipStreamUndecided;
use crate::error::ZipUncomparable;
use crate::security::zipbomb::DeclaredCompressedBudget;
use crate::security::zipbomb::Uncompressed;
use crate::sync::lock_unpoisoned;
use resume::DESCRIPTOR_LOOKAHEAD;
use resume::DescriptorExit;
use resume::DescriptorWidth;
use resume::LocalFacts;
use resume::streaming_resume;
use xl_type::EntryKind;
use xl_type::HostSystem;
use xl_type::UNICODE_PATH_EXTRA_ID;
use xl_type::XlScan;
use xl_type::declared_kind;
use xl_type::reader_kind;

pub(super) const CDFH_SIGNATURE: [u8; 4] = *b"PK\x01\x02";
pub(super) const LFH_SIGNATURE: [u8; 4] = *b"PK\x03\x04";
pub(super) const DATA_DESCRIPTOR_SIGNATURE: [u8; 4] = *b"PK\x07\x08";
pub(super) const EOCD_SIGNATURE: [u8; 4] = *b"PK\x05\x06";
const CDFH_FIXED_LEN: usize = 46;
pub(super) const LFH_FIXED_LEN: usize = 30;
const EOCD_FIXED_LEN: usize = 22;
/// Bytes from the end of the file in which the `zip` crate looks for an end
/// record: the fixed part plus the longest comment.
const EOCD_SEARCH_WINDOW: u64 = EOCD_FIXED_LEN as u64 + 4 + 65_536;
const ZIP64_LOCATOR_SIGNATURE: [u8; 4] = *b"PK\x06\x07";
const ZIP64_LOCATOR_LEN: usize = 20;
pub(super) const ZIP64_END_SIGNATURE: [u8; 4] = *b"PK\x06\x06";
const ZIP64_END_FIXED_LEN: usize = 56;
const ZIP64_END_DIRECTORY_AT: usize = 48;
const ZIP64_EXTRA_ID: u16 = 0x0001;
/// The only Unicode Path extra field version the ZIP specification defines.
const UNICODE_PATH_VERSION: u8 = 1;

const HEADER_INCONSISTENCY_PREFIX: &str = "header inconsistency detected: ";

/// Field names the `zip` crate puts after [`HEADER_INCONSISTENCY_PREFIX`].
///
/// Matched with `starts_with`, never `contains`: several messages embed
/// attacker-controlled names.
const FIELD_MESSAGES: [(&str, ZipHeaderField); 19] = [
    (
        "Local file header filename mismatch",
        ZipHeaderField::FileName,
    ),
    (
        "UnicodePath (0x7075) extra field mismatch",
        ZipHeaderField::UnicodePath,
    ),
    (
        "compression method mismatch",
        ZipHeaderField::CompressionMethod,
    ),
    ("encryption flag mismatch", ZipHeaderField::EncryptionFlag),
    (
        "data descriptor flag mismatch",
        ZipHeaderField::DataDescriptorFlag,
    ),
    ("last modified time mismatch", ZipHeaderField::ModifiedTime),
    ("CRC32 checksum mismatch", ZipHeaderField::Crc32),
    ("compressed size mismatch", ZipHeaderField::CompressedSize),
    (
        "uncompressed size mismatch",
        ZipHeaderField::UncompressedSize,
    ),
    (
        "compression flags mismatch",
        ZipHeaderField::CompressionFlags,
    ),
    (
        "AES encryption metadata mismatch",
        ZipHeaderField::AesMetadata,
    ),
    ("filename contains null byte", ZipHeaderField::FileNameNul),
    (
        "UnicodePath (0x7075) does not match UTF-8 file name",
        ZipHeaderField::UnicodePathLanguageEncoding,
    ),
    (
        "UnicodePath (0x7075) directory status differs",
        ZipHeaderField::UnicodePathDirectoryStatus,
    ),
    (
        "UnicodePath (0x7075) is not valid UTF-8",
        ZipHeaderField::UnicodePathNotUtf8,
    ),
    (
        "UnicodePath (0x7075) contains illegal control or homoglyph character",
        ZipHeaderField::UnicodePathIllegalCharacter,
    ),
    (
        "UnicodePath (0x7075) changes file name path components",
        ZipHeaderField::UnicodePathComponents,
    ),
    (
        "UnicodePath (0x7075) has divergent trailing dots or spaces",
        ZipHeaderField::UnicodePathTrailingDotsOrSpaces,
    ),
    (
        "UnicodePath (0x7075) file extension differs",
        ZipHeaderField::UnicodePathExtension,
    ),
];

/// Declares an enum together with `ALL`, listing its variants in order, so a
/// variant cannot be missing from `ALL`.
macro_rules! enum_with_all {
    ($(#[$meta:meta])* enum $name:ident { $($variant:ident),+ $(,)? }) => {
        $(#[$meta])*
        enum $name {
            $($variant),+
        }

        impl $name {
            const ALL: [Self; [$(Self::$variant),+].len()] = [$(Self::$variant),+];
        }
    };
}

enum_with_all! {
    /// Kinds of finding, each with its own retention limit so that one kind
    /// cannot push another out of the report.
    #[derive(Debug, Clone, Copy)]
    enum Slot {
        Mismatch,
        Duplicate,
        Hidden,
        StrayCentral,
        StrayEnd,
        DescriptorOverrun,
        NonRegularPayload,
        StreamEnd,
        XlType,
        Overlap,
        Uncounted,
        IgnoredEnd,
    }
}

const fn slots_in_order(rest: &[Slot], at: usize) -> bool {
    match rest {
        [] => true,
        [first, tail @ ..] => first.index() == at && slots_in_order(tail, at.saturating_add(1)),
    }
}

const _: () = assert!(slots_in_order(&Slot::ALL, 0));

impl Slot {
    const fn limit(self) -> usize {
        match self {
            Self::Mismatch => 24,
            Self::Duplicate
            | Self::Hidden
            | Self::StrayCentral
            | Self::StrayEnd
            | Self::DescriptorOverrun
            | Self::NonRegularPayload
            | Self::StreamEnd
            | Self::XlType => 16,
            Self::Overlap | Self::Uncounted | Self::IgnoredEnd => 1,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// Most findings kept per archive; later ones are only counted.
#[cfg(test)]
pub(crate) const MAX_RETAINED_FINDINGS: usize = {
    let mut total = 0;
    let mut i = 0;
    while i < Slot::ALL.len() {
        total += Slot::ALL[i].limit();
        i += 1;
    }
    total
};

/// Findings of one archive, capped per kind so a crafted archive cannot make
/// the report grow with its record count.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    items: Vec<ZipInconsistency>,
    kept: [usize; Slot::ALL.len()],
    omitted: usize,
}

impl Findings {
    /// Keeps the finding unless its kind is full, in which case it is only
    /// counted and `false` is returned.
    #[expect(
        clippy::indexing_slicing,
        reason = "`Slot::index` is below `Slot::ALL.len()`, checked at compile time"
    )]
    fn try_push(&mut self, slot: Slot, make: impl FnOnce() -> ZipInconsistency) -> bool {
        let kept = &mut self.kept[slot.index()];
        if *kept < slot.limit() {
            *kept = kept.saturating_add(1);
            self.items.push(make());
            true
        } else {
            self.omitted = self.omitted.saturating_add(1);
            false
        }
    }

    fn push_with(&mut self, slot: Slot, make: impl FnOnce() -> ZipInconsistency) {
        self.try_push(slot, make);
    }

    fn extend(&mut self, other: &Self) {
        self.omitted = self.omitted.saturating_add(other.omitted);
        for (slot, kept) in Slot::ALL.into_iter().zip(other.kept) {
            let items = other
                .items
                .iter()
                .filter(|f| slot_of(f).index() == slot.index());
            for item in items.take(kept) {
                self.push_with(slot, || item.clone());
            }
        }
    }
}

fn slot_of(finding: &ZipInconsistency) -> Slot {
    match finding {
        ZipInconsistency::HeaderMismatch { .. } | ZipInconsistency::HeaderUncomparable { .. } => {
            Slot::Mismatch
        }
        ZipInconsistency::DuplicateName { .. } => Slot::Duplicate,
        ZipInconsistency::HiddenLocalHeader { .. } => Slot::Hidden,
        ZipInconsistency::StrayCentralRecord { .. } => Slot::StrayCentral,
        ZipInconsistency::StrayEndRecord { .. } => Slot::StrayEnd,
        ZipInconsistency::DescriptorOverrun { .. } => Slot::DescriptorOverrun,
        ZipInconsistency::NonRegularPayload { .. } => Slot::NonRegularPayload,
        ZipInconsistency::StreamEndUnknown { .. } => Slot::StreamEnd,
        ZipInconsistency::XlTypeDivergence { .. } => Slot::XlType,
        ZipInconsistency::OverlappingEntries => Slot::Overlap,
        ZipInconsistency::UncountedCentralRecords { .. } => Slot::Uncounted,
        ZipInconsistency::IgnoredEndRecord { .. } => Slot::IgnoredEnd,
    }
}

/// A reader that the archive and the census can both use.
///
/// The `zip` crate takes its reader by value and offers no way to borrow it
/// back, and parsing the directory twice (once for the census, once for the
/// operations) would let a file that changes in between show the operations a
/// directory the admission checks never saw. Sharing one handle keeps a single
/// parse, and with it the crate's cache of entry data offsets.
///
/// It also remembers the first I/O error the reader itself raised. The `zip`
/// crate reports parse failures and reader failures alike as errors from its
/// own calls; the record is what tells them apart, so a failing disk is never
/// mistaken for a malformed archive.
#[derive(Debug)]
pub(crate) struct Shared<R> {
    reader: Arc<Mutex<Windowed<R>>>,
    fault: FaultSlot,
}

impl<R> Shared<R> {
    /// Wraps `reader`; short reads are served from a window, see [`Windowed`].
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader: Arc::new(Mutex::new(Windowed::new(reader))),
            fault: FaultSlot::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Windowed<R>> {
        lock_unpoisoned(&self.reader)
    }

    fn note(&self, error: std::io::Error) -> std::io::Error {
        self.fault.record(&error);
        error
    }

    /// The slot the reader records its I/O errors into.
    fn fault_slot(&self) -> FaultSlot {
        self.fault.clone()
    }

    /// The first error the reader raised, if any.
    fn take_fault(&self) -> Option<std::io::Error> {
        let fault = self.fault.get();
        self.fault.clear();
        fault
    }
}

impl<R> Clone for Shared<R> {
    fn clone(&self) -> Self {
        Self {
            reader: Arc::clone(&self.reader),
            fault: self.fault.clone(),
        }
    }
}

/// Bytes read from the underlying reader per refill of the window.
const WINDOW: usize = 32 * 1024;

/// Reads at least this long skip the window: they come from decoders that
/// buffer for themselves, so caching them would only add a copy.
const WINDOW_BYPASS: usize = 4 * 1024;

/// A reader that serves the many short reads of header parsing from one
/// window.
///
/// The `zip` crate and the census read the central directory and the local
/// headers a few dozen bytes at a time, seeking between them. On an unbuffered
/// file every read and seek is a system call, which dominated the cost of
/// opening an archive with many entries. Seeking here only moves a cursor; the
/// underlying reader is positioned when a read is not covered by the window.
#[derive(Debug)]
struct Windowed<R> {
    inner: R,
    window: Vec<u8>,
    window_start: u64,
    cursor: u64,
    /// Where the underlying reader is, when known.
    inner_position: Option<u64>,
}

impl<R> Windowed<R> {
    const fn new(inner: R) -> Self {
        Self {
            inner,
            window: Vec::new(),
            window_start: 0,
            cursor: 0,
            inner_position: None,
        }
    }

    fn cached(&self) -> &[u8] {
        let offset = self.cursor.wrapping_sub(self.window_start);
        usize::try_from(offset)
            .ok()
            .and_then(|offset| self.window.get(offset..))
            .unwrap_or(&[])
    }
}

impl<R: Read + Seek> Windowed<R> {
    fn position_inner(&mut self) -> std::io::Result<()> {
        if self.inner_position != Some(self.cursor) {
            self.inner_position = None;
            self.inner.seek(SeekFrom::Start(self.cursor))?;
            self.inner_position = Some(self.cursor);
        }
        Ok(())
    }

    fn advance(&mut self, read: usize) {
        self.cursor = self.cursor.saturating_add(read as u64);
        self.inner_position = self.inner_position.and_then(|p| p.checked_add(read as u64));
    }
}

impl<R: Read + Seek> Read for Windowed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cached = self.cached();
        if !cached.is_empty() {
            let n = copy_prefix(buf, cached)?;
            self.cursor = self.cursor.saturating_add(n as u64);
            return Ok(n);
        }
        self.position_inner()?;
        if buf.len() >= WINDOW_BYPASS {
            let n = read_prefix(&mut self.inner, buf)
                .map(|read| read.len())
                .inspect_err(|_| self.inner_position = None)?;
            self.advance(n);
            return Ok(n);
        }
        self.window.clear();
        self.window.resize(WINDOW, 0);
        self.window_start = self.cursor;
        let filled = read_prefix(&mut self.inner, &mut self.window)
            .map(|read| read.len())
            .inspect_err(|_| {
                self.window.clear();
                self.inner_position = None;
            })?;
        self.window.truncate(filled);
        let n = copy_prefix(buf, &self.window)?;
        self.advance(n);
        self.inner_position = self
            .inner_position
            .and_then(|p| p.checked_add(filled.saturating_sub(n) as u64));
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for Windowed<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(delta) => self.cursor.checked_add_signed(delta),
            SeekFrom::End(_) => {
                self.inner_position = None;
                let end = self.inner.seek(pos)?;
                self.inner_position = Some(end);
                Some(end)
            }
        };
        self.cursor = target.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid seek to a negative or overflowing position",
            )
        })?;
        Ok(self.cursor)
    }
}

impl<R: Read + Seek> Read for Shared<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.lock().read(buf);
        read.map_err(|e| self.note(e))
    }
}

impl<R: Read + Seek> Seek for Shared<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let sought = self.lock().seek(pos);
        sought.map_err(|e| self.note(e))
    }
}

/// What the census found out about an archive.
#[derive(Debug)]
pub(crate) struct ZipStructure {
    central_entries: usize,
    findings: Findings,
    checks: StreamChecks,
    zstd_windows: ZstdWindows,
    census_window: ZstdWindowLog,
    recheck_allowance: u64,
    reuse: Option<ReuseStore>,
    source: SourceTap,
    first_encrypted: Option<Box<str>>,
    #[cfg(test)]
    gap_reads: usize,
    #[cfg(test)]
    zstd_census_decodes: usize,
}

impl ZipStructure {
    /// The name of the first encrypted entry, or `None` when no entry is
    /// encrypted.
    pub(crate) fn first_encrypted(&self) -> Option<&str> {
        self.first_encrypted.as_deref()
    }

    /// A structure with no findings, for tests that bypass the census.
    #[cfg(test)]
    pub(crate) fn unchecked(central_entries: usize) -> Self {
        Self {
            central_entries,
            findings: Findings::default(),
            checks: StreamChecks::Run,
            zstd_windows: ZstdWindows::NoZstdEntries,
            census_window: ZstdWindowLog::LIBZSTD_DEFAULT,
            recheck_allowance: CENSUS_DECODE_BUDGET,
            reuse: None,
            source: SourceTap::default(),
            first_encrypted: None,
            gap_reads: 0,
            zstd_census_decodes: 0,
        }
    }

    /// Number of records in the raw central directory, which can exceed what
    /// the `zip` crate lists.
    pub(crate) const fn central_entries(&self) -> usize {
        self.central_entries
    }

    /// Retained findings, in discovery order.
    pub(crate) fn findings(&self) -> &[ZipInconsistency] {
        &self.findings.items
    }

    /// Whether the census read entry data, which the findings of a policy that
    /// enforces them depend on.
    pub(crate) const fn checks(&self) -> StreamChecks {
        self.checks
    }

    /// The largest zstd window the entries declare, read from their frame
    /// headers when the archive was opened.
    pub(crate) const fn zstd_windows(&self) -> ZstdWindows {
        self.zstd_windows
    }

    /// The zstd window limit the census decoded under; entries above it were
    /// not decoded by the census.
    pub(crate) const fn census_window(&self) -> ZstdWindowLog {
        self.census_window
    }

    /// Findings beyond the per-kind retention limits, which were only counted.
    pub(crate) const fn omitted_findings(&self) -> usize {
        self.findings.omitted
    }

    /// Reads that were needed to search the gaps between entries.
    #[cfg(test)]
    pub(crate) const fn gap_reads(&self) -> usize {
        self.gap_reads
    }

    /// The per-archive allowance the census had for checking again entries
    /// whose bytes spell a record signature.
    pub(crate) const fn recheck_allowance(&self) -> u64 {
        self.recheck_allowance
    }

    /// The decoded output the census kept for extraction, when it kept any.
    pub(crate) const fn reuse(&self) -> Option<&ReuseStore> {
        self.reuse.as_ref()
    }

    /// The archive source's I/O faults, so a failed entry read can be told
    /// from a malformed entry.
    pub(crate) const fn source(&self) -> &SourceTap {
        &self.source
    }

    /// Like [`Self::reuse`], to take kept output out as extraction reaches it.
    pub(crate) const fn reuse_mut(&mut self) -> Option<&mut ReuseStore> {
        self.reuse.as_mut()
    }

    /// Zstd streams the census decoded.
    #[cfg(test)]
    pub(crate) const fn zstd_census_decodes(&self) -> usize {
        self.zstd_census_decodes
    }
}

/// Byte range of one entry, from its local header to the end of its data.
#[derive(Debug, Clone, Copy)]
struct EntryLayout {
    entry: ZipEntryIndex,
    header_start: u64,
    data_start: u64,
    end: u64,
    /// How a streaming reader ends the entry, when its sizes follow the data.
    descriptor: Option<DescriptorExit>,
    /// Compressed and uncompressed size the central directory declares.
    method: CompressionMethod,
    compressed: u64,
    size: u64,
    /// CRC-32 of the uncompressed data the central directory declares.
    crc32: u32,
    /// Type the central directory gives the entry.
    kind: EntryKind,
    /// Type a streaming reader gives the entry from its name and central
    /// attributes.
    reader_kind: EntryKind,
    /// How the entry's stream is decoded, for the methods that have one.
    stream: Option<Compressed>,
}

fn retain_key(layout: &EntryLayout) -> Option<RetainKey> {
    Some(RetainKey {
        method: ZipMethod::try_from(layout.method).ok()?,
        data_start: layout.data_start,
        compressed: crate::security::zipbomb::Compressed(layout.compressed),
        size: Uncompressed(layout.size),
        crc32: layout.crc32,
    })
}

/// The store for the output of the census, when the mode keeps any, the
/// census decodes streams and some entry is a compressed stream it can keep.
fn reuse_store(chunks: ChunkSizes, layouts: &[EntryLayout]) -> Option<ReuseStore> {
    let keeps_stream = layouts.iter().any(|l| l.size > 0 && l.stream.is_some());
    if chunks.stream_checks == StreamChecks::Skip || !keeps_stream {
        return None;
    }
    ReuseStore::new(chunks.reuse)
}

/// The central directory as the `zip` crate maps it.
#[derive(Debug)]
struct DirectoryMap {
    directory_start: u64,
    archive_offset: u64,
    central_starts: Vec<u64>,
    comment: Vec<u8>,
}

impl DirectoryMap {
    fn of<R: Read + Seek>(archive: &ZipReader<R>) -> Result<Self> {
        let central_starts = (0..archive.len())
            .map(|index| {
                archive
                    .by_index_data(index)
                    .map(|entry| entry.central_header_start())
                    .map_err(|e| entry_unreadable(index, &e))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            directory_start: archive.central_directory_start(),
            archive_offset: archive.offset(),
            central_starts,
            comment: archive.comment().to_vec(),
        })
    }
}

/// Opens `reader` as a ZIP archive and runs the census, returning the archive
/// (parsed once and already admitted) and its structure. The checks that read
/// entry data (decoding streams, scanning stored data) run only when `checks`
/// asks for them.
///
/// The findings of those checks are discarded under
/// [`ZipConsistencyPolicy::Ignore`](crate::ZipConsistencyPolicy), so an
/// archive opened for that policy skips their cost.
///
/// `census_window` is the zstd window limit of the census: entries that
/// declare a larger window are not decoded by it, and the operations refuse
/// them (see `ZipArchive::check_admission`).
///
/// `quota` is the total output the caller lets an extraction produce. The
/// allowance for checking again entries whose bytes spell a record signature
/// is the larger of that and the default census budget, so an archive full of
/// nested archives that extraction admits is not refused for its size. The
/// census then decodes at most the budget plus that allowance.
///
/// `reuse` says whether the census keeps what it decodes of deflate entries,
/// for extraction to write instead of decoding them again.
///
/// # Errors
///
/// Fails on unparseable, encrypted or unsupported archives, and when the
/// raw central directory and the `zip` crate's map of it disagree.
pub(super) fn open_with<R: Read + Seek>(
    reader: R,
    checks: StreamChecks,
    quota: Limit<NonZeroU64>,
    census_window: ZstdWindowLog,
    reuse: ReusePlan,
    credentials: &Credentials,
) -> Result<(ZipReader<Shared<R>>, ZipStructure)> {
    open_chunked(
        reader,
        credentials,
        ChunkSizes {
            stream_checks: checks,
            recheck: recheck_allowance_for(quota),
            census_window,
            reuse,
            ..ChunkSizes::PRODUCTION
        },
    )
}

/// The per-archive allowance for checking entries again, for a `quota` of
/// total output.
pub(super) const fn recheck_allowance_for(quota: Limit<NonZeroU64>) -> u64 {
    match quota {
        Limit::Bounded(bound) if bound.get() > CENSUS_DECODE_BUDGET => bound.get(),
        Limit::Bounded(_) => CENSUS_DECODE_BUDGET,
        Limit::Unbounded => u64::MAX,
    }
}

/// Whether the census reads entry data to find where streaming readers
/// resume inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamChecks {
    /// Decode compressed streams and scan stored descriptor data.
    Run,
    /// Check only what the headers and the gaps between entries show.
    Skip,
}

impl StreamChecks {
    /// The checks a policy needs: none when it discards the findings.
    pub(crate) const fn of(policy: ZipConsistencyPolicy) -> Self {
        match policy {
            ZipConsistencyPolicy::Enforce => Self::Run,
            ZipConsistencyPolicy::Ignore => Self::Skip,
        }
    }
}

fn open_chunked<R: Read + Seek>(
    reader: R,
    credentials: &Credentials,
    chunks: ChunkSizes,
) -> Result<(ZipReader<Shared<R>>, ZipStructure)> {
    let shared = Shared::new(reader);
    let mut archive = open_reader(shared.clone()).map_err(|e| reader_fault(&shared, e))?;
    let scan =
        scan_entries(&mut archive, &shared, credentials).map_err(|e| reader_fault(&shared, e))?;
    let map = DirectoryMap::of(&archive).map_err(|e| reader_fault(&shared, e))?;

    let zstd_ranges = scan
        .layouts
        .iter()
        .filter(|l| matches!(l.stream, Some(Compressed::Zstd)))
        .map(|l| ZstdRange {
            data_start: l.data_start,
            end: l.end,
        });
    let zstd_windows = walk_zstd_windows(&mut shared.clone(), zstd_ranges, map.directory_start)
        .map_err(|e| reader_fault(&shared, ArchiveError::Io(e)))?;
    let chunks = ChunkSizes {
        zstd_census: CensusZstd::of(zstd_windows, chunks.census_window),
        ..chunks
    };

    let mut census_reader = shared.clone();
    let mut census = Census::run(&mut census_reader, &map, &scan, chunks)
        .map_err(|e| reader_fault(&shared, e))?;

    if let Some(fault) = shared.take_fault() {
        return Err(ArchiveError::Io(fault));
    }

    let mut findings = scan.findings;
    findings.extend(&census.findings);
    Ok((
        archive,
        ZipStructure {
            central_entries: census.central_entries,
            findings,
            checks: chunks.stream_checks,
            zstd_windows,
            census_window: chunks.census_window,
            recheck_allowance: chunks.recheck,
            reuse: census.reuse.take(),
            source: SourceTap::over(shared.fault_slot()),
            first_encrypted: scan.first_encrypted,
            #[cfg(test)]
            gap_reads: census.gap_reads,
            #[cfg(test)]
            zstd_census_decodes: census.zstd_census_decodes,
        },
    ))
}

/// Prefers the reader's own I/O error over the verdict the `zip` crate drew
/// from it.
fn reader_fault<R>(shared: &Shared<R>, error: ArchiveError) -> ArchiveError {
    shared.take_fault().map_or(error, ArchiveError::Io)
}

fn open_reader<R: Read + Seek>(reader: R) -> Result<ZipReader<R>> {
    ZipReader::new(reader).map_err(|e| {
        ArchiveError::from(Malformation::ZipArchiveUnreadable {
            detail: e.to_string().into(),
        })
    })
}

fn entry_unreadable(index: usize, error: &zip::result::ZipError) -> ArchiveError {
    ArchiveError::from(Malformation::ZipEntryUnreadable {
        index: ZipEntryIndex::new(index),
        detail: error.to_string().into(),
    })
}

fn census_disagreement() -> ArchiveError {
    ArchiveError::from(Malformation::ZipCensusDisagreement)
}

/// Result of opening every entry.
#[derive(Debug, Default)]
struct Scan {
    layouts: Vec<EntryLayout>,
    findings: Findings,
    crate_duplicates: bool,
    first_encrypted: Option<Box<str>>,
}

impl Scan {
    fn note_encrypted<R: Read>(&mut self, file: &zip::read::ZipFile<'_, R>) {
        if file.encrypted() && self.first_encrypted.is_none() {
            self.first_encrypted = Some(crate::bytes_text(file.name_raw()).into());
        }
    }
}

/// Opens every entry once with the crate's header-consistency check.
///
/// An archive the crate validates in one pass has no mismatch to attribute, so
/// its entries are opened raw, without building a decoder for each. Any other
/// archive is checked entry by entry to find the one that fails.
///
/// An entry that fails the check is opened again without it, so admission
/// (encryption, method, declared compressed size) still runs for it and a
/// forged header cannot skip those limits. With duplicate names the check is
/// skipped altogether: the crate rejects every entry then.
fn scan_entries<R: Read + Seek>(
    archive: &mut ZipReader<Shared<R>>,
    shared: &Shared<R>,
    credentials: &Credentials,
) -> Result<Scan> {
    let mut budget = DeclaredCompressedBudget::new(archive.central_directory_start());
    let mut scan = Scan {
        crate_duplicates: archive.has_duplicate_names(),
        ..Scan::default()
    };
    let consistent = archive.validate_header_consistency().is_ok();

    for index in 0..archive.len() {
        if consistent {
            let file = archive
                .by_index_raw(index)
                .map_err(|e| entry_unreadable(index, &e))?;
            admit_zip_entry(&file, &mut budget)?;
            scan.note_encrypted(&file);
            scan.layouts.push(layout_of(&file, index)?);
            continue;
        }

        let encrypted = archive
            .by_index_raw(index)
            .map_err(|e| entry_unreadable(index, &e))?
            .encrypted();
        let checkable = !scan.crate_duplicates && (!encrypted || credentials.is_supplied());
        let mut mismatch = None;
        if checkable {
            let options = ZipReadOptions::new()
                .enforce_header_consistency(true)
                .password(credentials.zip_secret());
            match archive.by_index_with_options(index, options) {
                Ok(file) => {
                    admit_zip_entry(&file, &mut budget)?;
                    scan.note_encrypted(&file);
                    scan.layouts.push(layout_of(&file, index)?);
                    continue;
                }
                Err(e) => {
                    if let Some(fault) = shared.take_fault() {
                        return Err(ArchiveError::Io(fault));
                    }
                    // A wrong password says nothing about the headers; the
                    // entry is refused when it is read.
                    if encryption_refusal(&e, credentials).is_none() {
                        mismatch = Some(e);
                    }
                }
            }
        }

        let file = if encrypted {
            archive.by_index_raw(index)
        } else {
            archive.by_index(index)
        }
        .map_err(|e| entry_unreadable(index, &e))?;
        admit_zip_entry(&file, &mut budget)?;
        scan.note_encrypted(&file);
        scan.layouts.push(layout_of(&file, index)?);
        if let Some(fault) = mismatch.as_ref().map(classify) {
            // A NUL in a plain name is refused by the read paths as a path
            // violation; one hidden from them, or set by a Unicode Path field,
            // is a finding.
            let refused_as_path = fault == HeaderFault::Mismatch(ZipHeaderField::FileNameNul)
                && file.name_raw().contains(&0)
                && !file
                    .extra_data()
                    .is_some_and(|extra| has_unicode_path(&extra));
            if !refused_as_path {
                scan.findings.push_with(Slot::Mismatch, || {
                    fault.finding(
                        ZipEntryIndex::new(index),
                        crate::bytes_text(file.name_raw()),
                    )
                });
            }
        }
    }

    if overlaps(&scan.layouts, archive.central_directory_start()) {
        scan.findings
            .push_with(Slot::Overlap, || ZipInconsistency::OverlappingEntries);
    }
    payload_findings(&scan.layouts, &mut scan.findings);
    Ok(scan)
}

fn layout_of<R: Read>(file: &zip::read::ZipFile<'_, R>, index: usize) -> Result<EntryLayout> {
    let invalid = || ArchiveError::from(Malformation::ZipDataRangeUnrepresentable);
    let data_start = file.data_start().ok_or_else(invalid)?;
    Ok(EntryLayout {
        entry: ZipEntryIndex::new(index),
        header_start: file.header_start(),
        data_start,
        end: data_start
            .checked_add(file.compressed_size())
            .ok_or_else(invalid)?,
        // A reader that cannot decrypt scans an encrypted entry's ciphertext
        // for the descriptor, as it does stored data.
        descriptor: file.flags().is_using_data_descriptor().then(|| {
            if file.encrypted() {
                DescriptorExit::Scan
            } else {
                DescriptorExit::of(file.compression())
            }
        }),
        compressed: file.compressed_size(),
        size: file.size(),
        method: file.compression(),
        crc32: file.crc32(),
        kind: EntryKind::of_central(file.is_dir(), file.unix_mode()),
        reader_kind: declared_kind(
            HostSystem::of(file.system()),
            file.external_attributes(),
            file.name_raw(),
        ),
        stream: if file.encrypted() {
            None
        } else {
            ZipMethod::try_from(file.compression())
                .ok()
                .and_then(Compressed::of)
        },
    })
}

/// Entries that are not regular files yet declare a payload.
fn payload_findings(layouts: &[EntryLayout], findings: &mut Findings) {
    for layout in layouts {
        let kind = match (layout.reader_kind, layout.kind) {
            (EntryKind::Directory, _) | (_, EntryKind::Directory) => ZipNonRegularKind::Directory,
            (EntryKind::Special, _) => ZipNonRegularKind::Special,
            _ => continue,
        };
        if layout.size != 0 || layout.compressed >= payload_threshold(layout.method) {
            findings.push_with(Slot::NonRegularPayload, || {
                ZipInconsistency::NonRegularPayload {
                    entry: layout.entry,
                    kind,
                    compressed_size: layout.compressed,
                }
            });
        }
    }
}

/// Compressed size from which an entry whose uncompressed size is zero
/// still carries a payload: stored data must be empty, while a compressed
/// stream of nothing is a few bytes and cannot hold a local header.
const fn payload_threshold(method: CompressionMethod) -> u64 {
    match method {
        CompressionMethod::Stored => 1,
        _ => LFH_FIXED_LEN as u64,
    }
}

/// Whether any byte belongs to two entries (header included) or an entry
/// reaches into the central directory.
fn overlaps(layouts: &[EntryLayout], directory_start: u64) -> bool {
    let mut ranges: Vec<_> = layouts.iter().map(|l| (l.header_start, l.end)).collect();
    ranges.sort_unstable();
    ranges.iter().any(|&(_, end)| end > directory_start)
        || ranges.array_windows().any(|[a, b]| a.1 > b.0)
}

/// What a failed header-consistency check says about the comparison: the field
/// that differs, or that the headers could not be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderFault {
    Mismatch(ZipHeaderField),
    Uncomparable(ZipUncomparable),
}

impl HeaderFault {
    fn finding(self, entry: ZipEntryIndex, name: String) -> ZipInconsistency {
        match self {
            Self::Mismatch(field) => ZipInconsistency::HeaderMismatch { entry, field, name },
            Self::Uncomparable(reason) => ZipInconsistency::HeaderUncomparable {
                entry,
                name,
                reason,
            },
        }
    }
}

/// Names the field behind a failed header-consistency check.
///
/// An error without the crate's prefix (for example an I/O error while
/// parsing the local header's extra fields) means the header could not be
/// compared at all.
pub(crate) fn classify(error: &ZipError) -> HeaderFault {
    let ZipError::InvalidArchive(msg) = error else {
        return HeaderFault::Uncomparable(ZipUncomparable::Unparseable);
    };
    let Some(rest) = msg.strip_prefix(HEADER_INCONSISTENCY_PREFIX) else {
        return HeaderFault::Uncomparable(ZipUncomparable::Unparseable);
    };
    FIELD_MESSAGES
        .iter()
        .find(|(text, _)| rest.starts_with(text))
        .map_or(
            HeaderFault::Uncomparable(ZipUncomparable::Unrecognized),
            |&(_, field)| HeaderFault::Mismatch(field),
        )
}

/// Raw central directory and gap findings.
#[derive(Debug)]
struct Census {
    central_entries: usize,
    findings: Findings,
    reuse: Option<ReuseStore>,
    #[cfg(test)]
    gap_reads: usize,
    #[cfg(test)]
    zstd_census_decodes: usize,
}

/// Lengths of the variable part of a central directory record.
struct CentralRecord {
    name_len: u16,
    extra_len: u16,
    comment_len: u16,
    local_offset: u32,
}

impl CentralRecord {
    /// Reads the fixed part of a record, or `None` when the bytes are not one.
    fn read(reader: &mut impl Read) -> Option<Self> {
        let mut header = [0u8; CDFH_FIXED_LEN];
        if reader.read_exact(&mut header).is_err() || header[..4] != CDFH_SIGNATURE {
            return None;
        }
        Some(Self {
            name_len: le16::<28, CDFH_FIXED_LEN>(&header),
            extra_len: le16::<30, CDFH_FIXED_LEN>(&header),
            comment_len: le16::<32, CDFH_FIXED_LEN>(&header),
            local_offset: le32::<42, CDFH_FIXED_LEN>(&header),
        })
    }

    fn variable_len(&self) -> u64 {
        u64::from(self.name_len)
            .saturating_add(u64::from(self.extra_len))
            .saturating_add(u64::from(self.comment_len))
    }
}

impl Census {
    fn run<R: Read + Seek>(
        reader: &mut R,
        map: &DirectoryMap,
        scan: &Scan,
        chunks: ChunkSizes,
    ) -> Result<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        let mut findings = Findings::default();

        let mut walker = BufReader::new(&mut *reader);
        walker.seek(SeekFrom::Start(map.directory_start))?;
        let walk = walk_directory(&mut walker, map, &mut findings)?;
        drop(walker);

        if walk.crate_duplicates() != scan.crate_duplicates {
            return Err(census_disagreement());
        }
        if walk.uncounted > 0 {
            findings.push_with(Slot::Uncounted, || {
                ZipInconsistency::UncountedCentralRecords {
                    counted: walk.counted,
                    found: walk.counted.saturating_add(walk.uncounted),
                }
            });
        }

        let mut reuse = reuse_store(chunks, &scan.layouts);
        let mut gaps = GapChecker::new(
            reader,
            map,
            &scan.layouts,
            &walk,
            file_len,
            chunks,
            reuse.as_mut(),
        );
        gaps.run(&mut findings)?;
        #[cfg(test)]
        let (reads, zstd_decodes) = (gaps.reads, gaps.zstd_decodes);
        drop(gaps);
        if let Some(store) = reuse.as_mut() {
            store.seal();
        }

        find_ignored_end_records(reader, file_len, map, &mut findings)?;

        Ok(Self {
            central_entries: walk.counted.saturating_add(walk.uncounted),
            findings,
            reuse,
            #[cfg(test)]
            gap_reads: reads,
            #[cfg(test)]
            zstd_census_decodes: zstd_decodes,
        })
    }
}

/// Outcome of walking the raw central directory.
struct Walk {
    /// Records the crate parsed, mapped or shadowed by a later duplicate.
    counted: usize,
    shadowed: usize,
    /// Local header offsets of the shadowed records, already reported as
    /// duplicates and so not hidden.
    shadowed_headers: HashSet<u64>,
    /// Well-formed records past the last one the crate parsed.
    uncounted: usize,
}

impl Walk {
    const fn crate_duplicates(&self) -> bool {
        self.shadowed > 0
    }
}

/// Walks every record from the directory start through the last mapped one,
/// then keeps going while the next bytes are another record.
///
/// Records the crate maps are skipped; any other record up to the last mapped
/// one was collapsed into a later record with the same name.
fn walk_directory<R: Read + Seek>(
    reader: &mut BufReader<&mut R>,
    map: &DirectoryMap,
    findings: &mut Findings,
) -> Result<Walk> {
    let mapped: HashSet<u64> = map.central_starts.iter().copied().collect();
    if mapped.len() != map.central_starts.len() {
        return Err(census_disagreement());
    }
    let last_mapped = map.central_starts.iter().copied().max();

    let mut position = map.directory_start;
    let mut walk = Walk {
        counted: 0,
        shadowed: 0,
        shadowed_headers: HashSet::new(),
        uncounted: 0,
    };
    let mut visited = 0usize;

    while last_mapped.is_some_and(|last| position <= last) {
        let record = CentralRecord::read(reader).ok_or_else(census_disagreement)?;
        if mapped.contains(&position) {
            visited = visited.saturating_add(1);
            skip(reader, record.variable_len())?;
        } else {
            let ordinal = CentralRecordOrdinal::new(walk.counted);
            let mut name = vec![0u8; usize::from(record.name_len)];
            reader.read_exact(&mut name)?;
            findings.push_with(Slot::Duplicate, || ZipInconsistency::DuplicateName {
                record: ordinal,
                name: crate::bytes_text(&name),
            });
            walk.shadowed = walk.shadowed.saturating_add(1);
            walk.shadowed_headers
                .insert(u64::from(record.local_offset).saturating_add(map.archive_offset));
            skip(
                reader,
                u64::from(record.extra_len).saturating_add(u64::from(record.comment_len)),
            )?;
        }
        walk.counted = walk.counted.saturating_add(1);
        position = position
            .checked_add((CDFH_FIXED_LEN as u64).saturating_add(record.variable_len()))
            .ok_or_else(census_disagreement)?;
    }
    if visited != mapped.len() {
        return Err(census_disagreement());
    }

    while let Some(record) = CentralRecord::read(reader) {
        skip(reader, record.variable_len())?;
        walk.uncounted = walk.uncounted.saturating_add(1);
    }
    Ok(walk)
}

fn skip<R: Read + Seek>(reader: &mut BufReader<&mut R>, len: u64) -> std::io::Result<()> {
    let len =
        i64::try_from(len).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    reader.seek_relative(len)
}

/// Bytes read per request while searching a gap.
const GAP_CHUNK: usize = 64 * 1024;

/// Bytes read per request while searching the prefix; larger than the longest
/// local header so a hit that starts in the first half is complete.
const PREFIX_CHUNK: usize = 128 * 1024;

/// Most bytes a prefix judgement reads behind a signature: the fixed header and
/// the longest name.
const PREFIX_LOOKAHEAD: usize = LFH_FIXED_LEN + u16::MAX as usize;

/// Chunk sizes of the two searches, and the output the census may decode.
#[derive(Debug, Clone, Copy)]
struct ChunkSizes {
    gap: usize,
    prefix: usize,
    decode: u64,
    recheck: u64,
    stream_checks: StreamChecks,
    /// The zstd window limit the census may decode under.
    census_window: ZstdWindowLog,
    /// Whether the census decodes zstd streams, fixed from the windows the
    /// archive declares and `census_window` once they are known.
    zstd_census: CensusZstd,
    /// Whether the census keeps the output it decodes of deflate entries.
    reuse: ReusePlan,
}

/// Whether the census decodes the zstd entries of an archive.
///
/// libzstd allocates the window a frame declares before decoding, so the
/// census decodes a zstd stream only when the window limit it runs under
/// admits every window the archive declares. Otherwise the operations refuse
/// the archive anyway and decoding would only spend the memory the limit was
/// meant to protect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CensusZstd {
    Decode,
    Skip,
}

impl CensusZstd {
    const fn of(windows: ZstdWindows, limit: ZstdWindowLog) -> Self {
        match windows {
            ZstdWindows::NoZstdEntries => Self::Decode,
            ZstdWindows::Largest(window) if limit.admits(window) => Self::Decode,
            ZstdWindows::Largest(_) | ZstdWindows::OverBudget => Self::Skip,
        }
    }
}

impl ChunkSizes {
    const PRODUCTION: Self = Self {
        gap: GAP_CHUNK,
        prefix: PREFIX_CHUNK,
        decode: CENSUS_DECODE_BUDGET,
        recheck: CENSUS_DECODE_BUDGET,
        stream_checks: StreamChecks::Run,
        census_window: ZstdWindowLog::LIBZSTD_DEFAULT,
        zstd_census: CensusZstd::Decode,
        reuse: ReusePlan::OFF,
    };
}

/// Highest "version needed to extract" a producer writes today.
const MAX_VERSION_NEEDED: u16 = 63;

/// General purpose flag bits the specification leaves unused or reserved.
const RESERVED_FLAG_BITS: u16 = 0xD780;

const DATA_DESCRIPTOR_FLAG: u16 = 0x0008;

/// Bytes read past the declared end of an entry, so that a record signature
/// that starts inside the declared range and ends past it is found.
const STRADDLE_LOOKAHEAD: u64 = 3;

/// Output the census decodes per archive to find where deflate streams end; the
/// integrity pass, which has a budget of its own, covers what exceeds it.
const CENSUS_DECODE_BUDGET: u64 = 256 * 1024 * 1024;

const _: () = assert!(crate::config::ReuseLimit::MAX_BYTES == CENSUS_DECODE_BUDGET);

/// Compression methods assigned to a format the ecosystem uses.
const KNOWN_METHODS: [u16; 9] = [0, 8, 9, 12, 14, 93, 95, 98, 99];

impl<R: Read + Seek> ChunkSource for GapChecker<'_, R> {
    fn read_chunk(&mut self, position: u64, buf: &mut [u8]) -> Result<usize> {
        self.read_at(position, buf)?;
        Ok(buf.len())
    }
}

/// Looks for local headers and central directory records in the gaps between
/// entries.
///
/// A streaming reader walks the file from its start and resynchronises on the
/// next local header signature it finds, so unmapped headers matter wherever
/// they sit between the entries the central directory maps. It also stops
/// listing at a central directory signature, so one before an entry hides that
/// entry; the signature alone is the finding, since the reader reads no field
/// of the record. Archives without gaps cost no gap read, except that a data
/// descriptor wider than the shortest one is resolved with up to three reads;
/// the type check reads each entry's local header and central record apart
/// from that, in directory order.
///
/// The search is bounded whatever the gaps hold: bytes are read in large
/// chunks and every signature hit is judged from the chunk, state is a single
/// offset, and the search stops at the first hit beyond the retention limit of
/// either kind of finding, which also ends the search for the other kind.
struct GapChecker<'a, R> {
    reader: &'a mut R,
    map: &'a DirectoryMap,
    layouts: &'a [EntryLayout],
    known_headers: HashSet<u64>,
    search_gaps: bool,
    file_len: u64,
    chunks: ChunkSizes,
    /// Signature hits below this offset were already judged.
    next_unjudged: u64,
    exhausted: bool,
    /// Output bytes the census may still decode to find the end of deflate
    /// streams.
    decode_budget: u64,
    /// Per-archive output the census may decode to check again entries whose
    /// bytes spell a record signature after the budget is spent.
    recheck_budget: u64,
    /// Where the output of deflate decodes is kept for extraction.
    reuse: Option<&'a mut ReuseStore>,
    /// Reads of the gap search, for the tests that bound them.
    #[cfg(test)]
    reads: usize,
    /// Zstd streams decoded, for the tests that bound the census.
    #[cfg(test)]
    zstd_decodes: usize,
}

impl<'a, R: Read + Seek> GapChecker<'a, R> {
    /// With duplicate names the gaps are not searched, only the position right
    /// after each entry is looked at, since the shadowed records' own extents
    /// are not known.
    fn new(
        reader: &'a mut R,
        map: &'a DirectoryMap,
        layouts: &'a [EntryLayout],
        walk: &Walk,
        file_len: u64,
        chunks: ChunkSizes,
        reuse: Option<&'a mut ReuseStore>,
    ) -> Self {
        Self {
            reader,
            map,
            layouts,
            known_headers: layouts
                .iter()
                .map(|l| l.header_start)
                .chain(walk.shadowed_headers.iter().copied())
                .collect(),
            search_gaps: !walk.crate_duplicates(),
            file_len,
            chunks,
            next_unjudged: 0,
            exhausted: false,
            decode_budget: chunks.decode,
            recheck_budget: chunks.recheck,
            reuse,
            #[cfg(test)]
            reads: 0,
            #[cfg(test)]
            zstd_decodes: 0,
        }
    }

    /// A position that needs no read: a header some record accounts for, or
    /// the directory.
    fn is_known(&self, position: u64) -> bool {
        position == self.map.directory_start || self.known_headers.contains(&position)
    }

    fn run(&mut self, findings: &mut Findings) -> Result<()> {
        let mut order = self.layouts.to_vec();
        order.sort_unstable_by_key(|l| l.header_start);
        self.check_extra_fields(&order, findings)?;
        let prefix_end = if self.map.archive_offset > 0 {
            self.map.archive_offset
        } else {
            order
                .first()
                .map_or(self.map.directory_start, |l| l.header_start)
        };
        let prefix_followed = if order.is_empty() {
            Followed::ByDirectory
        } else {
            Followed::ByEntry
        };
        self.scan_prefix(prefix_end, prefix_followed, findings)?;

        let mut starts: Vec<u64> = order.iter().map(|l| l.header_start).collect();
        starts.push(self.map.directory_start);
        starts.dedup();

        let mut cursor = prefix_end;
        for layout in &order {
            if self.exhausted {
                return Ok(());
            }
            self.gap(
                cursor,
                layout.header_start,
                Followed::ByEntry,
                HiddenRegion::Gap,
                findings,
            )?;
            if layout.end > self.map.directory_start {
                continue;
            }
            cursor = cursor.max(layout.end);
            if let Some(exit) = layout.descriptor {
                let next = starts
                    .get(starts.partition_point(|&s| s <= layout.header_start))
                    .copied()
                    .unwrap_or(self.map.directory_start);
                match (exit, self.chunks.stream_checks) {
                    (_, StreamChecks::Skip) => {}
                    (DescriptorExit::Scan, StreamChecks::Run) => {
                        self.check_scanned_resume(layout, findings)?;
                    }
                    (DescriptorExit::Inflate, StreamChecks::Run) => {
                        self.check_inflated_resume(layout, findings)?;
                    }
                    (DescriptorExit::Either, StreamChecks::Run) => {
                        self.check_scanned_resume(layout, findings)?;
                        self.check_inflated_resume(layout, findings)?;
                    }
                }
                self.check_descriptor(layout, exit, next, findings)?;
            } else if layout.compressed > 0 && self.chunks.stream_checks == StreamChecks::Run {
                self.check_inflated_resume(layout, findings)?;
            }
        }
        // Readers up to `zip` 9.0.5 take the first central record at or after
        // the end record's directory offset, so one in the bytes from there to
        // the directory the crate uses can replace it.
        let decoy_start = cursor.max(
            self.map
                .directory_start
                .saturating_sub(self.map.archive_offset),
        );
        self.gap(
            cursor,
            decoy_start,
            Followed::ByDirectory,
            HiddenRegion::Gap,
            findings,
        )?;
        self.gap(
            decoy_start,
            self.map.directory_start,
            Followed::ByEntry,
            HiddenRegion::Gap,
            findings,
        )
    }

    /// Searches `[0, end)`, the bytes before the first entry, for local
    /// headers, and, when the file starts with `PK`, for central directory
    /// signatures.
    ///
    /// A stub never starts with a local header or any other `PK` marker (a
    /// streaming reader skips a leading one to the next header), so when the
    /// file starts with `PK`, or a header sits at offset 0, the headers are
    /// judged like those in a gap. Otherwise, past offset 0, a hit counts only
    /// if the header looks like a producer wrote it and its whole entry
    /// fits in the prefix, since stubs embed the signature as code. Hits
    /// whose name is cut off by the end of a chunk are re-read from the
    /// hit, so each judgment sees the full name and every read advances the
    /// scan.
    fn scan_prefix(&mut self, end: u64, followed: Followed, findings: &mut Findings) -> Result<()> {
        if end == 0 {
            return Ok(());
        }
        if end < LFH_FIXED_LEN as u64 {
            self.probe(0, HiddenRegion::Prefix, findings)?;
        }
        if self.exhausted {
            return Ok(());
        }
        let mut start = [0u8; 2];
        let lenient = end >= 4 && {
            self.read_uncounted(0, &mut start)?;
            start == *b"PK"
        };
        let plan = ChunkPlan {
            range: 0..end,
            chunk: self.chunks.prefix,
            signature_len: 4,
            max_lookahead: PREFIX_LOOKAHEAD,
        };
        search_chunks(self, &plan, find_signature, |this, hit| {
            let found = hit.offset;
            let flow = match hit.kind {
                Signature::Stray(stray) => {
                    if lenient {
                        this.stray_record(found, followed, stray, findings);
                    }
                    Flow::Next
                }
                Signature::LocalHeader if lenient || found == 0 => {
                    match hit.bytes.first_chunk::<LFH_FIXED_LEN>() {
                        Some(header) => {
                            this.judge(found, header, HiddenRegion::Prefix, findings);
                            Flow::Next
                        }
                        None if hit.end == ChunkEnd::Last => Flow::Next,
                        None => Flow::NeedMore,
                    }
                }
                Signature::LocalHeader => {
                    let candidate = u16_at(hit.bytes, 26)
                        .map(usize::from)
                        .and_then(|n| LFH_FIXED_LEN.checked_add(n))
                        .and_then(|len| hit.bytes.get(..len));
                    let Some(candidate) = candidate else {
                        return Ok(if hit.end == ChunkEnd::Last {
                            Flow::Next
                        } else {
                            Flow::NeedMore
                        });
                    };
                    if is_plausible_prefix_header(candidate, end.checked_sub(found))
                        && !findings.try_push(Slot::Hidden, || {
                            ZipInconsistency::HiddenLocalHeader {
                                offset: found,
                                region: HiddenRegion::Prefix,
                            }
                        })
                    {
                        this.exhausted = true;
                        return Ok(Flow::Stop);
                    }
                    Flow::Next
                }
            };
            Ok(match flow {
                Flow::Next if this.exhausted => Flow::Finish,
                flow => flow,
            })
        })
    }

    /// Searches `[from, to)` for local headers, reported as hidden in
    /// `region`, and, unless the directory follows, central directory
    /// signatures.
    fn gap(
        &mut self,
        from: u64,
        to: u64,
        followed: Followed,
        region: HiddenRegion,
        findings: &mut Findings,
    ) -> Result<()> {
        if self.exhausted || from >= to || self.is_known(from) {
            return Ok(());
        }
        if !self.search_gaps {
            return self.probe(from, region, findings);
        }
        let plan = ChunkPlan {
            range: from..to,
            chunk: self.chunks.gap,
            signature_len: 4,
            max_lookahead: LFH_FIXED_LEN,
        };
        search_chunks(self, &plan, find_signature, |this, hit| {
            match hit.kind {
                Signature::Stray(stray) => this.stray_record(hit.offset, followed, stray, findings),
                Signature::LocalHeader => match hit.bytes.first_chunk::<LFH_FIXED_LEN>() {
                    Some(header) => this.judge(hit.offset, header, region, findings),
                    None if hit.end == ChunkEnd::Last => {
                        this.probe(hit.offset, region, findings)?;
                    }
                    None => return Ok(Flow::NeedMore),
                },
            }
            Ok(if this.exhausted {
                Flow::Stop
            } else {
                Flow::Next
            })
        })
    }

    /// Checks where a streaming reader resumes after a descriptor entry and
    /// reports the entry when that is past the next header.
    ///
    /// The bytes from the end of the data to the next header are searched with
    /// the other gaps, so a signature inside the descriptor itself is found
    /// there. With duplicate names the gaps are not searched, so the positions
    /// where the next header can start behind each descriptor width are probed
    /// instead.
    fn check_descriptor(
        &mut self,
        layout: &EntryLayout,
        exit: DescriptorExit,
        next: u64,
        findings: &mut Findings,
    ) -> Result<()> {
        if !self.search_gaps {
            for width in DescriptorWidth::ALL {
                self.probe(
                    layout.end.saturating_add(width.bytes()),
                    HiddenRegion::Gap,
                    findings,
                )?;
            }
        }
        let local = self.local_facts(layout.header_start)?;
        let mut at_end = [0u8; DESCRIPTOR_LOOKAHEAD];
        let available = self.file_len.saturating_sub(layout.end);
        let len = usize::try_from(available).map_or(at_end.len(), |n| n.min(at_end.len()));
        let window = at_end.get_mut(..len).ok_or_else(invalid_data)?;
        self.read_at(layout.end, window)?;
        let resume = streaming_resume(layout, exit, local, window);
        if resume.position(layout.end).is_none_or(|p| p > next) {
            findings.push_with(Slot::DescriptorOverrun, || {
                ZipInconsistency::DescriptorOverrun {
                    entry: layout.entry,
                    offset: layout.end,
                }
            });
        }
        Ok(())
    }

    /// Searches the declared range of a descriptor entry whose end a streaming
    /// reader finds by scanning, from its first descriptor signature on, as a
    /// gap.
    ///
    /// A streaming reader that does not decode such data (stored, or bzip2 and
    /// zstd for readers that scan them) ends the entry at the first
    /// descriptor signature in it (some of its modes whatever the descriptor
    /// states, which is why no later signature is waited for), which can lie
    /// before the declared end the central directory gives, and reads on from
    /// there like from any gap. The signature scan is bounded by the entry's
    /// declared size, which the archive-wide budget caps, keeps one chunk in
    /// memory and is not counted in `reads`; the gap search that follows is.
    fn check_scanned_resume(
        &mut self,
        layout: &EntryLayout,
        findings: &mut Findings,
    ) -> Result<()> {
        if layout.compressed < DATA_DESCRIPTOR_SIGNATURE.len() as u64 {
            return Ok(());
        }
        self.reader.seek(SeekFrom::Start(layout.data_start))?;
        let mut data = Read::take(&mut *self.reader, layout.compressed);
        let found = scan(
            &mut data,
            layout.compressed,
            DATA_DESCRIPTOR_SIGNATURE,
            judge_first_signature,
        )?;
        let Some(at) = found else {
            return Ok(());
        };
        self.search_behind(
            layout.data_start.saturating_add(at),
            layout.end,
            HiddenRegion::DescriptorTail,
            findings,
        )
    }

    /// Searches from the position where a streaming reader leaves an entry's
    /// data for local headers and record signatures, as a gap.
    ///
    /// With duplicate names the gaps are not searched, so the positions where
    /// the next header can start behind each descriptor width are probed
    /// instead.
    fn search_behind(
        &mut self,
        from: u64,
        to: u64,
        region: HiddenRegion,
        findings: &mut Findings,
    ) -> Result<()> {
        if !self.search_gaps {
            for width in DescriptorWidth::ALL {
                self.probe(from.saturating_add(width.bytes()), region, findings)?;
            }
        }
        self.gap(from, to, Followed::ByEntry, region, findings)
    }

    /// Checks the declared range of a compressed entry against where its
    /// stream ends.
    ///
    /// A bzip2 or zstd descriptor entry (`DescriptorExit::Either`) is never
    /// decoded up front: a record behind its stream end is plain file bytes
    /// inside the declared range, so the search for a record signature finds
    /// it, and only a hit pays for the decode (from the recheck allowance,
    /// failing closed when that is spent). An honest entry costs one read.
    ///
    /// A streaming reader ends such an entry where its stream ends, whether
    /// or not a descriptor follows, so the bytes from there to the declared
    /// end are read as records, and a stream that does not end inside the
    /// declared range, or decodes to more than the declared size, ends the
    /// entry somewhere else. An entry that states its sizes is decoded
    /// whatever size it states, since a reader that ends it at its stream end
    /// does too; extraction enforces the stated size on its own. The decode is
    /// paid from a budget per archive. An entry the budget does not cover is
    /// searched for a record by the rules of the gap search; a hit is checked
    /// again by decoding the entry up to its declared size from a second
    /// allowance, since compressed data can spell a signature by chance. It
    /// is refused when the stream runs past that size, cannot be decoded
    /// within that allowance, or leaves a record behind its end.
    fn check_inflated_resume(
        &mut self,
        layout: &EntryLayout,
        findings: &mut Findings,
    ) -> Result<()> {
        let Some(method) = layout.stream else {
            return Ok(());
        };
        let zstd = matches!(method, Compressed::Zstd);
        if zstd && self.chunks.zstd_census == CensusZstd::Skip {
            return Ok(());
        }
        let region = if layout.descriptor.is_some() {
            HiddenRegion::DescriptorTail
        } else {
            HiddenRegion::StreamTail
        };
        let decoded_up_to = if layout.descriptor.is_some() {
            layout.size
        } else {
            u64::MAX
        };
        let first = if layout.descriptor == Some(DescriptorExit::Either) {
            StreamEnd::OverBudget
        } else {
            #[cfg(test)]
            {
                self.zstd_decodes += usize::from(zstd);
            }
            let capture = self
                .reuse
                .as_deref_mut()
                .and_then(|store| retain_key(layout).and_then(|key| store.capture(key)));
            stream_end(
                &mut *self.reader,
                method,
                layout.data_start,
                layout.compressed,
                decoded_up_to,
                &mut self.decode_budget,
                capture,
            )?
        };
        let undecided = match first {
            StreamEnd::At(end) => return self.search_slack(layout, end, region, findings),
            StreamEnd::Undecided => Some(ZipStreamUndecided::Rejected),
            StreamEnd::OverBudget => {
                if holds_reader_record(&mut *self.reader, layout.data_start, layout.compressed)? {
                    #[cfg(test)]
                    {
                        self.zstd_decodes += usize::from(zstd);
                    }
                    match stream_end(
                        &mut *self.reader,
                        method,
                        layout.data_start,
                        layout.compressed,
                        layout.size,
                        &mut self.recheck_budget,
                        None,
                    )? {
                        StreamEnd::At(end) => {
                            return self.search_slack(layout, end, region, findings);
                        }
                        StreamEnd::Undecided => Some(ZipStreamUndecided::Rejected),
                        StreamEnd::OverBudget => Some(ZipStreamUndecided::BudgetExhausted),
                    }
                } else {
                    None
                }
            }
        };
        let Some(reason) = undecided else {
            return Ok(());
        };
        if layout.descriptor.is_some() {
            findings.push_with(Slot::DescriptorOverrun, || {
                ZipInconsistency::DescriptorOverrun {
                    entry: layout.entry,
                    offset: layout.end,
                }
            });
        } else {
            findings.push_with(Slot::StreamEnd, || ZipInconsistency::StreamEndUnknown {
                entry: layout.entry,
                offset: layout.end,
                reason,
            });
        }
        Ok(())
    }

    /// Searches the bytes between the end of an entry's stream and its
    /// declared end, when the stream ends before it.
    fn search_slack(
        &mut self,
        layout: &EntryLayout,
        stream_end: u64,
        region: HiddenRegion,
        findings: &mut Findings,
    ) -> Result<()> {
        if stream_end >= layout.end {
            return Ok(());
        }
        self.search_behind(
            stream_end,
            layout.end.saturating_add(STRADDLE_LOOKAHEAD),
            region,
            findings,
        )
    }

    /// Judges the bytes at one position as a possible local header.
    fn probe(
        &mut self,
        position: u64,
        region: HiddenRegion,
        findings: &mut Findings,
    ) -> Result<()> {
        if self.is_known(position) || position < self.next_unjudged {
            return Ok(());
        }
        let mut header = [0u8; LFH_FIXED_LEN];
        if position.saturating_add(LFH_FIXED_LEN as u64) > self.file_len {
            return Ok(());
        }
        self.read_at(position, &mut header)?;
        if header[..4] == LFH_SIGNATURE {
            self.judge(position, &header, region, findings);
        }
        Ok(())
    }

    /// Reports a central directory or end record signature that a streaming
    /// reader would stop at before an entry.
    ///
    /// The signature alone is the finding: such a reader reads no field of
    /// the record, so name, version and offsets are not judged.
    fn stray_record(
        &mut self,
        position: u64,
        followed: Followed,
        kind: StrayKind,
        findings: &mut Findings,
    ) {
        if followed == Followed::ByDirectory || position < self.next_unjudged {
            return;
        }
        self.next_unjudged = position.saturating_add(1);
        if !findings.try_push(kind.slot(), || kind.finding(position)) {
            self.exhausted = true;
        }
    }

    /// Reports a signature hit as a hidden header when the header it starts
    /// has a name and fits before the directory.
    fn judge(
        &mut self,
        position: u64,
        header: &[u8; LFH_FIXED_LEN],
        region: HiddenRegion,
        findings: &mut Findings,
    ) {
        if position < self.next_unjudged || self.is_known(position) {
            return;
        }
        self.next_unjudged = position.saturating_add(1);
        // In a gap, a header whose fixed part reaches into the directory reads
        // the directory's bytes: the tail of a descriptor whose size field
        // spells the signature looks like one. A name running past the
        // directory is still a header, and so is any header inside an entry's
        // declared range.
        let fits = region != HiddenRegion::Gap
            || position
                .checked_add(LFH_FIXED_LEN as u64)
                .is_none_or(|end| end <= self.map.directory_start);
        if is_reachable_header(header)
            && fits
            && !findings.try_push(Slot::Hidden, || ZipInconsistency::HiddenLocalHeader {
                offset: position,
                region,
            })
        {
            self.exhausted = true;
        }
    }

    fn read_at(&mut self, position: u64, buf: &mut [u8]) -> Result<()> {
        #[cfg(test)]
        {
            self.reads += 1;
        }
        self.read_uncounted(position, buf)
    }

    fn read_uncounted(&mut self, position: u64, buf: &mut [u8]) -> Result<()> {
        self.reader.seek(SeekFrom::Start(position))?;
        self.reader.read_exact(buf)?;
        Ok(())
    }

    /// Checks what only the extra blocks of each entry's two headers show: a
    /// Unicode Path field of an unknown version, and the type the `xl` fields
    /// give.
    ///
    /// Runs apart from the gap search, so a full retention limit there does
    /// not hide these findings. Central records are read first and in
    /// directory order, then local headers in file order, once per distinct
    /// header, so that the reads stay sequential and bounded. They are not
    /// counted in `reads`, which measures the gap search.
    fn check_extra_fields(&mut self, order: &[EntryLayout], findings: &mut Findings) -> Result<()> {
        let central = self.central_extras()?;
        let mut examined: Option<(u64, Option<LocalExtra>)> = None;
        for layout in order {
            if examined
                .as_ref()
                .is_none_or(|(at, _)| *at != layout.header_start)
            {
                examined = Some((
                    layout.header_start,
                    self.read_local_extra(layout.header_start)?,
                ));
            }
            let local = examined.as_mut().and_then(|(_, local)| local.as_mut());
            let central = central.get(layout.entry.get()).copied().unwrap_or_default();
            if central.unknown_upath_version
                || local.as_ref().is_some_and(|l| l.unknown_upath_version)
            {
                self.report_upath_version(layout, findings)?;
            }
            if let Some(local) = local {
                self.check_xl_type(
                    layout,
                    local,
                    central.xl.unwrap_or(XlScan::ABSENT),
                    findings,
                )?;
            }
        }
        Ok(())
    }

    /// Records the entry under its central name as written, not under the name
    /// the refused field would give it.
    fn report_upath_version(
        &mut self,
        layout: &EntryLayout,
        findings: &mut Findings,
    ) -> Result<()> {
        let start = *self
            .map
            .central_starts
            .get(layout.entry.get())
            .ok_or_else(invalid_data)?;
        let Some(header) =
            self.read_header::<CDFH_FIXED_LEN>(start, CDFH_LENGTHS, Reads::Uncounted)?
        else {
            return Err(census_disagreement());
        };
        let mut name = vec![0u8; header.name_len];
        self.read_uncounted(header.name_start, &mut name)?;
        findings.push_with(Slot::Mismatch, || {
            HeaderFault::Mismatch(ZipHeaderField::UnicodePathVersion)
                .finding(layout.entry, crate::bytes_text(&name))
        });
        Ok(())
    }

    /// Reads the extra block of every central record, by entry index.
    fn central_extras(&mut self) -> Result<Vec<CentralExtra>> {
        let mut order: Vec<(usize, u64)> = self
            .map
            .central_starts
            .iter()
            .copied()
            .enumerate()
            .collect();
        order.sort_unstable_by_key(|&(_, start)| start);
        let mut extras = vec![CentralExtra::default(); order.len()];
        for (index, start) in order {
            let header =
                self.read_header::<CDFH_FIXED_LEN>(start, CDFH_LENGTHS, Reads::Uncounted)?;
            *extras.get_mut(index).ok_or_else(invalid_data)? =
                header.map_or_else(CentralExtra::default, |h| CentralExtra {
                    xl: XlScan::parse(h.host(), &h.extra),
                    unknown_upath_version: has_unknown_upath_version(&h.extra),
                });
        }
        Ok(extras)
    }

    /// Reads the local header at `header_start` for its extra block, or `None`
    /// when it cannot be read.
    fn read_local_extra(&mut self, header_start: u64) -> Result<Option<LocalExtra>> {
        let header =
            self.read_header::<LFH_FIXED_LEN>(header_start, LFH_LENGTHS, Reads::Uncounted)?;
        Ok(header.map(|h| LocalExtra {
            scan: XlScan::parse(h.host(), &h.extra),
            unknown_upath_version: has_unknown_upath_version(&h.extra),
            name_start: h.name_start,
            name_len: h.name_len,
            name: None,
            extra: h.extra,
        }))
    }

    /// Compares the type the reader derives from the `xl` fields of one entry
    /// with the type its central attributes give.
    ///
    /// A central scan the reader cannot use counts as having no `xl` field: a
    /// streaming reader never reads the record.
    fn check_xl_type(
        &mut self,
        layout: &EntryLayout,
        local: &mut LocalExtra,
        central_scan: XlScan,
        findings: &mut Findings,
    ) -> Result<()> {
        // A local header the reader rejects is not compared.
        let Some(scan) = local.scan else {
            return Ok(());
        };
        if scan.file_type.is_none() && central_scan.file_type.is_none() {
            return Ok(());
        }
        if local.name.is_none() {
            let mut name = vec![0u8; local.name_len];
            self.read_uncounted(local.name_start, &mut name)?;
            local.name = Some(name);
        }
        let name = local.name.as_deref().unwrap_or_default();
        let derived = reader_kind(scan, central_scan, name, &local.extra);
        if derived.is_some_and(|kind| kind != layout.kind) {
            findings.push_with(Slot::XlType, || ZipInconsistency::XlTypeDivergence {
                entry: layout.entry,
                offset: layout.header_start,
            });
        }
        Ok(())
    }

    /// Reads the fixed part and the extra block of the header at `start`, or
    /// `None` when it does not fit in the file. The extra block is left empty
    /// when it is too short to hold a field.
    fn read_header<const FIXED: usize>(
        &mut self,
        start: u64,
        lengths: LengthFields,
        reads: Reads,
    ) -> Result<Option<RawHeader<FIXED>>> {
        if start.saturating_add(FIXED as u64) > self.file_len {
            return Ok(None);
        }
        let mut fixed = [0u8; FIXED];
        self.read_header_bytes(start, &mut fixed, reads)?;
        let (Some(name_len), Some(extra_len)) = (
            u16_at(&fixed, lengths.name).map(usize::from),
            u16_at(&fixed, lengths.extra).map(usize::from),
        ) else {
            return Ok(None);
        };
        let name_start = start.saturating_add(FIXED as u64);
        let extra_start = name_start.saturating_add(name_len as u64);
        if extra_start.saturating_add(extra_len as u64) > self.file_len {
            return Ok(None);
        }
        let mut extra = Vec::new();
        if extra_len >= 4 {
            extra.resize(extra_len, 0);
            self.read_header_bytes(extra_start, &mut extra, reads)?;
        }
        Ok(Some(RawHeader {
            fixed,
            name_start,
            name_len,
            extra,
        }))
    }

    fn read_header_bytes(&mut self, position: u64, buf: &mut [u8], reads: Reads) -> Result<()> {
        match reads {
            Reads::Counted => self.read_at(position, buf),
            Reads::Uncounted => self.read_uncounted(position, buf),
        }
    }

    /// What the local header at `header_start` tells a streaming reader about
    /// the entry's descriptor.
    fn local_facts(&mut self, header_start: u64) -> Result<LocalFacts> {
        let header =
            self.read_header::<LFH_FIXED_LEN>(header_start, LFH_LENGTHS, Reads::Counted)?;
        Ok(header.map_or_else(LocalFacts::default, |h| {
            LocalFacts::parse(&h.fixed, &h.extra)
        }))
    }
}

/// Where a header's name and extra field lengths sit in its fixed part.
#[derive(Debug, Clone, Copy)]
struct LengthFields {
    name: usize,
    extra: usize,
}

const LFH_LENGTHS: LengthFields = LengthFields {
    name: 26,
    extra: 28,
};
const CDFH_LENGTHS: LengthFields = LengthFields {
    name: 28,
    extra: 30,
};

/// Both headers carry the host system in the high byte of the version field
/// that follows the signature.
const HEADER_HOST_AT: usize = 5;

/// Whether a header read counts towards the gap search's read budget.
#[derive(Debug, Clone, Copy)]
enum Reads {
    Counted,
    Uncounted,
}

/// What a central record's extra block says.
#[derive(Debug, Clone, Copy, Default)]
struct CentralExtra {
    /// `None` when a reader would reject the record.
    xl: Option<XlScan>,
    unknown_upath_version: bool,
}

/// What a local header's extra block says, with what is needed to decide the
/// final name. The name is read on first use, so entries that share the header
/// share the read.
struct LocalExtra {
    /// `None` when a reader would reject the header.
    scan: Option<XlScan>,
    unknown_upath_version: bool,
    extra: Vec<u8>,
    name_start: u64,
    name_len: usize,
    name: Option<Vec<u8>>,
}

/// A local header or central record as read from the file.
struct RawHeader<const FIXED: usize> {
    fixed: [u8; FIXED],
    name_start: u64,
    name_len: usize,
    extra: Vec<u8>,
}

impl<const FIXED: usize> RawHeader<FIXED> {
    fn host(&self) -> HostSystem {
        HostSystem::from_byte(self.fixed[HEADER_HOST_AT])
    }
}

/// Whether the bytes at a prefix signature hit read like a local header a ZIP
/// producer wrote, rather than code or data that embeds the signature.
///
/// `candidate` is the fixed header and the name it declares; `room` is the
/// number of prefix bytes from the hit to the archive start, which the
/// header, extra field and (without a data descriptor) data must fit in;
/// `None` when it is not known, which counts as fitting.
fn is_plausible_prefix_header(candidate: &[u8], room: Option<u64>) -> bool {
    let Some(header) = candidate.first_chunk::<LFH_FIXED_LEN>() else {
        return false;
    };
    let name_len = usize::from(le16::<26, LFH_FIXED_LEN>(header));
    let flags = le16::<6, LFH_FIXED_LEN>(header);
    if (name_len == 0 && le16::<28, LFH_FIXED_LEN>(header) == 0)
        || le16::<4, LFH_FIXED_LEN>(header) > MAX_VERSION_NEEDED
        || flags & RESERVED_FLAG_BITS != 0
        || !KNOWN_METHODS.contains(&le16::<8, LFH_FIXED_LEN>(header))
    {
        return false;
    }
    let mut needed = (LFH_FIXED_LEN.saturating_add(name_len) as u64)
        .saturating_add(u64::from(le16::<28, LFH_FIXED_LEN>(header)));
    if flags & DATA_DESCRIPTOR_FLAG == 0 {
        let compressed = le32::<18, LFH_FIXED_LEN>(header);
        if compressed != u32::MAX {
            needed = needed.saturating_add(u64::from(compressed));
        }
    }
    // Last, because it is the only check that costs more than a field read: a
    // header that passed the others has a zero high version byte, so in a run
    // of such headers each name scan ends at the next one.
    room.is_none_or(|room| needed <= room)
        && candidate
            .get(LFH_FIXED_LEN..)
            .and_then(|rest| rest.get(..name_len))
            .is_none_or(|name| !name.contains(&0))
}

/// Reports end records after the one the `zip` crate used.
///
/// The crate tries candidates from the end of the file backwards and keeps
/// the first that yields a readable directory, so every later candidate that
/// could be a record was rejected, while a reader with other checks may take
/// it. The used record is the one whose comment matches and whose directory
/// offset leads to the directory the crate returned (through the ZIP64
/// records when the 32-bit field holds the escape value).
///
/// When no record can be identified as the used one, the archive is
/// ambiguous if it holds more than one candidate, and the last is reported.
fn find_ignored_end_records<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    map: &DirectoryMap,
    findings: &mut Findings,
) -> Result<()> {
    let start = file_len.saturating_sub(EOCD_SEARCH_WINDOW);
    let mut window = vec![0u8; usize::try_from(file_len.min(EOCD_SEARCH_WINDOW)).unwrap_or(0)];
    reader.seek(SeekFrom::Start(start))?;
    reader.read_exact(&mut window)?;

    let mut candidates = Vec::new();
    for at in (0..window.len().saturating_sub(EOCD_FIXED_LEN - 1)).rev() {
        if !window
            .get(at..)
            .is_some_and(|tail| tail.starts_with(&EOCD_SIGNATURE))
        {
            continue;
        }
        let Some(comment_len) = u16_at(&window, at.saturating_add(20)).map(usize::from) else {
            continue;
        };
        let body = at.saturating_add(EOCD_FIXED_LEN);
        let Some(comment) = window.get(body..body.saturating_add(comment_len)) else {
            continue;
        };
        if comment == map.comment && is_used_record(reader, &window, at, file_len, map)? {
            for offset in candidates {
                findings.push_with(Slot::IgnoredEnd, || ZipInconsistency::IgnoredEndRecord {
                    offset,
                });
            }
            return Ok(());
        }
        candidates.push(start.saturating_add(at as u64));
    }
    if let [first, _, ..] = candidates.as_slice() {
        findings.push_with(Slot::IgnoredEnd, || ZipInconsistency::IgnoredEndRecord {
            offset: *first,
        });
    }
    Ok(())
}

/// Whether the end record at `at` in `window` leads to the directory the
/// crate returned.
fn is_used_record<R: Read + Seek>(
    reader: &mut R,
    window: &[u8],
    at: usize,
    file_len: u64,
    map: &DirectoryMap,
) -> Result<bool> {
    let Some(directory) = u32_at(window, at.saturating_add(16)) else {
        return Ok(false);
    };
    if directory != u32::MAX {
        return Ok(u64::from(directory).saturating_add(map.archive_offset) == map.directory_start);
    }
    let Some(locator) = at
        .checked_sub(ZIP64_LOCATOR_LEN)
        .and_then(|from| window.get(from..at))
    else {
        return Ok(false);
    };
    if !locator.starts_with(&ZIP64_LOCATOR_SIGNATURE) {
        return Ok(false);
    }
    let Some(end_record) = u64_at(locator, 8) else {
        return Ok(false);
    };
    for position in [end_record.saturating_add(map.archive_offset), end_record] {
        if position.saturating_add(ZIP64_END_FIXED_LEN as u64) > file_len {
            continue;
        }
        let mut record = [0u8; ZIP64_END_FIXED_LEN];
        reader.seek(SeekFrom::Start(position))?;
        reader.read_exact(&mut record)?;
        if record[..4] != ZIP64_END_SIGNATURE {
            continue;
        }
        let directory = le64::<ZIP64_END_DIRECTORY_AT, ZIP64_END_FIXED_LEN>(&record);
        return Ok(directory.saturating_add(map.archive_offset) == map.directory_start);
    }
    Ok(false)
}

/// An extra field whose declared length runs past its block, which makes a
/// reader drop the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Overrun;

/// The extra fields of a header's extra block, in order, as `(id, body)`.
///
/// Fewer than four trailing bytes end the walk silently, as a reader does. A
/// field whose declared length overruns the block yields [`Overrun`] once and
/// ends the walk; each caller decides what dropping the header means for it.
fn extra_fields(block: &[u8]) -> impl Iterator<Item = std::result::Result<(u16, &[u8]), Overrun>> {
    let mut rest = block;
    std::iter::from_fn(move || {
        let (head, tail) = rest.split_first_chunk::<4>()?;
        let (id, len) = (le16::<0, 4>(head), usize::from(le16::<2, 4>(head)));
        if let Some((body, after)) = tail.split_at_checked(len) {
            rest = after;
            Some(Ok((id, body)))
        } else {
            rest = &[];
            Some(Err(Overrun))
        }
    })
}

/// Whether `block` holds a Unicode Path field.
fn has_unicode_path(block: &[u8]) -> bool {
    extra_fields(block)
        .map_while(std::result::Result::ok)
        .any(|(id, _)| id == UNICODE_PATH_EXTRA_ID)
}

/// Whether `block` holds a Unicode Path field that does not state version 1.
/// The `zip` crate applies such a field's name whatever it states.
fn has_unknown_upath_version(block: &[u8]) -> bool {
    extra_fields(block)
        .map_while(std::result::Result::ok)
        .any(|(id, body)| {
            id == UNICODE_PATH_EXTRA_ID && body.first() != Some(&UNICODE_PATH_VERSION)
        })
}

/// A record that stops a streaming reader when it sits between entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StrayKind {
    Central,
    End(EndRecordKind),
}

impl StrayKind {
    const fn slot(self) -> Slot {
        match self {
            Self::Central => Slot::StrayCentral,
            Self::End(_) => Slot::StrayEnd,
        }
    }

    const fn finding(self, offset: u64) -> ZipInconsistency {
        match self {
            Self::Central => ZipInconsistency::StrayCentralRecord { offset },
            Self::End(kind) => ZipInconsistency::StrayEndRecord { offset, kind },
        }
    }
}

/// A record kind the gap and prefix searches look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signature {
    LocalHeader,
    Stray(StrayKind),
}

/// Offset and kind of the first local header or stopping record signature in
/// `bytes`.
///
/// Of the end-related signatures only the two end records stop a streaming
/// reader; the ZIP64 locator and the data descriptor signature do not.
pub(super) fn find_signature(bytes: &[u8]) -> Option<(usize, Signature)> {
    bytes
        .array_windows::<4>()
        .enumerate()
        .find_map(|(index, w)| {
            let kind = if *w == LFH_SIGNATURE {
                Signature::LocalHeader
            } else if *w == CDFH_SIGNATURE {
                Signature::Stray(StrayKind::Central)
            } else if *w == EOCD_SIGNATURE {
                Signature::Stray(StrayKind::End(EndRecordKind::Classic))
            } else if *w == ZIP64_END_SIGNATURE {
                Signature::Stray(StrayKind::End(EndRecordKind::Zip64))
            } else {
                return None;
            };
            Some((index, kind))
        })
}

/// What follows a searched region, which decides whether a central record in
/// it hides anything: a streaming reader stops at the record and so never
/// reaches an entry behind it, but the directory behind the last entry holds
/// nothing to hide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Followed {
    ByEntry,
    ByDirectory,
}

mod resume;
mod xl_type;

#[cfg(test)]
mod chunk_boundaries;
#[cfg(test)]
mod tests;
