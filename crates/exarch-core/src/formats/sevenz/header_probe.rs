//! Reads what a 7z header declares, without parsing it.
//!
//! sevenz-rust2 holds the header coder's dictionary and the decoded header to
//! one limit, so a limit low enough to bound the entry table would refuse the
//! 8 MiB and larger header dictionaries some writers use for tiny archives.
//! The sizes that bound the table (the plain header, or the declared output of
//! the coder chain that decodes an encoded header) sit at fixed places, so they
//! are read here and checked against their own cap. The number of entries the
//! header declares is read here too, by walking the header up to its files
//! info (decoding an encoded header through the same coder chain sevenz-rust2
//! builds, for the methods copy, LZMA and LZMA2), so that it can be bounded
//! before sevenz-rust2 builds the entry table. A header whose count cannot be
//! read is reported as such and the caller bounds it more tightly. The probe
//! only tightens: the header is still parsed, and checked, by sevenz-rust2.

use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;

use lzma_rust2::Lzma2Reader;
use lzma_rust2::LzmaReader;
use lzma_rust2::lzma_get_memory_usage_by_props;
use lzma_rust2::lzma2_get_memory_usage;

use super::admit;
use super::prefetched::PrefetchedHeader;
use super::raw_key::AesSite;
use super::wire::CODER_HAS_PROPERTIES;
use super::wire::MAGIC;
use super::wire::METHOD_AES;
use super::wire::SIGNATURE_HEADER_LEN;
use super::wire::SIGNATURE_HEADER_SIZE;
use super::wire::property;
use super::wire::start_header;
use crate::Malformation;
use crate::SevenZHeaderTable;
use crate::encryption::kdf;
use crate::encryption::kdf::AesParams;
use crate::encryption::kdf::KeyMode;
use crate::formats::le;
use crate::formats::le::le64;

const CODER_ID_SIZE_MASK: u8 = 0x0F;
const CODER_COMPLEX: u8 = 0x10;
const CODER_RESERVED: u8 = 0x80;
const METHOD_COPY: &[u8] = &[0x00];
const METHOD_LZMA: &[u8] = &[0x03, 0x01, 0x01];
const METHOD_LZMA2: &[u8] = &[0x21];
/// sevenz-rust2's limits on the coders and input streams of one folder.
const MAX_CODERS: u64 = 64;
const MAX_IN_STREAMS: u64 = 64;

/// What the signature header and the next header declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeclaredHeader {
    /// A header stored as it is, of this many bytes.
    Plain { bytes: u64 },
    /// An encoded header that decodes to this many bytes.
    Encoded { decoded: u64 },
    /// Anything the probe does not recognise; sevenz-rust2 decides.
    Unrecognized,
}

/// The sizes of the tables a 7z header declares: its entries and the block,
/// sub-stream and pack-stream tables sevenz-rust2 sizes from its streams info.
///
/// Only [`header_entries`] mints one, from the header's own bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct DeclaredTables {
    entries: u64,
    blocks: u64,
    sub_streams: u64,
    pack_streams: u64,
    packed_by_blocks: u64,
}

impl DeclaredTables {
    pub(super) const fn entries(self) -> u64 {
        self.entries
    }

    /// Refuses a header whose block or sub-stream table is longer than its
    /// entry table, or whose pack-stream table is longer than the blocks use,
    /// each by more than `allowance`.
    pub(super) fn within_bounds(self, allowance: u64) -> Result<(), Malformation> {
        let entries_max = self.entries.saturating_add(allowance);
        let pack_max = self.packed_by_blocks.saturating_add(allowance);
        [
            (SevenZHeaderTable::Blocks, self.blocks, entries_max),
            (SevenZHeaderTable::SubStreams, self.sub_streams, entries_max),
            (SevenZHeaderTable::PackStreams, self.pack_streams, pack_max),
        ]
        .into_iter()
        .find(|&(_, declared, max)| declared > max)
        .map_or(Ok(()), |(table, declared, max)| {
            Err(Malformation::SevenZHeaderTableTooLarge {
                table,
                declared,
                max,
            })
        })
    }
}

/// Why a header is refused without being parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// A coder of the header is encryption: its mode, and the parameters of
    /// its key when the header has exactly one AES coder with a derived key.
    Encrypted(KeyMode, Option<AesParams>),
    /// A coder of the header needs more than the memory limit.
    Memory,
}

/// What reading the entry count of a header came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderEntries {
    /// The header declares these tables.
    Declared(DeclaredTables),
    /// The header is refused for a reason other than its entry count; the
    /// caller returns that refusal without parsing the header.
    Refused(Refusal),
    /// A header is present but the probe cannot read its count (a method it
    /// does not decode, a layout it does not follow); the caller refuses it.
    Unmodelled,
    /// There is no header for the probe to read (not a 7z signature, the valid
    /// empty archive, a read failure, a header over the byte limit);
    /// sevenz-rust2 decides.
    NotApplicable,
}

/// What the signature header says about the next header.
enum NextHeader {
    /// A header of `size` bytes at offset `at`.
    At { at: u64, size: u64 },
    /// A 7z signature header that declares no next header.
    Absent,
    /// Not a 7z signature header the probe models.
    Foreign,
}

fn next_header<R: Read + Seek>(source: &mut R) -> io::Result<NextHeader> {
    let mut start = [0u8; SIGNATURE_HEADER_LEN];
    source.read_exact(&mut start)?;
    Ok(parse_next_header(&start))
}

fn parse_next_header(start: &[u8; SIGNATURE_HEADER_LEN]) -> NextHeader {
    let offset = le64::<{ start_header::NEXT_OFFSET }, SIGNATURE_HEADER_LEN>(start);
    let size = le64::<{ start_header::NEXT_SIZE }, SIGNATURE_HEADER_LEN>(start);
    let Some(at) = SIGNATURE_HEADER_SIZE.checked_add(offset) else {
        return NextHeader::Foreign;
    };
    if !start.starts_with(&MAGIC) {
        NextHeader::Foreign
    } else if size == 0 {
        NextHeader::Absent
    } else {
        NextHeader::At { at, size }
    }
}

/// The end of the next header of `source` and the length of `source`, when the
/// header does not fit in it.
///
/// The offsets are only meaningful after sevenz-rust2 has verified the start
/// header checksum.
pub(super) fn header_beyond_end<R: Read + Seek>(source: &mut R) -> Option<(u64, u64)> {
    let len = source.seek(SeekFrom::End(0)).ok()?;
    source.seek(SeekFrom::Start(0)).ok()?;
    let NextHeader::At { at, size } = next_header(source).ok()? else {
        return None;
    };
    let end = at.checked_add(size)?;
    (end > len).then_some((end, len))
}

/// What an AES layer adds to the data it encrypts: one block of padding.
const AES_PADDING: u64 = 16;

/// Why the bytes of an encrypted header could not be fetched.
#[derive(Debug)]
pub(super) enum FetchFailure {
    /// The source failed.
    Io(io::Error),
    /// The next-header record or the packed header is over the cap.
    TooLarge,
    /// The bytes to hold are over the decoder memory limit.
    Memory,
    /// The archive is not laid out the way the probe followed it.
    Unmodelled,
}

impl From<io::Error> for FetchFailure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// An encrypted header read into memory, with the key it declares.
///
/// The key mode and parameters are read from the same record bytes that
/// `bytes` serves to the parser, so what is admitted is what is parsed. `site`
/// is set exactly when `params` is: where the AES properties sit, for the
/// raw-key patch.
#[derive(Debug)]
pub(super) struct EncryptedHeader {
    pub(super) bytes: PrefetchedHeader,
    pub(super) mode: KeyMode,
    pub(super) params: Option<AesParams>,
    pub(super) site: Option<AesSite>,
}

/// Reads the byte ranges sevenz-rust2 reads to open the encrypted header of
/// the archive in `source`: the signature header, the encoded-header record
/// and the packed header.
///
/// Reading these ranges first keeps the caller's `Read`/`Seek` code out of the
/// header's key derivation and lets the key be handed over in raw-key mode (see
/// [`EncryptedHeader::into_raw_key`]). The record and the size
/// the header decodes to are held to `max_bytes`, the packed header to the
/// decoded size plus one AES block (to the cap plus one AES block when the
/// header has other coders), and the record and packed header together to
/// `memory_bytes`.
pub(super) fn prefetch_encoded_header<R: Read + Seek>(
    source: &mut R,
    max_bytes: u64,
    memory_bytes: u64,
) -> Result<EncryptedHeader, FetchFailure> {
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    let mut start = [0u8; SIGNATURE_HEADER_LEN];
    source.read_exact(&mut start)?;
    let NextHeader::At { at, size } = parse_next_header(&start) else {
        return Err(FetchFailure::Unmodelled);
    };
    if size > max_bytes {
        return Err(FetchFailure::TooLarge);
    }
    source.seek(SeekFrom::Start(at))?;
    let record_bytes = read_bounded(&mut *source, size)?;
    let record = EncodedRecord::parse(&record_bytes).ok_or(FetchFailure::Unmodelled)?;
    let (mode, declared) = aes_header_key(&record).ok_or(FetchFailure::Unmodelled)?;
    let params = declared.map(|(params, _)| params);
    let properties_at = declared
        .and_then(|(_, properties)| record_bytes.subslice_range(properties))
        .and_then(|range| at.checked_add(u64::try_from(range.start).ok()?));
    let (pack_pos, pack_size, unpacked) = (
        record.pack_pos,
        record.pack_size,
        record.largest_unpack_size,
    );
    // With AES as the only coder the packed stream is the ciphertext of the
    // decoded header; with other coders its size depends on the layout, so it
    // is only held to the cap.
    let packed_limit = if record.coders.len() == 1 {
        unpacked
    } else {
        max_bytes
    };
    if unpacked > max_bytes || pack_size > packed_limit.saturating_add(AES_PADDING) {
        return Err(FetchFailure::TooLarge);
    }
    if size.saturating_add(pack_size) > memory_bytes {
        return Err(FetchFailure::Memory);
    }
    let pack_start = SIGNATURE_HEADER_SIZE
        .checked_add(pack_pos)
        .ok_or(FetchFailure::Unmodelled)?;
    source.seek(SeekFrom::Start(pack_start))?;
    let packed = read_bounded(&mut *source, pack_size)?;
    Ok(EncryptedHeader {
        bytes: PrefetchedHeader::new(length)
            .with_part(0, SIGNATURE_HEADER_SIZE, start.to_vec())
            .with_part(at, size, record_bytes)
            .with_part(pack_start, pack_size, packed),
        mode,
        params,
        site: properties_at.map(|properties_at| AesSite {
            properties_at,
            record_at: at,
            record_len: size,
        }),
    })
}

/// Reads the declared header size of the archive in `source`, which must be
/// positioned at its start, and leaves `source` anywhere. An encoded-header
/// record over `max_bytes` is not read.
///
/// A read failure is [`DeclaredHeader::Unrecognized`]: sevenz-rust2 reads the
/// same bytes next and classifies the failure.
pub(super) fn probe<R: Read + Seek>(source: &mut R, max_bytes: u64) -> DeclaredHeader {
    probe_io(source, max_bytes).unwrap_or(DeclaredHeader::Unrecognized)
}

fn probe_io<R: Read + Seek>(source: &mut R, max_bytes: u64) -> io::Result<DeclaredHeader> {
    let NextHeader::At { at, size } = next_header(source)? else {
        return Ok(DeclaredHeader::Unrecognized);
    };
    source.seek(SeekFrom::Start(at))?;
    let mut first = [0u8; 1];
    source.read_exact(&mut first)?;
    Ok(match first[0] {
        property::HEADER => DeclaredHeader::Plain { bytes: size },
        property::ENCODED_HEADER if size <= max_bytes => {
            source.seek(SeekFrom::Start(at))?;
            let record = read_bounded(&mut *source, size)?;
            EncodedRecord::parse(&record).map_or(DeclaredHeader::Unrecognized, |record| {
                DeclaredHeader::Encoded {
                    decoded: record.largest_unpack_size,
                }
            })
        }
        _ => DeclaredHeader::Unrecognized,
    })
}

/// Reads the number of entries the header of the archive in `source` declares.
///
/// The count check is coupled to the way sevenz-rust2 walks a header; the
/// differential tests below must be re-run on every sevenz-rust2 upgrade.
///
/// `source` may be anywhere and is left anywhere. A plain header, or an
/// encoded header's decoded size, over `max_bytes` is not read. A coder that
/// needs more than `memory_kib` is not run.
pub(super) fn header_entries<R: Read + Seek>(
    source: &mut R,
    max_bytes: u64,
    memory_kib: usize,
) -> HeaderEntries {
    match read_header(source, max_bytes, memory_kib) {
        Ok(header) => Bytes(&header)
            .header_entries()
            .map_or(HeaderEntries::Unmodelled, HeaderEntries::Declared),
        Err(Stop::Refused(refusal)) => HeaderEntries::Refused(refusal),
        Err(Stop::Unmodelled) => HeaderEntries::Unmodelled,
        Err(Stop::NotApplicable) => HeaderEntries::NotApplicable,
    }
}

/// Why the plain bytes of a header could not be produced.
enum Stop {
    Refused(Refusal),
    Unmodelled,
    NotApplicable,
}

fn read_header<R: Read + Seek>(
    source: &mut R,
    max_bytes: u64,
    memory_kib: usize,
) -> Result<Vec<u8>, Stop> {
    let io = |_| Stop::NotApplicable;
    let length = source.seek(SeekFrom::End(0)).map_err(io)?;
    source.seek(SeekFrom::Start(0)).map_err(io)?;
    let (at, size) = match next_header(source).map_err(io)? {
        NextHeader::At { at, size } => (at, size),
        NextHeader::Absent if length > SIGNATURE_HEADER_SIZE => return Err(Stop::Unmodelled),
        NextHeader::Absent | NextHeader::Foreign => return Err(Stop::NotApplicable),
    };
    if size > max_bytes {
        return Err(Stop::NotApplicable);
    }
    source.seek(SeekFrom::Start(at)).map_err(io)?;
    let bytes = read_bounded(&mut *source, size).map_err(io)?;
    if (bytes.len() as u64) < size {
        return Err(Stop::NotApplicable);
    }
    match bytes.first() {
        Some(&property::HEADER) => Ok(bytes),
        Some(&property::ENCODED_HEADER) => {
            let record = EncodedRecord::parse(&bytes).ok_or(Stop::Unmodelled)?;
            decode_header(source, &record, max_bytes, memory_kib)
        }
        _ => Err(Stop::NotApplicable),
    }
}

fn read_bounded<R: Read>(source: R, len: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    source.take(len).read_to_end(&mut out)?;
    Ok(out)
}

fn fits(needed_kib: u32, memory_kib: usize) -> Result<(), Stop> {
    match usize::try_from(needed_kib) {
        Ok(needed) if needed <= memory_kib => Ok(()),
        _ => Err(Stop::Refused(Refusal::Memory)),
    }
}

/// The bytes `record` decodes to, with its coder held to the same memory
/// check sevenz-rust2 applies to it.
fn decode_header<R: Read + Seek>(
    source: &mut R,
    record: &EncodedRecord<'_>,
    max_bytes: u64,
    memory_kib: usize,
) -> Result<Vec<u8>, Stop> {
    if let Some((key, declared)) = aes_header_key(record) {
        return Err(Stop::Refused(Refusal::Encrypted(
            key,
            declared.map(|(params, _)| params),
        )));
    }
    let decoded = record.decoded().ok_or(Stop::Unmodelled)?;
    let coder = record.coders.first().copied().ok_or(Stop::Unmodelled)?;
    if decoded > max_bytes {
        return Err(Stop::Unmodelled);
    }
    let start = SIGNATURE_HEADER_SIZE
        .checked_add(record.pack_pos)
        .ok_or(Stop::Unmodelled)?;
    let unmodelled = |_| Stop::Unmodelled;
    source.seek(SeekFrom::Start(start)).map_err(unmodelled)?;
    let packed = source.by_ref().take(record.pack_size);
    let properties = coder.properties;
    match coder.id {
        METHOD_COPY => read_bounded(packed, decoded).map_err(unmodelled),
        METHOD_LZMA => {
            let &byte = properties.first().ok_or(Stop::Unmodelled)?;
            let dictionary = le::u32_at(properties, 1).ok_or(Stop::Unmodelled)?;
            let needed = lzma_get_memory_usage_by_props(dictionary, byte).map_err(unmodelled)?;
            fits(needed, memory_kib)?;
            let reader = LzmaReader::new_with_props(packed, decoded, byte, dictionary, None)
                .map_err(unmodelled)?;
            read_bounded(reader, decoded).map_err(unmodelled)
        }
        METHOD_LZMA2 => {
            let dictionary = admit::lzma2_dict_size(properties).ok_or(Stop::Unmodelled)?;
            fits(lzma2_get_memory_usage(dictionary), memory_kib)?;
            read_bounded(Lzma2Reader::new(packed, dictionary, None), decoded).map_err(unmodelled)
        }
        _ => Err(Stop::Unmodelled),
    }
}

/// The parameters of an AES coder and the properties bytes they were read from.
type DeclaredAes<'a> = (AesParams, &'a [u8]);

/// The key an encoded-header record declares, or `None` when none of its
/// coders is AES: its mode, and its parameters when the header has exactly one
/// AES coder with a derived key.
fn aes_header_key<'a>(record: &EncodedRecord<'a>) -> Option<(KeyMode, Option<DeclaredAes<'a>>)> {
    let mut aes = record.coders.iter().filter(|coder| coder.id == METHOD_AES);
    let first = aes.next()?;
    let raw_key = std::iter::once(first)
        .chain(aes)
        .any(|coder| kdf::key_mode(coder.properties) == Some(KeyMode::RawKey));
    let key = if raw_key {
        KeyMode::RawKey
    } else {
        KeyMode::Derived
    };
    let only_aes = record
        .coders
        .iter()
        .filter(|coder| coder.id == METHOD_AES)
        .count()
        == 1;
    let declared = (only_aes && record.chain_complete && key == KeyMode::Derived)
        .then(|| AesParams::parse(first.properties).map(|params| (params, first.properties)))
        .flatten();
    Some((key, declared))
}

/// Whether the chain from the packed stream `start`, following the bind pairs
/// `(input, output)` the way sevenz-rust2 orders a block's coders, reaches
/// each of `count` single-stream coders exactly once.
fn chain_covers(count: usize, start: u64, binds: &[(u64, u64)]) -> bool {
    let mut visited = vec![false; count];
    let mut current = start;
    let mut seen = 0usize;
    loop {
        let Some(slot) = usize::try_from(current)
            .ok()
            .and_then(|index| visited.get_mut(index))
        else {
            return false;
        };
        if std::mem::replace(slot, true) {
            return false;
        }
        seen = seen.saturating_add(1);
        match binds.iter().find(|(_, output)| *output == current) {
            Some(&(input, _)) => current = input,
            None => return seen == count,
        }
    }
}

/// One coder of the first folder of an encoded header, as the record spells
/// it.
#[derive(Debug, Clone, Copy)]
struct Coder<'a> {
    id: &'a [u8],
    properties: &'a [u8],
}

/// An encoded-header record: where its pack stream is and which coders its
/// folder holds. sevenz-rust2 decodes only the first block and the first pack
/// stream, so a record with more of either is not modelled.
#[derive(Debug, Clone)]
struct EncodedRecord<'a> {
    pack_pos: u64,
    pack_size: u64,
    first_unpack_size: u64,
    largest_unpack_size: u64,
    coders: Vec<Coder<'a>>,
    chain_complete: bool,
}

impl<'a> EncodedRecord<'a> {
    /// The record in `bytes`, or `None` for one sevenz-rust2 would refuse or
    /// the probe cannot follow.
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let mut bytes = Bytes(bytes);
        bytes.expect(property::ENCODED_HEADER)?;
        let streams = bytes.streams_info()?;
        (streams.packs == 1 && streams.folders.count == 1).then_some(())?;
        Some(Self {
            pack_pos: streams.pack_pos,
            pack_size: streams.first_pack_size?,
            first_unpack_size: streams.folders.first_unpack_size?,
            largest_unpack_size: streams.folders.largest_unpack_size?,
            coders: streams.folders.first_coders?,
            chain_complete: streams.folders.first_chain_complete,
        })
    }

    /// The size the header decodes to, when one coder decodes it. The only
    /// size [`decode_header`] may count entries from.
    fn decoded(&self) -> Option<u64> {
        (self.coders.len() == 1).then_some(self.first_unpack_size)
    }
}

/// What the streams info of a header declares that the probe uses.
#[derive(Default)]
struct Streams<'a> {
    pack_pos: u64,
    packs: u64,
    first_pack_size: Option<u64>,
    folders: Folders<'a>,
    substreams: Option<u64>,
}

impl Streams<'_> {
    fn tables(&self, entries: u64) -> DeclaredTables {
        DeclaredTables {
            entries,
            blocks: self.folders.count,
            sub_streams: self.substreams.unwrap_or(self.folders.count),
            pack_streams: self.packs,
            packed_by_blocks: self.folders.packed,
        }
    }
}

#[derive(Default)]
struct Folders<'a> {
    count: u64,
    packed: u64,
    crcs: Digests<'a>,
    first_coders: Option<Vec<Coder<'a>>>,
    first_chain_complete: bool,
    first_unpack_size: Option<u64>,
    largest_unpack_size: Option<u64>,
}

/// Which of a list of streams carry a CRC.
#[derive(Clone, Copy, Default)]
enum Digests<'a> {
    #[default]
    Undefined,
    All,
    Bits(&'a [u8]),
}

impl Digests<'_> {
    fn defined(self, index: u64) -> bool {
        match self {
            Self::Undefined => false,
            Self::All => true,
            Self::Bits(bits) => usize::try_from(index / 8)
                .ok()
                .and_then(|byte| bits.get(byte))
                .is_some_and(|byte| byte & (0x80 >> (index % 8)) != 0),
        }
    }
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn expect(&mut self, wanted: u8) -> Option<()> {
        (self.byte()? == wanted).then_some(())
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn skip_numbers(&mut self, count: u64) -> Option<()> {
        (0..count).try_for_each(|_| self.number().map(drop))
    }

    /// The digests of `count` streams, consuming them: a defined-flag (or a
    /// bit vector of them) and a 4-byte CRC for each defined stream.
    fn digests(&mut self, count: u64) -> Option<Digests<'a>> {
        let (digests, defined) = if self.byte()? == 0 {
            let bits = self.take(usize::try_from(count.div_ceil(8)).ok()?)?;
            let set = bits.iter().map(|b| u64::from(b.count_ones())).sum();
            (Digests::Bits(bits), set)
        } else {
            (Digests::All, count)
        };
        self.take(usize::try_from(defined.checked_mul(4)?).ok()?)?;
        Some(digests)
    }

    /// A 7z number: the leading ones of the first byte count the extra bytes,
    /// which hold the low bits in little-endian order.
    fn number(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let mut value = 0u64;
        for extra in 0..8u32 {
            let mask = 0x80u8 >> extra;
            let shift = extra.saturating_mul(8);
            if first & mask == 0 {
                let high = u64::from(first & mask.saturating_sub(1)).checked_shl(shift)?;
                return Some(value | high);
            }
            value |= u64::from(self.byte()?).checked_shl(shift)?;
        }
        Some(value)
    }

    /// The tables of a plain header, read up to its files info.
    fn header_entries(&mut self) -> Option<DeclaredTables> {
        self.expect(property::HEADER)?;
        let mut next = self.byte()?;
        if next == property::ARCHIVE_PROPERTIES {
            while self.byte()? != property::END {
                let size = self.number()?;
                self.take(usize::try_from(size).ok()?)?;
            }
            next = self.byte()?;
        }
        if next == property::ADDITIONAL_STREAMS_INFO {
            return None;
        }
        let mut streams = Streams::default();
        if next == property::MAIN_STREAMS_INFO {
            streams = self.streams_info()?;
            next = self.byte()?;
        }
        let entries = match next {
            property::FILES_INFO => self.number()?,
            property::END => 0,
            _ => return None,
        };
        Some(streams.tables(entries))
    }

    /// A streams info, after its introducing id and through its end mark.
    fn streams_info(&mut self) -> Option<Streams<'a>> {
        let mut streams = Streams::default();
        let mut next = self.byte()?;
        if next == property::PACK_INFO {
            self.pack_info(&mut streams)?;
            next = self.byte()?;
        }
        if next == property::UNPACK_INFO {
            streams.folders = self.unpack_info()?;
            next = self.byte()?;
        }
        if next == property::SUBSTREAMS_INFO {
            streams.substreams = Some(self.substreams_info(&streams.folders)?);
            next = self.byte()?;
        }
        (next == property::END).then_some(streams)
    }

    fn pack_info(&mut self, streams: &mut Streams<'a>) -> Option<()> {
        streams.pack_pos = self.number()?;
        let packs = self.number()?;
        streams.packs = packs;
        loop {
            match self.byte()? {
                property::END => return Some(()),
                property::SIZE => {
                    if packs > 0 {
                        streams.first_pack_size = Some(self.number()?);
                    }
                    self.skip_numbers(packs.saturating_sub(1))?;
                }
                property::CRC => {
                    self.digests(packs)?;
                }
                _ => return None,
            }
        }
    }

    fn unpack_info(&mut self) -> Option<Folders<'a>> {
        self.expect(property::FOLDER)?;
        let mut folders = Folders {
            count: self.number()?,
            ..Folders::default()
        };
        self.expect(0)?;
        let mut out_streams = 0u64;
        for index in 0..folders.count {
            let (coders, packed, chain_complete) = self.folder()?;
            out_streams = out_streams.checked_add(coders.len() as u64)?;
            folders.packed = folders.packed.checked_add(packed)?;
            if index == 0 {
                folders.first_coders = Some(coders);
                folders.first_chain_complete = chain_complete;
            }
        }
        self.expect(property::CODERS_UNPACK_SIZE)?;
        for index in 0..out_streams {
            let size = self.number()?;
            if index == 0 {
                folders.first_unpack_size = Some(size);
            }
            folders.largest_unpack_size = folders.largest_unpack_size.max(Some(size));
        }
        let mut next = self.byte()?;
        if next == property::CRC {
            folders.crcs = self.digests(folders.count)?;
            next = self.byte()?;
        }
        (next == property::END).then_some(folders)
    }

    /// One folder, as sevenz-rust2 reads it: coders with one output stream
    /// each, bind pairs, and the packed streams. Returns the coders and the
    /// number of packed streams.
    fn folder(&mut self) -> Option<(Vec<Coder<'a>>, u64, bool)> {
        let count = self.number()?;
        (count <= MAX_CODERS).then_some(())?;
        let mut coders = Vec::new();
        let mut in_streams = 0u64;
        let mut single_input = true;
        for _ in 0..count {
            let flags = self.byte()?;
            (flags & CODER_RESERVED == 0).then_some(())?;
            let id = self.take(usize::from(flags & CODER_ID_SIZE_MASK))?;
            let (ins, outs) = if flags & CODER_COMPLEX != 0 {
                (self.number()?, self.number()?)
            } else {
                (1, 1)
            };
            (outs == 1).then_some(())?;
            single_input &= ins == 1;
            in_streams = in_streams.checked_add(ins)?;
            (in_streams <= MAX_IN_STREAMS).then_some(())?;
            let properties = if flags & CODER_HAS_PROPERTIES != 0 {
                let size = self.number()?;
                self.take(usize::try_from(size).ok()?)?
            } else {
                &[]
            };
            coders.push(Coder { id, properties });
        }
        let bind_count = count.checked_sub(1)?;
        let mut binds = Vec::new();
        for _ in 0..bind_count {
            binds.push((self.number()?, self.number()?));
        }
        let packed = in_streams.checked_sub(bind_count)?;
        (packed > 0).then_some(())?;
        if packed > 1 {
            self.skip_numbers(packed)?;
        }
        let chain_complete = single_input
            && packed == 1
            && (0..in_streams)
                .find(|stream| !binds.iter().any(|(bound, _)| bound == stream))
                .is_some_and(|start| chain_covers(coders.len(), start, &binds));
        Some((coders, packed, chain_complete))
    }

    /// A substreams info, returning how many sub-streams it declares.
    fn substreams_info(&mut self, folders: &Folders<'_>) -> Option<u64> {
        let mut total = folders.count;
        let mut sizes = 0u64;
        let mut digests = (0..folders.count)
            .filter(|&index| !folders.crcs.defined(index))
            .count() as u64;
        let mut next = self.byte()?;
        if next == property::NUM_UNPACK_STREAM {
            (total, sizes, digests) = (0, 0, 0);
            for index in 0..folders.count {
                let streams = self.number()?;
                total = total.checked_add(streams)?;
                sizes = sizes.checked_add(streams.saturating_sub(1))?;
                if streams != 1 || !folders.crcs.defined(index) {
                    digests = digests.checked_add(streams)?;
                }
            }
            next = self.byte()?;
        }
        if next == property::SIZE {
            self.skip_numbers(sizes)?;
            next = self.byte()?;
        }
        while next != property::END {
            (next == property::CRC).then_some(())?;
            self.digests(digests)?;
            next = self.byte()?;
        }
        Some(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::sevenz::wire::crc32;
    use sevenz_rust2::Archive;
    use sevenz_rust2::ArchiveEntry;
    use sevenz_rust2::ArchiveWriter;
    use sevenz_rust2::Password;
    use sevenz_rust2::SourceReader;
    use std::assert_matches;
    use std::io::Cursor;
    use std::path::PathBuf;

    const SIMPLE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/simple.7z"
    ));
    const LARGE_FILE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/large-file.7z"
    ));
    const EMPTY: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/empty.7z"
    ));
    const ROOMY: u64 = 1 << 20;
    const MEMORY_KIB: usize = 1 << 20;

    fn probed(bytes: &[u8]) -> DeclaredHeader {
        probe(&mut Cursor::new(bytes), ROOMY)
    }

    fn read(bytes: &[u8], max_bytes: u64, memory_kib: usize) -> HeaderEntries {
        header_entries(&mut Cursor::new(bytes), max_bytes, memory_kib)
    }

    fn entries(bytes: &[u8]) -> HeaderEntries {
        read(bytes, ROOMY, MEMORY_KIB)
    }

    fn declared_entries(header: HeaderEntries) -> Option<u64> {
        match header {
            HeaderEntries::Declared(tables) => Some(tables.entries()),
            _ => None,
        }
    }

    fn tables_of(bytes: &[u8]) -> DeclaredTables {
        match entries(bytes) {
            HeaderEntries::Declared(tables) => tables,
            other => panic!("not declared: {other:?}"),
        }
    }

    fn parsed_entries(bytes: &[u8]) -> u64 {
        let archive = Archive::read(&mut Cursor::new(bytes), &Password::empty()).unwrap();
        archive.files.len() as u64
    }

    #[test]
    fn an_encoded_header_declares_its_decoded_size() {
        assert_matches!(
            probed(SIMPLE),
            DeclaredHeader::Encoded { decoded } if decoded > 0 && decoded < 4096
        );
    }

    #[test]
    fn a_plain_header_declares_its_own_size() {
        let size = u64::from_le_bytes(
            *LARGE_FILE[start_header::NEXT_SIZE..start_header::NEXT_CRC]
                .as_array()
                .unwrap(),
        );
        assert_eq!(probed(LARGE_FILE), DeclaredHeader::Plain { bytes: size });
    }

    #[test]
    fn what_the_probe_does_not_recognise_is_left_to_sevenz_rust2() {
        assert_eq!(probed(EMPTY), DeclaredHeader::Unrecognized);
        assert_eq!(probed(&SIMPLE[..20]), DeclaredHeader::Unrecognized);
        assert_eq!(
            probed(b"not a 7z archive, not at all, no"),
            DeclaredHeader::Unrecognized
        );
        let mut no_magic = SIMPLE.to_vec();
        no_magic[0] ^= 1;
        assert_eq!(probed(&no_magic), DeclaredHeader::Unrecognized);
    }

    #[test]
    fn a_header_offset_past_the_file_is_unrecognized() {
        let mut bytes = SIMPLE.to_vec();
        bytes[start_header::NEXT_OFFSET..start_header::NEXT_SIZE]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(probed(&bytes), DeclaredHeader::Unrecognized);
        bytes[start_header::NEXT_OFFSET..start_header::NEXT_SIZE]
            .copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(probed(&bytes), DeclaredHeader::Unrecognized);
    }

    #[test]
    fn only_a_header_that_does_not_fit_the_source_is_beyond_its_end() {
        let beyond = |bytes: &[u8]| header_beyond_end(&mut Cursor::new(bytes));
        assert_eq!(beyond(SIMPLE), None);
        assert_eq!(beyond(EMPTY), None);
        let len = SIMPLE.len() as u64;
        assert_eq!(beyond(&SIMPLE[..SIMPLE.len() - 1]), Some((len, len - 1)));
        assert_eq!(beyond(&SIMPLE[..20]), None);
        assert_eq!(beyond(&signature(u64::MAX - 32, 1)), None);
        assert_eq!(beyond(&signature(8, 2)), Some((42, 32)));
    }

    #[test]
    fn an_encoded_record_over_the_byte_limit_is_not_read() {
        let size = u64::from_le_bytes(
            *SIMPLE[start_header::NEXT_SIZE..start_header::NEXT_CRC]
                .as_array()
                .unwrap(),
        );
        let at = |max| probe(&mut Cursor::new(SIMPLE), max);
        assert_eq!(at(size - 1), DeclaredHeader::Unrecognized);
        assert_matches!(at(size), DeclaredHeader::Encoded { .. });
    }

    #[test]
    fn numbers_decode_every_width() {
        let decode = |bytes: &[u8]| Bytes(bytes).number();
        assert_eq!(decode(&[0x7F]), Some(0x7F));
        assert_eq!(decode(&[0x80 | 0x01, 0x23]), Some(0x123));
        assert_eq!(decode(&[0xC0 | 0x01, 0x34, 0x12]), Some(0x01_1234));
        assert_eq!(decode(&[0xFF, 1, 0, 0, 0, 0, 0, 0, 0]), Some(1));
        assert_eq!(decode(&[0xFF, 1]), None);
        assert_eq!(decode(&[]), None);
    }

    #[test]
    fn an_encoded_header_declares_the_entries_of_its_decoded_bytes() {
        assert_eq!(
            declared_entries(entries(SIMPLE)),
            Some(parsed_entries(SIMPLE))
        );
    }

    #[test]
    fn a_plain_header_declares_its_entries() {
        assert_eq!(
            declared_entries(entries(LARGE_FILE)),
            Some(parsed_entries(LARGE_FILE))
        );
    }

    #[test]
    fn every_fixture_sevenz_rust2_parses_declares_the_count_it_builds() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut walked = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "7z") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            let Ok(archive) = Archive::read(&mut Cursor::new(&bytes), &Password::empty()) else {
                continue;
            };
            if bytes[start_header::NEXT_SIZE..start_header::NEXT_CRC] == [0; 8] {
                continue;
            }
            assert_eq!(
                declared_entries(entries(&bytes)),
                Some(archive.files.len() as u64),
                "{path:?}"
            );
            walked += 1;
        }
        assert!(walked > 10, "only {walked} fixtures walked");
    }

    fn written_archive(files: usize, dirs: usize, solid: bool) -> Vec<u8> {
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let mut entries = Vec::new();
        let mut readers = Vec::new();
        for i in 0..files {
            let mut entry = ArchiveEntry::new_file(&format!("dir/file-{i}.txt"));
            entry.has_stream = true;
            entry.size = 9;
            entries.push(entry);
            readers.push(SourceReader::from(Cursor::new(b"some data".to_vec())));
        }
        for i in 0..dirs {
            entries.push(ArchiveEntry::new_directory(&format!("d{i}")));
        }
        if solid {
            let streamed = entries.iter().filter(|e| e.has_stream).count();
            assert_eq!(streamed, readers.len());
            let (with, without): (Vec<_>, Vec<_>) = entries.into_iter().partition(|e| e.has_stream);
            writer.push_archive_entries(with, readers).unwrap();
            for entry in without {
                writer
                    .push_archive_entry::<Cursor<Vec<u8>>>(entry, None)
                    .unwrap();
            }
        } else {
            let mut readers = readers.into_iter();
            for entry in entries {
                let reader = entry.has_stream.then(|| readers.next().unwrap());
                writer.push_archive_entry(entry, reader).unwrap();
            }
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn a_large_entry_count_is_read_as_declared() {
        let mut header = vec![property::HEADER, property::FILES_INFO, 0xFF];
        header.extend(u64::MAX.to_le_bytes());
        assert_eq!(
            Bytes(&header).header_entries().map(DeclaredTables::entries),
            Some(u64::MAX)
        );
    }

    #[test]
    fn a_header_without_files_info_declares_no_entries() {
        let header = [property::HEADER, property::END];
        assert_eq!(
            Bytes(&header).header_entries().map(DeclaredTables::entries),
            Some(0)
        );
    }

    #[test]
    fn a_header_the_walker_does_not_model_declares_nothing() {
        let additional = [
            property::HEADER,
            property::ADDITIONAL_STREAMS_INFO,
            property::END,
        ];
        assert!(Bytes(&additional).header_entries().is_none());
        let truncated = [
            property::HEADER,
            property::MAIN_STREAMS_INFO,
            property::PACK_INFO,
            0x00,
        ];
        assert!(Bytes(&truncated).header_entries().is_none());
        let junk = [property::HEADER, 0x7E];
        assert!(Bytes(&junk).header_entries().is_none());
    }

    /// A plain header with `folders` one-coder folders and `entries` entries,
    /// whose streams info holds `extra` after the folders' unpack info.
    fn plain_header(pack_info: &[u8], folders: u8, extra: &[u8], entries: u8) -> Vec<u8> {
        let mut header = vec![property::HEADER, property::MAIN_STREAMS_INFO];
        header.extend(pack_info);
        header.extend([property::UNPACK_INFO, property::FOLDER, folders, 0]);
        header.extend((0..folders).flat_map(|_| [1, 0x01, 0x00]));
        header.push(property::CODERS_UNPACK_SIZE);
        header.extend(vec![1u8; usize::from(folders)]);
        header.extend([property::END]);
        header.extend(extra);
        header.extend([property::END, property::FILES_INFO, entries, property::END]);
        header
    }

    fn walked(header: &[u8]) -> DeclaredTables {
        Bytes(header).header_entries().unwrap()
    }

    fn too_large(tables: DeclaredTables) -> (SevenZHeaderTable, u64, u64) {
        match tables.within_bounds(0) {
            Err(Malformation::SevenZHeaderTableTooLarge {
                table,
                declared,
                max,
            }) => (table, declared, max),
            other => panic!("expected a table refusal: {other:?}"),
        }
    }

    #[test]
    fn more_blocks_than_entries_exceed_the_block_bound() {
        let tables = walked(&plain_header(&[], 3, &[], 1));
        assert_eq!(too_large(tables), (SevenZHeaderTable::Blocks, 3, 1));
    }

    #[test]
    fn sub_streams_default_to_one_per_block() {
        let tables = walked(&plain_header(&[], 2, &[], 2));
        assert_eq!((tables.blocks, tables.sub_streams), (2, 2));
        assert!(tables.within_bounds(0).is_ok());
    }

    #[test]
    fn more_sub_streams_than_entries_exceed_the_sub_stream_bound() {
        let extra = [
            property::SUBSTREAMS_INFO,
            property::NUM_UNPACK_STREAM,
            5,
            property::END,
        ];
        let tables = walked(&plain_header(&[], 1, &extra, 1));
        assert_eq!(tables.sub_streams, 5);
        assert_eq!(too_large(tables), (SevenZHeaderTable::SubStreams, 5, 1));
    }

    #[test]
    fn pack_streams_beyond_what_the_blocks_use_exceed_the_pack_bound() {
        let pack_info = [property::PACK_INFO, 0, 0x87, 0xD0, property::END];
        let tables = walked(&plain_header(&pack_info, 1, &[], 1));
        assert_eq!((tables.pack_streams, tables.packed_by_blocks), (2000, 1));
        assert_eq!(too_large(tables), (SevenZHeaderTable::PackStreams, 2000, 1));
        assert!(tables.within_bounds(2000).is_ok());
    }

    #[test]
    fn a_header_without_streams_declares_empty_tables() {
        let header = [property::HEADER, property::FILES_INFO, 4, property::END];
        let tables = walked(&header);
        assert_eq!(tables.entries(), 4);
        assert!(tables.within_bounds(0).is_ok());
        assert_eq!((tables.blocks, tables.pack_streams), (0, 0));
    }

    #[test]
    fn every_fixture_declares_the_tables_sevenz_rust2_builds() {
        for bytes in FIXTURE_SEEDS.iter() {
            let archive = Archive::read(&mut Cursor::new(bytes), &Password::empty()).unwrap();
            let tables = tables_of(bytes);
            let streamed = archive.files.iter().filter(|file| file.has_stream).count();
            assert_eq!(tables.blocks, archive.blocks.len() as u64);
            assert_eq!(tables.pack_streams, archive.pack_sizes().len() as u64);
            assert_eq!(tables.sub_streams, streamed as u64);
            assert!(
                tables
                    .within_bounds(super::super::header::HEADER_ENTRIES_BASE)
                    .is_ok()
            );
        }
    }

    #[test]
    fn an_encoded_record_with_two_blocks_or_two_pack_streams_is_not_modelled() {
        let mut two_packs = record_of(&[(METHOD_LZMA2, &[1])], 7, 5);
        two_packs[3] = 2;
        two_packs.splice(6..6, [0]);
        assert!(EncodedRecord::parse(&two_packs).is_none());
        let mut two_blocks = record_of(&[(METHOD_LZMA2, &[1])], 7, 5);
        let at = two_blocks
            .iter()
            .position(|&b| b == property::FOLDER)
            .unwrap();
        two_blocks[at + 1] = 2;
        assert!(EncodedRecord::parse(&two_blocks).is_none());
    }

    fn byte(value: usize) -> u8 {
        u8::try_from(value).unwrap()
    }

    /// An encoded-header record whose first folder holds `coders`, each given
    /// as `(id, properties)`, bound in a chain.
    fn record_of(coders: &[(&[u8], &[u8])], pack_size: u8, decoded: u8) -> Vec<u8> {
        let mut record = vec![
            property::ENCODED_HEADER,
            property::PACK_INFO,
            0,
            1,
            property::SIZE,
            pack_size,
            property::END,
        ];
        record.extend([
            property::UNPACK_INFO,
            property::FOLDER,
            1,
            0,
            byte(coders.len()),
        ]);
        for (id, properties) in coders {
            let props = if properties.is_empty() {
                0
            } else {
                CODER_HAS_PROPERTIES
            };
            record.push(byte(id.len()) | props);
            record.extend(*id);
            if !properties.is_empty() {
                record.push(byte(properties.len()));
                record.extend(*properties);
            }
        }
        for coder in 1..coders.len() {
            record.extend([byte(coder - 1), byte(coder)]);
        }
        record.push(property::CODERS_UNPACK_SIZE);
        record.extend(vec![decoded; coders.len()]);
        record.extend([property::END, property::END]);
        record
    }

    #[test]
    fn a_record_with_one_coder_has_a_decoded_size() {
        let record = record_of(&[(METHOD_LZMA2, &[1])], 7, 5);
        assert_eq!(EncodedRecord::parse(&record).unwrap().decoded(), Some(5));
    }

    #[test]
    fn a_record_with_several_coders_has_no_single_decoded_size() {
        let record = record_of(&[(METHOD_COPY, &[]), (METHOD_LZMA2, &[1])], 7, 5);
        let parsed = EncodedRecord::parse(&record).unwrap();
        assert_eq!(parsed.coders.len(), 2);
        assert_eq!(parsed.decoded(), None);
        assert_eq!(
            probed_record(&record),
            DeclaredHeader::Encoded { decoded: 5 }
        );
    }

    #[test]
    fn the_probe_declares_the_largest_unpack_size_of_a_multi_coder_record() {
        let mut record = record_of(&[(METHOD_COPY, &[]), (METHOD_LZMA2, &[1])], 7, 5);
        let sizes = record.len() - 3;
        record[sizes] = 90;
        assert_eq!(
            probed_record(&record),
            DeclaredHeader::Encoded { decoded: 90 }
        );
        assert_eq!(EncodedRecord::parse(&record).unwrap().decoded(), None);
    }

    /// The archive made of `record` as its next header, with `packed` bytes
    /// before it.
    fn archive_with_record(packed: &[u8], record: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend([0, 4, 0, 0, 0, 0]);
        bytes.extend((packed.len() as u64).to_le_bytes());
        bytes.extend((record.len() as u64).to_le_bytes());
        bytes.extend([0u8; 4]);
        bytes.extend(packed);
        bytes.extend(record);
        bytes
    }

    fn probed_record(record: &[u8]) -> DeclaredHeader {
        probed(&archive_with_record(&[], record))
    }

    #[test]
    fn a_header_with_several_coders_is_unmodelled() {
        let record = record_of(&[(METHOD_COPY, &[]), (METHOD_LZMA2, &[1])], 4, 4);
        let bytes = archive_with_record(&[0; 4], &record);
        assert_eq!(entries(&bytes), HeaderEntries::Unmodelled);
    }

    #[test]
    fn an_encryption_coder_anywhere_in_the_folder_is_refused_as_encrypted() {
        let on_chain = record_of(
            &[(METHOD_LZMA, &[0; 5]), (METHOD_AES.as_slice(), &[0; 4])],
            4,
            4,
        );
        let single = record_of(&[(METHOD_AES.as_slice(), &[0; 4])], 4, 4);
        let mut off_chain = record_of(
            &[(METHOD_AES.as_slice(), &[0; 4]), (METHOD_LZMA, &[0; 5])],
            4,
            4,
        );
        let at = off_chain
            .windows(3)
            .position(|w| w == [0, 1, property::CODERS_UNPACK_SIZE])
            .unwrap();
        off_chain[at + 1] = 0;
        // The key is named only when the coder is on the header's decode chain.
        for (record, params) in [
            (on_chain, AesParams::parse(&[0; 4])),
            (single, AesParams::parse(&[0; 4])),
            (off_chain, None),
        ] {
            let bytes = archive_with_record(&[0; 4], &record);
            assert_eq!(
                entries(&bytes),
                HeaderEntries::Refused(Refusal::Encrypted(KeyMode::Derived, params)),
                "{record:?}"
            );
        }
    }

    #[test]
    fn a_chain_covers_a_folder_only_when_it_reaches_every_coder_once() {
        assert!(chain_covers(1, 0, &[]));
        assert!(chain_covers(2, 1, &[(0, 1)]));
        assert!(!chain_covers(2, 1, &[]));
        assert!(!chain_covers(2, 0, &[(0, 0)]));
        assert!(!chain_covers(2, 1, &[(1, 1)]));
        assert!(!chain_covers(1, 5, &[]));
    }

    #[test]
    fn a_raw_key_aes_coder_anywhere_in_the_folder_is_a_raw_key_header() {
        let raw = [0x3F, 0];
        let derived = [19, 0];
        for coders in [
            [
                (METHOD_AES.as_slice(), &raw[..]),
                (METHOD_LZMA, &[0; 5][..]),
            ],
            [
                (METHOD_AES.as_slice(), &derived[..]),
                (METHOD_AES.as_slice(), &raw[..]),
            ],
        ] {
            let bytes = archive_with_record(&[0; 4], &record_of(&coders, 4, 4));
            assert_eq!(
                entries(&bytes),
                HeaderEntries::Refused(Refusal::Encrypted(KeyMode::RawKey, None)),
                "{coders:?}"
            );
        }
    }

    #[test]
    fn a_coder_the_probe_does_not_decode_is_unmodelled() {
        let mut bytes = SIMPLE.to_vec();
        let at = bytes.windows(3).position(|w| w == METHOD_LZMA).unwrap();
        bytes[at] = 0x7E;
        assert_eq!(entries(&bytes), HeaderEntries::Unmodelled);
    }

    #[test]
    fn an_archive_without_a_header_to_read_is_left_to_sevenz_rust2() {
        let mut truncated = SIMPLE.to_vec();
        truncated.truncate(SIMPLE.len() - 8);
        assert_eq!(entries(&truncated), HeaderEntries::NotApplicable);
        assert_eq!(entries(EMPTY), HeaderEntries::NotApplicable);
        assert_eq!(entries(&SIMPLE[..20]), HeaderEntries::NotApplicable);
        let mut no_magic = SIMPLE.to_vec();
        no_magic[0] ^= 1;
        assert_eq!(entries(&no_magic), HeaderEntries::NotApplicable);
    }

    #[test]
    fn a_missing_start_header_on_a_longer_file_is_unmodelled() {
        let mut bytes = EMPTY.to_vec();
        bytes.extend([0x01, 0x00]);
        assert_eq!(entries(&bytes), HeaderEntries::Unmodelled);
    }

    #[test]
    fn a_coder_over_the_memory_limit_is_refused_for_memory() {
        assert_eq!(
            read(SIMPLE, ROOMY, 1),
            HeaderEntries::Refused(Refusal::Memory)
        );
        assert_matches!(read(SIMPLE, ROOMY, MEMORY_KIB), HeaderEntries::Declared(_));
    }

    /// Every fixture sevenz-rust2 parses, with a next header to mutate: plain
    /// and encoded headers both.
    static FIXTURE_SEEDS: std::sync::LazyLock<Vec<Vec<u8>>> = std::sync::LazyLock::new(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut seeds: Vec<Vec<u8>> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "7z"))
            .map(|path| std::fs::read(path).unwrap())
            .filter(|bytes| bytes[start_header::NEXT_SIZE..start_header::NEXT_CRC] != [0; 8])
            .filter(|bytes| Archive::read(&mut Cursor::new(bytes), &Password::empty()).is_ok())
            .collect();
        seeds.sort();
        seeds
    });

    #[test]
    fn the_seeds_hold_plain_and_encoded_headers() {
        let first_ids: Vec<u8> = FIXTURE_SEEDS
            .iter()
            .map(|bytes| {
                let offset = usize::try_from(u64::from_le_bytes(
                    *bytes[start_header::NEXT_OFFSET..start_header::NEXT_SIZE]
                        .as_array()
                        .unwrap(),
                ))
                .unwrap();
                bytes[32 + offset]
            })
            .collect();
        assert!(first_ids.contains(&property::HEADER));
        assert!(first_ids.contains(&property::ENCODED_HEADER));
    }

    /// `bytes` with the byte at `at` of its next header replaced and both
    /// checksums refreshed, so that only the header's content is wrong.
    fn with_mutated_header(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
        let mut out = bytes.to_vec();
        let offset = usize::try_from(u64::from_le_bytes(
            *out[start_header::NEXT_OFFSET..start_header::NEXT_SIZE]
                .as_array()
                .unwrap(),
        ))
        .unwrap();
        let start = 32 + offset;
        let at = start + at % (out.len() - start);
        out[at] = value;
        let header_crc = crc32(&out[start..]);
        out[start_header::NEXT_CRC..SIGNATURE_HEADER_LEN]
            .copy_from_slice(&header_crc.to_le_bytes());
        let start_crc = crc32(&out[start_header::COVERED]);
        out[start_header::START_CRC..start_header::NEXT_OFFSET]
            .copy_from_slice(&start_crc.to_le_bytes());
        out
    }

    proptest::proptest! {

        #[test]
        fn a_changed_header_never_declares_fewer_entries_than_sevenz_rust2_builds(
            files in 1usize..30,
            dirs in 0usize..30,
            solid in proptest::prelude::any::<bool>(),
            at in 0usize..4096,
            value in proptest::prelude::any::<u8>(),
        ) {
            let bytes = with_mutated_header(&written_archive(files, dirs, solid), at, value);
            if let Ok(archive) = Archive::read(&mut Cursor::new(&bytes), &Password::empty()) {
                let built = archive.files.len() as u64;
                match entries(&bytes) {
                    HeaderEntries::Declared(count) => {
                        proptest::prop_assert!(count.entries() >= built, "{} < {built}", count.entries());
                    }
                    HeaderEntries::NotApplicable => proptest::prop_assert_eq!(built, 0),
                    HeaderEntries::Refused(_) | HeaderEntries::Unmodelled => {}
                }
            }
        }

        #[test]
        fn a_changed_fixture_header_never_declares_fewer_entries_than_sevenz_rust2_builds(
            fixture in 0usize..1024,
            at in 0usize..4096,
            value in proptest::prelude::any::<u8>(),
        ) {
            let source = &FIXTURE_SEEDS[fixture % FIXTURE_SEEDS.len()];
            let bytes = with_mutated_header(source, at, value);
            if let Ok(archive) = Archive::read(&mut Cursor::new(&bytes), &Password::empty()) {
                let built = archive.files.len() as u64;
                match entries(&bytes) {
                    HeaderEntries::Declared(count) => {
                        proptest::prop_assert!(count.entries() >= built);
                    }
                    HeaderEntries::NotApplicable => proptest::prop_assert_eq!(built, 0),
                    HeaderEntries::Refused(_) | HeaderEntries::Unmodelled => {}
                }
            }
        }

        #[test]
        fn the_declared_count_is_the_count_sevenz_rust2_builds(
            files in 0usize..60,
            dirs in 0usize..60,
            solid in proptest::prelude::any::<bool>(),
        ) {
            let bytes = written_archive(files, dirs, solid);
            proptest::prop_assert_eq!(declared_entries(entries(&bytes)), Some(parsed_entries(&bytes)));
        }
    }

    /// An archive whose plain header skips `padding` bytes of archive
    /// properties and then declares `entries` entries.
    fn padded_plain_archive(padding: usize, entries: u8) -> Vec<u8> {
        let mut header = vec![property::HEADER, property::ARCHIVE_PROPERTIES, 0x7F];
        header.extend([0xC0 | u8::try_from(padding >> 16).unwrap()]);
        header.extend(u16::try_from(padding & 0xFFFF).unwrap().to_le_bytes());
        header.extend(vec![0u8; padding]);
        header.extend([property::END, property::FILES_INFO, entries, property::END]);
        let mut bytes = MAGIC.to_vec();
        bytes.extend([0, 4, 0, 0, 0, 0]);
        bytes.extend(0u64.to_le_bytes());
        bytes.extend((header.len() as u64).to_le_bytes());
        bytes.extend([0u8; 4]);
        bytes.extend(header);
        bytes
    }

    #[test]
    fn archive_properties_are_skipped_on_the_way_to_the_files_info() {
        assert_eq!(
            declared_entries(entries(&padded_plain_archive(10, 3))),
            Some(3)
        );
    }

    #[test]
    fn a_header_over_the_byte_limit_is_not_read() {
        let bytes = padded_plain_archive(5000, 3);
        let size = u64::from_le_bytes(
            *bytes[start_header::NEXT_SIZE..start_header::NEXT_CRC]
                .as_array()
                .unwrap(),
        );
        assert_eq!(
            read(&bytes, size - 1, MEMORY_KIB),
            HeaderEntries::NotApplicable
        );
        assert_eq!(declared_entries(read(&bytes, size, MEMORY_KIB)), Some(3));
    }

    fn signature(offset: u64, size: u64) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes
    }

    #[cfg(feature = "encryption")]
    fn encrypted_header_archive() -> Vec<u8> {
        use sevenz_rust2::EncoderMethod;
        use sevenz_rust2::encoder_options::AesEncoderOptions;

        let mut options = AesEncoderOptions::new(Password::new("pw"));
        options.num_cycles_power = 8;
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_encrypt_header(true);
        writer.set_content_methods(vec![options.into(), EncoderMethod::COPY.into()]);
        for index in 0..60 {
            let mut entry =
                ArchiveEntry::new_file(&format!("directory/file-with-a-long-name-{index}"));
            entry.has_stream = true;
            entry.size = 4;
            writer
                .push_archive_entry(
                    entry,
                    Some(SourceReader::from(Cursor::new(b"data".to_vec()))),
                )
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn a_prefetch_holds_the_ranges_an_encrypted_header_is_opened_from() {
        let bytes = encrypted_header_archive();
        let mut view = prefetch_encoded_header(&mut Cursor::new(&bytes), u64::MAX / 4, u64::MAX)
            .unwrap()
            .bytes;
        let archive =
            Archive::read_with_memory_limit(&mut view, &Password::new("pw"), MEMORY_KIB).unwrap();
        assert_eq!(archive.files.len(), 60);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn a_record_over_the_cap_is_refused() {
        let bytes = encrypted_header_archive();
        let record =
            le64::<20, SIGNATURE_HEADER_LEN>(bytes.first_chunk::<SIGNATURE_HEADER_LEN>().unwrap());
        assert_matches!(
            prefetch_encoded_header(&mut Cursor::new(&bytes), record - 1, ROOMY),
            Err(FetchFailure::TooLarge)
        );
    }

    #[test]
    fn the_packed_header_is_held_to_the_decoded_size_plus_one_aes_block() {
        let fetch = |pack: u8, decoded: u8| {
            let record = record_of(&[(METHOD_AES.as_slice(), &[19, 0])], pack, decoded);
            let packed = vec![0u8; usize::from(pack)];
            prefetch_encoded_header(
                &mut Cursor::new(archive_with_record(&packed, &record)),
                ROOMY,
                ROOMY,
            )
        };
        assert!(fetch(21, 5).is_ok());
        assert_matches!(fetch(22, 5), Err(FetchFailure::TooLarge));
        assert_matches!(fetch(100, 5), Err(FetchFailure::TooLarge));
    }

    #[test]
    fn the_buffered_header_counts_against_the_memory_limit() {
        let record = record_of(&[(METHOD_AES.as_slice(), &[19, 0])], 21, 5);
        let buffered = record.len() as u64 + 21;
        let fetch = |memory: u64| {
            prefetch_encoded_header(
                &mut Cursor::new(archive_with_record(&[0; 21], &record)),
                ROOMY,
                memory,
            )
        };
        assert!(fetch(buffered).is_ok());
        assert_matches!(fetch(buffered - 1), Err(FetchFailure::Memory));
    }

    fn record_with_aes(properties: &[u8]) -> Vec<u8> {
        record_of(&[(METHOD_AES.as_slice(), properties)], 21, 5)
    }

    #[test]
    fn the_key_comes_from_the_record_that_is_parsed() {
        let derived = record_with_aes(&[19, 0]);
        let raw = record_with_aes(&[0x3F, 0]);
        let key = |record: &[u8]| {
            prefetch_encoded_header(
                &mut Cursor::new(archive_with_record(&[0; 21], record)),
                ROOMY,
                ROOMY,
            )
            .map(|fetched| (fetched.mode, fetched.params.is_some()))
        };
        assert_matches!(key(&derived), Ok((KeyMode::Derived, true)));
        assert_matches!(key(&raw), Ok((KeyMode::RawKey, false)));
    }

    #[test]
    fn a_packed_header_of_several_coders_is_held_to_the_cap_plus_one_aes_block() {
        let fetch = |pack: u8| {
            let record = record_of(
                &[(METHOD_LZMA2, &[1]), (METHOD_AES.as_slice(), &[19, 0])],
                pack,
                5,
            );
            let packed = vec![0u8; usize::from(pack)];
            prefetch_encoded_header(
                &mut Cursor::new(archive_with_record(&packed, &record)),
                60,
                ROOMY,
            )
        };
        assert!(fetch(76).is_ok());
        assert_matches!(fetch(77), Err(FetchFailure::TooLarge));
    }

    #[test]
    fn a_decoded_size_over_the_cap_is_refused() {
        let record = record_of(&[(METHOD_AES.as_slice(), &[19, 0])], 5, 100);
        assert_matches!(
            prefetch_encoded_header(
                &mut Cursor::new(archive_with_record(&[0; 5], &record)),
                50,
                ROOMY
            ),
            Err(FetchFailure::TooLarge)
        );
    }

    #[test]
    fn a_declared_record_over_the_cap_is_refused_before_it_is_read() {
        let mut source = signature(0, 1 << 40);
        source.extend_from_slice(&[0; 8]);
        assert_matches!(
            prefetch_encoded_header(&mut Cursor::new(source), ROOMY, ROOMY),
            Err(FetchFailure::TooLarge)
        );
    }

    #[test]
    fn a_layout_the_probe_does_not_follow_is_unmodelled() {
        let mut plain = signature(0, 1);
        plain.push(property::HEADER);
        assert_matches!(
            prefetch_encoded_header(&mut Cursor::new(plain), ROOMY, ROOMY),
            Err(FetchFailure::Unmodelled),
            "a plain header is not an encoded record"
        );
        assert_matches!(
            prefetch_encoded_header(&mut Cursor::new(EMPTY), ROOMY, ROOMY),
            Err(FetchFailure::Unmodelled),
            "no next header"
        );
        let mut foreign = signature(0, 8);
        foreign[0] ^= 0xFF;
        assert_matches!(
            prefetch_encoded_header(&mut Cursor::new(foreign), ROOMY, ROOMY),
            Err(FetchFailure::Unmodelled)
        );
    }

    #[test]
    fn a_failing_source_is_an_io_failure() {
        assert_matches!(
            prefetch_encoded_header(&mut Cursor::new(vec![1, 2, 3]), ROOMY, ROOMY),
            Err(FetchFailure::Io(_))
        );
    }
}
