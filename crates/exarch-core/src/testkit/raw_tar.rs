//! Hand-built TAR header blocks for hostile and malformed archives.
//!
//! [`RawHeader`] writes the fields the `tar` crate refuses to write and keeps
//! the checksum right, so an archive is refused for the field under test and
//! not for a broken header. A wrong checksum has to be asked for with
//! [`RawHeader::checksum_field`].

#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "test helper over fixed header offsets and small sizes"
)]

use std::ops::Range;

/// Size of a TAR block.
pub const BLOCK: usize = 512;
/// Sparse map slots that fit in the header of an old GNU sparse member.
pub const HEADER_SLOTS: usize = 4;
/// Sparse map slots that fit in one extension block.
pub const CHAIN_SLOTS: usize = 21;

/// A 12-byte numeric field.
pub type Number = [u8; 12];
/// One sparse map slot: an offset field and a length field.
pub type Slot = [u8; 24];

const NAME: Range<usize> = 0..100;
const MODE: Range<usize> = 100..108;
const UID: Range<usize> = 108..116;
const GID: Range<usize> = 116..124;
const SIZE: Range<usize> = 124..136;
const MTIME: Range<usize> = 136..148;
const CHECKSUM: Range<usize> = 148..156;
const TYPE_FLAG: usize = 156;
const LINK_NAME: Range<usize> = 157..257;
const MAGIC: Range<usize> = 257..265;
const SLOTS_AT: usize = 386;
const SLOT_BYTES: usize = size_of::<Slot>();
const EXTENDED_AT: usize = 482;
const REAL_SIZE: Range<usize> = 483..495;
const CHAIN_EXTENDED_AT: usize = CHAIN_SLOTS * SLOT_BYTES;

/// Type flag of a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeFlag {
    /// `0`, a regular file.
    Regular,
    /// `1`, a hard link.
    HardLink,
    /// `2`, a symbolic link.
    Symlink,
    /// `5`, a directory.
    Directory,
    /// `L`, a GNU long name record.
    GnuLongName,
    /// `K`, a GNU long link record.
    GnuLongLink,
    /// `S`, an old GNU sparse member.
    GnuSparse,
    /// `x`, a local PAX header.
    PaxLocal,
    /// Any other byte, also one no format defines.
    Other(u8),
}

impl TypeFlag {
    const fn byte(self) -> u8 {
        match self {
            Self::Regular => b'0',
            Self::HardLink => b'1',
            Self::Symlink => b'2',
            Self::Directory => b'5',
            Self::GnuLongName => b'L',
            Self::GnuLongLink => b'K',
            Self::GnuSparse => b'S',
            Self::PaxLocal => b'x',
            Self::Other(byte) => byte,
        }
    }
}

impl From<u8> for TypeFlag {
    fn from(byte: u8) -> Self {
        match byte {
            b'0' => Self::Regular,
            b'1' => Self::HardLink,
            b'2' => Self::Symlink,
            b'5' => Self::Directory,
            b'L' => Self::GnuLongName,
            b'K' => Self::GnuLongLink,
            b'S' => Self::GnuSparse,
            b'x' => Self::PaxLocal,
            other => Self::Other(other),
        }
    }
}

/// Magic and version of a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Magic {
    /// `"ustar  \0"`, as GNU tar writes it. Readers process long name records
    /// and sparse maps only under it.
    Gnu,
    /// `"ustar\0"` and version `"00"` (POSIX).
    Ustar,
    /// Zero bytes: neither.
    Absent,
}

/// `value` as a numeric field: octal when it fits in eleven digits, GNU
/// base-256 otherwise.
#[must_use]
pub fn number(value: u64) -> Number {
    let mut field = [0u8; 12];
    let digits = format!("{value:011o}");
    if digits.len() < field.len() {
        field[..11].copy_from_slice(digits.as_bytes());
    } else {
        field[4..].copy_from_slice(&value.to_be_bytes());
        field[0] = 0x80;
    }
    field
}

/// A sparse map slot of two numeric fields, taken as they are.
#[must_use]
pub fn slot(offset: Number, length: Number) -> Slot {
    let mut slot = [0u8; SLOT_BYTES];
    slot[..12].copy_from_slice(&offset);
    slot[12..].copy_from_slice(&length);
    slot
}

/// An extension block of a sparse map, with `extended` as its flag.
///
/// # Panics
///
/// Panics for more than [`CHAIN_SLOTS`] slots.
#[must_use]
pub fn extension_block(slots: &[Slot], extended: u8) -> [u8; BLOCK] {
    assert!(slots.len() <= CHAIN_SLOTS, "{} slots", slots.len());
    let mut block = [0u8; BLOCK];
    for (index, slot) in slots.iter().enumerate() {
        block[index * SLOT_BYTES..][..SLOT_BYTES].copy_from_slice(slot);
    }
    block[CHAIN_EXTENDED_AT] = extended;
    block
}

/// One header block under construction.
#[derive(Debug, Clone)]
pub struct RawHeader {
    block: [u8; BLOCK],
    checksum: Option<[u8; 8]>,
}

impl RawHeader {
    /// A header of mode `0644` with zero owner, size and time and
    /// [`Magic::Ustar`]. A name of more than 100 bytes is cut.
    #[must_use]
    pub fn new(name: &[u8], type_flag: TypeFlag) -> Self {
        let mut header = Self {
            block: [0u8; BLOCK],
            checksum: None,
        };
        header.text(NAME, name);
        header.block[MODE].copy_from_slice(b"0000644\0");
        header.block[UID].copy_from_slice(b"0000000\0");
        header.block[GID].copy_from_slice(b"0000000\0");
        header.block[SIZE].copy_from_slice(&number(0));
        header.block[MTIME].copy_from_slice(&number(0));
        header.block[TYPE_FLAG] = type_flag.byte();
        header.magic(Magic::Ustar)
    }

    /// An old GNU sparse member that stores `physical` bytes of a file of
    /// `real_size` bytes, mapped by `(offset, length)` slots.
    ///
    /// # Panics
    ///
    /// Panics for more than [`HEADER_SLOTS`] slots; later ones belong in an
    /// [`extension_block`].
    #[must_use]
    pub fn sparse(name: &[u8], physical: u64, real_size: u64, slots: &[(u64, u64)]) -> Self {
        let header = Self::new(name, TypeFlag::GnuSparse)
            .magic(Magic::Gnu)
            .size(physical)
            .real_size_field(number(real_size));
        slots
            .iter()
            .enumerate()
            .fold(header, |header, (index, (offset, length))| {
                header.sparse_slot(index, slot(number(*offset), number(*length)))
            })
    }

    /// Declares `size` bytes of data.
    #[must_use]
    pub fn size(self, size: u64) -> Self {
        self.size_field(number(size))
    }

    /// Sets the size field as it is, to build a number a reader must refuse.
    #[must_use]
    pub fn size_field(mut self, field: Number) -> Self {
        self.block[SIZE].copy_from_slice(&field);
        self
    }

    /// Sets the magic and version.
    #[must_use]
    pub fn magic(mut self, magic: Magic) -> Self {
        self.block[MAGIC].copy_from_slice(match magic {
            Magic::Gnu => b"ustar  \0",
            Magic::Ustar => b"ustar\x0000",
            Magic::Absent => &[0u8; 8],
        });
        self
    }

    /// Sets the link target; one of more than 100 bytes is cut.
    #[must_use]
    pub fn link_name(mut self, target: &[u8]) -> Self {
        self.text(LINK_NAME, target);
        self
    }

    /// Leaves the user and group id fields zero bytes, not octal zeros.
    #[must_use]
    pub fn without_owner(mut self) -> Self {
        self.block[UID].fill(0);
        self.block[GID].fill(0);
        self
    }

    /// Leaves the modification time field zero bytes, not octal zeros.
    #[must_use]
    pub fn without_time(mut self) -> Self {
        self.block[MTIME].fill(0);
        self
    }

    /// Writes a slot of the sparse map.
    ///
    /// # Panics
    ///
    /// Panics when `index` is past the [`HEADER_SLOTS`] of a header.
    #[must_use]
    pub fn sparse_slot(mut self, index: usize, slot: Slot) -> Self {
        assert!(index < HEADER_SLOTS, "slot {index} is not in the header");
        self.block[SLOTS_AT + index * SLOT_BYTES..][..SLOT_BYTES].copy_from_slice(&slot);
        self
    }

    /// Sets the flag that says an extension block follows.
    #[must_use]
    pub fn extended(mut self, flag: u8) -> Self {
        self.block[EXTENDED_AT] = flag;
        self
    }

    /// Sets the real size of a sparse member, as a field taken as it is.
    #[must_use]
    pub fn real_size_field(mut self, field: Number) -> Self {
        self.block[REAL_SIZE].copy_from_slice(&field);
        self
    }

    /// Writes `field` in place of the computed checksum, to build a header a
    /// reader must refuse.
    #[must_use]
    pub fn checksum_field(mut self, field: [u8; 8]) -> Self {
        self.checksum = Some(field);
        self
    }

    /// The header block.
    #[must_use]
    pub fn finish(mut self) -> [u8; BLOCK] {
        let field = self.checksum.unwrap_or_else(|| {
            self.block[CHECKSUM].fill(b' ');
            let sum: u32 = self.block.iter().map(|&byte| u32::from(byte)).sum();
            let mut field = [0u8; 8];
            field.copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            field
        });
        self.block[CHECKSUM].copy_from_slice(&field);
        self.block
    }

    fn text(&mut self, field: Range<usize>, text: &[u8]) {
        let field = &mut self.block[field];
        let len = text.len().min(field.len());
        field[..len].copy_from_slice(&text[..len]);
    }
}
