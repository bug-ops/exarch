//! Builder for well-formed old GNU sparse TAR members (typeflag `S`).

#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "test helper over fixed header offsets and small sizes"
)]

const BLOCK: usize = 512;
const HEADER_SLOTS: usize = 4;
const CHAIN_SLOTS: usize = 21;
const SLOT_BYTES: usize = 24;
const SLOTS_AT: usize = 386;
const EXTENDED_AT: usize = 482;
const REAL_SIZE_AT: usize = 483;
const CHAIN_EXTENDED_AT: usize = 504;
const CHECKSUM: std::ops::Range<usize> = 148..156;

fn octal(value: u64) -> [u8; 12] {
    let mut field = [0u8; 12];
    field[..11].copy_from_slice(format!("{value:011o}").as_bytes());
    field
}

fn slot(offset: u64, length: u64) -> [u8; SLOT_BYTES] {
    let mut slot = [0u8; SLOT_BYTES];
    slot[..12].copy_from_slice(&octal(offset));
    slot[12..].copy_from_slice(&octal(length));
    slot
}

/// A one-member archive named `name`, ended by two zero blocks: an old GNU
/// sparse entry whose `regions` are `(offset, bytes)` in ascending order in a
/// file of `realsize` bytes. Slots past the four of the header go into
/// extension blocks, and a trailing hole is marked by a zero-length slot at
/// `realsize`, as GNU tar writes it. Every region but the last must be a
/// multiple of 512 bytes long.
#[must_use]
pub fn sparse_archive(name: &str, regions: &[(u64, Vec<u8>)], realsize: u64) -> Vec<u8> {
    let data: Vec<u8> = regions
        .iter()
        .flat_map(|(_, bytes)| bytes.clone())
        .collect();
    let end = regions
        .last()
        .map_or(0, |(offset, bytes)| offset + bytes.len() as u64);
    let marker = (end < realsize).then_some((realsize, 0));
    let slots: Vec<[u8; SLOT_BYTES]> = regions
        .iter()
        .map(|(offset, bytes)| (*offset, bytes.len() as u64))
        .chain(marker)
        .map(|(offset, length)| slot(offset, length))
        .collect();
    let (in_header, in_chain) = slots.split_at(slots.len().min(HEADER_SLOTS));

    let mut header = [0u8; BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[124..136].copy_from_slice(&octal(data.len() as u64));
    header[156] = b'S';
    header[257..265].copy_from_slice(b"ustar  \0");
    for (index, slot) in in_header.iter().enumerate() {
        let at = SLOTS_AT + index * SLOT_BYTES;
        header[at..at + SLOT_BYTES].copy_from_slice(slot);
    }
    header[EXTENDED_AT] = u8::from(!in_chain.is_empty());
    header[REAL_SIZE_AT..REAL_SIZE_AT + 12].copy_from_slice(&octal(realsize));
    header[CHECKSUM].fill(b' ');
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());

    let mut bytes = header.to_vec();
    let blocks: Vec<&[[u8; SLOT_BYTES]]> = in_chain.chunks(CHAIN_SLOTS).collect();
    for (index, block_slots) in blocks.iter().enumerate() {
        let mut block = [0u8; BLOCK];
        for (at, slot) in block_slots.iter().enumerate() {
            block[at * SLOT_BYTES..(at + 1) * SLOT_BYTES].copy_from_slice(slot);
        }
        block[CHAIN_EXTENDED_AT] = u8::from(index + 1 < blocks.len());
        bytes.extend_from_slice(&block);
    }
    bytes.extend_from_slice(&data);
    bytes.resize(bytes.len().next_multiple_of(BLOCK) + 2 * BLOCK, 0);
    bytes
}
