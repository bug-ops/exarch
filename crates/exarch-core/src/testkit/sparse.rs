//! Builder for well-formed old GNU sparse TAR members (typeflag `S`).

#![expect(
    clippy::arithmetic_side_effects,
    reason = "test helper over small sizes"
)]

use super::raw_tar::BLOCK;
use super::raw_tar::CHAIN_SLOTS;
use super::raw_tar::HEADER_SLOTS;
use super::raw_tar::Magic;
use super::raw_tar::RawHeader;
use super::raw_tar::Slot;
use super::raw_tar::TypeFlag;
use super::raw_tar::extension_block;
use super::raw_tar::number;
use super::raw_tar::slot;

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
    let slots: Vec<Slot> = regions
        .iter()
        .map(|(offset, bytes)| (*offset, bytes.len() as u64))
        .chain(marker)
        .map(|(offset, length)| slot(number(offset), number(length)))
        .collect();
    let (in_header, in_chain) = slots.split_at(slots.len().min(HEADER_SLOTS));

    let header = RawHeader::new(name.as_bytes(), TypeFlag::GnuSparse)
        .magic(Magic::Gnu)
        .without_owner()
        .without_time()
        .size(data.len() as u64)
        .extended(u8::from(!in_chain.is_empty()))
        .real_size_field(number(realsize));
    let mut bytes = in_header
        .iter()
        .enumerate()
        .fold(header, |header, (index, slot)| {
            header.sparse_slot(index, *slot)
        })
        .finish()
        .to_vec();
    let blocks: Vec<&[Slot]> = in_chain.chunks(CHAIN_SLOTS).collect();
    for (index, block_slots) in blocks.iter().enumerate() {
        let extended = u8::from(index + 1 < blocks.len());
        bytes.extend_from_slice(&extension_block(block_slots, extended));
    }
    bytes.extend_from_slice(&data);
    bytes.resize(bytes.len().next_multiple_of(BLOCK) + 2 * BLOCK, 0);
    bytes
}
