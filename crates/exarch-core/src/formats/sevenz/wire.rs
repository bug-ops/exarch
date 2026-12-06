//! The 7z wire format: the constants and the checksum every reader and writer
//! of 7z bytes in exarch shares.
//!
//! The header probe reads these bytes, the raw-key patch rewrites them and the
//! format detector recognises them. Each value is declared here once, so the
//! reader and the writer cannot disagree about it.

/// The six signature bytes every 7z archive starts with.
pub(crate) const MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

/// Size of the fixed signature header that precedes the packed streams.
pub(crate) const SIGNATURE_HEADER_LEN: usize = 32;

/// [`SIGNATURE_HEADER_LEN`] as a stream offset.
pub(crate) const SIGNATURE_HEADER_SIZE: u64 = at(SIGNATURE_HEADER_LEN);

/// A signature-header field offset as a stream offset.
pub(crate) const fn at(offset: usize) -> u64 {
    offset as u64
}

/// Byte offsets of the fields of the signature header.
pub(crate) mod start_header {
    use super::SIGNATURE_HEADER_LEN;

    /// CRC-32 of the start header (the 20 bytes from [`NEXT_OFFSET`]).
    pub(crate) const START_CRC: usize = 8;
    /// Offset of the next header from the end of the signature header.
    pub(crate) const NEXT_OFFSET: usize = 12;
    /// Size of the next header.
    pub(crate) const NEXT_SIZE: usize = 20;
    /// CRC-32 of the next header.
    pub(crate) const NEXT_CRC: usize = 28;
    /// The bytes [`START_CRC`] covers.
    pub(crate) const COVERED: std::ops::Range<usize> = NEXT_OFFSET..SIGNATURE_HEADER_LEN;
}

/// Property ids of the header records.
pub(crate) mod property {
    pub(crate) const END: u8 = 0x00;
    pub(crate) const HEADER: u8 = 0x01;
    pub(crate) const ARCHIVE_PROPERTIES: u8 = 0x02;
    pub(crate) const ADDITIONAL_STREAMS_INFO: u8 = 0x03;
    pub(crate) const MAIN_STREAMS_INFO: u8 = 0x04;
    pub(crate) const FILES_INFO: u8 = 0x05;
    pub(crate) const PACK_INFO: u8 = 0x06;
    pub(crate) const UNPACK_INFO: u8 = 0x07;
    pub(crate) const SUBSTREAMS_INFO: u8 = 0x08;
    pub(crate) const SIZE: u8 = 0x09;
    pub(crate) const CRC: u8 = 0x0A;
    pub(crate) const FOLDER: u8 = 0x0B;
    pub(crate) const CODERS_UNPACK_SIZE: u8 = 0x0C;
    pub(crate) const NUM_UNPACK_STREAM: u8 = 0x0D;
    pub(crate) const NAME: u8 = 0x11;
    pub(crate) const ENCODED_HEADER: u8 = 0x17;
}

/// Coder flag: the coder record carries properties.
pub(crate) const CODER_HAS_PROPERTIES: u8 = 0x20;

/// Method id of the AES-256 + SHA-256 coder.
pub(crate) const METHOD_AES: [u8; 4] = [0x06, 0xF1, 0x07, 0x01];

/// CRC-32 of `bytes`, as every 7z checksum is computed.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}
