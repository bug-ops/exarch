//! Typed refusals for TAR headers that different TAR readers resolve
//! differently.

use crate::closed_enum::closed_enum;
use crate::formats::tar_extension_headers::MAX_PAX_RECORD_BYTES;

closed_enum! {
    /// A numeric header field that must be plain.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::TarHeaderField;
    ///
    /// assert_eq!(TarHeaderField::Checksum.to_string(), "checksum");
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum TarHeaderField {
        /// The `size` field.
        Size => "size",
        /// The `chksum` field.
        Checksum => "checksum",
        /// A GNU sparse map `offset` field.
        SparseOffset => "sparse offset",
        /// A GNU sparse map `numbytes` field.
        SparseLength => "sparse length",
        /// The GNU sparse `realsize` field.
        RealSize => "real size",
    }
}

closed_enum! {
    /// A TAR entry type that has no data and must not declare a payload.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::TarNonRegularKind;
    ///
    /// assert_eq!(TarNonRegularKind::Hardlink.to_string(), "hardlink");
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum TarNonRegularKind {
        /// A directory entry (`5`).
        Directory => "directory",
        /// A symbolic link entry (`2`).
        Symlink => "symlink",
        /// A hard link entry (`1`).
        Hardlink => "hardlink",
        /// A GNU volume label entry (`V`).
        VolumeLabel => "volume label",
    }
}

impl TarNonRegularKind {
    /// The kind of `entry_type`, or `None` for a type that may carry data.
    pub(crate) fn of(entry_type: tar::EntryType) -> Option<Self> {
        match entry_type {
            tar::EntryType::Directory => Some(Self::Directory),
            tar::EntryType::Symlink => Some(Self::Symlink),
            tar::EntryType::Link => Some(Self::Hardlink),
            other if other.as_byte() == b'V' => Some(Self::VolumeLabel),
            _ => None,
        }
    }
}

closed_enum! {
    /// What is wrong with the map of an old GNU sparse entry that
    /// [`TarSparsePolicy::Expand`](crate::TarSparsePolicy) refuses.
    ///
    /// The map is accepted only when `bsdtar`, Python `tarfile` and the `tar`
    /// crate read it to the same bytes; each variant names one rule it breaks.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::SparseMapDefect;
    ///
    /// assert_eq!(SparseMapDefect::PartialSlot.to_string(), "partial slot");
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum SparseMapDefect {
        /// A map slot has only one of its two fields set.
        PartialSlot => "partial slot",
        /// A used slot follows an unused one.
        SlotAfterEnd => "slot after the end of the map",
        /// An extended flag is neither zero nor one.
        ExtendedFlag => "invalid extended flag",
        /// The extension chain does not match the extended flags.
        ExtensionChain => "extension chain mismatch",
        /// A used slot in an extension block has a zero offset.
        ZeroOffsetExtension => "zero offset in an extension block",
        /// A zero-length slot is not the last one.
        InteriorZeroLength => "zero-length slot before the end",
        /// The map uses more than 16384 slots, which this crate does not read.
        TooManySegments => "more than 16384 map slots",
    }
}

/// An extension header whose body the `tar` crate merges into the next entry.
///
/// # Examples
///
/// ```
/// use exarch_core::TarExtensionKind;
///
/// assert_eq!(TarExtensionKind::Pax.typeflag(), b'x');
/// assert_eq!(TarExtensionKind::LongName.to_string(), "GNU long name");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TarExtensionKind {
    /// A local PAX header (`x`).
    Pax,
    /// A GNU long name record (`L`).
    LongName,
    /// A GNU long link record (`K`).
    LongLink,
}

impl TarExtensionKind {
    /// The typeflag byte that introduces this kind of header.
    #[must_use]
    pub const fn typeflag(self) -> u8 {
        match self {
            Self::Pax => b'x',
            Self::LongName => b'L',
            Self::LongLink => b'K',
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Pax => "PAX",
            Self::LongName => "GNU long name",
            Self::LongLink => "GNU long link",
        }
    }

    const fn entry_type_name(self) -> &'static str {
        match self {
            Self::Pax => "XHeader",
            Self::LongName => "GNULongName",
            Self::LongLink => "GNULongLink",
        }
    }
}

impl std::fmt::Display for TarExtensionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The path-like PAX key that a GNU long record duplicates.
///
/// # Examples
///
/// ```
/// use exarch_core::TarPathKey;
///
/// assert_eq!(TarPathKey::LinkPath.to_string(), "linkpath");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TarPathKey {
    /// The `path` key, which a GNU long name record also describes.
    Path,
    /// The `linkpath` key, which a GNU long link record also describes.
    LinkPath,
}

impl TarPathKey {
    /// The key as a PAX record spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::LinkPath => "linkpath",
        }
    }

    const fn long_record(self) -> &'static str {
        match self {
            Self::Path => "name",
            Self::LinkPath => "link",
        }
    }
}

impl std::fmt::Display for TarPathKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A TAR header or extension-header construct that readers such as `bsdtar`
/// and Python `tarfile` resolve differently from the `tar` crate.
///
/// The `String` payloads named `key` are the record key decoded lossily and
/// truncated to 256 bytes. The `path` payloads are the entry path decoded
/// lossily and not truncated. Both exist for display only: never compare them
/// with a real key or path.
///
/// # Examples
///
/// ```
/// use exarch_core::ArchiveError;
/// use exarch_core::TarAmbiguity;
///
/// let err = ArchiveError::TarAmbiguity(TarAmbiguity::ChecksumMismatch);
/// assert_eq!(
///     err.to_string(),
///     "invalid archive: ambiguous TAR header: header checksum does not match the header bytes"
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TarAmbiguity {
    /// A PAX record is not a well-formed `"<len> <key>=<value>\n"` record.
    MalformedRecord,

    /// A PAX record has an empty key.
    EmptyKey,

    /// A PAX record is longer than the 999999 bytes `libarchive` accepts.
    OversizedRecord {
        /// Lossy, truncated key; for display only.
        key: String,
    },

    /// A PAX header repeats a key, so readers disagree on which value wins.
    DuplicateRecord {
        /// Lossy, truncated key; for display only.
        key: String,
    },

    /// A PAX record (`GNU.sparse.*`, `SCHILY.realsize`, `SUN.holesdata`)
    /// changes how the entry data is read, which not every reader supports.
    UnsupportedRecord {
        /// Lossy, truncated key; for display only.
        key: String,
    },

    /// A PAX `size` record is not a decimal number.
    InvalidSize,

    /// A global PAX header carries `path`, `linkpath` or `size`, which some
    /// readers apply to every later entry.
    GlobalOverride {
        /// Lossy, truncated key; for display only.
        key: String,
    },

    /// A global PAX header is larger than the metadata limit.
    GlobalTooLarge {
        /// Declared size of the header body.
        size: u64,
        /// Configured metadata limit.
        limit: u64,
    },

    /// A global PAX header follows a local PAX header.
    LocalBeforeGlobal,

    /// A global PAX header follows a GNU long name or link record.
    LongRecordBeforeGlobal,

    /// A PAX record and a GNU long record both describe the same entry.
    StackedLongRecord {
        /// The PAX key that the GNU long record duplicates.
        key: TarPathKey,
    },

    /// A PAX `size` record shares an extension chain with a GNU long name or
    /// link record, so readers disagree on where the entry's data ends.
    StackedSizeRecord,

    /// An `x`, `L` or `K` header without a ustar or GNU magic.
    UnrecognizedHeader {
        /// The kind of extension header.
        kind: TarExtensionKind,
    },

    /// A GNU sparse entry, which
    /// [`TarSparsePolicy::Refuse`](crate::TarSparsePolicy) (the default)
    /// rejects.
    SparseEntry,

    /// A header field is not a plain octal or base-256 number.
    NonCanonicalNumber {
        /// The offending field.
        field: TarHeaderField,
    },

    /// A header has a `prefix` field but no ustar magic.
    PrefixWithoutUstar,

    /// The header checksum does not match the header bytes.
    ChecksumMismatch,

    /// An entry is preceded by two extension headers of the same kind.
    DuplicateExtensionHeader {
        /// The repeated kind.
        kind: TarExtensionKind,
    },

    /// The bytes read before an entry do not end at the position of its
    /// header.
    WindowMismatch,

    /// The padding after an extension header body holds non-zero bytes, which
    /// some readers parse as further records.
    NonZeroPadding,

    /// A GNU long name or link body is not a single NUL-terminated string.
    MalformedLongRecord {
        /// The kind of extension header.
        kind: TarExtensionKind,
    },

    /// A directory, symbolic link, hard link or volume label entry declares a
    /// payload, which some readers skip as data and others parse as further
    /// headers.
    NonRegularPayload {
        /// The entry type.
        kind: TarNonRegularKind,
        /// Declared payload size in bytes.
        size: u64,
        /// Lossy entry path; for display only.
        path: String,
    },

    /// A regular entry whose name ends in `/` declares a payload, so it is a
    /// directory to some readers and a file to others.
    DirectoryNamedPayload {
        /// Declared payload size in bytes.
        size: u64,
        /// Lossy entry path; for display only.
        path: String,
    },

    /// A local extension header precedes a GNU volume label. The `tar` crate
    /// merges it into the label, while `bsdtar` applies it to the next member,
    /// so the two read a different name for that member.
    ExtensionBeforeLabel {
        /// The kind of extension header.
        kind: TarExtensionKind,
    },

    /// The map of a GNU sparse entry breaks a rule that
    /// [`TarSparsePolicy::Expand`](crate::TarSparsePolicy) enforces: readers
    /// would interpret it differently, or it is malformed, or it uses more
    /// map slots than this crate reads.
    SparseMap {
        /// What is wrong with the map.
        defect: SparseMapDefect,
    },
}

closed_enum! {
    /// Why a TAR header was refused, which decides whether the archive is
    /// claimed to be intact and which setting, if any, would accept it.
    ///
    /// Every [`TarAmbiguity`] has exactly one kind, given by
    /// [`TarAmbiguity::refusal_kind`]; front ends read it instead of
    /// classifying variants themselves.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::TarAmbiguity;
    /// use exarch_core::TarRefusalKind;
    ///
    /// assert_eq!(
    ///     TarAmbiguity::SparseEntry.refusal_kind(),
    ///     TarRefusalKind::SparseOptIn
    /// );
    /// assert_eq!(TarRefusalKind::SparseOptIn.as_str(), "SPARSE_OPT_IN");
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum TarRefusalKind {
        /// A header or record that is not valid TAR; no option relaxes it.
        Malformed => "MALFORMED",
        /// Structurally valid, but readers disagree on what it means, so it
        /// is refused deliberately; no option relaxes it.
        Ambiguous => "AMBIGUOUS",
        /// A construct that exarch does not read; other tools may.
        Unsupported => "UNSUPPORTED",
        /// A global PAX header over the metadata limit, which
        /// `max_tar_metadata_bytes` raises (the Rust API only).
        MetadataLimit => "METADATA_LIMIT",
        /// A GNU sparse entry, refused by default; `tar_sparse = expand`
        /// reads it when its map is unambiguous
        /// and within the slot limit.
        SparseOptIn => "SPARSE_OPT_IN",
    }
}

impl TarAmbiguity {
    /// Why this header was refused.
    ///
    /// The match has no wildcard, so a variant added to [`TarAmbiguity`] does
    /// not compile until it is classified here.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::TarAmbiguity;
    /// use exarch_core::TarRefusalKind;
    ///
    /// assert_eq!(
    ///     TarAmbiguity::ChecksumMismatch.refusal_kind(),
    ///     TarRefusalKind::Malformed
    /// );
    /// ```
    #[must_use]
    pub const fn refusal_kind(&self) -> TarRefusalKind {
        match self {
            Self::SparseEntry => TarRefusalKind::SparseOptIn,
            Self::UnsupportedRecord { .. }
            | Self::SparseMap {
                defect: SparseMapDefect::TooManySegments,
            } => TarRefusalKind::Unsupported,
            Self::GlobalTooLarge { .. } => TarRefusalKind::MetadataLimit,
            Self::OversizedRecord { .. }
            | Self::DuplicateRecord { .. }
            | Self::GlobalOverride { .. }
            | Self::LocalBeforeGlobal
            | Self::LongRecordBeforeGlobal
            | Self::StackedLongRecord { .. }
            | Self::StackedSizeRecord
            | Self::PrefixWithoutUstar
            | Self::DuplicateExtensionHeader { .. }
            | Self::NonZeroPadding
            | Self::NonRegularPayload { .. }
            | Self::DirectoryNamedPayload { .. }
            | Self::ExtensionBeforeLabel { .. }
            | Self::SparseMap { .. } => TarRefusalKind::Ambiguous,
            Self::MalformedRecord
            | Self::EmptyKey
            | Self::InvalidSize
            | Self::UnrecognizedHeader { .. }
            | Self::NonCanonicalNumber { .. }
            | Self::ChecksumMismatch
            | Self::MalformedLongRecord { .. }
            | Self::WindowMismatch => TarRefusalKind::Malformed,
        }
    }
}

impl std::fmt::Display for TarAmbiguity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedRecord => f.write_str("malformed PAX record"),
            Self::EmptyKey => f.write_str("PAX record with an empty key"),
            Self::OversizedRecord { key } => write!(
                f,
                "PAX record {key:?} is longer than {MAX_PAX_RECORD_BYTES} bytes"
            ),
            Self::DuplicateRecord { key } => write!(f, "duplicate PAX record {key:?}"),
            Self::UnsupportedRecord { key } => write!(f, "PAX record {key:?} is not supported"),
            Self::InvalidSize => f.write_str("PAX `size` record is not a decimal number"),
            Self::GlobalOverride { key } => {
                write!(f, "global PAX record {key:?} would apply to later entries")
            }
            Self::GlobalTooLarge { size, limit } => write!(
                f,
                "global PAX header ({size} bytes) exceeds the metadata limit of {limit} bytes"
            ),
            Self::LocalBeforeGlobal => f.write_str("global PAX header follows a local PAX header"),
            Self::LongRecordBeforeGlobal => {
                f.write_str("global PAX header follows a GNU long name or link record")
            }
            Self::StackedLongRecord { key } => write!(
                f,
                "PAX `{key}` record and a GNU long {} record both describe the same entry",
                key.long_record()
            ),
            Self::StackedSizeRecord => f.write_str(
                "PAX `size` record and a GNU long name or link record share one extension chain",
            ),
            Self::UnrecognizedHeader { kind } => write!(
                f,
                "extension header {} lacks a ustar or GNU magic",
                kind.entry_type_name()
            ),
            Self::SparseEntry => {
                f.write_str("GNU sparse entries are refused unless tar_sparse is expand")
            }
            Self::NonCanonicalNumber { field } => write!(
                f,
                "header {field} field is not a plain octal or base-256 number"
            ),
            Self::PrefixWithoutUstar => {
                f.write_str("header carries a prefix field without a ustar magic")
            }
            Self::ChecksumMismatch => {
                f.write_str("header checksum does not match the header bytes")
            }
            Self::DuplicateExtensionHeader { kind } => {
                write!(f, "duplicate {kind} extension header")
            }
            Self::NonZeroPadding => {
                f.write_str("extension header body is followed by non-zero padding")
            }
            Self::MalformedLongRecord { kind } => {
                write!(
                    f,
                    "{kind} extension header is not a single NUL-terminated string"
                )
            }
            Self::WindowMismatch => {
                f.write_str("bytes read before the entry do not match the position of its header")
            }
            Self::NonRegularPayload { kind, size, path } => {
                write!(f, "{kind} entry declares a {size} byte payload: {path}")
            }
            Self::DirectoryNamedPayload { size, path } => {
                write!(
                    f,
                    "file entry with a directory name carries {size} bytes: {path}"
                )
            }
            Self::ExtensionBeforeLabel { kind } => {
                write!(f, "a {kind} header precedes a volume label")
            }
            Self::SparseMap { defect } => write!(f, "GNU sparse map: {defect}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_messages_are_pinned() {
        let directory = TarAmbiguity::NonRegularPayload {
            kind: TarNonRegularKind::Directory,
            size: 1024,
            path: "x/".into(),
        };
        assert_eq!(
            directory.to_string(),
            "directory entry declares a 1024 byte payload: x/"
        );
        let named = TarAmbiguity::DirectoryNamedPayload {
            size: 3,
            path: "d/".into(),
        };
        let hardlink = TarAmbiguity::NonRegularPayload {
            kind: TarNonRegularKind::Hardlink,
            size: 2,
            path: "l".into(),
        };
        assert_eq!(
            hardlink.to_string(),
            "hardlink entry declares a 2 byte payload: l"
        );
        assert_eq!(
            named.to_string(),
            "file entry with a directory name carries 3 bytes: d/"
        );
    }

    #[test]
    fn non_regular_kinds_display_in_lower_case_like_their_siblings() {
        use crate::error::zip_inconsistency::ZipNonRegularKind;

        let spellings: Vec<_> = TarNonRegularKind::ALL
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            spellings,
            ["directory", "symlink", "hardlink", "volume label"]
        );
        for kind in TarNonRegularKind::ALL {
            assert_eq!(kind.as_str(), kind.to_string());
            assert_eq!(kind.to_string(), kind.to_string().to_lowercase());
        }
        assert_eq!(
            TarNonRegularKind::Directory.to_string(),
            ZipNonRegularKind::Directory.to_string()
        );
    }

    #[test]
    fn volume_label_messages_are_pinned() {
        let payload = TarAmbiguity::NonRegularPayload {
            kind: TarNonRegularKind::VolumeLabel,
            size: 1024,
            path: "label".into(),
        };
        assert_eq!(
            payload.to_string(),
            "volume label entry declares a 1024 byte payload: label"
        );
        let cases = [
            (
                TarExtensionKind::Pax,
                "a PAX header precedes a volume label",
            ),
            (
                TarExtensionKind::LongName,
                "a GNU long name header precedes a volume label",
            ),
            (
                TarExtensionKind::LongLink,
                "a GNU long link header precedes a volume label",
            ),
        ];
        for (kind, text) in cases {
            assert_eq!(
                TarAmbiguity::ExtensionBeforeLabel { kind }.to_string(),
                text
            );
        }
    }

    #[test]
    fn only_the_label_typeflag_maps_to_the_volume_label_kind() {
        assert_eq!(
            TarNonRegularKind::of(tar::EntryType::new(b'V')),
            Some(TarNonRegularKind::VolumeLabel)
        );
        assert_eq!(TarNonRegularKind::of(tar::EntryType::new(b'D')), None);
        assert_eq!(TarNonRegularKind::of(tar::EntryType::Regular), None);
    }

    #[test]
    fn a_symlink_payload_message_uses_the_lower_case_kind() {
        let symlink = TarAmbiguity::NonRegularPayload {
            kind: TarNonRegularKind::Symlink,
            size: 9,
            path: "s".into(),
        };
        assert_eq!(
            symlink.to_string(),
            "symlink entry declares a 9 byte payload: s"
        );
    }

    #[test]
    fn extension_kind_messages_are_pinned() {
        let cases = [
            (TarExtensionKind::Pax, "PAX", "XHeader"),
            (TarExtensionKind::LongName, "GNU long name", "GNULongName"),
            (TarExtensionKind::LongLink, "GNU long link", "GNULongLink"),
        ];
        for (kind, name, entry_type) in cases {
            assert_eq!(kind.to_string(), name);
            assert_eq!(
                TarAmbiguity::DuplicateExtensionHeader { kind }.to_string(),
                format!("duplicate {name} extension header")
            );
            assert_eq!(
                TarAmbiguity::MalformedLongRecord { kind }.to_string(),
                format!("{name} extension header is not a single NUL-terminated string")
            );
            assert_eq!(
                TarAmbiguity::UnrecognizedHeader { kind }.to_string(),
                format!("extension header {entry_type} lacks a ustar or GNU magic")
            );
        }
    }
}
