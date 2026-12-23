//! ZIP archive format extraction.
//!
//! This module provides secure extraction of ZIP archives with comprehensive
//! security validation. Supported features:
//!
//! - **ZIP format** (PKZIP 2.0+)
//! - **Compression methods**: Stored, DEFLATE, BZIP2, ZSTD (DEFLATE64 is
//!   refused)
//! - **Symlinks**: Via Unix extended file attributes
//! - **Central directory**: Random access to entries
//!
//! # Central Directory Structure
//!
//! Unlike TAR's linear stream, ZIP archives have a central directory at the
//! end:
//!
//! ```text
//! [File 1 Data] [File 2 Data] ... [Central Directory] [End Record]
//! ```
//!
//! This allows:
//! - Random access to any entry without scanning entire archive
//! - Metadata lookup before extraction
//! - Better zip bomb detection (know all sizes upfront)
//!
//! **Trade-off:** Requires seekable reader (`Read + Seek`).
//!
//! # Compression Support
//!
//! Each ZIP entry is independently compressed:
//!
//! | Method | Feature Flag | Typical Use |
//! |--------|--------------|-------------|
//! | Stored | (built-in) | No compression |
//! | DEFLATE | `deflate` | Standard compression (ZIP default) |
//! | DEFLATE64 | (not compiled in) | Refused at open as an unsupported method |
//! | BZIP2 | `bzip2` | Better compression ratio |
//! | ZSTD | `zstd` | Modern fast compression |
//!
//! Decompression is transparent during extraction.
//!
//! # Security Features
//!
//! All entries are validated through the security layer:
//!
//! - **Path traversal prevention** (rejects `../`, absolute paths)
//! - **Quota enforcement** (file size, count, total size)
//! - **Zip bomb detection** (per-entry and aggregate compression ratios)
//! - **Symlink escape detection** (symlinks must point within extraction
//!   directory)
//! - **Permission sanitization** (strips setuid/setgid/sticky bits)
//! - **Encryption policy** (`WinZip` AES with a password; `ZipCrypto` refused)
//! - **Structural consistency** (local headers, duplicate names, overlapping
//!   entries, records and headers the central directory does not account for;
//!   see [`ZipConsistencyPolicy`] and `zip_structure`)
//!
//! # Entry Type Support
//!
//! | Entry Type | Supported | Detection Method |
//! |------------|-----------|------------------|
//! | Regular files | ✅ Yes | Default entry type |
//! | Directories | ✅ Yes | Name ends with `/` or explicit flag |
//! | Symlinks | ✅ Yes | Unix external attributes (mode & 0o120000) |
//! | Hardlinks | ❌ No | Not part of ZIP spec |
//!
//! ## Symlink Handling
//!
//! ZIP symlinks are platform-specific:
//!
//! - **Unix**: Symlink target stored as file data, mode indicates symlink type
//! - **Windows**: No native symlink support in ZIP
//! - **Detection**: Check Unix external file attributes for `S_IFLNK` mode
//!
//! # Password-Protected Archives
//!
//! **Security Policy:** with the `encryption` feature, entries encrypted with
//! `WinZip` AES are decrypted when a password is supplied, then decompressed
//! and validated like any other entry. `ZipCrypto` (weak cipher, 1-in-256
//! verifier false accepts) is always refused as `WeakEncryptionRefused`.
//!
//! - Opening refuses `ZipCrypto` entries; AES entries pass admission, and a
//!   listing without a password marks them unverified.
//! - A password is needed only for an encrypted entry the selection certainly
//!   extracts. An encrypted entry (file, directory or symlink) the selection
//!   leaves out has its payload never read, with or without a password, but
//!   still fails path validation and counts as skipped like any entry. An entry
//!   that only a later filter skips (the extension allowlist) still needs the
//!   password.
//! - Extraction that selects an encrypted entry without a password fails
//!   `PasswordRequired`, and with a wrong one `WrongPassword`, before it writes
//!   anything.
//! - An entry is always read to its end, so the AES authentication code is
//!   checked (`AuthenticationFailed` on mismatch) before the entry is
//!   published.
//! - The census cannot see inside an encrypted entry: it neither decodes it nor
//!   searches its data for hidden records.
//!
//! # Examples
//!
//! Custom security configuration:
//!
//! ```no_run
//! use exarch_core::ExtractionOptions;
//! use exarch_core::Limit;
//! use exarch_core::SecurityConfig;
//! use exarch_core::non_zero;
//! use exarch_core::ratio_limit;
//!
//! let mut config = SecurityConfig::default();
//! config.allowed.symlinks = exarch_core::Admit::Allow; // Allow symlinks
//! config.max_file_size = Limit::Bounded(non_zero!(100 * 1024 * 1024)); // 100 MB per file
//! config.max_compression_ratio = ratio_limit!(100.0); // Allow 100:1 compression
//! // ... extract with config
//! ```

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::Read;
use std::io::Seek;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use typed_path::Utf8Components;
use typed_path::Utf8WindowsComponent;
use typed_path::Utf8WindowsPath;
use zip::ZipArchive as ZipReader;

use crate::ArchiveError;
use crate::DecodeReuse;
use crate::EntryPosition;
use crate::EntryTotal;
use crate::ExtractionOptions;
use crate::ExtractionReport;
use crate::Malformation;
use crate::ManifestEntryType;
use crate::MemorySink;
use crate::ProgressCallback;
use crate::RepeatedPaths;
use crate::Result;
use crate::ReuseLimit;
use crate::SecurityConfig;
use crate::SinkOptions;
use crate::VerificationIssue;
use crate::VerificationOptions;
use crate::Violation;
use crate::ZipConsistencyPolicy;
use crate::ZipEntryIndex;
use crate::ZipInconsistency;
use crate::encryption::Credentials;
use crate::security::Compressed;
use crate::security::RawMode;
use crate::security::Uncompressed;
use crate::selection::Decision;
use crate::selection::EntryShape;
use crate::sink::SinkReuse;

use crate::copy::declared_size_exceeded;
use crate::formats::occupant::repeated_path_between;
use crate::inspection::integrity::DecodeFailure;
use crate::inspection::integrity::DecodeOutcome;
use crate::inspection::integrity::IntegrityPass;
use crate::inspection::integrity::Slot;
use crate::security::admitted::EntrySize;
use crate::security::fs_view::LinkKind;
use crate::security::validator::EntryPath;
use crate::security::validator::Lazily;
use crate::security::validator::NodeKind;
use crate::security::validator::require_non_empty_name;
use crate::security::zipbomb::DeclaredCompressedBudget;
use crate::types::safe_path::stream_separator_error;

use super::common;
use super::common::EntryCompleteGuard;
use super::io_marker::IoMarker as _;
use super::occupant::OccupantPolicy;
use super::output_root::OutputRoot;
use super::source_fault::DeclaredSizeCeiling;
use super::source_fault::ReadFamily;
use super::source_fault::ReadFaults;
use super::source_fault::SourceTap;
use super::target::Admission;
use super::target::ExtractTarget;
use super::target::FileRequest;
use super::target::HostTarget;
use super::target::Sealed;
use super::target::SealedRoute;
use super::target::Tally;
use super::traits::ArchiveFormat;
use super::traits::sealed;
use super::zip_reuse::RetainKey;
use super::zip_reuse::ReusePlan;
use super::zip_reuse::ReuseStore;
use super::zip_reuse::Taken;
use super::zip_structure;
use super::zip_structure::Shared;
use super::zip_structure::ZipStructure;
use super::zip_tail::Compressed as StreamMethod;
use super::zstd_window::ZstdWindowLog;
use super::zstd_window::ZstdWindows;

/// Shared context passed to every ZIP entry extraction call.
///
/// Groups the parameters that are constant across all entries in a single
/// archive extraction, eliminating the need to thread them through every
/// function call individually.
struct ZipExtractionContext<'a> {
    tally: Tally<'a>,
    config: &'a SecurityConfig,
}

/// How a raw ZIP entry name starts, as far as absolute-path policy cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamePrefix {
    /// Starts with `/` or `\` (including UNC `\\server\share`), or a drive
    /// followed by a separator or nothing (`C:\x`, `C:/x`, `C:`)
    Rooted,
    /// A drive letter glued to a name (`C:x`): drive-relative on Windows, an
    /// ordinary file name elsewhere
    DriveRelative,
    /// Anything else
    Plain,
}

fn classify_name_prefix(raw: &str) -> NamePrefix {
    let bytes = raw.as_bytes();
    if raw.starts_with(['/', '\\']) {
        return NamePrefix::Rooted;
    }
    match (bytes.first(), bytes.get(1), bytes.get(2)) {
        (Some(drive), Some(b':'), None | Some(b'/' | b'\\')) if drive.is_ascii_alphabetic() => {
            NamePrefix::Rooted
        }
        (Some(drive), Some(b':'), Some(_)) if drive.is_ascii_alphabetic() => {
            NamePrefix::DriveRelative
        }
        _ => NamePrefix::Plain,
    }
}

/// A parsed ZIP entry name: either a clean path, or a name that extraction
/// rejects but `verify`'s listing pre-flight keeps so `verify_entry` can
/// report it.
pub(crate) enum ZipEntryName {
    /// The name passed the policy; the path is safe to join onto the
    /// destination.
    Resolved(PathBuf),
    /// The name violates the policy: extraction fails with `error`, while the
    /// verify pre-flight lists it under `path` so the report can flag it.
    Deferred { path: PathBuf, error: ArchiveError },
}

impl ZipEntryName {
    /// Extraction view: a deferred name is an error.
    pub(crate) fn into_strict(self) -> Result<PathBuf> {
        match self {
            Self::Resolved(path) => Ok(path),
            Self::Deferred { error, .. } => Err(error),
        }
    }

    /// Verify pre-flight view: a deferred name keeps its raw path.
    pub(crate) fn into_preflight_path(self) -> PathBuf {
        match self {
            Self::Resolved(path) | Self::Deferred { path, .. } => path,
        }
    }
}

/// Applies the entry-path policy shared by ZIP extraction and listing,
/// rejecting every name the policy refuses.
///
/// Besides the errors listed on [`parse_zip_entry_name`], returns
/// `SecurityViolation` for a NUL byte and, on Windows, for a `:` in any
/// component.
pub(crate) fn resolve_zip_entry_path(raw: &str, config: &SecurityConfig) -> Result<PathBuf> {
    parse_zip_entry_name(raw, config)?.into_strict()
}

/// Applies the entry-path policy shared by ZIP extraction and listing.
///
/// `raw` is the entry name as stored. The name is split on both `/` and `\`
/// on every platform; for an absolute name admitted by `allow_absolute_paths`
/// the Windows prefix (drive, UNC, verbatim or device) and root are stripped
/// first.
///
/// # Errors
///
/// - `SecurityViolation` for an empty name
/// - `PathTraversal` for an absolute name without `allow_absolute_paths`, for
///   any `..` component (in the raw name or left after prefix stripping), and
///   for an absolute name that resolves to nothing
///
/// A relative name made only of `.` and separators (`./`, `.`) is the archive
/// root and resolves to `.`, which `SafePath` maps to the destination itself;
/// [`zip_node_kind`] then checks that the entry may stand for it.
///
/// A name is absolute when it starts with `/` or `\`, or with a drive plus a
/// separator or nothing (`C:\x`, `C:/x`, `C:`), on every platform. A drive
/// glued to a name (`C:x`) is absolute only on Windows; elsewhere it is an
/// ordinary file name and is kept as stored.
///
/// Two outcomes are [`ZipEntryName::Deferred`] rather than errors: a NUL byte
/// (`SecurityViolation`, checked first so it wins over every other check;
/// the path is the raw name), and on Windows a `:` in any component (stream
/// separator `SecurityViolation`; the path is the name left after prefix
/// stripping).
pub(crate) fn parse_zip_entry_name(raw: &str, config: &SecurityConfig) -> Result<ZipEntryName> {
    let traversal = || ArchiveError::PathTraversal {
        path: PathBuf::from(raw),
    };

    if raw.contains('\0') {
        return Ok(ZipEntryName::Deferred {
            path: PathBuf::from(raw),
            error: Violation::NulInPath {
                path: raw.escape_debug().to_string().into(),
            }
            .into(),
        });
    }

    require_non_empty_name(Path::new(raw))?;

    let prefix = classify_name_prefix(raw);
    let absolute =
        prefix == NamePrefix::Rooted || (prefix == NamePrefix::DriveRelative && cfg!(windows));
    if absolute && !config.allowed.absolute_paths.is_allowed() {
        return Err(traversal());
    }
    if has_parent_component(raw) {
        return Err(traversal());
    }

    let rest = if absolute { strip_root(raw) } else { raw };
    // A drive glued to `..` (`\\?\C:..\x`) is one raw component but parses as
    // prefix plus `..`, so the check must run again after stripping.
    if absolute && has_parent_component(rest) {
        return Err(traversal());
    }
    let components: Vec<&str> = rest
        .split(['/', '\\'])
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    if components.is_empty() {
        if absolute {
            return Err(traversal());
        }
        return Ok(ZipEntryName::Resolved(PathBuf::from(".")));
    }
    // On Windows, pushing `c:x` replaces the path built so far; other Windows
    // hazards are left to `SafePath`.
    if cfg!(windows)
        && let Some(component) = components.iter().find(|c| c.contains(':'))
    {
        return Ok(ZipEntryName::Deferred {
            path: PathBuf::from(rest),
            error: stream_separator_error(component),
        });
    }
    Ok(ZipEntryName::Resolved(components.into_iter().collect()))
}

/// Classifies an entry for the root-entry rule.
///
/// The root names the destination itself, so only a directory or an empty
/// regular file (the `zip` crate reads a bare `.` as a file) may stand for it,
/// and counts as a directory; a symlink or an entry with data would be written
/// onto the destination. Shared by extraction and listing so `verify` and
/// `extract` agree.
pub(crate) fn zip_node_kind<R: Read>(
    path: &Path,
    entry: &zip::read::ZipFile<'_, R>,
) -> Result<NodeKind> {
    if entry.is_dir() {
        return Ok(NodeKind::Directory);
    }
    match EntryPath::of(path) {
        EntryPath::Child(_) => Ok(NodeKind::NonDirectory),
        EntryPath::Root(_) if zip_mode_is_symlink(entry.unix_mode()) || entry.size() > 0 => {
            Err(Violation::RootEntryNotDirectoryOrEmptyFile.into())
        }
        EntryPath::Root(_) => Ok(NodeKind::Directory),
    }
}

fn has_parent_component(name: &str) -> bool {
    name.split(['/', '\\']).any(|component| component == "..")
}

/// The part of an absolute name after its Windows prefix (drive, UNC,
/// verbatim or device) and root.
fn strip_root(raw: &str) -> &str {
    let mut components = Utf8WindowsPath::new(raw).components();
    let mut rest = components.as_str();
    while let Some(Utf8WindowsComponent::Prefix(_) | Utf8WindowsComponent::RootDir) =
        components.next()
    {
        rest = components.as_str();
    }
    rest
}

/// Why opening a ZIP entry failed for encryption, or `None` when the failure
/// has another cause.
///
/// Matches the typed upstream variants so an upstream message change cannot
/// silently reclassify encrypted archives as merely invalid. A verifier
/// mismatch is a wrong password only when one was supplied.
pub(crate) fn encryption_refusal(
    error: &zip::result::ZipError,
    credentials: &Credentials,
) -> Option<ArchiveError> {
    use zip::result::ZipError;

    let reason = match error {
        ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED) => {
            crate::EncryptionRefusal::PasswordRequired
        }
        ZipError::InvalidPassword if credentials.is_supplied() => {
            crate::EncryptionRefusal::WrongPassword
        }
        ZipError::InvalidPassword => crate::EncryptionRefusal::PasswordRequired,
        _ => return None,
    };
    Some(Violation::Encrypted { reason, name: None }.into())
}

/// Opens entry `index` for reading, decrypting it when `credentials` hold a
/// password and the entry is encrypted.
pub(crate) fn open_entry<'a, R: Read + Seek>(
    archive: &'a mut ZipReader<R>,
    index: usize,
    credentials: &Credentials,
) -> zip::result::ZipResult<zip::read::ZipFile<'a, R>> {
    match credentials.zip_secret() {
        Some(secret) => archive.by_index_decrypt(index, secret),
        None => archive.by_index(index),
    }
}

/// Whether the entry is encrypted with `WinZip` AES, as opposed to the legacy
/// `ZipCrypto` scheme exarch refuses.
pub(crate) fn is_aes_entry<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> bool {
    use zip::HasZipMetadata as _;

    entry.get_metadata().aes_settings().is_some()
}

/// A ZIP archive that passed [`ZipArchive::check_admission`] under a config:
/// the entry count, the stream checks the policy needs and the zstd windows the
/// entries declare are within that config's limits.
///
/// Listing and verification take this token rather than the archive, so no
/// path can read entries the config refused. The token owns the archive
/// borrow, so it cannot be redeemed against another archive.
pub(crate) struct AdmittedZip<'a, R: Read + Seek> {
    archive: &'a mut ZipArchive<R>,
}

impl<R: Read + Seek> std::fmt::Debug for AdmittedZip<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedZip").finish_non_exhaustive()
    }
}

impl<R: Read + Seek> AdmittedZip<'_, R> {
    /// The underlying reader, for listing.
    pub(crate) fn reader_mut(&mut self) -> &mut ZipReader<Shared<R>> {
        &mut self.archive.inner
    }

    /// What the structural census found when the archive was opened.
    pub(crate) const fn structure(&self) -> &ZipStructure {
        &self.archive.structure
    }

    /// The password the archive was opened with.
    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.archive.credentials
    }
}

/// A ZIP archive that passed [`ZipArchive::check_structure`] under `config`.
///
/// Extraction goes through [`Self::extract_with`], which builds the target
/// from the same `config` the structure was checked under, so the target, and
/// any destination it creates, cannot exist before the check passed and cannot
/// disagree with it on configuration. The token owns the archive borrow, so it
/// cannot be redeemed against another archive.
pub(crate) struct CheckedZip<'a, R: Read + Seek> {
    admitted: AdmittedZip<'a, R>,
    config: &'a SecurityConfig,
    sealed: SealedSkips,
}

/// The encrypted entries the selection leaves out, by index.
///
/// Decided once from the central directory (name, kind and mode are plaintext)
/// and shared by the password check and the extraction loop, so a password is
/// demanded for exactly the encrypted entries the run reads. The loop confirms
/// each member against the target's own routing before trusting it.
#[derive(Debug, Default)]
struct SealedSkips(BTreeSet<usize>);

impl SealedSkips {
    fn contains(&self, index: usize) -> bool {
        self.0.contains(&index)
    }
}

/// What routing an encrypted entry by name left to do.
enum SealedStep {
    /// Skipped, or a root no-op: nothing is read.
    Done,
    /// The target selected it after all: it must be decrypted and extracted.
    Selected,
}

/// The shape extraction gives an entry of this central-directory kind.
pub(crate) const fn zip_entry_shape(kind: ZipEntryKind) -> EntryShape {
    match kind {
        ZipEntryKind::Directory => EntryShape::Directory,
        ZipEntryKind::Symlink => EntryShape::Link(LinkKind::Symlink),
        ZipEntryKind::Regular => EntryShape::File,
    }
}

impl<R: Read + Seek> std::fmt::Debug for CheckedZip<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedZip").finish_non_exhaustive()
    }
}

impl<'a, R: Read + Seek> CheckedZip<'a, R> {
    /// Extracts into the target `make_target` builds from the checked config.
    ///
    /// # Errors
    ///
    /// Returns the target's construction error, or the first extraction
    /// refusal.
    pub(crate) fn extract_with<T: SealedRoute>(
        self,
        make_target: impl FnOnce(&'a SecurityConfig) -> Result<T>,
        options: SinkOptions,
        progress: &mut dyn ProgressCallback,
    ) -> Result<ExtractionReport> {
        let mut target = make_target(self.config)?;
        self.admitted.archive.extract_entries(
            &mut target,
            self.config,
            &self.sealed,
            options,
            progress,
        )
    }
}

/// ZIP archive handler with random-access extraction.
///
/// Supports:
/// - ZIP format (PKZIP 2.0+)
/// - Compression methods: stored, deflate, bzip2, zstd (deflate64 is refused)
/// - Unix symlinks via extended attributes
/// - `WinZip` AES entries with a password (`ZipCrypto` refused)
///
/// # Central Directory
///
/// ZIP archives have a central directory at the end containing metadata
/// for all entries. This allows random access but requires seekable reader.
///
/// # Compression
///
/// Unlike TAR, each ZIP entry is independently compressed. This allows:
/// - Selective decompression (only extract needed files)
/// - Parallel decompression (future optimization)
/// - Better compression ratio detection for zip bombs
pub(crate) struct ZipArchive<R: Read + Seek> {
    inner: ZipReader<Shared<R>>,
    structure: ZipStructure,
    /// The policy the census ran under and every operation enforces.
    config: Arc<SecurityConfig>,
    credentials: Credentials,
}

impl<R: Read + Seek> ZipArchive<R> {
    /// Opens a ZIP archive under `config`.
    ///
    /// The reader must support both `Read` and `Seek` because ZIP archives
    /// have a central directory at the end that must be parsed first.
    ///
    /// Opening runs the checks that need no policy: `ZipCrypto` entries,
    /// unsupported compression methods and declared compressed sizes that do
    /// not fit in the archive are rejected, and the archive's structure is
    /// inspected (local versus central headers, duplicate names, overlapping
    /// entries, records and local headers the central directory does not
    /// account for). The census runs under `config`: zstd entries are decoded
    /// under its `max_decoder_memory`, the stream checks run when its
    /// [`ZipConsistencyPolicy`] enforces their findings, and every operation of
    /// the handle enforces `config`. The central directory is parsed once and
    /// the archive that was admitted is the one every operation uses; the
    /// structural census adds one sequential pass over the raw directory and a
    /// second read of each local header.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - File is not a valid ZIP archive
    /// - Central directory is corrupted, or changes while it is being read
    /// - An entry is encrypted with `ZipCrypto`
    #[cfg(test)]
    pub(crate) fn new(reader: R, config: &SecurityConfig) -> Result<Self> {
        Self::open(reader, config, Credentials::default())
    }

    /// Opens a ZIP archive under `config`, decrypting its AES entries with
    /// `credentials`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - File is not a valid ZIP archive
    /// - Central directory is corrupted, or changes while it is being read
    /// - An entry is encrypted with `ZipCrypto`, or with AES and no password is
    ///   supplied
    pub(crate) fn open(
        reader: R,
        config: &SecurityConfig,
        credentials: Credentials,
    ) -> Result<Self> {
        Self::open_for(reader, config, DecodeReuse::Off, credentials)
    }

    /// Opens `reader` for an extraction into a directory, keeping the output
    /// of the structural check per `reuse` so extraction does not decode
    /// deflate entries a second time.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    pub(crate) fn for_extraction(
        reader: R,
        config: &SecurityConfig,
        reuse: DecodeReuse,
        credentials: Credentials,
    ) -> Result<Self> {
        Self::open_for(reader, config, reuse, credentials)
    }

    /// Opens `reader` for an extraction into a sink that shares its memory
    /// limit, keeping the output of the structural check within that limit
    /// together with what the sink holds. Reuse is always in memory,
    /// whatever `DecodeReuse` the configuration names, and bounded by the
    /// smaller of the sink limit and `max_decoder_memory`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`].
    pub(crate) fn for_sink(
        reader: R,
        config: &SecurityConfig,
        reuse: &SinkReuse,
        credentials: Credentials,
    ) -> Result<Self> {
        let limit = ReuseLimit::new(reuse.limit.bytes());
        let mut archive = Self::open_for(reader, config, DecodeReuse::Memory(limit), credentials)?;
        if let Some(store) = archive.structure.reuse_mut() {
            store.share_limit_with_sink(reuse.usage.clone(), reuse.limit.bytes().get());
        }
        Ok(archive)
    }

    fn open_for(
        reader: R,
        config: &SecurityConfig,
        reuse: DecodeReuse,
        credentials: Credentials,
    ) -> Result<Self> {
        let checks = zip_structure::StreamChecks::of(config.zip_consistency);
        let (inner, structure) = zip_structure::open_with(
            reader,
            checks,
            config.max_total_size,
            ZstdWindowLog::of(config),
            ReusePlan::of(reuse, config),
            &credentials,
        )?;
        Ok(Self {
            inner,
            structure,
            config: Arc::new(config.clone()),
            credentials,
        })
    }

    /// Re-binds the opened archive to `config` for the extraction that follows
    /// a list pass run under a narrowed policy.
    ///
    /// `None` when what the census kept does not [`serve`](Self::serves)
    /// `config`, in every build profile: the handle is dropped and the caller
    /// has to open the archive again.
    pub(crate) fn rebind(mut self, config: &SecurityConfig) -> Option<Self> {
        self.serves(config).then(|| {
            self.config = Arc::new(config.clone());
            self
        })
    }

    /// Whether an extraction under `config` may use this archive as opened,
    /// that is whether opening it again under `config` would give the census
    /// the same inputs: the stream checks the policy needs ran, the zstd
    /// entries were decoded under a window the config admits, and the
    /// allowance for checking entries again was not smaller than the
    /// config's.
    pub(crate) fn serves(&self, config: &SecurityConfig) -> bool {
        let streams = config.zip_consistency != ZipConsistencyPolicy::Enforce
            || self.structure.checks() == zip_structure::StreamChecks::Run;
        let window = match self.structure.zstd_windows() {
            ZstdWindows::NoZstdEntries | ZstdWindows::OverBudget => true,
            ZstdWindows::Largest(window) => {
                self.structure.census_window().admits(window)
                    || !ZstdWindowLog::of(config).admits(window)
            }
        };
        let allowance = self.structure.recheck_allowance()
            >= zip_structure::recheck_allowance_for(config.max_total_size);
        streams && window && allowance
    }

    /// The underlying reader, for tests that read the entries directly.
    #[cfg(test)]
    pub(crate) fn reader_mut(&mut self) -> &mut ZipReader<Shared<R>> {
        &mut self.inner
    }

    /// What the structural census found when the archive was opened.
    #[cfg(test)]
    pub(crate) const fn structure(&self) -> &ZipStructure {
        &self.structure
    }

    /// Mutable access to the census result, for tests that damage the kept
    /// output.
    #[cfg(test)]
    pub(crate) const fn structure_mut(&mut self) -> &mut ZipStructure {
        &mut self.structure
    }

    /// Applies the policy-independent entry count limit, then the structural
    /// policy, before an operation touches the archive's entries.
    ///
    /// The count is the raw central directory count, so duplicate records and
    /// records past the end record's count cannot be used to dodge
    /// `max_file_count`.
    fn check_count(&self, config: &SecurityConfig) -> Result<()> {
        let found = self.structure.central_entries();
        if !config.max_file_count.admits(found) {
            return Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::FileCount {
                    current: found,
                    max: config.max_file_count.ceiling(),
                },
            });
        }
        Ok(())
    }

    /// Lists the entries under the structural policy, decoding payloads when
    /// `listing` carries an integrity pass.
    pub(crate) fn list_with(
        &mut self,
        config: &SecurityConfig,
        listing: &mut crate::inspection::list::ListPass<'_, '_>,
    ) -> Result<crate::inspection::ArchiveManifest> {
        let mut admitted = self.admit_structure(config)?;
        crate::inspection::list::list_zip_reader(&mut admitted, config, listing)
    }

    /// Refuses an archive whose zstd entries `config` cannot decode.
    ///
    /// The `zip` crate builds its own zstd decoders, so the windows the
    /// entries declare (read from their frame headers when the archive was
    /// opened) are compared with the limit `max_decoder_memory` implies
    /// before any entry is listed or extracted. An archive the open-time census
    /// skipped decoding for, because its windows exceeded the limit the census
    /// ran under, cannot be admitted by a looser config: the findings of those
    /// decodes are missing.
    fn check_zstd_windows(&self, config: &SecurityConfig) -> Result<()> {
        // ASSUMPTION: a refused window is `QuotaExceeded` even if the census
        // skipped it.
        let limit = ZstdWindowLog::of(config);
        match self.structure.zstd_windows() {
            ZstdWindows::OverBudget => Err(ArchiveError::from(Malformation::ZipZstdWalkIncomplete)),
            ZstdWindows::Largest(window) if !limit.admits(window) => {
                Err(ArchiveError::QuotaExceeded {
                    resource: crate::QuotaResource::DecoderMemory {
                        max: config.max_decoder_memory.get(),
                    },
                })
            }
            ZstdWindows::NoZstdEntries | ZstdWindows::Largest(_) => Ok(()),
        }
    }

    /// Applies the limits that do not depend on the structural findings and
    /// returns the token that lets the entries be read.
    pub(crate) fn check_admission(
        &mut self,
        config: &SecurityConfig,
    ) -> Result<AdmittedZip<'_, R>> {
        if config.zip_consistency == ZipConsistencyPolicy::Enforce
            && self.structure.checks() != zip_structure::StreamChecks::Run
        {
            debug_assert!(
                false,
                "a handle is operated on under the policy it was opened for"
            );
            return Err(ArchiveError::unclassified(
                "the ZIP archive was opened without the stream checks its policy needs",
            ));
        }
        self.check_count(config)?;
        self.check_zstd_windows(config)?;
        Ok(AdmittedZip { archive: self })
    }

    /// Admits the archive and applies the structural policy.
    fn admit_structure(&mut self, config: &SecurityConfig) -> Result<AdmittedZip<'_, R>> {
        let admitted = self.check_admission(config)?;
        let findings = admitted.archive.structure.findings();
        let enforced = match config.zip_consistency {
            ZipConsistencyPolicy::Enforce => findings.first(),
            ZipConsistencyPolicy::Ignore => None,
        };
        let repeated = match config.repeated_paths {
            RepeatedPaths::Refuse => findings.iter().find_map(duplicate_name),
            RepeatedPaths::KeepFirst => None,
        };
        // A forced repeat takes the place of the duplicate finding it is
        // (first under `Enforce`), never of another finding that comes first.
        match (enforced, repeated) {
            (Some(finding), Some(name)) if duplicate_name(finding).is_some() => {
                Err(repeated_name_refusal(name))
            }
            (Some(finding), _) => Err(ArchiveError::ZipInconsistency(finding.clone())),
            (None, Some(name)) => Err(repeated_name_refusal(name)),
            (None, None) => Ok(admitted),
        }
    }

    /// Checks the structural policy and returns the archive bound to `config`
    /// for extraction.
    pub(crate) fn check_structure<'a>(
        &'a mut self,
        config: &'a SecurityConfig,
    ) -> Result<CheckedZip<'a, R>> {
        let admitted = self.admit_structure(config)?;
        let sealed = admitted.archive.sealed_skips(config)?;
        admitted.archive.verify_password(&sealed)?;
        Ok(CheckedZip {
            admitted,
            config,
            sealed,
        })
    }

    /// The encrypted entries the run reads without decrypting: every one the
    /// selection does not certainly extract.
    ///
    /// A non-directory entry that resolves to the destination root is a no-op
    /// either way. Include hits are not recorded here; the routing of the
    /// extraction loop records them.
    fn sealed_skips(&mut self, config: &SecurityConfig) -> Result<SealedSkips> {
        let mut skips = SealedSkips::default();
        if self.structure.first_encrypted().is_none() {
            return Ok(skips);
        }
        for index in 0..self.inner.len() {
            let raw = self
                .inner
                .by_index_raw(index)
                .map_err(|e| open_failure(&self.credentials, index, &e))?;
            if raw.encrypted() && !sealed_entry_needs_decryption(&raw, config) {
                skips.0.insert(index);
            }
        }
        Ok(skips)
    }

    /// Refuses an extraction that cannot decrypt every encrypted entry it
    /// reads, before anything is written: without a password, or with one that
    /// does not match an entry's verifier. Each such entry is opened once with
    /// the password, which derives its key (1000 PBKDF2 rounds) and checks the
    /// 2-byte verifier; the authentication code is checked when the entry is
    /// read. Entries in `skips` are never opened with a password.
    fn verify_password(&mut self, skips: &SealedSkips) -> Result<()> {
        if self.structure.first_encrypted().is_none() {
            return Ok(());
        }
        for index in 0..self.inner.len() {
            if skips.contains(index) {
                continue;
            }
            let raw = self
                .inner
                .by_index_raw(index)
                .map_err(|e| open_failure(&self.credentials, index, &e))?;
            if !raw.encrypted() {
                continue;
            }
            if !self.credentials.is_supplied() {
                return Err(Violation::Encrypted {
                    reason: crate::EncryptionRefusal::PasswordRequired,
                    name: Some(crate::bytes_text(raw.name_raw()).into()),
                }
                .into());
            }
            drop(raw);
            open_entry(&mut self.inner, index, &self.credentials)
                .map_err(|e| open_failure(&self.credentials, index, &e))?;
        }
        Ok(())
    }

    /// Resolves the entry path from a ZIP file via [`resolve_zip_entry_path`].
    fn resolve_entry_path(
        zip_file: &zip::read::ZipFile<'_, Shared<R>>,
        index: usize,
        config: &SecurityConfig,
    ) -> Result<PathBuf> {
        let raw_name = zip_file.name().map_err(|e| {
            ArchiveError::from(Malformation::EntryNameUnreadable {
                index: Some(ZipEntryIndex::new(index)),
                detail: e.to_string().into(),
            })
        })?;
        resolve_zip_entry_path(&raw_name, config)
    }

    /// Processes a single ZIP entry using an already-opened `ZipFile`.
    ///
    /// The caller is responsible for opening the entry via `by_index` exactly
    /// once and passing it here, so the local header is read only once per
    /// entry. Branches on entry type (directory/symlink/file) within the same
    /// borrow scope. For directories and symlinks, the zip file is explicitly
    /// dropped before calling extraction helpers. For files, the zip file
    /// remains alive through validation and is reused for data extraction.
    fn process_entry<T: ExtractTarget>(
        mut zip_file: zip::read::ZipFile<'_, Shared<R>>,
        index: usize,
        target: &mut T,
        ctx: &mut ZipExtractionContext<'_>,
        reuse: Option<&ReuseStore>,
        claimed: Option<(Taken, RetainKey)>,
        source: &SourceTap,
    ) -> Result<()> {
        let faults = ReadFaults::new(ReadFamily::Zip, Some(source));
        let faults = if zip_file.encrypted() {
            faults.decrypting(crate::EncryptionRefusal::AuthenticationFailed)
        } else {
            faults
        };

        let path = Self::resolve_entry_path(&zip_file, index, ctx.config)?;

        // A non-directory entry classed as a directory is the empty root file:
        // a no-op.
        if zip_node_kind(&path, &zip_file)? == NodeKind::Directory && !zip_file.is_dir() {
            return Ok(());
        }

        let (uncompressed_size, compressed_size) = ZipEntryAdapter::get_sizes(&zip_file);
        let mode = zip_file.unix_mode();
        let size = EntrySize::new(uncompressed_size, Some(compressed_size));

        let entry_kind = zip_entry_kind(zip_file.is_dir(), mode);
        if entry_kind == ZipEntryKind::Directory {
            drop(zip_file);
            if let Admission::Admit(safe_path) =
                target.validate_directory(&path, size, &mut ctx.tally)?
            {
                target.directory(&safe_path, &mut ctx.tally)?;
            }
        } else if entry_kind == ZipEntryKind::Symlink {
            let admitted = target.validate_symlink(
                &path,
                Lazily(|| {
                    ZipEntryAdapter::read_symlink_target(&mut zip_file, faults).map(Cow::Owned)
                }),
                size,
                &mut ctx.tally,
            )?;
            drop(zip_file);
            if let Admission::Admit(safe_symlink) = admitted {
                target.symlink(&safe_symlink, &mut ctx.tally)?;
            }
        } else {
            // File: validate BEFORE writing (security invariant preserved),
            // then extract with the same zip_file (stream still at position 0)
            let request = FileRequest {
                path: &path,
                size,
                mode: mode.map(RawMode::new),
            };
            if let Admission::Admit(admitted) = target.validate_file(request, &mut ctx.tally)? {
                let written = match (reuse, claimed) {
                    (Some(store), Some((taken, key))) => match store.retained(taken, &key) {
                        Ok(retained) => target.file_retained(
                            retained,
                            ReadFaults::new(ReadFamily::Opaque, None),
                            admitted,
                            &mut ctx.tally,
                        ),
                        Err(e) => Err(ArchiveError::Io(e)),
                    },
                    _ => target.file(&mut zip_file, faults, admitted, &mut ctx.tally),
                };
                written
                    .map_err(|e| Self::classify_declared_size_overrun(e, uncompressed_size.0))?;
            }
        }

        Ok(())
    }

    /// Routes an encrypted entry the selection was expected to skip, from its
    /// raw (never decrypted) handle: the root no-op first, since the routing
    /// refuses a non-directory root, then the target's own decision.
    fn route_sealed<T: SealedRoute>(
        raw: zip::read::ZipFile<'_, Shared<R>>,
        index: usize,
        target: &mut T,
        ctx: &mut ZipExtractionContext<'_>,
    ) -> Result<SealedStep> {
        let path = Self::resolve_entry_path(&raw, index, ctx.config)?;
        if zip_node_kind(&path, &raw)? == NodeKind::Directory && !raw.is_dir() {
            return Ok(SealedStep::Done);
        }
        let shape = zip_entry_shape(zip_entry_kind(raw.is_dir(), raw.unix_mode()));
        drop(raw);
        Ok(match target.route_sealed(&path, shape, &mut ctx.tally)? {
            Sealed::Skipped(_) => SealedStep::Done,
            Sealed::Selected => SealedStep::Selected,
        })
    }

    /// Re-types the `zip` crate's own declared-size ceiling as a security
    /// violation, matching what `copy_with_buffer` reports for the same
    /// forgery.
    fn classify_declared_size_overrun(err: ArchiveError, declared: u64) -> ArchiveError {
        match err {
            ArchiveError::Io(ref io) if DeclaredSizeCeiling::find(io).is_some() => {
                declared_size_exceeded(declared)
            }
            other => other,
        }
    }
}

/// Why opening entry `index` failed: an encryption refusal when that is the
/// cause, else an unreadable entry.
fn open_failure(
    credentials: &Credentials,
    index: usize,
    error: &zip::result::ZipError,
) -> ArchiveError {
    encryption_refusal(error, credentials).unwrap_or_else(|| {
        ArchiveError::from(Malformation::ZipEntryOpenFailed {
            index: ZipEntryIndex::new(index),
            detail: error.to_string().into(),
        })
    })
}

/// Opens entry `index` for decryption after the target's routing selected an
/// entry the pre-decision expected to skip: refused without a password, and
/// with one read like any selected entry, so a wrong password is reported as
/// such.
fn reopen_selected<'a, R: Read + Seek>(
    archive: &'a mut ZipReader<R>,
    index: usize,
    credentials: &Credentials,
    name: &str,
) -> Result<zip::read::ZipFile<'a, R>> {
    if !credentials.is_supplied() {
        return Err(Violation::Encrypted {
            reason: crate::EncryptionRefusal::PasswordRequired,
            name: Some(name.into()),
        }
        .into());
    }
    open_entry(archive, index, credentials).map_err(|e| open_failure(credentials, index, &e))
}

/// Whether the run must decrypt the encrypted entry `raw`, decided from its
/// plaintext name, kind and mode alone.
///
/// Only an entry the selection certainly extracts needs the password. Any
/// other, including a name that fails to resolve, is read raw and routed by
/// name, so it fails path validation or is skipped exactly as an unencrypted
/// entry would, and the routing confirms the decision.
pub(crate) fn sealed_entry_needs_decryption<R: Read>(
    raw: &zip::read::ZipFile<'_, R>,
    config: &SecurityConfig,
) -> bool {
    let Ok(name) = raw.name() else {
        return false;
    };
    let Ok(path) = resolve_zip_entry_path(&name, config) else {
        return false;
    };
    if !raw.is_dir() && matches!(EntryPath::of(&path), EntryPath::Root(_)) {
        return false;
    }
    let shape = zip_entry_shape(zip_entry_kind(raw.is_dir(), raw.unix_mode()));
    matches!(
        config.selection.decide(&path, shape, None),
        Ok(Decision::Extract(_))
    )
}

/// The shared name of a duplicate-name finding.
fn duplicate_name(finding: &ZipInconsistency) -> Option<&str> {
    match finding {
        ZipInconsistency::DuplicateName { name, .. } => Some(name),
        _ => None,
    }
}

/// The refusal of a name the central directory repeats, when repeated paths
/// are refused.
///
/// ASSUMPTION: the finding carries no entry kinds, so both copies take the
/// kind the name spells (a trailing `/` is a directory).
fn repeated_name_refusal(name: &str) -> ArchiveError {
    let kind = if name.ends_with('/') {
        ManifestEntryType::Directory
    } else {
        ManifestEntryType::File
    };
    repeated_path_between(Path::new(name.trim_end_matches('/')), kind, kind)
}

impl<R: Read + Seek> ZipArchive<R> {
    /// Runs the extraction loop against `target`: the validation gates are the
    /// same whether it writes to the filesystem or to an entry sink.
    fn extract_entries<T: SealedRoute>(
        &mut self,
        target: &mut T,
        config: &SecurityConfig,
        skips: &SealedSkips,
        options: SinkOptions,
        progress: &mut dyn ProgressCallback,
    ) -> Result<ExtractionReport> {
        let start = Instant::now();
        let options = options.under(config);

        let mut report = ExtractionReport::new();

        let entry_count = self.inner.len();

        for i in 0..entry_count {
            let sealed = skips.contains(i);
            let zip_file = match if sealed {
                self.inner.by_index_raw(i)
            } else {
                open_entry(&mut self.inner, i, &self.credentials)
            } {
                Ok(f) => f,
                Err(e) => {
                    let err = open_failure(&self.credentials, i, &e);
                    return Err(ArchiveError::partial_or(std::mem::take(&mut report), err));
                }
            };
            let entry_path = match zip_file.name() {
                Ok(name) => PathBuf::from(name.as_ref()),
                Err(e) => {
                    let err = ArchiveError::from(Malformation::EntryNameUnreadable {
                        index: Some(ZipEntryIndex::new(i)),
                        detail: e.to_string().into(),
                    });
                    return Err(ArchiveError::partial_or(std::mem::take(&mut report), err));
                }
            };
            let position = EntryPosition::at_index(i, EntryTotal::Known(entry_count));
            let mut guard = match EntryCompleteGuard::try_start(progress, &entry_path, position) {
                Ok(guard) => guard,
                Err(e) => return Err(ArchiveError::partial_or(std::mem::take(&mut report), e)),
            };

            let mut ctx = ZipExtractionContext {
                tally: Tally {
                    report: &mut report,
                    options,
                    progress: guard.progress_mut(),
                },
                config,
            };

            let result = if sealed {
                let name = crate::bytes_text(zip_file.name_raw());
                match Self::route_sealed(zip_file, i, target, &mut ctx) {
                    Ok(SealedStep::Done) => Ok(()),
                    Ok(SealedStep::Selected) => {
                        reopen_selected(&mut self.inner, i, &self.credentials, &name).and_then(
                            |reopened| {
                                Self::process_entry(
                                    reopened,
                                    i,
                                    target,
                                    &mut ctx,
                                    self.structure.reuse(),
                                    None,
                                    self.structure.source(),
                                )
                            },
                        )
                    }
                    Err(e) => Err(e),
                }
            } else {
                let claimed = claim_kept(&zip_file, &entry_path, self.structure.reuse_mut());
                Self::process_entry(
                    zip_file,
                    i,
                    target,
                    &mut ctx,
                    self.structure.reuse(),
                    claimed,
                    self.structure.source(),
                )
            };

            if let Err(e) = result {
                drop(guard);
                return Err(ArchiveError::partial_or(std::mem::take(&mut report), e));
            }
            guard.complete();
        }

        if let Err(e) = target.finish_scan() {
            return Err(ArchiveError::partial_or(std::mem::take(&mut report), e));
        }

        progress.on_complete();
        report.duration = start.elapsed();

        Ok(report)
    }
}

impl<R: Read + Seek> ZipArchive<R> {
    /// Extracts without consuming the handle, so a caller can inspect what the
    /// archive kept (such as the decode-reuse store) afterwards.
    ///
    /// The consuming [`ArchiveFormat::extract`] is the production entry point;
    /// extracting twice from one handle is not supported, and this method
    /// exists only so crate tests can look at the handle afterwards.
    pub(crate) fn extract_in_place<'o>(
        &mut self,
        output: impl Into<OutputRoot<'o>>,
        config: &SecurityConfig,
        options: &ExtractionOptions,
        progress: &mut dyn ProgressCallback,
    ) -> Result<ExtractionReport> {
        let output = output.into().with_record_budget(
            OccupantPolicy::new(options.existing_files, config.repeated_paths).record_budget(),
        );
        self.check_structure(config)?.extract_with(
            |config| HostTarget::create(output, config),
            SinkOptions::existing_files_of(options),
            progress,
        )
    }
}

impl<R: Read + Seek> sealed::Sealed for ZipArchive<R> {}

impl<R: Read + Seek> ArchiveFormat for ZipArchive<R> {
    fn extract<'o>(
        mut self,
        output: impl Into<OutputRoot<'o>>,
        options: &ExtractionOptions,
        progress: &mut dyn ProgressCallback,
    ) -> Result<ExtractionReport> {
        let config = Arc::clone(&self.config);
        self.extract_in_place(output, &config, options, progress)
    }

    #[cfg(test)]
    fn list(mut self) -> Result<crate::inspection::ArchiveManifest> {
        use crate::inspection::list::ListPass;
        let config = Arc::clone(&self.config);
        self.list_with(&config, &mut ListPass::strict())
    }

    #[cfg(test)]
    fn verify(
        mut self,
        options: VerificationOptions,
    ) -> Result<crate::inspection::VerificationReport> {
        let config = Arc::clone(&self.config);
        self.verify_with_progress(&config, options, &mut crate::NoopProgress)
    }
}

impl<R: Read + Seek> ZipArchive<R> {
    /// Verifies the archive, reporting each scanned entry to `progress`.
    pub(crate) fn verify_with_progress(
        &mut self,
        config: &SecurityConfig,
        options: VerificationOptions,
        progress: &mut dyn ProgressCallback,
    ) -> Result<crate::inspection::VerificationReport> {
        use crate::inspection::list::list_zip_reader;
        use crate::inspection::report::ArchiveStructure;
        use crate::inspection::verify::list_for_verify;
        use crate::inspection::verify::verify_manifest_with_structure;

        let mut admitted = self.check_admission(config)?;
        let listed = list_for_verify(config, options, progress, |listing| {
            list_zip_reader(&mut admitted, config, listing)
        })?;
        let refusing = config.repeated_paths == RepeatedPaths::Refuse;
        let repeats: Vec<_> = if refusing {
            self.structure
                .findings()
                .iter()
                .find_map(duplicate_name)
                .map(|name| VerificationIssue::from_error(&repeated_name_refusal(name), None))
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        // A repeated name is reported once, as the refusal extraction gives,
        // not also as the structure finding it came from.
        let (findings, omitted): (std::borrow::Cow<'_, [ZipInconsistency]>, usize) =
            match (config.zip_consistency, refusing) {
                (ZipConsistencyPolicy::Enforce, false) => (
                    self.structure.findings().into(),
                    self.structure.omitted_findings(),
                ),
                (ZipConsistencyPolicy::Enforce, true) => (
                    self.structure
                        .findings()
                        .iter()
                        .filter(|finding| duplicate_name(finding).is_none())
                        .cloned()
                        .collect::<Vec<_>>()
                        .into(),
                    self.structure.omitted_findings(),
                ),
                (ZipConsistencyPolicy::Ignore, _) => (Vec::new().into(), 0),
            };
        let structure = ArchiveStructure::new(self.structure.central_entries(), &findings, omitted)
            .with_refusals(&repeats);
        Ok(verify_manifest_with_structure(
            &listed.manifest,
            config,
            &structure,
            listed.integrity,
        ))
    }
}

/// Takes the census output kept for the entry out of the store, then evicts
/// kept output of later entries until the entry fits beside what a sharing
/// sink holds.
fn claim_kept<R: Read>(
    zip_file: &zip::read::ZipFile<'_, R>,
    entry_path: &Path,
    store: Option<&mut ReuseStore>,
) -> Option<(Taken, RetainKey)> {
    let store = store?;
    let claimed = replay_key(zip_file).and_then(|key| store.take(&key).map(|taken| (taken, key)));
    store.make_room(MemorySink::charge_of(entry_path, zip_file.size()));
    claimed
}

/// What identifies an entry's kept census output, when the entry is a
/// compressed stream the census can have kept.
fn replay_key<R: Read>(zip_file: &zip::read::ZipFile<'_, R>) -> Option<RetainKey> {
    ZipMethod::try_from(zip_file.compression())
        .ok()
        .and_then(StreamMethod::of)?;
    Some(RetainKey {
        method: ZipMethod::try_from(zip_file.compression()).ok()?,
        data_start: zip_file.data_start()?,
        compressed: crate::security::zipbomb::Compressed(zip_file.compressed_size()),
        size: crate::security::zipbomb::Uncompressed(zip_file.size()),
        crc32: zip_file.crc32(),
    })
}

/// Adapter to convert `zip::ZipFile` metadata to internal types.
struct ZipEntryAdapter;

impl ZipEntryAdapter {
    /// Checks if an entry is a symbolic link by examining Unix mode bits.
    fn is_symlink_from_mode(mode: Option<u32>) -> bool {
        mode.and_then(common::UnixFileType::from_mode) == Some(common::UnixFileType::Symlink)
    }

    /// Reads symlink target from ZIP entry data (stored as file content).
    fn read_symlink_target<R: Read>(
        zip_file: &mut zip::read::ZipFile<'_, R>,
        faults: ReadFaults<'_>,
    ) -> Result<PathBuf> {
        let size = zip_file.size();
        common::check_symlink_target_size(size)?;

        #[expect(
            clippy::cast_possible_truncation,
            reason = "check_symlink_target_size bounds size by MAX_STORED_SYMLINK_TARGET"
        )]
        let mut target_bytes = Vec::with_capacity(size as usize);
        zip_file
            .take(common::MAX_STORED_SYMLINK_TARGET + 1)
            .read_to_end(&mut target_bytes)
            .map_err(|e| faults.classify_symlink_read(e))?;
        // Reading past the declared size reaches the entry's end, so the CRC or
        // the AES authentication code is checked even for a full-length target.
        if target_bytes.len() as u64 > size {
            return Err(common::stored_target_too_long());
        }

        common::symlink_target_from_bytes(&target_bytes)
    }

    /// Gets uncompressed and compressed sizes.
    fn get_sizes<R: Read>(zip_file: &zip::read::ZipFile<'_, R>) -> (Uncompressed, Compressed) {
        (
            Uncompressed(zip_file.size()),
            Compressed(zip_file.compressed_size()),
        )
    }
}

/// Reads the symlink target stored as file data in a ZIP entry.
///
/// The ZIP spec stores symlink targets as the uncompressed file content of the
/// entry, not in any metadata field. This function enforces a hard cap of 4096
/// bytes (`PATH_MAX`) to prevent unbounded allocation.
pub(crate) fn read_zip_symlink_target<R: Read>(
    zip_file: &mut zip::read::ZipFile<'_, R>,
) -> Result<PathBuf> {
    ZipEntryAdapter::read_symlink_target(zip_file, ReadFaults::new(ReadFamily::Zip, None))
}

/// Reads a ZIP symlink target for an integrity pass.
///
/// Unlike [`read_zip_symlink_target`] the entry is read to its EOF through
/// `copy_bounded`, so the CRC-32 is checked: a checksum failure is recorded
/// as `CorruptData` for the entry and the bytes read are kept as the target.
/// Any other read failure is an `InvalidArchive` error, as without a pass.
///
/// # Errors
///
/// Returns an error when the target is too large, is not UTF-8, cannot be read,
/// or the disk fails.
pub(crate) fn read_zip_symlink_target_checked<R: Read>(
    zip_file: &mut zip::read::ZipFile<'_, R>,
    pass: &mut IntegrityPass<'_>,
    slot: Slot,
    entry_path: &Path,
) -> Result<PathBuf> {
    let declared = zip_file.size();
    common::check_symlink_target_size(declared)?;

    let mut target_bytes = Vec::new();
    if let Err(failure) = pass.copy_into(zip_file, &mut target_bytes, declared, ReadFamily::Zip) {
        match failure {
            DecodeFailure::Checksum => {
                pass.record(slot, entry_path, DecodeOutcome::Failed(failure))?;
            }
            failure => {
                return Err(ArchiveError::from(Malformation::SymlinkTargetUnreadable {
                    detail: failure.to_string().into(),
                }));
            }
        }
    }
    common::symlink_target_from_bytes(&target_bytes)
}

/// Returns `true` if `mode` has the `S_IFLNK` file-type bits set.
///
/// Uses the correct POSIX mask (`S_IFMT`) to isolate the file-type field before
/// comparing — without the mask, mode bits from the permission bits can
/// spuriously match `S_IFLNK`.
pub(crate) fn zip_mode_is_symlink(mode: Option<u32>) -> bool {
    ZipEntryAdapter::is_symlink_from_mode(mode)
}

/// What extraction makes of a ZIP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZipEntryKind {
    Directory,
    Symlink,
    Regular,
}

/// The kind extraction gives an entry: a directory, else a symlink by its Unix
/// mode, else a regular file.
///
/// The single decision shared by extraction, listing and the structure census,
/// whose `xl` comparison is sound only while all three agree.
pub(crate) fn zip_entry_kind(is_dir: bool, unix_mode: Option<u32>) -> ZipEntryKind {
    if is_dir {
        ZipEntryKind::Directory
    } else if zip_mode_is_symlink(unix_mode) {
        ZipEntryKind::Symlink
    } else {
        ZipEntryKind::Regular
    }
}

/// Compression methods the ZIP handlers accept.
///
/// Anything else (including `deflate64`, whose decoder is not compiled in) is
/// rejected at open time by [`admit_zip_entry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ZipMethod {
    Stored,
    Deflate,
    Bzip2,
    Zstd,
}

impl TryFrom<zip::CompressionMethod> for ZipMethod {
    type Error = ArchiveError;

    fn try_from(method: zip::CompressionMethod) -> Result<Self> {
        match method {
            zip::CompressionMethod::Stored => Ok(Self::Stored),
            zip::CompressionMethod::Deflated => Ok(Self::Deflate),
            zip::CompressionMethod::Bzip2 => Ok(Self::Bzip2),
            zip::CompressionMethod::Zstd => Ok(Self::Zstd),
            other => Err(Violation::UnsupportedCompressionMethod {
                method: format!("{other:?}").into(),
            }
            .into()),
        }
    }
}

/// Admission check shared by extraction and listing for every ZIP entry.
///
/// Refuses an encrypted entry that does not use `WinZip` AES (`ZipCrypto` is
/// too weak to accept; without the `encryption` feature no encrypted entry can
/// be read), charges the declared compressed size against `budget`, and parses
/// the compression method, so `extract`, `list` and `verify` accept exactly the
/// same set of entries. Whether a password is needed is decided where the
/// entry is read: extraction refuses before it writes, a listing marks the
/// entry unverified.
///
/// # Errors
///
/// Returns the typed encryption refusal (`WeakEncryptionRefused` for
/// `ZipCrypto`, `PasswordRequired` without the `encryption` feature),
/// `InvalidArchive` when the declared size exceeds the budget, or
/// `SecurityViolation` for an unsupported method.
pub(crate) fn admit_zip_entry<R: Read>(
    entry: &zip::read::ZipFile<'_, R>,
    budget: &mut DeclaredCompressedBudget,
) -> Result<()> {
    if entry.encrypted() {
        let reason = if !cfg!(feature = "encryption") {
            crate::EncryptionRefusal::PasswordRequired
        } else if !is_aes_entry(entry) {
            crate::EncryptionRefusal::WeakEncryptionRefused
        } else {
            return admit_payload(entry, budget);
        };
        return Err(Violation::Encrypted {
            reason,
            name: Some(crate::bytes_text(entry.name_raw()).into()),
        }
        .into());
    }
    admit_payload(entry, budget)
}

fn admit_payload<R: Read>(
    entry: &zip::read::ZipFile<'_, R>,
    budget: &mut DeclaredCompressedBudget,
) -> Result<()> {
    budget.charge(entry.compressed_size())?;
    ZipMethod::try_from(entry.compression()).map(drop)
}

#[cfg(test)]
#[expect(
    clippy::field_reassign_with_default,
    reason = "tests adjust a default value field by field, with items next to their use"
)]
mod tests {
    use super::*;
    use crate::NoopProgress;
    use crate::raw_zip::RawEntry;
    use crate::raw_zip::RawZip;
    use crate::test_utils::create_raw_zip_entry;
    use crate::test_utils::create_test_zip;
    use std::assert_matches;
    use std::io::Cursor;
    use std::io::Write;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::write::ZipWriter;

    #[test]
    fn test_extract_empty_archive() {
        let zip_data = create_test_zip(vec![]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 0);
        assert_eq!(report.directories_created, 0);
    }

    #[test]
    fn test_extract_simple_file() {
        let zip_data = create_test_zip(vec![("file.txt", b"hello world")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert!(temp.path().join("file.txt").exists());

        let content = std::fs::read_to_string(temp.path().join("file.txt")).unwrap();
        assert_eq!(content, "hello world");
    }

    #[test]
    fn test_extract_multiple_files() {
        let zip_data = create_test_zip(vec![
            ("file1.txt", b"content1"),
            ("file2.txt", b"content2"),
            ("file3.txt", b"content3"),
        ]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 3);
    }

    #[test]
    fn test_extract_nested_structure() {
        let zip_data = create_test_zip(vec![("dir1/dir2/file.txt", b"nested")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert!(temp.path().join("dir1/dir2/file.txt").exists());
    }

    #[test]
    fn test_extract_with_deflate_compression() {
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        zip.start_file("compressed.txt", options).unwrap();
        zip.write_all(b"This text will be compressed with DEFLATE")
            .unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);

        let content = std::fs::read_to_string(temp.path().join("compressed.txt")).unwrap();
        assert_eq!(content, "This text will be compressed with DEFLATE");
    }

    #[test]
    fn test_extract_with_bzip2_compression() {
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Bzip2);

        zip.start_file("bzip2.txt", options).unwrap();
        zip.write_all(b"This text will be compressed with BZIP2")
            .unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
    }

    #[test]
    fn test_extract_with_zstd_compression() {
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Zstd);

        zip.start_file("zstd.txt", options).unwrap();
        zip.write_all(b"This text will be compressed with ZSTD")
            .unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
    }

    #[test]
    fn test_extract_directory_entry() {
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        // ZIP directories end with '/'
        let options = SimpleFileOptions::default();
        zip.add_directory("mydir/", options).unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.directories_created, 1);
        assert!(temp.path().join("mydir").is_dir());
    }

    #[test]
    fn test_extract_empty_file() {
        let zip_data = create_test_zip(vec![("empty.txt", b"")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert!(temp.path().join("empty.txt").exists());

        let metadata = std::fs::metadata(temp.path().join("empty.txt")).unwrap();
        assert_eq!(metadata.len(), 0);
    }

    #[test]
    fn test_quota_file_size_exceeded() {
        let zip_data = create_test_zip(vec![("large.bin", &vec![0u8; 1000])]);
        let cursor = Cursor::new(zip_data);
        let mut config = SecurityConfig::default();
        config.max_file_size = crate::Limit::Bounded(crate::non_zero!(100)); // Only allow 100 bytes
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_quota_file_count_exceeded() {
        let zip_data = create_test_zip(vec![
            ("file1.txt", b"data"),
            ("file2.txt", b"data"),
            ("file3.txt", b"data"),
        ]);
        let cursor = Cursor::new(zip_data);
        let mut config = SecurityConfig::default();
        config.max_file_count = crate::Limit::Bounded(crate::non_zero!(2)); // Only allow 2 files
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_path_traversal_rejected() {
        let zip_data = create_test_zip(vec![("../etc/passwd", b"malicious")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), ArchiveError::PathTraversal { .. });
    }

    #[test]
    fn test_absolute_path_rejected_by_default() {
        let zip_data = create_test_zip(vec![("/etc/shadow", b"content")]);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(Cursor::new(zip_data), &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        assert_matches!(result, Err(ArchiveError::PathTraversal { .. }));
        assert!(!temp.path().join("etc/shadow").exists());
    }

    #[test]
    fn test_absolute_path_relocated_only_with_allow_absolute_paths() {
        let zip_data = create_test_zip(vec![("/etc/shadow", b"content")]);
        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let archive = ZipArchive::new(Cursor::new(zip_data), &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert!(
            temp.path().join("etc/shadow").exists(),
            "file must land inside dest, not at real /etc/shadow"
        );
    }

    #[test]
    fn test_zip_bomb_detection() {
        // Create a highly compressed file
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        zip.start_file("bomb.txt", options).unwrap();
        // Write highly compressible data
        zip.write_all(&vec![0u8; 100_000]).unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let mut config = SecurityConfig::default();
        config.max_compression_ratio = crate::ratio_limit!(10.0); // Low threshold for testing
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        // Should fail with ZipBomb error
        assert!(result.is_err());
    }

    #[test]
    #[cfg(unix)]
    fn test_file_permissions_preserved() {
        use std::os::unix::fs::PermissionsExt;

        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options = SimpleFileOptions::default().unix_permissions(0o755);
        zip.start_file("script.sh", options).unwrap();
        zip.write_all(b"#!/bin/sh\n").unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default().with_preserve_permissions(true);
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);

        let metadata = std::fs::metadata(temp.path().join("script.sh")).unwrap();
        let permissions = metadata.permissions();
        assert_eq!(permissions.mode() & 0o777, 0o755);
    }

    #[test]
    #[cfg(unix)]
    fn test_permissions_sanitized_setuid_removed() {
        use std::os::unix::fs::PermissionsExt;

        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options = SimpleFileOptions::default().unix_permissions(0o4755); // setuid
        zip.start_file("binary", options).unwrap();
        zip.write_all(b"data").unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default().with_preserve_permissions(true);
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let _report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        let metadata = std::fs::metadata(temp.path().join("binary")).unwrap();
        let permissions = metadata.permissions();
        // setuid bit should be stripped
        assert_eq!(permissions.mode() & 0o7777, 0o755);
    }

    #[test]
    #[cfg(unix)]
    fn test_permissions_sanitized_setgid_removed() {
        use std::os::unix::fs::PermissionsExt;

        // MED-003: Test setgid bit removal
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options = SimpleFileOptions::default().unix_permissions(0o2755); // setgid
        zip.start_file("binary", options).unwrap();
        zip.write_all(b"data").unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default().with_preserve_permissions(true);
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let _report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        let metadata = std::fs::metadata(temp.path().join("binary")).unwrap();
        let permissions = metadata.permissions();
        // setgid bit should be stripped
        assert_eq!(permissions.mode() & 0o7777, 0o755);
    }

    #[test]
    #[cfg(unix)]
    fn test_permissions_sanitized_setuid_setgid_removed() {
        use std::os::unix::fs::PermissionsExt;

        // MED-003: Test both setuid and setgid bit removal
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options = SimpleFileOptions::default().unix_permissions(0o6755); // setuid + setgid
        zip.start_file("binary", options).unwrap();
        zip.write_all(b"data").unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default().with_preserve_permissions(true);
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let _report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        let metadata = std::fs::metadata(temp.path().join("binary")).unwrap();
        let permissions = metadata.permissions();
        // Both setuid and setgid bits should be stripped
        assert_eq!(permissions.mode() & 0o7777, 0o755);
    }

    #[test]
    #[cfg(unix)]
    fn test_extract_symlink_via_unix_attributes() {
        // raw_zip_with_custom_entry places mode bits in the external attributes
        // high word (unix_mode << 16), which is how real ZIP tools encode them.
        // This bypasses the zip crate writer's lossy unix_permissions() path.
        let zip_bytes = raw_zip_with_custom_entry("link", b"target.txt", 0, 0, 0o120_777);
        let cursor = Cursor::new(zip_bytes);
        let mut config = SecurityConfig::default();

        let temp = TempDir::new().unwrap();
        config.allowed.symlinks = crate::Admit::Allow;
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.symlinks_created, 1, "should have 1 symlink");

        let link_path = temp.path().join("link");
        let metadata = std::fs::symlink_metadata(&link_path).unwrap();
        assert!(metadata.is_symlink(), "link should be a symlink");
    }

    #[test]
    #[cfg(unix)]
    fn test_symlink_disabled_by_default() {
        let zip_bytes = raw_zip_with_custom_entry("link", b"target.txt", 0, 0, 0o120_777);
        let cursor = Cursor::new(zip_bytes);
        let config = SecurityConfig::default(); // symlinks disabled by default

        let archive = ZipArchive::new(cursor, &config).unwrap();
        let temp = TempDir::new().unwrap();
        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert!(
                    reason.contains("symlinks not allowed") || reason.contains("symlink"),
                    "error should mention symlinks: {reason}"
                );
            }
            Err(other) => panic!("expected SecurityViolation, got: {other:?}"),
            Ok(_) => panic!("expected error, got success"),
        }
    }

    #[test]
    fn test_hardlink_rejected() {
        // ZIP spec has no hardlink type; ValidatedEntryType::Hardlink is
        // unreachable for any real ZIP entry. Verify that a well-formed ZIP
        // extracts cleanly without triggering any hardlink-related error path.
        let zip_data = create_test_zip(vec![("file.txt", b"content")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert!(temp.path().join("file.txt").exists());
    }

    #[test]
    fn test_compression_method_detection() {
        // Test that different compression methods are detected correctly
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let stored =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file("stored.txt", stored).unwrap();
        zip.write_all(b"stored").unwrap();

        let deflated =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("deflated.txt", deflated).unwrap();
        zip.write_all(b"deflated").unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 2);
    }

    #[test]
    fn test_bytes_written_tracking() {
        let zip_data = create_test_zip(vec![
            ("file1.txt", b"hello"),    // 5 bytes
            ("file2.txt", b"world!!!"), // 8 bytes
        ]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.bytes_written, 13);
    }

    #[test]
    fn test_duration_tracking() {
        let zip_data = create_test_zip(vec![("file.txt", b"data")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        // Duration should be non-zero
        assert!(report.duration.as_nanos() > 0);
    }

    #[test]
    fn test_invalid_zip_archive() {
        let invalid_data = b"not a zip file";
        let cursor = Cursor::new(invalid_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());

        assert!(result.is_err());
    }

    #[test]
    fn test_entry_type_detection_file() {
        let zip_data = create_test_zip(vec![("regular.txt", b"content")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert_eq!(report.directories_created, 0);
        assert_eq!(report.symlinks_created, 0);
    }

    #[test]
    fn test_entry_type_detection_directory() {
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        let options = SimpleFileOptions::default();
        zip.add_directory("testdir/", options).unwrap();

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 0);
        assert_eq!(report.directories_created, 1);
    }

    #[test]
    fn test_nested_directories_created_automatically() {
        // ZIP might not have explicit directory entries
        // Parent dirs should be created automatically
        let zip_data = create_test_zip(vec![("a/b/c/file.txt", b"nested")]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let _report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert!(temp.path().join("a/b/c/file.txt").exists());
        assert!(temp.path().join("a").is_dir());
        assert!(temp.path().join("a/b").is_dir());
        assert!(temp.path().join("a/b/c").is_dir());
    }

    #[test]
    fn test_large_file_extraction() {
        // Test with a 1MB file
        let large_data = vec![0xAB; 1024 * 1024];
        let zip_data = create_test_zip(vec![("large.bin", &large_data)]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);

        let extracted = std::fs::read(temp.path().join("large.bin")).unwrap();
        assert_eq!(extracted.len(), 1024 * 1024);
    }

    #[test]
    fn test_many_files_extraction() {
        // Test with 100 files
        let entries: Vec<_> = (0..100)
            .map(|i| (format!("file{i}.txt"), format!("content{i}").into_bytes()))
            .collect();

        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        for (name, data) in &entries {
            let options = SimpleFileOptions::default();
            zip.start_file(name, options).unwrap();
            zip.write_all(data).unwrap();
        }

        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 100);
    }

    #[test]
    fn test_quota_total_size_exceeded() {
        let zip_data = create_test_zip(vec![
            ("file1.txt", &vec![0u8; 600]),
            ("file2.txt", &vec![0u8; 600]),
        ]);
        let cursor = Cursor::new(zip_data);
        let mut config = SecurityConfig::default();
        config.max_total_size = crate::Limit::Bounded(crate::non_zero!(1000)); // Total limit 1000 bytes
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut crate::NoopProgress,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_special_characters_in_filename() {
        let zip_data = create_test_zip(vec![
            ("file with spaces.txt", b"content"),
            ("file-with-dashes.txt", b"content"),
            ("file_with_underscores.txt", b"content"),
        ]);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 3);
        assert!(temp.path().join("file with spaces.txt").exists());
    }

    #[test]
    fn zip_entry_kind_decides_directory_then_symlink_then_regular() {
        for mode in [None, Some(0o120_777), Some(0o100_644), Some(0o040_755)] {
            assert_eq!(zip_entry_kind(true, mode), ZipEntryKind::Directory);
        }
        assert_eq!(
            zip_entry_kind(false, Some(0o120_777)),
            ZipEntryKind::Symlink
        );
        for mode in [None, Some(0o100_644), Some(0o040_755), Some(0o755)] {
            assert_eq!(zip_entry_kind(false, mode), ZipEntryKind::Regular);
        }
    }

    #[test]
    fn test_is_symlink_from_mode() {
        assert!(ZipEntryAdapter::is_symlink_from_mode(Some(0o120_777)));
        assert!(ZipEntryAdapter::is_symlink_from_mode(Some(0o120_755)));
        assert!(!ZipEntryAdapter::is_symlink_from_mode(Some(0o100_644)));
        assert!(!ZipEntryAdapter::is_symlink_from_mode(Some(0o040_755)));
        assert!(!ZipEntryAdapter::is_symlink_from_mode(Some(0o755)));
        assert!(!ZipEntryAdapter::is_symlink_from_mode(None));
    }

    /// Builds a single-entry ZIP in memory with a custom compression method
    /// field, flags, unix mode, and content (written as is, with its CRC32).
    fn raw_zip_with_custom_entry(
        filename: &str,
        content: &[u8],
        compression_method: u16,
        flags: u16,
        unix_mode: u32,
    ) -> Vec<u8> {
        let entry = RawEntry {
            method: compression_method,
            flags,
            date: 0,
            external_attributes: unix_mode << 16,
            ..RawEntry::stored(filename, content)
        };
        RawZip::new(vec![entry]).build().bytes
    }

    /// Build a raw ZIP with two local entries sharing the same path.
    ///
    /// The `zip` crate's writer rejects duplicate filenames, so the entries are
    /// written by the raw builder.
    fn create_raw_duplicate_zip(path: &str, content1: &[u8], content2: &[u8]) -> Vec<u8> {
        let entries = [content1, content2].map(|content| RawEntry {
            date: 0,
            ..RawEntry::stored(path, content)
        });
        RawZip::new(entries.to_vec()).build().bytes
    }

    #[test]
    fn test_unsupported_compression_method_rejected() {
        // Build a ZIP with compression method=99 (unknown/unsupported)
        // The zip crate parses entries with unknown methods but fails on
        // decompression. Our code checks the compression method in
        // process_entry before decompressing.
        let zip_bytes = raw_zip_with_custom_entry("file.txt", b"", 99, 0, 0o100_644);
        let cursor = Cursor::new(zip_bytes);
        let config = SecurityConfig::default();
        let result = ZipArchive::new(cursor, &config);
        if let Ok(archive) = result {
            let temp = TempDir::new().unwrap();
            let err = archive
                .extract(
                    temp.path(),
                    &ExtractionOptions::default(),
                    &mut crate::NoopProgress,
                )
                .unwrap_err();
            assert_matches!(
                err,
                ArchiveError::SecurityViolation { .. },
                "expected SecurityViolation for unsupported compression, got: {err:?}"
            );
        }
        // If zip crate rejects at parse time, that's also acceptable —
        // the archive never opens, so extraction is blocked either way.
    }

    #[test]
    fn test_symlink_target_too_large() {
        // Build a raw ZIP entry with symlink mode (0o120777) and >4096 bytes
        // content. The size field in the local header is what our code
        // reads via zip_file.size(). We need actual content bytes so
        // the zip crate reports the correct uncompressed size.
        let target = vec![b'a'; crate::test_utils::HOST_SYMLINK_TARGET_BYTES + 1];
        let zip_bytes = raw_zip_with_custom_entry("link", &target, 0, 0, 0o120_777);
        let cursor = Cursor::new(zip_bytes);
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = crate::Admit::Allow;
        // The archive itself should open fine.
        let result = ZipArchive::new(cursor, &config);
        if let Ok(archive) = result {
            let temp = TempDir::new().unwrap();
            let err = archive
                .extract(
                    temp.path(),
                    &ExtractionOptions::default(),
                    &mut crate::NoopProgress,
                )
                .unwrap_err();
            assert_matches!(
                err,
                ArchiveError::Io(ref error) if error.kind() == std::io::ErrorKind::InvalidFilename,
                "expected the name-too-long refusal, got: {err:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn test_symlink_entry_is_refused_on_windows() {
        let target = vec![b'a'; 16];
        let zip_bytes = raw_zip_with_custom_entry("link", &target, 0, 0, 0o120_777);
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = crate::Admit::Allow;
        let archive = ZipArchive::new(Cursor::new(zip_bytes), &config).unwrap();
        let temp = TempDir::new().unwrap();
        let err = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut crate::NoopProgress,
            )
            .unwrap_err();
        assert_matches!(
            err,
            ArchiveError::SecurityViolation { ref kind }
                if kind.to_string().contains("not supported on this platform"),
            "{err:?}"
        );
    }

    #[test]
    fn test_symlink_target_invalid_utf8() {
        // Build a raw ZIP entry with symlink mode and non-UTF-8 content.
        let invalid_utf8 = vec![0xFF, 0xFE, 0x00];
        let zip_bytes = raw_zip_with_custom_entry("link", &invalid_utf8, 0, 0, 0o120_777);
        let cursor = Cursor::new(zip_bytes);
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = crate::Admit::Allow;
        let result = ZipArchive::new(cursor, &config);
        if let Ok(archive) = result {
            let temp = TempDir::new().unwrap();
            let err = archive
                .extract(
                    temp.path(),
                    &ExtractionOptions::default(),
                    &mut crate::NoopProgress,
                )
                .unwrap_err();
            assert_matches!(
                err,
                ArchiveError::InvalidArchive(ref msg) if msg.to_string().contains("UTF-8"),
                "expected InvalidArchive(UTF-8), got: {err:?}"
            );
        }
    }

    /// Creates a 400-entry ZIP archive in memory. The entry at
    /// `encrypted_index` is encrypted using deprecated `ZipCrypto`. All other
    /// entries are unencrypted with Stored compression and 1-byte content,
    /// to keep construction fast.
    fn create_large_archive_with_encrypted_entry(encrypted_index: usize) -> Vec<u8> {
        use zip::unstable::write::FileOptionsExt;

        let total = 400usize;
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));

        for i in 0..total {
            let options = if i == encrypted_index {
                SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored)
                    .with_deprecated_encryption(b"pass")
                    .unwrap()
            } else {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
            };
            zip.start_file(format!("file{i}.txt"), options).unwrap();
            zip.write_all(b"x").unwrap();
        }

        zip.finish().unwrap().into_inner()
    }

    const LOCAL_HEADER_SIGNATURE: [u8; 4] = *b"PK\x03\x04";
    const CENTRAL_HEADER_SIGNATURE: [u8; 4] = *b"PK\x01\x02";

    /// Offset of the second header starting with `signature`.
    fn second_header_offset(data: &[u8], signature: [u8; 4]) -> usize {
        data.array_windows::<4>()
            .enumerate()
            .filter(|(_, w)| **w == signature)
            .nth(1)
            .map(|(i, _)| i)
            .expect("second header present")
    }

    /// Sets the declared compressed size of the second local and central
    /// header to `size`.
    fn forge_second_entry_compressed_size(data: &mut [u8], size: u32) {
        for (signature, offset) in [(LOCAL_HEADER_SIGNATURE, 18), (CENTRAL_HEADER_SIGNATURE, 20)] {
            let at = second_header_offset(data, signature);
            data[at + offset..at + offset + 4].copy_from_slice(&size.to_le_bytes());
        }
    }

    /// Issue #625: an oversized declared compressed size on a later entry must
    /// fail when the archive is opened, before the earlier valid entry is
    /// written.
    #[test]
    fn test_declared_compressed_size_violation_fails_before_any_write() {
        let mut data = create_test_zip(vec![("a.txt", &[1u8; 64]), ("b.txt", &[2u8; 64])]);
        forge_second_entry_compressed_size(&mut data, 400_000);

        let result = ZipArchive::new(Cursor::new(data.clone()), &SecurityConfig::default());
        assert_matches!(result.err(), Some(ArchiveError::InvalidArchive(_)));

        let dir = TempDir::new().unwrap();
        let archive_path = dir.path().join("forged.zip");
        std::fs::write(&archive_path, &data).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let result = crate::extract_archive(&archive_path, &out, &SecurityConfig::default());
        assert_matches!(result, Err(ArchiveError::InvalidArchive(_)));
        assert_eq!(
            std::fs::read_dir(&out).unwrap().count(),
            0,
            "no entry may be written before the size check fails"
        );
    }

    /// Issue #625: the open-time pass reads every local header, so a corrupt
    /// header with an intact central directory fails before any write.
    #[test]
    fn test_corrupt_local_header_fails_before_any_write() {
        let mut data = create_test_zip(vec![("a.txt", &[1u8; 64]), ("b.txt", &[2u8; 64])]);
        let at = second_header_offset(&data, LOCAL_HEADER_SIGNATURE);
        data[at..at + 4].fill(0);

        let dir = TempDir::new().unwrap();
        let archive_path = dir.path().join("corrupt.zip");
        std::fs::write(&archive_path, &data).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let result = crate::extract_archive(&archive_path, &out, &SecurityConfig::default());
        assert_matches!(result, Err(ArchiveError::InvalidArchive(_)));
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    }

    #[test]
    fn test_encryption_refusal_matches_typed_variants_only() {
        use ::zip::result::ZipError;

        let none = Credentials::default();
        assert!(
            encryption_refusal(
                &ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED),
                &none
            )
            .is_some()
        );
        assert!(encryption_refusal(&ZipError::InvalidPassword, &none).is_some());
        assert!(encryption_refusal(&ZipError::FileNotFound, &none).is_none());
        assert!(
            encryption_refusal(
                &ZipError::UnsupportedArchive("password mentioned elsewhere"),
                &none
            )
            .is_none()
        );
    }

    #[test]
    fn test_password_protected_large_archive_first_entry() {
        // Encrypted entry at index 0 — detected by full scan.
        let zip_data = create_large_archive_with_encrypted_entry(0);
        let cursor = Cursor::new(zip_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());
        assert_matches!(
            result.err(),
            Some(ArchiveError::SecurityViolation { .. }),
            "expected SecurityViolation for encrypted entry in first batch"
        );
    }

    #[test]
    fn test_password_protected_large_archive_middle_entry() {
        // Encrypted entry at index 200 — detected by full scan.
        let zip_data = create_large_archive_with_encrypted_entry(200);
        let cursor = Cursor::new(zip_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());
        assert_matches!(
            result.err(),
            Some(ArchiveError::SecurityViolation { .. }),
            "expected SecurityViolation for encrypted entry in middle batch"
        );
    }

    #[test]
    fn test_password_protected_large_archive_last_entry() {
        // Encrypted entry at index 399 — detected by full scan.
        let zip_data = create_large_archive_with_encrypted_entry(399);
        let cursor = Cursor::new(zip_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());
        assert_matches!(
            result.err(),
            Some(ArchiveError::SecurityViolation { .. }),
            "expected SecurityViolation for encrypted entry in last batch"
        );
    }

    #[test]
    fn test_large_archive_no_encryption_passes_constructor() {
        // 400-entry unencrypted archive — constructor should succeed.
        let buffer = Vec::new();
        let mut zip = ZipWriter::new(Cursor::new(buffer));
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for i in 0..400usize {
            zip.start_file(format!("file{i}.txt"), options).unwrap();
            zip.write_all(b"x").unwrap();
        }
        let zip_data = zip.finish().unwrap().into_inner();
        let cursor = Cursor::new(zip_data);
        let archive = ZipArchive::new(cursor, &SecurityConfig::default());
        assert!(
            archive.is_ok(),
            "unencrypted 400-entry archive should open fine"
        );
    }

    #[test]
    fn test_encrypted_entry_at_gap_index_is_detected_by_full_scan() {
        // Index 125 was previously in the gap between first-100 and middle-100
        // sampling windows. The full scan now catches it at construction time.
        let zip_data = create_large_archive_with_encrypted_entry(125);
        let cursor = Cursor::new(zip_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());
        assert_matches!(
            result.err(),
            Some(ArchiveError::SecurityViolation { .. }),
            "full scan must detect encrypted entry at index 125"
        );
    }

    #[test]
    fn test_duplicate_entry_skip_default() {
        let zip_data = create_raw_duplicate_zip("legit.txt", b"first", b"second");
        let enforcing = SecurityConfig::default();
        let archive = ZipArchive::new(Cursor::new(zip_data.clone()), &enforcing).unwrap();

        let temp = TempDir::new().unwrap();
        let options = ExtractionOptions::default(); // ExistingFiles::Skip

        let rejected = archive
            .extract(temp.path(), &options, &mut crate::NoopProgress)
            .unwrap_err();
        assert_matches!(
            rejected,
            ArchiveError::ZipInconsistency(crate::ZipInconsistency::DuplicateName { .. })
        );
        assert!(!temp.path().join("legit.txt").exists());

        let config = SecurityConfig::default().with_zip_consistency(ZipConsistencyPolicy::Ignore);
        let report = ZipArchive::new(Cursor::new(zip_data), &config)
            .unwrap()
            .extract(temp.path(), &options, &mut crate::NoopProgress)
            .unwrap();

        // zip crate 8.x deduplicates entries at ZipArchive::new(), so the raw
        // archive with two identical filenames appears as a single entry.
        // The skip logic is verified by the TAR tests; this test confirms the
        // ZIP extractor still succeeds without panicking on such archives.
        assert_eq!(report.files_extracted, 1);
        assert!(temp.path().join("legit.txt").exists());
    }

    /// Regression test for issue #490: extracting an archive whose entries
    /// collide with many pre-existing files on disk must push exactly one
    /// aggregated warning onto `report.warnings`, not one `String` per
    /// skipped entry (mirrors 7z's
    /// `test_skip_duplicates_aggregates_single_warning`, #484).
    #[test]
    fn test_skip_duplicates_aggregates_single_warning() {
        const ENTRY_COUNT: usize = 30;
        let names: Vec<String> = Vec::from_fn(ENTRY_COUNT, |i| format!("dup-{i}.txt"));
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), b"payload".as_slice()))
            .collect();
        let zip_data = create_test_zip(entries);
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();
        for name in &names {
            std::fs::write(temp.path().join(name), b"already here").unwrap();
        }

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(), // ExistingFiles::Skip
                &mut crate::NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_skipped(), ENTRY_COUNT);
        assert_eq!(report.files_extracted, 0);
        assert_eq!(
            report.skipped.count(crate::SkipKind::Duplicate),
            ENTRY_COUNT
        );
        assert!(report.warnings.is_empty());
        assert!(report.skipped.sample().len() <= crate::Skips::SAMPLE_CAP);
    }

    #[test]
    fn test_encrypted_zip_rejected_with_security_violation() {
        use zip::unstable::write::FileOptionsExt;

        let buffer = Vec::new();
        let mut writer = ZipWriter::new(Cursor::new(buffer));
        let options = SimpleFileOptions::default()
            .with_deprecated_encryption(b"password123")
            .unwrap();
        writer.start_file("secret.txt", options).unwrap();
        writer.write_all(b"secret data").unwrap();
        let zip_data = writer.finish().unwrap().into_inner();

        let cursor = Cursor::new(zip_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());
        let Err(err) = result else {
            panic!("expected error for encrypted ZIP, got Ok");
        };
        match err {
            ArchiveError::SecurityViolation {
                kind: Violation::Encrypted { reason, name },
            } => {
                assert_eq!(reason, crate::test_utils::legacy_cipher_refusal());
                assert_eq!(name.as_deref(), Some("secret.txt"));
            }
            other => panic!("expected SecurityViolation, got: {other}"),
        }
    }

    // Regression test for #171: full scan must catch an encrypted entry at any
    // interior position.
    #[test]
    fn test_encrypted_entry_not_at_boundary_is_detected() {
        use zip::unstable::write::FileOptionsExt;

        let buffer = Vec::new();
        let mut writer = ZipWriter::new(Cursor::new(buffer));

        let plain = SimpleFileOptions::default();
        let encrypted = SimpleFileOptions::default()
            .with_deprecated_encryption(b"secret")
            .unwrap();

        // 7 entries: indices 0..6. Encrypted entry is at index 3 (interior).
        // Verifies that the full scan catches all positions, not just
        // boundaries.
        for i in 0..7u8 {
            if i == 3 {
                writer
                    .start_file(format!("file{i}.txt"), encrypted)
                    .unwrap();
            } else {
                writer.start_file(format!("file{i}.txt"), plain).unwrap();
            }
            writer.write_all(b"data").unwrap();
        }
        let zip_data = writer.finish().unwrap().into_inner();

        let cursor = Cursor::new(zip_data);
        let result = ZipArchive::new(cursor, &SecurityConfig::default());
        assert!(
            result.is_err(),
            "archive with encrypted entry at index 3 must be rejected"
        );
        match result.err().unwrap() {
            ArchiveError::SecurityViolation {
                kind: Violation::Encrypted { reason, .. },
            } => assert_eq!(reason, crate::test_utils::legacy_cipher_refusal()),
            other => panic!("expected SecurityViolation, got: {other}"),
        }
    }

    #[test]
    fn test_list_returns_manifest_with_entries() {
        let zip_data = create_test_zip(vec![("a.txt", b"hello"), ("b.txt", b"world")]);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(Cursor::new(zip_data), &config).unwrap();

        let manifest = archive.list().unwrap();

        assert_eq!(manifest.total_entries(), 2);
        assert_eq!(manifest.total_size(), 10);
    }

    #[test]
    fn test_list_empty_zip_returns_empty_manifest() {
        let zip_data = create_test_zip(vec![]);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(Cursor::new(zip_data), &config).unwrap();

        let manifest = archive.list().unwrap();

        assert_eq!(manifest.total_entries(), 0);
        assert_eq!(manifest.total_size(), 0);
    }

    #[test]
    fn test_verify_clean_zip_is_safe() {
        let zip_data = create_test_zip(vec![("safe.txt", b"data")]);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(Cursor::new(zip_data), &config).unwrap();

        let report = archive
            .verify(crate::VerificationOptions::default())
            .unwrap();

        assert!(report.is_safe());
        assert_eq!(report.total_entries(), 1);
    }

    #[test]
    fn test_allowed_extensions_filters_out_disallowed() {
        use crate::NoopProgress;
        let zip_data = create_test_zip(vec![("keep.txt", b"keep"), ("skip.exe", b"skip")]);
        let dest = tempfile::tempdir().unwrap();
        let config = SecurityConfig::default()
            .try_add_allowed_extension("txt")
            .unwrap();

        let report = ZipArchive::new(Cursor::new(zip_data), &config)
            .unwrap()
            .extract(
                dest.path(),
                &ExtractionOptions::default(),
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert_eq!(report.files_skipped(), 1);
        assert!(dest.path().join("keep.txt").exists());
        assert!(!dest.path().join("skip.exe").exists());
        assert_eq!(
            report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
            1,
            "the disallowed-extension skip must be typed (issue #906)"
        );
        assert!(report.warnings.is_empty());
    }

    /// Reproduces the actual #495 bug scenario end-to-end: many entries
    /// rejected by the extension allowlist must aggregate into a single
    /// warning instead of growing `report.warnings` proportional to archive
    /// size (mirrors `test_skip_duplicates_aggregates_single_warning`, #490).
    #[test]
    fn test_disallowed_extension_aggregates_single_warning() {
        use crate::NoopProgress;
        const ENTRY_COUNT: usize = 30;
        let names: Vec<String> = Vec::from_fn(ENTRY_COUNT, |i| format!("skip-{i}.exe"));
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), b"payload".as_slice()))
            .collect();
        let zip_data = create_test_zip(entries);
        let dest = tempfile::tempdir().unwrap();
        let config = SecurityConfig::default()
            .try_add_allowed_extension("txt")
            .unwrap();

        let report = ZipArchive::new(Cursor::new(zip_data), &config)
            .unwrap()
            .extract(
                dest.path(),
                &ExtractionOptions::default(),
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_skipped(), ENTRY_COUNT);
        assert_eq!(report.files_extracted, 0);
        assert_eq!(
            report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
            ENTRY_COUNT
        );
        assert!(report.warnings.is_empty());
        assert!(report.skipped.sample().len() <= crate::Skips::SAMPLE_CAP);
    }

    /// Verifies duplicate-skip and disallowed-extension-skip counters
    /// aggregate independently in the same extraction: an archive mixing
    /// both skip reasons must produce exactly two warnings, one per reason,
    /// each with the correct count (issue #495).
    #[test]
    fn test_duplicate_and_disallowed_extension_skips_aggregate_independently() {
        use crate::NoopProgress;
        const DUPLICATE_COUNT: usize = 5;
        const DISALLOWED_COUNT: usize = 7;

        let mut names: Vec<String> = (0..DUPLICATE_COUNT)
            .map(|i| format!("dup-{i}.txt"))
            .collect();
        names.extend((0..DISALLOWED_COUNT).map(|i| format!("skip-{i}.exe")));
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), b"payload".as_slice()))
            .collect();
        let zip_data = create_test_zip(entries);

        let temp = TempDir::new().unwrap();
        for name in names.iter().take(DUPLICATE_COUNT) {
            std::fs::write(temp.path().join(name), b"already here").unwrap();
        }

        let config = SecurityConfig::default()
            .try_add_allowed_extension("txt")
            .unwrap();

        let report = ZipArchive::new(Cursor::new(zip_data), &config)
            .unwrap()
            .extract(
                temp.path(),
                &ExtractionOptions::default(), // ExistingFiles::Skip
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_skipped(), DUPLICATE_COUNT + DISALLOWED_COUNT);
        assert_eq!(report.files_extracted, 0);
        assert_eq!(
            report.skipped.count(crate::SkipKind::Duplicate),
            DUPLICATE_COUNT
        );
        assert_eq!(
            report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
            DISALLOWED_COUNT
        );
        assert!(report.warnings.is_empty());
    }

    /// Regression for critic finding S1 (found during #505 review):
    /// `by_index()` failing partway through the loop previously returned its
    /// error via a bare `?`, bypassing the duplicate/disallowed-extension
    /// warning aggregation and `ArchiveError::partial_or` wrapping used for
    /// `process_entry` failures — silently discarding any skips/warnings
    /// accumulated from earlier entries. `ZipArchive::new()`'s own
    /// encryption pre-scan already calls `by_index()` on every entry, so a
    /// corrupted local header would normally be caught there rather than in
    /// `extract()`; this test bypasses that pre-scan by constructing
    /// `ZipArchive` directly from an already-parsed `zip::ZipArchive`, to
    /// exercise `extract()`'s own `by_index()` failure path in isolation.
    #[test]
    fn test_by_index_failure_preserves_prior_skip_warnings() {
        use crate::NoopProgress;

        let mut zip_data = create_test_zip(vec![("bad.exe", b"x"), ("good.txt", b"hello world")]);

        // Corrupt the second entry's local file header signature so
        // `by_index(1)` fails in `extract()` while the central directory
        // (read by `zip::ZipArchive::new()`) remains intact.
        let sig = b"PK\x03\x04";
        let first = zip_data
            .array_windows::<4>()
            .position(|w| w == sig)
            .expect("first local header signature");
        let second = zip_data[first + 4..]
            .array_windows::<4>()
            .position(|w| w == sig)
            .map(|p| p + first + 4)
            .expect("second local header signature");
        zip_data[second..second + 4].copy_from_slice(b"XXXX");

        // Bypass `ZipArchive::new()`'s encryption pre-scan (which itself
        // calls `by_index()` on every entry and would surface the
        // corruption before `extract()` is ever reached) by constructing
        // the wrapper directly around an already-open reader.
        let inner =
            ZipReader::new(Shared::new(Cursor::new(zip_data))).expect("valid central directory");
        let structure = ZipStructure::unchecked(inner.len());
        let config = SecurityConfig::default()
            .try_add_allowed_extension("txt")
            .unwrap();
        let archive = ZipArchive {
            inner,
            structure,
            config: Arc::new(config),
            credentials: Credentials::NONE,
        };
        let temp = TempDir::new().unwrap();

        let err = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut NoopProgress,
            )
            .unwrap_err();

        match err {
            ArchiveError::PartialExtraction(partial) => {
                let report = partial.report();
                assert_eq!(
                    report.files_skipped(),
                    1,
                    "the disallowed-extension skip of bad.exe before the by_index failure \
                     must be preserved, got report: {report:?}"
                );
                assert_eq!(
                    report.skipped.count(crate::SkipKind::ExtensionNotAllowed),
                    1,
                    "the typed skip must be preserved, got report: {report:?}"
                );
            }
            other => panic!("expected PartialExtraction preserving the prior skip, got: {other:?}"),
        }
    }

    #[test]
    fn test_empty_allowed_extensions_allows_all() {
        use crate::NoopProgress;
        let zip_data = create_test_zip(vec![("a.txt", b"a"), ("b.exe", b"b")]);
        let dest = tempfile::tempdir().unwrap();
        let config = SecurityConfig::default();

        let report = ZipArchive::new(Cursor::new(zip_data), &config)
            .unwrap()
            .extract(
                dest.path(),
                &ExtractionOptions::default(),
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 2);
        assert_eq!(report.files_skipped(), 0);
    }

    #[test]
    fn test_extension_less_files_blocked_when_allowlist_nonempty() {
        use crate::NoopProgress;
        let zip_data = create_test_zip(vec![("Makefile", b"all:"), ("keep.txt", b"ok")]);
        let dest = tempfile::tempdir().unwrap();
        let config = SecurityConfig::default()
            .try_add_allowed_extension("txt")
            .unwrap();

        let report = ZipArchive::new(Cursor::new(zip_data), &config)
            .unwrap()
            .extract(
                dest.path(),
                &ExtractionOptions::default(),
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1, "only .txt should be extracted");
        assert_eq!(
            report.files_skipped(),
            1,
            "extension-less file must be skipped"
        );
        assert!(!dest.path().join("Makefile").exists());
        assert!(dest.path().join("keep.txt").exists());
    }

    #[test]
    fn test_extract_zip_traversal_after_root_rejected_by_default() {
        // `/../etc/passwd` has a traversal component after root;
        // exarch's raw-name `..` check rejects this pattern. Without
        // allow_absolute_paths the entry must be rejected as
        // PathTraversal.
        let zip_data = create_raw_zip_entry("/../etc/passwd", b"secret");
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default();
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut NoopProgress,
        );
        assert!(
            result.is_err(),
            "traversal-after-root must be rejected by default"
        );
    }

    #[test]
    fn test_extract_zip_traversal_after_root_still_rejected_with_flag() {
        // Even with allow_absolute_paths, `/../etc/passwd` contains `..` and
        // must be rejected regardless.
        let zip_data = create_raw_zip_entry("/../etc/passwd", b"secret");
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let result = archive.extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut NoopProgress,
        );
        assert!(
            result.is_err(),
            "traversal-after-root must be rejected even with allow_absolute_paths"
        );
    }

    #[test]
    fn test_extract_zip_absolute_path_with_flag_writes_to_dest() {
        // `/etc/passwd` raw in ZIP: the root is stripped to `etc/passwd`,
        // so extraction must write <dest>/etc/passwd without error.
        // Empty content keeps CRC32 = 0 which matches the raw ZIP header.
        let zip_data = create_raw_zip_entry("/etc/passwd", b"");
        let cursor = Cursor::new(zip_data);
        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let archive = ZipArchive::new(cursor, &config).unwrap();

        let temp = TempDir::new().unwrap();

        let report = archive
            .extract(
                temp.path(),
                &ExtractionOptions::default(),
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(report.files_extracted, 1);
        assert!(
            temp.path().join("etc/passwd").exists(),
            "file must land inside dest, not at real /etc/passwd"
        );
    }

    // --- resolve_entry_path unit tests ---

    fn strict_config() -> SecurityConfig {
        SecurityConfig::default()
    }

    fn absolute_config() -> SecurityConfig {
        SecurityConfig::default().with_allow_absolute_paths(true)
    }

    /// Builds a minimal in-memory ZIP with a single entry named `entry_name`
    /// and empty content, then opens it and calls `resolve_entry_path` on the
    /// first entry, returning the result.
    fn call_resolve_entry_path(entry_name: &str, config: &SecurityConfig) -> Result<PathBuf> {
        let zip_data = create_raw_zip_entry(entry_name, b"");
        let cursor = Cursor::new(zip_data);
        let mut reader = zip::ZipArchive::new(Shared::new(cursor)).unwrap();
        let zip_file = reader.by_index(0).unwrap();
        ZipArchive::<Cursor<Vec<u8>>>::resolve_entry_path(&zip_file, 0, config)
    }

    #[test]
    fn test_resolve_entry_path_normal_relative_path() {
        let path = call_resolve_entry_path("some/file.txt", &strict_config()).unwrap();
        assert_eq!(path, PathBuf::from("some/file.txt"));
    }

    #[test]
    fn test_resolve_entry_path_absolute_forms_rejected_by_default() {
        for name in [
            "/etc/passwd",
            "\\etc\\passwd",
            "C:\\x",
            "C:/x",
            "\\\\server\\share\\f",
            "\\\\?\\C:\\x",
            "\\\\.\\COM1\\x",
            "\\\\?\\UNC\\srv\\sh\\f",
            "//?/C:/x",
        ] {
            let result = call_resolve_entry_path(name, &strict_config());
            assert_matches!(
                result,
                Err(ArchiveError::PathTraversal { .. }),
                "{name:?} must be rejected without allow_absolute_paths"
            );
        }
    }

    #[test]
    fn test_resolve_entry_path_absolute_forms_stripped_with_flag() {
        for (name, expected) in [
            ("/etc/passwd", "etc/passwd"),
            ("\\etc\\passwd", "etc/passwd"),
            ("C:\\x", "x"),
            ("C:/dir/x", "dir/x"),
            ("\\\\server\\share\\f", "f"),
            ("\\\\?\\C:\\x\\y", "x/y"),
            ("\\\\.\\COM1\\x", "x"),
            ("\\\\?\\UNC\\srv\\sh\\f", "f"),
            ("C:\\NUL.txt", "NUL.txt"),
        ] {
            let path = call_resolve_entry_path(name, &absolute_config()).unwrap();
            assert_eq!(path, PathBuf::from(expected), "{name:?}");
        }
    }

    #[test]
    fn test_resolve_entry_path_absolute_resolving_to_nothing_rejected_with_flag() {
        for name in ["/", "C:\\", "\\\\server\\share"] {
            let result = call_resolve_entry_path(name, &absolute_config());
            assert_matches!(
                result,
                Err(ArchiveError::PathTraversal { .. }),
                "{name:?} resolves to an empty path and must be rejected"
            );
        }
    }

    #[test]
    fn test_resolve_entry_path_root_directory_spellings_resolve_to_dot() {
        for name in [".", "./", ".//", "./.", ".\\"] {
            let path = call_resolve_entry_path(name, &strict_config()).unwrap();
            assert_eq!(path, PathBuf::from("."), "{name:?}");
        }
    }

    #[test]
    fn test_resolve_entry_path_drive_glued_to_name_depends_on_platform() {
        let result = call_resolve_entry_path("a:notes.txt", &strict_config());
        if cfg!(windows) {
            assert_matches!(result, Err(ArchiveError::PathTraversal { .. }));
            let path = call_resolve_entry_path("a:notes.txt", &absolute_config()).unwrap();
            assert_eq!(path, PathBuf::from("notes.txt"));
        } else {
            assert_eq!(result.unwrap(), PathBuf::from("a:notes.txt"));
            let path = call_resolve_entry_path("a:dir\\notes.txt", &absolute_config()).unwrap();
            assert_eq!(path, PathBuf::from("a:dir/notes.txt"));
        }
    }

    #[test]
    fn test_resolve_entry_path_drive_with_separator_or_nothing_is_absolute_everywhere() {
        for name in ["C:", "c:\\x", "Z:/x"] {
            let result = call_resolve_entry_path(name, &strict_config());
            assert_matches!(
                result,
                Err(ArchiveError::PathTraversal { .. }),
                "{name:?} must be rejected on every platform"
            );
        }
    }

    #[test]
    fn test_resolve_entry_path_drive_like_later_component_depends_on_platform() {
        let cases = [
            ("dir/a:notes.txt", strict_config(), "dir/a:notes.txt"),
            ("./a:notes.txt", strict_config(), "a:notes.txt"),
            (".\\a:notes.txt", strict_config(), "a:notes.txt"),
            ("/dir/a:notes.txt", absolute_config(), "dir/a:notes.txt"),
            ("/c:x", absolute_config(), "c:x"),
        ];
        for (name, config, unix) in cases {
            let result = call_resolve_entry_path(name, &config);
            if cfg!(windows) {
                assert_matches!(
                    result,
                    Err(ArchiveError::SecurityViolation { .. }),
                    "{name:?}"
                );
            } else {
                assert_eq!(result.unwrap(), PathBuf::from(unix), "{name:?}");
            }
        }
    }

    #[test]
    fn test_resolve_entry_path_parent_hidden_behind_prefix_rejected() {
        let mut names = vec!["\\\\?\\C:..\\x", "/\\?\\C:..", "\\\\?\\C:\\..\\x"];
        if cfg!(windows) {
            names.extend(["C:..", "c:../x"]);
        }
        for name in names {
            let result = resolve_zip_entry_path(name, &absolute_config());
            assert_matches!(result, Err(ArchiveError::PathTraversal { .. }), "{name:?}");
        }
    }

    fn name_strategy() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::Just;
        use proptest::prelude::prop_oneof;
        use proptest::strategy::Strategy;
        let prefix = prop_oneof![
            Just(""),
            Just("/"),
            Just("\\"),
            Just("\\\\?\\"),
            Just("//?/"),
            Just("/\\?\\"),
            Just("\\\\.\\"),
            Just("\\\\?\\UNC\\"),
            Just("C:"),
            Just("C:\\"),
        ];
        let part = prop_oneof![
            3 => Just("C:.."),
            3 => Just(".."),
            2 => Just("C:"),
            2 => Just("."),
            2 => Just("/"),
            2 => Just("\\"),
            2 => Just("?"),
            2 => Just("UNC"),
            3 => Just("a"),
        ];
        (prefix, proptest::collection::vec(part, 0..6))
            .prop_map(|(prefix, parts)| format!("{prefix}{}", parts.concat()))
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]
        #[test]
        fn test_resolve_entry_path_ok_paths_have_only_normal_components(
            name in name_strategy(),
            absolute in proptest::prelude::any::<bool>(),
        ) {
            let config = if absolute { absolute_config() } else { strict_config() };
            if let Ok(path) = resolve_zip_entry_path(&name, &config) {
                if path == Path::new(".") {
                    proptest::prop_assert!(
                        name.chars().all(|c| matches!(c, '.' | '/' | '\\')),
                        "{name:?} resolved to the archive root"
                    );
                    return Ok(());
                }
                proptest::prop_assert!(
                    path.components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                    "{name:?} resolved to {path:?}"
                );
                // Without a ':' component Windows parses the path as plain
                // names too, so the invariant also holds on Windows hosts.
                let joined = path.to_string_lossy().replace('/', "\\");
                if !joined.contains(':') {
                    proptest::prop_assert!(
                        Utf8WindowsPath::new(&joined)
                            .components()
                            .all(|c| matches!(c, Utf8WindowsComponent::Normal(_))),
                        "{name:?} resolved to {path:?}"
                    );
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn test_resolve_entry_path_windows_reserved_name_left_to_safe_path() {
        let path = resolve_zip_entry_path("dir/NUL.txt", &strict_config()).unwrap();
        assert_eq!(path, PathBuf::from("dir/NUL.txt"));
    }

    #[cfg(windows)]
    #[test]
    fn test_resolve_entry_path_windows_colon_returned_raw_in_verify_preflight() {
        let path = parse_zip_entry_name("dir\\c:x", &strict_config())
            .unwrap()
            .into_preflight_path();
        assert_eq!(path, PathBuf::from("dir\\c:x"));
    }

    #[cfg(windows)]
    #[test]
    fn test_resolve_entry_path_windows_colon_rejected_in_strict() {
        let result = resolve_zip_entry_path("dir\\c:x", &strict_config());
        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation { kind }) if kind.to_string() == "path component contains ':': c:x"
        );
    }

    #[test]
    fn test_resolve_zip_entry_path_empty_name_is_a_security_violation() {
        for config in [strict_config(), absolute_config()] {
            let result = resolve_zip_entry_path("", &config);
            assert_matches!(result, Err(ArchiveError::SecurityViolation { .. }));
        }
    }

    #[test]
    fn test_resolve_entry_path_parent_components_rejected_in_both_separators() {
        for name in [
            "../escape.txt",
            "/../etc/shadow",
            "a\\..\\..\\x",
            "a/../b",
            "a\\..\\b",
        ] {
            for config in [strict_config(), absolute_config()] {
                let result = call_resolve_entry_path(name, &config);
                assert_matches!(
                    result,
                    Err(ArchiveError::PathTraversal { .. }),
                    "{name:?} must be rejected"
                );
            }
        }
    }

    #[test]
    fn test_resolve_zip_entry_path_nul_byte_is_security_violation() {
        for config in [strict_config(), absolute_config()] {
            for raw in [
                "a\0b.txt",
                "/a\0b.txt",
                "C:\\a\0b.txt",
                "\\\\?\\C:\\a\0b.txt",
                "\\\\server\\share\\a\0b",
            ] {
                let result = resolve_zip_entry_path(raw, &config);
                assert_matches!(
                    result,
                    Err(ArchiveError::SecurityViolation { .. }),
                    "{raw:?}"
                );
            }
        }
    }

    #[test]
    fn test_resolve_zip_entry_path_nul_byte_passes_through_in_verify_preflight() {
        let path = parse_zip_entry_name("a\0b.txt", &strict_config())
            .unwrap()
            .into_preflight_path();
        assert_eq!(path, PathBuf::from("a\0b.txt"));
    }

    #[test]
    fn test_nul_byte_entry_is_reported_by_verify_and_rejected_by_extraction() {
        let dir = TempDir::new().unwrap();
        let archive_path = dir.path().join("nul.zip");
        std::fs::write(&archive_path, create_raw_zip_entry("a\0b.txt", b"x")).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let config = SecurityConfig::default();

        let report = crate::verify_archive(&archive_path, &config).unwrap();
        assert_eq!(report.status(), crate::VerificationStatus::Fail);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.message().contains("null bytes")),
            "expected a null-byte issue, got: {:?}",
            report.issues()
        );

        let result = crate::extract_archive(&archive_path, &out, &config);
        assert_matches!(result, Err(ArchiveError::SecurityViolation { .. }));
    }
}
