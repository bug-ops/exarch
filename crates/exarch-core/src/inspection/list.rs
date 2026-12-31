//! Archive listing implementation.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use std::time::SystemTime;

use crate::ArchiveError;
use crate::EntryEncryption;
use crate::EntryTotal;
use crate::ExistingFiles;
use crate::Limit;
use crate::ListOptions;
use crate::Malformation;
use crate::NoopProgress;
use crate::ProgressCallback;
use crate::Result;
use crate::SecurityConfig;
use crate::StoredTargets;
use crate::Violation;
use crate::VolumeIdentity;
use crate::copy::CancelClock;
use crate::creation::progress::check_cancelled;
use crate::encryption::Credentials;
#[cfg(test)]
use crate::error::QuotaResource;
use crate::formats::ZipArchive;
use crate::formats::common::EntryCompleteGuard;
use crate::formats::common::check_entry_name_limits;
use crate::formats::common::is_extension_allowed;
use crate::formats::common::normalize_entry_name;
use crate::formats::common::open_archive;
use crate::formats::common::stored_target_too_long;
use crate::formats::compression::CompressionCodec;
use crate::formats::compression::DecoderLimits;
use crate::formats::detect::ArchiveType;
use crate::formats::detect::FormatFamily;
use crate::formats::detect::detect_format;
use crate::formats::sevenz::FileIndex;
use crate::formats::sevenz::HeaderLimit;
use crate::formats::sevenz::LinkCapture;
use crate::formats::sevenz::LinkOutcome;
use crate::formats::sevenz::LinkTable;
use crate::formats::sevenz::SevenZClass;
use crate::formats::sevenz::SevenZHeader;
use crate::formats::sevenz::SevenZKind;
use crate::formats::sevenz::StoredLinkTarget;
use crate::formats::sevenz::deliver_undecoded_links;
use crate::formats::sevenz::file_permissions;
use crate::formats::sevenz::first_sevenz_refusal;
use crate::formats::sevenz::is_decode_announced;
use crate::formats::sevenz::open_sevenz_header;
use crate::formats::sevenz::sevenz_entry_compression;
use crate::formats::sevenz::verify_sevenz_blocks;
use crate::formats::sevenz::walk_sevenz_links;
use crate::formats::source_fault::ReadFamily;
use crate::formats::source_fault::ReadFaults;
use crate::formats::source_fault::TapSource;
use crate::formats::tar::TarNode;
use crate::formats::tar::effective_entry_type;
use crate::formats::tar::open_tar_stream;
use crate::formats::tar::tar_node;
use crate::formats::tar_extension_headers::SkipPlan;
use crate::formats::tar_metadata_limit::CheckedTarEntry;
use crate::formats::tar_metadata_limit::SkipLimits;
use crate::formats::tar_metadata_limit::TarReadBudget;
use crate::formats::tar_metadata_limit::budgeted_reader_with;
use crate::formats::tar_metadata_limit::budgeted_tar_entries;
use crate::formats::zip::AdmittedZip;
use crate::formats::zip::ZipEntryKind;
use crate::formats::zip::encryption_refusal;
use crate::formats::zip::open_entry;
use crate::formats::zip::parse_zip_entry_name;
use crate::formats::zip::read_zip_symlink_target;
use crate::formats::zip::read_zip_symlink_target_checked;
use crate::formats::zip::resolve_zip_entry_path;
use crate::formats::zip::sealed_entry_needs_decryption;
use crate::formats::zip::zip_entry_kind;
use crate::formats::zip::zip_entry_shape;
use crate::formats::zip::zip_node_kind;
use crate::formats::zip_tail::DescriptorTail;
use crate::inspection::integrity::Charge;
use crate::inspection::integrity::DecodeOutcome;
use crate::inspection::integrity::IntegrityPass;
use crate::inspection::integrity::Slot;
use crate::inspection::integrity::TarTrailer;
use crate::inspection::landing::UnlistedEntry;
use crate::inspection::manifest::ArchiveEntry;
use crate::inspection::manifest::ArchiveManifest;
use crate::inspection::manifest::EntryCompression;
use crate::inspection::manifest::EntryPosition;
use crate::inspection::manifest::LinkTarget;
use crate::inspection::manifest::LongNameRefusal;
use crate::inspection::manifest::ManifestEntryKind;
use crate::inspection::manifest::ManifestEntryType;
use crate::inspection::report::UnverifiedReason;
use crate::listed::destination::InPlace;
use crate::listed::destination::open_destination;
use crate::listed::destination::replay_listed_prefix;
use crate::reader::SeekableFormat;
use crate::security::Compressed;
use crate::security::EntrySize;
use crate::security::RawMode;
use crate::security::Uncompressed;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::MAX_SYMLINK_TARGET_BYTES;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::check_link_target_length;
use crate::security::fs_view::name_too_long;
use crate::security::hardlink::require_hardlinks_allowed;
use crate::security::quota::QuotaTracker;
use crate::security::validator::EntryPath;
use crate::security::validator::NodeKind;
use crate::security::validator::require_non_empty_name;
use crate::selection::EntryShape;
use crate::selection::TargetMapping;
use crate::types::safe_path::has_null_bytes;
use crate::types::safe_symlink::require_symlinks_allowed;

/// Lists `archive_path` without extracting; the public wrapper is
/// [`crate::list_archive`], which carries the contract.
pub(crate) fn list_archive<P: AsRef<Path>>(
    archive_path: P,
    config: &SecurityConfig,
) -> Result<ArchiveManifest> {
    list_archive_with_progress(
        archive_path,
        config,
        ListOptions::default(),
        &mut NoopProgress,
        Credentials::NONE,
    )
}

/// Lists `archive_path`, reporting progress; the body of
/// [`ListRequest::list`](crate::ListRequest::list).
///
/// Every listed entry is announced with `on_entry_start` and closed with
/// `on_entry_complete`, and `on_complete` fires once after the manifest was
/// built.
///
/// `total` is 0 for TAR, whose entry count is unknown until the stream ends,
/// and the number of entries the file table declares for ZIP and 7z. That
/// count can exceed the announced entries: 7z anti items and entries dropped
/// for their path are never announced. `on_bytes_written` is never called. The
/// events of a 7z listing fire while the file table is walked; reading link
/// targets ([`StoredTargets::Read`]) decodes afterwards without further
/// events.
///
/// `on_complete` is not called on failure; every `on_entry_start` is still
/// paired with an `on_entry_complete`.
pub(crate) fn list_archive_with_progress<P: AsRef<Path>>(
    archive_path: P,
    config: &SecurityConfig,
    options: ListOptions,
    progress: &mut dyn ProgressCallback,
    credentials: Credentials,
) -> Result<ArchiveManifest> {
    let config = config.clone();
    let manifest = list_validated(
        archive_path.as_ref(),
        &config,
        &mut ListPass::strict_with(options.stored_targets)
            .with_credentials(credentials)
            .with_progress(progress),
    )?;
    progress.on_complete();
    Ok(manifest)
}

/// What a listing does with the payloads: the bare `list_archive`, or
/// `verify`'s pre-flight.
///
/// The pre-flight defers rejections that `verify_entry` reports as issues, and
/// may decode payloads through an integrity pass. Only the pre-flight can carry
/// a pass, so a strict listing that decodes is unrepresentable.
pub(crate) enum PassMode<'a, 'c> {
    /// Bare listing: every policy violation fails the listing. Carries whether
    /// link targets kept in entry data are read.
    Strict(StoredTargets),
    /// `verify`'s pre-flight, optionally decoding payloads through the pass.
    VerifyPreflight(Option<&'a mut IntegrityPass<'c>>),
}

impl<'c> PassMode<'_, 'c> {
    fn integrity(&mut self) -> Option<&mut IntegrityPass<'c>> {
        match self {
            Self::Strict(_) => None,
            Self::VerifyPreflight(pass) => pass.as_deref_mut(),
        }
    }
}

enum Reporter<'a> {
    Noop(NoopProgress),
    Callback(&'a mut dyn ProgressCallback),
}

/// Entry progress of one listing: the callback plus the counters its events
/// carry.
pub(crate) struct Progress<'a> {
    reporter: Reporter<'a>,
    total: EntryTotal,
    started: usize,
}

impl Progress<'_> {
    const fn noop() -> Self {
        Self {
            reporter: Reporter::Noop(NoopProgress),
            total: EntryTotal::Unknown,
            started: 0,
        }
    }

    /// Sets the total that following entry events report; a stream that never
    /// calls this reports [`EntryTotal::Unknown`].
    pub(crate) const fn set_total(&mut self, total: usize) {
        self.total = EntryTotal::Known(total);
    }

    /// Polls the callback for a cancellation, for work that announces no
    /// entry.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Cancelled`] when the callback asks to stop.
    pub(crate) fn check_cancelled(&mut self) -> Result<()> {
        match &mut self.reporter {
            Reporter::Noop(_) => Ok(()),
            Reporter::Callback(callback) => check_cancelled(&mut **callback),
        }
    }

    /// Announces the entry at `path`; the guard closes it when completed or
    /// dropped, including on an early `?` return.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Cancelled`] without announcing the entry when
    /// the callback asks to stop.
    pub(crate) fn begin<'p>(&'p mut self, path: &'p Path) -> Result<EntryCompleteGuard<'p>> {
        let position = crate::EntryPosition::at_index(self.started, self.total);
        self.started = self.started.saturating_add(1);
        let callback: &'p mut dyn ProgressCallback = match &mut self.reporter {
            Reporter::Noop(noop) => noop,
            Reporter::Callback(callback) => &mut **callback,
        };
        EntryCompleteGuard::try_start(callback, path, position)
    }
}

/// Compressed bytes read between two cancellation polls of a link decode,
/// small because they can expand to many times as much.
const LINK_DECODE_POLL_INTERVAL: u64 = 64 * 1024;

/// A source whose reads fail once the run is cancelled, so a decode that
/// announces no entry stops too.
struct UntilCancelled<'r, 'p, R> {
    source: &'r mut R,
    progress: &'r mut Progress<'p>,
    read: u64,
    clock: CancelClock,
}

impl<R: Read> Read for UntilCancelled<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read(buf)?;
        self.read = self.read.saturating_add(count as u64);
        if self.clock.due(self.read) && self.progress.check_cancelled().is_err() {
            return Err(io::Error::other("cancelled"));
        }
        Ok(count)
    }
}

impl<R: Seek> Seek for UntilCancelled<'_, '_, R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.source.seek(position)
    }
}

/// One listing pass: what it does with payloads and where it reports entries.
pub(crate) struct ListPass<'a, 'c> {
    mode: PassMode<'a, 'c>,
    progress: Progress<'a>,
    credentials: Credentials,
    purpose: PassPurpose<'a>,
}

/// Why a listing runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum PassPurpose<'a> {
    /// A listing or a verification of its own.
    #[default]
    Listing,
    /// The listing that precedes an extraction. It lists an encrypted entry the
    /// selection does not certainly extract from its header, the payload
    /// unread, and reports a failure as extraction would.
    Extraction {
        /// What that extraction does with an occupied path, if known.
        existing_files: Option<ExistingFiles>,
        /// The directory it writes into in place, whose occupants then count
        /// among its refusals.
        destination: Option<&'a Path>,
    },
}

impl<'a> PassPurpose<'a> {
    /// The in-place run into a destination this listing precedes. An unknown
    /// policy is judged as the default one, which refuses the least.
    fn in_place(self) -> Option<InPlace<'a>> {
        match self {
            Self::Extraction {
                existing_files,
                destination: Some(dest),
            } => Some(InPlace {
                dest,
                existing_files: existing_files.unwrap_or_default(),
            }),
            Self::Listing | Self::Extraction { .. } => None,
        }
    }

    const fn is_extraction(self) -> bool {
        matches!(self, Self::Extraction { .. })
    }

    /// Whether the run was declared to keep what exists.
    const fn keeps_what_exists(self) -> bool {
        matches!(
            self,
            Self::Extraction {
                existing_files: Some(ExistingFiles::Skip),
                ..
            }
        )
    }
}

impl<'a, 'c> ListPass<'a, 'c> {
    /// A bare listing with the default [`StoredTargets`], which leaves 7z link
    /// targets unread.
    #[cfg(test)]
    pub(crate) const fn strict() -> Self {
        Self::strict_with(StoredTargets::Skip)
    }

    /// A bare listing with the given [`StoredTargets`].
    pub(crate) const fn strict_with(targets: StoredTargets) -> Self {
        Self {
            mode: PassMode::Strict(targets),
            progress: Progress::noop(),
            credentials: Credentials::NONE,
            purpose: PassPurpose::Listing,
        }
    }

    /// `verify`'s pre-flight, decoding payloads through `pass` when given.
    pub(crate) const fn preflight(pass: Option<&'a mut IntegrityPass<'c>>) -> Self {
        Self {
            mode: PassMode::VerifyPreflight(pass),
            progress: Progress::noop(),
            credentials: Credentials::NONE,
            purpose: PassPurpose::Listing,
        }
    }

    /// Opens the archive with `credentials`, so an encrypted entry is
    /// decrypted instead of refused.
    pub(crate) fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Makes this the listing that precedes an extraction under
    /// `existing_files`, into `destination` in place when given.
    pub(crate) const fn before_extraction(
        mut self,
        existing_files: Option<ExistingFiles>,
        destination: Option<&'a Path>,
    ) -> Self {
        self.purpose = PassPurpose::Extraction {
            existing_files,
            destination,
        };
        self
    }

    /// The password the archive is opened with.
    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Reports every entry to `callback`.
    pub(crate) fn with_progress(mut self, callback: &'a mut dyn ProgressCallback) -> Self {
        self.progress.reporter = Reporter::Callback(callback);
        self
    }

    /// Returns the integrity pass, which only the pre-flight can carry.
    pub(crate) fn integrity(&mut self) -> Option<&mut IntegrityPass<'c>> {
        self.mode.integrity()
    }

    const fn mode(&self) -> ListMode {
        match self.mode {
            PassMode::Strict(_) => ListMode::Strict,
            PassMode::VerifyPreflight(_) => ListMode::VerifyPreflight,
        }
    }
}

/// Borrow-free projection of [`ListPass`] for checks that must not hold the
/// integrity pass.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ListMode {
    /// See [`PassMode::Strict`].
    Strict,
    /// See [`PassMode::VerifyPreflight`].
    VerifyPreflight,
}

/// Reserves quota for a listed entry; the pre-flight lifts only the per-file
/// size limit.
///
/// An entry the selection leaves out, a regular file the extension allowlist
/// excludes, and a directory are charged to `max_file_count` alone, as
/// extraction charges them no bytes: the manifest stays bounded without
/// counting bytes never written.
fn reserve_entry(
    quota: &mut QuotaTracker,
    size: u64,
    config: &SecurityConfig,
    mode: ListMode,
    path: &Path,
    kind: NodeKind,
    is_file: bool,
) -> Result<Reservation> {
    let skipped = config
        .selection
        .lexical_landing(path, kind)
        .is_none_or(|landing| is_file && !is_extension_allowed(&landing, config));
    if skipped {
        return quota.reserve_count(config).map(|_| Reservation::Skipped);
    }
    // Extraction only counts a directory, whatever data it carries.
    if kind == NodeKind::Directory {
        return quota.reserve_count(config).map(|_| Reservation::Directory);
    }
    match mode {
        ListMode::Strict => quota.reserve(size, config).map(|_| Reservation::Charged),
        ListMode::VerifyPreflight => quota
            .reserve_without_file_limit(size, config)
            .map(|_| Reservation::Charged),
    }
}

/// Settles what only a whole strict listing decides: an include pattern that
/// matched no entry. The pre-flight leaves that to `verify`, which reports it.
fn finish_listing(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    mode: ListMode,
) -> Result<()> {
    if mode == ListMode::Strict {
        require_matched_includes(manifest)?;
        refuse_looked_up_long_components(manifest, config)?;
    }
    Ok(())
}

fn require_matched_includes(manifest: &ArchiveManifest) -> Result<()> {
    manifest
        .selection()
        .require_includes_matched(manifest.entries().iter().map(|entry| entry.path.as_path()))
}

/// What the scan of a listing fills.
struct Scan {
    manifest: ArchiveManifest,
    /// The quota the listed entries were reserved against.
    quota: QuotaTracker,
    /// The entry the scan stopped inside, which never reached the manifest.
    unlisted: Option<UnlistedEntry>,
}

impl Scan {
    /// Keeps the entry a failed step stopped inside, which only the listing
    /// before an extraction judges.
    fn stopped_inside(
        &mut self,
        purpose: PassPurpose<'_>,
        entry: impl FnOnce() -> Option<UnlistedEntry>,
    ) {
        if purpose.is_extraction() {
            self.unlisted = entry();
        }
    }
}

/// Runs the `scan` of a TAR or ZIP listing, then [`finish_listing`].
///
/// The listing before an extraction stops at the first entry it cannot list,
/// which can be, or can come after, an entry extraction refuses. Its failure is
/// then reported as that first refusal among the entries scanned so far and the
/// one the scan stopped inside, if any.
fn scan_listing<'a, 'c>(
    format: ArchiveType,
    config: &SecurityConfig,
    listing: &mut ListPass<'a, 'c>,
    scan: impl FnOnce(&mut Scan, &mut ListPass<'a, 'c>) -> Result<()>,
) -> Result<ArchiveManifest> {
    let mut scanned = Scan {
        manifest: ArchiveManifest::with_selection(format, config.selection.clone()),
        quota: QuotaTracker::new(),
        unlisted: None,
    };
    let outcome = scan(&mut scanned, listing)
        .and_then(|()| finish_listing(&scanned.manifest, config, listing.mode()));
    let Scan {
        manifest,
        mut quota,
        unlisted,
    } = scanned;
    // The listing before an extraction leaves the links to it: whether a link
    // is copied or skipped depends on what the destination holds.
    let outcome = outcome.and_then(|()| {
        if listing.mode() == ListMode::Strict && listing.purpose == PassPurpose::Listing {
            charge_listed_hardlinks(&manifest, config, &mut quota)
        } else {
            Ok(())
        }
    });
    match outcome {
        Ok(()) => Ok(manifest),
        Err(error)
            if let PassPurpose::Extraction { existing_files, .. } = listing.purpose
                && !error.is_cancelled() =>
        {
            let unlisted = unlisted.as_ref().map(|unlisted| (unlisted, &error));
            Err(first_refusal(
                &manifest,
                config,
                existing_files,
                listing.purpose.in_place(),
                unlisted,
            )
            .unwrap_or(error))
        }
        Err(error) => Err(error),
    }
}

/// The refusal the extraction this listing precedes raises first, as far as
/// the listed entries and the destination it writes into tell.
fn first_refusal(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    existing_files: Option<ExistingFiles>,
    in_place: Option<InPlace<'_>>,
    unlisted: Option<(&UnlistedEntry, &ArchiveError)>,
) -> Option<ArchiveError> {
    let root = match in_place.map(|run| open_destination(run.dest)).transpose() {
        Ok(root) => root.flatten(),
        Err(refusal) => return Some(refusal),
    };
    match in_place.zip(root.as_ref()) {
        Some((run, root)) => {
            replay_listed_prefix(manifest, config, root, run.existing_files, unlisted)
        }
        None => manifest.first_pass_refusal(config, existing_files, unlisted),
    }
}

/// Charges the bytes the hardlinks of a whole listing copy, so a listing
/// refuses an archive extraction refuses over the total size quota.
///
/// Resolving the targets judges every entry, which is skipped where the links
/// fit the limit even if each copies the largest file.
fn charge_listed_hardlinks(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    quota: &mut QuotaTracker,
) -> Result<()> {
    if !config.allowed.hardlinks.is_allowed() {
        return Ok(());
    }
    let links = manifest
        .entries()
        .iter()
        .filter(|entry| matches!(entry.kind, ManifestEntryKind::Hardlink { .. }))
        .count();
    let largest = manifest
        .entries()
        .iter()
        .map(ArchiveEntry::size)
        .max()
        .unwrap_or(0);
    if quota.admits_copies(links, largest, config) {
        return Ok(());
    }
    manifest.charge_hardlinks(config, quota)
}

/// Refuses a symlink whose target has a component past the host's name limit
/// that resolution looks up, which only the judgement of the whole tree can
/// tell from a component below a missing name.
///
/// The judgement runs with links allowed, so a bare listing and one that
/// allows links agree with `verify` and extraction; a policy that forbids
/// symlinks is refused first, as they do. An archive without such a target
/// pays nothing, and one where no such component can be looked up pays only a
/// scan of the names.
fn refuse_looked_up_long_components(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
) -> Result<()> {
    fn long_target(entry: &ArchiveEntry) -> Option<&Path> {
        match &entry.kind {
            ManifestEntryKind::Symlink {
                target: LinkTarget::Recorded(target),
            } => PathModel::Host
                .check_name_lengths(target)
                .is_err()
                .then_some(target),
            _ => None,
        }
    }
    let has_long_component = |entry: &ArchiveEntry| long_target(entry).is_some();
    if !manifest.entries().iter().any(has_long_component) {
        return Ok(());
    }
    let created: HashSet<Cow<'_, OsStr>> = manifest
        .entries()
        .iter()
        .flat_map(|entry| entry.path.components())
        .map(|component| PathModel::Host.name_key(component.as_os_str()))
        .collect();
    if !manifest
        .entries()
        .iter()
        .filter_map(long_target)
        .any(|target| reaches_long_component(target, &created))
    {
        return Ok(());
    }
    let judging = config
        .clone()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    manifest
        .judgements(&judging, VolumeIdentity::default())
        .filter(|(entry, _)| has_long_component(entry))
        .find_map(|(_, judged)| match judged {
            Err(ArchiveError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidFilename => {
                Some(require_symlinks_allowed(config).and(Err(ArchiveError::Io(error))))
            }
            _ => None,
        })
        .unwrap_or(Ok(()))
}

/// Whether resolving `target` can look up its first component past the host's
/// name limit: every name before it has to be one the archive creates.
fn reaches_long_component(target: &Path, created: &HashSet<Cow<'_, OsStr>>) -> bool {
    target
        .components()
        .take_while(|component| {
            PathModel::Host
                .check_name_lengths(component.as_ref())
                .is_ok()
        })
        .all(|component| match component {
            Component::Normal(name) => created.contains(&PathModel::Host.name_key(name)),
            _ => true,
        })
}

/// What [`reserve_entry`] charged an entry to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reservation {
    /// Count and size were charged to the quota.
    Charged,
    /// A directory: only its count was charged.
    Directory,
    /// The selection or the extension allowlist leaves the entry out: only its
    /// count was charged.
    Skipped,
}

impl Reservation {
    /// Opens the integrity slot of an entry under the same charge.
    fn open_slot(
        self,
        pass: &mut IntegrityPass<'_>,
        size: u64,
        compression: &EntryCompression,
    ) -> Slot {
        match self {
            Self::Charged => pass.begin_entry(size, compression),
            Self::Directory | Self::Skipped => pass.begin_counted(size, compression),
        }
    }
}

/// Lists an archive with an already validated config, decoding payloads when
/// `listing` carries an integrity pass.
pub(crate) fn list_validated(
    archive_path: &Path,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    list_detected(archive_path, detect_format(archive_path)?, config, listing)
}

/// Lists an archive whose format is already known.
pub(crate) fn list_detected(
    archive_path: &Path,
    format: ArchiveType,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    match format.family() {
        FormatFamily::Tar(codec) => list_tar(archive_path, codec, format, config, listing),
        FormatFamily::Seekable(SeekableFormat::Zip) => list_zip(archive_path, config, listing),
        FormatFamily::Seekable(SeekableFormat::SevenZ) => {
            list_sevenz(archive_path, config, listing)
        }
    }
}

fn list_tar(
    archive_path: &Path,
    codec: Option<CompressionCodec>,
    format: ArchiveType,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    let decoded = open_tar_stream(archive_path, codec, DecoderLimits::of(config))?;
    let source = decoded.source();
    list_tar_stream(decoded.stream, source, codec, format, config, listing)
}

/// Lists a TAR stream already wrapped in its `codec`'s decoder.
pub(crate) fn list_tar_stream<R: Read>(
    stream: R,
    source: TapSource,
    codec: Option<CompressionCodec>,
    format: ArchiveType,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    let faults_source = source.clone();
    let (budgeted, budget) = budgeted_reader_with(stream, config.max_tar_metadata_bytes, source);
    let archive = tar::Archive::new(budgeted);
    list_tar_entries(
        archive,
        budget,
        &faults_source,
        format,
        config,
        listing,
        TarTrailer::for_codec(codec),
    )
}

/// Lists entries from a TAR archive already wrapped in a
/// [`budgeted_reader_with`].
///
/// `budget` must be the handle returned alongside the reader that `archive`
/// wraps — passed explicitly (rather than re-derived) so the reader and the
/// budget used to arm/disarm around it can never be a mismatched pair.
fn list_tar_entries<R: std::io::Read>(
    archive: tar::Archive<crate::formats::tar_metadata_limit::BudgetedReader<R>>,
    budget: TarReadBudget,
    source: &TapSource,
    format: ArchiveType,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
    trailer: TarTrailer,
) -> Result<ArchiveManifest> {
    scan_listing(format, config, listing, |scan, listing| {
        scan_tar_entries(archive, budget, source, config, listing, scan, trailer)
    })
}

/// The scan behind [`list_tar_entries`], filling `manifest` entry by entry.
fn scan_tar_entries<R: std::io::Read>(
    mut archive: tar::Archive<crate::formats::tar_metadata_limit::BudgetedReader<R>>,
    budget: TarReadBudget,
    source: &TapSource,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
    scan: &mut Scan,
    trailer: TarTrailer,
) -> Result<()> {
    let list_mode = listing.mode();
    let mut over_long = OverLongTargets::of(config);
    let skip_limits = SkipLimits::of(config);

    let mut entries = budgeted_tar_entries(&mut archive, budget).map_err(|e| {
        ArchiveError::InvalidArchive(Malformation::TarListEntriesUnreadable {
            detail: e.to_string().into(),
        })
    })?;

    while let Some(entry_result) = entries.next_entry() {
        let mut entry =
            entry_result?.check(config.max_tar_metadata_bytes.get(), config.tar_sparse)?;

        let settled = entry.settle(|entry| -> Result<()> {
            // Skip TAR metadata entries (PAX headers, GNU long names/links)
            if entry.is_skippable_metadata() {
                return Ok(());
            }

            let size = entry.size();

            let path = tar_entry_path(entry)?;

            // Route through the same QuotaTracker used by extraction: per-file
            // size, file count, and total size (with checked arithmetic) are
            // all enforced here using the same logic. Note this doesn't make
            // listing and extraction fully equivalent — extraction's
            // QuotaTracker does not record directories, while listing records
            // every entry type, a pre-existing divergence.
            //
            // A rejection anywhere in this body abandons the entry (`settle`),
            // so the guard never decodes a refused entry to its end on the way
            // out.
            let node = tar_node(entry.header().entry_type());
            let is_file = matches!(node, Ok(TarNode::File));
            let reserved_kind = NodeKind::directory_if(matches!(node, Ok(TarNode::Directory)));
            let reservation = reserve_entry(
                &mut scan.quota,
                size,
                config,
                list_mode,
                &path,
                reserved_kind,
                is_file,
            )?;
            // An integrity pass decodes the payload itself, below.
            if reservation == Reservation::Skipped {
                if listing.integrity().is_none() {
                    entry.drain_skipped(&skip_limits)?;
                } else {
                    entry.mark_skipped(&skip_limits);
                }
            }

            if list_mode == ListMode::Strict && has_null_bytes(&path) {
                return Err(Violation::NulInPath {
                    path: crate::path_text(&path).into(),
                }
                .into());
            }

            // Extraction reads the linkname before it judges the name; only a
            // link without one is judged before the name check.
            let tar_link = tar_link_entry(entry, list_mode)?;
            let link = tar_link.entry();
            let path = reject_traversal(path, config, link)?;

            require_non_empty_name(&path)?;
            let tar_type = effective_entry_type(entry)?;
            let kind = NodeKind::directory_if(tar_type == tar::EntryType::Directory);
            if !admit_path(
                &path,
                kind,
                link,
                is_file,
                config,
                &mut scan.manifest,
                listing,
            )? {
                return Ok(());
            }
            let target = tar_link_target(tar_link, &path, config, list_mode, &mut over_long)?;

            let entry_type = convert_tar_entry_type(tar_type)?;
            let mode = crate::formats::tar::tar_permission_bits(entry.header());
            let modified = entry.modified();

            let archive_entry = ArchiveEntry {
                path,
                kind: manifest_entry_kind(entry_type, target, size),
                compression: EntryCompression::Unknown,
                mode,
                modified,
                encryption: EntryEncryption::Plain,
            };

            let ListPass {
                mode: pass_mode,
                progress,
                ..
            } = &mut *listing;
            let in_flight = progress.begin(&archive_entry.path)?;
            if let Some(pass) = pass_mode.integrity() {
                let slot = reservation.open_slot(pass, size, &archive_entry.compression);
                if entry_type == ManifestEntryType::File && size > 0 {
                    verify_tar_payload(pass, slot, entry, source, &archive_entry.path)?;
                }
            }
            in_flight.complete();

            scan.manifest.add_entry(archive_entry)?;
            Ok(())
        });
        settled.inspect_err(|_| scan.stopped_inside(listing.purpose, || tar_unlisted(&entry)))?;
    }

    entries.finish()?;
    drop(entries);
    let mut tail = archive.into_inner();
    match (listing.integrity(), list_mode) {
        (Some(pass), _) => pass.check_tar_trailer(&mut tail, trailer)?,
        (None, ListMode::Strict) => trailer.enforce(&mut tail, config)?,
        (None, ListMode::VerifyPreflight) => {}
    }

    Ok(())
}

fn tar_entry_path<R: Read>(entry: &tar::Entry<'_, R>) -> Result<PathBuf> {
    let path = entry.path().map_err(|e| {
        ArchiveError::from(Malformation::EntryPathUnreadable {
            detail: e.to_string().into(),
        })
    })?;
    Ok(path.into_owned())
}

/// The TAR entry a scan stopped inside; `None` where extraction refuses it
/// before it judges its name: an unsupported or ambiguous type, a link without
/// a readable linkname, or an unreadable path.
fn tar_unlisted<R: Read>(entry: &tar::Entry<'_, R>) -> Option<UnlistedEntry> {
    let shape = match tar_node(effective_entry_type(entry).ok()?).ok()? {
        TarNode::File => EntryShape::File,
        TarNode::Directory => EntryShape::Directory,
        TarNode::Symlink => EntryShape::Link(LinkKind::Symlink),
        TarNode::Hardlink => EntryShape::Link(LinkKind::Hardlink),
    };
    if matches!(shape, EntryShape::Link(_)) {
        entry.link_name().ok()??;
    }
    let size = EntrySize::new(Uncompressed(entry.size()), None);
    Some(UnlistedEntry::new(
        entry.path().ok()?.into_owned(),
        shape,
        size,
    ))
}

fn tar_link_kind(entry_type: tar::EntryType) -> Option<LinkKind> {
    match entry_type {
        tar::EntryType::Symlink => Some(LinkKind::Symlink),
        tar::EntryType::Link => Some(LinkKind::Hardlink),
        _ => None,
    }
}

/// The linkname side of a TAR entry.
enum TarLink {
    NotALink,
    WithTarget(LinkKind, PathBuf),
    /// A link without a linkname.
    WithoutTarget(LinkKind),
}

impl TarLink {
    /// How the entry relates to links, for the checks before its name is
    /// judged.
    const fn entry(&self) -> LinkEntry {
        match self {
            Self::NotALink => LinkEntry::NotALink,
            Self::WithTarget(kind, _) => LinkEntry::WithTarget(*kind),
            Self::WithoutTarget(kind) => LinkEntry::WithoutTarget(*kind),
        }
    }
}

/// Reads the linkname of a TAR symlink or hardlink entry; any other entry has
/// none.
///
/// # Errors
///
/// A link without a linkname fails a strict listing, as extraction refuses it
/// before anything else; the verify pre-flight keeps it, so `verify_entry`
/// reports it.
fn tar_link_entry<R: Read>(entry: &tar::Entry<'_, R>, list_mode: ListMode) -> Result<TarLink> {
    let Some(kind) = tar_link_kind(entry.header().entry_type()) else {
        return Ok(TarLink::NotALink);
    };
    let target = entry.link_name().map_err(|e| {
        ArchiveError::from(Malformation::LinkTargetUnreadable {
            detail: e.to_string().into(),
        })
    })?;
    match target {
        Some(target) => Ok(TarLink::WithTarget(kind, target.into_owned())),
        // `link_name()` returns `None` when neither the ustar linkname field
        // nor a PAX `linkpath` override is present, which is not an empty
        // target (see `validate_link_target`).
        None if list_mode == ListMode::Strict => {
            Err(ArchiveError::from(Malformation::LinkTargetMissing(kind)))
        }
        None => Ok(TarLink::WithoutTarget(kind)),
    }
}

/// Classifies the target [`tar_link_entry`] read.
fn tar_link_target(
    link: TarLink,
    path: &Path,
    config: &SecurityConfig,
    list_mode: ListMode,
    over_long: &mut OverLongTargets,
) -> Result<LinkTarget> {
    let TarLink::WithTarget(kind, target) = link else {
        return Ok(LinkTarget::Missing);
    };
    let mode = link_target_mode(config, path, list_mode);
    if kind == LinkKind::Hardlink && !is_left_out(config, path) && over_long.keeps(&target, config)
    {
        validate_link_target(&target, kind, mode)?;
        return Ok(LinkTarget::Recorded(target));
    }
    classify_link_target(target, kind, config, mode)
}

/// The bytes a TAR listing may still spend on hardlink targets over the host
/// name limit that it keeps.
///
/// Extraction judges the length of a hardlink target as the selection maps it,
/// so a target the selection shortens, leaves out or refuses must reach that
/// judgement. All of them share one `max_tar_metadata_bytes`, so hardlinks with
/// huge targets cannot inflate the manifest; past it such a target is refused
/// as too long even where extraction would accept it.
struct OverLongTargets {
    remaining: u64,
}

impl OverLongTargets {
    const fn of(config: &SecurityConfig) -> Self {
        Self {
            remaining: config.max_tar_metadata_bytes.get(),
        }
    }

    /// Whether the listing keeps the hardlink `target`: one over the limit
    /// that extraction does not refuse for its length. Every target over the
    /// limit is charged before it is mapped, so the budget bounds the mapping
    /// work as well as the bytes kept.
    fn keeps(&mut self, target: &Path, config: &SecurityConfig) -> bool {
        let too_long = |path: &Path| check_link_target_length(path, LinkKind::Hardlink).is_err();
        if !too_long(target) {
            return false;
        }
        let Some(remaining) = u64::try_from(target.as_os_str().len())
            .ok()
            .and_then(|bytes| self.remaining.checked_sub(bytes))
        else {
            return false;
        };
        self.remaining = remaining;
        match config
            .selection
            .map_link_target(target, config.allowed.absolute_paths)
        {
            Ok(TargetMapping::Unchanged | TargetMapping::ByLanding(_)) => false,
            Ok(TargetMapping::Mapped(mapped)) => !too_long(&mapped),
            Ok(TargetMapping::NotExtracted) | Err(_) => true,
        }
    }
}

/// Reads one TAR entry's content to its end so the codec and the tar framing
/// are exercised.
///
/// A decode failure inside entry content is a hard error: the scan cannot
/// continue past it, and a report over the entries read so far would let
/// security look fine for entries that were never inspected. Listing already
/// decodes every entry through the guard's drain, so no entry is charged to
/// the budget. A sparse entry that `tar_sparse` admits is recorded as verified
/// without being read: its archived bytes are decoded when `tar` skips them.
fn verify_tar_payload<R: Read>(
    pass: &mut IntegrityPass<'_>,
    slot: Slot,
    entry: &mut CheckedTarEntry<'_, '_, R>,
    source: &TapSource,
    path: &Path,
) -> Result<()> {
    // A sparse entry is not read through `tar::Entry`, which would generate its
    // holes: `tar` skips its archived bytes on the way to the next header, and
    // a decode failure there fails the operation.
    if matches!(entry.skip_plan(), SkipPlan::TarSkip { .. }) {
        return pass.record(slot, path, DecodeOutcome::Verified);
    }
    let declared = entry.size();
    let faults = ReadFaults::of_tar(source);
    match pass.decode_with_faults(slot, &mut **entry, declared, Charge::Free, faults) {
        DecodeOutcome::Failed(failure) => Err(failure.into_tar_error(path)),
        outcome => pass.record(slot, path, outcome),
    }
}

fn list_zip(
    archive_path: &Path,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    let file = open_archive(archive_path)?;
    ZipArchive::open(file, config, listing.credentials().clone())?.list_with(config, listing)
}

/// Lists entries from an already budget-wrapped TAR reader.
///
/// Used by `ArchiveFormat::list()` implementations to avoid re-opening the
/// archive. `format` is passed through into `ArchiveManifest` as-is. `budget`
/// must be the handle returned alongside `reader` from the same
/// `budgeted_reader` call.
#[cfg(test)]
pub(crate) fn list_tar_reader<R: Read>(
    reader: crate::formats::tar_metadata_limit::BudgetedReader<R>,
    budget: TarReadBudget,
    format: ArchiveType,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
    trailer: TarTrailer,
) -> Result<ArchiveManifest> {
    let archive = tar::Archive::new(reader);
    list_tar_entries(
        archive,
        budget,
        &TapSource::Opaque,
        format,
        config,
        listing,
        trailer,
    )
}

/// Adds `entry` and, for a symlink or directory, whose entry carries no size,
/// keeps the `size` of its data.
fn add_with_declared_size(
    manifest: &mut ArchiveManifest,
    entry: ArchiveEntry,
    entry_type: ManifestEntryType,
    size: u64,
) -> Result<()> {
    let position = manifest.next_position();
    manifest.add_entry(entry)?;
    if matches!(
        entry_type,
        ManifestEntryType::Symlink | ManifestEntryType::Directory
    ) {
        manifest.record_declared_size(position, Uncompressed(size));
    }
    Ok(())
}

/// Lists entries from an already-opened ZIP archive.
///
/// Used by `ArchiveFormat::list()` and `verify()`. Taking the crate's own
/// handler rather than the raw reader proves that opening already ran the
/// admission checks (encryption, method, declared sizes) and the structural
/// census, so listing does not repeat them.
pub(crate) fn list_zip_reader<R: Read + Seek>(
    archive: &mut AdmittedZip<'_, R>,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    scan_listing(ArchiveType::Zip, config, listing, |scan, listing| {
        let mut stopped_at = None;
        let scanned = scan_zip_entries(archive, config, listing, scan, &mut stopped_at);
        scanned.inspect_err(|_| {
            scan.stopped_inside(listing.purpose, || {
                zip_unlisted(archive.reader_mut(), stopped_at?, config)
            });
        })
    })
}

/// The ZIP entry at `index`, which a scan stopped inside.
fn zip_unlisted<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    index: usize,
    config: &SecurityConfig,
) -> Option<UnlistedEntry> {
    let entry = archive.by_index_raw(index).ok()?;
    let path = resolve_zip_entry_path(&entry.name().ok()?, config).ok()?;
    // A root name stored as an empty file is a no-op to extraction.
    if zip_node_kind(&path, &entry).ok()? == NodeKind::Directory && !entry.is_dir() {
        return None;
    }
    let shape = zip_entry_shape(zip_entry_kind(entry.is_dir(), entry.unix_mode()));
    let size = EntrySize::new(
        Uncompressed(entry.size()),
        Some(Compressed(entry.compressed_size())),
    );
    Some(UnlistedEntry::new(path, shape, size))
}

/// The scan behind [`list_zip_reader`], filling `manifest` entry by entry.
#[expect(
    clippy::too_many_lines,
    reason = "one pass over the central directory; splitting it would obscure the order of checks"
)]
fn scan_zip_entries<R: Read + Seek>(
    archive: &mut AdmittedZip<'_, R>,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
    scan: &mut Scan,
    stopped_at: &mut Option<usize>,
) -> Result<()> {
    let list_mode = listing.mode();
    let Scan {
        manifest, quota, ..
    } = scan;
    let reported = archive.structure().findings().to_vec();
    let credentials = archive.credentials().clone();
    let purpose = listing.purpose;
    let archive = archive.reader_mut();
    listing.progress.set_total(archive.len());

    for i in 0..archive.len() {
        *stopped_at = None;
        let listed_failure = |e: &::zip::result::ZipError| {
            encryption_refusal(e, &credentials).unwrap_or_else(|| {
                ArchiveError::from(Malformation::ZipListedEntryUnreadable {
                    detail: e.to_string().into(),
                })
            })
        };
        // An encrypted entry is listed from its header, its content unread,
        // without a password, or, for the listing that precedes an extraction,
        // when the selection does not certainly extract it.
        let sealed = {
            let raw = archive.by_index_raw(i).map_err(|e| listed_failure(&e))?;
            raw.encrypted()
                && (!credentials.is_supplied()
                    || (purpose.is_extraction() && !sealed_entry_needs_decryption(&raw, config)))
        };
        let mut entry = if sealed {
            archive.by_index_raw(i)
        } else {
            open_entry(archive, i, &credentials)
        }
        .map_err(|e| listed_failure(&e))?;
        let encryption = EntryEncryption::from_flag(entry.encrypted());

        // Route through the same QuotaTracker used by extraction: per-file
        // size, file count, and total size (with checked arithmetic) are all
        // enforced here using the same logic.
        let raw_name = entry
            .name()
            .map_err(|e| {
                ArchiveError::from(Malformation::EntryNameUnreadable {
                    index: None,
                    detail: e.to_string().into(),
                })
            })?
            .into_owned();
        let path = match list_mode {
            ListMode::Strict => resolve_zip_entry_path(&raw_name, config)?,
            ListMode::VerifyPreflight => {
                parse_zip_entry_name(&raw_name, config)?.into_preflight_path()
            }
        };
        let kind = zip_node_kind(&path, &entry)?;
        let entry_type = convert_zip_entry_type(&entry, kind);
        let is_file = entry_type == ManifestEntryType::File;
        *stopped_at = Some(i);
        let reservation =
            reserve_entry(quota, entry.size(), config, list_mode, &path, kind, is_file)?;
        if !admit_path(
            &path,
            kind,
            LinkEntry::of(entry_type),
            is_file,
            config,
            manifest,
            listing,
        )? {
            continue;
        }

        let size = entry.size();
        let compression = EntryCompression::Entry(Compressed(entry.compressed_size()));
        let mode = zip_stored_mode(&entry);
        #[expect(
            clippy::cast_sign_loss,
            reason = "the value is non-negative at this point"
        )]
        let modified = entry.last_modified().and_then(|dt| {
            time::PrimitiveDateTime::try_from(dt).ok().and_then(|t| {
                let timestamp = t.assume_utc().unix_timestamp().max(0) as u64;
                SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(timestamp))
            })
        });

        let ListPass {
            mode: pass_mode,
            progress,
            ..
        } = &mut *listing;
        let in_flight = progress.begin(&path)?;
        let mut tracked = pass_mode.integrity().map(|pass| {
            let slot = reservation.open_slot(pass, size, &compression);
            (pass, slot)
        });
        // Symlink targets are decoded below, through the target read.
        let has_payload = entry_type != ManifestEntryType::Symlink
            && (entry_type != ManifestEntryType::Directory || size > 0);
        let mut descriptor_tail = None;
        if sealed {
            if let Some((pass, _)) = tracked.as_mut() {
                pass.mark_unverified(UnverifiedReason::Encrypted, &path);
            }
        } else if has_payload && let Some((pass, slot)) = tracked.as_mut() {
            let outcome = pass.decode(*slot, &mut entry, size, Charge::Declared, ReadFamily::Zip);
            if matches!(outcome, DecodeOutcome::Verified) {
                descriptor_tail = DescriptorTail::of(&entry);
            }
            pass.record(*slot, &path, outcome)?;
        }

        // Drop `entry` before conditionally re-opening the archive for symlink
        // target data: the borrow checker requires the mutable borrow to end.
        drop(entry);

        if let (Some(tail), Some((pass, slot))) = (descriptor_tail, tracked.as_mut()) {
            tail.check(archive, i, pass, *slot, &path, &reported)?;
        }

        let target = if sealed {
            LinkTarget::Missing
        } else if entry_type == ManifestEntryType::Symlink
            && purpose.is_extraction()
            && is_left_out(config, &path)
        {
            // As in `links_to_walk`, no run reads it.
            LinkTarget::Unread
        } else if entry_type == ManifestEntryType::Symlink {
            let mut sym_entry = open_entry(archive, i, &credentials).map_err(|e| {
                encryption_refusal(&e, &credentials).unwrap_or_else(|| {
                    ArchiveError::from(Malformation::ZipEntryRereadFailed {
                        index: crate::ZipEntryIndex::new(i),
                        detail: e.to_string().into(),
                    })
                })
            })?;
            let declared = sym_entry.size();
            if list_mode == ListMode::Strict
                && declared > MAX_SYMLINK_TARGET_BYTES as u64
                && !is_left_out(config, &path)
            {
                require_symlinks_allowed(config)?;
            }
            if (list_mode == ListMode::VerifyPreflight || is_left_out(config, &path))
                && declared > MAX_SYMLINK_TARGET_BYTES as u64
            {
                LinkTarget::Oversized {
                    bytes: usize::try_from(declared).unwrap_or(usize::MAX),
                }
            } else {
                let target = match tracked.as_mut() {
                    Some((pass, slot)) => {
                        read_zip_symlink_target_checked(&mut sym_entry, pass, *slot, &path)?
                    }
                    None => read_zip_symlink_target(&mut sym_entry)?,
                };
                classify_link_target(
                    target,
                    LinkKind::Symlink,
                    config,
                    link_target_mode(config, &path, list_mode),
                )?
            }
        } else {
            LinkTarget::Missing
        };
        in_flight.complete();

        let archive_entry = ArchiveEntry {
            path,
            kind: manifest_entry_kind(entry_type, target, size),
            compression,
            mode,
            modified,
            encryption,
        };

        add_with_declared_size(manifest, archive_entry, entry_type, size)?;
    }

    Ok(())
}

/// Lists entries from an already-opened 7z source reader.
///
/// Used by `ArchiveFormat::list()` to avoid re-opening the archive. The reader
/// must be positioned at the beginning of the 7z stream.
pub(crate) fn list_sevenz_reader<R: Read + Seek>(
    mut source: R,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    let header = open_sevenz_header(
        &mut source,
        HeaderLimit::from_config(config),
        listing.credentials(),
    )?;
    list_sevenz_parsed(&header, source, config, listing)
}

/// Lists an already-parsed 7z archive, decoding its blocks when `listing`
/// carries an integrity pass.
pub(crate) fn list_sevenz_parsed<R: Read + Seek>(
    header: &SevenZHeader,
    mut source: R,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    let source_len = source.seek(SeekFrom::End(0))?;
    let mut refused_link = None;
    let charged = quotas_of_the_run(header, source_len, config, listing.purpose);
    let listed = scan_sevenz(
        header,
        &mut source,
        source_len,
        &charged,
        listing,
        &mut refused_link,
    );
    match listed {
        Err(error) if listing.purpose.is_extraction() && !error.is_cancelled() => {
            Err(first_sevenz_refusal(
                header,
                source_len,
                config,
                refused_link,
                listing.purpose.in_place(),
            )
            .unwrap_or(error))
        }
        listed => listed,
    }
}

/// The configuration the listing before a run that keeps what exists charges
/// its quotas under: `config`, its size limits lifted where the table
/// pre-pass over the destination admits an archive that exceeds them. The
/// pre-pass charges no bytes for a file the run leaves alone, and the run
/// judges the rest itself.
fn quotas_of_the_run<'a>(
    header: &SevenZHeader,
    source_len: u64,
    config: &'a SecurityConfig,
    purpose: PassPurpose<'_>,
) -> Cow<'a, SecurityConfig> {
    let Some(in_place) = purpose.in_place().filter(|_| purpose.keeps_what_exists()) else {
        return Cow::Borrowed(config);
    };
    let mut total = 0_u64;
    let within = header.files().iter().all(|file| {
        total = total.saturating_add(file.size);
        config.max_file_size.admits(file.size) && config.max_total_size.admits(total)
    });
    if within || first_sevenz_refusal(header, source_len, config, None, Some(in_place)).is_some() {
        return Cow::Borrowed(config);
    }
    Cow::Owned(
        config
            .clone()
            .with_max_file_size(Limit::Unbounded)
            .with_max_total_size(Limit::Unbounded),
    )
}

/// The listing behind [`list_sevenz_parsed`]: the file table, then the link
/// targets and the integrity pass the mode asks for. `refused_link` is set to
/// the link whose target the listing refused.
fn scan_sevenz<R: Read + Seek>(
    header: &SevenZHeader,
    source: &mut R,
    source_len: u64,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
    refused_link: &mut Option<FileIndex>,
) -> Result<ArchiveManifest> {
    let ListedSevenZ {
        mut manifest,
        slots,
        compression,
        links,
    } = list_sevenz_archive(header, source_len, config, listing)?;
    let list_mode = listing.mode();
    let ListPass {
        mode: pass_mode,
        progress,
        purpose,
        ..
    } = listing;
    let precedes_extraction = purpose.is_extraction();
    let targets = SevenZTargets::of(pass_mode, config.allowed.symlinks.is_allowed());
    let mut record = |manifest: &mut ArchiveManifest, index, outcome: LinkOutcome| {
        let outcome = match outcome {
            // A target that cannot be decoded stays unread for a run, which
            // decodes it itself and names the cause, a missing password among
            // them.
            Err(_) if precedes_extraction => return Ok(()),
            // A run judges a decoded target itself, after the entries before
            // it, so it is kept unjudged. An empty or oversized one comes from
            // the file table alone.
            Ok(StoredLinkTarget::Read(target)) if precedes_extraction && !target.is_empty() => {
                if let Some(&position) = links.get(index) {
                    let target = LinkTarget::classify(target, LinkKind::Symlink);
                    manifest.set_link_target(position, target);
                }
                return Ok(());
            }
            outcome => outcome,
        };
        record_link_target(manifest, &links, config, list_mode, index, outcome)
            .inspect_err(|_| *refused_link = Some(index))
    };
    let mut settle_header_targets = |manifest: &mut ArchiveManifest| {
        deliver_undecoded_links(header, links.indices(), &mut |index, outcome| {
            record(manifest, index, outcome)
        })
        .map(drop)
    };

    match targets {
        SevenZTargets::Leave(pass) => {
            if let Some(pass) = pass {
                verify_sevenz_blocks(header, source, pass, progress, &slots, None)?;
            }
        }
        SevenZTargets::Free => settle_header_targets(&mut manifest)?,
        SevenZTargets::Walk => {
            let walk_left_out = !precedes_extraction;
            let wanted = links_to_walk(&manifest, &links, config, walk_left_out)?;
            progress.check_cancelled()?;
            let mut until_cancelled = UntilCancelled {
                source,
                progress: &mut *progress,
                read: 0,
                clock: CancelClock::new(LINK_DECODE_POLL_INTERVAL),
            };
            let walked = walk_sevenz_links(
                header,
                &mut until_cancelled,
                &compression,
                config,
                &wanted,
                &mut |index, outcome| record(&mut manifest, index, outcome),
            );
            // A cancelled decode reads as a corrupt block, so ask again.
            progress.check_cancelled()?;
            walked?;
        }
        SevenZTargets::Capture(pass) => {
            settle_header_targets(&mut manifest)?;
            let capture = LinkCapture {
                links: &links,
                set: &mut |position, target| manifest.set_link_target(position, target),
            };
            verify_sevenz_blocks(header, source, pass, progress, &slots, Some(capture))?;
        }
    }
    if precedes_extraction {
        // A run judges the decoded targets itself, long names in them too.
        require_matched_includes(&manifest)?;
    } else {
        finish_listing(&manifest, config, list_mode)?;
    }
    Ok(manifest)
}

/// How a 7z listing settles the targets of its Unix symlinks, which every
/// entry starts without ([`LinkTarget::Unread`]).
///
/// A variant carries the integrity pass exactly when it uses one, so a mode
/// and a pass that do not go together cannot be built.
enum SevenZTargets<'p, 'c> {
    /// Settle none: a verification that disallows symlinks reports the policy
    /// and never needs a target. Still decodes for integrity when requested.
    Leave(Option<&'p mut IntegrityPass<'c>>),
    /// Settle only the targets the file table gives (empty or oversized), with
    /// no decoding.
    Free,
    /// Decode the blocks holding links, stopping after each block's last link.
    Walk,
    /// Settle the header targets, then read the others in the integrity pass's
    /// own decode.
    Capture(&'p mut IntegrityPass<'c>),
}

impl<'p, 'c> SevenZTargets<'p, 'c> {
    fn of(mode: &'p mut PassMode<'_, 'c>, symlinks_allowed: bool) -> Self {
        match mode {
            PassMode::Strict(StoredTargets::Read) => Self::Walk,
            PassMode::Strict(StoredTargets::Skip) => Self::Free,
            PassMode::VerifyPreflight(pass) => match (pass.as_deref_mut(), symlinks_allowed) {
                (pass, false) => Self::Leave(pass),
                (None, true) => Self::Free,
                (Some(pass), true) => Self::Capture(pass),
            },
        }
    }
}

/// The listed links whose targets a walk reads.
///
/// A listing before an extraction passes `walk_left_out` as `false`: no run
/// reads the target of an entry the selection leaves out, so reading one there
/// could only refuse what the run completes.
fn links_to_walk(
    manifest: &ArchiveManifest,
    links: &LinkTable<EntryPosition>,
    config: &SecurityConfig,
    walk_left_out: bool,
) -> Result<LinkTable<()>> {
    let mut wanted = LinkTable::default();
    for index in links.indices() {
        let left_out = links
            .get(index)
            .and_then(|&position| manifest.entry_at(position))
            .is_some_and(|entry| is_left_out(config, &entry.path));
        if walk_left_out || !left_out {
            wanted.push(index, ())?;
        }
    }
    Ok(wanted)
}

/// Sets the manifest target of the listed link at archive file `index` from
/// what reading it yielded.
fn record_link_target(
    manifest: &mut ArchiveManifest,
    links: &LinkTable<EntryPosition>,
    config: &SecurityConfig,
    mode: ListMode,
    index: FileIndex,
    outcome: LinkOutcome,
) -> Result<()> {
    if let Some(&position) = links.get(index) {
        let left_out = manifest
            .entry_at(position)
            .is_some_and(|entry| is_left_out(config, &entry.path));
        manifest.set_link_target(position, link_target_of(outcome, config, mode, left_out)?);
    }
    Ok(())
}

/// Whether the selection leaves the entry at `path` out, so its link target is
/// never read or judged.
fn is_left_out(config: &SecurityConfig, path: &Path) -> bool {
    config
        .selection
        .lexical_landing(path, NodeKind::NonDirectory)
        .is_none()
}

/// The mode a present link target is classified in: an entry the selection
/// leaves out has its target kept as the pre-flight keeps it, never judged, as
/// extraction never reads it. A target the header lacks is refused whatever the
/// selection says, as extraction refuses it before the selection runs.
fn link_target_mode(config: &SecurityConfig, path: &Path, mode: ListMode) -> ListMode {
    if is_left_out(config, path) {
        ListMode::VerifyPreflight
    } else {
        mode
    }
}

/// What a link target that was asked for becomes in the manifest.
///
/// A bare listing refuses an oversized target (as ZIP does) and checks the
/// target; the verify pre-flight records both for `verify_entry` to report. A
/// target that could not be read is [`LinkTarget::Unreadable`] in both:
/// corrupt or refused data never fails the listing.
fn link_target_of(
    outcome: LinkOutcome,
    config: &SecurityConfig,
    mode: ListMode,
    left_out: bool,
) -> Result<LinkTarget> {
    match outcome {
        Ok(StoredLinkTarget::Read(target)) => {
            let mode = if left_out {
                ListMode::VerifyPreflight
            } else {
                mode
            };
            classify_link_target(target, LinkKind::Symlink, config, mode)
        }
        Ok(StoredLinkTarget::Oversized { bytes }) => match mode {
            ListMode::Strict if !left_out => {
                require_symlinks_allowed(config)?;
                Err(stored_target_too_long())
            }
            ListMode::Strict | ListMode::VerifyPreflight => Ok(LinkTarget::Oversized {
                bytes: usize::try_from(bytes).unwrap_or(usize::MAX),
            }),
        },
        Err(_) => Ok(LinkTarget::Unreadable),
    }
}

/// Builds a manifest from a parsed 7z archive structure.
///
/// No NUL-byte check is applied to `entry.name`, unlike `list_tar_entries`
/// and `list_zip_reader`: `sevenz_rust2::Archive::read` decodes each name as
/// UTF-16 and stops at the first zero code unit while parsing the header
/// (see `sevenz-rust2::reader`'s `NamesReader`), so an embedded NUL cannot
/// survive into `entry.name` here. This is a format-parser guarantee, not a
/// scope decision — it would need re-checking if `sevenz-rust2` ever changes
/// that truncation behavior.
fn list_sevenz_archive(
    header: &SevenZHeader,
    source_len: u64,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ListedSevenZ> {
    let list_mode = listing.mode();
    let mut manifest =
        ArchiveManifest::with_selection(ArchiveType::SevenZ, config.selection.clone());
    let mut quota = QuotaTracker::new();
    let compression = sevenz_entry_compression(header, source_len)?;
    // One element per archive file: the integrity slot of the manifest entry it
    // became, or `None` for an anti item (never listed), an entry dropped for
    // its path, or without a pass.
    let mut slots = Vec::with_capacity(header.files().len());
    let mut links = LinkTable::default();
    listing.progress.set_total(header.files().len());

    for (index, (entry, compression)) in header
        .file_indices()
        .zip(header.files().iter().zip(compression.iter().copied()))
    {
        let Some(kind) = SevenZClass::of(entry).present(&entry.name)? else {
            slots.push(None);
            continue;
        };

        // Route through the same QuotaTracker used by extraction: per-file
        // size, file count, and total size (with checked arithmetic) are all
        // enforced here using the same logic.
        let path = PathBuf::from(normalize_entry_name(&entry.name));
        let entry_type = kind.manifest_type();
        let is_file = entry_type == ManifestEntryType::File;
        let reservation = reserve_entry(
            &mut quota,
            entry.size,
            config,
            list_mode,
            &path,
            kind.node_kind(),
            is_file,
        )?;

        let path = reject_traversal(path, config, LinkEntry::NotALink)?;

        require_non_empty_name(&path)?;
        if !admit_path(
            &path,
            kind.node_kind(),
            LinkEntry::of(entry_type),
            is_file,
            config,
            &mut manifest,
            listing,
        )? {
            slots.push(None);
            continue;
        }

        let size = entry.size;
        let modified = entry
            .has_last_modified_date
            .then(|| SystemTime::from(entry.last_modified_date));

        let ListPass {
            mode: pass_mode,
            progress,
            ..
        } = &mut *listing;
        let slot = pass_mode
            .integrity()
            .map(|pass| reservation.open_slot(pass, size, &compression));
        slots.push(slot);
        // A payload with a slot is announced from its block decode instead.
        if !is_decode_announced(header, index, slot.is_some()) {
            progress.begin(&path)?.complete();
        }

        let target = if kind == SevenZKind::ReparsePoint {
            LinkTarget::Unreadable
        } else {
            LinkTarget::Unread
        };
        let archive_entry = ArchiveEntry {
            path,
            kind: manifest_entry_kind(entry_type, target, size),
            compression,
            mode: file_permissions(entry),
            modified,
            encryption: EntryEncryption::from_flag(
                header
                    .file_block(index.get())
                    .is_some_and(|block| header.is_block_encrypted(block)),
            ),
        };

        if kind == SevenZKind::UnixSymlink {
            links.push(index, manifest.next_position())?;
        }
        add_with_declared_size(&mut manifest, archive_entry, entry_type, size)?;
    }

    Ok(ListedSevenZ {
        manifest,
        slots,
        compression,
        links,
    })
}

/// A 7z manifest built from the file table, before link targets are read.
struct ListedSevenZ {
    manifest: ArchiveManifest,
    /// One element per archive file; see [`list_sevenz_archive`].
    slots: Vec<Option<Slot>>,
    /// How each archive file's data is compressed, 1:1 with the files.
    compression: Vec<EntryCompression>,
    /// The manifest position of every listed Unix symlink; their targets are
    /// still [`LinkTarget::Unread`].
    links: LinkTable<EntryPosition>,
}

fn list_sevenz(
    archive_path: &Path,
    config: &SecurityConfig,
    listing: &mut ListPass<'_, '_>,
) -> Result<ArchiveManifest> {
    let mut file = open_archive(archive_path)?;
    list_sevenz_reader(&mut file, config, listing)
}

/// Returns whether the entry at `path` is kept.
///
/// An entry the host cannot create fails the listing; the verify pre-flight
/// instead records only its length on `manifest` and drops it, so the report
/// can flag it without the manifest growing with the path. When the verify
/// pass decodes content, the dropped entry is also counted as unverified.
/// A link that extraction refuses before it judges the name is dropped with
/// that refusal, so the report names the refusal extraction gives.
///
/// # Errors
///
/// A root entry (`.`) whose `kind` is not a directory fails the listing in
/// either mode, so no list handler can skip the root-entry rule.
///
/// A file the extension allowlist skips and an entry the selection leaves out
/// are never created, so their length is not checked, as in extraction; an
/// entry that is rewritten is checked at its landing.
fn admit_path(
    path: &Path,
    kind: NodeKind,
    link: LinkEntry,
    regular_file: bool,
    config: &SecurityConfig,
    manifest: &mut ArchiveManifest,
    listing: &mut ListPass<'_, '_>,
) -> Result<bool> {
    EntryPath::of(path).require_directory_root(kind)?;
    let Some(landing) = config.selection.lexical_landing(path, kind) else {
        return Ok(true);
    };
    if check_entry_name_limits(PathModel::Host, &landing, regular_file, config).is_ok() {
        return Ok(true);
    }
    let refusal = link.refusal_before_name_limits(path, &config.selection);
    if listing.mode() == ListMode::Strict {
        return Err(refusal.map_or_else(
            || ArchiveError::Io(name_too_long()),
            |refusal| refusal.into_error(path),
        ));
    }
    manifest.add_oversized(path.as_os_str().len(), refusal);
    if let Some(pass) = listing.integrity() {
        pass.count_unverified(UnverifiedReason::PathTooLong, 1);
    }
    Ok(false)
}

/// How an entry relates to links, for the checks that run before its name is
/// judged.
#[derive(Debug, Clone, Copy)]
enum LinkEntry {
    NotALink,
    WithTarget(LinkKind),
    /// A TAR link without a linkname.
    WithoutTarget(LinkKind),
}

impl LinkEntry {
    fn of(entry_type: ManifestEntryType) -> Self {
        match entry_type {
            ManifestEntryType::Symlink => Self::WithTarget(LinkKind::Symlink),
            ManifestEntryType::Hardlink => Self::WithTarget(LinkKind::Hardlink),
            ManifestEntryType::File | ManifestEntryType::Directory => Self::NotALink,
        }
    }

    /// What extraction refuses this link for before it judges the name limits.
    fn refusal_before_name_limits(
        self,
        path: &Path,
        selection: &crate::EntrySelection,
    ) -> Option<LongNameRefusal> {
        match self {
            Self::NotALink => None,
            Self::WithoutTarget(kind) => Some(LongNameRefusal::MissingTarget(kind)),
            Self::WithTarget(kind) => selection
                .refuses_link(path, kind)
                .then_some(LongNameRefusal::LinkUnderFlatten(kind)),
        }
    }
}

fn manifest_entry_kind(
    entry_type: ManifestEntryType,
    target: LinkTarget,
    size: u64,
) -> ManifestEntryKind {
    match entry_type {
        ManifestEntryType::File => ManifestEntryKind::File {
            size: Uncompressed(size),
        },
        ManifestEntryType::Directory => ManifestEntryKind::Directory,
        ManifestEntryType::Symlink => ManifestEntryKind::Symlink { target },
        ManifestEntryType::Hardlink => ManifestEntryKind::Hardlink { target },
    }
}

/// Checks a symlink/hardlink target parsed during listing for emptiness and
/// NUL bytes — the same two conditions `SafeSymlink::validate` and the hardlink
/// target check reject during extraction (#424).
/// `kind` is `"symlink"` or `"hardlink"`, matching the wording used by those
/// extraction-side checks.
///
/// This does not give `list` full parity with `extract`: unlike the
/// extraction-side validators, it does not check
/// `config.allowed.symlinks`/`hardlinks`, reject absolute targets, or detect
/// traversal within the target — only emptiness and NUL bytes. Skipped
/// entirely in the verify pre-flight, so `verify_archive` can defer to
/// `verify_entry`'s own equivalent checks and report a graceful
/// `VerificationIssue` instead of aborting.
fn validate_link_target(target: &Path, kind: LinkKind, mode: ListMode) -> Result<()> {
    if mode == ListMode::VerifyPreflight {
        return Ok(());
    }
    if target.is_empty() {
        return Err(Violation::LinkTargetEmpty(kind).into());
    }
    if has_null_bytes(target) {
        return Err(Violation::LinkTargetNul(kind).into());
    }
    Ok(())
}

/// Validates a link target found during listing and classifies it once.
///
/// A target beyond the host's name limits is never retained: bare listing
/// rejects it with the same `Io` refusal extraction and `verify` give, and the
/// verify pre-flight keeps only its length so the
/// report can flag it without the manifest growing with the target.
///
/// A link the policy refuses is refused as such before its target's length is
/// judged, as extraction does.
fn classify_link_target(
    target: PathBuf,
    kind: LinkKind,
    config: &SecurityConfig,
    mode: ListMode,
) -> Result<LinkTarget> {
    let classified = LinkTarget::classify(target, kind);
    match &classified {
        LinkTarget::Oversized { .. } if mode == ListMode::Strict => {
            match kind {
                LinkKind::Symlink => require_symlinks_allowed(config)?,
                LinkKind::Hardlink => require_hardlinks_allowed(config)?,
            }
            return Err(ArchiveError::Io(name_too_long()));
        }
        LinkTarget::Recorded(target) => validate_link_target(target, kind, mode)?,
        _ => {}
    }
    Ok(classified)
}

/// Returns `path`, or [`ArchiveError::PathTraversal`] when it holds a
/// traversal attempt.
///
/// A link without a target is exempt: `verify_entry` reports
/// the missing target first, as extraction does.
fn reject_traversal(path: PathBuf, config: &SecurityConfig, link: LinkEntry) -> Result<PathBuf> {
    if !matches!(link, LinkEntry::WithoutTarget(_)) && contains_traversal(&path, config) {
        return Err(ArchiveError::PathTraversal { path });
    }
    Ok(path)
}

/// Returns `true` if the path contains traversal attempts.
///
/// `ParentDir` (`..`) is always rejected. `RootDir` and `Prefix` (Windows drive
/// paths such as `C:\`) are rejected only when `config.allowed.absolute_paths`
/// is false, matching the behaviour of `SafePath::validate`.
fn contains_traversal(path: &Path, config: &SecurityConfig) -> bool {
    use std::path::Component;
    path.components().any(|c| match c {
        Component::ParentDir => true,
        Component::Prefix(_) | Component::RootDir => !config.allowed.absolute_paths.is_allowed(),
        _ => false,
    })
}

fn convert_tar_entry_type(tar_type: tar::EntryType) -> Result<ManifestEntryType> {
    Ok(match tar_node(tar_type)? {
        TarNode::File => ManifestEntryType::File,
        TarNode::Directory => ManifestEntryType::Directory,
        TarNode::Symlink => ManifestEntryType::Symlink,
        TarNode::Hardlink => ManifestEntryType::Hardlink,
    })
}

/// The permission bits a ZIP entry stores.
///
/// `ZipFile::unix_mode` clears setuid, setgid and sticky for every host
/// system it reads the high attribute word for, so that word is read raw
/// there. Only a DOS entry keeps the library's reading, which derives a mode
/// from the DOS attributes and must not be taken for stored Unix bits.
fn zip_stored_mode<R: std::io::Read + std::io::Seek>(
    entry: &zip::read::ZipFile<'_, R>,
) -> Option<RawMode> {
    entry.unix_mode().map(|library_mode| {
        let bits = if entry.system() == ::zip::System::Dos {
            library_mode
        } else {
            entry.external_attributes() >> 16
        };
        RawMode::new(bits & 0o7777)
    })
}

fn convert_zip_entry_type<R: std::io::Read + std::io::Seek>(
    entry: &zip::read::ZipFile<'_, R>,
    kind: NodeKind,
) -> ManifestEntryType {
    match zip_entry_kind(kind == NodeKind::Directory, entry.unix_mode()) {
        ZipEntryKind::Directory => ManifestEntryType::Directory,
        ZipEntryKind::Symlink => ManifestEntryType::Symlink,
        ZipEntryKind::Regular => ManifestEntryType::File,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    use crate::OversizedEntry;
    use crate::raw_zip::RawEntry;
    use crate::raw_zip::RawZip;
    use crate::raw_zip::extra_field;
    use crate::test_utils::HOST_PATH_LIMIT;
    use crate::test_utils::create_raw_zip_entry;
    use crate::test_utils::path_of_len;
    use crate::test_utils::tar_with_pax_linkpath;
    use crate::test_utils::tar_with_pax_nul_path;
    use crate::testkit::raw_tar::Magic;
    use crate::testkit::raw_tar::RawHeader;
    use crate::testkit::raw_tar::TypeFlag;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use tempfile::NamedTempFile;

    /// Builds a raw TAR archive containing a single entry with the given path
    /// string.
    ///
    /// The `tar` crate's `set_path()` rejects `..` components and absolute
    /// paths for safety, so we write the name directly into the 512-byte
    /// header block to create adversarial archives for testing path
    /// traversal detection.
    fn tar_with_raw_path(path: &str) -> Vec<u8> {
        debug_assert!(
            path.len() <= 99,
            "tar_with_raw_path: path exceeds POSIX TAR name field limit (99 bytes)"
        );
        let block = RawHeader::new(&path.as_bytes()[..path.len().min(99)], TypeFlag::Regular)
            .magic(Magic::Absent)
            .finish();

        // Two 512-byte zero blocks mark end-of-archive.
        let mut tar = block.to_vec();
        tar.extend_from_slice(&[0u8; 1024]);
        tar
    }

    /// Writes a minimal single-file ZIP archive where `external_attributes`
    /// encodes a full Unix stat(2) mode (file-type bits + permission bits)
    /// in the high 16 bits, as produced by system `zip(1)`, Python's
    /// `zipfile`, and other Unix-aware tools.
    ///
    /// `unix_mode` is what `ZipFile::unix_mode()` should return (i.e.
    /// `external_attributes >> 16`). The zip crate's write API masks
    /// `unix_permissions` to 0o777, so we construct the binary ZIP
    /// structure directly to reproduce archives from external tools.
    /// The entry is empty.
    fn zip_with_raw_unix_mode(filename: &str, unix_mode: u32) -> Vec<u8> {
        let entry = RawEntry {
            date: 0,
            external_attributes: unix_mode << 16,
            ..RawEntry::stored(filename, b"")
        };
        RawZip::new(vec![entry]).build().bytes
    }

    #[test]
    fn every_over_long_hardlink_target_uses_the_shared_budget() {
        let long = "x".repeat(40_000);
        let still_long = PathBuf::from(format!("a/{long}"));
        let shortened = PathBuf::from(format!("{long}/f"));
        let base = SecurityConfig::default();
        let strip =
            crate::StripComponents::new(std::num::NonZeroU64::MIN, base.max_path_depth).unwrap();
        let config = base.with_selection(crate::EntrySelection::default().with_strip(Some(strip)));
        let both = still_long.as_os_str().len() + shortened.as_os_str().len();
        let budget = |bytes: usize| OverLongTargets {
            remaining: u64::try_from(bytes).unwrap(),
        };

        let mut enough = budget(both);
        assert!(!enough.keeps(&still_long, &config));
        assert!(enough.keeps(&shortened, &config));

        let mut spent = budget(both - 1);
        assert!(!spent.keeps(&still_long, &config));
        assert!(!spent.keeps(&shortened, &config));
    }

    #[test]
    fn test_list_archive_empty_tar() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let builder = tar::Builder::new(Vec::new());
        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 0);
        assert_eq!(manifest.total_size(), 0);
        assert_eq!(manifest.entries().len(), 0);
        assert_eq!(manifest.format(), ArchiveType::Tar);
    }

    #[test]
    fn test_list_archive_tar_gz() {
        let mut temp_file = NamedTempFile::with_suffix(".tar.gz").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = b"test content";
        let mut header = tar::Header::new_gnu();
        header.set_path("file.txt").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let tar_data = builder.into_inner().unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let compressed = encoder.finish().unwrap();

        temp_file.write_all(&compressed).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.format(), ArchiveType::TarGz);
        assert_eq!(manifest.entries()[0].path, PathBuf::from("file.txt"));
        assert_eq!(
            manifest.entries()[0].kind.entry_type(),
            ManifestEntryType::File
        );
    }

    #[test]
    fn test_list_archive_zip() {
        let temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        let file = std::fs::File::create(temp_file.path()).unwrap();
        let mut zip = zip::ZipWriter::new(file);

        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("test.txt", options).unwrap();
        zip.write_all(b"test content").unwrap();
        zip.finish().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.format(), ArchiveType::Zip);
        assert_eq!(manifest.entries()[0].path, PathBuf::from("test.txt"));
        assert_eq!(
            manifest.entries()[0].kind.entry_type(),
            ManifestEntryType::File
        );
    }

    #[test]
    fn test_list_archive_with_entries() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let file1_data = b"content1";
        let mut header1 = tar::Header::new_gnu();
        header1.set_path("dir/file1.txt").unwrap();
        header1.set_size(file1_data.len() as u64);
        header1.set_cksum();
        builder.append(&header1, &file1_data[..]).unwrap();

        let file2_data = b"content2";
        let mut header2 = tar::Header::new_gnu();
        header2.set_path("dir/file2.txt").unwrap();
        header2.set_size(file2_data.len() as u64);
        header2.set_cksum();
        builder.append(&header2, &file2_data[..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 2);
        assert_eq!(manifest.total_size(), 16);
        assert_eq!(manifest.entries().len(), 2);
        assert_eq!(manifest.entries()[0].path, PathBuf::from("dir/file1.txt"));
        assert_eq!(manifest.entries()[1].path, PathBuf::from("dir/file2.txt"));
    }

    #[test]
    fn test_list_archive_with_symlink() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("target.txt").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(
            manifest.entries()[0].kind.entry_type(),
            ManifestEntryType::Symlink
        );
        assert_eq!(
            manifest.entries()[0].kind.symlink_target(),
            Some(Path::new("target.txt"))
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_list_zip_symlink_target_is_actual_target() {
        use crate::test_utils::create_zip_with_symlink;
        use std::io::Cursor;

        let zip_bytes = create_zip_with_symlink("link", "target.txt");
        let mut archive =
            ZipArchive::new(Cursor::new(zip_bytes), &SecurityConfig::default()).unwrap();
        let config = SecurityConfig::default();
        let manifest = list_zip_reader(
            &mut archive.check_admission(&config).unwrap(),
            &config,
            &mut ListPass::strict(),
        )
        .unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(
            manifest.entries()[0].kind.entry_type(),
            ManifestEntryType::Symlink
        );
        assert_eq!(
            manifest.entries()[0].kind.symlink_target(),
            Some(Path::new("target.txt")),
            "symlink_target must be the actual link target, not the entry path"
        );
        assert_eq!(
            manifest.entries()[0].kind.hardlink_target(),
            None,
            "ZIP has no hardlink concept — hardlink_target must always be None"
        );
    }

    #[test]
    fn test_list_archive_with_hardlink() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Link);
        header.set_link_name("original.txt").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(
            manifest.entries()[0].kind.entry_type(),
            ManifestEntryType::Hardlink
        );
        assert_eq!(
            manifest.entries()[0].kind.hardlink_target(),
            Some(Path::new("original.txt"))
        );
    }

    #[test]
    fn test_list_archive_quota_exceeded() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        // Create 2 entries
        let data = b"test data";
        let mut header = tar::Header::new_gnu();
        header.set_path("file1.txt").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let mut header2 = tar::Header::new_gnu();
        header2.set_path("file2.txt").unwrap();
        header2.set_size(data.len() as u64);
        header2.set_cksum();
        builder.append(&header2, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        // Set quota to 1 file
        let config = SecurityConfig::default().with_max_file_count(crate::non_zero!(1));

        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileCount { current, max },
            }) => {
                assert_eq!(max, 1);
                assert_eq!(current, 2, "current must be max+1 (off-by-one fix)");
            }
            other => panic!("expected FileCount quota error, got {other:?}"),
        }
    }

    #[test]
    fn test_list_zip_quota_exceeded_file_count() {
        let temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        let file = std::fs::File::create(temp_file.path()).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("a.txt", options).unwrap();
        zip.start_file("b.txt", options).unwrap();
        zip.finish().unwrap();

        let config = SecurityConfig::default().with_max_file_count(crate::non_zero!(1));

        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileCount { current, max },
            }) => {
                assert_eq!(max, 1);
                assert_eq!(current, 2, "current must be max+1 (off-by-one fix)");
            }
            other => panic!("expected FileCount quota error, got {other:?}"),
        }
    }

    #[test]
    fn test_zip_mode_strips_s_ifreg_bits() {
        // Archives from Unix tools store the full stat(2) mode in
        // external_attributes. 0o100644 = S_IFREG (0o100000) | 0o644.
        // After listing, only 0o644 must remain.
        let zip_bytes = zip_with_raw_unix_mode("file.txt", 0o100_644);
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.entries()[0].mode, Some(RawMode::new(0o644)));
    }

    #[test]
    fn test_zip_mode_strips_s_ifdir_bits() {
        // 0o040755 = S_IFDIR (0o040000) | 0o755. After listing, only 0o755 must
        // remain.
        let zip_bytes = zip_with_raw_unix_mode("mydir/", 0o040_755);
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.entries()[0].mode, Some(RawMode::new(0o755)));
    }

    #[test]
    fn test_zip_mode_permission_bits_unchanged() {
        // When no file-type bits are present, permission bits must be preserved
        // as-is.
        let zip_bytes = zip_with_raw_unix_mode("file.txt", 0o644);
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.entries()[0].mode, Some(RawMode::new(0o644)));
    }

    #[test]
    fn test_list_zip_encrypted_returns_security_violation() {
        use std::io::Cursor;
        use zip::ZipWriter;
        use zip::unstable::write::FileOptionsExt;
        use zip::write::SimpleFileOptions;

        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default()
            .with_deprecated_encryption(b"password")
            .unwrap();
        writer.start_file("secret.txt", options).unwrap();
        writer.write_all(b"secret data").unwrap();
        let zip_data = writer.finish().unwrap().into_inner();

        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation {
                kind: Violation::Encrypted { reason, .. },
            }) => assert_eq!(reason, crate::test_utils::legacy_cipher_refusal()),
            other => panic!("expected SecurityViolation, got: {other:?}"),
        }
    }

    #[test]
    fn test_list_archive_tar_bz2() {
        use bzip2::Compression as BzCompression;
        use bzip2::write::BzEncoder;
        use std::io::Write;

        let mut temp_file = NamedTempFile::with_suffix(".tar.bz2").unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let data = b"bzip2 content";
        let mut header = tar::Header::new_gnu();
        header.set_path("file.txt").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();
        let tar_data = builder.into_inner().unwrap();

        let mut encoder = BzEncoder::new(Vec::new(), BzCompression::default());
        encoder.write_all(&tar_data).unwrap();
        let compressed = encoder.finish().unwrap();

        temp_file.write_all(&compressed).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.format(), ArchiveType::TarBz2);
        assert_eq!(manifest.entries()[0].path, PathBuf::from("file.txt"));
    }

    #[test]
    fn test_list_archive_tar_xz() {
        use liblzma::write::XzEncoder;
        use std::io::Write;

        let mut temp_file = NamedTempFile::with_suffix(".tar.xz").unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let data = b"xz content";
        let mut header = tar::Header::new_gnu();
        header.set_path("file.txt").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();
        let tar_data = builder.into_inner().unwrap();

        let mut encoder = XzEncoder::new(Vec::new(), 1);
        encoder.write_all(&tar_data).unwrap();
        let compressed = encoder.finish().unwrap();

        temp_file.write_all(&compressed).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.format(), ArchiveType::TarXz);
    }

    #[test]
    fn test_list_archive_tar_zst() {
        use std::io::Write;
        use zstd::stream::write::Encoder as ZstdEncoder;

        let mut temp_file = NamedTempFile::with_suffix(".tar.zst").unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let data = b"zstd content";
        let mut header = tar::Header::new_gnu();
        header.set_path("file.txt").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();
        let tar_data = builder.into_inner().unwrap();

        let mut encoder = ZstdEncoder::new(Vec::new(), 1).unwrap();
        encoder.write_all(&tar_data).unwrap();
        let compressed = encoder.finish().unwrap();

        temp_file.write_all(&compressed).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let manifest = list_archive(temp_file.path(), &config).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.format(), ArchiveType::TarZst);
    }

    #[test]
    fn test_list_sevenz_corrupt() {
        // A truncated 7z header (valid magic, invalid body) must return
        // InvalidArchive.
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(b"7z\xbc\xaf\x27\x1c\x00\x04").unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::InvalidArchive(_)),
            "expected InvalidArchive for truncated 7z, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_special_file_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("chardev").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Char);
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation { .. }),
            "expected SecurityViolation for char device entry, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_quota_exceeded_total_size() {
        let temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        let file = std::fs::File::create(temp_file.path()).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("big.bin", options).unwrap();
        zip.write_all(&vec![0u8; 600]).unwrap();
        zip.finish().unwrap();

        let config = SecurityConfig::default().with_max_total_size(crate::non_zero!(100));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::error::QuotaResource::TotalSize { .. }
            }),
            "expected TotalSize quota error, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_quota_exceeded_total_size() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = vec![0u8; 600];
        let mut header = tar::Header::new_gnu();
        header.set_path("big.bin").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_max_total_size(crate::non_zero!(100));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::error::QuotaResource::TotalSize { .. }
            }),
            "expected TotalSize quota error, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_path_traversal() {
        // ZIP with ../etc/passwd entry — resolve_zip_entry_path rejects the
        // `..` component with PathTraversal.
        let temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        let file = std::fs::File::create(temp_file.path()).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("../etc/passwd", options).unwrap();
        zip.write_all(b"malicious").unwrap();
        zip.finish().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "expected PathTraversal error, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_path_traversal_dotdot() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_raw_path("../escape.txt"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            &result,
            Err(ArchiveError::PathTraversal { path }) if path == &PathBuf::from("../escape.txt"),
            "expected PathTraversal {{ path: ../escape.txt }}, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_path_traversal_nested() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_raw_path("foo/../../escape.txt"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "expected PathTraversal error for nested ../ in TAR, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_path_traversal_absolute() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_raw_path("/etc/passwd"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "expected PathTraversal error for absolute path in TAR, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_absolute_path_allowed_when_flag_set() {
        // Regression for #318: allow_absolute_paths must also take effect
        // during the listing phase, not only during extraction.
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_raw_path("/etc/passwd"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let result = list_archive(temp_file.path(), &config);
        assert!(
            result.is_ok(),
            "list_archive must accept absolute paths when allow_absolute_paths=true, got: {result:?}"
        );
        let manifest = result.unwrap();
        assert_eq!(manifest.total_entries(), 1);
    }

    #[test]
    fn test_list_sevenz_absolute_path_allowed_when_flag_set() {
        // Regression for #318: allow_absolute_paths must propagate to 7z
        // listing.
        let archive_bytes = make_sevenz_archive(&[("/absolute/path.txt", b"data")]);
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(&archive_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let result = list_archive(temp_file.path(), &config);
        assert!(
            result.is_ok(),
            "list_archive must accept absolute paths in 7z when allow_absolute_paths=true, got: {result:?}"
        );
    }

    /// Unit test for `contains_traversal` — verifies that `Prefix` (Windows
    /// drive paths) is gated by `allow_absolute_paths`, matching
    /// `SafePath::validate`. On Unix there is no native way to produce a
    /// `Prefix` component via the filesystem, so we test the function logic
    /// directly with a crafted `PathBuf`.
    #[test]
    fn test_contains_traversal_prefix_gated_by_flag() {
        // A path whose string representation starts with a Windows-style drive
        // prefix. On Windows this produces Component::Prefix; on Unix the
        // entire string is treated as a relative path component (no
        // Prefix produced), so this test exercises the flag-gating
        // logic via the RootDir path instead. The critical invariant —
        // Prefix and RootDir share the same gate — is verified by the
        // match arm `Component::Prefix(_) | Component::RootDir`.
        let absolute = PathBuf::from("/absolute/path.txt");

        let config_deny = SecurityConfig::default(); // absolute_paths = false
        assert!(
            contains_traversal(&absolute, &config_deny),
            "absolute path must be rejected when allow_absolute_paths=false"
        );

        let config_allow = SecurityConfig::default().with_allow_absolute_paths(true);
        assert!(
            !contains_traversal(&absolute, &config_allow),
            "absolute path must be accepted when allow_absolute_paths=true"
        );

        // ParentDir must always be rejected regardless of the flag.
        let dotdot = PathBuf::from("../escape.txt");
        assert!(
            contains_traversal(&dotdot, &config_allow),
            "ParentDir must be rejected even when allow_absolute_paths=true"
        );
    }

    #[test]
    fn test_list_tar_gz_path_traversal() {
        let mut temp_file = NamedTempFile::with_suffix(".tar.gz").unwrap();
        let tar_data = tar_with_raw_path("../escape.txt");
        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let compressed = encoder.finish().unwrap();

        temp_file.write_all(&compressed).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "expected PathTraversal error for tar.gz with ../ entry, got: {result:?}"
        );
    }

    #[test]
    fn test_list_tar_path_traversal_mixed_entries_fail_fast() {
        // A safe entry followed by a traversal entry — verifies fail-fast
        // behavior: error must be returned immediately on the traversal
        // entry, not after accumulating the safe entry into a partial
        // manifest.
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let safe_data = b"safe content";
        let mut header = tar::Header::new_gnu();
        header.set_path("hello.txt").unwrap();
        header.set_size(safe_data.len() as u64);
        header.set_cksum();
        builder.append(&header, &safe_data[..]).unwrap();
        let safe_tar = builder.into_inner().unwrap();

        // safe_tar ends with the two zero-block end-of-archive marker. Strip it
        // and append the raw traversal entry + end-of-archive to create
        // a two-entry archive. The tar crate always writes exactly two
        // 512-byte zero blocks (1024 bytes total) as the end-of-archive
        // marker per POSIX ustar §3.4. Verified with tar 0.4.x; a
        // future major version bump should re-check this.
        let eof_marker_len = 1024;
        let tar_body = &safe_tar[..safe_tar.len() - eof_marker_len];
        let traversal_entry = tar_with_raw_path("../escape.txt");
        // tar_with_raw_path includes end-of-archive, so use it as-is after the
        // body.
        let mut combined = tar_body.to_vec();
        combined.extend_from_slice(&traversal_entry);

        temp_file.write_all(&combined).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "expected PathTraversal error for mixed-entry TAR, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_by_index_encrypted_error_path() {
        // Cover the encrypted entry check at list.rs line 260
        // (entry.encrypted() == true). ZipCrypto entries succeed at
        // by_index() time but are flagged as encrypted by the entry
        // metadata, triggering the `PasswordRequired` refusal.
        use std::io::Write;
        use zip::ZipWriter;
        use zip::unstable::write::FileOptionsExt;
        use zip::write::SimpleFileOptions;

        let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default()
            .with_deprecated_encryption(b"password")
            .unwrap();
        writer.start_file("secret.txt", options).unwrap();
        writer.write_all(b"secret data").unwrap();
        let zip_data = writer.finish().unwrap().into_inner();

        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation { .. }),
            "expected SecurityViolation for encrypted ZIP in list, got: {result:?}"
        );
    }

    #[test]
    fn test_tar_and_zip_mode_consistent() {
        // TAR and ZIP must both store only permission bits in
        // ArchiveEntry.mode.
        let tar_file = NamedTempFile::with_suffix(".tar").unwrap();
        {
            let mut builder = tar::Builder::new(std::fs::File::create(tar_file.path()).unwrap());
            let data = b"content";
            let mut header = tar::Header::new_gnu();
            header.set_path("file.txt").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &data[..]).unwrap();
            builder.into_inner().unwrap();
        }

        // ZIP with full S_IFREG mode, as written by an external Unix tool.
        let zip_bytes = zip_with_raw_unix_mode("file.txt", 0o100_644);
        let zip_file = NamedTempFile::with_suffix(".zip").unwrap();
        {
            let mut f = std::fs::File::create(zip_file.path()).unwrap();
            f.write_all(&zip_bytes).unwrap();
        }

        let config = SecurityConfig::default();
        let tar_manifest = list_archive(tar_file.path(), &config).unwrap();
        let zip_manifest = list_archive(zip_file.path(), &config).unwrap();

        assert_eq!(
            tar_manifest.entries()[0].mode,
            zip_manifest.entries()[0].mode
        );
        assert_eq!(tar_manifest.entries()[0].mode, Some(RawMode::new(0o644)));
    }

    #[test]
    fn test_list_sevenz_simple() {
        let path = std::path::Path::new("tests/fixtures/simple.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert!(
            manifest.total_entries() > 0,
            "simple.7z should have entries"
        );
        for entry in manifest.entries() {
            assert!(!entry.path.is_empty(), "entry path should not be empty");
        }
    }

    #[test]
    fn test_list_sevenz_empty() {
        let path = std::path::Path::new("tests/fixtures/empty.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert_eq!(
            manifest.total_entries(),
            0,
            "empty.7z should have no entries"
        );
        assert_eq!(
            manifest.total_size(),
            0,
            "empty.7z should have zero total size"
        );
    }

    #[test]
    fn test_list_sevenz_nested_dirs() {
        let path = std::path::Path::new("tests/fixtures/nested-dirs.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert!(manifest.total_entries() > 0);
        let has_dir = manifest
            .entries()
            .iter()
            .any(|e| e.kind.entry_type() == ManifestEntryType::Directory);
        assert!(has_dir, "nested-dirs.7z should contain directory entries");
    }

    #[test]
    fn test_list_sevenz_encrypted_rejected() {
        let path = std::path::Path::new("tests/fixtures/encrypted.7z");
        let config = SecurityConfig::default();
        let result = list_archive(path, &config);
        assert!(result.is_err(), "encrypted archive should return an error");
        let err_str = result.unwrap_err().to_string().to_lowercase();
        assert!(
            err_str.contains("encrypt") || err_str.contains("password"),
            "error should mention encryption, got: {err_str}"
        );
    }

    #[test]
    fn test_list_sevenz_solid() {
        // Solid archives are safe to list (no decompression needed for
        // metadata).
        let path = std::path::Path::new("tests/fixtures/solid.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert!(manifest.total_entries() > 0, "solid.7z should have entries");
    }

    #[test]
    fn test_verify_sevenz_simple() {
        let path = std::path::Path::new("tests/fixtures/simple.7z");
        let config = SecurityConfig::default();
        let report = crate::verify_archive(path, &config).unwrap();
        assert_ne!(
            report.status(),
            crate::inspection::report::VerificationStatus::Fail,
            "simple.7z should not fail verification"
        );
    }

    #[test]
    fn test_list_sevenz_format_field() {
        let path = std::path::Path::new("tests/fixtures/simple.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert_eq!(
            manifest.format(),
            crate::formats::detect::ArchiveType::SevenZ,
            "manifest format should be SevenZ"
        );
    }

    /// Creates a minimal in-memory 7z archive with a single file entry
    /// and returns the archive bytes. Uses stored (no compression) method
    /// to keep test archives fast.
    fn make_sevenz_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use sevenz_rust2::ArchiveEntry;
        use sevenz_rust2::ArchiveWriter;
        use sevenz_rust2::EncoderConfiguration;
        use sevenz_rust2::EncoderMethod;
        use std::io::Cursor;

        let buf = Cursor::new(Vec::new());
        let mut writer = ArchiveWriter::new(buf).unwrap();
        writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
        for (name, data) in entries {
            let mut entry = ArchiveEntry::new_file(name);
            entry.has_stream = true;
            entry.size = data.len() as u64;
            writer
                .push_archive_entry(entry, Some(std::io::Cursor::new(*data)))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn test_list_sevenz_path_traversal_dotdot() {
        // Create an archive with a traversal entry name; list should reject it.
        let archive_bytes = make_sevenz_archive(&[("../escape.txt", b"evil")]);
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(&archive_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "expected PathTraversal error for ../ entry, got: {result:?}"
        );
    }

    #[test]
    fn test_list_sevenz_quota_file_count() {
        // Create an archive with 3 files and set a quota of 2.
        let archive_bytes =
            make_sevenz_archive(&[("a.txt", b"a"), ("b.txt", b"b"), ("c.txt", b"c")]);
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(&archive_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_max_file_count(crate::non_zero!(2));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::error::QuotaResource::FileCount { .. }
            }),
            "expected FileCount QuotaExceeded, got: {result:?}"
        );
    }

    #[test]
    fn test_list_sevenz_quota_total_size() {
        // Create a file with 100 bytes and set a total-size quota of 50 bytes.
        let data = vec![0u8; 100];
        let archive_bytes = make_sevenz_archive(&[("big.bin", &data)]);
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(&archive_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_max_total_size(crate::non_zero!(50));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::error::QuotaResource::TotalSize { .. }
            }),
            "expected TotalSize QuotaExceeded, got: {result:?}"
        );
    }

    #[test]
    fn test_list_sevenz_hardlink_reported_as_file() {
        // 7z has no hardlink concept — entries appear as regular files.
        let path = std::path::Path::new("tests/fixtures/hardlink.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert!(
            manifest.total_entries() > 0,
            "hardlink.7z should have entries"
        );
        for entry in manifest.entries() {
            assert_ne!(
                entry.kind.entry_type(),
                ManifestEntryType::Hardlink,
                "7z format never produces Hardlink entries (no API support)"
            );
        }
    }

    #[test]
    fn test_list_sevenz_solid_compressed_size() {
        // Entries in solid archives should not have compressed_size=Some(0)
        // with size>0. That combination would trigger a false positive
        // in zip bomb detection.
        let path = std::path::Path::new("tests/fixtures/solid.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        for entry in manifest.entries() {
            if entry.size() > 0 {
                assert_ne!(
                    entry.compressed_size(),
                    Some(0),
                    "entry {:?} has compressed_size=Some(0) with size={}, which is a false positive trigger",
                    entry.path,
                    entry.size()
                );
            }
        }
    }

    // Regression for #166: caller-supplied max_total_size must not be silently
    // discarded.
    #[test]
    fn test_list_archive_custom_max_total_size_honoured_tar() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = vec![0u8; 600];
        let mut header = tar::Header::new_gnu();
        header.set_path("file.bin").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();
        temp_file.write_all(&builder.into_inner().unwrap()).unwrap();
        temp_file.flush().unwrap();

        // Small limit — must reject.
        let small = SecurityConfig::default().with_max_total_size(crate::non_zero!(100));
        assert_matches!(
            list_archive(temp_file.path(), &small),
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::TotalSize { .. }
            }),
            "expected TotalSize quota error with limit=100"
        );

        // Large limit (simulates --max-total-size 1G) — must succeed.
        let large =
            SecurityConfig::default().with_max_total_size(crate::non_zero!(1024 * 1024 * 1024));
        assert!(
            list_archive(temp_file.path(), &large).is_ok(),
            "list_archive must succeed when caller supplies a large max_total_size (regression #166)"
        );
    }

    #[test]
    fn test_list_archive_custom_max_total_size_honoured_zip() {
        let temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        {
            let file = std::fs::File::create(temp_file.path()).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zip.start_file("file.bin", options).unwrap();
            zip.write_all(&vec![0u8; 600]).unwrap();
            zip.finish().unwrap();
        }

        let small = SecurityConfig::default().with_max_total_size(crate::non_zero!(100));
        assert_matches!(
            list_archive(temp_file.path(), &small),
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::TotalSize { .. }
            }),
            "expected TotalSize quota error with limit=100"
        );

        let large =
            SecurityConfig::default().with_max_total_size(crate::non_zero!(1024 * 1024 * 1024));
        assert!(
            list_archive(temp_file.path(), &large).is_ok(),
            "list_archive must succeed when caller supplies a large max_total_size (regression #166)"
        );
    }

    #[test]
    fn test_list_archive_custom_max_total_size_honoured_sevenz() {
        let data = vec![0u8; 600];
        let archive_bytes = make_sevenz_archive(&[("file.bin", &data)]);
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(&archive_bytes).unwrap();
        temp_file.flush().unwrap();

        let small = SecurityConfig::default().with_max_total_size(crate::non_zero!(100));
        assert_matches!(
            list_archive(temp_file.path(), &small),
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::TotalSize { .. }
            }),
            "expected TotalSize quota error with limit=100"
        );

        let large =
            SecurityConfig::default().with_max_total_size(crate::non_zero!(1024 * 1024 * 1024));
        assert!(
            list_archive(temp_file.path(), &large).is_ok(),
            "list_archive must succeed when caller supplies a large max_total_size (regression #166)"
        );
    }

    #[test]
    fn test_list_sevenz_regular_mode_entry_reported_as_file() {
        // The fixture's link.txt has a regular-file Unix mode, so it is
        // reported as ManifestEntryType::File.
        let path = std::path::Path::new("tests/fixtures/symlink-unix.7z");
        let config = SecurityConfig::default();
        let manifest = list_archive(path, &config).unwrap();
        assert!(
            manifest.total_entries() > 0,
            "symlink-unix.7z should have entries"
        );
        // All entries should be File or Directory — no Symlink (API
        // limitation).
        for entry in manifest.entries() {
            assert_ne!(
                entry.kind.entry_type(),
                ManifestEntryType::Symlink,
                "regular-mode entries are reported as File: {}",
                crate::path_text(&entry.path)
            );
        }
    }

    #[test]
    fn test_verify_sevenz_solid_no_false_positive() {
        use crate::inspection::report::IssueSeverity;

        let path = std::path::Path::new("tests/fixtures/solid.7z");
        let config = SecurityConfig::default().with_allow_solid_archives(true);
        let report = crate::verify_archive(path, &config).unwrap();
        assert_ne!(
            report.status(),
            crate::inspection::report::VerificationStatus::Fail,
            "solid.7z should not fail verification when solid archives are allowed"
        );
        let has_false_positive = report.issues().iter().any(|issue| {
            issue.severity() == IssueSeverity::High
                && issue.message().to_lowercase().contains("compressed_size")
        });
        assert!(
            !has_false_positive,
            "solid.7z verification should not produce High-severity compressed_size issue"
        );
    }

    // --- Regression tests for #325: allow_absolute_paths for ZIP listing ---

    // The absolute-path policy is enforced on the raw name by
    // `resolve_zip_entry_path` (issue #631).
    #[test]
    fn test_list_zip_absolute_path_rejected_by_default() {
        let zip_bytes = create_raw_zip_entry("/etc/passwd", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "absolute ZIP name must be rejected by default like TAR, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_absolute_path_allowed_when_configured() {
        let zip_bytes = create_raw_zip_entry("/etc/passwd", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let manifest = list_archive(temp_file.path(), &config).unwrap();
        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.entries()[0].path, PathBuf::from("etc/passwd"));
    }

    #[test]
    fn test_list_zip_traversal_absolute_path_rejected_by_default() {
        // /../etc/passwd: traversal after root.
        // allow_absolute_paths is false, so the entry is rejected with
        // PathTraversal.
        let zip_bytes = create_raw_zip_entry("/../etc/passwd", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "absolute path with traversal must be rejected by default, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_traversal_absolute_path_still_rejected_when_allowed() {
        // Even with allow_absolute_paths, /../etc/passwd must be rejected
        // because after stripping `/` the remaining `../etc/passwd` still
        // contains `..` which contains_traversal() catches.
        let zip_bytes = create_raw_zip_entry("/../etc/passwd", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "traversal inside absolute path must still be rejected even when allowed, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_absolute_path_with_traversal_still_rejected() {
        // /foo/../../../etc/passwd: goes above root. The `..` components are
        // rejected even though the leading `/` is stripped.
        let zip_bytes = create_raw_zip_entry("/foo/../../../etc/passwd", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::PathTraversal { .. }),
            "traversal inside absolute path must still be rejected, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_parent_glued_to_prefix_rejected_with_allow_absolute_paths() {
        for name in ["\\\\?\\C:..\\x", "/\\?\\C:.."] {
            let zip_bytes = create_raw_zip_entry(name, b"");
            let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
            temp_file.write_all(&zip_bytes).unwrap();
            temp_file.flush().unwrap();

            let config = SecurityConfig::default().with_allow_absolute_paths(true);
            let result = list_archive(temp_file.path(), &config);
            assert_matches!(result, Err(ArchiveError::PathTraversal { .. }), "{name:?}");
        }
    }

    // --- Regression tests for #430: list() must reject NUL bytes in entry
    // paths, matching extract()/verify() ---

    #[test]
    fn test_list_tar_pax_path_nul_byte_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_nul_path(b"foo\0bar.txt", b"hello"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert!(reason.contains("null bytes"), "reason: {reason}");
            }
            other => {
                panic!("expected SecurityViolation for NUL byte in PAX path, got: {other:?}")
            }
        }
    }

    #[test]
    fn test_list_zip_nul_byte_rejected_as_security_violation_by_default() {
        let zip_bytes = create_raw_zip_entry("foo\0bar.txt", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert!(reason.contains("null bytes"), "reason: {reason}");
            }
            other => {
                panic!("expected SecurityViolation for NUL byte in ZIP filename, got: {other:?}")
            }
        }
    }

    #[test]
    fn test_list_zip_nul_byte_rejected_with_allow_absolute_paths() {
        // The actual bypass closed by #430: allow_absolute_paths routes
        // through the raw name, so only the NUL check in
        // resolve_zip_entry_path catches it.
        let zip_bytes = create_raw_zip_entry("foo\0bar.txt", b"");
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&zip_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert!(reason.contains("null bytes"), "reason: {reason}");
            }
            other => panic!(
                "expected SecurityViolation for NUL byte in ZIP filename with allow_absolute_paths, got: {other:?}"
            ),
        }
    }

    // --- Regression tests for #430 follow-up: list() must reject NUL bytes
    // and emptiness in symlink/hardlink targets, matching extract()'s
    // SafeSymlink and hardlink target checks (#424) ---

    #[test]
    fn test_list_tar_symlink_target_nul_byte_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_linkpath(b"foo\0bar", b'2'))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert_eq!(reason, "symlink target contains null bytes");
            }
            other => {
                panic!("expected SecurityViolation for NUL byte in symlink target, got: {other:?}")
            }
        }
    }

    #[test]
    fn test_list_tar_symlink_target_empty_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_linkpath(b"", b'2'))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert_eq!(reason, "symlink target is empty");
            }
            other => panic!("expected SecurityViolation for empty symlink target, got: {other:?}"),
        }
    }

    #[test]
    fn test_list_tar_hardlink_target_nul_byte_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_linkpath(b"foo\0bar", b'1'))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert_eq!(reason, "hardlink target contains null bytes");
            }
            other => {
                panic!("expected SecurityViolation for NUL byte in hardlink target, got: {other:?}")
            }
        }
    }

    #[test]
    fn test_list_tar_hardlink_target_empty_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_linkpath(b"", b'1'))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert_eq!(reason, "hardlink target is empty");
            }
            other => panic!("expected SecurityViolation for empty hardlink target, got: {other:?}"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_list_zip_symlink_target_nul_byte_rejected() {
        use crate::test_utils::create_zip_with_symlink;
        use std::io::Cursor;

        let zip_bytes = create_zip_with_symlink("link", "foo\0bar");
        let mut archive =
            ZipArchive::new(Cursor::new(zip_bytes), &SecurityConfig::default()).unwrap();
        let config = SecurityConfig::default();
        let result = list_zip_reader(
            &mut archive.check_admission(&config).unwrap(),
            &config,
            &mut ListPass::strict(),
        );
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert_eq!(reason, "symlink target contains null bytes");
            }
            other => panic!(
                "expected SecurityViolation for NUL byte in ZIP symlink target, got: {other:?}"
            ),
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_list_zip_symlink_target_empty_rejected() {
        use crate::test_utils::create_zip_with_symlink;
        use std::io::Cursor;

        let zip_bytes = create_zip_with_symlink("link", "");
        let mut archive =
            ZipArchive::new(Cursor::new(zip_bytes), &SecurityConfig::default()).unwrap();
        let config = SecurityConfig::default();
        let result = list_zip_reader(
            &mut archive.check_admission(&config).unwrap(),
            &config,
            &mut ListPass::strict(),
        );
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert_eq!(reason, "symlink target is empty");
            }
            other => {
                panic!("expected SecurityViolation for empty ZIP symlink target, got: {other:?}")
            }
        }
    }

    // --- Regression tests for #430 follow-up (round 3): a symlink/hardlink
    // entry with no link target at all (no ustar linkname field, no PAX
    // `linkpath` override — `entry.link_name()` returns `None`) must be
    // rejected by bare `list`, matching extract's `to_entry_type` wording,
    // while `ListPass::VerifyPreflight` must skip this check (and the
    // entry-path NUL and link-target emptiness/NUL checks) so verify's
    // pre-flight listing pass can defer to `verify_entry`'s own graceful
    // checks instead of aborting ---

    #[test]
    fn test_list_tar_symlink_missing_target_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Symlink);
        // Deliberately no `set_link_name()` call: the raw linkname field
        // stays all-zero, so `entry.link_name()` returns `None` rather than
        // `Some(empty)`.
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::InvalidArchive(msg)) => {
                assert_eq!(msg.to_string(), "symlink missing target");
            }
            other => panic!("expected InvalidArchive for missing symlink target, got: {other:?}"),
        }
    }

    #[test]
    fn test_list_tar_hardlink_missing_target_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Link);
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let result = list_archive(temp_file.path(), &config);
        match result {
            Err(ArchiveError::InvalidArchive(msg)) => {
                assert_eq!(msg.to_string(), "hardlink missing target");
            }
            other => panic!("expected InvalidArchive for missing hardlink target, got: {other:?}"),
        }
    }

    fn tar_with_paths(paths: &[&str]) -> NamedTempFile {
        let mut builder = tar::Builder::new(Vec::new());
        for path in paths {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_cksum();
            builder.append_data(&mut header, path, &b"x"[..]).unwrap();
        }
        let mut file = NamedTempFile::with_suffix(".tar").unwrap();
        file.write_all(&builder.into_inner().unwrap()).unwrap();
        file.flush().unwrap();
        file
    }

    fn zip_with_names(names: &[&str]) -> NamedTempFile {
        let file = NamedTempFile::with_suffix(".zip").unwrap();
        let mut zip = zip::ZipWriter::new(std::fs::File::create(file.path()).unwrap());
        let options = zip::write::SimpleFileOptions::default();
        for name in names {
            zip.start_file(*name, options).unwrap();
            zip.write_all(b"x").unwrap();
        }
        zip.finish().unwrap();
        file
    }

    fn list_preflight(path: &Path, config: &SecurityConfig) -> Result<ArchiveManifest> {
        list_validated(path, config, &mut ListPass::preflight(None))
    }

    fn assert_name_too_long(result: &Result<ArchiveManifest>) {
        assert_matches!(result, Err(ArchiveError::Io(e)) if e.to_string() == "file name too long",
            "expected name-too-long error, got {result:?}"
        );
    }

    /// A TAR holding one symlink whose name is past the host limit.
    fn tar_with_over_long_symlink(target: Option<&str>) -> NamedTempFile {
        let name = "n".repeat(HOST_PATH_LIMIT + 1);
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("path", name.as_bytes())])
            .unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_path("n").unwrap();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        if let Some(target) = target {
            header.set_link_name(target).unwrap();
        }
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();
        let mut file = NamedTempFile::with_suffix(".tar").unwrap();
        file.write_all(&builder.into_inner().unwrap()).unwrap();
        file.flush().unwrap();
        file
    }

    /// An over-long name never enters the manifest, whatever refusal the link
    /// carries: only its length and that refusal are kept.
    #[test]
    fn test_preflight_drops_an_over_long_link_name_with_its_refusal() {
        let flatten = SecurityConfig::default()
            .with_selection(crate::EntrySelection::default().with_flatten(true));
        let cases = [
            (None, SecurityConfig::default(), LinkKind::Symlink, true),
            (Some("f"), flatten, LinkKind::Symlink, false),
        ];
        for (target, config, kind, missing) in cases {
            let file = tar_with_over_long_symlink(target);

            let manifest = list_preflight(file.path(), &config).unwrap();

            assert!(manifest.entries().is_empty(), "{target:?}");
            let [dropped] = manifest.oversized_entries() else {
                panic!("{target:?}: {:?}", manifest.oversized_entries());
            };
            assert_eq!(dropped.bytes, HOST_PATH_LIMIT + 1);
            assert_eq!(
                dropped.refusal,
                Some(if missing {
                    LongNameRefusal::MissingTarget(kind)
                } else {
                    LongNameRefusal::LinkUnderFlatten(kind)
                })
            );
        }
    }

    /// A strict listing fails with the refusal extraction gives, not with the
    /// name, and keeps nothing.
    #[test]
    fn test_strict_list_gives_an_over_long_flattened_link_its_refusal() {
        let config = SecurityConfig::default()
            .with_selection(crate::EntrySelection::default().with_flatten(true));
        let file = tar_with_over_long_symlink(Some("f"));

        let result = list_archive(file.path(), &config);

        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::LinkUnderFlatten { .. },
                ..
            })
        );
    }

    #[test]
    fn test_list_refuses_a_disallowed_link_before_its_over_long_target() {
        let long = "n".repeat(HOST_PATH_LIMIT + 1);
        for entry_type in [tar::EntryType::Symlink, tar::EntryType::Link] {
            let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_entry_type(entry_type);
            builder.append_link(&mut header, "l", &long).unwrap();
            temp_file.write_all(&builder.into_inner().unwrap()).unwrap();
            temp_file.flush().unwrap();

            let result = list_archive(temp_file.path(), &SecurityConfig::default());

            assert_matches!(
                result,
                Err(ArchiveError::SecurityViolation {
                    kind: Violation::LinksNotAllowed(_),
                    ..
                }),
                "{entry_type:?}: {result:?}"
            );
        }
    }

    #[test]
    fn test_list_tar_entry_path_limit_boundary() {
        let at_limit = path_of_len(HOST_PATH_LIMIT);
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let config = SecurityConfig::default();

        let ok = tar_with_paths(&[&at_limit]);
        assert_eq!(list_archive(ok.path(), &config).unwrap().total_entries(), 1);

        let bad = tar_with_paths(&[&over]);
        assert_name_too_long(&list_archive(bad.path(), &config));
    }

    #[test]
    fn test_list_tar_entry_component_limit() {
        let long_component = "a".repeat(255 + 1);
        let bad = tar_with_paths(&[&long_component]);
        assert_name_too_long(&list_archive(bad.path(), &SecurityConfig::default()));
    }

    #[test]
    fn test_list_tar_verify_preflight_records_oversized_entry() {
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let file = tar_with_paths(&["first.txt", &over, "last.txt"]);
        let manifest = list_preflight(file.path(), &SecurityConfig::default()).unwrap();

        assert_eq!(manifest.total_entries(), 2);
        assert_eq!(
            manifest.oversized_entries(),
            &[OversizedEntry::new(1, HOST_PATH_LIMIT + 1)]
        );
        assert_eq!(manifest.entries()[1].path, PathBuf::from("last.txt"));
    }

    #[test]
    fn test_list_zip_entry_path_limit() {
        let at_limit = path_of_len(HOST_PATH_LIMIT);
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let config = SecurityConfig::default();

        let ok = zip_with_names(&[&at_limit]);
        assert_eq!(list_archive(ok.path(), &config).unwrap().total_entries(), 1);

        let bad = zip_with_names(&[&over]);
        assert_name_too_long(&list_archive(bad.path(), &config));
    }

    #[test]
    fn test_list_zip_verify_preflight_records_oversized_entry() {
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let file = zip_with_names(&[&over, "last.txt"]);
        let manifest = list_preflight(file.path(), &SecurityConfig::default()).unwrap();

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(
            manifest.oversized_entries(),
            &[OversizedEntry::new(0, HOST_PATH_LIMIT + 1)]
        );
    }

    #[test]
    fn test_verify_reports_one_high_issue_per_oversized_entry() {
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let way_over = path_of_len(HOST_PATH_LIMIT * 3);
        let file = tar_with_paths(&["ok.txt", &over, &way_over]);

        let report = crate::verify_archive(file.path(), &SecurityConfig::default()).unwrap();

        assert_eq!(report.status(), crate::VerificationStatus::Fail);
        let issues: Vec<_> = report
            .issues()
            .iter()
            .filter(|i| i.message().contains("file name too long"))
            .collect();
        assert_eq!(issues.len(), 2);
        assert!(
            issues.iter().all(|i| {
                i.severity() == crate::IssueSeverity::High && i.entry_path().is_none()
            })
        );
        assert!(issues[0].message().contains("entry 1"));
        assert!(
            issues[1]
                .message()
                .contains(&format!("{} bytes", HOST_PATH_LIMIT * 3))
        );
    }

    #[test]
    fn test_list_sevenz_entry_path_limit() {
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let data = make_sevenz_archive(&[(&over, b"x"), ("last.txt", b"x")]);
        let mut file = NamedTempFile::with_suffix(".7z").unwrap();
        file.write_all(&data).unwrap();
        file.flush().unwrap();

        assert_name_too_long(&list_archive(file.path(), &SecurityConfig::default()));

        let manifest = list_preflight(file.path(), &SecurityConfig::default()).unwrap();
        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.oversized_entries().len(), 1);
    }

    #[cfg(not(windows))]
    #[test]
    fn test_list_tar_pax_path_of_5000_bytes_errors() {
        let file = tar_with_paths(&[&path_of_len(5000)]);
        assert_name_too_long(&list_archive(file.path(), &SecurityConfig::default()));

        let manifest = list_preflight(file.path(), &SecurityConfig::default()).unwrap();
        assert_eq!(manifest.total_entries(), 0);
        assert_eq!(
            manifest.oversized_entries(),
            &[OversizedEntry::new(0, 5000)]
        );
    }

    #[test]
    fn test_list_zip_name_of_65535_bytes_errors() {
        let mut file = NamedTempFile::with_suffix(".zip").unwrap();
        file.write_all(&create_raw_zip_entry(&path_of_len(65535), b""))
            .unwrap();
        file.flush().unwrap();
        assert_name_too_long(&list_archive(file.path(), &SecurityConfig::default()));

        let manifest = list_preflight(file.path(), &SecurityConfig::default()).unwrap();
        assert_eq!(manifest.total_entries(), 0);
        assert_eq!(
            manifest.oversized_entries(),
            &[OversizedEntry::new(0, 65535)]
        );
    }

    #[test]
    fn test_verify_caps_oversized_entry_issues() {
        let over = path_of_len(HOST_PATH_LIMIT + 1);
        let paths = vec![over.as_str(); 20];
        let file = tar_with_paths(&paths);

        let report = crate::verify_archive(file.path(), &SecurityConfig::default()).unwrap();

        let issues: Vec<_> = report
            .issues()
            .iter()
            .filter(|i| i.message().contains("file name too long"))
            .collect();
        assert_eq!(issues.len(), 17);
        assert!(issues[16].message().contains("4 more entries"));
    }

    #[test]
    fn test_list_tar_verify_preflight_allows_nul_byte_path() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_nul_path(b"foo\0bar.txt", b"hello"))
            .unwrap();
        temp_file.flush().unwrap();

        let manifest = list_preflight(temp_file.path(), &SecurityConfig::default())
            .expect("the pre-flight must let a NUL-byte entry path through");

        assert_eq!(manifest.total_entries(), 1);
        assert!(
            has_null_bytes(&manifest.entries()[0].path),
            "the raw NUL-byte path must reach the manifest unmodified"
        );
    }

    #[test]
    fn test_list_tar_verify_preflight_allows_missing_link_target() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let data = builder.into_inner().unwrap();
        temp_file.write_all(&data).unwrap();
        temp_file.flush().unwrap();

        let manifest = list_preflight(temp_file.path(), &SecurityConfig::default())
            .expect("the pre-flight must let a missing symlink target through");

        assert_eq!(manifest.total_entries(), 1);
        assert_eq!(manifest.entries()[0].kind.symlink_target(), None);
    }

    #[test]
    fn test_list_tar_verify_preflight_allows_nul_byte_link_target() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_linkpath(b"foo\0bar", b'2'))
            .unwrap();
        temp_file.flush().unwrap();

        let manifest = list_preflight(temp_file.path(), &SecurityConfig::default())
            .expect("the pre-flight must let a NUL-byte symlink target through");

        assert_eq!(manifest.total_entries(), 1);
        assert!(
            manifest.entries()[0]
                .kind
                .symlink_target()
                .is_some_and(has_null_bytes),
            "the raw NUL-byte target must reach the manifest unmodified"
        );
    }

    #[test]
    fn test_list_zip_verify_preflight_allows_nul_byte_path() {
        let zip_bytes = create_raw_zip_entry("foo\0bar.txt", b"");
        let mut archive =
            ZipArchive::new(std::io::Cursor::new(zip_bytes), &SecurityConfig::default()).unwrap();
        let config = SecurityConfig::default().with_allow_absolute_paths(true);
        let manifest = list_zip_reader(
            &mut archive.check_admission(&config).unwrap(),
            &config,
            &mut ListPass::preflight(None),
        )
        .expect("the pre-flight must let a NUL-byte ZIP entry path through");

        assert_eq!(manifest.total_entries(), 1);
        assert!(
            has_null_bytes(&manifest.entries()[0].path),
            "the raw NUL-byte path must reach the manifest unmodified"
        );
    }

    // --- Regression tests for #396: list_archive() must route through
    // QuotaTracker instead of reimplementing quota checks ---

    #[test]
    fn test_list_tar_quota_exceeded_file_size() {
        // Previously list_tar_entries never checked max_file_size per entry —
        // only max_file_count/max_total_size. A single oversized entry must now
        // be rejected even when total size and file count are within limits.
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = vec![0u8; 1000];
        let mut header = tar::Header::new_gnu();
        header.set_path("big.bin").unwrap();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_max_file_size(crate::non_zero!(500));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileSize {
                    size: 1000,
                    max: 500
                }
            }),
            "expected FileSize quota error, got: {result:?}"
        );
    }

    #[test]
    fn test_list_zip_quota_exceeded_file_size() {
        let temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        let file = std::fs::File::create(temp_file.path()).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("big.bin", options).unwrap();
        zip.write_all(&vec![0u8; 1000]).unwrap();
        zip.finish().unwrap();

        let config = SecurityConfig::default().with_max_file_size(crate::non_zero!(500));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileSize {
                    size: 1000,
                    max: 500
                }
            }),
            "expected FileSize quota error, got: {result:?}"
        );
    }

    #[test]
    fn test_list_sevenz_quota_exceeded_file_size() {
        let data = vec![0u8; 1000];
        let archive_bytes = make_sevenz_archive(&[("big.bin", &data)]);
        let mut temp_file = NamedTempFile::with_suffix(".7z").unwrap();
        temp_file.write_all(&archive_bytes).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_max_file_size(crate::non_zero!(500));
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileSize {
                    size: 1000,
                    max: 500
                }
            }),
            "expected FileSize quota error, got: {result:?}"
        );
    }

    /// Builds a raw ZIP archive whose central directory declares entry sizes
    /// via the ZIP64 extended-information extra field (id `0x0001`),
    /// independent of the actual (empty) local file data. This lets tests
    /// exercise declared sizes that would be implausible to back with real
    /// bytes (e.g. near `u64::MAX`), which is exactly what `QuotaTracker`'s
    /// checked arithmetic must guard against.
    fn zip_with_zip64_declared_sizes(entries: &[(&str, u64)]) -> Vec<u8> {
        let raw = entries
            .iter()
            .map(|(name, declared)| {
                let mut zip64 = declared.to_le_bytes().to_vec();
                zip64.extend_from_slice(&0u64.to_le_bytes());
                RawEntry {
                    date: 0,
                    crc: 0,
                    size: u64::from(u32::MAX),
                    declared_compressed: Some(u64::from(u32::MAX)),
                    local_sizes: Some((0, 0)),
                    made_by: 0x032d,
                    central_version: 45,
                    external_attributes: 0,
                    central_extra: extra_field(1, &zip64),
                    data: Vec::new(),
                    ..RawEntry::stored(name, b"")
                }
            })
            .collect();
        RawZip::new(raw).build().bytes
    }

    #[test]
    fn test_list_zip_total_size_overflow_rejected_not_wrapped() {
        // Two entries whose declared sizes sum past u64::MAX. With unchecked
        // addition (the pre-fix behaviour) `total_size` would silently wrap
        // and bypass max_total_size entirely. QuotaTracker's checked_add must
        // reject this with IntegerOverflow instead.
        use std::io::Cursor;

        let zip_bytes = zip_with_zip64_declared_sizes(&[("a.bin", u64::MAX - 100), ("b.bin", 200)]);
        let config = SecurityConfig::default()
            .with_max_file_size(crate::Limit::Unbounded)
            .with_max_file_count(crate::Limit::Unbounded)
            .with_max_total_size(crate::Limit::Unbounded);
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes), &config).unwrap();
        let result = list_zip_reader(
            &mut archive.check_admission(&config).unwrap(),
            &config,
            &mut ListPass::strict(),
        );
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::IntegerOverflow
            }),
            "expected IntegerOverflow quota error instead of a silently wrapped total, got: {result:?}"
        );
    }

    fn oversized_hardlink_tar(count: usize) -> Vec<u8> {
        let one = tar_with_pax_linkpath(&vec![b'a'; 100_000], b'1');
        let entry = &one[..one.len() - 1024];
        let mut tar = entry.repeat(count);
        tar.extend(std::iter::repeat_n(0u8, 1024));
        tar
    }

    #[test]
    fn test_list_tar_oversized_link_target_rejected() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file.write_all(&oversized_hardlink_tar(1)).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_hardlinks(true);
        let result = list_archive(temp_file.path(), &config);
        assert_matches!(
            result,
            Err(ArchiveError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidFilename
        );
    }

    #[test]
    fn test_list_tar_preflight_keeps_only_the_length_of_oversized_targets() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file.write_all(&oversized_hardlink_tar(3)).unwrap();
        temp_file.flush().unwrap();

        let manifest = list_preflight(temp_file.path(), &SecurityConfig::default()).unwrap();

        assert_eq!(manifest.total_entries(), 3);
        for entry in manifest.entries() {
            assert_matches!(
                &entry.kind,
                ManifestEntryKind::Hardlink {
                    target: LinkTarget::Oversized { bytes: 100_000 }
                }
            );
        }
    }

    fn tar_with_sizes(sizes: &[usize]) -> NamedTempFile {
        let mut builder = tar::Builder::new(Vec::new());
        for (i, size) in sizes.iter().enumerate() {
            let mut header = tar::Header::new_gnu();
            header.set_size(*size as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("f{i}.bin"), &vec![0u8; *size][..])
                .unwrap();
        }
        let mut file = NamedTempFile::with_suffix(".tar").unwrap();
        file.write_all(&builder.into_inner().unwrap()).unwrap();
        file.flush().unwrap();
        file
    }

    #[test]
    fn test_list_preflight_lifts_only_file_size_limit() {
        let file = tar_with_sizes(&[100, 10]);
        let config = SecurityConfig::default().with_max_file_size(crate::non_zero!(50));

        assert_matches!(
            list_archive(file.path(), &config),
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileSize { size: 100, max: 50 }
            })
        );
        let manifest = list_preflight(file.path(), &config).unwrap();
        assert_eq!(manifest.total_entries(), 2);

        assert_matches!(
            list_preflight(
                file.path(),
                &config.clone().with_max_file_count(crate::non_zero!(1))
            ),
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::FileCount { current: 2, max: 1 }
            })
        );
        assert_matches!(
            list_preflight(
                file.path(),
                &config.with_max_total_size(crate::non_zero!(105))
            ),
            Err(ArchiveError::QuotaExceeded {
                resource: QuotaResource::TotalSize {
                    current: 110,
                    max: 105
                }
            })
        );
    }

    fn assert_verify_reports_oversized_file(path: &Path) {
        let config = SecurityConfig::default().with_max_file_size(crate::non_zero!(500));
        let report = crate::verify_archive(path, &config)
            .expect("verify must report an oversized entry, not error out");

        assert_eq!(report.status(), crate::VerificationStatus::Fail);
        assert!(
            report.issues().iter().any(|i| {
                i.category() == crate::IssueCategory::QuotaExceeded
                    && i.message().contains("single file size")
            }),
            "expected a FileSize issue, got: {:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_zip_reports_oversized_entry_not_error() {
        let mut file = NamedTempFile::with_suffix(".zip").unwrap();
        let bytes = crate::test_utils::create_test_zip(vec![("big.bin", &[0u8; 1000])]);
        file.write_all(&bytes).unwrap();
        file.flush().unwrap();

        assert_verify_reports_oversized_file(file.path());
    }

    #[test]
    fn test_verify_sevenz_reports_oversized_entry_not_error() {
        let mut file = NamedTempFile::with_suffix(".7z").unwrap();
        file.write_all(&make_sevenz_archive(&[("big.bin", &[0u8; 1000])]))
            .unwrap();
        file.flush().unwrap();

        assert_verify_reports_oversized_file(file.path());
    }

    #[test]
    fn test_list_zip_oversized_symlink_target() {
        use crate::test_utils::HOST_SYMLINK_TARGET_BYTES;
        use crate::test_utils::create_zip_with_symlink;
        use std::io::Cursor;

        let zip_bytes = create_zip_with_symlink("link", &"a".repeat(HOST_SYMLINK_TARGET_BYTES + 1));

        let mut archive =
            ZipArchive::new(Cursor::new(zip_bytes.clone()), &SecurityConfig::default()).unwrap();
        let strict = SecurityConfig::default();
        assert_matches!(
            list_zip_reader(
                &mut archive.check_admission(&strict).unwrap(),
                &strict,
                &mut ListPass::strict()
            ),
            Err(ArchiveError::SecurityViolation {
                kind: Violation::LinksNotAllowed(_),
                ..
            })
        );
        let allowed = SecurityConfig::default().with_allow_symlinks(true);
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes.clone()), &allowed).unwrap();
        assert_matches!(
            list_zip_reader(
                &mut archive.check_admission(&allowed).unwrap(),
                &allowed,
                &mut ListPass::strict()
            ),
            Err(ArchiveError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidFilename
        );

        let mut archive =
            ZipArchive::new(Cursor::new(zip_bytes), &SecurityConfig::default()).unwrap();
        let manifest = list_zip_reader(
            &mut archive.check_admission(&strict).unwrap(),
            &strict,
            &mut ListPass::preflight(None),
        )
        .unwrap();
        assert_matches!(
            &manifest.entries()[0].kind,
            ManifestEntryKind::Symlink {
                target: LinkTarget::Oversized { bytes }
            } if *bytes == HOST_SYMLINK_TARGET_BYTES + 1
        );
    }

    #[test]
    fn test_list_zip_symlink_with_a_huge_declared_target_is_never_read() {
        use crate::raw_zip::RawEntry;
        use crate::raw_zip::RawZip;
        use crate::raw_zip::deflate_zeros;
        use std::io::Cursor;

        const DECLARED: u64 = 64 * 1024 * 1024;
        let mut link = RawEntry::stored("link", b"");
        link.data = deflate_zeros(DECLARED);
        link.method = 8;
        link.size = DECLARED;
        link.external_attributes = 0o120_777 << 16;
        let bytes = RawZip::new(vec![link]).build().bytes;

        let mut archive = ZipArchive::new(Cursor::new(bytes), &SecurityConfig::default()).unwrap();
        let config = SecurityConfig::default();
        let manifest = list_zip_reader(
            &mut archive.check_admission(&config).unwrap(),
            &config,
            &mut ListPass::preflight(None),
        )
        .unwrap();
        assert_matches!(
            &manifest.entries()[0].kind,
            ManifestEntryKind::Symlink {
                target: LinkTarget::Oversized { bytes }
            } if *bytes == usize::try_from(DECLARED).unwrap()
        );
    }

    #[test]
    fn test_verify_tar_source_fault_inside_entry_data_is_io_not_malformed() {
        use crate::DecompressionBudget;
        use crate::formats::source_fault::SourceRead;
        use crate::formats::source_fault::SourceTap;
        use std::io::Cursor;

        struct FailsAfter {
            data: Cursor<Vec<u8>>,
            limit: u64,
        }
        impl Read for FailsAfter {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.data.position() >= self.limit {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "slow disk",
                    ));
                }
                let room = usize::try_from(self.limit - self.data.position()).unwrap();
                let cap = buf.len().min(room);
                self.data.read(&mut buf[..cap])
            }
        }

        let bytes = crate::test_utils::create_test_tar(vec![("big.bin", &[7u8; 2000])]);
        let tap = SourceTap::default();
        let stream = SourceRead::new(
            FailsAfter {
                data: Cursor::new(bytes),
                limit: 900,
            },
            tap.clone(),
        );
        let config = SecurityConfig::default();
        let mut pass = IntegrityPass::new(&config, DecompressionBudget::DEFAULT);
        let error = list_tar_stream(
            stream,
            TapSource::Tapped(tap),
            None,
            ArchiveType::Tar,
            &config,
            &mut ListPass::preflight(Some(&mut pass)),
        )
        .unwrap_err();
        assert_matches!(error, ArchiveError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut);
    }
}
