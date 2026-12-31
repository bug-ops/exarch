//! Listing that keeps what extraction can reuse.
//!
//! A caller that must look at an archive before extracting it (to refuse
//! conflicts with an existing destination, or to size a progress bar) pays a
//! second decode of a compressed TAR when it lists and then extracts. A
//! [`ListedArchive`] spools the decoder output of the list pass to an unnamed
//! temporary file, so the extraction reads the spool instead of decoding the
//! archive again.
//!
//! A ZIP archive is kept open instead: the list pass runs the structural check
//! that decodes the deflate entries, and extraction reuses its output and the
//! parsed archive (see [`DecodeReuse`]) rather than opening
//! and checking the file a second time. A 7z archive is kept open too, with
//! its parsed header and the key of an encrypted header.
//!
//! Every format keeps the file the list pass opened, so extraction never opens
//! the path again: a file renamed onto it after the listing is not extracted.
//!
//! The spool is an optimisation only. Whenever it cannot be trusted to equal
//! what a fresh decode yields, extraction decodes the kept file again, exactly
//! as it would without it:
//!
//! - the decoder failed, or did not reach its end, while the list pass and the
//!   drain behind it read the stream;
//! - the decoded stream is larger than [`REPLAY_LIMIT`], or a spool write
//!   failed;
//! - the codec decodes faster than a disk round trip (zstd) or is absent (plain
//!   TAR).
//!
//! The extraction runs under the policy the archive was listed for, so a
//! different `max_decoder_memory` can never ask for a second decode.
//!
//! A fallback is chosen by the archive's size and contents, so it is never a
//! security property: the replay holds the bytes the same decoder produced,
//! and extraction validates every entry again.

use std::fs::File;
use std::io;
use std::io::BufReader;
use std::io::BufWriter;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use crate::DecodeReuse;
use crate::DestinationPreflight;
use crate::ExistingFiles;
use crate::ExtractionReport;
use crate::ListOptions;
use crate::MarkPropagation;
use crate::ProgressCallback;
use crate::Result;
use crate::SecurityConfig;
use crate::Staging;
use crate::api::extract_tar_stream;
use crate::closed_enum::closed_enum;
use crate::config::ExtractionOptions;
use crate::encryption::Credentials;
use crate::formats::SevenZArchive;
use crate::formats::common::open_archive;
use crate::formats::compression::CompressionCodec;
use crate::formats::compression::DecoderLimits;
use crate::formats::detect::FormatFamily;
use crate::formats::detect::detect_format;
use crate::formats::le;
use crate::formats::output_root::OutputRoot;
use crate::formats::source_fault::SourceRead;
use crate::formats::source_fault::SourceTap;
use crate::formats::source_fault::TapSource;
use crate::formats::spool::TempSpool;
use crate::formats::traits::ArchiveFormat;
use crate::formats::zip::ZipArchive;
use crate::inspection::ArchiveManifest;
use crate::inspection::integrity::TarTrailer;
use crate::inspection::list::ListPass;
use crate::inspection::list::list_tar_stream;
use crate::mark::MarkScope;
use crate::reader::SeekableFormat;
use crate::reader::decode_tar_stream;
use crate::staging::extract_staged;

pub(crate) mod destination;
mod dry_run;
#[cfg(test)]
#[cfg(unix)]
mod gate;

/// The most decoded TAR bytes a list pass keeps for extraction (256 MiB).
///
/// Beyond it the spool is dropped and extraction decodes again. Data after the
/// TAR end marker is decoded into the spool before the listing returns, without
/// progress output. The list pass refuses a tail longer than the trailer cap
/// (`max_tar_metadata_bytes`, at least 1 MiB), so the tail is bounded by that
/// cap and by this limit, whichever is smaller.
///
/// Decoded streams over the limit decode twice. That cost is accepted: a larger
/// spool would be an unbounded temporary file. On a tmpfs the spool occupies
/// RAM, so there it is also held to `max_decoder_memory`, as the ZIP decode
/// reuse spool is. A caller that extracts atomically can skip the list pass and
/// decode once.
const REPLAY_LIMIT: u64 = 256 * 1024 * 1024;

const SPOOL_BUFFER: usize = 64 * 1024;

/// Whether decoding `codec` costs more than reading its output back from disk.
const fn replays(codec: CompressionCodec) -> bool {
    match codec {
        CompressionCodec::Gzip | CompressionCodec::Bzip2 | CompressionCodec::Xz => true,
        CompressionCodec::Zstd => false,
    }
}

/// What a list pass kept for extraction.
enum Kept {
    Tar {
        source: SourceFile,
        codec: Option<CompressionCodec>,
        spool: Option<Spool>,
    },
    Zip(Box<ZipArchive<SourceFile>>, SourceFile),
    SevenZ(Box<SevenZArchive<SourceFile>>, SourceFile),
}

/// The archive file the list pass opened, kept so that extraction reads it and
/// its download mark from that same handle instead of from the path again.
///
/// Reads and seeks through a shared reference, so the list pass's reader and
/// the extraction's mark read use one open file with no extra syscall. An
/// extraction the kept state cannot serve decodes this handle again, so a
/// file renamed onto the path after the listing is never extracted.
#[derive(Clone, Debug)]
struct SourceFile(Arc<File>);

impl SourceFile {
    fn open(path: &Path) -> Result<Self> {
        open_archive(path).map(|file| Self(Arc::new(file)))
    }

    fn file(&self) -> &File {
        &self.0
    }
}

impl Read for SourceFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Seek for SourceFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        (&*self.0).seek(pos)
    }
}

/// The decoder output of a list pass and the decoder memory it was produced
/// under.
#[derive(Debug)]
struct Spool {
    file: File,
    decoded_with: DecoderLimits,
}

impl Spool {
    /// The spooled stream, if the decoder limits of `config` cover those it was
    /// decoded under.
    fn into_replay(self, config: &SecurityConfig) -> Option<File> {
        DecoderLimits::of(config)
            .covers(self.decoded_with)
            .then_some(self.file)
    }
}

/// The options of [`ListedArchive::extract`]: the knobs that may still vary
/// after the archive was listed.
///
/// What the list pass kept (the ZIP census output, the TAR spool) depends on
/// the policy and on the [`DecodeReuse`] mode given to
/// [`ListRequest::for_extraction`](crate::ListRequest::for_extraction) or
/// [`for_extraction_into`](crate::ListRequest::for_extraction_into), so
/// neither is an option here.
///
/// # Examples
///
/// ```
/// use exarch_core::ListedExtractOptions;
///
/// use exarch_core::ExistingFiles;
/// use exarch_core::Staging;
///
/// let options = ListedExtractOptions::default().with_staging(Staging::Atomic);
/// assert_eq!(options.staging, Staging::Atomic);
/// assert_eq!(options.existing_files, ExistingFiles::Skip);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListedExtractOptions {
    /// How the output is staged; see [`ExtractionOptions::staging`].
    pub staging: Staging,
    /// What to do with an occupied destination path; see
    /// [`ExtractionOptions::existing_files`].
    pub existing_files: ExistingFiles,
    /// Whether the archive file's download-origin mark is copied onto the
    /// extracted files; see [`ExtractionOptions::mark_propagation`].
    ///
    /// The mark is read from the handle the listing opened.
    pub mark_propagation: MarkPropagation,
    /// Whether the destination is checked before the first write; see
    /// [`ExtractionOptions::preflight`].
    ///
    /// The check reads what the listing recorded. A 7z listed with
    /// [`StoredTargets::Skip`](crate::StoredTargets::Skip) recorded no link
    /// targets, so list it with
    /// [`StoredTargets::Read`](crate::StoredTargets::Read) to have them
    /// checked.
    pub preflight: DestinationPreflight,
}

impl Default for ListedExtractOptions {
    fn default() -> Self {
        Self::of(&ExtractionOptions::default())
    }
}

impl ListedExtractOptions {
    /// The options of `options` that may still vary after the listing, which
    /// fixes the decode reuse.
    pub(crate) const fn of(options: &ExtractionOptions) -> Self {
        Self {
            staging: options.staging,
            existing_files: options.existing_files,
            mark_propagation: options.mark_propagation,
            preflight: options.preflight,
        }
    }

    /// Chooses how the output is staged.
    #[must_use]
    pub const fn with_staging(mut self, staging: Staging) -> Self {
        self.staging = staging;
        self
    }

    /// Chooses what happens to an occupied destination path.
    #[must_use]
    pub const fn with_existing_files(mut self, existing_files: ExistingFiles) -> Self {
        self.existing_files = existing_files;
        self
    }

    /// Chooses whether the archive file's download-origin mark is copied onto
    /// the extracted files.
    #[must_use]
    pub const fn with_mark_propagation(mut self, mark_propagation: MarkPropagation) -> Self {
        self.mark_propagation = mark_propagation;
        self
    }

    /// Chooses whether the destination is checked before the first write.
    #[must_use]
    pub const fn with_preflight(mut self, preflight: DestinationPreflight) -> Self {
        self.preflight = preflight;
        self
    }
}

closed_enum! {
    /// What [`ListedArchive::check_destination`] requires of the paths the
    /// extraction would write.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::DestinationCheck;
    ///
    /// assert_eq!(DestinationCheck::Vacant.as_str(), "vacant");
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum DestinationCheck {
        /// Every file or link landing must be empty and every directory landing
        /// must be a directory (a refuse-existing run).
        Vacant => "vacant",

        /// Only the occupants an in-place overwrite run refuses are reported:
        /// a file at a directory landing, a directory at any other landing, a
        /// file at a hardlink landing, and, as the symlink refusal, a symlink
        /// at a file or hardlink landing or at a symlink landing whose archive
        /// target is not recorded or differs from the existing one. A file at a
        /// file or symlink landing is replaced, and a symlink with the same
        /// recorded target is skipped.
        ///
        /// A listing told the run keeps what exists
        /// ([`ExistingFiles::Skip`]) is checked for that run instead, which
        /// skips those occupants. A listing told no policy is checked for an
        /// overwrite run, but a refusal stands or is lifted as described on
        /// [`ListedArchive::check_destination`].
        Replaceable => "replaceable",
    }
}

/// An archive that was listed and is ready to extract without decoding it
/// again where that is possible.
///
/// Created by
/// [`ListRequest::for_extraction`](crate::ListRequest::for_extraction) or
/// [`for_extraction_into`](crate::ListRequest::for_extraction_into), which
/// fix the policy the extraction runs under: the archive is listed
/// under the same quotas, path rules, allowlist and decoder limits, and
/// extracted under the config the request was built with. Extracting from it
/// gives the same result as [`ExtractRequest`](crate::ExtractRequest) on the
/// archive; only the cost differs.
///
/// # Examples
///
/// ```
/// use exarch_core::DecodeReuse;
/// use exarch_core::ListRequest;
/// use exarch_core::ListedExtractOptions;
/// use exarch_core::NoopProgress;
/// use exarch_core::SecurityConfig;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let dir = tempfile::tempdir()?;
/// # let archive = dir.path().join("a.tar.gz");
/// # let mut tar = tar::Builder::new(Vec::new());
/// # let mut header = tar::Header::new_gnu();
/// # header.set_size(2);
/// # header.set_mode(0o644);
/// # tar.append_data(&mut header, "a.txt", &b"hi"[..])?;
/// # let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
/// # std::io::Write::write_all(&mut gz, &tar.into_inner()?)?;
/// # std::fs::write(&archive, gz.finish()?)?;
/// let config = SecurityConfig::default();
/// let listed = ListRequest::new(&config).for_extraction(&archive, DecodeReuse::default())?;
/// assert_eq!(listed.manifest().total_entries(), 1);
///
/// let out = dir.path().join("out");
/// let report = listed.extract(&out, &ListedExtractOptions::default(), &mut NoopProgress)?;
/// assert_eq!(report.files_extracted, 1);
/// # Ok(())
/// # }
/// ```
pub struct ListedArchive {
    manifest: ArchiveManifest,
    archive: PathBuf,
    kept: Kept,
    config: Box<SecurityConfig>,
    reuse: DecodeReuse,
    credentials: Credentials,
    /// The existing-files policy the listing was told the run uses.
    existing_files: Option<ExistingFiles>,
}

impl std::fmt::Debug for ListedArchive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kept = match self.kept {
            Kept::Tar { spool: None, .. } => "tar",
            Kept::Tar { spool: Some(_), .. } => "tar spool",
            Kept::Zip(..) => "zip archive",
            Kept::SevenZ(..) => "7z archive",
        };
        f.debug_struct("ListedArchive")
            .field("archive", &self.archive)
            .field("kept", &kept)
            .finish_non_exhaustive()
    }
}

const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<ListedArchive>();
};

impl ListedArchive {
    #[cfg(test)]
    const fn has_spool(&self) -> bool {
        matches!(self.kept, Kept::Tar { spool: Some(_), .. })
    }

    /// Refuses a destination that the write phase would refuse, with the same
    /// typed error, before anything is written.
    ///
    /// [`DestinationCheck::Vacant`] requires every file or link landing to be
    /// empty and every directory landing to be a directory;
    /// [`DestinationCheck::Replaceable`] checks only the landings an
    /// in-place overwrite refuses. A refusal is meant to be the one extraction
    /// raises first, but is not always:
    /// [`ArchiveError::DestinationOccupied`](crate::ArchiveError::DestinationOccupied)
    /// names every occupied landing, and where a run would refuse more than one
    /// entry the check can report another of them, as with the links of a 7z
    /// archive, which extraction makes after its files. The typed symlink
    /// refusal is given when an existing symlink would be followed out of
    /// `dest` or a symlink landing over an existing symlink has an unread or
    /// different archive target.
    ///
    /// [`DestinationCheck::Replaceable`] answers for an overwrite run unless
    /// [`ListOptions::existing_files`](crate::ListOptions::existing_files)
    /// declared [`ExistingFiles::Skip`], under which an occupied file or link
    /// landing is never a refusal. Where an earlier entry may change what a
    /// later path leads to, the run is replayed without writing. A destination
    /// that already refuses an entry otherwise passes only on unix with
    /// symlinks allowed, and only if the replay completes. With no declared
    /// policy, a refusal the destination gives is lifted only when an overwrite
    /// and a skip replay both complete, and a refusal only a replay finds
    /// counts only when both refuse; the overwrite one is returned.
    ///
    /// On macOS names are compared as each volume compares them, a volume
    /// mounted below `dest` included. Linux casefold directories and
    /// case-insensitive mounts, and Windows case-sensitive directories and
    /// mounted volumes, are not asked: the check applies the rule of the
    /// platform there, and can disagree with the run for two spellings of one
    /// name.
    ///
    /// A 7z archive keeps symlink targets in entry data: list it with
    /// [`StoredTargets::Read`](crate::StoredTargets::Read) to have them judged,
    /// otherwise a path through such a link can pass the check and fail the
    /// run.
    ///
    /// A destination that does not exist is not simulated: extraction creates
    /// it, so a late refusal replaces nothing the caller had. Only the hardlink
    /// targets of an archive without symlinks are judged there.
    ///
    /// A replay may look up only so many names, a number that grows with the
    /// entries of the archive. One that needs more decides nothing, and the
    /// verdict is the one reached without it, except that a symlink entry
    /// written below the name of a symlink entry is still refused, from the
    /// names in the archive. A run that keeps what exists passes over that
    /// upper link where a directory stands, so it is refused only if no earlier
    /// entry names a directory as the link is named.
    ///
    /// The check is advisory: the write itself decides again, so a path that
    /// appears after the check is still handled by
    /// [`ExistingFiles`].
    ///
    /// # Errors
    ///
    /// [`ArchiveError::DestinationOccupied`](crate::ArchiveError::DestinationOccupied)
    /// for an occupied landing; the typed symlink refusal the write phase gives
    /// for a symlink among the parents or at a landing, or for a symlink entry
    /// below a symlink the archive makes; the refusal of a hardlink whose
    /// target the run does not write; any other refusal the replayed run
    /// reaches; the I/O error of a path
    /// that could not be inspected, which is never reported as a refusal; or
    /// [`ConfigProblem::NotADirectory`](crate::ConfigProblem::NotADirectory)
    /// when `dest` exists and is not a directory.
    pub fn check_destination(&self, dest: &Path, check: DestinationCheck) -> Result<()> {
        destination::check_listed(self, dest, check, self.existing_files)
    }

    /// Refuses `dest` as a run under `existing_files` would, before it writes.
    fn preflight(&self, dest: &Path, existing_files: ExistingFiles) -> Result<()> {
        let check = match existing_files {
            ExistingFiles::Refuse => DestinationCheck::Vacant,
            ExistingFiles::Skip | ExistingFiles::Overwrite => DestinationCheck::Replaceable,
        };
        destination::check_listed(self, dest, check, Some(existing_files))
    }

    /// What the list pass found in the archive.
    #[must_use]
    pub const fn manifest(&self) -> &ArchiveManifest {
        &self.manifest
    }

    /// Extracts the archive into `output_dir` under the policy it was listed
    /// for.
    ///
    /// Behaves as [`ExtractRequest`](crate::ExtractRequest) does for the listed
    /// archive, reading the file the list pass opened and never the path again.
    /// A TAR is replayed from the decoded stream the list pass kept, or decoded
    /// again when there is none; a ZIP is extracted with the decoded output it
    /// kept, a 7z with its parsed header and the key of an encrypted header, so
    /// that key is derived once for the listing and the extraction together.
    ///
    /// With [`DestinationPreflight::Check`] in place, the destination is first
    /// checked as [`check_destination`](Self::check_destination) does, for the
    /// policy in `options` rather than the one the listing was told; see
    /// [`ExtractionOptions::preflight`].
    ///
    /// # Errors
    ///
    /// Same as [`ExtractRequest`](crate::ExtractRequest), and, before anything
    /// is written, any error of
    /// [`check_destination`](Self::check_destination) when a check is asked
    /// for.
    pub fn extract<P: AsRef<Path>>(
        self,
        output_dir: P,
        options: &ListedExtractOptions,
        progress: &mut dyn ProgressCallback,
    ) -> Result<ExtractionReport> {
        let output_dir = output_dir.as_ref();
        if options.preflight.applies_to(options.staging) {
            self.preflight(output_dir, options.existing_files)?;
        }
        let Self {
            archive,
            kept,
            config,
            reuse,
            credentials,
            ..
        } = self;
        let extraction = ExtractionOptions::default()
            .with_staging(options.staging)
            .with_existing_files(options.existing_files)
            .with_mark_propagation(options.mark_propagation)
            .with_decode_reuse(reuse);
        extract_kept(
            &archive,
            kept,
            output_dir,
            &config,
            &extraction,
            progress,
            &credentials,
        )
    }
}

/// Extracts a listed archive from what the list pass kept. When that does not
/// serve `config`, or a TAR has no spool, the archive is decoded again from the
/// handle the list pass opened.
///
/// The config the archive was listed for is always served: the list pass runs
/// under the same decoder limits, ZIP consistency policy and allowances, and
/// the four flags it resets (symlinks, hardlinks, world-writable, preserved
/// permissions) are not inputs of the kept state
/// (`tests/listed_differential.rs`).
fn extract_kept(
    archive: &Path,
    kept: Kept,
    output_dir: &Path,
    config: &SecurityConfig,
    options: &ExtractionOptions,
    progress: &mut dyn ProgressCallback,
    credentials: &Credentials,
) -> Result<ExtractionReport> {
    match kept {
        Kept::Zip(zip, mut source) => {
            let zip = if let Some(zip) = (*zip).rebind(config) {
                zip
            } else {
                source.rewind()?;
                ZipArchive::for_extraction(
                    source.clone(),
                    config,
                    options.decode_reuse,
                    credentials.clone(),
                )?
            };
            extract_reopened(zip, &source, archive, output_dir, config, options, progress)
        }
        Kept::SevenZ(sevenz, source) => {
            let sevenz = (*sevenz).rebind(config, credentials)?;
            extract_reopened(
                sevenz, &source, archive, output_dir, config, options, progress,
            )
        }
        Kept::Tar {
            mut source,
            codec,
            spool,
        } => {
            let spool = spool.and_then(|spool| spool.into_replay(config));
            if spool.is_none() {
                source.rewind()?;
            }
            extract_staged(
                output_dir,
                options,
                &config.selection,
                Some(archive),
                progress,
                |dir, options, progress| {
                    MarkScope::open(options.mark_propagation, source.file()).around(|mark| {
                        let dir = dir.with_mark(mark);
                        match spool {
                            Some(spool) => replay_spool(spool, dir, config, options, progress),
                            None => {
                                decode_again(source.clone(), codec, dir, config, options, progress)
                            }
                        }
                    })
                },
            )
        }
    }
}

/// Decodes the TAR `source` and extracts it.
fn decode_again(
    source: SourceFile,
    codec: Option<CompressionCodec>,
    dir: OutputRoot<'_>,
    config: &SecurityConfig,
    options: &ExtractionOptions,
    progress: &mut dyn ProgressCallback,
) -> Result<ExtractionReport> {
    let decoded = decode_tar_stream(source, codec, DecoderLimits::of(config))?;
    let tap = decoded.source();
    extract_tar_stream(
        decoded.stream,
        tap,
        TarTrailer::for_codec(codec),
        dir,
        config,
        options,
        progress,
    )
}

/// Extracts `format`, the archive the list pass kept open, reading the
/// download mark from the handle `source` it was opened on.
fn extract_reopened(
    format: impl ArchiveFormat,
    source: &SourceFile,
    archive: &Path,
    output_dir: &Path,
    config: &SecurityConfig,
    options: &ExtractionOptions,
    progress: &mut dyn ProgressCallback,
) -> Result<ExtractionReport> {
    extract_staged(
        output_dir,
        options,
        &config.selection,
        Some(archive),
        progress,
        |dir, options, progress| {
            MarkScope::open(options.mark_propagation, source.file())
                .around(|mark| format.extract(dir.with_mark(mark), options, progress))
        },
    )
}

/// Extracts the decoded TAR stream `spool`, reporting a fault of the spool as
/// the I/O error it raised rather than as a corrupt archive.
fn replay_spool<R: Read>(
    spool: R,
    dir: OutputRoot<'_>,
    config: &SecurityConfig,
    options: &ExtractionOptions,
    progress: &mut dyn ProgressCallback,
) -> Result<ExtractionReport> {
    let tap = SourceTap::default();
    let stream = BufReader::with_capacity(SPOOL_BUFFER, SourceRead::new(spool, tap.clone()));
    extract_tar_stream(
        stream,
        TapSource::Replay(tap),
        TarTrailer::DrainToDecoderEof,
        dir,
        config,
        options,
        progress,
    )
}

/// The extraction a list pass precedes, beside its security config.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ListedRun<'a> {
    pub(crate) options: ListOptions,
    /// Where it writes in place; `None` when it is staged or not yet decided.
    pub(crate) destination: Option<&'a Path>,
}

impl ListedArchive {
    /// Lists `archive` for an extraction under `extraction`.
    ///
    /// The list pass runs under the same policy with the write-time flags
    /// reset, as that is all a listing needs and it must never admit more than
    /// the extraction would. The extraction later runs under `extraction`.
    pub(crate) fn list(
        archive: &Path,
        extraction: &SecurityConfig,
        run: ListedRun<'_>,
        reuse: DecodeReuse,
        progress: Option<&mut dyn ProgressCallback>,
        credentials: Credentials,
    ) -> Result<Self> {
        Self::list_within(
            archive,
            extraction,
            run,
            reuse,
            REPLAY_LIMIT,
            progress,
            credentials,
        )
    }

    /// [`list`](Self::list) with a replay limit other than [`REPLAY_LIMIT`].
    fn list_within(
        archive: &Path,
        extraction: &SecurityConfig,
        run: ListedRun<'_>,
        reuse: DecodeReuse,
        limit: u64,
        progress: Option<&mut dyn ProgressCallback>,
        credentials: Credentials,
    ) -> Result<Self> {
        let mut listed = list_with_limit(
            archive,
            &extraction.for_listing(),
            run,
            limit,
            reuse,
            progress,
            credentials,
        )?;
        listed.config = Box::new(extraction.clone());
        Ok(listed)
    }
}

fn list_with_limit(
    archive: &Path,
    config: &SecurityConfig,
    run: ListedRun<'_>,
    limit: u64,
    reuse: DecodeReuse,
    progress: Option<&mut dyn ProgressCallback>,
    credentials: Credentials,
) -> Result<ListedArchive> {
    let format = detect_format(archive)?;
    let mut pass = ListPass::strict_with(run.options.stored_targets)
        .with_credentials(credentials.clone())
        .before_extraction(run.options.existing_files, run.destination);
    if let Some(progress) = progress {
        pass = pass.with_progress(progress);
    }
    let (manifest, kept) = match format.family() {
        FormatFamily::Tar(codec) => {
            let spools = codec.is_some_and(|codec| replays(codec) && fits(archive, codec, limit));
            let file = SourceFile::open(archive)?;
            let decoded = decode_tar_stream(file.clone(), codec, DecoderLimits::of(config))?;
            let source = decoded.source();
            let (manifest, spool) = if spools {
                let mut tee = SpoolTee::new(decoded.stream, limit, config.max_decoder_memory.get());
                let manifest = list_tar_stream(&mut tee, source, codec, format, config, &mut pass)?;
                (manifest, tee.finish_spool(config))
            } else {
                let manifest =
                    list_tar_stream(decoded.stream, source, codec, format, config, &mut pass)?;
                (manifest, None)
            };
            let kept = Kept::Tar {
                source: file,
                codec,
                spool,
            };
            (manifest, kept)
        }
        FormatFamily::Seekable(SeekableFormat::Zip) => {
            let file = SourceFile::open(archive)?;
            let mut zip =
                ZipArchive::for_extraction(file.clone(), config, reuse, credentials.clone())?;
            let manifest = zip.list_with(config, &mut pass)?;
            (manifest, Kept::Zip(Box::new(zip), file))
        }
        FormatFamily::Seekable(SeekableFormat::SevenZ) => {
            let file = SourceFile::open(archive)?;
            let mut sevenz = SevenZArchive::open(file.clone(), config, &credentials)?;
            let manifest = sevenz.list_with(config, &mut pass)?;
            (manifest, Kept::SevenZ(Box::new(sevenz), file))
        }
    };
    Ok(ListedArchive {
        manifest,
        archive: archive.to_path_buf(),
        kept,
        config: Box::new(config.clone()),
        reuse,
        credentials,
        existing_files: run.options.existing_files,
    })
}

/// Whether the decoded stream can fit the limit, judged from the file alone;
/// a larger one would pay for a spool that is then thrown away. Only a hint:
/// a wrong guess costs the optimisation or a wasted spool, never correctness.
///
/// A gzip trailer that cannot describe the file (a decoded size under half the
/// compressed length, as a tiny last member after a large one gives) says
/// nothing about the whole stream and counts as too large. A missing trailer is
/// not a reason to skip the spool.
fn fits(archive: &Path, codec: CompressionCodec, limit: u64) -> bool {
    let Ok(compressed_len) = std::fs::metadata(archive).map(|m| m.len()) else {
        return false;
    };
    compressed_len <= limit
        && (codec != CompressionCodec::Gzip
            || gzip_decoded_size(archive)
                .is_none_or(|size| size.saturating_mul(2) >= compressed_len && size <= limit))
}

/// The decoded size a gzip file declares in its trailer (modulo 2^32, and of
/// its last member only).
fn gzip_decoded_size(archive: &Path) -> Option<u64> {
    let mut file = File::open(archive).ok()?;
    file.seek(SeekFrom::End(-4)).ok()?;
    let mut isize = [0; 4];
    file.read_exact(&mut isize).ok()?;
    Some(u64::from(le::le32::<0, 4>(&isize)))
}

/// Where the decoder stands, as seen by a [`SpoolTee`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decoding {
    Reading,
    Finished,
    Failed,
}

/// A reader that copies what its inner decoder yields into a spool.
///
/// Any decoder error latches [`Decoding::Failed`] for good, and a spool that
/// ran over the limit or failed a write is dropped; neither disturbs the
/// bytes handed to the reader's consumer.
struct SpoolTee<R> {
    inner: R,
    spool: Option<BufWriter<File>>,
    written: u64,
    limit: u64,
    decoding: Decoding,
}

impl<R: Read> SpoolTee<R> {
    /// A tee into a new spool holding at most `limit` bytes, and at most
    /// `ram_limit` where the spool lives in memory.
    fn new(inner: R, limit: u64, ram_limit: u64) -> Self {
        Self::over(inner, crate::formats::spool::open_spool(), limit, ram_limit)
    }

    /// A tee into `spool`, or into none: without a temporary file the only
    /// loss is the optimisation.
    fn over(inner: R, spool: Option<TempSpool>, limit: u64, ram_limit: u64) -> Self {
        let limit = spool
            .as_ref()
            .map_or(limit, |spool| spool.backing().capacity(limit, ram_limit));
        Self {
            inner,
            spool: spool.map(|spool| BufWriter::with_capacity(SPOOL_BUFFER, spool.into_file())),
            written: 0,
            limit,
            decoding: Decoding::Reading,
        }
    }

    fn spool_chunk(&mut self, chunk: &[u8]) {
        let Some(spool) = self.spool.as_mut() else {
            return;
        };
        self.written = self.written.saturating_add(chunk.len() as u64);
        if self.written > self.limit || spool.write_all(chunk).is_err() {
            self.spool = None;
        }
    }

    /// Reads the decoder to its end, stopping at the first error, the first
    /// spool failure or the limit.
    fn drain(&mut self) {
        let mut chunk = vec![0; SPOOL_BUFFER];
        while self.spool.is_some() && self.decoding == Decoding::Reading {
            if self.read(&mut chunk).is_err() {
                break;
            }
        }
    }

    /// Drains the decoder and returns the spool, rewound, if it holds the
    /// complete decoder output.
    fn finish_spool(mut self, config: &SecurityConfig) -> Option<Spool> {
        self.drain();
        if self.decoding != Decoding::Finished {
            return None;
        }
        let mut file = self.spool?.into_inner().ok()?;
        file.rewind().ok()?;
        Some(Spool {
            file,
            decoded_with: DecoderLimits::of(config),
        })
    }
}

impl<R: Read> Read for SpoolTee<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.inner.read(buf) {
            Ok(0) => {
                if self.decoding == Decoding::Reading {
                    self.decoding = Decoding::Finished;
                }
                Ok(0)
            }
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else {
                    self.decoding = Decoding::Failed;
                    self.spool = None;
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                };
                self.spool_chunk(chunk);
                Ok(n)
            }
            Err(e) => {
                self.decoding = Decoding::Failed;
                self.spool = None;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::ErrorCode;
    use crate::ExtractRequest;
    use crate::NoopProgress;
    use crate::formats::spool::SpoolBacking;
    use crate::test_utils::OverReporting;
    use crate::test_utils::create_test_tar;
    use tempfile::TempDir;

    const CONTENT: &[u8] = b"hello replay";

    fn encoded(codec: CompressionCodec, tar: &[u8]) -> Vec<u8> {
        let mut encoder = codec
            .encoder(Vec::new(), crate::creation::CompressionLevel::default())
            .unwrap();
        encoder.write_all(tar).unwrap();
        encoder.finish().unwrap()
    }

    fn write_archive(dir: &TempDir, codec: CompressionCodec, bytes: &[u8]) -> PathBuf {
        let path = dir.path().join(format!("a.{}", codec.extension()));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn small_tar() -> Vec<u8> {
        create_test_tar(vec![("a.txt", CONTENT)])
    }

    fn list_under(archive: &Path, config: &SecurityConfig, limit: u64) -> Result<ListedArchive> {
        ListedArchive::list_within(
            archive,
            config,
            ListedRun::default(),
            DecodeReuse::default(),
            limit,
            None,
            Credentials::NONE,
        )
    }

    fn list(archive: &Path, limit: u64) -> ListedArchive {
        list_under(archive, &SecurityConfig::default(), limit).unwrap()
    }

    fn extract_into(listed: ListedArchive, dir: &TempDir) -> Result<()> {
        let out = dir.path().join("out");
        listed
            .extract(&out, &ListedExtractOptions::default(), &mut NoopProgress)
            .map(drop)
    }

    #[test]
    fn replays_the_decoded_stream_without_the_archive() {
        for codec in [
            CompressionCodec::Gzip,
            CompressionCodec::Bzip2,
            CompressionCodec::Xz,
        ] {
            let dir = TempDir::new().unwrap();
            let archive = write_archive(&dir, codec, &encoded(codec, &small_tar()));
            let listed = list(&archive, REPLAY_LIMIT);
            assert!(listed.has_spool(), "{codec:?}");
            std::fs::remove_file(&archive).unwrap();

            extract_into(listed, &dir).unwrap();

            let extracted = std::fs::read(dir.path().join("out/a.txt")).unwrap();
            assert_eq!(extracted, CONTENT, "{codec:?}");
        }
    }

    /// A listed archive moved to a config its kept state does not serve must
    /// decode the held handle again, in every build profile: rewriting that
    /// file shows it is read, and a file renamed onto the path is not.
    fn assert_decodes_the_listed_handle_again(
        archive: &Path,
        listed_for: &SecurityConfig,
        then: &SecurityConfig,
        rewritten: &[u8],
        rewritten_content: &[u8],
    ) {
        let original = std::fs::read(archive).unwrap();
        let listed = || {
            let mut listed = list_under(archive, listed_for, REPLAY_LIMIT).unwrap();
            listed.config = Box::new(then.clone());
            listed
        };
        let extracted = |listed| {
            let dir = TempDir::new().unwrap();
            extract_into(listed, &dir).unwrap();
            std::fs::read(dir.path().join("out/a.txt")).unwrap()
        };

        let kept = listed();
        std::fs::write(archive, rewritten).unwrap();
        assert_eq!(extracted(kept), rewritten_content);

        std::fs::write(archive, original).unwrap();
        let kept = listed();
        std::fs::rename(archive, archive.with_added_extension("moved")).unwrap();
        std::fs::write(archive, rewritten).unwrap();
        assert_eq!(extracted(kept), CONTENT);
    }

    #[test]
    fn an_unserved_tar_spool_is_decoded_from_the_listed_handle() {
        let dir = TempDir::new().unwrap();
        let codec = CompressionCodec::Xz;
        let archive = write_archive(&dir, codec, &encoded(codec, &small_tar()));
        let listed_for = SecurityConfig::default();
        let then = listed_for.clone().with_max_decoder_memory(
            std::num::NonZeroU64::new(listed_for.max_decoder_memory.get() / 2).unwrap(),
        );
        let other = encoded(codec, &create_test_tar(vec![("a.txt", b"other")]));

        assert_decodes_the_listed_handle_again(&archive, &listed_for, &then, &other, b"other");
    }

    fn zip_of(content: &[u8]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        zip.start_file("a.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(content).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn an_unserved_zip_is_parsed_from_the_listed_handle() {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.zip");
        std::fs::write(&archive, zip_of(CONTENT)).unwrap();
        let listed_for =
            SecurityConfig::default().with_zip_consistency(crate::ZipConsistencyPolicy::Ignore);

        assert_decodes_the_listed_handle_again(
            &archive,
            &listed_for,
            &SecurityConfig::default(),
            &zip_of(b"other"),
            b"other",
        );
    }

    #[test]
    fn a_tar_without_a_spool_is_decoded_from_the_listed_handle() {
        let dir = TempDir::new().unwrap();
        let plain = dir.path().join("a.tar");
        std::fs::write(&plain, small_tar()).unwrap();
        let zst = write_archive(
            &dir,
            CompressionCodec::Zstd,
            &encoded(CompressionCodec::Zstd, &small_tar()),
        );

        for archive in [plain, zst] {
            let listed = list(&archive, REPLAY_LIMIT);
            std::fs::remove_file(&archive).unwrap();
            let out = TempDir::new().unwrap();

            extract_into(listed, &out).unwrap();

            let extracted = std::fs::read(out.path().join("out/a.txt")).unwrap();
            assert_eq!(extracted, CONTENT, "{}", archive.display());
        }
    }

    #[test]
    fn replay_honours_atomic_extraction() {
        let dir = TempDir::new().unwrap();
        let archive = write_archive(
            &dir,
            CompressionCodec::Gzip,
            &encoded(CompressionCodec::Gzip, &small_tar()),
        );
        let listed = list(&archive, REPLAY_LIMIT);
        std::fs::remove_file(&archive).unwrap();
        let out = dir.path().join("out");
        let options = ListedExtractOptions::default().with_staging(Staging::Atomic);

        listed.extract(&out, &options, &mut NoopProgress).unwrap();

        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), CONTENT);
    }

    #[test]
    fn zstd_and_plain_tar_keep_no_spool() {
        let dir = TempDir::new().unwrap();
        let zst = write_archive(
            &dir,
            CompressionCodec::Zstd,
            &encoded(CompressionCodec::Zstd, &small_tar()),
        );
        let plain = dir.path().join("a.tar");
        std::fs::write(&plain, small_tar()).unwrap();

        assert!(!list(&zst, REPLAY_LIMIT).has_spool());
        assert!(!list(&plain, REPLAY_LIMIT).has_spool());
    }

    #[test]
    fn a_decoded_stream_over_the_limit_keeps_no_spool_but_still_extracts() {
        let dir = TempDir::new().unwrap();
        let tar = create_test_tar(vec![("a.txt", &vec![b'z'; 100 * 1024])]);
        let bytes = encoded(CompressionCodec::Bzip2, &tar);
        let archive = write_archive(&dir, CompressionCodec::Bzip2, &bytes);
        let limit = 4096;
        assert!(bytes.len() as u64 <= limit);

        let listed = list(&archive, limit);

        assert!(!listed.has_spool());
        extract_into(listed, &dir).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("out/a.txt")).unwrap().len(),
            100 * 1024
        );
    }

    #[test]
    fn a_gzip_file_declaring_a_decoded_size_over_the_limit_is_not_spooled() {
        let dir = TempDir::new().unwrap();
        let tar = create_test_tar(vec![("a.txt", &vec![b'z'; 100 * 1024])]);
        let bytes = encoded(CompressionCodec::Gzip, &tar);
        let archive = write_archive(&dir, CompressionCodec::Gzip, &bytes);

        assert_eq!(gzip_decoded_size(&archive), Some(tar.len() as u64));
        assert!(!fits(&archive, CompressionCodec::Gzip, 4096));
        assert!(fits(&archive, CompressionCodec::Gzip, REPLAY_LIMIT));
        assert!(fits(&archive, CompressionCodec::Bzip2, 4096));
    }

    #[test]
    fn a_gzip_trailer_of_a_tiny_last_member_does_not_vouch_for_the_stream() {
        let dir = TempDir::new().unwrap();
        // High-entropy content keeps the first member's compressed size near
        // its decoded size, far above twice the tiny member's trailer size.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let noise: Vec<u8> = (0..256 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        let large = encoded(
            CompressionCodec::Gzip,
            &create_test_tar(vec![("big.bin", &noise)]),
        );
        let tiny = encoded(CompressionCodec::Gzip, b"x");
        let archive = write_archive(&dir, CompressionCodec::Gzip, &[large, tiny].concat());

        assert_eq!(gzip_decoded_size(&archive), Some(1));
        assert!(!fits(&archive, CompressionCodec::Gzip, REPLAY_LIMIT));
        assert!(!list(&archive, REPLAY_LIMIT).has_spool());
    }

    #[test]
    fn a_compressed_file_over_the_limit_is_not_spooled() {
        let dir = TempDir::new().unwrap();
        let bytes = encoded(CompressionCodec::Gzip, &small_tar());
        let archive = write_archive(&dir, CompressionCodec::Gzip, &bytes);

        assert!(!list(&archive, bytes.len() as u64 - 1).has_spool());
    }

    #[test]
    fn a_trailer_failure_fails_the_list_pass_like_a_fresh_extraction() {
        let dir = TempDir::new().unwrap();
        let mut bytes = encoded(CompressionCodec::Gzip, &small_tar());
        let crc_at = bytes.len() - 8;
        bytes[crc_at] ^= 0xff;
        let archive = write_archive(&dir, CompressionCodec::Gzip, &bytes);
        let config = SecurityConfig::default();
        let fresh = TempDir::new().unwrap();
        let fresh_result = ExtractRequest::new(&config)
            .with_options(ExtractionOptions::default())
            .with_progress(&mut NoopProgress)
            .extract(&archive, fresh.path().join("out"));

        let listed = list_under(&archive, &config, REPLAY_LIMIT);

        assert!(listed.is_err());
        assert!(fresh_result.is_err());
    }

    #[test]
    fn a_stricter_decoder_memory_refuses_at_the_list_pass() {
        let dir = TempDir::new().unwrap();
        let archive = write_archive(
            &dir,
            CompressionCodec::Xz,
            &encoded(CompressionCodec::Xz, &small_tar()),
        );
        let stricter =
            SecurityConfig::default().with_max_decoder_memory(crate::non_zero!(1024 * 1024));

        assert!(list_under(&archive, &stricter, REPLAY_LIMIT).is_err());
    }

    #[test]
    fn a_smaller_member_allowance_refuses_at_the_list_pass() {
        let dir = TempDir::new().unwrap();
        let tar = small_tar();
        let bytes: Vec<u8> = tar
            .chunks(512)
            .flat_map(|chunk| encoded(CompressionCodec::Gzip, chunk))
            .collect();
        let archive = write_archive(&dir, CompressionCodec::Gzip, &bytes);
        let stricter = SecurityConfig::default()
            .with_compressed_member_allowance(std::num::NonZeroU64::MIN.saturating_add(1));

        let error = list_under(&archive, &stricter, REPLAY_LIMIT).unwrap_err();

        assert_matches!(
            error,
            crate::ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::CompressedMembers { .. }
            }
        );
    }

    #[test]
    fn the_list_pass_enforces_the_extract_configs_quotas() {
        let dir = TempDir::new().unwrap();
        let tar = create_test_tar(vec![("a.txt", b"0123456789"), ("b.txt", b"0123456789")]);
        let archive = write_archive(
            &dir,
            CompressionCodec::Gzip,
            &encoded(CompressionCodec::Gzip, &tar),
        );
        for strict in [
            SecurityConfig::default().with_max_file_count(crate::non_zero!(1)),
            SecurityConfig::default().with_max_file_size(crate::non_zero!(5)),
        ] {
            let error = list_under(&archive, &strict, REPLAY_LIMIT).unwrap_err();

            assert_eq!(error.error_code(), ErrorCode::QuotaExceeded);
        }
    }

    #[test]
    fn the_list_pass_enforces_the_extract_configs_tar_metadata_limit() {
        let dir = TempDir::new().unwrap();
        let long_name = format!("{}/f.txt", crate::test_utils::path_of_len(900));
        let tar = create_test_tar(vec![(long_name.as_str(), b"x")]);
        let archive = write_archive(
            &dir,
            CompressionCodec::Gzip,
            &encoded(CompressionCodec::Gzip, &tar),
        );
        let strict = SecurityConfig::default().with_max_tar_metadata_bytes(crate::non_zero!(512));

        let error = list_under(&archive, &strict, REPLAY_LIMIT).unwrap_err();

        assert_eq!(
            error.relaxable_by(),
            Some(crate::PolicySetting::MaxTarMetadataBytes),
            "{error:?}"
        );
    }

    #[test]
    fn bzip2_and_xz_files_over_the_compressed_limit_are_not_spooled() {
        for codec in [CompressionCodec::Bzip2, CompressionCodec::Xz] {
            let dir = TempDir::new().unwrap();
            let bytes = encoded(codec, &small_tar());
            let archive = write_archive(&dir, codec, &bytes);

            assert!(
                !list(&archive, bytes.len() as u64 - 1).has_spool(),
                "{codec:?}"
            );
            assert!(fits(&archive, codec, bytes.len() as u64), "{codec:?}");
        }
    }

    #[test]
    fn corrupt_payload_fails_the_list_pass() {
        let dir = TempDir::new().unwrap();
        let tar = create_test_tar(vec![("a.txt", &vec![b'q'; 64 * 1024])]);
        let mut bytes = encoded(CompressionCodec::Gzip, &tar);
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        let archive = write_archive(&dir, CompressionCodec::Gzip, &bytes);

        let result = list_under(&archive, &SecurityConfig::default(), REPLAY_LIMIT);

        assert!(result.is_err());
    }

    struct Scripted(Vec<io::Result<&'static [u8]>>);

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            self.0.remove(0).map(|chunk| {
                buf[..chunk.len()].copy_from_slice(chunk);
                chunk.len()
            })
        }
    }

    fn finish_scripted(script: Vec<io::Result<&'static [u8]>>, limit: u64) -> Option<Spool> {
        let mut tee = SpoolTee::new(Scripted(script), limit, u64::MAX);
        let mut sink = [0; 8];
        while tee.read(&mut sink).is_ok_and(|n| n > 0) {}
        tee.finish_spool(&SecurityConfig::default())
    }

    #[test]
    fn a_decoder_reporting_more_than_the_buffer_yields_no_spool() {
        let mut tee = SpoolTee::new(OverReporting, 100, u64::MAX);
        let mut sink = [0; 8];

        let error = tee.read(&mut sink).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(tee.finish_spool(&SecurityConfig::default()).is_none());
    }

    const EIO: i32 = 5;

    /// Serves `inner` until `remaining` bytes were read, then fails every read.
    struct FailAfter {
        inner: io::Cursor<Vec<u8>>,
        remaining: usize,
    }

    impl Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::from_raw_os_error(EIO));
            }
            let want = buf.len().min(self.remaining);
            let n = self.inner.read(&mut buf[..want])?;
            self.remaining -= n;
            Ok(n)
        }
    }

    fn replay_failing_after(bytes: &[u8], budget: usize) -> Result<ExtractionReport> {
        let dir = TempDir::new().unwrap();
        let spool = FailAfter {
            inner: io::Cursor::new(bytes.to_vec()),
            remaining: budget,
        };
        let config = SecurityConfig::default();
        replay_spool(
            spool,
            dir.path().into(),
            &config,
            &ExtractionOptions::default(),
            &mut NoopProgress,
        )
    }

    fn io_root(error: &crate::ArchiveError) -> &crate::ArchiveError {
        match error {
            crate::ArchiveError::PartialExtraction(partial) => io_root(partial.cause()),
            other => other,
        }
    }

    #[test]
    fn a_spool_read_fault_is_io_with_its_errno_at_every_position() {
        let tar = create_test_tar(vec![
            ("a.txt", &[1u8; 3000][..]),
            ("dir/b.bin", &[2u8; 5000][..]),
            ("c.txt", CONTENT),
        ]);

        for budget in (0..tar.len()).step_by(11) {
            let error = replay_failing_after(&tar, budget).unwrap_err();
            assert_matches!(
                io_root(&error),
                crate::ArchiveError::Io(e) if e.raw_os_error() == Some(EIO),
                "budget {budget}: {error:?}"
            );
        }
        replay_failing_after(&tar, tar.len() + 1).unwrap();
    }

    #[test]
    fn tee_spools_a_clean_stream_and_rewinds_it() {
        let spool = finish_scripted(vec![Ok(b"abc"), Ok(b"def")], 100).unwrap();

        let mut copy = Vec::new();
        let mut file = spool.file;
        file.read_to_end(&mut copy).unwrap();
        assert_eq!(copy, b"abcdef");
    }

    #[test]
    fn tee_latches_a_decoder_error_even_when_the_decoder_then_reports_the_end() {
        let script = vec![Ok(&b"abc"[..]), Err(io::Error::other("bad")), Ok(&b""[..])];

        assert!(finish_scripted(script, 100).is_none());
    }

    #[test]
    fn a_spool_in_memory_is_held_to_the_ram_limit_and_one_on_disk_is_not() {
        let script = || vec![Ok(&b"abcd"[..]), Ok(&b"efgh"[..])];
        let finish = |backing| {
            let spool = TempSpool::with_backing(backing);
            let mut tee = SpoolTee::over(Scripted(script()), spool, 100, 7);
            let mut sink = [0; 8];
            while tee.read(&mut sink).is_ok_and(|n| n > 0) {}
            tee.finish_spool(&SecurityConfig::default())
        };

        assert!(finish(SpoolBacking::Ram).is_none());
        assert!(finish(SpoolBacking::Disk).is_some());
    }

    #[test]
    fn tee_drops_the_spool_at_the_limit() {
        assert!(finish_scripted(vec![Ok(b"abcd"), Ok(b"efgh")], 7).is_none());
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn listing_then_extracting_an_encrypted_header_7z_derives_its_key_once() {
        const HEADER_7ZZ: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/encryption/header-7zz.7z"
        ));
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("header-7zz.7z");
        std::fs::write(&archive, HEADER_7ZZ).unwrap();
        let config = SecurityConfig::default();
        let password = Some(Arc::new(
            crate::Password::new(b"correct-horse".to_vec()).unwrap(),
        ));
        let derived = || crate::encryption::kdf::DERIVATIONS.with(std::cell::Cell::get);
        let before = derived();

        let listed = crate::ListRequest::new(&config)
            .with_password(password)
            .for_extraction(&archive, DecodeReuse::default())
            .unwrap();
        let Kept::SevenZ(..) = &listed.kept else {
            panic!("listing an encrypted-header 7z must keep the opened archive");
        };
        extract_into(listed, &dir).unwrap();

        assert_eq!(derived() - before, 1);
        assert_eq!(
            std::fs::read(dir.path().join("out/hello.txt")).unwrap(),
            b"hello encrypted\n"
        );
    }
}
