//! Where a TAR or ZIP handler's validated entries go.
//!
//! The handler loops own every per-format gate (metadata budget, entry-type
//! refusal, encrypted entries, declared sizes, extension filter, two-pass
//! hardlinks). Only validation and the final write go through an
//! [`ExtractTarget`], so the host filesystem ([`HostTarget`]) and an
//! `EntrySink` run the same gates.

use std::borrow::Cow;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;

use super::zip_reuse::Retained;

use crate::ArchiveError;
use crate::ExtractionReport;
use crate::Malformation;
use crate::ProgressCallback;
use crate::Result;
use crate::SecurityConfig;
use crate::SinkOptions;
use crate::SkipKind;
use crate::copy::CopyBuffer;
use crate::formats::occupant::OccupantAction;
use crate::formats::occupant::OccupantPolicy;
use crate::formats::occupant::OccupiedSite;
use crate::formats::occupant::refuse_hardlink_replace;
use crate::formats::pinned_dir::EntryStatus;
use crate::mark::MarkRun;
use crate::security::RawMode;
use crate::security::admitted::EntrySize;
use crate::security::admitted::PendingFile;
use crate::security::admitted::ValidatedFile;
use crate::security::admitted::ValidatedHardlink;
use crate::security::context::ValidationContext;
use crate::security::fs_view::FsView;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::PinnedHostFs;
use crate::security::hardlink::HardlinkPlan;
use crate::security::hardlink::HardlinkTarget;
use crate::security::hardlink::hardlink_target_missing;
use crate::security::permissions::CreateMode;
use crate::security::permissions::sanitize_permissions;
use crate::security::quota::EntryCount;
use crate::security::validator::Gated;
use crate::security::validator::LinkTargetSource;
use crate::security::validator::ValidatorCore;
use crate::selection::Collisions;
use crate::selection::DiskLinks;
use crate::selection::EntryShape;
use crate::selection::OpenedKind;
use crate::selection::ambiguous_target;
use crate::types::SafePath;
use crate::types::SafeSymlink;
use crate::types::safe_path::ParentCheck;
#[cfg(not(any(unix, target_os = "wasi")))]
use crate::types::safe_path::Resolved;
use crate::types::safe_path::Unvetted;
#[cfg(any(unix, target_os = "wasi"))]
use crate::types::safe_path::Walked;

use super::collision_marks::LinkSource;
use super::collision_marks::Trail;
use super::common;
use super::dir_walker::DirWalker;
use super::file_identity::FileIdentity;
use super::file_identity::IdentityCheck;
use super::output_root::OutputRoot;
use super::pinned_dir::Leaf;
use super::pinned_dir::PinnedRoot;
use super::pinned_dir::TempFileGuard;
use super::pinned_dir::VettedDir;
use super::source_fault::ReadFaults;
use super::tar::sparse_expand::SparseExpand;
use super::tar::sparse_expand::WRITES_SPARSE;

/// The per-run counters a target updates while it writes.
pub(crate) struct Tally<'a> {
    pub(crate) report: &'a mut ExtractionReport,
    pub(crate) options: SinkOptions,
    pub(crate) progress: &'a mut dyn ProgressCallback,
}

impl Tally<'_> {
    /// Counts one entry skipped as a pre-existing duplicate.
    ///
    /// A target that skips a file at admission returns the token as
    /// [`Admission::Skipped`]; other skip sites count through this method
    /// without one.
    ///
    /// # Errors
    ///
    /// Returns an error when the skipped-files counter would overflow.
    pub(crate) fn record_duplicate_skip(&mut self, path: &Path) -> Result<SkipRecorded> {
        common::record_duplicate_skip(self.report, path)?;
        Ok(SkipRecorded(()))
    }

    /// Counts one entry the gate left out, for `kind`.
    ///
    /// # Errors
    ///
    /// Returns an error when the skipped-files counter would overflow.
    pub(crate) fn record_skip(&mut self, kind: SkipKind, path: &Path) -> Result<SkipRecorded> {
        common::record_skip(self.report, kind, path)?;
        Ok(SkipRecorded(()))
    }

    /// Turns the gate's decision into an admission, counting a skip.
    ///
    /// # Errors
    ///
    /// Returns an error when the skipped-files counter would overflow.
    pub(crate) fn admission<A>(&mut self, gated: Gated<A>, path: &Path) -> Result<Admission<A>> {
        match gated {
            Gated::Admit(admitted) => Ok(Admission::Admit(admitted)),
            Gated::Skip(kind) => self.record_skip(kind, path).map(Admission::Skipped),
        }
    }

    /// Counts one written file of `written` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when a counter would overflow.
    pub(crate) fn record_file(&mut self, written: u64) -> Result<()> {
        common::record_file_written(self.report, self.progress, written)
    }
}

/// What [`Tally`]'s `record_*_skip` methods return once a file is counted as
/// skipped, so a target that skips in `validate_file` has to count it.
#[derive(Debug)]
pub(crate) struct SkipRecorded(());

/// A file entry as a target is asked to admit it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FileRequest<'p> {
    pub(crate) path: &'p Path,
    pub(crate) size: EntrySize,
    pub(crate) mode: Option<RawMode>,
}

/// A target's decision on a requested entry.
#[derive(Debug)]
pub(crate) enum Admission<A> {
    /// The entry is admitted and is to be written with `A`.
    Admit(A),
    /// The entry was skipped (a duplicate, a disallowed extension, or left out
    /// by the selection) and counted.
    Skipped(SkipRecorded),
}

impl<A> Admission<A> {
    /// The admitted value; panics when the entry was skipped.
    #[cfg(all(test, unix))]
    pub(crate) fn into_admitted(self) -> A {
        match self {
            Self::Admit(admitted) => admitted,
            Self::Skipped(_) => panic!("the entry was skipped"),
        }
    }
}

/// Runs `f` with a throwaway tally, for tests that drive a target directly.
#[cfg(all(test, unix))]
pub(crate) fn with_tally<R>(f: impl FnOnce(&mut Tally<'_>) -> R) -> R {
    let mut report = ExtractionReport::new();
    let mut progress = crate::NoopProgress;
    let mut tally = Tally {
        report: &mut report,
        options: SinkOptions::default(),
        progress: &mut progress,
    };
    f(&mut tally)
}

/// How a [`HostTarget`] has the parent directory of every path it validates
/// vetted: by the directory walker at write time where the root is pinned.
#[cfg(any(unix, target_os = "wasi"))]
pub(crate) type HostParent = Walked;
/// How a [`HostTarget`] has the parent directory of every path it validates
/// vetted: by the validator, where no pinned root exists.
#[cfg(not(any(unix, target_os = "wasi")))]
pub(crate) type HostParent = Resolved;

/// The validation and write half of an extraction.
pub(crate) trait ExtractTarget {
    /// How the parent directory of every path this target validates is vetted,
    /// which decides how the target may write it.
    type Parent: ParentCheck;

    /// What a target needs to write a file it admitted.
    type AdmittedFile;

    /// Validates a regular file's path, then skips it when the selection leaves
    /// it out, its extension is disallowed or it duplicates an existing path,
    /// or else reserves its size against the quota.
    fn validate_file(
        &mut self,
        request: FileRequest<'_>,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<Self::AdmittedFile>>;

    /// Validates a directory entry, or skips it when the selection leaves it
    /// out.
    fn validate_directory(
        &mut self,
        path: &Path,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SafePath<Self::Parent>>>;

    /// Validates a symlink entry and its target, or skips it when the
    /// selection leaves it out.
    fn validate_symlink<'t>(
        &mut self,
        path: &Path,
        target: impl LinkTargetSource<'t>,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SafeSymlink<Self::Parent>>>;

    /// Validates a hardlink entry for the second pass, or skips it when the
    /// selection leaves it out.
    fn validate_hardlink(
        &mut self,
        path: &Path,
        target: &Path,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<ValidatedHardlink<Self::Parent>>>;

    /// Creates a validated directory.
    fn directory(&mut self, path: &SafePath<Self::Parent>, tally: &mut Tally<'_>) -> Result<()>;

    /// Streams an admitted file from `reader`, capped at the size its quota
    /// permit reserved.
    fn file<R: Read>(
        &mut self,
        reader: &mut R,
        faults: ReadFaults<'_>,
        admitted: Self::AdmittedFile,
        tally: &mut Tally<'_>,
    ) -> Result<()>;

    /// Streams an admitted sparse TAR entry, whose map the header check
    /// accepted. The default reads it dense, every hole as zeros through
    /// [`Self::file`]; a target that can leave the holes unwritten overrides
    /// it.
    fn file_sparse<R: Read>(
        &mut self,
        expand: SparseExpand<'_, R>,
        faults: ReadFaults<'_>,
        admitted: Self::AdmittedFile,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        self.file(expand.into_dense(), faults, admitted, tally)
    }

    /// Writes an admitted file from output the ZIP census kept, which was
    /// checked against the entry's length and CRC-32. The default streams it
    /// through [`Self::file`]; a target that can take the buffer as it is
    /// overrides it.
    fn file_retained(
        &mut self,
        retained: Retained<'_>,
        faults: ReadFaults<'_>,
        admitted: Self::AdmittedFile,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        match retained {
            Retained::Bytes(bytes) => self.file(&mut bytes.as_slice(), faults, admitted, tally),
            Retained::Spooled(mut reader) => self.file(&mut reader, faults, admitted, tally),
        }
    }

    /// Creates a validated symlink.
    fn symlink(&mut self, symlink: &SafeSymlink<Self::Parent>, tally: &mut Tally<'_>)
    -> Result<()>;

    /// Settles what only the whole scan decides: the selection's include
    /// patterns that matched no entry. Called once, after the last entry and
    /// before the hardlink pass.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::UnmatchedInclude`] naming every such pattern.
    fn finish_scan(&mut self) -> Result<()>;

    /// Materializes a hardlink in the second pass, once every target exists.
    fn hardlink(
        &mut self,
        link: &Unvetted<'static, Self::Parent>,
        target: &HardlinkPlan,
        counted: EntryCount,
        tally: &mut Tally<'_>,
    ) -> Result<()>;
}

/// What a target made of an entry it was asked to route by name alone.
#[derive(Debug)]
pub(crate) enum Sealed {
    /// The selection leaves the entry out; it is counted as skipped.
    Skipped(SkipRecorded),
    /// The selection keeps the entry, which the caller must now read.
    Selected,
}

/// A target that decides an entry from its name and kind alone, for an entry
/// whose payload the run must not read (an encrypted ZIP entry the selection
/// skips).
pub(crate) trait SealedRoute: ExtractTarget {
    /// Validates the path of an entry of `shape` and applies the selection,
    /// with the same checks, counts and include-hit records as the validators
    /// of [`ExtractTarget`], without looking at the payload.
    ///
    /// # Errors
    ///
    /// The validation error of the path, or the file-count refusal.
    fn route_sealed(
        &mut self,
        path: &Path,
        shape: EntryShape,
        tally: &mut Tally<'_>,
    ) -> Result<Sealed>;
}

impl Sealed {
    /// Counts a skip, or reports the entry as selected, for the gate's
    /// decision about an entry's path.
    pub(crate) fn of<A>(gated: Gated<A>, path: &Path, tally: &mut Tally<'_>) -> Result<Self> {
        Ok(match tally.admission(gated, path)? {
            Admission::Skipped(skipped) => Self::Skipped(skipped),
            Admission::Admit(_) => Self::Selected,
        })
    }
}

/// A validation context whose parent probe the directory walker takes over
/// where the root is pinned: every path validated with it is written through
/// `DirWalker` on `root`, which vets each parent at write time.
///
/// Takes the core and root as separate borrows, so a caller can validate
/// through `&mut` core while the context holds the root.
#[cfg(any(unix, target_os = "wasi"))]
pub(super) fn host_context<'r, V: FsView>(
    core: &ValidatorCore<'_>,
    root: &'r PinnedRoot,
) -> ValidationContext<'r, V, HostParent> {
    core.context::<V>().with_walker(root.backs_parent_probe())
}

/// A validation context for a target without a pinned root: the validator
/// resolves each parent itself.
#[cfg(not(any(unix, target_os = "wasi")))]
pub(super) fn host_context<'r, V: FsView>(
    core: &ValidatorCore<'_>,
    _root: &'r PinnedRoot,
) -> ValidationContext<'r, V, HostParent> {
    core.context::<V>().deferring_leaf_symlink()
}

/// Extraction onto the real filesystem.
pub(crate) struct HostTarget<'a> {
    root: PinnedRoot,
    dirs: DirWalker<'a>,
    copy_buffer: CopyBuffer,
    core: ValidatorCore<'a>,
    config: &'a SecurityConfig,
}

impl<'a> HostTarget<'a> {
    /// Creates the output directory if needed and a target writing into it.
    pub(crate) fn create<'o>(
        output: impl Into<OutputRoot<'o>>,
        config: &'a SecurityConfig,
    ) -> Result<Self> {
        let root = PinnedRoot::open_output(output.into())?;
        if Collisions::of(config.allowed.hardlinks, &config.selection) == Collisions::Tracked {
            root.created().track_collisions();
        }
        #[cfg(unix)]
        if config.allowed.hardlinks.is_allowed() {
            root.created().kept.enable();
        }
        let core = ValidatorCore::new(config).judging_targets_on(root.dest().as_path());
        Ok(Self {
            root,
            dirs: DirWalker::new(config),
            copy_buffer: CopyBuffer::new(),
            core,
            config,
        })
    }

    pub(super) const fn root(&self) -> &PinnedRoot {
        &self.root
    }

    /// The copy buffer together with the mark the run writes, borrowed
    /// together because a write needs both at once.
    pub(super) fn copy_buffer_and_marking(&mut self) -> (&mut CopyBuffer, Option<&MarkRun>) {
        (&mut self.copy_buffer, self.root.marking())
    }

    pub(super) const fn dirs(&self) -> DirWalker<'a> {
        self.dirs
    }

    /// Validates a file's path and applies the selection and the extension
    /// allowlist, leaving quota to the caller.
    pub(super) fn screen_file(
        &mut self,
        request: FileRequest<'_>,
    ) -> Result<Gated<PendingFile<HostParent>>> {
        let ctx = host_context(&self.core, &self.root);
        self.core.screen_file_path_in(
            request.path,
            request.size,
            request.mode,
            self.root.dest(),
            &PinnedHostFs::new(&self.root, self.dirs),
            &ctx,
        )
    }

    /// Charges a screened file skipped as a duplicate to the file count.
    pub(super) fn charge_skipped(&mut self) -> Result<()> {
        self.core.charge_skipped()
    }

    /// Reserves the quota of a screened file.
    pub(super) fn admit_file(
        &mut self,
        pending: PendingFile<HostParent>,
    ) -> Result<ValidatedFile<HostParent>> {
        self.core.admit_file(pending)
    }
}

impl SealedRoute for HostTarget<'_> {
    fn route_sealed(
        &mut self,
        path: &Path,
        shape: EntryShape,
        tally: &mut Tally<'_>,
    ) -> Result<Sealed> {
        let ctx = host_context(&self.core, &self.root);
        let gated = self.core.route_entry_in(
            path,
            shape,
            self.root.dest(),
            &PinnedHostFs::new(&self.root, self.dirs),
            &ctx,
        )?;
        Sealed::of(gated, path, tally)
    }
}

impl ExtractTarget for HostTarget<'_> {
    type AdmittedFile = ValidatedFile<HostParent>;
    type Parent = HostParent;

    fn validate_file(
        &mut self,
        request: FileRequest<'_>,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<ValidatedFile<HostParent>>> {
        match tally.admission(self.screen_file(request)?, request.path)? {
            Admission::Admit(pending) => self.admit_file(pending).map(Admission::Admit),
            Admission::Skipped(skipped) => Ok(Admission::Skipped(skipped)),
        }
    }

    fn validate_directory(
        &mut self,
        path: &Path,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SafePath<HostParent>>> {
        let ctx = host_context(&self.core, &self.root);
        let gated = self.core.validate_directory_in(
            path,
            size,
            self.root.dest(),
            &PinnedHostFs::new(&self.root, self.dirs),
            &ctx,
        )?;
        tally.admission(gated, path)
    }

    fn validate_symlink<'t>(
        &mut self,
        path: &Path,
        target: impl LinkTargetSource<'t>,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SafeSymlink<HostParent>>> {
        let ctx = host_context(&self.core, &self.root);
        let gated = self.core.validate_symlink_in(
            path,
            target,
            size,
            self.root.dest(),
            &PinnedHostFs::new(&self.root, self.dirs),
            &ctx,
        )?;
        tally.admission(gated.map(|validated| validated.symlink), path)
    }

    fn validate_hardlink(
        &mut self,
        path: &Path,
        target: &Path,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<ValidatedHardlink<HostParent>>> {
        let gated = self.core.validate_hardlink_in(
            path,
            target,
            size,
            self.root.dest(),
            &PinnedHostFs::new(&self.root, self.dirs),
        )?;
        tally.admission(gated, path)
    }

    fn finish_scan(&mut self) -> Result<()> {
        self.core.finish_selection()
    }

    fn directory(&mut self, path: &SafePath<HostParent>, tally: &mut Tally<'_>) -> Result<()> {
        common::create_directory(
            path,
            &self.root,
            tally.report,
            self.dirs,
            OccupantPolicy::of(tally.options),
        )
    }

    fn file<R: Read>(
        &mut self,
        reader: &mut R,
        faults: ReadFaults<'_>,
        admitted: ValidatedFile<HostParent>,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        self.write_file(reader, faults, admitted, tally)
    }

    /// Writes only the segments of the entry where [`WRITES_SPARSE`] says
    /// holes stay holes; elsewhere it reads the entry dense.
    fn file_sparse<R: Read>(
        &mut self,
        expand: SparseExpand<'_, R>,
        faults: ReadFaults<'_>,
        admitted: ValidatedFile<HostParent>,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        if WRITES_SPARSE {
            self.write_file(expand, faults, admitted, tally)
        } else {
            self.write_file(expand.into_dense(), faults, admitted, tally)
        }
    }

    fn symlink(&mut self, symlink: &SafeSymlink<HostParent>, tally: &mut Tally<'_>) -> Result<()> {
        common::create_symlink(symlink, &self.root, tally.report, self.dirs, tally.options)
    }

    /// Creates a hardlink in the second pass by copying content.
    ///
    /// Uses a content copy instead of `fs::hard_link` to avoid shared-inode
    /// corruption: a real OS hardlink would allow a subsequent write to
    /// `link_path` to silently overwrite `target_path` (GHSA-2367-c296-3mp2
    /// variant, issue #130).
    ///
    /// # Security - Symlink-at-Destination Rejection (issue #467)
    ///
    /// The link is created with `O_EXCL | O_NOFOLLOW` relative to its pinned
    /// parent directory, which atomically fails with `AlreadyExists` for any
    /// pre-existing name: a symlink (dangling or not), a file or a directory.
    /// A separate `exists()` probe would report a dangling symlink as absent
    /// and could be raced.
    ///
    /// # Security - Target Read TOCTOU and Quota TOCTOU (issues #467, #818)
    ///
    /// Hardlinks are validated in two passes, and nothing re-validates the
    /// target between them, so the target is opened once, relative to its
    /// pinned parent directory, with `O_NOFOLLOW | O_NONBLOCK`. The handle is
    /// checked to be a regular file (a FIFO swapped in cannot stall the open
    /// or the read); the quota reservation is sized from that handle's
    /// `fstat`, and the copy reads from the same handle with the `fstat` size
    /// as an exact ceiling, so a target that grows afterwards fails closed
    /// instead of writing past the reservation.
    ///
    /// The link is created with the target's permission bits sanitized like an
    /// archive mode (no setuid, setgid, sticky or, unless allowed, world-write
    /// bits) and set on the open descriptor before any byte is written, so a
    /// target in the destination that was never extracted by this run cannot
    /// hand a wider mode to its copy, and a private target is never readable
    /// through the copy while it is being written.
    ///
    /// A symlink at the target is not automatically rejected: a hardlink may
    /// legitimately point at a symlink created earlier in the same extraction.
    /// It is resolved with the containment check pass one already trusts and
    /// the resolved, symlink-free path is walked again with every symlink
    /// refused. A resolution that leaves `dest` is reported as
    /// `HardlinkEscape`.
    fn hardlink(
        &mut self,
        link: &Unvetted<'static, HostParent>,
        target: &HardlinkPlan,
        counted: EntryCount,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        let target = self.core.settle_target(
            link.as_path(),
            target,
            &DiskLinks::Standing {
                follow: &|path| self.standing_path(link.as_path(), path).ok(),
                same_file: &|landing, path| self.names_one_file(landing, path),
            },
        )?;
        let (opened_target, trail) = self.open_checked_target(link.as_path(), target)?;
        let OpenedTarget {
            file: target_file,
            len: target_size,
            mode: target_mode,
            landing: target_landing,
            kind: _,
        } = opened_target;
        let ctx = host_context(&self.core, &self.root);
        let link = link.vet_in(
            self.root.dest(),
            self.config,
            &ctx,
            &PinnedHostFs::new(&self.root, self.dirs),
        )?;
        let link = &link;
        // The target's mode is sanitized like an archive mode: never setuid,
        // setgid, sticky or (unless allowed) world-writable, and never wider
        // than the target.
        let link_mode = target_mode
            .map(|mode| CreateMode::Exact(sanitize_permissions(RawMode::new(mode), self.config)));

        let (link_dir, link_leaf) = self.dirs.ensure_parent(&self.root, link)?;
        let marking = self.root.marking();
        let (link_file, pending) = match common::create_file(
            &link_dir,
            link_leaf,
            link_mode,
            common::ModeTiming::of(marking),
        ) {
            Ok(created) => created,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let target = (&target_file, &*target_landing);
                return self.occupied_link((&link_dir, link_leaf), link, target, &trail, tally);
            }
            Err(e) => return Err(ArchiveError::Io(e)),
        };
        self.root
            .created()
            .note_file(&link_file, &link_dir, link_leaf, link.as_path());
        #[cfg(unix)]
        self.root.created().kept.keep(&link_file, link_mode);
        let cleanup_guard = TempFileGuard::new(&link_dir, link_leaf);

        // Every hardlink copies the target's real bytes to a new inode, so it
        // must be charged against the same quota tracker as regular files
        // (issue #426): otherwise N hardlinks to one small file extract N
        // full copies with no size enforcement. The entry itself was counted
        // in pass one (`counted`), so a skipped duplicate keeps its count
        // slot but is charged no bytes, and the pending list is bounded by
        // `max_file_count` before anything is copied. The permit is consumed
        // by value below, so this charge cannot be spent twice.
        let permit = self.core.charge_hardlink(counted, target_size)?;

        // Copy content between the two handles opened above. Any subsequent
        // write to the link cannot corrupt the target because they are
        // separate files.
        let bytes_copied = {
            // Closed before `cleanup_guard` can remove the name on an error.
            let mut link_file = link_file;
            let copied = common::copy_file_content_with_permit(
                target_file,
                &mut link_file,
                &mut self.copy_buffer,
                permit,
                &mut *tally.progress,
            )?;
            common::seal_output(&link_file, pending, marking)?;
            copied
        };
        cleanup_guard.persist();
        self.core.note_written(link.as_path());

        tally.record_file(bytes_copied)
    }
}

impl HostTarget<'_> {
    /// Creates the admitted file and fills it from `source`.
    fn write_file<C: common::CopyStep>(
        &mut self,
        source: C,
        faults: ReadFaults<'_>,
        admitted: ValidatedFile<HostParent>,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        let (path, permit, mode) = admitted.into_parts();
        let outcome = common::extract_file_with_permit(
            source,
            faults,
            &path,
            &self.root,
            tally.report,
            self.dirs,
            tally.options,
            common::FileWrite {
                copy_buffer: &mut self.copy_buffer,
                permit,
                mode,
                progress: tally.progress,
            },
        )?;
        if outcome == common::FileOutcome::Written {
            self.core.note_written(path.as_path());
        }
        Ok(())
    }

    /// Opens the target of the hardlink at `link` once it is known to hold one
    /// entry's content, and records that the link copies it.
    ///
    /// # Errors
    ///
    /// Returns the refusal of the target.
    fn open_checked_target<'t>(
        &self,
        link: &Path,
        target: &'t HardlinkTarget,
    ) -> Result<(OpenedTarget<'t>, Trail)> {
        let record = self.root.created();
        let (opened, trail) = record.walk(|| self.open_hardlink_target(link, target));
        let opened = opened.map_err(|error| match error {
            ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. }) => {
                let resolved = self.standing_path(link, target.as_path()).ok();
                self.core
                    .missing_target(link, target.as_path(), resolved.as_deref())
            }
            other => other,
        })?;
        self.core.require_written_target(
            link,
            target.as_path(),
            &opened.landing,
            opened.kind,
            || {
                FileIdentity::of_file(&opened.file)
                    .key()
                    .is_some_and(|key| record.created_with(key))
            },
            |spelling| self.names_same_file(spelling, &opened.file),
        )?;
        if opened.kind == OpenedKind::Regular
            && (trail.crossed_collision() || record.is_collided(&opened.file, &opened.landing))
        {
            return Err(ambiguous_target(link, target.as_path()));
        }
        require_regular(opened.kind, target.as_path())?;
        if record.tracks_collisions() {
            let source = LinkSource {
                link: link.to_path_buf(),
                target: target.as_path().to_path_buf(),
            };
            record.note_source(&opened.file, &opened.landing, &trail, &source);
        }
        Ok((opened, trail))
    }

    /// Judges a hardlink arriving at `link` over the entry already at that
    /// name: skipped, or refused by the occupant policy.
    fn occupied_link(
        &self,
        (dir, leaf): (&VettedDir, Leaf<'_>),
        link: &SafePath<HostParent>,
        own_target: (&File, &Path),
        trail: &Trail,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        let mut read = None;
        let action = OccupantPolicy::of(tally.options).on_occupant(
            EntryShape::Link(LinkKind::Hardlink),
            link.as_path(),
            || {
                read = dir.status(leaf)?;
                Ok(read.as_ref().map(|status| status.occupant))
            },
            || self.root.created().maker(dir, leaf, link.as_path()),
            OccupiedSite::Host(&self.root),
        )?;
        match action {
            OccupantAction::Skip => {
                self.mark_collision_under(dir, leaf, read, link.as_path(), own_target, trail)?;
                common::record_duplicate_skip(tally.report, link.as_path())
            }
            OccupantAction::Replace(permit) => {
                let found = dir.probe(leaf)?;
                Err(refuse_hardlink_replace(
                    permit,
                    found,
                    link.as_path(),
                    || self.root.created().created_here(dir, leaf, link.as_path()),
                    OccupiedSite::Host(&self.root),
                ))
            }
        }
    }

    /// Marks the entry a hardlink at `link` is skipped over, unless it is the
    /// hardlink's own target: that repeats the content it finds. Any other
    /// entry there collides with the hardlink. `read` is the entry's status
    /// when the caller already has it.
    ///
    /// # Errors
    ///
    /// Fails when an earlier hardlink already copied from that entry, which is
    /// ambiguous now.
    fn mark_collision_under(
        &self,
        dir: &VettedDir,
        leaf: Leaf<'_>,
        read: Option<EntryStatus>,
        link: &Path,
        own_target: (&File, &Path),
        trail: &Trail,
    ) -> Result<()> {
        let record = self.root.created();
        if !record.tracks_collisions() {
            return Ok(());
        }
        let held = match read {
            Some(held) => Some(held),
            None => dir.status(leaf)?,
        };
        let Some(held) = held else {
            return Ok(());
        };
        // What the run did not make is no entry, even where a target passed it.
        let (own_file, own_landing) = own_target;
        let own_target = (FileIdentity::of_file(own_file), own_landing);
        if trail.passes(held.identity, link, own_target) || !record.mark_skipped(&held, link) {
            return Ok(());
        }
        match record.source_of(held.identity, link) {
            Some(source) => Err(ambiguous_target(&source.link, &source.target)),
            None => Ok(()),
        }
    }

    /// Whether `landing` and `target` name one file.
    fn names_one_file(&self, landing: &Path, target: &Path) -> bool {
        self.identity_at(target)
            .is_some_and(|named| self.names_identity(landing, named))
    }

    /// Whether `spelling`, a landing the run wrote, names the file `opened`.
    /// Anything that cannot be opened or identified is not.
    fn names_same_file(&self, spelling: &Path, opened: &File) -> bool {
        self.names_identity(spelling, FileIdentity::of_file(opened))
    }

    fn names_identity(&self, spelling: &Path, expected: FileIdentity) -> bool {
        self.identity_at(spelling)
            .is_some_and(|named| named.check(expected) == IdentityCheck::Same)
    }

    /// The identity of the entry at `path`, read without opening it for
    /// reading, which its mode may refuse; `None` for a symlink, an absent
    /// entry or one that cannot be inspected.
    fn identity_at(&self, path: &Path) -> Option<FileIdentity> {
        let (dir, leaf) = self.dirs.open_resolved_parent(&self.root, path).ok()?;
        let status = dir.status(leaf).ok()??;
        (status.occupant != Occupant::Symlink).then_some(status.identity)
    }

    /// Opens the hardlink target `leaf`, through the handle the run kept when
    /// the mode of the file it wrote refuses the open.
    #[cfg_attr(
        not(unix),
        expect(clippy::unused_self, reason = "only Unix keeps handles")
    )]
    fn open_target(&self, dir: &VettedDir, leaf: Leaf<'_>) -> std::io::Result<File> {
        let opened = dir.open_read(leaf);
        #[cfg(unix)]
        if let Err(error) = &opened
            && error.kind() == std::io::ErrorKind::PermissionDenied
            && let Ok(Some(identity)) = dir.identity(leaf)
            && let Some(kept) = self.root.created().kept.reopen(identity)
        {
            return kept;
        }
        opened
    }

    /// Opens the content source of a hardlink and returns it with its `fstat`
    /// size and permission bits.
    fn open_hardlink_target<'t>(
        &self,
        link: &Path,
        target: &'t HardlinkTarget,
    ) -> Result<OpenedTarget<'t>> {
        let (file, landing) = if target.has_parent_dir() {
            // A validated target may step out of a directory it entered
            // (`d/../f`); only the resolved form can be walked by name.
            self.open_through_symlink(link, target)?
        } else {
            self.open_direct(link, target)?
        };
        let meta = file.metadata()?;
        let kind = if meta.is_file() {
            OpenedKind::Regular
        } else if meta.is_dir() {
            OpenedKind::Directory
        } else {
            OpenedKind::Other
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o7777)
        };
        #[cfg(not(unix))]
        let mode = None;
        Ok(OpenedTarget {
            len: meta.len(),
            mode,
            file,
            landing,
            kind,
        })
    }

    /// Opens a hardlink target by name, falling back to its resolved location
    /// when the final component is a symlink, and returns the landing it
    /// opened.
    fn open_direct<'t>(
        &self,
        link: &Path,
        target: &'t HardlinkTarget,
    ) -> Result<(File, Cow<'t, Path>)> {
        let missing = || hardlink_target_missing(target.as_path());
        // A symlinked directory in the chain is read through like a leaf
        // symlink: resolved, checked for containment in `dest` and walked
        // again with every symlink refused, which also names the location the
        // file really is at.
        // Success proves that no parent is a symlink, so only a failure pays
        // for the probe of every parent.
        let (dir, leaf) = match self.dirs.open_resolved_parent(&self.root, target.as_path()) {
            Ok(opened) => opened,
            Err(_) if self.has_symlink_parent(target) => {
                return self.open_through_symlink(link, target);
            }
            Err(err) => return Err(absence_as(err, missing)),
        };
        match self.open_target(&dir, leaf) {
            Ok(file) => Ok((file, Cow::Borrowed(target.as_path()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(missing()),
            Err(e) => match dir.probe(leaf) {
                Ok(Some(Occupant::Symlink)) => self.open_through_symlink(link, target),
                _ => Err(ArchiveError::Io(e)),
            },
        }
    }

    /// Whether a parent component of `target` is a symlink right now. Only
    /// picks the route: the resolved walk that follows enforces containment
    /// and refuses any symlink by file descriptor.
    fn has_symlink_parent(&self, target: &HardlinkTarget) -> bool {
        target.parent_probes(self.root.dest()).any(|parent| {
            parent
                .lstat()
                .is_ok_and(|meta| meta.file_type().is_symlink())
        })
    }

    /// Where `path`, named by the hardlink `link`, leads on disk right now,
    /// relative to the destination.
    fn standing_path(&self, link: &Path, path: &Path) -> Result<PathBuf> {
        let dest = self.root.dest();
        let resolved = PinnedHostFs::new(&self.root, self.dirs)
            .resolve_link_target(link, path, LinkBase::Destination, dest)
            .map_err(|refusal| refusal.into_link_error(link, path, LinkKind::Hardlink))?;
        resolved
            .strip_prefix(dest.as_path())
            .map(Path::to_path_buf)
            .map_err(|_| ArchiveError::HardlinkEscape {
                path: link.to_path_buf(),
            })
    }

    /// Opens a hardlink target through its resolved, symlink-free location:
    /// a symlink created earlier in this extraction, or a path with `..`. The
    /// landing returned is that resolved location.
    fn open_through_symlink<'t>(
        &self,
        link: &Path,
        target: &HardlinkTarget,
    ) -> Result<(File, Cow<'t, Path>)> {
        let missing = || hardlink_target_missing(target.as_path());
        let inside = self.standing_path(link, target.as_path())?;
        // A link to the destination itself names a directory.
        if inside.is_empty() {
            return Err(Malformation::HardlinkTargetDirectory {
                target: target.as_path().to_path_buf(),
            }
            .into());
        }
        let (dir, leaf) = self
            .dirs
            .open_resolved_parent(&self.root, &inside)
            .map_err(|e| absence_as(e, missing))?;
        match self.open_target(&dir, leaf) {
            Ok(file) => Ok((file, Cow::Owned(inside))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(missing()),
            Err(e) => Err(ArchiveError::Io(e)),
        }
    }
}

/// Fails with the typed refusal of a hardlink target that is not a regular
/// file.
fn require_regular(kind: OpenedKind, target: &Path) -> Result<()> {
    let target = target.to_path_buf();
    match kind {
        OpenedKind::Regular => Ok(()),
        OpenedKind::Directory => Err(Malformation::HardlinkTargetDirectory { target }.into()),
        OpenedKind::Other => Err(Malformation::HardlinkTargetNotRegular { target }.into()),
    }
}

/// A hardlink's content source, as `fstat` saw it.
struct OpenedTarget<'t> {
    kind: OpenedKind,
    file: File,
    /// Where the file was opened: the target itself, or the location it
    /// resolved to through symlinks.
    landing: Cow<'t, Path>,
    len: u64,
    /// The permission bits (including setuid, setgid and sticky); `None` where
    /// the platform has none.
    mode: Option<u32>,
}

/// Replaces an I/O error that says nothing is there, `NotFound` or a path
/// running through a file, with `missing()`; any other error is unchanged.
fn absence_as(err: ArchiveError, missing: impl FnOnce() -> ArchiveError) -> ArchiveError {
    match err {
        ArchiveError::Io(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            missing()
        }
        other => other,
    }
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod tests {
    use super::*;
    use crate::security::Uncompressed;
    use std::assert_matches;

    fn config() -> SecurityConfig {
        SecurityConfig::default()
            .with_allow_symlinks(true)
            .with_allow_hardlinks(true)
    }

    #[test]
    fn marks_are_kept_only_under_a_rewriting_selection_with_hardlinks() {
        let strip = crate::StripComponents::new(crate::non_zero!(1), crate::non_zero!(32)).unwrap();
        let rewriting = crate::EntrySelection::default().with_strip(Some(strip));
        let temp = tempfile::tempdir().unwrap();

        for (config, kept) in [
            (config(), false),
            (config().with_selection(rewriting.clone()), true),
            (SecurityConfig::default().with_selection(rewriting), false),
        ] {
            let target = HostTarget::create(temp.path(), &config).unwrap();
            assert_eq!(target.root.created().tracks_collisions(), kept);
        }
    }

    /// A target on a destination whose path is then given to another
    /// directory: `held` is set up in the directory the target holds, `decoy`
    /// in the one now at its path.
    fn replaced_destination<'a>(
        temp: &tempfile::TempDir,
        config: &'a SecurityConfig,
        held: impl FnOnce(&Path),
        decoy: impl FnOnce(&Path),
    ) -> HostTarget<'a> {
        let dest = temp.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        held(&dest);
        let target = HostTarget::create(&dest, config).unwrap();
        std::fs::rename(&dest, temp.path().join("moved")).unwrap();
        std::fs::create_dir(&dest).unwrap();
        decoy(&dest);
        target
    }

    fn size() -> EntrySize {
        EntrySize::new(Uncompressed(0), None)
    }

    fn escaping_link(dest: &Path) {
        std::os::unix::fs::symlink("..", dest.join("up")).unwrap();
    }

    #[test]
    fn a_symlink_is_judged_by_the_held_destination_not_its_path() {
        let config = config();

        let temp = tempfile::TempDir::new().unwrap();
        let mut target = replaced_destination(&temp, &config, escaping_link, |_| {});
        let refused = with_tally(|tally| {
            target.validate_symlink(Path::new("l"), Path::new("up/x"), size(), tally)
        });
        assert_matches!(
            refused,
            Err(ArchiveError::SymlinkEscape { .. }),
            "{refused:?}"
        );

        let temp = tempfile::TempDir::new().unwrap();
        let mut target = replaced_destination(&temp, &config, |_| {}, escaping_link);
        let accepted = with_tally(|tally| {
            target.validate_symlink(Path::new("l"), Path::new("up/x"), size(), tally)
        });
        assert_matches!(accepted, Ok(_), "{accepted:?}");
    }

    #[test]
    fn a_hardlink_is_judged_by_the_held_destination_not_its_path() {
        let config = config();

        let temp = tempfile::TempDir::new().unwrap();
        let mut target = replaced_destination(&temp, &config, escaping_link, |_| {});
        let refused = with_tally(|tally| {
            target.validate_hardlink(Path::new("h"), Path::new("up/x"), size(), tally)
        });
        assert_matches!(
            refused,
            Err(ArchiveError::HardlinkEscape { .. }),
            "{refused:?}"
        );

        let temp = tempfile::TempDir::new().unwrap();
        let mut target = replaced_destination(&temp, &config, |_| {}, escaping_link);
        let accepted = with_tally(|tally| {
            target.validate_hardlink(Path::new("h"), Path::new("up/x"), size(), tally)
        });
        assert_matches!(accepted, Ok(_), "{accepted:?}");
    }

    #[test]
    fn a_hardlink_source_is_opened_through_the_held_destination_not_its_path() {
        use std::io::Read as _;

        let config = config();
        let temp = tempfile::TempDir::new().unwrap();
        let mut target = replaced_destination(
            &temp,
            &config,
            |dest| {
                std::fs::create_dir_all(dest.join("a/b")).unwrap();
                std::os::unix::fs::symlink("a/b", dest.join("s")).unwrap();
                std::fs::write(dest.join("a/f2"), b"held").unwrap();
            },
            |dest| {
                std::fs::create_dir(dest.join("s")).unwrap();
                std::fs::write(dest.join("f2"), b"decoy").unwrap();
            },
        );
        let validated = with_tally(|tally| {
            target.validate_hardlink(Path::new("h"), Path::new("s/../f2"), size(), tally)
        })
        .unwrap()
        .into_admitted();

        let opened = target
            .open_hardlink_target(
                validated.link.as_path(),
                validated.target.require_extracted().unwrap(),
            )
            .unwrap();

        let mut content = String::new();
        let mut file = opened.file;
        file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "held");
    }
}
