//! The private staging directory an atomic extraction builds its output in.
//!
//! A [`StagingDir`] is created next to the destination through a pinned
//! descriptor of the destination's parent, readable and writable by the owner
//! only, so nothing extracted into it is visible to other local users before
//! the run publishes it. It is an armed guard: dropping it (an early `?` or an
//! unwind) removes the directory, and [`discard`](StagingDir::discard) removes
//! it explicitly and reports what survived.

use std::io;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;

#[cfg(unix)]
use super::acl;
#[cfg(unix)]
use super::acl::AclPlan;
use super::acl::Inheritance;
#[cfg(unix)]
use super::acl::ParentAcl;
use super::adopt::Adoption;
#[cfg(unix)]
use super::adopt::DirMode;
#[cfg(unix)]
use super::adopt::probe_dir_mode;
#[cfg(unix)]
use super::io_context;
use crate::ArchiveError;
use crate::DestinationStep;
#[cfg(unix)]
use crate::NarrowingReason;
use crate::Result;
use crate::STAGING_PREFIX;
use crate::StagingLeftover;
use crate::formats::file_identity::FileIdentity;
use crate::formats::file_identity::IdentityCheck;
use crate::formats::output_root::StagedOutput;
#[cfg(unix)]
use crate::formats::pinned_dir::EntryMode;
use crate::formats::pinned_dir::LeafBuf;
use crate::formats::pinned_dir::VettedDir;
use crate::formats::run_record::RecordBudget;
use crate::formats::run_record::RunRecord;
#[cfg(unix)]
use crate::security::fs_view::Occupant;

const CREATE_ATTEMPTS: usize = 16;

/// Owner permission bits observed on a newly created staging directory.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreatedOwnerBits {
    /// Owner has full `rwx` (`0o700`) access.
    Full,
    /// The process umask (or filesystem) withheld at least one owner bit;
    /// carries the observed mode.
    Restricted(DirMode),
}

/// What a new staging directory is made to resemble, which fixes the order of
/// the steps that prepare it (create, clear, prove empty, probe, seed).
///
/// The inheritance is written only after the umask probe: a probe directory
/// made under it could inherit a deny entry and become impossible to remove.
#[cfg_attr(
    not(unix),
    expect(
        dead_code,
        reason = "only Unix hosts seed a staging directory with the destination's inheritance"
    )
)]
pub(super) enum Seed {
    /// No destination exists. Where the parent's inherited entries can be
    /// listed (macOS) they are captured, cleared, and re-seeded as entries for
    /// children only, so the directory is private while it is filled;
    /// elsewhere the parent's default ACL stays, as the mode's group bits mask
    /// it. The umask is probed either way (a failure is fatal).
    Absent,
    /// An existing destination, filled or replaced: the parent's inheritance
    /// is cleared and the destination's seeded.
    Existing {
        id: FileIdentity,
        inheritance: Inheritance,
        probe: UmaskProbe,
    },
}

/// Whether the umask is probed while a stage for an existing destination is
/// prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UmaskProbe {
    /// Probed, as the mode of a destination that vanishes before the publish;
    /// a failure is tolerated.
    Fallback,
    /// Not probed.
    Skip,
}

impl Seed {
    /// An empty destination that is filled in place of.
    pub(super) const fn fill_empty(id: FileIdentity, inheritance: Inheritance) -> Self {
        Self::Existing {
            id,
            inheritance,
            probe: UmaskProbe::Fallback,
        }
    }

    /// A destination that is replaced.
    pub(super) const fn replace(id: FileIdentity, inheritance: Inheritance) -> Self {
        Self::Existing {
            id,
            inheritance,
            probe: UmaskProbe::Skip,
        }
    }
}

/// Where the children of a staging directory got their inherited entries, and
/// so whether the published root may be wider than `0700`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub(super) enum Inherited {
    /// From the parent, as a directory made at the destination's path would.
    Parent,
    /// From the destination with this identity, which had nothing to seed.
    Destination(FileIdentity),
    /// From the destination with this identity, whose inheritable entries
    /// were written onto the staging directory at creation.
    Seeded(FileIdentity),
    /// From nowhere: the destination's inheritance could not be carried over.
    Withheld(NarrowingReason),
}

#[cfg(unix)]
impl Inherited {
    /// The reason the published root must stay private, if there is one.
    ///
    /// `observed` is the identity of the destination being adopted, when
    /// there still is one. Children that inherited from a destination that is
    /// not the one being adopted would sit under a root with other access.
    /// An identity the volume cannot provide is not a mismatch.
    ///
    /// A destination that is gone (`observed` is `None`) leaves a seeded
    /// staging directory holding entries of a destination that no longer
    /// dictates anything: it stays private, with those entries removed. One
    /// with nothing seeded may keep the mode a new directory gets.
    pub(super) fn withholds(self, observed: Option<FileIdentity>) -> Option<NarrowingReason> {
        let changed = |seeded: FileIdentity| {
            observed
                .filter(|observed| observed.check(seeded) == IdentityCheck::Different)
                .map(|_| NarrowingReason::DestinationChanged)
        };
        match self {
            Self::Parent => None,
            Self::Withheld(reason) => Some(reason),
            Self::Destination(seeded) => changed(seeded),
            Self::Seeded(seeded) => match observed {
                Some(_) => changed(seeded),
                None => Some(NarrowingReason::DestinationVanished),
            },
        }
    }
}

/// Proof that the staging directory was renamed to its destination.
///
/// Only [`StagingDir::publish`] makes one, so what must happen to the root
/// after the rename cannot be done before it.
#[derive(Debug)]
pub(super) struct Published(());

/// Whose inheritance a staging directory is seeded with.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
enum SeedSource {
    /// The parent's, as a directory made at the destination's path gets it.
    Parent,
    /// The destination with this identity.
    Destination(FileIdentity),
}

/// A descriptor on a staging directory that was checked to be the directory
/// the run created.
///
/// Every read or change of the stage's ACL and every check of its contents goes
/// through one, so none of them acts on a directory found by name that is not
/// the one the run created. Only [`StagingDir::claim`] (from the descriptor
/// opened after the `mkdir`) and [`StagingDir::open_verified`] make one.
#[cfg(unix)]
#[derive(Debug)]
pub(super) struct VerifiedStage(std::fs::File);

#[cfg(unix)]
impl VerifiedStage {
    /// Fails unless `dir`, opened on a directory just made, has the owner, the
    /// privacy and the ACL a fresh `0700` directory of this process has. A
    /// filesystem that reports a synthetic owner or mode fails it.
    ///
    /// A directory that fails the check is not known to be what the `mkdir`
    /// made, so nothing derived from it, its identity above all, is trusted.
    /// Reports whether the owner bits are complete (`0700`) or were reduced
    /// (for example by an owner-restricting process umask).
    fn verify_created(dir: &std::fs::File) -> io::Result<CreatedOwnerBits> {
        let stat = rustix::fs::fstat(dir)?;
        let refuse = |what: &str| Err(io::Error::other(format!("the staging directory {what}")));
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory {
            return refuse("is not a directory");
        }
        let entry = EntryMode::of_stat(&stat);
        if !entry.is_owned_by_caller() {
            return refuse("is owned by another user");
        }
        let mode = DirMode::of_destination(entry);
        if !mode.is_owner_only() {
            return refuse("is accessible to other users");
        }
        #[cfg(target_os = "macos")]
        if !acl::only_inherited_entries(dir) {
            return refuse("carries an access control entry it did not inherit");
        }
        if mode.owner_has_full_access() {
            Ok(CreatedOwnerBits::Full)
        } else {
            Ok(CreatedOwnerBits::Restricted(mode))
        }
    }

    /// Another descriptor on the same directory.
    pub(super) fn try_clone(&self) -> io::Result<std::fs::File> {
        self.0.try_clone()
    }

    /// The descriptor, for the calls that act on the stage itself.
    pub(super) const fn as_file(&self) -> &std::fs::File {
        &self.0
    }

    /// The descriptor, kept past the verification.
    pub(super) fn into_file(self) -> std::fs::File {
        self.0
    }

    /// Fails unless the directory has no entry.
    ///
    /// A directory made a moment ago by this run is empty; an entry means
    /// another user wrote into it, and what it names must not be published.
    ///
    /// # Errors
    ///
    /// [`NotEmpty::Planted`] for an entry, [`NotEmpty::Unlistable`] when the
    /// listing failed and so proves nothing either way.
    pub(super) fn ensure_empty(&self) -> std::result::Result<(), NotEmpty> {
        match list_entries(&self.0) {
            Ok(entries) if entries.is_empty() => Ok(()),
            Ok(_) => Err(NotEmpty::Planted),
            Err(_) => Err(NotEmpty::Unlistable),
        }
    }
}

/// Why a staging directory could not be shown to be empty.
#[cfg(unix)]
#[derive(Debug)]
pub(super) enum NotEmpty {
    /// It holds an entry this run did not make.
    Planted,
    /// It could not be listed, so what it holds is unknown.
    Unlistable,
}

/// The names in the directory `dir`, without `.` and `..`, read through a
/// fresh descriptor opened relative to it so the caller's offset is untouched.
///
/// # Errors
///
/// The I/O error of opening or listing the directory.
#[cfg(unix)]
pub(super) fn list_entries(dir: &impl std::os::fd::AsFd) -> io::Result<Vec<std::ffi::OsString>> {
    use rustix::fs::Mode;
    use rustix::fs::OFlags;

    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(fd)? {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            names.push(std::ffi::OsStr::from_bytes(&name).to_os_string());
        }
    }
    Ok(names)
}

/// Builds a `PermissionDenied` error naming the process umask as the cause
/// when a freshly created `0700` staging directory cannot be used because
/// the umask stripped owner bits.
#[cfg(unix)]
pub(super) fn umask_error(mode: DirMode) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "the process umask removed owner permissions from the directories it creates \
             (they get mode {:04o}); set a umask that keeps owner read, write, and execute \
             access (for example `umask 077` or `umask 022`) and retry",
            mode.as_u32()
        ),
    )
}

/// Names the process umask as the cause of a bare permission refusal when it
/// leaves the directories the extraction creates without owner access, which
/// no entry of the archive can then be written into. The umask is read by a
/// throwaway directory made in the directory `probe_in` opens, and only for
/// such a refusal.
///
/// Any other error, a refusal under a umask that keeps owner access, and one
/// whose umask cannot be read are returned unchanged.
#[cfg(unix)]
pub(super) fn explaining_umask(
    probe_in: impl FnOnce() -> io::Result<VettedDir>,
    error: ArchiveError,
) -> ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => {
            let (cause, report, writes) = partial.into_parts();
            ArchiveError::PartialExtraction(crate::Partial::new(
                explaining_umask(probe_in, cause),
                report,
                writes,
            ))
        }
        ArchiveError::Io(refusal) if refusal.kind() == io::ErrorKind::PermissionDenied => {
            match probe_in().and_then(|dir| probe_dir_mode(&dir)) {
                Ok(mode) if !mode.owner_has_full_access() => ArchiveError::Io(umask_error(mode)),
                Ok(_) | Err(_) => ArchiveError::Io(refusal),
            }
        }
        other => other,
    }
}

/// Checks whether `name` failed to open because the process umask stripped
/// owner permissions from our freshly created staging directory, removes the
/// empty directory best-effort, and returns the most informative error.
#[cfg(unix)]
fn unopenable_error(parent: &VettedDir, name: &LeafBuf, error: io::Error) -> io::Error {
    let stripped_mode = (error.kind() == io::ErrorKind::PermissionDenied)
        .then(|| parent.status(name.as_leaf()).ok().flatten())
        .flatten()
        .filter(|status| status.occupant == Occupant::Directory && status.mode.is_owned_by_caller())
        .map(|status| DirMode::of_destination(status.mode))
        .filter(|mode| mode.is_owner_only() && !mode.owner_has_full_access());
    let _ = parent.remove_dir(name.as_leaf());
    stripped_mode.map_or(error, umask_error)
}

/// Why a created directory could not be claimed as the run's staging
/// directory, and what of it is left on disk.
#[derive(Debug)]
pub(super) struct ClaimRefused {
    error: io::Error,
    leftover: Option<StagingLeftover>,
}

impl From<io::Error> for ClaimRefused {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            leftover: None,
        }
    }
}

/// What a failure to list the staging directory means for the run.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnUnlistable {
    /// The run goes on, as it did before the listing existed.
    Continue,
    /// The run fails: an inherited ACL was read and cleared from the
    /// directory, and what it let other users do cannot be ruled out.
    Fail,
}

/// Proof that the staging directory was empty after its ACL was cleared, so
/// its root holds nothing but what the run put there.
///
/// It says nothing about the staged subdirectories, which inherit entries
/// that may let another user write into them: the sweep's per-entry checks
/// (owner, link count, inherited-only entries, all read from the opened
/// descriptor) decide what it may clear, and "inherited" is a heuristic since
/// the flag can be set by hand.
///
/// Made only by [`StagingDir::emptied`]. `adopt` takes it, because the
/// adopted mode may open the root to others, and
/// [`StagingDir::keep_own_after_adoption`] gives it back only when the root
/// is still the caller's, grants no group or world write, and carries no ACL
/// entry that applies to it: then nobody else can add to the root before the
/// rollback. The root may be searchable by others after adoption, so a staged
/// subdirectory whose archive mode grants group or world write can receive
/// entries; the sweep still touches only entries in the run's ledger.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub(super) struct OwnContents(());

/// A staging directory inside the pinned directory `parent`.
#[must_use = "dropping a staging directory removes it"]
pub(super) struct StagingDir {
    pub(super) parent: Rc<VettedDir>,
    pub(super) name: LeafBuf,
    path: PathBuf,
    destination: PathBuf,
    pub(super) id: FileIdentity,
    armed: bool,
    fresh: Option<Adoption>,
    ledger: Rc<RunRecord>,
    #[cfg(unix)]
    pin: VerifiedStage,
    #[cfg(unix)]
    pub(super) inherited: Inherited,
    #[cfg(unix)]
    pub(super) adopted: Option<std::fs::File>,
    #[cfg(target_os = "macos")]
    pub(super) own: Option<OwnContents>,
}

/// The two paths a staging directory is made for, which must not be swapped:
/// the logical path of the pinned parent it is created in, and the destination
/// the caller asked to extract to.
#[derive(Clone, Copy)]
pub(super) struct StagingSite<'a> {
    pub(super) parent: &'a Path,
    pub(super) destination: &'a Path,
}

impl StagingSite<'_> {
    /// A site whose destination is its parent, for tests that stage in place.
    #[cfg(all(test, unix))]
    pub(super) const fn at(path: &Path) -> StagingSite<'_> {
        StagingSite {
            parent: path,
            destination: path,
        }
    }
}

impl StagingDir {
    /// Creates a fresh `0700` staging directory in `parent`, whose logical
    /// path is `site.parent`, and prepares it as `seed` says. A failure names
    /// `site.destination`, the path the caller asked to extract to.
    ///
    /// # Errors
    ///
    /// [`ArchiveError::DestinationNotAccessible`] when no unused name could be
    /// created; another error when a step `seed` makes mandatory failed. The
    /// directory is removed then.
    pub(super) fn create(parent: Rc<VettedDir>, site: StagingSite<'_>, seed: Seed) -> Result<Self> {
        let parent_path = site.parent;
        let failure = |error: io::Error| {
            ArchiveError::destination_not_accessible(
                site.destination,
                DestinationStep::Stage,
                error,
            )
        };
        for _ in 0..CREATE_ATTEMPTS {
            let name = LeafBuf::random(STAGING_PREFIX);
            match parent.make_private_dir(name.as_leaf()) {
                Ok(()) => {
                    return Self::claim(parent, site, name)
                        .map_err(|refused| {
                            failure(refused.error).rolled_back_with(refused.leftover)
                        })?
                        .prepared(seed, parent_path);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(failure(e)),
            }
        }
        Err(failure(io::Error::from(io::ErrorKind::AlreadyExists)))
    }

    /// The ledger of a new staging directory: a full record on every OS, since
    /// the rollback that sweeps reads it whatever `ExistingFiles` says.
    fn new_ledger() -> Rc<RunRecord> {
        Rc::new(RunRecord::new(RecordBudget::Full))
    }

    /// Takes the identity of the directory just made as `name` from one
    /// descriptor opened on it, which must be a private directory of this
    /// process, and keeps that descriptor.
    ///
    /// `mkdir` returns no descriptor, so the name is opened and checked. On a
    /// refusal the name is removed only when it is
    /// empty and still has the identity of the descriptor that was checked;
    /// anything else at the name is left alone, and a directory that cannot be
    /// removed is named in the refusal.
    ///
    /// # Errors
    ///
    /// The I/O error of the open or the check that failed.
    #[cfg(unix)]
    fn claim(
        parent: Rc<VettedDir>,
        site: StagingSite<'_>,
        name: LeafBuf,
    ) -> std::result::Result<Self, ClaimRefused> {
        let parent_path = site.parent;
        let pin = Self::open_verified_created(&parent, parent_path, &name)?;
        Ok(Self {
            parent,
            path: parent_path.join(&name),
            destination: site.destination.to_path_buf(),
            name,
            id: FileIdentity::of_file(pin.as_file()),
            armed: true,
            fresh: None,
            ledger: Self::new_ledger(),
            pin,
            inherited: Inherited::Parent,
            adopted: None,
            #[cfg(target_os = "macos")]
            own: None,
        })
    }

    /// Opens the freshly created staging directory `name`, verifies that it is
    /// a private directory owned by this process, and restores `0700` owner
    /// access if the process umask withheld owner bits.
    #[cfg(unix)]
    fn open_verified_created(
        parent: &VettedDir,
        parent_path: &Path,
        name: &LeafBuf,
    ) -> std::result::Result<VerifiedStage, ClaimRefused> {
        let dir = match parent.open_dir_for_attributes(name.as_leaf()) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Self::recover_restricted_stage(parent, parent_path, name, e);
            }
            Err(e) => {
                let _ = parent.remove_dir(name.as_leaf());
                return Err(e.into());
            }
        };
        let owner_bits = match VerifiedStage::verify_created(&dir) {
            Ok(bits) => bits,
            Err(error) => {
                let leftover = Self::remove_refused(parent, &parent_path.join(name), name, &dir);
                return Err(ClaimRefused { error, leftover });
            }
        };
        if let CreatedOwnerBits::Restricted(mode) = owner_bits
            && let Err(chmod_err) = dir.set_permissions(mode.restored_private().permissions())
        {
            let error = if chmod_err.kind() == io::ErrorKind::PermissionDenied {
                umask_error(mode)
            } else {
                chmod_err
            };
            let leftover = Self::remove_refused(parent, &parent_path.join(name), name, &dir);
            return Err(ClaimRefused { error, leftover });
        }
        Ok(VerifiedStage(dir))
    }

    /// Recovers a newly created staging directory that
    /// `open_dir_for_attributes` could not open because the process umask
    /// removed the owner bit that open requires (`+x` for `O_SEARCH` on macOS,
    /// `+r` for `O_RDONLY` on Linux).
    #[cfg(unix)]
    fn recover_restricted_stage(
        parent: &VettedDir,
        parent_path: &Path,
        name: &LeafBuf,
        open_error: io::Error,
    ) -> std::result::Result<VerifiedStage, ClaimRefused> {
        let Ok(handle) = parent.open_dir_for_metadata(name.as_leaf()) else {
            return Err(unopenable_error(parent, name, open_error).into());
        };
        let refuse = |error: io::Error| {
            let leftover =
                Self::remove_refused(parent, &parent_path.join(name), name, handle.as_file());
            ClaimRefused { error, leftover }
        };
        let owner_bits = VerifiedStage::verify_created(handle.as_file()).map_err(refuse)?;
        let CreatedOwnerBits::Restricted(mode) = owner_bits else {
            return Err(refuse(open_error));
        };
        if let Err(chmod_err) = handle.chmod(&mode.restored_private().permissions()) {
            // On Linux without `/proc`, `chmod` on an `O_PATH` handle fails
            // with `NotFound`; either way the restricted umask prevented
            // recovery.
            let error = if matches!(
                chmod_err.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
            ) {
                umask_error(mode)
            } else {
                chmod_err
            };
            return Err(refuse(error));
        }
        let dir = parent
            .open_dir_for_attributes(name.as_leaf())
            .map_err(refuse)?;
        if FileIdentity::of_file(&dir).check(FileIdentity::of_file(handle.as_file()))
            != IdentityCheck::Same
        {
            return Err(refuse(io::Error::other(
                "the staging directory was replaced",
            )));
        }
        if let CreatedOwnerBits::Restricted(still_mode) =
            VerifiedStage::verify_created(&dir).map_err(refuse)?
        {
            return Err(refuse(umask_error(still_mode)));
        }
        Ok(VerifiedStage(dir))
    }

    /// Unlinks `name` when it still is the empty directory `dir` was opened
    /// on, and says what remains when that is not possible.
    #[cfg(unix)]
    fn remove_refused(
        parent: &VettedDir,
        path: &Path,
        name: &LeafBuf,
        dir: &std::fs::File,
    ) -> Option<StagingLeftover> {
        let same = matches!(
            parent.status(name.as_leaf()),
            Ok(Some(observed)) if observed.identity.check(FileIdentity::of_file(dir)) == IdentityCheck::Same
        );
        (same && parent.remove_dir(name.as_leaf()).is_err())
            .then(|| StagingLeftover::new(path.to_path_buf()))
    }

    /// Records the identity of the directory just created as `name`; a
    /// failure removes it through the armed guard.
    #[cfg(not(unix))]
    fn claim(
        parent: Rc<VettedDir>,
        site: StagingSite<'_>,
        name: LeafBuf,
    ) -> std::result::Result<Self, ClaimRefused> {
        let parent_path = site.parent;
        let id = parent
            .status(name.as_leaf())?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
            .identity;
        Ok(Self {
            parent,
            path: parent_path.join(&name),
            destination: site.destination.to_path_buf(),
            name,
            id,
            armed: true,
            fresh: None,
            ledger: Self::new_ledger(),
        })
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(super) fn ledger(&self) -> &RunRecord {
        &self.ledger
    }

    /// The descriptor the stage was claimed through.
    #[cfg(unix)]
    pub(super) fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(self.pin.as_file())
    }

    /// The directory an extraction writes into: the descriptor the stage was
    /// claimed through, so the extraction never resolves the name, and the
    /// ledger of what it creates.
    ///
    /// # Errors
    ///
    /// The I/O error of duplicating the descriptor.
    #[cfg(unix)]
    pub(super) fn output(&self) -> io::Result<StagedOutput> {
        Ok(StagedOutput::new(
            self.path.clone(),
            self.destination.clone(),
            self.pin.try_clone()?,
            Rc::clone(&self.ledger),
        ))
    }

    /// The directory an extraction writes into.
    ///
    /// # Errors
    ///
    /// Never fails: there is no descriptor to duplicate.
    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "keeps the call site platform-neutral"
    )]
    pub(super) fn output(&self) -> io::Result<StagedOutput> {
        Ok(StagedOutput::new(
            self.path.clone(),
            self.destination.clone(),
            Rc::clone(&self.ledger),
        ))
    }

    /// Takes the permissions a directory gets under the umask, probed at
    /// creation when `seed` asked for it and the probe worked.
    pub(super) fn take_fresh(&mut self) -> Option<Adoption> {
        self.fresh.take()
    }

    /// Runs the steps `seed` names, in order.
    #[cfg(unix)]
    fn prepared(mut self, seed: Seed, parent_path: &Path) -> Result<Self> {
        match seed {
            Seed::Absent => self = self.prepared_absent(parent_path)?,
            Seed::Existing {
                id,
                inheritance,
                probe,
            } => {
                let stage;
                (self, stage) = self.opened(parent_path)?;
                self = self.cleared(&stage, parent_path)?.emptied(
                    &stage,
                    OnUnlistable::Continue,
                    parent_path,
                )?;
                // Without a probe result the fallback for a vanished
                // destination is a private root.
                if probe == UmaskProbe::Fallback
                    && let Ok(fresh) = Self::probe_umask(&stage, AclPlan::None)
                {
                    self.fresh = Some(fresh);
                }
                self = self.seeded(SeedSource::Destination(id), &inheritance, parent_path)?;
            }
        }
        Ok(self)
    }

    /// Prepares the directory for a destination that is absent: what a `mkdir`
    /// of it in the parent would give it is captured, cleared from the
    /// directory, and written back as entries for children only.
    ///
    /// The captured list also goes to the root that is published, which gets
    /// it after the rename; the directory stays private until then.
    #[cfg(unix)]
    fn prepared_absent(mut self, parent_path: &Path) -> Result<Self> {
        let stage;
        (self, stage) = self.opened(parent_path)?;
        let mut on_unlistable = OnUnlistable::Continue;
        let plan = match acl::capture_parent(&stage) {
            Ok(ParentAcl::MaskedByMode | ParentAcl::Captured(AclPlan::None)) => None,
            Ok(ParentAcl::Captured(plan)) => {
                self = self.cleared(&stage, parent_path)?;
                on_unlistable = OnUnlistable::Fail;
                Some(plan)
            }
            Err(e) => {
                return Err(self.fail(
                    &e,
                    "failed to read the access control list the staging directory inherited",
                    parent_path,
                ));
            }
        };
        self = self.emptied(&stage, on_unlistable, parent_path)?;
        let inheritance = plan.as_ref().map(AclPlan::inheritance);
        match Self::probe_umask(&stage, plan.unwrap_or(AclPlan::None)) {
            Ok(fresh) => self.fresh = Some(fresh),
            Err(e) => return Err(self.fail(&e, "failed to probe the umask", parent_path)),
        }
        match inheritance {
            Some(inheritance) => self.seeded(SeedSource::Parent, &inheritance, parent_path),
            None => Ok(self),
        }
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        clippy::needless_pass_by_value,
        reason = "keeps the call site platform-neutral"
    )]
    fn prepared(mut self, seed: Seed, _parent_path: &Path) -> Result<Self> {
        if !matches!(
            seed,
            Seed::Existing {
                probe: UmaskProbe::Skip,
                ..
            }
        ) && let Ok(fresh) = self.probe_umask()
        {
            self.fresh = Some(fresh);
        }
        Ok(self)
    }

    /// Removes the directory and turns `error` into the failure of the run,
    /// naming what survived the removal.
    #[cfg(unix)]
    fn fail(self, error: &io::Error, context: &'static str, path: &Path) -> ArchiveError {
        ArchiveError::Io(io_context(error, context, path)).rolled_back_with(self.discard())
    }

    /// Removes the ACL the directory inherited from the parent it was created
    /// in, before anything is extracted into it.
    ///
    /// A directory that fills or replaces an existing destination takes that
    /// destination's access control, never the parent's: an inherited entry
    /// would make the published root, and everything extracted under it,
    /// more permissive than the destination.
    #[cfg(unix)]
    fn cleared(self, stage: &VerifiedStage, parent_path: &Path) -> Result<Self> {
        match acl::clear_inherited(stage) {
            Ok(()) => Ok(self),
            Err(e) => Err(self.fail(
                &e,
                "failed to clear the access control list the staging directory inherited",
                parent_path,
            )),
        }
    }

    /// Opens the directory through the pinned parent, failing the run when it
    /// is not the one that was created.
    #[cfg(unix)]
    fn opened(self, parent_path: &Path) -> Result<(Self, VerifiedStage)> {
        match self.open_verified() {
            Ok(stage) => Ok((self, stage)),
            Err(e) => Err(self.fail(&e, "failed to open the staging directory", parent_path)),
        }
    }

    /// Proves the cleared directory holds nothing, so what the run publishes
    /// is only what it extracted; an entry planted meanwhile fails the run.
    ///
    /// On macOS the proof also lets a rollback strip the deny entries the
    /// run's own children inherited (see `OwnContents`).
    #[cfg(unix)]
    #[cfg_attr(
        not(target_os = "macos"),
        expect(
            unused_mut,
            reason = "only macOS records that the stage holds the run's own entries"
        )
    )]
    fn emptied(
        mut self,
        stage: &VerifiedStage,
        on_unlistable: OnUnlistable,
        parent_path: &Path,
    ) -> Result<Self> {
        match stage.ensure_empty() {
            Ok(()) => {
                #[cfg(target_os = "macos")]
                {
                    self.own = Some(OwnContents(()));
                }
                Ok(self)
            }
            Err(NotEmpty::Planted) => Err(self.fail(
                &io::Error::other("the staging directory is not empty"),
                "the staging directory was written into before the extraction",
                parent_path,
            )),
            // As before the check existed: the run goes on, but without the
            // proof that lets a rollback sweep.
            Err(NotEmpty::Unlistable) if on_unlistable == OnUnlistable::Continue => Ok(self),
            Err(NotEmpty::Unlistable) => Err(self.fail(
                &io::Error::other("the staging directory cannot be listed"),
                "failed to check that the staging directory is empty after clearing its access control list",
                parent_path,
            )),
        }
    }

    /// Writes `inheritance` onto the cleared directory, so its children
    /// inherit what an in-place extraction's would.
    ///
    /// A write that fails is cleared again and recorded as
    /// [`Inherited::Withheld`]; when that clear fails too the run fails, as a
    /// directory with half an ACL must not be extracted into.
    #[cfg(unix)]
    fn seeded(
        mut self,
        source: SeedSource,
        inheritance: &Inheritance,
        parent_path: &Path,
    ) -> Result<Self> {
        if let Inheritance::Withheld(reason) = inheritance {
            self.inherited = Inherited::Withheld(*reason);
            return Ok(self);
        }
        let stage;
        (self, stage) = self.opened(parent_path)?;
        self.inherited = match acl::stage(&stage, inheritance) {
            Ok(()) => match source {
                SeedSource::Parent => Inherited::Parent,
                SeedSource::Destination(id) if matches!(inheritance, Inheritance::None) => {
                    Inherited::Destination(id)
                }
                SeedSource::Destination(id) => Inherited::Seeded(id),
            },
            Err(_) => match acl::clear_inherited(&stage) {
                Ok(()) => Inherited::Withheld(NarrowingReason::AclCopyFailed),
                Err(e) => {
                    return Err(self.fail(
                        &e,
                        "failed to clear the access control list of the staging directory",
                        parent_path,
                    ));
                }
            },
        };
        Ok(self)
    }

    /// Opens the directory through the pinned parent, which must still be the
    /// one that was created.
    ///
    /// # Errors
    ///
    /// The I/O error of opening it, or an error when it was replaced.
    #[cfg(unix)]
    pub(super) fn open_verified(&self) -> io::Result<VerifiedStage> {
        let dir = self.parent.open_dir_for_attributes(self.name.as_leaf())?;
        if FileIdentity::of_file(&dir).check(self.id) != IdentityCheck::Same {
            return Err(io::Error::other("the staging directory was replaced"));
        }
        Ok(VerifiedStage(dir))
    }

    /// The staging directory's logical path.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Renames the staging directory to `destination` within its parent, and
    /// disarms the guard on success. On failure the directory stays and is
    /// still guarded.
    ///
    /// # Errors
    ///
    /// The rename's I/O error.
    pub(super) fn publish(&mut self, destination: &LeafBuf) -> io::Result<Published> {
        self.parent
            .rename_dir_within(self.name.as_leaf(), destination.as_leaf())?;
        self.armed = false;
        Ok(Published(()))
    }

    /// Removes the staging directory and says what survived the removal.
    ///
    /// On Unix the contents go through the descriptor the stage was claimed
    /// through, and the name is unlinked only while it still has the stage's
    /// identity, so nothing found at the name by then is removed. The survival
    /// check is relative to the pinned parent and names
    /// the entry from a descriptor on the entry itself.
    pub(super) fn discard(mut self) -> Option<StagingLeftover> {
        self.armed = false;
        self.remove_tree();
        match self.parent.status(self.name.as_leaf()) {
            Ok(None) => None,
            Ok(Some(observed)) if observed.identity.check(self.id) == IdentityCheck::Different => {
                None
            }
            Ok(Some(_)) | Err(_) => Some(StagingLeftover::new(
                self.parent
                    .entry_path(self.name.as_leaf())
                    .unwrap_or_else(|| self.path.clone()),
            )),
        }
    }

    /// [`explaining_umask`] for a run that extracted into this directory.
    #[cfg(unix)]
    pub(super) fn explaining_umask(&self, error: ArchiveError) -> ArchiveError {
        explaining_umask(|| VettedDir::reopen_at(self.pin.as_file()), error)
    }

    /// Platforms without Unix modes have no umask to explain.
    #[cfg(not(unix))]
    #[expect(clippy::unused_self, reason = "keeps the call sites platform-neutral")]
    pub(super) const fn explaining_umask(&self, error: ArchiveError) -> ArchiveError {
        error
    }

    #[cfg(unix)]
    fn remove_tree(&self) {
        self.reset_private();
        // The survival check in `discard` reports a removal that failed.
        #[cfg_attr(
            not(target_os = "macos"),
            expect(unused_variables, reason = "only macOS sweeps what is left")
        )]
        let emptied = super::remove::remove_children(self.pin.as_file());
        #[cfg(target_os = "macos")]
        if !emptied {
            self.sweep_own_contents();
        }
        self.remove_while_created();
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::disallowed_methods,
        reason = "removes the private staging directory; std's removal does not follow symlinks"
    )]
    fn remove_tree(&self) {
        self.reset_private();
        // The survival check in `discard` reports a removal that failed.
        let _ = std::fs::remove_dir_all(&self.path);
    }

    /// Unlinks the directory's name while it still has the identity the
    /// directory was claimed with. Best effort, as the removal it follows.
    #[cfg(unix)]
    fn remove_while_created(&self) {
        let still_created = matches!(
            self.parent.status(self.name.as_leaf()),
            Ok(Some(observed)) if observed.identity.check(self.id) == IdentityCheck::Same
        );
        if still_created {
            let _ = self.parent.remove_dir(self.name.as_leaf());
        }
    }

    /// Unlinks the entries of the run that inherited a deny entry the removal
    /// stopped at. Best effort, as the removal it follows.
    #[cfg(target_os = "macos")]
    fn sweep_own_contents(&self) {
        if let Some(own) = &self.own {
            super::sweep::sweep(&self.pin, own, &self.ledger);
        }
    }

    /// Restores the proof `adopt` took, when the adopted root still rules out
    /// anyone else writing to it: owned by the caller, no group or world write
    /// bit, and every ACL entry for children only. Drops it otherwise.
    #[cfg(target_os = "macos")]
    pub(super) fn keep_own_after_adoption(&mut self, own: Option<OwnContents>) {
        let closed = rustix::fs::fstat(self.pin.as_file()).is_ok_and(|stat| {
            let mode = EntryMode::of_stat(&stat);
            mode.is_owned_by_caller() && !DirMode::of_destination(mode).has_foreign_write()
        }) && super::acl::only_inherit_entries(self.pin.as_file());
        self.own = own.filter(|_| closed);
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if self.armed {
            self.remove_tree();
        }
    }
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    fn pin_of(temp: &TempDir) -> (Rc<VettedDir>, PathBuf) {
        let parent = temp.path().canonicalize().unwrap();
        (Rc::new(VettedDir::open_path(&parent).unwrap()), parent)
    }

    /// A staging directory created and claimed, but not yet prepared: the
    /// window in which another user could plant something.
    fn claimed(pin: &Rc<VettedDir>, parent: &Path) -> StagingDir {
        let name = LeafBuf::random(STAGING_PREFIX);
        pin.make_private_dir(name.as_leaf()).unwrap();
        StagingDir::claim(Rc::clone(pin), StagingSite::at(parent), name).unwrap()
    }

    fn seeds() -> [Seed; 3] {
        [
            Seed::Absent,
            Seed::fill_empty(FileIdentity::Unknown, Inheritance::None),
            Seed::replace(FileIdentity::Unknown, Inheritance::None),
        ]
    }

    fn staging_names(parent: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(STAGING_PREFIX))
            .collect()
    }

    #[test]
    fn a_file_planted_in_a_claimed_stage_fails_the_run_and_removes_the_stage() {
        for seed in seeds() {
            let temp = TempDir::new().unwrap();
            let (pin, parent) = pin_of(&temp);
            let stage = claimed(&pin, &parent);
            std::fs::write(stage.path().join("planted"), b"x").unwrap();

            let error = stage.prepared(seed, &parent).err().unwrap();

            assert!(error.to_string().contains("written into"), "{error}");
            assert_eq!(staging_names(&parent), Vec::<std::ffi::OsString>::new());
        }
    }

    #[test]
    fn a_stage_replaced_under_its_name_is_not_opened() {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let stage = claimed(&pin, &parent);
        let moved = parent.join("moved");
        std::fs::rename(stage.path(), &moved).unwrap();
        std::fs::create_dir(stage.path()).unwrap();
        #[cfg(target_os = "macos")]
        super::super::test_acl::add_ace(stage.path(), "everyone allow list");

        assert!(stage.open_verified().is_err());

        #[cfg(target_os = "macos")]
        assert_eq!(super::super::test_acl::aces_of(stage.path()).len(), 1);
        assert!(moved.is_dir());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_stage_that_cannot_be_listed_goes_on_without_the_sweep_proof() {
        use super::super::test_acl::AclCleanup;
        use super::super::test_acl::add_ace;

        let temp = TempDir::new().unwrap();
        let _cleanup = AclCleanup(temp.path());
        let (pin, parent) = pin_of(&temp);
        let stage = claimed(&pin, &parent);
        add_ace(stage.path(), "everyone deny list");
        let opened = stage.open_verified().unwrap();

        std::assert_matches!(opened.ensure_empty(), Err(NotEmpty::Unlistable));
        let stage = stage
            .emptied(&opened, OnUnlistable::Continue, &parent)
            .ok()
            .unwrap();

        assert!(stage.own.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_stage_that_cannot_be_listed_after_its_inherited_acl_was_cleared_fails_the_run() {
        use super::super::test_acl::AclCleanup;
        use super::super::test_acl::add_ace;

        let temp = TempDir::new().unwrap();
        let _cleanup = AclCleanup(temp.path());
        let (pin, parent) = pin_of(&temp);
        let stage = claimed(&pin, &parent);
        add_ace(stage.path(), "everyone deny list");
        let opened = stage.open_verified().unwrap();

        let error = stage
            .emptied(&opened, OnUnlistable::Fail, &parent)
            .err()
            .unwrap();

        assert!(error.to_string().contains("cannot be listed"), "{error}");
        assert!(!error.to_string().contains("written into"), "{error}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_hard_link_planted_in_a_claimed_stage_is_neither_cleared_nor_swept() {
        use super::super::test_acl::AclCleanup;
        use super::super::test_acl::aces_of;
        use super::super::test_acl::add_ace;

        let temp = TempDir::new().unwrap();
        let _cleanup = AclCleanup(temp.path());
        let root = temp.path().canonicalize().unwrap();
        let parent = root.join("parent");
        std::fs::create_dir(&parent).unwrap();
        add_ace(
            &parent,
            "everyone deny delete,file_inherit,directory_inherit",
        );
        let victim = root.join("victim");
        std::fs::write(&victim, b"x").unwrap();
        add_ace(&victim, "everyone deny delete");
        let pin = Rc::new(VettedDir::open_path(&parent).unwrap());
        let stage = claimed(&pin, &parent);
        std::fs::hard_link(&victim, stage.path().join("link")).unwrap();

        let error = stage.prepared(Seed::Absent, &parent).err().unwrap();

        let ArchiveError::PartialExtraction(partial) = &error else {
            panic!("expected a partial extraction, got {error}");
        };
        assert!(partial.leftover().is_some(), "the link cannot be unlinked");
        assert_eq!(aces_of(&victim), ["group:everyone deny delete"]);
    }

    /// Makes `name` in `pin`, moves that directory to `moved` and puts a
    /// directory of `mode` at the name.
    fn replaced_at_name(pin: &VettedDir, parent: &Path, mode: u32) -> (LeafBuf, PathBuf) {
        let name = LeafBuf::random(STAGING_PREFIX);
        pin.make_private_dir(name.as_leaf()).unwrap();
        let at = parent.join(&name);
        let moved = parent.join("moved");
        std::fs::rename(&at, &moved).unwrap();
        std::fs::create_dir(&at).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
        (name, moved)
    }

    #[test]
    fn a_directory_open_to_others_is_not_claimed() {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let (name, moved) = replaced_at_name(&pin, &parent, 0o755);
        let at = parent.join(&name);

        assert!(StagingDir::claim(Rc::clone(&pin), StagingSite::at(&parent), name).is_err());

        assert!(
            !at.exists(),
            "the empty directory that was checked is removed"
        );
        assert!(moved.is_dir(), "a directory that was not checked is kept");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_directory_with_an_explicit_entry_is_not_claimed() {
        use super::super::test_acl::AclCleanup;
        use super::super::test_acl::add_ace;

        let temp = TempDir::new().unwrap();
        let _cleanup = AclCleanup(temp.path());
        let (pin, parent) = pin_of(&temp);
        let (name, _moved) = replaced_at_name(&pin, &parent, 0o700);
        add_ace(&parent.join(&name), "everyone allow list");

        assert!(StagingDir::claim(Rc::clone(&pin), StagingSite::at(&parent), name).is_err());
    }

    #[test]
    fn the_umask_probe_runs_in_the_verified_directory() {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let stage = claimed(&pin, &parent);
        let opened = stage.open_verified().unwrap();
        let moved = parent.join("moved");
        std::fs::rename(stage.path(), &moved).unwrap();
        std::fs::create_dir(stage.path()).unwrap();
        std::fs::set_permissions(stage.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

        let probed = StagingDir::probe_umask(&opened, AclPlan::None);

        std::fs::set_permissions(stage.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(probed.is_ok());
        assert!(std::fs::read_dir(stage.path()).unwrap().next().is_none());
        assert!(std::fs::read_dir(&moved).unwrap().next().is_none());
    }

    #[test]
    fn a_refused_claim_removes_the_empty_directory_it_checked() {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let name = LeafBuf::random(STAGING_PREFIX);
        pin.make_private_dir(name.as_leaf()).unwrap();
        let at = parent.join(&name);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();

        let refused = StagingDir::claim(Rc::clone(&pin), StagingSite::at(&parent), name)
            .err()
            .unwrap();

        assert!(refused.leftover.is_none());
        assert!(!at.exists());
    }

    #[test]
    fn a_refused_claim_names_a_directory_it_cannot_remove() {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let name = LeafBuf::random(STAGING_PREFIX);
        pin.make_private_dir(name.as_leaf()).unwrap();
        let at = parent.join(&name);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = std::fs::File::open(&at).unwrap();
        std::fs::write(at.join("kept"), b"x").unwrap();

        let leftover = StagingDir::remove_refused(&pin, &at, &name, &file);

        assert_eq!(leftover.unwrap().path, at);
        assert!(at.join("kept").exists());
    }

    const UMASK_CHILD_DIR: &str = "EXARCH_STAGING_UMASK_DIR";
    const UMASK_CHILD_ARCHIVE: &str = "EXARCH_STAGING_UMASK_ARCHIVE";
    const UMASK_CHILD_EXPECTED: &str = "EXARCH_STAGING_UMASK_EXPECTED";

    fn make_flat_tar(path: &Path) {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "hello.txt", &b"hello"[..])
            .unwrap();
        std::fs::write(path, builder.into_inner().unwrap()).unwrap();
    }

    fn make_nested_tar(path: &Path) {
        let mut builder = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(0o755);
        dir.set_cksum();
        builder
            .append_data(&mut dir, "sub/", std::io::empty())
            .unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_size(5);
        file.set_mode(0o644);
        file.set_cksum();
        builder
            .append_data(&mut file, "sub/hello.txt", &b"hello"[..])
            .unwrap();
        std::fs::write(path, builder.into_inner().unwrap()).unwrap();
    }

    fn run_in_umask(umask: &str, test_name: &str, dir: &Path, archive: &Path, expected_mode: u32) {
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                "umask \"$1\"; exec \"$2\" --exact \"$3\" --nocapture",
                "sh",
                umask,
            ])
            .arg(std::env::current_exe().unwrap())
            .arg(test_name)
            .env(UMASK_CHILD_DIR, dir)
            .env(UMASK_CHILD_ARCHIVE, archive)
            .env(UMASK_CHILD_EXPECTED, format!("{expected_mode:o}"))
            .output()
            .unwrap();
        // `cargo llvm-cov` child processes write `.profraw` files subject to
        // the child's umask, leaving `0000`/`0200` files unreadable by
        // `llvm-profdata merge`.
        if let Some(prof_env) = std::env::var_os("LLVM_PROFILE_FILE")
            && let Some(prof_dir) = Path::new(&prof_env).parent()
            && let Ok(entries) = std::fs::read_dir(prof_dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "profraw")
                    && let Ok(meta) = std::fs::metadata(&path)
                {
                    let mode = meta.permissions().mode();
                    if mode & 0o600 != 0o600 {
                        let _ = std::fs::set_permissions(
                            &path,
                            std::fs::Permissions::from_mode((mode & 0o777) | 0o600),
                        );
                    }
                }
            }
        }
        assert!(
            output.status.success(),
            "child under umask {umask} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn atomic_extract_succeeds_under_owner_restricting_umasks() {
        const TEST_NAME: &str =
            "staging::dir::tests::atomic_extract_succeeds_under_owner_restricting_umasks";

        if let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) {
            let parent = PathBuf::from(dir);
            let archive = PathBuf::from(std::env::var_os(UMASK_CHILD_ARCHIVE).unwrap());
            let expected_mode =
                u32::from_str_radix(&std::env::var(UMASK_CHILD_EXPECTED).unwrap(), 8).unwrap();

            // Absent destination: exercises claim + probe_umask + publish.
            let out = parent.join("out");
            crate::ExtractRequest::new(&crate::SecurityConfig::default())
                .with_options(
                    crate::ExtractionOptions::default().with_staging(crate::Staging::Atomic),
                )
                .extract(&archive, &out)
                .unwrap();
            let actual_mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            // The published root also gets owner write and search.
            assert_eq!(actual_mode, expected_mode | 0o300);
            assert_eq!(staging_names(&parent), Vec::<std::ffi::OsString>::new());

            // Restore owner access so we can verify contents and let TempDir
            // clean up.
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
            let extracted_file = out.join("hello.txt");
            let file_mode = std::fs::metadata(&extracted_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o644 & expected_mode);
            std::fs::set_permissions(&extracted_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            assert_eq!(std::fs::read_to_string(&extracted_file).unwrap(), "hello");

            // Also verify StagingDir::create produces a usable 0700 stage for
            // Fill-empty and replace under the same umask.
            let pin = Rc::new(VettedDir::open_path(&parent).unwrap());
            for seed in [
                Seed::fill_empty(FileIdentity::Unknown, Inheritance::None),
                Seed::replace(FileIdentity::Unknown, Inheritance::None),
            ] {
                let stage =
                    StagingDir::create(Rc::clone(&pin), StagingSite::at(&parent), seed).unwrap();
                let stage_mode = std::fs::metadata(stage.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(stage_mode, 0o700);
                assert!(stage.discard().is_none());
            }
            return;
        }

        for (umask, expected_mode) in [("0277", 0o500), ("0177", 0o600), ("0477", 0o300)] {
            let temp = TempDir::new().unwrap();
            let work = temp.path().canonicalize().unwrap();
            let archive = work.join("test.tar");
            make_flat_tar(&archive);
            run_in_umask(umask, TEST_NAME, &work, &archive, expected_mode);
        }
    }

    #[test]
    fn umask_removing_all_owner_access_succeeds_or_explains_umask() {
        const TEST_NAME: &str =
            "staging::dir::tests::umask_removing_all_owner_access_succeeds_or_explains_umask";

        if let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) {
            let parent = PathBuf::from(dir);
            let archive = PathBuf::from(std::env::var_os(UMASK_CHILD_ARCHIVE).unwrap());
            let out = parent.join("out");
            let result = crate::ExtractRequest::new(&crate::SecurityConfig::default())
                .with_options(
                    crate::ExtractionOptions::default().with_staging(crate::Staging::Atomic),
                )
                .extract(&archive, &out);

            assert_eq!(staging_names(&parent), Vec::<std::ffi::OsString>::new());

            match result {
                Ok(_) => {
                    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
                    assert_eq!(mode, 0o300);
                    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
                    let extracted_file = out.join("hello.txt");
                    std::fs::set_permissions(
                        &extracted_file,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .unwrap();
                    assert_eq!(std::fs::read_to_string(&extracted_file).unwrap(), "hello");
                }
                Err(ArchiveError::DestinationNotAccessible {
                    step: DestinationStep::Stage,
                    error,
                    ..
                }) => {
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    let msg = error.to_string();
                    assert!(
                        msg.contains("umask"),
                        "expected umask explanation, got: {msg}"
                    );
                    assert!(
                        msg.contains("0000"),
                        "expected created mode in message, got: {msg}"
                    );
                    assert!(!out.exists());
                }
                Err(other) => panic!("unexpected error under umask 0777: {other}"),
            }
            return;
        }

        let temp = TempDir::new().unwrap();
        let work = temp.path().canonicalize().unwrap();
        let archive = work.join("test.tar");
        make_flat_tar(&archive);
        run_in_umask("0777", TEST_NAME, &work, &archive, 0o000);
    }

    #[test]
    fn atomic_extract_with_subdirectory_under_owner_restricting_umask_explains_and_cleans_up() {
        const TEST_NAME: &str = "staging::dir::tests::atomic_extract_with_subdirectory_under_owner_restricting_umask_explains_and_cleans_up";

        if let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) {
            let parent = PathBuf::from(dir);
            let archive = PathBuf::from(std::env::var_os(UMASK_CHILD_ARCHIVE).unwrap());
            let out = parent.join("out");

            let error = crate::ExtractRequest::new(&crate::SecurityConfig::default())
                .with_options(
                    crate::ExtractionOptions::default().with_staging(crate::Staging::Atomic),
                )
                .extract(&archive, &out)
                .unwrap_err();

            let message = error.to_string();
            assert!(
                message.contains("umask"),
                "expected umask explanation: {message}"
            );
            assert_eq!(staging_names(&parent), Vec::<std::ffi::OsString>::new());
            assert!(!out.exists());
            return;
        }

        for umask in ["0177", "0277", "0227", "0127", "0377", "0677"] {
            let temp = TempDir::new().unwrap();
            let work = temp.path().canonicalize().unwrap();
            let archive = work.join("test.tar");
            make_nested_tar(&archive);
            run_in_umask(umask, TEST_NAME, &work, &archive, 0o000);
        }
    }

    #[test]
    fn atomic_extract_with_subdirectory_succeeds_under_umask_0477() {
        const TEST_NAME: &str =
            "staging::dir::tests::atomic_extract_with_subdirectory_succeeds_under_umask_0477";

        if let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) {
            let parent = PathBuf::from(dir);
            let archive = PathBuf::from(std::env::var_os(UMASK_CHILD_ARCHIVE).unwrap());
            let out = parent.join("out");

            crate::ExtractRequest::new(&crate::SecurityConfig::default())
                .with_options(
                    crate::ExtractionOptions::default().with_staging(crate::Staging::Atomic),
                )
                .extract(&archive, &out)
                .unwrap();

            assert_eq!(staging_names(&parent), Vec::<std::ffi::OsString>::new());
            for dir in [out.join("sub"), out.clone()] {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            std::fs::set_permissions(
                out.join("sub/hello.txt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            assert_eq!(
                std::fs::read_to_string(out.join("sub/hello.txt")).unwrap(),
                "hello"
            );
            return;
        }

        let temp = TempDir::new().unwrap();
        let work = temp.path().canonicalize().unwrap();
        let archive = work.join("test.tar");
        make_nested_tar(&archive);
        run_in_umask("0477", TEST_NAME, &work, &archive, 0o300);
    }

    #[test]
    fn explaining_umask_keeps_the_report_and_writes_of_a_partial_extraction() {
        const TEST_NAME: &str = "staging::dir::tests::explaining_umask_keeps_the_report_and_writes_of_a_partial_extraction";

        if let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) {
            let parent = PathBuf::from(dir);
            let pin = Rc::new(VettedDir::open_path(&parent).unwrap());
            let stage = StagingDir::create(pin, StagingSite::at(&parent), Seed::Absent).unwrap();
            let report = crate::ExtractionReport {
                directories_created: 3,
                ..crate::ExtractionReport::default()
            };
            let refusal = io::Error::new(io::ErrorKind::PermissionDenied, "original");
            let partial = ArchiveError::PartialExtraction(crate::Partial::new(
                ArchiveError::Io(refusal),
                report,
                crate::PartialWrites::RolledBack,
            ));

            let ArchiveError::PartialExtraction(explained) = stage.explaining_umask(partial) else {
                panic!("the partial extraction was unwrapped");
            };

            assert!(explained.cause().to_string().contains("umask"));
            assert_eq!(explained.report().directories_created, 3);
            assert_eq!(explained.writes(), crate::PartialWrites::RolledBack);
            assert!(stage.discard().is_none());
            return;
        }

        let temp = TempDir::new().unwrap();
        let work = temp.path().canonicalize().unwrap();
        run_in_umask("0177", TEST_NAME, &work, &work.join("unused"), 0o600);
    }

    #[test]
    fn a_permission_refusal_is_left_alone_under_a_umask_that_keeps_owner_access() {
        const TEST_NAME: &str = "staging::dir::tests::a_permission_refusal_is_left_alone_under_a_umask_that_keeps_owner_access";

        if let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) {
            let parent = PathBuf::from(dir);
            let pin = Rc::new(VettedDir::open_path(&parent).unwrap());
            let stage = StagingDir::create(pin, StagingSite::at(&parent), Seed::Absent).unwrap();

            let refusal = io::Error::new(io::ErrorKind::PermissionDenied, "original");
            let error = stage.explaining_umask(ArchiveError::Io(refusal));

            assert_eq!(error.to_string(), "I/O error: original");
            assert!(stage.discard().is_none());
            return;
        }

        let temp = TempDir::new().unwrap();
        let work = temp.path().canonicalize().unwrap();
        run_in_umask("0022", TEST_NAME, &work, &work.join("unused"), 0o755);
    }

    #[test]
    fn restoring_owner_access_keeps_group_and_sticky_bits_and_drops_setuid() {
        let mode = DirMode::of_destination(EntryMode::for_test(
            0o7000,
            crate::formats::pinned_dir::Uid::from_raw(0),
            crate::formats::pinned_dir::Gid::from_raw(0),
        ));

        assert_eq!(mode.restored_private().as_u32(), 0o3700);
    }

    fn claim_preserving_setgid(restricted_mode: u32) {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let name = LeafBuf::random(STAGING_PREFIX);
        pin.make_private_dir(name.as_leaf()).unwrap();
        let at = parent.join(&name);
        let _ = rustix::fs::chown(&at, None, Some(rustix::process::getgid()));
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(restricted_mode)).unwrap();
        let before = std::fs::metadata(&at).unwrap().permissions().mode() & 0o7777;
        if before != restricted_mode {
            return;
        }

        let stage = StagingDir::claim(Rc::clone(&pin), StagingSite::at(&parent), name).unwrap();
        let after = std::fs::metadata(stage.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(after, 0o2700);
        assert!(stage.discard().is_none());
    }

    #[test]
    fn owner_bit_recovery_preserves_setgid_on_opened_stage() {
        claim_preserving_setgid(0o2500);
        assert!(
            umask_error(DirMode::of_destination(EntryMode::for_test(
                0o2500,
                crate::formats::pinned_dir::Uid::from_raw(0),
                crate::formats::pinned_dir::Gid::from_raw(0),
            )))
            .to_string()
            .contains("2500")
        );
    }

    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "illumos",
    ))]
    #[test]
    fn owner_bit_recovery_preserves_setgid_on_restricted_stage() {
        let restricted = if cfg!(any(target_os = "linux", target_os = "android")) {
            0o2100
        } else {
            0o2400
        };
        claim_preserving_setgid(restricted);
    }

    #[test]
    fn unopenable_error_ignores_directory_open_to_others() {
        let temp = TempDir::new().unwrap();
        let (pin, parent) = pin_of(&temp);
        let name = LeafBuf::random(STAGING_PREFIX);
        pin.make_private_dir(name.as_leaf()).unwrap();
        let at = parent.join(&name);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o077)).unwrap();

        let error = unopenable_error(
            &pin,
            &name,
            io::Error::new(io::ErrorKind::PermissionDenied, "original error"),
        );

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "original error");
        assert!(!at.exists());
    }
}
