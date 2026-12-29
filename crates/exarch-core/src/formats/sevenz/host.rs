//! 7z extraction onto the host filesystem.
//!
//! [`SevenZHostTarget`] is a [`HostTarget`] that writes a file over an
//! existing regular file through a temp file and a rename, so a decode failure
//! cannot leave a truncated file where the original stood.

use std::collections::HashSet;
use std::io::ErrorKind;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;

use super::extract::FilePlan;
use super::extract::PrePass;
use super::extract::SevenZTarget;
use super::sink::with_detached_pre_pass;
use super::write::Destination;
use super::write::lstat_dest;
use super::write::refuse_undecoded_target_in;
use super::write::write_file_direct;
use super::write::write_file_with_permit;
use crate::ArchiveError;
use crate::ExistingFiles;
use crate::LinkKind;
use crate::OccupiedBy;
use crate::PathModel;
use crate::Result;
use crate::SecurityConfig;
use crate::SinkOptions;
use crate::formats::common;
use crate::formats::common::FileWrite;
use crate::formats::dir_walker::DirWalker;
use crate::formats::occupant::KeptOccupant;
use crate::formats::occupant::OccupantAction;
use crate::formats::occupant::OccupantPolicy;
use crate::formats::occupant::OccupiedSite;
use crate::formats::occupant::ReplacePermit;
use crate::formats::occupant::kept_occupant_refusal;
use crate::formats::occupant::replaces_symlink;
use crate::formats::output_root::OutputRoot;
use crate::formats::pinned_dir::Leaf;
use crate::formats::pinned_dir::PinnedRoot;
use crate::formats::pinned_dir::VettedDir;
use crate::formats::run_record::Maker;
use crate::formats::short_name;
use crate::formats::source_fault::ReadFaults;
use crate::formats::target::Admission;
use crate::formats::target::ExtractTarget;
use crate::formats::target::FileRequest;
use crate::formats::target::HostParent;
use crate::formats::target::HostTarget;
use crate::formats::target::Tally;
use crate::listed::destination::InPlace;
use crate::listed::destination::open_destination;
use crate::security::admitted::EntrySize;
use crate::security::admitted::ValidatedFile;
use crate::security::admitted::ValidatedHardlink;
use crate::security::context::ValidationContext;
use crate::security::fs_view::Containment;
use crate::security::fs_view::FsView;
use crate::security::fs_view::HostFs;
use crate::security::fs_view::Occupant;
use crate::security::hardlink::HardlinkPlan;
use crate::security::validator::EntryPath;
use crate::security::validator::Gated;
use crate::security::validator::LinkTargetSource;
use crate::security::validator::ValidatorCore;
use crate::selection::EntryShape;
use crate::selection::LandingName;
use crate::types::DestDir;
use crate::types::SafePath;
use crate::types::SafeSymlink;
use crate::types::safe_path::Unvetted;

/// What one lstat finds at a file's destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestOccupancy {
    Vacant,
    RegularFile,
    Symlink,
    Directory,
}

impl DestOccupancy {
    fn of(occupant: Option<Occupant>) -> Self {
        match occupant {
            None => Self::Vacant,
            Some(Occupant::File) => Self::RegularFile,
            Some(Occupant::Symlink) => Self::Symlink,
            Some(Occupant::Directory) => Self::Directory,
        }
    }

    /// Looks at `leaf` in `parent` without following a symlink, so a dangling
    /// link counts as occupied.
    fn probe(parent: &VettedDir, leaf: Leaf<'_>) -> std::io::Result<Self> {
        parent.probe(leaf).map(Self::of)
    }

    /// Path-based variant for the pre-pass, whose result only decides whether
    /// to skip or refuse an entry before anything is written; the write
    /// re-probes relative to its pinned parent.
    fn probe_path(dest_path: &Path) -> std::io::Result<Self> {
        Ok(Self::of(
            lstat_dest(dest_path)?.map(|meta| meta.file_type().into()),
        ))
    }

    const fn occupant(self) -> Option<Occupant> {
        match self {
            Self::Vacant => None,
            Self::RegularFile => Some(Occupant::File),
            Self::Symlink => Some(Occupant::Symlink),
            Self::Directory => Some(Occupant::Directory),
        }
    }

    const fn is_occupied(self) -> bool {
        !matches!(self, Self::Vacant)
    }

    /// A pre-existing symlink that is refused rather than unlinked and written
    /// under its name, as TAR and ZIP refuse it on every host.
    fn kept_symlink(self) -> Option<KeptOccupant> {
        (self == Self::Symlink).then_some(KeptOccupant::Symlink)
    }

    /// How to write over this occupant with the policy's `permit`, or the
    /// occupant that cannot be replaced.
    fn replace_mode(self, permit: ReplacePermit) -> std::result::Result<WriteMode, KeptOccupant> {
        match self {
            Self::Vacant => Ok(WriteMode::CreateNew),
            Self::RegularFile => Ok(WriteMode::ReplaceRegular(permit)),
            Self::Symlink => Err(KeptOccupant::Symlink),
            Self::Directory => Err(KeptOccupant::Directory),
        }
    }
}

/// How an admitted file reaches its destination.
#[derive(Debug)]
enum WriteMode {
    /// Nothing is there: open the destination itself with `O_EXCL`.
    CreateNew,
    /// A regular file is there: replace it through a temp file and a rename,
    /// as the permit allows.
    ReplaceRegular(ReplacePermit),
}

/// A file the 7z host admitted, with the way to write it.
#[derive(Debug)]
pub(super) struct SevenZAdmittedFile {
    file: ValidatedFile<HostParent>,
    write_mode: WriteMode,
    parent: VettedDir,
}

/// A host destination for 7z extraction.
pub(super) struct SevenZHostTarget<'a> {
    inner: HostTarget<'a>,
}

impl<'a> SevenZHostTarget<'a> {
    /// Creates the output directory if needed and a target writing into it.
    pub(super) fn create<'o>(
        output: impl Into<OutputRoot<'o>>,
        config: &'a SecurityConfig,
    ) -> Result<Self> {
        Ok(Self {
            inner: HostTarget::create(output, config)?,
        })
    }
}

impl ExtractTarget for SevenZHostTarget<'_> {
    type AdmittedFile = SevenZAdmittedFile;
    type Parent = HostParent;

    fn validate_file(
        &mut self,
        request: FileRequest<'_>,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SevenZAdmittedFile>> {
        let pending = match tally.admission(self.inner.screen_file(request)?, request.path)? {
            Admission::Admit(pending) => pending,
            Admission::Skipped(skipped) => return Ok(Admission::Skipped(skipped)),
        };
        let safe_path = pending.path().clone();
        let (parent, leaf) = self
            .inner
            .dirs()
            .ensure_parent(self.inner.root(), &safe_path)?;
        // Owned because `admit_file` borrows the extractor mutably.
        let parent = parent.into_owned()?;

        let occupancy = DestOccupancy::probe(&parent, leaf)?;
        let write_mode = if occupancy.is_occupied() {
            let root = self.inner.root();
            short_name::vet(root, &parent, safe_path.as_path(), leaf)?;
            let action = OccupantPolicy::of(tally.options).on_occupant(
                EntryShape::File,
                safe_path.as_path(),
                || Ok(occupancy.occupant()),
                || root.created().maker(&parent, leaf, safe_path.as_path()),
                OccupiedSite::Host(root),
            )?;
            match action {
                OccupantAction::Skip => {
                    self.inner.charge_skipped()?;
                    return tally
                        .record_duplicate_skip(safe_path.as_path())
                        .map(Admission::Skipped);
                }
                OccupantAction::Replace(permit) => {
                    occupancy.replace_mode(permit).map_err(|kept| {
                        common::kept_refusal_at(kept, &parent, leaf, safe_path.as_path(), root)
                    })?
                }
            }
        } else {
            WriteMode::CreateNew
        };

        // Quota is reserved before anything is removed, so a refusal never
        // destroys a destination it could not replace.
        let file = self.inner.admit_file(pending)?;
        Ok(Admission::Admit(SevenZAdmittedFile {
            file,
            write_mode,
            parent,
        }))
    }

    fn validate_directory(
        &mut self,
        path: &Path,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SafePath<HostParent>>> {
        self.inner.validate_directory(path, size, tally)
    }

    fn validate_symlink<'t>(
        &mut self,
        path: &Path,
        target: impl LinkTargetSource<'t>,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<SafeSymlink<HostParent>>> {
        self.inner.validate_symlink(path, target, size, tally)
    }

    fn validate_hardlink(
        &mut self,
        path: &Path,
        target: &Path,
        size: EntrySize,
        tally: &mut Tally<'_>,
    ) -> Result<Admission<ValidatedHardlink<HostParent>>> {
        self.inner.validate_hardlink(path, target, size, tally)
    }

    fn finish_scan(&mut self) -> Result<()> {
        self.inner.finish_scan()
    }

    fn directory(&mut self, path: &SafePath<HostParent>, tally: &mut Tally<'_>) -> Result<()> {
        self.inner.directory(path, tally)
    }

    fn file<R: Read>(
        &mut self,
        reader: &mut R,
        faults: ReadFaults<'_>,
        admitted: SevenZAdmittedFile,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        let SevenZAdmittedFile {
            file,
            write_mode,
            parent,
        } = admitted;
        let (path, permit, mode) = file.into_parts();
        let (_, leaf) = Leaf::split(path.as_path())?;
        let (copy_buffer, marking) = self.inner.copy_buffer_and_marking();
        let written = match write_mode {
            WriteMode::CreateNew => write_file_direct(
                reader,
                faults,
                Destination {
                    parent: &parent,
                    leaf,
                    marking,
                },
                FileWrite {
                    copy_buffer,
                    permit,
                    mode,
                    progress: &mut *tally.progress,
                },
            )?,
            WriteMode::ReplaceRegular(replace) => write_file_with_permit(
                reader,
                faults,
                Destination {
                    parent: &parent,
                    leaf,
                    marking,
                },
                replace,
                FileWrite {
                    copy_buffer,
                    permit,
                    mode,
                    progress: &mut *tally.progress,
                },
            )?,
        };
        self.inner
            .root()
            .created()
            .note(&parent, leaf, path.as_path());
        tally.record_file(written)
    }

    fn symlink(&mut self, symlink: &SafeSymlink<HostParent>, tally: &mut Tally<'_>) -> Result<()> {
        self.inner.symlink(symlink, tally)
    }

    fn hardlink(
        &mut self,
        link: &Unvetted<'static, HostParent>,
        target: &HardlinkPlan,
        counted: crate::security::quota::EntryCount,
        tally: &mut Tally<'_>,
    ) -> Result<()> {
        self.inner.hardlink(link, target, counted, tally)
    }
}

/// Where the symlink entries that passed the pre-pass land, folded as the host
/// compares names. The write may put a link there and resolve a later entry
/// through it, so the disk says nothing about such an entry yet.
#[derive(Debug, Default)]
struct EarlierLinks {
    landings: HashSet<PathBuf>,
    /// A link lands below an earlier one, so where it ends up is not known.
    nested: bool,
}

impl EarlierLinks {
    fn folded(rel: &Path) -> PathBuf {
        rel.components()
            .map(|component| PathModel::Host.name_key(component.as_os_str()))
            .collect()
    }

    /// Whether a link of the archive may be at `rel` or above it.
    fn reach(&self, rel: &Path) -> bool {
        // Folding allocates, and most archives hold no link.
        !self.landings.is_empty()
            && (self.nested
                || Self::folded(rel)
                    .ancestors()
                    .any(|path| self.landings.contains(path)))
    }

    fn insert(&mut self, rel: &Path) {
        let landing = Self::folded(rel);
        self.nested |= landing
            .ancestors()
            .skip(1)
            .any(|parent| self.landings.contains(parent));
        self.landings.insert(landing);
    }
}

/// The disk as far as the pre-pass can know it: what an earlier link of the
/// archive may replace or redirect reads as absent.
struct LinkBlindFs<'a> {
    dest: &'a Path,
    links: &'a EarlierLinks,
}

impl LinkBlindFs<'_> {
    fn check_known(&self, path: &Path) -> std::io::Result<()> {
        if path
            .strip_prefix(self.dest)
            .is_ok_and(|rel| self.links.reach(rel))
        {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(())
    }
}

impl FsView for LinkBlindFs<'_> {
    type Root = DestDir;

    fn path_model(&self) -> PathModel {
        HostFs.path_model()
    }

    fn exists(&self, path: &Path) -> bool {
        self.check_known(path).is_ok() && HostFs.exists(path)
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.check_known(path).is_ok() && HostFs.is_dir(path)
    }

    fn is_symlink(&self, path: &Path) -> std::io::Result<bool> {
        self.check_known(path)?;
        HostFs.is_symlink(path)
    }

    fn canonicalize(&self, path: &Path, root: &DestDir) -> std::io::Result<Containment> {
        self.check_known(path)?;
        HostFs.canonicalize(path, root)
    }
}

/// The host's pre-pass: paths against the disk as it is now.
struct HostPrePass<'a> {
    core: ValidatorCore<'a>,
    root: &'a PinnedRoot,
    config: &'a SecurityConfig,
    options: SinkOptions,
    earlier_links: EarlierLinks,
}

impl<'a> HostPrePass<'a> {
    fn new(root: &'a PinnedRoot, config: &'a SecurityConfig, options: SinkOptions) -> Self {
        Self {
            core: ValidatorCore::new(config),
            root,
            config,
            options,
            earlier_links: EarlierLinks::default(),
        }
    }

    /// Only a file is final; an earlier entry may yet complete a refused link.
    fn refuse_file_parent(&self, landing: &SafePath) -> Result<()> {
        match DirWalker::new(self.config).vet_unwritten(self.root, &LandingName::of(landing)) {
            Err(refusal @ ArchiveError::DestinationOccupied { .. }) => Err(refusal),
            _ => Ok(()),
        }
    }

    /// Judges what holds a symlink's own landing as the write will, and says
    /// whether the link gets written. An existing symlink there is left to the
    /// write, which alone compares the targets.
    fn judge_link_landing(&self, landing: &SafePath) -> Result<bool> {
        let dest_path = self.root.dest().join(landing);
        let Ok(occupancy) = DestOccupancy::probe_path(&dest_path) else {
            return Ok(true);
        };
        match occupancy {
            DestOccupancy::Vacant => Ok(true),
            DestOccupancy::Symlink => Ok(self.options.existing_files != ExistingFiles::Skip),
            DestOccupancy::RegularFile | DestOccupancy::Directory => {
                let site = OccupiedSite::Host(self.root);
                match OccupantPolicy::of(self.options).on_occupant(
                    EntryShape::Link(LinkKind::Symlink),
                    landing.as_path(),
                    || Ok(occupancy.occupant()),
                    || Maker::Foreign,
                    site,
                )? {
                    OccupantAction::Skip => Ok(false),
                    OccupantAction::Replace(permit) => match occupancy.replace_mode(permit) {
                        Ok(_) => Ok(true),
                        Err(kept) => Err(kept_occupant_refusal(
                            kept,
                            landing.as_path(),
                            || false,
                            site,
                        )),
                    },
                }
            }
        }
    }

    /// Refuses, before anything is written, a path that names an existing
    /// directory or file by an alternate 8.3 spelling. Any other failure of the
    /// walk is left to the write phase, which reports it.
    #[cfg(windows)]
    fn refuse_alternate_spellings(&self, rel: &Path) -> Result<()> {
        if !short_name::has_shaped_component(rel) {
            return Ok(());
        }
        let walked = DirWalker::new(self.config).open_parent(self.root, rel);
        let Some((parent, leaf)) = short_name::only_alias(walked)? else {
            return Ok(());
        };
        if matches!(parent.probe(leaf), Ok(Some(_))) {
            short_name::only_alias(short_name::vet(self.root, &parent, rel, leaf))?;
        }
        Ok(())
    }
}

impl PrePass for HostPrePass<'_> {
    fn validate_path(
        &mut self,
        path: &Path,
        shape: EntryShape,
    ) -> Result<Gated<EntryPath<SafePath>>> {
        let ctx: ValidationContext<LinkBlindFs<'_>> = self.core.context().deferring_leaf_symlink();
        let view = LinkBlindFs {
            dest: self.root.dest().as_path(),
            links: &self.earlier_links,
        };
        self.core
            .route_entry_in(path, shape, self.root.dest(), &view, &ctx)
    }

    fn directory(&mut self, landing: &SafePath) -> Result<()> {
        let rel = landing.as_path();
        #[cfg(windows)]
        self.refuse_alternate_spellings(rel)?;
        if self.earlier_links.reach(rel) {
            return Ok(());
        }
        common::check_directory_occupant(
            self.root,
            DirWalker::new(self.config),
            rel,
            OccupantPolicy::of(self.options),
            |_| OccupiedBy::Existing,
        )?;
        self.refuse_file_parent(landing)
    }

    fn symlink(&mut self, link: &SafePath, file: &sevenz_rust2::ArchiveEntry) -> Result<()> {
        common::require_symlink_creation()?;
        refuse_undecoded_target_in(link, file, self.root.dest(), self.config, &HostFs)?;
        if self.earlier_links.reach(link.as_path()) || self.judge_link_landing(link)? {
            self.earlier_links.insert(link.as_path());
        }
        Ok(())
    }

    fn file(&mut self, safe_path: &SafePath) -> Result<FilePlan> {
        #[cfg(windows)]
        self.refuse_alternate_spellings(safe_path.as_path())?;
        if self.earlier_links.reach(safe_path.as_path()) {
            return Ok(FilePlan::Reserve);
        }
        let dest_path = self.root.dest().join(safe_path);
        let probed = DestOccupancy::probe_path(&dest_path);
        match &probed {
            // A file parent reads as a vacant name on Windows.
            Ok(occupancy) if !occupancy.is_occupied() => self.refuse_file_parent(safe_path)?,
            // The write cannot get past this either, so every verdict of the
            // walk stands.
            Err(error) if error.kind() == ErrorKind::NotADirectory => {
                DirWalker::new(self.config)
                    .vet_unwritten(self.root, &LandingName::of(safe_path))?;
            }
            _ => {}
        }
        let occupancy = probed?;
        if occupancy.is_occupied() {
            let action = OccupantPolicy::of(self.options).on_occupant(
                EntryShape::File,
                safe_path.as_path(),
                || Ok(occupancy.occupant()),
                || Maker::Foreign,
                OccupiedSite::Host(self.root),
            )?;
            if matches!(action, OccupantAction::Skip) {
                return Ok(FilePlan::Skip);
            }
        }
        // Fail here too, before any entry is written, so the pre-pass keeps
        // its no-partial-extraction guarantee for this refusal.
        if occupancy.kept_symlink().is_some() {
            return Err(replaces_symlink(safe_path.as_path(), OccupiedBy::Existing));
        }
        Ok(FilePlan::Reserve)
    }

    fn charge_skipped(&mut self) -> Result<()> {
        self.core.charge_skipped()
    }

    fn reserve_symlink(&mut self, size: u64) -> Result<()> {
        self.core.reserve_symlink(size)
    }

    fn reserve_file(&mut self, size: u64) -> Result<()> {
        self.core.reserve_file(size).map(drop)
    }
}

impl SevenZTarget for SevenZHostTarget<'_> {
    fn with_pre_pass(
        &self,
        config: &SecurityConfig,
        options: SinkOptions,
        run: &mut dyn FnMut(&mut dyn PrePass) -> Result<()>,
    ) -> Result<()> {
        run(&mut HostPrePass::new(self.inner.root(), config, options))
    }
}

/// Runs `run` against the host pre-pass over the destination of `in_place`,
/// for a listing that precedes that extraction. Nothing is written, and a
/// missing destination holds nothing.
pub(super) fn with_destination_pre_pass(
    in_place: InPlace<'_>,
    config: &SecurityConfig,
    run: &mut dyn FnMut(&mut dyn PrePass) -> Result<()>,
) -> Result<()> {
    let Some(root) = open_destination(in_place.dest)? else {
        return with_detached_pre_pass(config, run);
    };
    let options = SinkOptions::default()
        .with_existing_files(in_place.existing_files)
        .under(config);
    run(&mut HostPrePass::new(&root, config, options))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn replace_mode_maps_every_occupancy_explicitly() {
        assert_matches!(
            DestOccupancy::Vacant.replace_mode(ReplacePermit::for_test()),
            Ok(WriteMode::CreateNew)
        );
        assert_matches!(
            DestOccupancy::RegularFile.replace_mode(ReplacePermit::for_test()),
            Ok(WriteMode::ReplaceRegular(_))
        );
        assert_matches!(
            DestOccupancy::Symlink.replace_mode(ReplacePermit::for_test()),
            Err(KeptOccupant::Symlink)
        );
        assert_matches!(
            DestOccupancy::Directory.replace_mode(ReplacePermit::for_test()),
            Err(KeptOccupant::Directory)
        );
    }
}
