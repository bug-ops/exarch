//! Entry validation core.
//!
//! [`ValidatorCore`] coordinates every security validation for archive
//! entries: path, quota, compression ratio, link policy and target. Each
//! extraction target (the host directory, a sink, a listing) drives it and
//! receives one proof token per entry kind from [`crate::security::admitted`].

use std::borrow::Cow;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::OccupiedBy;
use crate::Result;
use crate::SecurityConfig;
use crate::SkipKind;
use crate::Violation;
use crate::formats::common::check_entry_name_limits;
use crate::formats::common::is_extension_allowed;
use crate::formats::occupant::replaces_symlink;
use crate::security::admitted::EntrySize;
use crate::security::admitted::PendingFile;
use crate::security::admitted::ValidatedFile;
use crate::security::admitted::ValidatedHardlink;
use crate::security::admitted::ValidatedSymlink;
use crate::security::context::ValidationContext;
use crate::security::fs_view::FsView;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::ModelRoot as _;
use crate::security::fs_view::NameRule;
use crate::security::fs_view::VirtualRoot;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::first_blocking_ancestor;
use crate::security::hardlink::HardlinkPlan;
use crate::security::hardlink::HardlinkTarget;
use crate::security::hardlink::LinkNames;
use crate::security::hardlink::check_mapped_in;
use crate::security::hardlink::require_hardlinks_allowed;
use crate::security::hardlink::settle_on_tree;
use crate::security::permissions::RawMode;
use crate::security::quota::EntryCount;
use crate::security::quota::QuotaPermit;
use crate::security::quota::QuotaTracker;
use crate::selection::Decision;
use crate::selection::DiskLinks;
use crate::selection::EntryShape;
use crate::selection::IncludeHits;
use crate::selection::LandingClaims;
use crate::selection::LandingName;
use crate::selection::LeftOut;
use crate::selection::OpenedKind;
use crate::selection::Placement;
use crate::selection::SelectionRun;
use crate::types::SafePath;
use crate::types::SafeSymlink;
use crate::types::safe_path::ParentCheck;
use crate::types::safe_path::Unvetted;
use crate::types::safe_symlink::require_symlinks_allowed;

/// Refuses an entry name `view`'s path model cannot hold, so `extract` agrees
/// with `list` and `verify` on an overlong path.
fn check_name_limits<V: FsView>(
    view: &V,
    path: &Path,
    regular_file: bool,
    config: &SecurityConfig,
) -> Result<()> {
    check_entry_name_limits(view.path_model(), path, regular_file, config).map_err(ArchiveError::Io)
}

/// The refusal of a directory entry over a symlink that existed before the run
/// and leaves the destination: [`replaces_symlink`], as every front end gives
/// it, instead of the `PathTraversal` that canonicalizing the landing reports.
///
/// Only a `PathTraversal` of a directory entry on a view that holds what the
/// destination held is reclassified, and only when every ancestor is a
/// directory the destination holds and a no-follow probe finds a symlink at the
/// landing. Any other input keeps `error`, so the result is always an error.
fn directory_over_existing_symlink<V: FsView>(
    error: ArchiveError,
    path: &Path,
    kind: NodeKind,
    root: &V::Root,
    view: &V,
) -> ArchiveError {
    let maker = view.occupant_maker();
    if kind != NodeKind::Directory
        || maker != OccupiedBy::Existing
        || !matches!(error, ArchiveError::PathTraversal { .. })
    {
        return error;
    }
    let mut landing = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => landing.push(name),
            Component::CurDir => {}
            _ => return error,
        }
    }
    let ancestors_are_directories = first_blocking_ancestor(view, root, &landing).is_none();
    let is_symlink = view
        .is_symlink(&root.as_path().join(&landing))
        .is_ok_and(|found| found);
    if ancestors_are_directories && is_symlink {
        replaces_symlink(&landing, maker)
    } else {
        error
    }
}

/// Whether an archive entry is a directory, as the root-entry rule sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeKind {
    /// The entry is a directory (or stands for one, like ZIP's empty root
    /// file).
    Directory,
    /// Any other entry: file, symlink, hardlink.
    NonDirectory,
}

impl NodeKind {
    /// Converts a format's directory flag at the boundary, so the rule itself
    /// never takes a bare `bool`.
    pub(crate) const fn directory_if(is_directory: bool) -> Self {
        if is_directory {
            Self::Directory
        } else {
            Self::NonDirectory
        }
    }
}

/// An archive entry name, split into the archive root and everything else.
///
/// The root (`.`, `./`) names the destination itself, so it must not be taken
/// for an ordinary path: handlers have to match on the variant. `P` is the
/// path as carried at that stage (`&Path` for a raw name, `SafePath` once
/// validated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryPath<P> {
    /// The destination itself (`.`, `./`).
    Root(P),
    /// Any path below the destination.
    Child(P),
}

impl<'a> EntryPath<&'a Path> {
    /// Classifies a raw entry name; the single definition of "root" for names
    /// not yet validated.
    pub(crate) fn of(path: &'a Path) -> Self {
        if path == Path::new(".") {
            Self::Root(path)
        } else {
            Self::Child(path)
        }
    }
}

impl<P> EntryPath<P> {
    /// Applies the fallible `f` to the path, keeping the variant.
    pub(crate) fn try_map<U>(self, f: impl FnOnce(P) -> Result<U>) -> Result<EntryPath<U>> {
        match self {
            Self::Root(path) => f(path).map(EntryPath::Root),
            Self::Child(path) => f(path).map(EntryPath::Child),
        }
    }

    /// Whether this is the root; for tests and callers that only need to know
    /// that, not to act on the path.
    pub(crate) const fn is_root(&self) -> bool {
        matches!(self, Self::Root(_))
    }

    /// The path, for callers that treat the root like any directory.
    pub(crate) fn into_inner(self) -> P {
        match self {
            Self::Root(path) | Self::Child(path) => path,
        }
    }

    /// Rejects a root entry that is not a directory.
    ///
    /// A file, symlink or hardlink standing for the root would be written
    /// onto, or remove, the destination. Shared by entry validation and
    /// listing so `extract`, `list` and `verify` agree.
    pub(crate) fn require_directory_root(self, kind: NodeKind) -> Result<Self> {
        if self.is_root() && kind == NodeKind::NonDirectory {
            return Err(Violation::RootEntryNotDirectory.into());
        }
        Ok(self)
    }
}

/// Rejects a root entry that is not a directory, for the TAR extractor, which
/// checks the raw name before its extension filter.
pub(crate) fn check_root_entry_is_directory(path: &Path, kind: NodeKind) -> Result<()> {
    EntryPath::of(path).require_directory_root(kind).map(drop)
}

/// Rejects an empty entry name, so listing fails on the name that extraction
/// and `verify` refuse, instead of joining it onto the destination directory.
pub(crate) fn require_non_empty_name(path: &Path) -> Result<()> {
    if path.is_empty() {
        return Err(Violation::EmptyPath.into());
    }
    Ok(())
}

/// Where the target of a symlink entry comes from: text at hand, or a read
/// that runs only once the entry is admitted, so an entry the selection leaves
/// out never reads (and never refuses on) its target.
pub(crate) trait LinkTargetSource<'t> {
    /// Produces the target.
    ///
    /// # Errors
    ///
    /// Returns the failure of reading the stored target.
    fn read(self) -> Result<Cow<'t, Path>>;
}

impl<'t> LinkTargetSource<'t> for &'t Path {
    fn read(self) -> Result<Cow<'t, Path>> {
        Ok(Cow::Borrowed(self))
    }
}

/// A [`LinkTargetSource`] that reads its target on demand.
pub(crate) struct Lazily<F>(pub(crate) F);

impl<'t, F: FnOnce() -> Result<Cow<'t, Path>>> LinkTargetSource<'t> for Lazily<F> {
    fn read(self) -> Result<Cow<'t, Path>> {
        (self.0)()
    }
}

/// What the entry gate decides about an entry before any quota is charged:
/// extract it, or leave it out for a stated reason.
///
/// The reason is [`SkipKind::NotSelected`] or [`SkipKind::StrippedAway`] from
/// the selection, or [`SkipKind::ExtensionNotAllowed`] from the allowlist.
#[derive(Debug)]
pub(crate) enum Gated<T> {
    /// The entry is extracted; `T` is what its validation produced.
    Admit(T),
    /// The entry is skipped and counted under this kind.
    Skip(SkipKind),
}

impl<T> Gated<T> {
    /// The admitted value; panics when the entry was skipped.
    #[cfg(test)]
    pub(crate) fn into_admitted(self) -> T {
        match self {
            Self::Admit(value) => value,
            Self::Skip(kind) => panic!("the entry was skipped: {kind:?}"),
        }
    }

    /// Applies `f` to an admitted entry.
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Gated<U> {
        match self {
            Self::Admit(value) => Gated::Admit(f(value)),
            Self::Skip(kind) => Gated::Skip(kind),
        }
    }
}

/// Applies the entry selection to a name that passed path validation: patterns
/// first, then the rewrite, and checks a rewritten name again as a landing.
///
/// This is the one place a rewritten name becomes a landing; `extract`,
/// `list`, `verify` and every sink reach it, so they agree on every landing.
/// `hits` records which include patterns matched, for the end-of-scan check.
///
/// # Errors
///
/// Returns the validation error of the rewritten name, or the refusal a
/// rewrite raises.
pub(crate) fn route_validated<'a, V: FsView, P: ParentCheck>(
    run: SelectionRun<'_>,
    original: Unvetted<'a, P>,
    shape: EntryShape,
    root: &V::Root,
    config: &SecurityConfig,
    view: &V,
) -> Result<Gated<Unvetted<'a, P>>> {
    if run.selection.is_default() {
        return Ok(Gated::Admit(original));
    }
    match run.decide(original.as_path(), shape)? {
        Decision::Skip(kind) => {
            let name = LandingName::of_unvetted(&original);
            if let Some(landing) = run.selection.landing_if_selected(&name, shape) {
                view.vet_unwritten_parents(&landing, root)?;
                if let Some(claims) = run.claims {
                    claims.note_left_out(landing.as_path(), LeftOut::Selection);
                }
            }
            Ok(Gated::Skip(kind))
        }
        Decision::Extract(Placement::Unchanged) => Ok(Gated::Admit(original)),
        Decision::Extract(Placement::Rewritten(rewritten)) => {
            SafePath::<P>::rewritten_name(&rewritten, config, view.path_model()).map(Gated::Admit)
        }
    }
}

/// The validation state and rules shared by every extraction target: quota,
/// collision claims and symlink tracking plus the per-entry checks.
///
/// It holds neither a root nor a view. Both are passed per call, tied by
/// [`FsView::Root`], so a target can mutate its view between validations and a
/// root can never be paired with the wrong view.
pub(crate) struct ValidatorCore<'a> {
    config: &'a SecurityConfig,
    quota_tracker: QuotaTracker,
    symlink_seen: bool,
    include_hits: IncludeHits,
    claims: LandingClaims,
}

impl<'a> ValidatorCore<'a> {
    pub(crate) fn new(config: &'a SecurityConfig) -> Self {
        Self {
            config,
            quota_tracker: QuotaTracker::new(),
            symlink_seen: false,
            include_hits: IncludeHits::of(&config.selection),
            claims: LandingClaims::new(config.allowed.hardlinks, &config.selection),
        }
    }

    /// Judges a hardlink target as a check of `dest` does, keeping case apart
    /// where the volume of `dest` does.
    #[must_use]
    pub(crate) fn judging_targets_on(mut self, dest: &Path) -> Self {
        if self.config.allowed.hardlinks.is_allowed() {
            let names = NameRule::of_volume(dest);
            self.claims = self.claims.judging_targets_as(names);
        }
        self
    }

    /// The target of a hardlink the second pass materializes, once the
    /// selection kept it and no two entries map to it.
    ///
    /// Called when the link is materialized, after every entry was seen.
    /// `disk` follows the symlinks standing in the destination.
    ///
    /// # Errors
    ///
    /// Returns [`Violation::HardlinkTargetNotExtracted`] for a target the
    /// selection leaves out and [`Violation::HardlinkTargetAmbiguous`] for one
    /// several entries map to.
    pub(crate) fn settle_target<'t>(
        &self,
        link: &Path,
        plan: &'t HardlinkPlan,
        disk: &DiskLinks<'_>,
    ) -> Result<&'t HardlinkTarget> {
        let target = plan.require_extracted()?;
        self.claims
            .require_unambiguous(link, target.as_path(), disk)?;
        Ok(target)
    }

    /// The refusal of the hardlink `link` whose target `target` is absent; see
    /// [`LandingClaims::missing_target`].
    pub(crate) fn missing_target(
        &self,
        link: &Path,
        target: &Path,
        resolved: Option<&Path>,
    ) -> ArchiveError {
        self.claims.missing_target(link, target, resolved)
    }

    /// Fails unless the run wrote the file at `landing`, the location the
    /// target `target` of the hardlink `link` resolved to.
    ///
    /// # Errors
    ///
    /// See [`LandingClaims::require_written`].
    pub(crate) fn require_written_target(
        &self,
        link: &Path,
        target: &Path,
        landing: &Path,
        opened: OpenedKind,
        made_by_run: impl FnOnce() -> bool,
        same_file: impl FnOnce(&Path) -> bool,
    ) -> Result<()> {
        self.claims
            .require_written(link, target, landing, opened, made_by_run, same_file)
    }

    /// Records that the run wrote a file at `landing`.
    pub(crate) fn note_written(&self, landing: &Path) {
        self.claims.note_written(landing);
    }

    /// Settles what only the whole scan decides: an include pattern that no
    /// entry matched.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::UnmatchedInclude`] naming every unmatched
    /// pattern.
    pub(crate) fn finish_selection(&self) -> Result<()> {
        self.include_hits
            .require_all_matched(&self.config.selection)
    }

    /// A context reflecting the symlinks seen so far; build a fresh one for
    /// every entry.
    pub(crate) fn context<'r, V: FsView>(&self) -> ValidationContext<'r, V> {
        let mut ctx = ValidationContext::new(self.config.allowed.symlinks.is_allowed());
        if self.symlink_seen {
            ctx.mark_symlink_seen();
        }
        ctx
    }

    /// Validates a regular file: path, selection, quota reservation, ratio and
    /// mode.
    #[cfg(test)]
    pub(crate) fn validate_file_in<V: FsView, P: ParentCheck>(
        &mut self,
        path: &Path,
        size: EntrySize,
        mode: Option<RawMode>,
        root: &V::Root,
        view: &V,
        ctx: &ValidationContext<'_, V, P>,
    ) -> Result<Gated<ValidatedFile<P>>> {
        match self.screen_file_path_in(path, size, mode, root, view, ctx)? {
            Gated::Admit(pending) => self.admit_file(pending).map(Gated::Admit),
            Gated::Skip(kind) => Ok(Gated::Skip(kind)),
        }
    }

    /// Validates a file's path, applies the selection and rewrite, then the
    /// extension allowlist, ahead of any quota.
    ///
    /// The original path comes first, so an unselected or disallowed entry
    /// named `../x.bin` is refused rather than skipped. This is the one place
    /// the allowlist rule is applied to extraction.
    pub(crate) fn screen_file_path_in<V: FsView, P: ParentCheck>(
        &mut self,
        path: &Path,
        size: EntrySize,
        mode: Option<RawMode>,
        root: &V::Root,
        view: &V,
        ctx: &ValidationContext<'_, V, P>,
    ) -> Result<Gated<PendingFile<P>>> {
        let safe_path = match self.route_entry_in(path, EntryShape::File, root, view, ctx)? {
            Gated::Admit(entry) => entry.into_inner(),
            Gated::Skip(kind) => return Ok(Gated::Skip(kind)),
        };
        if !is_extension_allowed(safe_path.as_path(), self.config) {
            view.vet_unwritten_parents(&LandingName::of(&safe_path), root)?;
            self.charge_skipped()?;
            self.claims
                .note_left_out(safe_path.as_path(), LeftOut::Allowlist);
            return Ok(Gated::Skip(SkipKind::ExtensionNotAllowed));
        }
        self.claims.claim(safe_path.as_path());
        Ok(Gated::Admit(PendingFile::new(safe_path, size, mode)))
    }

    /// Reserves the quota of a screened file, checks its ratio and sanitizes
    /// its mode.
    pub(crate) fn admit_file<P: ParentCheck>(
        &mut self,
        pending: PendingFile<P>,
    ) -> Result<ValidatedFile<P>> {
        pending.admit(&mut self.quota_tracker, self.config)
    }

    /// [`Self::settle_target`] followed by the checks of the target against
    /// the finished `tree`, for a run with no destination.
    ///
    /// # Errors
    ///
    /// Returns the refusal of the link.
    pub(crate) fn settle_in_tree<'t>(
        &self,
        link: &Path,
        plan: &'t HardlinkPlan,
        root: &VirtualRoot,
        tree: &VirtualTree,
    ) -> Result<&'t HardlinkTarget> {
        let names = LinkNames {
            entry: link,
            landing: link,
        };
        settle_on_tree(names, plan, &self.claims, root, self.config, tree)
    }

    /// Validates a directory entry: path, selection and ratio.
    pub(crate) fn validate_directory_in<V: FsView, P: ParentCheck>(
        &mut self,
        path: &Path,
        size: EntrySize,
        root: &V::Root,
        view: &V,
        ctx: &ValidationContext<'_, V, P>,
    ) -> Result<Gated<SafePath<P>>> {
        let safe_path = match self.route_entry_in(path, EntryShape::Directory, root, view, ctx)? {
            Gated::Admit(entry) => entry.into_inner(),
            Gated::Skip(kind) => return Ok(Gated::Skip(kind)),
        };
        size.check_ratio(self.config)?;
        self.claims.claim_directory(safe_path.as_path());
        Ok(Gated::Admit(safe_path))
    }

    /// Validates a symlink entry: path, selection, ratio, policy, quota and
    /// target.
    ///
    /// The target text is never rewritten: it is validated at the rewritten
    /// landing as the archive recorded it.
    pub(crate) fn validate_symlink_in<'t, V: FsView, P: ParentCheck>(
        &mut self,
        path: &Path,
        target: impl LinkTargetSource<'t>,
        size: EntrySize,
        root: &V::Root,
        view: &V,
        ctx: &ValidationContext<'_, V, P>,
    ) -> Result<Gated<ValidatedSymlink<P>>> {
        let shape = EntryShape::Link(LinkKind::Symlink);
        let link = match self.route_unvetted_in(path, shape, root, view)? {
            Gated::Admit(entry) => entry.into_inner(),
            Gated::Skip(kind) => return Ok(Gated::Skip(kind)),
        };
        size.check_ratio(self.config)?;
        require_symlinks_allowed(self.config)?;
        self.reserve_symlink(size.uncompressed().0)?;
        let target = target.read()?;
        let symlink = SafeSymlink::check_in(link, &target, root, self.config, view)?.vet_in(
            root,
            self.config,
            ctx,
            view,
        )?;
        self.symlink_seen = true;
        self.claims
            .claim_symlink(symlink.link().as_path(), Some(symlink.target_path()));
        Ok(Gated::Admit(ValidatedSymlink { symlink }))
    }

    /// Validates a hardlink entry: path, selection, ratio, policy, count and
    /// target.
    ///
    /// The target is an archive path, so it goes through the selection and
    /// rewrite as entry names do. A target the extraction does not write is
    /// refused in the second pass ([`Self::settle_target`]), after every entry
    /// was seen.
    pub(crate) fn validate_hardlink_in<V: FsView, P: ParentCheck>(
        &mut self,
        path: &Path,
        target: &Path,
        size: EntrySize,
        root: &V::Root,
        view: &V,
    ) -> Result<Gated<ValidatedHardlink<P>>> {
        let shape = EntryShape::Link(LinkKind::Hardlink);
        let link = match self.route_unvetted_in(path, shape, root, view)? {
            Gated::Admit(entry) => entry.into_inner(),
            Gated::Skip(kind) => return Ok(Gated::Skip(kind)),
        };
        size.check_ratio(self.config)?;
        require_hardlinks_allowed(self.config)?;
        let mapping = self
            .config
            .selection
            .map_link_target(target, self.config.allowed.absolute_paths)?;
        let counted = self.quota_tracker.reserve_count(self.config)?;

        let linked = check_mapped_in(
            LinkNames {
                entry: path,
                landing: link.as_path(),
            },
            target,
            mapping,
            root,
            self.config,
            view,
        )?;
        let target = HardlinkPlan::from(linked);
        self.claims.claim_hardlink(
            link.as_path(),
            target.extracted().map(HardlinkTarget::as_path),
        );

        Ok(Gated::Admit(ValidatedHardlink {
            link: link.into_owned(),
            target,
            counted,
        }))
    }

    /// Validates an entry's path as the archive names it, applies the
    /// selection, then vets the parents of the landing: the entry is skipped,
    /// or admitted at its landing.
    ///
    /// The landing is the validated path itself, or, when the selection
    /// rewrites paths, the rewritten path checked again.
    ///
    /// Every entry counts once against `max_file_count`: a skipped entry and
    /// an admitted directory are charged here, files and links by their own
    /// reservation.
    ///
    /// # Errors
    ///
    /// Returns the validation error of the path, or
    /// [`Violation::FileCountExceeded`](crate::error::Violation) when the
    /// count is exceeded.
    pub(crate) fn route_entry_in<V: FsView, P: ParentCheck>(
        &mut self,
        path: &Path,
        shape: EntryShape,
        root: &V::Root,
        view: &V,
        ctx: &ValidationContext<'_, V, P>,
    ) -> Result<Gated<EntryPath<SafePath<P>>>> {
        let landing = match self.route_unvetted_in(path, shape, root, view)? {
            Gated::Admit(landing) => landing,
            Gated::Skip(kind) => return Ok(Gated::Skip(kind)),
        };
        let landing = landing.try_map(|unvetted| {
            unvetted
                .vet_in(root, self.config, ctx, view)
                .map_err(|error| {
                    directory_over_existing_symlink(
                        error,
                        unvetted.as_path(),
                        shape.node_kind(),
                        root,
                        view,
                    )
                })
        })?;
        if matches!(shape, EntryShape::Directory) {
            self.charge_skipped()?;
        }
        Ok(Gated::Admit(landing))
    }

    /// [`Self::route_entry_in`] up to the vetting of the landing's parents,
    /// which a link entry does after it checked its target.
    ///
    /// The landing's name lengths are checked here, before any parent is
    /// vetted. A skipped entry is charged here; an admitted one is not.
    ///
    /// # Errors
    ///
    /// Returns the validation error of the name, or the count error of a
    /// skipped entry.
    pub(crate) fn route_unvetted_in<'p, V: FsView, P: ParentCheck>(
        &mut self,
        path: &'p Path,
        shape: EntryShape,
        root: &V::Root,
        view: &V,
    ) -> Result<Gated<EntryPath<Unvetted<'p, P>>>> {
        let original = self.entry_name(path, shape.node_kind(), view)?.into_inner();
        let run = SelectionRun {
            selection: &self.config.selection,
            hits: Some(&self.include_hits),
            claims: Some(&self.claims),
        };
        let routed = route_validated(run, original, shape, root, self.config, view)?;
        match &routed {
            Gated::Admit(landing) => {
                check_name_limits(
                    view,
                    landing.as_path(),
                    matches!(shape, EntryShape::File),
                    self.config,
                )?;
                if matches!(shape, EntryShape::Link(_)) {
                    self.claims.claim_link(landing.as_path());
                }
            }
            Gated::Skip(_) => self.charge_skipped()?,
        }
        Ok(routed.map(|landing| {
            if landing.as_path().is_empty() {
                EntryPath::Root(landing)
            } else {
                EntryPath::Child(landing)
            }
        }))
    }

    /// Checks an entry's name, which must be a directory if it names the
    /// archive root.
    pub(crate) fn entry_name<'p, V: FsView, P: ParentCheck>(
        &self,
        path: &'p Path,
        kind: NodeKind,
        view: &V,
    ) -> Result<EntryPath<Unvetted<'p, P>>> {
        let entry_path = EntryPath::of(path).require_directory_root(kind)?;
        let name = |path| SafePath::<P>::original_name(path, self.config, view.path_model());
        match entry_path {
            EntryPath::Root(path) => name(path).map(EntryPath::Root),
            EntryPath::Child(path) => name(path).map(EntryPath::Child),
        }
    }

    /// Charges an entry the extraction skips after validation, such as a
    /// duplicate, to `max_file_count`.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::QuotaExceeded`] when the count is exceeded.
    pub(crate) fn charge_skipped(&mut self) -> Result<()> {
        self.quota_tracker.reserve_count(self.config).map(drop)
    }

    pub(crate) fn reserve_file(&mut self, size: u64) -> Result<QuotaPermit> {
        self.quota_tracker.reserve(size, self.config)
    }

    pub(crate) fn reserve_symlink(&mut self, size: u64) -> Result<()> {
        self.quota_tracker.reserve(size, self.config).map(drop)
    }

    pub(crate) fn charge_hardlink(
        &mut self,
        counted: EntryCount,
        size: u64,
    ) -> Result<QuotaPermit> {
        self.quota_tracker.charge(counted, size, self.config)
    }
}

#[cfg(test)]
#[expect(
    clippy::field_reassign_with_default,
    reason = "tests adjust a default value field by field"
)]
mod tests {
    use super::*;
    use crate::security::Compressed;
    use crate::security::Uncompressed;
    use crate::security::fs_view::HostFs;
    use crate::types::DestDir;
    use std::assert_matches;
    use tempfile::TempDir;

    trait Admitted<T> {
        fn admitted(self) -> Result<T>;
    }

    impl<T> Admitted<T> for Result<Gated<T>> {
        fn admitted(self) -> Result<T> {
            self.map(Gated::into_admitted)
        }
    }

    /// A core with a real destination, answering one call per entry kind.
    struct Harness<'a> {
        core: ValidatorCore<'a>,
        dest: DestDir,
        _temp: TempDir,
    }

    impl<'a> Harness<'a> {
        fn new(config: &'a SecurityConfig) -> Self {
            let temp = TempDir::new().expect("failed to create temp dir");
            let dest = DestDir::new(temp.path().to_path_buf()).expect("failed to create dest");
            Self {
                core: ValidatorCore::new(config),
                dest,
                _temp: temp,
            }
        }

        fn file(
            &mut self,
            path: &str,
            size: EntrySize,
            mode: Option<u32>,
        ) -> Result<ValidatedFile> {
            let ctx = self.core.context::<HostFs>();
            self.core
                .validate_file_in(
                    Path::new(path),
                    size,
                    mode.map(RawMode::new),
                    &self.dest,
                    &HostFs,
                    &ctx,
                )
                .admitted()
        }

        fn plain_file(&mut self, path: &str, bytes: u64) -> Result<ValidatedFile> {
            self.file(path, sizes(bytes), Some(0o644))
        }

        fn directory(&mut self, path: &str) -> Result<SafePath> {
            let ctx = self.core.context::<HostFs>();
            self.core
                .validate_directory_in(Path::new(path), sizes(0), &self.dest, &HostFs, &ctx)
                .admitted()
        }

        fn symlink(&mut self, path: &str) -> Result<ValidatedSymlink> {
            let ctx = self.core.context::<HostFs>();
            self.core
                .validate_symlink_in(
                    Path::new(path),
                    Path::new("target.txt"),
                    sizes(0),
                    &self.dest,
                    &HostFs,
                    &ctx,
                )
                .admitted()
        }

        fn hardlink(&mut self, path: &str) -> Result<ValidatedHardlink> {
            self.core
                .validate_hardlink_in::<HostFs, crate::types::safe_path::Resolved>(
                    Path::new(path),
                    Path::new("target.txt"),
                    sizes(0),
                    &self.dest,
                    &HostFs,
                )
                .admitted()
        }
    }

    fn sizes(uncompressed: u64) -> EntrySize {
        EntrySize::new(Uncompressed(uncompressed), None)
    }

    #[test]
    fn test_entry_path_of_splits_root_from_child() {
        for root in [".", "./", "./."] {
            assert!(EntryPath::of(Path::new(root)).is_root(), "{root:?}");
        }
        assert_eq!(
            EntryPath::of(Path::new("a/b")),
            EntryPath::Child(Path::new("a/b"))
        );
    }

    #[test]
    fn test_root_requires_directory() {
        let root = EntryPath::of(Path::new("."));
        assert!(root.require_directory_root(NodeKind::Directory).is_ok());
        assert_matches!(
            root.require_directory_root(NodeKind::NonDirectory),
            Err(crate::ArchiveError::SecurityViolation { .. })
        );
        let child = EntryPath::of(Path::new("a"));
        assert!(child.require_directory_root(NodeKind::NonDirectory).is_ok());
    }

    #[test]
    fn test_validate_file_entry() {
        let config = SecurityConfig::default();
        let mut harness = Harness::new(&config);

        let (path, _permit, mode) = harness.plain_file("file.txt", 1024).unwrap().into_parts();

        assert_eq!(path.as_path(), Path::new("file.txt"));
        assert_eq!(mode.map(|m| m.sanitized().as_u32()), Some(0o644));
    }

    #[test]
    fn test_validate_directory_entry() {
        let config = SecurityConfig::default();
        let mut harness = Harness::new(&config);

        let path = harness.directory("dir").unwrap();

        assert_eq!(path.as_path(), Path::new("dir"));
    }

    #[test]
    fn test_validate_path_traversal_rejected() {
        let config = SecurityConfig::default();
        let mut harness = Harness::new(&config);

        assert_matches!(
            harness.plain_file("../etc/passwd", 1024),
            Err(ArchiveError::PathTraversal { .. })
        );
    }

    #[test]
    fn test_quota_exceeded_file_size() {
        let mut config = SecurityConfig::default();
        config.max_file_size = crate::Limit::Bounded(crate::non_zero!(100));
        let mut harness = Harness::new(&config);

        assert_matches!(
            harness.plain_file("large.txt", 1000),
            Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::FileSize { .. }
            })
        );
    }

    #[test]
    fn test_quota_exceeded_file_count() {
        let mut config = SecurityConfig::default();
        config.max_file_count = crate::Limit::Bounded(crate::non_zero!(2));
        let mut harness = Harness::new(&config);

        assert!(harness.plain_file("file1.txt", 100).is_ok());
        assert!(harness.plain_file("file2.txt", 100).is_ok());
        assert_matches!(
            harness.plain_file("file3.txt", 100),
            Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::FileCount { .. }
            })
        );
    }

    #[test]
    fn test_zip_bomb_detected() {
        let config = SecurityConfig::default();
        let mut harness = Harness::new(&config);

        let result = harness.file(
            "bomb.txt",
            EntrySize::new(Uncompressed(1_000_000), Some(Compressed(100))),
            Some(0o644),
        );

        assert_matches!(result, Err(ArchiveError::ZipBomb(_)));
    }

    #[test]
    fn test_sanitize_permissions_setuid() {
        let config = SecurityConfig::default();
        let mut harness = Harness::new(&config);

        let (_, _, mode) = harness
            .file("file.txt", sizes(1024), Some(0o4755))
            .unwrap()
            .into_parts();

        assert_eq!(mode.map(|m| m.sanitized().as_u32()), Some(0o755));
    }

    #[test]
    fn test_symlink_validation_marks_the_context() {
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = crate::Admit::Allow;
        let mut harness = Harness::new(&config);
        assert!(!harness.core.symlink_seen);

        let validated = harness.symlink("link").unwrap();

        assert_eq!(validated.symlink.link().as_path(), Path::new("link"));
        assert_eq!(validated.symlink.target_path(), Path::new("target.txt"));
        assert!(harness.core.symlink_seen);
    }

    #[test]
    fn test_hardlink_validation() {
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let mut harness = Harness::new(&config);

        let validated = harness.hardlink("link").unwrap();

        assert_eq!(validated.link.as_path(), Path::new("link"));
        assert_eq!(
            validated.target.require_extracted().unwrap().as_path(),
            Path::new("target.txt")
        );
    }

    #[test]
    fn test_nested_empty_directories() {
        let config = SecurityConfig::default();
        let mut harness = Harness::new(&config);

        for dir in ["a/", "a/b/", "a/b/c/", "empty_dir/"] {
            assert!(harness.directory(dir).is_ok(), "{dir}");
        }
    }

    // Issue #426: hardlink quota bypass regression tests.

    #[test]
    fn test_charge_hardlink_exceeding_max_file_size_rejected() {
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        config.max_file_size = crate::Limit::Bounded(crate::non_zero!(100));
        let mut harness = Harness::new(&config);

        let counted = harness.hardlink("link").unwrap().counted;
        let result = harness.core.charge_hardlink(counted, 1_000);

        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::FileSize { .. }
            }),
            "hardlink exceeding max_file_size must be rejected, got: {result:?}"
        );
    }

    #[test]
    fn test_charge_hardlink_shares_quota_tracker_with_files() {
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        config.max_total_size = crate::Limit::Bounded(crate::non_zero!(250));
        let mut harness = Harness::new(&config);

        harness.plain_file("file1.txt", 100).unwrap();
        let first = harness.hardlink("link1").unwrap().counted;
        let second = harness.hardlink("link2").unwrap().counted;
        assert!(harness.core.charge_hardlink(first, 100).is_ok());

        let result = harness.core.charge_hardlink(second, 100);
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::TotalSize { .. }
            }),
            "hardlink bytes must accumulate on the same tracker as file bytes \
             (200 already recorded + 100 more exceeds the 250 budget), got: {result:?}"
        );
    }

    #[test]
    fn test_hardlink_counted_once_in_pass_one() {
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        config.max_file_count = crate::Limit::Bounded(crate::non_zero!(2));
        let mut harness = Harness::new(&config);

        let first = harness.hardlink("link1").unwrap().counted;
        let second = harness.hardlink("link2").unwrap().counted;

        let result = harness.hardlink("link3");
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::FileCount { .. }
            }),
            "the third hardlink must exceed max_file_count in pass one, got: {result:?}"
        );

        assert!(harness.core.charge_hardlink(first, 1).is_ok());
        assert!(harness.core.charge_hardlink(second, 1).is_ok());
    }

    #[test]
    fn test_symlink_exceeding_max_file_count_rejected() {
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = crate::Admit::Allow;
        config.max_file_count = crate::Limit::Bounded(crate::non_zero!(2));
        let mut harness = Harness::new(&config);

        assert!(harness.symlink("l1").is_ok());
        assert!(harness.symlink("l2").is_ok());

        let result = harness.symlink("l3");
        assert_matches!(
            result,
            Err(ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::FileCount { .. }
            }),
            "symlinks must count against max_file_count, got: {result:?}"
        );
    }

    #[test]
    fn test_symlink_policy_error_wins_over_file_count() {
        let mut config = SecurityConfig::default();
        config.max_file_count = crate::Limit::Bounded(crate::non_zero!(1));
        let mut harness = Harness::new(&config);
        harness.file("f", sizes(1), None).unwrap();

        let result = harness.symlink("l1");
        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation { ref kind })
                if kind.to_string() == "symlinks not allowed",
            "got: {result:?}"
        );
    }

    #[test]
    fn test_hardlink_policy_error_wins_over_file_count() {
        let mut config = SecurityConfig::default();
        config.max_file_count = crate::Limit::Bounded(crate::non_zero!(1));
        let mut harness = Harness::new(&config);
        harness.file("f", sizes(1), None).unwrap();

        let result = harness.hardlink("l1");
        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation { ref kind })
                if kind.to_string() == "hardlinks not allowed",
            "got: {result:?}"
        );
    }
}
