//! The destination pre-check of a listed archive.
//!
//! [`check`] walks the landings a listing says extraction creates, in the
//! order it creates them, through the same [`DirWalker`] that the write phase
//! uses. Every parent is opened handle-relatively with the walker's symlink
//! policy, so a symlink among the parents is refused with the very error
//! extraction gives, and a failure to inspect a path is reported as the I/O
//! error it is, never as a symlink refusal. A landing that holds a symlink is
//! refused with the error the write phase gives ([`replaces_symlink`]), and one
//! that holds a directory is a `DestinationOccupied` conflict, the class
//! [`kept_occupant_refusal`](crate::formats::occupant::kept_occupant_refusal)
//! gives it there. A file at a directory landing is the one occupant the write
//! phase still reports as an untyped I/O error.
//!
//! That walk judges every landing against the destination as it is before the
//! run. An earlier entry may change what a later path leads to, so wherever
//! the walk cannot answer alone, the run is replayed in [`dry_run`] over an
//! overlay of the destination: when the walk refused, for an archive with a
//! symlink, for a hardlink whose target may not be written, and for a refused
//! parent of an entry the selection leaves out.
//!
//! [`dry_run`]: crate::listed::dry_run
//!
//! [`DestinationProbe`] makes the same walk entry by entry, for a listing that
//! failed before an in-place extraction. That run is refused either way, so the
//! probe leaves out any refusal an earlier entry may change: below a symlink
//! the archive makes or a directory at it, and likewise through a destination
//! symlink that dangles until an earlier entry creates the directory it names.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;
use std::path::PathBuf;

use crate::Admit;
use crate::ArchiveError;
use crate::DestinationCheck;
use crate::ExistingFiles;
use crate::OccupiedBy;
use crate::OccupiedPath;
use crate::OccupiedPaths;
use crate::Result;
use crate::SecurityConfig;
use crate::Violation;
use crate::formats::common::check_directory_occupant;
use crate::formats::dir_walker::DirRef;
use crate::formats::dir_walker::DirWalker;
use crate::formats::file_identity::FileIdentity;
use crate::formats::file_identity::IdentityCheck;
use crate::formats::occupant::OccupantPolicy;
use crate::formats::occupant::replaces_symlink;
use crate::formats::pinned_dir::Leaf;
use crate::formats::pinned_dir::LeafBuf;
use crate::formats::pinned_dir::PinnedRoot;
use crate::formats::pinned_dir::VettedDir;
use crate::inspection::ArchiveEntry;
use crate::inspection::ArchiveManifest;
use crate::inspection::Landing;
use crate::inspection::LandingKind;
use crate::inspection::LandingPath;
use crate::inspection::LinkTarget;
use crate::inspection::ManifestEntryKind;
use crate::inspection::landing::push_with_parents;
use crate::inspection::overlay::LookupBudget;
use crate::listed::dry_run::Doubt;
use crate::listed::dry_run::Foreseen;
use crate::listed::dry_run::hardlink_in_doubt;
use crate::listed::dry_run::refuse_hardlink_targets;
use crate::listed::dry_run::refuses_left_out;
use crate::listed::dry_run::replay;
use crate::security::fs_view::NameRule;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::ParentBlocker;
use crate::security::fs_view::relative_below;
use crate::selection::LandingName;
use crate::selection::folded_path;
use crate::selection::follow_links_within;
use crate::types::DestDir;
use crate::types::safe_path::names_a_directory;

/// The directory an in-place extraction writes into, and what it does with a
/// path already occupied there.
#[derive(Debug, Clone, Copy)]
pub(crate) struct InPlace<'a> {
    pub(crate) dest: &'a Path,
    pub(crate) existing_files: ExistingFiles,
}

/// What a landing finds at its path.
enum Occupancy {
    /// Nothing is there, or what is there is acceptable.
    Free,
    /// Something is there that the write phase refuses to replace.
    Conflict(Occupant),
}

/// Opens `dest` for probing, or `None` when it does not exist: nothing can
/// conflict with an archive that has no destination yet.
pub(crate) fn open_destination(dest: &Path) -> Result<Option<PinnedRoot>> {
    match DestDir::new(dest) {
        Ok(dest_dir) => PinnedRoot::open(dest_dir).map(Some),
        Err(ArchiveError::DestinationNotAccessible { error, .. })
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The parent a landing was last opened under, kept for the next landing.
///
/// A parent is kept only when every component down to it is a plain
/// directory (a strict, symlink-refusing walk reaches it) and the volume
/// reports a file identity. It is reused only while the entry that names it is
/// still the same inode in the directory that held it, so a replaced
/// directory or a symlink swapped in sends the next landing through a fresh
/// walk, which gives the walker's own verdict. A path with a symlink in any
/// ancestor, a missing parent, or a volume without file ids is never kept, so
/// the walker's redirect handling and projected-length check still run for
/// every landing below it.
///
/// Ancestors above the entry that names the parent are not re-read: the
/// handles pin them, so a reuse answers for the tree as pinned, the same
/// snapshot the walk that filled the cache saw.
///
/// A landing that finds neither a reusable parent nor a remembered unkeepable
/// one is a miss and pays for a probe. A hit resets the run of misses; a miss
/// whose parent lies below the previous one (a sorted archive entering a new
/// directory chain) is not counted; after [`MISS_LIMIT`] counted misses in a
/// row the cache steps aside for the rest of the check, so an archive that
/// interleaves directories costs what the plain walk costs. An archive that
/// lists a directory's entries together misses once per directory and never
/// reaches the limit unless it holds a run of unrelated directories of one or
/// two entries, where reuse saves almost nothing.
struct ParentCache<'r> {
    slot: Slot<'r>,
    misses: u8,
    #[cfg(test)]
    reuses: usize,
}

/// Consecutive misses after which [`ParentCache`] stops probing.
const MISS_LIMIT: u8 = 4;

enum Slot<'r> {
    Empty,
    Kept(CachedParent<'r>),
    /// The parent at this path cannot be kept; its landings walk afresh.
    Unkept(PathBuf),
    /// The cache is off for the rest of the check; every landing walks afresh.
    Bypass,
}

#[cfg(test)]
impl std::fmt::Debug for Slot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "Empty",
            Self::Kept(_) => "Kept",
            Self::Unkept(_) => "Unkept",
            Self::Bypass => "Bypass",
        })
    }
}

struct CachedParent<'r> {
    dir_rel: PathBuf,
    holder: DirRef<'r>,
    name: LeafBuf,
    identity: FileIdentity,
    dir: VettedDir,
}

/// What a strict walk to a parent found.
enum Probed<'r> {
    Kept(CachedParent<'r>),
    /// The parent was opened but cannot be kept.
    Opened(VettedDir),
    /// The strict walk did not end in an opened directory; the policy walk
    /// decides.
    Unresolved,
}

/// A landing's parent directory, from the cache or from a fresh walk.
enum Parent<'c, 'r> {
    Cached(&'c VettedDir),
    Fresh(DirRef<'r>),
}

impl std::ops::Deref for Parent<'_, '_> {
    type Target = VettedDir;

    fn deref(&self) -> &VettedDir {
        match self {
            Self::Cached(dir) => dir,
            Self::Fresh(dir) => dir,
        }
    }
}

/// Whether a directory with this identity may be reused: an unknown identity
/// cannot show that the directory was replaced.
const fn is_keepable(identity: FileIdentity) -> bool {
    matches!(identity, FileIdentity::Known(_))
}

impl<'r> ParentCache<'r> {
    const fn new() -> Self {
        Self {
            slot: Slot::Empty,
            misses: 0,
            #[cfg(test)]
            reuses: 0,
        }
    }

    /// Whether `dir_rel` lies below the parent the previous landing used: a
    /// sorted archive walks into a new directory chain this way, one miss per
    /// level, and that is not a sign of interleaved directories.
    fn descends_into(&self, dir_rel: &Path) -> bool {
        match &self.slot {
            Slot::Kept(cached) => dir_rel.starts_with(&cached.dir_rel),
            Slot::Unkept(path) => dir_rel.starts_with(path),
            Slot::Empty | Slot::Bypass => false,
        }
    }

    /// Opens the parent of `rel` as [`DirWalker::open_parent`] does, reusing
    /// the previous landing's parent when it is provably unchanged. An
    /// unkeepable parent costs one walk, as without the cache.
    fn open<'c, 'p>(
        &'c mut self,
        walker: DirWalker,
        root: &'r PinnedRoot,
        rel: &'p Path,
    ) -> Result<(Parent<'c, 'r>, Leaf<'p>)> {
        let (dir_rel, leaf) = Leaf::split(rel)?;
        if dir_rel.is_empty() {
            let (dir, leaf) = walker.open_parent(root, rel)?;
            return Ok((Parent::Fresh(dir), leaf));
        }
        match &self.slot {
            Slot::Bypass => {}
            Slot::Kept(cached) if cached.holds(dir_rel) => {
                self.misses = 0;
                #[cfg(test)]
                {
                    self.reuses += 1;
                }
            }
            Slot::Unkept(path) if path == dir_rel => self.misses = 0,
            _ if self.misses >= MISS_LIMIT => self.slot = Slot::Bypass,
            _ => {
                if !self.descends_into(dir_rel) {
                    self.misses = self.misses.saturating_add(1);
                }
                match CachedParent::probe(walker, root, dir_rel) {
                    Probed::Kept(cached) => self.slot = Slot::Kept(cached),
                    Probed::Opened(dir) => {
                        self.slot = Slot::Unkept(dir_rel.to_path_buf());
                        return Ok((Parent::Fresh(DirRef::Opened(dir)), leaf));
                    }
                    Probed::Unresolved => self.slot = Slot::Unkept(dir_rel.to_path_buf()),
                }
            }
        }
        if let Slot::Kept(cached) = &self.slot {
            return Ok((Parent::Cached(&cached.dir), leaf));
        }
        let (dir, leaf) = walker.open_parent(root, rel)?;
        Ok((Parent::Fresh(dir), leaf))
    }
}

impl<'r> CachedParent<'r> {
    fn holds(&self, dir_rel: &Path) -> bool {
        self.dir_rel == dir_rel
            && self
                .holder
                .identity(self.name.as_leaf())
                .ok()
                .flatten()
                .is_some_and(|now| now.check(self.identity) == IdentityCheck::Same)
    }

    fn probe(walker: DirWalker, root: &'r PinnedRoot, dir_rel: &Path) -> Probed<'r> {
        let Ok((holder, leaf)) = walker.open_resolved_parent(root, dir_rel) else {
            return Probed::Unresolved;
        };
        let Ok(Some(status)) = holder.status(leaf) else {
            return Probed::Unresolved;
        };
        let Ok(dir) = holder.open_dir(leaf) else {
            return Probed::Unresolved;
        };
        let Some(name) = LeafBuf::of(dir_rel).filter(|_| is_keepable(status.identity)) else {
            return Probed::Opened(dir);
        };
        match holder.identity(leaf) {
            Ok(Some(after)) if after.check(status.identity) == IdentityCheck::Same => {
                Probed::Kept(Self {
                    dir_rel: dir_rel.to_path_buf(),
                    holder,
                    name,
                    identity: status.identity,
                    dir,
                })
            }
            _ => Probed::Unresolved,
        }
    }
}

/// What a landing puts at its path.
enum Arrival<'a> {
    Directory,
    File,
    Symlink(&'a LinkTarget),
    Hardlink,
}

impl<'a> Arrival<'a> {
    fn of(kind: LandingKind<'a>) -> Self {
        match kind {
            LandingKind::ImplicitParent => Self::Directory,
            LandingKind::Entry(entry) => match &entry.kind {
                ManifestEntryKind::Directory => Self::Directory,
                ManifestEntryKind::File { .. } => Self::File,
                ManifestEntryKind::Symlink { target } => Self::Symlink(target),
                ManifestEntryKind::Hardlink { .. } => Self::Hardlink,
            },
        }
    }
}

/// What the landings the walk already passed create, under folded names.
#[derive(Default)]
struct Made {
    directories: HashSet<PathBuf>,
    /// The symlinks of the archive.
    links: HashSet<PathBuf>,
}

impl Made {
    fn note(&mut self, landing: &Landing<'_>, names: NameRule) {
        let path = folded_path(names, landing.path().as_path());
        match Arrival::of(landing.kind()) {
            Arrival::Directory => {
                self.directories.insert(path);
            }
            Arrival::Symlink(_) => {
                self.links.insert(path);
            }
            Arrival::File | Arrival::Hardlink => {}
        }
    }
}

/// The state of one walk over the landings.
struct Visit<'r> {
    walker: DirWalker<'r>,
    symlinks: Admit,
    /// Kept by the probe of a failed listing only.
    made: Option<Made>,
    /// How the destination volume compares names.
    names: NameRule,
    root: &'r PinnedRoot,
    parents: ParentCache<'r>,
    check: DestinationCheck,
    conflicts: Vec<OccupiedPath>,
}

impl Visit<'_> {
    /// Fails for a symlink entry at `rel` below a symlink of the destination:
    /// the write phase makes no link below a symlink, even one it follows for
    /// files.
    fn refuse_link_below_link(&self, rel: &Path) -> Result<()> {
        let mut parent = PathBuf::new();
        for component in rel.parent().into_iter().flat_map(Path::components) {
            parent.push(component);
            let path = self.root.dest().as_path().join(&parent);
            // A path that cannot be inspected is for the walk to report.
            let Ok(found) = path.symlink_metadata() else {
                break;
            };
            if found.is_symlink() {
                return Err(ParentBlocker::Symlink.error(rel, &parent, OccupiedBy::Existing));
            }
        }
        Ok(())
    }

    /// Inspects one landing written at `rel`; `entry` is where the entry whose
    /// extraction creates it is written.
    fn landing(&mut self, landing: &Landing<'_>, rel: &Path, entry: &Path) -> Result<()> {
        let mut verdict = inspect(
            self.walker,
            self.root,
            &mut self.parents,
            landing,
            rel,
            entry,
            self.check,
        );
        let directory = matches!(Arrival::of(landing.kind()), Arrival::Directory);
        // Any other I/O failure says nothing about an earlier entry.
        let refused = match &verdict {
            Ok(Occupancy::Free) => false,
            Err(ArchiveError::Io(error)) => matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ),
            Ok(Occupancy::Conflict(_)) | Err(_) => true,
        };
        if refused && self.is_superseded(rel, directory, self.symlinks) {
            verdict = Ok(Occupancy::Free);
        }
        if let Some(made) = &mut self.made {
            made.note(landing, self.names);
        }
        match verdict {
            Ok(Occupancy::Free) => {}
            Ok(Occupancy::Conflict(occupant)) => {
                self.conflicts.push(match landing.kind() {
                    LandingKind::ImplicitParent => OccupiedPath::parent_at(rel, Some(occupant)),
                    LandingKind::Entry(_) => OccupiedPath::at(rel, Some(occupant)),
                });
            }
            Err(ArchiveError::Io(error))
                if is_below_a_conflict(&error, !self.conflicts.is_empty()) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Whether an earlier landing changes what `rel` leads to, so what the
    /// destination holds there now says nothing about the write phase.
    /// `directory` tells that a directory arrives at `rel`, the only kind the
    /// write phase puts onto a link; `followed` says whether the entry goes
    /// through destination symlinks.
    fn is_superseded(&self, rel: &Path, directory: bool, followed: Admit) -> bool {
        let Some(made) = &self.made else {
            return false;
        };
        let mut prefix = PathBuf::new();
        let mut parts = rel.components().peekable();
        while let Some(part) = parts.next() {
            prefix.push(part);
            if (directory || parts.peek().is_some())
                && (made.links.contains(&folded_path(self.names, &prefix))
                    || (followed.is_allowed() && self.is_completed_link(made, &prefix)))
            {
                return true;
            }
        }
        false
    }

    /// Whether `rel` is a symlink of the destination that dangles until an
    /// earlier landing creates the directory it names inside the destination.
    fn is_completed_link(&self, made: &Made, rel: &Path) -> bool {
        let root = self.root.dest().as_path();
        let target_of = |prefix: &Path| root.join(prefix).read_link().ok().map(Cow::Owned);
        if target_of(rel).is_none() {
            return false;
        }
        let Some(place) = follow_links_within(rel, target_of) else {
            return false;
        };
        let place = if place.is_absolute() {
            relative_below(&place, root)
        } else {
            Some(place.as_path())
        };
        place.is_some_and(|place| {
            made.directories.contains(&folded_path(self.names, place))
                && matches!(
                    root.join(place).symlink_metadata(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                )
        })
    }
}

/// How [`judge`] reached its verdict.
#[cfg_attr(
    not(all(test, unix)),
    expect(dead_code, reason = "the differential test reads how it was reached")
)]
pub(super) struct Judged {
    pub(super) verdict: Result<()>,
    /// What the replay of the run foresaw; `None` when none was made.
    pub(super) replayed: Option<Forecast>,
    /// Whether the walk over the standing destination refused.
    pub(super) standing_refused: bool,
}

/// A [`Foreseen`] without its error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Forecast {
    Completes,
    Refuses,
    Undecided(Doubt),
}

impl Forecast {
    const fn of(foreseen: &Foreseen) -> Self {
        match foreseen {
            Foreseen::Completes => Self::Completes,
            Foreseen::Refuses(_) => Self::Refuses,
            Foreseen::Undecided(doubt) => Self::Undecided(*doubt),
        }
    }
}

/// Refuses, before anything is written, a destination the write phase would
/// refuse. `declared` is the existing-files policy the caller of the listing
/// declared for the run.
///
/// # Errors
///
/// `DestinationOccupied` naming every occupied landing, in path-component
/// order; the typed symlink refusal the write phase gives for a link among the
/// parents or at a landing; the refusal of a hardlink target no entry writes;
/// any other refusal the replayed run reaches; or the I/O error of a path that
/// could not be inspected.
pub(super) fn check(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    dest: &Path,
    check: DestinationCheck,
    declared: Option<ExistingFiles>,
) -> Result<()> {
    judge(manifest, config, dest, check, declared)?.verdict
}

/// [`check`], also saying how the verdict was reached.
pub(super) fn judge(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    dest: &Path,
    check: DestinationCheck,
    declared: Option<ExistingFiles>,
) -> Result<Judged> {
    let budget = LookupBudget::for_listing(manifest.entries(), config);
    judge_within(manifest, config, dest, check, declared, &budget)
}

/// [`judge`], whose replays make no more lookups than `budget` holds. A replay
/// that runs out decides nothing, which leaves the static verdict standing.
fn judge_within(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    dest: &Path,
    check: DestinationCheck,
    declared: Option<ExistingFiles>,
    budget: &LookupBudget,
) -> Result<Judged> {
    let Some(root) = open_destination(dest)? else {
        return Ok(Judged {
            verdict: refuse_hardlink_targets(manifest, config, NameRule::of_volume(dest)),
            replayed: None,
            standing_refused: false,
        });
    };
    let names = NameRule::of_volume(root.dest().as_path());
    let landings: Vec<Landing<'_>> = manifest.landings_by(config, names).collect();
    let standing = walk(&landings, config, &root, dest, check);
    // A refused parent of a left-out entry is no verdict: an earlier entry may
    // change what it leads to.
    let left_out = refuses_left_out(manifest, config, &root);
    // Both need a replay: a symlink entry changes where later names lead, and
    // the host follows a name spelled as a directory, which the walk does not.
    let needs_replay = manifest.entries().iter().any(|entry| match entry.kind {
        ManifestEntryKind::Symlink { .. } => true,
        ManifestEntryKind::Directory => false,
        ManifestEntryKind::File { .. } | ManifestEntryKind::Hardlink { .. } => {
            names_a_directory(&entry.path)
        }
    });
    if standing.is_ok()
        && !left_out
        && !needs_replay
        && !hardlink_in_doubt(manifest, &landings, config, declared)
    {
        return Ok(Judged {
            verdict: Ok(()),
            replayed: None,
            standing_refused: false,
        });
    }
    // With no policy declared, the run may also be one that keeps what exists.
    let (policy, other) = match (check, declared) {
        (DestinationCheck::Vacant, _) => (ExistingFiles::Refuse, None),
        (DestinationCheck::Replaceable, Some(ExistingFiles::Skip)) => (ExistingFiles::Skip, None),
        (DestinationCheck::Replaceable, Some(ExistingFiles::Overwrite | ExistingFiles::Refuse)) => {
            (ExistingFiles::Overwrite, None)
        }
        (DestinationCheck::Replaceable, None) => {
            (ExistingFiles::Overwrite, Some(ExistingFiles::Skip))
        }
    };
    let standing_refused = standing.is_err();
    // A replay decides nothing about a refusal that cannot be lifted.
    if let Err(refusal) = &standing
        && !may_be_admitted(refusal, config, policy, &landings, &root)
    {
        return Ok(Judged {
            verdict: standing,
            replayed: None,
            standing_refused,
        });
    }
    let foreseen = replay(manifest, config, &root, policy, budget);
    let replayed = Some(Forecast::of(&foreseen));
    let verdict = match standing {
        Ok(()) => match foreseen {
            Foreseen::Refuses(refusal) => Err(refusal),
            Foreseen::Completes | Foreseen::Undecided(_) => Ok(()),
        },
        Err(refusal) => {
            let admitted = matches!(foreseen, Foreseen::Completes)
                && other.is_none_or(|policy| {
                    matches!(
                        replay(manifest, config, &root, policy, budget),
                        Foreseen::Completes
                    )
                });
            if admitted { Ok(()) } else { Err(refusal) }
        }
    };
    Ok(Judged {
        verdict,
        replayed,
        standing_refused,
    })
}

/// Whether a completing replay may lift the static walk's `refusal`: one for
/// what the destination holds, on unix with symlinks allowed. A hardlink the
/// run does not skip, at a name the destination holds, fails it for certain, as
/// no run removes what is there.
fn may_be_admitted(
    refusal: &ArchiveError,
    config: &SecurityConfig,
    policy: ExistingFiles,
    landings: &[Landing<'_>],
    root: &PinnedRoot,
) -> bool {
    let holds_a_hardlink_landing = || {
        landings.iter().any(|landing| {
            matches!(Arrival::of(landing.kind()), Arrival::Hardlink)
                && root.dest().probe(landing.path().as_path()).lstat().is_ok()
        })
    };
    cfg!(unix)
        && config.allowed.symlinks.is_allowed()
        && is_about_the_destination(refusal)
        && (policy == ExistingFiles::Skip || !holds_a_hardlink_landing())
}

/// Whether the static walk refused for what the destination holds, which an
/// earlier entry may change; every other refusal stands.
fn is_about_the_destination(refusal: &ArchiveError) -> bool {
    match refusal {
        ArchiveError::DestinationOccupied { .. } | ArchiveError::SymlinkEscape { .. } => true,
        ArchiveError::SecurityViolation { kind } => matches!(
            kind,
            Violation::SymlinkParent {
                by: OccupiedBy::Existing,
                ..
            } | Violation::ReplacesSymlink {
                by: OccupiedBy::Existing,
                ..
            }
        ),
        ArchiveError::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
        _ => false,
    }
}

/// Judges every landing against the destination as it is before the run.
fn walk(
    landings: &[Landing<'_>],
    config: &SecurityConfig,
    root: &PinnedRoot,
    dest: &Path,
    check: DestinationCheck,
) -> Result<()> {
    let mut visit = Visit {
        walker: DirWalker::new(config),
        symlinks: config.allowed.symlinks,
        made: None,
        // Read for `made` only.
        names: NameRule::Host,
        root,
        parents: ParentCache::new(),
        check,
        conflicts: Vec::new(),
    };
    // `landings()` emits an entry's new parents just before the entry, so an
    // implied parent is vetted for the entry that follows it.
    let mut implied: Vec<(&Landing<'_>, &Path)> = Vec::new();
    for landing in landings {
        let rel = landing.path().as_path();
        if rel.is_empty() {
            continue;
        }
        if matches!(landing.kind(), LandingKind::ImplicitParent) {
            implied.push((landing, rel));
            continue;
        }
        if matches!(Arrival::of(landing.kind()), Arrival::Symlink(_)) {
            visit.refuse_link_below_link(rel)?;
        }
        for (parent, parent_rel) in &implied {
            visit.landing(parent, parent_rel, rel)?;
        }
        implied.clear();
        visit.landing(landing, rel, rel)?;
    }
    for (parent, parent_rel) in implied {
        visit.landing(parent, parent_rel, parent_rel)?;
    }
    occupied(dest, visit.conflicts)
}

/// Fails with every conflict found in `dest`, in path-component order.
fn occupied(dest: &Path, mut conflicts: Vec<OccupiedPath>) -> Result<()> {
    conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    conflicts.dedup_by(|a, b| a.path == b.path);
    OccupiedPaths::from_vec(conflicts).map_or(Ok(()), |conflicts| {
        Err(ArchiveError::DestinationOccupied {
            destination: Some(dest.to_path_buf()),
            conflicts,
            by: crate::OccupiedBy::Existing,
        })
    })
}

/// Whether the archive alone still says where the entries after one land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaterLandings {
    Known,
    /// The destination keeps something where the entry's link would be.
    Unknown,
}

/// What an in-place extraction under `policy` finds at the destination, asked
/// entry by entry in extraction order, so the first refusal is its own.
pub(crate) struct DestinationProbe<'r> {
    visit: Visit<'r>,
    existing_files: ExistingFiles,
    seen: HashSet<PathBuf>,
    /// Entry landings already judged: what is there now the run made or
    /// merged into, so a later entry there is the archive's own repeat.
    judged: HashSet<PathBuf>,
}

impl<'r> DestinationProbe<'r> {
    /// A probe under `existing_files` of the destination open as `root`.
    pub(crate) fn new(
        root: &'r PinnedRoot,
        config: &'r SecurityConfig,
        existing_files: ExistingFiles,
    ) -> Self {
        let check = match existing_files {
            ExistingFiles::Refuse => DestinationCheck::Vacant,
            ExistingFiles::Skip | ExistingFiles::Overwrite => DestinationCheck::Replaceable,
        };
        Self {
            visit: Visit {
                walker: DirWalker::new(config),
                symlinks: config.allowed.symlinks,
                made: Some(Made::default()),
                names: NameRule::of_volume(root.dest().as_path()),
                root,
                parents: ParentCache::new(),
                check,
                conflicts: Vec::new(),
            },
            existing_files,
            seen: HashSet::new(),
            judged: HashSet::new(),
        }
    }

    /// The destination directory, for a check run on it as it stands.
    pub(crate) fn dest(&self) -> &DestDir {
        self.visit.root.dest()
    }

    /// How the destination volume compares names.
    pub(crate) const fn names(&self) -> NameRule {
        self.visit.names
    }

    /// Whether something may be at `rel`, its last name not followed.
    pub(crate) fn holds(&self, rel: &Path) -> bool {
        let path = self.visit.root.dest().as_path().join(rel);
        !matches!(
            path.symlink_metadata(),
            Err(error) if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            )
        )
    }

    /// Fails where extraction refuses an entry it does not write, which would
    /// have gone to `landing`: a parent nothing can be written through.
    pub(crate) fn unwritten(&self, landing: &LandingName<'_>) -> Result<()> {
        let vetted = self.visit.walker.vet_unwritten(self.visit.root, landing);
        vetted.or_else(|refusal| {
            // Only the parents are vetted, and `vet_unwritten` follows a
            // contained link whatever the policy.
            let parent = landing.as_path().parent();
            if parent.is_some_and(|parent| self.visit.is_superseded(parent, true, Admit::Allow)) {
                Ok(())
            } else {
                Err(refusal)
            }
        })
    }

    /// Fails with the refusal the destination gives `entry`, which lands at
    /// `landing`, or one of the parents it creates there.
    ///
    /// # Errors
    ///
    /// Same as [`check`].
    pub(crate) fn entry(
        &mut self,
        landing: LandingPath,
        entry: &ArchiveEntry,
    ) -> Result<LaterLandings> {
        if landing.as_path().is_empty() {
            return Ok(LaterLandings::Known);
        }
        let rel = landing.as_path().to_path_buf();
        let by_symlink = matches!(entry.kind, ManifestEntryKind::Symlink { .. });
        if by_symlink {
            self.visit.refuse_link_below_link(&rel)?;
        }
        let later = if by_symlink
            && self.existing_files == ExistingFiles::Skip
            && self
                .visit
                .root
                .dest()
                .as_path()
                .join(&rel)
                .symlink_metadata()
                .is_ok()
        {
            LaterLandings::Unknown
        } else {
            LaterLandings::Known
        };
        let mut landings = Vec::new();
        push_with_parents(&mut landings, &mut self.seen, landing, entry);
        for landing in &landings {
            // `Skip` leaves whatever holds the path of a file or link.
            let kept = self.existing_files == ExistingFiles::Skip
                && matches!(landing.kind(), LandingKind::Entry(entry)
                    if !matches!(entry.kind, ManifestEntryKind::Directory));
            let repeat = !kept
                && matches!(landing.kind(), LandingKind::Entry(_))
                && !self.judged.insert(landing.path().as_path().to_path_buf());
            if !kept && !repeat {
                self.visit
                    .landing(landing, landing.path().as_path(), &rel)?;
                // Canonical, as extraction names its destination.
                let dest = self.visit.root.dest().as_path();
                occupied(dest, std::mem::take(&mut self.visit.conflicts))?;
            }
        }
        Ok(later)
    }
}

/// Whether an I/O failure only says that the path is absent or sits below a
/// conflict already reported at one of its ancestors.
fn is_below_a_conflict(error: &std::io::Error, any_conflict: bool) -> bool {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidFilename => true,
        std::io::ErrorKind::NotADirectory => any_conflict,
        _ => false,
    }
}

/// Looks at the landing's path through its pinned parent.
fn inspect<'r>(
    walker: DirWalker,
    root: &'r PinnedRoot,
    parents: &mut ParentCache<'r>,
    landing: &Landing<'_>,
    rel: &Path,
    entry: &Path,
    check: DestinationCheck,
) -> Result<Occupancy> {
    let arrival = Arrival::of(landing.kind());
    let (parent, leaf) = parents.open(walker, root, rel)?;
    let Some(occupant) = parent.probe(leaf)? else {
        return Ok(Occupancy::Free);
    };
    let refuse_symlink = || Err(replaces_symlink(rel, OccupiedBy::Existing));
    let replaceable = check == DestinationCheck::Replaceable;
    match (&arrival, occupant) {
        (Arrival::Directory, Occupant::Directory) => Ok(Occupancy::Free),
        (Arrival::Directory, Occupant::Symlink) => {
            vet_symlinked_directory(walker, root, landing, entry)
        }
        (Arrival::File | Arrival::Symlink(_), Occupant::File) if replaceable => Ok(Occupancy::Free),
        (_, held @ (Occupant::Directory | Occupant::File)) => Ok(Occupancy::Conflict(held)),
        (Arrival::Symlink(target), Occupant::Symlink) if replaceable => match target {
            LinkTarget::Recorded(recorded) if parent.read_link(leaf)? == *recorded => {
                Ok(Occupancy::Free)
            }
            _ => refuse_symlink(),
        },
        (_, Occupant::Symlink) if replaceable => refuse_symlink(),
        (_, Occupant::Symlink) => Ok(Occupancy::Conflict(Occupant::Symlink)),
    }
}

/// The write phase's verdict on a symlink at a directory landing: an entry
/// goes through the occupant check, an implied parent through the walk, which
/// names `entry`, the entry that creates it.
fn vet_symlinked_directory(
    walker: DirWalker,
    root: &PinnedRoot,
    landing: &Landing<'_>,
    entry: &Path,
) -> Result<Occupancy> {
    let rel = landing.path().as_path();
    if matches!(landing.kind(), LandingKind::Entry(_)) {
        check_directory_occupant(root, walker, rel, OccupantPolicy::PRE_EXISTING, |_| {
            OccupiedBy::Existing
        })?;
    }
    walker.vet_dir(root, rel, entry)?;
    Ok(Occupancy::Free)
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::ArchiveEntry;
    use crate::ArchiveType;
    use crate::DecodeReuse;
    use crate::ListRequest;

    #[test]
    fn a_check_out_of_lookups_refuses_a_link_below_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let dest = dir.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        // A name ending in `/` is a directory, any other one a link to it.
        let verdict = |entries: &[(&str, &str)], declared| {
            let archive = dir.path().join("a.tar");
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o777);
            header.set_size(0);
            for &(name, target) in entries {
                if name.ends_with('/') {
                    header.set_entry_type(tar::EntryType::Directory);
                    builder
                        .append_data(&mut header, name, std::io::empty())
                        .unwrap();
                } else {
                    header.set_entry_type(tar::EntryType::Symlink);
                    builder.append_link(&mut header, name, target).unwrap();
                }
            }
            std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
            let listed = ListRequest::new(&config)
                .for_extraction(&archive, DecodeReuse::default())
                .unwrap();
            judge_within(
                &listed.manifest,
                &listed.config,
                &dest,
                DestinationCheck::Replaceable,
                declared,
                &LookupBudget::new(0),
            )
            .unwrap()
            .verdict
        };
        let below_link = |verdict: Result<()>| {
            assert_matches!(
                verdict,
                Err(ArchiveError::SecurityViolation {
                    kind: crate::Violation::SymlinkParent { .. },
                    ..
                })
            );
        };
        let plain: &[_] = &[("p", "t"), ("p/l", "x")];
        let directory_first: &[_] = &[("p/", ""), ("p", "t"), ("p/l", "x")];

        below_link(verdict(plain, None));
        below_link(verdict(plain, Some(ExistingFiles::Skip)));
        below_link(verdict(directory_first, None));
        // A skipping run keeps a directory, so the lower link is below none,
        // also where an entry made it through another link.
        verdict(directory_first, Some(ExistingFiles::Skip)).unwrap();
        let through_a_link: &[_] = &[
            ("d/c/", ""),
            ("q", "d"),
            ("q/x/", ""),
            ("d/x", "g"),
            ("d/x/k", "zz"),
        ];
        verdict(through_a_link, Some(ExistingFiles::Skip)).unwrap();
    }

    #[test]
    fn a_replay_out_of_lookups_decides_nothing_wherever_it_stops() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Directory);
        builder
            .append_data(&mut header, "d/", std::io::empty())
            .unwrap();
        header.set_entry_type(tar::EntryType::Symlink);
        builder.append_link(&mut header, "s", "d").unwrap();
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, "s/f", std::io::empty())
            .unwrap();
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let dest = dir.path().join("dest");
        std::fs::create_dir_all(dest.join("d")).unwrap();
        std::fs::write(dest.join("d/f"), b"old").unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let listed = ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .unwrap();

        for declared in [ExistingFiles::Skip, ExistingFiles::Overwrite] {
            for limit in 0.. {
                let budget = LookupBudget::new(limit);
                let judged = judge_within(
                    &listed.manifest,
                    &listed.config,
                    &dest,
                    DestinationCheck::Replaceable,
                    Some(declared),
                    &budget,
                )
                .unwrap();
                judged.verdict.unwrap();
                if !budget.is_spent() {
                    assert_eq!(judged.replayed, Some(Forecast::Completes));
                    break;
                }
                assert_eq!(
                    judged.replayed,
                    Some(Forecast::Undecided(Doubt::Io)),
                    "{declared:?} {limit}"
                );
            }
        }
    }

    #[test]
    fn a_check_out_of_lookups_answers_as_the_static_pass_does() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(0);
        builder
            .append_data(&mut header, "f", std::io::empty())
            .unwrap();
        header.set_entry_type(tar::EntryType::Link);
        builder.append_link(&mut header, "h", "f").unwrap();
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let dest = dir.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(dest.join("h"), b"old").unwrap();
        let config = SecurityConfig::default()
            .with_allow_symlinks(true)
            .with_allow_hardlinks(true);
        let listed = ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .unwrap();
        let judged = |budget: LookupBudget| {
            judge_within(
                &listed.manifest,
                &listed.config,
                &dest,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
                &budget,
            )
            .unwrap()
        };

        let within = judged(LookupBudget::for_listing(
            listed.manifest.entries(),
            &listed.config,
        ));
        within.verdict.unwrap();
        assert_eq!(within.replayed, Some(Forecast::Completes));

        let out = judged(LookupBudget::new(0));
        assert!(out.standing_refused);
        assert_matches!(out.verdict, Err(ArchiveError::DestinationOccupied { .. }));
        assert_eq!(out.replayed, Some(Forecast::Undecided(Doubt::Io)));
    }

    fn replaceable_over_a_symlink(target: LinkTarget) -> Result<()> {
        let mut manifest = ArchiveManifest::new(ArchiveType::SevenZ);
        manifest
            .add_entry(ArchiveEntry::new(
                "x".into(),
                ManifestEntryKind::Symlink { target },
            ))
            .unwrap();
        let dest = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("anything", dest.path().join("x")).unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        check(
            &manifest,
            &config,
            dest.path(),
            DestinationCheck::Replaceable,
            None,
        )
    }

    #[test]
    fn a_lookup_that_fails_for_another_reason_counts_as_held() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::write(dest.path().join("f"), b"x").unwrap();
        let config = SecurityConfig::default();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let probe = DestinationProbe::new(&root, &config, ExistingFiles::Refuse);

        assert!(!probe.holds(Path::new("missing")));
        assert!(!probe.holds(Path::new("f/x")));
        assert!(probe.holds(Path::new(&"n".repeat(300))));
    }

    #[test]
    fn an_unread_symlink_target_is_not_provably_replaceable() {
        assert_matches!(
            replaceable_over_a_symlink(LinkTarget::Unread),
            Err(ArchiveError::SecurityViolation {
                kind: Violation::ReplacesSymlink { .. },
                ..
            })
        );
    }

    #[test]
    fn a_recorded_equal_target_is_replaceable() {
        replaceable_over_a_symlink(LinkTarget::Recorded("anything".into())).unwrap();
    }

    #[test]
    fn a_recorded_different_target_is_refused_as_a_symlink() {
        assert_matches!(
            replaceable_over_a_symlink(LinkTarget::Recorded("other".into())),
            Err(ArchiveError::SecurityViolation {
                kind: Violation::ReplacesSymlink { .. },
                ..
            })
        );
    }

    fn parent_probe<'r>(
        cache: &mut ParentCache<'r>,
        config: &SecurityConfig,
        root: &'r PinnedRoot,
        rel: &str,
    ) -> Result<Option<Occupant>> {
        let (parent, leaf) = cache.open(DirWalker::new(config), root, Path::new(rel))?;
        Ok(parent.probe(leaf)?)
    }

    fn cached_slot(cache: &ParentCache<'_>) -> bool {
        matches!(cache.slot, Slot::Kept(_))
    }

    #[test]
    fn consecutive_landings_share_one_parent() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dest.path().join("a/b")).unwrap();
        std::fs::write(dest.path().join("a/b/f"), b"x").unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();

        assert_eq!(
            parent_probe(&mut cache, &config, &root, "a/b/f").unwrap(),
            Some(Occupant::File)
        );
        assert!(cached_slot(&cache));
        assert_eq!(cache.reuses, 0);
        assert_eq!(
            parent_probe(&mut cache, &config, &root, "a/b/g").unwrap(),
            None
        );
        assert_eq!(cache.reuses, 1);
    }

    #[test]
    fn a_parent_below_a_symlinked_ancestor_is_never_kept() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dest.path().join("real/sub")).unwrap();
        std::fs::write(dest.path().join("real/sub/f"), b"x").unwrap();
        std::os::unix::fs::symlink("real", dest.path().join("alias")).unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let mut cache = ParentCache::new();

        assert_eq!(
            parent_probe(&mut cache, &config, &root, "alias/sub/f").unwrap(),
            Some(Occupant::File)
        );
        assert_eq!(
            parent_probe(&mut cache, &config, &root, "alias/sub/g").unwrap(),
            None
        );

        assert!(!cached_slot(&cache));
        assert_eq!(cache.reuses, 0);
    }

    #[test]
    fn a_retargeted_ancestor_symlink_is_followed_anew() {
        let dest = tempfile::tempdir().unwrap();
        for dir in ["one", "two"] {
            std::fs::create_dir_all(dest.path().join(dir).join("sub")).unwrap();
        }
        std::fs::write(dest.path().join("two/sub/g"), b"x").unwrap();
        std::os::unix::fs::symlink("one", dest.path().join("alias")).unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let mut cache = ParentCache::new();
        assert_eq!(
            parent_probe(&mut cache, &config, &root, "alias/sub/g").unwrap(),
            None
        );

        std::fs::remove_file(dest.path().join("alias")).unwrap();
        std::os::unix::fs::symlink("two", dest.path().join("alias")).unwrap();

        assert_eq!(
            parent_probe(&mut cache, &config, &root, "alias/sub/g").unwrap(),
            Some(Occupant::File)
        );
    }

    #[test]
    fn a_directory_replaced_between_landings_is_walked_again() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dest.path().join("a/b")).unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();
        assert_eq!(
            parent_probe(&mut cache, &config, &root, "a/b/f").unwrap(),
            None
        );

        std::fs::rename(dest.path().join("a/b"), dest.path().join("a/old")).unwrap();
        std::fs::create_dir(dest.path().join("a/b")).unwrap();
        std::fs::write(dest.path().join("a/b/f"), b"new").unwrap();

        assert_eq!(
            parent_probe(&mut cache, &config, &root, "a/b/f").unwrap(),
            Some(Occupant::File)
        );
    }

    #[test]
    fn a_symlink_swapped_in_between_landings_is_refused() {
        let dest = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("f"), b"x").unwrap();
        std::fs::create_dir_all(dest.path().join("a/b")).unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();
        parent_probe(&mut cache, &config, &root, "a/b/f").unwrap();

        std::fs::remove_dir(dest.path().join("a/b")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dest.path().join("a/b")).unwrap();

        assert_matches!(
            parent_probe(&mut cache, &config, &root, "a/b/f"),
            Err(ArchiveError::SymlinkEscape { .. })
        );
        assert!(!cached_slot(&cache));
    }

    #[test]
    fn a_parent_behind_a_symlink_is_never_kept() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dest.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", dest.path().join("alias")).unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let mut cache = ParentCache::new();

        parent_probe(&mut cache, &config, &root, "alias/f").unwrap();

        assert!(!cached_slot(&cache));
    }

    #[test]
    fn a_different_parent_replaces_the_kept_one() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dest.path().join("a/x")).unwrap();
        std::fs::create_dir_all(dest.path().join("a/y")).unwrap();
        std::fs::write(dest.path().join("a/y/f"), b"x").unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();

        assert_eq!(
            parent_probe(&mut cache, &config, &root, "a/x/f").unwrap(),
            None
        );
        assert_eq!(
            parent_probe(&mut cache, &config, &root, "a/y/f").unwrap(),
            Some(Occupant::File)
        );
    }
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod throttle_tests {
    use std::assert_matches;

    use super::*;

    fn populated() -> tempfile::TempDir {
        let dest = tempfile::tempdir().unwrap();
        for dir in ["a/x", "b/x"] {
            std::fs::create_dir_all(dest.path().join(dir)).unwrap();
        }
        std::fs::write(dest.path().join("a/x/f"), b"x").unwrap();
        dest
    }

    fn plain_probe(config: &SecurityConfig, root: &PinnedRoot, rel: &str) -> Option<Occupant> {
        let (parent, leaf) = DirWalker::new(config)
            .open_parent(root, Path::new(rel))
            .unwrap();
        parent.probe(leaf).unwrap()
    }

    fn cached_probe<'r>(
        cache: &mut ParentCache<'r>,
        config: &SecurityConfig,
        root: &'r PinnedRoot,
        rel: &str,
    ) -> Option<Occupant> {
        let (parent, leaf) = cache
            .open(DirWalker::new(config), root, Path::new(rel))
            .unwrap();
        parent.probe(leaf).unwrap()
    }

    #[test]
    fn interleaved_directories_bypass_the_cache_with_the_plain_verdicts() {
        let dest = populated();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();

        for _ in 0..6 {
            for rel in ["a/x/f", "b/x/f"] {
                assert_eq!(
                    cached_probe(&mut cache, &config, &root, rel),
                    plain_probe(&config, &root, rel),
                    "{rel}"
                );
            }
        }

        assert_matches!(cache.slot, Slot::Bypass);
        assert_eq!(cache.reuses, 0);
    }

    #[test]
    fn a_sorted_archive_never_bypasses_the_cache() {
        let dest = populated();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();

        for rel in ["a/x/f"; 5].into_iter().chain(["b/x/f"; 5]) {
            assert_eq!(
                cached_probe(&mut cache, &config, &root, rel),
                plain_probe(&config, &root, rel)
            );
        }

        assert_matches!(cache.slot, Slot::Kept(_));
        assert_eq!(cache.reuses, 8);
        assert_eq!(cache.misses, 0);
    }

    #[test]
    fn a_sorted_archive_entering_a_deep_chain_never_bypasses_the_cache() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dest.path().join("a/b/c/d/e/f/g")).unwrap();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();

        for rel in [
            "a",
            "a/b",
            "a/b/c",
            "a/b/c/d",
            "a/b/c/d/e",
            "a/b/c/d/e/f",
            "a/b/c/d/e/f/g",
            "a/b/c/d/e/f/g/x",
            "a/b/c/d/e/f/g/y",
        ] {
            assert_eq!(
                cached_probe(&mut cache, &config, &root, rel),
                plain_probe(&config, &root, rel)
            );
        }

        assert_matches!(cache.slot, Slot::Kept(_));
        assert_eq!(cache.reuses, 1);
    }

    #[test]
    fn a_hit_resets_the_run_of_misses() {
        let dest = populated();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let config = SecurityConfig::default();
        let mut cache = ParentCache::new();

        for rel in ["a/x/f", "b/x/f", "a/x/f", "a/x/g", "b/x/f", "a/x/f"] {
            cached_probe(&mut cache, &config, &root, rel);
        }

        assert!(!matches!(cache.slot, Slot::Bypass));
    }
}

#[cfg(test)]
mod keepable_tests {
    use super::*;
    use crate::formats::file_identity::IdentityKey;

    #[test]
    fn only_a_known_identity_may_be_kept() {
        assert!(!is_keepable(FileIdentity::Unknown));
        assert!(is_keepable(FileIdentity::Known(IdentityKey {
            dev: 1,
            ino: 2
        })));
    }
}
