//! Parent-directory creation that never walks through a link it did not vet.
//!
//! The walk starts at the destination's pinned directory handle and descends
//! one component at a time with a handle-relative, no-follow open (`openat`
//! with `O_NOFOLLOW` on Unix, `NtCreateFile` on Windows), creating missing
//! components with `mkdirat` or its Windows equivalent. Every step operates on
//! the handle the previous step returned, so a link swapped in for an already
//! vetted component cannot redirect what follows, and nothing is remembered
//! between entries.
//! The returned [`VettedDir`] is the handle the caller writes through.
//!
//! The walk holds at most two handles: the current directory and the one being
//! opened.
//!
//! # Failure handling
//!
//! A failed open is classified by `fstatat(NOFOLLOW)`, not by `errno`, because
//! platforms disagree on what a directory open of a symlink reports. A missing
//! component is created and opened once more; a second failure, or any
//! failure whose probe finds nothing to blame, returns the original I/O error
//! so an attacker who removes and re-creates entries cannot make the walk
//! retry forever.

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashSet;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::Result;
use crate::SecurityConfig;
use crate::Violation;
use crate::config::Landing;
use crate::formats::handle_resolution::LinkCursor;
use crate::formats::occupant::OccupiedSite;
use crate::formats::occupant::occupied_by;
use crate::formats::pinned_dir::Leaf;
use crate::formats::pinned_dir::PinnedRoot;
use crate::formats::pinned_dir::VettedDir;
use crate::formats::short_name;
use crate::security::fs_view::LandingLimits;
use crate::security::fs_view::LinkSteps;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::ParentBlocker;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::joined;
use crate::security::fs_view::projected_landing_within_limits;
use crate::selection::LandingName;
use crate::types::SafePath;
use crate::types::safe_path::ParentCheck;

/// A directory handle that is either the pinned destination root, borrowed, or
/// a handle the walk opened below it.
///
/// An entry directly in the destination needs no new descriptor: the root
/// handle is already pinned, so lending it saves an `openat` and a `close` per
/// top-level entry.
#[derive(Debug)]
pub(crate) enum DirRef<'r> {
    /// The destination's pinned root handle, lent by the [`PinnedRoot`].
    Root(&'r VettedDir),
    /// A handle the walk opened below the root, owned by the caller.
    Opened(VettedDir),
}

impl DirRef<'_> {
    /// Returns an owned handle, reopening the root when this one is borrowed,
    /// for callers that keep the directory beyond the borrow of the root.
    pub(crate) fn into_owned(self) -> Result<VettedDir> {
        match self {
            Self::Root(root) => Ok(root.reopen()?),
            Self::Opened(dir) => Ok(dir),
        }
    }
}

impl std::ops::Deref for DirRef<'_> {
    type Target = VettedDir;

    fn deref(&self) -> &VettedDir {
        match self {
            Self::Root(root) => root,
            Self::Opened(dir) => dir,
        }
    }
}

/// What an existing symlink among the parent components may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkPolicy {
    /// Any symlink component is refused.
    Refuse,
    /// A symlink component is accepted only if it resolves to a directory
    /// inside the destination.
    ContainedOnly,
}

impl LinkPolicy {
    fn of(config: &SecurityConfig) -> Self {
        if config.allowed.symlinks.is_allowed() {
            Self::ContainedOnly
        } else {
            Self::Refuse
        }
    }
}

/// What a walk does with a component that does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    Create,
    Fail,
    /// Fail, but refuse a file parent as a write would.
    Vet,
}

/// Which symlink rule a walk applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Links {
    /// The walker's configured [`LinkPolicy`].
    Policy,
    /// Any symlink is a blocker; used to re-walk a path that was already
    /// resolved to a symlink-free form.
    Strict,
}

/// One opened component, with the symlink-free location it resolved to when
/// the component was a symlink.
struct Hop<'r> {
    dir: DirRef<'r>,
    resolved: Option<PathBuf>,
}

impl Hop<'_> {
    fn plain(dir: VettedDir) -> Self {
        Self {
            dir: DirRef::Opened(dir),
            resolved: None,
        }
    }
}

/// The parents [`DirWalker::vet_unwritten`] has passed since the last write.
///
/// Only a pass is kept, at most [`VETTED_PARENTS`] of them, and any walk that
/// hands out a handle to write through drops them all.
#[derive(Debug, Default)]
pub(crate) struct VettedParent {
    passed: RefCell<HashSet<PathBuf>>,
    /// The walk under way crossed a symlink: such a verdict is never kept.
    redirected: Cell<bool>,
}

/// A full set takes no more: evicting would miss every time once skipped
/// entries cycle through more parents than it holds.
const VETTED_PARENTS: usize = 1024;

impl VettedParent {
    fn passed(&self, parent: &Path) -> bool {
        self.passed.borrow().contains(parent)
    }

    fn forget(&self) {
        self.passed.borrow_mut().clear();
    }

    fn begin_vet(&self) {
        self.redirected.set(false);
    }

    fn redirected(&self) {
        self.redirected.set(true);
    }

    fn remember(&self, parent: &Path) {
        let mut passed = self.passed.borrow_mut();
        if !self.redirected.get() && passed.len() < VETTED_PARENTS {
            passed.insert(parent.to_path_buf());
        }
    }
}

/// Creates and vets the directories that archive entries are written into.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DirWalker<'c> {
    links: LinkPolicy,
    config: &'c SecurityConfig,
}

impl<'c> DirWalker<'c> {
    /// Builds a walker that applies the symlink policy and the banned
    /// components of `config`.
    pub(crate) fn new(config: &'c SecurityConfig) -> Self {
        Self {
            links: LinkPolicy::of(config),
            config,
        }
    }

    /// Refuses a followed symlink that lands on a banned name, so an entry
    /// path is judged where it is written and not only by how it is spelled.
    fn check_landing(self, position: &Path, entry: &Path) -> Result<()> {
        self.config.check_banned_in(position, Landing::Entry(entry))
    }

    /// Creates `dest/rel` and every missing ancestor, vetting each component,
    /// and returns a handle on the directory.
    ///
    /// # Errors
    ///
    /// Returns `SecurityViolation` for a symlink component the policy refuses
    /// or one that dangles or does not resolve to a directory, `SymlinkEscape`
    /// for one that leaves `dest`, `PathTraversal` for a non-relative `rel`,
    /// and an I/O error when a component is a file or cannot be created. A
    /// blocking component is reported against `rel` with the same text and
    /// category as `verify`.
    pub(crate) fn ensure_dir<'r, P: ParentCheck>(
        self,
        root: &'r PinnedRoot,
        rel: &SafePath<P>,
    ) -> Result<DirRef<'r>> {
        let rel = rel.as_path();
        self.descend(root, rel, rel, Missing::Create, Links::Policy)
    }

    /// Creates the parent directory of `dest/rel` like [`Self::ensure_dir`]
    /// and returns it with the name of the entry inside it.
    ///
    /// # Errors
    ///
    /// Same as [`Self::ensure_dir`], plus `PathTraversal` when `rel` does not
    /// end in a normal name.
    pub(crate) fn ensure_parent<'r, 'p, P: ParentCheck>(
        self,
        root: &'r PinnedRoot,
        rel: &'p SafePath<P>,
    ) -> Result<(DirRef<'r>, Leaf<'p>)> {
        let rel = rel.as_path();
        let (parent, leaf) = Leaf::split(rel)?;
        let dir = self.descend(root, parent, rel, Missing::Create, Links::Policy)?;
        Ok((dir, leaf))
    }

    /// Opens the parent directory of `dest/rel` without creating anything.
    ///
    /// # Errors
    ///
    /// Same as [`Self::ensure_parent`]; a missing component is an I/O error of
    /// kind `NotFound`.
    pub(crate) fn open_parent<'r, 'p>(
        self,
        root: &'r PinnedRoot,
        rel: &'p Path,
    ) -> Result<(DirRef<'r>, Leaf<'p>)> {
        let (parent, leaf) = Leaf::split(rel)?;
        let dir = self.descend(root, parent, rel, Missing::Fail, Links::Policy)?;
        Ok((dir, leaf))
    }

    /// Vets `dest/rel` as a directory without creating anything: every
    /// component, the last included, must be a directory or a symlink the
    /// walker's [`LinkPolicy`] admits.
    ///
    /// This is the decision [`Self::ensure_dir`] makes, minus the creation, so
    /// a caller can learn what extraction would refuse before it writes.
    ///
    /// # Errors
    ///
    /// Same as [`Self::ensure_dir`], with a blocking component reported against
    /// `entry`, the entry that needs `rel`; a missing component is an I/O error
    /// of kind `NotFound`.
    pub(crate) fn vet_dir(self, root: &PinnedRoot, rel: &Path, entry: &Path) -> Result<()> {
        self.descend(root, rel, entry, Missing::Fail, Links::Policy)
            .map(drop)
    }

    /// Refuses `landing`, where an entry that is not written would have gone,
    /// when one of its parents is a file, or a symlink nothing can be written
    /// through, exactly as a write there would. Creates nothing.
    ///
    /// A symlink to a directory inside the destination is followed whatever
    /// the symlink policy, since nothing is written through it.
    ///
    /// # Errors
    ///
    /// Same as [`Self::ensure_parent`].
    pub(crate) fn vet_unwritten(self, root: &PinnedRoot, landing: &LandingName<'_>) -> Result<()> {
        let rel = landing.as_path();
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        let cache = root.vetted_parent();
        if cache.passed(parent) {
            return Ok(());
        }
        cache.begin_vet();
        let walker = Self {
            links: LinkPolicy::ContainedOnly,
            ..self
        };
        let outcome = match walker.walk(root, parent, rel, Missing::Vet, Links::Policy) {
            // A directory that may not be searched hides no verdict worth
            // failing the run over: nothing is written there.
            Err(ArchiveError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                Ok(())
            }
            result => result.map(drop),
        };
        if outcome.is_ok() {
            cache.remember(parent);
        }
        outcome
    }

    /// Like [`Self::open_parent`], but any symlink on the way is refused. For
    /// a path that was resolved through symlinks and is expected to be free of
    /// them.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open_parent`].
    pub(crate) fn open_resolved_parent<'r, 'p>(
        self,
        root: &'r PinnedRoot,
        rel: &'p Path,
    ) -> Result<(DirRef<'r>, Leaf<'p>)> {
        let (parent, leaf) = Leaf::split(rel)?;
        let dir = self.descend(root, parent, rel, Missing::Fail, Links::Strict)?;
        Ok((dir, leaf))
    }

    fn descend<'r>(
        self,
        root: &'r PinnedRoot,
        dir: &Path,
        entry: &Path,
        missing: Missing,
        links: Links,
    ) -> Result<DirRef<'r>> {
        let (dir_ref, landing) = self.walk(root, dir, entry, missing, links)?;
        if let Some(landing) = landing {
            let tail = entry.strip_prefix(dir).unwrap_or_else(|_| Path::new(""));
            projected_landing_within_limits(self.landing_limits(), &landing, tail)?;
        }
        Ok(dir_ref)
    }

    /// Walks `dir` and also returns where the walk ended, relative to the
    /// destination, when a symlink on the way redirected it.
    fn walk<'r>(
        self,
        root: &'r PinnedRoot,
        dir: &Path,
        entry: &Path,
        missing: Missing,
        links: Links,
    ) -> Result<(DirRef<'r>, Option<PathBuf>)> {
        // Every write obtains its handle through here, so no write outlives a
        // cached verdict.
        if missing != Missing::Vet {
            root.vetted_parent().forget();
        }
        let mut walked = PathBuf::new();
        let mut landing: Option<PathBuf> = None;
        let mut current: Option<DirRef<'r>> = None;
        let tail = entry.strip_prefix(dir).unwrap_or_else(|_| Path::new(""));
        let mut components = dir.components();
        let steps = LinkSteps::default();
        while let Some(component) = components.next() {
            let Some(leaf) = Leaf::from_component(component) else {
                if matches!(component, std::path::Component::CurDir) {
                    continue;
                }
                return Err(ArchiveError::PathTraversal {
                    path: dir.to_path_buf(),
                });
            };
            walked.push(leaf.as_os_str());
            let parent = current.as_deref().unwrap_or_else(|| root.dir());
            let here = landing
                .as_deref()
                .unwrap_or_else(|| walked.parent().unwrap_or_else(|| Path::new("")));
            let site = LinkSite {
                parent,
                leaf,
                here,
                steps: &steps,
            };
            let hop = self.step(root, &site, &walked, entry, missing, links)?;
            let redirected = hop.resolved.is_some();
            match (hop.resolved, landing.as_mut()) {
                (Some(resolved), _) => landing = Some(resolved),
                (None, Some(landing)) => landing.push(leaf.as_os_str()),
                (None, None) => {}
            }
            if let (true, Some(landing)) = (redirected, landing.as_deref()) {
                if missing == Missing::Vet {
                    // Nothing is written, so the landing has no length to fit.
                    root.vetted_parent().redirected();
                } else {
                    self.ensure_fits(&hop.dir, landing, components.as_path(), tail)?;
                }
            }
            current = Some(hop.dir);
        }
        Ok((current.unwrap_or_else(|| DirRef::Root(root.dir())), landing))
    }

    /// Refuses, before anything is created below a symlink target, a landing
    /// that no later component can bring within the landing limits.
    ///
    /// The rest of the path may still cross another symlink, which resets the
    /// landing; only when it provably ends here is the projected length final.
    fn ensure_fits(self, at: &VettedDir, landing: &Path, rest: &Path, tail: &Path) -> Result<()> {
        let projected = joined(landing, rest);
        match projected_landing_within_limits(self.landing_limits(), &projected, tail) {
            Err(refusal) if Self::ends_here(at, rest) => Err(refusal.into()),
            _ => Ok(()),
        }
    }

    fn landing_limits(self) -> LandingLimits {
        LandingLimits::of(PathModel::Host, self.config)
    }

    /// Whether `rest` below `at` holds no symlink, file or unreadable entry, so
    /// no later component can change where the walk lands.
    fn ends_here(at: &VettedDir, rest: &Path) -> bool {
        let mut opened: Option<VettedDir> = None;
        for component in rest.components() {
            let Some(leaf) = Leaf::from_component(component) else {
                continue;
            };
            let parent = opened.as_ref().unwrap_or(at);
            match parent.probe(leaf) {
                Ok(None) => return true,
                Ok(Some(Occupant::Directory)) => match parent.open_dir(leaf) {
                    Ok(next) => opened = Some(next),
                    Err(_) => return false,
                },
                Ok(Some(_)) | Err(_) => return false,
            }
        }
        true
    }

    fn step<'r>(
        self,
        root: &'r PinnedRoot,
        site: &LinkSite<'_>,
        walked: &Path,
        entry: &Path,
        missing: Missing,
        links: Links,
    ) -> Result<Hop<'r>> {
        let LinkSite { parent, leaf, .. } = *site;
        let mut err = match parent.open_dir(leaf) {
            Ok(dir) => return Self::vetted(root, (parent, leaf), walked, dir),
            Err(e) => e,
        };
        // A name past the host limit cannot exist, so a vet takes it as absent.
        if err.kind() == std::io::ErrorKind::InvalidFilename && missing == Missing::Vet {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        }
        if err.kind() == std::io::ErrorKind::NotFound && missing == Missing::Create {
            let mut made_here = false;
            match parent.make_dir(leaf) {
                Ok(()) => {
                    root.created().note(parent, leaf, walked);
                    made_here = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            err = match parent.open_dir(leaf) {
                Ok(dir) => {
                    if made_here {
                        root.mark_created_dir(&dir);
                        return Ok(Hop::plain(dir));
                    }
                    return Self::vetted(root, (parent, leaf), walked, dir);
                }
                Err(e) => e,
            };
        }
        match parent.probe(leaf) {
            Ok(Some(Occupant::Symlink)) => self.follow(root, site, walked, entry, links),
            Ok(Some(Occupant::File)) => {
                Err(file_parent(root, missing, (parent, leaf), walked, entry))
            }
            Ok(Some(Occupant::Directory) | None) | Err(_) => Err(err.into()),
        }
    }

    /// The hop onto the opened directory `dir`, refused when its spelling is an
    /// alternate name.
    fn vetted<'r>(
        root: &PinnedRoot,
        (parent, leaf): (&VettedDir, Leaf<'_>),
        walked: &Path,
        dir: VettedDir,
    ) -> Result<Hop<'r>> {
        short_name::vet(root, parent, walked, leaf)?;
        Ok(Hop::plain(dir))
    }

    /// Resolves the symlink component `walked` under the active rule.
    ///
    /// The link is resolved even under `Refuse`, to tell a link no policy
    /// admits from one `--allow-symlinks` would; resolving can trigger an
    /// automount lookup.
    fn follow<'r>(
        self,
        root: &'r PinnedRoot,
        site: &LinkSite<'_>,
        walked: &Path,
        entry: &Path,
        links: Links,
    ) -> Result<Hop<'r>> {
        let LinkSite { parent, leaf, .. } = *site;
        short_name::vet(root, parent, walked, leaf)?;
        let made_by = || {
            occupied_by(Some(Occupant::Symlink), || {
                root.created().created_here(parent, leaf, walked)
            })
        };
        if links == Links::Strict {
            return Err(ParentBlocker::Symlink.error(entry, walked, made_by()));
        }
        match (Followed::of(root, site), self.links) {
            (Followed::Blocked(blocker), _) => Err(blocker.error(entry, walked, made_by())),
            // A target the host cannot look up leads nowhere, like a dangling
            // one.
            (Followed::Failed(ArchiveError::Io(error)), _)
                if error.kind() == std::io::ErrorKind::InvalidFilename =>
            {
                Err(ParentBlocker::Symlink.error(entry, walked, made_by()))
            }
            (Followed::Failed(error), _) => Err(error),
            (Followed::Inside { .. }, LinkPolicy::Refuse) => {
                Err(ArchiveError::from(Violation::SymlinkComponent {
                    walked: walked.display().to_string().into(),
                    by: made_by(),
                }))
            }
            (Followed::Inside { position, dir }, LinkPolicy::ContainedOnly) => {
                self.check_landing(&position, entry)?;
                let dir = match dir {
                    Some(dir) => DirRef::Opened(dir),
                    None => {
                        self.walk(root, &position, entry, Missing::Fail, Links::Strict)?
                            .0
                    }
                };
                Ok(Hop {
                    dir,
                    resolved: Some(position),
                })
            }
        }
    }
}

/// The refusal of a file where a directory is needed.
///
/// A walk that creates gives the typed, destination-naming
/// `DestinationOccupied`, which says who made the file. A read-only walk (the
/// destination pre-check, a hardlink target) keeps the plain I/O error: the
/// typed one would end the pre-check at its first conflict and would tell a
/// hardlink target under a file that `--force` could help.
fn file_parent(
    root: &PinnedRoot,
    missing: Missing,
    (parent, leaf): (&VettedDir, Leaf<'_>),
    walked: &Path,
    entry: &Path,
) -> ArchiveError {
    match missing {
        Missing::Create | Missing::Vet => {
            let site = OccupiedSite::Host(root);
            let by = occupied_by(Some(Occupant::File), || {
                root.created().created_here(parent, leaf, walked)
            });
            if entry.components().count() > walked.components().count() {
                site.refuse_parent(walked, Some(Occupant::File), by)
            } else {
                site.refuse(walked, Some(Occupant::File), by)
            }
        }
        Missing::Fail => ParentBlocker::file_io_error(entry, walked),
    }
}

/// Where a symlink component sits: the handle of the directory that holds it,
/// its name, and that directory's symlink-free position below the destination.
#[derive(Debug, Clone, Copy)]
struct LinkSite<'a> {
    parent: &'a VettedDir,
    leaf: Leaf<'a>,
    here: &'a Path,
    /// What the walked path has spent on link targets.
    steps: &'a LinkSteps,
}

/// What a pre-existing symlink among the parent components turns out to be.
#[derive(Debug)]
enum Followed {
    /// A directory inside the destination, at this symlink-free path relative
    /// to it, with the handle the resolution ended on when it kept one.
    Inside {
        position: PathBuf,
        dir: Option<VettedDir>,
    },
    /// Nothing may be written through the link.
    Blocked(ParentBlocker),
    /// The host could not answer; says nothing about the link.
    Failed(ArchiveError),
}

impl Followed {
    /// Resolves the link with a [`LinkCursor`] on the handles the walk holds,
    /// so the verdict never depends on how long the destination's own absolute
    /// path is, and the walk continues in the cursor's final handle.
    fn of(root: &PinnedRoot, site: &LinkSite<'_>) -> Self {
        match LinkCursor::at_site(root, site.parent, site.here, site.leaf, site.steps) {
            Ok((position, dir)) => Self::Inside {
                position,
                dir: Some(dir),
            },
            Err(refusal) => match refusal.into_failure() {
                Ok(error) => Self::Failed(error),
                Err(verdict) => Self::Blocked(verdict.into_blocker()),
            },
        }
    }
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod tests {
    use super::*;
    use crate::OccupiedBy;
    use crate::OccupiedPath;
    use crate::PolicySetting;
    use crate::security::fs_view::MAX_PATH_LEN;
    use crate::types::DestDir;
    use crate::types::safe_path::Resolved;
    use std::assert_matches;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::LazyLock;
    use tempfile::TempDir;

    fn walker(allow_symlinks: bool) -> DirWalker<'static> {
        static DENY: LazyLock<SecurityConfig> =
            LazyLock::new(|| SecurityConfig::default().with_allow_symlinks(false));
        static ALLOW: LazyLock<SecurityConfig> =
            LazyLock::new(|| SecurityConfig::default().with_allow_symlinks(true));
        DirWalker::new(if allow_symlinks { &ALLOW } else { &DENY })
    }

    #[test]
    fn vetted_parents_are_bounded_and_skip_redirected_walks() {
        let cache = VettedParent::default();
        cache.redirected();
        cache.remember(Path::new("link"));
        assert!(!cache.passed(Path::new("link")));

        cache.begin_vet();
        for i in 0..=VETTED_PARENTS {
            cache.remember(Path::new(&i.to_string()));
        }
        assert!(cache.passed(Path::new("0")));
        assert!(!cache.passed(Path::new(&VETTED_PARENTS.to_string())));

        cache.forget();
        assert!(!cache.passed(Path::new("0")));
    }

    fn sp(path: &str) -> SafePath {
        SafePath::<Resolved>::for_test(path)
    }

    fn dest_with_outside() -> (TempDir, PinnedRoot, PathBuf) {
        let root = TempDir::new().unwrap();
        let dest = root.path().join("dest");
        let outside = root.path().join("outside");
        fs::create_dir(&dest).unwrap();
        fs::create_dir(&outside).unwrap();
        (
            root,
            PinnedRoot::open(DestDir::new(dest).unwrap()).unwrap(),
            outside.canonicalize().unwrap(),
        )
    }

    #[test]
    fn creates_missing_components_and_is_idempotent() {
        let (_root, dest, _) = dest_with_outside();
        let walker = walker(false);

        walker.ensure_dir(&dest, &sp("a/b/c")).unwrap();
        walker.ensure_dir(&dest, &sp("a/b/c")).unwrap();
        walker.ensure_parent(&dest, &sp("a/b/c/f.txt")).unwrap();

        assert!(dest.dest().as_path().join("a/b/c").is_dir());
    }

    #[test]
    fn parent_of_a_top_level_name_is_the_destination() {
        let (_root, dest, _) = dest_with_outside();
        let rel = sp("f.txt");
        let (dir, leaf) = walker(false).ensure_parent(&dest, &rel).unwrap();

        dir.create_new(leaf, None).unwrap();

        assert!(dest.dest().as_path().join("f.txt").is_file());
    }

    #[test]
    fn top_level_parent_borrows_the_root_and_nested_parent_opens_one() {
        let (_root, dest, _) = dest_with_outside();
        let walker = walker(false);

        let (top, _) = walker.ensure_parent(&dest, &sp("f.txt")).unwrap();
        let (nested, _) = walker.ensure_parent(&dest, &sp("d/f.txt")).unwrap();

        assert_matches!(top, DirRef::Root(_));
        assert_matches!(nested, DirRef::Opened(_));
    }

    #[test]
    fn borrowed_root_stays_pinned_when_the_destination_path_is_swapped() {
        let (root, dest, outside) = dest_with_outside();
        let rel = sp("f.txt");
        let (dir, leaf) = walker(false).ensure_parent(&dest, &rel).unwrap();
        assert_matches!(dir, DirRef::Root(_));

        let moved = root.path().join("moved");
        fs::rename(dest.dest().as_path(), &moved).unwrap();
        symlink(&outside, dest.dest().as_path()).unwrap();
        dir.create_new(leaf, None).unwrap();

        assert!(moved.join("f.txt").is_file());
        assert!(!outside.join("f.txt").exists());
    }

    #[test]
    fn planted_symlink_is_refused_with_the_borrowed_root() {
        let (_root, dest, outside) = dest_with_outside();
        symlink(&outside, dest.dest().as_path().join("planted")).unwrap();

        let err = walker(true)
            .ensure_parent(&dest, &sp("planted/f.txt"))
            .map(|_| ())
            .unwrap_err();

        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert!(!outside.join("f.txt").exists());
    }

    #[test]
    fn into_owned_gives_a_usable_handle_for_both_variants() {
        let (_root, dest, _) = dest_with_outside();
        let walker = walker(false);

        let (top_rel, nested_rel) = (sp("top.txt"), sp("d/n.txt"));
        let (top, top_leaf) = walker.ensure_parent(&dest, &top_rel).unwrap();
        let (nested, nested_leaf) = walker.ensure_parent(&dest, &nested_rel).unwrap();
        let top = top.into_owned().unwrap();
        let nested = nested.into_owned().unwrap();
        top.create_new(top_leaf, None).unwrap();
        nested.create_new(nested_leaf, None).unwrap();

        assert!(dest.dest().as_path().join("top.txt").is_file());
        assert!(dest.dest().as_path().join("d/n.txt").is_file());
    }

    #[test]
    fn open_parent_does_not_create_and_reports_not_found() {
        let (_root, dest, _) = dest_with_outside();

        let err = walker(false)
            .open_parent(&dest, sp("missing/f").as_path())
            .unwrap_err();

        assert_matches!(&err, ArchiveError::Io(e) if e.kind() == std::io::ErrorKind::NotFound);
        assert!(!dest.dest().as_path().join("missing").exists());
    }

    #[test]
    fn refuses_a_symlink_component_without_creating_below_it() {
        let (_root, dest, outside) = dest_with_outside();
        symlink(&outside, dest.dest().as_path().join("redirect")).unwrap();

        let err = walker(false)
            .ensure_dir(&dest, &sp("redirect/sub"))
            .unwrap_err();

        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert!(!outside.join("sub").exists());
    }

    #[test]
    fn refuse_policy_offers_the_flag_only_for_a_link_it_would_admit() {
        let (_root, dest, outside) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        symlink("real", base.join("alias")).unwrap();
        symlink("missing", base.join("dangling")).unwrap();
        fs::write(base.join("f"), b"x").unwrap();
        symlink("f", base.join("tofile")).unwrap();
        symlink(&outside, base.join("away")).unwrap();

        let relaxable = |rel: &str| {
            walker(false)
                .ensure_dir(&dest, &sp(rel))
                .unwrap_err()
                .relaxable_by()
        };

        assert_eq!(relaxable("alias/x"), Some(PolicySetting::Symlinks));
        assert_eq!(relaxable("dangling/x"), None);
        assert_eq!(relaxable("tofile/x"), None);
        assert_eq!(relaxable("away/x"), None);
    }

    #[test]
    fn refuses_a_symlink_to_a_file_component() {
        let (_root, dest, outside) = dest_with_outside();
        fs::write(outside.join("f"), b"x").unwrap();
        symlink(outside.join("f"), dest.dest().as_path().join("link")).unwrap();

        assert!(walker(false).ensure_dir(&dest, &sp("link/x")).is_err());
    }

    #[test]
    fn contained_policy_refuses_an_escaping_symlink() {
        let (_root, dest, outside) = dest_with_outside();
        symlink(&outside, dest.dest().as_path().join("redirect")).unwrap();

        let err = walker(true)
            .ensure_dir(&dest, &sp("redirect/sub"))
            .unwrap_err();

        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert!(!outside.join("sub").exists());
    }

    #[test]
    fn contained_policy_accepts_a_link_to_a_directory_inside_dest() {
        let (_root, dest, _) = dest_with_outside();
        fs::create_dir(dest.dest().as_path().join("real")).unwrap();
        symlink("real", dest.dest().as_path().join("alias")).unwrap();

        walker(true).ensure_dir(&dest, &sp("alias/sub")).unwrap();

        assert!(dest.dest().as_path().join("real/sub").is_dir());
    }

    #[test]
    fn an_absolute_target_through_the_canonical_root_is_accepted() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        symlink(base.join("real"), base.join("alias")).unwrap();

        walker(true).ensure_dir(&dest, &sp("alias/sub")).unwrap();

        assert!(base.join("real/sub").is_dir());
    }

    // `/var/...` written by the caller versus `/private/var/...` canonical: an
    // absolute target spelled through the written root is accepted.
    #[test]
    fn an_absolute_target_spelled_through_the_written_root_is_accepted() {
        let temp = TempDir::new().unwrap();
        let real_root = temp.path().join("dest");
        fs::create_dir(&real_root).unwrap();
        let written = temp.path().join("written_alias");
        symlink(&real_root, &written).unwrap();
        let dest = PinnedRoot::open(DestDir::new(&written).unwrap()).unwrap();
        assert_ne!(dest.dest().as_path(), dest.dest().written());
        fs::create_dir(real_root.join("real")).unwrap();
        symlink(written.join("real"), real_root.join("alias")).unwrap();

        walker(true).ensure_dir(&dest, &sp("alias/sub")).unwrap();

        assert!(real_root.join("real/sub").is_dir());
    }

    // The absolute spelling is mapped only through the canonical or the written
    // root; another spelling of the same place is refused where `realpath`
    // accepted it.
    #[test]
    fn an_absolute_target_spelled_through_another_alias_of_the_root_is_refused() {
        let (root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        let alias_of_root = root.path().join("alias_of_dest");
        symlink(&base, &alias_of_root).unwrap();
        symlink(alias_of_root.join("real"), base.join("alias")).unwrap();

        let err = walker(true)
            .ensure_dir(&dest, &sp("alias/sub"))
            .unwrap_err();

        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert!(!base.join("real/sub").exists());
    }

    #[test]
    fn a_target_that_leaves_the_root_and_reenters_it_is_refused() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        symlink("../dest/real", base.join("up")).unwrap();

        let err = walker(true).ensure_dir(&dest, &sp("up/sub")).unwrap_err();

        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert!(!base.join("real/sub").exists());
    }

    #[test]
    fn a_link_to_the_parent_directory_resolves_to_it() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("x")).unwrap();
        symlink("..", base.join("x/up")).unwrap();

        walker(true).ensure_dir(&dest, &sp("x/up/y")).unwrap();

        assert!(base.join("y").is_dir());
    }

    /// A link at the bottom of a deep directory whose target climbs the whole
    /// way back up, crossed by many entries: each crossing is one handle pop
    /// per `..`, not a re-walk from the root.
    fn deep_climbing_link(depth: usize) -> (TempDir, PinnedRoot, String) {
        let (root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        let deep = vec!["a"; depth].join("/");
        walker(false).ensure_dir(&dest, &sp(&deep)).unwrap();
        fs::create_dir(base.join("x")).unwrap();
        let climb = vec![".."; depth].join("/");
        symlink(format!("{climb}/x"), base.join(&deep).join("l")).unwrap();
        (root, dest, format!("{deep}/l"))
    }

    #[test]
    fn a_link_climbing_out_of_a_deep_directory_resolves_to_the_root_level_target() {
        let (_root, dest, link) = deep_climbing_link(30);

        walker(true)
            .ensure_dir(&dest, &sp(&format!("{link}/sub")))
            .unwrap();

        assert!(dest.dest().as_path().join("x/sub").is_dir());
    }

    #[test]
    fn crossing_a_deep_climbing_link_many_times_keeps_each_hop_cheap() {
        let (_root, dest, link) = deep_climbing_link(30);
        let started = std::time::Instant::now();

        for i in 0..2000 {
            walker(true)
                .ensure_dir(&dest, &sp(&format!("{link}/d{i}")))
                .unwrap();
        }

        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "2000 crossings took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn name_then_parent_returns_only_through_a_real_directory() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir_all(base.join("a/b")).unwrap();
        fs::create_dir(base.join("real")).unwrap();
        fs::write(base.join("file"), b"x").unwrap();
        symlink("a/b", base.join("s")).unwrap();
        symlink("real/../real", base.join("plain")).unwrap();
        symlink("s/..", base.join("through_link")).unwrap();
        symlink("file/..", base.join("through_file")).unwrap();
        symlink("missing/..", base.join("through_missing")).unwrap();

        walker(true).ensure_dir(&dest, &sp("plain/x")).unwrap();
        assert!(base.join("real/x").is_dir());
        // `s/..` is the parent of the link's target (`a`), not of the link.
        walker(true)
            .ensure_dir(&dest, &sp("through_link/y"))
            .unwrap();
        assert!(base.join("a/y").is_dir());
        assert!(!base.join("y").exists());
        assert!(
            walker(true)
                .ensure_dir(&dest, &sp("through_file/z"))
                .is_err()
        );
        assert!(
            walker(true)
                .ensure_dir(&dest, &sp("through_missing/z"))
                .is_err()
        );
    }

    // The shape of the perf fixture, scaled down: a chain of links whose
    // targets each go down a nested directory, back up, and on to the previous
    // link.
    #[test]
    fn a_chain_of_down_and_up_links_resolves_and_stays_cheap() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        let nested = vec!["d"; 15].join("/");
        walker(false).ensure_dir(&dest, &sp(&nested)).unwrap();
        fs::create_dir(base.join("end")).unwrap();
        let wiggle = format!("{nested}/{}", vec![".."; 15].join("/"));
        symlink("end", base.join("l0")).unwrap();
        for i in 1..=10 {
            symlink(format!("{wiggle}/l{}", i - 1), base.join(format!("l{i}"))).unwrap();
        }
        let started = std::time::Instant::now();

        for i in 0..300 {
            walker(true)
                .ensure_dir(&dest, &sp(&format!("l10/e{i}")))
                .unwrap();
        }

        assert!(base.join("end/e299").is_dir());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_loop_of_links_is_refused_and_creates_nothing() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        symlink("b", base.join("a")).unwrap();
        symlink("a", base.join("b")).unwrap();

        assert!(walker(true).ensure_dir(&dest, &sp("a/x")).is_err());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 2);
    }

    #[test]
    fn the_hop_limit_is_exact_and_shared_with_the_virtual_tree() {
        use crate::security::fs_view::MAX_SYMLINK_HOPS;

        for (hops, accepted) in [(MAX_SYMLINK_HOPS, true), (MAX_SYMLINK_HOPS + 1, false)] {
            let (_root, dest, _) = dest_with_outside();
            let base = dest.dest().as_path().to_path_buf();
            fs::create_dir(base.join("real")).unwrap();
            for i in 1..hops {
                symlink(format!("l{}", i + 1), base.join(format!("l{i}"))).unwrap();
            }
            symlink("real", base.join(format!("l{hops}"))).unwrap();

            let result = walker(true).ensure_dir(&dest, &sp("l1/x"));

            assert_eq!(result.is_ok(), accepted, "{hops} hops");
        }
    }

    fn name_of_len(len: usize) -> String {
        let mut name = String::new();
        while name.len() < len {
            if !name.is_empty() {
                name.push('/');
            }
            let room = len - name.len();
            name.push_str(&"n".repeat(room.min(200)));
        }
        assert_eq!(name.len(), len);
        name
    }

    /// Builds `dest/d -> chain` and returns a relative entry `d/<rest>` whose
    /// landing is `landing_len` bytes long. The chain is sized from the
    /// destination so the link itself resolves on every platform.
    fn long_landing(dest: &PinnedRoot, landing_len: usize) -> SafePath {
        let base = dest.dest().as_path();
        let chain_len = MAX_PATH_LEN - base.as_os_str().len() - 64;
        let chain = name_of_len(chain_len);
        walker(false).ensure_dir(dest, &sp(&chain)).unwrap();
        symlink(&chain, base.join("d")).unwrap();
        let rest = name_of_len(landing_len - chain_len - 1);
        sp(&format!("d/{rest}/f"))
    }

    #[test]
    fn contained_policy_accepts_a_landing_exactly_at_the_path_limit() {
        let (_root, dest, _) = dest_with_outside();
        let landing_len = MAX_PATH_LEN - "/f".len();
        let rel = long_landing(&dest, landing_len);

        walker(true).ensure_parent(&dest, &rel).unwrap();
    }

    #[test]
    fn contained_policy_refuses_a_landing_one_byte_over_the_path_limit() {
        let (_root, dest, _) = dest_with_outside();
        let landing_len = MAX_PATH_LEN - "/f".len() + 1;
        let rel = long_landing(&dest, landing_len);

        let err = walker(true)
            .ensure_parent(&dest, &rel)
            .map(|_| ())
            .unwrap_err();

        assert_matches!(&err, ArchiveError::Io(e) if e.kind() == std::io::ErrorKind::InvalidFilename, "{err}");
        assert_eq!(
            fs::read_dir(dest.dest().as_path().join("d"))
                .unwrap()
                .count(),
            0,
            "nothing is created below the link target"
        );
    }

    #[test]
    fn contained_policy_judges_the_final_landing_not_the_first_hop() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        let chain = name_of_len(MAX_PATH_LEN - base.as_os_str().len() - 64);
        walker(false).ensure_dir(&dest, &sp(&chain)).unwrap();
        fs::create_dir(base.join("short")).unwrap();
        symlink(&chain, base.join("d")).unwrap();
        symlink(base.join("short"), base.join(&chain).join("x")).unwrap();

        walker(true).ensure_parent(&dest, &sp("d/x/f")).unwrap();
    }

    #[test]
    fn contained_policy_refuses_a_dangling_symlink() {
        let (_root, dest, _) = dest_with_outside();
        symlink("missing", dest.dest().as_path().join("dangling")).unwrap();

        assert!(walker(true).ensure_dir(&dest, &sp("dangling/x")).is_err());
    }

    #[test]
    fn refuses_a_regular_file_component() {
        let (_root, dest, _) = dest_with_outside();
        fs::write(dest.dest().as_path().join("f"), b"x").unwrap();

        let err = walker(false).ensure_dir(&dest, &sp("f/x")).unwrap_err();

        assert_matches!(
            err,
            ArchiveError::DestinationOccupied { destination: Some(_), by: OccupiedBy::Existing, conflicts }
                if matches!(
                    conflicts.iter().collect::<Vec<_>>().as_slice(),
                    [OccupiedPath { path, occupant: Some(Occupant::File), .. }] if path == Path::new("f")
                ),
            "{err}"
        );
    }

    #[test]
    fn a_read_only_walk_keeps_the_plain_error_for_a_file_component() {
        let (_root, dest, _) = dest_with_outside();
        fs::write(dest.dest().as_path().join("f"), b"x").unwrap();

        let rel = sp("f/x");
        let opened = walker(false).open_parent(&dest, rel.as_path());
        let vetted = walker(false).vet_dir(&dest, Path::new("f/x"), Path::new("f/x"));

        assert_matches!(opened, Err(ArchiveError::Io(e)) if e.kind() == std::io::ErrorKind::NotADirectory);
        assert_matches!(vetted, Err(ArchiveError::Io(e)) if e.kind() == std::io::ErrorKind::NotADirectory);
    }

    #[test]
    fn refuses_non_relative_paths() {
        let (_root, dest, _) = dest_with_outside();
        for bad in ["../x", "/abs", "a/../../x"] {
            let err = walker(false).ensure_dir(&dest, &sp(bad)).unwrap_err();
            assert_matches!(err, ArchiveError::PathTraversal { .. }, "{bad}: {err}");
        }
    }

    #[test]
    fn a_swap_after_a_successful_walk_is_caught_by_the_next_one() {
        let (_root, dest, outside) = dest_with_outside();
        let walker = walker(false);
        walker.ensure_dir(&dest, &sp("d")).unwrap();

        fs::remove_dir(dest.dest().as_path().join("d")).unwrap();
        symlink(&outside, dest.dest().as_path().join("d")).unwrap();

        assert!(walker.ensure_parent(&dest, &sp("d/f")).is_err());
    }

    #[test]
    fn a_swap_after_a_walk_does_not_redirect_writes_through_the_returned_handle() {
        let (_root, dest, outside) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        let rel = sp("a/b/f");
        let (dir, leaf) = walker(false).ensure_parent(&dest, &rel).unwrap();

        fs::rename(base.join("a"), base.join("a_moved")).unwrap();
        symlink(&outside, base.join("a")).unwrap();
        dir.create_new(leaf, None).unwrap();

        assert!(base.join("a_moved/b/f").is_file());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn components_swapped_while_walking_never_write_outside() {
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;

        let (_root, dest, outside) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        let stop = AtomicBool::new(false);
        let walker = walker(false);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let moved = base.join("d_moved");
                    if fs::rename(base.join("d"), &moved).is_ok() {
                        let _ = symlink(&outside, base.join("d"));
                        let _ = fs::remove_file(base.join("d"));
                        let _ = fs::rename(&moved, base.join("d"));
                    }
                }
            });
            for i in 0..200 {
                let rel = sp(&format!("d/sub/f{i}"));
                if let Ok((dir, leaf)) = walker.ensure_parent(&dest, &rel) {
                    let _ = dir.create_new(leaf, None);
                }
            }
            stop.store(true, Ordering::Relaxed);
        });

        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}

#[cfg(all(test, windows))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod windows_tests {
    use super::*;
    use crate::formats::pinned_dir::support::junction;
    use crate::formats::pinned_dir::support::plain;
    use crate::types::DestDir;
    use crate::types::safe_path::Resolved;
    use std::assert_matches;
    use std::fs;
    use std::sync::LazyLock;
    use tempfile::TempDir;

    fn walker(allow_symlinks: bool) -> DirWalker<'static> {
        static DENY: LazyLock<SecurityConfig> =
            LazyLock::new(|| SecurityConfig::default().with_allow_symlinks(false));
        static ALLOW: LazyLock<SecurityConfig> =
            LazyLock::new(|| SecurityConfig::default().with_allow_symlinks(true));
        DirWalker::new(if allow_symlinks { &ALLOW } else { &DENY })
    }

    fn sp(path: &str) -> SafePath {
        SafePath::<Resolved>::for_test(path)
    }

    fn dest_with_outside() -> (TempDir, PinnedRoot, PathBuf) {
        let root = TempDir::new().unwrap();
        let dest = root.path().join("dest");
        let outside = root.path().join("outside");
        fs::create_dir(&dest).unwrap();
        fs::create_dir(&outside).unwrap();
        (
            root,
            PinnedRoot::open(DestDir::new(dest).unwrap()).unwrap(),
            outside.canonicalize().unwrap(),
        )
    }

    fn require_junction(link: &Path, target: &Path) -> bool {
        if junction(link, target) {
            return true;
        }
        assert!(
            std::env::var_os("EXARCH_REQUIRE_PRIVILEGED_TESTS").is_none(),
            "mklink /J failed but EXARCH_REQUIRE_PRIVILEGED_TESTS is set"
        );
        eprintln!("skipping: cannot create a junction");
        false
    }

    #[test]
    fn a_junction_inside_the_destination_is_followed() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        if !require_junction(&base.join("alias"), &base.join("real")) {
            return;
        }

        let rel = sp("alias/f.txt");
        let (dir, leaf) = walker(true).ensure_parent(&dest, &rel).unwrap();
        dir.create_new(leaf, None).unwrap();

        assert!(base.join("real").join("f.txt").is_file());
    }

    #[test]
    fn a_junction_target_spelled_in_another_case_is_followed() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        let shouted = PathBuf::from(plain(&base.join("real")).to_string_lossy().to_uppercase());
        if !require_junction(&base.join("alias"), &shouted) {
            return;
        }

        walker(true)
            .ensure_dir(&dest, &sp("alias/sub"))
            .map(drop)
            .unwrap();

        assert!(base.join("real").join("sub").is_dir());
    }

    #[test]
    fn a_junction_outside_the_destination_is_an_escape() {
        let (_root, dest, outside) = dest_with_outside();
        if !require_junction(&dest.dest().as_path().join("alias"), &outside) {
            return;
        }

        let err = walker(true)
            .ensure_parent(&dest, &sp("alias/f.txt"))
            .map(drop)
            .unwrap_err();

        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn a_junction_is_refused_when_symlinks_are_not_allowed() {
        let (_root, dest, _) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        if !require_junction(&base.join("alias"), &base.join("real")) {
            return;
        }

        let err = walker(false)
            .ensure_parent(&dest, &sp("alias/f.txt"))
            .map(drop)
            .unwrap_err();

        assert_matches!(err, ArchiveError::SecurityViolation { .. }, "{err}");
        assert!(!base.join("real").join("f.txt").exists());
    }

    #[test]
    fn a_relative_directory_symlink_is_followed_and_one_that_leaves_is_an_escape() {
        let (_root, dest, outside) = dest_with_outside();
        let base = dest.dest().as_path().to_path_buf();
        fs::create_dir(base.join("real")).unwrap();
        let made = std::os::windows::fs::symlink_dir("real", base.join("rel")).is_ok()
            && std::os::windows::fs::symlink_dir(r"..\outside", base.join("up")).is_ok();
        if !made {
            assert!(
                std::env::var_os("EXARCH_REQUIRE_PRIVILEGED_TESTS").is_none(),
                "symlink_dir failed but EXARCH_REQUIRE_PRIVILEGED_TESTS is set"
            );
            eprintln!("skipping: cannot create symlinks");
            return;
        }

        let rel = sp("rel/f.txt");
        let (dir, leaf) = walker(true).ensure_parent(&dest, &rel).unwrap();
        dir.create_new(leaf, None).unwrap();
        let err = walker(true)
            .ensure_parent(&dest, &sp("up/g.txt"))
            .map(drop)
            .unwrap_err();

        assert!(base.join("real").join("f.txt").is_file());
        assert_matches!(err, ArchiveError::SymlinkEscape { .. }, "{err}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}
