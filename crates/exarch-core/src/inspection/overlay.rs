//! The destination with the entries of a listed archive laid over it.
//!
//! A link target can need both to resolve: the archive tree alone and the
//! destination alone each lack a part of the walk, while extraction sees the
//! two together.

use std::cell::Cell;
use std::cell::RefCell;
#[cfg(any(windows, test))]
use std::collections::HashSet;
use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::path::PathBuf;

use crate::ExistingFiles;
use crate::OccupiedBy;
use crate::SecurityConfig;
use crate::formats::handle_resolution::Refusal;
use crate::formats::handle_resolution::dest_relative;
#[cfg(windows)]
use crate::formats::short_name;
use crate::inspection::manifest::ArchiveEntry;
use crate::inspection::manifest::ManifestEntryKind;
use crate::security::fs_view::AbsentName;
use crate::security::fs_view::Containment;
use crate::security::fs_view::Followed;
use crate::security::fs_view::FsView;
use crate::security::fs_view::HostFs;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::LinkSteps;
use crate::security::fs_view::Looked;
use crate::security::fs_view::MAX_SYMLINK_HOPS;
use crate::security::fs_view::Node;
use crate::security::fs_view::NodeSource;
use crate::security::fs_view::ParentBlocker;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::Step;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::WalkStart;
use crate::security::fs_view::joined;
use crate::security::fs_view::link_target_steps;
use crate::security::fs_view::unread_target_error;
use crate::security::fs_view::walk_links;
use crate::selection::LandingName;
use crate::types::DestDir;
use crate::types::safe_symlink::has_root_or_prefix;
use crate::types::safe_symlink::resolve_link_target_by_path;

/// Lookups every check may make however small its listing.
const BASE_LOOKUPS: u64 = 1 << 16;

/// Lookups a check may make for each entry on top of [`BASE_LOOKUPS`].
const LOOKUPS_PER_ENTRY: u64 = 64;

/// Lookups a check may make for each component of an entry's name and link
/// target on top of those. A walk takes about one for a component and a check
/// replays at most twice, so no listing spends them on its own names: only
/// passing through links does.
const LOOKUPS_PER_COMPONENT: u64 = 8;

/// The names one destination check may still look up through its overlays.
///
/// Once a lookup is refused the budget stays spent, and what was concluded
/// from the refused lookup cannot be trusted.
pub(crate) struct LookupBudget {
    /// `None` once spent.
    left: Cell<Option<u64>>,
    /// Paths whose parent already listed them as spelled.
    #[cfg(any(windows, test))]
    listed: RefCell<HashSet<PathBuf>>,
}

impl LookupBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            left: Cell::new(Some(limit)),
            #[cfg(any(windows, test))]
            listed: RefCell::default(),
        }
    }

    /// The budget of a check of the listing `entries`, which grows with their
    /// names and link targets. A name counts up to the depth limit, and a link
    /// target up to twice it, its names and `..` together, so that one a run
    /// refuses for its depth buys no more lookups.
    pub(crate) fn for_listing(entries: &[ArchiveEntry], config: &SecurityConfig) -> Self {
        let depth = config.max_path_depth.get();
        let capped = |path: &Path, max: usize| path.components().take(max).count();
        let target_max = depth.saturating_mul(2);
        Self::new(entries.iter().fold(BASE_LOOKUPS, |limit, entry| {
            let of_target = match &entry.kind {
                ManifestEntryKind::Symlink { target } => {
                    target.path().map_or(0, |path| capped(path, target_max))
                }
                ManifestEntryKind::Hardlink { target } if config.allowed.hardlinks.is_allowed() => {
                    target.path().map_or(0, |path| capped(path, target_max))
                }
                ManifestEntryKind::Hardlink { .. }
                | ManifestEntryKind::File { .. }
                | ManifestEntryKind::Directory => 0,
            };
            let components = capped(&entry.path, depth).saturating_add(of_target);
            let components = u64::try_from(components).unwrap_or(u64::MAX);
            limit
                .saturating_add(LOOKUPS_PER_ENTRY)
                .saturating_add(LOOKUPS_PER_COMPONENT.saturating_mul(components))
        }))
    }

    pub(crate) fn is_spent(&self) -> bool {
        self.left.get().is_none()
    }

    fn charge(&self) -> io::Result<()> {
        let left = self.left.get().and_then(|left| left.checked_sub(1));
        self.left.set(left);
        left.map(drop)
            .ok_or_else(|| io::Error::other("the lookups of the check are spent"))
    }

    /// Runs `require` for `path` unless it already passed, so that a revisited
    /// path costs one listing; a refusal is not remembered.
    #[cfg(any(windows, test))]
    fn listed_once(&self, path: &Path, require: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        if self.listed.borrow().contains(path) {
            return Ok(());
        }
        require()?;
        self.listed.borrow_mut().insert(path.to_path_buf());
        Ok(())
    }
}

/// What stands at a path of the merged view.
pub(crate) enum Held {
    Dir,
    File,
    Symlink(PathBuf),
    /// A symlink of the archive whose target the listing did not read.
    UnreadSymlink,
}

/// What the walk stands on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Dir,
    File,
    UnreadSymlink,
}

/// Where a walk of the merged view stands.
pub(crate) struct Stand {
    /// Relative to the destination, symlinks followed.
    at: PathBuf,
    standing: Standing,
}

/// Where a walk of the merged view ended.
struct Walked {
    /// Relative to the destination, symlinks followed.
    at: PathBuf,
    standing: Standing,
    /// The names below `at` that neither side holds, which only
    /// [`AbsentName::Track`] yields.
    tail: PathBuf,
    /// A `..` left a name the walk could not look up.
    lost: bool,
}

/// An [`FsView`] of the destination as extraction under `existing` leaves it
/// after the entries `archive` holds.
///
/// The destination keeps a name it holds, except under
/// [`ExistingFiles::Overwrite`] where the archive put a file or symlink there.
///
/// Every question takes the parents of its path as already resolved, as the
/// resolver of link targets asks them, so one costs a lookup of the last name
/// and not a walk from the destination.
pub(crate) struct Overlay<'a> {
    dest: &'a DestDir,
    archive: &'a VirtualTree,
    existing: Option<ExistingFiles>,
    budget: Option<&'a LookupBudget>,
    followed: Option<&'a RefCell<Option<Vec<PathBuf>>>>,
}

impl<'a> Overlay<'a> {
    pub(crate) const fn new(
        dest: &'a DestDir,
        archive: &'a VirtualTree,
        existing: Option<ExistingFiles>,
    ) -> Self {
        Self {
            dest,
            archive,
            existing,
            budget: None,
            followed: None,
        }
    }

    /// Adds the path of every symlink a walk follows to `followed`, while it
    /// holds a list.
    pub(crate) const fn recording(mut self, followed: &'a RefCell<Option<Vec<PathBuf>>>) -> Self {
        self.followed = Some(followed);
        self
    }

    /// Charges every lookup to `budget`.
    pub(crate) const fn within(mut self, budget: &'a LookupBudget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// [`require_listed_at`], remembered for as long as the budget lasts.
    #[cfg(windows)]
    fn require_listed(&self, path: &Path) -> io::Result<()> {
        self.budget.map_or_else(
            || require_listed_at(path),
            |budget| budget.listed_once(path, || require_listed_at(path)),
        )
    }

    /// What stands at `rel`, whose parents are directories of the view, and
    /// which side holds it.
    pub(crate) fn held(&self, rel: &Path) -> io::Result<Option<(Held, OccupiedBy)>> {
        if let Some(budget) = self.budget {
            budget.charge()?;
        }
        let path = self.dest.as_path().join(rel);
        let standing = match path.symlink_metadata() {
            Ok(metadata) => Some(metadata.file_type()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let delivered = self.archive.node_below_dirs(rel);
        let replaced = self.existing == Some(ExistingFiles::Overwrite)
            && delivered.is_some_and(|node| *node != Node::Dir);
        Ok(match standing {
            Some(kind) if !replaced => {
                #[cfg(windows)]
                self.require_listed(&path)?;
                let held = if kind.is_symlink() {
                    Held::Symlink(std::fs::read_link(&path)?)
                } else if kind.is_dir() {
                    Held::Dir
                } else {
                    Held::File
                };
                Some((held, OccupiedBy::Existing))
            }
            _ => delivered.map(of_archive),
        })
    }

    /// [`held`](Self::held) at a `rel` the caller knows the destination holds
    /// nothing at, so it is not asked.
    pub(crate) fn delivered(&self, rel: &Path) -> io::Result<Option<(Held, OccupiedBy)>> {
        if let Some(budget) = self.budget {
            budget.charge()?;
        }
        Ok(self.archive.node_below_dirs(rel).map(of_archive))
    }

    /// Resolves the last name of `rel` through the symlinks of both sides,
    /// with the rules of [`VirtualTree`]'s walk; `None` when it leaves the
    /// destination.
    fn walk(
        &self,
        rel: &Path,
        absent: &AbsentName<'_>,
        steps: &LinkSteps,
    ) -> io::Result<Option<Walked>> {
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let name = rel.file_name().map_or_else(|| Path::new(""), Path::new);
        self.walk_from(parent, name, absent, steps)
    }

    /// [`walk`](Self::walk) of `names` from the resolved directory `from`.
    fn walk_from(
        &self,
        from: &Path,
        names: &Path,
        absent: &AbsentName<'_>,
        steps: &LinkSteps,
    ) -> io::Result<Option<Walked>> {
        let start = WalkStart {
            at: Stand {
                at: from.to_path_buf(),
                standing: Standing::Dir,
            },
            hops: 0,
            steps,
        };
        let reached = walk_links(self, start, None, owned_steps(names), *absent, |_| {})?;
        Ok(reached.map(|reached| Walked {
            at: reached.at.at,
            standing: reached.at.standing,
            tail: reached.tail.iter().collect(),
            lost: reached.lost,
        }))
    }

    /// Walks every name of `rel` from the destination, as the other walkers do
    /// with a target.
    #[cfg(all(test, unix))]
    pub(crate) fn walk_target(&self, rel: &Path, steps: &LinkSteps) -> io::Result<()> {
        let start = Path::new("");
        let absent = AbsentName::Track { start };
        self.walk_from(start, rel, &absent, steps).map(drop)
    }

    fn containment(&self, walked: Option<Walked>) -> io::Result<Containment> {
        match walked {
            Some(walked) if walked.standing == Standing::UnreadSymlink => {
                Err(unread_target_error())
            }
            Some(walked) => Ok(Containment::Within(joined(self.dest.as_path(), &walked.at))),
            None => Ok(Containment::Escapes),
        }
    }

    /// [`FsView::canonicalize`] as part of a path that already spent `steps`.
    pub(crate) fn canonicalize_charging(
        &self,
        path: &Path,
        root: &DestDir,
        steps: &LinkSteps,
    ) -> io::Result<Containment> {
        let Ok(rel) = path.strip_prefix(root.as_path()) else {
            return HostFs.canonicalize(path, root);
        };
        self.containment(self.walk(rel, &AbsentName::Fail, steps)?)
    }

    fn standing_at(&self, path: &Path) -> Option<Standing> {
        let rel = path.strip_prefix(self.dest.as_path()).ok()?;
        self.walk(rel, &AbsentName::Fail, &LinkSteps::default())
            .ok()
            .flatten()
            .map(|walked| walked.standing)
    }
}

/// [`short_name::require_listed`] against the listing of `path`'s parent.
#[cfg(windows)]
fn require_listed_at(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;

    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(());
    };
    short_name::require_listed(name, || {
        std::fs::read_dir(parent)?
            .map(|entry| entry.map(|entry| entry.file_name().encode_wide().collect()))
            .collect()
    })
}

/// What the node the archive left holds.
fn of_archive(node: &Node) -> (Held, OccupiedBy) {
    let held = match node {
        Node::Dir => Held::Dir,
        Node::File => Held::File,
        Node::Symlink(target) => Held::Symlink(target.clone()),
        Node::OpaqueSymlink => Held::UnreadSymlink,
    };
    (held, OccupiedBy::Archive)
}

/// The components of `path`, owned, as targets read from the destination are.
fn owned_steps(path: &Path) -> std::vec::IntoIter<Step<OsString>> {
    path.components()
        .map(|component| match Step::from(component) {
            Step::Current => Step::Current,
            Step::Parent => Step::Parent,
            Step::Name(name) => Step::Name(name.to_os_string()),
            Step::Rooted => Step::Rooted,
        })
        .collect::<Vec<_>>()
        .into_iter()
}

impl<'s> NodeSource<'s> for Overlay<'_> {
    type At = Stand;
    /// The target of a symlink and the side that holds it.
    type Link = (PathBuf, OccupiedBy);
    type Name = OsString;
    type Reading = std::vec::IntoIter<Step<OsString>>;

    fn hop_limit(&self) -> usize {
        MAX_SYMLINK_HOPS
    }

    fn require_directory(&self, at: &Stand) -> io::Result<()> {
        match at.standing {
            Standing::Dir => Ok(()),
            Standing::File => Err(io::ErrorKind::NotADirectory.into()),
            Standing::UnreadSymlink => Err(unread_target_error()),
        }
    }

    fn ascend(&self, at: &mut Stand) -> bool {
        at.at.pop()
    }

    fn spelled_at(&self, at: &Stand, tail: &[OsString]) -> PathBuf {
        joined(&at.at, &tail.iter().collect::<PathBuf>())
    }

    fn look(
        &'s self,
        at: &mut Stand,
        name: &OsString,
        _: AbsentName<'_>,
    ) -> io::Result<Looked<(PathBuf, OccupiedBy)>> {
        let child = at.at.join(name);
        let Some((held, by)) = self.held(&child)? else {
            return Ok(Looked::Absent);
        };
        let standing = match held {
            Held::Dir => Standing::Dir,
            Held::File => Standing::File,
            Held::UnreadSymlink => Standing::UnreadSymlink,
            Held::Symlink(target) => {
                if let Some(followed) = self.followed
                    && let Some(followed) = followed.borrow_mut().as_mut()
                {
                    followed.push(child);
                }
                return Ok(Looked::Link((target, by)));
            }
        };
        *at = Stand {
            at: child,
            standing,
        };
        Ok(Looked::Entered)
    }

    fn read(
        &'s self,
        at: &mut Stand,
        (target, by): (PathBuf, OccupiedBy),
    ) -> Option<(std::vec::IntoIter<Step<OsString>>, usize)> {
        if !has_root_or_prefix(&target) {
            return Some((owned_steps(&target), link_target_steps(&target)));
        }
        // Only a link of the destination may name it by an absolute path.
        if by != OccupiedBy::Existing {
            return None;
        }
        let inside = dest_relative(&target, self.dest)?;
        at.at.clear();
        Some((owned_steps(&inside), link_target_steps(&inside)))
    }
}

impl FsView for Overlay<'_> {
    type Root = DestDir;

    fn path_model(&self) -> PathModel {
        PathModel::Host
    }

    fn exists(&self, path: &Path) -> bool {
        self.standing_at(path).is_some()
    }

    fn is_dir(&self, path: &Path) -> bool {
        // A `..` of a target may stand above the destination.
        let Ok(rel) = path.strip_prefix(self.dest.as_path()) else {
            return HostFs.is_dir(path);
        };
        matches!(self.held(rel), Ok(Some((Held::Dir, _))))
    }

    fn is_symlink(&self, path: &Path) -> io::Result<bool> {
        let Ok(rel) = path.strip_prefix(self.dest.as_path()) else {
            return HostFs.is_symlink(path);
        };
        let (held, _) = self
            .held(rel)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok(matches!(held, Held::Symlink(_) | Held::UnreadSymlink))
    }

    fn canonicalize(&self, path: &Path, root: &DestDir) -> io::Result<Containment> {
        self.canonicalize_charging(path, root, &LinkSteps::default())
    }

    fn follow_link_target(
        &self,
        path: &Path,
        start: &Path,
        root: &DestDir,
        steps: &LinkSteps,
    ) -> io::Result<Followed> {
        let Ok(rel) = path.strip_prefix(root.as_path()) else {
            return HostFs.follow_link_target(path, start, root, steps);
        };
        let start = start
            .strip_prefix(root.as_path())
            .unwrap_or_else(|_| Path::new(""));
        match self.walk(rel, &AbsentName::Track { start }, steps)? {
            Some(walked) if walked.lost || !walked.tail.is_empty() => {
                let reached = joined(&joined(root.as_path(), &walked.at), &walked.tail);
                Ok(if walked.lost {
                    Followed::Absent(reached)
                } else {
                    Followed::Within(reached)
                })
            }
            walked => self.containment(walked).map(Followed::from),
        }
    }

    /// Unlike the other questions, this takes the parents of `landing` as the
    /// archive spells them, and names who made the blocking entry.
    fn vet_unwritten_parents(&self, landing: &LandingName<'_>, _: &DestDir) -> crate::Result<()> {
        let rel = landing.as_path();
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        let mut at = PathBuf::new();
        let mut prefix = PathBuf::new();
        for name in parent {
            prefix.push(name);
            let child = at.join(name);
            let (held, by) = match self.held(&child) {
                Ok(Some(found)) => found,
                Ok(None) => break,
                Err(error) => match Refusal::of_probe(&error) {
                    alias @ Refusal::ShortNameAlias(_) => {
                        return Err(alias
                            .into_blocker()
                            .error(rel, &prefix, OccupiedBy::Existing));
                    }
                    // As in `first_blocking_ancestor`, a name that cannot be
                    // inspected blames no parent.
                    _ => break,
                },
            };
            let blocker = match held {
                Held::Dir => {
                    at = child;
                    continue;
                }
                Held::File => ParentBlocker::File,
                // From the destination, so the hop limit counts every link on
                // the way.
                Held::Symlink(_) | Held::UnreadSymlink => {
                    let steps = LinkSteps::default();
                    match self.walk_from(Path::new(""), &prefix, &AbsentName::Fail, &steps) {
                        Ok(Some(walked)) if walked.standing == Standing::Dir => {
                            at = walked.at;
                            continue;
                        }
                        Ok(None) => ParentBlocker::Escape,
                        Ok(Some(_)) => ParentBlocker::Symlink,
                        Err(error) => Refusal::of_probe(&error).into_blocker(),
                    }
                }
            };
            return Err(blocker.error(rel, &prefix, by));
        }
        Ok(())
    }

    fn resolve_link_target(
        &self,
        link: &Path,
        target: &Path,
        base: LinkBase,
        root: &DestDir,
    ) -> Result<PathBuf, Refusal> {
        resolve_link_target_by_path(self, link, target, base, root).map_err(|refusal| {
            match refusal {
                // The refusal names who made the symlink, which only the side
                // holding it knows.
                Refusal::ParentSymlink { parent, .. } => {
                    let by = self
                        .held(&parent)
                        .ok()
                        .flatten()
                        .map_or(OccupiedBy::Existing, |(_, by)| by);
                    Refusal::ParentSymlink { parent, by }
                }
                other => other,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::ArchiveError;
    use crate::LinkTarget;
    use crate::security::fs_view::CollisionRecording;
    use crate::security::fs_view::LandingLimits;
    use crate::security::fs_view::NodeBudget;
    use crate::security::fs_view::VirtualRoot;
    use crate::types::SafePath;

    fn tree() -> VirtualTree {
        VirtualTree::new(
            &VirtualRoot::new(),
            LandingLimits::unbounded(PathModel::Host),
            NodeBudget::unbounded(),
            CollisionRecording::Discard,
        )
    }

    /// The refusal of a left-out entry at `landing`, below `tree` laid over
    /// `dest`.
    fn unwritten(dest: &DestDir, tree: &VirtualTree, landing: &str) -> crate::Result<()> {
        let landing = SafePath::for_test(landing);
        Overlay::new(dest, tree, None).vet_unwritten_parents(&LandingName::of(&landing), dest)
    }

    #[test]
    fn a_blocked_parent_of_a_left_out_entry_names_who_made_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kept"), b"").unwrap();
        let dest = DestDir::new(dir.path().to_path_buf()).unwrap();
        let mut tree = tree();
        tree.insert(Path::new("made"), Node::File).unwrap();

        for (landing, maker) in [
            ("kept/x", OccupiedBy::Existing),
            ("made/x", OccupiedBy::Archive),
        ] {
            assert_matches!(
                unwritten(&dest, &tree, landing),
                Err(ArchiveError::DestinationOccupied { by, .. }) if by == maker,
                "{landing}"
            );
        }
        unwritten(&dest, &tree, "absent/x").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_left_out_entry_below_a_link_of_the_archive_is_judged_where_it_leads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("d").join("f"), b"").unwrap();
        let dest = DestDir::new(dir.path().to_path_buf()).unwrap();
        let mut tree = tree();
        tree.insert(Path::new("l"), Node::Symlink("d".into()))
            .unwrap();

        unwritten(&dest, &tree, "l/x").unwrap();
        assert_matches!(
            unwritten(&dest, &tree, "l/f/x"),
            Err(ArchiveError::DestinationOccupied {
                by: OccupiedBy::Existing,
                ..
            })
        );
    }

    #[test]
    fn a_spent_budget_refuses_every_later_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let dest = DestDir::new(dir.path().to_path_buf()).unwrap();
        let tree = tree();
        let budget = LookupBudget::new(1);
        let overlay = Overlay::new(&dest, &tree, None).within(&budget);

        overlay.held(Path::new("a")).unwrap();
        assert!(!budget.is_spent());
        for _ in 0..2 {
            assert!(overlay.held(Path::new("a")).is_err());
            assert!(budget.is_spent());
        }
    }

    #[test]
    fn only_components_a_run_can_walk_add_lookups() {
        let config = SecurityConfig::default().with_max_path_depth(crate::non_zero!(4));
        let hardlinks = config.clone().with_allow_hardlinks(true);
        let lookups = |config: &SecurityConfig, name: &str, kind: ManifestEntryKind| {
            let entries = [ArchiveEntry::new(name.into(), kind)];
            LookupBudget::for_listing(&entries, config).left.get()
        };
        let symlink = |target: &str| ManifestEntryKind::Symlink {
            target: LinkTarget::Recorded(target.into()),
        };
        let hardlink = |target: &str| ManifestEntryKind::Hardlink {
            target: LinkTarget::Recorded(target.into()),
        };

        let full = "t/t/t/t/../../../..";
        let over = "t/t/t/t/../../../../..";
        let at_limit = lookups(&config, "a/b/c/d", symlink(full));
        assert_eq!(lookups(&config, "a/b/c/d/e", symlink(over)), at_limit);
        assert!(lookups(&config, "a/b/c", symlink(full)) < at_limit);
        assert!(lookups(&config, "a/b/c/d", symlink("t/t/t")) < at_limit);

        assert_eq!(
            lookups(&hardlinks, "a", hardlink(over)),
            lookups(&hardlinks, "a", hardlink(full))
        );
        assert!(
            lookups(&hardlinks, "a", hardlink(full))
                > lookups(&hardlinks, "a", hardlink("t/t/t/t"))
        );
        assert_eq!(
            lookups(&config, "a", hardlink("t/t/t/t/t")),
            lookups(&config, "a", hardlink("t"))
        );
    }

    #[test]
    fn a_path_is_listed_once_and_a_refusal_is_not_remembered() {
        let budget = LookupBudget::new(0);
        let path = Path::new("d");

        budget
            .listed_once(path, || Err(io::ErrorKind::NotFound.into()))
            .unwrap_err();
        budget.listed_once(path, || Ok(())).unwrap();
        budget.listed_once(path, || panic!("listed again")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_held_path_is_remembered_as_listed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "").unwrap();
        let dest = DestDir::new(dir.path().to_path_buf()).unwrap();
        let tree = tree();
        let budget = LookupBudget::new(1);

        Overlay::new(&dest, &tree, None)
            .within(&budget)
            .held(Path::new("a"))
            .unwrap();

        assert!(budget.listed.borrow().contains(&dest.as_path().join("a")));
    }

    #[cfg(windows)]
    #[test]
    fn a_link_target_through_a_short_name_of_the_destination_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let long = dir.path().join("longnamedirectory");
        std::fs::create_dir(&long).unwrap();
        let Some(short) = crate::test_utils::short_spelling(&long) else {
            eprintln!("skipping: the volume has no 8.3 names");
            return;
        };
        let dest = DestDir::new(dir.path().to_path_buf()).unwrap();
        let tree = tree();
        let target = Path::new(short.file_name().unwrap()).join("x");

        let refusal = Overlay::new(&dest, &tree, None).resolve_link_target(
            Path::new("l"),
            &target,
            LinkBase::LinkDirectory,
            &dest,
        );

        assert_matches!(refusal, Err(Refusal::ShortNameAlias(_)));
    }
}
