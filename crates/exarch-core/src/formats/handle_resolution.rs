//! Handle-relative resolution of symlink targets.
//!
//! A [`LinkCursor`] resolves a link target the way the kernel would, one
//! component at a time, while holding the directory handle of the position it
//! has reached. Every file-system operation is relative to a handle already
//! held (`readlinkat`, `fstatat` with no-follow, `openat` with `O_NOFOLLOW`; on
//! Windows `FSCTL_GET_REPARSE_POINT` and `NtCreateFile` on the held handle),
//! so the result does not depend on later changes to path names, and no
//! absolute path is ever formed: the verdict does not depend on how long the
//! destination's own absolute path is.
//!
//! The cursor serves two callers:
//!
//! - the directory walker follows a pre-existing symlink among the parents of
//!   an entry ([`LinkCursor::at_site`]); the link must resolve to a directory,
//!   and the cursor's final handle is the directory the walk continues in;
//! - link validation resolves the target of a link about to be created
//!   ([`LinkCursor::for_target`]); the target may name things that do not exist
//!   yet, which the cursor tracks lexically from the first missing component
//!   on.
//!
//! Anything the resolution cannot prove stays inside the destination is
//! refused:
//!
//! - a `..` above the root is an escape;
//! - a `..` that leaves a missing name or a file, off the link's own parent
//!   chain, is unresolvable, unless the rest of the target climbs above the
//!   root;
//! - an absolute target is mapped only through the destination's canonical root
//!   or, on Unix, the root as the caller wrote it (`/var/x` for
//!   `/private/var/x`); any other spelling of the same place (a bind mount, a
//!   `SUBST` drive, a short name, another alias) is an escape;
//! - a path that goes further through links than [`LinkSteps`] allows is
//!   unresolvable;
//! - more than [`MAX_SYMLINK_HOPS`] links is unresolvable; a component that is
//!   missing, or a file where a directory is needed, is absent
//!   ([`Refusal::Absent`]) for the walker, and for link validation a missing
//!   component is followed lexically;
//! - a symlink among the parents of the link being validated is refused.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::OccupiedBy;
use crate::Violation;
#[cfg(any(unix, target_os = "wasi"))]
use crate::formats::common::errno_is;
use crate::formats::pinned_dir::Leaf;
use crate::formats::pinned_dir::PinnedRoot;
use crate::formats::pinned_dir::VettedDir;
use crate::formats::short_name;
use crate::formats::short_name::AliasedName;
use crate::formats::short_name::Spelling;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::LinkSteps;
use crate::security::fs_view::MAX_SYMLINK_HOPS;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::ParentBlocker;
use crate::security::fs_view::link_target_steps;
use crate::security::fs_view::name_too_long;
#[cfg(windows)]
use crate::security::fs_view::strip_prefix_folded;
use crate::security::hardlink::hardlink_target_missing;
use crate::types::DestDir;

/// The most ancestor handles a cursor keeps open at once, so a deep path
/// costs a bounded number of descriptors.
const MAX_HELD_DIRS: usize = 32;

/// Why a cursor refused to resolve a target.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The path leaves the destination, or maps through a spelling of it the
    /// cursor does not trust.
    Escape,
    /// A link loops, or the path could not be inspected; a missing component or
    /// a file where a directory is needed is [`Refusal::Absent`] instead.
    Unresolvable,
    /// Nothing exists at a component of the target, or a file stands where a
    /// directory is needed: the target is absent, not hostile.
    Absent,
    /// The directory of the link being validated runs through the symlink at
    /// `parent`, relative to the root, which `by` made.
    ParentSymlink { parent: PathBuf, by: OccupiedBy },
    /// A name past the host's limits.
    NameTooLong(io::Error),
    /// The host ran out of descriptors or memory; says nothing about the path.
    Resource(io::Error),
    /// The destination itself could not be opened; says nothing about the
    /// path.
    Unopenable(io::Error),
    /// A component is an alternate 8.3 spelling of another entry.
    ShortNameAlias(AliasedName),
}

impl Refusal {
    /// The blocker the directory walker reports for this refusal.
    pub(crate) fn into_blocker(self) -> ParentBlocker {
        match self {
            Self::Escape => ParentBlocker::Escape,
            Self::Unresolvable
            | Self::Absent
            | Self::ParentSymlink { .. }
            | Self::NameTooLong(_)
            | Self::Resource(_)
            | Self::Unopenable(_) => ParentBlocker::Symlink,
            Self::ShortNameAlias(alias) => ParentBlocker::ShortNameAlias(alias),
        }
    }

    /// The I/O error this refusal stands for when it is not a verdict on the
    /// path, or the refusal itself when it is.
    ///
    /// # Errors
    ///
    /// Returns `self` for a verdict on the path.
    pub(crate) fn into_failure(self) -> std::result::Result<ArchiveError, Self> {
        match self {
            Self::NameTooLong(error) | Self::Resource(error) | Self::Unopenable(error) => {
                Ok(ArchiveError::Io(error))
            }
            other => Err(other),
        }
    }

    /// The error validation of a link of `kind` at `link` reports.
    ///
    /// A verdict that the path leaves the destination becomes the escape error
    /// of `kind`, one that it cannot be resolved becomes
    /// [`Violation::LinkTargetUnresolvable`]; a failure
    /// that says nothing about the path stays an I/O error for both kinds, so
    /// a retry with more resources is told apart from a hostile archive.
    pub(crate) fn into_link_error(
        self,
        link: &Path,
        target: &Path,
        kind: LinkKind,
    ) -> ArchiveError {
        match self {
            Self::NameTooLong(error) | Self::Resource(error) | Self::Unopenable(error) => {
                ArchiveError::Io(error)
            }
            Self::ShortNameAlias(alias) => alias.into_violation().into(),
            Self::ParentSymlink { parent, by } => ParentBlocker::Symlink.error(link, &parent, by),
            Self::Escape => {
                let path = link.to_path_buf();
                match kind {
                    LinkKind::Symlink => ArchiveError::SymlinkEscape { path },
                    LinkKind::Hardlink => ArchiveError::HardlinkEscape { path },
                }
            }
            Self::Absent if kind == LinkKind::Hardlink => hardlink_target_missing(target),
            Self::Absent | Self::Unresolvable => Violation::LinkTargetUnresolvable(kind).into(),
        }
    }

    /// The refusal for a lookup that failed with `error`.
    pub(crate) fn of_probe(error: &io::Error) -> Self {
        #[cfg(any(windows, test))]
        if let Some(alias) = AliasedName::of_io_error(error) {
            return Self::ShortNameAlias(alias);
        }
        if is_resource_exhaustion(error) {
            Self::Resource(io::Error::new(error.kind(), error.to_string()))
        } else if error.kind() == io::ErrorKind::InvalidFilename {
            Self::NameTooLong(name_too_long())
        } else if matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) {
            Self::Absent
        } else {
            Self::Unresolvable
        }
    }
}

#[cfg(any(unix, target_os = "wasi"))]
fn is_resource_exhaustion(error: &io::Error) -> bool {
    errno_is(
        error,
        &[
            rustix::io::Errno::MFILE,
            rustix::io::Errno::NFILE,
            rustix::io::Errno::NOMEM,
        ],
    ) || error.kind() == io::ErrorKind::OutOfMemory
}

#[cfg(windows)]
fn is_resource_exhaustion(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::ERROR_COMMITMENT_LIMIT;
    use windows_sys::Win32::Foundation::ERROR_NO_SYSTEM_RESOURCES;
    use windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY;
    use windows_sys::Win32::Foundation::ERROR_OUTOFMEMORY;
    use windows_sys::Win32::Foundation::ERROR_TOO_MANY_OPEN_FILES;

    error
        .raw_os_error()
        .map(i32::cast_unsigned)
        .is_some_and(|code| {
            [
                ERROR_TOO_MANY_OPEN_FILES,
                ERROR_NOT_ENOUGH_MEMORY,
                ERROR_OUTOFMEMORY,
                ERROR_NO_SYSTEM_RESOURCES,
                ERROR_COMMITMENT_LIMIT,
            ]
            .contains(&code)
        })
        || error.kind() == io::ErrorKind::OutOfMemory
}

/// The part of the absolute `target` below the destination, or `None` when it
/// does not start at the destination.
///
/// Unix also accepts the destination as the caller wrote it. Windows compares
/// component-wise and case-insensitively, like the validator's containment
/// check; a spelling of the destination it does not recognize (a short 8.3
/// name, a `SUBST` drive, a volume GUID) does not match and is an escape.
#[cfg(unix)]
pub(crate) fn dest_relative(target: &Path, dest: &DestDir) -> Option<PathBuf> {
    target
        .strip_prefix(dest.as_path())
        .or_else(|_| target.strip_prefix(dest.written()))
        .ok()
        .map(Path::to_path_buf)
}

#[cfg(target_os = "wasi")]
pub(crate) fn dest_relative(target: &Path, dest: &DestDir) -> Option<PathBuf> {
    target
        .strip_prefix(dest.as_path())
        .ok()
        .map(Path::to_path_buf)
}

#[cfg(windows)]
pub(crate) fn dest_relative(target: &Path, dest: &DestDir) -> Option<PathBuf> {
    strip_prefix_folded(target, dest.as_path()).map(Path::to_path_buf)
}

type Resolution<T> = std::result::Result<T, Refusal>;

/// One component still to resolve below the current directory.
enum Step {
    Parent,
    Name(OsString),
    /// The expansion of a followed link is complete.
    LinkEnd,
}

/// What a cursor accepts for components that do not exist.
enum Existence {
    /// Every component must exist and the result must be a directory.
    Required,
    /// Missing components are tracked lexically; `start` is the link's
    /// directory, relative to the root, which a `..` may always leave.
    LexicalTail { start: PathBuf },
}

/// A handle-holding resolver for symlink targets.
///
/// The handles of the nearest directories entered are kept in a window of at
/// most [`MAX_HELD_DIRS`], so a `..` costs one pop and the number of open
/// descriptors does not grow with the depth of the path. A `..` that leaves
/// the window only moves the position; the ancestors are re-opened from the
/// root, keeping the last window, only when a later component needs a handle,
/// so a run of `..` that ends at the root opens nothing.
pub(crate) struct LinkCursor<'r, 's> {
    root: &'r PinnedRoot,
    /// What the path being resolved has spent on link targets.
    steps: &'s LinkSteps,
    /// The handle of `position`, or `None` until it is re-opened.
    dir: Option<VettedDir>,
    /// Handles of the ancestors of `position`, nearest last.
    parents: VecDeque<VettedDir>,
    held_cap: usize,
    peak_held: usize,
    /// The symlink-free, existing part of the position, relative to the root.
    position: PathBuf,
    /// Names below the deepest existing directory, never looked up.
    tail: Vec<OsString>,
    hops: usize,
    active_links: usize,
    pending: VecDeque<Step>,
    existence: Existence,
    /// Set when a `..` left a name that is neither a directory nor on the
    /// link's own parent chain. From then on nothing is looked up, only the
    /// depth is followed, to tell an escape from an unresolvable target.
    lost: bool,
}

impl<'r, 's> LinkCursor<'r, 's> {
    /// Starts at the symlink `leaf` inside `parent`, which sits at `here`
    /// below the root, and resolves it to the directory it names.
    ///
    /// # Errors
    ///
    /// Returns a [`Refusal`] when the link is absent, loops, does not name a
    /// directory or leaves the destination.
    pub(crate) fn at_site(
        root: &'r PinnedRoot,
        parent: &VettedDir,
        here: &Path,
        leaf: Leaf<'_>,
        steps: &'s LinkSteps,
    ) -> Resolution<(PathBuf, VettedDir)> {
        Self::at_site_capped(root, parent, here, leaf, steps, MAX_HELD_DIRS)
            .map(|(position, dir, _)| (position, dir))
    }

    /// [`Self::at_site`] holding at most `held_cap` ancestor handles; also
    /// returns the most handles held at once.
    fn at_site_capped(
        root: &'r PinnedRoot,
        parent: &VettedDir,
        here: &Path,
        leaf: Leaf<'_>,
        steps: &'s LinkSteps,
        held_cap: usize,
    ) -> Resolution<(PathBuf, VettedDir, usize)> {
        let mut cursor = Self::new(
            (root, steps),
            parent.reopen().map_err(|e| Refusal::of_probe(&e))?,
            here.to_path_buf(),
            Existence::Required,
            held_cap,
        );
        cursor.follow_link(leaf)?;
        cursor.run()?;
        cursor.dir()?;
        let dir = cursor.dir.ok_or(Refusal::Unresolvable)?;
        Ok((cursor.position, dir, cursor.peak_held))
    }

    fn new(
        (root, steps): (&'r PinnedRoot, &'s LinkSteps),
        dir: VettedDir,
        position: PathBuf,
        existence: Existence,
        held_cap: usize,
    ) -> Self {
        Self {
            root,
            steps,
            dir: Some(dir),
            parents: VecDeque::new(),
            held_cap,
            peak_held: 1,
            position,
            tail: Vec::new(),
            hops: 0,
            active_links: 0,
            pending: VecDeque::new(),
            existence,
            lost: false,
        }
    }

    /// Resolves `target`, the target of a link at `link`, where `base` says
    /// what the target is relative to. The parents of `link` are vetted on the
    /// way for [`LinkBase::LinkDirectory`]: an existing symlink there is
    /// refused, not followed, and the first missing one starts the lexical
    /// tail. Returns the resolved position relative to the root.
    ///
    /// # Errors
    ///
    /// Returns a [`Refusal`] when the target leaves the destination, runs
    /// through a link that loops or crosses a file, or names something the
    /// host cannot look up.
    pub(crate) fn for_target(
        root: &'r PinnedRoot,
        link: &Path,
        base: LinkBase,
        target: &Path,
    ) -> Resolution<PathBuf> {
        let steps = LinkSteps::default();
        LinkCursor::for_target_capped((root, &steps), link, base, target, MAX_HELD_DIRS)
            .map(|(resolved, _)| resolved)
    }

    /// [`Self::for_target`] holding at most `held_cap` ancestor handles; also
    /// returns the most handles held at once.
    fn for_target_capped(
        (root, steps): (&'r PinnedRoot, &'s LinkSteps),
        link: &Path,
        base: LinkBase,
        target: &Path,
        held_cap: usize,
    ) -> Resolution<(PathBuf, usize)> {
        let start = match base {
            LinkBase::LinkDirectory => link.parent().unwrap_or_else(|| Path::new("")),
            LinkBase::Destination => Path::new(""),
        };
        let mut cursor = Self::new(
            (root, steps),
            root.dir().reopen().map_err(|e| Refusal::of_probe(&e))?,
            PathBuf::new(),
            Existence::LexicalTail {
                start: start.to_path_buf(),
            },
            held_cap,
        );
        cursor.enter_start(start)?;
        cursor.queue(target)?;
        cursor.run()?;
        if cursor.lost {
            return Err(Refusal::Unresolvable);
        }
        Ok((cursor.lexical_position(), cursor.peak_held))
    }

    fn lexical_position(&self) -> PathBuf {
        self.tail
            .iter()
            .fold(self.position.clone(), |path, name| path.join(name))
    }

    /// Walks the directory the link sits in, refusing a symlink on the way.
    fn enter_start(&mut self, start: &Path) -> Resolution<()> {
        for component in start.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            if !self.tail.is_empty() {
                self.tail.push(name.to_os_string());
                continue;
            }
            let leaf = Self::leaf(name)?;
            if let Ok(next) = self.dir()?.open_dir(leaf) {
                self.push_dir(name, next)?;
                continue;
            }
            match self.probe(leaf)? {
                Some(Occupant::Directory) => self.descend(name, leaf)?,
                Some(Occupant::Symlink) => {
                    let rel = self.position.join(name);
                    let root = self.root;
                    let by = if root.created().created_here(self.dir()?, leaf, &rel) {
                        OccupiedBy::Archive
                    } else {
                        OccupiedBy::Existing
                    };
                    return Err(Refusal::ParentSymlink { parent: rel, by });
                }
                Some(Occupant::File) | None => self.tail.push(name.to_os_string()),
            }
        }
        Ok(())
    }

    /// The handle of the current position, re-opened from the root when a
    /// `..` has moved past the handles in the window. Only the nearest
    /// ancestors are kept; the others are closed as the walk passes them.
    fn dir(&mut self) -> Resolution<&VettedDir> {
        if self.dir.is_none() {
            let mut dir = self
                .root
                .dir()
                .reopen()
                .map_err(|e| Refusal::of_probe(&e))?;
            self.parents.clear();
            let position = self.position.clone();
            for component in position.components() {
                let leaf = Leaf::from_component(component).ok_or(Refusal::Unresolvable)?;
                let next = dir.open_dir(leaf).map_err(|e| Refusal::of_probe(&e))?;
                let ancestor = std::mem::replace(&mut dir, next);
                self.keep_ancestor(ancestor);
            }
            self.dir = Some(dir);
            self.note_held();
        }
        self.dir.as_ref().ok_or(Refusal::Unresolvable)
    }

    fn probe(&mut self, leaf: Leaf<'_>) -> Resolution<Option<Occupant>> {
        self.dir()?.probe(leaf).map_err(|e| Refusal::of_probe(&e))
    }

    fn leaf(name: &std::ffi::OsStr) -> Resolution<Leaf<'_>> {
        Leaf::from_component(Component::Normal(name)).ok_or(Refusal::Unresolvable)
    }

    fn descend(&mut self, name: &std::ffi::OsStr, leaf: Leaf<'_>) -> Resolution<()> {
        let next = self
            .dir()?
            .open_dir(leaf)
            .map_err(|e| Refusal::of_probe(&e))?;
        self.push_dir(name, next)
    }

    /// Refuses `name`, an existing entry of the current directory, when it
    /// is spelled as an alternate name: the cursor cannot say where it lands.
    fn vet_name(&mut self, name: &std::ffi::OsStr) -> Resolution<()> {
        let leaf = Self::leaf(name)?;
        let rel = self.position.join(name);
        let root = self.root;
        let spelling = short_name::spelling(root, self.dir()?, &rel, leaf)
            .map_err(|e| Refusal::of_probe(&e))?;
        match spelling {
            Spelling::AsListed => Ok(()),
            Spelling::Alternate => Err(Refusal::ShortNameAlias(AliasedName::of(name))),
        }
    }

    fn push_dir(&mut self, name: &std::ffi::OsStr, next: VettedDir) -> Resolution<()> {
        self.vet_name(name)?;
        if let Some(current) = self.dir.replace(next) {
            self.keep_ancestor(current);
        }
        self.position.push(name);
        self.note_held();
        Ok(())
    }

    /// Adds `ancestor` to the window, closing the farthest one when it is full.
    fn keep_ancestor(&mut self, ancestor: VettedDir) {
        if self.parents.len() >= self.held_cap {
            self.parents.pop_front();
        }
        self.parents.push_back(ancestor);
    }

    fn note_held(&mut self) {
        self.peak_held = self.peak_held.max(self.parents.len().saturating_add(1));
    }

    fn run(&mut self) -> Resolution<()> {
        while let Some(step) = self.pending.pop_front() {
            match step {
                Step::Parent => self.ascend()?,
                Step::Name(name) => self.enter(&name)?,
                Step::LinkEnd => {
                    self.active_links = self
                        .active_links
                        .checked_sub(1)
                        .ok_or(Refusal::Unresolvable)?;
                    if self.active_links == 0 {
                        self.hops = 0;
                    }
                }
            }
        }
        Ok(())
    }

    /// Queues the components of `path` in front of the pending ones.
    fn queue(&mut self, path: &Path) -> Resolution<()> {
        let mut steps = Vec::new();
        for component in path.components() {
            match component {
                Component::Normal(part) => steps.push(Step::Name(part.to_os_string())),
                Component::ParentDir => steps.push(Step::Parent),
                Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => return Err(Refusal::Escape),
            }
        }
        for step in steps.into_iter().rev() {
            self.pending.push_front(step);
        }
        Ok(())
    }

    /// Reads the symlink `name` in the current directory and queues its target.
    fn follow_link(&mut self, name: Leaf<'_>) -> Resolution<()> {
        self.hops = self.hops.saturating_add(1);
        if self.hops > MAX_SYMLINK_HOPS {
            return Err(Refusal::Unresolvable);
        }
        let here = self.position.join(name.as_os_str());
        let root = self.root;
        root.created()
            .follow(self.dir()?, name, &here)
            .map_err(|e| Refusal::of_probe(&e))?;
        let target = self
            .dir()?
            .read_link(name)
            .map_err(|e| Refusal::of_probe(&e))?;
        let relative = if target.is_absolute() {
            let inside = dest_relative(&target, self.root.dest()).ok_or(Refusal::Escape)?;
            self.position.clear();
            self.parents.clear();
            self.dir = None;
            inside
        } else {
            target
        };
        if !self.steps.charge(link_target_steps(&relative)) {
            return Err(Refusal::Unresolvable);
        }
        self.pending.push_front(Step::LinkEnd);
        self.active_links = self
            .active_links
            .checked_add(1)
            .ok_or(Refusal::Unresolvable)?;
        let mut steps = std::mem::take(&mut self.pending);
        self.queue(&relative)?;
        self.pending.append(&mut steps);
        Ok(())
    }

    /// Moves into `name`, following it when it is itself a symlink.
    fn enter(&mut self, name: &OsString) -> Resolution<()> {
        if self.lost || !self.tail.is_empty() {
            self.tail.push(name.clone());
            return Ok(());
        }
        let leaf = Self::leaf(name)?;
        if matches!(self.pending.front(), Some(Step::Parent)) {
            // `name/..` returns to where it started once `name` is known to be
            // a real directory, so it is neither opened nor left.
            let occupant = self.probe(leaf)?;
            if occupant == Some(Occupant::Directory) {
                self.pending.pop_front();
                return Ok(());
            }
            return self.settle(name, leaf, occupant);
        }
        // Opening first settles the common case, a real directory, in one
        // call; only a failed open is classified with a probe.
        if let Ok(next) = self.dir()?.open_dir(leaf) {
            return self.push_dir(name, next);
        }
        let occupant = self.probe(leaf)?;
        self.settle(name, leaf, occupant)
    }

    /// Continues past `name`, which is `occupant` in the current directory.
    fn settle(
        &mut self,
        name: &OsString,
        leaf: Leaf<'_>,
        occupant: Option<Occupant>,
    ) -> Resolution<()> {
        match occupant {
            Some(Occupant::Directory) => self.descend(name, leaf),
            Some(Occupant::Symlink) => {
                self.vet_name(name)?;
                self.follow_link(leaf)
            }
            Some(Occupant::File) if self.may_end_on_file() => {
                self.vet_name(name)?;
                self.tail.push(name.clone());
                Ok(())
            }
            None if self.may_be_missing() => {
                self.tail.push(name.clone());
                Ok(())
            }
            Some(Occupant::File) | None => Err(Refusal::Absent),
        }
    }

    /// Whether the cursor accepts a missing component here: only for a link
    /// target being validated, also inside a followed link that dangles.
    const fn may_be_missing(&self) -> bool {
        matches!(self.existence, Existence::LexicalTail { .. })
    }

    /// Whether a file at this component is acceptable: it must not be crossed
    /// by a followed link, which has to name an existing path.
    fn may_end_on_file(&self) -> bool {
        matches!(self.existence, Existence::LexicalTail { .. })
            && (self.active_links == 0 || matches!(self.pending.front(), Some(Step::LinkEnd)))
    }

    /// Moves to the parent directory; above the root is an escape.
    fn ascend(&mut self) -> Resolution<()> {
        if !self.tail.is_empty() {
            let Existence::LexicalTail { start } = &self.existence else {
                return Err(Refusal::Unresolvable);
            };
            if !start.starts_with(self.lexical_position()) {
                self.lost = true;
            }
            self.tail.pop();
            return Ok(());
        }
        if !self.position.pop() {
            return Err(Refusal::Escape);
        }
        self.dir = self.parents.pop_back();
        Ok(())
    }
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod tests {
    use super::*;
    use crate::inspection::overlay::Overlay;
    use crate::security::fs_view::FsView;
    use crate::security::fs_view::ModelRoot;
    use crate::security::fs_view::Node;
    use crate::security::fs_view::VirtualRoot;
    use crate::security::fs_view::VirtualTree;
    use proptest::prelude::*;
    use std::assert_matches;
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    struct Tree {
        _temp: TempDir,
        root: PinnedRoot,
        path: PathBuf,
    }

    fn fixture(dirs: &[&str], files: &[&str], links: &[(&str, &str)]) -> Tree {
        let temp = TempDir::new().unwrap();
        let path = temp.path().canonicalize().unwrap();
        for dir in dirs {
            std::fs::create_dir_all(path.join(dir)).unwrap();
        }
        for file in files {
            std::fs::write(path.join(file), b"x").unwrap();
        }
        for (name, target) in links {
            symlink(target, path.join(name)).unwrap();
        }
        let root = PinnedRoot::open_for_test(&path).unwrap();
        Tree {
            _temp: temp,
            root,
            path,
        }
    }

    fn resolve(tree: &Tree, link: &str, target: &str) -> Resolution<PathBuf> {
        LinkCursor::for_target(
            &tree.root,
            Path::new(link),
            LinkBase::LinkDirectory,
            Path::new(target),
        )
    }

    fn open(tree: &Tree, rel: &str) -> VettedDir {
        let mut dir = tree.root.dir().reopen().unwrap();
        for part in Path::new(rel).components() {
            let leaf = Leaf::from_component(part).unwrap();
            dir = dir.open_dir(leaf).unwrap();
        }
        dir
    }

    fn leaf(name: &str) -> Leaf<'_> {
        Leaf::from_component(Component::Normal(OsStr::new(name))).unwrap()
    }

    #[test]
    fn a_failed_probe_is_classified_by_what_it_says_about_the_host() {
        let kind = |kind: io::ErrorKind| Refusal::of_probe(&io::Error::from(kind));
        assert_matches!(
            kind(io::ErrorKind::InvalidFilename),
            Refusal::NameTooLong(_)
        );
        assert_matches!(kind(io::ErrorKind::NotFound), Refusal::Absent);
        assert_matches!(kind(io::ErrorKind::NotADirectory), Refusal::Absent);
        assert_matches!(kind(io::ErrorKind::PermissionDenied), Refusal::Unresolvable);
        assert_matches!(kind(io::ErrorKind::Other), Refusal::Unresolvable);
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM] {
            let refusal = Refusal::of_probe(&io::Error::from_raw_os_error(errno));
            assert_matches!(refusal, Refusal::Resource(_), "{errno}");
            assert_matches!(
                refusal.into_link_error(Path::new("l"), Path::new("t"), LinkKind::Symlink),
                ArchiveError::Io(_),
                "{errno}"
            );
        }
        assert_matches!(
            Refusal::Unresolvable.into_link_error(
                Path::new("l"),
                Path::new("t"),
                LinkKind::Symlink
            ),
            ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(LinkKind::Symlink)
            }
        );
    }

    #[test]
    fn an_absent_target_is_a_missing_hardlink_target_and_unresolvable_for_a_symlink() {
        assert_matches!(
            Refusal::Absent.into_link_error(Path::new("l"), Path::new("t"), LinkKind::Hardlink),
            ArchiveError::InvalidArchive(crate::Malformation::HardlinkTargetAbsent { target })
                if target == Path::new("t")
        );
        assert_matches!(
            Refusal::Absent.into_link_error(Path::new("l"), Path::new("t"), LinkKind::Symlink),
            ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(LinkKind::Symlink)
            }
        );
    }

    #[test]
    fn a_link_failure_is_io_for_both_kinds_and_a_verdict_is_the_kinds_escape() {
        let link = Path::new("l");
        let failures = || {
            [
                Refusal::NameTooLong(io::Error::from(io::ErrorKind::InvalidFilename)),
                Refusal::Resource(io::Error::other("no descriptors")),
                Refusal::Unopenable(io::Error::other("cannot open")),
            ]
        };
        for kind in [LinkKind::Symlink, LinkKind::Hardlink] {
            for failure in failures() {
                assert_matches!(
                    failure.into_link_error(link, Path::new("t"), kind),
                    ArchiveError::Io(_)
                );
            }
            assert_matches!(
                Refusal::ShortNameAlias(AliasedName::of(OsStr::new("LONGNA~1"))).into_link_error(
                    link,
                    Path::new("t"),
                    kind
                ),
                ArchiveError::SecurityViolation {
                    kind: Violation::ShortNameAlias { .. }
                }
            );
        }
        assert_matches!(
            Refusal::Escape.into_link_error(link, Path::new("t"), LinkKind::Hardlink),
            ArchiveError::HardlinkEscape { path } if path == link
        );
        assert_matches!(
            Refusal::Unresolvable.into_link_error(link, Path::new("t"), LinkKind::Hardlink),
            ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(LinkKind::Hardlink)
            }
        );
        assert_matches!(
            Refusal::Escape.into_link_error(link, Path::new("t"), LinkKind::Symlink),
            ArchiveError::SymlinkEscape { path } if path == link
        );
    }

    #[test]
    fn a_short_name_alias_is_a_verdict_reported_as_itself() {
        let alias = || Refusal::ShortNameAlias(AliasedName::of(OsStr::new("LONGNA~1")));

        assert_matches!(
            alias().into_link_error(Path::new("l"), Path::new("t"), LinkKind::Hardlink),
            ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. }
            }
        );
        assert_matches!(alias().into_failure(), Err(Refusal::ShortNameAlias(_)));
        assert_matches!(alias().into_blocker(), ParentBlocker::ShortNameAlias(_));
        assert_matches!(Refusal::Escape.into_blocker(), ParentBlocker::Escape);
        assert_matches!(Refusal::Unresolvable.into_blocker(), ParentBlocker::Symlink);
    }

    #[test]
    fn a_target_may_leave_the_parents_of_its_own_link() {
        let existing = fixture(&["a/b"], &[], &[]);
        assert_eq!(
            resolve(&existing, "a/b/l", "../../x").unwrap(),
            Path::new("x")
        );
        assert_matches!(
            resolve(&existing, "a/b/l", "../../../x"),
            Err(Refusal::Escape)
        );

        let missing = fixture(&[], &[], &[]);
        assert_eq!(
            resolve(&missing, "m/n/l", "../../x").unwrap(),
            Path::new("x")
        );
        assert_matches!(
            resolve(&missing, "m/n/l", "../../../x"),
            Err(Refusal::Escape)
        );
    }

    #[test]
    fn a_symlink_among_the_parents_of_the_link_is_refused_not_followed() {
        let tree = fixture(&["d"], &[], &[("s", "d")]);
        assert_matches!(
            resolve(&tree, "s/l", "x"),
            Err(Refusal::ParentSymlink { parent, by: OccupiedBy::Existing })
                if parent == Path::new("s")
        );
    }

    #[test]
    fn the_lexical_tail_follows_the_names_it_never_looked_up() {
        let tree = fixture(&[], &["f"], &[("dangling", "missing")]);
        assert_eq!(resolve(&tree, "l", "f/x").unwrap(), Path::new("f/x"));
        assert_eq!(resolve(&tree, "l", "new/x").unwrap(), Path::new("new/x"));
        assert_matches!(resolve(&tree, "l", "new/../x"), Err(Refusal::Unresolvable));
        assert_matches!(resolve(&tree, "l", "f/.."), Err(Refusal::Unresolvable));
        assert_matches!(resolve(&tree, "l", "new/../../x"), Err(Refusal::Escape));
        assert_eq!(
            resolve(&tree, "l", "dangling/x").unwrap(),
            Path::new("missing/x")
        );
        assert_matches!(
            resolve(&tree, "l", "dangling/.."),
            Err(Refusal::Unresolvable)
        );
    }

    #[test]
    fn a_name_past_the_host_limit_is_a_length_refusal() {
        let tree = fixture(&[], &[], &[]);
        let long = "a".repeat(300);
        assert_matches!(
            resolve(&tree, "l", &format!("{long}/x")),
            Err(Refusal::NameTooLong(_))
        );
    }

    #[test]
    fn a_dotdot_past_a_followed_link_reopens_the_ancestors() {
        let tree = fixture(&["p/q/r", "p/s"], &[], &[("p/q/r/l", "../../s")]);
        let parent = open(&tree, "p/q/r");

        let steps = LinkSteps::default();
        let (position, dir) =
            LinkCursor::at_site(&tree.root, &parent, Path::new("p/q/r"), leaf("l"), &steps)
                .unwrap();

        assert_eq!(position, Path::new("p/s"));
        assert_eq!(dir.probe(leaf("missing")).unwrap(), None);
    }

    #[test]
    fn the_walker_form_needs_every_component_to_exist_and_end_on_a_directory() {
        let tree = fixture(
            &["d"],
            &["f"],
            &[("to_dir", "d"), ("to_file", "f"), ("to_missing", "nope/x")],
        );
        let at = |name: &str| {
            LinkCursor::at_site(
                &tree.root,
                tree.root.dir(),
                Path::new(""),
                leaf(name),
                &LinkSteps::default(),
            )
            .map(|(position, _)| position)
        };
        assert_eq!(at("to_dir").unwrap(), Path::new("d"));
        assert_matches!(at("to_file"), Err(Refusal::Absent));
        assert_matches!(at("to_missing"), Err(Refusal::Absent));
    }

    #[test]
    fn held_handles_stay_within_the_cap_however_deep_the_path() {
        const DEPTH: usize = 100;
        let deep = vec!["d"; DEPTH].join("/");
        let tree = fixture(&[&deep], &[], &[]);
        let link = format!("{deep}/l");
        let up = format!("{}x", "../".repeat(DEPTH));

        let (capped, peak) = LinkCursor::for_target_capped(
            (&tree.root, &LinkSteps::default()),
            Path::new(&link),
            LinkBase::LinkDirectory,
            Path::new(&up),
            4,
        )
        .unwrap();
        let (uncapped, wide) = LinkCursor::for_target_capped(
            (&tree.root, &LinkSteps::default()),
            Path::new(&link),
            LinkBase::LinkDirectory,
            Path::new(&up),
            usize::MAX,
        )
        .unwrap();

        assert_eq!(capped, Path::new("x"));
        assert_eq!(capped, uncapped);
        assert!(peak <= 5, "{peak}");
        assert!(wide > DEPTH / 2, "{wide}");
    }

    #[test]
    fn the_default_window_bounds_a_path_deeper_than_the_descriptor_limit() {
        const DEPTH: usize = 300;
        let deep = vec!["d"; DEPTH].join("/");
        let tree = fixture(&[&deep], &[], &[]);

        let (resolved, peak) = LinkCursor::for_target_capped(
            (&tree.root, &LinkSteps::default()),
            Path::new(&format!("{deep}/l")),
            LinkBase::LinkDirectory,
            Path::new("x"),
            MAX_HELD_DIRS,
        )
        .unwrap();

        assert_eq!(resolved, Path::new(&format!("{deep}/x")));
        assert!(peak <= MAX_HELD_DIRS + 1, "{peak}");
    }

    #[test]
    fn reopening_from_the_root_keeps_only_the_window() {
        const DEPTH: usize = 100;
        let deep = vec!["d"; DEPTH].join("/");
        let up = "../".repeat(DEPTH - 40);
        let tree = fixture(&[&deep], &[], &[]);
        symlink(&up, tree.path.join(&deep).join("l")).unwrap();
        let parent = open(&tree, &deep);

        let steps = LinkSteps::default();
        let (position, _, peak) =
            LinkCursor::at_site_capped(&tree.root, &parent, Path::new(&deep), leaf("l"), &steps, 4)
                .unwrap();

        assert_eq!(position, Path::new(&vec!["d"; 40].join("/")));
        assert!(peak <= 5, "{peak}");
    }

    #[test]
    fn the_hop_budget_is_per_link_not_per_resolution() {
        let chain = MAX_SYMLINK_HOPS / 2 + 2;
        let mut links: Vec<(String, String)> = Vec::new();
        for index in 0..chain {
            let next = |prefix: &str, last: &str| {
                if index + 1 < chain {
                    format!("{prefix}{}", index + 1)
                } else {
                    last.to_owned()
                }
            };
            links.push((format!("a{index}"), next("a", "D1")));
            links.push((format!("D1/b{index}"), next("b", "../D2")));
        }
        let refs: Vec<(&str, &str)> = links
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();
        let tree = fixture(&["D1", "D2"], &[], &refs);

        assert_eq!(resolve(&tree, "l", "a0/b0/x").unwrap(), Path::new("D2/x"));

        let long: Vec<(String, String)> = (0..=MAX_SYMLINK_HOPS)
            .map(|index| {
                let target = if index == MAX_SYMLINK_HOPS {
                    "D1".to_owned()
                } else {
                    format!("c{}", index + 1)
                };
                (format!("c{index}"), target)
            })
            .collect();
        let refs: Vec<(&str, &str)> = long.iter().map(|(n, t)| (n.as_str(), t.as_str())).collect();
        let tree = fixture(&["D1"], &[], &refs);
        assert_matches!(resolve(&tree, "l", "c0/x"), Err(Refusal::Unresolvable));
    }

    /// A piece of a random link target: a name, `..`, `.`, `./.`, repeated
    /// `./` or a long name.
    fn part() -> impl Strategy<Value = String> {
        let short = prop::sample::select(vec!["a", "c", "x", "..", ".", "./."]);
        prop_oneof![
            8 => short.prop_map(str::to_owned),
            1 => (1usize..100).prop_map(|runs| format!("{}.", "./".repeat(runs))),
            1 => (100usize..200).prop_map(|len| "n".repeat(len)),
        ]
    }

    /// The targets of `l0` to `l4`, each naming at most one later link, so no
    /// walk loops or nears the hop limit; `true` writes it as an absolute path
    /// of the destination on disk.
    fn link_targets() -> impl Strategy<Value = Vec<(String, bool)>> {
        let link = |index: usize| {
            let later = if index + 1 < LINKS {
                prop::option::of(index + 1..LINKS).boxed()
            } else {
                Just(None).boxed()
            };
            (
                prop::collection::vec(part(), 0..3),
                later,
                prop::collection::vec(part(), 0..3),
                any::<bool>(),
                any::<bool>(),
            )
                .prop_map(|(mut head, next, tail, trailing, absolute)| {
                    head.extend(next.map(|next| format!("l{next}")));
                    head.extend(tail);
                    if head.is_empty() {
                        head.push("a".to_owned());
                    }
                    let mut target = head.join("/");
                    if trailing {
                        target.push('/');
                    }
                    (target, absolute)
                })
        };
        (0..LINKS).map(link).collect::<Vec<_>>()
    }

    const LINKS: usize = 5;

    fn probe_path() -> impl Strategy<Value = String> {
        let component = prop_oneof![part(), (0..LINKS).prop_map(|index| format!("l{index}")),];
        prop::collection::vec(component, 1..5).prop_map(|parts| parts.join("/"))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        #[test]
        fn every_walker_charges_a_path_the_same(
            links in link_targets(),
            probe in probe_path(),
        ) {
            let dirs = ["a/c", "c"];
            let tree = fixture(&dirs, &[], &[]);
            let mut model = VirtualTree::for_test(&VirtualRoot::new());
            for dir in dirs {
                model.insert(Path::new(dir), Node::Dir).unwrap();
            }
            for (index, (target, absolute)) in links.iter().enumerate() {
                let name = format!("l{index}");
                let on_disk = if *absolute {
                    tree.path.join(target)
                } else {
                    PathBuf::from(target)
                };
                symlink(&on_disk, tree.path.join(&name)).unwrap();
                // A tree holds no absolute target: it gets the part of one
                // below the destination, which is what the others charge.
                let held = if *absolute {
                    dest_relative(&on_disk, tree.root.dest()).unwrap()
                } else {
                    on_disk
                };
                model
                    .insert(Path::new(&name), Node::Symlink(held))
                    .unwrap();
            }

            let by_cursor = LinkSteps::default();
            let resolved = LinkCursor::for_target_capped(
                (&tree.root, &by_cursor),
                Path::new("probe"),
                LinkBase::Destination,
                Path::new(&probe),
                MAX_HELD_DIRS,
            );
            let dest = tree.root.dest();
            let empty = VirtualTree::for_test(&VirtualRoot::new());
            let by_overlay = LinkSteps::default();
            Overlay::new(dest, &empty, None)
                .walk_target(Path::new(&probe), &by_overlay)
                .ok();
            let root = VirtualRoot::new();
            let by_model = LinkSteps::default();
            model
                .follow_link_target(
                    &root.as_path().join(&probe),
                    root.as_path(),
                    &root,
                    &by_model,
                )
                .ok();

            let taken = [by_overlay.taken(), by_model.taken()];
            prop_assert_eq!(
                taken,
                [by_cursor.taken(); 2],
                "links {:?}, probe {}, cursor {:?}",
                links,
                probe,
                resolved.map(|(position, _)| position)
            );
        }
    }
}
