//! Directory tree walking with filtering.
//!
//! This module provides efficient directory traversal with built-in filtering
//! based on configuration options like hidden files, exclude patterns, and size
//! limits.

use crate::ArchiveError;
use crate::IoContext;
use crate::Limit;
use crate::Result;
use crate::Skip;
use crate::SkipKind;
use crate::Skips;
use crate::creation::config::CreationConfig;
use crate::creation::filters;
use crate::creation::open::LinkPolicy;
use crate::creation::open::WalkedSource;
#[cfg(unix)]
use crate::creation::open::differs;
#[cfg(unix)]
use crate::creation::open::reopen_directory;
use crate::creation::source::SourceStat;
use crate::creation::source::source_error;
use crate::creation::source::walk_error;
use crate::creation::staged::ExcludedOutput;
#[cfg(unix)]
use crate::formats::file_identity::FileIdentity;
use crate::pattern::PatternList;
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::ops::Deref;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use walkdir::cursor::Cursor;
use walkdir::cursor::CursorEntry;
use walkdir::cursor::Dir;

/// Walks a directory tree with filtering based on `CreationConfig`.
///
/// This walker handles:
/// - Hidden file filtering
/// - Pattern-based exclusion
/// - Symlink handling (follow or store as-is)
/// - Size limit enforcement
/// - Archive path computation
pub(crate) struct FilteredWalker<'a> {
    root: &'a Path,
    root_stat: SourceStat,
    config: &'a CreationConfig,
    excluded: &'a ExcludedOutput,
    exclude_patterns: PatternList,
}

static NOTHING_EXCLUDED: ExcludedOutput = ExcludedOutput::none();

/// The descriptors the walk holds for directories before it closes the oldest
/// one; a walk that follows links spends two per level.
#[cfg(unix)]
const MAX_OPEN_DIRECTORIES: usize = 64;

impl<'a> FilteredWalker<'a> {
    /// Creates a new filtered walker for the given root directory, which the
    /// caller stat'ed as `root_stat` (following a link when the walk does).
    #[must_use]
    pub(crate) fn new(root: &'a Path, root_stat: SourceStat, config: &'a CreationConfig) -> Self {
        Self {
            root,
            root_stat,
            config,
            excluded: &NOTHING_EXCLUDED,
            exclude_patterns: filters::exclude_list(config),
        }
    }

    /// Leaves out the staged output file and its target before any filter
    /// rule sees them, so they are neither archived nor counted as skipped.
    #[must_use]
    pub(crate) const fn excluding(mut self, excluded: &'a ExcludedOutput) -> Self {
        self.excluded = excluded;
        self
    }

    /// Returns an iterator over filtered directory entries.
    ///
    /// The iterator:
    /// - Skips entries based on configuration (hidden files, patterns, size)
    /// - Never enters a hidden directory below the root unless hidden entries
    ///   are included: it is reported once as a skipped entry, so nothing
    ///   inside it (even a visible name) reaches the archive
    /// - Handles symlinks according to `follow_symlinks` setting
    /// - Computes archive paths using `strip_prefix` if configured
    /// - Returns errors for inaccessible files/directories
    ///
    /// # Errors
    ///
    /// Entries may error if:
    /// - File metadata cannot be read
    /// - Path is not valid UTF-8 (platform-specific)
    /// - Symlink target cannot be read
    pub(crate) fn walk(&self) -> impl Iterator<Item = Result<WalkItem>> + '_ {
        let builder = Cursor::builder()
            .follow_links(self.config.follow_symlinks)
            .follow_root_links(self.config.follow_symlinks)
            .sort_by_file_name();
        // Only Unix processes have a descriptor limit a deep tree can reach.
        #[cfg(unix)]
        let builder = builder.max_open(MAX_OPEN_DIRECTORIES);
        let mut cursor = builder.build(self.root);
        let mut binding = DirBinding::default();

        std::iter::from_fn(move || {
            loop {
                let step = match cursor.next()? {
                    Ok(entry) => self.step(&entry, &mut binding),
                    Err(e) => {
                        binding.forget();
                        Step::Yield(Err(walk_error(e, self.root)))
                    }
                };
                match step {
                    Step::Yield(item) => return Some(item),
                    Step::Prune(skip) => {
                        cursor.skip_current_dir();
                        return Some(Ok(WalkItem::Skipped(skip)));
                    }
                    Step::Continue => {}
                }
            }
        })
    }

    /// Judges one walked entry: binds it to the directory it was recorded
    /// under, leaves a hidden directory out whole, and applies the filters.
    fn step(&self, entry: &CursorEntry<'_>, binding: &mut DirBinding) -> Step {
        if let Err(e) = binding.check(entry) {
            return Step::Yield(Err(e));
        }
        let dent = entry.dir_entry();
        // The caller saw a directory; a leaf here would leave an empty archive.
        if dent.depth() == 0 && !dent.file_type().is_dir() {
            return Step::Yield(Err(ArchiveError::SourceChanged {
                path: self.root.to_path_buf(),
            }));
        }
        if self.is_hidden_directory(dent) {
            let shown = dent.path().trim_prefix(self.root);
            return Step::Prune(Skip::new(SkipKind::Hidden, shown));
        }
        match self.visit(entry, binding) {
            Ok(Some(item)) => Step::Yield(Ok(item)),
            Ok(None) => Step::Continue,
            Err(e) => Step::Yield(Err(e)),
        }
    }

    /// Whether `entry` is a hidden directory below the walk root that is to be
    /// left out whole. The root itself is named by the caller, so it is walked.
    fn is_hidden_directory(&self, entry: &walkdir::cursor::DirEntry<'_>) -> bool {
        !self.config.include_hidden
            && entry.depth() > 0
            && entry.file_type().is_dir()
            && filters::is_hidden(entry.path())
    }

    /// Applies the filter rules to one walked entry.
    ///
    /// Returns `Ok(None)` for the walk root, which is no entry of the archive.
    fn visit(&self, entry: &CursorEntry<'_>, binding: &mut DirBinding) -> Result<Option<WalkItem>> {
        let path = entry.dir_entry().path();
        if self.excluded.excludes(path) {
            return Ok(None);
        }
        let relative = filters::compute_archive_path(path, self.root, self.config)?;
        match ArchiveEntryName::from_relative(&relative) {
            Some(name) => {
                match filters::skip_reason(&name, self.config, &self.exclude_patterns) {
                    Some(kind) => {
                        // Left out, but still walked: the handle it is read
                        // through must be bound like any other.
                        if entry.dir_entry().file_type().is_dir() {
                            self.bind_directory(entry, binding)?;
                        }
                        Ok(Some(WalkItem::Skipped(Skip::new(kind, name.to_path_buf()))))
                    }
                    None => self.build_filtered_entry(entry, &relative, binding),
                }
            }
            // No name left: the walk root, or an entry `strip_prefix` emptied.
            None if !self.config.include_hidden && filters::is_hidden(path) => {
                // Left out, but still walked: its children must be bound to it.
                self.bind_directory(entry, binding)?;
                Ok(None)
            }
            None => self.build_filtered_entry(entry, &relative, binding),
        }
    }

    /// The stat of a walked entry: relative to the handle of its directory
    /// below the root, the caller's own for the root.
    fn stat_of(&self, entry: &CursorEntry<'_>, binding: &mut DirBinding) -> Result<SourceStat> {
        let dent = entry.dir_entry();
        if dent.depth() == 0 {
            return Ok(self.root_stat);
        }
        let links = self.link_policy();
        let parent = binding.parent_of(entry, links)?;
        SourceStat::at(parent, dent.file_name(), links).map_err(|e| source_error(dent.path(), e))
    }

    /// Stats `entry` and records it as the directory the next entries are
    /// expected in.
    fn bind_directory(&self, entry: &CursorEntry<'_>, binding: &mut DirBinding) -> Result<()> {
        let stat = self.stat_of(entry, binding)?;
        binding.expect_child_of(entry.dir_entry().depth(), &stat);
        Ok(())
    }

    const fn link_policy(&self) -> LinkPolicy {
        LinkPolicy::of(self.config.follow_symlinks)
    }

    /// Builds a `WalkItem` from a walked entry that passed the filter rules,
    /// through the same [`classify`] a named source goes through.
    ///
    /// Below the root the entry is stat'ed relative to the handle of the
    /// directory the walk is reading, so the stat is of the object the walk
    /// listed even when a directory above was renamed since.
    fn build_filtered_entry(
        &self,
        entry: &CursorEntry<'_>,
        relative: &Path,
        binding: &mut DirBinding,
    ) -> Result<Option<WalkItem>> {
        let dent = entry.dir_entry();
        let path = dent.path();
        let stat = self.stat_of(entry, binding)?;
        binding.expect_child_of(dent.depth(), &stat);
        #[cfg(windows)]
        let stat = current_directory_stat(path, stat)?;
        let parent = if dent.depth() == 0 {
            None
        } else {
            Some(binding.parent_of(entry, self.link_policy())?)
        };
        classify(path, relative, &stat, parent, self.config)
    }
}

/// What to do after judging one walked entry.
enum Step {
    /// Report this result.
    Yield(Result<WalkItem>),

    /// Report this skip and do not enter the directory it names.
    Prune(Skip),

    /// Nothing to report; take the next entry.
    Continue,
}

/// The walk has no handle where one is required: at the first entry of a
/// directory, or anywhere on a platform that never closes one early.
fn lost_handle(path: &Path) -> ArchiveError {
    source_error(
        path,
        std::io::Error::other("the directory handle of the walk was closed"),
    )
}

/// Binds the stat taken of a directory to the handle the walk reads it
/// through, and supplies that handle for the entries inside.
///
/// A directory is stat'ed before it is opened, so a directory swapped for
/// another one in between would carry the stat of the first. The first entry
/// found inside it names its parent handle, whose identity must be the one
/// recorded. That identity is kept per depth, because a deep walk closes its
/// oldest handles and the directory is then reopened by path.
#[cfg(unix)]
#[derive(Default)]
struct DirBinding {
    awaiting: Option<(usize, FileIdentity)>,
    /// The identity of the directory being read at each depth, root first.
    read: Vec<FileIdentity>,
    /// The one directory currently reopened, with its depth.
    reopened: Option<(usize, Dir)>,
}

#[cfg(unix)]
impl DirBinding {
    /// Records the directory at `depth` that was just stat'ed; the next entry
    /// one level below it is its first child.
    fn expect_child_of(&mut self, depth: usize, stat: &SourceStat) {
        self.awaiting = stat.is_dir().then(|| (depth, stat.identity()));
    }

    /// Drops the pending directory, when the walk failed before its child.
    fn forget(&mut self) {
        self.awaiting = None;
    }

    /// Takes note of `entry`: the directories the walk has left are forgotten,
    /// and the first entry of a directory records the handle it was found
    /// through.
    ///
    /// # Errors
    ///
    /// [`ArchiveError::SourceChanged`] when that handle is another directory
    /// than the one stat'ed; a source error when it cannot be inspected.
    fn check(&mut self, entry: &CursorEntry<'_>) -> Result<()> {
        let dent = entry.dir_entry();
        let awaiting = self.awaiting.take();
        let depth = dent.depth();
        self.read.truncate(depth);
        if self.reopened.as_ref().is_some_and(|(at, _)| *at >= depth) {
            self.reopened = None;
        }
        let Some(holder) = depth.checked_sub(1) else {
            return Ok(());
        };
        if self.read.len() != holder {
            return Ok(());
        }
        let directory = dent.path().parent().unwrap_or_else(|| dent.path());
        let parent = entry.parent().ok_or_else(|| lost_handle(directory))?;
        let observed = SourceStat::of_dir(parent)
            .map_err(|e| source_error(directory, e))?
            .identity();
        if awaiting
            .is_some_and(|(at, recorded)| at == holder && !handle_is_recorded(recorded, observed))
        {
            return Err(ArchiveError::SourceChanged {
                path: directory.to_path_buf(),
            });
        }
        self.read.push(observed);
        Ok(())
    }

    /// The handle of the directory that holds `entry`, which is below the
    /// root: the walk's own, or one reopened by path once the walk closed it.
    ///
    /// The root is reopened through a link, since a caller may name it by one
    /// (`link/`); the identity check covers it like any other.
    ///
    /// # Errors
    ///
    /// The errors of [`reopen_directory`].
    fn parent_of<'a>(
        &'a mut self,
        entry: &'a CursorEntry<'_>,
        links: LinkPolicy,
    ) -> Result<&'a Dir> {
        if let Some(parent) = entry.parent() {
            return Ok(parent);
        }
        let dent = entry.dir_entry();
        let depth = dent.depth().saturating_sub(1);
        let reopened = match self.reopened.take() {
            Some(cached) if cached.0 == depth => cached,
            _ => {
                let directory = dent.path().parent().unwrap_or_else(|| dent.path());
                let recorded = self
                    .read
                    .get(depth)
                    .copied()
                    .unwrap_or(FileIdentity::Unknown);
                let links = if depth == 0 {
                    LinkPolicy::Follow
                } else {
                    links
                };
                (depth, reopen_directory(directory, recorded, links)?)
            }
        };
        Ok(&self.reopened.insert(reopened).1)
    }
}

/// Whether the directory handle with identity `observed` is the directory
/// recorded as `recorded`: two unknown identities pass, as for an opened
/// source, since the regular checks are all that is left then.
#[cfg(unix)]
fn handle_is_recorded(recorded: FileIdentity, observed: FileIdentity) -> bool {
    !differs(observed, recorded)
}

/// Without descriptors there is no handle to bind a directory to.
#[cfg(not(unix))]
#[derive(Default)]
struct DirBinding(());

#[cfg(not(unix))]
#[expect(
    clippy::unused_self,
    clippy::needless_pass_by_ref_mut,
    clippy::unnecessary_wraps,
    reason = "the same calls as the Unix binding, which needs the state"
)]
impl DirBinding {
    fn parent_of<'a>(
        &'a mut self,
        entry: &'a CursorEntry<'_>,
        _links: LinkPolicy,
    ) -> Result<&'a Dir> {
        entry
            .parent()
            .ok_or_else(|| lost_handle(entry.dir_entry().path()))
    }

    const fn expect_child_of(&mut self, _depth: usize, _stat: &SourceStat) {}

    const fn forget(&mut self) {}

    const fn check(&mut self, _entry: &CursorEntry<'_>) -> Result<()> {
        Ok(())
    }
}

// NTFS updates the times in a directory listing lazily, so two walks of one
// tree could disagree.
#[cfg(windows)]
fn current_directory_stat(path: &Path, listed: SourceStat) -> Result<SourceStat> {
    if !listed.is_dir() {
        return Ok(listed);
    }
    let current = SourceStat::lstat(path).map_err(|e| source_error(path, e))?;
    Ok(if current.is_dir() { current } else { listed })
}

/// The one decision creation takes about a filesystem object, whether the
/// caller named it or a walk found it.
///
/// `seen` is what the caller judged: `stat` of the target for a followed link,
/// `lstat` otherwise. `parent` is the handle of the directory the walk found
/// the entry in, through which a Unix source is identified and a link is read;
/// a named source has none and is reached by path. The rules apply in a fixed
/// order, so a flag never changes the outcome of another: the archive name
/// first (a nameless directory is dropped, a nameless file or link is refused),
/// then special files, then the size limit, then a link kept as a link, a
/// directory, or content. Every skip carries the archive name, never the source
/// path.
///
/// # Errors
///
/// [`ArchiveError::InvalidConfiguration`] when `strip_prefix` leaves a file or
/// link without a name; a source error when a link target or an identity
/// cannot be read.
fn classify(
    path: &Path,
    relative: &Path,
    seen: &SourceStat,
    parent: Option<&Dir>,
    config: &CreationConfig,
) -> Result<Option<WalkItem>> {
    let Some(archive_path) = entry_name(path, relative, seen.is_dir())? else {
        return Ok(None);
    };
    if is_special_file(seen) {
        return Ok(Some(WalkItem::Skipped(Skip::new(
            SkipKind::SpecialFile,
            archive_path.to_path_buf(),
        ))));
    }
    let entry_type = if seen.is_symlink() {
        let target = read_link(path, parent).map_err(|e| source_error(path, e))?;
        EntryType::Symlink {
            target,
            stat: Box::new(*seen),
        }
    } else if seen.is_dir() {
        EntryType::Directory {
            stat: Box::new(*seen),
        }
    } else if let Some(skip) = over_limit(config.max_file_size, seen.size(), &archive_path) {
        return Ok(Some(WalkItem::Skipped(skip)));
    } else {
        content_of(path, seen, parent, config)?
    };
    Ok(Some(WalkItem::Entry(FilteredEntry {
        path: path.to_path_buf(),
        archive_path,
        entry_type,
    })))
}

/// The skip for a regular file of `size` bytes that `limit` does not admit.
///
/// The one place the per-file size rule is written: the walk applies it to the
/// size it saw, the writers to the size of the handle they opened.
pub(crate) fn over_limit(
    limit: Limit<NonZeroU64>,
    size: u64,
    name: &ArchiveEntryName,
) -> Option<Skip> {
    (!limit.admits(size)).then(|| Skip::new(SkipKind::OverMaxFileSize, name.to_path_buf()))
}

/// What the walker decided about one walked entry.
#[derive(Debug, Clone)]
pub(crate) enum WalkItem {
    /// The entry goes into the archive.
    Entry(FilteredEntry),

    /// The entry is left out, with the reason.
    Skipped(Skip),
}

/// The entries of a creation and what was left out on the way.
#[derive(Debug, Default)]
pub(crate) struct Collected {
    /// The entries to add, in walk order.
    pub entries: Vec<FilteredEntry>,

    /// The entries the filters left out.
    pub skipped: Skips,
}

/// The entry names claimed so far and the source that claimed each.
///
/// Two entries with one name make a TAR that silently loses a file on extract
/// and a ZIP that cannot be written, so the collision is refused while
/// collecting, before anything is written.
// ASSUMPTION: two directories with one name collide as well, since ZIP cannot
// store both and TAR would carry two entries of the same name.
#[derive(Debug, Default)]
struct ClaimedNames(HashMap<PathBuf, PathBuf>);

impl ClaimedNames {
    fn claim(&mut self, entry: &FilteredEntry) -> Result<()> {
        use std::collections::hash_map::Entry;

        match self.0.entry(entry.archive_path.to_path_buf()) {
            Entry::Vacant(slot) => {
                slot.insert(entry.path.clone());
                Ok(())
            }
            Entry::Occupied(first) => Err(ArchiveError::InvalidConfiguration {
                setting: crate::ConfigSetting::SourcePaths,
                problem: crate::ConfigProblem::EntryNameCollision {
                    name: entry.archive_path.display().to_string(),
                    first: first.get().clone(),
                    second: entry.path.clone(),
                },
            }),
        }
    }
}

/// Name of an entry inside a created archive: relative, normalized and
/// non-empty.
///
/// Built only by [`ArchiveEntryName::from_relative`], so a writer never has to
/// re-check for the empty name of the walk root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchiveEntryName(PathBuf);

impl ArchiveEntryName {
    /// Returns the name for `path`, or `None` if it is empty, absolute or
    /// holds anything other than plain components (`.`, `..`, a prefix).
    #[must_use]
    pub(crate) fn from_relative(path: &Path) -> Option<Self> {
        let mut components = path.components().peekable();
        components.peek()?;
        components
            .all(|component| matches!(component, Component::Normal(_)))
            .then(|| Self(path.to_path_buf()))
    }
}

impl Deref for ArchiveEntryName {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

/// Turns a computed relative path into an archive entry name.
///
/// A directory with no name left (the walk root, or one that `strip_prefix`
/// emptied) is dropped. A file or symlink with no name left is refused, since
/// it cannot be stored under any name.
fn entry_name(path: &Path, relative: &Path, is_dir: bool) -> Result<Option<ArchiveEntryName>> {
    match (ArchiveEntryName::from_relative(relative), is_dir) {
        (Some(name), _) => Ok(Some(name)),
        (None, true) => Ok(None),
        (None, false) => Err(ArchiveError::InvalidConfiguration {
            setting: crate::ConfigSetting::StripPrefix,
            problem: crate::ConfigProblem::RemovesWholeName {
                path: path.to_path_buf(),
            },
        }),
    }
}

/// A filtered directory entry with computed archive path.
///
/// Represents a file, directory, or symlink that passed all filtering rules
/// and is ready to be added to an archive.
#[derive(Debug, Clone)]
pub(crate) struct FilteredEntry {
    /// Full filesystem path to the entry.
    pub path: PathBuf,

    /// Path to use in the archive (relative, with `strip_prefix` applied).
    pub archive_path: ArchiveEntryName,

    /// Type of entry (file, directory, or symlink).
    pub entry_type: EntryType,
}

/// Type of directory entry.
#[derive(Debug, Clone)]
pub(crate) enum EntryType {
    /// A regular file, or a link followed to one.
    Content {
        /// The filesystem object the walk saw, which the open must match.
        walked: WalkedSource,

        /// Whether the open may go through a link, fixed at walk time.
        links: LinkPolicy,
    },

    /// Directory with the stat the walk used to classify it: `stat` of
    /// the object a followed link leads to, `lstat` otherwise (boxed to keep
    /// the entry small). Directory mode, owner and mtime are written from
    /// this, never re-read by path.
    Directory {
        /// The walk's own stat of the directory.
        stat: Box<SourceStat>,
    },

    /// A link archived as a link (`follow_symlinks` off).
    Symlink {
        /// Target of the symlink.
        target: PathBuf,
        /// The walk's `lstat` of the link itself, for its modification time.
        stat: Box<SourceStat>,
    },
}

/// Collects all entries from sources into a vector for single-pass processing.
///
/// This function performs a single directory traversal and collects all
/// filtered entries into memory, avoiding the need to traverse the directory
/// tree twice (once for counting, once for processing).
///
/// # Errors
///
/// Returns an error if:
/// - Source path does not exist
/// - Directory traversal fails
/// - File metadata cannot be read
/// - Two entries map to the same archive name
pub(crate) fn collect_entries<P: AsRef<Path>>(
    sources: &[P],
    config: &CreationConfig,
    excluded: &ExcludedOutput,
) -> Result<Collected> {
    let mut collected = Collected::default();
    let mut names = ClaimedNames::default();

    for source in sources {
        let path = source.as_ref();

        // An lstat, so that a dangling link is a present source, archived as a
        // link when links are not followed.
        let stat = SourceStat::lstat(path).map_err(|e| source_error(path, e))?;
        // A followed link is judged by its target, which the walk or the later
        // open must match.
        let seen = if config.follow_symlinks && stat.is_symlink() {
            SourceStat::stat(path).map_err(|e| source_error(path, e))?
        } else {
            stat
        };

        if seen.is_dir() {
            let walker = FilteredWalker::new(path, seen, config).excluding(excluded);
            for item in walker.walk() {
                match item? {
                    WalkItem::Entry(entry) => {
                        names.claim(&entry)?;
                        collected.entries.push(entry);
                    }
                    WalkItem::Skipped(skip) => collected.skipped.record(skip)?,
                }
            }
        } else {
            let relative = if let Some(parent) = path.parent() {
                filters::compute_archive_path(path, parent, config)?
            } else {
                path.file_name()
                    .ok_or_else(|| {
                        ArchiveError::Io(std::io::Error::other(IoContext::new(
                            "cannot determine filename for source path",
                            crate::path_text(path),
                        )))
                    })?
                    .into()
            };

            if excluded.excludes(path) {
                continue;
            }
            match classify(path, &relative, &seen, None, config)? {
                Some(WalkItem::Entry(entry)) => {
                    names.claim(&entry)?;
                    collected.entries.push(entry);
                }
                Some(WalkItem::Skipped(skip)) => collected.skipped.record(skip)?,
                None => {}
            }
        }
    }

    Ok(collected)
}

/// A content entry for the object at `path` that the walk described with
/// `stat`, with the link policy of `config` resolved once.
fn content_of(
    path: &Path,
    stat: &SourceStat,
    parent: Option<&Dir>,
    config: &CreationConfig,
) -> Result<EntryType> {
    Ok(EntryType::Content {
        walked: WalkedSource::of(path, stat, parent)?,
        links: LinkPolicy::of(config.follow_symlinks),
    })
}

/// Whether `stat` describes a FIFO, socket or device, which creation
/// leaves out instead of reading.
fn is_special_file(stat: &SourceStat) -> bool {
    !stat.is_file() && !stat.is_dir() && !stat.is_symlink()
}

/// The text of the link at `path`, read relative to the handle of its
/// directory when the walk holds one.
#[cfg(unix)]
fn read_link(path: &Path, parent: Option<&Dir>) -> std::io::Result<PathBuf> {
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStringExt;

    let (Some(dir), Some(name)) = (parent, path.file_name()) else {
        return std::fs::read_link(path);
    };
    let text = rustix::fs::readlinkat(dir.as_fd(), name, Vec::new())?;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(
        text.into_bytes(),
    )))
}

#[cfg(not(unix))]
fn read_link(path: &Path, _parent: Option<&Dir>) -> std::io::Result<PathBuf> {
    std::fs::read_link(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::creation::open::open_source;
    use crate::pattern::EntryPattern;
    use std::assert_matches;
    use std::fs;
    use tempfile::TempDir;

    fn walker_of<'a>(root: &'a Path, config: &'a CreationConfig) -> FilteredWalker<'a> {
        FilteredWalker::new(root, SourceStat::stat(root).unwrap(), config)
    }

    fn walked_items(walker: &FilteredWalker<'_>) -> Vec<WalkItem> {
        walker.walk().collect::<Result<Vec<_>>>().unwrap()
    }

    fn walked_entries(walker: &FilteredWalker<'_>) -> Vec<FilteredEntry> {
        walked_items(walker)
            .into_iter()
            .filter_map(|item| match item {
                WalkItem::Entry(entry) => Some(entry),
                WalkItem::Skipped(_) => None,
            })
            .collect()
    }

    /// #1214: a directory entry carries the metadata the walk saw, so a later
    /// change of the path cannot alter what is archived.
    #[test]
    #[cfg(unix)]
    fn test_directory_entry_keeps_the_metadata_of_the_walk() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("d");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let config = CreationConfig::default();
        let collected = collect_entries(&[temp.path()], &config, &ExcludedOutput::none()).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let stat = collected
            .entries
            .iter()
            .find_map(|e| match &e.entry_type {
                EntryType::Directory { stat } => Some(stat),
                _ => None,
            })
            .unwrap();
        assert_eq!(stat.mode() & 0o777, 0o700);
    }

    /// #916: the root's own ancestors used to match the exclude patterns, so
    /// the default `*.tmp` emptied an archive whose source sat under `job.tmp`.
    #[test]
    fn test_walker_ignores_patterns_matching_the_ancestors_of_the_root() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("job.tmp").join("src");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), "a").unwrap();
        fs::write(root.join("b.rs"), "b").unwrap();

        let config = CreationConfig::default();
        let collected =
            collect_entries(&[root.as_path()], &config, &ExcludedOutput::none()).unwrap();

        assert_eq!(collected.entries.len(), 2);
        assert!(collected.skipped.is_empty());
    }

    #[test]
    fn test_walker_counts_what_the_filters_leave_out() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        fs::write(root.join("keep.txt"), "keep").unwrap();
        fs::write(root.join("skip.tmp"), "x").unwrap();
        fs::write(root.join(".secret"), "x").unwrap();
        fs::write(root.join("big.bin"), "a".repeat(1000)).unwrap();

        let config = CreationConfig::default().with_max_file_size(crate::non_zero!(100));
        let collected = collect_entries(&[root], &config, &ExcludedOutput::none()).unwrap();

        assert_eq!(collected.entries.len(), 1);
        assert_eq!(collected.skipped.count(SkipKind::Excluded), 1);
        assert_eq!(collected.skipped.count(SkipKind::Hidden), 1);
        assert_eq!(collected.skipped.count(SkipKind::OverMaxFileSize), 1);
        let mut sample: Vec<_> = collected
            .skipped
            .sample()
            .iter()
            .map(|skip| skip.path.clone())
            .collect();
        sample.sort();
        assert_eq!(
            sample,
            [".secret", "big.bin", "skip.tmp"].map(PathBuf::from)
        );
    }

    #[test]
    fn test_collect_entries_skips_a_named_file_over_max_file_size() {
        let temp = TempDir::new().unwrap();
        let big = temp.path().join("big.bin");
        let small = temp.path().join("small.txt");
        fs::write(&big, "a".repeat(1000)).unwrap();
        fs::write(&small, "tiny").unwrap();

        let config = CreationConfig::default().with_max_file_size(crate::non_zero!(100));
        let collected = collect_entries(
            &[big.as_path(), small.as_path()],
            &config,
            &ExcludedOutput::none(),
        )
        .unwrap();

        assert_eq!(collected.entries.len(), 1);
        assert_eq!(collected.skipped.count(SkipKind::OverMaxFileSize), 1);
        assert_eq!(collected.skipped.sample()[0].path, PathBuf::from("big.bin"));
    }

    #[test]
    fn test_walker_path_pattern_excludes_the_subtree_by_archive_path() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("build/out")).unwrap();
        fs::write(root.join("build/out/app"), "bin").unwrap();
        fs::write(root.join("build/keep.txt"), "k").unwrap();

        let config = CreationConfig::default()
            .with_exclude_patterns(vec![EntryPattern::try_from("build/out").unwrap()]);
        let collected = collect_entries(&[root], &config, &ExcludedOutput::none()).unwrap();

        let paths: Vec<_> = collected
            .entries
            .iter()
            .map(|e| e.archive_path.to_path_buf())
            .collect();
        // Path comparison is by component, so the host separator does not
        // matter.
        assert!(paths.contains(&PathBuf::from("build/keep.txt")));
        assert!(!paths.iter().any(|p| p.starts_with("build/out")));
        assert_eq!(collected.skipped.count(SkipKind::Excluded), 2);
    }

    #[test]
    fn test_walker_basic_directory() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        // Create test structure
        fs::write(root.join("file1.txt"), "content1").unwrap();
        fs::write(root.join("file2.rs"), "content2").unwrap();
        fs::create_dir(root.join("subdir")).unwrap();
        fs::write(root.join("subdir/file3.txt"), "content3").unwrap();

        let config = CreationConfig::default()
            .with_include_hidden(true)
            .with_exclude_patterns(vec![]);

        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        // Should find exactly: file1, file2, subdir, file3; the root is not
        // an entry.
        assert_eq!(entries.len(), 4, "expected exactly 4 entries");

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("file1.txt")));
        assert!(paths.iter().any(|p| p.contains("file2.rs")));
        assert!(paths.iter().any(|p| p.contains("subdir")));
        assert!(paths.iter().any(|p| p.contains("file3.txt")));
    }

    #[test]
    fn test_walker_skips_hidden_files() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::write(root.join("visible.txt"), "content").unwrap();
        fs::write(root.join(".hidden"), "secret").unwrap();

        let config = CreationConfig::default(); // include_hidden = false by default
        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("visible.txt")));
        assert!(!paths.iter().any(|p| p.contains(".hidden")));
    }

    #[test]
    fn test_walker_includes_hidden_when_configured() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::write(root.join("visible.txt"), "content").unwrap();
        fs::write(root.join(".hidden"), "secret").unwrap();

        let config = CreationConfig::default().with_include_hidden(true);
        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("visible.txt")));
        assert!(paths.iter().any(|p| p.contains(".hidden")));
    }

    #[test]
    fn test_walker_skips_excluded_patterns() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::write(root.join("keep.txt"), "keep").unwrap();
        fs::write(root.join("skip.tmp"), "skip").unwrap();
        fs::write(root.join("also.log"), "skip").unwrap();

        let config = CreationConfig::default().with_exclude_patterns(vec![
            EntryPattern::try_from("*.tmp").unwrap(),
            EntryPattern::try_from("*.log").unwrap(),
        ]);

        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("keep.txt")));
        assert!(!paths.iter().any(|p| p.contains("skip.tmp")));
        assert!(!paths.iter().any(|p| p.contains("also.log")));
    }

    #[cfg(unix)]
    #[test]
    fn test_walker_handles_symlinks() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::write(root.join("target.txt"), "content").unwrap();
        std::os::unix::fs::symlink(root.join("target.txt"), root.join("link.txt")).unwrap();

        // Don't follow symlinks (default)
        let config = CreationConfig::default();
        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let link_entry = entries
            .iter()
            .find(|e| e.archive_path.to_str().unwrap().contains("link.txt"));

        assert!(link_entry.is_some());
        if let Some(entry) = link_entry {
            assert_matches!(entry.entry_type, EntryType::Symlink { .. });
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_handle_of_another_directory_than_the_recorded_one_is_refused() {
        use crate::formats::file_identity::IdentityKey;

        let key = |ino| FileIdentity::Known(IdentityKey { dev: 1, ino });

        assert!(handle_is_recorded(key(7), key(7)));
        assert!(!handle_is_recorded(key(7), key(8)));
        assert!(!handle_is_recorded(key(7), FileIdentity::Unknown));
        assert!(!handle_is_recorded(FileIdentity::Unknown, key(7)));
    }

    #[cfg(unix)]
    #[test]
    fn two_unknown_directory_identities_pass_the_first_child_check() {
        assert!(handle_is_recorded(
            FileIdentity::Unknown,
            FileIdentity::Unknown
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_first_child_of_a_swapped_directory_is_refused() {
        use crate::formats::file_identity::IdentityKey;

        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("f"), "x").unwrap();
        let mut cursor = Cursor::new(temp.path());
        let root_stat = SourceStat::stat(temp.path()).unwrap();
        let mut honest = DirBinding::default();
        let mut swapped = DirBinding::default();
        honest.expect_child_of(0, &root_stat);
        swapped.awaiting = Some((0, FileIdentity::Known(IdentityKey { dev: 0, ino: 0 })));

        assert!(cursor.next().unwrap().is_ok());
        let child = cursor.next().unwrap().unwrap();

        assert!(honest.check(&child).is_ok());
        assert_matches!(
            swapped.check(&child),
            Err(ArchiveError::SourceChanged { .. })
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_hidden_named_root_is_bound_to_its_handle_like_any_directory() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join(".hidden");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("f"), "x").unwrap();
        let config = CreationConfig::default();
        let walker = walker_of(&root, &config);
        let mut cursor = Cursor::new(&root);
        let mut binding = DirBinding::default();

        let entry = cursor.next().unwrap().unwrap();
        let item = walker.visit(&entry, &mut binding).unwrap();

        assert!(item.is_none());
        assert_matches!(binding.awaiting, Some((0, FileIdentity::Known(_))));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_after_it_was_listed_is_refused_at_its_first_child() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("d")).unwrap();
        fs::write(root.join("d/real"), "x").unwrap();
        fs::create_dir(temp.path().join("other")).unwrap();
        fs::write(temp.path().join("other/fake"), "y").unwrap();
        let config = CreationConfig::default();
        let walker = walker_of(&root, &config);
        let mut walk = walker.walk();

        let listed = walk.next().unwrap().unwrap();
        assert_matches!(&listed, WalkItem::Entry(e) if e.archive_path.as_os_str() == "d");
        fs::rename(root.join("d"), temp.path().join("moved")).unwrap();
        fs::rename(temp.path().join("other"), root.join("d")).unwrap();

        assert_matches!(
            walk.next().unwrap(),
            Err(ArchiveError::SourceChanged { path }) if path == root.join("d")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_walk_binds_every_directory_it_descends_to_its_handle() {
        let temp = TempDir::new().unwrap();
        fs::create_dir_all(temp.path().join("a/b")).unwrap();
        fs::write(temp.path().join("a/b/f"), "x").unwrap();
        let config = CreationConfig::default();
        let walker = walker_of(temp.path(), &config);

        let names: Vec<_> = walked_entries(&walker)
            .iter()
            .map(|e| e.archive_path.to_path_buf())
            .collect();

        assert_eq!(
            names,
            [
                PathBuf::from("a"),
                PathBuf::from("a/b"),
                PathBuf::from("a/b/f")
            ]
        );
    }

    /// Deeper than the directories a walk keeps open, followed or not.
    #[cfg(unix)]
    const DEEP: usize = MAX_OPEN_DIRECTORIES + 8;

    /// Nests `DEEP` directories `d` below `root`, with `leaf` in the deepest.
    #[cfg(unix)]
    fn nest(root: &Path) {
        let mut deepest = root.to_path_buf();
        deepest.extend(std::iter::repeat_n("d", DEEP));
        fs::create_dir_all(&deepest).unwrap();
        fs::write(deepest.join("leaf"), "leaf").unwrap();
    }

    /// The files sorted after `d`, read once the walk is back from below.
    #[cfg(unix)]
    fn write_late_entries(dir: &Path, content: &str) {
        fs::create_dir_all(dir.join("e")).unwrap();
        fs::write(dir.join("e/inner"), content).unwrap();
        fs::write(dir.join("z"), content).unwrap();
    }

    #[cfg(unix)]
    fn walk_to_leaf(walk: &mut impl Iterator<Item = Result<WalkItem>>) {
        walk.map(Result::unwrap)
            .find(|item| matches!(item, WalkItem::Entry(e) if e.path.ends_with("leaf")))
            .unwrap();
    }

    #[cfg(unix)]
    fn changed_path(walk: &mut impl Iterator<Item = Result<WalkItem>>) -> PathBuf {
        match walk.find_map(Result::err).unwrap() {
            ArchiveError::SourceChanged { path } => path,
            other => panic!("expected a changed source, got {other}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_deeper_than_the_open_directories_is_walked_whole() {
        for follow in [false, true] {
            let temp = TempDir::new().unwrap();
            let root = temp.path();
            nest(root);
            write_late_entries(root, "root");
            write_late_entries(&root.join("d"), "below");
            std::os::unix::fs::symlink("z", root.join("d/y")).unwrap();
            let config = CreationConfig::default().with_follow_symlinks(follow);

            let entries = walked_entries(&walker_of(root, &config));

            // DEEP directories, the leaf, `e`, `e/inner` and `z` twice, the
            // link.
            assert_eq!(entries.len(), DEEP + 1 + 2 * 3 + 1, "follow: {follow}");
            let link = entries
                .iter()
                .find(|e| &*e.archive_path == Path::new("d/y"))
                .unwrap();
            if follow {
                assert_matches!(link.entry_type, EntryType::Content { .. });
            } else {
                assert_matches!(
                    &link.entry_type,
                    EntryType::Symlink { target, .. } if target == Path::new("z")
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn sibling_trees_deeper_than_the_open_directories_are_read_from_their_own() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        for (dir, content) in [("a", "from a"), ("b", "from b")] {
            nest(&root.join(dir));
            fs::write(root.join(dir).join("z"), content).unwrap();
        }
        fs::write(root.join("z"), "from the root").unwrap();
        let config = CreationConfig::default();

        let read: Vec<_> = walked_entries(&walker_of(root, &config))
            .into_iter()
            .filter(|entry| entry.path.ends_with("z"))
            .map(|entry| {
                let EntryType::Content { walked, links } = entry.entry_type else {
                    panic!("expected a file");
                };
                let (_, reader) = open_source(&entry.path, walked, links)
                    .unwrap()
                    .into_exact();
                (
                    entry.archive_path.to_path_buf(),
                    std::io::read_to_string(reader).unwrap(),
                )
            })
            .collect();

        assert_eq!(
            read,
            [
                (PathBuf::from("a/z"), "from a".to_string()),
                (PathBuf::from("b/z"), "from b".to_string()),
                (PathBuf::from("z"), "from the root".to_string()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_reopened_directory_serves_its_remaining_entries_from_its_handle() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        nest(&root);
        fs::write(root.join("d/y"), "y").unwrap();
        fs::write(root.join("d/z"), "z").unwrap();
        let config = CreationConfig::default();
        let walker = walker_of(&root, &config);
        let mut walk = walker.walk();
        walk_to_leaf(&mut walk);
        let mut next_path = || match walk.next().unwrap().unwrap() {
            WalkItem::Entry(entry) => entry.archive_path.to_path_buf(),
            WalkItem::Skipped(skip) => panic!("unexpected skip: {skip:?}"),
        };
        assert_eq!(next_path(), Path::new("d/y"));

        fs::rename(root.join("d"), temp.path().join("aside")).unwrap();

        assert_eq!(next_path(), Path::new("d/z"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_with_a_trailing_slash_is_walked_past_the_open_directories() {
        let temp = TempDir::new().unwrap();
        let real = temp.path().join("real");
        nest(&real);
        fs::write(real.join("z"), "root").unwrap();
        std::os::unix::fs::symlink("real", temp.path().join("lnk")).unwrap();
        let named = temp.path().join("lnk/");
        let config = CreationConfig::default();

        let collected = collect_entries(&[named], &config, &ExcludedOutput::none()).unwrap();

        assert_eq!(collected.entries.len(), DEEP + 2);
    }

    #[cfg(unix)]
    #[test]
    fn an_evicted_directory_replaced_before_its_last_entries_is_refused() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        nest(&root);
        write_late_entries(&root.join("d"), "real");
        let config = CreationConfig::default();
        let walker = walker_of(&root, &config);
        let mut walk = walker.walk();
        walk_to_leaf(&mut walk);

        let aside = temp.path().join("aside");
        fs::rename(root.join("d"), &aside).unwrap();
        write_late_entries(&root.join("d"), "other");
        fs::rename(aside.join("d"), root.join("d/d")).unwrap();

        assert_eq!(changed_path(&mut walk), root.join("d"));
    }

    #[cfg(unix)]
    #[test]
    fn an_evicted_directory_reached_through_a_replaced_component_is_refused() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        nest(&root);
        write_late_entries(&root.join("d/d"), "real");
        let decoy = temp.path().join("decoy");
        write_late_entries(&decoy.join("d"), "decoy");
        let config = CreationConfig::default();
        let walker = walker_of(&root, &config);
        let mut walk = walker.walk();
        walk_to_leaf(&mut walk);

        fs::rename(root.join("d"), temp.path().join("aside")).unwrap();
        std::os::unix::fs::symlink(&decoy, root.join("d")).unwrap();

        assert_eq!(changed_path(&mut walk), root.join("d/d"));
    }

    /// The walk opens a child of a closed directory by path, so the child is
    /// bound even when the filters leave it out.
    #[cfg(unix)]
    #[test]
    fn a_child_of_an_evicted_directory_opened_elsewhere_is_refused() {
        for excluded in [false, true] {
            let temp = TempDir::new().unwrap();
            let root = temp.path().join("root");
            nest(&root);
            write_late_entries(&root.join("d"), "real");
            let decoy = temp.path().join("decoy");
            write_late_entries(&decoy, "decoy");
            let patterns = if excluded {
                vec![EntryPattern::try_from("e").unwrap()]
            } else {
                vec![]
            };
            let config = CreationConfig::default().with_exclude_patterns(patterns);
            let walker = walker_of(&root, &config);
            let mut walk = walker.walk();
            walk_to_leaf(&mut walk);
            match walk.next().unwrap().unwrap() {
                WalkItem::Entry(e) => assert!(!excluded && e.path == root.join("d/e")),
                WalkItem::Skipped(_) => assert!(excluded),
            }

            fs::rename(root.join("d"), temp.path().join("aside")).unwrap();
            std::os::unix::fs::symlink(&decoy, root.join("d")).unwrap();

            assert_eq!(changed_path(&mut walk), root.join("d/e"), "{excluded}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_root_replaced_while_it_was_closed_is_refused() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        nest(&root);
        fs::write(root.join("z"), "real").unwrap();
        let config = CreationConfig::default();
        let walker = walker_of(&root, &config);
        let mut walk = walker.walk();
        walk_to_leaf(&mut walk);

        let aside = temp.path().join("aside");
        fs::rename(&root, &aside).unwrap();
        fs::create_dir(&root).unwrap();
        fs::rename(aside.join("d"), root.join("d")).unwrap();
        fs::write(root.join("z"), "other").unwrap();

        assert_eq!(changed_path(&mut walk), root);
    }

    #[cfg(unix)]
    #[test]
    fn a_root_link_retargeted_while_the_root_was_closed_is_refused() {
        let temp = TempDir::new().unwrap();
        let real = temp.path().join("real");
        nest(&real);
        fs::write(real.join("z"), "real").unwrap();
        let decoy = temp.path().join("decoy");
        fs::create_dir(&decoy).unwrap();
        fs::write(decoy.join("z"), "decoy").unwrap();
        let link = temp.path().join("lnk");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let named = temp.path().join("lnk/");
        let config = CreationConfig::default();
        let walker = walker_of(&named, &config);
        let mut walk = walker.walk();
        walk_to_leaf(&mut walk);

        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&decoy, &link).unwrap();

        assert_eq!(changed_path(&mut walk), link);
    }

    #[cfg(unix)]
    #[test]
    fn a_root_that_is_no_longer_a_directory_is_not_an_empty_walk() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let stat = SourceStat::lstat(&root).unwrap();
        fs::remove_dir(&root).unwrap();
        std::os::unix::fs::symlink(temp.path(), &root).unwrap();
        let config = CreationConfig::default();
        let walker = FilteredWalker::new(&root, stat, &config);

        assert_eq!(changed_path(&mut walker.walk()), root);
    }

    #[cfg(unix)]
    #[test]
    fn test_walker_detects_symlink_cycles() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::create_dir(root.join("dir1")).unwrap();
        fs::create_dir(root.join("dir1/dir2")).unwrap();

        // Create symlink cycle: dir1/dir2/link -> dir1
        std::os::unix::fs::symlink(root.join("dir1"), root.join("dir1/dir2/link")).unwrap();

        // Follow symlinks - walkdir handles cycle detection
        let config = CreationConfig::default().with_follow_symlinks(true);
        let walker = walker_of(root, &config);

        // Collect all entries - should get an error for the cycle
        let results: Vec<_> = walker.walk().collect();

        // Should have some successful entries before hitting the cycle
        let successes = results.iter().filter(|r| r.is_ok()).count();
        assert!(successes > 0, "should have some entries before cycle");

        // Should detect the cycle and return an error
        let has_cycle_error = results.iter().any(|r| {
            if let Err(e) = r {
                e.to_string().contains("file system loop found")
            } else {
                false
            }
        });
        assert!(has_cycle_error, "should detect symlink cycle");
    }

    #[test]
    fn test_walker_respects_max_file_size() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::write(root.join("small.txt"), "tiny").unwrap(); // 4 bytes
        fs::write(root.join("large.txt"), "a".repeat(1000)).unwrap(); // 1000 bytes

        let config = CreationConfig::default().with_max_file_size(crate::non_zero!(100));

        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("small.txt")));
        assert!(!paths.iter().any(|p| p.contains("large.txt")));
    }

    #[test]
    fn test_walker_computes_archive_paths() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::create_dir(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "code").unwrap();

        let config = CreationConfig::default();
        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let main_entry = entries
            .iter()
            .find(|e| e.archive_path.to_str().unwrap().contains("main.rs"));

        assert!(main_entry.is_some());
        if let Some(entry) = main_entry {
            assert_eq!(&*entry.archive_path, Path::new("src/main.rs"));
        }
    }

    #[test]
    fn test_walker_strip_prefix() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::create_dir(root.join("project")).unwrap();
        fs::create_dir(root.join("project/src")).unwrap();
        fs::write(root.join("project/src/main.rs"), "code").unwrap();

        let config = CreationConfig::default().with_strip_prefix(Some(PathBuf::from("project")));

        let walker = walker_of(root, &config);
        let entries = walked_entries(&walker);

        let main_entry = entries
            .iter()
            .find(|e| e.archive_path.to_str().unwrap().contains("main.rs"));

        assert!(main_entry.is_some());
        if let Some(entry) = main_entry {
            assert_eq!(&*entry.archive_path, Path::new("src/main.rs"));
        }
    }

    #[test]
    fn test_filtered_entry_symlink() {
        let entry = FilteredEntry {
            path: PathBuf::from("/tmp/link"),
            archive_path: ArchiveEntryName::from_relative(Path::new("link")).unwrap(),
            entry_type: EntryType::Symlink {
                target: PathBuf::from("target.txt"),
                stat: Box::new(SourceStat::stat(Path::new(".")).unwrap()),
            },
        };

        match &entry.entry_type {
            EntryType::Symlink { target, .. } => {
                assert_eq!(target, Path::new("target.txt"));
            }
            _ => panic!("expected symlink"),
        }
    }

    #[test]
    fn test_collect_entries_empty_sources() {
        let config = CreationConfig::default();
        let sources: Vec<&Path> = vec![];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        assert_eq!(entries.len(), 0);
    }

    fn colliding_sources() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::TempDir::new().unwrap();
        let first = temp.path().join("proj");
        let second = temp.path().join("other");
        for dir in [&first, &second] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("a.txt"), "x").unwrap();
        }
        (temp, first.join("a.txt"), second.join("a.txt"))
    }

    #[test]
    fn test_collect_entries_refuses_sources_with_the_same_entry_name() {
        let (_temp, first, second) = colliding_sources();
        let config = CreationConfig::default();

        let error = collect_entries(
            &[first.as_path(), second.as_path()],
            &config,
            &ExcludedOutput::none(),
        )
        .unwrap_err();

        assert_matches!(
            error,
            ArchiveError::InvalidConfiguration {
                setting: crate::ConfigSetting::SourcePaths,
                problem: crate::ConfigProblem::EntryNameCollision { name, first: f, second: s },
            } if name == "a.txt" && f == first && s == second
        );
    }

    #[test]
    fn test_collect_entries_refuses_colliding_files_inside_directories() {
        let (temp, _, _) = colliding_sources();
        let config = CreationConfig::default();
        let proj = temp.path().join("proj");
        let other = temp.path().join("other");

        let error = collect_entries(
            &[proj.as_path(), other.as_path()],
            &config,
            &ExcludedOutput::none(),
        );

        assert_matches!(
            error,
            Err(ArchiveError::InvalidConfiguration {
                problem: crate::ConfigProblem::EntryNameCollision { .. },
                ..
            })
        );
    }

    #[test]
    fn test_collect_entries_accepts_distinct_entry_names() {
        let (temp, first, _) = colliding_sources();
        let config = CreationConfig::default();
        let other = temp.path().join("other");
        fs::rename(other.join("a.txt"), other.join("b.txt")).unwrap();

        let collected = collect_entries(
            &[first.as_path(), other.as_path()],
            &config,
            &ExcludedOutput::none(),
        )
        .unwrap();

        assert_eq!(collected.entries.len(), 2);
    }

    #[test]
    fn test_collect_entries_nonexistent_source() {
        let config = CreationConfig::default();
        let sources = [Path::new("/nonexistent/path/that/does/not/exist")];

        let result = collect_entries(&sources, &config, &ExcludedOutput::none());

        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), ArchiveError::SourceNotFound { .. });
    }

    #[test]
    fn test_collect_entries_mixed_files_and_directories() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        // Create mixed structure
        fs::write(root.join("single_file.txt"), "standalone").unwrap();
        fs::create_dir(root.join("dir1")).unwrap();
        fs::write(root.join("dir1/file1.txt"), "content1").unwrap();
        fs::write(root.join("dir1/file2.txt"), "content2").unwrap();
        fs::create_dir(root.join("dir2")).unwrap();
        fs::write(root.join("dir2/file3.txt"), "content3").unwrap();

        let config = CreationConfig::default().with_include_hidden(true);
        let sources = [
            root.join("single_file.txt"),
            root.join("dir1"),
            root.join("dir2"),
        ];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        // single_file.txt + 2 files of dir1 + 1 file of dir2; the source
        // directories themselves are walk roots and are not entries.
        assert_eq!(entries.len(), 4);

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("single_file.txt")));
        assert!(paths.iter().any(|p| p.contains("file1.txt")));
        assert!(paths.iter().any(|p| p.contains("file2.txt")));
        assert!(paths.iter().any(|p| p.contains("file3.txt")));
    }

    #[test]
    fn test_collect_entries_large_directory_count() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        // Create a directory with known number of entries
        for i in 0..50 {
            fs::write(root.join(format!("file_{i}.txt")), format!("content {i}")).unwrap();
        }
        fs::create_dir(root.join("subdir")).unwrap();
        for i in 0..30 {
            fs::write(
                root.join(format!("subdir/file_{i}.txt")),
                format!("sub content {i}"),
            )
            .unwrap();
        }

        let config = CreationConfig::default().with_include_hidden(true);
        let sources = [root];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        // Should have: 50 files in root + 1 subdir + 1 root dir + 30 files in
        // subdir = 82
        assert!(
            entries.len() >= 80,
            "Expected at least 80 entries, got {}",
            entries.len()
        );
    }

    #[test]
    fn test_collect_entries_single_file() {
        let temp = TempDir::new().unwrap();
        let file_path = temp.path().join("test.txt");
        fs::write(&file_path, "content").unwrap();

        let config = CreationConfig::default();
        let sources = [&file_path];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        assert_eq!(entries.len(), 1);
        assert_matches!(entries[0].entry_type, EntryType::Content { .. });
        assert!(
            entries[0]
                .archive_path
                .to_str()
                .unwrap()
                .contains("test.txt")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_collect_entries_single_file_symlink_not_dereferenced() {
        let temp = TempDir::new().unwrap();
        let target_path = temp.path().join("target.txt");
        let link_path = temp.path().join("evil_link");
        fs::write(&target_path, "content").unwrap();
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();

        let config = CreationConfig::default();
        let sources = [&link_path];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        assert_eq!(entries.len(), 1);
        assert_matches!(
            &entries[0].entry_type,
            EntryType::Symlink { target, .. } if *target == target_path
        );
        assert!(
            entries[0]
                .archive_path
                .to_str()
                .unwrap()
                .contains("evil_link")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_collect_entries_dangling_symlink_source_not_rejected() {
        let temp = TempDir::new().unwrap();
        let missing_target = temp.path().join("nowhere.txt");
        let link_path = temp.path().join("dangling_link");
        std::os::unix::fs::symlink(&missing_target, &link_path).unwrap();

        let config = CreationConfig::default();
        let sources = [&link_path];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        assert_eq!(entries.len(), 1);
        assert_matches!(
            &entries[0].entry_type,
            EntryType::Symlink { target, .. } if *target == missing_target
        );
        assert!(
            entries[0]
                .archive_path
                .to_str()
                .unwrap()
                .contains("dangling_link")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_collect_entries_dir_symlink_source_classified_as_symlink() {
        let temp = TempDir::new().unwrap();
        let target_dir = temp.path().join("target_dir");
        let link_path = temp.path().join("dirlink");
        fs::create_dir(&target_dir).unwrap();
        fs::write(target_dir.join("inner.txt"), "content").unwrap();
        std::os::unix::fs::symlink(&target_dir, &link_path).unwrap();

        let config = CreationConfig::default();
        let sources = [&link_path];

        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        assert_eq!(entries.len(), 1);
        assert_matches!(
            &entries[0].entry_type,
            EntryType::Symlink { target, .. } if *target == target_dir
        );
        assert!(
            entries[0]
                .archive_path
                .to_str()
                .unwrap()
                .contains("dirlink")
        );
    }

    #[test]
    fn test_collect_entries_respects_filters() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        fs::write(root.join("keep.txt"), "keep").unwrap();
        fs::write(root.join("skip.tmp"), "skip").unwrap();
        fs::write(root.join(".hidden"), "hidden").unwrap();

        let config = CreationConfig::default()
            .with_exclude_patterns(vec![EntryPattern::try_from("*.tmp").unwrap()])
            .with_include_hidden(false);

        let sources = [root];
        let entries = collect_entries(&sources, &config, &ExcludedOutput::none())
            .unwrap()
            .entries;

        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.archive_path.to_str().unwrap())
            .collect();

        assert!(paths.iter().any(|p| p.contains("keep.txt")));
        assert!(!paths.iter().any(|p| p.contains("skip.tmp")));
        assert!(!paths.iter().any(|p| p.contains(".hidden")));
    }

    /// One object, named or walked, as the observable outcome of creation:
    /// the entries, the skips, or the refusal.
    fn outcome(sources: &[&Path], config: &CreationConfig) -> Vec<String> {
        match collect_entries(sources, config, &ExcludedOutput::none()) {
            Err(ArchiveError::InvalidConfiguration {
                setting,
                problem: crate::ConfigProblem::RemovesWholeName { .. },
            }) => vec![format!("refused:{setting:?}:removes_whole_name")],
            Err(other) => vec![format!("error:{other}")],
            Ok(collected) => {
                let entries = collected.entries.iter().map(|entry| {
                    let kind = match entry.entry_type {
                        EntryType::Content { .. } => "content",
                        EntryType::Directory { .. } => "directory",
                        EntryType::Symlink { .. } => "symlink",
                    };
                    format!("entry:{kind}:{}", entry.archive_path.display())
                });
                let skips = collected
                    .skipped
                    .sample()
                    .iter()
                    .map(|skip| format!("skip:{:?}:{}", skip.kind, skip.path.display()));
                entries.chain(skips).collect()
            }
        }
    }

    /// #1292: every rule gives the same outcome for a file named directly and
    /// for the same file found by walking its directory.
    #[test]
    #[cfg(unix)]
    fn test_named_and_walked_source_get_one_decision() {
        type Make = fn(&Path);
        let big: Make = |path| fs::write(path, vec![0u8; 4096]).unwrap();
        let small: Make = |path| fs::write(path, b"hi").unwrap();
        let fifo: Make = crate::test_utils::make_fifo;
        let link_to_big: Make = |path| {
            let target = path.parent().unwrap().parent().unwrap().join("target.bin");
            fs::write(&target, vec![0u8; 4096]).unwrap();
            std::os::unix::fs::symlink(fs::canonicalize(&target).unwrap(), path).unwrap();
        };
        let limited = || CreationConfig::default().with_max_file_size(crate::non_zero!(100));
        let stripped = |config: CreationConfig| config.with_strip_prefix(Some("f".into()));

        let cases: Vec<(&str, Make, CreationConfig)> = vec![
            ("regular", small, CreationConfig::default()),
            ("regular over the limit", big, limited()),
            ("oversize, name stripped", big, stripped(limited())),
            (
                "regular, name stripped",
                small,
                stripped(CreationConfig::default()),
            ),
            ("fifo", fifo, CreationConfig::default()),
            (
                "fifo, name stripped",
                fifo,
                stripped(CreationConfig::default()),
            ),
            ("symlink, follow off", link_to_big, limited()),
            (
                "symlink to oversize, follow on",
                link_to_big,
                limited().with_follow_symlinks(true),
            ),
        ];

        for (label, make, config) in &cases {
            let temp = TempDir::new().unwrap();
            let named_dir = temp.path().join("named");
            let walked_dir = temp.path().join("walked").join("d");
            fs::create_dir_all(&named_dir).unwrap();
            fs::create_dir_all(&walked_dir).unwrap();
            make(&named_dir.join("f"));
            make(&walked_dir.join("f"));

            let named = outcome(&[named_dir.join("f").as_path()], config);
            let walked = outcome(&[walked_dir.as_path()], config);
            assert_eq!(named, walked, "{label}");
        }
    }

    /// #1292: the run of the issue, a source named and walked under one set of
    /// flags, ends the same way and never shows a source path in a skip.
    #[test]
    fn test_oversize_file_with_stripped_name_is_decided_once() {
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("big.bin"), vec![0u8; 4096]).unwrap();
        fs::create_dir(temp.path().join("d")).unwrap();
        fs::write(temp.path().join("d").join("big.bin"), vec![0u8; 4096]).unwrap();
        let config = CreationConfig::default()
            .with_max_file_size(crate::non_zero!(100))
            .with_strip_prefix(Some("big.bin".into()));

        let named = outcome(&[temp.path().join("big.bin").as_path()], &config);
        let walked = outcome(&[temp.path().join("d").as_path()], &config);

        assert_eq!(named, ["refused:StripPrefix:removes_whole_name"]);
        assert_eq!(walked, named);
    }

    #[test]
    fn test_walked_skip_names_the_archive_path() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("d")).unwrap();
        fs::write(temp.path().join("d").join("big.bin"), vec![0u8; 4096]).unwrap();
        let config = CreationConfig::default().with_max_file_size(crate::non_zero!(100));

        let walked = outcome(&[temp.path().join("d").as_path()], &config);

        assert_eq!(walked, ["skip:OverMaxFileSize:big.bin"]);
    }
}
