//! The runs the pre-check passes although the destination, as it is before
//! them, refuses one of their entries.
//!
//! An earlier entry can change what a later path leads to. Predicting that for
//! any archive means repeating the write phase, so only two shapes are
//! admitted, each under conditions that leave the write phase nothing to
//! refuse:
//!
//! - a dangling destination symlink that a directory, an entry or one created
//!   as a parent, completes before any entry reaches it, in an archive of
//!   directories and files only;
//! - a directory entry at an archive symlink to `.`, which names the directory
//!   holding the link.
//!
//! Every other run, and every run off unix, keeps the refusal the destination
//! gives it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveEntry;
use crate::DestinationCheck;
use crate::SecurityConfig;
use crate::SkipKind;
use crate::formats::pinned_dir::PinnedRoot;
use crate::inspection::ArchiveManifest;
use crate::inspection::Disposition;
use crate::inspection::Landing;
use crate::inspection::LandingKind;
use crate::inspection::LinkTarget;
use crate::inspection::ManifestEntryKind;
use crate::security::fs_view::PathModel;
use crate::selection::folded_path;

/// Where the write phase takes the landings of an admitted run.
#[derive(Debug, Default)]
pub(super) struct Redirects {
    /// The completed destination links, each with the directory it names.
    links: HashMap<PathBuf, PathBuf>,
    /// The archive links to `.`; a directory landing there adds nothing.
    own_directory: HashSet<PathBuf>,
}

impl Redirects {
    /// Where `landing` is written, or `None` when it changes nothing.
    pub(super) fn place<'a>(&self, landing: &'a Landing<'_>) -> Option<Cow<'a, Path>> {
        let rel = landing.path().as_path();
        // Most walks redirect nothing, and then no name is looked at.
        if !self.own_directory.is_empty()
            && is_directory(landing)
            && self.own_directory.contains(rel)
        {
            return None;
        }
        if self.links.is_empty() {
            return Some(Cow::Borrowed(rel));
        }
        let through = rel.ancestors().find_map(|link| {
            let place = self.links.get(link)?;
            Some(place.join(rel.strip_prefix(link).ok()?))
        });
        Some(through.map_or(Cow::Borrowed(rel), |path| {
            // Joining an empty rest would leave a trailing separator.
            Cow::Owned(path.components().collect())
        }))
    }

    /// The redirects of the run of `manifest`, which writes `landings` into
    /// `root`, or `None` when it is not one the write phase is known to
    /// complete.
    pub(super) fn admitted(
        manifest: &ArchiveManifest,
        landings: &[Landing<'_>],
        config: &SecurityConfig,
        root: &PinnedRoot,
        check: DestinationCheck,
    ) -> Option<Self> {
        // What a dangling link leads through depends on its kind on Windows.
        if !cfg!(unix) || !config.allowed.symlinks.is_allowed() {
            return None;
        }
        let links_to_own_directory =
            manifest
                .entries()
                .iter()
                .try_fold(false, |links, entry| match &entry.kind {
                    ManifestEntryKind::Directory | ManifestEntryKind::File { .. } => Some(links),
                    ManifestEntryKind::Symlink {
                        target: LinkTarget::Recorded(target),
                    } if target == Path::new(".") => Some(true),
                    ManifestEntryKind::Symlink { .. } | ManifestEntryKind::Hardlink { .. } => None,
                })?;
        let redirects = if links_to_own_directory {
            // A skip-existing run keeps what the link would replace.
            (check == DestinationCheck::Replaceable)
                .then(|| Self::at_own_directory_links(landings, root))??
        } else {
            Self::through_completed_links(landings, root)?
        };
        (redirects.conflict_free(landings, root) && every_entry_keeps_its_name(manifest, config))
            .then_some(redirects)
    }

    fn at_own_directory_links(landings: &[Landing<'_>], root: &PinnedRoot) -> Option<Self> {
        // Folded names widen what is refused; only the exact name is the link,
        // as a case-sensitive volume tells the two apart.
        let mut folded_links = HashSet::new();
        let mut own_directory = HashSet::new();
        let mut lookup = SymlinkLookup::new(root);
        for landing in landings {
            let rel = landing.path().as_path();
            let path = folded(rel);
            let at_or_below = path.ancestors().any(|link| folded_links.contains(link));
            let is_link = matches!(
                landing.kind(),
                LandingKind::Entry(entry)
                    if matches!(entry.kind, ManifestEntryKind::Symlink { .. })
            );
            if at_or_below && !(is_directory(landing) && own_directory.contains(rel)) {
                return None;
            }
            // A destination link elsewhere could give two landings one file.
            if !is_link && !at_or_below && lookup.is_symlink(rel).ok()? {
                return None;
            }
            if is_link {
                folded_links.insert(path);
                own_directory.insert(rel.to_path_buf());
            }
        }
        Some(Self {
            links: HashMap::new(),
            own_directory,
        })
    }

    fn through_completed_links(landings: &[Landing<'_>], root: &PinnedRoot) -> Option<Self> {
        let mut links: HashMap<PathBuf, PathBuf> = HashMap::new();
        let mut directories = HashSet::new();
        let mut lookup = SymlinkLookup::new(root);
        for landing in landings {
            let rel = landing.path().as_path();
            let below =
                (!links.is_empty()).then(|| rel.ancestors().find(|path| links.contains_key(*path)));
            if let Some(link) = below.flatten() {
                // Anything but a directory would replace the link itself.
                if link == rel && !is_directory(landing) {
                    return None;
                }
            } else if lookup.is_symlink(rel).ok()? {
                let place = completed_place(root, rel)?;
                // Exact: on a case-sensitive volume another spelling makes
                // another directory.
                if !is_directory(landing) || !directories.contains(&place) {
                    return None;
                }
                links.insert(rel.to_path_buf(), place);
            }
            if is_directory(landing) {
                directories.insert(rel.to_path_buf());
            }
        }
        (!links.is_empty()).then_some(Self {
            links,
            own_directory: HashSet::new(),
        })
    }

    /// Whether no two landings it places need one path as different kinds and
    /// every path is one the host can name.
    fn conflict_free(&self, landings: &[Landing<'_>], root: &PinnedRoot) -> bool {
        let mut files = HashSet::new();
        let mut directories = HashSet::new();
        landings.iter().all(|landing| {
            let Some(place) = self.place(landing) else {
                return true;
            };
            let nameable = PathModel::Host
                .check_name_lengths(&root.dest().as_path().join(&place))
                .is_ok();
            let path = folded(&place);
            nameable
                && if is_directory(landing) {
                    let clear = !files.contains(&path);
                    directories.insert(path);
                    clear
                } else {
                    !directories.contains(&path) && files.insert(path)
                }
        })
    }
}

fn folded(path: &Path) -> PathBuf {
    folded_path(PathModel::Host, path)
}

fn is_directory(landing: &Landing<'_>) -> bool {
    match landing.kind() {
        LandingKind::ImplicitParent => true,
        LandingKind::Entry(entry) => matches!(entry.kind, ManifestEntryKind::Directory),
    }
}

/// The path `entry` is written under by its own name, as stripping leaves it.
pub(super) fn entry_name(manifest: &ArchiveManifest, entry: &ArchiveEntry) -> Option<PathBuf> {
    let name = manifest
        .selection()
        .lexical_landing(&entry.path, entry.kind.shape().node_kind())?;
    Some(
        name.components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect(),
    )
}

/// Whether extraction writes every entry stripping does not remove, each under
/// the name the archive gives it or what stripping leaves of it, so nothing
/// else is skipped or renamed behind the pre-check.
fn every_entry_keeps_its_name(manifest: &ArchiveManifest, config: &SecurityConfig) -> bool {
    manifest
        .dispositions(config)
        .all(|(entry, disposition)| match disposition {
            Disposition::Extract(landing) => entry_name(manifest, entry)
                .is_some_and(|name| name.components().eq(landing.as_path().components())),
            Disposition::Skip(kind) => kind == SkipKind::StrippedAway,
            Disposition::Refuse => false,
        })
}

/// Whether the destination holds a symlink at `rel`, whose parents are not
/// symlinks; `None` when it holds nothing there.
///
/// # Errors
///
/// The error of a path that cannot be inspected.
fn symlink_at(root: &PinnedRoot, rel: &Path) -> std::io::Result<Option<bool>> {
    match root.dest().as_path().join(rel).symlink_metadata() {
        Ok(found) => Ok(Some(found.is_symlink())),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Finds the destination symlinks among landings, which come parents first, so
/// nothing below a path that holds nothing is looked up.
struct SymlinkLookup<'a> {
    root: &'a PinnedRoot,
    vacant: Option<&'a Path>,
}

impl<'a> SymlinkLookup<'a> {
    const fn new(root: &'a PinnedRoot) -> Self {
        Self { root, vacant: None }
    }

    fn is_symlink(&mut self, rel: &'a Path) -> std::io::Result<bool> {
        if self.vacant.is_some_and(|vacant| rel.starts_with(vacant)) {
            return Ok(false);
        }
        let found = symlink_at(self.root, rel)?;
        if found.is_none() {
            self.vacant = Some(rel);
        }
        Ok(found == Some(true))
    }
}

/// The directory the destination symlink `link` names, when its target is made
/// of plain names and `.` from the link's own directory, passes no symlink, and
/// nothing is there yet.
fn completed_place(root: &PinnedRoot, link: &Path) -> Option<PathBuf> {
    let target: PathBuf = root
        .dest()
        .as_path()
        .join(link)
        .read_link()
        .ok()?
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect();
    if target.is_empty()
        || !target
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    let place = link.parent()?.join(target);
    let mut prefix = PathBuf::new();
    for component in place.components() {
        prefix.push(component);
        if symlink_at(root, &prefix).ok()? == Some(true) {
            return None;
        }
    }
    let absent = matches!(
        root.dest().as_path().join(&place).symlink_metadata(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    absent.then_some(place)
}
