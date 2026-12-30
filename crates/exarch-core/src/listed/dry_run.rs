//! A replay of the write phase of an in-place run over the destination,
//! without writing.
//!
//! The listing's entries are judged in the order extraction writes them, with
//! extraction's own decision functions, over an [`Overlay`] of the destination
//! and of what the replayed run has made. A refusal the replay reaches is one
//! the run reaches; where the listing or the destination cannot tell, the
//! replay says so instead of guessing.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::ExistingFiles;
use crate::ExtensionFilter;
use crate::Malformation;
use crate::OccupiedBy;
use crate::Result;
use crate::SecurityConfig;
use crate::Violation;
use crate::config::Landing;
use crate::formats::common::check_entry_name_limits;
use crate::formats::common::is_extension_allowed;
use crate::formats::dir_walker::DirWalker;
use crate::formats::handle_resolution::Refusal;
use crate::formats::occupant::KeptOccupant;
use crate::formats::occupant::OccupantAction;
use crate::formats::occupant::OccupantPolicy;
use crate::formats::occupant::OccupiedSite;
use crate::formats::occupant::kept_occupant_refusal;
use crate::formats::occupant::refuse_hardlink_replace;
use crate::formats::occupant::replaces_symlink;
use crate::formats::pinned_dir::PinnedRoot;
use crate::formats::run_record::Maker;
use crate::inspection::ArchiveEntry;
use crate::inspection::ArchiveManifest;
use crate::inspection::LandingKind;
use crate::inspection::LinkTarget;
use crate::inspection::ManifestEntryKind;
use crate::inspection::landing::check_link_target;
use crate::inspection::overlay::Held;
use crate::inspection::overlay::LookupBudget;
use crate::inspection::overlay::Overlay;
use crate::security::EntrySize;
use crate::security::context::ValidationContext;
use crate::security::fs_view::CollisionRecording;
use crate::security::fs_view::Containment;
use crate::security::fs_view::Followed;
use crate::security::fs_view::FsView;
use crate::security::fs_view::HostFs;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::NameRule;
use crate::security::fs_view::Node;
use crate::security::fs_view::NodeBudget;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::ParentBlocker;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::PlaceError;
use crate::security::fs_view::VirtualRoot;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::is_model_loop_error;
use crate::security::fs_view::is_unread_target_error;
use crate::security::fs_view::projected_landing_within_limits;
use crate::security::fs_view::unread_target_error;
use crate::security::hardlink::HardlinkPlan;
use crate::security::hardlink::HardlinkTarget;
use crate::security::validator::EntryPath;
use crate::security::validator::Gated;
use crate::security::validator::route_validated;
use crate::selection::Collisions;
use crate::selection::Decision;
use crate::selection::EntryShape;
use crate::selection::LandingClaims;
use crate::selection::LandingName;
use crate::selection::LeftOut;
use crate::selection::OpenedKind;
use crate::selection::SelectionRun;
use crate::selection::TargetMapping;
use crate::selection::folded_path;
use crate::types::DestDir;
use crate::types::SafePath;
use crate::types::safe_path::Resolved;
use crate::types::safe_path::Unvetted;
use crate::types::safe_path::names_a_directory;
use crate::types::safe_symlink::resolve_link_target_by_path;

/// What a replay foresees of the run.
#[derive(Debug)]
pub(super) enum Foreseen {
    /// Every entry was decided and none is refused.
    Completes,
    /// The run is certainly refused.
    Refuses(ArchiveError),
    /// Some entry could not be decided, so the replay answers for nothing.
    Undecided(Doubt),
}

/// Why a replay could not decide an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Doubt {
    /// A link whose target the listing did not read, or a path through one.
    UnreadLink,
    /// A hardlink the run may refuse as ambiguous.
    Collision,
    /// The destination or the model could not answer.
    Io,
}

impl Doubt {
    /// The doubt an error stands for; `None` for a verdict on the archive.
    fn of(error: &ArchiveError) -> Option<Self> {
        match error {
            ArchiveError::Io(error) if is_unread_target_error(error) => Some(Self::UnreadLink),
            ArchiveError::Io(_) => Some(Self::Io),
            _ => None,
        }
    }
}

/// Replays the run that extracts `manifest` under `config` into `root`,
/// keeping or replacing what is there as `existing` says.
pub(super) fn replay(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    root: &PinnedRoot,
    existing: ExistingFiles,
    budget: &LookupBudget,
) -> Foreseen {
    let foreseen = DryRun::new(config, root, existing, budget).run(manifest);
    // What was concluded after a refused lookup rests on names that were not
    // read, a refusal as much as a completion.
    if budget.is_spent() {
        return listed_link_below_link(manifest, config, root, existing)
            .map_or(Foreseen::Undecided(Doubt::Io), Foreseen::Refuses);
    }
    foreseen
}

/// The refusal of a symlink entry below a symlink entry, read from the listing
/// without a lookup, for a replay that ran out of them.
///
/// No run removes a link; [`NamedDirs`] says which one a skipping run may have
/// passed over.
fn listed_link_below_link(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    root: &PinnedRoot,
    existing: ExistingFiles,
) -> Option<ArchiveError> {
    let names = NameRule::of_volume(root.dest().as_path());
    let mut named_dirs = NamedDirs::of(existing, names);
    let mut links = HashSet::new();
    for entry in manifest.entries() {
        if matches!(entry.kind, ManifestEntryKind::Symlink { .. })
            && let Some((landing, false)) = routed(entry, config, |landing, left_out| {
                (landing.as_path().to_path_buf(), left_out)
            })
        {
            let folded = folded_path(names, &landing);
            let above = landing
                .ancestors()
                .zip(folded.ancestors())
                .skip(1)
                .filter(|(_, folded)| links.contains(*folded))
                .last();
            if let Some((parent, _)) = above {
                return Some(ParentBlocker::Symlink.error(&landing, parent, OccupiedBy::Archive));
            }
            if !named_dirs
                .as_ref()
                .is_some_and(|dirs| dirs.may_hold(&landing))
            {
                links.insert(folded);
            }
        }
        if let Some(dirs) = &mut named_dirs {
            dirs.note(entry, config);
        }
    }
    None
}

/// The last names of the directories the entries so far name, for a run that
/// keeps what exists.
///
/// Such a run passes over a link where a directory stands. An entry may have
/// made that directory under another spelling of the place, through a link, but
/// with the same last name. A directory of the destination needs no note, as
/// the static walk refuses a link over it.
struct NamedDirs {
    names: NameRule,
    last_names: HashSet<OsString>,
}

impl NamedDirs {
    /// `None` for a run that replaces or refuses what exists, which passes over
    /// no link.
    fn of(existing: ExistingFiles, names: NameRule) -> Option<Self> {
        (existing == ExistingFiles::Skip).then(|| Self {
            names,
            last_names: HashSet::new(),
        })
    }

    fn note(&mut self, entry: &ArchiveEntry, config: &SecurityConfig) {
        // A hardlink and its parents are made after every symlink.
        if matches!(entry.kind, ManifestEntryKind::Hardlink { .. }) {
            return;
        }
        let Some((landing, false)) = routed(entry, config, |landing, left_out| {
            (landing.as_path().to_path_buf(), left_out)
        }) else {
            return;
        };
        let directory = if matches!(entry.kind, ManifestEntryKind::Directory) {
            Some(landing.as_path())
        } else {
            landing.parent()
        };
        let folded = directory.map(|directory| folded_path(self.names, directory));
        self.last_names.extend(
            folded
                .iter()
                .flat_map(|folded| folded.iter())
                .map(OsString::from),
        );
    }

    fn may_hold(&self, link: &Path) -> bool {
        folded_path(self.names, link)
            .file_name()
            .is_some_and(|name| self.last_names.contains(name))
    }
}

/// The merged view of the destination and of what the replayed run made.
struct ReplayFs<'a> {
    overlay: Overlay<'a>,
    dest: &'a DestDir,
    config: &'a SecurityConfig,
    root: &'a PinnedRoot,
    /// Why a link target walked through the view cannot be judged.
    unjudged: Cell<Option<Doubt>>,
}

/// Whether a walk creates what is missing or only judges what stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    Create,
    Vet,
}

/// Where the walk of a directory ends: the directory that exists, symlinks
/// followed, and the names below it that do not.
struct Reached {
    dir: PathBuf,
    missing: PathBuf,
}

impl ReplayFs<'_> {
    /// Walks `dir`, a directory `entry` needs, as the directory walker does.
    fn walk(&self, dir: &Path, entry: &Path, missing: Missing) -> Result<Reached> {
        let mut at = PathBuf::new();
        let mut absent = PathBuf::new();
        let mut walked = PathBuf::new();
        let mut redirected = false;
        for component in dir.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            walked.push(name);
            if !absent.is_empty() {
                absent.push(name);
                continue;
            }
            let child = at.join(name);
            let held = match self.overlay.held(&child) {
                Ok(held) => held,
                // Nothing is written below a name a vet cannot look up.
                Err(error)
                    if missing == Missing::Vet
                        && matches!(
                            error.kind(),
                            io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidFilename
                        ) =>
                {
                    None
                }
                Err(error) => return Err(error.into()),
            };
            match held {
                None => absent.push(name),
                Some((Held::Dir, _)) => at = child,
                Some((Held::File, by)) => {
                    let site = OccupiedSite::Host(self.root);
                    return Err(
                        if entry.components().count() > walked.components().count() {
                            site.refuse_parent(&walked, Some(Occupant::File), by)
                        } else {
                            site.refuse(&walked, Some(Occupant::File), by)
                        },
                    );
                }
                Some((Held::Symlink(_) | Held::UnreadSymlink, by)) => {
                    at = self.follow(&child, &walked, entry, missing, by)?;
                    redirected = true;
                }
            }
        }
        if redirected && missing == Missing::Create {
            let tail = entry.strip_prefix(dir).unwrap_or_else(|_| Path::new(""));
            projected_landing_within_limits(PathModel::Host, &at.join(&absent), tail)?;
        }
        Ok(Reached {
            dir: at,
            missing: absent,
        })
    }

    /// Where the symlink at `child`, spelled `walked`, leads a walk that the
    /// policy of `missing` lets through.
    fn follow(
        &self,
        child: &Path,
        walked: &Path,
        entry: &Path,
        missing: Missing,
        by: OccupiedBy,
    ) -> Result<PathBuf> {
        let blocked = |blocker: ParentBlocker| blocker.error(entry, walked, by);
        let path = self.dest.as_path().join(child);
        let found = match self.canonicalize(&path, self.dest) {
            Ok(Containment::Within(found)) if self.overlay.is_dir(&found) => found,
            Ok(Containment::Escapes) => return Err(blocked(ParentBlocker::Escape)),
            Ok(Containment::Within(_)) => return Err(blocked(ParentBlocker::Symlink)),
            Err(error) if is_unread_target_error(&error) => return Err(error.into()),
            Err(error)
                if is_model_loop_error(&error)
                    || matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::NotADirectory
                            | io::ErrorKind::InvalidFilename
                    ) =>
            {
                return Err(blocked(ParentBlocker::Symlink));
            }
            Err(error) => return Err(error.into()),
        };
        let position = found
            .strip_prefix(self.dest.as_path())
            .map_err(|_| blocked(ParentBlocker::Escape))?;
        if missing == Missing::Create && !self.config.allowed.symlinks.is_allowed() {
            return Err(Violation::SymlinkComponent {
                walked: walked.display().to_string().into(),
                by,
            }
            .into());
        }
        self.config
            .check_banned_in(position, Landing::Entry(entry))?;
        Ok(position.to_path_buf())
    }

    /// Fails with the unread-target error where `found` ends on a link whose
    /// target was not read: what lies behind it is unknown.
    fn require_read(&self, found: &Path) -> io::Result<()> {
        let Ok(rel) = found.strip_prefix(self.dest.as_path()) else {
            return Ok(());
        };
        if matches!(self.overlay.held(rel), Ok(Some((Held::UnreadSymlink, _)))) {
            return Err(unread_target_error());
        }
        Ok(())
    }

    /// Records that `outcome` ran into a link whose target was not read.
    fn note_unread<T>(&self, outcome: io::Result<T>) -> io::Result<T> {
        if outcome.as_ref().is_err_and(is_unread_target_error) {
            self.unjudged.set(Some(Doubt::UnreadLink));
        }
        outcome
    }
}

impl FsView for ReplayFs<'_> {
    type Root = DestDir;

    fn path_model(&self) -> PathModel {
        PathModel::Host
    }

    fn exists(&self, path: &Path) -> bool {
        self.overlay.exists(path)
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.overlay.is_dir(path)
    }

    fn is_symlink(&self, path: &Path) -> io::Result<bool> {
        // The overlay drops the spelling; the host follows such a link and
        // never reports one.
        if names_a_directory(path) {
            return Ok(false);
        }
        self.overlay.is_symlink(path)
    }

    fn canonicalize(&self, path: &Path, root: &DestDir) -> io::Result<Containment> {
        let outcome = self
            .overlay
            .canonicalize(path, root)
            .and_then(|containment| {
                if let Containment::Within(found) = &containment {
                    self.require_read(found)?;
                }
                Ok(containment)
            });
        self.note_unread(outcome)
    }

    fn follow_link_target(
        &self,
        path: &Path,
        start: &Path,
        root: &DestDir,
    ) -> io::Result<Followed> {
        let outcome = self
            .overlay
            .follow_link_target(path, start, root)
            .and_then(|followed| {
                if let Followed::Within(found) = &followed {
                    self.require_read(found)?;
                }
                Ok(followed)
            });
        // The write phase resolves by handle and takes the names below a file
        // that ends a link as absent, which this walk refuses.
        if outcome
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotADirectory)
        {
            self.unjudged.set(Some(Doubt::Io));
        }
        self.note_unread(outcome)
    }

    fn vet_unwritten_parents(&self, landing: &LandingName<'_>, _: &DestDir) -> Result<()> {
        let rel = landing.as_path();
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        self.walk(parent, rel, Missing::Vet).map(drop)
    }

    fn resolve_link_target(
        &self,
        link: &Path,
        target: &Path,
        base: LinkBase,
        root: &DestDir,
    ) -> std::result::Result<PathBuf, Refusal> {
        resolve_link_target_by_path(self, link, target, base, root).map_err(|refusal| match refusal
        {
            Refusal::ParentSymlink { parent, .. } => {
                let by = self
                    .overlay
                    .held(&parent)
                    .ok()
                    .flatten()
                    .map_or(OccupiedBy::Existing, |(_, by)| by);
                Refusal::ParentSymlink { parent, by }
            }
            other => other,
        })
    }
}

/// The state of one replayed run.
struct DryRun<'a> {
    config: &'a SecurityConfig,
    root: &'a PinnedRoot,
    /// Kept by a run that keeps what exists only.
    named_dirs: Option<NamedDirs>,
    policy: OccupantPolicy,
    collisions: Collisions,
    claims: LandingClaims,
    /// What the run made, at the places it lands on.
    tree: VirtualTree,
    /// Parents that resolved to a directory, by their spelling.
    parents: HashMap<PathBuf, PathBuf>,
    /// The first entry that was placed although it was not decided.
    doubt: Option<Doubt>,
    /// An entry whose place is unknown, after which nothing but a symlink
    /// below a symlink of the archive is certain.
    lost: Option<Doubt>,
    /// Whether any entry is a symlink.
    makes_links: bool,
    /// Shared with the other replays of the check.
    budget: &'a LookupBudget,
}

/// Which symlinks of the run above an entry refuse it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Above {
    AnyLink,
    UnreadLink,
}

/// A hardlink the second pass makes; `plan` is `None` where its target could
/// not be judged.
struct Deferred {
    link: PathBuf,
    plan: Option<HardlinkPlan>,
}

impl<'a> DryRun<'a> {
    fn new(
        config: &'a SecurityConfig,
        root: &'a PinnedRoot,
        existing: ExistingFiles,
        budget: &'a LookupBudget,
    ) -> Self {
        let names = NameRule::of_volume(root.dest().as_path());
        Self {
            config,
            root,
            named_dirs: NamedDirs::of(existing, names),
            policy: OccupantPolicy::new(existing, config.repeated_paths),
            collisions: Collisions::of(config.allowed.hardlinks, &config.selection),
            claims: LandingClaims::new(config.allowed.hardlinks, &config.selection)
                .folding_as(names),
            tree: VirtualTree::new(
                &VirtualRoot::new(),
                PathModel::Host,
                NodeBudget::from_config(config),
                CollisionRecording::Discard,
            )
            .folding_as(names),
            parents: HashMap::new(),
            doubt: None,
            lost: None,
            makes_links: false,
            budget,
        }
    }

    fn view(&self) -> ReplayFs<'_> {
        let dest = self.root.dest();
        ReplayFs {
            // The tree holds only what the run wrote, so what it holds at an
            // occupied path has replaced the occupant.
            overlay: Overlay::new(dest, &self.tree, Some(ExistingFiles::Overwrite))
                .within(self.budget),
            dest,
            config: self.config,
            root: self.root,
            unjudged: Cell::new(None),
        }
    }

    fn run(mut self, manifest: &ArchiveManifest) -> Foreseen {
        let entries = manifest.entries();
        let mut deferred = Vec::new();
        self.makes_links = entries
            .iter()
            .any(|entry| matches!(entry.kind, ManifestEntryKind::Symlink { .. }));
        for (position, entry) in entries.iter().enumerate() {
            if self.budget.is_spent() {
                return Foreseen::Undecided(Doubt::Io);
            }
            let judged = if self.lost.is_some() {
                self.link_below_link(entry)
            } else {
                self.first_pass(
                    entry,
                    manifest.declared_size(position, entry),
                    &mut deferred,
                )
            };
            if let Err(error) = judged {
                match Doubt::of(&error) {
                    Some(doubt) => {
                        self.lost.get_or_insert(doubt);
                    }
                    None => return Foreseen::Refuses(error),
                }
            }
            if let Some(dirs) = &mut self.named_dirs {
                dirs.note(entry, self.config);
            }
        }
        if let Some(doubt) = self.lost {
            return Foreseen::Undecided(doubt);
        }
        for Deferred { link, plan } in deferred {
            if self.budget.is_spent() {
                return Foreseen::Undecided(Doubt::Io);
            }
            let Some(plan) = plan else {
                return Foreseen::Undecided(self.doubt.unwrap_or(Doubt::UnreadLink));
            };
            if let Err(error) = self.hardlink(&link, &plan) {
                return Doubt::of(&error)
                    .map_or_else(|| Foreseen::Refuses(error), Foreseen::Undecided);
            }
        }
        self.doubt.map_or(Foreseen::Completes, Foreseen::Undecided)
    }

    /// The name of `entry` after the selection and the rewrite; `None` when the
    /// run does not write it.
    fn route<'e>(&self, entry: &'e ArchiveEntry) -> Result<Option<Unvetted<'e, Resolved>>> {
        let shape = entry.kind.shape();
        EntryPath::of(&entry.path).require_directory_root(shape.node_kind())?;
        let original =
            SafePath::<Resolved>::original_name(&entry.path, self.config, PathModel::Host)?;
        let run = SelectionRun {
            selection: &self.config.selection,
            hits: None,
            claims: Some(&self.claims),
        };
        let view = self.view();
        Ok(
            match route_validated(run, original, shape, self.root.dest(), self.config, &view)? {
                Gated::Admit(unvetted) => Some(unvetted),
                Gated::Skip(_) => None,
            },
        )
    }

    /// Each entry is checked in the order the write phase checks it; the ratio
    /// is judged here too, as a listing does not judge it on a repeated name.
    fn first_pass(
        &mut self,
        entry: &ArchiveEntry,
        size: EntrySize,
        deferred: &mut Vec<Deferred>,
    ) -> Result<()> {
        let routed = self.route(entry);
        // Whether a link with an unread target admits an entry that is not
        // written is unknown; a symlink entry below one is refused all the
        // same.
        if !matches!(routed, Ok(Some(_))) {
            self.link_below_link(entry)?;
        }
        let Some(unvetted) = routed? else {
            return Ok(());
        };
        let landing = unvetted.as_path().to_path_buf();
        check_entry_name_limits(
            PathModel::Host,
            &landing,
            matches!(entry.kind, ManifestEntryKind::File { .. }),
            self.config,
        )?;
        match &entry.kind {
            ManifestEntryKind::Directory => {
                size.check_ratio(self.config)?;
                self.directory(&landing)
            }
            ManifestEntryKind::File { .. } => self.file(&unvetted, size),
            ManifestEntryKind::Symlink { target } => {
                size.check_ratio(self.config)?;
                self.claims.claim_link(&landing);
                self.symlink(entry, &unvetted, target)
            }
            ManifestEntryKind::Hardlink { .. } => {
                self.claims.claim_link(&landing);
                let view = self.view();
                let checked = check_link_target(
                    entry,
                    &unvetted,
                    &self.config.selection,
                    self.config,
                    self.root.dest(),
                    &view,
                );
                let unjudged = view.unjudged.get();
                // With no symlink entry, no later one can put a target behind
                // the file in its way.
                let final_refusal =
                    unjudged.is_none() || (unjudged == Some(Doubt::Io) && !self.makes_links);
                let plan = match checked {
                    Err(error) if final_refusal => return Err(error),
                    Ok(linked) if unjudged.is_none() => linked.map(HardlinkPlan::from),
                    Ok(_) | Err(_) => None,
                };
                if let Some(doubt) = unjudged {
                    self.doubt.get_or_insert(doubt);
                }
                deferred.push(Deferred {
                    link: landing,
                    plan,
                });
                Ok(())
            }
        }
    }

    /// What is left to check once an entry's place is unknown: a symlink entry
    /// below a symlink of the run, which no later entry removes. The links
    /// passed from here on are noted at their names, unless the run may have
    /// passed over one, as [`NamedDirs`] says.
    fn link_below_link(&mut self, entry: &ArchiveEntry) -> Result<()> {
        let ManifestEntryKind::Symlink { target } = &entry.kind else {
            return Ok(());
        };
        let Some((landing, left_out)) = routed(entry, self.config, |landing, left_out| {
            (landing.as_path().to_path_buf(), left_out)
        }) else {
            return Ok(());
        };
        // What a link with a read target leads to may admit an entry that is
        // not written.
        if left_out {
            return self.require_no_link_above(&landing, Above::UnreadLink);
        }
        self.require_no_link_above(&landing, Above::AnyLink)?;
        let passed_over = self
            .named_dirs
            .as_ref()
            .is_some_and(|dirs| dirs.may_hold(&landing));
        if self.lost.is_some() && !passed_over {
            self.insert(landing, link_node(target.path()))?;
        }
        Ok(())
    }

    /// Fails where a symlink the run made, of the kind `refused`, is among the
    /// parents of `landing`.
    fn require_no_link_above(&self, landing: &Path, refused: Above) -> Result<()> {
        let mut prefix = PathBuf::new();
        for component in landing.parent().into_iter().flat_map(Path::components) {
            prefix.push(component);
            match self.tree.node_below_dirs(&prefix) {
                Some(Node::Dir) => {}
                Some(Node::Symlink(_)) if refused == Above::UnreadLink => break,
                Some(Node::Symlink(_) | Node::OpaqueSymlink) => {
                    return Err(ParentBlocker::Symlink.error(
                        landing,
                        &prefix,
                        OccupiedBy::Archive,
                    ));
                }
                Some(Node::File) | None => break,
            }
        }
        Ok(())
    }

    /// Resolves `dir`, a directory `entry` needs, and makes what is missing.
    fn make_dirs(&mut self, dir: &Path, entry: &Path) -> Result<PathBuf> {
        if let Some(found) = self.parents.get(dir) {
            if found != dir {
                let tail = entry.strip_prefix(dir).unwrap_or_else(|_| Path::new(""));
                projected_landing_within_limits(PathModel::Host, found, tail)?;
            }
            return Ok(found.clone());
        }
        let Reached { dir: at, missing } = self.view().walk(dir, entry, Missing::Create)?;
        let resolved = if missing.is_empty() {
            at
        } else {
            let made = at.join(missing);
            self.insert(made.clone(), Node::Dir)?;
            made
        };
        self.parents.insert(dir.to_path_buf(), resolved.clone());
        Ok(resolved)
    }

    /// Resolves the parent of `landing` and says where the entry goes and what
    /// stands there.
    fn place(&mut self, landing: &Path) -> Result<(PathBuf, Option<(Held, OccupiedBy)>)> {
        let parent = landing.parent().unwrap_or_else(|| Path::new(""));
        let mut at = self.make_dirs(parent, landing)?;
        if let Some(name) = landing.file_name() {
            at.push(name);
        }
        let held = self.view().overlay.held(&at)?;
        Ok((at, held))
    }

    fn insert(&mut self, at: PathBuf, node: Node) -> Result<()> {
        if at.is_empty() {
            return Ok(());
        }
        let at = SafePath::<Resolved>::from_normalized(at)?;
        match self.tree.check_landing(&at, node) {
            // A file or link that replaces an occupant is what the run does.
            Ok(()) | Err(PlaceError::Conflict(_)) => Ok(()),
            Err(PlaceError::Budget(_) | PlaceError::LandingTooLong) => Err(ArchiveError::Io(
                io::Error::other("the replay tree is full"),
            )),
        }
    }

    /// What the run does with `arriving` at `rel`, which `by` holds.
    fn on_occupant(
        &self,
        arriving: EntryShape,
        rel: &Path,
        occupant: Occupant,
        by: OccupiedBy,
    ) -> Result<OccupantAction> {
        self.policy.on_occupant(
            arriving,
            rel,
            || Ok(Some(occupant)),
            || maker(by),
            OccupiedSite::Host(self.root),
        )
    }

    fn directory(&mut self, landing: &Path) -> Result<()> {
        if landing.is_empty() {
            return Ok(());
        }
        self.claims.claim_directory(landing);
        self.refuse_directory_occupant(landing)?;
        self.make_dirs(landing, landing).map(drop)
    }

    /// Mirrors `check_directory_occupant`: the refusal of a file, or of a
    /// symlink that leads to no directory inside the destination, at `landing`.
    fn refuse_directory_occupant(&self, landing: &Path) -> Result<()> {
        let view = self.view();
        let parent = landing.parent().unwrap_or_else(|| Path::new(""));
        // A parent the run cannot open is refused by the walk that follows.
        let Ok(Reached { mut dir, missing }) = view.walk(parent, landing, Missing::Vet) else {
            return Ok(());
        };
        let Some(name) = landing.file_name().filter(|_| missing.is_empty()) else {
            return Ok(());
        };
        dir.push(name);
        let Ok(Some((held, by))) = view.overlay.held(&dir) else {
            return Ok(());
        };
        let found = occupant(&held);
        if found == Occupant::Directory {
            return Ok(());
        }
        self.policy.repeats().refuse_repeat(
            EntryShape::Directory,
            landing,
            found,
            || maker(by),
            OccupiedSite::Host(self.root),
        )?;
        if found == Occupant::File {
            return Err(OccupiedSite::Host(self.root).refuse(landing, Some(found), by));
        }
        let dest = self.root.dest();
        match view.canonicalize(&dest.as_path().join(&dir), dest) {
            Ok(Containment::Within(target)) if view.is_dir(&target) => Ok(()),
            Err(error) if is_unread_target_error(&error) => Err(error.into()),
            Ok(_) | Err(_) => Err(replaces_symlink(landing, by)),
        }
    }

    /// The write phase canonicalizes a name before writing it. Only a name
    /// spelled as a directory has its own link followed there; every other one
    /// leaves that link to the occupant policy, which is replayed.
    fn vet_spelled(&mut self, name: &Unvetted<'_, Resolved>) -> Result<()> {
        if !names_a_directory(name.as_path()) {
            return Ok(());
        }
        let view = self.view();
        let ctx = ValidationContext::new(self.config.allowed.symlinks.is_allowed())
            .deferring_leaf_symlink();
        let vetted = name.vet_in(self.root.dest(), self.config, &ctx, &view);
        let doubt = match (view.unjudged.get(), vetted) {
            (Some(doubt), _) => doubt,
            (None, Ok(_)) => return Ok(()),
            (None, Err(refusal)) => {
                // The view refuses wherever a walk leaves the destination, the
                // host only where something stands there.
                let dest = self.root.dest();
                let reached = dest
                    .as_path()
                    .join(name.as_path().components().collect::<PathBuf>());
                if HostFs.canonicalize(&reached, dest).is_ok() {
                    return Err(refusal);
                }
                Doubt::Io
            }
        };
        self.doubt.get_or_insert(doubt);
        Ok(())
    }

    fn file(&mut self, unvetted: &Unvetted<'_, Resolved>, size: EntrySize) -> Result<()> {
        self.vet_spelled(unvetted)?;
        let landing = unvetted.as_path();
        if !is_extension_allowed(landing, self.config) {
            let view = self.view();
            view.vet_unwritten_parents(&LandingName::of_unvetted(unvetted), view.dest)?;
            self.claims.note_left_out(landing, LeftOut::Allowlist);
            return Ok(());
        }
        self.claims.claim(landing);
        size.check_ratio(self.config)?;
        let (at, held) = self.place(landing)?;
        if let Some((held, by)) = held {
            let found = occupant(&held);
            match self.on_occupant(EntryShape::File, landing, found, by)? {
                OccupantAction::Skip => return Ok(()),
                OccupantAction::Replace(_) => {
                    if let Some(kept) = KeptOccupant::of(found) {
                        return Err(kept_occupant_refusal(
                            kept,
                            landing,
                            || by == OccupiedBy::Archive,
                            OccupiedSite::Host(self.root),
                        ));
                    }
                }
            }
        }
        self.insert(at, Node::File)?;
        self.claims.note_written(landing);
        Ok(())
    }

    fn symlink(
        &mut self,
        entry: &ArchiveEntry,
        unvetted: &Unvetted<'_, Resolved>,
        target: &LinkTarget,
    ) -> Result<()> {
        let landing = unvetted.as_path();
        let view = self.view();
        let checked = check_link_target(
            entry,
            unvetted,
            &self.config.selection,
            self.config,
            self.root.dest(),
            &view,
        );
        let unjudged = view
            .unjudged
            .get()
            .or_else(|| (*target == LinkTarget::Unread).then_some(Doubt::UnreadLink));
        match checked {
            Err(error) if unjudged.is_none() => return Err(error),
            Ok(_) | Err(_) => {}
        }
        if let Some(doubt) = unjudged {
            // No target makes a link below a link of the run possible.
            self.require_no_link_above(landing, Above::AnyLink)?;
            self.doubt.get_or_insert(doubt);
        }
        self.vet_spelled(unvetted)?;
        let target = target.path();
        self.claims.claim_symlink(landing, target);
        let (at, held) = self.place(landing)?;
        if let Some((held, by)) = held {
            let found = occupant(&held);
            let shape = EntryShape::Link(LinkKind::Symlink);
            let action = self.on_occupant(shape, landing, found, by)?;
            let OccupantAction::Replace(_) = action else {
                return Ok(());
            };
            match found {
                Occupant::Symlink => {
                    // Whether an unread target equals the standing one is
                    // unknown; the symlink stays either way.
                    let unchanged = match (&held, target) {
                        (Held::Symlink(standing), Some(target)) => standing == target,
                        _ => return Ok(()),
                    };
                    if unchanged {
                        return Ok(());
                    }
                    return Err(kept_occupant_refusal(
                        KeptOccupant::Symlink,
                        landing,
                        || by == OccupiedBy::Archive,
                        OccupiedSite::Host(self.root),
                    ));
                }
                Occupant::Directory => {
                    return Err(kept_occupant_refusal(
                        KeptOccupant::Directory,
                        landing,
                        || by == OccupiedBy::Archive,
                        OccupiedSite::Host(self.root),
                    ));
                }
                Occupant::File => {}
            }
        }
        self.insert(at, link_node(target))
    }

    /// Where `target`, named by the hardlink `link`, leads right now.
    fn standing_path(&self, link: &Path, target: &Path) -> Result<PathBuf> {
        let view = self.view();
        let dest = self.root.dest();
        let resolved = view.resolve_link_target(link, target, LinkBase::Destination, dest);
        match view.unjudged.get() {
            Some(Doubt::UnreadLink) => return Err(unread_target_error().into()),
            // A file in the way leaves nothing to open either way.
            Some(Doubt::Io | Doubt::Collision) | None => {}
        }
        let resolved = resolved
            .map_err(|refusal| refusal.into_link_error(link, target, LinkKind::Hardlink))?;
        resolved
            .strip_prefix(dest.as_path())
            .map(Path::to_path_buf)
            .map_err(|_| ArchiveError::HardlinkEscape {
                path: link.to_path_buf(),
            })
    }

    /// The content the hardlink `link` copies from `target`: where the run
    /// opens it, what is there and who made it.
    fn open_target(
        &self,
        link: &Path,
        target: &HardlinkTarget,
    ) -> Result<(PathBuf, OpenedKind, OccupiedBy)> {
        let path = target.as_path();
        let missing = || {
            let resolved = self.standing_path(link, path).ok();
            self.claims.missing_target(link, path, resolved.as_deref())
        };
        let view = self.view();
        if !target.has_parent_dir() {
            let plain = without_current_dirs(path);
            match strict_parents(&view, &plain)? {
                Parents::Directories => match view.overlay.held(&plain)? {
                    None => return Err(missing()),
                    Some((Held::Dir, by)) => {
                        return Ok((path.to_path_buf(), OpenedKind::Directory, by));
                    }
                    Some((Held::File, by)) => {
                        return Ok((path.to_path_buf(), OpenedKind::Regular, by));
                    }
                    Some((Held::Symlink(_) | Held::UnreadSymlink, _)) => {}
                },
                Parents::Symlink => {}
                Parents::Blocked => return Err(missing()),
            }
        }
        let inside = self
            .standing_path(link, path)
            .map_err(|error| match error {
                ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. }) => {
                    missing()
                }
                other => other,
            })?;
        if inside.is_empty() {
            return Err(Malformation::HardlinkTargetDirectory {
                target: path.to_path_buf(),
            }
            .into());
        }
        if !matches!(strict_parents(&view, &inside)?, Parents::Directories) {
            return Err(missing());
        }
        match view.overlay.held(&inside)? {
            Some((Held::Dir, by)) => Ok((inside, OpenedKind::Directory, by)),
            Some((Held::File, by)) => Ok((inside, OpenedKind::Regular, by)),
            Some((Held::Symlink(_) | Held::UnreadSymlink, _)) | None => Err(missing()),
        }
    }

    /// The second pass: the hardlink at `link` under `plan`.
    fn hardlink(&mut self, link: &Path, plan: &HardlinkPlan) -> Result<()> {
        let target = plan.require_extracted()?;
        let (landing, kind, by) = self.open_target(link, target)?;
        self.claims.require_written(
            link,
            target.as_path(),
            &landing,
            kind,
            || by == OccupiedBy::Archive,
            |_| false,
        )?;
        if kind == OpenedKind::Directory {
            return Err(Malformation::HardlinkTargetDirectory {
                target: target.as_path().to_path_buf(),
            }
            .into());
        }
        self.vet_spelled(&SafePath::<Resolved>::original_name(
            link,
            self.config,
            PathModel::Host,
        )?)?;
        let (at, held) = self.place(link)?;
        if let Some((held, by)) = held {
            let found = occupant(&held);
            let shape = EntryShape::Link(LinkKind::Hardlink);
            match self.on_occupant(shape, link, found, by)? {
                OccupantAction::Skip => {}
                OccupantAction::Replace(permit) => {
                    return Err(refuse_hardlink_replace(
                        permit,
                        Some(found),
                        link,
                        || by == OccupiedBy::Archive,
                        OccupiedSite::Host(self.root),
                    ));
                }
            }
        } else {
            self.insert(at, Node::File)?;
            self.claims.note_written(link);
        }
        if self.collisions == Collisions::Tracked {
            self.doubt.get_or_insert(Doubt::Collision);
        }
        Ok(())
    }
}

/// Whether some hardlink entry's target is not certainly a file the run writes
/// before it makes the link, so only a replay can tell.
///
/// `landings` are what the listing says extraction creates; `declared` is the
/// existing-files policy the caller declared.
pub(super) fn hardlink_in_doubt(
    manifest: &ArchiveManifest,
    landings: &[crate::inspection::Landing<'_>],
    config: &SecurityConfig,
    declared: Option<ExistingFiles>,
) -> bool {
    if !config.allowed.hardlinks.is_allowed() {
        return false;
    }
    let mut files: Option<HashSet<&Path>> = None;
    manifest.entries().iter().any(|entry| {
        let ManifestEntryKind::Hardlink { target } = &entry.kind else {
            return false;
        };
        if is_left_out(entry, config) {
            return false;
        }
        // A file the destination keeps is not one the run wrote.
        if declared == Some(ExistingFiles::Skip) {
            return true;
        }
        let LinkTarget::Recorded(target) = target else {
            return true;
        };
        let mapped = config
            .selection
            .map_link_target(target, config.allowed.absolute_paths);
        let target = match &mapped {
            Ok(TargetMapping::Unchanged) => target,
            Ok(TargetMapping::Mapped(mapped)) => mapped,
            Ok(TargetMapping::NotExtracted | TargetMapping::ByLanding(_)) | Err(_) => return true,
        };
        let files = files.get_or_insert_with(|| {
            landings
                .iter()
                .filter(|landing| {
                    matches!(
                        landing.kind(),
                        LandingKind::Entry(ArchiveEntry {
                            kind: ManifestEntryKind::File { .. },
                            ..
                        })
                    )
                })
                .map(|landing| landing.path().as_path())
                .collect()
        });
        // Names are compared as spelled: whether the volume folds two is for
        // the replay to find.
        !files.contains(without_current_dirs(target).as_ref())
    })
}

/// `path` without its `.` components, which no lookup by name takes.
fn without_current_dirs(path: &Path) -> Cow<'_, Path> {
    let is_plain = path
        .components()
        .all(|component| component != Component::CurDir);
    if is_plain {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(
            path.components()
                .filter(|component| *component != Component::CurDir)
                .collect(),
        )
    }
}

/// Hands `judge` the name `entry` would be written under were it selected, and
/// whether the selection or the extension allowlist leaves it out; `None` when
/// it would be written under no name.
pub(super) fn routed<T>(
    entry: &ArchiveEntry,
    config: &SecurityConfig,
    judge: impl FnOnce(&LandingName<'_>, bool) -> T,
) -> Option<T> {
    let shape = entry.kind.shape();
    let selection = &config.selection;
    let original =
        SafePath::<Resolved>::original_name(&entry.path, config, PathModel::Host).ok()?;
    let name = LandingName::of_unvetted(&original);
    let allowed =
        |landing: &Path| shape != EntryShape::File || is_extension_allowed(landing, config);
    if selection.is_default() {
        return Some(judge(&name, !allowed(name.as_path())));
    }
    let skipped = matches!(
        selection.decide(name.as_path(), shape, None),
        Ok(Decision::Skip(_))
    );
    let landing = selection.landing_if_selected(&name, shape)?;
    Some(judge(&landing, skipped || !allowed(landing.as_path())))
}

fn is_left_out(entry: &ArchiveEntry, config: &SecurityConfig) -> bool {
    routed(entry, config, |_, left_out| left_out).unwrap_or(true)
}

/// Whether the walk refuses the parents of an entry the run leaves out, as
/// they stand now.
pub(super) fn refuses_left_out(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    root: &PinnedRoot,
) -> bool {
    if config.selection.is_default() && config.allowed_extensions == ExtensionFilter::Any {
        return false;
    }
    let walker = DirWalker::new(config);
    manifest.entries().iter().any(|entry| {
        routed(entry, config, |landing, left_out| {
            left_out && walker.vet_unwritten(root, landing).is_err()
        }) == Some(true)
    })
}

/// The refusal of a hardlink target for an in-place run into a destination
/// that does not exist, where the listing's judgement is all there is.
///
/// Only an archive without a symlink is judged: nothing but its own entries
/// decides what the targets hold. A link's own landing, which the listing
/// judges under another policy, and an ambiguous target are not returned.
pub(super) fn refuse_hardlink_targets(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    names: NameRule,
) -> Result<()> {
    let has = |wanted: fn(&ManifestEntryKind) -> bool| {
        manifest.entries().iter().any(|entry| wanted(&entry.kind))
    };
    if !config.allowed.hardlinks.is_allowed()
        || !has(|kind| matches!(kind, ManifestEntryKind::Hardlink { .. }))
        || has(|kind| matches!(kind, ManifestEntryKind::Symlink { .. }))
    {
        return Ok(());
    }
    let refusal = manifest
        .judgements_by(config, names)
        .into_iter()
        .filter(|(entry, _)| matches!(entry.kind, ManifestEntryKind::Hardlink { .. }))
        .filter_map(|(_, judged)| judged.err())
        .find(|error| {
            !matches!(
                error,
                ArchiveError::Io(_)
                    | ArchiveError::DestinationOccupied { .. }
                    | ArchiveError::SecurityViolation {
                        kind: Violation::ReplacesSymlink { .. }
                            | Violation::HardlinkTargetAmbiguous { .. },
                    }
            )
        });
    refusal.map_or(Ok(()), Err)
}

/// What a strict walk to the parent of a hardlink target finds.
enum Parents {
    Directories,
    /// A parent is a symlink, so the target is opened where it leads.
    Symlink,
    /// A parent is absent or a file.
    Blocked,
}

fn strict_parents(view: &ReplayFs<'_>, path: &Path) -> Result<Parents> {
    let mut at = PathBuf::new();
    for component in path.parent().into_iter().flat_map(Path::components) {
        at.push(component);
        match view.overlay.held(&at)? {
            Some((Held::Dir, _)) => {}
            Some((Held::Symlink(_) | Held::UnreadSymlink, _)) => return Ok(Parents::Symlink),
            Some((Held::File, _)) | None => return Ok(Parents::Blocked),
        }
    }
    Ok(Parents::Directories)
}

fn link_node(target: Option<&Path>) -> Node {
    target.map_or(Node::OpaqueSymlink, |target| {
        Node::Symlink(target.to_path_buf())
    })
}

const fn occupant(held: &Held) -> Occupant {
    match held {
        Held::Dir => Occupant::Directory,
        Held::File => Occupant::File,
        Held::Symlink(_) | Held::UnreadSymlink => Occupant::Symlink,
    }
}

fn maker(by: OccupiedBy) -> Maker {
    match by {
        OccupiedBy::Archive => Maker::Run,
        OccupiedBy::Existing => Maker::Foreign,
    }
}
