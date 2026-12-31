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
use std::cell::RefCell;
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
use crate::VolumeIdentity;
use crate::config::Admit;
use crate::config::Landing;
use crate::formats::collision_marks::LinkSource;
use crate::formats::collision_marks::Marks;
use crate::formats::collision_marks::Trail;
use crate::formats::common::check_entry_name_limits;
use crate::formats::common::is_extension_allowed;
use crate::formats::dir_walker::DirWalker;
use crate::formats::file_identity::FileIdentity;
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
use crate::inspection::landing::UnlistedEntry;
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
use crate::security::fs_view::LandingLimits;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::LinkSteps;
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
use crate::security::hardlink::require_hardlinks_allowed;
use crate::security::validator::EntryPath;
use crate::security::validator::Gated;
use crate::security::validator::route_validated;
use crate::selection::Collisions;
use crate::selection::Decision;
use crate::selection::DiskLinks;
use crate::selection::EntryShape;
use crate::selection::LandingClaims;
use crate::selection::LandingName;
use crate::selection::LeftOut;
use crate::selection::OpenedKind;
use crate::selection::SelectionRun;
use crate::selection::TargetMapping;
use crate::selection::ambiguous_target;
use crate::selection::folded_path;
use crate::types::DestDir;
use crate::types::SafePath;
use crate::types::safe_path::Resolved;
use crate::types::safe_path::Unvetted;
use crate::types::safe_path::names_a_directory;
use crate::types::safe_symlink::require_symlinks_allowed;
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

/// Whether `error` is the host's refusal of a name for its length.
fn is_too_long(error: &ArchiveError) -> bool {
    matches!(error, ArchiveError::Io(cause) if cause.kind() == io::ErrorKind::InvalidFilename)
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
    let foreseen = DryRun::new(manifest, config, root, existing, budget).run(manifest);
    // What was concluded after a refused lookup rests on names that were not
    // read, a refusal as much as a completion.
    if budget.is_spent() {
        return listed_link_below_link(manifest, config, root, existing)
            .map_or(Foreseen::Undecided(Doubt::Io), Foreseen::Refuses);
    }
    foreseen
}

/// The refusal extraction into `root` raises first for a listing that stopped:
/// the listed entries replayed through the first pass, then `unlisted`, the
/// entry the listing stopped inside, with the error it stopped on there, judged
/// by what extraction checks before its quota and link target.
///
/// `None` where the replay cannot tell, so the listing's error stands.
pub(crate) fn replay_listed_prefix(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    root: &PinnedRoot,
    existing: ExistingFiles,
    unlisted: Option<(&UnlistedEntry, &ArchiveError)>,
) -> Option<ArchiveError> {
    let budget = LookupBudget::for_listing(manifest.entries(), config);
    replay_prefix_within(manifest, config, root, existing, unlisted, &budget)
}

/// [`replay_listed_prefix`] with the lookups `budget` holds.
fn replay_prefix_within(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    root: &PinnedRoot,
    existing: ExistingFiles,
    unlisted: Option<(&UnlistedEntry, &ArchiveError)>,
    budget: &LookupBudget,
) -> Option<ArchiveError> {
    let refusal =
        DryRun::new(manifest, config, root, existing, budget).prefix_refusal(manifest, unlisted);
    // What was concluded after a refused lookup rests on names that were not
    // read.
    refusal.filter(|_| !budget.is_spent())
}

/// The one rule the hints of a run compare names by: that of the volume of
/// `dest`, or the folding one where an entry names a directory below it on
/// which a folding volume is mounted. The tree of the replay decides.
pub(super) fn hint_rule(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    dest: &Path,
) -> NameRule {
    let rule = NameRule::of_volume(dest);
    if rule != NameRule::CaseSensitive {
        return rule;
    }
    let mut asked = HashSet::new();
    let folds = manifest.entries().iter().any(|entry| {
        routed(entry, config, |landing, _| {
            let mut dir = PathBuf::new();
            landing.as_path().components().any(|name| {
                dir.push(name);
                asked.insert(dir.clone())
                    && NameRule::of_mount(&dest.join(&dir)) == Some(NameRule::Host)
            })
        }) == Some(true)
    });
    if folds { NameRule::Host } else { rule }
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
    let mut named_dirs = NamedDirs::of(existing, names, root.dest().as_path());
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

/// The directories the entries so far name, for a run that keeps what exists.
///
/// Such a run passes over a link where a directory stands. An entry may have
/// made that directory under another spelling of the place, through a symlink
/// of the archive or of the destination; then only the names are kept to
/// compare. A directory of the destination needs no note, as the static walk
/// refuses a link over it.
struct NamedDirs<'a> {
    names: NameRule,
    dest: &'a Path,
    /// The symlink entries so far, folded.
    links: HashSet<PathBuf>,
    /// The directories named through no symlink, folded.
    dirs: HashSet<PathBuf>,
    /// The names of the directories named through a symlink, folded.
    through_links: HashSet<OsString>,
    /// Whether a spelled directory is a symlink of the destination.
    standing: HashMap<PathBuf, bool>,
}

impl<'a> NamedDirs<'a> {
    /// `None` for a run that replaces or refuses what exists, which passes over
    /// no link.
    fn of(existing: ExistingFiles, names: NameRule, dest: &'a Path) -> Option<Self> {
        (existing == ExistingFiles::Skip).then(|| Self {
            names,
            dest,
            links: HashSet::new(),
            dirs: HashSet::new(),
            through_links: HashSet::new(),
            standing: HashMap::new(),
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
        if let Some(directory) = directory {
            let folded = folded_path(self.names, directory);
            if self.passes_link(directory, &folded) {
                self.through_links.extend(folded.iter().map(OsString::from));
            } else {
                for prefix in folded.ancestors() {
                    // A directory kept already has its parents kept.
                    if !self.dirs.insert(prefix.to_path_buf()) {
                        break;
                    }
                }
            }
        }
        if matches!(entry.kind, ManifestEntryKind::Symlink { .. }) {
            self.links.insert(folded_path(self.names, &landing));
        }
    }

    /// Whether a symlink entry so far, or one of the destination, is among the
    /// names of `directory`. A name that cannot be inspected counts as one.
    fn passes_link(&mut self, directory: &Path, folded: &Path) -> bool {
        if folded.ancestors().any(|prefix| self.links.contains(prefix)) {
            return true;
        }
        directory
            .ancestors()
            .filter(|prefix| !prefix.is_empty())
            .any(|prefix| {
                if let Some(&link) = self.standing.get(prefix) {
                    return link;
                }
                let link = match self.dest.join(prefix).symlink_metadata() {
                    Ok(metadata) => metadata.is_symlink(),
                    Err(error) => error.kind() != std::io::ErrorKind::NotFound,
                };
                self.standing.insert(prefix.to_path_buf(), link);
                link
            })
    }

    fn may_hold(&self, link: &Path) -> bool {
        let folded = folded_path(self.names, link);
        self.dirs.contains(&folded)
            || folded
                .file_name()
                .is_some_and(|name| self.through_links.contains(name))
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
    /// What the symlinks on the way spent, for a walk that goes on below.
    steps: LinkSteps,
}

impl ReplayFs<'_> {
    /// Walks `dir`, a directory `entry` needs, as the directory walker does.
    fn walk(&self, dir: &Path, entry: &Path, missing: Missing) -> Result<Reached> {
        let mut at = PathBuf::new();
        let mut absent = PathBuf::new();
        let mut walked = PathBuf::new();
        let mut redirected = false;
        let steps = LinkSteps::default();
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
                    at = self.follow(&child, &walked, entry, (missing, by), &steps)?;
                    redirected = true;
                }
            }
        }
        if redirected && missing == Missing::Create {
            let tail = entry.strip_prefix(dir).unwrap_or_else(|_| Path::new(""));
            let limits = LandingLimits::of(PathModel::Host, self.config);
            projected_landing_within_limits(limits, &at.join(&absent), tail)?;
        }
        Ok(Reached {
            dir: at,
            missing: absent,
            steps,
        })
    }

    /// Where the symlink at `child`, spelled `walked`, leads a walk that the
    /// policy of `missing` lets through.
    fn follow(
        &self,
        child: &Path,
        walked: &Path,
        entry: &Path,
        (missing, by): (Missing, OccupiedBy),
        steps: &LinkSteps,
    ) -> Result<PathBuf> {
        let blocked = |blocker: ParentBlocker| blocker.error(entry, walked, by);
        let path = self.dest.as_path().join(child);
        let found = match self.canonicalize_charging(&path, self.dest, steps) {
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

    /// [`FsView::canonicalize`] as part of a path that already spent `steps`.
    fn canonicalize_charging(
        &self,
        path: &Path,
        root: &DestDir,
        steps: &LinkSteps,
    ) -> io::Result<Containment> {
        let outcome = self
            .overlay
            .canonicalize_charging(path, root, steps)
            .and_then(|containment| {
                if let Containment::Within(found) = &containment {
                    self.require_read(found)?;
                }
                Ok(containment)
            });
        self.note_unread(outcome)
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
        self.canonicalize_charging(path, root, &LinkSteps::default())
    }

    fn follow_link_target(
        &self,
        path: &Path,
        start: &Path,
        root: &DestDir,
        steps: &LinkSteps,
    ) -> io::Result<Followed> {
        let outcome = self
            .overlay
            .follow_link_target(path, start, root, steps)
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
    named_dirs: Option<NamedDirs<'a>>,
    policy: OccupantPolicy,
    claims: LandingClaims,
    /// The rule of the destination's volume.
    destination_rule: NameRule,
    /// The rule of each directory asked for a volume mounted there.
    mounted: RefCell<HashMap<PathBuf, Option<NameRule>>>,
    /// Whether the archive alone refuses each entry for a name too long, read
    /// on the first such error.
    too_long: Option<Vec<bool>>,
    /// The collision marks, keyed by folded place, of a run that keeps them.
    marks: Option<Marks>,
    /// The symlinks followed to the hardlink target being opened.
    followed: RefCell<Option<Vec<PathBuf>>>,
    /// What the run made, at the places it lands on.
    tree: VirtualTree,
    /// Parents that resolved to a directory, by their spelling.
    parents: HashMap<PathBuf, PathBuf>,
    /// The directories the run made, below which the destination holds nothing.
    unmade: HashSet<PathBuf>,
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
        manifest: &ArchiveManifest,
        config: &'a SecurityConfig,
        root: &'a PinnedRoot,
        existing: ExistingFiles,
        budget: &'a LookupBudget,
    ) -> Self {
        let dest = root.dest().as_path();
        let names = hint_rule(manifest, config, dest);
        // Only a hardlink consults the claims and the marks, so a run of an
        // archive with none keeps neither.
        let hardlinks = if manifest
            .entries()
            .iter()
            .any(|entry| matches!(entry.kind, ManifestEntryKind::Hardlink { .. }))
        {
            config.allowed.hardlinks
        } else {
            Admit::Refuse
        };
        let destination_rule = NameRule::of_volume(dest);
        Self {
            config,
            root,
            named_dirs: NamedDirs::of(existing, names, dest),
            policy: OccupantPolicy::new(existing, config.repeated_paths),
            destination_rule,
            mounted: RefCell::default(),
            too_long: None,
            marks: (Collisions::of(hardlinks, &config.selection) == Collisions::Tracked)
                .then(Marks::default),
            followed: RefCell::default(),
            claims: LandingClaims::new(hardlinks, &config.selection).folding_as(names),
            tree: VirtualTree::new(
                &VirtualRoot::new(),
                LandingLimits::of(PathModel::Host, config),
                NodeBudget::from_config(config),
                CollisionRecording::Discard,
            )
            .folding_as(destination_rule)
            .judging_mounts(dest),
            parents: HashMap::new(),
            unmade: HashSet::new(),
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
                .within(self.budget)
                .recording(&self.followed),
            dest,
            config: self.config,
            root: self.root,
            unjudged: Cell::new(None),
        }
    }

    /// The first pass over the listed entries, then over `unlisted`. A doubt
    /// leaves later places unknown, so it ends the pass without a refusal.
    fn prefix_refusal(
        mut self,
        manifest: &ArchiveManifest,
        unlisted: Option<(&UnlistedEntry, &ArchiveError)>,
    ) -> Option<ArchiveError> {
        let entries = manifest.entries();
        self.makes_links = entries
            .iter()
            .any(|entry| matches!(entry.kind, ManifestEntryKind::Symlink { .. }));
        let mut deferred = Vec::new();
        for (position, entry) in entries.iter().enumerate() {
            let size = manifest.declared_size(position, entry);
            if let Err(error) = self.first_pass(entry, size, &mut deferred) {
                return self
                    .doubt_of(manifest, position, &error)
                    .is_none()
                    .then_some(error);
            }
            if let Some(dirs) = &mut self.named_dirs {
                dirs.note(entry, self.config);
            }
        }
        let (unlisted, stopped_on) = unlisted?;
        // The listing reads no destination, so a name it stopped on for its
        // length is too long in the archive itself.
        self.unlisted(unlisted, stopped_on).err().filter(|error| {
            Doubt::of(error).is_none() || (is_too_long(error) && is_too_long(stopped_on))
        })
    }

    /// The doubt `error`, raised for the entry at `position`, stands for.
    ///
    /// A name too long for the host is a verdict only where the archive alone
    /// gives it: the replay also resolves by absolute path, which can be too
    /// long only once joined to the destination, and extraction never resolves
    /// that.
    fn doubt_of(
        &mut self,
        manifest: &ArchiveManifest,
        position: usize,
        error: &ArchiveError,
    ) -> Option<Doubt> {
        let doubt = Doubt::of(error)?;
        if !is_too_long(error) {
            return Some(doubt);
        }
        let config = self.config;
        let too_long = self.too_long.get_or_insert_with(|| {
            manifest
                .judgements(config, VolumeIdentity::default())
                .map(|(_, judged)| judged.is_err_and(|refusal| is_too_long(&refusal)))
                .collect()
        });
        (too_long.get(position) != Some(&true)).then_some(doubt)
    }

    /// The name, compression ratio and link policy checks extraction makes on
    /// the entry the listing stopped inside, before it charges its quota or
    /// reads its target; `stopped_on` is the error the listing stopped on.
    fn unlisted(&self, entry: &UnlistedEntry, stopped_on: &ArchiveError) -> Result<()> {
        let Some(unvetted) = self.route(&entry.path, entry.shape)? else {
            return Ok(());
        };
        let landing = unvetted.as_path();
        check_entry_name_limits(
            PathModel::Host,
            landing,
            entry.shape == EntryShape::File,
            self.config,
        )?;
        let view = self.view();
        let vet_parents =
            || view.vet_unwritten_parents(&LandingName::of_unvetted(&unvetted), view.dest);
        match entry.shape {
            EntryShape::Link(LinkKind::Symlink) => {
                entry.size.check_ratio(self.config)?;
                require_symlinks_allowed(self.config)
            }
            EntryShape::Link(LinkKind::Hardlink) => require_hardlinks_allowed(self.config),
            EntryShape::File if !is_extension_allowed(landing, self.config) => vet_parents(),
            // Extraction reserves a file's quota before its ratio, so a quota
            // refusal of the listing stands.
            EntryShape::File | EntryShape::Directory
                if !matches!(stopped_on, ArchiveError::QuotaExceeded { .. }) =>
            {
                vet_parents()?;
                entry.size.check_ratio(self.config)
            }
            EntryShape::File | EntryShape::Directory => Ok(()),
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
                match self.doubt_of(manifest, position, &error) {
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
    fn route<'e>(
        &self,
        path: &'e Path,
        shape: EntryShape,
    ) -> Result<Option<Unvetted<'e, Resolved>>> {
        EntryPath::of(path).require_directory_root(shape.node_kind())?;
        let original = SafePath::<Resolved>::original_name(path, self.config, PathModel::Host)?;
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
        let routed = self.route(&entry.path, entry.kind.shape());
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
                if let Some(plan) = &plan {
                    let target = plan.extracted().map(HardlinkTarget::as_path);
                    self.claims.claim_hardlink(&landing, target);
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
                let limits = LandingLimits::of(PathModel::Host, self.config);
                projected_landing_within_limits(limits, found, tail)?;
            }
            return Ok(found.clone());
        }
        let Reached {
            dir: at, missing, ..
        } = self.view().walk(dir, entry, Missing::Create)?;
        let resolved = if missing.is_empty() {
            at
        } else {
            let made = at.join(missing);
            self.insert(made.clone(), Node::Dir)?;
            self.unmade.insert(made.clone());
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
        let below_made = at.parent().is_some_and(|dir| self.unmade.contains(dir));
        let overlay = self.view().overlay;
        let held = if below_made {
            overlay.delivered(&at)?
        } else {
            overlay.held(&at)?
        };
        Ok((at, held))
    }

    /// The key the marks hold the place `at` under: each name as the volume of
    /// its directory compares it.
    fn key(&self, at: &Path) -> PathBuf {
        let mut dir = PathBuf::new();
        let mut rule = self.destination_rule;
        at.components()
            .map(|component| {
                let name = component.as_os_str();
                let key = rule.name_key(name).into_owned();
                dir.push(name);
                rule = self.rule_in(&dir, rule);
                key
            })
            .collect()
    }

    /// The rule of the names in `dir`, which lies in a directory of rule
    /// `above`.
    fn rule_in(&self, dir: &Path, above: NameRule) -> NameRule {
        *self
            .mounted
            .borrow_mut()
            .entry(dir.to_path_buf())
            .or_insert_with(|| NameRule::of_mount(&self.root.dest().as_path().join(dir)))
            .as_ref()
            .unwrap_or(&above)
    }

    /// Marks `at` as a place several entries landed on.
    fn mark(&mut self, at: &Path) {
        let key = self.key(at);
        if let Some(marks) = &mut self.marks {
            marks.mark(FileIdentity::Unknown, &key);
        }
    }

    /// Marks what an entry was skipped over at `at`, unless it is a directory
    /// or the run did not make it. Returns whether it marked.
    fn mark_skipped(&mut self, at: &Path, held: &Held, by: OccupiedBy) -> bool {
        let marks = self.marks.is_some()
            && by == OccupiedBy::Archive
            && occupant(held) != Occupant::Directory;
        if marks {
            self.mark(at);
        }
        marks
    }

    fn insert(&mut self, at: PathBuf, node: Node) -> Result<()> {
        if at.is_empty() {
            return Ok(());
        }
        let key = self.key(&at);
        if let Some(marks) = &mut self.marks {
            marks.forget(FileIdentity::Unknown, &key);
        }
        let at = SafePath::<Resolved>::from_normalized(at)?;
        match self.tree.check_landing(&at, node) {
            // A file or link that replaces an occupant is what the run does.
            Ok(()) | Err(PlaceError::Conflict(_)) => Ok(()),
            Err(PlaceError::Budget(_)) => Err(ArchiveError::Io(io::Error::other(
                "the replay tree is full",
            ))),
            Err(PlaceError::Landing(refusal)) => Err(refusal.into()),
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
        let Ok(Reached {
            mut dir,
            missing,
            steps,
        }) = view.walk(parent, landing, Missing::Vet)
        else {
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
        match view.canonicalize_charging(&dest.as_path().join(&dir), dest, &steps) {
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
        let mut collided = false;
        if let Some((held, by)) = held {
            let found = occupant(&held);
            match self.on_occupant(EntryShape::File, landing, found, by)? {
                OccupantAction::Skip => {
                    self.mark_skipped(&at, &held, by);
                    return Ok(());
                }
                OccupantAction::Replace(_) => {
                    collided = by == OccupiedBy::Archive;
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
        self.insert(at.clone(), Node::File)?;
        if collided {
            self.mark(&at);
        }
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
        let mut collided = false;
        if let Some((held, by)) = held {
            let found = occupant(&held);
            let shape = EntryShape::Link(LinkKind::Symlink);
            let action = self.on_occupant(shape, landing, found, by)?;
            let OccupantAction::Replace(_) = action else {
                // Two symlinks with one target are one entry twice.
                if !matches!((&held, target), (Held::Symlink(standing), Some(target)) if standing == target)
                {
                    self.mark_skipped(&at, &held, by);
                }
                return Ok(());
            };
            collided = found == Occupant::File && by == OccupiedBy::Archive;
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
        self.insert(at.clone(), link_node(target))?;
        if collided {
            self.mark(&at);
        }
        Ok(())
    }

    /// Where `target`, named by the hardlink `link`, leads right now.
    fn standing_path(&self, link: &Path, target: &Path) -> Result<PathBuf> {
        let view = self.view();
        let dest = self.root.dest();
        let resolved = view.resolve_link_target(link, target, LinkBase::Destination, dest);
        match view.unjudged.get() {
            Some(Doubt::UnreadLink) => return Err(unread_target_error().into()),
            // A file in the way leaves nothing to open either way.
            Some(Doubt::Io) | None => {}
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

    /// Whether `landing` and `target` name one file of the replayed run.
    fn names_one_file(&self, landing: &Path, target: &Path) -> bool {
        let view = self.view();
        let is_file = |path: &Path| {
            let plain = without_current_dirs(path);
            matches!(strict_parents(&view, &plain), Ok(Parents::Directories))
                && matches!(view.overlay.held(&plain), Ok(Some((Held::File, _))))
        };
        self.key(landing) == self.key(target) && is_file(landing) && is_file(target)
    }

    /// Fails where several entries map to `target`, asked before it is opened
    /// as the write phase asks.
    fn require_unambiguous(&self, link: &Path, target: &Path) -> Result<()> {
        let unread = Cell::new(false);
        let follow = |path: &Path| match self.standing_path(link, path) {
            Ok(found) => Some(found),
            Err(error) => {
                if Doubt::of(&error) == Some(Doubt::UnreadLink) {
                    unread.set(true);
                }
                None
            }
        };
        let judged = self.claims.require_unambiguous(
            link,
            target,
            &DiskLinks::Standing {
                follow: &follow,
                same_file: &|landing, path| self.names_one_file(landing, path),
            },
        );
        judged.map_err(|error| {
            if unread.get() {
                unread_target_error().into()
            } else {
                error
            }
        })
    }

    /// The symlinks `followed` to a hardlink target, as the marks see them.
    fn trail(&mut self, followed: &[PathBuf]) -> Trail {
        let keys: Vec<PathBuf> = followed.iter().map(|link| self.key(link)).collect();
        let Some(marks) = &mut self.marks else {
            return Trail::default();
        };
        marks.begin_walk();
        for key in keys {
            marks.follow(FileIdentity::Unknown, &key);
        }
        marks.end_walk()
    }

    /// The second pass: the hardlink at `link` under `plan`.
    fn hardlink(&mut self, link: &Path, plan: &HardlinkPlan) -> Result<()> {
        let target = plan.require_extracted()?;
        self.require_unambiguous(link, target.as_path())?;
        *self.followed.borrow_mut() = self.marks.is_some().then(Vec::new);
        let opened = self.open_target(link, target);
        let followed = self.followed.take().unwrap_or_default();
        let (landing, kind, by) = opened?;
        self.claims.require_written(
            link,
            target.as_path(),
            &landing,
            kind,
            || by == OccupiedBy::Archive,
            |_| false,
        )?;
        let trail = self.trail(&followed);
        let source_key = self.key(&landing);
        let collided = self
            .marks
            .as_ref()
            .is_some_and(|marks| marks.holds(FileIdentity::Unknown, &source_key));
        if kind == OpenedKind::Regular && (trail.crossed_collision() || collided) {
            return Err(ambiguous_target(link, target.as_path()));
        }
        if kind == OpenedKind::Directory {
            return Err(Malformation::HardlinkTargetDirectory {
                target: target.as_path().to_path_buf(),
            }
            .into());
        }
        if let Some(marks) = &mut self.marks {
            let source = LinkSource {
                link: link.to_path_buf(),
                target: target.as_path().to_path_buf(),
            };
            marks.note_source(FileIdentity::Unknown, &source_key, &trail, &source);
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
                OccupantAction::Skip => {
                    let key = self.key(&at);
                    let own_target = (FileIdentity::Unknown, source_key.as_path());
                    // Over its own target a hardlink repeats what it finds.
                    if !trail.passes(FileIdentity::Unknown, &key, own_target)
                        && self.mark_skipped(&at, &held, by)
                        && let Some(source) = self
                            .marks
                            .as_ref()
                            .and_then(|marks| marks.source_of(FileIdentity::Unknown, &key))
                    {
                        return Err(ambiguous_target(&source.link, &source.target));
                    }
                }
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
        Ok(())
    }
}

/// Whether another entry writes where a hardlink lands, under the names
/// `names` compares. Such a link is refused or skipped as the run goes.
fn hardlink_over_another_entry(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    names: NameRule,
) -> bool {
    let written = |entry: &ArchiveEntry| {
        routed(entry, config, |landing, left_out| {
            (!left_out).then(|| folded_path(names, landing.as_path()))
        })
        .flatten()
    };
    let is_hardlink =
        |entry: &&ArchiveEntry| matches!(entry.kind, ManifestEntryKind::Hardlink { .. });
    let mut claims: HashMap<PathBuf, usize> = manifest
        .entries()
        .iter()
        .filter(is_hardlink)
        .filter_map(written)
        .map(|landing| (landing, 0))
        .collect();
    !claims.is_empty()
        && manifest
            .entries()
            .iter()
            .filter_map(written)
            .any(|landing| {
                claims.get_mut(&landing).is_some_and(|count| {
                    *count = count.saturating_add(1);
                    *count > 1
                })
            })
}

/// Whether only a replay can tell what some hardlink entry does: another entry
/// writes where it lands, or its target is not certainly a file the run writes
/// before it makes the link.
///
/// `landings` are what the listing says extraction creates; `declared` is the
/// existing-files policy the caller declared; `names` are compared as the
/// volumes of the destination may.
pub(super) fn hardlink_in_doubt(
    manifest: &ArchiveManifest,
    landings: &[crate::inspection::Landing<'_>],
    config: &SecurityConfig,
    declared: Option<ExistingFiles>,
    names: NameRule,
) -> bool {
    if !config.allowed.hardlinks.is_allowed() {
        return false;
    }
    if hardlink_over_another_entry(manifest, config, names) {
        return true;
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::assert_matches;

    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_listed_prefix_out_of_lookups_names_no_refusal() {
        use crate::ArchiveType;
        use crate::listed::destination::open_destination;

        let dest = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/", dest.path().join("x")).unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let root = open_destination(dest.path()).unwrap().unwrap();
        let mut manifest = ArchiveManifest::new(ArchiveType::Tar);
        let link = ManifestEntryKind::Symlink {
            target: LinkTarget::Recorded("x".into()),
        };
        manifest
            .add_entry(ArchiveEntry::new("l".into(), link))
            .unwrap();
        let refusal = |budget: LookupBudget| {
            replay_prefix_within(
                &manifest,
                &config,
                &root,
                ExistingFiles::Skip,
                None,
                &budget,
            )
        };

        assert_matches!(
            refusal(LookupBudget::for_listing(manifest.entries(), &config)),
            Some(ArchiveError::SymlinkEscape { .. })
        );
        assert_matches!(refusal(LookupBudget::new(0)), None);
    }
}
