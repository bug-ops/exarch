//! Where the entries of a listed archive land under the destination.
//!
//! A front end that wants to know which host paths an extraction would write
//! (for a conflict pre-check, say) must not re-implement the entry-to-path
//! mapping: it differs in the details that matter (Windows drive prefixes,
//! `./` and leading separators, symlinked parents, non-file entries). This
//! module derives the landing from the same validation and projection that
//! `verify` and the sink use.

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::DestinationStep;
use crate::EntrySelection;
use crate::ExistingFiles;
use crate::Malformation;
use crate::OccupiedBy;
use crate::RepeatedPaths;
use crate::Result;
use crate::SecurityConfig;
use crate::SkipKind;
use crate::Uncompressed;
use crate::closed_enum::closed_enum;
use crate::error::Violation;
use crate::formats::common::check_entry_name_limits;
use crate::formats::common::is_extension_allowed;
use crate::formats::common::require_symlink_creation;
use crate::formats::common::stored_target_too_long;
use crate::formats::file_identity::FileIdentity;
use crate::formats::file_identity::identity_of;
use crate::formats::occupant::OccupiedSite;
use crate::formats::occupant::is_run_duplicate;
use crate::formats::occupant::refuse_unless_duplicate;
use crate::formats::occupant::replaces_symlink;
use crate::formats::occupant::tree_occupant_refusal;
use crate::formats::run_record::Maker;
use crate::inspection::manifest::ArchiveEntry;
use crate::inspection::manifest::ArchiveManifest;
use crate::inspection::manifest::LinkTarget;
use crate::inspection::manifest::ManifestEntryKind;
use crate::inspection::overlay::LookupBudget;
use crate::inspection::overlay::Overlay;
use crate::listed::destination::DestinationProbe;
use crate::listed::destination::LaterLandings;
use crate::security::EntrySize;
use crate::security::context::ValidationContext;
use crate::security::fs_view::CollisionRecording;
use crate::security::fs_view::Conflict;
use crate::security::fs_view::FsView;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::ModelRoot;
use crate::security::fs_view::NameRule;
use crate::security::fs_view::Node;
use crate::security::fs_view::NodeBudget;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::PlaceError;
use crate::security::fs_view::Placement;
use crate::security::fs_view::VirtualRoot;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::first_blocking_ancestor;
use crate::security::hardlink::HardlinkPlan;
use crate::security::hardlink::HardlinkTarget;
use crate::security::hardlink::LinkNames;
use crate::security::hardlink::LinkedTarget;
use crate::security::hardlink::check_mapped_in;
use crate::security::hardlink::require_hardlinks_allowed;
use crate::security::hardlink::settle_on_tree;
use crate::security::quota::LandedSizes;
use crate::security::quota::QuotaTracker;
use crate::security::validator::Gated;
use crate::security::validator::NodeKind;
use crate::security::validator::route_validated;
use crate::selection::Claimant;
use crate::selection::Collisions;
use crate::selection::EntryShape;
use crate::selection::LandingClaims;
use crate::selection::LandingName;
use crate::selection::LeftOut;
use crate::selection::SelectionRun;
use crate::selection::follow_links;
use crate::sink::place_error;
use crate::sink::resolved_link_target;
use crate::types::DestDir;
use crate::types::SafePath;
use crate::types::SafeSymlink;
use crate::types::safe_path::Resolved;
use crate::types::safe_path::Unvetted;
use crate::types::safe_symlink::require_symlinks_allowed;

/// The destination-relative path an entry lands at, derived lexically.
///
/// The path is relative and normalized (no root, drive prefix, `.` or `..`),
/// its name lengths fit the host, and every symlink among the earlier entries
/// it passes through has been resolved. It is a **lexical** answer: it says
/// nothing about what already exists on disk, so it does not claim that
/// writing there stays inside the destination. A caller that acts on the
/// filesystem must still use `symlink_metadata` and the extraction itself for
/// containment.
///
/// # Examples
///
/// ```
/// use exarch_core::ArchiveEntry;
/// use exarch_core::ArchiveManifest;
/// use exarch_core::ArchiveType;
/// use exarch_core::ManifestEntryKind;
/// use exarch_core::SecurityConfig;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut manifest = ArchiveManifest::new(ArchiveType::Tar);
/// manifest.add_entry(ArchiveEntry::new(
///     "./a/b.txt".into(),
///     ManifestEntryKind::Directory,
/// ))?;
/// let config = SecurityConfig::default();
/// let landed: Vec<_> = manifest.landing_paths(&config).collect();
/// assert_eq!(landed[0].1.as_path(), std::path::Path::new("a/b.txt"));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LandingPath(PathBuf);

impl LandingPath {
    /// The relative path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Consumes the value and returns the relative path.
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl AsRef<Path> for LandingPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// What extraction does with a listed entry.
///
/// # Examples
///
/// ```
/// use exarch_core::ArchiveEntry;
/// use exarch_core::ArchiveManifest;
/// use exarch_core::ArchiveType;
/// use exarch_core::Disposition;
/// use exarch_core::ManifestEntryKind;
/// use exarch_core::SecurityConfig;
/// use exarch_core::SkipKind;
/// use std::assert_matches;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let config = SecurityConfig::default().try_add_include("a")?;
/// let mut manifest = ArchiveManifest::with_selection(ArchiveType::Tar, config.selection.clone());
/// manifest.add_entry(ArchiveEntry::new(
///     "a/x".into(),
///     ManifestEntryKind::Directory,
/// ))?;
/// manifest.add_entry(ArchiveEntry::new(
///     "b/y".into(),
///     ManifestEntryKind::Directory,
/// ))?;
/// let dispositions: Vec<_> = manifest.dispositions(&config).map(|(_, d)| d).collect();
/// assert_matches!(dispositions[0], Disposition::Extract(_));
/// assert_matches!(dispositions[1], Disposition::Skip(SkipKind::NotSelected));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// The entry is extracted and lands here.
    Extract(LandingPath),
    /// The entry is validated but not extracted, for this reason.
    Skip(SkipKind),
    /// The entry is refused by validation or policy, or cannot be placed.
    Refuse,
}

closed_enum! {
    /// Which way a [`Disposition`] went, without its payload.
    ///
    /// The string form is stable and shared by every front end.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::DispositionKind;
    ///
    /// assert_eq!(DispositionKind::Skip.as_str(), "skip");
    /// assert_eq!(DispositionKind::NAMES, &["extract", "skip", "refuse"]);
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[non_exhaustive]
    pub enum DispositionKind {
        /// The entry is extracted
        Extract => "extract",
        /// The entry is validated but left out
        Skip => "skip",
        /// The entry is refused by validation or policy, or cannot be placed
        Refuse => "refuse",
    }
}

impl Disposition {
    /// Which way this disposition went.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::Disposition;
    /// use exarch_core::DispositionKind;
    /// use exarch_core::SkipKind;
    ///
    /// assert_eq!(
    ///     Disposition::Skip(SkipKind::NotSelected).kind(),
    ///     DispositionKind::Skip
    /// );
    /// assert_eq!(Disposition::Refuse.kind(), DispositionKind::Refuse);
    /// ```
    #[must_use]
    pub const fn kind(&self) -> DispositionKind {
        match self {
            Self::Extract(_) => DispositionKind::Extract,
            Self::Skip(_) => DispositionKind::Skip,
            Self::Refuse => DispositionKind::Refuse,
        }
    }
}

/// What put a path in the landing set.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum LandingKind<'a> {
    /// An archive entry lands here.
    Entry(&'a ArchiveEntry),
    /// No entry names this path, but extraction creates it as a parent
    /// directory of one that lands below it.
    ImplicitParent,
}

/// A path extraction creates, with what put it there.
#[derive(Debug, Clone)]
pub struct Landing<'a> {
    path: LandingPath,
    kind: LandingKind<'a>,
}

impl<'a> Landing<'a> {
    /// Where the path lands.
    #[must_use]
    pub const fn path(&self) -> &LandingPath {
        &self.path
    }

    /// Whether an entry or an implied parent directory lands here.
    #[must_use]
    pub const fn kind(&self) -> LandingKind<'a> {
        self.kind
    }
}

/// How the destination volume tells two landings apart, which decides which
/// repeated names extraction skips as duplicates.
///
/// Extraction under [`ExistingFiles::Refuse`]
/// skips an entry that names a path an earlier file or symlink of the same run
/// created. It recognizes that occupant by file identity where the volume has
/// one, which is exact on a case-insensitive host: `x` then `X` is one
/// landing. On a volume without file identities (Windows volumes without
/// `FileIdInfo`) it falls back to the landing path as the archive spelled it,
/// so a repeat spelled differently (`x` then `X`, `d/x` then `D/x`, or `l/x`
/// then `d/x` through an archive symlink `l` to `d`) is refused instead of
/// skipped. A listing has no destination to ask, so
/// [`ArchiveManifest::dispositions_on`] takes this as input, and
/// [`of_destination`](Self::of_destination) learns it from the destination
/// the caller names. Without a destination a listing keeps the default.
///
/// # Examples
///
/// ```
/// use exarch_core::VolumeIdentity;
///
/// assert_eq!(VolumeIdentity::default(), VolumeIdentity::FileIds);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum VolumeIdentity {
    /// The volume gives every entry a file identity, as every Unix file system,
    /// NTFS and `ReFS` do. A repeated name is a duplicate whatever its
    /// spelling.
    #[default]
    FileIds,
    /// The volume gives no file identity, so a repeat counts as a duplicate
    /// only when the archive spells the path exactly as the earlier entry did;
    /// any other spelling of an occupied landing is refused.
    LandingPaths,
}

impl VolumeIdentity {
    /// The identity basis of the volume that holds `destination`.
    ///
    /// Probes the nearest existing ancestor of `destination`, resolved through
    /// symlinks, junctions and mount points first so the volume asked is the
    /// one extraction writes to, not the one that holds a link to it. A volume
    /// that reports no file id for its directory yields
    /// [`LandingPaths`](Self::LandingPaths); every Unix file system, NTFS and
    /// `ReFS` yield [`FileIds`](Self::FileIds). Nothing is created or written.
    ///
    /// # Errors
    ///
    /// [`ArchiveError::DestinationNotAccessible`] naming `destination` when no
    /// ancestor of it can be resolved or probed.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::VolumeIdentity;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dir = std::env::temp_dir();
    /// let volume = VolumeIdentity::of_destination(&dir.join("not-yet-created"))?;
    /// # let _ = volume;
    /// # Ok(())
    /// # }
    /// ```
    pub fn of_destination(destination: &Path) -> Result<Self> {
        nearest_existing_ancestor(destination)
            .and_then(|existing| identity_of(&existing))
            .map(Self::from_identity)
            .map_err(|error| {
                ArchiveError::destination_not_accessible(
                    destination,
                    DestinationStep::Resolve,
                    error,
                )
            })
    }

    /// The identity basis for an optional destination: the default
    /// [`FileIds`](Self::FileIds) when there is none, otherwise
    /// [`of_destination`](Self::of_destination).
    ///
    /// # Errors
    ///
    /// As [`of_destination`](Self::of_destination).
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::VolumeIdentity;
    ///
    /// assert_eq!(VolumeIdentity::of_optional(None)?, VolumeIdentity::FileIds);
    /// # Ok::<(), exarch_core::ArchiveError>(())
    /// ```
    pub fn of_optional(destination: Option<&Path>) -> Result<Self> {
        destination.map_or_else(|| Ok(Self::default()), Self::of_destination)
    }

    const fn from_identity(identity: FileIdentity) -> Self {
        match identity {
            FileIdentity::Known(_) => Self::FileIds,
            FileIdentity::Unknown => Self::LandingPaths,
        }
    }
}

/// The canonical form of the closest ancestor of `path` (or `path` itself)
/// that exists; a relative `path` is resolved against the working directory.
///
/// A missing component below an existing file is an error, as on Unix where
/// the lookup itself fails: Windows reports such a path as not found.
fn nearest_existing_ancestor(path: &Path) -> std::io::Result<PathBuf> {
    for (skipped, candidate) in path.ancestors().enumerate() {
        let candidate = if candidate.is_empty() {
            Path::new(".")
        } else {
            candidate
        };
        match std::fs::canonicalize(candidate) {
            Ok(canonical) if skipped > 0 && !canonical.is_dir() => {
                return Err(std::io::ErrorKind::NotADirectory.into());
            }
            Ok(canonical) => return Ok(canonical),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::ErrorKind::NotFound.into())
}

/// What a listing remembers of the run so far to judge the next entry.
struct JudgeRun {
    keys: RunKeys,
    claims: LandingClaims,
}

impl JudgeRun {
    fn new(
        config: &SecurityConfig,
        selection: &EntrySelection,
        volume: VolumeIdentity,
        names: NameRule,
    ) -> Self {
        Self {
            keys: RunKeys::new(volume),
            claims: LandingClaims::new(config.allowed.hardlinks, selection).folding_as(names),
        }
    }
}

/// The tree a listing judges entries against: what earlier entries created,
/// detached from any destination. A file stays under a later symlink unless
/// `existing` says extraction replaces it. Names are compared as `names` says.
fn listing_tree(
    root: &VirtualRoot,
    config: &SecurityConfig,
    selection: &EntrySelection,
    existing: Option<ExistingFiles>,
    names: NameRule,
) -> VirtualTree {
    let tree = VirtualTree::new(
        root,
        PathModel::Host,
        NodeBudget::from_config(config),
        CollisionRecording::Discard,
    )
    .tracking_collisions(Collisions::of(config.allowed.hardlinks, selection))
    .folding_as(names);
    if existing == Some(ExistingFiles::Overwrite) {
        tree
    } else {
        tree.keeping_files_under_links()
    }
}

/// Appends to `out` the parents of `landing` that `seen` lacks, outermost
/// first, then `entry` at `landing`, and records them all as seen.
pub(crate) fn push_with_parents<'a>(
    out: &mut Vec<Landing<'a>>,
    seen: &mut HashSet<PathBuf>,
    landing: LandingPath,
    entry: &'a ArchiveEntry,
) {
    // `seen` is closed under ancestors (a path is inserted only after its
    // parents), so the first ancestor already in it ends the walk and only new
    // parents allocate.
    let fresh: Vec<PathBuf> = landing
        .as_path()
        .ancestors()
        .skip(1)
        .filter(|p| !p.is_empty())
        .take_while(|p| !seen.contains(*p))
        .map(Path::to_path_buf)
        .collect();
    for parent in fresh.into_iter().rev() {
        seen.insert(parent.clone());
        out.push(Landing {
            path: LandingPath(parent),
            kind: LandingKind::ImplicitParent,
        });
    }
    seen.insert(landing.as_path().to_path_buf());
    out.push(Landing {
        path: landing,
        kind: LandingKind::Entry(entry),
    });
}

/// The paths the run created, in the spelling extraction records them under
/// when the volume gives no file identities.
enum RunKeys {
    Identity,
    Spelling(HashSet<PathBuf>),
}

impl RunKeys {
    fn new(volume: VolumeIdentity) -> Self {
        match volume {
            VolumeIdentity::FileIds => Self::Identity,
            VolumeIdentity::LandingPaths => Self::Spelling(HashSet::new()),
        }
    }

    /// Records the entry spelled `rel`; extraction keys only what an entry
    /// itself creates, never its parent directories.
    fn note(&mut self, rel: &Path) {
        if let Self::Spelling(spelled) = self {
            spelled.insert(rel.to_path_buf());
        }
    }

    fn made_here(&self, rel: &Path) -> bool {
        match self {
            Self::Identity => true,
            Self::Spelling(spelled) => spelled.contains(rel),
        }
    }

    fn maker(&self, rel: &Path) -> Maker {
        if self.made_here(rel) {
            Maker::Run
        } else {
            Maker::Unknown
        }
    }
}

/// Skips a repeat of an entry the run made, refuses an occupant it did not.
fn skip_duplicate(
    shape: EntryShape,
    held: Occupant,
    rel: &Path,
    keys: &RunKeys,
) -> Result<Disposition> {
    refuse_unless_duplicate(
        shape,
        rel,
        Some(held),
        || keys.made_here(rel),
        OccupiedSite::Detached,
    )
    .map(|_| Disposition::Skip(SkipKind::Duplicate))
}

/// Refuses `shape` over `held` as extraction does when repeated paths are
/// refused; a listing holds only what earlier entries delivered.
fn refuse_tree_repeat(
    shape: EntryShape,
    held: Occupant,
    rel: &Path,
    keys: &RunKeys,
    repeats: RepeatedPaths,
) -> Result<()> {
    repeats.refuse_repeat(shape, rel, held, || keys.maker(rel), OccupiedSite::Detached)
}

impl ArchiveManifest {
    /// The entries extraction would create, each with where it lands.
    ///
    /// Entries are judged in archive order against a model of what earlier
    /// entries created, so a path through an earlier symlink is resolved the
    /// way extraction resolves it. An entry that extraction would not create
    /// is left out: one the validation refuses (traversal, a banned
    /// component, a symlink or hardlink the config disallows, a symlink whose
    /// target escapes), one that cannot be placed (a conflict with an earlier
    /// entry, a landing longer than the host allows) and a regular file the
    /// extension allowlist skips. Every other kind of entry is covered, not
    /// only regular files.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::ArchiveEntry;
    /// use exarch_core::ArchiveManifest;
    /// use exarch_core::ArchiveType;
    /// use exarch_core::ManifestEntryKind;
    /// use exarch_core::SecurityConfig;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut manifest = ArchiveManifest::new(ArchiveType::Tar);
    /// manifest.add_entry(ArchiveEntry::new(
    ///     "../evil".into(),
    ///     ManifestEntryKind::Directory,
    /// ))?;
    /// let config = SecurityConfig::default();
    /// assert_eq!(manifest.landing_paths(&config).count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn landing_paths<'a>(
        &'a self,
        config: &SecurityConfig,
    ) -> impl Iterator<Item = (&'a ArchiveEntry, LandingPath)> + use<'a> {
        self.dispositions(config)
            .filter_map(|(entry, disposition)| match disposition {
                Disposition::Extract(landing) => Some((entry, landing)),
                Disposition::Skip(_) | Disposition::Refuse => None,
            })
    }

    /// Every entry, with what extraction does with it: where it lands, why it
    /// is left out, or that it is refused.
    ///
    /// The selection is the one the manifest was listed with
    /// ([`selection`](Self::selection)), never one taken from `config`, so the
    /// answer cannot disagree with the listing; `config` supplies the limits
    /// and policies. An entry the validation or the policy refuses, or that
    /// cannot be placed, is [`Disposition::Refuse`];
    /// [`landing_paths`](Self::landing_paths) is the extracted subset of this.
    ///
    /// An entry is skipped as [`SkipKind::NotSelected`] when the selection
    /// leaves it out, as [`SkipKind::StrippedAway`] when stripping removes its
    /// whole path, and as [`SkipKind::ExtensionNotAllowed`] when it is a
    /// regular file the allowlist excludes, under the first reason that
    /// applies.
    ///
    /// The answer models extraction under
    /// [`ExistingFiles::Refuse`], not the library
    /// default [`ExistingFiles::Skip`], with the rule
    /// extraction itself applies: an entry that names a path an earlier file or
    /// symlink of the archive took is [`SkipKind::Duplicate`] (a symlink only
    /// where the host creates symlinks), and a file or link over a directory
    /// the archive made is refused. A symlink entry is refused where the host
    /// cannot create symlinks. Under
    /// [`ExistingFiles::Overwrite`] extraction
    /// replaces the earlier file instead.
    pub fn dispositions<'a>(
        &'a self,
        config: &SecurityConfig,
    ) -> impl Iterator<Item = (&'a ArchiveEntry, Disposition)> + use<'a> {
        self.dispositions_on(config, VolumeIdentity::default())
    }

    /// [`dispositions`](Self::dispositions) for a destination volume that
    /// identifies landings as `volume` says.
    ///
    /// Only the repeated-name answers differ: under
    /// [`VolumeIdentity::LandingPaths`] a repeat the archive spells differently
    /// from the earlier entry is [`Disposition::Refuse`], as extraction on such
    /// a volume refuses it. [`VolumeIdentity::of_destination`] learns the
    /// volume of a destination path.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::ArchiveEntry;
    /// use exarch_core::ArchiveManifest;
    /// use exarch_core::ArchiveType;
    /// use exarch_core::Disposition;
    /// use exarch_core::ManifestEntryKind;
    /// use exarch_core::SecurityConfig;
    /// use exarch_core::SkipKind;
    /// use exarch_core::Uncompressed;
    /// use exarch_core::VolumeIdentity;
    /// use std::assert_matches;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut manifest = ArchiveManifest::new(ArchiveType::Tar);
    /// for _ in 0..2 {
    ///     let file = ManifestEntryKind::File {
    ///         size: Uncompressed(1),
    ///     };
    ///     manifest.add_entry(ArchiveEntry::new("x".into(), file))?;
    /// }
    /// let config = SecurityConfig::default();
    /// let judged: Vec<_> = manifest
    ///     .dispositions_on(&config, VolumeIdentity::LandingPaths)
    ///     .map(|(_, d)| d)
    ///     .collect();
    /// assert_matches!(judged[1], Disposition::Skip(SkipKind::Duplicate));
    /// # Ok(())
    /// # }
    /// ```
    pub fn dispositions_on<'a>(
        &'a self,
        config: &SecurityConfig,
        volume: VolumeIdentity,
    ) -> impl Iterator<Item = (&'a ArchiveEntry, Disposition)> + use<'a> {
        self.judgements(config, volume)
            .map(|(entry, judged)| (entry, judged.unwrap_or(Disposition::Refuse)))
    }

    /// [`dispositions_on`](Self::dispositions_on) with the reason an entry is
    /// refused, the error extraction raises for it.
    pub(crate) fn judgements<'a>(
        &'a self,
        config: &SecurityConfig,
        volume: VolumeIdentity,
    ) -> impl Iterator<Item = (&'a ArchiveEntry, Result<Disposition>)> + use<'a> {
        self.judge_entries(config, volume, NameRule::Host, None)
            .into_iter()
    }

    /// Charges `quota`, which holds the listed entries, the bytes an extraction
    /// into an empty destination copies for each hardlink it creates.
    ///
    /// Repeated names are kept first, as under the default existing-files
    /// policy, which a listing is not told; under
    /// [`ExistingFiles::Overwrite`] extraction copies the last one instead.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::QuotaExceeded`] at the first link over a limit.
    pub(crate) fn charge_hardlinks(
        &self,
        config: &SecurityConfig,
        quota: &mut QuotaTracker,
    ) -> Result<()> {
        let mut copies = Vec::new();
        let judged = self.judge_entries(
            config,
            VolumeIdentity::default(),
            NameRule::Host,
            Some(&mut copies),
        );
        let mut sizes = LandedSizes::default();
        for (entry, judgement) in &judged {
            if let (ManifestEntryKind::File { size }, Ok(Disposition::Extract(landing))) =
                (&entry.kind, judgement)
            {
                sizes.keep_first(landing.as_path(), size.0);
            }
        }
        for (link, source) in copies {
            if let Some(size) = sizes.get(&source) {
                quota.charge_copy(size, config)?;
                sizes.keep_first(&link, size);
            }
        }
        Ok(())
    }

    /// [`Self::judgements`], collecting into `copies` the landing of every
    /// hardlink extraction creates and of the file it copies, in the order
    /// extraction creates them.
    fn judge_entries<'a>(
        &'a self,
        config: &SecurityConfig,
        volume: VolumeIdentity,
        names: NameRule,
        mut copies: Option<&mut Vec<(PathBuf, PathBuf)>>,
    ) -> Vec<(&'a ArchiveEntry, Result<Disposition>)> {
        let root = VirtualRoot::new();
        let selection = self.selection();
        let mut tree = listing_tree(&root, config, selection, None, names);
        let mut state = JudgeRun::new(config, selection, volume, names);
        // Extraction validates every path at the entry's own position but
        // creates hardlinks after every other entry, so a target that appears
        // later in the archive still exists and a leaf an earlier entry
        // occupies is a duplicate, not a path to resolve.
        let mut judged: Vec<Judged> = Vec::with_capacity(self.entries().len());
        for entry in self.entries() {
            judged.push(
                match first_pass(entry, selection, &state.claims, config, &root, &tree) {
                    Ok(FirstPass::Hardlink(unvetted, checked)) => {
                        let plan = HardlinkPlan::from(checked);
                        state.claims.claim_hardlink(
                            unvetted.as_path(),
                            plan.extracted().map(HardlinkTarget::as_path),
                        );
                        Judged::Deferred(unvetted.into_owned(), plan)
                    }
                    Ok(FirstPass::Place(unvetted)) => {
                        Judged::Done(vet(&unvetted, config, &root, &tree).and_then(|safe| {
                            land(entry, &safe, config, &root, &mut tree, &mut state)
                        }))
                    }
                    Ok(FirstPass::Skip(kind)) => Judged::Done(Ok(Disposition::Skip(kind))),
                    Err(error) => Judged::Done(Err(error)),
                },
            );
        }
        for deferred in &judged {
            if let Judged::Deferred(unvetted, plan) = deferred {
                let target = plan.extracted().map(HardlinkTarget::as_path);
                tree.claim_hardlink_place(unvetted.as_path(), target);
            }
        }
        self.entries()
            .iter()
            .zip(judged)
            .map(|(entry, judged)| {
                let judgement = match judged {
                    Judged::Done(judgement) => judgement,
                    Judged::Deferred(unvetted, plan) => {
                        let names = LinkNames {
                            entry: &entry.path,
                            landing: unvetted.as_path(),
                        };
                        let mut source = None;
                        let judgement =
                            settle_on_tree(names, &plan, &state.claims, &root, config, &tree)
                                .and_then(|target| {
                                    let link = unvetted.as_path();
                                    source = copies.as_ref().and_then(|_| {
                                        resolved_link_target(link, target.as_path(), &root, &tree)
                                            .ok()
                                    });
                                    vet(&unvetted, config, &root, &tree)
                                })
                                .and_then(|safe| {
                                    land(entry, &safe, config, &root, &mut tree, &mut state)
                                });
                        if let (Ok(Disposition::Extract(landing)), Some(source), Some(copies)) =
                            (&judgement, source, copies.as_deref_mut())
                        {
                            copies.push((landing.as_path().to_path_buf(), source));
                        }
                        judgement
                    }
                };
                (entry, judgement)
            })
            .collect()
    }

    /// The first refusal a TAR or ZIP extraction raises at an entry's own
    /// position (name, selection, compression ratio, policy, link target,
    /// landing) under the `existing` files policy; `None` when no entry is
    /// refused that way.
    ///
    /// The entries may be a prefix of the archive, so a listing that stopped
    /// early can still say what extraction would refuse first; `unlisted` is
    /// the entry it stopped inside and the error it stopped on, judged after
    /// them by what extraction checks before quota and link target. The answer
    /// is `None` from the first entry
    /// whose effect on an earlier one is unknown (a repeat that may replace,
    /// with `existing` unknown), and from a symlink whose target the listing
    /// did not read, which extraction must read first. Refusals of the second
    /// hardlink pass and quota refusals are never returned. The content of the
    /// destination is known only through `destination`, which judges each
    /// entry that passed and answers for a refusal below an archive symlink,
    /// and judging ends at a link it keeps out; nothing is written.
    pub(crate) fn first_pass_refusal(
        &self,
        config: &SecurityConfig,
        existing: Option<ExistingFiles>,
        destination: Option<&mut DestinationProbe<'_>>,
        unlisted: Option<(&UnlistedEntry, &ArchiveError)>,
    ) -> Option<ArchiveError> {
        let budget = LookupBudget::for_listing(self.entries(), config);
        self.first_pass_within(config, existing, destination, unlisted, &budget)
    }

    /// [`first_pass_refusal`](Self::first_pass_refusal), whose walks of link
    /// targets make no more lookups than `budget` holds. A pass that runs out
    /// says nothing, which leaves the listing's own error standing.
    fn first_pass_within(
        &self,
        config: &SecurityConfig,
        existing: Option<ExistingFiles>,
        mut destination: Option<&mut DestinationProbe<'_>>,
        unlisted: Option<(&UnlistedEntry, &ArchiveError)>,
        budget: &LookupBudget,
    ) -> Option<ArchiveError> {
        let root = VirtualRoot::new();
        let selection = self.selection();
        let names = destination
            .as_deref()
            .map_or(NameRule::Host, DestinationProbe::names);
        let mut tree = listing_tree(&root, config, selection, existing, names);
        let mut state = JudgeRun::new(config, selection, VolumeIdentity::default(), names);
        for (index, entry) in self.entries().iter().enumerate() {
            let size = self.declared_size(index, entry);
            let shape = entry.kind.shape();
            let unvetted = match screen(
                &entry.path,
                shape,
                selection,
                Some(&state.claims),
                config,
                &root,
                &tree,
            ) {
                Ok(Gated::Admit(unvetted)) => unvetted,
                Ok(Gated::Skip(_)) => match destination.as_deref().and_then(|probe| {
                    left_out_parents_refusal(probe, &entry.path, shape, selection, config)
                }) {
                    Some(refusal) => return Some(refusal),
                    None => continue,
                },
                Err(error) => return Some(error),
            };
            // Extraction checks a symlink's ratio before its policy and target.
            if matches!(entry.kind, ManifestEntryKind::Symlink { .. })
                && let Err(error) = size.check_ratio(config)
            {
                return Some(error);
            }
            let alone = check_link_target(entry, &unvetted, selection, config, &root, &tree);
            let merged = merged_view(destination.as_deref(), &tree, existing, budget);
            match merged_verdict(
                merged.as_ref().map(|(dest, overlay)| (*dest, overlay)),
                entry,
                &unvetted,
                alone,
                selection,
                config,
                budget,
            ) {
                ControlFlow::Break(outcome) => return outcome,
                ControlFlow::Continue(Some(_)) => continue,
                ControlFlow::Continue(None) => {}
            }
            if is_unread_symlink(&entry.kind) {
                return None;
            }
            let safe = match vet(&unvetted, config, &root, &tree) {
                Ok(safe) => safe,
                Err(error) => {
                    return refusal_below(
                        unvetted.as_path(),
                        shape,
                        error,
                        &root,
                        &tree,
                        destination.as_deref(),
                    );
                }
            };
            if checks_ratio_before_repeat(&entry.kind, safe.as_path(), config)
                && let Err(error) = size.check_ratio(config)
            {
                return Some(error);
            }
            match repeat_over(&entry.kind, safe.as_path(), &tree, existing, config) {
                Repeat::Judged => {}
                Repeat::Skipped => continue,
                Repeat::KeptSymlink => {
                    return Some(replaces_symlink(safe.as_path(), OccupiedBy::Archive));
                }
                Repeat::Unknown => return None,
            }
            if let ControlFlow::Break(outcome) = place_and_ask(
                entry,
                &safe,
                config,
                &root,
                &mut tree,
                &mut state,
                destination.as_deref_mut(),
            ) {
                return outcome;
            }
        }
        let (unlisted, stopped_on) = unlisted?;
        unlisted_refusal(
            unlisted,
            stopped_on,
            selection,
            config,
            &root,
            &tree,
            destination.as_deref(),
        )
    }

    /// Everything extraction would create, entries and the directories it
    /// creates for them on its own, in the order they land.
    ///
    /// An archive can hold `a/b.txt` without an `a/` entry; extraction then
    /// creates `a`. Each such parent is reported once, as
    /// [`LandingKind::ImplicitParent`], before the first entry that needs it,
    /// outermost first. A front end that probes the destination for conflicts
    /// probes every landing, so a parent that is a file (or a symlink) in the
    /// destination is found at that parent and not below it.
    ///
    /// The parents are those of the resolved landing, so a path through an
    /// earlier symlink reports the directories it really lands in.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::ArchiveEntry;
    /// use exarch_core::ArchiveManifest;
    /// use exarch_core::ArchiveType;
    /// use exarch_core::LandingKind;
    /// use exarch_core::ManifestEntryKind;
    /// use exarch_core::SecurityConfig;
    /// use exarch_core::Uncompressed;
    /// use std::assert_matches;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut manifest = ArchiveManifest::new(ArchiveType::Tar);
    /// let file = ManifestEntryKind::File {
    ///     size: Uncompressed(1),
    /// };
    /// manifest.add_entry(ArchiveEntry::new("a/b.txt".into(), file))?;
    /// let config = SecurityConfig::default();
    /// let landings: Vec<_> = manifest.landings(&config).collect();
    /// assert_eq!(landings.len(), 2);
    /// assert_matches!(landings[0].kind(), LandingKind::ImplicitParent);
    /// assert_eq!(landings[0].path().as_path(), std::path::Path::new("a"));
    /// assert_matches!(landings[1].kind(), LandingKind::Entry(_));
    /// # Ok(())
    /// # }
    /// ```
    pub fn landings<'a>(
        &'a self,
        config: &SecurityConfig,
    ) -> impl Iterator<Item = Landing<'a>> + use<'a> {
        self.landings_by(config, NameRule::Host)
    }

    /// Every entry with what [`judgements`](Self::judgements) says of it under
    /// names compared as `names` says.
    pub(crate) fn judgements_by(
        &self,
        config: &SecurityConfig,
        names: NameRule,
    ) -> Vec<(&ArchiveEntry, Result<Disposition>)> {
        self.judge_entries(config, VolumeIdentity::default(), names, None)
    }

    /// [`landings`](Self::landings) with names compared as `names` says.
    pub(crate) fn landings_by<'a>(
        &'a self,
        config: &SecurityConfig,
        names: NameRule,
    ) -> impl Iterator<Item = Landing<'a>> + use<'a> {
        let mut seen: HashSet<PathBuf> = HashSet::new();
        let mut out = Vec::new();
        for (entry, judged) in self.judgements_by(config, names) {
            if let Ok(Disposition::Extract(landing)) = judged {
                push_with_parents(&mut out, &mut seen, landing, entry);
            }
        }
        out.into_iter()
    }
}

/// The uncompressed sizes of the listed symlinks and directories, by their
/// position in the manifest, whose entries carry none.
#[derive(Debug, Clone, Default)]
pub(crate) struct DeclaredSizes(HashMap<usize, Uncompressed>);

impl DeclaredSizes {
    pub(crate) fn record(&mut self, position: usize, size: Uncompressed) {
        self.0.insert(position, size);
    }

    /// The declared size of the entry at `position`, or the size it carries.
    pub(crate) fn uncompressed(&self, position: usize, entry: &ArchiveEntry) -> Uncompressed {
        self.0
            .get(&position)
            .copied()
            .unwrap_or_else(|| Uncompressed(entry.size()))
    }
}

/// An entry a listing stopped inside, which never reached the manifest.
#[derive(Debug)]
pub(crate) struct UnlistedEntry {
    path: PathBuf,
    shape: EntryShape,
    size: EntrySize,
}

impl UnlistedEntry {
    pub(crate) const fn new(path: PathBuf, shape: EntryShape, size: EntrySize) -> Self {
        Self { path, shape, size }
    }
}

/// Whether extraction checks the ratio of an entry of `kind` at `rel` before it
/// judges a repeat: a directory, and a file whose name passed the extension
/// filter.
fn checks_ratio_before_repeat(
    kind: &ManifestEntryKind,
    rel: &Path,
    config: &SecurityConfig,
) -> bool {
    match kind {
        ManifestEntryKind::Directory => true,
        ManifestEntryKind::File { .. } => is_extension_allowed(rel, config),
        ManifestEntryKind::Symlink { .. } | ManifestEntryKind::Hardlink { .. } => false,
    }
}

/// Places `entry` at `safe` and asks the destination about it; `Break` ends
/// the first pass with its refusal, or with none.
fn place_and_ask(
    entry: &ArchiveEntry,
    safe: &SafePath,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &mut VirtualTree,
    state: &mut JudgeRun,
    destination: Option<&mut DestinationProbe<'_>>,
) -> ControlFlow<Option<ArchiveError>> {
    match land(entry, safe, config, root, tree, state) {
        Ok(disposition) => destination.map_or(ControlFlow::Continue(()), |probe| {
            ask_destination(probe, disposition, safe, entry, tree)
        }),
        Err(ArchiveError::QuotaExceeded { .. }) => ControlFlow::Break(None),
        Err(error) => ControlFlow::Break(refusal_below(
            safe.as_path(),
            entry.kind.shape(),
            error,
            root,
            tree,
            destination.as_deref(),
        )),
    }
}

/// Whether extraction would write the entry the listing stopped on.
enum Unlisted {
    Written,
    /// The selection or the extension allowlist leaves it out.
    LeftOut,
}

/// The name, compression ratio and link policy checks extraction makes on
/// `entry` before it charges its quota or reads its target; `stopped_on` is
/// the error the listing stopped on inside it.
fn judge_unlisted(
    entry: &UnlistedEntry,
    stopped_on: &ArchiveError,
    selection: &EntrySelection,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &VirtualTree,
) -> Result<Unlisted> {
    let Gated::Admit(unvetted) = screen(
        &entry.path,
        entry.shape,
        selection,
        None,
        config,
        root,
        tree,
    )?
    else {
        return Ok(Unlisted::LeftOut);
    };
    check_entry_name_limits(
        PathModel::Host,
        unvetted.as_path(),
        entry.shape == EntryShape::File,
        config,
    )?;
    match entry.shape {
        EntryShape::Link(LinkKind::Symlink) => {
            entry.size.check_ratio(config)?;
            require_symlinks_allowed(config)?;
        }
        EntryShape::Link(LinkKind::Hardlink) => require_hardlinks_allowed(config)?,
        EntryShape::File if !is_extension_allowed(unvetted.as_path(), config) => {
            return Ok(Unlisted::LeftOut);
        }
        // Extraction reserves a file's quota before its ratio, so a quota
        // refusal of the listing stands.
        EntryShape::File | EntryShape::Directory
            if !matches!(stopped_on, ArchiveError::QuotaExceeded { .. }) =>
        {
            vet(&unvetted, config, root, tree)?;
            entry.size.check_ratio(config)?;
        }
        EntryShape::Directory | EntryShape::File => {}
    }
    Ok(Unlisted::Written)
}

/// What the destination says about `entry`, disposed of as `disposition`.
/// `Break` ends the judging: with its refusal, or with none where it no longer
/// says where later entries land.
fn ask_destination(
    probe: &mut DestinationProbe<'_>,
    disposition: Disposition,
    safe: &SafePath,
    entry: &ArchiveEntry,
    tree: &VirtualTree,
) -> ControlFlow<Option<ArchiveError>> {
    let outcome = match disposition {
        Disposition::Extract(landing) => match probe.entry(landing, entry) {
            Ok(LaterLandings::Known) => return ControlFlow::Continue(()),
            Ok(LaterLandings::Unknown) => None,
            Err(refusal) => Some(refusal),
        },
        // Behind a link of the archive the destination is not where the write
        // would go.
        Disposition::Skip(SkipKind::ExtensionNotAllowed) if !below_a_link(safe.as_path(), tree) => {
            match probe.unwritten(&LandingName::of(safe)) {
                Ok(()) => return ControlFlow::Continue(()),
                Err(refusal) => Some(refusal),
            }
        }
        Disposition::Skip(_) | Disposition::Refuse => return ControlFlow::Continue(()),
    };
    ControlFlow::Break(outcome)
}

/// Whether a parent of `rel` is a link of the archive.
fn below_a_link(rel: &Path, tree: &VirtualTree) -> bool {
    rel.ancestors().skip(1).any(|parent| {
        matches!(
            tree.node_at(parent),
            Some(Node::Symlink(_) | Node::OpaqueSymlink)
        )
    })
}

/// What [`judge_unlisted`] refuses `entry` for, at its landing.
fn unlisted_refusal(
    entry: &UnlistedEntry,
    stopped_on: &ArchiveError,
    selection: &EntrySelection,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &VirtualTree,
    destination: Option<&DestinationProbe<'_>>,
) -> Option<ArchiveError> {
    let error = match judge_unlisted(entry, stopped_on, selection, config, root, tree) {
        Ok(Unlisted::Written) => return None,
        Ok(Unlisted::LeftOut) => {
            return left_out_parents_refusal(
                destination?,
                &entry.path,
                entry.shape,
                selection,
                config,
            );
        }
        Err(error) => error,
    };
    let landing = selection.lexical_landing(
        &entry.path,
        NodeKind::directory_if(entry.shape == EntryShape::Directory),
    )?;
    refusal_below(&landing, entry.shape, error, root, tree, destination)
}

/// The refusal `error` of the entry at `rel`, unless it lies below an archive
/// symlink that leads to something only the destination holds. A directory
/// entry follows a link at its own path too.
fn refusal_below(
    rel: &Path,
    shape: EntryShape,
    error: ArchiveError,
    root: &VirtualRoot,
    tree: &VirtualTree,
    destination: Option<&DestinationProbe<'_>>,
) -> Option<ArchiveError> {
    let unknown = destination.is_some_and(|probe| {
        let link = match first_blocking_ancestor(tree, root, rel) {
            Some((link, _)) => link,
            None if shape == EntryShape::Directory => rel.to_path_buf(),
            None => return false,
        };
        if archive_link_target(tree, &link).is_none() {
            return false;
        }
        let place = follow_links(&link, |prefix| archive_link_target(tree, prefix));
        place.strip_prefix(root.as_path()).map_or_else(
            |_| place.is_relative() && probe.holds(&place),
            |place| probe.holds(place),
        )
    });
    (!unknown).then_some(error)
}

/// Whether `kind` is a symlink whose target the listing did not read.
fn is_unread_symlink(kind: &ManifestEntryKind) -> bool {
    matches!(
        kind,
        ManifestEntryKind::Symlink {
            target: LinkTarget::Unread
        }
    )
}

/// The target of the archive symlink at `rel`.
fn archive_link_target<'t>(tree: &'t VirtualTree, rel: &Path) -> Option<Cow<'t, Path>> {
    match tree.node_at(rel) {
        Some(Node::Symlink(target)) => Some(Cow::Borrowed(target)),
        _ => None,
    }
}

/// The destination of `probe` with the tree `archive` laid over it, its lookups
/// charged to `budget`; `None` without a destination.
fn merged_view<'a>(
    probe: Option<&'a DestinationProbe<'_>>,
    archive: &'a VirtualTree,
    existing: Option<ExistingFiles>,
    budget: &'a LookupBudget,
) -> Option<(&'a DestDir, Overlay<'a>)> {
    let dest = probe?.dest();
    Some((dest, Overlay::new(dest, archive, existing).within(budget)))
}

/// What the first pass does with a link entry whose target the archive tree
/// alone judged `alone`, once `destination`, that tree laid over the
/// destination, judged it too, since extraction sees the two together.
///
/// `Break` ends the pass with the refusal of the merged view, with `alone`'s
/// when there is no destination, or with none where only the archive alone
/// refuses, so the listing's own error stands. So it does once `budget`, which
/// the lookups of the view are charged to, is spent: a verdict drawn after a
/// refused lookup rests on unread names.
fn merged_verdict(
    destination: Option<(&DestDir, &Overlay<'_>)>,
    entry: &ArchiveEntry,
    link: &Unvetted<'_, Resolved>,
    alone: Result<Option<LinkedTarget>>,
    selection: &EntrySelection,
    config: &SecurityConfig,
    budget: &LookupBudget,
) -> ControlFlow<Option<ArchiveError>, Option<LinkedTarget>> {
    let merged = destination.map_or(Ok(()), |(dest, overlay)| {
        check_link_target(entry, link, selection, config, dest, overlay).map(drop)
    });
    if budget.is_spent() {
        return ControlFlow::Break(None);
    }
    match (merged, alone) {
        (Err(refusal), _) => ControlFlow::Break(Some(refusal)),
        (Ok(()), Ok(linked)) => ControlFlow::Continue(linked),
        (Ok(()), Err(error)) => ControlFlow::Break(destination.is_none().then_some(error)),
    }
}

/// The refusal extraction raises for the parents of an entry it leaves out: a
/// file or an unusable symlink of the destination among them, unless an earlier
/// entry changes that place.
fn left_out_parents_refusal(
    probe: &DestinationProbe<'_>,
    path: &Path,
    shape: EntryShape,
    selection: &EntrySelection,
    config: &SecurityConfig,
) -> Option<ArchiveError> {
    let original = SafePath::<Resolved>::original_name(path, config, PathModel::Host).ok()?;
    let name = LandingName::of_unvetted(&original);
    let landing = selection.landing_if_selected(&name, shape)?;
    probe.unwritten(&landing).err()
}

/// What the first pass can say about an entry that lands on a path an earlier
/// entry holds.
enum Repeat {
    /// The tree stays as it is, or extraction refuses: [`land`] judges it.
    Judged,
    /// Extraction leaves the occupant and goes on.
    Skipped,
    /// Extraction refuses to replace a symlink, which the tree would replace.
    KeptSymlink,
    /// Extraction may replace the occupant, which only the policy tells.
    Unknown,
}

fn repeat_over(
    arriving: &ManifestEntryKind,
    path: &Path,
    tree: &VirtualTree,
    existing: Option<ExistingFiles>,
    config: &SecurityConfig,
) -> Repeat {
    let Some(held) = tree.node_at(path) else {
        return Repeat::Judged;
    };
    let unchanged = match (arriving, held) {
        (ManifestEntryKind::Directory, Node::Dir)
        | (ManifestEntryKind::File { .. }, Node::File) => true,
        (ManifestEntryKind::Symlink { target }, Node::Symlink(kept)) => {
            target.path() == Some(kept.as_path())
        }
        _ => false,
    };
    if unchanged || config.repeated_paths == RepeatedPaths::Refuse {
        return Repeat::Judged;
    }
    let directory = arriving.shape() == EntryShape::Directory;
    let held = held.occupant();
    match existing {
        // Skip leaves a directory in place of a file or link too, where `land`
        // would refuse it.
        Some(ExistingFiles::Skip) if held == Occupant::Directory && !directory => Repeat::Skipped,
        Some(ExistingFiles::Overwrite) if held == Occupant::Symlink && !directory => {
            // A file the extension filter drops is never written.
            if matches!(arriving, ManifestEntryKind::File { .. })
                && !is_extension_allowed(path, config)
            {
                Repeat::Judged
            } else {
                Repeat::KeptSymlink
            }
        }
        // Overwrite replaces only a file, by a symlink, as the tree does.
        Some(ExistingFiles::Skip | ExistingFiles::Refuse | ExistingFiles::Overwrite) => {
            Repeat::Judged
        }
        None => Repeat::Unknown,
    }
}

/// Why a link target cannot be judged: the listing kept none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnusableTarget {
    Missing,
    Unread,
    Unreadable,
    Oversized,
}

impl UnusableTarget {
    /// The refusal of a link of `kind` with such a target.
    fn refusal(self, kind: LinkKind) -> ArchiveError {
        match self {
            Self::Missing => Malformation::LinkTargetMissing(kind).into(),
            Self::Unread => Violation::LinkTargetUnread(kind).into(),
            Self::Unreadable => Violation::LinkTargetUnreadable(kind).into(),
            Self::Oversized => stored_target_too_long(),
        }
    }
}

/// The target the listing recorded.
fn recorded_target(target: &LinkTarget) -> std::result::Result<&Path, UnusableTarget> {
    match target {
        LinkTarget::Recorded(path) => Ok(path),
        LinkTarget::Missing => Err(UnusableTarget::Missing),
        LinkTarget::Unread => Err(UnusableTarget::Unread),
        LinkTarget::Unreadable => Err(UnusableTarget::Unreadable),
        LinkTarget::Oversized { .. } => Err(UnusableTarget::Oversized),
    }
}

/// Refuses a link entry whose target the archive does not carry. Extraction
/// does so while reading the entry, before any selection, name or policy check.
pub(crate) fn require_stored_target(entry: &ArchiveEntry) -> Result<()> {
    let kind = match &entry.kind {
        ManifestEntryKind::Symlink {
            target: LinkTarget::Missing,
        } => LinkKind::Symlink,
        ManifestEntryKind::Hardlink {
            target: LinkTarget::Missing,
        } => LinkKind::Hardlink,
        _ => return Ok(()),
    };
    Err(UnusableTarget::Missing.refusal(kind))
}

/// Claims the place of the file or symlink `entry` arriving at `landing`. A
/// hardlink is claimed once every entry is known.
pub(crate) fn claim_landing(
    entry: &ArchiveEntry,
    landing: &Path,
    claims: &LandingClaims,
    tree: &mut VirtualTree,
) {
    match &entry.kind {
        ManifestEntryKind::File { .. } => {
            claims.claim(landing);
            tree.claim_place(landing, Claimant::Content);
        }
        ManifestEntryKind::Symlink { target } => {
            claims.claim_symlink(landing, target.path());
            tree.claim_place(landing, Claimant::Symlink(target.path()));
        }
        ManifestEntryKind::Directory | ManifestEntryKind::Hardlink { .. } => {}
    }
}

/// What the first pass does with an admitted entry, before its landing is
/// vetted.
enum FirstPass<'a> {
    Skip(SkipKind),
    Hardlink(Unvetted<'a, Resolved>, LinkedTarget),
    Place(Unvetted<'a, Resolved>),
}

/// Screens the name of `entry` and judges its link target, in the order
/// extraction does.
fn first_pass<'a>(
    entry: &'a ArchiveEntry,
    selection: &EntrySelection,
    claims: &LandingClaims,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &VirtualTree,
) -> Result<FirstPass<'a>> {
    let shape = entry.kind.shape();
    let unvetted = match screen(
        &entry.path,
        shape,
        selection,
        Some(claims),
        config,
        root,
        tree,
    )? {
        Gated::Admit(unvetted) => unvetted,
        Gated::Skip(kind) => return Ok(FirstPass::Skip(kind)),
    };
    let linked = check_link_target(entry, &unvetted, selection, config, root, tree)?;
    Ok(match linked {
        Some(checked) => FirstPass::Hardlink(unvetted, checked),
        None => FirstPass::Place(unvetted),
    })
}

/// A listing judgement: settled, or a hardlink whose path is validated and
/// whose placement waits for every other entry.
enum Judged {
    Done(Result<Disposition>),
    Deferred(Unvetted<'static, Resolved>, HardlinkPlan),
}

/// The validation extraction does at an entry's own position before it vets
/// the landing: the name against the selection.
fn screen<'a>(
    path: &'a Path,
    shape: EntryShape,
    selection: &EntrySelection,
    claims: Option<&LandingClaims>,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &VirtualTree,
) -> Result<Gated<Unvetted<'a, Resolved>>> {
    let original = SafePath::<Resolved>::original_name(path, config, PathModel::Host)?;
    let run = SelectionRun {
        selection,
        hits: None,
        claims,
    };
    route_validated(run, original, shape, root, config, tree)
}

/// The target a hardlink entry records, once the policy admits hardlinks.
fn recorded_hardlink_target<'a>(
    target: &'a LinkTarget,
    config: &SecurityConfig,
) -> Result<&'a Path> {
    require_hardlinks_allowed(config)?;
    recorded_target(target).map_err(|unusable| unusable.refusal(LinkKind::Hardlink))
}

/// Judges the target of a link entry before its landing is vetted, as
/// extraction does, so the first refusal agrees: a symlink's policy and target,
/// and whether a hardlink's target resolves inside the destination against the
/// entries before it, which `view` holds. Extraction vets the target at the
/// link's own position, so a `..` or a symlink hop through an entry that comes
/// later does not resolve there yet, even though the link itself is created
/// last.
///
/// A hardlink's checked target is returned for the caller to settle once every
/// entry has landed.
///
/// The one judgement `list` and `verify` share: a target the archive does not
/// carry is refused before the policy, as extraction refuses it. A symlink
/// whose target passes is then refused where the host cannot create symlinks,
/// so a bad target is reported before the missing host support, as in
/// extraction.
pub(crate) fn check_link_target<V: FsView>(
    entry: &ArchiveEntry,
    link: &Unvetted<'_, Resolved>,
    selection: &EntrySelection,
    config: &SecurityConfig,
    root: &V::Root,
    view: &V,
) -> Result<Option<LinkedTarget>> {
    require_stored_target(entry)?;
    match &entry.kind {
        ManifestEntryKind::Hardlink { target } => {
            let target = recorded_hardlink_target(target, config)?;
            let mapping = selection.map_link_target(target, config.allowed.absolute_paths)?;
            check_mapped_in(
                LinkNames {
                    entry: &entry.path,
                    landing: link.as_path(),
                },
                target,
                mapping,
                root,
                config,
                view,
            )
            .map(Some)
        }
        ManifestEntryKind::Symlink { target } => {
            require_symlinks_allowed(config)?;
            match recorded_target(target) {
                Ok(recorded) => {
                    SafeSymlink::<Resolved>::check_target_in(
                        link.as_path(),
                        recorded,
                        root,
                        config,
                        view,
                    )?;
                }
                Err(UnusableTarget::Unread) => {}
                Err(unusable) => return Err(unusable.refusal(LinkKind::Symlink)),
            }
            require_symlink_creation()?;
            Ok(None)
        }
        ManifestEntryKind::File { .. } | ManifestEntryKind::Directory => Ok(None),
    }
}

/// Vets the parents of an unvetted landing against the virtual tree.
fn vet(
    unvetted: &Unvetted<'_, Resolved>,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &VirtualTree,
) -> Result<SafePath> {
    let ctx = ValidationContext::<VirtualTree>::new(config.allowed.symlinks.is_allowed());
    unvetted.vet_in(root, config, &ctx, tree)
}

/// What extraction does with an entry it can act on, or the error it raises
/// when it cannot be placed.
fn land(
    entry: &ArchiveEntry,
    safe: &SafePath,
    config: &SecurityConfig,
    root: &VirtualRoot,
    tree: &mut VirtualTree,
    state: &mut JudgeRun,
) -> Result<Disposition> {
    let shape = entry.kind.shape();
    let is_file = matches!(entry.kind, ManifestEntryKind::File { .. });
    if is_file && !is_extension_allowed(safe.as_path(), config) {
        tree.vet_unwritten_parents(&LandingName::of(safe), root)?;
        state
            .claims
            .note_left_out(safe.as_path(), LeftOut::Allowlist);
        return Ok(Disposition::Skip(SkipKind::ExtensionNotAllowed));
    }
    claim_landing(entry, safe.as_path(), &state.claims, tree);
    let node = match &entry.kind {
        ManifestEntryKind::File { .. } | ManifestEntryKind::Hardlink { .. } => Node::File,
        ManifestEntryKind::Directory => Node::Dir,
        // The target was checked before the landing was vetted.
        ManifestEntryKind::Symlink { target } => match recorded_target(target) {
            Ok(recorded) => Node::Symlink(recorded.to_path_buf()),
            Err(UnusableTarget::Unread) => Node::OpaqueSymlink,
            Err(unusable) => return Err(unusable.refusal(LinkKind::Symlink)),
        },
    };
    match tree.project_landing_found(safe, node.clone()) {
        Ok(Placement::Held { occupant, .. }) if shape != EntryShape::Directory => {
            refuse_tree_repeat(
                shape,
                occupant,
                safe.as_path(),
                &state.keys,
                config.repeated_paths,
            )?;
            skip_duplicate(shape, occupant, safe.as_path(), &state.keys)
        }
        Ok(placement) => {
            match &placement {
                Placement::New(_) => state.keys.note(safe.as_path()),
                Placement::Held { occupant, .. } if *occupant != Occupant::Directory => {
                    refuse_tree_repeat(
                        shape,
                        *occupant,
                        safe.as_path(),
                        &state.keys,
                        config.repeated_paths,
                    )?;
                }
                Placement::Held { .. } => {}
            }
            Ok(Disposition::Extract(LandingPath(
                placement.into_landing().into_path_buf(),
            )))
        }
        Err(PlaceError::Conflict(conflict)) => conflicting_placement(
            shape,
            &node,
            safe.as_path(),
            conflict,
            &state.keys,
            config.repeated_paths,
        ),
        Err(other) => Err(place_error(other)),
    }
}

/// What extraction does at a path an earlier entry holds that the node cannot
/// share: skip a duplicate, or fail with the error it raises.
///
/// An unread symlink target cannot be validated, so extraction never skips
/// such a link as a duplicate.
fn conflicting_placement(
    shape: EntryShape,
    node: &Node,
    rel: &Path,
    conflict: Conflict,
    keys: &RunKeys,
    repeats: RepeatedPaths,
) -> Result<Disposition> {
    let occupant = conflict.occupant.filter(|_| conflict.blocked.is_none());
    if let Some(held) = occupant {
        refuse_tree_repeat(shape, held, rel, keys, repeats)?;
    }
    match occupant {
        Some(held) if *node != Node::OpaqueSymlink && is_run_duplicate(shape, held) => {
            skip_duplicate(shape, held, rel, keys)
        }
        Some(held) => tree_occupant_refusal(shape, held, rel)
            .map_or_else(|| Err(place_error(PlaceError::Conflict(conflict))), Err),
        None => Err(place_error(PlaceError::Conflict(conflict))),
    }
}

#[cfg(test)]
mod tests {
    use crate::OccupiedBy;
    use std::assert_matches;
    use std::collections::BTreeSet;
    use std::io::Cursor;
    use std::io::Write as _;

    use crate::testkit::raw_zip::RawEntry;
    use crate::testkit::raw_zip::RawZip;

    use super::*;
    use crate::extract_archive;
    use crate::list_archive;

    fn config() -> SecurityConfig {
        SecurityConfig::default()
            .with_allow_absolute_paths(true)
            .with_allow_symlinks(true)
    }

    fn tar_entry(
        builder: &mut tar::Builder<Vec<u8>>,
        name: &[u8],
        kind: tar::EntryType,
        link: &str,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(0o644);
        header.set_size(u64::from(kind == tar::EntryType::Regular));
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        if !link.is_empty() {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        let data: &[u8] = if kind == tar::EntryType::Regular {
            b"x"
        } else {
            b""
        };
        builder.append(&header, data).unwrap();
    }

    fn non_directories(root: &Path) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for item in std::fs::read_dir(&dir).unwrap() {
                let path = item.unwrap().path();
                if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                    stack.push(path);
                } else {
                    found.insert(path.strip_prefix(root).unwrap().to_path_buf());
                }
            }
        }
        found
    }

    fn every_path(root: &Path) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for item in std::fs::read_dir(&dir).unwrap() {
                let path = item.unwrap().path();
                if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                    stack.push(path.clone());
                }
                found.insert(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
        found
    }

    /// The landing set of the non-directory entries must be the set of
    /// non-directories extraction really created.
    fn assert_landing_matches_extraction(file_name: &str, bytes: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(file_name);
        std::fs::write(&archive, bytes).unwrap();
        let dest = dir.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let config = config();

        let manifest = list_archive(&archive, &config).unwrap();
        let landed: BTreeSet<PathBuf> = manifest
            .landing_paths(&config)
            .filter(|(entry, _)| !matches!(entry.kind, ManifestEntryKind::Directory))
            .map(|(_, landing)| landing.into_path_buf())
            .collect();
        extract_archive(&archive, &dest, &config).unwrap();

        assert_eq!(landed, non_directories(&dest), "{file_name}");
        let every: BTreeSet<PathBuf> = manifest
            .landings(&config)
            .map(|landing| landing.path().as_path().to_path_buf())
            .collect();
        assert_eq!(every, every_path(&dest), "{file_name}: implicit parents");
        let implicit = manifest
            .landings(&config)
            .filter(|l| matches!(l.kind(), LandingKind::ImplicitParent))
            .count();
        assert!(implicit > 0, "{file_name}: the fixture implies a parent");
        assert!(!landed.is_empty(), "{file_name}");
    }

    #[test]
    fn tar_landing_matches_extraction_for_dot_slash_absolute_and_linked_parents() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"./a.txt", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"/abs.txt", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"d/", tar::EntryType::Directory, "");
        tar_entry(&mut builder, b"d/sub.txt", tar::EntryType::Regular, "");
        // Windows extraction refuses symlinks, so the linked parent is
        // Unix-only.
        #[cfg(unix)]
        {
            tar_entry(&mut builder, b"link", tar::EntryType::Symlink, "d");
            tar_entry(
                &mut builder,
                b"link/through.txt",
                tar::EntryType::Regular,
                "",
            );
        }
        tar_entry(&mut builder, b"x/y/z.txt", tar::EntryType::Regular, "");
        assert_landing_matches_extraction("a.tar", &builder.into_inner().unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn a_path_through_a_symlink_lands_at_the_resolved_path() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"d/", tar::EntryType::Directory, "");
        tar_entry(&mut builder, b"link", tar::EntryType::Symlink, "d");
        tar_entry(&mut builder, b"link/x.txt", tar::EntryType::Regular, "");
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let config = config();

        let manifest = list_archive(&archive, &config).unwrap();
        let landed: Vec<_> = manifest
            .landing_paths(&config)
            .map(|(_, l)| l.into_path_buf())
            .collect();
        assert_eq!(
            landed,
            [
                PathBuf::from("d"),
                PathBuf::from("link"),
                PathBuf::from("d/x.txt")
            ]
        );
    }

    #[test]
    fn zip_landing_matches_extraction_for_backslashes_and_drive_prefixes() {
        let entries = [
            "a\\b.txt",
            "C:\\win.txt",
            "/abs.txt",
            "plain.txt",
            "dir/",
            "p/q/r.txt",
        ]
        .iter()
        .map(|name| RawEntry::stored(name, if name.ends_with('/') { b"" } else { b"x" }))
        .collect();
        let bytes = RawZip::new(entries).build().bytes;
        assert_landing_matches_extraction("a.zip", &bytes);
    }

    #[test]
    fn sevenz_landing_matches_extraction() {
        let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        for name in ["a.txt", "dir/b.txt", "dir/deeper/c.txt"] {
            writer
                .push_archive_entry(
                    sevenz_rust2::ArchiveEntry::new_file(name),
                    Some(Cursor::new(b"x".to_vec())),
                )
                .unwrap();
        }
        let bytes = writer.finish().unwrap().into_inner();
        assert_landing_matches_extraction("a.7z", &bytes);
    }

    #[test]
    fn refused_and_skipped_entries_do_not_land() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"ok.txt", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"skip.bin", tar::EntryType::Regular, "");
        tar_entry(
            &mut builder,
            b"esc",
            tar::EntryType::Symlink,
            "../../outside",
        );
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let config = config().try_add_allowed_extension("txt").unwrap();

        let manifest = list_archive(&archive, &config).unwrap();
        let landed: Vec<_> = manifest
            .landing_paths(&config)
            .map(|(_, l)| l.into_path_buf())
            .collect();
        assert_eq!(landed, [PathBuf::from("ok.txt")]);
    }

    #[test]
    fn disallowed_links_do_not_land() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"s", tar::EntryType::Symlink, "ok.txt");
        tar_entry(&mut builder, b"h", tar::EntryType::Link, "ok.txt");
        let _ = builder.get_mut().flush();
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let config = config();

        let manifest = list_archive(&archive, &config).unwrap();
        let strict = SecurityConfig::default();
        assert_eq!(manifest.landing_paths(&strict).count(), 0);
    }

    /// #1202: entries of different directories interleave; each parent is
    /// still reported once, right before the first entry that needs it.
    #[test]
    fn implicit_parents_are_reported_once_for_unsorted_entries() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"a/x", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"b/y", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"a/z", tar::EntryType::Regular, "");
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let config = config();

        let manifest = list_archive(&archive, &config).unwrap();
        let shape: Vec<_> = manifest
            .landings(&config)
            .map(|l| {
                (
                    l.path().as_path().to_path_buf(),
                    matches!(l.kind(), LandingKind::ImplicitParent),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                (PathBuf::from("a"), true),
                (PathBuf::from("a/x"), false),
                (PathBuf::from("b"), true),
                (PathBuf::from("b/y"), false),
                (PathBuf::from("a/z"), false),
            ]
        );
    }

    #[test]
    fn implicit_parents_are_reported_once_outermost_first() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"first.txt", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"a/b/c.txt", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"a/d.txt", tar::EntryType::Regular, "");
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let config = config();

        let manifest = list_archive(&archive, &config).unwrap();
        let shape: Vec<_> = manifest
            .landings(&config)
            .map(|l| {
                (
                    l.path().as_path().to_path_buf(),
                    matches!(l.kind(), LandingKind::ImplicitParent),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                (PathBuf::from("first.txt"), false),
                (PathBuf::from("a"), true),
                (PathBuf::from("a/b"), true),
                (PathBuf::from("a/b/c.txt"), false),
                (PathBuf::from("a/d.txt"), false),
            ]
        );
    }

    /// The listing's verdict for the first hardlink and the extraction result,
    /// both under `config`.
    fn hardlink_outcome(
        entries: &[(&[u8], tar::EntryType, &str)],
        config: &SecurityConfig,
    ) -> (Result<Disposition>, Result<crate::ExtractionReport>) {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, kind, link) in entries {
            tar_entry(&mut builder, name, *kind, link);
        }
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let dest = dir.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let manifest = list_archive(&archive, config).unwrap();
        let judged = manifest
            .judgements(config, VolumeIdentity::default())
            .find(|(entry, _)| matches!(entry.kind, ManifestEntryKind::Hardlink { .. }))
            .map(|(_, judged)| judged)
            .unwrap();
        (judged, extract_archive(&archive, &dest, config))
    }

    fn assert_hardlink_agrees(entries: &[(&[u8], tar::EntryType, &str)], accepted: bool) {
        let config = config().with_allow_hardlinks(true);
        assert_hardlink_agrees_under(entries, &config, accepted);
    }

    /// Both sides accept, or both refuse with the same kind of error.
    fn assert_hardlink_agrees_under(
        entries: &[(&[u8], tar::EntryType, &str)],
        config: &SecurityConfig,
        accepted: bool,
    ) {
        let (listed, extracted) = hardlink_outcome(entries, config);
        assert_eq!(extracted.is_ok(), accepted, "{extracted:?}");
        match (listed, extracted) {
            (Ok(disposition), Ok(_)) => assert_matches!(disposition, Disposition::Extract(_)),
            (Err(listed), Err(extracted)) => {
                let cause = match &extracted {
                    ArchiveError::PartialExtraction(partial) => partial.cause(),
                    other => other,
                };
                assert_eq!(
                    std::mem::discriminant(&listed),
                    std::mem::discriminant(cause),
                    "{listed:?} vs {cause:?}"
                );
            }
            (listed, extracted) => panic!("{listed:?} vs {extracted:?}"),
        }
    }

    const FILE: tar::EntryType = tar::EntryType::Regular;
    const HARD: tar::EntryType = tar::EntryType::Link;

    /// A selection already refuses `..`, so this layout only shows through the
    /// unselected API listing, which this drives.
    #[test]
    fn hardlink_through_a_parent_step_into_a_later_directory_is_refused_through_the_api() {
        assert_hardlink_agrees(
            &[
                (b"b", FILE, ""),
                (b"e", HARD, "d/../b"),
                (b"d/h", tar::EntryType::Directory, ""),
            ],
            false,
        );
    }

    #[test]
    fn hardlink_through_a_parent_step_into_an_earlier_directory_is_extracted() {
        assert_hardlink_agrees(
            &[
                (b"b", FILE, ""),
                (b"d/h", tar::EntryType::Directory, ""),
                (b"e", HARD, "d/../b"),
            ],
            true,
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_through_a_symlink_to_a_later_file_is_extracted() {
        assert_hardlink_agrees(
            &[
                (b"b", FILE, ""),
                (b"h", tar::EntryType::Symlink, "e"),
                (b"h2", HARD, "h"),
                (b"e", FILE, ""),
            ],
            true,
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_through_a_symlink_to_an_earlier_file_is_extracted() {
        assert_hardlink_agrees(
            &[
                (b"e", FILE, ""),
                (b"h", tar::EntryType::Symlink, "e"),
                (b"h2", HARD, "h"),
            ],
            true,
        );
    }

    #[test]
    fn hardlink_with_a_leading_parent_step_target_is_refused_alike() {
        assert_hardlink_agrees(&[(b"a", FILE, ""), (b"d/hl", HARD, "../../a")], false);
    }

    /// An absolute target is refused unless absolute paths are allowed, which
    /// drops its root (#1550).
    fn assert_absolute_hardlink_target(entries: &[(&[u8], tar::EntryType, &str)]) {
        let allowing = config().with_allow_hardlinks(true);
        let refusing = allowing.clone().with_allow_absolute_paths(false);
        assert_hardlink_agrees_under(entries, &refusing, false);
        assert_hardlink_agrees_under(entries, &allowing, true);
    }

    #[test]
    fn hardlink_with_an_absolute_target_is_judged_alike_at_its_position() {
        assert_absolute_hardlink_target(&[
            (b"a", FILE, ""),
            (b"d/hl", HARD, "/a"),
            (b"b", FILE, ""),
        ]);
    }

    #[test]
    fn hardlink_to_a_present_target_is_extracted() {
        assert_hardlink_agrees(&[(b"a", FILE, ""), (b"hl", HARD, "a")], true);
    }

    #[test]
    fn hardlink_to_a_target_missing_from_the_archive_is_refused() {
        assert_hardlink_agrees(&[(b"a", FILE, ""), (b"hl", HARD, "nope")], false);
    }

    #[test]
    fn hardlink_to_a_target_later_in_the_archive_is_extracted() {
        assert_hardlink_agrees(&[(b"hl", HARD, "a"), (b"a", FILE, "")], true);
    }

    #[test]
    fn hardlink_with_an_absolute_target_follows_the_absolute_path_policy() {
        assert_absolute_hardlink_target(&[(b"a", FILE, ""), (b"hl", HARD, "/a")]);
    }

    #[test]
    fn hardlink_with_an_escaping_target_is_refused() {
        assert_hardlink_agrees(&[(b"a", FILE, ""), (b"hl", HARD, "../a")], false);
    }

    #[test]
    fn hardlink_to_a_directory_is_refused() {
        assert_hardlink_agrees(
            &[(b"d/", tar::EntryType::Directory, ""), (b"hl", HARD, "d")],
            false,
        );
    }

    #[test]
    fn hardlink_whose_target_is_not_selected_is_refused() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"a", FILE, "");
        tar_entry(&mut builder, b"hl", HARD, "a");
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let selection = EntrySelection::default().with_include("hl".parse().unwrap());
        let config = config()
            .with_allow_hardlinks(true)
            .with_selection(selection);
        let manifest = list_archive(&archive, &config).unwrap();
        let (_, disposition) = manifest
            .dispositions(&config)
            .find(|(entry, _)| entry.path == Path::new("hl"))
            .unwrap();
        assert_matches!(disposition, Disposition::Refuse);
    }

    #[test]
    fn left_out_hardlink_with_an_over_long_target_is_skipped() {
        use crate::test_utils::tar_with_nonutf8_name;
        use crate::test_utils::tar_with_pax_linkpath;

        let mut bytes = tar_with_pax_linkpath(&[b'n'; 300], b'1');
        bytes.truncate(bytes.len() - 1024);
        bytes.extend(tar_with_nonutf8_name(b"keep.txt", b"x"));
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, bytes).unwrap();
        let selection = EntrySelection::default().with_include("keep.txt".parse().unwrap());
        let config = config()
            .with_allow_hardlinks(true)
            .with_selection(selection);

        let manifest = list_archive(&archive, &config).unwrap();
        let skipped: Vec<_> = manifest.dispositions(&config).map(|(_, d)| d).collect();
        assert_matches!(skipped[0], Disposition::Skip(SkipKind::NotSelected));
        assert_matches!(skipped[1], Disposition::Extract(_));
        assert!(extract_archive(&archive, dir.path().join("out"), &config).is_ok());
    }

    #[test]
    fn left_out_link_without_a_target_is_refused_as_extraction_refuses_it() {
        for kind in [HARD, tar::EntryType::Symlink] {
            let mut builder = tar::Builder::new(Vec::new());
            tar_entry(&mut builder, b"keep.txt", FILE, "");
            tar_entry(&mut builder, b"skip/l", kind, "");
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("a.tar");
            std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
            let config = config()
                .with_allow_hardlinks(true)
                .with_allow_symlinks(true)
                .with_selection(
                    EntrySelection::default().with_include("keep.txt".parse().unwrap()),
                );

            assert!(list_archive(&archive, &config).is_err(), "{kind:?}");
            assert!(
                extract_archive(&archive, dir.path().join("out"), &config).is_err(),
                "{kind:?}"
            );
        }
    }

    fn strip_one() -> SecurityConfig {
        use crate::PathRewrite;
        use crate::StripComponents;
        use crate::non_zero;

        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        config()
            .with_allow_hardlinks(true)
            .with_selection(EntrySelection::default().with_rewrite(PathRewrite::Strip(strip)))
    }

    #[test]
    fn hardlink_to_an_ambiguous_landing_is_refused() {
        assert_hardlink_agrees_under(
            &[
                (b"p/x", FILE, ""),
                (b"q/x", FILE, ""),
                (b"p/h", HARD, "p/x"),
            ],
            &strip_one(),
            false,
        );
    }

    // Windows extraction refuses symlinks, so the duplicate symlink is
    // Unix-only.
    #[cfg(unix)]
    const SYM: tar::EntryType = tar::EntryType::Symlink;

    #[cfg(unix)]
    #[test]
    fn hardlink_to_a_file_shadowed_by_a_duplicate_symlink_is_extracted() {
        assert_hardlink_agrees(
            &[(b"x", FILE, ""), (b"x", SYM, "y"), (b"hl", HARD, "x")],
            true,
        );
    }

    fn manifest_of(entries: &[(&str, ManifestEntryKind)]) -> ArchiveManifest {
        let mut manifest = ArchiveManifest::new(crate::ArchiveType::Tar);
        for (name, kind) in entries {
            manifest
                .add_entry(ArchiveEntry::new((*name).into(), kind.clone()))
                .expect("entry is added");
        }
        manifest
    }

    fn file() -> ManifestEntryKind {
        ManifestEntryKind::File {
            size: crate::Uncompressed(1),
        }
    }

    #[test]
    fn first_pass_refusal_is_the_first_refusal_before_any_occupied_path() {
        let refused = manifest_of(&[("a", file()), ("../evil", file())]);
        assert_matches!(
            refused.first_pass_refusal(&config(), None, None, None),
            Some(ArchiveError::PathTraversal { .. })
        );

        let blocked = manifest_of(&[("a", file()), ("a/x", file())]);
        assert!(
            blocked
                .first_pass_refusal(&config(), None, None, None)
                .is_some()
        );

        let merged = manifest_of(&[
            ("d", ManifestEntryKind::Directory),
            ("d", ManifestEntryKind::Directory),
            ("../evil", file()),
        ]);
        assert!(
            merged
                .first_pass_refusal(&config(), None, None, None)
                .is_some()
        );

        let repeated = manifest_of(&[("a", file()), ("a", file()), ("../evil", file())]);
        assert_matches!(
            repeated.first_pass_refusal(&config(), None, None, None),
            Some(ArchiveError::PathTraversal { .. })
        );

        let replaced = manifest_of(&[
            ("d", ManifestEntryKind::Directory),
            ("d", file()),
            ("../evil", file()),
        ]);
        let under = |existing| replaced.first_pass_refusal(&config(), existing, None, None);
        assert_matches!(
            under(Some(ExistingFiles::Skip)),
            Some(ArchiveError::PathTraversal { .. })
        );
        assert_matches!(
            under(Some(ExistingFiles::Refuse)),
            Some(ArchiveError::DestinationOccupied { .. })
        );
        assert_matches!(
            under(Some(ExistingFiles::Overwrite)),
            Some(ArchiveError::DestinationOccupied { .. })
        );
        assert_matches!(under(None), None);

        let size = EntrySize::new(Uncompressed(1), None);
        let unlisted = UnlistedEntry::new(".git/x".into(), EntryShape::File, size);
        let stopped_on = ArchiveError::Cancelled;
        assert_matches!(
            manifest_of(&[("a", file())]).first_pass_refusal(
                &config(),
                None,
                None,
                Some((&unlisted, &stopped_on))
            ),
            Some(ArchiveError::SecurityViolation {
                kind: Violation::BannedComponent { .. }
            })
        );

        let clean = manifest_of(&[("a", file()), ("b", file())]);
        assert!(
            clean
                .first_pass_refusal(&config(), None, None, None)
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_first_pass_out_of_lookups_names_no_refusal() {
        use crate::listed::destination::open_destination;

        let dest = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/", dest.path().join("x")).unwrap();
        let config = config();
        let root = open_destination(dest.path()).unwrap().unwrap();
        let link = ManifestEntryKind::Symlink {
            target: LinkTarget::Recorded("x".into()),
        };
        let manifest = manifest_of(&[("l", link)]);
        let refusal = |budget: LookupBudget| {
            let mut probe = DestinationProbe::new(&root, &config, ExistingFiles::Skip);
            let existing = Some(ExistingFiles::Skip);
            manifest.first_pass_within(&config, existing, Some(&mut probe), None, &budget)
        };

        assert_matches!(
            refusal(LookupBudget::for_listing(manifest.entries(), &config)),
            Some(ArchiveError::SymlinkEscape { .. })
        );
        assert_matches!(refusal(LookupBudget::new(0)), None);
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_to_a_stripped_file_shadowed_by_a_duplicate_symlink_is_refused() {
        assert_hardlink_agrees_under(
            &[
                (b"p/x", FILE, ""),
                (b"q/x", SYM, "y"),
                (b"p/hl", HARD, "p/x"),
            ],
            &strip_one(),
            false,
        );
    }

    #[test]
    fn hardlink_to_an_unambiguous_stripped_landing_is_extracted() {
        assert_hardlink_agrees_under(
            &[(b"p/x", FILE, ""), (b"p/h", HARD, "p/x")],
            &strip_one(),
            true,
        );
    }

    #[test]
    fn hardlink_to_a_later_stripped_target_is_extracted() {
        assert_hardlink_agrees_under(
            &[(b"p/h", HARD, "p/x"), (b"p/x", FILE, "")],
            &strip_one(),
            true,
        );
    }

    fn duplicate_symlink_disposition(
        file_name: &str,
        bytes: &[u8],
        config: &SecurityConfig,
    ) -> (
        Disposition,
        LinkTarget,
        crate::Result<crate::ExtractionReport>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(file_name);
        std::fs::write(&archive, bytes).unwrap();
        let dest = dir.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let manifest = list_archive(&archive, config).unwrap();
        let (entry, disposition) = manifest
            .dispositions(config)
            .find(|(entry, _)| matches!(entry.kind, ManifestEntryKind::Symlink { .. }))
            .unwrap();
        let ManifestEntryKind::Symlink { target } = &entry.kind else {
            unreachable!("filtered to symlinks");
        };
        (
            disposition,
            target.clone(),
            extract_archive(&archive, &dest, config),
        )
    }

    fn tar_duplicate_symlink() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"x", tar::EntryType::Regular, "");
        tar_entry(&mut builder, b"x", tar::EntryType::Symlink, "y");
        builder.into_inner().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_duplicate_symlink_is_skipped_as_extraction_skips_it() {
        let (disposition, _, extracted) =
            duplicate_symlink_disposition("a.tar", &tar_duplicate_symlink(), &config());
        assert_matches!(disposition, Disposition::Skip(SkipKind::Duplicate));
        assert_eq!(extracted.unwrap().skipped.count(SkipKind::Duplicate), 1);
    }

    #[cfg(not(unix))]
    #[test]
    fn a_duplicate_symlink_stays_refused_where_symlinks_cannot_be_created() {
        let (disposition, _, extracted) =
            duplicate_symlink_disposition("a.tar", &tar_duplicate_symlink(), &config());
        assert_matches!(disposition, Disposition::Refuse);
        assert!(extracted.is_err());
    }

    #[test]
    fn a_duplicate_symlink_with_an_escaping_target_stays_refused() {
        let escaping = RawEntry {
            external_attributes: 0o120_777 << 16,
            ..RawEntry::stored("x", b"../../etc")
        };
        let bytes = RawZip::new(vec![RawEntry::stored("x", b"x"), escaping])
            .build()
            .bytes;
        let lenient = config().with_zip_consistency(crate::ZipConsistencyPolicy::Ignore);
        let (disposition, _, extracted) = duplicate_symlink_disposition("a.zip", &bytes, &lenient);
        assert_matches!(disposition, Disposition::Refuse);
        assert!(extracted.is_err());
    }

    #[test]
    fn a_duplicate_symlink_with_an_unread_target_stays_refused() {
        let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("x"),
                Some(Cursor::new(b"x".to_vec())),
            )
            .unwrap();
        let mut link = sevenz_rust2::ArchiveEntry::new_file("x");
        link.has_windows_attributes = true;
        link.windows_attributes = 0x8000 | (0o120_777 << 16);
        writer
            .push_archive_entry(link, Some(Cursor::new(b"../../etc".to_vec())))
            .unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let (disposition, target, _) = duplicate_symlink_disposition("a.7z", &bytes, &config());
        assert_eq!(target, LinkTarget::Unread);
        assert_matches!(disposition, Disposition::Refuse);
    }

    /// Every archive here makes extraction under `Refuse` fail at its last
    /// entry: a file or link over a directory, a directory over a file or link,
    /// and a file over a directory only implied by an earlier entry.
    fn refused_shapes() -> Vec<Vec<(&'static [u8], tar::EntryType, &'static str)>> {
        const DIR: tar::EntryType = tar::EntryType::Directory;
        let target = (&b"t"[..], tar::EntryType::Regular, "");
        let non_directories = [
            (&b"x"[..], tar::EntryType::Regular, ""),
            (&b"x"[..], tar::EntryType::Symlink, "t"),
            (&b"x"[..], tar::EntryType::Link, "t"),
        ];
        let directory = (&b"x"[..], DIR, "");
        let mut shapes = Vec::new();
        for other in non_directories {
            shapes.push(vec![target, other, directory]);
            shapes.push(vec![target, directory, other]);
        }
        shapes.push(vec![
            target,
            (&b"x/a"[..], tar::EntryType::Regular, ""),
            (&b"x"[..], tar::EntryType::Regular, ""),
        ]);
        shapes
    }

    fn occupied_by(error: &ArchiveError) -> Option<OccupiedBy> {
        match error {
            ArchiveError::DestinationOccupied { by, .. } => Some(*by),
            ArchiveError::PartialExtraction(partial) => occupied_by(partial.cause()),
            _ => None,
        }
    }

    #[test]
    fn a_refused_entry_fails_extraction_with_the_same_code() {
        let config = config().with_allow_hardlinks(true);
        let options =
            crate::ExtractionOptions::default().with_existing_files(crate::ExistingFiles::Refuse);
        for shape in refused_shapes() {
            let mut builder = tar::Builder::new(Vec::new());
            for (name, kind, link) in &shape {
                tar_entry(&mut builder, name, *kind, link);
            }
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("a.tar");
            std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
            let dest = dir.path().join("out");
            let manifest = list_archive(&archive, &config).unwrap();

            let refused: Vec<_> = manifest
                .judgements(&config, VolumeIdentity::default())
                .filter_map(|(_, judged)| judged.err())
                .collect();
            let extracted = crate::ExtractRequest::new(&config)
                .with_options(options.clone())
                .extract(&archive, &dest)
                .unwrap_err();

            assert_eq!(refused.len(), 1, "{shape:?}");
            // Elsewhere the capability check refuses a symlink first.
            if cfg!(unix) {
                assert_eq!(
                    refused[0].error_code(),
                    extracted.error_code(),
                    "{shape:?}: {} vs {extracted}",
                    refused[0]
                );
                assert_eq!(
                    occupied_by(&refused[0]),
                    occupied_by(&extracted),
                    "{shape:?}: {} vs {extracted}",
                    refused[0]
                );
            }
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn a_symlink_is_refused_where_symlinks_cannot_be_created() {
        let mut builder = tar::Builder::new(Vec::new());
        tar_entry(&mut builder, b"s", tar::EntryType::Symlink, "ok.txt");
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let config = config();

        let manifest = list_archive(&archive, &config).unwrap();
        let (_, disposition) = manifest.dispositions(&config).next().unwrap();
        assert_matches!(disposition, Disposition::Refuse);
        assert!(extract_archive(&archive, dir.path().join("out"), &config).is_err());
    }

    type TarEntries<'a> = &'a [(&'a [u8], tar::EntryType, &'a str)];

    struct VolumeOutcome {
        file_ids: Vec<Disposition>,
        landing_paths: Vec<Disposition>,
        identity_extraction: crate::Result<crate::ExtractionReport>,
        path_extraction: crate::Result<crate::ExtractionReport>,
        file_ids_refusal: Option<ArchiveError>,
        landing_paths_refusal: Option<ArchiveError>,
    }

    fn volume_outcome(entries: TarEntries<'_>) -> VolumeOutcome {
        volume_outcome_under(entries, &config())
    }

    fn volume_outcome_under(entries: TarEntries<'_>, config: &SecurityConfig) -> VolumeOutcome {
        use crate::formats::run_record::key_basis::KeyBasis;
        use crate::formats::run_record::key_basis::with;

        let mut builder = tar::Builder::new(Vec::new());
        for (name, kind, link) in entries {
            tar_entry(&mut builder, name, *kind, link);
        }
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
        let manifest = list_archive(&archive, config).unwrap();
        let judged = |volume| -> Vec<Disposition> {
            manifest
                .dispositions_on(config, volume)
                .map(|(_, d)| d)
                .collect()
        };
        let extract = |basis: KeyBasis, name: &str| {
            let dest = dir.path().join(name);
            std::fs::create_dir(&dest).unwrap();
            let options = crate::ExtractionOptions::default()
                .with_existing_files(crate::ExistingFiles::Refuse);
            with(basis, || {
                crate::ExtractRequest::new(config)
                    .with_options(options)
                    .extract(&archive, &dest)
            })
        };
        let refusal = |volume| {
            manifest
                .judgements(config, volume)
                .filter_map(|(_, judged)| judged.err())
                .last()
        };
        VolumeOutcome {
            file_ids_refusal: refusal(VolumeIdentity::FileIds),
            landing_paths_refusal: refusal(VolumeIdentity::LandingPaths),
            file_ids: judged(VolumeIdentity::FileIds),
            landing_paths: judged(VolumeIdentity::LandingPaths),
            identity_extraction: extract(KeyBasis::Identity, "by-id"),
            path_extraction: extract(KeyBasis::Path, "by-path"),
        }
    }

    fn folds_case() -> bool {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"").unwrap();
        cfg!(any(windows, target_os = "macos")) && dir.path().join("A").exists()
    }

    /// Whether the test must stop: its case aliases need a host and a volume
    /// that fold case. Says so on stderr instead of passing silently.
    fn skipped_without_case_folding(test: &str) -> bool {
        let skipped = !folds_case();
        if skipped {
            eprintln!("skipping {test}: the test volume does not fold case");
        }
        skipped
    }

    #[test]
    fn the_volume_of_a_missing_destination_is_the_volume_of_its_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("a").join("b");
        assert_eq!(
            VolumeIdentity::of_destination(&missing).unwrap(),
            VolumeIdentity::of_destination(dir.path()).unwrap()
        );
    }

    #[test]
    fn a_volume_that_gives_file_ids_is_the_default_basis() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            VolumeIdentity::of_destination(dir.path()).unwrap(),
            VolumeIdentity::FileIds
        );
    }

    #[test]
    fn an_unknown_identity_selects_the_path_basis() {
        assert_eq!(
            VolumeIdentity::from_identity(FileIdentity::Unknown),
            VolumeIdentity::LandingPaths
        );
        let known = identity_of(Path::new(".")).unwrap();
        assert_eq!(
            VolumeIdentity::from_identity(known),
            VolumeIdentity::FileIds
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_resolves_a_symlinked_destination_to_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let resolved = nearest_existing_ancestor(&link.join("new")).unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&target).unwrap());
    }

    #[test]
    fn a_destination_below_a_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"").unwrap();
        let probed = file.join("sub");
        assert_matches!(
            VolumeIdentity::of_destination(&probed),
            Err(ArchiveError::DestinationNotAccessible { path, .. }) if path == probed
        );
    }

    /// The identity-keyed preview and extraction skip the last entry as a
    /// duplicate; extraction keyed by spelled path refuses it as occupied by a
    /// foreign entry, and the `LandingPaths` preview agrees.
    fn assert_spelling_refused(entries: TarEntries<'_>) {
        assert_spelling_refused_under(entries, &config());
    }

    fn assert_spelling_refused_under(entries: TarEntries<'_>, config: &SecurityConfig) {
        let outcome = volume_outcome_under(entries, config);
        let last = entries.len() - 1;
        assert_matches!(
            outcome.file_ids[last],
            Disposition::Skip(SkipKind::Duplicate)
        );
        assert_eq!(
            outcome
                .identity_extraction
                .unwrap()
                .skipped
                .count(SkipKind::Duplicate),
            1
        );
        assert_matches!(outcome.landing_paths[last], Disposition::Refuse);
        let refused = outcome.path_extraction.unwrap_err();
        assert_eq!(
            occupied_by(&refused),
            Some(OccupiedBy::Existing),
            "{refused}"
        );
        let previewed = outcome.landing_paths_refusal.unwrap();
        assert_eq!(previewed.error_code(), refused.error_code());
        assert_eq!(occupied_by(&previewed), occupied_by(&refused));
    }

    #[test]
    fn a_case_variant_repeat_is_refused_on_a_path_keyed_volume() {
        if skipped_without_case_folding("a_case_variant_repeat_is_refused_on_a_path_keyed_volume") {
            return;
        }
        assert_spelling_refused(&[(b"x", FILE, ""), (b"X", FILE, "")]);
    }

    #[cfg(unix)]
    #[test]
    fn a_case_variant_symlink_over_a_file_is_refused_on_a_path_keyed_volume() {
        if skipped_without_case_folding(
            "a_case_variant_symlink_over_a_file_is_refused_on_a_path_keyed_volume",
        ) {
            return;
        }
        assert_spelling_refused(&[(b"x", FILE, ""), (b"X", SYM, "y")]);
    }

    #[test]
    fn a_case_variant_under_a_made_directory_is_refused_on_a_path_keyed_volume() {
        if skipped_without_case_folding(
            "a_case_variant_under_a_made_directory_is_refused_on_a_path_keyed_volume",
        ) {
            return;
        }
        assert_spelling_refused(&[
            (b"d/", tar::EntryType::Directory, ""),
            (b"d/x", FILE, ""),
            (b"D/x", FILE, ""),
        ]);
    }

    #[cfg(unix)]
    #[test]
    fn a_repeat_through_a_symlink_is_refused_on_a_path_keyed_volume() {
        assert_spelling_refused(&[
            (b"d/", tar::EntryType::Directory, ""),
            (b"l", SYM, "d"),
            (b"d/x", FILE, ""),
            (b"l/x", FILE, ""),
        ]);
    }

    #[cfg(unix)]
    #[test]
    fn a_hardlink_over_a_file_through_a_symlink_alias_is_refused_on_a_path_keyed_volume() {
        let hardlinks = config().with_allow_hardlinks(true);
        assert_spelling_refused_under(
            &[
                (b"d/", tar::EntryType::Directory, ""),
                (b"l", SYM, "d"),
                (b"d/x", FILE, ""),
                (b"l/x", HARD, "d/x"),
            ],
            &hardlinks,
        );
    }

    #[test]
    fn an_exact_repeat_is_a_duplicate_on_every_volume() {
        let outcome = volume_outcome(&[(b"x", FILE, ""), (b"x", FILE, "")]);
        for judged in [&outcome.file_ids, &outcome.landing_paths] {
            assert_matches!(judged[1], Disposition::Skip(SkipKind::Duplicate));
        }
        for extracted in [outcome.identity_extraction, outcome.path_extraction] {
            assert_eq!(extracted.unwrap().skipped.count(SkipKind::Duplicate), 1);
        }
    }

    #[test]
    fn a_file_over_a_made_directory_is_refused_on_every_volume() {
        let outcome = volume_outcome(&[(b"x", tar::EntryType::Directory, ""), (b"x", FILE, "")]);
        for judged in [&outcome.file_ids, &outcome.landing_paths] {
            assert_matches!(judged[1], Disposition::Refuse);
        }
        let previews = [outcome.file_ids_refusal, outcome.landing_paths_refusal];
        let extractions = [outcome.identity_extraction, outcome.path_extraction];
        for (previewed, extracted) in previews.into_iter().zip(extractions) {
            let refused = extracted.unwrap_err();
            assert_eq!(occupied_by(&refused), Some(OccupiedBy::Archive));
            let previewed = previewed.unwrap();
            assert_eq!(previewed.error_code(), refused.error_code());
            assert_eq!(occupied_by(&previewed), Some(OccupiedBy::Archive));
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_list_model_names_the_occupant_kind_and_the_archive_as_maker() {
        let dir = tar::EntryType::Directory;
        let cases: [(TarEntries<'_>, Option<crate::PathOccupant>); 3] = [
            (
                &[(b"x", FILE, ""), (b"x", dir, "")],
                Some(crate::PathOccupant::File),
            ),
            (
                &[(b"x", dir, ""), (b"x", FILE, "")],
                Some(crate::PathOccupant::Directory),
            ),
            (&[(b"t", FILE, ""), (b"l", SYM, "t"), (b"l", dir, "")], None),
        ];
        for (entries, occupant) in cases {
            let outcome = volume_outcome(entries);
            let refused = outcome.file_ids_refusal.unwrap();
            match (&refused, occupant) {
                (
                    ArchiveError::DestinationOccupied {
                        conflicts,
                        destination: None,
                        by: OccupiedBy::Archive,
                    },
                    Some(kind),
                ) => assert!(conflicts.iter().map(|c| c.occupant).eq([Some(kind)])),
                (
                    ArchiveError::SecurityViolation {
                        kind:
                            crate::Violation::ReplacesSymlink {
                                by: OccupiedBy::Archive,
                                ..
                            },
                    },
                    None,
                ) => {}
                _ => panic!("{entries:?}: {refused:?}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_over_a_made_directory_is_refused_as_archive_made_on_every_volume() {
        let hardlinks = config().with_allow_hardlinks(true);
        let dir = (&b"d"[..], tar::EntryType::Directory, "");
        for over in [(&b"d"[..], SYM, "t"), (&b"d"[..], HARD, "t")] {
            let outcome = volume_outcome_under(&[(&b"t"[..], FILE, ""), dir, over], &hardlinks);
            for judged in [&outcome.file_ids, &outcome.landing_paths] {
                assert_matches!(judged[2], Disposition::Refuse);
            }
            for (previewed, extracted) in [
                (outcome.file_ids_refusal, outcome.identity_extraction),
                (outcome.landing_paths_refusal, outcome.path_extraction),
            ] {
                let refused = extracted.unwrap_err();
                assert_eq!(occupied_by(&refused), Some(OccupiedBy::Archive));
                assert_eq!(occupied_by(&previewed.unwrap()), Some(OccupiedBy::Archive));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_repeat_after_a_file_through_its_case_alias_is_refused() {
        if skipped_without_case_folding(
            "a_symlink_repeat_after_a_file_through_its_case_alias_is_refused",
        ) {
            return;
        }
        let dir = tar::EntryType::Directory;
        assert_spelling_refused(&[
            (b"d/", dir, ""),
            (b"L", SYM, "d"),
            (b"l/x", FILE, ""),
            (b"l", SYM, "d"),
        ]);
        assert_spelling_refused(&[
            (b"d/", dir, ""),
            (b"A", SYM, "d"),
            (b"a/x", FILE, ""),
            (b"a", SYM, "d"),
        ]);
    }

    #[test]
    fn a_case_variant_under_an_implied_parent_is_refused_on_a_path_keyed_volume() {
        if skipped_without_case_folding(
            "a_case_variant_under_an_implied_parent_is_refused_on_a_path_keyed_volume",
        ) {
            return;
        }
        assert_spelling_refused(&[(b"d/x", FILE, ""), (b"D/x", FILE, "")]);
    }

    #[test]
    fn a_case_variant_hardlink_over_a_file_is_refused_on_a_path_keyed_volume() {
        if skipped_without_case_folding(
            "a_case_variant_hardlink_over_a_file_is_refused_on_a_path_keyed_volume",
        ) {
            return;
        }
        let hardlinks = config().with_allow_hardlinks(true);
        assert_spelling_refused_under(&[(b"x", FILE, ""), (b"X", HARD, "x")], &hardlinks);
    }
}
