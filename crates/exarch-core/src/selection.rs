//! Which archive entries an extraction takes, and where they land.
//!
//! An [`EntrySelection`] holds include patterns, exclude patterns and a
//! [`PathRewrite`]. It lives in [`SecurityConfig`](crate::SecurityConfig), so
//! `extract`, `list`, `verify` and every sink read one value and cannot
//! disagree about what an extraction would write.
//!
//! The decision for one entry is made by [`EntrySelection::decide`], on a name
//! that already passed path validation, in a fixed order: patterns match the
//! normalized archive path first, then the rewrite removes leading components.
//! A rewritten name exists only as a [`Rewritten`], which can be turned into a
//! landing path solely by validating it again as a
//! [`SafePath`](crate::types::SafePath), so a stripped name never reaches a
//! writer unchecked.

mod landing_name;

use std::borrow::Cow;
use std::cell::Cell;
use std::cell::OnceCell;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::hash::BuildHasher;
use std::hash::Hash;
use std::hash::Hasher;
use std::hash::RandomState;
use std::num::NonZeroU64;
use std::num::NonZeroUsize;
use std::ops::Bound;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::Admit;
use crate::ArchiveError;
use crate::ConfigProblem;
use crate::ConfigSetting;
use crate::Result;
use crate::SkipKind;
use crate::Violation;
use crate::path_index::HashedPath;
use crate::path_index::PathHasher;
use crate::path_index::PathIndex;
use crate::path_index::PathKey;
use crate::pattern::EntryPattern;
use crate::pattern::PatternList;
use crate::pattern::normalized;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::LinkSteps;
use crate::security::fs_view::MAX_SYMLINK_HOPS;
use crate::security::fs_view::NameRule;
use crate::security::fs_view::link_target_steps;
use crate::security::hardlink::NotExtractedTarget;
use crate::security::hardlink::hardlink_target_missing;
use crate::security::validator::NodeKind;
use crate::types::safe_symlink::has_root_or_prefix;

pub(crate) use landing_name::LandingName;

/// The normal components of a raw archive name, for matching it against
/// patterns before it is validated.
fn normal_components(raw: &Path) -> PathBuf {
    raw.components()
        .filter(|component| matches!(component, Component::Normal(_)))
        .collect()
}

/// `path` under the names `names` compares, so two spellings of one file name
/// there give one key.
pub(crate) fn folded_path(names: NameRule, path: &Path) -> PathBuf {
    path.components()
        .map(|component| names.name_key(component.as_os_str()))
        .collect()
}

/// How far a walk through links has come.
#[derive(Debug, Clone, Default)]
struct Walked {
    path: HashedPath,
    /// The names of `path` as the walk's rule compares them; empty when the
    /// walk has no rule.
    folded: HashedPath,
    hops: usize,
    /// Whether the links went further than [`LinkSteps`] allows; none is
    /// followed from then on.
    overlong: bool,
}

impl Walked {
    /// The start of a walk whose prefixes `hasher` hashes.
    fn hashed_by(hasher: &PathHasher) -> Self {
        Self {
            path: HashedPath::empty(hasher.clone()),
            folded: HashedPath::empty(hasher.clone()),
            hops: 0,
            overlong: false,
        }
    }
}

/// `path`, taken from where `walked` stands, with every link `target_of` knows
/// followed, each target taken from the directory its link lies in, at most
/// `limit` links and no further than [`LinkSteps`] allows.
///
/// A `..` above the start is dropped, and an absolute target starts over at its
/// root, so the caller judges whether the result stays inside. With a
/// `folding` rule, `target_of` also gets the folded names of each prefix.
fn follow_from<'a>(
    mut walked: Walked,
    path: &'a Path,
    folding: Option<NameRule>,
    limit: usize,
    mut target_of: impl FnMut(&mut HashedPath, &mut HashedPath) -> Option<Cow<'a, Path>>,
) -> Walked {
    let parts = |path: &'a Path| {
        path.components()
            .rev()
            .map(|component| Cow::Borrowed(component.as_os_str()))
    };
    let mut rest: Vec<Cow<'a, OsStr>> = parts(path).collect();
    let steps = LinkSteps::default();
    while let Some(part) = rest.pop() {
        match Path::new(&*part).components().next() {
            None | Some(Component::CurDir) => {}
            Some(Component::ParentDir) => {
                walked.path.pop();
                walked.folded.pop();
            }
            Some(_) => {
                walked.path.push(&part);
                if let Some(names) = folding {
                    walked.folded.push(&names.name_key(&part));
                }
                if walked.hops < limit
                    && !walked.overlong
                    && let Some(target) = target_of(&mut walked.path, &mut walked.folded)
                {
                    if !steps.charge(link_target_steps(&target)) {
                        walked.overlong = true;
                        continue;
                    }
                    walked.hops = walked.hops.saturating_add(1);
                    walked.path.pop();
                    walked.folded.pop();
                    match target {
                        Cow::Borrowed(target) => rest.extend(parts(target)),
                        Cow::Owned(target) => rest.extend(
                            target
                                .components()
                                .rev()
                                .map(|component| Cow::Owned(component.as_os_str().to_owned())),
                        ),
                    }
                }
            }
        }
    }
    walked
}

/// Why the run does not write the entry that lands at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LeftOut {
    /// The entry selection does not extract it.
    Selection,
    /// The extension allowlist skips it.
    Allowlist,
}

/// How many bytes of names looking through the symlinks for an entry left out
/// may visit.
const FOLLOWED_BYTES: usize = 1 << 20;

/// Where `path` leads through `symlinks`, when it passes one; spends `bytes` on
/// the names it looks up and follows nothing once they are gone.
fn followed_place<'a>(
    names: NameRule,
    symlinks: &'a Symlinks,
    path: &'a Path,
    bytes: &mut usize,
) -> Option<PathBuf> {
    let folding = names.folds_names().then_some(names);
    // One link past the limit tells an overlong chain from one at it.
    let limit = MAX_SYMLINK_HOPS.saturating_add(1);
    let walked = follow_from(Walked::default(), path, folding, limit, |prefix, folded| {
        let key = if folding.is_some() { folded } else { prefix }.as_path();
        if !symlinks.names.contains(key.file_name()?) {
            return None;
        }
        *bytes = bytes.saturating_sub(key.as_os_str().len());
        let target = symlinks.by_landing.get(key)?.target.as_deref()?;
        *bytes = bytes.saturating_sub(target.as_os_str().len());
        (*bytes > 0).then_some(Cow::Borrowed(target))
    });
    let overlong = walked.overlong;
    let place = if folding.is_some() {
        walked.folded
    } else {
        walked.path
    }
    .into_path();
    (*bytes > 0 && !overlong && (1..=MAX_SYMLINK_HOPS).contains(&walked.hops)).then_some(place)
}

/// The entries the run left out. Only membership is ever asked, so they are
/// kept as hashes of their folded names.
#[derive(Debug)]
struct LeftOutEntries {
    hasher: RandomState,
    /// By the landing of the entry.
    landed: HashMap<u64, LeftOut>,
    /// The landings of the symlinks by the hash of where each leads, built by
    /// the first lookup that needs it.
    link_places: Option<HashMap<u64, Vec<PathBuf>>>,
    /// What looking through the symlinks may still visit.
    follow_bytes: usize,
}

impl Default for LeftOutEntries {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            landed: HashMap::new(),
            link_places: None,
            follow_bytes: FOLLOWED_BYTES,
        }
    }
}

impl LeftOutEntries {
    fn hash(&self, names: NameRule, path: &Path) -> u64 {
        let mut state = self.hasher.build_hasher();
        for component in landing_key(path).components() {
            names.name_key(component.as_os_str()).hash(&mut state);
        }
        state.finish()
    }

    fn note(&mut self, names: NameRule, landing: &Path, why: LeftOut) {
        let hash = self.hash(names, landing);
        // The allowlist skips selected files only, so it is the nearer reason.
        let held = self.landed.entry(hash).or_insert(why);
        *held = (*held).max(why);
    }

    /// Why an entry at one of `paths` was left out: under that landing, or else
    /// under one that leads there through `symlinks`.
    fn why(
        &mut self,
        names: NameRule,
        symlinks: &Symlinks,
        paths: [Option<&Path>; 2],
    ) -> Option<LeftOut> {
        if self.landed.is_empty() {
            return None;
        }
        let landed = paths
            .into_iter()
            .flatten()
            .find_map(|path| self.landed.get(&self.hash(names, path)).copied());
        landed.or_else(|| {
            paths
                .into_iter()
                .flatten()
                .find_map(|path| self.why_behind(names, symlinks, path))
        })
    }

    /// Why a landing that leads to `place` was left out, trying every way the
    /// symlinks spell `place`.
    fn why_behind(
        &mut self,
        names: NameRule,
        symlinks: &Symlinks,
        place: &Path,
    ) -> Option<LeftOut> {
        let mut bytes = self.follow_bytes;
        let link_places = self
            .link_places
            .take()
            .unwrap_or_else(|| self.places_of(names, symlinks, &mut bytes));
        let mut spellings = vec![(folded_path(names, landing_key(place)), 0)];
        let mut found = None;
        while found.is_none()
            && bytes > 0
            && let Some((spelling, hops)) = spellings.pop()
        {
            let mut state = self.hasher.build_hasher();
            let mut rest = spelling.components();
            loop {
                for landing in link_places.get(&state.finish()).into_iter().flatten() {
                    let through = landing.join(rest.as_path());
                    bytes = bytes.saturating_sub(through.as_os_str().len());
                    if bytes == 0 || found.is_some() {
                        break;
                    }
                    found = self.landed.get(&self.hash(names, &through)).copied();
                    if hops < MAX_SYMLINK_HOPS {
                        spellings.push((through, hops.saturating_add(1)));
                    }
                }
                let Some(component) = rest.next() else {
                    break;
                };
                component.as_os_str().hash(&mut state);
            }
        }
        self.link_places = Some(link_places);
        self.follow_bytes = bytes;
        found
    }

    fn places_of(
        &self,
        names: NameRule,
        symlinks: &Symlinks,
        bytes: &mut usize,
    ) -> HashMap<u64, Vec<PathBuf>> {
        // In order, so every run over one archive answers alike.
        let mut landings: Vec<_> = symlinks.by_landing.paths().collect();
        landings.sort_unstable();
        let mut places: HashMap<u64, Vec<PathBuf>> = HashMap::new();
        for landing in landings {
            if let Some(place) = followed_place(names, symlinks, landing, bytes) {
                *bytes = bytes.saturating_sub(landing.as_os_str().len());
                places
                    .entry(self.hash(names, &place))
                    .or_default()
                    .push(landing.clone());
            }
        }
        places
    }
}

/// A symlink an entry creates: the landing as spelled and where it points.
#[derive(Debug)]
struct SymlinkClaim {
    landing: PathKey,
    target: Option<PathBuf>,
}

/// The admitted symlinks by folded landing; the first spelling stays.
#[derive(Debug)]
struct Symlinks {
    by_landing: PathIndex<SymlinkClaim>,
    hasher: PathHasher,
    /// The folded last names of the landings.
    names: HashSet<OsString>,
}

impl Default for Symlinks {
    fn default() -> Self {
        Self::new(PathHasher::default())
    }
}

impl Symlinks {
    fn new(hasher: PathHasher) -> Self {
        Self {
            by_landing: PathIndex::new(hasher.clone()),
            hasher,
            names: HashSet::new(),
        }
    }

    fn claim(&mut self, names: NameRule, landing: &Path, target: Option<&Path>) {
        if let Some(name) = landing.file_name() {
            self.names.insert(names.name_key(name).into_owned());
        }
        self.by_landing.upsert(
            &folded_path(names, landing),
            |_| {},
            || SymlinkClaim {
                landing: self.hasher.key(landing),
                target: target.map(Path::to_path_buf),
            },
        );
    }
}

/// How many leading path components extraction drops from every entry.
///
/// Never zero (no rewriting is [`PathRewrite::Keep`], not `0`) and never above
/// the destination's maximum path depth, so a value that could not leave
/// anything of a valid path is refused when it is built.
///
/// The bound is checked only in [`StripComponents::new`], against the depth
/// passed then. Lowering
/// [`SecurityConfig::max_path_depth`](crate::SecurityConfig::max_path_depth)
/// afterwards does not re-check an existing value (a count above the new depth
/// strips every entry away), so build the count after the depth is final.
///
/// # Examples
///
/// ```
/// use exarch_core::SecurityConfig;
/// use exarch_core::StripComponents;
/// use exarch_core::non_zero;
///
/// let max_depth = non_zero!(32);
/// let strip = StripComponents::new(non_zero!(1), max_depth)?;
/// assert_eq!(strip.get().get(), 1);
/// assert!(StripComponents::new(non_zero!(33), max_depth).is_err());
///
/// // Lowering the depth later leaves the count as it was built.
/// let config = SecurityConfig::default().with_max_path_depth(non_zero!(2));
/// assert_eq!(strip.get().get(), 1);
/// assert!(StripComponents::new(non_zero!(3), config.max_path_depth).is_err());
/// # Ok::<(), exarch_core::ArchiveError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StripComponents(NonZeroUsize);

impl StripComponents {
    /// Builds a count of at most `max_path_depth`.
    ///
    /// A front end holding a signed or floating-point number turns it into a
    /// [`NonZeroU64`] with [`positive_from_i128`](crate::positive_from_i128) or
    /// [`positive_from_f64`](crate::positive_from_f64) naming
    /// [`ConfigSetting::StripComponents`], then calls this.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::InvalidConfiguration`] naming
    /// [`ConfigSetting::StripComponents`] with [`ConfigProblem::TooLarge`] when
    /// `count` exceeds `max_path_depth`.
    pub fn new(count: NonZeroU64, max_path_depth: NonZeroUsize) -> Result<Self> {
        usize::try_from(count.get())
            .ok()
            .filter(|count| *count <= max_path_depth.get())
            .and_then(NonZeroUsize::new)
            .map(Self)
            .ok_or_else(|| ArchiveError::InvalidConfiguration {
                setting: ConfigSetting::StripComponents,
                problem: ConfigProblem::TooLarge {
                    max: u64::try_from(max_path_depth.get()).unwrap_or(u64::MAX),
                },
            })
    }

    /// The number of components dropped.
    #[must_use]
    pub const fn get(self) -> NonZeroUsize {
        self.0
    }
}

/// How a validated archive path becomes the path an entry lands at.
///
/// # Examples
///
/// ```
/// use exarch_core::PathRewrite;
///
/// assert_eq!(PathRewrite::default(), PathRewrite::Keep);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum PathRewrite {
    /// The entry lands at its own normalized path.
    #[default]
    Keep,
    /// The leading components are removed. An entry with no component left is
    /// skipped as [`SkipKind::StrippedAway`].
    ///
    /// Entries that collide after stripping follow the
    /// [`ExistingFiles`](crate::ExistingFiles) policy. A hardlink whose target
    /// path is the landing of several colliding entries is refused as
    /// [`Violation::HardlinkTargetAmbiguous`], because it cannot say which one
    /// it means; a symlink is a path and resolves to whichever entry won.
    Strip(StripComponents),
    /// Every regular file lands in the destination root under its final
    /// component. Directory entries are skipped as
    /// [`SkipKind::StrippedAway`]; a symlink or hardlink entry is refused,
    /// because its target was written for the original layout.
    ///
    /// Files that share a final name collide under the destination's
    /// [`ExistingFiles`](crate::ExistingFiles) policy and are reported as
    /// [`SkipKind::Duplicate`], so use
    /// [`ExistingFiles::Refuse`](crate::ExistingFiles::Refuse) where a silent
    /// first-wins is not wanted.
    Flatten,
}

/// The entries of an archive an extraction takes, and how their paths are
/// rewritten.
///
/// An entry is selected when it matches at least one include pattern (or there
/// are none) and no exclude pattern; an exclude pattern always wins. Patterns
/// match the entry's normalized archive path before any stripping, compare raw
/// bytes and are case-sensitive on every host. A match selects the entry and
/// everything below it.
///
/// The default selects every entry and keeps every path.
///
/// # Examples
///
/// ```
/// use exarch_core::EntrySelection;
/// use exarch_core::SecurityConfig;
///
/// let config = SecurityConfig::default()
///     .try_add_include("src")?
///     .try_add_exclude("src/generated")?;
/// assert!(!config.selection.is_default());
/// assert_eq!(
///     EntrySelection::default(),
///     SecurityConfig::default().selection
/// );
/// # Ok::<(), exarch_core::ArchiveError>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntrySelection {
    include: PatternList,
    exclude: PatternList,
    rewrite: PathRewrite,
}

impl EntrySelection {
    /// Whether this selection leaves an extraction as if it had none.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty() && self.rewrite == PathRewrite::Keep
    }

    /// The include patterns; empty selects every entry.
    #[must_use]
    pub fn include(&self) -> &[EntryPattern] {
        self.include.as_slice()
    }

    /// The exclude patterns.
    #[must_use]
    pub fn exclude(&self) -> &[EntryPattern] {
        self.exclude.as_slice()
    }

    /// How selected entries are rewritten.
    #[must_use]
    pub const fn rewrite(&self) -> PathRewrite {
        self.rewrite
    }

    /// Adds an include pattern.
    #[must_use]
    pub fn with_include(mut self, pattern: EntryPattern) -> Self {
        self.include = std::mem::take(&mut self.include).pushed(pattern);
        self
    }

    /// Adds an exclude pattern.
    #[must_use]
    pub fn with_exclude(mut self, pattern: EntryPattern) -> Self {
        self.exclude = std::mem::take(&mut self.exclude).pushed(pattern);
        self
    }

    /// Sets how selected entries are rewritten.
    #[must_use]
    pub const fn with_rewrite(mut self, rewrite: PathRewrite) -> Self {
        self.rewrite = rewrite;
        self
    }

    /// Sets or clears the strip, leaving a flatten as it is.
    ///
    /// `None` removes a strip but keeps a flatten, so a front end can apply
    /// its strip and flatten options independently, in either order.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::EntrySelection;
    /// use exarch_core::PathRewrite;
    ///
    /// let selection = EntrySelection::default()
    ///     .with_flatten(true)
    ///     .with_strip(None);
    /// assert_eq!(selection.rewrite(), PathRewrite::Flatten);
    /// ```
    #[must_use]
    pub const fn with_strip(mut self, strip: Option<StripComponents>) -> Self {
        self.rewrite = match (strip, self.rewrite) {
            (Some(strip), _) => PathRewrite::Strip(strip),
            (None, PathRewrite::Flatten) => PathRewrite::Flatten,
            (None, _) => PathRewrite::Keep,
        };
        self
    }

    /// Sets or clears the flatten, leaving a strip as it is.
    ///
    /// `false` removes a flatten but keeps a strip.
    ///
    /// # Examples
    ///
    /// ```
    /// use exarch_core::EntrySelection;
    /// use exarch_core::PathRewrite;
    ///
    /// let selection = EntrySelection::default()
    ///     .with_flatten(true)
    ///     .with_flatten(false);
    /// assert_eq!(selection.rewrite(), PathRewrite::Keep);
    /// ```
    #[must_use]
    pub const fn with_flatten(mut self, flatten: bool) -> Self {
        self.rewrite = match (flatten, self.rewrite) {
            (true, _) => PathRewrite::Flatten,
            (false, PathRewrite::Flatten) => PathRewrite::Keep,
            (false, rewrite) => rewrite,
        };
        self
    }

    /// Replaces the include patterns; the rewrite is kept.
    #[must_use]
    pub fn with_include_list(mut self, patterns: Vec<EntryPattern>) -> Self {
        self.include = patterns.into();
        self
    }

    /// Replaces the exclude patterns; the rewrite is kept.
    #[must_use]
    pub fn with_exclude_list(mut self, patterns: Vec<EntryPattern>) -> Self {
        self.exclude = patterns.into();
        self
    }

    /// Decides what happens to an entry whose name `original` already passed
    /// path validation (so it holds only normal components).
    ///
    /// Include patterns that match are recorded in `hits`, even when an
    /// exclude pattern then drops the entry, so only a pattern that matches no
    /// scanned entry at all is reported as unmatched.
    ///
    /// # Errors
    ///
    /// Returns [`Violation::LinkUnderFlatten`] for a selected link entry under
    /// [`PathRewrite::Flatten`].
    pub(crate) fn decide(
        &self,
        original: &Path,
        shape: EntryShape,
        hits: Option<&IncludeHits>,
    ) -> Result<Decision> {
        let normalized = normalized(original);
        let path = normalized.as_deref();
        if !self.record_includes(path, hits) || self.exclude.any_match(path) {
            return Ok(Decision::Skip(SkipKind::NotSelected));
        }
        self.rewrite_of(original, shape)
    }

    /// Where `original` would land were it selected; `None` when the rewrite
    /// leaves it no landing.
    pub(crate) fn landing_if_selected<'a>(
        &self,
        original: &LandingName<'a>,
        shape: EntryShape,
    ) -> Option<LandingName<'a>> {
        match self.rewrite_of(original.as_path(), shape) {
            Ok(Decision::Extract(Placement::Unchanged)) => Some(original.clone()),
            Ok(Decision::Extract(Placement::Rewritten(rewritten))) => {
                Some(LandingName::of_rewritten(rewritten))
            }
            Ok(Decision::Skip(_)) | Err(_) => None,
        }
    }

    /// The path rewrite alone, without the patterns.
    fn rewrite_of(&self, original: &Path, shape: EntryShape) -> Result<Decision> {
        Ok(match (self.rewrite, shape) {
            (PathRewrite::Keep, _) => Decision::Extract(Placement::Unchanged),
            (PathRewrite::Strip(strip), _) => {
                let kept: PathBuf = original.components().skip(strip.get().get()).collect();
                Decision::rewritten(kept)
            }
            (PathRewrite::Flatten, EntryShape::File) => {
                Decision::rewritten(original.file_name().map_or_default(PathBuf::from))
            }
            (PathRewrite::Flatten, EntryShape::Directory) => Decision::Skip(SkipKind::StrippedAway),
            (PathRewrite::Flatten, EntryShape::Link(kind)) => {
                return Err(Violation::LinkUnderFlatten {
                    kind,
                    name: crate::path_text(original).into(),
                }
                .into());
            }
        })
    }

    /// Where a listed entry lands lexically, or `None` when the selection
    /// leaves it out.
    ///
    /// For the passes that run before or beside validation (name limits, quota
    /// charges), which only need the landing's shape. The default selection
    /// returns `raw` untouched.
    pub(crate) fn lexical_landing<'a>(
        &self,
        raw: &'a Path,
        kind: NodeKind,
    ) -> Option<Cow<'a, Path>> {
        if self.is_default() {
            return Some(Cow::Borrowed(raw));
        }
        let normal = normal_components(raw);
        let shape = match kind {
            NodeKind::Directory => EntryShape::Directory,
            NodeKind::NonDirectory => EntryShape::File,
        };
        match self.decide(&normal, shape, None) {
            Ok(Decision::Extract(Placement::Unchanged)) | Err(_) => Some(Cow::Owned(normal)),
            Ok(Decision::Extract(Placement::Rewritten(rewritten))) => Some(Cow::Owned(rewritten.0)),
            Ok(Decision::Skip(_)) => None,
        }
    }

    /// Whether the rewrite refuses the link entry `raw` outright, as
    /// [`Violation::LinkUnderFlatten`] under [`PathRewrite::Flatten`].
    pub(crate) fn refuses_link(&self, raw: &Path, link: LinkKind) -> bool {
        self.decide(&normal_components(raw), EntryShape::Link(link), None)
            .is_err()
    }

    /// Records which include patterns match `path` and tells whether the entry
    /// is included: some pattern matched, or there is none.
    fn record_includes(&self, path: Option<&[u8]>, hits: Option<&IncludeHits>) -> bool {
        if self.include.is_empty() {
            return true;
        }
        let Some(hits) = hits else {
            return self.include.any_match(path);
        };
        let mut included = false;
        hits.with_scratch(|scratch| {
            self.include.matching(path, scratch, |index| {
                included = true;
                hits.record(index);
            });
        });
        included
    }

    /// Fails when an include pattern matches none of the listed entries.
    ///
    /// For `list`, which has no extraction to record hits as it goes.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::UnmatchedInclude`] naming every unmatched
    /// pattern.
    pub(crate) fn require_includes_matched<'a>(
        &self,
        entries: impl IntoIterator<Item = &'a Path>,
    ) -> Result<()> {
        if self.include.is_empty() {
            return Ok(());
        }
        let hits = IncludeHits::of(self);
        for raw in entries {
            let normal = normal_components(raw);
            self.record_includes(normalized(&normal).as_deref(), Some(&hits));
        }
        hits.require_all_matched(self)
    }

    /// Whether the patterns leave out the file at `landing`, the resolved
    /// location of a hardlink target.
    pub(crate) fn leaves_out(&self, landing: &Path) -> bool {
        matches!(
            self.decide(landing, EntryShape::File, None),
            Ok(Decision::Skip(_))
        )
    }

    /// Maps the target of a hardlink, an archive path, as the entry names are
    /// mapped, without recording include hits.
    ///
    /// Where `absolute` admits absolute paths, a root or drive prefix is
    /// dropped, as it is from an entry name, so the target lands where the
    /// entry of that name does and is selected and rewritten with it. Elsewhere
    /// the root is kept and the validator refuses the target as it does without
    /// a selection. A target with no normal component is returned unchanged for
    /// its own validation to refuse with the same typed error.
    ///
    /// A target holding `..` cannot be matched lexically. Where names are kept
    /// it is matched after it is resolved ([`TargetMapping::ByLanding`]).
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::PathTraversal`] for a target holding `..` under
    /// strip or flatten, which cannot rewrite it lexically.
    pub(crate) fn map_link_target(
        &self,
        target: &Path,
        absolute: Admit,
    ) -> Result<TargetMapping<'_>> {
        // An admitted root is dropped below, whether or not there is a
        // selection.
        if self.is_default() && !(absolute.is_allowed() && has_root_or_prefix(target)) {
            return Ok(TargetMapping::Unchanged);
        }
        let mut root = PathBuf::new();
        let mut normalized = PathBuf::new();
        for component in target.components() {
            match component {
                Component::Normal(name) => normalized.push(name),
                Component::ParentDir if self.rewrite == PathRewrite::Keep => {
                    return Ok(TargetMapping::ByLanding(self));
                }
                Component::ParentDir => {
                    return Err(ArchiveError::PathTraversal {
                        path: target.to_path_buf(),
                    });
                }
                Component::RootDir | Component::Prefix(_) if !absolute.is_allowed() => {
                    root.push(component.as_os_str());
                }
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }
        if normalized.is_empty() {
            return Ok(TargetMapping::Unchanged);
        }
        Ok(match self.decide(&normalized, EntryShape::File, None)? {
            // A refused absolute target is refused by the validator whatever
            // the selection says; reporting it as not extracted would blame
            // the selection for a refusal that including it would not lift.
            Decision::Skip(_) if !root.is_empty() => TargetMapping::Unchanged,
            Decision::Skip(_) => TargetMapping::NotExtracted,
            Decision::Extract(Placement::Unchanged) => TargetMapping::Mapped(root.join(normalized)),
            Decision::Extract(Placement::Rewritten(rewritten)) => {
                TargetMapping::Mapped(root.join(rewritten.0))
            }
        })
    }
}

/// A selection together with the record of include patterns that matched,
/// for one pass over an archive's entries.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SelectionRun<'a> {
    /// The selection applied to every entry.
    pub selection: &'a EntrySelection,
    /// Where include matches are recorded; `None` for a pass that must not
    /// count again entries that were already counted.
    pub hits: Option<&'a IncludeHits>,
    /// Where the files the selection leaves out are recorded, so a hardlink to
    /// one is refused as that; `None` for a pass that judges no hardlink.
    pub claims: Option<&'a LandingClaims>,
}

impl SelectionRun<'_> {
    /// Decides one entry; see [`EntrySelection::decide`].
    pub(crate) fn decide(&self, original: &Path, shape: EntryShape) -> Result<Decision> {
        self.selection.decide(original, shape, self.hits)
    }
}

/// What kind of entry a name belongs to, for rewrites that treat kinds
/// differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryShape {
    /// A directory entry.
    Directory,
    /// A regular file.
    File,
    /// A symlink or hardlink.
    Link(LinkKind),
}

impl EntryShape {
    /// How the entry-root rule sees this kind.
    pub(crate) const fn node_kind(self) -> NodeKind {
        match self {
            Self::Directory => NodeKind::Directory,
            Self::File | Self::Link(_) => NodeKind::NonDirectory,
        }
    }
}

/// The outcome of [`EntrySelection::decide`].
#[derive(Debug)]
pub(crate) enum Decision {
    /// The entry is extracted at `Placement`.
    Extract(Placement),
    /// The entry is left out.
    Skip(SkipKind),
}

impl Decision {
    /// An entry that lands at `kept`, or is stripped away when nothing is left.
    fn rewritten(kept: PathBuf) -> Self {
        if kept.is_empty() {
            Self::Skip(SkipKind::StrippedAway)
        } else {
            Self::Extract(Placement::Rewritten(Rewritten(kept)))
        }
    }
}

/// Where a selected entry lands.
#[derive(Debug)]
pub(crate) enum Placement {
    /// At its own validated path.
    Unchanged,
    /// At a rewritten path that still has to be validated.
    Rewritten(Rewritten),
}

/// A path produced by a rewrite, not yet validated as a landing.
///
/// Only [`EntrySelection::decide`] builds one, and the only use of it is
/// [`SafePath::validate_rewritten_in`](crate::types::SafePath), so a stripped
/// name cannot be written without passing validation again.
#[derive(Debug)]
pub(crate) struct Rewritten(PathBuf);

impl Rewritten {
    /// The rewritten path, for validation.
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }
}

/// What the selection makes of a hardlink target.
#[derive(Debug)]
pub(crate) enum TargetMapping<'s> {
    /// Resolve the target first, then match where it lands against these
    /// patterns.
    ByLanding(&'s EntrySelection),
    /// Validate the target as it is.
    Unchanged,
    /// Validate this destination-relative path instead.
    Mapped(PathBuf),
    /// The target entry is not extracted: it is not selected or stripped away.
    NotExtracted,
}

/// Which include patterns matched at least one scanned entry.
#[derive(Debug)]
pub(crate) struct IncludeHits {
    matched: Box<[Cell<bool>]>,
    /// The glob matches of the entry being tested, reused across entries.
    scratch: RefCell<Vec<usize>>,
}

impl IncludeHits {
    /// A record with one slot per include pattern of `selection`.
    pub(crate) fn of(selection: &EntrySelection) -> Self {
        Self {
            matched: selection
                .include()
                .iter()
                .map(|_| Cell::new(false))
                .collect(),
            scratch: RefCell::default(),
        }
    }

    /// Runs `body` with the reusable match buffer. A nested call finds it
    /// empty and allocates its own, so the buffer is never shared.
    fn with_scratch(&self, body: impl FnOnce(&mut Vec<usize>)) {
        let mut scratch = self.scratch.take();
        body(&mut scratch);
        self.scratch.replace(scratch);
    }

    fn record(&self, index: usize) {
        if let Some(slot) = self.matched.get(index) {
            slot.set(true);
        }
    }

    /// Fails with the patterns that matched no entry, if any.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::UnmatchedInclude`] naming every such pattern.
    pub(crate) fn require_all_matched(&self, selection: &EntrySelection) -> Result<()> {
        let unmatched: Box<[EntryPattern]> = selection
            .include()
            .iter()
            .zip(self.matched.iter())
            .filter(|(_, hit)| !hit.get())
            .map(|(pattern, _)| pattern.clone())
            .collect();
        unmatched.is_empty().ok_or(ArchiveError::UnmatchedInclude {
            patterns: unmatched,
        })
    }
}

/// What the run knows about a landing a hardlink may name as its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Landed {
    /// A file entry was admitted for the landing; nothing was written yet, or
    /// the write was skipped over an occupant the run did not make.
    Claimed,
    /// The run wrote a file at the landing.
    Written,
    /// A directory entry was admitted for the landing.
    Directory,
}

/// What any spelling that folds to one key holds there. When several spellings
/// share a key the greatest one wins, so a written file is never hidden.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Folded {
    /// Only a link entry is admitted there.
    Link,
    /// A file entry is admitted there, nothing is written.
    Claimed,
    /// A directory entry is admitted there.
    Directory,
    /// The run wrote a file, under this spelling.
    Written(PathBuf),
}

/// Records `held` under `key` unless a greater value is there.
fn hold(index: &mut BTreeMap<PathBuf, Folded>, key: PathBuf, held: Folded) {
    let slot = index.entry(key).or_insert(Folded::Link);
    if held > *slot {
        *slot = held;
    }
}

/// Whether the first path after `directory` lies below it, which in path order
/// means some path does.
fn starts_below(first: Option<&PathBuf>, directory: &Path) -> bool {
    first.is_some_and(|path| path.starts_with(directory))
}

/// What `fstat` found at a hardlink target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenedKind {
    /// A regular file, the only kind a hardlink can copy.
    Regular,
    /// A directory.
    Directory,
    /// Anything else (FIFO, device, socket).
    Other,
}

/// Whether a run tracks which places several entries landed on: only a
/// hardlink under a rewriting selection asks (022 FR-032).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Collisions {
    /// Places are tracked.
    Tracked,
    /// No link of the run can be ambiguous.
    Ignored,
}

impl Collisions {
    pub(crate) fn of(hardlinks: Admit, selection: &EntrySelection) -> Self {
        if hardlinks.is_allowed() && selection.rewrite != PathRewrite::Keep {
            Self::Tracked
        } else {
            Self::Ignored
        }
    }
}

/// An entry arriving at a place, as far as collisions go. A directory entry
/// never collides.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Claimant<'a> {
    /// A file or a hardlink.
    Content,
    /// A symlink with its target; `None` when the target was not read.
    Symlink(Option<&'a Path>),
}

/// What the entries that landed on one place amount to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlaceClaims {
    /// One file or hardlink.
    Content,
    /// Symlinks, all with this target; `None` for a single unread one.
    Symlink(Option<PathBuf>),
    /// Two entries collided.
    Collided,
}

impl PlaceClaims {
    pub(crate) fn of(claimant: Claimant<'_>) -> Self {
        match claimant {
            Claimant::Content => Self::Content,
            Claimant::Symlink(target) => Self::Symlink(target.map(Path::to_path_buf)),
        }
    }

    /// Adds a later claimant: only a symlink with the same target as every
    /// earlier one repeats an entry instead of colliding with it.
    pub(crate) fn add(&mut self, claimant: Claimant<'_>) {
        let repeats = matches!(
            (&*self, claimant),
            (Self::Symlink(Some(held)), Claimant::Symlink(Some(target))) if held == target
        );
        if !repeats {
            *self = Self::Collided;
        }
    }
}

/// The refusal of the hardlink `link`, whose target `target` names a place
/// several entries landed on.
pub(crate) fn ambiguous_target(link: &Path, target: &Path) -> ArchiveError {
    Violation::HardlinkTargetAmbiguous {
        link: crate::path_text(link).into(),
        target: crate::path_text(target).into(),
    }
    .into()
}

/// The symlinks standing where a run writes, which its claims do not all hold.
pub(crate) enum DiskLinks<'a> {
    /// The run has no destination, only the entries it has landed.
    Unknown {
        /// Whether anything stands at a path relative to the destination.
        stands: &'a dyn Fn(&Path) -> bool,
    },
    /// The run writes into a destination.
    Standing {
        /// Where a path relative to the destination leads on disk; `None` when
        /// it cannot be followed.
        follow: &'a dyn Fn(&Path) -> Option<PathBuf>,
        /// Whether two paths relative to the destination open one file, which
        /// is how the volume, not the spelling, identifies a case variant.
        same_file: &'a dyn Fn(&Path, &Path) -> bool,
    },
}

/// Whether a hardlink at `landing` to `target` reads its own place, where
/// `follow` says where a path leads and `alike` whether two paths are one
/// place.
fn sits_on_target(
    landing: &Path,
    target: &Path,
    mut follow: impl FnMut(&Path) -> Option<PathBuf>,
    alike: impl Fn(&Path, &Path) -> bool,
) -> bool {
    // A path with the symlinks above its last name followed.
    let mut place = |path: &Path| match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.is_empty() => {
            follow(parent).map(|parent| parent.join(name))
        }
        _ => Some(path.to_path_buf()),
    };
    let Some(landed) = place(landing) else {
        return false;
    };
    place(target).is_some_and(|read| alike(&read, &landed))
        || follow(target).is_some_and(|read| alike(&read, &landed))
}

/// The landings of the regular files the run admitted and wrote, and of the
/// directories it admitted.
///
/// A hardlink names its target by archive path and copies a file the run
/// itself wrote: a file already in the destination is never a target.
/// [`Self::require_written`] tells a landing no entry writes
/// ([`Self::missing_target`]) from one an entry claimed
/// but the run did not write, because the existing-files policy kept the
/// occupant ([`Violation::HardlinkTargetNotExtracted`]). A directory an entry
/// names is a target the archive itself makes a directory, whatever the
/// destination held before, and so is one an admitted entry implies as its
/// parent. Both pass `require_written` so that the caller settles them as
/// [`crate::Malformation::HardlinkTargetDirectory`].
///
/// Stripping or flattening can also make two entries land on one path, and
/// only one of them wins. A hardlink cannot say which of them it means, so
/// [`Self::require_unambiguous`] refuses it instead of copying the winner's
/// bytes. File, symlink and hardlink entries collide, as [`PlaceClaims`]
/// says. Collisions are recorded only under a rewriting selection: without one
/// a repeated name is a duplicate, handled by the existing-files policy.
/// These claims compare landings as spelled, except that a hardlink's own
/// target is followed through the symlinks the entries name and those
/// standing in the destination ([`DiskLinks`]). A target spelled in another
/// case than the link's landing is the link's own when the host folds them to
/// one name and the destination opens both as one file, or, without a
/// destination, a file or directory entry landed there; other names that only
/// the destination treats as one are found by the caller.
///
/// Where the host folds names, a target spelled in another case or
/// normalization than its entry is found through a second index keyed by the
/// folded landing, built only once a hardlink needs it. It is a hint: a file it
/// names passes only when the target that was opened is that very file.
///
/// Only a hardlink consults the record, so nothing is kept while hardlinks
/// are refused. Otherwise it holds one slot per admitted file entry, which
/// `max_file_count` bounds; `Limit::Unbounded` is the caller's opt-out of
/// that bound, as for the run record.
#[derive(Debug)]
pub(crate) struct LandingClaims {
    hardlinks: Admit,
    collisions: Collisions,
    landed: RefCell<BTreeMap<PathBuf, Landed>>,
    /// The claims on every landing, kept while collisions are tracked.
    claimants: RefCell<PathIndex<PlaceClaims>>,
    /// Hashes the landings and the prefixes [`Self::followed`] looks up.
    hasher: PathHasher,
    /// Hardlinks and targets spelled apart, not yet in `claimants`: whether one
    /// sits on its own target is known once every symlink is claimed and
    /// written.
    pending_links: RefCell<Vec<(PathBuf, PathBuf)>>,
    /// Links whose target is a case variant of their landing, by landing: the
    /// destination says whether that is one file once the landing is a target.
    case_variants: RefCell<HashMap<PathBuf, Vec<PathBuf>>>,
    /// The entries the run left out. Kept apart from `landed`, so none of them
    /// implies a directory or counts as written.
    left_out: RefCell<LeftOutEntries>,
    /// The admitted symlinks.
    symlinks: RefCell<Symlinks>,
    /// The landings of the admitted link entries, which `landed` does not
    /// hold. An ordered set, so a directory is implied when the first key
    /// after it lies below it: one key per entry, whatever the depth.
    linked: RefCell<BTreeSet<PathBuf>>,
    /// The rule names are folded by.
    names: NameRule,
    /// The rule of a target the run did not write as spelled, for the folded
    /// index and the entries left out, where it is not `names`; with the
    /// symlinks claimed under it.
    target_names: Option<(NameRule, RefCell<Symlinks>)>,
    folded: OnceCell<RefCell<BTreeMap<PathBuf, Folded>>>,
}

/// The spelling a landing is recorded and looked up under: a leading `./`
/// names the same file as its absence, and `SafePath` already drops it.
fn landing_key(landing: &Path) -> &Path {
    landing.trim_prefix(".")
}

impl LandingClaims {
    /// Creates an empty record of a run of `selection` that keeps entries only
    /// when `hardlinks` is admitted.
    pub(crate) fn new(hardlinks: Admit, selection: &EntrySelection) -> Self {
        let hasher = PathHasher::default();
        Self {
            hardlinks,
            collisions: Collisions::of(hardlinks, selection),
            landed: RefCell::default(),
            claimants: RefCell::new(PathIndex::new(hasher.clone())),
            pending_links: RefCell::default(),
            case_variants: RefCell::default(),
            left_out: RefCell::default(),
            symlinks: RefCell::new(Symlinks::new(hasher.clone())),
            hasher,
            linked: RefCell::default(),
            names: NameRule::Host,
            target_names: None,
            folded: OnceCell::new(),
        }
    }

    /// Compares names as `names` says the destination does.
    #[must_use]
    pub(crate) fn folding_as(mut self, names: NameRule) -> Self {
        self.names = names;
        self
    }

    /// Judges a target the run did not write as spelled as `names` says: what
    /// else it names, and which left-out entry it is. Symlinks are followed
    /// and links told from their own target as before. Set before any claim.
    #[must_use]
    pub(crate) fn judging_targets_as(mut self, names: NameRule) -> Self {
        if names != self.names {
            let symlinks = Symlinks::new(self.hasher.clone());
            self.target_names = Some((names, RefCell::new(symlinks)));
        }
        self
    }

    fn target_view(&self) -> (NameRule, &RefCell<Symlinks>) {
        match &self.target_names {
            Some((names, symlinks)) => (*names, symlinks),
            None => (self.names, &self.symlinks),
        }
    }

    fn target_key(&self, landing: &Path) -> PathBuf {
        folded_path(self.target_view().0, landing)
    }

    /// Records that a link entry is admitted for `landing`.
    pub(crate) fn claim_link(&self, landing: &Path) {
        if !self.hardlinks.is_allowed() {
            return;
        }
        self.linked
            .borrow_mut()
            .insert(landing_key(landing).to_path_buf());
    }

    /// Whether an admitted entry lands below `directory`, which makes it a
    /// directory the archive implies.
    fn implies(&self, directory: &Path) -> bool {
        let after = (Bound::Excluded(directory), Bound::Unbounded);
        starts_below(
            self.landed
                .borrow()
                .range::<Path, _>(after)
                .next()
                .map(|(path, _)| path),
            directory,
        ) || starts_below(
            self.linked.borrow().range::<Path, _>(after).next(),
            directory,
        )
    }

    fn folded_key(&self, landing: &Path) -> PathBuf {
        folded_path(self.names, landing)
    }

    /// The folded index, built from the claims on first use; `None` where
    /// folding changes no name.
    fn folded(&self) -> Option<&RefCell<BTreeMap<PathBuf, Folded>>> {
        self.target_view().0.folds_names().then(|| {
            self.folded.get_or_init(|| {
                let mut index = BTreeMap::new();
                for (path, landed) in self.landed.borrow().iter() {
                    let held = match landed {
                        Landed::Claimed => Folded::Claimed,
                        Landed::Written => Folded::Written(path.clone()),
                        Landed::Directory => Folded::Directory,
                    };
                    hold(&mut index, self.target_key(path), held);
                }
                for path in self.linked.borrow().iter() {
                    hold(&mut index, self.target_key(path), Folded::Link);
                }
                RefCell::new(index)
            })
        })
    }

    /// Whether an entry names `landing` as a directory or implies it, under
    /// any spelling.
    fn names_directory(&self, landing: &Path, held: Option<Landed>) -> bool {
        if held == Some(Landed::Directory) || self.implies(landing) {
            return true;
        }
        self.folded().is_some_and(|index| {
            let key = self.target_key(landing);
            let index = index.borrow();
            let after = (Bound::Excluded(key.as_path()), Bound::Unbounded);
            index.get(&key) == Some(&Folded::Directory)
                || starts_below(
                    index.range::<Path, _>(after).next().map(|(path, _)| path),
                    &key,
                )
        })
    }

    /// Records that the run does not write the entry landing at `landing`, for
    /// `why`.
    pub(crate) fn note_left_out(&self, landing: &Path, why: LeftOut) {
        if !self.hardlinks.is_allowed() {
            return;
        }
        let (names, _) = self.target_view();
        self.left_out.borrow_mut().note(names, landing, why);
    }

    /// The refusal of the hardlink `link` whose target `target` is absent: the
    /// run left it out, or no entry writes it at all. `resolved` is where
    /// `target` leads through symlinks, when that could be followed.
    pub(crate) fn missing_target(
        &self,
        link: &Path,
        target: &Path,
        resolved: Option<&Path>,
    ) -> ArchiveError {
        let candidates = [Some(target), resolved];
        let (names, symlinks) = self.target_view();
        let why = self
            .left_out
            .borrow_mut()
            .why(names, &symlinks.borrow(), candidates);
        match why {
            Some(LeftOut::Allowlist) => Violation::HardlinkTargetExtensionSkipped {
                link: crate::path_text(link).into(),
                target: crate::path_text(target).into(),
            }
            .into(),
            Some(LeftOut::Selection) => NotExtractedTarget::new(link, target).refusal(),
            None => hardlink_target_missing(target),
        }
    }

    /// Records that a file entry is admitted for `landing`.
    pub(crate) fn claim(&self, landing: &Path) {
        if !self.hardlinks.is_allowed() {
            return;
        }
        let landing = landing_key(landing);
        self.landed
            .borrow_mut()
            .entry(landing.to_path_buf())
            .or_insert(Landed::Claimed);
        self.count(landing, Claimant::Content);
    }

    /// Records that a hardlink to `target` is admitted for `landing`. One over
    /// its own target repeats the content it finds and collides with nothing;
    /// `target` is `None` when the selection leaves it out.
    pub(crate) fn claim_hardlink(&self, landing: &Path, target: Option<&Path>) {
        if self.collisions == Collisions::Ignored {
            return;
        }
        let landing = landing_key(landing);
        match target.map(landing_key) {
            None => self.count(landing, Claimant::Content),
            Some(target) if target != landing => self
                .pending_links
                .borrow_mut()
                .push((landing.to_path_buf(), target.to_path_buf())),
            Some(_) => {}
        }
    }

    /// Whether `a` and `b` are one name to the host.
    fn spelled_alike(&self, a: &Path, b: &Path) -> bool {
        a == b || (self.names.folds_names() && self.folded_key(a) == self.folded_key(b))
    }

    /// Whether a symlink entry claims `landing` under any spelling, so that
    /// another spelling of it may name something else than the content there.
    fn symlink_claims(&self, landing: &Path) -> bool {
        let symlinks = self.symlinks.borrow();
        !symlinks.names.is_empty() && symlinks.by_landing.get(&self.folded_key(landing)).is_some()
    }

    /// [`sits_on_target`] through the symlinks the entries name, for a pending
    /// link, whose two paths differ: with no symlink claimed, plain names lead
    /// nowhere else, so there is nothing to follow.
    fn sits_on_target_through_entries(&self, landing: &Path, target: &Path) -> bool {
        let followable = !self.symlinks.borrow().names.is_empty()
            || !target
                .components()
                .all(|component| matches!(component, Component::Normal(_)));
        followable
            && sits_on_target(
                landing,
                target,
                |path| Some(self.followed(path)),
                |a, b| a == b,
            )
    }

    /// Counts the pending hardlinks that do not sit on their own target,
    /// through the symlinks the entries name or through those on `disk`.
    /// `asked` is the target about to be judged.
    fn count_pending_links(&self, asked: &Path, disk: &DiskLinks<'_>) {
        let mut colliding = self.pending_links.take();
        // All judged before any is counted, so their order does not matter.
        match disk {
            // A variant of a landing no symlink claims opens whatever stands
            // there, as `same_file` finds on a volume.
            DiskLinks::Unknown { stands } => {
                colliding.retain(|(landing, target)| {
                    !self.sits_on_target_through_entries(landing, target)
                });
                self.judge_case_variants(
                    &mut colliding,
                    asked,
                    |landing| !self.symlink_claims(landing),
                    |_| stands(asked),
                );
            }
            DiskLinks::Standing {
                follow: standing,
                same_file,
            } => {
                colliding.retain(|(landing, target)| {
                    !self.sits_on_target_through_entries(landing, target)
                });
                self.judge_case_variants(
                    &mut colliding,
                    asked,
                    |_| true,
                    |target| same_file(asked, target),
                );
                self.drop_standing_self_links(&mut colliding, standing);
            }
        }
        for (landing, _) in colliding {
            self.count(&landing, Claimant::Content);
        }
    }

    /// Takes the `pending` links over another spelling of their own landing
    /// that `waits` for it to be asked, and returns to `pending` those over
    /// `asked` that are not its `own`. Each link is asked once, and only about
    /// its own landing.
    fn judge_case_variants(
        &self,
        pending: &mut Vec<(PathBuf, PathBuf)>,
        asked: &Path,
        waits: impl Fn(&Path) -> bool,
        own: impl Fn(&Path) -> bool,
    ) {
        let mut variants = self.case_variants.borrow_mut();
        pending.retain(|(landing, target)| {
            let variant = self.spelled_alike(landing, target) && waits(landing);
            if variant {
                variants
                    .entry(landing.clone())
                    .or_default()
                    .push(target.clone());
            }
            !variant
        });
        for target in variants.remove(asked).unwrap_or_default() {
            if !own(&target) {
                pending.push((asked.to_path_buf(), target));
            }
        }
    }

    /// Drops the `pending` links that sit on their own target through `follow`.
    /// Only a contested landing is asked about: a lone content claim collides
    /// with nothing, and each question walks the destination.
    fn drop_standing_self_links(
        &self,
        pending: &mut Vec<(PathBuf, PathBuf)>,
        follow: impl Fn(&Path) -> Option<PathBuf>,
    ) {
        let mut seen = HashSet::new();
        let shared: HashSet<PathBuf> = pending
            .iter()
            .filter(|(landing, _)| !seen.insert(landing.as_path()))
            .map(|(landing, _)| landing.clone())
            .collect();
        // Nothing is written here, so a path leads to one place throughout.
        let mut known = HashMap::new();
        let mut follow_once = |path: &Path| {
            if let Some(place) = known.get(path) {
                return Option::<PathBuf>::clone(place);
            }
            let place = follow(path);
            known.insert(path.to_path_buf(), place.clone());
            place
        };
        let claims = self.claimants.borrow();
        pending.retain(|(landing, target)| {
            let contested = claims.get(landing).is_some() || shared.contains(landing);
            !(contested && sits_on_target(landing, target, &mut follow_once, |a, b| a == b))
        });
    }

    /// `path` with every symlink the entries name followed, as far as
    /// [`MAX_SYMLINK_HOPS`] goes; where the host folds names, one spelled
    /// another way is followed too.
    fn followed(&self, path: &Path) -> PathBuf {
        let claims = self.claimants.borrow();
        let symlinks = self.symlinks.borrow();
        let folding = self.names.folds_names().then_some(self.names);
        let limit = MAX_SYMLINK_HOPS;
        let start = Walked::hashed_by(&self.hasher);
        follow_from(start, path, folding, limit, |prefix, folded| {
            // Every claimed symlink is in `symlinks`, so an unknown name is no
            // link.
            let key = if folding.is_some() {
                &*folded
            } else {
                &*prefix
            };
            if !symlinks.names.contains(key.as_path().file_name()?) {
                return None;
            }
            let claim = if folding.is_some() {
                let link = symlinks.by_landing.get_hashed(folded)?;
                claims
                    .get_hashed(prefix)
                    .or_else(|| claims.get_key(&link.landing))
            } else {
                claims.get_hashed(prefix)
            };
            match claim {
                Some(PlaceClaims::Symlink(Some(to))) => Some(Cow::Borrowed(to.as_path())),
                _ => None,
            }
        })
        .path
        .into_path()
    }

    /// Records that a symlink to `target` is admitted for `landing`.
    pub(crate) fn claim_symlink(&self, landing: &Path, target: Option<&Path>) {
        let landing = landing_key(landing);
        if self.hardlinks.is_allowed() {
            self.symlinks
                .borrow_mut()
                .claim(self.names, landing, target);
            if let Some((names, symlinks)) = &self.target_names {
                symlinks.borrow_mut().claim(*names, landing, target);
            }
        }
        self.count(landing, Claimant::Symlink(target));
    }

    fn count(&self, landing: &Path, claimant: Claimant<'_>) {
        if self.collisions == Collisions::Ignored {
            return;
        }
        self.claimants.borrow_mut().upsert(
            landing,
            |claims| claims.add(claimant),
            || PlaceClaims::of(claimant),
        );
    }

    /// Records that a directory entry is admitted for `landing`. It makes the
    /// landing a directory also when a file entry claimed it first, unless the
    /// run wrote that file.
    pub(crate) fn claim_directory(&self, landing: &Path) {
        if !self.hardlinks.is_allowed() {
            return;
        }
        self.landed
            .borrow_mut()
            .entry(landing_key(landing).to_path_buf())
            .and_modify(|held| {
                if *held == Landed::Claimed {
                    *held = Landed::Directory;
                }
            })
            .or_insert(Landed::Directory);
    }

    /// Records that the run wrote a file at `landing`.
    pub(crate) fn note_written(&self, landing: &Path) {
        if !self.hardlinks.is_allowed() {
            return;
        }
        let landing = landing_key(landing);
        let mut landed = self.landed.borrow_mut();
        if let Some(held) = landed.get_mut(landing) {
            *held = Landed::Written;
        } else {
            landed.insert(landing.to_path_buf(), Landed::Written);
        }
        if let Some(index) = self.folded.get() {
            hold(
                &mut index.borrow_mut(),
                self.target_key(landing),
                Folded::Written(landing.to_path_buf()),
            );
        }
    }

    /// Fails unless the run wrote the file at `landing`, where `target` is how
    /// the link `link` names it. A directory `opened` there that an entry
    /// named, or the run made, passes: the caller refuses it as a directory.
    ///
    /// A landing the claims do not hold as written may still be a file the run
    /// made under another spelling (a case variant on a case-insensitive
    /// volume). `made_by_run` settles that from the file itself; past the run
    /// record, `same_file` says whether the written spelling the folded index
    /// holds names the file that was opened. Both are asked only when needed.
    ///
    /// # Errors
    ///
    /// Returns [`Violation::HardlinkTargetNotExtracted`] for a landing an
    /// entry claimed but the run left to its existing occupant, and what
    /// [`Self::missing_target`] says for one no entry wrote, whatever stands
    /// there.
    pub(crate) fn require_written(
        &self,
        link: &Path,
        target: &Path,
        landing: &Path,
        opened: OpenedKind,
        made_by_run: impl FnOnce() -> bool,
        same_file: impl FnOnce(&Path) -> bool,
    ) -> Result<()> {
        let landing = landing_key(landing);
        let held = self.landed.borrow().get(landing).copied();
        if held == Some(Landed::Written)
            || (opened == OpenedKind::Directory && self.names_directory(landing, held))
            || made_by_run()
        {
            return Ok(());
        }
        let variant = self
            .folded()
            .and_then(|index| index.borrow().get(&self.target_key(landing)).cloned());
        if let Some(Folded::Written(spelling)) = &variant
            && same_file(spelling)
        {
            return Ok(());
        }
        Err(if held.is_some() || variant == Some(Folded::Claimed) {
            NotExtractedTarget::new(link, target).refusal()
        } else {
            self.missing_target(link, target, Some(landing))
        })
    }

    /// Fails when several entries map to `target`, the landing a hardlink
    /// refers to. `disk` judges the hardlinks still pending on the first call.
    ///
    /// # Errors
    ///
    /// Returns [`Violation::HardlinkTargetAmbiguous`].
    pub(crate) fn require_unambiguous(
        &self,
        link: &Path,
        target: &Path,
        disk: &DiskLinks<'_>,
    ) -> Result<()> {
        self.count_pending_links(landing_key(target), disk);
        let claims = self.claimants.borrow();
        if claims.get(landing_key(target)) == Some(&PlaceClaims::Collided) {
            return Err(ambiguous_target(link, target));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::non_zero;
    use crate::path_index::hashed_names;
    use crate::security::fs_view::PathModel;

    fn pattern(text: &str) -> EntryPattern {
        EntryPattern::parse_for(ConfigSetting::EntryInclude, text).unwrap()
    }

    fn decide(selection: &EntrySelection, path: &str) -> Decision {
        selection
            .decide(Path::new(path), EntryShape::File, None)
            .unwrap()
    }

    fn skipped(decision: &Decision) -> Option<SkipKind> {
        match decision {
            Decision::Skip(kind) => Some(*kind),
            Decision::Extract(_) => None,
        }
    }

    fn landing(decision: Decision) -> Option<PathBuf> {
        match decision {
            Decision::Extract(Placement::Rewritten(rewritten)) => Some(rewritten.0),
            _ => None,
        }
    }

    /// `SafePath::validate_original_in` judges a name alone under a rewrite,
    /// which holds only while no rewrite leaves an entry at its own path.
    #[test]
    fn a_rewrite_never_leaves_an_entry_at_its_own_path() {
        let shapes = [
            EntryShape::Directory,
            EntryShape::File,
            EntryShape::Link(LinkKind::Symlink),
            EntryShape::Link(LinkKind::Hardlink),
        ];
        let one = StripComponents::new(NonZeroU64::MIN, NonZeroUsize::MAX).unwrap();
        for rewrite in [PathRewrite::Strip(one), PathRewrite::Flatten] {
            let selection = EntrySelection::default().with_rewrite(rewrite);
            for path in ["a", "a/b", "a/b/c", ""] {
                for shape in shapes {
                    let decision = selection.rewrite_of(Path::new(path), shape);
                    assert!(
                        !matches!(decision, Ok(Decision::Extract(Placement::Unchanged))),
                        "{rewrite:?} {shape:?} {path:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn default_selects_everything_unchanged() {
        let selection = EntrySelection::default();
        assert!(selection.is_default());
        assert_matches!(
            decide(&selection, "a/b"),
            Decision::Extract(Placement::Unchanged)
        );
    }

    #[test]
    fn include_selects_a_subtree_and_nothing_else() {
        let selection = EntrySelection::default().with_include(pattern("a/b"));
        assert!(skipped(&decide(&selection, "a/b/c.txt")).is_none());
        assert!(skipped(&decide(&selection, "a/b")).is_none());
        assert_eq!(
            skipped(&decide(&selection, "a/d.txt")),
            Some(SkipKind::NotSelected)
        );
    }

    #[test]
    fn exclude_always_wins_over_include() {
        let selection = EntrySelection::default()
            .with_include(pattern("src"))
            .with_exclude(pattern("src/generated"));
        assert!(skipped(&decide(&selection, "src/main.rs")).is_none());
        assert_eq!(
            skipped(&decide(&selection, "src/generated/x.rs")),
            Some(SkipKind::NotSelected)
        );
    }

    #[test]
    fn bare_name_matches_a_component_at_any_depth() {
        let selection = EntrySelection::default().with_exclude(pattern("docs"));
        assert!(skipped(&decide(&selection, "top/docs/a")).is_some());
        assert!(skipped(&decide(&selection, "top/doc/a")).is_none());
    }

    #[test]
    fn matching_is_case_sensitive() {
        let selection = EntrySelection::default().with_include(pattern("README"));
        assert!(skipped(&decide(&selection, "readme")).is_some());
        assert!(skipped(&decide(&selection, "README")).is_none());
    }

    #[test]
    fn strip_removes_leading_components_and_skips_what_runs_out() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default().with_rewrite(PathRewrite::Strip(strip));
        assert_eq!(
            landing(decide(&selection, "top/src/main.rs")),
            Some(PathBuf::from("src/main.rs"))
        );
        for exhausted in ["top", "README"] {
            assert_eq!(
                skipped(&decide(&selection, exhausted)),
                Some(SkipKind::StrippedAway)
            );
        }
        assert_eq!(
            skipped(&decide(&selection, "")),
            Some(SkipKind::StrippedAway)
        );
    }

    #[test]
    fn selection_matches_before_stripping() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default()
            .with_include(pattern("top/src"))
            .with_rewrite(PathRewrite::Strip(strip));
        assert_eq!(
            landing(decide(&selection, "top/src/a")),
            Some(PathBuf::from("src/a"))
        );
        assert_eq!(
            skipped(&decide(&selection, "src/a")),
            Some(SkipKind::NotSelected)
        );
    }

    #[test]
    fn strip_and_flatten_builders_set_one_rewrite_without_disturbing_the_other() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let stripped = EntrySelection::default().with_strip(Some(strip));
        let flattened = EntrySelection::default().with_flatten(true);

        assert_eq!(stripped.rewrite(), PathRewrite::Strip(strip));
        assert_eq!(flattened.rewrite(), PathRewrite::Flatten);
        assert_eq!(
            flattened.clone().with_strip(None).rewrite(),
            PathRewrite::Flatten
        );
        assert_eq!(
            stripped.clone().with_flatten(false).rewrite(),
            PathRewrite::Strip(strip)
        );
        assert_eq!(stripped.with_strip(None).rewrite(), PathRewrite::Keep);
        assert_eq!(flattened.with_flatten(false).rewrite(), PathRewrite::Keep);
    }

    #[test]
    fn the_list_builders_replace_a_list_and_keep_the_rewrite() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default()
            .with_include(pattern("old"))
            .with_exclude(pattern("old"))
            .with_rewrite(PathRewrite::Strip(strip))
            .with_include_list(vec![pattern("a"), pattern("b")])
            .with_exclude_list(Vec::new());

        assert_eq!(selection.include(), [pattern("a"), pattern("b")]);
        assert!(selection.exclude().is_empty());
        assert_eq!(selection.rewrite(), PathRewrite::Strip(strip));
    }

    #[test]
    fn strip_count_is_bounded_by_the_path_depth() {
        assert!(StripComponents::new(non_zero!(32), non_zero!(32)).is_ok());
        let refused = StripComponents::new(non_zero!(33), non_zero!(32));
        assert_matches!(
            refused,
            Err(ArchiveError::InvalidConfiguration {
                setting: ConfigSetting::StripComponents,
                problem: ConfigProblem::TooLarge { max: 32 },
            })
        );
    }

    #[test]
    fn include_hits_report_every_pattern_that_matched_nothing() {
        let selection = EntrySelection::default()
            .with_include(pattern("a"))
            .with_include(pattern("b"))
            .with_exclude(pattern("a"));
        let hits = IncludeHits::of(&selection);
        selection
            .decide(Path::new("a"), EntryShape::File, Some(&hits))
            .unwrap();
        let Err(ArchiveError::UnmatchedInclude { patterns }) = hits.require_all_matched(&selection)
        else {
            panic!("pattern b matched nothing");
        };
        assert_eq!(patterns.len(), 1);
        assert_eq!(patterns[0].to_string(), "b");
    }

    #[test]
    fn a_nested_scratch_use_gets_its_own_empty_buffer() {
        let hits = IncludeHits::of(&EntrySelection::default());
        hits.with_scratch(|outer| {
            outer.push(1);
            hits.with_scratch(|inner| {
                assert!(inner.is_empty());
                inner.push(2);
            });
            assert_eq!(outer.as_slice(), [1]);
        });
    }

    #[test]
    fn link_target_maps_through_the_same_rules() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default()
            .with_exclude(pattern("hidden"))
            .with_rewrite(PathRewrite::Strip(strip));
        assert_matches!(
            selection.map_link_target(Path::new("./top/orig"), Admit::Refuse).unwrap(),
            TargetMapping::Mapped(path) if path == Path::new("orig")
        );
        assert_matches!(
            selection
                .map_link_target(Path::new("top"), Admit::Refuse)
                .unwrap(),
            TargetMapping::NotExtracted
        );
        assert_matches!(
            selection
                .map_link_target(Path::new("top/hidden/x"), Admit::Refuse)
                .unwrap(),
            TargetMapping::NotExtracted
        );
        assert_matches!(
            selection.map_link_target(Path::new("top/../x"), Admit::Refuse),
            Err(ArchiveError::PathTraversal { .. })
        );
        assert_matches!(
            selection
                .map_link_target(Path::new("/abs"), Admit::Refuse)
                .unwrap(),
            TargetMapping::Unchanged,
            "a refused absolute target stays for the validator to refuse"
        );
        assert_matches!(
            selection
                .map_link_target(Path::new("/abs"), Admit::Allow)
                .unwrap(),
            TargetMapping::NotExtracted
        );
        assert_matches!(
            selection
                .map_link_target(Path::new("/"), Admit::Refuse)
                .unwrap(),
            TargetMapping::Unchanged
        );
    }

    #[test]
    fn absolute_link_target_is_relocated_only_where_absolute_paths_are_admitted() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default()
            .with_include(pattern("top"))
            .with_rewrite(PathRewrite::Strip(strip));
        assert_matches!(
            selection.map_link_target(Path::new("/top/orig"), Admit::Allow).unwrap(),
            TargetMapping::Mapped(path) if path == Path::new("orig")
        );
        assert_matches!(
            selection
                .map_link_target(Path::new("/other/orig"), Admit::Allow)
                .unwrap(),
            TargetMapping::NotExtracted
        );
        assert_matches!(
            selection.map_link_target(Path::new("/top/../x"), Admit::Allow),
            Err(ArchiveError::PathTraversal { .. })
        );
        assert_matches!(
            selection.map_link_target(Path::new("/top/orig"), Admit::Refuse).unwrap(),
            TargetMapping::Mapped(path) if path == Path::new("/orig")
        );
    }

    #[test]
    fn the_default_selection_drops_only_an_admitted_root() {
        let selection = EntrySelection::default();
        assert_matches!(
            selection.map_link_target(Path::new("/top/orig"), Admit::Allow).unwrap(),
            TargetMapping::Mapped(path) if path == Path::new("top/orig")
        );
        for (target, absolute) in [("/top/orig", Admit::Refuse), ("top/orig", Admit::Allow)] {
            assert_matches!(
                selection
                    .map_link_target(Path::new(target), absolute)
                    .unwrap(),
                TargetMapping::Unchanged
            );
        }
    }

    #[test]
    fn claims_look_a_landing_up_without_its_leading_dot_slash() {
        let claims = LandingClaims::new(Admit::Allow, &EntrySelection::default());
        claims.claim(Path::new("./x"));
        claims.note_written(Path::new("x"));

        for spelling in ["x", "./x"] {
            claims
                .require_written(
                    Path::new("h"),
                    Path::new(spelling),
                    Path::new(spelling),
                    OpenedKind::Regular,
                    || false,
                    |_| false,
                )
                .unwrap();
        }
    }

    #[test]
    fn a_claimed_directory_passes_only_for_a_directory_target() {
        let claims = LandingClaims::new(Admit::Allow, &EntrySelection::default());
        claims.claim_directory(Path::new("./x"));
        let check = |opened| {
            claims.require_written(
                Path::new("h"),
                Path::new("x"),
                Path::new("x"),
                opened,
                || false,
                |_| false,
            )
        };

        check(OpenedKind::Directory).unwrap();
        assert_matches!(check(OpenedKind::Regular), Err(_));
    }

    #[test]
    fn a_directory_entry_over_a_skipped_file_names_a_directory() {
        let claims = LandingClaims::new(Admit::Allow, &EntrySelection::default());
        claims.claim(Path::new("x"));
        claims.claim_directory(Path::new("x"));

        claims
            .require_written(
                Path::new("h"),
                Path::new("x"),
                Path::new("x"),
                OpenedKind::Directory,
                || false,
                |_| false,
            )
            .unwrap();
    }

    #[test]
    fn claims_imply_a_directory_below_any_admitted_entry_and_stay_one_key_per_entry() {
        let claims = LandingClaims::new(Admit::Allow, &EntrySelection::default());
        let deep = "d/".repeat(30);
        claims.claim(Path::new(&format!("{deep}f")));
        claims.claim_link(Path::new("l/s"));
        claims.claim(Path::new("xy/z"));

        assert_eq!(
            claims.landed.borrow().len() + claims.linked.borrow().len(),
            3
        );
        for implied in ["d", "d/d/d", "l"] {
            assert!(claims.implies(Path::new(implied)), "{implied}");
        }
        for not_implied in ["x", "l/s", "xy/z", "e"] {
            assert!(!claims.implies(Path::new(not_implied)), "{not_implied}");
        }
    }

    #[test]
    fn an_unclaimed_directory_is_an_absent_target() {
        let claims = LandingClaims::new(Admit::Allow, &EntrySelection::default());
        let err = claims
            .require_written(
                Path::new("h"),
                Path::new("x"),
                Path::new("x"),
                OpenedKind::Directory,
                || false,
                |_| false,
            )
            .unwrap_err();

        assert_matches!(
            err,
            ArchiveError::InvalidArchive(crate::Malformation::HardlinkTargetAbsent { .. })
        );
    }

    /// Claims that fold names on every host, after `files` were claimed and
    /// `written` written.
    fn folding_claims(files: &[&str], written: &[&str]) -> LandingClaims {
        let claims = LandingClaims {
            names: NameRule::Portable,
            ..LandingClaims::new(Admit::Allow, &EntrySelection::default())
        };
        for file in files {
            claims.claim(Path::new(file));
        }
        for file in written {
            claims.note_written(Path::new(file));
        }
        claims
    }

    fn require_folded(
        claims: &LandingClaims,
        target: &str,
        opened: OpenedKind,
        same: &str,
    ) -> Result<()> {
        claims.require_written(
            Path::new("h"),
            Path::new(target),
            Path::new(target),
            opened,
            || false,
            |spelling| spelling == Path::new(same),
        )
    }

    #[test]
    fn a_written_spelling_wins_over_a_skipped_one_and_has_to_be_the_opened_file() {
        for files in [&["A"][..], &["A", "a"][..]] {
            let claims = folding_claims(files, &["A"]);
            require_folded(&claims, "a", OpenedKind::Regular, "A").unwrap();
        }

        let foreign = folding_claims(&["A"], &["A"]);
        assert_matches!(
            require_folded(&foreign, "a", OpenedKind::Regular, "none"),
            Err(ArchiveError::InvalidArchive(
                crate::Malformation::HardlinkTargetAbsent { .. }
            ))
        );
    }

    #[test]
    fn a_skipped_file_under_another_spelling_was_not_extracted() {
        let claims = folding_claims(&["A"], &[]);
        assert_matches!(
            require_folded(&claims, "a", OpenedKind::Regular, "none"),
            Err(ArchiveError::SecurityViolation { .. })
        );
    }

    #[test]
    fn writes_after_the_index_is_built_are_found() {
        let claims = folding_claims(&["B"], &[]);
        require_folded(&claims, "a", OpenedKind::Regular, "A").unwrap_err();
        claims.note_written(Path::new("A"));
        require_folded(&claims, "a", OpenedKind::Regular, "A").unwrap();
    }

    #[test]
    fn a_directory_is_named_or_implied_under_any_spelling() {
        let claims = folding_claims(&["X/y"], &[]);
        claims.claim_directory(Path::new("D"));
        claims.claim_link(Path::new("L/s"));
        for directory in ["x", "d", "l"] {
            require_folded(&claims, directory, OpenedKind::Directory, "none").unwrap();
        }
    }

    #[test]
    fn a_link_reading_its_place_through_a_standing_symlink_is_not_counted() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default().with_strip(Some(strip));
        let through_s = |path: &Path| Some(path.strip_prefix("s").unwrap_or(path).to_path_buf());
        let apart = |_: &Path, _: &Path| false;
        let standing = DiskLinks::Standing {
            follow: &through_s,
            same_file: &apart,
        };
        for (disk, collides) in [
            (DiskLinks::Unknown { stands: &|_| false }, true),
            (standing, false),
        ] {
            let claims = LandingClaims::new(Admit::Allow, &selection);
            claims.claim(Path::new("x"));
            claims.claim_hardlink(Path::new("x"), Some(Path::new("s/x")));

            let judged = claims.require_unambiguous(Path::new("h"), Path::new("x"), &disk);

            assert_eq!(judged.is_err(), collides);
        }
    }

    #[test]
    fn standing_links_are_asked_only_about_a_contested_landing() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default().with_strip(Some(strip));
        let asked = Cell::new(0);
        let through_s = |path: &Path| {
            asked.set(asked.get() + 1);
            Some(path.strip_prefix("s").unwrap_or(path).to_path_buf())
        };
        for (self_links, disk_is_asked) in [(1, false), (2, true)] {
            let claims = LandingClaims::new(Admit::Allow, &selection);
            for _ in 0..self_links {
                claims.claim_hardlink(Path::new("x"), Some(Path::new("s/x")));
            }
            asked.set(0);

            claims
                .require_unambiguous(
                    Path::new("h"),
                    Path::new("x"),
                    &DiskLinks::Standing {
                        follow: &through_s,
                        same_file: &|_, _| false,
                    },
                )
                .unwrap();

            assert_eq!(asked.get() > 0, disk_is_asked, "{self_links}");
        }
    }

    /// A case variant of a link's landing is its own target only where names
    /// are folded and the destination opens both as one file; without a
    /// destination, only where they are folded and a file entry landed there.
    #[test]
    fn a_case_variant_target_is_the_link_only_on_a_folding_destination() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default().with_strip(Some(strip));
        let through = |path: &Path| Some(path.to_path_buf());
        for (model, same) in [PathModel::Portable, PathModel::Host]
            .into_iter()
            .flat_map(|model| [(model, true), (model, false)])
        {
            let claims = LandingClaims {
                names: model.into(),
                ..LandingClaims::new(Admit::Allow, &selection)
            };
            claims.claim(Path::new("x"));
            claims.claim_hardlink(Path::new("x"), Some(Path::new("X")));
            let one_file = |_: &Path, _: &Path| same;
            let disk = DiskLinks::Standing {
                follow: &through,
                same_file: &one_file,
            };

            let judged = claims.require_unambiguous(Path::new("h"), Path::new("x"), &disk);

            assert_eq!(
                judged.is_ok(),
                same && model.folds_names(),
                "{model:?} {same}"
            );
        }

        for (model, stands) in [PathModel::Portable, PathModel::Host]
            .into_iter()
            .flat_map(|model| [(model, true), (model, false)])
        {
            let claims = LandingClaims {
                names: model.into(),
                ..LandingClaims::new(Admit::Allow, &selection)
            };
            claims.claim(Path::new("x"));
            claims.claim_hardlink(Path::new("x"), Some(Path::new("X")));

            let judged = claims.require_unambiguous(
                Path::new("h"),
                Path::new("x"),
                &DiskLinks::Unknown {
                    stands: &|_| stands,
                },
            );

            assert_eq!(
                judged.is_ok(),
                stands && model.folds_names(),
                "{model:?} {stands}"
            );
        }
    }

    #[test]
    fn a_case_variant_is_judged_only_when_its_own_landing_is_asked() {
        let strip = StripComponents::new(non_zero!(1), non_zero!(32)).unwrap();
        let selection = EntrySelection::default().with_strip(Some(strip));
        let through = |path: &Path| Some(path.to_path_buf());
        for same in [true, false] {
            let claims = LandingClaims {
                names: NameRule::Portable,
                ..LandingClaims::new(Admit::Allow, &selection)
            };
            for index in 0..100 {
                let landing = PathBuf::from(format!("x{index}"));
                let target = PathBuf::from(format!("X{index}"));
                claims.claim(&landing);
                claims.claim_hardlink(&landing, Some(&target));
            }
            let asked = Cell::new(0);
            let one_file = |_: &Path, _: &Path| {
                asked.set(asked.get() + 1);
                same
            };
            let disk = DiskLinks::Standing {
                follow: &through,
                same_file: &one_file,
            };
            let judge =
                |target: &str| claims.require_unambiguous(Path::new("h"), Path::new(target), &disk);

            for _ in 0..3 {
                judge("other").unwrap();
            }
            assert!(claims.pending_links.borrow().is_empty());
            assert_eq!(claims.case_variants.borrow().len(), 100);
            assert_eq!(asked.get(), 0);

            assert_eq!(judge("x7").is_ok(), same);
            assert_eq!(judge("x7").is_ok(), same);
            assert_eq!(asked.get(), 1);
            assert_eq!(claims.case_variants.borrow().len(), 99);
        }
    }

    #[test]
    fn claims_keep_nothing_while_hardlinks_are_refused() {
        let claims = LandingClaims::new(Admit::Refuse, &EntrySelection::default());
        claims.claim(Path::new("x"));
        claims.note_written(Path::new("y"));

        assert!(claims.landed.borrow().is_empty());
        assert!(claims.linked.borrow().is_empty());
        assert!(claims.claimants.borrow().is_empty());
    }

    /// Whether the file left out at `left_out` is found at `place`.
    fn found_within(symlinks: &[(&str, &str)], left_out: &str, place: &str, bytes: usize) -> bool {
        let model = NameRule::Host;
        let mut claimed = Symlinks::default();
        for &(landing, target) in symlinks {
            claimed.claim(model, Path::new(landing), Some(Path::new(target)));
        }
        let mut files = LeftOutEntries {
            follow_bytes: bytes,
            ..LeftOutEntries::default()
        };
        files.note(model, Path::new(left_out), LeftOut::Selection);
        files.why(model, &claimed, [Some(Path::new(place)), None]) == Some(LeftOut::Selection)
    }

    fn found(symlinks: &[(&str, &str)], left_out: &str, place: &str) -> bool {
        found_within(symlinks, left_out, place, FOLLOWED_BYTES)
    }

    #[test]
    fn a_file_is_found_through_chained_and_nested_symlinks() {
        let symlinks = [("a", "x/../b"), ("b", "c/d"), ("c", "e"), ("e/d/f", "../g")];

        assert!(found(&symlinks, "a/h", "e/d/h"));
        assert!(found(&symlinks, "a/f", "e/g"));
        assert!(found(&symlinks, "i/h", "i/h"));
        assert!(!found(&symlinks, "i/h", "e/d/h"));
    }

    #[test]
    fn a_file_behind_a_symlink_is_found_only_while_bytes_are_left() {
        let symlinks = [("a", "b")];

        assert!(found_within(&symlinks, "a/h", "b/h", 16));
        assert!(!found_within(&symlinks, "a/h", "b/h", 2));
    }

    #[test]
    fn a_symlink_loop_leads_nowhere() {
        let symlinks = [("a", "b"), ("b", "c/../a"), ("d", "d/e")];

        assert!(!found(&symlinks, "a/h", "b/h"));
        assert!(!found(&symlinks, "d/h", "d/e/h"));
    }

    #[test]
    fn a_symlink_chain_is_followed_no_further_than_the_hop_limit() {
        let chain: Vec<(String, String)> = (0..=MAX_SYMLINK_HOPS)
            .map(|i| (format!("s{i}"), format!("s{}", i + 1)))
            .collect();
        let symlinks: Vec<(&str, &str)> = chain
            .iter()
            .map(|(landing, target)| (landing.as_str(), target.as_str()))
            .collect();
        let end = format!("s{}/h", MAX_SYMLINK_HOPS + 1);

        assert!(found(&symlinks, "s1/h", &end));
        assert!(!found(&symlinks, "s0/h", &end));
    }

    /// [`LandingClaims::followed`] looking every prefix up by its whole path,
    /// the plain form of the walk that hashes one name a step.
    fn followed_by_whole_prefixes(claims: &LandingClaims, path: &Path) -> PathBuf {
        let parts = |path: &Path| {
            path.components()
                .rev()
                .map(|component| component.as_os_str().to_os_string())
                .collect::<Vec<_>>()
        };
        let claimants = claims.claimants.borrow();
        let symlinks = claims.symlinks.borrow();
        let folds = claims.names.folds_names();
        let mut rest = parts(path);
        let mut walked = PathBuf::new();
        let mut folded = PathBuf::new();
        let mut hops = 0;
        while let Some(part) = rest.pop() {
            if part == ".." {
                walked.pop();
                folded.pop();
                continue;
            }
            if part == "." {
                continue;
            }
            walked.push(&part);
            folded.push(claims.names.name_key(&part));
            let claim = if folds {
                symlinks.by_landing.get(&folded).and_then(|link| {
                    claimants
                        .get(&walked)
                        .or_else(|| claimants.get_key(&link.landing))
                })
            } else {
                claimants.get(&walked)
            };
            if hops < MAX_SYMLINK_HOPS
                && let Some(PlaceClaims::Symlink(Some(to))) = claim
            {
                hops += 1;
                walked.pop();
                folded.pop();
                rest.extend(parts(to));
            }
        }
        walked
    }

    fn tracking_claims(model: PathModel) -> LandingClaims {
        LandingClaims {
            names: model.into(),
            collisions: Collisions::Tracked,
            ..LandingClaims::new(Admit::Allow, &EntrySelection::default())
        }
    }

    fn joined_names(
        names: &'static [&'static str],
    ) -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::strategy::Strategy as _;
        proptest::collection::vec(proptest::sample::select(names), 1..5)
            .prop_map(|parts| parts.join("/"))
    }

    proptest::proptest! {
        #[test]
        fn following_a_path_agrees_with_the_prefix_by_prefix_walk(
            entries in proptest::collection::vec(
                (
                    joined_names(&["a", "A", "b", "\u{e9}", "e\u{301}"]),
                    proptest::option::of(joined_names(&[
                        "a", "A", "b", "\u{e9}", "e\u{301}", ".", "..",
                    ])),
                ),
                0..10,
            ),
            queries in proptest::collection::vec(
                joined_names(&["a", "A", "b", "\u{e9}", "e\u{301}", ".."]),
                1..8,
            ),
        ) {
            for model in [PathModel::Host, PathModel::Portable] {
                let claims = tracking_claims(model);
                for (landing, target) in &entries {
                    match target {
                        Some(target) => {
                            claims.claim_symlink(Path::new(landing), Some(Path::new(target)));
                        }
                        None => claims.claim(Path::new(landing)),
                    }
                }
                for query in &queries {
                    let query = Path::new(query);
                    proptest::prop_assert_eq!(
                        claims.followed(query),
                        followed_by_whole_prefixes(&claims, query)
                    );
                }
            }
        }
    }

    #[test]
    fn following_a_path_hashes_no_more_names_than_it_holds() {
        for model in [PathModel::Host, PathModel::Portable] {
            let claims = tracking_claims(model);
            for link in ["p/m", "p/n"] {
                claims.claim_symlink(Path::new(link), Some(Path::new("q")));
            }
            for pairs in [4, 8] {
                let path = PathBuf::from("m/n/".repeat(pairs));
                let hashed = hashed_names::during(|| {
                    claims.followed(&path);
                });
                assert!(hashed <= 2 * pairs, "{model:?} {pairs}: {hashed}");
            }
        }
    }
}
