//! Hardlink security validation and tracking.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::Malformation;
use crate::Result;
use crate::SecurityConfig;
use crate::Violation;
use crate::config::Landing;
use crate::config::LinkSite;
use crate::security::fs_view::FsView;
#[cfg(any(test, feature = "testing"))]
use crate::security::fs_view::HostFs;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::LinkKind;
use crate::security::fs_view::ModelRoot;
use crate::security::fs_view::VirtualRoot;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::relative_below;
use crate::selection::EntrySelection;
use crate::selection::TargetMapping;
#[cfg(any(test, feature = "testing"))]
use crate::types::DestDir;
#[cfg(any(test, feature = "testing"))]
use crate::types::SafePath;
use crate::types::dest_dir::ProbePath;
use crate::types::safe_symlink::check_target_components;
use crate::types::safe_symlink::has_root_or_prefix;

/// Error for a hardlink whose target is absent when the link is created.
pub(crate) fn hardlink_target_missing(target: &Path) -> ArchiveError {
    ArchiveError::from(Malformation::HardlinkTargetAbsent {
        target: target.to_path_buf(),
    })
}

/// Fails with the hardlink-policy refusal unless `config` allows hardlinks.
///
/// # Errors
///
/// Returns `SecurityViolation` ("hardlinks not allowed") when hardlinks are
/// disabled.
pub(crate) fn require_hardlinks_allowed(config: &SecurityConfig) -> Result<()> {
    config
        .allowed
        .hardlinks
        .is_allowed()
        .ok_or_else(|| Violation::LinksNotAllowed(LinkKind::Hardlink).into())
}

/// Fails unless a file lands at `target` in `tree`: nothing there is
/// [`Malformation::HardlinkTargetAbsent`], a directory is
/// [`Malformation::HardlinkTargetDirectory`].
///
/// # Errors
///
/// Returns [`Malformation::HardlinkTargetAbsent`] when nothing lands at
/// `target` in `tree`, and [`Malformation::HardlinkTargetDirectory`] when the
/// path resolves to a directory.
pub(crate) fn require_target_present(
    target: &Path,
    root: &VirtualRoot,
    tree: &VirtualTree,
) -> Result<()> {
    let target_full = root.as_path().join(target);
    if !tree.exists(&target_full) {
        return Err(hardlink_target_missing(target));
    }
    if tree.resolves_to_dir(&target_full) {
        return Err(Malformation::HardlinkTargetDirectory {
            target: target.to_path_buf(),
        }
        .into());
    }
    Ok(())
}

/// A hardlink target that passed its checks and is not tracked yet.
#[derive(Debug)]
pub(crate) struct CheckedHardlink {
    resolved: PathBuf,
    target: HardlinkTarget,
}

/// A hardlink whose target the selection leaves out: it is not selected or is
/// stripped away.
///
/// Extraction refuses the link only in its second pass, after every entry was
/// seen, so the refusal is carried until then instead of being raised at the
/// link's own position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotExtractedTarget {
    link: Box<str>,
    target: Box<str>,
}

impl NotExtractedTarget {
    /// The target of the link entry `link`, as the archive names it.
    pub(crate) fn new(link: &Path, target: &Path) -> Self {
        Self {
            link: crate::path_text(link).into(),
            target: crate::path_text(target).into(),
        }
    }

    /// The refusal of the link.
    pub(crate) fn refusal(&self) -> ArchiveError {
        Violation::HardlinkTargetNotExtracted {
            link: self.link.clone(),
            target: self.target.clone(),
        }
        .into()
    }
}

/// `target` with every `..` applied to the name before it, without looking
/// anything up.
fn lexical_form(target: &Path) -> PathBuf {
    let mut form = PathBuf::new();
    for component in target.components() {
        match component {
            Component::ParentDir => {
                form.pop();
            }
            Component::Normal(name) => form.push(name),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    form
}

/// The first-pass verdict on a hardlink's target.
#[derive(Debug)]
pub(crate) enum LinkedTarget {
    /// The target passed its checks.
    Checked(CheckedHardlink),
    /// The selection leaves the target out.
    NotExtracted(NotExtractedTarget),
}

/// What the second pass does with a hardlink's target.
#[derive(Debug)]
pub(crate) enum HardlinkPlan {
    /// The target passed validation and is copied.
    Extracted(HardlinkTarget),
    /// The link is refused when the second pass reaches it.
    NotExtracted(NotExtractedTarget),
}

impl HardlinkPlan {
    /// The validated target, or the refusal of a target the selection left out.
    ///
    /// # Errors
    ///
    /// Returns [`Violation::HardlinkTargetNotExtracted`] for a target the
    /// selection leaves out.
    pub(crate) fn require_extracted(&self) -> Result<&HardlinkTarget> {
        match self {
            Self::Extracted(target) => Ok(target),
            Self::NotExtracted(left_out) => Err(left_out.refusal()),
        }
    }

    /// The validated target, if the selection keeps it.
    pub(crate) const fn extracted(&self) -> Option<&HardlinkTarget> {
        match self {
            Self::Extracted(target) => Some(target),
            Self::NotExtracted(_) => None,
        }
    }
}

/// A hardlink target that passed `HardlinkTracker` validation.
///
/// The path is relative, non-empty and free of NUL bytes, root and prefix
/// components; every normal component passed the component checks, and the
/// target resolved inside the extraction root when it was validated. It may
/// contain `..` components that stay inside the root, and it is re-resolved
/// when opened in the second extraction pass, so it names a lexical location,
/// not a proof about what is on disk at that time.
///
/// There is no public constructor: the only producer is
/// `HardlinkTracker`'s validation, so a hardlink target cannot be assembled
/// from an unchecked path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardlinkTarget(PathBuf);

impl HardlinkTarget {
    /// Returns the validated target, relative to the destination directory.
    #[inline]
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Whether the target steps out of a directory it entered (`d/../f`).
    #[must_use]
    pub fn has_parent_dir(&self) -> bool {
        self.0
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    }

    /// Names the target below `dest` for a read-only probe.
    #[must_use]
    pub(crate) fn probe_under(&self, dest: &crate::types::DestDir) -> ProbePath {
        dest.probe(&self.0)
    }

    /// Read-only probes of the target's parent directories below `dest`,
    /// outermost first.
    pub(crate) fn parent_probes<'a>(
        &'a self,
        dest: &'a crate::types::DestDir,
    ) -> impl Iterator<Item = ProbePath> + 'a {
        let mut prefix = PathBuf::new();
        self.0
            .parent()
            .into_iter()
            .flat_map(Path::components)
            .map(move |component| {
                prefix.push(component);
                dest.probe(&prefix)
            })
    }
}

/// The two names of a link entry: as the archive spells it and where it lands.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LinkNames<'a> {
    /// The entry's name in the archive.
    pub entry: &'a Path,
    /// The entry's landing, validated or about to be.
    pub landing: &'a Path,
}

/// Tracks hardlink targets during extraction.
///
/// Hardlinks in archives can be used for attacks:
/// 1. Link to files outside the extraction directory
/// 2. Create multiple hardlinks to the same file (resource exhaustion)
/// 3. Link to sensitive files (if absolute paths allowed)
///
/// This tracker ensures:
/// - Hardlinks are allowed in the security configuration
/// - Targets are relative paths
/// - Targets resolve within the destination directory
/// - Duplicate hardlinks are detected
///
/// # Two-Pass Validation
///
/// Hardlinks require two-pass validation:
/// 1. **First pass (during validation):** Track target paths, verify they're
///    within bounds
/// 2. **Second pass (after extraction):** Verify targets actually exist
///
/// This is necessary because hardlink targets may appear later in the archive.
///
/// # Examples
///
/// ```ignore
/// use exarch_core::SecurityConfig;
/// use exarch_core::HardlinkTracker;
/// use exarch_core::DestDir;
/// use exarch_core::SafePath;
/// use std::path::Path;
/// use std::path::PathBuf;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let dest = DestDir::new(PathBuf::from("/tmp"))?;
/// let mut config = SecurityConfig::default();
/// config.allowed.hardlinks = exarch_core::Admit::Allow;
///
/// let mut tracker = HardlinkTracker::new();
/// let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)?;
/// let target = Path::new("target.txt");
///
/// tracker.validate_hardlink(&link, target, &dest, &config)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Default)]
#[cfg_attr(
    not(feature = "testing"),
    expect(
        unreachable_pub,
        reason = "reachable outside the crate only with the testing feature"
    )
)]
pub struct HardlinkTracker {
    /// Maps target path to the first link path that referenced it
    seen_targets: HashMap<PathBuf, PathBuf>,
}

#[cfg_attr(
    not(feature = "testing"),
    expect(
        unreachable_pub,
        reason = "reachable outside the crate only with the testing feature"
    )
)]
impl HardlinkTracker {
    /// Creates a new hardlink tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen_targets: HashMap::new(),
        }
    }

    /// Validates that a hardlink target is safe and tracks it.
    ///
    /// # Performance
    ///
    /// Typical execution time: ~1-5 μs (`HashMap` insert + path validation)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Hardlinks are not allowed in configuration
    /// - Target is empty or contains NUL bytes
    /// - Target is an absolute path (including Windows drive/UNC prefixes)
    /// - Target would escape the destination directory
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use exarch_core::SecurityConfig;
    /// use exarch_core::HardlinkTracker;
    /// use exarch_core::DestDir;
    /// use exarch_core::SafePath;
    /// use std::path::Path;
    /// use std::path::PathBuf;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dest = DestDir::new(PathBuf::from("/tmp"))?;
    /// let mut config = SecurityConfig::default();
    /// config.allowed.hardlinks = exarch_core::Admit::Allow;
    ///
    /// let mut tracker = HardlinkTracker::new();
    /// let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)?;
    /// let target = Path::new("target.txt");
    ///
    /// tracker.validate_hardlink(&link, target, &dest, &config)?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(any(test, feature = "testing"))]
    pub fn validate_hardlink(
        &mut self,
        link_path: &SafePath,
        target: &Path,
        dest: &DestDir,
        config: &SecurityConfig,
    ) -> Result<HardlinkTarget> {
        self.validate_hardlink_in(link_path.as_path(), target, dest, config, &HostFs)
    }

    /// Validates against `view` instead of the real filesystem.
    pub(crate) fn validate_hardlink_in<V: FsView>(
        &mut self,
        link_path: &Path,
        target: &Path,
        root: &V::Root,
        config: &SecurityConfig,
        view: &V,
    ) -> Result<HardlinkTarget> {
        let checked = Self::check_target_in(link_path, target, root, config, view)?;
        Ok(self.record_checked(checked, link_path))
    }

    /// Tracks a checked target for the link at `link_path`, whose parents were
    /// vetted.
    fn record_checked(&mut self, checked: CheckedHardlink, link_path: &Path) -> HardlinkTarget {
        // H-PERF-6: use entry API
        self.seen_targets
            .entry(checked.resolved)
            .or_insert_with(|| link_path.to_path_buf());
        checked.target
    }

    /// Tracks the first-pass verdict on the target of the link at `link_path`;
    /// a target the selection leaves out is not tracked.
    pub(crate) fn record(&mut self, linked: LinkedTarget, link_path: &Path) -> HardlinkPlan {
        match linked {
            LinkedTarget::Checked(checked) => {
                HardlinkPlan::Extracted(self.record_checked(checked, link_path))
            }
            LinkedTarget::NotExtracted(left_out) => HardlinkPlan::NotExtracted(left_out),
        }
    }

    /// Checks the target `mapping` makes of `raw_target`, the target of the
    /// link entry `link`: a target the selection leaves out is carried as
    /// [`LinkedTarget::NotExtracted`] instead of being refused here.
    ///
    /// # Errors
    ///
    /// Returns the refusal of the checked target.
    pub(crate) fn check_mapped_in<V: FsView>(
        link: LinkNames<'_>,
        raw_target: &Path,
        mapping: TargetMapping<'_>,
        root: &V::Root,
        config: &SecurityConfig,
        view: &V,
    ) -> Result<LinkedTarget> {
        let target = match mapping {
            TargetMapping::ByLanding(selection) => {
                return Self::check_by_landing(link, raw_target, selection, root, config, view);
            }
            TargetMapping::Unchanged => Cow::Borrowed(raw_target),
            TargetMapping::Mapped(mapped) => Cow::Owned(mapped),
            TargetMapping::NotExtracted => {
                return Ok(LinkedTarget::NotExtracted(NotExtractedTarget::new(
                    link.entry, raw_target,
                )));
            }
        };
        Self::check_target_in(link.landing, &target, root, config, view).map(LinkedTarget::Checked)
    }

    /// Resolves `raw_target`, then matches the location it resolves to against
    /// the patterns of `selection`. An escape wins over the selection.
    fn check_by_landing<V: FsView>(
        link: LinkNames<'_>,
        raw_target: &Path,
        selection: &EntrySelection,
        root: &V::Root,
        config: &SecurityConfig,
        view: &V,
    ) -> Result<LinkedTarget> {
        let checked = Self::check_target_in(link.landing, raw_target, root, config, view);
        let landing = match &checked {
            Ok(checked) => relative_below(&checked.resolved, root.as_path()).map(Cow::Borrowed),
            // The lexical form only picks the refusal; it never accepts.
            Err(ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(LinkKind::Hardlink),
            }) => Some(Cow::Owned(lexical_form(raw_target))),
            Err(_) => None,
        };
        if landing.is_some_and(|landing| selection.leaves_out(&landing)) {
            return Ok(LinkedTarget::NotExtracted(NotExtractedTarget::new(
                link.entry, raw_target,
            )));
        }
        checked.map(LinkedTarget::Checked)
    }

    /// Checks the target of a hardlink at `link_path` without vetting the
    /// link's own parents, so every front end reports the target's refusal
    /// first, and without tracking it.
    ///
    /// # Errors
    ///
    /// Returns the refusal of the target.
    pub(crate) fn check_target_in<V: FsView>(
        link_path: &Path,
        target: &Path,
        root: &V::Root,
        config: &SecurityConfig,
        view: &V,
    ) -> Result<CheckedHardlink> {
        require_hardlinks_allowed(config)?;

        view.path_model()
            .check_link_target_length(target, LinkKind::Hardlink)
            .map_err(ArchiveError::Io)?;

        // Reject empty targets: they do not point anywhere.
        if target.is_empty() {
            return Err(Violation::LinkTargetEmpty(LinkKind::Hardlink).into());
        }

        // Reject null bytes in the target before any error message can be
        // built from it. Without this check, a NUL byte either falls
        // through to the OS as a raw `io::Error`, or gets embedded verbatim
        // into a formatted `InvalidArchive` message further downstream (e.g.
        // "hardlink target does not exist: {target}"). The message here
        // intentionally omits the raw target bytes.
        if crate::types::safe_path::has_null_bytes(target) {
            return Err(Violation::LinkTargetNul(LinkKind::Hardlink).into());
        }

        // H-SEC-2: Reject Windows-specific absolute path components in target
        // (before resolution) This prevents bypasses on Windows like
        // C:\ or \\server\share
        if has_root_or_prefix(target) {
            return Err(ArchiveError::HardlinkEscape {
                path: link_path.to_path_buf(),
            });
        }

        let site = LinkSite {
            link: link_path,
            kind: LinkKind::Hardlink,
        };
        check_target_components(target, site, view.path_model(), config)?;

        // Also reject absolute targets (redundant with above, but keeps
        // existing check)
        if target.is_absolute() {
            return Err(ArchiveError::HardlinkEscape {
                path: link_path.to_path_buf(),
            });
        }

        // Resolve target against destination, following any on-disk symlinks
        // encountered during traversal.
        //
        // String-based normalization is insufficient: if a previously extracted
        // symlink lies on the target path, a hardlink target can escape the
        // extraction root via on-disk resolution even though string
        // normalization would pass (two-hop chain bypass,
        // GHSA-83g3-92jg-28cx variant — #116).
        let resolved = view
            .resolve_link_target(link_path, target, LinkBase::Destination, root)
            .map_err(|refusal| refusal.into_link_error(link_path, target, LinkKind::Hardlink))?;

        // The literal target passed above; the location it resolves to may run
        // through a symlink already on disk, so it is checked too.
        config.check_landing(&resolved, root.as_path(), Landing::Link(site))?;
        if relative_below(&resolved, root.as_path()).is_some_and(Path::is_empty) {
            return Err(Malformation::HardlinkTargetDirectory {
                target: target.to_path_buf(),
            }
            .into());
        }

        Ok(CheckedHardlink {
            resolved,
            target: HardlinkTarget(target.to_path_buf()),
        })
    }

    /// Validates a hardlink target against the final tree: the escape checks
    /// of [`validate_hardlink_in`](Self::validate_hardlink_in), then that the
    /// target exists there and is not a directory.
    ///
    /// Used by `verify`, which judges a link once the whole tree is known. The
    /// `list` preview splits the same two steps: the escape checks at the
    /// link's own position, as extraction does, and
    /// [`require_target_present`] once every entry has landed.
    ///
    /// # Errors
    ///
    /// Returns the validation error, [`Malformation::HardlinkTargetAbsent`]
    /// when nothing lands at the target, or
    /// [`Malformation::HardlinkTargetDirectory`] when a directory does.
    pub(crate) fn check_hardlink_target(
        &mut self,
        link_path: &Path,
        target: &Path,
        root: &VirtualRoot,
        config: &SecurityConfig,
        tree: &VirtualTree,
    ) -> Result<()> {
        let checked = Self::check_target_in(link_path, target, root, config, tree)?;
        self.record_checked(checked, link_path);
        require_target_present(target, root, tree)
    }

    /// Returns the number of tracked hardlinks.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn count(&self) -> usize {
        self.seen_targets.len()
    }
}

#[cfg(test)]
impl HardlinkTracker {
    pub(crate) fn has_target(&self, target: &Path) -> bool {
        self.seen_targets.contains_key(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::handle_resolution::Refusal;
    use std::assert_matches;
    use tempfile::TempDir;

    fn create_test_dest() -> (TempDir, DestDir) {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = DestDir::new(temp.path().to_path_buf()).expect("failed to create dest");
        (temp, dest)
    }

    #[test]
    fn test_hardlink_tracker_new() {
        let tracker = HardlinkTracker::new();
        assert_eq!(tracker.count(), 0);
    }

    #[test]
    fn test_validate_hardlink_allowed() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("target.txt");

        assert!(
            tracker
                .validate_hardlink(&link, &target, &dest, &config)
                .is_ok()
        );
        assert_eq!(tracker.count(), 1);
    }

    #[test]
    fn test_validate_hardlink_disabled() {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default(); // hardlinks disabled by default

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("target.txt");

        assert!(
            tracker
                .validate_hardlink(&link, &target, &dest, &config)
                .is_err()
        );
    }

    #[test]
    fn test_validate_hardlink_absolute_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("/etc/passwd");

        let result = tracker.validate_hardlink(&link, &target, &dest, &config);
        assert_matches!(result, Err(ArchiveError::HardlinkEscape { .. }));
    }

    #[test]
    fn test_validate_hardlink_escape() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("../../etc/passwd");

        let result = tracker.validate_hardlink(&link, &target, &dest, &config);
        assert_matches!(result, Err(ArchiveError::HardlinkEscape { .. }));
    }

    #[test]
    fn test_hardlink_tracker_multiple() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();

        let link1 = SafePath::validate(&PathBuf::from("link1"), &dest, &config).unwrap();
        let link2 = SafePath::validate(&PathBuf::from("link2"), &dest, &config).unwrap();

        tracker
            .validate_hardlink(&link1, &PathBuf::from("target1.txt"), &dest, &config)
            .unwrap();
        tracker
            .validate_hardlink(&link2, &PathBuf::from("target2.txt"), &dest, &config)
            .unwrap();

        assert_eq!(tracker.count(), 2);
    }

    #[test]
    fn test_hardlink_tracker_has_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("target.txt");

        tracker
            .validate_hardlink(&link, &target, &dest, &config)
            .unwrap();

        let resolved_target = dest.as_path().join(&target);
        assert!(tracker.has_target(&resolved_target));
    }

    #[test]
    fn a_refused_target_is_not_tracked() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        let refused = tracker.validate_hardlink(&link, &PathBuf::from("../out"), &dest, &config);

        assert!(refused.is_err());
        assert_eq!(tracker.count(), 0);
        assert!(!tracker.has_target(&dest.as_path().join("../out")));
    }

    #[test]
    fn test_hardlink_tracker_relative_safe() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("foo/link"), &dest, &config).unwrap();
        // Safe relative path within destination
        let target = PathBuf::from("target.txt");

        let result = tracker.validate_hardlink(&link, &target, &dest, &config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validated_target_keeps_the_validated_path_and_reports_parent_dir() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        std::fs::create_dir(dest.as_path().join("d")).unwrap();

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        let plain = tracker
            .validate_hardlink(&link, Path::new("d/f"), &dest, &config)
            .unwrap();
        assert_eq!(plain.as_path(), Path::new("d/f"));
        assert!(!plain.has_parent_dir());

        let stepping = tracker
            .validate_hardlink(&link, Path::new("d/../f"), &dest, &config)
            .unwrap();
        assert_eq!(stepping.as_path(), Path::new("d/../f"));
        assert!(stepping.has_parent_dir());
    }

    #[test]
    fn test_hardlink_target_in_banned_directory_is_refused() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("copy"), &dest, &config).unwrap();

        for target in [
            ".ssh/id_ed25519",
            ".SSH/id_ed25519",
            ".\u{17f}sh/id_ed25519",
            ".\u{df}h/id_ed25519",
            ".aw\u{17f}/credentials",
            ".\u{212a}ube/config",
            ".doc\u{212a}er/config.json",
            ".git/config",
            ".gnupg/key",
            "d/.env",
        ] {
            let mut tracker = HardlinkTracker::new();
            let result = tracker.validate_hardlink(&link, Path::new(target), &dest, &config);
            assert_matches!(
                result,
                Err(ArchiveError::SecurityViolation {
                    kind: Violation::LinkTargetBannedComponent {
                        kind: LinkKind::Hardlink,
                        ..
                    }
                }),
                "target {target:?} must be refused"
            );
        }
    }

    #[test]
    fn test_hardlink_target_outside_banned_directory_is_allowed() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("copy"), &dest, &config).unwrap();

        let mut tracker = HardlinkTracker::new();
        assert!(
            tracker
                .validate_hardlink(&link, Path::new("docs/readme.txt"), &dest, &config)
                .is_ok()
        );
    }

    // H-TEST-2: Duplicate hardlink to same target test
    #[test]
    fn test_duplicate_hardlink_to_same_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let target = PathBuf::from("target.txt");

        // Create multiple hardlinks to the same target
        for i in 0..3 {
            let link =
                SafePath::validate(&PathBuf::from(format!("link{i}")), &dest, &config).unwrap();

            let result = tracker.validate_hardlink(&link, &target, &dest, &config);
            assert!(
                result.is_ok(),
                "multiple hardlinks to same target should be allowed"
            );
        }

        // All three links point to the same target, so only 1 unique target
        // tracked
        assert_eq!(
            tracker.count(),
            1,
            "should track unique targets, not individual links"
        );
    }

    #[test]
    fn test_hardlink_different_targets() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let mut tracker = HardlinkTracker::new();

        // Create hardlinks to different targets
        for i in 0..3 {
            let link =
                SafePath::validate(&PathBuf::from(format!("link{i}")), &dest, &config).unwrap();
            let target = PathBuf::from(format!("target{i}.txt"));

            tracker
                .validate_hardlink(&link, &target, &dest, &config)
                .unwrap();
        }

        // Three different targets
        assert_eq!(tracker.count(), 3, "should track each unique target");
    }

    #[test]
    #[cfg(unix)]
    fn test_hardlink_through_existing_symlink_is_judged_where_it_lands() {
        use std::os::unix::fs::symlink;

        let (temp, dest) = create_test_dest();
        let root = temp.path();
        std::fs::create_dir(root.join(".ssh")).unwrap();
        std::fs::File::create(root.join(".ssh/id")).unwrap();
        std::fs::create_dir(root.join("docs")).unwrap();
        std::fs::File::create(root.join("docs/readme")).unwrap();
        symlink(".ssh", root.join("keys")).unwrap();
        symlink("docs", root.join("manuals")).unwrap();

        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("copy"), &dest, &config).unwrap();

        let refused =
            HardlinkTracker::new().validate_hardlink(&link, Path::new("keys/id"), &dest, &config);
        assert_matches!(
            refused,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetBannedComponent {
                    kind: LinkKind::Hardlink,
                    ..
                }
            })
        );

        assert!(
            HardlinkTracker::new()
                .validate_hardlink(&link, Path::new("manuals/readme"), &dest, &config)
                .is_ok()
        );
    }

    /// Hardlink target that traverses through an already-extracted symlink must
    /// be rejected (two-hop chain, GHSA-83g3-92jg-28cx variant — issue #116).
    ///
    /// Entry 2 (symlink a/b/c/up -> ../..) is on disk when hardlink is
    /// validated. Target a/b/escape/../../etc/passwd: string normalization
    /// → dest/a/etc/passwd (looks safe), but if a/b/escape is an on-disk
    /// symlink resolving outside dest, the hardlink must be rejected.
    #[test]
    #[cfg(unix)]
    fn test_hardlink_two_hop_chain_rejected() {
        use std::fs;
        use std::os::unix;

        let (temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        // Simulate on-disk state after extracting the two symlink entries.
        let a = temp.path().join("a");
        let b = a.join("b");
        let c = b.join("c");
        fs::create_dir_all(&c).unwrap();
        // a/b/c/up -> ../..  (first hop: resolves to a/)
        unix::fs::symlink("../..", c.join("up")).unwrap();
        // a/b/escape -> c/up/../..  (second hop: resolves outside dest on disk)
        unix::fs::symlink("c/up/../..", b.join("escape")).unwrap();

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("exfil"), &dest, &config).unwrap();
        // Target traverses through the escape symlink
        let target = PathBuf::from("a/b/escape/../../etc/passwd");

        let result = tracker.validate_hardlink(&link, &target, &dest, &config);
        assert_matches!(
            result,
            Err(ArchiveError::HardlinkEscape { .. }),
            "hardlink through two-hop symlink chain must be rejected"
        );
    }

    #[test]
    #[cfg(windows)]
    fn a_hardlink_target_through_an_alternate_8_3_spelling_is_refused_as_an_alias() {
        let (temp, dest) = create_test_dest();
        let long = temp.path().join("exarchlongfilename.txt");
        std::fs::write(&long, b"x").unwrap();
        let Some(short) = crate::test_utils::short_spelling(&long) else {
            eprintln!("skipping: the volume has no 8.3 names");
            return;
        };
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        let result = HardlinkTracker::new().validate_hardlink(
            &link,
            Path::new(short.file_name().unwrap()),
            &dest,
            &config,
        );

        assert_matches!(
            result,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. }
            })
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_hardlink_rejects_windows_hazards_in_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        for target in ["dir/foo.", "dir/foo ", "dir/a:b", "sub/NUL"] {
            let mut tracker = HardlinkTracker::new();
            assert_matches!(
                tracker.validate_hardlink(&link, &PathBuf::from(target), &dest, &config),
                Err(ArchiveError::SecurityViolation { .. }),
                "{target}"
            );
        }
    }

    #[test]
    fn test_hardlink_rejects_slash_unc_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        assert_matches!(
            HardlinkTracker::new().validate_hardlink(
                &link,
                Path::new("//host/share/x"),
                &dest,
                &config
            ),
            Err(ArchiveError::HardlinkEscape { .. })
        );
    }

    /// Host view whose link resolution always ends in the given refusal.
    struct Refusing(fn() -> Refusal);

    impl FsView for Refusing {
        type Root = DestDir;

        fn path_model(&self) -> crate::security::fs_view::PathModel {
            HostFs.path_model()
        }

        fn exists(&self, path: &Path) -> bool {
            HostFs.exists(path)
        }

        fn is_dir(&self, path: &Path) -> bool {
            HostFs.is_dir(path)
        }

        fn is_symlink(&self, path: &Path) -> std::io::Result<bool> {
            HostFs.is_symlink(path)
        }

        fn canonicalize(
            &self,
            path: &Path,
            root: &DestDir,
        ) -> std::io::Result<crate::security::fs_view::Containment> {
            HostFs.canonicalize(path, root)
        }

        fn resolve_link_target(
            &self,
            _link: &Path,
            _target: &Path,
            _base: LinkBase,
            _root: &DestDir,
        ) -> std::result::Result<PathBuf, Refusal> {
            Err((self.0)())
        }
    }

    fn validate_refused(refusal: fn() -> Refusal) -> Result<HardlinkTarget> {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        HardlinkTracker::new().validate_hardlink_in(
            link.as_path(),
            Path::new("target"),
            &dest,
            &config,
            &Refusing(refusal),
        )
    }

    #[test]
    fn a_hardlink_resolution_failure_is_io_and_a_verdict_is_an_escape() {
        assert_matches!(
            validate_refused(|| Refusal::Resource(std::io::Error::other("no descriptors"))),
            Err(ArchiveError::Io(_))
        );
        assert_matches!(
            validate_refused(|| Refusal::Unopenable(std::io::Error::other("cannot open"))),
            Err(ArchiveError::Io(_))
        );
        assert_matches!(
            validate_refused(|| Refusal::Escape),
            Err(ArchiveError::HardlinkEscape { .. })
        );
    }

    /// Regression for GHSA-5qh5-c9fp-66jm: UNC and device-namespace targets
    /// must be rejected as escapes before any filesystem probe. Unverified
    /// locally; runs only in the Windows CI job.
    #[test]
    #[cfg(windows)]
    fn test_hardlink_rejects_unc_and_device_targets_windows() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        for target in [
            r"\\host\share\x",
            "//host/share/x",
            r"\\?\UNC\host\share\x",
            r"\\.\UNC\host\share\x",
            r"\??\UNC\host\share\x",
        ] {
            assert_matches!(
                HardlinkTracker::new().validate_hardlink(
                    &link,
                    &PathBuf::from(target),
                    &dest,
                    &config
                ),
                Err(ArchiveError::HardlinkEscape { .. }),
                "{target}"
            );
        }
    }
}
