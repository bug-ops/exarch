//! Hardlink security validation, and the second-pass verdict on a deferred
//! link.

use std::borrow::Cow;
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
use crate::security::fs_view::Node;
use crate::security::fs_view::VirtualRoot;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::relative_below;
use crate::selection::DiskLinks;
use crate::selection::EntrySelection;
use crate::selection::LandingClaims;
use crate::selection::TargetMapping;
use crate::selection::ambiguous_target;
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

/// A hardlink target that passed its checks.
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

impl From<LinkedTarget> for HardlinkPlan {
    fn from(linked: LinkedTarget) -> Self {
        match linked {
            LinkedTarget::Checked(checked) => Self::Extracted(checked.target),
            LinkedTarget::NotExtracted(left_out) => Self::NotExtracted(left_out),
        }
    }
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

/// A hardlink target that passed `check_target_in` validation.
///
/// The path is relative, non-empty and free of NUL bytes, root and prefix
/// components; every normal component passed the component checks, and the
/// target resolved inside the extraction root when it was validated. It may
/// contain `..` components that stay inside the root, and it is re-resolved
/// when opened in the second extraction pass, so it names a lexical location,
/// not a proof about what is on disk at that time.
///
/// There is no public constructor: the only producer is `check_target_in`, so
/// a hardlink target cannot be assembled from an unchecked path.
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

/// Checks and validates the target of a hardlink at `link_path`: it must be a
/// relative path that stays inside `dest`, whatever symlinks are already there.
///
/// The checks every hardlink entry gets, exposed for benchmarks and property
/// tests under the `testing` feature.
///
/// # Errors
///
/// Returns an error when hardlinks are not allowed, the target is empty, holds
/// a NUL byte or is absolute, or it would leave the destination.
///
/// # Examples
///
/// ```
/// use exarch_core::DestDir;
/// use exarch_core::SafePath;
/// use exarch_core::SecurityConfig;
/// use exarch_core::validate_hardlink;
/// use std::path::Path;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let temp = tempfile::tempdir()?;
/// let dest = DestDir::new(temp.path().to_path_buf())?;
/// let config = SecurityConfig::default().with_allow_hardlinks(true);
/// let link = SafePath::validate(Path::new("link"), &dest, &config)?;
///
/// let target = validate_hardlink(&link, Path::new("target.txt"), &dest, &config)?;
/// assert_eq!(target.as_path(), Path::new("target.txt"));
/// assert!(validate_hardlink(&link, Path::new("../out"), &dest, &config).is_err());
/// # Ok(())
/// # }
/// ```
#[cfg(any(test, feature = "testing"))]
#[cfg_attr(
    not(feature = "testing"),
    expect(
        unreachable_pub,
        reason = "reachable outside the crate only with the testing feature"
    )
)]
pub fn validate_hardlink(
    link_path: &SafePath,
    target: &Path,
    dest: &DestDir,
    config: &SecurityConfig,
) -> Result<HardlinkTarget> {
    check_target_in(link_path.as_path(), target, dest, config, &HostFs)
        .map(|checked| checked.target)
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
            return check_by_landing(link, raw_target, selection, root, config, view);
        }
        TargetMapping::Unchanged => Cow::Borrowed(raw_target),
        TargetMapping::Mapped(mapped) => Cow::Owned(mapped),
        TargetMapping::NotExtracted => {
            return Ok(LinkedTarget::NotExtracted(NotExtractedTarget::new(
                link.entry, raw_target,
            )));
        }
    };
    check_target_in(link.landing, &target, root, config, view).map(LinkedTarget::Checked)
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
    let checked = check_target_in(link.landing, raw_target, root, config, view);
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
/// first.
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
    check_target_components(target, site, LinkBase::Destination, root, config, view)?;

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

/// Settles a hardlink the first pass deferred against the tree of every other
/// entry, the verdict extraction reaches in its second pass, for the front ends
/// that have no destination.
///
/// The order is extraction's: the selection keeps the target, no two entries
/// claim it, it resolves inside the root, it exists and is not a directory, and
/// no symlink on the way to it is a place several entries landed on.
///
/// # Errors
///
/// Returns the refusal of the link.
pub(crate) fn settle_on_tree<'p>(
    link: LinkNames<'_>,
    plan: &'p HardlinkPlan,
    claims: &LandingClaims,
    root: &VirtualRoot,
    config: &SecurityConfig,
    tree: &VirtualTree,
) -> Result<&'p HardlinkTarget> {
    let target = resolve_on_tree(link, plan, claims, root, config, tree)?;
    require_no_collision(link.entry, target.as_path(), tree)?;
    Ok(target)
}

/// [`settle_on_tree`] without its closing [`require_no_collision`], for
/// `verify`, which reports that ambiguity and still places the link: extraction
/// can refuse the placement before it sees the collision.
///
/// # Errors
///
/// Returns the refusal of the link.
pub(crate) fn resolve_on_tree<'p>(
    link: LinkNames<'_>,
    plan: &'p HardlinkPlan,
    claims: &LandingClaims,
    root: &VirtualRoot,
    config: &SecurityConfig,
    tree: &VirtualTree,
) -> Result<&'p HardlinkTarget> {
    let target = plan.require_extracted()?;
    claims.require_unambiguous(
        link.entry,
        target.as_path(),
        &DiskLinks::Unknown {
            stands: &|path| tree.exists(&root.as_path().join(path)),
        },
    )?;
    if is_file_without_links(target.as_path(), tree) {
        return Ok(target);
    }
    let mut resolved = None;
    check_target_in(link.landing, target.as_path(), root, config, tree)
        .and_then(|checked| {
            resolved = Some(checked.resolved);
            require_target_present(target.as_path(), root, tree)
        })
        .map_err(|error| match error {
            ArchiveError::InvalidArchive(Malformation::HardlinkTargetAbsent { .. }) => {
                let resolved = resolved
                    .as_deref()
                    .and_then(|path| relative_below(path, root.as_path()));
                claims.missing_target(link.entry, target.as_path(), resolved)
            }
            other => other,
        })?;
    Ok(target)
}

/// Whether `target` names a file of a tree without symlinks by names alone.
/// The first pass judged the path itself, so nothing is left to resolve.
fn is_file_without_links(target: &Path, tree: &VirtualTree) -> bool {
    !tree.has_links()
        && target
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        && matches!(tree.node_at(target), Some(Node::File))
}

/// Fails when a symlink on the way to `target` is a place several entries
/// landed on.
///
/// # Errors
///
/// Returns [`Violation::HardlinkTargetAmbiguous`].
pub(crate) fn require_no_collision(link: &Path, target: &Path, tree: &VirtualTree) -> Result<()> {
    if tree.crosses_collision(target) {
        return Err(ambiguous_target(link, target));
    }
    Ok(())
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
    fn test_validate_hardlink_allowed() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("target.txt");

        assert!(validate_hardlink(&link, &target, &dest, &config).is_ok());
    }

    #[test]
    fn test_validate_hardlink_disabled() {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default(); // hardlinks disabled by default

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("target.txt");

        assert!(validate_hardlink(&link, &target, &dest, &config).is_err());
    }

    #[test]
    fn test_validate_hardlink_absolute_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("/etc/passwd");

        let result = validate_hardlink(&link, &target, &dest, &config);
        assert_matches!(result, Err(ArchiveError::HardlinkEscape { .. }));
    }

    #[test]
    fn test_validate_hardlink_escape() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();
        let target = PathBuf::from("../../etc/passwd");

        let result = validate_hardlink(&link, &target, &dest, &config);
        assert_matches!(result, Err(ArchiveError::HardlinkEscape { .. }));
    }

    #[test]
    fn test_validate_hardlink_relative_safe() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let link = SafePath::validate(&PathBuf::from("foo/link"), &dest, &config).unwrap();
        // Safe relative path within destination
        let target = PathBuf::from("target.txt");

        let result = validate_hardlink(&link, &target, &dest, &config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validated_target_keeps_the_validated_path_and_reports_parent_dir() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        std::fs::create_dir(dest.as_path().join("d")).unwrap();

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config).unwrap();

        let plain = validate_hardlink(&link, Path::new("d/f"), &dest, &config).unwrap();
        assert_eq!(plain.as_path(), Path::new("d/f"));
        assert!(!plain.has_parent_dir());

        let stepping = validate_hardlink(&link, Path::new("d/../f"), &dest, &config).unwrap();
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
            let result = validate_hardlink(&link, Path::new(target), &dest, &config);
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

        assert!(validate_hardlink(&link, Path::new("docs/readme.txt"), &dest, &config).is_ok());
    }

    // H-TEST-2: Duplicate hardlink to same target test
    #[test]
    fn test_duplicate_hardlink_to_same_target() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        let target = PathBuf::from("target.txt");

        // Create multiple hardlinks to the same target
        for i in 0..3 {
            let link =
                SafePath::validate(&PathBuf::from(format!("link{i}")), &dest, &config).unwrap();

            let result = validate_hardlink(&link, &target, &dest, &config);
            assert!(
                result.is_ok(),
                "multiple hardlinks to same target should be allowed"
            );
        }
    }

    #[test]
    fn test_hardlink_different_targets() {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;

        // Create hardlinks to different targets
        for i in 0..3 {
            let link =
                SafePath::validate(&PathBuf::from(format!("link{i}")), &dest, &config).unwrap();
            let target = PathBuf::from(format!("target{i}.txt"));

            validate_hardlink(&link, &target, &dest, &config).unwrap();
        }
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

        let refused = validate_hardlink(&link, Path::new("keys/id"), &dest, &config);
        assert_matches!(
            refused,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetBannedComponent {
                    kind: LinkKind::Hardlink,
                    ..
                }
            })
        );

        assert!(validate_hardlink(&link, Path::new("manuals/readme"), &dest, &config).is_ok());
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

        let link = SafePath::validate(&PathBuf::from("exfil"), &dest, &config).unwrap();
        // Target traverses through the escape symlink
        let target = PathBuf::from("a/b/escape/../../etc/passwd");

        let result = validate_hardlink(&link, &target, &dest, &config);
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

        let result =
            validate_hardlink(&link, Path::new(short.file_name().unwrap()), &dest, &config);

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
            assert_matches!(
                validate_hardlink(&link, &PathBuf::from(target), &dest, &config),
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
            validate_hardlink(&link, Path::new("//host/share/x"), &dest, &config),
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
        check_target_in(
            link.as_path(),
            Path::new("target"),
            &dest,
            &config,
            &Refusing(refusal),
        )
        .map(|checked| checked.target)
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
                validate_hardlink(&link, &PathBuf::from(target), &dest, &config),
                Err(ArchiveError::HardlinkEscape { .. }),
                "{target}"
            );
        }
    }
}
