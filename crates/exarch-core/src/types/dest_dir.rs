//! Validated destination directory type.

use crate::ArchiveError;
use crate::ConfigProblem;
use crate::ConfigSetting;
use crate::DestinationStep;
use crate::Result;
use crate::staging::CreatedDirs;
use std::path::Path;
use std::path::PathBuf;

/// A validated destination directory for archive extraction.
///
/// This type represents a directory that has been validated to:
/// - Exist on the filesystem
/// - Be a directory (not a file)
/// - Be writable by the current process
/// - Be represented as an absolute canonical path
///
/// # Security Properties
///
/// Once constructed, a `DestDir` is guaranteed to be a valid, writable
/// directory. All paths are canonicalized to prevent TOCTOU
/// (time-of-check-time-of-use) attacks.
///
/// # Examples
///
/// ```no_run
/// use exarch_core::DestDir;
/// use std::path::PathBuf;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let dest = DestDir::new(PathBuf::from("/tmp/extraction"))?;
/// println!("Extracting to: {}", dest.as_path().display());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestDir {
    canonical: PathBuf,
    written: PathBuf,
}

impl DestDir {
    /// Creates a new `DestDir` after validating the path.
    ///
    /// # Validation
    ///
    /// This function performs the following checks:
    /// 1. Verifies the path exists
    /// 2. Verifies the path is a directory
    /// 3. Canonicalizes the path to an absolute path
    /// 4. Checks write permissions (platform-specific)
    ///
    /// # Security Considerations
    ///
    /// **Symlinked destination roots are accepted by design.** If `path`
    /// itself is a symlink (or contains one), it is resolved via
    /// [`canonicalize`](Path::canonicalize) and extraction proceeds against
    /// the resolved directory — matching the behavior of `tar -C` and
    /// `unzip -d`. This is not a gap: the guarantee `DestDir` provides is
    /// that every extracted path is validated against the *canonical* root,
    /// not that the resolved directory is lexically identical to what the
    /// caller passed in. Containment holds either way, because validation
    /// runs against the canonical path.
    ///
    /// Callers that perform destructive operations on the destination entry
    /// itself — renaming it aside, `remove_dir_all`-ing it, or otherwise
    /// replacing it — need a stricter guarantee than `DestDir` provides, or
    /// can provide, since its whole purpose is to resolve into the target
    /// the symlink points at. Do not substitute an ad hoc `symlink_metadata`
    /// check on the final component; see `exarch-cli`'s
    /// `resolve_atomic_force_replace`
    /// (`crates/exarch-cli/src/commands/extract.rs`) for the reference
    /// implementation, which closes GHSA-x8wr-7ww2-c94x for `--atomic
    /// --force` extraction by pinning the destination's parent with an open
    /// file descriptor, classifying the final component relative to that
    /// descriptor, and re-verifying its identity immediately before the
    /// destructive swap.
    ///
    /// **TOCTOU Warning**: This function has a time-of-check-time-of-use
    /// (TOCTOU) race condition between the `exists()`, `is_dir()`, and
    /// `canonicalize()` calls. An attacker with filesystem access could
    /// replace the directory with a symlink between these checks.
    ///
    /// This is partially mitigated by:
    /// - Canonicalizing the path, which resolves symlinks
    /// - Validating all extracted paths against the canonical destination
    ///
    /// Extraction narrows this further: the destination is opened once and
    /// every write below it is relative to that directory handle (a descriptor
    /// on Unix, an NT handle on Windows; see the
    /// `pinned_dir` module). The gap between `canonicalize` and that open
    /// remains, and needs write access to the destination's parent to use.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The path does not exist, cannot be canonicalized, or is not writable
    ///   (on Unix): [`ArchiveError::DestinationNotAccessible`], which keeps the
    ///   path as a structured field so bindings can redact it
    /// - The path exists but is not a directory
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use exarch_core::DestDir;
    /// use std::path::PathBuf;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dest = DestDir::new(PathBuf::from("/tmp"))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        // Verify path exists
        if !path.exists() {
            return Err(ArchiveError::destination_not_accessible(
                &path,
                DestinationStep::Resolve,
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "destination directory does not exist",
                ),
            ));
        }

        // Verify it's a directory
        if !path.is_dir() {
            return Err(not_a_directory());
        }

        // Canonicalize to absolute path
        let canonical = path.canonicalize().map_err(|e| {
            ArchiveError::destination_not_accessible(&path, DestinationStep::Resolve, e)
        })?;

        // M-CODE-6: Check write permissions using libc::access() (Unix only)
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;

            // access() checks write and search permission for the real uid and
            // gid
            let path_cstring = CString::new(canonical.as_os_str().as_bytes()).map_err(|_| {
                ArchiveError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path contains null byte",
                ))
            })?;

            // SAFETY: access() is safe to call with a valid C string.
            // The pointer is valid for the duration of the call.
            // access() does not modify the string and returns immediately.
            #[expect(unsafe_code, reason = "calls libc::access on a valid C string")]
            let result = unsafe { libc::access(path_cstring.as_ptr(), libc::W_OK | libc::X_OK) };

            if result != 0 {
                return Err(ArchiveError::destination_not_accessible(
                    &path,
                    DestinationStep::WriteAccess,
                    std::io::Error::last_os_error(),
                ));
            }
        }

        let written = std::path::absolute(&path).unwrap_or_else(|_| canonical.clone());
        Ok(Self { canonical, written })
    }

    /// Creates a new `DestDir`, creating the directory (and all parents) if it
    /// does not exist.
    ///
    /// Equivalent to `mkdir -p` followed by [`DestDir::new`]. On Unix every
    /// directory the call creates gets owner write and search permission, so a
    /// restrictive umask cannot make the destination unusable; a directory that
    /// already existed keeps its mode. When the call fails, the directories it
    /// created are removed.
    ///
    /// If `path` is an existing symlink to a directory, `create_dir_all`
    /// follows it and this function resolves to the symlink's target — the
    /// same accept-and-resolve policy documented on [`DestDir::new`]. This
    /// function does not tighten that policy; see [`DestDir::new`]'s
    /// `# Security Considerations` for what destructive callers need instead.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::InvalidConfiguration`] if `path` is an existing
    /// non-directory, [`ArchiveError::DestinationNotAccessible`] naming `path`
    /// if the directory cannot be created, and any error of [`DestDir::new`]
    /// if validation fails.
    pub fn new_or_create(path: impl Into<PathBuf>) -> Result<Self> {
        Self::new_or_create_recording(path).map(|(dest, _)| dest)
    }

    /// [`new_or_create`](Self::new_or_create) that also says which directories
    /// it made, for a run that removes them when it fails.
    pub(crate) fn new_or_create_recording(path: impl Into<PathBuf>) -> Result<(Self, CreatedDirs)> {
        let path = path.into();
        let created = CreatedDirs::create(&path).map_err(|e| {
            if path.metadata().is_ok_and(|metadata| !metadata.is_dir()) {
                not_a_directory()
            } else {
                ArchiveError::destination_not_accessible(&path, DestinationStep::Create, e)
            }
        })?;
        match Self::new(path) {
            Ok(dest) => Ok((dest, created)),
            Err(error) => {
                created.remove();
                Err(error)
            }
        }
    }

    /// Returns the path as a `&Path`.
    #[inline]
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.canonical
    }

    /// The destination as the caller wrote it, made absolute but with no link
    /// resolved (`/var/x` where [`as_path`](Self::as_path) says
    /// `/private/var/x`). Only an absolute symlink target is ever read
    /// through it, to recognize a link the destination already holds.
    #[cfg(unix)]
    #[inline]
    #[must_use]
    pub(crate) fn written(&self) -> &Path {
        &self.written
    }

    /// Joins a `SafePath` to this destination directory.
    ///
    /// This method combines the destination directory with a validated safe
    /// path to produce the final extraction path. It accepts only a
    /// `Resolved` path, whose parent was
    /// resolved during validation; a path whose parent is vetted at write
    /// time is refused at compile time.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use exarch_core::DestDir;
    /// use exarch_core::SafePath;
    /// use exarch_core::SecurityConfig;
    /// use std::path::PathBuf;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dest = DestDir::new(PathBuf::from("/tmp"))?;
    /// let config = SecurityConfig::default();
    /// let safe = SafePath::validate(&PathBuf::from("foo/bar.txt"), &dest, &config)?;
    ///
    /// let final_path = dest.join(&safe);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    #[must_use]
    pub fn join(&self, safe_path: &super::SafePath) -> PathBuf {
        self.canonical.join(safe_path.as_path())
    }

    /// Names `rel` below this destination for a read-only probe.
    ///
    /// The result offers `lstat` and `exists` only, so a path whose parent is
    /// vetted at write time can be inspected without being turned into a path
    /// a caller could write by name.
    #[inline]
    #[must_use]
    pub(crate) fn probe(&self, rel: &Path) -> ProbePath {
        ProbePath(self.canonical.join(rel).components().collect())
    }

    /// Converts into the inner `PathBuf`.
    #[inline]
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.canonical
    }
}

/// The refusal of a destination that exists and is not a directory.
const fn not_a_directory() -> ArchiveError {
    ArchiveError::InvalidConfiguration {
        setting: ConfigSetting::OutputPath,
        problem: ConfigProblem::NotADirectory,
    }
}

/// A path below a [`DestDir`] that can be inspected but not written by name.
///
/// Obtained from `DestDir::probe`; the typed counterpart of joining a path
/// whose parent is vetted at write time, where only a read-only probe is
/// sound.
#[derive(Debug)]
pub(crate) struct ProbePath(PathBuf);

impl ProbePath {
    /// Reads the metadata of the path itself, not of what a final symlink
    /// points to.
    pub(crate) fn lstat(&self) -> std::io::Result<std::fs::Metadata> {
        std::fs::symlink_metadata(&self.0)
    }
}

/// Whether the volume holding `dir` keeps two names that differ in case
/// apart; `None` when it cannot be asked.
#[cfg(target_os = "macos")]
pub(crate) fn keeps_case(dir: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is a valid C string for the duration of the call, which
    // only reads it.
    #[expect(unsafe_code, reason = "calls libc::pathconf on a valid C string")]
    let answer = unsafe { libc::pathconf(path.as_ptr(), libc::_PC_CASE_SENSITIVE) };
    match answer {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Whether the volume mounted at `dir` keeps case apart, `None` where `dir` is
/// no mount point. One that does not say folds it, as the host does.
#[cfg(target_os = "macos")]
pub(crate) fn mounted_volume_keeps_case(dir: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;

    let metadata = dir.symlink_metadata().ok()?;
    if !metadata.is_dir() {
        return None;
    }
    let parent = dir.parent()?.symlink_metadata().ok()?;
    (metadata.dev() != parent.dev()).then(|| keeps_case(dir) == Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_dest_dir_valid() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = DestDir::new(temp.path().to_path_buf());
        assert!(dest.is_ok());

        let dest = dest.expect("dest should be valid");
        assert!(dest.as_path().is_absolute());
    }

    #[test]
    fn test_dest_dir_nonexistent() {
        let path = PathBuf::from("/nonexistent/directory/that/does/not/exist");
        let result = DestDir::new(path);
        assert_matches!(
            result,
            Err(ArchiveError::DestinationNotAccessible { ref path, step: DestinationStep::Resolve, ref error })
                if path.ends_with("does/not/exist")
                    && error.kind() == std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn test_dest_dir_new_or_create_below_regular_file_names_path() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let file = temp.path().join("file.txt");
        fs::write(&file, "test").expect("failed to write file");
        let target = file.join("sub");

        let result = DestDir::new_or_create(&target);

        assert_matches!(
            result,
            Err(ArchiveError::DestinationNotAccessible { ref path, .. }) if *path == target
        );
    }

    #[test]
    fn test_dest_dir_not_a_directory() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let file_path = temp.path().join("file.txt");
        fs::write(&file_path, "test").expect("failed to write file");

        let result = DestDir::new(file_path);
        assert!(result.is_err());
        assert_matches!(
            result,
            Err(ArchiveError::InvalidConfiguration {
                setting: crate::ConfigSetting::OutputPath,
                problem: crate::ConfigProblem::NotADirectory,
            })
        );
    }

    #[test]
    fn test_dest_dir_canonicalization() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let subdir = temp.path().join("subdir");
        fs::create_dir(&subdir).expect("failed to create subdir");

        // Use a path with . in it
        let path_with_dot = subdir.join("./..");
        let dest = DestDir::new(path_with_dot).expect("should create dest dir");

        // Should be canonicalized to absolute path
        assert!(dest.as_path().is_absolute());
        assert_eq!(dest.as_path(), temp.path().canonicalize().unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn test_dest_dir_permissions_check() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().expect("failed to create temp dir");
        let readonly_dir = temp.path().join("readonly");
        fs::create_dir(&readonly_dir).expect("failed to create dir");

        // Make directory read-only
        let mut perms = fs::metadata(&readonly_dir)
            .expect("failed to get metadata")
            .permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&readonly_dir, perms).expect("failed to set permissions");

        let result = DestDir::new(readonly_dir.clone());

        // Restore permissions for cleanup
        let mut perms = fs::metadata(&readonly_dir)
            .expect("failed to get metadata")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&readonly_dir, perms).expect("failed to set permissions");

        assert_matches!(
            result,
            Err(ArchiveError::DestinationNotAccessible { ref path, step: DestinationStep::WriteAccess, ref error })
                if path.ends_with("readonly")
                    && error.kind() == std::io::ErrorKind::PermissionDenied
                    && error.raw_os_error() == Some(libc::EACCES)
        );
    }

    #[test]
    fn test_dest_dir_equality() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest1 = DestDir::new(temp.path().to_path_buf()).expect("should create");
        let dest2 = DestDir::new(temp.path().to_path_buf()).expect("should create");
        assert_eq!(dest1, dest2);
    }

    #[test]
    fn test_dest_dir_clone() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = DestDir::new(temp.path().to_path_buf()).expect("should create");
        let cloned = dest.clone();
        assert_eq!(dest, cloned);
    }

    /// Pins the deliberate policy decision for issue #533: a symlinked
    /// destination root is accepted and resolved, not rejected. This is
    /// intentional behavior, not an oversight — see the `# Security
    /// Considerations` section on [`DestDir::new`] before "fixing" this
    /// into a rejection.
    #[test]
    fn test_dest_dir_with_symlink() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let real_dir = temp.path().join("real");
        fs::create_dir(&real_dir).expect("failed to create real dir");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let symlink_path = temp.path().join("link");
            symlink(&real_dir, &symlink_path).expect("failed to create symlink");

            // Should resolve symlink and create valid DestDir
            let dest = DestDir::new(symlink_path).expect("should create from symlink");
            assert!(
                dest.as_path().is_absolute(),
                "should be absolute canonical path"
            );
            // Canonical path should resolve to the real directory
            assert_eq!(
                dest.as_path(),
                real_dir.canonicalize().unwrap(),
                "should resolve symlink to real path"
            );
        }
    }

    /// Demonstrates that accepting a symlinked destination root does not
    /// weaken containment: `SafePath::validate` resolves paths against the
    /// canonical root either way (see #533).
    ///
    /// Both cases exercise the parent-canonicalization check at
    /// `SafePath::validate` (`safe_path.rs:257-263`), which is what the
    /// containment claim actually rests on — a lexical `../`-style path is
    /// rejected earlier, on the literal `Component::ParentDir` check, before
    /// `dest` is ever read, so it would pass identically for a plain or a
    /// symlinked root and would not catch a regression in the
    /// symlinked-root handling.
    #[test]
    #[cfg(unix)]
    fn test_dest_dir_symlink_root_preserves_containment() {
        use crate::SecurityConfig;
        use crate::types::SafePath;
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().expect("failed to create temp dir");
        let real_dir = temp.path().join("real");
        fs::create_dir(&real_dir).expect("failed to create real dir");
        fs::create_dir(real_dir.join("sub")).expect("failed to create sub dir");

        let outside_dir = temp.path().join("outside");
        fs::create_dir(&outside_dir).expect("failed to create outside dir");
        symlink(&outside_dir, real_dir.join("out")).expect("failed to create nested symlink");

        let link_path = temp.path().join("link");
        symlink(&real_dir, &link_path).expect("failed to create symlink");

        let dest = DestDir::new(link_path).expect("should create from symlink");
        let config = SecurityConfig::default();

        // Positive case: a legitimate path under the symlinked root resolves
        // successfully. With a non-canonical dest, the parent-canonicalize
        // check would resolve to `<tmp>/real/sub`, fail to start with
        // `<tmp>/link`, and spuriously reject this.
        let ok_result = SafePath::validate(&PathBuf::from("sub/file.txt"), &dest, &config);
        assert!(
            ok_result.is_ok(),
            "legitimate path under symlinked root must validate: {ok_result:?}"
        );

        // Negative case: a non-lexical escape via a nested symlink pointing
        // outside the (canonical) destination is still rejected.
        let escape_result = SafePath::validate(&PathBuf::from("out/loot.txt"), &dest, &config);
        assert_matches!(
            escape_result,
            Err(ArchiveError::SymlinkEscape { .. }),
            "non-lexical escape via nested symlink must still be rejected: {escape_result:?}"
        );
    }

    #[test]
    fn test_dest_dir_nested_path() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let nested = temp.path().join("a").join("b").join("c");
        fs::create_dir_all(&nested).expect("failed to create nested dirs");

        let dest = DestDir::new(nested).expect("should create from nested path");
        assert!(dest.as_path().is_absolute());
    }

    #[test]
    fn test_dest_dir_into_path_buf() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = DestDir::new(temp.path().to_path_buf()).expect("should create");
        let path = dest.clone().into_path_buf();

        assert!(path.is_absolute(), "converted path should be absolute");
        assert_eq!(path, dest.as_path(), "should match original path");
    }

    #[test]
    fn test_dest_dir_new_or_create_nonexistent() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let new_dir = temp.path().join("new_dir");
        assert!(!new_dir.exists());

        let dest = DestDir::new_or_create(&new_dir).expect("should create nonexistent dir");
        assert!(new_dir.exists());
        assert!(dest.as_path().is_absolute());
    }

    #[test]
    fn test_dest_dir_new_or_create_nested() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let nested = temp.path().join("a").join("b").join("c");
        assert!(!nested.exists());

        let dest = DestDir::new_or_create(&nested).expect("should create nested dirs");
        assert!(nested.exists());
        assert!(dest.as_path().is_absolute());
    }

    #[test]
    fn test_dest_dir_new_or_create_existing() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest =
            DestDir::new_or_create(temp.path().to_path_buf()).expect("should work on existing dir");
        assert!(dest.as_path().is_absolute());
    }

    /// `new_or_create` on an existing symlink-to-directory must resolve to
    /// the symlink's target, not error — `create_dir_all` follows an
    /// existing symlink-to-dir, so this inherits the same accept-and-resolve
    /// policy as [`DestDir::new`] (#533).
    #[test]
    #[cfg(unix)]
    fn test_dest_dir_new_or_create_existing_symlink() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().expect("failed to create temp dir");
        let real_dir = temp.path().join("real");
        fs::create_dir(&real_dir).expect("failed to create real dir");

        let link_path = temp.path().join("link");
        symlink(&real_dir, &link_path).expect("failed to create symlink");

        let dest = DestDir::new_or_create(&link_path)
            .expect("should resolve existing symlink-to-dir, not error");
        assert_eq!(
            dest.as_path(),
            real_dir.canonicalize().unwrap(),
            "should resolve symlink to its target"
        );
    }

    #[test]
    fn test_dest_dir_new_or_create_not_a_directory() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let file_path = temp.path().join("file.txt");
        fs::write(&file_path, "test").expect("failed to write file");

        let result = DestDir::new_or_create(file_path);
        assert_matches!(
            result,
            Err(ArchiveError::InvalidConfiguration {
                setting: ConfigSetting::OutputPath,
                problem: ConfigProblem::NotADirectory,
            })
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_dest_dir_new_or_create_unwritable_parent() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().expect("failed to create temp dir");
        let readonly_parent = temp.path().join("readonly_parent");
        fs::create_dir(&readonly_parent).expect("failed to create dir");

        let mut perms = fs::metadata(&readonly_parent)
            .expect("failed to get metadata")
            .permissions();
        perms.set_mode(0o555);
        fs::set_permissions(&readonly_parent, perms.clone()).expect("failed to set permissions");

        let result = DestDir::new_or_create(readonly_parent.join("child"));

        perms.set_mode(0o755);
        fs::set_permissions(&readonly_parent, perms).expect("failed to restore permissions");

        assert_matches!(
            result,
            Err(ArchiveError::DestinationNotAccessible { ref path, step: DestinationStep::Create, ref error })
                if path.ends_with("readonly_parent/child")
                    && error.kind() == std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn probe_describes_the_entry_without_following_a_final_symlink() {
        let temp = TempDir::new().expect("failed to create temp dir");
        let dest = DestDir::new(temp.path().to_path_buf()).expect("dest");
        fs::create_dir(temp.path().join("d")).expect("setup");
        assert!(dest.probe(Path::new("missing")).lstat().is_err());
        assert!(dest.probe(Path::new("d")).lstat().expect("lstat").is_dir());
        assert!(dest.probe(Path::new("d/")).lstat().expect("lstat").is_dir());
        assert_matches!(
            dest.probe(Path::new("missing")).lstat(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
    }
}
