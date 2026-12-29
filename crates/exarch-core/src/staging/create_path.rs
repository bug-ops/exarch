//! Creating the path to a destination so that its owner can use it.
//!
//! `mkdir` applies the process umask, so under one that withholds the owner's
//! write or search permission the directories a run creates on the way to its
//! destination could not be written into. [`CreatedDirs::create`] gives each
//! directory it made `u+wx`, as POSIX has `mkdir -p` do for intermediate
//! directories, and removes what it made when it cannot finish. A directory
//! that already existed, or that another process made first, is never changed.
//! Platforms without Unix modes make and record the directories the same way
//! and leave their permissions alone.

use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::path::PathBuf;

#[cfg(unix)]
use super::adopt::DirMode;
#[cfg(unix)]
use super::dir::umask_error;
#[cfg(unix)]
use crate::destination_state::parent_or_cwd;
use crate::formats::file_identity::FileIdentity;
use crate::formats::file_identity::IdentityCheck;
#[cfg(not(unix))]
use crate::formats::file_identity::identity_of;
#[cfg(unix)]
use crate::formats::pinned_dir::LeafBuf;
#[cfg(unix)]
use crate::formats::pinned_dir::VettedDir;
#[cfg(unix)]
use crate::security::fs_view::Occupant;

/// A directory this run made, known by its identity as well as its name.
#[derive(Debug)]
struct CreatedDir {
    path: PathBuf,
    identity: FileIdentity,
}

/// The directories one [`create`](Self::create) made, shallowest first.
#[derive(Debug, Default)]
pub(crate) struct CreatedDirs {
    made: Vec<CreatedDir>,
}

impl CreatedDirs {
    /// `create_dir_all(path)`, recording every directory it makes and, on
    /// Unix, giving it owner write and search permission.
    ///
    /// # Errors
    ///
    /// The I/O error of creating a directory, or of giving it that access,
    /// which names the umask when the umask is the reason. What the call had
    /// made is removed then.
    pub(crate) fn create(path: &Path) -> io::Result<Self> {
        let mut created = Self::default();
        match created.descend(path) {
            Ok(()) => Ok(created),
            Err(error) => {
                created.remove();
                Err(error)
            }
        }
    }

    /// Removes the directories that are still empty and still the ones made,
    /// deepest first.
    ///
    /// Runs started into the same missing destination share the directories
    /// one of them made, so a failing run can remove an empty one that another
    /// run is about to use.
    pub(crate) fn remove(self) {
        for dir in self.made.iter().rev() {
            dir.remove();
        }
    }

    fn descend(&mut self, path: &Path) -> io::Result<()> {
        if path.is_empty() {
            return Ok(());
        }
        match self.make(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            done => return done,
        }
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        self.descend(parent)?;
        self.make(path)
    }

    /// Makes `path` unless it is a directory already.
    #[expect(
        clippy::disallowed_methods,
        reason = "creates the path to the destination, before any handle on it exists"
    )]
    fn make(&mut self, path: &Path) -> io::Result<()> {
        match std::fs::create_dir(path) {
            Ok(()) => self.claim(path),
            Err(_) if path.is_dir() => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Records the directory just made at `path`.
    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "only the Unix form can fail; the signature is shared"
    )]
    fn claim(&mut self, path: &Path) -> io::Result<()> {
        // A lookup that fails must not leave the directory unrecorded.
        let identity = identity_of(path).unwrap_or(FileIdentity::Unknown);
        self.made.push(CreatedDir {
            path: path.to_path_buf(),
            identity,
        });
        Ok(())
    }

    /// Records the directory just made at `path` and gives its owner write and
    /// search permission through a handle that must be on that directory.
    #[cfg(unix)]
    fn claim(&mut self, path: &Path) -> io::Result<()> {
        let identity = FileIdentity::of_stat(&rustix::fs::lstat(path)?);
        self.made.push(CreatedDir {
            path: path.to_path_buf(),
            identity,
        });
        // No handle on the parent is needed then, which some platforms open
        // only when the parent can be read.
        if std::fs::symlink_metadata(path)?.permissions().mode() & 0o300 == 0o300 {
            return Ok(());
        }
        let (parent, name) = pin_parent(path)?;
        let status = parent
            .status(name.as_leaf())?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let mode = DirMode::of_destination(status.mode);
        if status.occupant != Occupant::Directory || !status.mode.is_owned_by_caller() {
            return Ok(());
        }
        parent
            .set_dir_mode(
                name.as_leaf(),
                identity,
                &mode.with_owner_create().permissions(),
            )
            // Without any owner bit there may be no handle to chmod through.
            .map_err(|e| match e.kind() {
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound => umask_error(mode),
                _ => e,
            })
    }
}

impl CreatedDir {
    #[cfg(unix)]
    fn remove(&self) {
        let Ok((parent, name)) = pin_parent(&self.path) else {
            return;
        };
        let still_made = matches!(
            parent.identity(name.as_leaf()),
            Ok(Some(observed)) if observed.check(self.identity) == IdentityCheck::Same
        );
        if still_made {
            let _ = parent.remove_dir(name.as_leaf());
        }
    }

    /// A volume without file ids, such as FAT, leaves the identity unknown, and
    /// the directory is then removed by name.
    #[cfg(not(unix))]
    #[expect(
        clippy::disallowed_methods,
        reason = "removes empty directories of the path to the destination by name"
    )]
    fn remove(&self) {
        // `remove_dir` removes a directory link too, which this run never made.
        let is_directory =
            std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| metadata.is_dir());
        let replaced = identity_of(&self.path)
            .is_ok_and(|now| now.check(self.identity) == IdentityCheck::Different);
        if is_directory && !replaced {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

/// The parent of `path`, pinned, and the name of `path` in it.
#[cfg(unix)]
fn pin_parent(path: &Path) -> io::Result<(VettedDir, LeafBuf)> {
    let name = LeafBuf::of(path).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let parent = VettedDir::open_path(&parent_or_cwd(path).canonicalize()?)?;
    Ok((parent, name))
}

#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
#[expect(clippy::disallowed_methods, reason = "test fixture setup")]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn an_existing_component_keeps_its_mode() {
        let temp = TempDir::new().unwrap();
        let existing = temp.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o500)).unwrap();

        let result = CreatedDirs::create(&existing.join("child"));
        let mode = mode_of(&existing);
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(mode, 0o500);
        // Root may create below a directory without write permission.
        if let Ok(created) = result {
            created.remove();
        }
        assert!(existing.is_dir());
    }

    #[test]
    fn a_directory_is_made_below_a_parent_that_cannot_be_read() {
        let temp = TempDir::new().unwrap();
        let parent = temp.path().join("drop");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o300)).unwrap();

        let result = CreatedDirs::create(&parent.join("child"));
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();

        result.unwrap();
        assert!(parent.join("child").is_dir());
    }

    #[test]
    fn components_made_concurrently_are_accepted() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("a/b/c/d/e/f");

        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| CreatedDirs::create(&target).map(drop)))
                .collect();
            for thread in threads {
                thread.join().unwrap().unwrap();
            }
        });

        assert!(target.is_dir());
    }
}

#[cfg(all(test, any(unix, windows)))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
#[expect(clippy::disallowed_methods, reason = "test fixture setup")]
mod portable_tests {
    use tempfile::TempDir;

    use super::*;

    #[cfg(unix)]
    fn link_dir(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    // A junction needs no privilege, unlike a directory symlink.
    #[cfg(windows)]
    fn link_dir(target: &Path, link: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }

    #[test]
    fn a_failed_call_removes_what_it_made_and_nothing_else() {
        let temp = TempDir::new().unwrap();
        std::fs::create_dir(temp.path().join("kept")).unwrap();
        let long = temp.path().join("kept/p/q").join("n".repeat(300));

        CreatedDirs::create(&long).unwrap_err();

        assert!(temp.path().join("kept").is_dir());
        assert!(!temp.path().join("kept/p").exists());
    }

    #[test]
    fn removal_stops_at_a_directory_that_holds_something() {
        let temp = TempDir::new().unwrap();
        let created = CreatedDirs::create(&temp.path().join("a/b")).unwrap();
        std::fs::write(temp.path().join("a/kept"), "x").unwrap();

        created.remove();

        assert!(!temp.path().join("a/b").exists());
        assert!(temp.path().join("a/kept").is_file());
    }

    #[test]
    fn a_failed_call_removes_the_parents_it_made() {
        let temp = TempDir::new().unwrap();
        let mut names = vec!["n".repeat(300)];
        if cfg!(windows) {
            names.push("a|b".to_owned());
        }

        for name in names {
            CreatedDirs::create(&temp.path().join("missing").join(name)).unwrap_err();
            assert!(!temp.path().join("missing").exists());
        }
    }

    #[test]
    fn a_directory_another_run_made_at_the_path_is_kept() {
        let temp = TempDir::new().unwrap();
        let made = temp.path().join("made");
        let created = CreatedDirs::create(&made).unwrap();
        // Renamed, not removed, so its file id cannot be handed out again.
        std::fs::rename(&made, temp.path().join("moved")).unwrap();
        std::fs::create_dir(&made).unwrap();

        created.remove();

        assert!(made.is_dir());
    }

    #[test]
    fn a_dangling_directory_link_is_not_taken_for_a_missing_directory() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("gone");
        let link = temp.path().join("link");
        std::fs::create_dir(&target).unwrap();
        link_dir(&target, &link);
        std::fs::remove_dir(&target).unwrap();

        for destination in [&link, &link.join("a")] {
            CreatedDirs::create(destination).unwrap_err();
            std::fs::symlink_metadata(&link).unwrap();
        }
    }
}
