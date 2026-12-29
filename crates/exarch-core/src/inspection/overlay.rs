//! The destination with the entries of a listed archive laid over it.
//!
//! A link target can need both to resolve: the archive tree alone and the
//! destination alone each lack a part of the walk, while extraction sees the
//! two together.

use std::ffi::OsStr;
use std::ffi::OsString;
use std::io;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::ExistingFiles;
use crate::OccupiedBy;
use crate::formats::handle_resolution::Refusal;
use crate::formats::handle_resolution::dest_relative;
use crate::security::fs_view::AbsentName;
use crate::security::fs_view::Containment;
use crate::security::fs_view::Followed;
use crate::security::fs_view::FsView;
use crate::security::fs_view::HostFs;
use crate::security::fs_view::LinkBase;
use crate::security::fs_view::MAX_SYMLINK_HOPS;
use crate::security::fs_view::Node;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::joined;
use crate::security::fs_view::model_loop_error;
use crate::security::fs_view::unread_target_error;
use crate::types::DestDir;
use crate::types::safe_symlink::has_root_or_prefix;
use crate::types::safe_symlink::resolve_link_target_by_path;

/// What stands at a path of the merged view.
enum Held {
    Dir,
    File,
    Symlink(PathBuf),
    /// A symlink of the archive whose target the listing did not read.
    UnreadSymlink,
}

/// What the walk stands on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Dir,
    File,
    UnreadSymlink,
}

/// Where a walk of the merged view ended.
struct Walked {
    /// Relative to the destination, symlinks followed.
    at: PathBuf,
    standing: Standing,
    /// The names below `at` that neither side holds, which only
    /// [`AbsentName::Track`] yields.
    tail: PathBuf,
    /// A `..` left a name the walk could not look up.
    lost: bool,
}

/// An [`FsView`] of the destination as extraction under `existing` leaves it
/// after the entries `archive` holds.
///
/// The destination keeps a name it holds, except under
/// [`ExistingFiles::Overwrite`] where the archive put a file or symlink there.
///
/// Every question takes the parents of its path as already resolved, as the
/// resolver of link targets asks them, so one costs a lookup of the last name
/// and not a walk from the destination.
pub(super) struct Overlay<'a> {
    dest: &'a DestDir,
    archive: &'a VirtualTree,
    existing: Option<ExistingFiles>,
}

impl<'a> Overlay<'a> {
    pub(super) const fn new(
        dest: &'a DestDir,
        archive: &'a VirtualTree,
        existing: Option<ExistingFiles>,
    ) -> Self {
        Self {
            dest,
            archive,
            existing,
        }
    }

    /// What stands at `rel`, whose parents are directories of the view, and
    /// which side holds it.
    fn held(&self, rel: &Path) -> io::Result<Option<(Held, OccupiedBy)>> {
        let path = self.dest.as_path().join(rel);
        let standing = match path.symlink_metadata() {
            Ok(metadata) => Some(metadata.file_type()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let delivered = self.archive.node_below_dirs(rel);
        let replaced = self.existing == Some(ExistingFiles::Overwrite)
            && delivered.is_some_and(|node| *node != Node::Dir);
        Ok(match standing {
            Some(kind) if !replaced => {
                let held = if kind.is_symlink() {
                    Held::Symlink(std::fs::read_link(&path)?)
                } else if kind.is_dir() {
                    Held::Dir
                } else {
                    Held::File
                };
                Some((held, OccupiedBy::Existing))
            }
            _ => delivered.map(|node| {
                let held = match node {
                    Node::Dir => Held::Dir,
                    Node::File => Held::File,
                    Node::Symlink(target) => Held::Symlink(target.clone()),
                    Node::OpaqueSymlink => Held::UnreadSymlink,
                };
                (held, OccupiedBy::Archive)
            }),
        })
    }

    /// Resolves the last name of `rel` through the symlinks of both sides,
    /// with the rules of [`VirtualTree`]'s walk; `None` when it leaves the
    /// destination.
    fn walk(&self, rel: &Path, absent: &AbsentName<'_>) -> io::Result<Option<Walked>> {
        let parts = |path: &Path| {
            path.components()
                .rev()
                .map(|component| component.as_os_str().to_os_string())
                .collect::<Vec<OsString>>()
        };
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let mut rest: Vec<OsString> = rel
            .file_name()
            .map(OsStr::to_os_string)
            .into_iter()
            .collect();
        let mut walked = Walked {
            at: parent.to_path_buf(),
            standing: Standing::Dir,
            tail: PathBuf::new(),
            lost: false,
        };
        let mut hops = 0_usize;
        while let Some(part) = rest.pop() {
            match walked.standing {
                Standing::Dir => {}
                Standing::File => return Err(io::ErrorKind::NotADirectory.into()),
                Standing::UnreadSymlink => return Err(unread_target_error()),
            }
            match Path::new(&part).components().next() {
                None | Some(Component::CurDir) => {}
                Some(Component::ParentDir) if !walked.tail.is_empty() => {
                    if let AbsentName::Track { start } = *absent
                        && !start.starts_with(joined(&walked.at, &walked.tail))
                    {
                        walked.lost = true;
                    }
                    walked.tail.pop();
                }
                Some(Component::ParentDir) => {
                    if !walked.at.pop() {
                        return Ok(None);
                    }
                }
                Some(Component::Normal(_)) if walked.lost || !walked.tail.is_empty() => {
                    walked.tail.push(part);
                }
                Some(Component::Normal(_)) => {
                    let child = walked.at.join(&part);
                    let Some((held, by)) = self.held(&child)? else {
                        if matches!(absent, AbsentName::Fail) {
                            return Err(io::ErrorKind::NotFound.into());
                        }
                        walked.tail.push(part);
                        continue;
                    };
                    let standing = match held {
                        Held::Dir => Standing::Dir,
                        Held::File => Standing::File,
                        Held::UnreadSymlink => Standing::UnreadSymlink,
                        Held::Symlink(target) => {
                            hops = hops.saturating_add(1);
                            if hops > MAX_SYMLINK_HOPS {
                                return Err(model_loop_error());
                            }
                            if !has_root_or_prefix(&target) {
                                rest.extend(parts(&target));
                            } else if by == OccupiedBy::Existing
                                && let Some(inside) = dest_relative(&target, self.dest)
                            {
                                walked.at.clear();
                                rest.extend(parts(&inside));
                            } else {
                                return Ok(None);
                            }
                            continue;
                        }
                    };
                    walked.at = child;
                    walked.standing = standing;
                }
                Some(Component::RootDir | Component::Prefix(_)) => return Ok(None),
            }
        }
        Ok(Some(walked))
    }

    fn containment(&self, walked: Option<Walked>) -> io::Result<Containment> {
        match walked {
            Some(walked) if walked.standing == Standing::UnreadSymlink => {
                Err(unread_target_error())
            }
            Some(walked) => Ok(Containment::Within(joined(self.dest.as_path(), &walked.at))),
            None => Ok(Containment::Escapes),
        }
    }

    fn standing_at(&self, path: &Path) -> Option<Standing> {
        let rel = path.strip_prefix(self.dest.as_path()).ok()?;
        self.walk(rel, &AbsentName::Fail)
            .ok()
            .flatten()
            .map(|walked| walked.standing)
    }
}

impl FsView for Overlay<'_> {
    type Root = DestDir;

    fn path_model(&self) -> PathModel {
        PathModel::Host
    }

    fn exists(&self, path: &Path) -> bool {
        self.standing_at(path).is_some()
    }

    fn is_dir(&self, path: &Path) -> bool {
        // A `..` of a target may stand above the destination.
        let Ok(rel) = path.strip_prefix(self.dest.as_path()) else {
            return HostFs.is_dir(path);
        };
        matches!(self.held(rel), Ok(Some((Held::Dir, _))))
    }

    fn is_symlink(&self, path: &Path) -> io::Result<bool> {
        let Ok(rel) = path.strip_prefix(self.dest.as_path()) else {
            return HostFs.is_symlink(path);
        };
        let (held, _) = self
            .held(rel)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok(matches!(held, Held::Symlink(_) | Held::UnreadSymlink))
    }

    fn canonicalize(&self, path: &Path, root: &DestDir) -> io::Result<Containment> {
        let Ok(rel) = path.strip_prefix(root.as_path()) else {
            return HostFs.canonicalize(path, root);
        };
        self.containment(self.walk(rel, &AbsentName::Fail)?)
    }

    fn follow_link_target(
        &self,
        path: &Path,
        start: &Path,
        root: &DestDir,
    ) -> io::Result<Followed> {
        let Ok(rel) = path.strip_prefix(root.as_path()) else {
            return HostFs.follow_link_target(path, start, root);
        };
        let start = start
            .strip_prefix(root.as_path())
            .unwrap_or_else(|_| Path::new(""));
        match self.walk(rel, &AbsentName::Track { start })? {
            Some(walked) if walked.lost || !walked.tail.is_empty() => {
                let reached = joined(&joined(root.as_path(), &walked.at), &walked.tail);
                Ok(if walked.lost {
                    Followed::Absent(reached)
                } else {
                    Followed::Within(reached)
                })
            }
            walked => self.containment(walked).map(Followed::from),
        }
    }

    fn resolve_link_target(
        &self,
        link: &Path,
        target: &Path,
        base: LinkBase,
        root: &DestDir,
    ) -> Result<PathBuf, Refusal> {
        resolve_link_target_by_path(self, link, target, base, root).map_err(|refusal| {
            match refusal {
                // The refusal names who made the symlink, which only the side
                // holding it knows.
                Refusal::ParentSymlink { parent, .. } => {
                    let by = self
                        .held(&parent)
                        .ok()
                        .flatten()
                        .map_or(OccupiedBy::Existing, |(_, by)| by);
                    Refusal::ParentSymlink { parent, by }
                }
                other => other,
            }
        })
    }
}
