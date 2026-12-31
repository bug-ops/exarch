//! The collision marks of a run that rewrites paths (022 FR-032): the files
//! and symlinks two entries landed on, and what each hardlink copied from, so
//! a hardlink never takes another entry's content.
//!
//! The run record keeps them for a run that writes; a replay that writes
//! nothing keeps the same marks with paths for keys, by passing
//! [`FileIdentity::Unknown`] and the place each entry resolves to.

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::Path;
use std::path::PathBuf;

use super::file_identity::FileIdentity;
use super::file_identity::IdentityKey;

/// How a landing is recorded: by identity, or by path where the volume gives
/// none (FAT, exFAT, and Windows volumes without `FileIdInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum LandingKey {
    /// The identity of the entry.
    Identity(IdentityKey),
    /// The landing path as it was spelled.
    Path(PathBuf),
}

/// The key of the entry with `identity` at `rel`.
pub(crate) fn key_for(identity: FileIdentity, rel: &Path) -> LandingKey {
    #[cfg(test)]
    if key_basis::current() == key_basis::KeyBasis::Path {
        return LandingKey::Path(rel.to_path_buf());
    }
    identity
        .key()
        .map_or_else(|| LandingKey::Path(rel.to_path_buf()), LandingKey::Identity)
}

/// A test-only switch that makes this thread key every landing by its spelled
/// path, as a volume without file identities does.
#[cfg(test)]
pub(crate) mod key_basis {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum KeyBasis {
        Identity,
        Path,
    }

    thread_local! {
        static BASIS: Cell<KeyBasis> = const { Cell::new(KeyBasis::Identity) };
    }

    pub(super) fn current() -> KeyBasis {
        BASIS.with(Cell::get)
    }

    /// Runs `body` with this thread keying landings by `basis`.
    pub(crate) fn with<T>(basis: KeyBasis, body: impl FnOnce() -> T) -> T {
        let _restore =
            std::mem::DropGuard::new(BASIS.with(|cell| cell.replace(basis)), |previous| {
                BASIS.with(|cell| cell.set(previous));
            });
        body()
    }
}

/// The hardlink that copied from a file or through a symlink, as a later
/// collision there refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkSource {
    /// Where the hardlink lands.
    pub(crate) link: PathBuf,
    /// The target it names.
    pub(crate) target: PathBuf,
}

/// The symlinks one walk of a hardlink target followed, and whether it crossed
/// a place several entries landed on.
#[derive(Debug, Default)]
pub(crate) struct Trail {
    followed: Vec<LandingKey>,
    crossed: bool,
}

impl Trail {
    /// Whether a followed symlink is a place several entries landed on.
    pub(crate) const fn crossed_collision(&self) -> bool {
        self.crossed
    }

    /// Whether the entry with `identity` at `rel` is the file with `file`,
    /// opened at `file_rel`, or one of the symlinks on the way to it, so a
    /// hardlink there is over its own target.
    pub(crate) fn passes(
        &self,
        identity: FileIdentity,
        rel: &Path,
        (file, file_rel): (FileIdentity, &Path),
    ) -> bool {
        let key = key_for(identity, rel);
        key == key_for(file, file_rel) || self.followed.contains(&key)
    }
}

/// The collision marks of a run that rewrites paths.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    places: HashSet<LandingKey>,
    /// Whether any place was marked by file identity rather than by path.
    by_identity: bool,
    sources: HashMap<LandingKey, LinkSource>,
    /// The walk under way, which records what it follows.
    trail: Option<Trail>,
}

impl Marks {
    /// Whether the entry with `identity` at `rel` is a marked place. A volume
    /// that stops giving file ids once places are marked by id counts as
    /// marked, so the check fails closed.
    pub(crate) fn holds(&self, identity: FileIdentity, rel: &Path) -> bool {
        (identity.key().is_none() && self.by_identity)
            || self.places.contains(&key_for(identity, rel))
    }

    /// Marks the entry with `identity` at `rel` as a place several entries
    /// landed on.
    pub(crate) fn mark(&mut self, identity: FileIdentity, rel: &Path) {
        let key = key_for(identity, rel);
        self.by_identity |= matches!(key, LandingKey::Identity(_));
        self.places.insert(key);
    }

    /// Drops what is known of the entry with `identity` at `rel`: the run just
    /// created it, and a volume may give it the identity of one it freed.
    pub(crate) fn forget(&mut self, identity: FileIdentity, rel: &Path) {
        let key = key_for(identity, rel);
        self.places.remove(&key);
        self.sources.remove(&key);
    }

    /// Starts recording what the walk of a hardlink target follows.
    pub(crate) fn begin_walk(&mut self) {
        self.trail = Some(Trail::default());
    }

    /// Whether a walk is being recorded.
    pub(crate) const fn walking(&self) -> bool {
        self.trail.is_some()
    }

    /// Records that the walk under way follows the symlink with `identity` at
    /// `rel`.
    pub(crate) fn follow(&mut self, identity: FileIdentity, rel: &Path) {
        let crossed = self.holds(identity, rel);
        if let Some(trail) = self.trail.as_mut() {
            trail.crossed |= crossed;
            trail.followed.push(key_for(identity, rel));
        }
    }

    /// What the walk under way followed, which ends the recording.
    pub(crate) fn end_walk(&mut self) -> Trail {
        self.trail.take().unwrap_or_default()
    }

    /// Records that a hardlink copied the file with `identity`, opened at
    /// `rel`, by way of `trail`.
    pub(crate) fn note_source(
        &mut self,
        identity: FileIdentity,
        rel: &Path,
        trail: &Trail,
        source: &LinkSource,
    ) {
        let target = key_for(identity, rel);
        for key in trail.followed.iter().cloned().chain([target]) {
            self.sources.entry(key).or_insert_with(|| source.clone());
        }
    }

    /// The hardlink that copied from, or through, the entry with `identity` at
    /// `rel`.
    pub(crate) fn source_of(&self, identity: FileIdentity, rel: &Path) -> Option<LinkSource> {
        self.sources.get(&key_for(identity, rel)).cloned()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::LinkSource;
    use super::Marks;
    use super::key_for;
    use crate::formats::file_identity::FileIdentity;
    use crate::formats::file_identity::IdentityKey;

    fn identity(ino: u8) -> FileIdentity {
        FileIdentity::Known(IdentityKey {
            dev: 1,
            ino: ino.into(),
        })
    }

    #[test]
    fn a_freed_identity_given_to_a_new_entry_is_no_longer_marked() {
        let mut marks = Marks::default();
        marks.mark(identity(7), Path::new("a"));
        marks.sources.insert(
            key_for(identity(7), Path::new("a")),
            LinkSource {
                link: "h".into(),
                target: "a".into(),
            },
        );

        marks.forget(identity(7), Path::new("b"));

        assert!(!marks.holds(identity(7), Path::new("b")));
        assert!(marks.sources.is_empty());
    }

    #[test]
    fn a_target_without_an_identity_is_refused_once_places_are_marked_by_identity() {
        let mut marks = Marks::default();
        assert!(!marks.holds(FileIdentity::Unknown, Path::new("x")));

        marks.mark(FileIdentity::Unknown, Path::new("y"));
        assert!(!marks.holds(FileIdentity::Unknown, Path::new("x")));
        assert!(marks.holds(FileIdentity::Unknown, Path::new("y")));

        marks.mark(identity(7), Path::new("a"));
        assert!(marks.holds(FileIdentity::Unknown, Path::new("x")));
        assert!(!marks.holds(identity(8), Path::new("x")));
    }
}
