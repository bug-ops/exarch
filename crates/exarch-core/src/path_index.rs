//! A map keyed by path that a walk can ask about every prefix of a path at the
//! cost of the name it just added, not of the whole prefix.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::ffi::OsStr;
use std::hash::BuildHasher;
use std::hash::RandomState;
use std::path::Path;
use std::path::PathBuf;

/// The hash of the names of a path, extended name by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PathHash(u64);

/// Mints the hashes of one family of paths and indexes.
#[derive(Debug, Clone, Default)]
pub(crate) struct PathHasher(RandomState);

impl PathHasher {
    const EMPTY: PathHash = PathHash(0);

    fn extended(&self, prefix: PathHash, name: &OsStr) -> PathHash {
        PathHash(self.0.hash_one((prefix.0, name)))
    }

    fn of(&self, path: &Path) -> PathHash {
        path.iter()
            .fold(Self::EMPTY, |prefix, name| self.extended(prefix, name))
    }

    pub(crate) fn key(&self, path: &Path) -> PathKey {
        PathKey {
            hash: self.of(path),
            path: path.to_path_buf(),
        }
    }
}

/// A path that knows the hash of each of its prefixes.
#[derive(Debug, Clone, Default)]
pub(crate) struct HashedPath {
    hasher: PathHasher,
    path: PathBuf,
    depth: usize,
    /// The hashes of the first prefixes, as far as they were asked for.
    prefixes: Vec<PathHash>,
}

impl HashedPath {
    pub(crate) fn empty(hasher: PathHasher) -> Self {
        Self {
            hasher,
            path: PathBuf::new(),
            depth: 0,
            prefixes: Vec::new(),
        }
    }

    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn into_path(self) -> PathBuf {
        self.path
    }

    /// The hash of the whole path; hashes the names added since the last call.
    fn hash(&mut self) -> PathHash {
        let mut hash = self.prefixes.last().copied().unwrap_or(PathHasher::EMPTY);
        let unhashed = self.depth.saturating_sub(self.prefixes.len());
        // From the end, so a known prefix is not read again.
        let names: Vec<_> = self.path.iter().rev().take(unhashed).collect();
        for name in names.into_iter().rev() {
            #[cfg(test)]
            hashed_names::count();
            hash = self.hasher.extended(hash, name);
            self.prefixes.push(hash);
        }
        hash
    }

    /// Adds one component; a root starts the path over, as `PathBuf::push`
    /// does.
    pub(crate) fn push(&mut self, component: &OsStr) {
        self.path.push(component);
        if is_one_name(component) {
            self.depth = self.depth.saturating_add(1);
        } else {
            self.depth = self.path.iter().count();
            self.prefixes.clear();
        }
    }

    pub(crate) fn pop(&mut self) -> bool {
        let popped = self.path.pop();
        if popped {
            self.depth = self.depth.saturating_sub(1);
            self.prefixes.truncate(self.depth);
        }
        popped
    }
}

/// Whether pushing `component` adds exactly one name. A byte scan, since
/// this runs for every name of every walk; a `false` only costs a recount.
fn is_one_name(component: &OsStr) -> bool {
    let bytes = component.as_encoded_bytes();
    !matches!(bytes, b"" | b"." | b"..")
        && !bytes.iter().any(|&byte| {
            (byte.is_ascii() && std::path::is_separator(char::from(byte)))
                || (cfg!(windows) && byte == b':')
        })
}

/// A path with its hash.
#[derive(Debug, Clone)]
pub(crate) struct PathKey {
    hash: PathHash,
    path: PathBuf,
}

/// Values by path. A lookup by [`HashedPath`] hashes nothing but its last
/// name; the paths themselves are compared on a hit, so the answer is exact.
#[derive(Debug)]
pub(crate) struct PathIndex<V> {
    hasher: PathHasher,
    slots: HashMap<PathHash, (PathBuf, V)>,
    /// Entries whose slot another path took.
    clashes: Vec<(PathBuf, V)>,
}

fn same(a: &Path, b: &Path) -> bool {
    a.as_os_str() == b.as_os_str() || a == b
}

impl<V> PathIndex<V> {
    pub(crate) fn new(hasher: PathHasher) -> Self {
        Self {
            hasher,
            slots: HashMap::new(),
            clashes: Vec::new(),
        }
    }

    fn find(&self, hash: PathHash, path: &Path) -> Option<&V> {
        let (held, value) = self.slots.get(&hash)?;
        if same(held, path) {
            return Some(value);
        }
        self.clashes
            .iter()
            .find(|(held, _)| same(held, path))
            .map(|(_, value)| value)
    }

    pub(crate) fn get(&self, path: &Path) -> Option<&V> {
        self.find(self.hasher.of(path), path)
    }

    /// [`get`](Self::get) for a path hashed by the hasher of this index.
    pub(crate) fn get_hashed(&self, path: &mut HashedPath) -> Option<&V> {
        let hash = path.hash();
        self.find(hash, path.as_path())
    }

    /// [`get`](Self::get) for a key minted by the hasher of this index.
    pub(crate) fn get_key(&self, key: &PathKey) -> Option<&V> {
        self.find(key.hash, &key.path)
    }

    /// Changes the value at `path` with `change`, or stores `first()`.
    pub(crate) fn upsert(
        &mut self,
        path: &Path,
        change: impl FnOnce(&mut V),
        first: impl FnOnce() -> V,
    ) {
        self.upsert_at(self.hasher.of(path), path, change, first);
    }

    fn upsert_at(
        &mut self,
        hash: PathHash,
        path: &Path,
        change: impl FnOnce(&mut V),
        first: impl FnOnce() -> V,
    ) {
        match self.slots.entry(hash) {
            Entry::Vacant(slot) => {
                slot.insert((path.to_path_buf(), first()));
            }
            Entry::Occupied(slot) => {
                let (held, value) = slot.into_mut();
                if same(held, path) {
                    change(value);
                } else if let Some((_, value)) =
                    self.clashes.iter_mut().find(|(held, _)| same(held, path))
                {
                    change(value);
                } else {
                    self.clashes.push((path.to_path_buf(), first()));
                }
            }
        }
    }

    pub(crate) fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.slots
            .values()
            .chain(&self.clashes)
            .map(|(path, _)| path)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

/// Counts the names [`HashedPath`] hashes on this thread, for the tests that
/// bound the cost of a walk.
#[cfg(test)]
pub(crate) mod hashed_names {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn count() {
        COUNT.with(|count| count.set(count.get().saturating_add(1)));
    }

    /// How many names `body` hashed.
    pub(crate) fn during(body: impl FnOnce()) -> usize {
        COUNT.with(|count| count.set(0));
        body();
        COUNT.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(index: &mut PathIndex<u32>, hash: PathHash, path: &str) {
        index.upsert_at(hash, Path::new(path), |value| *value += 10, || 1);
    }

    #[test]
    fn paths_sharing_one_slot_keep_their_own_values() {
        let mut index = PathIndex::new(PathHasher::default());
        let shared = PathHash(7);
        put(&mut index, shared, "a/b");
        put(&mut index, shared, "c/d");
        put(&mut index, shared, "e");
        put(&mut index, shared, "c/d");
        put(&mut index, shared, "a/b");

        assert_eq!(index.find(shared, Path::new("a/b")), Some(&11));
        assert_eq!(index.find(shared, Path::new("c/d")), Some(&11));
        assert_eq!(index.find(shared, Path::new("e")), Some(&1));
        assert_eq!(index.find(shared, Path::new("f")), None);
        assert_eq!(index.paths().count(), 3);
    }

    #[test]
    fn a_path_is_found_by_the_hash_built_name_by_name() {
        let hasher = PathHasher::default();
        let mut index = PathIndex::new(hasher.clone());
        index.upsert(Path::new("a/b"), |_| {}, || 1);
        index.upsert(Path::new("a/c"), |_| {}, || 2);

        let mut walked = HashedPath::empty(hasher.clone());
        walked.push(OsStr::new("a"));
        assert_eq!(index.get_hashed(&mut walked), None);
        walked.push(OsStr::new("b"));
        assert_eq!(index.get_hashed(&mut walked), Some(&1));
        assert!(walked.pop());
        walked.push(OsStr::new("c"));
        assert_eq!(index.get_hashed(&mut walked), Some(&2));
        assert_eq!(index.get_key(&hasher.key(Path::new("a/b"))), Some(&1));

        index.upsert(Path::new("/d"), |_| {}, || 3);
        walked.push(OsStr::new("/"));
        walked.push(OsStr::new("d"));
        assert_eq!(index.get_hashed(&mut walked), Some(&3));
    }
}
