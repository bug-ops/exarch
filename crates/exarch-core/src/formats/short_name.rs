//! Names of existing entries, judged as the file system stores them.
//!
//! A spelling in the 8.3 short-name shape that the parent directory does not
//! list under that name is an alternate spelling of another entry, and is
//! refused. The decision (`judge`) is pure and platform-independent; only
//! listing the parent is Windows-only. Elsewhere a name is its own stored name.

use std::ffi::OsStr;
use std::io;
#[cfg(any(windows, test))]
use std::path::Component;
use std::path::Path;

#[cfg(any(windows, test))]
use crate::ArchiveError;
use crate::Result;
use crate::Violation;
use crate::formats::pinned_dir::Leaf;
use crate::formats::pinned_dir::PinnedRoot;
use crate::formats::pinned_dir::VettedDir;
#[cfg(any(windows, test))]
use crate::formats::run_record::RunRecord;
#[cfg(any(windows, test))]
use crate::formats::run_record::SpellingKey;
use crate::types::safe_path::escaped_component;

#[cfg(any(windows, test))]
const MAX_STEM_CHARS: usize = 6;
#[cfg(any(windows, test))]
const MAX_EXTENSION_CHARS: usize = 3;

/// A name in the 8.3 shape: `^[^.]{1,6}~[0-9]+(\.[^.]{0,3})?$`.
///
/// The shape alone proves nothing; it only marks a spelling worth comparing
/// with the parent's listing.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShortNameShape<'a>(&'a str);

#[cfg(any(windows, test))]
impl<'a> ShortNameShape<'a> {
    /// The name this shape was recognized in.
    pub(crate) const fn as_str(self) -> &'a str {
        self.0
    }

    /// `name` as a short-name shape, or `None` when it cannot be one.
    pub(crate) fn of(name: &'a OsStr) -> Option<Self> {
        let text = name.to_str()?;
        let (base, extension) = text
            .split_once('.')
            .map_or((text, None), |(base, ext)| (base, Some(ext)));
        if extension
            .is_some_and(|ext| ext.contains('.') || ext.chars().count() > MAX_EXTENSION_CHARS)
        {
            return None;
        }
        let before_digits = base.trim_end_matches(|c: char| c.is_ascii_digit());
        let stem = before_digits.strip_suffix('~')?;
        let has_digits = before_digits.len() < base.len();
        let stem_len = stem.chars().count();
        (has_digits && (1..=MAX_STEM_CHARS).contains(&stem_len)).then_some(Self(text))
    }
}

/// Whether some component of `rel` has the short-name shape, so a walk of it
/// is worth vetting.
#[cfg(any(windows, test))]
pub(crate) fn has_shaped_component(rel: &Path) -> bool {
    rel.components()
        .any(|component| matches!(component, Component::Normal(name) if ShortNameShape::of(name).is_some()))
}

/// How the spelling of an existing entry relates to its parent's listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spelling {
    /// The parent lists the name as spelled.
    AsListed,
    /// The parent does not list the name: it spells another entry.
    #[cfg_attr(
        not(any(windows, test)),
        expect(dead_code, reason = "only Windows lists a directory")
    )]
    Alternate,
}

/// Decides whether `shape`, the spelling of an existing entry, is listed by
/// its parent. The comparison is exact, so a directory that tells names apart
/// by case fails closed.
#[cfg(any(windows, test))]
pub(crate) fn judge(shape: ShortNameShape<'_>, listing: &[Vec<u16>]) -> Spelling {
    let spelled: Vec<u16> = shape.0.encode_utf16().collect();
    if listing.contains(&spelled) {
        Spelling::AsListed
    } else {
        Spelling::Alternate
    }
}

/// [`judge`] for `name`, listing the parent only when the name has the
/// short-name shape and `record` does not already vouch for this exact spelling
/// under `key`. A listing that finds the name is remembered in `record`, so a
/// revisited name costs one listing, not one per visit; a refusal is never
/// remembered.
#[cfg(any(windows, test))]
pub(crate) fn judge_lazily(
    name: &OsStr,
    key: impl FnOnce(ShortNameShape<'_>) -> SpellingKey,
    record: &RunRecord,
    list: impl FnOnce() -> io::Result<Vec<Vec<u16>>>,
) -> io::Result<Spelling> {
    let Some(shape) = ShortNameShape::of(name) else {
        return Ok(Spelling::AsListed);
    };
    let key = key(shape);
    if record.knows_spelling(&key) {
        return Ok(Spelling::AsListed);
    }
    let spelling = judge(shape, &list()?);
    if spelling == Spelling::AsListed {
        record.note_spelling(key);
    }
    Ok(spelling)
}

/// How the existing entry `leaf` of `parent`, at `rel` below the root, is
/// spelled; `rel` ends in `leaf`.
///
/// # Errors
///
/// The I/O error of listing `parent`.
#[cfg(windows)]
pub(crate) fn spelling(
    root: &PinnedRoot,
    parent: &VettedDir,
    rel: &Path,
    leaf: Leaf<'_>,
) -> io::Result<Spelling> {
    judge_lazily(
        leaf.as_os_str(),
        |shape| SpellingKey::in_dir(parent, rel, shape),
        root.created(),
        || parent.names(),
    )
}

/// Names are their own stored names on this host.
#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the Windows reader, which can fail"
)]
pub(crate) const fn spelling(
    _root: &PinnedRoot,
    _parent: &VettedDir,
    _rel: &Path,
    _leaf: Leaf<'_>,
) -> io::Result<Spelling> {
    Ok(Spelling::AsListed)
}

/// The escaped alternate spelling of an existing entry, kept until the refusal
/// that names it is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AliasedName(Box<str>);

impl AliasedName {
    /// The alternate spelling `name`.
    pub(crate) fn of(name: &OsStr) -> Self {
        Self(escaped_component(name).into())
    }

    /// The refusal that names this spelling.
    pub(crate) fn into_violation(self) -> Violation {
        Violation::ShortNameAlias { component: self.0 }
    }
}

/// An alternate spelling met by a lookup that reports an [`io::Error`].
#[cfg(any(windows, test))]
#[derive(Debug)]
struct AliasError(AliasedName);

#[cfg(any(windows, test))]
impl std::fmt::Display for AliasError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("path runs through an alternate 8.3 spelling")
    }
}

#[cfg(any(windows, test))]
impl std::error::Error for AliasError {}

#[cfg(any(windows, test))]
impl AliasedName {
    /// The spelling `error` was raised for, if it was raised by
    /// [`require_listed`].
    pub(crate) fn of_io_error(error: &io::Error) -> Option<Self> {
        error
            .get_ref()?
            .downcast_ref::<AliasError>()
            .map(|alias| alias.0.clone())
    }
}

/// Refuses `name`, an existing entry, when its shape is a short name that
/// `list`, the names of its parent, does not hold.
///
/// For a lookup by path that only picks the reason a refused run reports; the
/// write phase judges the spelling by handle, with [`vet`].
///
/// # Errors
///
/// The error of `list`, or one [`AliasedName::of_io_error`] recognizes.
#[cfg(any(windows, test))]
pub(crate) fn require_listed(
    name: &OsStr,
    list: impl FnOnce() -> io::Result<Vec<Vec<u16>>>,
) -> io::Result<()> {
    let Some(shape) = ShortNameShape::of(name) else {
        return Ok(());
    };
    match judge(shape, &list()?) {
        Spelling::AsListed => Ok(()),
        Spelling::Alternate => Err(io::Error::other(AliasError(AliasedName::of(name)))),
    }
}

impl Spelling {
    /// Refuses an alternate spelling of `name`.
    ///
    /// # Errors
    ///
    /// `ShortNameAlias` for [`Spelling::Alternate`].
    pub(crate) fn refuse_alternate(self, name: &OsStr) -> Result<()> {
        match self {
            Self::AsListed => Ok(()),
            Self::Alternate => Err(AliasedName::of(name).into_violation().into()),
        }
    }
}

/// `result` with every failure but an alternate-spelling refusal dropped: `Ok`
/// carries what the walk found, `None` when it failed for another reason and
/// the write phase is left to report it.
///
/// # Errors
///
/// `ShortNameAlias` only.
#[cfg(any(windows, test))]
pub(crate) fn only_alias<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(
            alias @ ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. },
            },
        ) => Err(alias),
        Err(_) => Ok(None),
    }
}

/// Refuses the existing entry `leaf` of `parent`, at `rel` below the root, when
/// it is spelled as an alternate name.
///
/// # Errors
///
/// `ShortNameAlias`, or the I/O error of listing `parent`.
pub(crate) fn vet(root: &PinnedRoot, parent: &VettedDir, rel: &Path, leaf: Leaf<'_>) -> Result<()> {
    spelling(root, parent, rel, leaf)?.refuse_alternate(leaf.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shaped(name: &str) -> bool {
        ShortNameShape::of(OsStr::new(name)).is_some()
    }

    fn listing(names: &[&str]) -> Vec<Vec<u16>> {
        names
            .iter()
            .map(|name| name.encode_utf16().collect())
            .collect()
    }

    fn judged(spelled: &str, stored: &[&str]) -> Spelling {
        judge(
            ShortNameShape::of(OsStr::new(spelled)).unwrap(),
            &listing(stored),
        )
    }

    #[test]
    fn an_unlisted_short_name_is_recognized_in_its_io_error() {
        let held = || Ok(listing(&["longnamedirectory", "ABCDEF~1"]));
        require_listed(OsStr::new("ABCDEF~1"), held).unwrap();
        require_listed(OsStr::new("plain"), || unreachable!("not shaped")).unwrap();

        let error = require_listed(OsStr::new("LONGNA~1"), held).unwrap_err();

        assert_eq!(
            AliasedName::of_io_error(&error),
            Some(AliasedName::of(OsStr::new("LONGNA~1")))
        );
        assert_eq!(
            AliasedName::of_io_error(&io::ErrorKind::NotFound.into()),
            None
        );
    }

    #[test]
    fn short_name_shapes_are_recognized() {
        for name in [
            "ABCDEF~1",
            "abcdef~1",
            "LONGNA~1",
            "ABC~12",
            "A~1",
            "LONGNA~1.TXT",
            "A~1.",
            "A~1.X",
        ] {
            assert!(shaped(name), "{name}");
        }
    }

    #[test]
    fn other_names_are_not_short_name_shapes() {
        for name in [
            "",
            "~1",
            "ABC~",
            "ABC",
            "ABCDEFG~1",
            "A~1.TXTX",
            "A~1.b.c",
            ".A~1",
            "A.B~1",
            "A~1x",
            "A~x1",
        ] {
            assert!(!shaped(name), "{name}");
        }
    }

    #[test]
    fn a_name_the_parent_does_not_list_is_an_alternate_spelling() {
        assert_eq!(
            judged("LONGNA~1", &["longnamedirectory", "other"]),
            Spelling::Alternate
        );
        assert_eq!(judged("LONGNA~1", &[]), Spelling::Alternate);
    }

    #[test]
    fn a_listed_name_is_its_own_spelling_and_the_comparison_is_exact() {
        assert_eq!(
            judged("LONGNA~1", &["other", "LONGNA~1"]),
            Spelling::AsListed
        );
        assert_eq!(judged("longna~1", &["LONGNA~1"]), Spelling::Alternate);
    }

    #[test]
    fn a_name_longer_than_a_listed_prefix_is_not_listed() {
        assert_eq!(judged("ABC~1", &["ABC~12"]), Spelling::Alternate);
    }

    fn key_of(rel: &Path, shape: ShortNameShape<'_>) -> SpellingKey {
        SpellingKey::new(
            crate::formats::file_identity::FileIdentity::Unknown,
            rel.parent().unwrap(),
            shape,
        )
    }

    fn note(record: &RunRecord, rel: &str) {
        let rel = Path::new(rel);
        record.note_spelling(key_of(
            rel,
            ShortNameShape::of(rel.file_name().unwrap()).unwrap(),
        ));
    }

    fn lazily_counting(
        record: &RunRecord,
        rel: &str,
        lists: &std::cell::Cell<u32>,
        keys: &std::cell::Cell<u32>,
    ) -> Spelling {
        let rel = Path::new(rel);
        let name = rel.file_name().unwrap();
        judge_lazily(
            name,
            |shape| {
                keys.set(keys.get() + 1);
                key_of(rel, shape)
            },
            record,
            || {
                lists.set(lists.get() + 1);
                Ok(listing(&["longnamedirectory", "ABCDEF~1"]))
            },
        )
        .unwrap()
    }

    fn lazily(record: &RunRecord, rel: &str, lists: &std::cell::Cell<u32>) -> Spelling {
        lazily_counting(record, rel, lists, &std::cell::Cell::new(0))
    }

    fn record() -> RunRecord {
        RunRecord::new(crate::formats::run_record::RecordBudget::Full)
    }

    #[test]
    fn a_plain_name_is_never_listed_and_derives_no_key() {
        let (lists, keys) = (std::cell::Cell::new(0), std::cell::Cell::new(0));

        assert_eq!(
            lazily_counting(&record(), "d/plain", &lists, &keys),
            Spelling::AsListed
        );
        assert_eq!((lists.get(), keys.get()), (0, 0));
    }

    #[test]
    fn an_exact_spelling_the_run_created_is_not_listed() {
        let (record, lists) = (record(), std::cell::Cell::new(0));
        note(&record, "d/X~1");

        assert_eq!(lazily(&record, "d/X~1", &lists), Spelling::AsListed);
        assert_eq!(lists.get(), 0);
    }

    #[test]
    fn another_spelling_of_an_entry_the_run_created_is_listed_and_refused() {
        let (record, lists) = (record(), std::cell::Cell::new(0));
        note(&record, "d/X~1");

        assert_eq!(lazily(&record, "d/LONGNA~1", &lists), Spelling::Alternate);
        assert_eq!(lists.get(), 1);
        assert_eq!(lazily(&record, "d/LONGNA~1", &lists), Spelling::Alternate);
        assert_eq!(lists.get(), 2, "a refusal is never cached");
    }

    #[test]
    fn a_listed_spelling_is_listed_once_per_run() {
        let (record, lists) = (record(), std::cell::Cell::new(0));

        for _ in 0..1000 {
            assert_eq!(lazily(&record, "d/ABCDEF~1", &lists), Spelling::AsListed);
        }

        assert_eq!(lists.get(), 1);
    }

    #[test]
    fn the_same_name_in_another_directory_is_listed_again() {
        let (record, lists) = (record(), std::cell::Cell::new(0));
        note(&record, "d/ABCDEF~1");

        assert_eq!(lazily(&record, "e/ABCDEF~1", &lists), Spelling::AsListed);
        assert_eq!(lists.get(), 1);
    }

    #[test]
    fn a_path_with_a_shaped_component_anywhere_is_worth_vetting() {
        for rel in [
            "ABCDEF~1",
            "d/ABCDEF~1",
            "ABCDEF~1/d/x.txt",
            "a/LONGNA~1.TXT",
        ] {
            assert!(has_shaped_component(Path::new(rel)), "{rel}");
        }
        for rel in ["a.txt", "d/e/f", "d/ABC", ""] {
            assert!(!has_shaped_component(Path::new(rel)), "{rel}");
        }
    }

    #[test]
    fn only_an_alias_refusal_survives_a_best_effort_walk() {
        let alias = || {
            ArchiveError::from(Violation::ShortNameAlias {
                component: "A~1".into(),
            })
        };

        assert_eq!(only_alias(Ok(3)).unwrap(), Some(3));
        std::assert_matches!(
            only_alias::<()>(Err(alias())),
            Err(ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. }
            })
        );
        for other in [
            ArchiveError::Io(io::Error::from(io::ErrorKind::NotFound)),
            ArchiveError::SymlinkEscape { path: "x".into() },
        ] {
            assert_eq!(only_alias::<()>(Err(other)).unwrap(), None);
        }
    }

    #[test]
    fn an_alternate_spelling_is_refused_as_a_short_name_alias() {
        let name = OsStr::new("LONGNA~1");

        assert!(Spelling::AsListed.refuse_alternate(name).is_ok());
        std::assert_matches!(
            Spelling::Alternate.refuse_alternate(name),
            Err(crate::ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. }
            })
        );
    }
}

#[cfg(all(test, windows))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod windows_tests {
    use super::*;
    use crate::ArchiveError;
    use crate::SecurityConfig;
    use crate::formats::dir_walker::DirWalker;
    use crate::formats::file_identity::FileIdentity;
    use crate::formats::handle_resolution::LinkCursor;
    use crate::formats::handle_resolution::Refusal;
    use crate::formats::pinned_dir::PinnedRoot;
    use crate::security::fs_view::LinkBase;
    use crate::test_utils::short_spelling;
    use crate::types::SafePath;
    use crate::types::safe_path::Resolved;
    use std::ffi::OsString;
    use std::path::Path;
    use std::path::PathBuf;
    use tempfile::TempDir;

    const DIRECTORY: &str = "exarchlongdirectoryname";
    const FILE: &str = "exarchlongfilename.txt";

    /// A root holding a directory and a file with long names, and the short
    /// spellings of both, or `None` when the volume has no 8.3 names.
    fn fixture() -> Option<(TempDir, PinnedRoot, OsString, OsString)> {
        let temp = TempDir::new().unwrap();
        let directory = temp.path().join(DIRECTORY);
        std::fs::create_dir(&directory).unwrap();
        let file = temp.path().join(FILE);
        std::fs::write(&file, b"x").unwrap();
        let (Some(short_dir), Some(short_file)) =
            (short_spelling(&directory), short_spelling(&file))
        else {
            eprintln!("skipping: the volume has no 8.3 names");
            return None;
        };
        let root = PinnedRoot::open_for_test(temp.path()).unwrap();
        Some((
            temp,
            root,
            short_dir.file_name()?.to_os_string(),
            short_file.file_name()?.to_os_string(),
        ))
    }

    fn leaf_of(name: &OsStr) -> Leaf<'_> {
        Leaf::of_name(name).unwrap()
    }

    fn refused(result: &Result<()>) -> bool {
        matches!(
            result,
            Err(ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. }
            })
        )
    }

    #[test]
    fn the_listing_of_a_parent_decides_whether_a_spelling_is_its_own() {
        let Some((_temp, root, dir_alias, file_alias)) = fixture() else {
            return;
        };

        assert_eq!(
            spelling(
                &root,
                root.dir(),
                Path::new(&dir_alias),
                leaf_of(&dir_alias)
            )
            .unwrap(),
            Spelling::Alternate
        );
        assert_eq!(
            spelling(
                &root,
                root.dir(),
                Path::new(&file_alias),
                leaf_of(&file_alias)
            )
            .unwrap(),
            Spelling::Alternate
        );
        assert_eq!(
            spelling(
                &root,
                root.dir(),
                Path::new(DIRECTORY),
                leaf_of(OsStr::new(DIRECTORY))
            )
            .unwrap(),
            Spelling::AsListed
        );
    }

    const SHAPED: &str = "ABCDEF~1";

    /// A root with `a/b/c/ABCDEF~1`, the directory `c` opened below it, and the
    /// path of the shaped file below the root.
    fn deep_shaped() -> (TempDir, PinnedRoot, VettedDir, PathBuf) {
        let temp = TempDir::new().unwrap();
        let deep = temp.path().join("a").join("b").join("c");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join(SHAPED), b"x").unwrap();
        let root = PinnedRoot::open_for_test(temp.path()).unwrap();
        let mut parent = root.dir().reopen().unwrap();
        for name in ["a", "b", "c"] {
            parent = parent.open_dir(leaf_of(OsStr::new(name))).unwrap();
        }
        let rel = Path::new("a").join("b").join("c").join(SHAPED);
        (temp, root, parent, rel)
    }

    #[test]
    fn a_directory_on_the_temp_volume_has_a_known_identity() {
        let (_temp, root, parent, _) = deep_shaped();

        std::assert_matches!(root.dir().own_identity(), FileIdentity::Known(_));
        std::assert_matches!(parent.own_identity(), FileIdentity::Known(_));
    }

    #[test]
    fn a_revisited_shaped_name_under_a_deep_parent_lists_the_parent_once() {
        let (_temp, root, parent, rel) = deep_shaped();
        let shaped = OsStr::new(SHAPED);
        let lists = std::cell::Cell::new(0_u32);

        for _ in 0..3 {
            let spelling = judge_lazily(
                shaped,
                |shape| SpellingKey::in_dir(&parent, &rel, shape),
                root.created(),
                || {
                    lists.set(lists.get() + 1);
                    parent.names()
                },
            )
            .unwrap();
            assert_eq!(spelling, Spelling::AsListed);
        }

        assert_eq!(lists.get(), 1);
    }

    #[test]
    fn the_spelling_set_keys_a_parent_by_its_identity_and_not_its_path() {
        let (_temp, root, parent, rel) = deep_shaped();
        let shape = ShortNameShape::of(OsStr::new(SHAPED)).unwrap();

        assert_eq!(
            spelling(&root, &parent, &rel, leaf_of(shaped_name())).unwrap(),
            Spelling::AsListed
        );

        let by_identity = SpellingKey::new(parent.own_identity(), Path::new("elsewhere"), shape);
        assert!(root.created().knows_spelling(&by_identity));
        let by_path = SpellingKey::new(FileIdentity::Unknown, rel.parent().unwrap(), shape);
        assert!(!root.created().knows_spelling(&by_path));
    }

    fn shaped_name() -> &'static OsStr {
        OsStr::new(SHAPED)
    }

    #[test]
    fn the_walker_refuses_an_alternate_spelling_of_a_directory() {
        let Some((_temp, root, dir_alias, _)) = fixture() else {
            return;
        };
        let config = SecurityConfig::default();
        let walker = DirWalker::new(&config);
        let rel =
            SafePath::<Resolved>::for_test(&Path::new(&dir_alias).join("inner").to_string_lossy());

        assert!(refused(&walker.ensure_dir(&root, &rel).map(drop)));
        let long = SafePath::<Resolved>::for_test(&format!("{DIRECTORY}/inner"));
        assert!(walker.ensure_dir(&root, &long).is_ok());
    }

    #[test]
    fn an_alternate_spelling_of_a_directory_the_run_created_is_refused() {
        let Some((temp, root, _, _)) = fixture() else {
            return;
        };
        let config = SecurityConfig::default();
        let walker = DirWalker::new(&config);
        let created = "exarchcreatedbytherun";
        let long = SafePath::<Resolved>::for_test(created);
        walker.ensure_dir(&root, &long).unwrap();
        let Some(short) = short_spelling(&temp.path().join(created)) else {
            eprintln!("skipping: the volume has no 8.3 names");
            return;
        };
        let alias = short.file_name().unwrap().to_string_lossy().into_owned();
        let rel = SafePath::<Resolved>::for_test(&format!("{alias}/inner"));

        assert!(refused(&walker.ensure_dir(&root, &rel).map(drop)));
        assert!(walker.ensure_dir(&root, &long).is_ok());
    }

    #[test]
    fn an_alternate_spelling_of_a_file_is_refused() {
        let Some((_temp, root, _, file_alias)) = fixture() else {
            return;
        };

        assert!(refused(&vet(
            &root,
            root.dir(),
            Path::new(&file_alias),
            leaf_of(&file_alias)
        )));
        assert!(
            vet(
                &root,
                root.dir(),
                Path::new(FILE),
                leaf_of(OsStr::new(FILE))
            )
            .is_ok()
        );
    }

    #[test]
    fn a_link_target_through_an_alternate_spelling_is_refused() {
        let Some((_temp, root, dir_alias, file_alias)) = fixture() else {
            return;
        };
        let resolve = |target: &Path| {
            LinkCursor::for_target(&root, Path::new("link"), LinkBase::LinkDirectory, target)
        };

        std::assert_matches!(
            resolve(Path::new(&dir_alias)),
            Err(Refusal::ShortNameAlias(_))
        );
        std::assert_matches!(
            resolve(Path::new(&file_alias)),
            Err(Refusal::ShortNameAlias(_))
        );
        assert!(resolve(Path::new(DIRECTORY)).is_ok());
        assert!(resolve(Path::new(FILE)).is_ok());
    }

    #[test]
    fn the_walker_refuses_a_symlink_spelled_by_an_alternate_name() {
        const LINK: &str = "exarchlongsymlinkname";
        let temp = TempDir::new().unwrap();
        std::fs::create_dir(temp.path().join("real")).unwrap();
        let link = temp.path().join(LINK);
        if std::os::windows::fs::symlink_dir("real", &link).is_err() {
            assert!(
                std::env::var_os("EXARCH_REQUIRE_PRIVILEGED_TESTS").is_none(),
                "symlink_dir failed but EXARCH_REQUIRE_PRIVILEGED_TESTS is set"
            );
            eprintln!("skipping: cannot create symlinks");
            return;
        }
        let Some(short) = short_spelling(&link) else {
            eprintln!("skipping: the volume has no 8.3 names");
            return;
        };
        let alias = short.file_name().unwrap().to_string_lossy().into_owned();
        let root = PinnedRoot::open_for_test(temp.path()).unwrap();
        let config = SecurityConfig::default().with_allow_symlinks(true);
        let walker = DirWalker::new(&config);

        let through_alias = SafePath::<Resolved>::for_test(&format!("{alias}/inner"));
        let through_long = SafePath::<Resolved>::for_test(&format!("{LINK}/inner"));

        assert!(refused(&walker.ensure_dir(&root, &through_alias).map(drop)));
        assert!(walker.ensure_dir(&root, &through_long).is_ok());
    }

    #[test]
    fn a_hardlink_target_whose_long_name_a_later_entry_creates_is_refused_when_written() {
        use crate::ExtractionOptions;
        use crate::NoopProgress;
        use crate::formats::TarArchive;
        use crate::formats::traits::ArchiveFormat;

        let probe = TempDir::new().unwrap();
        let created = probe.path().join("longdirectoryname");
        std::fs::create_dir(&created).unwrap();
        let alias_is_expected = short_spelling(&created)
            .and_then(|short| short.file_name().map(OsStr::to_os_string))
            .is_some_and(|name| name.to_str() == Some("LONGDI~1"));
        if !alias_is_expected {
            eprintln!("skipping: the volume does not name the first long directory LONGDI~1");
            return;
        }
        let archive = {
            let mut builder = tar::Builder::new(Vec::new());
            // The `..` sends the write-time open through the resolved walk.
            let mut dir = tar::Header::new_gnu();
            dir.set_entry_type(tar::EntryType::Directory);
            dir.set_mode(0o755);
            dir.set_size(0);
            builder
                .append_data(&mut dir, "d/", std::io::empty())
                .unwrap();
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Link);
            link.set_mode(0o644);
            link.set_size(0);
            builder
                .append_link(&mut link, "h", "d/../LONGDI~1/f")
                .unwrap();
            let mut file = tar::Header::new_gnu();
            file.set_entry_type(tar::EntryType::Regular);
            file.set_mode(0o644);
            file.set_size(1);
            builder
                .append_data(&mut file, "longdirectoryname/f", &b"x"[..])
                .unwrap();
            builder.into_inner().unwrap()
        };
        let config = SecurityConfig::default().with_allow_hardlinks(true);
        let temp = TempDir::new().unwrap();

        let result = TarArchive::new(std::io::Cursor::new(archive), &config).extract(
            temp.path(),
            &ExtractionOptions::default(),
            &mut NoopProgress,
        );

        let ArchiveError::PartialExtraction(partial) = result.unwrap_err() else {
            panic!("the earlier entries were written, so the refusal is a partial extraction");
        };
        std::assert_matches!(
            partial.cause(),
            ArchiveError::SecurityViolation {
                kind: Violation::ShortNameAlias { .. }
            }
        );
        assert!(
            temp.path().join("longdirectoryname").join("f").is_file(),
            "the refusal came in the hardlink pass, after the earlier entries were written"
        );
    }
}
