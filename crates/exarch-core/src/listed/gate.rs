//! Differential test of `check_destination` against extraction over generated
//! archives and destinations.
//!
//! What it holds the check to: a run the replay says completes does not fail
//! after a write; for an archive without symlinks a passing check leaves no
//! late hardlink failure; and a refusal the replay adds to the static walk is
//! one extraction fails with.
//!
//! `EXARCH_GATE_CASES` sets the number of cases; from 100 000 on the minimum
//! counts per outcome are asserted as well.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::mem::Discriminant;
use std::mem::discriminant;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use sevenz_rust2::ArchiveEntry as SevenEntry;
use sevenz_rust2::ArchiveWriter;
use sevenz_rust2::EncoderConfiguration;
use sevenz_rust2::EncoderMethod;

use super::destination::Forecast;
use super::destination::Judged;
use super::destination::check_listed;
use super::destination::judge;
use super::dry_run::Doubt;
use super::dry_run::hardlink_in_doubt;
use super::dry_run::routed;
use crate::ArchiveError;
use crate::DecodeReuse;
use crate::DestinationCheck;
use crate::EntryPattern;
use crate::EntrySelection;
use crate::ExistingFiles;
use crate::Extension;
use crate::ExtensionFilter;
use crate::ExtractRequest;
use crate::ExtractionOptions;
use crate::LinkTarget;
use crate::ListOptions;
use crate::ListRequest;
use crate::ListedArchive;
use crate::ManifestEntryKind;
use crate::OccupiedBy;
use crate::PathRewrite;
use crate::RepeatedPaths;
use crate::SecurityConfig;
use crate::StripComponents;
use crate::Violation;
use crate::error::Malformation;
use crate::security::fs_view::NameRule;
use crate::testkit::raw_zip::RawEntry;
use crate::testkit::raw_zip::RawZip;
use crate::types::safe_path::names_a_directory;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }
}

#[derive(Debug, Clone)]
enum Item {
    Dir(String),
    File(String),
    Symlink(String, String),
    Hardlink(String, String),
}

impl Item {
    fn name(&self) -> &str {
        match self {
            Self::Dir(name)
            | Self::File(name)
            | Self::Symlink(name, _)
            | Self::Hardlink(name, _) => name,
        }
    }
}

#[derive(Debug, Clone)]
enum Occupy {
    Dir(String),
    File(String),
    /// Target relative, or `@in/`-prefixed for an absolute path inside the
    /// destination, or `@out` for one outside.
    Link(String, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Format {
    Tar,
    Zip,
    SevenStored,
    SevenPacked,
}

#[derive(Debug, Clone)]
struct Case {
    format: Format,
    items: Vec<Item>,
    /// `None` when the destination does not exist.
    destination: Option<Vec<Occupy>>,
    config: SecurityConfig,
    check: DestinationCheck,
    declared: Option<ExistingFiles>,
    targets: Vec<&'static str>,
}

const COMPONENTS: &[&str] = &["a", "b", "d", "s", "x", "f", "F", "c", "f.t", "g.bin"];

fn path(rng: &mut Rng) -> String {
    let depth = match rng.below(10) {
        0..=5 => 1,
        6..=8 => 2,
        _ => 3,
    };
    (0..depth)
        .map(|_| rng.pick(COMPONENTS))
        .collect::<Vec<_>>()
        .join("/")
}

fn link_target(rng: &mut Rng) -> String {
    match rng.below(12) {
        0 => "..".to_string(),
        1 => format!("../{}", rng.pick(COMPONENTS)),
        2 => "/etc".to_string(),
        3 => ".".to_string(),
        4 => format!("{}/{}", rng.pick(COMPONENTS), rng.pick(COMPONENTS)),
        _ => rng.pick(COMPONENTS).to_string(),
    }
}

fn occupy(rng: &mut Rng) -> Vec<Occupy> {
    (0..rng.below(6))
        .map(|_| {
            let at = path(rng);
            match rng.below(10) {
                0..=2 => Occupy::Dir(at),
                3..=5 => Occupy::File(at),
                6 => Occupy::Link(at, format!("@in/{}", path(rng))),
                7 => Occupy::Link(at, "@out".to_string()),
                _ => Occupy::Link(at, link_target(rng)),
            }
        })
        .collect()
}

fn item(rng: &mut Rng, symlinks: bool) -> Item {
    match rng.below(10) {
        0..=2 => Item::Dir(path(rng)),
        3..=6 => Item::File(path(rng)),
        _ if symlinks => Item::Symlink(path(rng), link_target(rng)),
        _ => Item::File(path(rng)),
    }
}

/// The shapes the issues are about, mixed into random entries.
fn shape(rng: &mut Rng, items: &mut Vec<Item>, occupied: &mut Vec<Occupy>) {
    let (a, b, c) = (
        rng.pick(&["s", "a", "d"]),
        rng.pick(&["c", "b", "t"]),
        rng.pick(&["x", "f", "y"]),
    );
    match rng.below(6) {
        // A dangling destination link and the directory that completes it.
        0 => {
            occupied.push(Occupy::Link(a.to_string(), b.to_string()));
            items.push(Item::Dir(b.to_string()));
            items.push(Item::File(format!("{a}/{c}")));
        }
        // An archive link that conflicts with what comes below it.
        1 => {
            items.push(Item::Symlink(a.to_string(), b.to_string()));
            if rng.chance(50) {
                items.push(Item::Dir(b.to_string()));
            }
            items.push(match rng.below(3) {
                0 => Item::Symlink(format!("{a}/{c}"), "f".to_string()),
                1 => Item::Dir(format!("{a}/{c}")),
                _ => Item::File(format!("{a}/{c}")),
            });
        }
        // An entry below a destination file.
        2 => {
            occupied.push(Occupy::File(a.to_string()));
            items.push(Item::File(format!("{a}/{c}")));
        }
        // A file and then a link over it.
        3 => {
            items.push(Item::File(a.to_string()));
            items.push(Item::Symlink(a.to_string(), b.to_string()));
            items.push(Item::File(a.to_string()));
        }
        // A link and then the same names again.
        4 => {
            occupied.push(Occupy::Dir(b.to_string()));
            items.push(Item::Symlink(a.to_string(), b.to_string()));
            items.push(Item::File(format!("{a}/{c}")));
        }
        _ => {
            occupied.push(Occupy::File(a.to_string()));
            items.push(Item::Symlink(a.to_string(), b.to_string()));
            items.push(Item::File(format!("{a}/{c}")));
        }
    }
}

const TARGET_CLASSES: &[&str] = &[
    "file",
    "dot_slash",
    "absent",
    "dest_only",
    "below_file",
    "directory",
    "excluded",
    "stripped",
    "allowlist",
    "later_hardlink",
    "itself",
    "dotdot_absent",
    "dotdot_present",
    "dotdot_later",
    "escape",
    "absolute",
    "banned",
    "other_case",
    "link_inside",
    "link_outside",
    "link_loop",
];

/// Adds a hardlink of one target class with what the class needs.
fn hardlink(
    rng: &mut Rng,
    items: &mut Vec<Item>,
    occupied: &mut Vec<Occupy>,
    name: String,
    excluded: Option<&str>,
) -> &'static str {
    let class = rng.pick_static(TARGET_CLASSES);
    let file = items
        .iter()
        .find_map(|item| match item {
            Item::File(name) => Some(name.clone()),
            _ => None,
        })
        .unwrap_or_else(|| {
            let name = path(rng);
            items.push(Item::File(name.clone()));
            name
        });
    let target = match class {
        "file" => file,
        "dot_slash" => format!("./{file}"),
        "absent" => "gone".to_string(),
        "dest_only" => {
            occupied.push(Occupy::File("only".to_string()));
            "only".to_string()
        }
        "below_file" => format!("{file}/x"),
        "directory" => {
            items.push(Item::Dir("dd".to_string()));
            "dd".to_string()
        }
        "excluded" => {
            let at = format!("{}/x", excluded.unwrap_or("x"));
            items.push(Item::File(at.clone()));
            at
        }
        "stripped" => {
            items.push(Item::File("top".to_string()));
            "top".to_string()
        }
        "allowlist" => {
            items.push(Item::File("z.bin".to_string()));
            "z.bin".to_string()
        }
        "later_hardlink" => {
            items.push(Item::Hardlink(name, "later".to_string()));
            items.push(Item::Hardlink("later".to_string(), file));
            return class;
        }
        "itself" => name.clone(),
        "dotdot_absent" => format!("gone/../{file}"),
        "dotdot_present" => {
            items.push(Item::Dir("pp".to_string()));
            format!("pp/../{file}")
        }
        "dotdot_later" => {
            items.push(Item::Hardlink(name, format!("ll/../{file}")));
            items.push(Item::Dir("ll".to_string()));
            return class;
        }
        "escape" => "../x".to_string(),
        "absolute" => "/abs/x".to_string(),
        "banned" => ".git/x".to_string(),
        "other_case" => {
            items.push(Item::File("cased".to_string()));
            "CASED".to_string()
        }
        "link_inside" => {
            occupied.push(Occupy::Dir("in".to_string()));
            occupied.push(Occupy::Link("li".to_string(), "in".to_string()));
            items.push(Item::File("in/f".to_string()));
            "li/f".to_string()
        }
        "link_outside" => {
            occupied.push(Occupy::Link("lo".to_string(), "@out".to_string()));
            "lo/f".to_string()
        }
        _ => {
            occupied.push(Occupy::Link("lp".to_string(), "lp".to_string()));
            "lp/f".to_string()
        }
    };
    items.push(Item::Hardlink(name, target));
    class
}

impl Rng {
    fn pick_static(&mut self, items: &[&'static str]) -> &'static str {
        items[self.below(items.len())]
    }
}

fn case(seed: u64) -> Case {
    let rng = &mut Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D));
    let format = match rng.below(10) {
        0..=5 => Format::Tar,
        6 | 7 => Format::Zip,
        8 => Format::SevenStored,
        _ => Format::SevenPacked,
    };
    let symlinks = rng.chance(55);
    let hardlinks = format == Format::Tar && rng.chance(60);
    let mut items = Vec::new();
    let mut occupied = occupy(rng);
    for _ in 0..rng.below(4) {
        items.push(item(rng, symlinks));
    }
    if symlinks && rng.chance(65) {
        shape(rng, &mut items, &mut occupied);
    }
    for _ in 0..rng.below(2) {
        items.push(item(rng, symlinks));
    }

    let mut config = SecurityConfig::default()
        .with_allow_symlinks(rng.chance(85))
        .with_allow_hardlinks(rng.chance(92));
    let mut excluded = None;
    let mut selection = EntrySelection::default();
    if rng.chance(18) {
        let pattern = rng.pick(&["x", "s", "a", "f"]);
        excluded = Some(pattern);
        selection = selection.with_exclude(EntryPattern::try_from(pattern).unwrap());
    }
    if rng.chance(if hardlinks { 20 } else { 12 }) {
        selection = selection
            .with_strip(StripComponents::new(crate::non_zero!(1), crate::non_zero!(32)).ok());
    }
    config = config.with_selection(selection);
    if rng.chance(12) {
        config = config.with_allowed_extensions(
            ExtensionFilter::only(vec![Extension::try_from("t").unwrap()]).unwrap(),
        );
    }
    if rng.chance(8) {
        config = config.with_repeated_paths(RepeatedPaths::Refuse);
    }

    let mut targets = Vec::new();
    if hardlinks {
        for index in 0..=rng.below(3) / 2 {
            let at = if rng.chance(50) {
                format!("h{index}")
            } else {
                path(rng)
            };
            let position = rng.below(items.len() + 1);
            let tail = items.split_off(position);
            targets.push(hardlink(rng, &mut items, &mut occupied, at, excluded));
            items.extend(tail);
        }
    }
    if items.is_empty() {
        items.push(Item::File(path(rng)));
    }
    // A root for the strip to take away, so that most entries keep a name.
    if config.selection.rewrite() != PathRewrite::Keep && rng.chance(70) {
        items = items.into_iter().map(under_a_root).collect();
    }

    let destination = (!rng.chance(4)).then_some(occupied);
    let check = if rng.chance(20) {
        DestinationCheck::Vacant
    } else {
        DestinationCheck::Replaceable
    };
    let declared = match rng.below(3) {
        0 => None,
        1 => Some(ExistingFiles::Skip),
        _ => Some(ExistingFiles::Overwrite),
    };
    // Drawn last, so that a seed keeps the rest of its case.
    let items = items.into_iter().map(|item| respelled(rng, item)).collect();
    Case {
        format,
        items,
        destination,
        config,
        check,
        declared,
        targets,
    }
}

/// Now and then spells a path as a directory, which makes a host follow a link
/// it ends on.
fn spelled(rng: &mut Rng, path: String) -> String {
    match rng.below(40) {
        0 => format!("{path}/"),
        1 => format!("{path}/."),
        _ => path,
    }
}

fn respelled(rng: &mut Rng, item: Item) -> Item {
    match item {
        Item::Dir(name) => Item::Dir(spelled(rng, name)),
        Item::File(name) => Item::File(spelled(rng, name)),
        Item::Symlink(name, target) => Item::Symlink(spelled(rng, name), spelled(rng, target)),
        Item::Hardlink(name, target) => Item::Hardlink(spelled(rng, name), spelled(rng, target)),
    }
}

/// A file named with a trailing separator is a directory, which holds no data.
fn payload(name: &str) -> &'static [u8] {
    if name.ends_with('/') { b"" } else { b"new" }
}

fn under_a_root(item: Item) -> Item {
    let rooted = |name: String| {
        if name == "top" || name.starts_with('/') || name.starts_with("..") {
            name
        } else {
            format!("r/{name}")
        }
    };
    match item {
        Item::Dir(name) => Item::Dir(rooted(name)),
        Item::File(name) => Item::File(rooted(name)),
        Item::Symlink(name, target) => Item::Symlink(rooted(name), target),
        Item::Hardlink(name, target) => Item::Hardlink(rooted(name), rooted(target)),
    }
}

fn tar_bytes(items: &[Item]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for item in items {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        let (kind, data, link): (_, &[u8], Option<&str>) = match item {
            Item::Dir(_) => (tar::EntryType::Directory, b"", None),
            Item::File(name) => (tar::EntryType::Regular, payload(name), None),
            Item::Symlink(_, target) => (tar::EntryType::Symlink, b"", Some(target)),
            Item::Hardlink(_, target) => (tar::EntryType::Link, b"", Some(target)),
        };
        header.set_entry_type(kind);
        header.set_size(data.len() as u64);
        if let Some(link) = link {
            header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
        }
        let name = item.name();
        if names_a_directory(Path::new(name)) {
            // `append_data` would drop the spelling.
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            builder.append(&header, data).unwrap();
        } else {
            builder.append_data(&mut header, name, data).unwrap();
        }
    }
    builder.into_inner().unwrap()
}

fn zip_bytes(items: &[Item]) -> Vec<u8> {
    let entries = items
        .iter()
        .map(|item| match item {
            Item::Dir(name) => RawEntry {
                external_attributes: 0o040_755 << 16,
                ..RawEntry::stored(&format!("{name}/"), b"")
            },
            Item::File(name) | Item::Hardlink(name, _) => RawEntry::stored(name, payload(name)),
            Item::Symlink(name, target) => RawEntry {
                external_attributes: 0o120_777 << 16,
                ..RawEntry::stored(name, target.as_bytes())
            },
        })
        .collect();
    RawZip::new(entries).build().bytes
}

fn sevenz_bytes(items: &[Item], stored: bool) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    if stored {
        writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
    }
    for item in items {
        let streamed = |name: &str, data: &[u8], mode: u32| {
            let mut entry = SevenEntry::new_file(name);
            entry.has_stream = true;
            entry.size = data.len() as u64;
            entry.has_windows_attributes = true;
            entry.windows_attributes = 0x8000 | (mode << 16);
            (entry, Some(Cursor::new(data.to_vec())))
        };
        let (entry, reader) = match item {
            Item::Dir(name) => (SevenEntry::new_directory(name), None),
            Item::File(name) | Item::Hardlink(name, _) => streamed(name, payload(name), 0o100_644),
            Item::Symlink(name, target) => streamed(name, target.as_bytes(), 0o120_777),
        };
        writer.push_archive_entry(entry, reader).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn archive_bytes(case: &Case) -> Vec<u8> {
    match case.format {
        Format::Tar => tar_bytes(&case.items),
        Format::Zip => zip_bytes(&case.items),
        Format::SevenStored => sevenz_bytes(&case.items, true),
        Format::SevenPacked => sevenz_bytes(&case.items, false),
    }
}

fn setup(dest: &Path, outside: &Path, occupied: &[Occupy]) {
    std::fs::create_dir(dest).unwrap();
    for one in occupied {
        let (Occupy::Dir(at) | Occupy::File(at) | Occupy::Link(at, _)) = one;
        let at = dest.join(at);
        // An occupant below a file or a link that leads nowhere is left out.
        let below_link = at
            .ancestors()
            .skip(1)
            .take_while(|parent| *parent != dest)
            .any(Path::is_symlink);
        if below_link || std::fs::create_dir_all(at.parent().unwrap()).is_err() {
            continue;
        }
        let _ = match one {
            Occupy::Dir(_) => std::fs::create_dir(&at),
            Occupy::File(_) => {
                if at.symlink_metadata().is_err() {
                    std::fs::write(&at, b"old")
                } else {
                    Ok(())
                }
            }
            Occupy::Link(_, target) => {
                let target = match target.strip_prefix("@in/") {
                    Some(rel) => dest.join(rel),
                    None if target == "@out" => outside.to_path_buf(),
                    None => PathBuf::from(target),
                };
                std::os::unix::fs::symlink(target, &at)
            }
        };
    }
}

fn snapshot(dest: &Path) -> BTreeMap<PathBuf, (u8, Vec<u8>)> {
    fn visit(dest: &Path, dir: &Path, found: &mut BTreeMap<PathBuf, (u8, Vec<u8>)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(dest).unwrap().to_path_buf();
            let kind = entry.file_type().unwrap();
            if kind.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                found.insert(rel, (2, target.into_os_string().into_encoded_bytes()));
            } else if kind.is_dir() {
                found.insert(rel, (1, Vec::new()));
                visit(dest, &path, found);
            } else {
                found.insert(rel, (0, std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut found = BTreeMap::new();
    visit(dest, dest, &mut found);
    found
}

struct Ran {
    error: Option<ArchiveError>,
    wrote: bool,
}

impl Ran {
    /// The run completed, or failed having written nothing.
    fn is_clean(&self) -> bool {
        self.error.is_none() || !self.wrote
    }
}

#[derive(Default)]
struct Tally {
    counts: BTreeMap<String, usize>,
    violations: Vec<String>,
}

impl Tally {
    fn count(&mut self, name: impl Into<String>) {
        *self.counts.entry(name.into()).or_default() += 1;
    }
}

fn is_hardlink_target_refusal(error: &ArchiveError) -> bool {
    matches!(
        error,
        ArchiveError::HardlinkEscape { .. }
            | ArchiveError::InvalidArchive(
                Malformation::HardlinkTargetAbsent { .. }
                    | Malformation::HardlinkTargetDirectory { .. }
                    | Malformation::HardlinkTargetNotRegular { .. }
            )
            | ArchiveError::SecurityViolation {
                kind: Violation::HardlinkTargetNotExtracted { .. }
                    | Violation::HardlinkTargetExtensionSkipped { .. },
            }
    )
}

/// What a late error that P1c does not count against the check is called.
fn excused_late_error(error: &ArchiveError) -> Option<&'static str> {
    match error {
        ArchiveError::DestinationOccupied { .. } => Some("occupied"),
        ArchiveError::SecurityViolation {
            kind: Violation::RepeatedPath { .. },
        } => Some("repeated_path"),
        ArchiveError::Io(_) => Some("io"),
        ArchiveError::SecurityViolation {
            kind: Violation::ReplacesSymlink { .. },
        } => Some("replaces_symlink"),
        ArchiveError::SecurityViolation {
            kind: Violation::HardlinkTargetAmbiguous { .. },
        } => Some("ambiguous"),
        _ => None,
    }
}

/// What the check said of one case, and what its runs then did.
struct Observed {
    listed: ListedArchive,
    judged: Judged,
    /// What [`check_listed`] refuses with, after the precedence a 7z file
    /// table has over the verdict.
    refusal: Option<ArchiveError>,
    runs: Vec<Ran>,
}

/// `None` when the archive is not listed.
fn observe(case: &Case, label: &str, dir: &Path) -> Option<Observed> {
    let archive = dir.join("archive");
    let dest = dir.join("dest");
    let outside = dir.join("outside");
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(&archive, archive_bytes(case)).unwrap();

    let options = case.declared.map_or_else(ListOptions::default, |existing| {
        ListOptions::default().with_existing_files(existing)
    });
    let listed = ListRequest::new(&case.config)
        .with_options(options)
        .for_extraction(&archive, DecodeReuse::default())
        .ok()?;
    let restore = || {
        let _ = std::fs::remove_dir_all(&dest);
        if let Some(occupied) = &case.destination {
            setup(&dest, &outside, occupied);
        }
    };
    restore();
    let before = snapshot(&dest);
    let judged = judge(
        &listed.manifest,
        &listed.config,
        &dest,
        case.check,
        listed.existing_files,
    )
    .unwrap();
    let refusal = check_listed(&listed, &dest, case.check, listed.existing_files).err();
    assert!(snapshot(&dest) == before, "{label}: the check wrote");

    let policies: &[ExistingFiles] = match (case.check, case.declared) {
        (DestinationCheck::Vacant, _) => &[ExistingFiles::Refuse],
        (_, Some(ExistingFiles::Skip)) => &[ExistingFiles::Skip],
        (_, Some(_)) => &[ExistingFiles::Overwrite],
        (_, None) => &[ExistingFiles::Overwrite, ExistingFiles::Skip],
    };
    let runs = policies
        .iter()
        .map(|&existing| {
            restore();
            extract(case, &archive, &dest, existing)
        })
        .collect();
    Some(Observed {
        listed,
        judged,
        refusal,
        runs,
    })
}

fn extract(case: &Case, archive: &Path, dest: &Path, existing: ExistingFiles) -> Ran {
    let before = snapshot(dest);
    let existed = dest.exists();
    let error = ExtractRequest::new(&case.config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(archive, dest)
        .err()
        .map(|error| match error {
            ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
            other => other,
        });
    let wrote = if existed {
        snapshot(dest) != before
    } else {
        !snapshot(dest).is_empty()
    };
    Ran { error, wrote }
}

fn has_symlinks(case: &Case) -> bool {
    case.items
        .iter()
        .any(|item| matches!(item, Item::Symlink(..)))
}

fn describe(case: &Case, observed: &Observed) -> String {
    let outcomes: Vec<String> = observed
        .runs
        .iter()
        .map(|ran| format!("{:?} wrote={}", ran.error, ran.wrote))
        .collect();
    format!(
        "{:?} {:?} declared {:?}\n  items {:?}\n  dest {:?}\n  selection {:?} symlinks {:?} \
         hardlinks {:?} extensions {:?} repeats {:?}\n  check {:?} replayed {:?}\n  runs \
         {outcomes:?}",
        case.format,
        case.check,
        case.declared,
        case.items,
        case.destination,
        case.config.selection,
        case.config.allowed.symlinks,
        case.config.allowed.hardlinks,
        case.config.allowed_extensions,
        case.config.repeated_paths,
        observed.judged.verdict,
        observed.judged.replayed,
    )
}

/// Whether the refusal is of a symlink entry the selection leaves out, below a
/// link entry of a 7z archive whose target the listing did not read. What that
/// link leads to may admit the entry, which only the run learns, and the check
/// refuses without knowing.
fn refuses_left_out_link_below_unread_link(
    case: &Case,
    listed: &ListedArchive,
    error: &ArchiveError,
) -> bool {
    let ArchiveError::SecurityViolation {
        kind:
            Violation::SymlinkParent {
                entry,
                parent,
                by: OccupiedBy::Archive,
            },
    } = error
    else {
        return false;
    };
    // Where each link entry lands, whether the run leaves it out, and whether
    // its target is unread.
    let links: Vec<(PathBuf, bool, bool)> = listed
        .manifest
        .entries()
        .iter()
        .filter_map(|link| {
            let ManifestEntryKind::Symlink { target } = &link.kind else {
                return None;
            };
            routed(link, &listed.config, |landing, left_out| {
                let unread = *target == LinkTarget::Unread;
                (landing.as_path().to_path_buf(), left_out, unread)
            })
        })
        .collect();
    matches!(case.format, Format::SevenStored | Format::SevenPacked)
        && links
            .iter()
            .any(|(at, left_out, _)| *left_out && at.as_path() == Path::new(entry.as_ref()))
        && links.iter().any(|(at, left_out, unread)| {
            !*left_out && *unread && at.as_path() == Path::new(parent.as_ref())
        })
}

/// Whether only a replay follows where some entry of the listing leads.
fn needs_a_replay(case: &Case, listed: &ListedArchive) -> bool {
    has_symlinks(case)
        || listed.manifest.entries().iter().any(|entry| {
            !matches!(entry.kind, ManifestEntryKind::Directory) && names_a_directory(&entry.path)
        })
}

/// Which refusal `error` is, without what it names.
fn refusal_code(
    error: &ArchiveError,
) -> (Discriminant<ArchiveError>, Option<Discriminant<Violation>>) {
    let violation = match error {
        ArchiveError::SecurityViolation { kind } => Some(discriminant(kind)),
        _ => None,
    };
    (discriminant(error), violation)
}

/// Why the check may name another refusal than the run does; `None` where it
/// may not.
fn other_refusal(
    case: &Case,
    judged: &Judged,
    checked: &ArchiveError,
    ran: &ArchiveError,
) -> Option<&'static str> {
    // Of a destination that does not exist only hardlink targets are judged.
    if case.destination.is_none() {
        return Some("missing_destination");
    }
    // The static walk names every occupied landing, which no run does.
    if matches!(checked, ArchiveError::DestinationOccupied { .. }) {
        return Some("every_occupied_landing");
    }
    if matches!(
        judged.replayed,
        Some(Forecast::Undecided(_) | Forecast::Disagrees)
    ) {
        return Some("static_verdict_stands");
    }
    // Known differences. The replay takes entries in listing order, which 7z
    // extraction does not keep for links, so each can meet another first.
    let link_refusal = |error: &ArchiveError| {
        matches!(
            error,
            ArchiveError::SymlinkEscape { .. }
                | ArchiveError::SecurityViolation {
                    kind: Violation::SymlinkParent { .. } | Violation::ReplacesSymlink { .. },
                }
        )
    };
    let seven_z = matches!(case.format, Format::SevenStored | Format::SevenPacked);
    if seven_z
        && (link_refusal(checked) && link_refusal(ran)
            || matches!(
                (checked, ran),
                (
                    ArchiveError::SecurityViolation {
                        kind: Violation::RepeatedPath { .. },
                    },
                    ArchiveError::SymlinkEscape { .. },
                )
            ))
    {
        return Some("known_7z_link_order");
    }
    // A link the run cannot resolve once made, at a place the replay already
    // refuses.
    if link_refusal(checked)
        && matches!(
            ran,
            ArchiveError::SecurityViolation {
                kind: Violation::LinkTargetUnresolvable(_) | Violation::SymlinkComponent { .. },
            }
        )
    {
        return Some("known_unresolvable_link");
    }
    None
}

/// Holds the verdict to what the runs did.
fn check_properties(case: &Case, label: &str, observed: &Observed, tally: &mut Tally) {
    let report = |property: &str| format!("{property} {label}: {}", describe(case, observed));
    let Observed {
        listed,
        judged,
        refusal,
        runs,
    } = observed;
    // Without a declared policy the run may be the one that overwrites.
    let primary = &runs[0];
    if let Err(error) = &judged.verdict {
        if let Some(checked) = refusal
            && let Some(ran) = &primary.error
            && refusal_code(checked) != refusal_code(ran)
        {
            match other_refusal(case, judged, checked, ran) {
                Some(reason) => tally.count(format!("other_refusal/{reason}")),
                None => tally.violations.push(report("P2c")),
            }
        }
        if !judged.standing_refused && runs.iter().all(|ran| ran.error.is_none()) {
            if refuses_left_out_link_below_unread_link(case, listed, error) {
                tally.count("refused_left_out_below_unread_link/completes");
            } else {
                tally.violations.push(report("P2a"));
            }
        }
        return;
    }
    if judged.replayed.is_none() && case.destination.is_some() && needs_a_replay(case, listed) {
        tally.violations.push(report("unreplayed"));
    }
    match judged.replayed {
        Some(Forecast::Completes) => {
            tally.count("p1b/cases");
            if !primary.is_clean() {
                tally.violations.push(report("P1b"));
            }
        }
        other => {
            let reason = match other {
                None => "no_replay",
                Some(Forecast::Undecided(Doubt::UnreadLink)) => "unread_link",
                Some(Forecast::Undecided(Doubt::Io)) => "raw_io",
                Some(Forecast::Disagrees) => "policy",
                Some(Forecast::Completes | Forecast::Refuses) => "other",
            };
            if reason == "other" {
                tally.violations.push(report("exempt-reason"));
            }
            tally.count(format!("exempt/{reason}"));
            if !primary.is_clean() {
                tally.count(format!("exempt_late/{reason}"));
            }
        }
    }
    let hardlinks = case.config.allowed.hardlinks.is_allowed();
    // A destination that does not exist is judged for its hardlink targets
    // alone.
    if !has_symlinks(case)
        && hardlinks
        && case.destination.is_none()
        && primary.wrote
        && primary
            .error
            .as_ref()
            .is_some_and(is_hardlink_target_refusal)
    {
        tally.violations.push(report("P1c-missing"));
    }
    if !has_symlinks(case) && hardlinks && case.destination.is_some() {
        tally.count("p1c/cases");
        if let Some(error) = &primary.error
            && primary.wrote
        {
            match excused_late_error(error) {
                Some(name) => tally.count(format!("p1c_late/{name}")),
                None => tally.violations.push(report("P1c")),
            }
        }
    }
}

/// Counts what the minimums of a full run are about.
fn count_coverage(case: &Case, observed: &Observed, tally: &mut Tally) {
    let Observed {
        listed,
        judged,
        runs,
        ..
    } = observed;
    let symlinks = has_symlinks(case);
    let passes = judged.verdict.is_ok();
    tally.count("cases");
    if case.destination.is_none() {
        tally.count("missing_destination");
    }
    for class in &case.targets {
        tally.count(format!("target/{class}"));
    }
    if judged.standing_refused && passes {
        tally.count("admitted");
        if matches!(case.format, Format::SevenStored | Format::SevenPacked) {
            tally.count("admitted_7z");
        }
    }
    if !judged.standing_refused && !passes {
        tally.count("static_pass_refused");
    }
    if !judged.standing_refused && symlinks && judged.replayed == Some(Forecast::Completes) {
        tally.count("static_pass_symlink_completes");
    }
    let has_hardlinks = case
        .items
        .iter()
        .any(|item| matches!(item, Item::Hardlink(..)));
    let allowed = case.config.allowed.hardlinks.is_allowed();
    if !symlinks && has_hardlinks && allowed && case.destination.is_some() {
        if judged
            .verdict
            .as_ref()
            .is_err_and(is_hardlink_target_refusal)
        {
            tally.count("symlink_free_refused_for_target");
        }
        let landings: Vec<_> = listed.manifest.landings(&listed.config).collect();
        if passes
            && runs[0].error.is_none()
            && hardlink_in_doubt(
                &listed.manifest,
                &landings,
                &listed.config,
                case.declared,
                NameRule::Host,
            )
        {
            tally.count("symlink_free_doubt_completes");
            if case.targets.contains(&"link_inside") {
                tally.count("symlink_free_doubt_completes_through_link");
            }
        }
    }
    if case.declared == Some(ExistingFiles::Skip)
        && case.destination.as_ref().is_some_and(|occupied| {
            occupied.iter().any(|one| {
                matches!(one, Occupy::File(at)
                    if case.items.iter().any(|item| item.name() == at))
            })
        })
    {
        tally.count("skip_kept");
    }
}

/// Whether the check passed; `None` when the archive is not listed.
fn run_case(case: &Case, label: &str, dir: &Path, tally: &Mutex<Tally>) -> Option<bool> {
    let Some(observed) = observe(case, label, dir) else {
        tally.lock().unwrap().count("unlisted");
        return None;
    };
    let tally = &mut *tally.lock().unwrap();
    check_properties(case, label, &observed, tally);
    count_coverage(case, &observed, tally);
    Some(observed.judged.verdict.is_ok())
}

#[test]
fn check_destination_agrees_with_extraction() {
    let cases = std::env::var("EXARCH_GATE_CASES")
        .ok()
        .and_then(|cases| cases.parse::<usize>().ok())
        .unwrap_or(1500);
    let first = std::env::var("EXARCH_GATE_SEED")
        .ok()
        .and_then(|seed| seed.parse::<usize>().ok())
        .unwrap_or(0);
    let dir = tempfile::tempdir().unwrap();
    let next = AtomicUsize::new(first);
    let tally = Mutex::new(Tally::default());
    let workers = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    std::thread::scope(|scope| {
        for worker in 0..workers {
            let (next, tally) = (&next, &tally);
            let dir = dir.path().join(format!("w{worker}"));
            scope.spawn(move || {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= first + cases {
                        break;
                    }
                    let label = format!("seed {seed}");
                    run_case(&case(seed as u64), &label, &dir, tally);
                }
            });
        }
    });

    let tally = tally.into_inner().unwrap();
    for (name, count) in &tally.counts {
        println!("{count:>8}  {name}");
    }
    let mut kinds: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for violation in &tally.violations {
        let kind = violation.split(' ').next().unwrap_or_default();
        kinds.entry(kind).or_default().push(violation);
    }
    for (kind, found) in &kinds {
        println!("== {kind}: {} violations", found.len());
        for violation in found.iter().take(6) {
            println!("{violation}\n");
        }
    }
    assert!(
        tally.violations.is_empty(),
        "the check disagrees with extraction"
    );

    if cases >= 100_000 {
        let count = |name: &str| tally.counts.get(name).copied().unwrap_or(0);
        let mut minimums = vec![
            ("admitted", 1000),
            ("admitted_7z", 100),
            ("static_pass_refused", 1000),
            ("static_pass_symlink_completes", 1000),
            ("symlink_free_refused_for_target", 1000),
            ("symlink_free_doubt_completes", 1000),
            ("symlink_free_doubt_completes_through_link", 100),
            ("missing_destination", 100),
            ("skip_kept", 100),
            ("exempt/no_replay", 100),
            ("exempt/unread_link", 100),
            ("exempt/collision", 100),
        ];
        let classes: Vec<String> = TARGET_CLASSES
            .iter()
            .map(|class| format!("target/{class}"))
            .collect();
        minimums.extend(classes.iter().map(|class| (class.as_str(), 100)));
        let short: Vec<_> = minimums
            .into_iter()
            .filter(|(name, least)| count(name) < *least)
            .collect();
        assert!(short.is_empty(), "too few cases: {short:?}");
    }
}

/// Shapes the check once judged wrongly, each with whether it passes.
#[test]
#[expect(clippy::too_many_lines, reason = "a table of cases")]
fn counterexamples_of_earlier_runs_keep_their_verdict() {
    let link = |at: &str, to: &str| Item::Symlink(at.to_string(), to.to_string());
    let dir = |at: &str| Item::Dir(at.to_string());
    let file = |at: &str| Item::File(at.to_string());
    let hardlink = |at: &str, to: &str| Item::Hardlink(at.to_string(), to.to_string());
    let held_link = |at: &str, to: &str| Occupy::Link(at.to_string(), to.to_string());
    let held_dir = |at: &str| Occupy::Dir(at.to_string());
    let held_file = |at: &str| Occupy::File(at.to_string());
    let config = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    let only_t = config.clone().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("t").unwrap()]).unwrap(),
    );
    let stripped = config.clone().with_selection(
        EntrySelection::default()
            .with_strip(StripComponents::new(crate::non_zero!(1), crate::non_zero!(32)).ok()),
    );
    let case = |format, items, destination, config: &SecurityConfig, check, declared| Case {
        format,
        items,
        destination: Some(destination),
        config: config.clone(),
        check,
        declared,
        targets: Vec::new(),
    };
    let cases = [
        // A link with an unread target above a link entry the allowlist drops.
        (
            case(
                Format::SevenStored,
                vec![link("d", "t"), link("d/x", "f")],
                vec![held_link("c", "@out"), held_link("x", "f.t")],
                &only_t.clone().with_selection(
                    EntrySelection::default().with_exclude(EntryPattern::try_from("x").unwrap()),
                ),
                DestinationCheck::Vacant,
                None,
            ),
            false,
        ),
        // A link entry below a link, after the replay lost an entry's place.
        (
            case(
                Format::SevenPacked,
                vec![
                    link("g.bin", "a"),
                    dir("g.bin/f"),
                    link("f/f.t", "."),
                    link("s", "c"),
                    link("s/f", "f"),
                    link("F/s", ".."),
                ],
                vec![held_link("d/a", "../d")],
                &only_t,
                DestinationCheck::Vacant,
                Some(ExistingFiles::Skip),
            ),
            false,
        ),
        // A link target walked through a destination file.
        (
            case(
                Format::Tar,
                vec![
                    file("c"),
                    file("x/x"),
                    hardlink("h0", "x/x"),
                    link("d", "t"),
                    dir("t"),
                    link("d/x", "f"),
                    link("c/s", "c"),
                ],
                vec![
                    held_link("a", "F"),
                    held_link("f.t", "x/d"),
                    held_link("c", "@in/f.t/a"),
                    held_file("f"),
                ],
                &stripped,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Overwrite),
            ),
            true,
        ),
        // A `./` hardlink target beside a symlink.
        (
            case(
                Format::Tar,
                vec![
                    dir("f"),
                    dir("x"),
                    file("c/s"),
                    link("s", "c"),
                    hardlink("h0", "./c/s"),
                    dir("s/y"),
                ],
                Vec::new(),
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Overwrite),
            ),
            true,
        ),
        // A hardlink to a destination link that leads below a file.
        (
            case(
                Format::Tar,
                vec![file("x/x"), hardlink("f", "f")],
                vec![held_link("f", "@in/b/s"), held_file("b")],
                &config,
                DestinationCheck::Vacant,
                Some(ExistingFiles::Overwrite),
            ),
            false,
        ),
        // Directories through destination links the archive never reaches.
        (
            case(
                Format::Zip,
                vec![dir("f/g.bin"), link("s", "c"), file("s/x")],
                vec![
                    held_dir("x"),
                    held_link("g.bin", "@out"),
                    held_dir("f.t/f.t"),
                    held_dir("c"),
                ],
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Overwrite),
            ),
            true,
        ),
        // A hardlink named as a directory over a destination link out.
        (
            case(
                Format::Tar,
                vec![file("f"), hardlink("a/", "f")],
                vec![held_link("a", "..")],
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
            ),
            false,
        ),
        // A symlink named as a directory over a destination link out.
        (
            case(
                Format::Tar,
                vec![file("f"), link("a/.", "f")],
                vec![held_link("a", "@out")],
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
            ),
            false,
        ),
        // A left-out name spelled as a directory over a link to nothing, which
        // the host does not follow out.
        (
            case(
                Format::SevenPacked,
                vec![file("c/"), file("f.t")],
                vec![held_link("c", "../absent")],
                &only_t,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
            ),
            true,
        ),
        // A file named as a directory, which only the replay follows.
        (
            case(
                Format::Tar,
                vec![file("f"), file("a/.")],
                vec![held_link("a", "..")],
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
            ),
            false,
        ),
        // A directory a skipping run keeps under a link, after the replay lost
        // an entry's place.
        (
            case(
                Format::SevenPacked,
                vec![
                    link("p", "t"),
                    file("p/y"),
                    dir("a"),
                    link("a", "b"),
                    link("a/l", "zz"),
                ],
                vec![held_dir("t")],
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
            ),
            true,
        ),
        // A link below a link no directory can stand for, after the replay
        // lost an entry's place.
        (
            case(
                Format::SevenPacked,
                vec![
                    link("p", "t"),
                    file("p/y"),
                    link("b", "c"),
                    link("b/l", "zz"),
                ],
                vec![held_dir("t")],
                &config,
                DestinationCheck::Replaceable,
                Some(ExistingFiles::Skip),
            ),
            false,
        ),
    ];
    let temp = tempfile::tempdir().unwrap();
    let tally = Mutex::new(Tally::default());
    for (index, (case, passes)) in cases.iter().enumerate() {
        let label = format!("counterexample {index}");
        let dir = temp.path().join(index.to_string());
        assert_eq!(
            run_case(case, &label, &dir, &tally),
            Some(*passes),
            "{label}"
        );
    }
    let violations = tally.into_inner().unwrap().violations;
    assert!(violations.is_empty(), "{violations:#?}");
}
