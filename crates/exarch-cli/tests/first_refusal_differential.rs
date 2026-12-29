//! CLI `extract` and the library report the same first refusal (#1594).
//!
//! Every ordered pair of independently refusable entries is written as TAR, ZIP
//! and 7z and extracted by both surfaces, the library with the existing-files
//! policy the CLI's flags stand for. A difference fails the test unless it is
//! the CLI's documented up-front conflict check ([`refused_up_front`]).

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Cursor;
use std::io::Write as _;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use exarch_core::ArchiveError;
use exarch_core::ConfigSetting;
use exarch_core::ExistingFiles;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::FfiKind;
use exarch_core::IoKind;
use exarch_core::OccupancyDetail;
use exarch_core::PathOccupant;
use exarch_core::PolicySetting;
use exarch_core::SecurityConfig;
use exarch_core::SubCode;
use exarch_core::TarRefusalKind;
use exarch_core::ZipConsistencyPolicy;
use serde_json::Value;
use serde_json::json;
use tempfile::TempDir;

/// Longer than any file name or symlink target the host accepts.
const OVERLONG: usize = 302;
const ZEROS: usize = 1 << 18;
const FILE_LIMIT: u64 = 64 * 1024;
const UNIX_SYMLINK: u32 = 0x8000 | (0o120_777 << 16);

#[derive(Clone, Copy, Debug)]
enum Entry {
    Dir(&'static str),
    /// A directory that carries 256 KiB of zeros, which only
    /// `--zip-consistency ignore` admits.
    PayloadDir(&'static str),
    File(&'static str),
    /// 256 KiB of zeros: over the ratio limit when compressed, and over
    /// [`FILE_LIMIT`].
    Zeros(&'static str),
    LongName,
    Symlink(&'static str, &'static str),
    LongTarget(&'static str),
    Hardlink(&'static str, &'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hazard {
    Plain,
    Traversal,
    Banned,
    Absolute,
    Escape,
    EmptyTarget,
    LongTarget,
    LongName,
    Bomb,
    RepeatBomb,
    Replacement,
    HardlinkEscape,
    HardlinkMissing,
    BombDir,
    /// An entry below a link into a directory only the occupied destination
    /// holds.
    LinkIntoDestination,
}

impl Hazard {
    const ALL: [Self; 15] = [
        Self::Plain,
        Self::Traversal,
        Self::Banned,
        Self::Absolute,
        Self::Escape,
        Self::EmptyTarget,
        Self::LongTarget,
        Self::LongName,
        Self::Bomb,
        Self::RepeatBomb,
        Self::Replacement,
        Self::HardlinkEscape,
        Self::HardlinkMissing,
        Self::BombDir,
        Self::LinkIntoDestination,
    ];

    const fn entries(self) -> &'static [Entry] {
        match self {
            Self::Plain => &[Entry::File("a.txt")],
            Self::Traversal => &[Entry::File("../evil")],
            Self::Banned => &[Entry::File(".git/config")],
            Self::Absolute => &[Entry::File("/abs")],
            Self::Escape => &[Entry::Symlink("esc", "../../x")],
            Self::EmptyTarget => &[Entry::Symlink("nil", "")],
            Self::LongTarget => &[Entry::LongTarget("lng")],
            Self::LongName => &[Entry::LongName],
            Self::Bomb => &[Entry::Zeros("bomb.bin")],
            Self::RepeatBomb => &[Entry::Dir("x/"), Entry::Zeros("x")],
            Self::Replacement => &[
                Entry::File("d/x"),
                Entry::Symlink("d/x", "b"),
                Entry::Symlink("b", ".."),
            ],
            Self::HardlinkEscape => &[Entry::Hardlink("hl", "../outside")],
            Self::HardlinkMissing => &[Entry::Hardlink("hm", "missing")],
            Self::BombDir => &[Entry::PayloadDir("p/")],
            Self::LinkIntoDestination => &[Entry::Symlink("into", "kept"), Entry::File("into/f")],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Tar,
    Zip,
    SevenZip,
}

impl Format {
    const fn file_name(self) -> &'static str {
        match self {
            Self::Tar => "a.tar",
            Self::Zip => "a.zip",
            Self::SevenZip => "a.7z",
        }
    }

    fn can_hold(self, hazard: Hazard) -> bool {
        hazard.entries().iter().all(|entry| match entry {
            Entry::Hardlink(..) => self == Self::Tar,
            Entry::PayloadDir(_) => self == Self::Zip,
            _ => true,
        })
    }

    fn write(self, path: &Path, entries: &[Entry]) {
        let bytes = match self {
            Self::Tar => tar_bytes(entries),
            Self::Zip => zip_bytes(entries),
            Self::SevenZip => sevenz_bytes(entries),
        };
        std::fs::write(path, bytes).unwrap();
    }
}

fn tar_bytes(entries: &[Entry]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let overlong = "n".repeat(OVERLONG);
    for &entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        match entry {
            Entry::Dir(name) => {
                header.set_entry_type(tar::EntryType::Directory);
                append_raw_name(&mut builder, header, name, &[]);
            }
            Entry::File(name) => append_raw_name(&mut builder, header, name, b"data"),
            Entry::Zeros(name) => {
                append_raw_name(&mut builder, header, name, &vec![0; ZEROS]);
            }
            Entry::LongName => {
                header.set_size(4);
                builder
                    .append_data(&mut header, &overlong, &b"data"[..])
                    .unwrap();
            }
            // `append_link` refuses an empty target.
            Entry::Symlink(name, "") => {
                header.set_entry_type(tar::EntryType::Symlink);
                append_raw_name(&mut builder, header, name, &[]);
            }
            Entry::Symlink(name, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                builder.append_link(&mut header, name, target).unwrap();
            }
            Entry::LongTarget(name) => {
                header.set_entry_type(tar::EntryType::Symlink);
                builder.append_link(&mut header, name, &overlong).unwrap();
            }
            Entry::PayloadDir(_) => unreachable!("only ZIP holds one"),
            Entry::Hardlink(name, target) => {
                header.set_entry_type(tar::EntryType::Link);
                header.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
                append_raw_name(&mut builder, header, name, &[]);
            }
        }
    }
    builder.into_inner().unwrap()
}

/// Appends `name` as spelled: the builder refuses `..` and absolute names.
fn append_raw_name(
    builder: &mut tar::Builder<Vec<u8>>,
    mut header: tar::Header,
    name: &str,
    data: &[u8],
) {
    header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
    header.set_size(data.len() as u64);
    header.set_cksum();
    builder.append(&header, data).unwrap();
}

fn zip_bytes(entries: &[Entry]) -> Vec<u8> {
    let options = zip::write::SimpleFileOptions::default();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let overlong = "n".repeat(OVERLONG);
    let file = |writer: &mut zip::ZipWriter<_>, name: &str, data: &[u8]| {
        writer.start_file(name, options).unwrap();
        writer.write_all(data).unwrap();
    };
    let mut names = BTreeSet::new();
    let mut repeated = Vec::new();
    for &entry in entries {
        match entry {
            Entry::Dir(name) => writer.add_directory(name, options).unwrap(),
            Entry::File(name) => {
                names.insert(name);
                file(&mut writer, name, b"data");
            }
            Entry::Zeros(name) | Entry::PayloadDir(name) => {
                file(&mut writer, name, &vec![0; ZEROS]);
            }
            Entry::LongName => file(&mut writer, &overlong, b"data"),
            Entry::Symlink(name, target) => {
                if names.insert(name) {
                    writer.add_symlink(name, target, options).unwrap();
                } else {
                    // The writer refuses a repeated name: write a stand-in and
                    // patch it below.
                    let stand_in = format!("{}~", &name[..name.len() - 1]);
                    writer
                        .add_symlink(stand_in.as_str(), target, options)
                        .unwrap();
                    repeated.push((stand_in, name));
                }
            }
            Entry::LongTarget(name) => writer.add_symlink(name, &overlong, options).unwrap(),
            Entry::Hardlink(..) => unreachable!("ZIP has no hardlinks"),
        }
    }
    let mut bytes = writer.finish().unwrap().into_inner();
    for (stand_in, name) in repeated {
        for at in 0..=bytes.len() - name.len() {
            if bytes[at..].starts_with(stand_in.as_bytes()) {
                bytes[at..at + name.len()].copy_from_slice(name.as_bytes());
            }
        }
    }
    bytes
}

fn sevenz_bytes(entries: &[Entry]) -> Vec<u8> {
    let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    // The default level costs seconds per case in a debug build.
    writer.set_content_methods(vec![
        sevenz_rust2::encoder_options::Lzma2Options::from_level(0).into(),
    ]);
    let overlong = "n".repeat(OVERLONG);
    for &entry in entries {
        let (name, attributes, data) = match entry {
            Entry::Dir(name) => {
                let name = name.trim_end_matches('/');
                writer
                    .push_archive_entry::<Cursor<Vec<u8>>>(
                        sevenz_rust2::ArchiveEntry::new_directory(name),
                        None,
                    )
                    .unwrap();
                continue;
            }
            Entry::File(name) => (name, 0, b"data".to_vec()),
            Entry::Zeros(name) => (name, 0, vec![0; ZEROS]),
            Entry::LongName => (overlong.as_str(), 0, b"data".to_vec()),
            Entry::Symlink(name, target) => (name, UNIX_SYMLINK, target.as_bytes().to_vec()),
            Entry::LongTarget(name) => (name, UNIX_SYMLINK, overlong.clone().into_bytes()),
            Entry::PayloadDir(_) | Entry::Hardlink(..) => unreachable!("7z cannot hold one"),
        };
        let mut header = sevenz_rust2::ArchiveEntry::new_file(name);
        header.has_windows_attributes = attributes != 0;
        header.windows_attributes = attributes;
        writer
            .push_archive_entry(header, Some(Cursor::new(data)))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// The flags of a CLI run and the library config they stand for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    Strict,
    Links,
    Quota,
    TextOnly,
    /// Admits a ZIP directory that carries data.
    Lenient,
    LenientQuota,
}

impl Policy {
    fn flags(self) -> &'static [&'static str] {
        match self {
            Self::Strict => &[],
            Self::Links => &["--allow-symlinks", "--allow-hardlinks"],
            Self::Quota => &["--max-file-size", "65536", "--allow-symlinks"],
            Self::TextOnly => &["--allowed-extensions", "txt"],
            Self::Lenient => &["--zip-consistency", "ignore"],
            Self::LenientQuota => &["--zip-consistency", "ignore", "--max-file-size", "65536"],
        }
    }

    fn config(self) -> SecurityConfig {
        let config = SecurityConfig::default();
        match self {
            Self::Strict => config,
            Self::Links => config.with_allow_symlinks(true).with_allow_hardlinks(true),
            Self::Quota => config
                .with_max_file_size(exarch_core::non_zero!(FILE_LIMIT))
                .with_allow_symlinks(true),
            Self::TextOnly => config.with_allowed_extensions(
                ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap(),
            ),
            Self::Lenient => config.with_zip_consistency(ZipConsistencyPolicy::Ignore),
            Self::LenientQuota => config
                .with_zip_consistency(ZipConsistencyPolicy::Ignore)
                .with_max_file_size(exarch_core::non_zero!(FILE_LIMIT)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Destination {
    Missing,
    Empty,
    /// Holds a file at the path of [`Hazard::Plain`], and the directory of
    /// [`Hazard::LinkIntoDestination`].
    Occupied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Write {
    Safe,
    Force,
}

#[derive(Clone, Copy, Debug)]
struct Run {
    policy: Policy,
    destination: Destination,
    write: Write,
}

const fn run(policy: Policy, destination: Destination, write: Write) -> Run {
    Run {
        policy,
        destination,
        write,
    }
}

/// What a surface said: `None` when it extracted.
type Verdict = Option<Value>;

const FIELDS: [&str; 10] = [
    "kind",
    "sub_code",
    "relaxable_by",
    "setting",
    "tar_refusal",
    "io_kind",
    "conflicts",
    "by",
    "step",
    "message",
];

/// The error fields the CLI's `--json` object derives from a core error.
fn library_error(error: &ArchiveError) -> Value {
    let error = match error {
        ArchiveError::PartialExtraction(partial) => partial.cause(),
        other => other,
    };
    let ffi = error.ffi_kind();
    let (conflicts, by) = match error.occupancy() {
        Some(OccupancyDetail::Occupied { conflicts, by }) => {
            let conflicts: Vec<Value> = conflicts
                .iter()
                .map(|conflict| {
                    json!({
                        "path": conflict.path.to_string_lossy(),
                        "occupant": conflict.occupant.map(PathOccupant::as_str),
                        "role": conflict.role.as_str(),
                    })
                })
                .collect();
            (Some(conflicts), Some(by.as_str()))
        }
        Some(OccupancyDetail::ExistingSymlink { by }) => (None, Some(by.as_str())),
        _ => (None, None),
    };
    json!({
        "kind": format!("{:?}", ffi.code()),
        "sub_code": ffi.sub_code().map(SubCode::as_str),
        "relaxable_by": ffi.relaxable_by().map(PolicySetting::as_str),
        "setting": ffi.setting().map(ConfigSetting::as_str),
        "tar_refusal": ffi.tar_refusal().map(TarRefusalKind::as_str),
        "io_kind": match ffi {
            FfiKind::Io(kind) => Some(IoKind::from(kind).as_str()),
            _ => None,
        },
        "conflicts": conflicts,
        "by": by,
        "step": match error {
            ArchiveError::DestinationNotAccessible { step, .. } => Some(step.as_str()),
            _ => None,
        },
        "message": error.to_string(),
    })
}

/// The same fields of the CLI's error object. Its message adds context around
/// the core text, so it counts as equal when it contains that text. A conflict
/// refusal is restated in CLI words, so its `conflicts` identify it instead.
fn cli_error(error: &Value, library: &Verdict) -> Value {
    let mut fields: serde_json::Map<String, Value> = FIELDS
        .iter()
        .map(|&field| (field.to_owned(), error[field].clone()))
        .collect();
    let core_text = library
        .as_ref()
        .and_then(|library| library["message"].as_str());
    if let (Some(text), Some(message)) = (core_text, error["message"].as_str())
        && (message.contains(text) || !error["conflicts"].is_null())
    {
        fields.insert("message".to_owned(), text.into());
    }
    Value::Object(fields)
}

fn prepare(out: &Path, destination: Destination) {
    if out.exists() {
        std::fs::remove_dir_all(out).unwrap();
    }
    match destination {
        Destination::Missing => {}
        Destination::Empty => std::fs::create_dir(out).unwrap(),
        Destination::Occupied => {
            std::fs::create_dir_all(out.join("kept")).unwrap();
            std::fs::write(out.join("a.txt"), "old").unwrap();
        }
    }
}

/// Extracts `archive` with both surfaces into the same path, one after the
/// other.
fn verdicts(archive: &Path, out: &Path, run: Run) -> (Verdict, Verdict) {
    // ASSUMPTION: the comparison for #1594 is `extract_archive` under the CLI's
    // existing-files policy; its own `Skip` default would differ by design.
    let existing = match run.write {
        Write::Safe => ExistingFiles::Refuse,
        Write::Force => ExistingFiles::Overwrite,
    };
    prepare(out, run.destination);
    let library = ExtractRequest::new(&run.policy.config())
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(archive, out)
        .err()
        .map(|error| library_error(&error));

    prepare(out, run.destination);
    let mut command = cargo_bin_cmd!("exarch");
    command.args(["extract", "--json"]).args(run.policy.flags());
    if run.write == Write::Force {
        command.arg("--force");
    }
    let output = command.arg(archive).arg(out).output().unwrap();
    let document: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    let cli = (!output.status.success()).then(|| cli_error(&document["error"], &library));
    (library, cli)
}

fn field<'a>(verdict: &'a Verdict, name: &str) -> Option<&'a str> {
    verdict.as_ref()?[name].as_str()
}

/// Without `--force` the CLI refuses every path the destination already holds
/// before it looks at any entry (`specs/005-cli/spec.md` FR-130), so it may
/// report `a.txt` where the library stops at an earlier entry.
fn refused_up_front(run: Run, library: &Verdict, cli: &Verdict) -> bool {
    library.is_some()
        && run.destination == Destination::Occupied
        && run.write == Write::Safe
        && field(cli, "by") == Some("existing")
        && cli
            .as_ref()
            .is_some_and(|cli| cli["conflicts"][0]["path"] == "a.txt")
}

/// The fields in which the two verdicts differ.
fn describe(library: &Verdict, cli: &Verdict) -> String {
    match (library, cli) {
        (Some(library), Some(cli)) => FIELDS
            .iter()
            .filter(|&&field| library[field] != cli[field])
            .fold(String::new(), |mut text, &field| {
                let _ = write!(
                    text,
                    "\n  {field}: library {} / cli {}",
                    library[field], cli[field]
                );
                text
            }),
        _ => format!("\n  library {library:?}\n  cli {cli:?}"),
    }
}

fn entries_of(hazards: &[Hazard]) -> Vec<Entry> {
    hazards
        .iter()
        .flat_map(|hazard| hazard.entries().iter().copied())
        .collect()
}

/// Both orders of every two hazards `format` can hold.
fn ordered_pairs(format: Format) -> Vec<Vec<Hazard>> {
    let hazards: Vec<Hazard> = Hazard::ALL
        .into_iter()
        .filter(|&hazard| format.can_hold(hazard))
        .collect();
    hazards
        .iter()
        .flat_map(|&first| {
            hazards
                .iter()
                .filter(move |&&second| second != first)
                .map(move |&second| vec![first, second])
        })
        .collect()
}

/// Extracts every ordered pair of `format` under `run` with both surfaces.
fn assert_same_first_refusal(format: Format, run: Run) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(format.file_name());
    let out = dir.path().join("out");
    let mut differences = Vec::new();
    for hazards in ordered_pairs(format) {
        format.write(&archive, &entries_of(&hazards));
        let (library, cli) = verdicts(&archive, &out, run);
        if library == cli || refused_up_front(run, &library, &cli) {
            continue;
        }
        let described = describe(&library, &cli);
        differences.push(format!("{format:?} {hazards:?} {run:?}{described}"));
    }
    assert!(
        differences.is_empty(),
        "{} differences:\n{}",
        differences.len(),
        differences.join("\n")
    );
}

/// One test per run configuration, so that nextest runs them in parallel.
macro_rules! run_tests {
    ($format:ident; $($name:ident: $policy:ident $destination:ident $write:ident),+ $(,)?) => {$(
        #[test]
        fn $name() {
            assert_same_first_refusal(
                Format::$format,
                run(Policy::$policy, Destination::$destination, Write::$write),
            );
        }
    )+};
}

/// The configurations that mean something in every format.
macro_rules! shared_run_tests {
    ($format:ident) => {
        run_tests!($format;
            strict_into_missing: Strict Missing Safe,
            links_into_missing: Links Missing Safe,
            quota_into_missing: Quota Missing Safe,
            text_only_into_missing: TextOnly Missing Safe,
            links_into_empty: Links Empty Safe,
            links_into_occupied: Links Occupied Safe,
            links_forced_into_occupied: Links Occupied Force,
            quota_into_occupied: Quota Occupied Safe,
        );
    };
}

mod tar_extract_reports_what_the_library_reports {
    use super::*;

    shared_run_tests!(Tar);
}

mod zip_extract_reports_what_the_library_reports {
    use super::*;

    shared_run_tests!(Zip);
    // The consistency policy means nothing outside ZIP.
    run_tests!(Zip;
        lenient_into_missing: Lenient Missing Safe,
        lenient_quota_into_missing: LenientQuota Missing Safe,
    );
}

mod seven_zip_extract_reports_what_the_library_reports {
    use super::*;

    shared_run_tests!(SevenZip);
}

/// Where a ratio refusal meets a quota, the extension filter or a repeated
/// path, with the refusal each keeps on both surfaces (#1577).
#[test]
fn a_listing_ratio_refusal_does_not_change_the_first_refusal() {
    let cases: [(&[Hazard], Policy, Option<&str>); 4] = [
        (&[Hazard::Bomb], Policy::Quota, Some("QuotaExceeded")),
        (
            &[Hazard::Bomb, Hazard::Plain, Hazard::Traversal],
            Policy::TextOnly,
            Some("PathTraversal"),
        ),
        (&[Hazard::RepeatBomb], Policy::Strict, Some("ZipBomb")),
        (
            &[Hazard::BombDir, Hazard::Traversal],
            Policy::LenientQuota,
            Some("ZipBomb"),
        ),
    ];
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(Format::Zip.file_name());
    for (hazards, policy, kind) in cases {
        Format::Zip.write(&archive, &entries_of(hazards));

        let run = run(policy, Destination::Missing, Write::Safe);
        let (library, cli) = verdicts(&archive, &dir.path().join("out"), run);

        assert_eq!(library, cli, "{hazards:?} {policy:?}");
        let reported = library.as_ref().and_then(|error| error["kind"].as_str());
        assert_eq!(reported, kind, "{hazards:?} {policy:?}");
    }
}
