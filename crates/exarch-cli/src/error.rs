//! Error conversion utilities for CLI.
//!
//! Converts exarch-core's typed errors (thiserror) into user-friendly
//! contextual errors (anyhow) with actionable guidance.
//!
//! CLI-authored messages are structured ([`Part`]) rather than preformatted
//! strings: escaping is a property of the output medium, so the human
//! formatter escapes archive-derived parts for the terminal while `--json`
//! keeps them exact.

use crate::cli::RepeatedPathsArg;
use crate::cli::TarSparseArg;
use crate::cli::ZipConsistencyArg;
use crate::cli::default_banned_components_text;
use crate::cli::solid_ratio_text;
use crate::cli::value_name;
use crate::operation::ATOMIC_FORCE_REFUSED;
use crate::operation::Flag;
use crate::operation::Operation;
use crate::operation::join_words;
use crate::output::HostPath;
use crate::output::skip_breakdown_lines;
use crate::output::terminal::TerminalEntry;
use crate::output::terminal::TerminalPath;
use crate::output::terminal::TerminalText;
use exarch_core::ArchiveError;
use exarch_core::ArchiveType;
use exarch_core::CompressionRatio;
use exarch_core::ConfigProblem;
use exarch_core::ConfigSetting;
use exarch_core::EncryptionRefusal;
use exarch_core::ExtractionReport;
use exarch_core::Malformation;
use exarch_core::OccupiedBy;
use exarch_core::PartialWrites;
use exarch_core::PathOccupant;
use exarch_core::PolicySetting;
use exarch_core::QuotaKind;
use exarch_core::ReplaceFailure;
use exarch_core::Restore;
use exarch_core::TarAmbiguity;
use exarch_core::TarRefusalKind;
use exarch_core::TarTrailerRefusal;
use exarch_core::Violation;
use exarch_core::ZipBombDetails;
use exarch_core::ZipBombScope;
use exarch_core::path_text;
use std::borrow::Cow;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;

/// What a cancelled run says, in the error chain and in the forced-exit
/// document alike.
pub const CANCELLED_TEXT: &str = "Operation cancelled";

/// One piece of a CLI-authored message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Text written in the source: trusted, may span lines.
    Lit(&'static str),
    /// A path of the host (an archive, a destination, an output): escaped
    /// for the terminal, and in `--json` spelled as the [`HostPath`] fields
    /// are: the exact string when it is UTF-8.
    Path(PathBuf),
    /// The name of an archive entry: rendered injectively with `path_text`
    /// and escaped for the terminal.
    Entry(PathBuf),
    /// Single-line text, possibly derived from an archive: escaped for the
    /// terminal, exact in `--json`.
    Text(String),
}

impl Part {
    fn write_raw(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lit(text) => f.write_str(text),
            Self::Path(path) => write!(f, "{}", HostPath::from(path.as_path())),
            Self::Entry(path) => f.write_str(&path_text(path)),
            Self::Text(text) => f.write_str(text),
        }
    }

    fn write_terminal(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lit(text) => f.write_str(text),
            Self::Path(path) => write!(f, "{}", TerminalPath::new(path)),
            Self::Entry(path) => write!(f, "{}", TerminalEntry::new(path)),
            Self::Text(text) => write!(f, "{}", TerminalText::new(text)),
        }
    }
}

/// The parts of a message, rendered raw for logs and `--json` or escaped for
/// a terminal.
pub struct Rendered<'a> {
    parts: &'a [Part],
    medium: Medium,
}

#[derive(Clone, Copy)]
enum Medium {
    Raw,
    Terminal,
}

impl fmt::Display for Rendered<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.parts.iter().try_for_each(|part| match self.medium {
            Medium::Raw => part.write_raw(f),
            Medium::Terminal => part.write_terminal(f),
        })
    }
}

/// An error object whose text is a list of [`Part`]s.
pub trait CliMessage {
    /// The message, without its hint.
    fn parts(&self) -> Cow<'_, [Part]>;

    /// The advice that follows the message, if any.
    fn hint(&self) -> Option<Cow<'_, [Part]>>;
}

/// `link` as one of the CLI's own error objects.
fn as_cli_message<'a>(link: &'a (dyn std::error::Error + 'static)) -> Option<&'a dyn CliMessage> {
    link.downcast_ref::<CliContext>()
        .map(|c| c as &dyn CliMessage)
        .or_else(|| {
            link.downcast_ref::<PartialExtractionContext>()
                .map(|c| c as &dyn CliMessage)
        })
}

/// The advice after an `--include` that matched nothing: `list` already shows
/// the names, so only the other commands are sent to it.
fn unmatched_include_hint(op: Operation) -> String {
    let rule = format!(
        "Patterns match the entry path as the archive lists it, before {}",
        Flag::StripComponents.long()
    );
    match op {
        Operation::List => format!("{rule}; compare the pattern with the names listed above."),
        _ => format!("{rule}; run `exarch list` to see the names."),
    }
}

/// The structured message of `link` when it is one of the CLI's own error
/// objects.
pub fn cli_message<'a>(link: &'a (dyn std::error::Error + 'static)) -> Option<Cow<'a, [Part]>> {
    as_cli_message(link).map(CliMessage::parts)
}

/// The links of `error`'s chain that add text: the cause of a message that
/// restates it is left out.
pub fn visible_chain(error: &anyhow::Error) -> Vec<&(dyn std::error::Error + 'static)> {
    let mut links = Vec::new();
    let mut skip_cause = false;
    for link in error.chain() {
        if std::mem::take(&mut skip_cause) {
            continue;
        }
        skip_cause = link
            .downcast_ref::<CliContext>()
            .is_some_and(|context| context.restates_source);
        links.push(link);
    }
    links
}

/// The hints of every link of `error`'s chain, outermost first, each rendered
/// by `render`.
pub fn chain_hints(error: &anyhow::Error, render: fn(&[Part]) -> String) -> Vec<String> {
    error
        .chain()
        .filter_map(as_cli_message)
        .filter_map(CliMessage::hint)
        .map(|hint| render(&hint))
        .collect()
}

/// Renders `parts` with archive-derived parts escaped for a terminal.
pub fn terminal(parts: &[Part]) -> String {
    Rendered {
        parts,
        medium: Medium::Terminal,
    }
    .to_string()
}

/// Renders `parts` exactly, as `--json` and `Display` do.
pub fn raw(parts: &[Part]) -> String {
    Rendered {
        parts,
        medium: Medium::Raw,
    }
    .to_string()
}

/// Builder for one message: its parts and, apart from them, the advice that
/// follows it.
///
/// The hint is kept out of the parts so that an error chain renders as
/// `message: cause` with the hints printed last, never in the middle.
#[derive(Debug, Default)]
pub struct Message {
    parts: Vec<Part>,
    hint: Option<Vec<Part>>,
    restates_source: bool,
}

impl Message {
    /// Appends text written in the source, which may span lines.
    pub fn lit(mut self, text: &'static str) -> Self {
        self.parts.push(Part::Lit(text));
        self
    }

    /// Appends a host path (an archive, a destination), escaped for a terminal
    /// and exact in `--json`.
    pub fn path(mut self, path: &Path) -> Self {
        self.parts.push(Part::Path(path.to_path_buf()));
        self
    }

    /// Appends the name of an archive entry, rendered injectively.
    pub fn entry(mut self, path: &Path) -> Self {
        self.parts.push(Part::Entry(path.to_path_buf()));
        self
    }

    /// Appends single-line text that may derive from an archive, escaped for a
    /// terminal and exact in `--json`.
    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.parts.push(Part::Text(text.into()));
        self
    }

    /// Sets the advice that follows the message, when there is any to give.
    pub fn hint(mut self, hint: Option<String>) -> Self {
        self.hint = hint.map(|body| vec![Part::Text(body)]);
        self
    }

    /// Sets the advice to already built parts.
    pub fn hint_parts(mut self, parts: Vec<Part>) -> Self {
        self.hint = Some(parts);
        self
    }

    /// Sets the advice to text written in the source.
    pub fn hint_lit(mut self, hint: &'static str) -> Self {
        self.hint = Some(vec![Part::Lit(hint)]);
        self
    }

    /// Marks the message as already saying everything its cause says, so a
    /// rendered chain leaves the cause out.
    pub const fn restating_source(mut self) -> Self {
        self.restates_source = true;
        self
    }

    /// The message with no cause behind it.
    pub fn into_context(self) -> CliContext {
        CliContext {
            parts: self.parts,
            hint: self.hint,
            restates_source: self.restates_source,
            source: None,
        }
    }

    /// The message layered over `source`.
    fn wrapping(self, source: ArchiveError) -> CliContext {
        CliContext {
            source: Some(source),
            ..self.into_context()
        }
    }
}

/// Joins flag names as "A", "A or B" or "A, B, or C".
fn join_or(flags: &[&str]) -> String {
    join_words("or", flags)
}

/// The flags of `candidates` that `op` accepts, as typed.
fn accepted(op: Operation, candidates: &[Flag]) -> Vec<&'static str> {
    candidates
        .iter()
        .filter(|flag| op.accepts(**flag))
        .map(|flag| flag.long())
        .collect()
}

fn zip_bomb_hint(op: Operation, details: &ZipBombDetails) -> Option<String> {
    if details.ratio() == CompressionRatio::Unbounded {
        return Some(
            "The archive claims data from zero compressed bytes, so its size metadata is \
             inconsistent and no ratio limit admits it."
                .to_owned(),
        );
    }
    dedicated_zip_bomb_hint(op, details.scope())
}

/// The hint for each zip-bomb scope; `None` for a scope added to the
/// `#[non_exhaustive]` [`ZipBombScope`] after this match was written, which
/// `every_zip_bomb_scope_has_a_dedicated_hint` rejects.
fn dedicated_zip_bomb_hint(op: Operation, scope: ZipBombScope) -> Option<String> {
    let ratio = op
        .accepts(Flag::MaxCompressionRatio)
        .then(|| Flag::MaxCompressionRatio.long());
    match scope {
        ZipBombScope::SolidBlock => Some(format!(
            "Solid 7z blocks use a fixed {} limit that the CLI cannot change.",
            solid_ratio_text()
        )),
        ZipBombScope::SkippedEntries => ratio.map(|flag| {
            format!(
                "Skipped entries of a compressed TAR decoded more than {flag} x the compressed \
                 input read so far (all entries); raise the ratio if legitimate."
            )
        }),
        ZipBombScope::Entry => ratio.map(|flag| {
            format!("{flag} allows higher ratios for ZIP and non-solid 7z if legitimate.")
        }),
        _ => None,
    }
}

/// CLI-authored message layered over an optional [`ArchiveError`].
///
/// A distinct error type, not an anyhow `.context()` string, so the human
/// formatter can recognise it in the error chain and escape its parts for the
/// terminal. `Display` is the message rendered exactly, without its hint; the
/// wrapped error is exposed as the `source`, so `{:#}` renders
/// `message: error`.
#[derive(Debug)]
pub struct CliContext {
    parts: Vec<Part>,
    hint: Option<Vec<Part>>,
    restates_source: bool,
    source: Option<ArchiveError>,
}

impl CliMessage for CliContext {
    fn parts(&self) -> Cow<'_, [Part]> {
        Cow::Borrowed(&self.parts)
    }

    fn hint(&self) -> Option<Cow<'_, [Part]>> {
        self.hint.as_deref().map(Cow::Borrowed)
    }
}

impl fmt::Display for CliContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            Rendered {
                parts: &self.parts,
                medium: Medium::Raw,
            }
        )
    }
}

impl std::error::Error for CliContext {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// What a rolled-back extraction says about its staging directory and the
/// destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagingFate {
    /// The staging directory was removed and the destination was not touched.
    Removed,
    /// The staging directory could not be removed and remains at this path;
    /// the destination was not touched.
    Left(PathBuf),
    /// The run failed while swapping over the destination: the cause names
    /// what became of the destination and of the staging directory.
    Swap,
}

impl StagingFate {
    /// The staging fate a core partial extraction reports.
    fn of(partial: &exarch_core::Partial) -> Self {
        match (partial.cause(), partial.leftover()) {
            (ArchiveError::ReplaceFailed(_), _) => Self::Swap,
            (_, Some(leftover)) => Self::Left(leftover.path.clone()),
            (_, None) => Self::Removed,
        }
    }
}

/// Carrier for partial-extraction progress embedded in the anyhow error chain.
///
/// `ArchiveError::PartialExtraction` uses `#[error("{source}")]` with
/// `#[source]`, so placing it directly in an anyhow chain causes the inner
/// error text to appear twice in `{:#}` output (once via Display, once via the
/// source chain).  This type carries the report without re-emitting the inner
/// error text in its own Display, keeping the anyhow chain clean. The
/// converted inner error is its `source`.
#[derive(Debug)]
pub struct PartialExtractionContext {
    pub(crate) report: ExtractionReport,
    pub(crate) writes: PartialWrites,
    staging: StagingFate,
    inner: anyhow::Error,
    message: OnceLock<Message>,
}

impl PartialExtractionContext {
    /// A report of a run that stopped, with the converted cause behind it.
    pub fn new(
        report: ExtractionReport,
        writes: PartialWrites,
        staging: StagingFate,
        inner: anyhow::Error,
    ) -> Self {
        Self {
            report,
            writes,
            staging,
            inner,
            message: OnceLock::new(),
        }
    }

    /// The text for each [`PartialWrites`] state; `None` for a state added to
    /// the `#[non_exhaustive]` enum after this match was written, which
    /// `every_partial_writes_state_has_dedicated_text` rejects.
    fn dedicated_message(&self) -> Option<Message> {
        let r = &self.report;
        let message = match self.writes {
            PartialWrites::Kept => {
                let items = r.total_items();
                let mut message = Message::default()
                    .lit("WARNING: Extraction was stopped. ")
                    .text(format!(
                        "{items} items ({} files, {} directories, {} symlinks)",
                        r.files_extracted, r.directories_created, r.symlinks_created,
                    ))
                    .lit(" were written to disk before the error.");
                if r.files_skipped() > 0 {
                    message = message
                        .lit("\nFiles skipped: ")
                        .text(r.files_skipped().to_string());
                    for line in skip_breakdown_lines(&r.skipped) {
                        message = message.lit("\n").text(line);
                    }
                }
                if !r.warnings.is_empty() {
                    message = message.lit("\nWarnings:");
                    for warning in &r.warnings {
                        message = message.lit("\n  - ").text(warning.to_string());
                    }
                }
                message.hint_lit("Inspect or remove the output directory before re-running.")
            }
            // The counts and warnings describe the discarded run, not the
            // destination.
            PartialWrites::RolledBack => match &self.staging {
                StagingFate::Removed => Message::default().lit(
                    "WARNING: Extraction was stopped. The partial extraction was discarded; the \
                     destination was left unchanged.",
                ),
                StagingFate::Left(leftover) => Message::default()
                    .lit(
                        "WARNING: Extraction was stopped. Nothing was published and the \
                         destination was left unchanged, but the staging directory remains at ",
                    )
                    .path(leftover)
                    .lit(".")
                    .hint_lit("Remove the staging directory when you no longer need it."),
                StagingFate::Swap => Message::default().lit(
                    "WARNING: Extraction was stopped. The extracted content was discarded and \
                     was not published; the error below says what became of the destination.",
                ),
            },
            PartialWrites::Discarded => {
                Message::default().lit("WARNING: Extraction was stopped. Nothing was written.")
            }
            _ => return None,
        };
        Some(message)
    }

    /// The message, built on first use: rendering asks for it once per link
    /// of the chain and per medium.
    fn message(&self) -> &Message {
        self.message.get_or_init(|| {
            self.dedicated_message()
                .unwrap_or_else(|| Message::default().lit("WARNING: Extraction was stopped."))
        })
    }
}

impl CliMessage for PartialExtractionContext {
    fn parts(&self) -> Cow<'_, [Part]> {
        Cow::Borrowed(&self.message().parts)
    }

    fn hint(&self) -> Option<Cow<'_, [Part]>> {
        self.message().hint.as_deref().map(Cow::Borrowed)
    }
}

impl fmt::Display for PartialExtractionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&raw(&self.parts()))
    }
}

impl std::error::Error for PartialExtractionContext {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.inner.as_ref())
    }
}

/// Joins the rendered links of a chain: a cause follows its message after
/// `": "`, except after a partial-extraction report, which ends its own
/// sentence and is followed by the cause on a line of its own.
pub fn join_chain(
    links: &[&(dyn std::error::Error + 'static)],
    render: impl Fn(&(dyn std::error::Error + 'static)) -> String,
) -> String {
    let mut text = String::new();
    let mut previous: Option<&(dyn std::error::Error + 'static)> = None;
    for &link in links {
        if let Some(previous) = previous {
            text.push_str(if previous.is::<PartialExtractionContext>() {
                "\n"
            } else {
                ": "
            });
        }
        text.push_str(&render(link));
        previous = Some(link);
    }
    text
}

/// The visible links of `error`'s chain joined by [`join_chain`], exactly as
/// spelled.
pub fn chain_text(error: &anyhow::Error) -> String {
    join_chain(&visible_chain(error), ToString::to_string)
}

/// Which paths of a refused run `--force` does not replace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unreplaced {
    /// Every path of the error.
    All,
    /// Not known: the re-check that would tell failed for another reason.
    Unknown,
    /// Exactly these paths, which existed before the run.
    Only(exarch_core::OccupiedPaths),
}

/// What a destination conflict tells the user to do, which depends on the
/// write mode that met it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConflictAdvice {
    /// Existing files are refused: `--force` overwrites them.
    UseForce,
    /// `--force` does not replace some of the paths.
    ForceCannotReplace(Unreplaced),
    /// `--force` would be refused too, for this other reason.
    ForceRefused(String),
    /// The archive itself writes two entries where only one fits, such as a
    /// file or link where it also makes a directory; no flag changes that.
    ArchiveConflict,
}

impl Unreplaced {
    /// The hint for a refusal of `total` paths; `Only` names its own paths and
    /// agrees with their number.
    fn hint(&self, total: NonZeroUsize) -> Vec<Part> {
        let count = match self {
            Self::Only(paths) => paths.len(),
            Self::All | Self::Unknown => total,
        };
        let single = count == NonZeroUsize::MIN;
        let mut parts = vec![Part::Lit(Flag::Force.long())];
        match self {
            Self::All => parts.push(Part::Lit(if single {
                " does not replace this path"
            } else {
                " does not replace these paths"
            })),
            Self::Unknown => parts.push(Part::Lit(if single {
                " may not replace this path"
            } else {
                " may not replace every listed path"
            })),
            Self::Only(paths) => {
                parts.push(Part::Lit(" does not replace "));
                for (index, conflict) in paths.iter().take(MAX_LISTED_CONFLICTS).enumerate() {
                    if index > 0 {
                        parts.push(Part::Lit(", "));
                    }
                    parts.push(Part::Entry(conflict.path.clone()));
                }
                let remaining = count.get().saturating_sub(MAX_LISTED_CONFLICTS);
                if remaining > 0 {
                    parts.push(Part::Text(format!(" and {remaining} more")));
                }
            }
        }
        parts.push(Part::Lit(if single {
            "; remove it or choose another destination."
        } else {
            "; remove them or choose another destination."
        }));
        parts
    }
}

impl ConflictAdvice {
    /// `--force` never replaces a parent, so a refusal that blocks on one is
    /// not advised `--force`: with `--force` already on, every refused path
    /// is named; without it, only the parents, as the landings may yield.
    fn naming_blocking_parents(&self, conflicts: &exarch_core::OccupiedPaths) -> Self {
        let parents = exarch_core::OccupiedPaths::from_vec(
            conflicts
                .iter()
                .filter(|conflict| conflict.role == exarch_core::ConflictRole::Parent)
                .cloned()
                .collect(),
        );
        match (self, parents) {
            (Self::UseForce, Some(parents)) => Self::ForceCannotReplace(Unreplaced::Only(parents)),
            (Self::ForceCannotReplace(Unreplaced::All), Some(_)) => {
                Self::ForceCannotReplace(Unreplaced::Only(conflicts.clone()))
            }
            _ => self.clone(),
        }
    }

    fn hint(&self, total: NonZeroUsize) -> Vec<Part> {
        match self {
            Self::UseForce => vec![Part::Text(format!(
                "Use {} to overwrite.",
                Flag::Force.long()
            ))],
            Self::ForceCannotReplace(unreplaced) => unreplaced.hint(total),
            Self::ForceRefused(refusal) => vec![Part::Text(format!(
                "{} would be refused too: {refusal}.",
                Flag::Force.long()
            ))],
            Self::ArchiveConflict => vec![Part::Lit(
                "The archive writes more than one entry at a path where only one fits, such as \
                 a file or link where it also makes a directory; no flag allows that.",
            )],
        }
    }
}

/// Maximum number of conflicting destination paths listed individually in a
/// conflict message before the remainder is collapsed into a single
/// "... and N more" line.
const MAX_LISTED_CONFLICTS: usize = 10;

/// The occupant kind every conflict shares, or `None` when they differ or one
/// is unknown.
fn common_occupant(conflicts: &exarch_core::OccupiedPaths) -> Option<PathOccupant> {
    let first = conflicts.iter().next()?.occupant?;
    conflicts
        .iter()
        .all(|conflict| conflict.occupant == Some(first))
        .then_some(first)
}

/// What the conflicts are called in the header: their shared kind, or `path`.
const fn occupant_noun(common: Option<PathOccupant>, single: bool) -> &'static str {
    match (common, single) {
        (Some(PathOccupant::File), true) => "file",
        (Some(PathOccupant::File), false) => "files",
        (Some(PathOccupant::Directory), true) => "directory",
        (Some(PathOccupant::Directory), false) => "directories",
        (Some(PathOccupant::Symlink), true) => "symlink",
        (Some(PathOccupant::Symlink), false) => "symlinks",
        (_, true) => "path",
        (_, false) => "paths",
    }
}

/// The message for a destination that holds paths the archive would write.
///
/// Caps the individually listed paths at [`MAX_LISTED_CONFLICTS`] so an
/// archive with many same-named pre-existing files (up to `max_file_count`)
/// cannot flood stderr with one line per conflict. `conflicts` arrives in the
/// order core sorts it, so "first N shown" is the head of `error.conflicts`.
///
/// The header names the occupant kind the conflicts share (`path` when they
/// differ), and a conflict with an entry the run itself made is worded as a
/// conflict between archive entries, since nothing existed before the run.
/// A list of mixed kinds, and every archive conflict, marks each path with
/// its kind.
///
/// The advice that depends on the write mode is the message's hint, never part
/// of its text.
fn occupied_message(
    destination: Option<&Path>,
    conflicts: &exarch_core::OccupiedPaths,
    by: OccupiedBy,
    advice: &ConflictAdvice,
) -> Message {
    let count = conflicts.len();
    let single = count == NonZeroUsize::MIN;
    let remaining = count.get().saturating_sub(MAX_LISTED_CONFLICTS);
    let shown = if remaining == 0 {
        String::new()
    } else {
        format!("; first {MAX_LISTED_CONFLICTS} shown")
    };
    let common = common_occupant(conflicts);
    let from_archive = by == OccupiedBy::Archive;
    let header = if from_archive {
        let (noun, verb) = if single {
            ("entry", "conflicts")
        } else {
            ("entries", "conflict")
        };
        format!("{count} {noun} of the archive {verb} with an earlier entry{shown}:")
    } else {
        let noun = occupant_noun(common, single);
        let verb = if single { "exists" } else { "exist" };
        format!("{count} destination {noun} already {verb}{shown}:")
    };
    let mut message = Message::default().restating_source().text(header);
    // The destination keeps its native spelling; the entry part is rendered
    // the way the archive names it.
    let destination = destination
        .filter(|_| !from_archive)
        .map(|destination| destination.join(""));
    let marked = from_archive || common.is_none();
    for conflict in conflicts.iter().take(MAX_LISTED_CONFLICTS) {
        message = message.lit("\n  ");
        if let Some(destination) = &destination {
            message = message.path(destination);
        }
        message = message.entry(&conflict.path);
        if let Some(occupant) = conflict.occupant.filter(|_| marked) {
            message = message.text(format!(" ({occupant})"));
        }
    }
    if remaining > 0 {
        message = message
            .lit("\n  ... and ")
            .text(remaining.to_string())
            .lit(" more");
    }
    let advice = if from_archive {
        ConflictAdvice::ArchiveConflict
    } else {
        advice.naming_blocking_parents(conflicts)
    };
    message.hint_parts(advice.hint(count))
}

/// `text` with its first letter in upper case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map_or_default(|first| first.to_uppercase().chain(chars).collect())
}

/// The message for a replace of the destination that failed part-way; the
/// core error text names the paths, the hint says what to do about them.
fn replace_failed_context(message: Message, failure: &ReplaceFailure) -> Message {
    let message = message
        .restating_source()
        .text(capitalized(&failure.to_string()));
    match (&failure.restore, &failure.leftover) {
        (Restore::Failed { .. }, _) => message.hint_lit(
            "The original destination was moved aside and could not be put back; its content is \
             at the backup path named above.",
        ),
        (_, Some(_)) => message.hint_lit(
            "The original destination is intact. Remove the staging directory named above when \
             you no longer need it.",
        ),
        (_, None) => message,
    }
}

/// The advice for a refused configuration, by what was wrong with it.
fn configuration_hint(setting: ConfigSetting, problem: &ConfigProblem) -> Option<String> {
    match (setting, problem) {
        (ConfigSetting::EntrySelection, ConfigProblem::NotSupported) => {
            let force = Flag::Force.long();
            Some(format!(
                "{} {force} replaces the whole destination, so it cannot be combined with {}; \
                 drop {force} or those flags.",
                Flag::Atomic.long(),
                join_or(&ATOMIC_FORCE_REFUSED.map(Flag::long)),
            ))
        }
        (_, problem) => problem_hint(problem).map(str::to_owned),
    }
}

/// The advice for a refused value, by what was wrong with it.
///
/// Every [`ConfigProblem`] known today is named; a variant added to the
/// `#[non_exhaustive]` enum later gets no advice rather than a misleading
/// generic line, which `every_known_config_problem_has_advice` makes visible
/// once its fixture is added there.
fn problem_hint(problem: &ConfigProblem) -> Option<&'static str> {
    let hint = match problem {
        ConfigProblem::EntryNameCollision { .. } => {
            "Rename or exclude one of the colliding sources, or strip a different prefix."
        }
        ConfigProblem::NotADirectory | ConfigProblem::IsSymlink => {
            "Choose a destination that is a real directory, or one that does not exist yet."
        }
        ConfigProblem::ReplacesProtectedPath { .. } => "Choose a different destination directory.",
        ConfigProblem::RequiresExtraStructure { .. } => {
            "Give the output a .zip name, or build the package with the tool made for its format."
        }
        ConfigProblem::Zero
        | ConfigProblem::Negative
        | ConfigProblem::NotFinite
        | ConfigProblem::NotWholeNumber
        | ConfigProblem::TooLarge { .. }
        | ConfigProblem::NotSet
        | ConfigProblem::NoneProvided
        | ConfigProblem::NoParent
        | ConfigProblem::NotSupported
        | ConfigProblem::CannotTargetSink
        | ConfigProblem::RemovesWholeName { .. }
        | ConfigProblem::NotAtStart
        | ConfigProblem::Empty
        | ConfigProblem::BlankOrControl
        | ConfigProblem::PaddedWithBlank
        | ConfigProblem::OnlyIgnoredCharacters
        | ConfigProblem::ContainsSeparator
        | ConfigProblem::InnerDot
        | ConfigProblem::DotEntry
        | ConfigProblem::NotOneOf { .. }
        | ConfigProblem::NotCreatable { .. }
        | ConfigProblem::TooLong { .. }
        | ConfigProblem::ContainsNul
        | ConfigProblem::PatternRefused { .. } => {
            "Check the flags you passed and their allowed value ranges."
        }
        _ => return None,
    };
    Some(hint)
}

/// The hint of a refusal that no policy flag relaxes.
const UNRELAXABLE_HINT: &str =
    "This archive was rejected by a security check that cannot be relaxed via any policy flag.";

/// The hint for a `SecurityViolation` that `relaxable_by` names.
///
/// With no `SecurityConfig` value to relax it, or no flag of `op` for one,
/// the hint says so instead of naming a flag that does not exist.
fn relaxation_hint(op: Operation, relaxable_by: Option<PolicySetting>) -> String {
    let trusted = |flag: Flag| {
        op.accepts(flag).then(|| {
            format!(
                "If this archive is from a trusted source, pass {}.",
                flag.long()
            )
        })
    };
    let hint = match relaxable_by {
        None => {
            return UNRELAXABLE_HINT.to_owned();
        }
        Some(PolicySetting::Symlinks) => trusted(Flag::AllowSymlinks),
        Some(PolicySetting::Hardlinks) => trusted(Flag::AllowHardlinks),
        Some(PolicySetting::SolidArchives) => trusted(Flag::AllowSolidArchives),
        Some(PolicySetting::BannedComponents) => op.accepts(Flag::BannedComponent).then(|| {
            format!(
                "{} replaces the whole default list. To keep the other bans, re-pass the \
                 entries you still want banned (defaults: {}), leaving out only the component \
                 that refused this entry.",
                Flag::BannedComponent.long(),
                default_banned_components_text()
            )
        }),
        Some(PolicySetting::MaxPathDepth) => op.accepts(Flag::MaxPathDepth).then(|| {
            format!(
                "If this archive is from a trusted source, pass a larger {}.",
                Flag::MaxPathDepth.long()
            )
        }),
        Some(PolicySetting::WindowsReservedNames) => {
            return "No CLI flag relaxes this. Rust API only: \
                    SecurityConfig::with_allow_windows_reserved_names."
                .to_owned();
        }
        Some(PolicySetting::MaxTarMetadataBytes) => {
            return "No CLI flag relaxes this. Rust API only: \
                    SecurityConfig::with_max_tar_metadata_bytes."
                .to_owned();
        }
        Some(PolicySetting::RepeatedPaths) => op.accepts(Flag::RepeatedPaths).then(|| {
            format!(
                "Pass {} {} to keep the first copy of a repeated path, only for archives from a \
                 trusted producer.",
                Flag::RepeatedPaths.long(),
                value_name(&RepeatedPathsArg::KeepFirst)
            )
        }),
        Some(_) => {
            return "Relax the SecurityConfig setting that refused this entry.".to_owned();
        }
    };
    hint.unwrap_or_else(|| {
        format!(
            "`{}` has no flag that relaxes this check; run `extract` with the matching flag.",
            op.name()
        )
    })
}

/// The archive formats the detector accepts, as canonical extensions.
fn supported_formats() -> String {
    ArchiveType::ALL
        .iter()
        .map(|t| t.extension())
        .collect::<Vec<_>>()
        .join(", ")
}

fn quota_exceeded_context(op: Operation, kind: QuotaKind, archive: &Path) -> Message {
    dedicated_quota_context(op, kind, archive).unwrap_or_else(|| {
        Message::default()
            .lit("Extraction limit exceeded for '")
            .path(archive)
            .lit("'")
            .hint_lit("No CLI flag is known to relax it.")
    })
}

/// Which 7z header bound a [`raise_hint`] sentence is about.
#[derive(Clone, Copy)]
enum HeaderBound {
    /// The byte budget derived from the permitted file count.
    Budget,
    /// The entry count allowed by the permitted file count.
    Limit,
}

impl HeaderBound {
    const fn noun(self) -> &'static str {
        match self {
            Self::Budget => "budget",
            Self::Limit => "limit",
        }
    }
}

/// The sentence that names the flag raising a 7z header `bound`, or nothing
/// when `op` has no such flag.
fn raise_hint(op: Operation, bound: HeaderBound) -> String {
    if op.accepts(Flag::MaxFiles) {
        format!(
            " {} raises that {}, and with it the memory a header's entry table may need.",
            Flag::MaxFiles.long(),
            bound.noun()
        )
    } else {
        String::new()
    }
}

/// The context for each quota dimension: a one-line message naming the
/// archive, and the advice as the hint; `None` only for a dimension added to
/// the `#[non_exhaustive]` [`QuotaKind`] after this match was written, which
/// `test_every_quota_kind_has_a_dedicated_context` rejects.
fn dedicated_quota_context(op: Operation, kind: QuotaKind, archive: &Path) -> Option<Message> {
    let message = Message::default();
    let context = match kind {
        QuotaKind::FileCount | QuotaKind::TotalSize | QuotaKind::FileSize => {
            let flags = accepted(op, &[Flag::MaxFiles, Flag::MaxTotalSize, Flag::MaxFileSize]);
            message
                .lit("Extraction limit exceeded for '")
                .path(archive)
                .lit("'")
                .hint(
                    (!flags.is_empty())
                        .then(|| format!("Use {} to increase limits.", join_or(&flags))),
                )
        }
        QuotaKind::DecoderMemory => message
            .lit("Decoder memory limit exceeded for '")
            .path(archive)
            .lit("'")
            .hint_lit(
                "The archive declares a decompression dictionary or window larger than the \
                 allowed limit. No CLI flag relaxes this. Rust API only: \
                 SecurityConfig::with_max_decoder_memory.",
            ),
        QuotaKind::CompressedMembers => message
            .lit("Compressed member limit exceeded for '")
            .path(archive)
            .lit("'")
            .hint_lit(
                "The stream holds more gzip or bzip2 members than its output allows. No CLI \
                 flag relaxes this. Rust API only: \
                 SecurityConfig::with_compressed_member_allowance.",
            ),
        QuotaKind::IntegerOverflow => message
            .lit("Quota accounting overflowed for '")
            .path(archive)
            .lit("'")
            .hint_lit(
                "The archive declares sizes or counts too large to track. No CLI flag relaxes \
                 this.",
            ),
        QuotaKind::TreeNodes => message
            .lit("Destination name budget exceeded for '")
            .path(archive)
            .lit("'")
            .hint_lit(
                "The archive spells more distinct names than the in-memory destination model \
                 admits. No CLI flag relaxes this. Rust API only: \
                 SecurityConfig::with_max_file_count and SecurityConfig::with_max_path_depth.",
            ),
        QuotaKind::SinkCapacity => message
            .lit("In-memory sink capacity exceeded for '")
            .path(archive)
            .lit("'")
            .hint_lit("No CLI flag relaxes this. Rust API only: the sink's capacity limit."),
        QuotaKind::HeaderSize => {
            let raise = raise_hint(op, HeaderBound::Budget);
            message
                .lit("Archive header too large for '")
                .path(archive)
                .lit("'")
                .hint(Some(format!(
                    "The header of this 7z archive is larger than the budget derived from the \
                     permitted file count.{raise}"
                )))
        }
        QuotaKind::HeaderEntryCount => {
            let raise = raise_hint(op, HeaderBound::Limit);
            message
                .lit("Archive header entry count too large for '")
                .path(archive)
                .lit("'")
                .hint(Some(format!(
                    "The header of this 7z archive declares more entries than the permitted file \
                     count plus a small allowance; directories and links count too.{raise}"
                )))
        }
        QuotaKind::SolidBlockMemory => message
            .lit("Solid block size limit exceeded for '")
            .path(archive)
            .lit("'")
            .hint_lit(
                "A solid 7z block declares more decoded data than the limit admits. No CLI flag \
                 relaxes this. Rust API only: SecurityConfig::with_solid_limits.",
            ),
        _ => return None,
    };
    Some(context)
}

/// Converts an `ArchiveError` met while running `op` to a user-friendly anyhow
/// error with context.
///
/// The original `ArchiveError` is preserved as the source of a [`CliContext`]
/// so that callers can downcast via the anyhow chain (used by JSON error
/// output). Hints name only flags `op` accepts.
///
/// A `PartialExtraction` keeps the `writes` outcome core recorded.
pub fn convert_error(op: Operation, err: ArchiveError, archive: &Path) -> anyhow::Error {
    convert_error_with_advice(op, err, archive, &ConflictAdvice::UseForce)
}

/// [`convert_error`] with the advice a destination conflict gets, for a
/// caller that knows which write mode produced it.
pub fn convert_error_with_advice(
    op: Operation,
    err: ArchiveError,
    archive: &Path,
    advice: &ConflictAdvice,
) -> anyhow::Error {
    // `PartialExtraction` is `#[error("{source}")]` with `#[source]`, so
    // placing it in an anyhow chain directly would cause the inner error text
    // to appear twice in `{:#}` output. Converting the inner `source` first
    // gives it its own fully-formed, category-specific context (HINT
    // included); `PartialExtractionContext` is then layered on top as an
    // additional context frame, which never re-displays the inner error text.
    //
    // This keeps issue #204's "inner error text appears exactly once in
    // `{:#}`" guarantee: no CLI-authored context below interpolates data the
    // wrapped error's own Display already carries.
    let err = match err {
        ArchiveError::PartialExtraction(partial) => {
            let staging = StagingFate::of(&partial);
            let (cause, report, writes) = partial.into_parts();
            return anyhow::Error::new(PartialExtractionContext::new(
                report,
                writes,
                staging,
                convert_error_with_advice(op, cause, archive, advice),
            ));
        }
        other => other,
    };

    let context = context_message(op, &err, archive, advice);
    anyhow::Error::new(context.wrapping(err))
}

fn zip_inconsistency_message(op: Operation, message: Message, archive: &Path) -> Message {
    let relax = op.accepts(Flag::ZipConsistency).then(|| {
        format!(
            " Use {} {} only for archives from a trusted producer.",
            Flag::ZipConsistency.long(),
            value_name(&ZipConsistencyArg::Ignore)
        )
    });
    message
        .lit("Security violation: ZIP archive '")
        .path(archive)
        .lit("' is read differently by different tools")
        .hint(Some(format!(
            "The archive may be crafted to show different content to different \
             extractors.{}",
            relax.unwrap_or_default()
        )))
}

fn tar_ambiguity_context(
    op: Operation,
    ambiguity: &TarAmbiguity,
    message: Message,
    archive: &Path,
) -> Message {
    message
        .lit("Invalid archive '")
        .path(archive)
        .lit("'")
        .hint(Some(tar_ambiguity_hint(op, ambiguity)))
}

/// Advice for a refused TAR header. The archive is called well formed only
/// where it is, and unlike ZIP no switch relaxes the refusal.
fn tar_ambiguity_hint(op: Operation, ambiguity: &TarAmbiguity) -> String {
    let (what, advice) = match ambiguity.refusal_kind() {
        TarRefusalKind::MetadataLimit => {
            return format!(
                "A global PAX header is larger than the TAR metadata limit; the archive is not \
                 necessarily damaged. {}",
                relaxation_hint(op, Some(PolicySetting::MaxTarMetadataBytes))
            );
        }
        TarRefusalKind::SparseOptIn => {
            let opt_in = op.accepts(Flag::TarSparse).then(|| {
                format!(
                    " Use {} {} to read it as a regular file of its real size (holes read as \
                     zeros and count against the size limits); a map that tools \
                     read differently stays refused.",
                    Flag::TarSparse.long(),
                    value_name(&TarSparseArg::Expand)
                )
            });
            return format!(
                "The archive is well formed but holds a GNU sparse entry, which is refused \
                 by default.{} Otherwise extract it with another tool you trust, or ask the \
                 producer to re-create it.",
                opt_in.unwrap_or_default()
            );
        }
        TarRefusalKind::Unsupported => (
            "The archive is well formed but uses a TAR construct that is not supported \
             (GNU sparse data); other tools may extract it.",
            "extract it with another tool you trust, or ask the producer to re-create it.",
        ),
        // Another reader may be the one that sees a hidden member, so it is not
        // advised.
        TarRefusalKind::Ambiguous => (
            "The archive is well formed but ambiguous: tools disagree about how to read it, \
             so exarch refuses it deliberately.",
            "ask the producer to re-create it.",
        ),
        // `Malformed`, and any kind added to the `#[non_exhaustive]` core enum
        // until it is given an arm here (the drift test below catches that).
        _ => {
            return "The archive may be corrupted or malformed: a TAR header is not valid. No \
                    option relaxes this refusal; re-download it or ask the producer to \
                    re-create it."
                .to_owned();
        }
    };
    let relax = if op.accepts(Flag::ZipConsistency) {
        format!(
            "Unlike ZIP with {} {}, no option relaxes this refusal",
            Flag::ZipConsistency.long(),
            value_name(&ZipConsistencyArg::Ignore)
        )
    } else {
        "No option relaxes this refusal".to_owned()
    };
    format!("{what} {relax}; {advice}")
}

/// The message for `err`; the generic one for a variant added to
/// `ArchiveError` after [`dedicated_context`] was written.
fn context_message(
    op: Operation,
    err: &ArchiveError,
    archive: &Path,
    advice: &ConflictAdvice,
) -> Message {
    dedicated_context(op, err, archive, advice).unwrap_or_else(|| {
        Message::default()
            .lit("Error while processing '")
            .path(archive)
            .lit("'")
    })
}

fn source_not_found_context(op: Operation, path: &Path, message: Message) -> Message {
    let message = message
        .restating_source()
        .lit("Source path not found: ")
        .path(path);
    message.hint_lit(match op {
        Operation::Create => "Verify the source path exists and is readable.",
        Operation::Extract | Operation::List | Operation::Verify => {
            "Verify the archive path exists and is readable."
        }
    })
}

fn source_not_accessible_context(
    op: Operation,
    path: &Path,
    error: &io::Error,
    message: Message,
) -> Message {
    let message = message
        .restating_source()
        .lit("Source path is not accessible: ")
        .path(path)
        .text(format!(": {error}"));
    if error.kind() != io::ErrorKind::PermissionDenied {
        return message;
    }
    message.hint_lit(match op {
        Operation::Create => "Check file permissions on the source.",
        Operation::Extract | Operation::List | Operation::Verify => {
            "Check file permissions on the archive."
        }
    })
}

/// The advice of a refusal that has some of its own; `None` for every other
/// kind, which gets the generic relaxation hint.
fn refusal_hint(kind: &Violation) -> Option<String> {
    match kind {
        Violation::HardlinkTargetNotExtracted { .. } => Some(format!(
            "Select the link's target as well ({}), strip fewer components, or leave the link \
             out ({}); no flag relaxes this check.",
            Flag::Include.long(),
            Flag::Exclude.long(),
        )),
        Violation::HardlinkTargetExtensionSkipped { .. } => Some(format!(
            "Add the target's extension to {}, or leave the link out ({}); no flag relaxes this \
             check.",
            Flag::AllowedExtensions.long(),
            Flag::Exclude.long(),
        )),
        Violation::LinkUnderFlatten { .. } => Some(format!(
            "Leave links out with {}, or extract without {}.",
            Flag::Exclude.long(),
            Flag::Flatten.long(),
        )),
        Violation::ReplacesSymlink {
            by: OccupiedBy::Archive,
            ..
        } => Some(
            "The archive itself creates a symlink at that path and a later entry would replace \
             it; a symlink is never replaced in place, so the archive cannot be extracted as it \
             is."
            .to_owned(),
        ),
        Violation::ReplacesSymlink { .. } => Some(
            "An existing symlink at that path is never replaced in place; remove it or choose \
             another destination."
                .to_owned(),
        ),
        Violation::Encrypted { reason, .. } => Some(encryption_hint(*reason)),
        Violation::DestinationChanged => Some(
            "Another process modified the destination during the replace, so nothing was \
             replaced. Re-run once the destination is no longer in use."
                .to_owned(),
        ),
        _ => None,
    }
}

/// The hint of an encryption refusal. Only the refusals no input of the user
/// can lift (weak encryption, the key-derivation budget) state that no policy
/// flag relaxes them; a missing or wrong password is fixed by the password.
fn encryption_hint(reason: EncryptionRefusal) -> String {
    let policy_note = matches!(
        reason,
        EncryptionRefusal::WeakEncryptionRefused | EncryptionRefusal::KdfCostExceeded
    );
    let advice = match reason {
        EncryptionRefusal::PasswordRequired => format!(
            "Supply the password with {} <PATH>, {} <FD> (Unix) or {}.",
            Flag::PasswordFile.long(),
            Flag::PasswordFd.long(),
            Flag::PasswordPrompt.long(),
        ),
        EncryptionRefusal::WrongPassword | EncryptionRefusal::WrongPasswordOrCorrupt => {
            "Check the password and try again; the archive may also be damaged.".to_owned()
        }
        EncryptionRefusal::UnusablePassword => {
            "7z passwords are UTF-8 text; supply the password as UTF-8 text.".to_owned()
        }
        EncryptionRefusal::AuthenticationFailed => {
            "The encrypted data was altered or damaged; do not trust the archive.".to_owned()
        }
        EncryptionRefusal::WeakEncryptionRefused => {
            "The archive uses an encryption exarch refuses as too weak (ZipCrypto or raw-key \
             7z); re-create it with AES-256."
                .to_owned()
        }
        EncryptionRefusal::KdfCostExceeded => {
            "No CLI flag raises the key-derivation budget. Rust and binding API only: \
             SecurityConfig::with_max_kdf_work."
                .to_owned()
        }
        _ => String::new(),
    };
    if policy_note {
        format!("{UNRELAXABLE_HINT} {advice}").trim_end().to_owned()
    } else {
        advice
    }
}

fn security_violation(message: Message, archive: &Path, hint: String) -> Message {
    message
        .lit("Security violation while processing '")
        .path(archive)
        .lit("'")
        .hint(Some(hint))
}

/// Whether `archive` is named like a volume of a split 7z (`name.7z.001`).
fn is_split_7z_volume(archive: &Path) -> bool {
    let numbered = archive.extension().is_some_and(|extension| {
        !extension.is_empty() && extension.as_encoded_bytes().iter().all(u8::is_ascii_digit)
    });
    numbered
        && archive
            .file_stem()
            .and_then(|stem| Path::new(stem).extension())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("7z"))
}

/// What follows the split-volume advice on Windows, where `cat` is a text
/// cmdlet of PowerShell that does not keep the bytes of the volumes.
const WINDOWS_JOIN_ADVICE: &str = if cfg!(windows) {
    " On Windows do not use that cat command, which corrupts the file in PowerShell: run cmd /c \
     copy /b name.7z.001+name.7z.002 name.7z instead, listing every volume in order."
} else {
    ""
};

/// The advice for a malformed archive.
fn invalid_archive_hint(err: &ArchiveError, archive: &Path) -> Vec<Part> {
    match err {
        ArchiveError::InvalidArchive(Malformation::SevenZHeaderBeyondEnd { .. })
            if is_split_7z_volume(archive) =>
        {
            vec![
                Part::Lit(
                    "This looks like the first volume of a split archive. Join the volumes in \
                     order into one file (for example: cat name.7z.* > name.7z) and use that file.",
                ),
                Part::Lit(WINDOWS_JOIN_ADVICE),
            ]
        }
        _ => vec![Part::Lit("The archive may be corrupted or malformed.")],
    }
}

/// The message of each known `ArchiveError` variant; `None` for a variant
/// added after this match was written, which
/// `every_archive_error_has_a_dedicated_context` rejects.
fn dedicated_context(
    op: Operation,
    err: &ArchiveError,
    archive: &Path,
    advice: &ConflictAdvice,
) -> Option<Message> {
    let message = Message::default();
    Some(match err {
        ArchiveError::PathTraversal { .. } => message
            .lit("Security violation: Archive '")
            .path(archive)
            .lit("' attempted path traversal")
            .hint_lit("This archive may be malicious. Do not extract from untrusted sources."),
        ArchiveError::ZipBomb(details) => message
            .lit("Security violation: Archive '")
            .path(archive)
            .lit("' appears to be a zip bomb")
            .hint(zip_bomb_hint(op, details)),
        ArchiveError::ZipInconsistency(_) => zip_inconsistency_message(op, message, archive),
        ArchiveError::QuotaExceeded { resource } => {
            quota_exceeded_context(op, resource.kind(), archive)
        }
        ArchiveError::SymlinkEscape { .. } | ArchiveError::HardlinkEscape { .. } => message
            .lit("Security violation: Archive '")
            .path(archive)
            .lit("' or its destination has a link that escapes the destination")
            .hint_lit(
                "a link resolves outside the destination (an archive link or an existing \
                 destination symlink); no flag relaxes this check.",
            ),
        ArchiveError::Io(_) => message.lit("Failed to process '").path(archive).lit("'"),
        ArchiveError::UnknownFormat { .. } => message
            .lit("Cannot determine archive format")
            .hint(Some(format!("Supported formats: {}", supported_formats()))),
        ArchiveError::UnmatchedInclude { .. } => message
            .lit("No entry of '")
            .path(archive)
            .lit("' matches an ")
            .lit(Flag::Include.long())
            .lit(" pattern")
            .hint(Some(unmatched_include_hint(op))),
        ArchiveError::SecurityViolation { kind, .. } => security_violation(
            message,
            archive,
            refusal_hint(kind).unwrap_or_else(|| relaxation_hint(op, err.relaxable_by())),
        ),
        ArchiveError::TarTrailer(TarTrailerRefusal::OverCap { .. }) => {
            security_violation(message, archive, relaxation_hint(op, err.relaxable_by()))
        }
        ArchiveError::TarAmbiguity(ambiguity) => {
            tar_ambiguity_context(op, ambiguity, message, archive)
        }
        ArchiveError::InvalidArchive(_) | ArchiveError::TarTrailer(_) => message
            .lit("Invalid archive '")
            .path(archive)
            .lit("'")
            .hint_parts(invalid_archive_hint(err, archive)),
        ArchiveError::InvalidConfiguration { setting, problem } => message
            .text(format!("Cannot {} with these settings", op.name()))
            .hint(configuration_hint(*setting, problem)),
        ArchiveError::SourceNotFound { path } => source_not_found_context(op, path, message),
        ArchiveError::SourceNotAccessible { path, error } => {
            source_not_accessible_context(op, path, error, message)
        }
        ArchiveError::SourceChanged { path } => message
            .restating_source()
            .lit("Source changed during creation: ")
            .path(path)
            .hint_lit("Run the command again once the source is no longer being modified."),
        ArchiveError::DestinationNotAccessible { path, step, error } => message
            .restating_source()
            .lit("Destination is not accessible: ")
            .path(path)
            .text(format!(": {}: {error}", step.phrase())),
        ArchiveError::OutputExists { path } => message
            .restating_source()
            .lit("Output path already exists: ")
            .path(path)
            .hint(
                op.accepts(Flag::Force)
                    .then(|| format!("Use {} to overwrite.", Flag::Force.long())),
            ),
        ArchiveError::DestinationOccupied {
            destination,
            conflicts,
            by,
        } => occupied_message(destination.as_deref(), conflicts, *by, advice),
        ArchiveError::InvalidPermissions { mode, .. } => message.text(format!(
            "Invalid permissions {:#o}: blocked by security policy.",
            mode.get()
        )),
        ArchiveError::InvalidCompressionLevel { .. } => message
            .restating_source()
            .text(capitalized(&err.to_string())),

        ArchiveError::Cancelled => message.restating_source().lit(CANCELLED_TEXT),
        ArchiveError::OutputReservationLeft { .. } => {
            message.lit("Failed to finish writing the output")
        }
        ArchiveError::ReplaceFailed(failure) => replace_failed_context(message, failure),

        ArchiveError::ReaderFormat(_) => message
            .lit("Cannot use the format of '")
            .path(archive)
            .lit("'"),

        // `#[non_exhaustive]` requires this arm to compile against a newer
        // exarch-core.
        _ => return None,
    })
}

/// The staging directory or reservation file that a failed run left behind and
/// `error` names, as the CLI reports paths: unredacted.
pub fn leftover_path(error: &anyhow::Error) -> Option<&Path> {
    if let Some(context) = error.downcast_ref::<PartialExtractionContext>() {
        match &context.staging {
            StagingFate::Removed => return None,
            StagingFate::Left(leftover) => return Some(leftover),
            StagingFate::Swap => {}
        }
    }
    error
        .chain()
        .find_map(|link| match link.downcast_ref::<ArchiveError>()? {
            ArchiveError::ReplaceFailed(failure) => failure
                .leftover
                .as_ref()
                .map(|leftover| leftover.path.as_path()),
            ArchiveError::OutputReservationLeft { path, .. } => Some(path.as_path()),
            _ => None,
        })
}

/// Whether `error` is the cancellation of a run (a stop asked for through the
/// progress callback), whether or not it stopped part-way.
pub fn is_cancelled(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|link| link.downcast_ref::<ArchiveError>())
        .any(ArchiveError::is_cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use exarch_core::Compressed;
    use exarch_core::CompressionLevel;
    use exarch_core::LinkKind;
    use exarch_core::RequestedLevel;
    use exarch_core::SecurityConfig;
    use exarch_core::Uncompressed;
    use exarch_core::Violation;
    use std::io;
    use std::path::PathBuf;

    #[test]
    fn every_known_config_problem_has_advice() {
        use exarch_core::ExtractOnlyFormat;
        use exarch_core::PatternRefusal;
        use exarch_core::ProtectedPath;

        let problems = [
            ConfigProblem::Zero,
            ConfigProblem::Negative,
            ConfigProblem::NotFinite,
            ConfigProblem::NotWholeNumber,
            ConfigProblem::TooLarge { max: 1 },
            ConfigProblem::NotSet,
            ConfigProblem::NoneProvided,
            ConfigProblem::NoParent,
            ConfigProblem::NotSupported,
            ConfigProblem::CannotTargetSink,
            ConfigProblem::RemovesWholeName { path: "a".into() },
            ConfigProblem::NotAtStart,
            ConfigProblem::Empty,
            ConfigProblem::BlankOrControl,
            ConfigProblem::PaddedWithBlank,
            ConfigProblem::OnlyIgnoredCharacters,
            ConfigProblem::ContainsSeparator,
            ConfigProblem::InnerDot,
            ConfigProblem::DotEntry,
            ConfigProblem::NotOneOf { allowed: &["a"] },
            ConfigProblem::NotCreatable {
                format: ExtractOnlyFormat::SevenZ,
            },
            ConfigProblem::RequiresExtraStructure { extension: "jar" },
            ConfigProblem::TooLong { max: 1, got: 2 },
            ConfigProblem::ContainsNul,
            ConfigProblem::PatternRefused {
                pattern: "p".into(),
                reason: PatternRefusal::Empty,
            },
            ConfigProblem::NotADirectory,
            ConfigProblem::IsSymlink,
            ConfigProblem::EntryNameCollision {
                name: "n".into(),
                first: "a".into(),
                second: "b".into(),
            },
            ConfigProblem::ReplacesProtectedPath {
                path: ProtectedPath::WorkingDirectory,
            },
        ];
        for problem in &problems {
            assert!(problem_hint(problem).is_some(), "{problem:?} has no advice");
        }
    }

    /// The message chain followed by its hints, as the terminal shows them.
    fn full_text(error: &anyhow::Error) -> String {
        let mut text = chain_text(error);
        for hint in chain_hints(error, raw) {
            text.push_str("\nHINT: ");
            text.push_str(&hint);
        }
        text
    }

    fn source_not_accessible_message(kind: io::ErrorKind) -> String {
        let err = ArchiveError::SourceNotAccessible {
            path: PathBuf::from("src/a.txt"),
            error: io::Error::from(kind),
        };
        full_text(&convert_error(Operation::Create, err, Path::new("o.tar")))
    }

    #[test]
    fn the_permission_hint_is_shown_for_permission_failures_only() {
        let denied = source_not_accessible_message(io::ErrorKind::PermissionDenied);
        assert!(denied.contains("Check file permissions"), "{denied}");
        for kind in [io::ErrorKind::Other, io::ErrorKind::TimedOut] {
            let other = source_not_accessible_message(kind);
            assert!(other.contains("Source path is not accessible"), "{other}");
            assert!(!other.contains("permissions"), "{other}");
        }
    }

    #[test]
    fn test_convert_path_traversal_error() {
        let err = ArchiveError::PathTraversal {
            path: PathBuf::from("../../../etc/passwd"),
        };
        let converted = convert_error(Operation::Extract, err, Path::new("malicious.zip"));
        let msg = full_text(&converted);
        assert!(msg.contains("path traversal"));
        assert!(msg.contains("malicious.zip"));
        assert!(msg.contains("HINT"));
    }

    fn zip_bomb_message(scope: ZipBombScope, compressed: u64, uncompressed: u64) -> String {
        let err = ArchiveError::ZipBomb(ZipBombDetails::new(
            scope,
            Compressed(compressed),
            Uncompressed(uncompressed),
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("bomb.zip"));
        full_text(&converted)
    }

    #[test]
    fn test_convert_zip_bomb_error() {
        let msg = zip_bomb_message(ZipBombScope::Entry, 1024, 1024 * 1024 * 150);
        assert!(msg.contains("zip bomb"));
        assert!(msg.contains("bomb.zip"));
        assert!(msg.contains("--max-compression-ratio"));
    }

    #[test]
    fn test_zip_bomb_solid_block_hint() {
        let msg = zip_bomb_message(ZipBombScope::SolidBlock, 1024, 1024 * 1024 * 150);
        assert!(msg.contains("fixed 1000x limit"));
        assert!(!msg.contains("--max-compression-ratio"));
    }

    #[test]
    fn test_zip_bomb_skipped_entries_hint() {
        let msg = zip_bomb_message(ZipBombScope::SkippedEntries, 1024, 1024 * 1024 * 150);
        assert!(msg.contains("Skipped entries of a compressed TAR"));
        assert!(msg.contains("--max-compression-ratio"));
    }

    #[test]
    fn test_zip_bomb_unbounded_hint() {
        let msg = zip_bomb_message(ZipBombScope::Entry, 0, 10);
        assert!(msg.contains("size metadata is inconsistent"));
        assert!(!msg.contains("--max-compression-ratio"));
    }

    #[test]
    fn test_path_traversal_path_appears_once() {
        let path = PathBuf::from("../../../etc/passwd");
        let err = ArchiveError::PathTraversal { path };
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert_eq!(
            msg.matches("../../../etc/passwd").count(),
            1,
            "path should appear exactly once, got: {msg}"
        );
    }

    #[test]
    fn test_symlink_escape_path_appears_once() {
        let path = PathBuf::from("link/to/escape");
        let err = ArchiveError::SymlinkEscape { path };
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert_eq!(
            msg.matches("link/to/escape").count(),
            1,
            "path should appear exactly once, got: {msg}"
        );
    }

    #[test]
    fn test_link_escape_hint_states_no_flag_relaxes_it() {
        for err in [
            ArchiveError::SymlinkEscape {
                path: PathBuf::from("link/to/escape"),
            },
            ArchiveError::HardlinkEscape {
                path: PathBuf::from("hard/link/escape"),
            },
        ] {
            let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
            let msg = full_text(&converted);
            assert!(msg.contains("no flag relaxes this check"), "{msg}");
            assert!(!msg.contains("--allow-"), "{msg}");
        }
    }

    #[test]
    fn test_every_tar_refusal_kind_has_its_own_hint_arm() {
        use exarch_core::ClosedEnum;

        let representatives = [
            (TarRefusalKind::Malformed, TarAmbiguity::ChecksumMismatch),
            (TarRefusalKind::Ambiguous, TarAmbiguity::NonZeroPadding),
            (
                TarRefusalKind::Unsupported,
                TarAmbiguity::UnsupportedRecord {
                    key: "k".to_owned(),
                },
            ),
            (
                TarRefusalKind::MetadataLimit,
                TarAmbiguity::GlobalTooLarge { size: 2, limit: 1 },
            ),
            (TarRefusalKind::SparseOptIn, TarAmbiguity::SparseEntry),
        ];
        let corrupted = |ambiguity: &TarAmbiguity| {
            tar_ambiguity_hint(Operation::List, ambiguity).contains("may be corrupted")
        };
        for kind in <TarRefusalKind as ClosedEnum>::ALL {
            let (_, ambiguity) = representatives
                .iter()
                .find(|(k, _)| k == kind)
                .unwrap_or_else(|| panic!("{kind:?} has no representative"));
            assert_eq!(ambiguity.refusal_kind(), *kind);
            assert_eq!(corrupted(ambiguity), *kind == TarRefusalKind::Malformed);
        }
    }

    #[test]
    fn test_tar_ambiguity_hint_matches_the_nature_of_the_refusal() {
        use exarch_core::TarExtensionKind;

        let ambiguous_key = || "path".to_owned();
        let sparse = [
            TarAmbiguity::UnsupportedRecord {
                key: ambiguous_key(),
            },
            TarAmbiguity::SparseMap {
                defect: exarch_core::SparseMapDefect::TooManySegments,
            },
        ];
        let ambiguous = [
            TarAmbiguity::DuplicateRecord {
                key: ambiguous_key(),
            },
            TarAmbiguity::NonZeroPadding,
            TarAmbiguity::PrefixWithoutUstar,
            TarAmbiguity::StackedSizeRecord,
            TarAmbiguity::DirectoryNamedPayload {
                size: 1,
                path: "d/".to_owned(),
            },
            TarAmbiguity::ExtensionBeforeLabel {
                kind: TarExtensionKind::Pax,
            },
            TarAmbiguity::SparseMap {
                defect: exarch_core::SparseMapDefect::PartialSlot,
            },
        ];
        let malformed = [
            TarAmbiguity::ChecksumMismatch,
            TarAmbiguity::MalformedRecord,
            TarAmbiguity::EmptyKey,
            TarAmbiguity::InvalidSize,
            TarAmbiguity::WindowMismatch,
            TarAmbiguity::MalformedLongRecord {
                kind: TarExtensionKind::LongName,
            },
        ];
        for op in [Operation::List, Operation::Verify, Operation::Extract] {
            let msg = full_text(&convert_error(
                op,
                ArchiveError::TarAmbiguity(TarAmbiguity::SparseEntry),
                Path::new("a.tar"),
            ));
            assert!(msg.contains("GNU sparse entry"), "{msg}");
            assert!(msg.contains("--tar-sparse expand"), "{msg}");
            assert!(!msg.contains("corrupted"), "{msg}");
            for (group, nature, other_tool) in [
                (&sparse[..], "not supported", true),
                (&ambiguous[..], "ambiguous", false),
            ] {
                for variant in group {
                    let err = ArchiveError::TarAmbiguity(variant.clone());
                    let msg = full_text(&convert_error(op, err, Path::new("a.tar")));
                    assert!(!msg.contains("corrupted"), "{variant:?}: {msg}");
                    assert!(msg.contains("well formed"), "{variant:?}: {msg}");
                    assert!(msg.contains(nature), "{variant:?}: {msg}");
                    assert_eq!(
                        msg.contains("another tool you trust"),
                        other_tool,
                        "{variant:?}: {msg}"
                    );
                    assert!(msg.contains("re-create it"), "{variant:?}: {msg}");
                    assert!(msg.to_lowercase().contains("no option relaxes"), "{msg}");
                    assert_eq!(
                        msg.contains(Flag::ZipConsistency.long()),
                        op.accepts(Flag::ZipConsistency),
                        "{msg}"
                    );
                }
            }
            for variant in &malformed {
                let err = ArchiveError::TarAmbiguity(variant.clone());
                let msg = full_text(&convert_error(op, err, Path::new("a.tar")));
                assert!(
                    msg.contains("may be corrupted or malformed"),
                    "{variant:?}: {msg}"
                );
                assert!(!msg.contains("well formed"), "{variant:?}: {msg}");
                assert!(!msg.contains(Flag::ZipConsistency.long()), "{msg}");
            }
        }
    }

    #[test]
    fn test_tar_global_header_over_the_limit_names_the_rust_api() {
        for op in [Operation::List, Operation::Verify, Operation::Extract] {
            let err =
                ArchiveError::TarAmbiguity(TarAmbiguity::GlobalTooLarge { size: 2, limit: 1 });
            let msg = full_text(&convert_error(op, err, Path::new("a.tar")));
            assert!(msg.contains("metadata limit"), "{msg}");
            assert!(msg.contains("Rust API only"), "{msg}");
            assert!(msg.contains("with_max_tar_metadata_bytes"), "{msg}");
            assert!(!msg.contains("tools disagree"), "{msg}");
            assert!(!msg.contains("corrupted"), "{msg}");
        }
    }

    #[test]
    fn test_hardlink_escape_path_appears_once() {
        let path = PathBuf::from("hard/link/escape");
        let err = ArchiveError::HardlinkEscape { path };
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert_eq!(
            msg.matches("hard/link/escape").count(),
            1,
            "path should appear exactly once, got: {msg}"
        );
    }

    #[test]
    fn test_convert_io_error() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "file not found");
        let err = ArchiveError::Io(io_err);
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(msg.contains("I/O error"));
    }

    // Regression test for issue #528: the `Io` arm's context must not
    // re-embed the wrapped `io::Error`'s own Display text, since anyhow's
    // `{:#}` rendering already appends the source error after the context.
    #[test]
    fn test_io_error_no_duplication() {
        let io_err = io::Error::new(
            io::ErrorKind::InvalidData,
            "Illegal byte sequence (os error 92)",
        );
        let err = ArchiveError::Io(io_err);
        let converted = convert_error(Operation::Extract, err, Path::new("nonutf8.tar"));
        let msg = full_text(&converted);
        assert_eq!(
            msg.matches("Illegal byte sequence (os error 92)").count(),
            1,
            "OS error text should appear exactly once, got: {msg}"
        );
        assert_eq!(
            msg.matches("I/O error").count(),
            1,
            "\"I/O error\" phrase should appear exactly once, got: {msg}"
        );
    }

    // Regression tests for issue #204: PartialExtraction wrapping
    // HardlinkEscape / SymlinkEscape must not repeat the inner error text
    // more than once.

    #[test]
    fn test_partial_hardlink_escape_inner_text_appears_once() {
        use std::time::Duration;

        let inner = ArchiveError::HardlinkEscape {
            path: PathBuf::from("hardlink_escape_path"),
        };
        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 1;
            r.directories_created = 0;
            r.symlinks_created = 0;
            r.bytes_written = 0;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(0);
            r.warnings = vec![];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            inner,
            report,
            PartialWrites::Kept,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        let occurrences = msg.matches("hardlink_escape_path").count();
        assert_eq!(
            occurrences, 1,
            "inner error path should appear exactly once, got: {msg}"
        );
    }

    // Regression tests for issue #295: four explicit arms must produce
    // actionable messages.

    #[test]
    fn test_output_exists_contains_path_and_hint() {
        let path = PathBuf::from("/tmp/output");
        let err = ArchiveError::OutputExists { path };
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(msg.contains("/tmp/output"), "path missing: {msg}");
        assert!(msg.contains("--force"), "hint missing: {msg}");
    }

    #[test]
    fn test_invalid_permissions_contains_mode_and_path() {
        let path = PathBuf::from("evil/file");
        let err = ArchiveError::InvalidPermissions {
            path,
            mode: exarch_core::RawMode::new(0o4755),
        };
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(msg.contains("evil/file"), "path missing: {msg}");
        assert!(
            msg.contains("security policy"),
            "policy text missing: {msg}"
        );
    }

    #[test]
    fn test_invalid_compression_level_contains_level() {
        let err = ArchiveError::InvalidCompressionLevel {
            level: exarch_core::RequestedLevel::Integer(0),
        };
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(msg.contains('0'), "level missing: {msg}");
        assert!(msg.contains("must be 1-9"), "range missing: {msg}");
    }

    #[test]
    fn test_security_violation_reason_appears_exactly_once() {
        let err = ArchiveError::from(Violation::Encrypted {
            reason: exarch_core::EncryptionRefusal::PasswordRequired,
            name: Some("distinctive-entry".into()),
        });
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert_eq!(
            msg.matches("distinctive-entry").count(),
            1,
            "reason should appear exactly once, got: {msg}"
        );
    }

    #[test]
    fn test_encryption_hint_states_the_policy_only_where_no_input_lifts_the_refusal() {
        use exarch_core::EncryptionRefusal as Reason;

        for (reason, policy_note) in [
            (Reason::PasswordRequired, false),
            (Reason::WrongPassword, false),
            (Reason::WrongPasswordOrCorrupt, false),
            (Reason::AuthenticationFailed, false),
            (Reason::UnusablePassword, false),
            (Reason::WeakEncryptionRefused, true),
            (Reason::KdfCostExceeded, true),
        ] {
            let hint = encryption_hint(reason);
            assert_eq!(
                hint.contains("cannot be relaxed"),
                policy_note,
                "{reason:?}: {hint}"
            );
        }
        let required = encryption_hint(Reason::PasswordRequired);
        assert!(required.starts_with("Supply the password"), "{required}");
        assert!(required.contains("--password-fd"), "{required}");
    }

    // Regression test for issue #520: the GHSA-5j8q-wxg5-hj4r forged-size
    // SecurityViolation must get its own accurate HINT, not the generic
    // policy-flag one, since none of those flags can fix a size mismatch.

    #[test]
    fn test_security_violation_forged_size_hint_omits_policy_flags() {
        let err = ArchiveError::from(Violation::DeclaredSizeExceeded { declared: 50 });
        let converted = convert_error(Operation::Extract, err, Path::new("archive.zip"));
        let msg = full_text(&converted);
        assert!(
            msg.contains("cannot be relaxed via any policy flag"),
            "expected the size-mismatch-specific HINT, got: {msg}"
        );
        for flag in [
            "--allow-symlinks",
            "--allow-hardlinks",
            "--allow-solid-archives",
            "--banned-component",
        ] {
            assert!(
                !msg.contains(flag),
                "forged-size HINT must not mention {flag}, got: {msg}"
            );
        }
    }

    fn violation_for(setting: PolicySetting) -> Violation {
        match setting {
            PolicySetting::Symlinks => Violation::LinksNotAllowed(LinkKind::Symlink),
            PolicySetting::Hardlinks => Violation::LinksNotAllowed(LinkKind::Hardlink),
            PolicySetting::SolidArchives => Violation::SolidArchive,
            PolicySetting::BannedComponents => Violation::BannedComponent {
                component: ".git".into(),
            },
            PolicySetting::MaxPathDepth => Violation::PathDepth { depth: 2, max: 1 },
            PolicySetting::WindowsReservedNames => Violation::ReservedDeviceName {
                component: "CON".into(),
            },
            PolicySetting::MaxTarMetadataBytes => Violation::TarMetadataBudget { limit: 1 },
            PolicySetting::RepeatedPaths => Violation::RepeatedPath {
                path: "a".into(),
                earlier: exarch_core::ManifestEntryType::File,
                later: exarch_core::ManifestEntryType::File,
            },
            other => panic!("no sample violation for {other}"),
        }
    }

    fn hint_for(setting: PolicySetting) -> String {
        let err = ArchiveError::from(violation_for(setting));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        full_text(&converted)
    }

    #[test]
    fn test_security_violation_hint_names_exact_flag() {
        for (setting, flag) in [
            (PolicySetting::Symlinks, "--allow-symlinks"),
            (PolicySetting::Hardlinks, "--allow-hardlinks"),
            (PolicySetting::SolidArchives, "--allow-solid-archives"),
            (PolicySetting::BannedComponents, "--banned-component"),
            (PolicySetting::MaxPathDepth, "--max-path-depth"),
            (PolicySetting::RepeatedPaths, "--repeated-paths keep-first"),
        ] {
            let msg = hint_for(setting);
            assert!(msg.contains(flag), "HINT missing {flag}: {msg}");
            assert!(
                !msg.contains("cannot be relaxed"),
                "relaxable HINT must not claim otherwise: {msg}"
            );
        }
    }

    #[test]
    fn test_security_violation_hint_mentions_only_its_own_flag() {
        let msg = hint_for(PolicySetting::Symlinks);
        for flag in [
            "--allow-hardlinks",
            "--allow-solid-archives",
            "--banned-component",
        ] {
            assert!(!msg.contains(flag), "unexpected {flag}: {msg}");
        }
    }

    #[test]
    fn test_banned_component_hint_renders_defaults_and_never_suggests_empty_list() {
        let msg = hint_for(PolicySetting::BannedComponents);
        let config = SecurityConfig::default();
        for default in &config.banned_path_components {
            assert!(
                msg.contains(default.as_str()),
                "default {default} missing: {msg}"
            );
        }
        assert!(
            msg.contains("replaces the whole default list"),
            "got: {msg}"
        );
        assert!(
            !msg.contains("empty"),
            "must not advertise the empty list: {msg}"
        );
    }

    #[test]
    fn test_api_only_settings_point_at_rust_api() {
        for (setting, api) in [
            (
                PolicySetting::WindowsReservedNames,
                "with_allow_windows_reserved_names",
            ),
            (
                PolicySetting::MaxTarMetadataBytes,
                "with_max_tar_metadata_bytes",
            ),
        ] {
            let msg = hint_for(setting);
            assert!(msg.contains("Rust API only"), "got: {msg}");
            assert!(msg.contains(api), "got: {msg}");
            assert!(!msg.contains("--allow"), "no CLI flag exists: {msg}");
        }
    }

    #[test]
    fn test_every_quota_kind_has_a_dedicated_context() {
        let archive = Path::new("a.tar");
        for &kind in QuotaKind::ALL {
            let msg = dedicated_quota_context(Operation::Extract, kind, archive).map_or_else(
                || panic!("{kind} took the wildcard arm"),
                |m| {
                    let context = m.into_context();
                    let hint = context.hint().map_or_default(|h| raw(&h));
                    format!("{}\nHINT: {hint}", raw(&context.parts()))
                },
            );
            let raises_a_flag = msg.contains("HINT: Use --max-files");
            let is_size_or_count = matches!(
                kind,
                QuotaKind::FileCount | QuotaKind::TotalSize | QuotaKind::FileSize
            );
            assert_eq!(
                raises_a_flag, is_size_or_count,
                "{kind} points at the wrong flags: {msg}"
            );
        }
    }

    #[test]
    fn every_quota_kind_states_the_fact_in_one_line_and_the_advice_as_a_hint() {
        let archive = Path::new("a.tar");
        for &kind in QuotaKind::ALL {
            let context = dedicated_quota_context(Operation::Extract, kind, archive)
                .unwrap_or_else(|| panic!("{kind} took the wildcard arm"))
                .into_context();
            let message = raw(&context.parts());
            assert!(!message.contains('\n'), "{kind}: {message:?}");
            assert!(context.hint().is_some(), "{kind} has no hint");
        }
    }

    #[test]
    fn a_header_size_refusal_joins_its_cause_once_and_has_a_hint() {
        let error = convert_error(
            Operation::List,
            ArchiveError::QuotaExceeded {
                resource: exarch_core::QuotaResource::HeaderSize { max: 1 },
            },
            Path::new("a.7z"),
        );
        let text = chain_text(&error);
        assert!(!text.contains(".:"), "{text}");
        assert!(
            text.starts_with("Archive header too large for 'a.7z': "),
            "{text}"
        );
        let hints = chain_hints(&error, raw);
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert!(hints[0].contains("--max-files"), "{hints:?}");
    }

    #[test]
    fn a_cancelled_run_says_so_once() {
        let error = convert_error(
            Operation::Create,
            ArchiveError::Cancelled,
            Path::new("o.tar"),
        );
        assert_eq!(chain_text(&error), "Operation cancelled");
        let rolled_back = convert_error(
            Operation::Extract,
            ArchiveError::Cancelled.rolled_back_with(None),
            Path::new("a.tar"),
        );
        assert_eq!(chain_text(&rolled_back).matches("cancelled").count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_host_path_part_is_exact_in_raw_text_and_escaped_on_a_terminal() {
        let parts = [Part::Path(PathBuf::from("a\\b"))];
        assert_eq!(raw(&parts), "a\\b");
        assert_eq!(terminal(&parts), "a\\x5Cb");
    }

    #[test]
    fn a_level_that_is_no_number_reads_as_a_phrase_in_the_message() {
        let text = |level| {
            let error = ArchiveError::InvalidCompressionLevel { level };
            chain_text(&convert_error(Operation::Create, error, Path::new("o.tar")))
        };
        assert_eq!(
            text(RequestedLevel::OutOfRange),
            "Invalid compression level: must be 1-9, got an out-of-range integer"
        );
        assert_eq!(
            text(RequestedLevel::NonFinite),
            "Invalid compression level: must be 1-9, got a non-finite number"
        );
        assert_eq!(
            text(RequestedLevel::Integer(-3)),
            "Invalid compression level: must be 1-9, got -3"
        );
    }

    #[test]
    fn the_raise_hint_names_the_flag_only_where_the_operation_has_it() {
        let hint = raise_hint(Operation::Extract, HeaderBound::Budget);
        assert!(hint.contains("--max-files raises that budget"), "{hint}");
        assert_eq!(raise_hint(Operation::Create, HeaderBound::Budget), "");
    }

    #[test]
    fn the_compression_level_message_names_the_bounds_core_enforces() {
        let error = CompressionLevel::from_i128(10).unwrap_err();
        let text = chain_text(&convert_error(Operation::Create, error, Path::new("o.tar")));
        assert_eq!(
            text,
            format!(
                "Invalid compression level: must be {}-{}, got 10",
                CompressionLevel::MIN.get(),
                CompressionLevel::MAX.get()
            )
        );
    }

    #[test]
    fn test_every_policy_setting_has_a_specific_hint() {
        for &setting in PolicySetting::ALL {
            let msg = hint_for(setting);
            assert!(
                !msg.contains("Relax the SecurityConfig setting"),
                "{setting} fell through to the generic hint: {msg}"
            );
        }
    }

    #[test]
    fn test_partial_symlink_escape_inner_text_appears_once() {
        use std::time::Duration;

        let inner = ArchiveError::SymlinkEscape {
            path: PathBuf::from("symlink_escape_path"),
        };
        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 2;
            r.directories_created = 1;
            r.symlinks_created = 0;
            r.bytes_written = 100;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(0);
            r.warnings = vec![];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            inner,
            report,
            PartialWrites::Kept,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        let occurrences = msg.matches("symlink_escape_path").count();
        assert_eq!(
            occurrences, 1,
            "inner error path should appear exactly once, got: {msg}"
        );
    }

    // Regression tests for issue #503: files_skipped/warnings must be shown in
    // the partial-extraction Display output when present, and hidden when
    // both are empty/zero (mirrors the #498-fix "shown when present" pattern).

    #[test]
    fn test_partial_display_shows_files_skipped_and_warnings_when_present() {
        use std::time::Duration;

        let inner = ArchiveError::HardlinkEscape {
            path: PathBuf::from("hardlink_escape_path"),
        };
        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 1;
            r.directories_created = 0;
            r.symlinks_created = 0;
            r.bytes_written = 0;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(2);
            r.warnings = vec![crate::test_support::extraction_warning(
                "skipped a broken symlink",
            )];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            inner,
            report,
            PartialWrites::Kept,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(msg.contains("Files skipped: 2"), "got: {msg}");
        assert!(msg.contains("Warnings:"), "got: {msg}");
        assert!(msg.contains("skipped a broken symlink"), "got: {msg}");
    }

    // Regression test for issue #527: PartialExtraction must not discard the
    // category-specific HINT the wrapped source would otherwise get.

    #[test]
    fn test_partial_security_violation_keeps_hint_and_partial_progress_wording() {
        use std::time::Duration;

        let inner = ArchiveError::from(Violation::LinksNotAllowed(LinkKind::Symlink));
        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 3;
            r.directories_created = 1;
            r.symlinks_created = 0;
            r.bytes_written = 42;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(0);
            r.warnings = vec![];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            inner,
            report,
            PartialWrites::Kept,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(
            msg.contains("were written to disk before the error"),
            "partial-progress wording missing: {msg}"
        );
        assert!(
            msg.contains("--allow-symlinks"),
            "category-specific HINT missing: {msg}"
        );
        assert_eq!(
            msg.matches("symlinks not allowed").count(),
            1,
            "inner error reason should appear exactly once, got: {msg}"
        );
    }

    #[test]
    fn test_partial_rolled_back_display_makes_no_written_claim() {
        use std::time::Duration;

        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 1;
            r.directories_created = 0;
            r.symlinks_created = 0;
            r.bytes_written = 0;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(0);
            r.warnings = vec![];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            ArchiveError::HardlinkEscape {
                path: PathBuf::from("hardlink_escape_path"),
            },
            report,
            PartialWrites::RolledBack,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(!msg.contains("written to disk"), "got: {msg}");
        assert!(!msg.contains("Inspect or remove"), "got: {msg}");
        assert!(msg.contains("destination was left unchanged"), "got: {msg}");
        assert_eq!(msg.matches("hardlink_escape_path").count(), 1, "got: {msg}");
    }

    #[test]
    fn test_partial_rolled_back_display_omits_the_discarded_runs_skips_and_warnings() {
        use std::time::Duration;

        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 1;
            r.directories_created = 0;
            r.symlinks_created = 0;
            r.bytes_written = 0;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(3);
            r.warnings = vec![crate::test_support::extraction_warning("skipped 3 entries")];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            ArchiveError::HardlinkEscape {
                path: PathBuf::from("hardlink_escape_path"),
            },
            report,
            PartialWrites::RolledBack,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(!msg.contains("Files skipped"), "got: {msg}");
        assert!(!msg.contains("Warnings:"), "got: {msg}");
        assert!(!msg.contains("skipped 3 entries"), "got: {msg}");
        assert!(msg.contains("destination was left unchanged"), "got: {msg}");
    }

    #[test]
    fn test_partial_display_hides_files_skipped_and_warnings_when_empty() {
        use std::time::Duration;

        let inner = ArchiveError::HardlinkEscape {
            path: PathBuf::from("hardlink_escape_path"),
        };
        let report = {
            let mut r = exarch_core::ExtractionReport::new();
            r.files_extracted = 1;
            r.directories_created = 0;
            r.symlinks_created = 0;
            r.bytes_written = 0;
            r.duration = Duration::from_millis(0);
            r.skipped = crate::test_support::skips(0);
            r.warnings = vec![];
            r
        };
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            inner,
            report,
            PartialWrites::Kept,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("archive.tar.gz"));
        let msg = full_text(&converted);
        assert!(!msg.contains("Files skipped"), "got: {msg}");
        assert!(!msg.contains("Warnings:"), "got: {msg}");
    }

    #[test]
    fn test_cli_context_keeps_archive_error_as_source() {
        let err = ArchiveError::PathTraversal {
            path: PathBuf::from("../x"),
        };
        let converted = convert_error(Operation::Extract, err, Path::new("a.tar"));
        assert!(converted.downcast_ref::<CliContext>().is_some());
        assert!(
            converted
                .chain()
                .any(|link| link.downcast_ref::<ArchiveError>().is_some())
        );
    }

    #[test]
    fn test_partial_context_is_chain_root_with_inner_source() {
        let err = ArchiveError::PartialExtraction(exarch_core::Partial::new(
            ArchiveError::PathTraversal {
                path: PathBuf::from("../x"),
            },
            ExtractionReport::default(),
            PartialWrites::Kept,
        ));
        let converted = convert_error(Operation::Extract, err, Path::new("a.tar"));
        assert!(
            converted
                .downcast_ref::<PartialExtractionContext>()
                .is_some()
        );
        let kinds: Vec<_> = converted
            .chain()
            .map(|link| {
                (
                    link.is::<PartialExtractionContext>(),
                    link.is::<CliContext>(),
                )
            })
            .collect();
        assert_eq!(kinds[0], (true, false));
        assert_eq!(kinds[1], (false, true));
    }

    #[test]
    fn test_invalid_archive_reason_appears_once() {
        let err = ArchiveError::from(exarch_core::Malformation::SymlinkTargetUnreadable {
            detail: "distinctive-reason".into(),
        });
        let converted = convert_error(Operation::Extract, err, Path::new("a.tar"));
        let msg = full_text(&converted);
        assert_eq!(msg.matches("distinctive-reason").count(), 1, "got: {msg}");
    }

    fn forged_warning_context() -> PartialExtractionContext {
        let mut report = exarch_core::ExtractionReport::new();
        report.warnings = vec![crate::test_support::extraction_warning("w\x1b[31m\nforged")];
        PartialExtractionContext::new(
            report,
            PartialWrites::Kept,
            StagingFate::Removed,
            anyhow::anyhow!("inner"),
        )
    }

    #[test]
    fn test_partial_terminal_rendering_escapes_warnings() {
        let rendered = terminal(&forged_warning_context().parts());
        assert!(!rendered.contains('\x1b'), "got: {rendered:?}");
        assert!(
            rendered.contains("\\x1b[31m\\x0aforged"),
            "got: {rendered:?}"
        );
    }

    #[test]
    fn test_partial_display_keeps_archive_text_exact_for_json() {
        let msg = forged_warning_context().to_string();
        assert!(msg.contains("w\x1b[31m\nforged"), "got: {msg:?}");
    }

    #[test]
    fn terminal_rendering_escapes_paths_and_text_but_not_literals() {
        let message = Message::default()
            .lit("a\nb ")
            .path(Path::new("p\x1b"))
            .lit(" ")
            .text("t\x1b")
            .into_context()
            .parts()
            .into_owned();
        assert_eq!(raw(&message), "a\nb p\x1b t\x1b");
        assert_eq!(terminal(&message), "a\nb p\\x1b t\\x1b");
    }

    #[test]
    fn every_partial_writes_state_has_dedicated_text() {
        for &writes in PartialWrites::ALL {
            let context = PartialExtractionContext::new(
                ExtractionReport::default(),
                writes,
                StagingFate::Removed,
                anyhow::anyhow!("inner"),
            );
            assert!(
                context.dedicated_message().is_some(),
                "{writes} took the wildcard"
            );
        }
    }

    #[test]
    fn a_kept_partial_extraction_lists_skips_per_kind() {
        let mut report = exarch_core::ExtractionReport::new();
        report.skipped = crate::test_support::skips(2);
        let context = PartialExtractionContext::new(
            report,
            PartialWrites::Kept,
            StagingFate::Removed,
            anyhow::anyhow!("inner"),
        );
        let text = context.to_string();
        assert!(
            text.contains("Files skipped: 2\n    duplicate: 2"),
            "{text}"
        );
    }

    #[test]
    fn discarded_extraction_says_nothing_was_written() {
        let context = PartialExtractionContext::new(
            ExtractionReport::default(),
            PartialWrites::Discarded,
            StagingFate::Removed,
            anyhow::anyhow!("inner"),
        );
        assert_eq!(
            context.to_string(),
            "WARNING: Extraction was stopped. Nothing was written."
        );
    }

    #[test]
    fn every_zip_bomb_scope_has_a_dedicated_hint() {
        for &scope in ZipBombScope::ALL {
            assert!(
                dedicated_zip_bomb_hint(Operation::Extract, scope).is_some(),
                "{scope} took the wildcard arm"
            );
        }
    }

    #[test]
    fn only_a_numbered_volume_of_a_7z_gets_the_split_hint() {
        for (name, split) in [
            ("t.7z.001", true),
            ("dir/T.7Z.12", true),
            ("t.7z", false),
            ("t.zip.001", false),
            ("t.7z.0a1", false),
            ("7z.001", false),
        ] {
            assert_eq!(is_split_7z_volume(Path::new(name)), split, "{name}");
        }
    }

    #[test]
    fn the_split_hint_names_a_byte_preserving_command_on_windows_only() {
        let err = ArchiveError::from(Malformation::SevenZHeaderBeyondEnd { end: 40, len: 32 });
        let hint = raw(&invalid_archive_hint(&err, Path::new("t.7z.001")));
        assert!(hint.contains("first volume of a split archive"), "{hint}");
        assert_eq!(hint.contains("copy /b"), cfg!(windows), "{hint}");
    }

    #[test]
    fn hints_name_only_flags_their_operation_accepts() {
        for &op in Operation::ALL {
            for err in hint_probes() {
                let converted = convert_error(op, err, Path::new("a.tar"));
                let msg = converted
                    .downcast_ref::<CliContext>()
                    .map_or_default(|c| raw(&c.parts()));
                for &flag in Flag::ALL {
                    assert!(
                        op.accepts(flag) || !msg.contains(flag.long()),
                        "{} hint names {} it does not accept: {msg}",
                        op.name(),
                        flag.long()
                    );
                }
            }
        }
    }

    /// One value of every `ArchiveError` variant `convert_error` reaches
    /// `dedicated_context` with (a `PartialExtraction` is unwrapped first).
    /// `ArchiveError` has no `ALL`, so a variant added to core needs a sample
    /// here by hand.
    fn every_archive_error_variant() -> Vec<ArchiveError> {
        let path = || PathBuf::from("p");
        vec![
            ArchiveError::Io(io::Error::from(io::ErrorKind::Other)),
            ArchiveError::InvalidArchive(exarch_core::Malformation::LinkTargetMissing(
                LinkKind::Symlink,
            )),
            ArchiveError::TarAmbiguity(exarch_core::TarAmbiguity::MalformedRecord),
            ArchiveError::TarTrailer(TarTrailerRefusal::OverCap { cap: 1 }),
            ArchiveError::PathTraversal { path: path() },
            ArchiveError::SymlinkEscape { path: path() },
            ArchiveError::HardlinkEscape { path: path() },
            ArchiveError::ZipBomb(ZipBombDetails::new(
                ZipBombScope::Entry,
                Compressed(1),
                Uncompressed(1 << 30),
            )),
            ArchiveError::ZipInconsistency(exarch_core::ZipInconsistency::OverlappingEntries),
            ArchiveError::InvalidPermissions {
                path: path(),
                mode: exarch_core::RawMode::new(0o4755),
            },
            ArchiveError::QuotaExceeded {
                resource: exarch_core::QuotaResource::FileCount { current: 2, max: 1 },
            },
            ArchiveError::from(Violation::SolidArchive),
            ArchiveError::SourceNotFound { path: path() },
            ArchiveError::SourceNotAccessible {
                path: path(),
                error: io::Error::from(io::ErrorKind::PermissionDenied),
            },
            ArchiveError::DestinationNotAccessible {
                path: path(),
                step: exarch_core::DestinationStep::Resolve,
                error: io::Error::from(io::ErrorKind::NotADirectory),
            },
            ArchiveError::OutputExists { path: path() },
            ArchiveError::InvalidCompressionLevel {
                level: exarch_core::RequestedLevel::OutOfRange,
            },
            ArchiveError::UnknownFormat { path: path() },
            ArchiveError::ReaderFormat(exarch_core::ReaderFormatError::Unrecognized),
            ArchiveError::UnmatchedInclude {
                patterns: Box::new([exarch_core::EntryPattern::parse_for(
                    ConfigSetting::EntryInclude,
                    "a",
                )
                .unwrap()]),
            },
            ArchiveError::InvalidConfiguration {
                setting: exarch_core::ConfigSetting::OutputPath,
                problem: exarch_core::ConfigProblem::Empty,
            },
            ArchiveError::Cancelled,
            ArchiveError::DestinationOccupied {
                destination: Some(path()),
                conflicts: exarch_core::OccupiedPaths::one(exarch_core::OccupiedPath::new(
                    path(),
                    None,
                )),
                by: exarch_core::OccupiedBy::Existing,
            },
            ArchiveError::OutputReservationLeft {
                path: path(),
                error: io::Error::from(io::ErrorKind::Other),
            },
            ArchiveError::ReplaceFailed(exarch_core::ReplaceFailure::new(
                io::Error::from(io::ErrorKind::Other),
                exarch_core::Restore::NotNeeded,
                None,
            )),
        ]
    }

    #[test]
    fn every_archive_error_has_a_dedicated_context() {
        for err in every_archive_error_variant() {
            assert!(
                dedicated_context(
                    Operation::Extract,
                    &err,
                    Path::new("a.tar"),
                    &ConflictAdvice::UseForce
                )
                .is_some(),
                "{err:?} took the wildcard arm"
            );
        }
    }

    const ONE: NonZeroUsize = NonZeroUsize::MIN;

    fn many() -> NonZeroUsize {
        ONE.saturating_add(1)
    }

    fn files(paths: &[PathBuf]) -> exarch_core::OccupiedPaths {
        exarch_core::OccupiedPaths::from_vec(
            paths
                .iter()
                .map(|path| exarch_core::OccupiedPath::new(path.clone(), Some(PathOccupant::File)))
                .collect(),
        )
        .unwrap()
    }

    fn occupied_text(conflicts: &[PathBuf]) -> String {
        terminal(
            &occupied_message(
                None,
                &files(conflicts),
                OccupiedBy::Existing,
                &ConflictAdvice::UseForce,
            )
            .into_context()
            .parts(),
        )
    }

    #[test]
    fn occupied_message_escapes_hostile_paths() {
        let msg = occupied_text(&[PathBuf::from("a\x1b[2J\nforged")]);
        assert!(msg.ends_with("  a\\x1b[2J\\x0aforged"), "{msg:?}");
    }

    #[test]
    fn blocking_parents_narrow_the_force_advice_to_named_paths() {
        let landing = exarch_core::OccupiedPath::new(PathBuf::from("a"), Some(PathOccupant::File));
        let mut parent = landing.clone();
        parent.role = exarch_core::ConflictRole::Parent;
        parent.path = PathBuf::from("d/f");
        let mixed = exarch_core::OccupiedPaths::from_vec(vec![landing.clone(), parent.clone()])
            .expect("non-empty");
        let landings = exarch_core::OccupiedPaths::one(landing);
        let only_parent = ConflictAdvice::ForceCannotReplace(Unreplaced::Only(
            exarch_core::OccupiedPaths::one(parent),
        ));

        let all = ConflictAdvice::ForceCannotReplace(Unreplaced::All);
        assert_eq!(
            ConflictAdvice::UseForce.naming_blocking_parents(&mixed),
            only_parent
        );
        assert_eq!(
            all.naming_blocking_parents(&mixed),
            ConflictAdvice::ForceCannotReplace(Unreplaced::Only(mixed.clone()))
        );
        for advice in [ConflictAdvice::UseForce, all] {
            assert_eq!(advice.naming_blocking_parents(&landings), advice);
        }
        assert_eq!(
            ConflictAdvice::ForceCannotReplace(Unreplaced::Unknown).naming_blocking_parents(&mixed),
            ConflictAdvice::ForceCannotReplace(Unreplaced::Unknown)
        );
    }

    #[test]
    fn the_existing_symlink_hint_differs_by_who_made_the_symlink() {
        let hint = |by| {
            refusal_hint(&Violation::ReplacesSymlink {
                rel: "x".into(),
                by,
            })
            .unwrap_or_default()
        };
        let archive = hint(OccupiedBy::Archive);
        let existing = hint(OccupiedBy::Existing);
        assert!(!archive.is_empty());
        assert_ne!(archive, existing);
        assert!(existing.contains("remove it"), "{existing}");
        assert!(!archive.contains("remove it"), "{archive}");
    }

    fn conflicts_of(kinds: &[(&str, Option<PathOccupant>)]) -> exarch_core::OccupiedPaths {
        exarch_core::OccupiedPaths::from_vec(
            kinds
                .iter()
                .map(|(path, kind)| exarch_core::OccupiedPath::new(PathBuf::from(path), *kind))
                .collect(),
        )
        .unwrap()
    }

    fn message_of(conflicts: &exarch_core::OccupiedPaths, by: OccupiedBy) -> String {
        terminal(
            &occupied_message(None, conflicts, by, &ConflictAdvice::UseForce)
                .into_context()
                .parts(),
        )
    }

    #[test]
    fn the_occupied_header_names_the_shared_kind_and_calls_mixed_kinds_paths() {
        let dirs = conflicts_of(&[("a", Some(PathOccupant::Directory))]);
        assert!(
            message_of(&dirs, OccupiedBy::Existing)
                .starts_with("1 destination directory already exists:")
        );
        let links = conflicts_of(&[
            ("a", Some(PathOccupant::Symlink)),
            ("b", Some(PathOccupant::Symlink)),
        ]);
        assert!(
            message_of(&links, OccupiedBy::Existing)
                .starts_with("2 destination symlinks already exist:")
        );
        let mixed = conflicts_of(&[("a", Some(PathOccupant::Directory)), ("b", None)]);
        let text = message_of(&mixed, OccupiedBy::Existing);
        assert!(
            text.starts_with("2 destination paths already exist:"),
            "{text}"
        );
        assert!(text.contains("a (directory)"), "{text}");
    }

    #[test]
    fn a_conflict_between_archive_entries_does_not_claim_the_destination_held_it() {
        let conflicts = conflicts_of(&[("d", Some(PathOccupant::Directory))]);

        let text = message_of(&conflicts, OccupiedBy::Archive);

        assert!(!text.contains("already exist"), "{text}");
        assert!(text.contains("d (directory)"), "{text}");
    }

    #[test]
    fn the_force_hint_agrees_with_the_number_of_paths() {
        let hint = |advice: ConflictAdvice, total| raw(&advice.hint(total));
        let one = hint(ConflictAdvice::ForceCannotReplace(Unreplaced::All), ONE);
        assert!(
            one.contains("this path") && one.contains("remove it"),
            "{one}"
        );
        let some = hint(ConflictAdvice::ForceCannotReplace(Unreplaced::All), many());
        assert!(
            some.contains("these paths") && some.contains("remove them"),
            "{some}"
        );
    }

    #[test]
    fn occupied_message_singular() {
        let msg = occupied_text(&[PathBuf::from("a.txt")]);
        assert!(msg.starts_with("1 destination file already exists"));
        assert!(msg.contains("a.txt"));
        assert!(!msg.contains("more"));
    }

    #[test]
    fn occupied_message_at_cap_lists_all_without_truncation_note() {
        let conflicts: Vec<_> = (0..MAX_LISTED_CONFLICTS)
            .map(|i| PathBuf::from(format!("f{i}.txt")))
            .collect();
        let msg = occupied_text(&conflicts);
        assert!(msg.starts_with("10 destination files already exist"));
        for i in 0..MAX_LISTED_CONFLICTS {
            assert!(msg.contains(&format!("f{i}.txt")));
        }
        assert!(!msg.contains("more") && !msg.contains("first"));
    }

    #[test]
    fn occupied_message_over_cap_shows_the_first_ten_and_summarizes() {
        let conflicts: Vec<_> = (0..25)
            .map(|i| PathBuf::from(format!("f{i:02}.txt")))
            .collect();
        let msg = occupied_text(&conflicts);
        assert!(msg.starts_with("25 destination files already exist"));
        assert!(msg.contains("first 10 shown"));
        for i in 0..10 {
            assert!(msg.contains(&format!("f{i:02}.txt")));
        }
        for i in 10..25 {
            assert!(!msg.contains(&format!("f{i:02}.txt")));
        }
        assert!(msg.contains("... and 15 more"));
    }

    #[test]
    fn occupied_advice_is_the_hint_and_follows_the_write_mode() {
        let context = |advice: &ConflictAdvice| {
            occupied_message(
                None,
                &files(&[PathBuf::from("a")]),
                OccupiedBy::Existing,
                advice,
            )
            .into_context()
        };
        for advice in [
            ConflictAdvice::UseForce,
            ConflictAdvice::ForceCannotReplace(Unreplaced::All),
            ConflictAdvice::ForceCannotReplace(Unreplaced::Unknown),
            ConflictAdvice::ForceCannotReplace(Unreplaced::Only(files(&[PathBuf::from("a")]))),
            ConflictAdvice::ArchiveConflict,
        ] {
            let context = context(&advice);
            assert!(
                !terminal(&context.parts()).contains("--force"),
                "{advice:?}"
            );
            assert_eq!(
                context.hint().map(|h| raw(&h)),
                Some(raw(&advice.hint(ONE))),
                "{advice:?}"
            );
        }
        assert_eq!(
            raw(&ConflictAdvice::UseForce.hint(ONE)),
            "Use --force to overwrite."
        );
    }

    #[test]
    fn the_force_hint_is_neutral_and_names_only_the_paths_it_does_not_replace() {
        let hint = |paths: &[&str]| {
            raw(&ConflictAdvice::ForceCannotReplace(Unreplaced::Only(files(
                &paths.iter().map(PathBuf::from).collect::<Vec<_>>(),
            )))
            .hint(ONE))
        };
        assert_eq!(
            raw(&ConflictAdvice::ForceCannotReplace(Unreplaced::All).hint(many())),
            "--force does not replace these paths; remove them or choose another destination."
        );
        assert_eq!(
            raw(&ConflictAdvice::ForceCannotReplace(Unreplaced::Unknown).hint(many())),
            "--force may not replace every listed path; remove them or choose another destination."
        );
        assert_eq!(
            hint(&["x", "d/y"]),
            "--force does not replace x, d/y; remove them or choose another destination."
        );
        let many: Vec<String> = Vec::from_fn(15, |i| format!("f{i:02}"));
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let text = hint(&many);
        assert!(text.contains("f09") && !text.contains("f10"), "{text}");
        assert!(text.contains("and 5 more"), "{text}");
        assert!(!text.contains("--atomic"), "{text}");
    }

    #[test]
    fn a_conflict_with_an_entry_the_archive_made_names_the_entry_and_hints_no_flag() {
        let occupied = |by| ArchiveError::DestinationOccupied {
            destination: Some(PathBuf::from("/tmp/.exarch-mine")),
            conflicts: exarch_core::OccupiedPaths::one(exarch_core::OccupiedPath::new(
                PathBuf::from("x"),
                None,
            )),
            by,
        };

        let archive = convert_error(
            Operation::Extract,
            occupied(OccupiedBy::Archive),
            Path::new("a.tar"),
        );
        let text = chain_text(&archive);
        assert!(!text.contains(".exarch-mine"), "{text}");
        assert!(text.ends_with("  x"), "{text}");
        let hints = chain_hints(&archive, raw);
        assert_eq!(hints, [raw(&ConflictAdvice::ArchiveConflict.hint(ONE))]);
        assert!(!hints[0].contains("--force"), "{hints:?}");

        let existing = convert_error(
            Operation::Extract,
            occupied(OccupiedBy::Existing),
            Path::new("a.tar"),
        );
        assert!(chain_text(&existing).contains(".exarch-mine"));
        assert_eq!(
            chain_hints(&existing, raw),
            [raw(&ConflictAdvice::UseForce.hint(ONE))]
        );
    }

    #[test]
    fn a_failed_replace_says_what_to_do_with_what_it_left() {
        let hint = |restore, leftover| {
            let failure =
                ReplaceFailure::new(io::Error::from(io::ErrorKind::Other), restore, leftover);
            let context = replace_failed_context(Message::default(), &failure).into_context();
            context.hint().map(|h| raw(&h))
        };
        assert_eq!(hint(Restore::Restored, None), None);
        assert!(
            hint(
                Restore::Failed {
                    backup: PathBuf::from("b"),
                    error: io::Error::from(io::ErrorKind::Other),
                },
                None
            )
            .is_some_and(|h| h.contains("backup path"))
        );
    }

    #[test]
    fn each_fact_is_stated_once() {
        let once = |err: ArchiveError, phrase: &str| {
            let text = full_text(&convert_error(Operation::Extract, err, Path::new("a.tar")));
            assert_eq!(text.to_lowercase().matches(phrase).count(), 1, "{text}");
        };
        once(
            ArchiveError::SourceNotFound {
                path: PathBuf::from("x"),
            },
            "source path not found",
        );
        once(
            ArchiveError::SourceNotAccessible {
                path: PathBuf::from("x"),
                error: io::Error::from(io::ErrorKind::PermissionDenied),
            },
            "source path is not accessible",
        );
        once(
            ArchiveError::ReplaceFailed(ReplaceFailure::new(
                io::Error::other("boom"),
                Restore::Restored,
                None,
            )),
            "failed to replace the destination",
        );
        once(
            ArchiveError::from(Violation::HardlinkTargetNotExtracted {
                link: "l".into(),
                target: "t".into(),
            }),
            "which the selection does not extract",
        );
        once(
            ArchiveError::from(Violation::DestinationChanged),
            "destination changed while it was being replaced",
        );
    }

    #[test]
    fn a_partial_report_is_followed_by_its_cause_on_its_own_line() {
        let cause = convert_error(
            Operation::Extract,
            ArchiveError::from(Violation::SolidArchive),
            Path::new("a.7z"),
        );
        let partial = anyhow::Error::new(PartialExtractionContext::new(
            ExtractionReport::default(),
            PartialWrites::RolledBack,
            StagingFate::Removed,
            cause,
        ));
        let text = chain_text(&partial);
        assert!(!text.contains(".:"), "{text}");
        let mut lines = text.lines();
        assert!(
            lines
                .next()
                .is_some_and(|report| report.ends_with("left unchanged.")),
            "{text}"
        );
        assert!(
            lines
                .next()
                .is_some_and(|cause| cause.starts_with("Security violation")),
            "{text}"
        );
    }

    fn rolled_back_with_leftover() -> anyhow::Error {
        convert_error(
            Operation::Extract,
            ArchiveError::Cancelled.rolled_back_with(Some(exarch_core::StagingLeftover::new(
                PathBuf::from("out/.exarch-AbC123"),
            ))),
            Path::new("a.tar"),
        )
    }

    #[test]
    fn a_rolled_back_run_names_the_staging_directory_it_left() {
        let error = rolled_back_with_leftover();
        let text = terminal(&cli_message(error.as_ref()).unwrap());
        assert!(text.contains("Nothing was published"), "{text}");
        assert!(text.contains("remains at out/.exarch-AbC123."), "{text}");
        assert_eq!(
            chain_hints(&error, terminal),
            ["Remove the staging directory when you no longer need it."]
        );
        assert_eq!(leftover_path(&error), Some(Path::new("out/.exarch-AbC123")));
    }

    #[test]
    fn a_failed_swap_keeps_the_counts_and_names_what_became_of_the_destination() {
        let mut report = ExtractionReport::default();
        report.files_extracted = 3;
        let swap = ArchiveError::ReplaceFailed(ReplaceFailure::new(
            io::Error::from(io::ErrorKind::PermissionDenied),
            Restore::Failed {
                backup: PathBuf::from("p/.exarch-backup-X"),
                error: io::Error::from(io::ErrorKind::PermissionDenied),
            },
            Some(exarch_core::StagingLeftover::new(PathBuf::from(
                "p/.exarch-X",
            ))),
        ));
        let error = convert_error(
            Operation::Extract,
            ArchiveError::PartialExtraction(exarch_core::Partial::new(
                swap,
                report,
                PartialWrites::RolledBack,
            )),
            Path::new("a.tar"),
        );

        let context = error.downcast_ref::<PartialExtractionContext>().unwrap();
        assert_eq!(context.report.files_extracted, 3);
        assert_eq!(context.staging, StagingFate::Swap);
        assert_eq!(leftover_path(&error), Some(Path::new("p/.exarch-X")));
        let text = chain_text(&error);
        assert!(!text.contains("left unchanged"), "{text}");
        assert!(text.contains("p/.exarch-backup-X"), "{text}");
    }

    #[test]
    fn a_clean_rollback_names_no_leftover() {
        let error = convert_error(
            Operation::Extract,
            ArchiveError::Cancelled.rolled_back_with(None),
            Path::new("a.tar"),
        );
        assert_eq!(leftover_path(&error), None);
        assert!(chain_hints(&error, terminal).is_empty());
    }

    #[test]
    fn partial_extraction_message_saturates_total_items_on_overflow() {
        let mut report = ExtractionReport::default();
        report.files_extracted = usize::MAX;
        report.directories_created = 1;
        report.symlinks_created = 1;
        let ctx = PartialExtractionContext::new(
            report,
            PartialWrites::Kept,
            StagingFate::Removed,
            anyhow::anyhow!("boom"),
        );

        let message = ctx.dedicated_message().unwrap();
        let rendered = raw(&message.parts);
        let max = usize::MAX;
        assert!(
            rendered.contains(&format!(
                "{max} items ({max} files, 1 directories, 1 symlinks)"
            )),
            "{rendered}"
        );
    }

    #[test]
    fn the_unmatched_include_hint_does_not_send_list_to_list() {
        assert!(!unmatched_include_hint(Operation::List).contains("run `exarch list`"));
        assert!(unmatched_include_hint(Operation::Extract).contains("run `exarch list`"));
    }

    #[test]
    fn a_failed_replace_and_a_left_reservation_expose_their_path() {
        let replace = convert_error(
            Operation::Extract,
            ArchiveError::ReplaceFailed(ReplaceFailure::new(
                io::Error::from(io::ErrorKind::Other),
                Restore::Restored,
                Some(exarch_core::StagingLeftover::new(PathBuf::from(
                    "p/.exarch-X",
                ))),
            )),
            Path::new("a.tar"),
        );
        assert_eq!(leftover_path(&replace), Some(Path::new("p/.exarch-X")));
        let reservation = convert_error(
            Operation::Create,
            ArchiveError::OutputReservationLeft {
                path: PathBuf::from("o.tar"),
                error: io::Error::from(io::ErrorKind::Other),
            },
            Path::new("o.tar"),
        );
        assert_eq!(leftover_path(&reservation), Some(Path::new("o.tar")));
    }

    fn hint_probes() -> Vec<ArchiveError> {
        vec![
            ArchiveError::from(Violation::LinksNotAllowed(LinkKind::Symlink)),
            ArchiveError::from(Violation::LinksNotAllowed(LinkKind::Hardlink)),
            ArchiveError::from(Violation::SolidArchive),
            ArchiveError::from(Violation::BannedComponent {
                component: ".git".into(),
            }),
            ArchiveError::from(Violation::PathDepth { depth: 2, max: 1 }),
            ArchiveError::OutputExists {
                path: PathBuf::from("o"),
            },
            ArchiveError::QuotaExceeded {
                resource: exarch_core::QuotaResource::FileCount { current: 2, max: 1 },
            },
            ArchiveError::ZipBomb(ZipBombDetails::new(
                ZipBombScope::Entry,
                Compressed(1),
                Uncompressed(1 << 30),
            )),
        ]
    }
}
