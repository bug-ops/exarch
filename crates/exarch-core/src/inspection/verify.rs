//! Archive verification implementation.

use std::path::Path;
use std::path::PathBuf;

use crate::ArchiveError;
use crate::EntrySelection;
use crate::IntegrityCheck;
use crate::NoopProgress;
use crate::ProgressCallback;
use crate::RepeatedPaths;
use crate::Result;
use crate::SecurityConfig;
use crate::VerificationOptions;
use crate::Violation;
use crate::encryption::Credentials;
use crate::formats::SevenZArchive;
use crate::formats::ZipArchive;
use crate::formats::common::check_entry_name_limits;
use crate::formats::common::is_extension_allowed;
use crate::formats::common::open_archive;
use crate::formats::detect::FormatFamily;
use crate::formats::detect::detect_format;
use crate::formats::occupant::OccupiedSite;
use crate::formats::occupant::tree_occupant_refusal;
use crate::formats::run_record::Maker;
use crate::inspection::integrity::IntegrityOutcome;
use crate::inspection::integrity::IntegrityPass;
use crate::inspection::landing::check_link_target;
use crate::inspection::landing::claim_landing;
use crate::inspection::landing::require_stored_target;
use crate::inspection::list::ListPass;
use crate::inspection::list::list_detected;
use crate::inspection::manifest::ArchiveEntry;
use crate::inspection::manifest::ArchiveManifest;
use crate::inspection::manifest::LinkTarget;
use crate::inspection::manifest::LongNameRefusal;
use crate::inspection::manifest::ManifestEntryKind;
use crate::inspection::manifest::OversizedEntry;
use crate::inspection::report::ArchiveStructure;
use crate::inspection::report::Finding;
use crate::inspection::report::Heuristic;
use crate::inspection::report::IntegrityScope;
use crate::inspection::report::IssueSeverity;
use crate::inspection::report::VerificationIssue;
use crate::inspection::report::VerificationReport;
use crate::reader::SeekableFormat;
use crate::security::RawMode;
use crate::security::Uncompressed;
use crate::security::context::ValidationContext;
use crate::security::fs_view::CollisionKind;
use crate::security::fs_view::CollisionRecording;
use crate::security::fs_view::Conflict;
use crate::security::fs_view::FsView;
use crate::security::fs_view::LandingLimits;
use crate::security::fs_view::ModelRoot as _;
use crate::security::fs_view::NameCollision;
use crate::security::fs_view::Node;
use crate::security::fs_view::NodeBudget;
use crate::security::fs_view::Occupant;
use crate::security::fs_view::PathModel;
use crate::security::fs_view::PlaceError;
use crate::security::fs_view::VirtualRoot;
use crate::security::fs_view::VirtualTree;
use crate::security::fs_view::name_too_long;
use crate::security::hardlink::HardlinkPlan;
use crate::security::hardlink::HardlinkTarget;
use crate::security::hardlink::LinkNames;
use crate::security::hardlink::require_no_collision;
use crate::security::hardlink::resolve_on_tree;
use crate::security::permissions::sanitize_permissions;
use crate::security::quota::LandedSizes;
use crate::security::quota::QuotaTracker;
use crate::security::validator::Gated;
use crate::security::validator::route_validated;
use crate::security::zipbomb::validate_entry_compression;
use crate::selection::Collisions;
use crate::selection::EntryShape;
use crate::selection::IncludeHits;
use crate::selection::LandingClaims;
use crate::selection::LandingName;
use crate::selection::LeftOut;
use crate::selection::SelectionRun;
use crate::sink::resolved_link_target;
use crate::types::SafePath;
use crate::types::safe_path::Resolved;
use crate::types::safe_path::Unvetted;

/// Verifies an already-listed manifest against the security config.
///
/// Used by `ArchiveFormat::verify()` to avoid re-opening the archive.
/// Performs the same checks as `verify_archive` but starts from a manifest
/// produced by `ArchiveFormat::list()`.
///
/// Entries are validated against an in-memory [`VirtualTree`] of what
/// extraction would create, so nothing is written to disk. Hardlinks are
/// materialized after every other entry, so their path and target are
/// validated against the final tree.
pub(crate) fn verify_manifest(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    integrity: Option<IntegrityOutcome>,
) -> VerificationReport {
    verify_manifest_with_structure(
        manifest,
        config,
        &ArchiveStructure::of_manifest(manifest),
        integrity,
    )
}

/// Like [`verify_manifest`], for a format that also reports structural
/// findings and a record count of its own.
pub(crate) fn verify_manifest_with_structure(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    structure: &ArchiveStructure<'_>,
    integrity: Option<IntegrityOutcome>,
) -> VerificationReport {
    verify_with_tree(manifest, config, structure, integrity, |root| {
        VirtualTree::new(
            root,
            LandingLimits::of(PathModel::Host, config),
            NodeBudget::from_config(config),
            CollisionRecording::Record,
        )
    })
}

/// Verifies against a tree built by `make_tree`, which lets tests choose how
/// names are folded instead of taking the host's rule.
fn verify_with_tree(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
    structure: &ArchiveStructure<'_>,
    integrity: Option<IntegrityOutcome>,
    make_tree: impl FnOnce(&VirtualRoot) -> VirtualTree,
) -> VerificationReport {
    let root = VirtualRoot::new();
    let collisions = Collisions::of(config.allowed.hardlinks, manifest.selection());
    let mut tree = make_tree(&root)
        .keeping_files_under_links()
        .tracking_collisions(collisions);
    let mut quota_tracker = QuotaTracker::new();
    let include_hits = IncludeHits::of(manifest.selection());
    let claims = LandingClaims::new(config.allowed.hardlinks, manifest.selection());
    let routing = Routing {
        selection: manifest.selection(),
        claims: &claims,
        hits: Some(&include_hits),
    };

    let mut lists = Vec::with_capacity(manifest.entries().len());
    let mut deferred = Vec::new();
    let mut sizes = LandedSizes::default();
    for (index, entry) in manifest.entries().iter().enumerate() {
        let outcome = verify_entry(
            entry,
            config,
            &routing,
            &root,
            &mut tree,
            &mut quota_tracker,
            manifest.declared_uncompressed(index, entry),
        );
        if let Some(landing) = &outcome.landed_file {
            sizes.keep_first(landing.as_path(), entry.size());
        }
        if let Some(link_path) = outcome.pending_hardlink {
            deferred.push((index, entry, link_path));
        }
        let mut issues = outcome.issues;
        if !outcome.left_out {
            issues.extend(check_heuristics(entry));
        }
        lists.push(issues);
    }

    let deferred_routing = Routing {
        selection: manifest.selection(),
        claims: &claims,
        hits: None,
    };
    let stray_issues = settle_deferred(
        &deferred,
        config,
        &deferred_routing,
        &root,
        &mut tree,
        &mut LinkCharges {
            sizes: &mut sizes,
            quota_tracker: &mut quota_tracker,
        },
        &mut lists,
    );

    let mut archive_issues = structure.refusals().to_vec();
    archive_issues.extend(stray_issues);
    archive_issues.extend(oversized_entry_issues(manifest.oversized_entries()));
    archive_issues.extend(unread_targets_issue(manifest, config));
    if let Err(error) = include_hits.require_all_matched(manifest.selection()) {
        archive_issues.push(VerificationIssue::from_error(&error, None));
    }
    let scope = match integrity {
        Some(outcome) => {
            debug_assert_eq!(outcome.entry_issues.len(), lists.len());
            for (list, extra) in lists.iter_mut().zip(outcome.entry_issues) {
                list.extend(extra);
            }
            archive_issues.extend(outcome.archive_issues);
            IntegrityScope::Requested(outcome.gaps)
        }
        None => IntegrityScope::NotRequested,
    };

    lists.extend(
        tree.take_empty_merges()
            .into_iter()
            .map(|collision| vec![collision_issue(collision)]),
    );

    VerificationReport::from_entry_issue_lists(manifest, lists, archive_issues, structure, scope)
}

/// A hardlink waiting for the second phase: its manifest position, its entry,
/// and its validated landing with what to do about its target.
type Deferred<'a> = (
    usize,
    &'a ArchiveEntry,
    (Unvetted<'static, Resolved>, HardlinkPlan),
);

/// The sizes of the landed files and the quota copies are charged to.
struct LinkCharges<'a> {
    sizes: &'a mut LandedSizes,
    quota_tracker: &'a mut QuotaTracker,
}

/// Phase two of the whole manifest: places every deferred hardlink, adding its
/// issues to the list of its entry in `lists`. Returns the issues of an entry
/// without a list.
fn settle_deferred(
    deferred: &[Deferred<'_>],
    config: &SecurityConfig,
    routing: &Routing<'_>,
    root: &VirtualRoot,
    tree: &mut VirtualTree,
    accounting: &mut LinkCharges<'_>,
    lists: &mut [Vec<VerificationIssue>],
) -> Vec<VerificationIssue> {
    for (_, _, (pending, plan)) in deferred {
        let target = plan.extracted().map(HardlinkTarget::as_path);
        tree.claim_hardlink_place(pending.as_path(), target);
    }
    let mut stray_issues = Vec::new();
    for &(index, entry, ref link_path) in deferred {
        let mut late_issues = Vec::new();
        let materialized = verify_deferred_hardlink(
            entry,
            link_path,
            config,
            routing,
            root,
            tree,
            &mut late_issues,
        );
        // Extraction charges a link the bytes of its target as it copies them.
        let charged = materialized.and_then(|copy| {
            let Some(size) = accounting.sizes.get(&copy.source) else {
                return Ok(());
            };
            accounting.sizes.keep_first(copy.link.as_path(), size);
            accounting
                .quota_tracker
                .charge_copy(size, config)
                .map_err(|error| VerificationIssue::from_error(&error, Some(entry.path.clone())))
        });
        late_issues.extend(collision_issues(tree));
        late_issues.extend(charged.err());
        match lists.get_mut(index) {
            Some(list) => list.extend(late_issues),
            None => stray_issues.extend(late_issues),
        }
    }
    stray_issues
}

/// A manifest listed for verification, with the integrity pass outcome when
/// one was requested.
pub(crate) struct ListedForVerify {
    pub(crate) manifest: ArchiveManifest,
    pub(crate) integrity: Option<IntegrityOutcome>,
}

/// Runs `list` as the verify pre-flight, decoding payloads when `options`
/// asks for it.
///
/// `list` is the only format-specific part of verification, so
/// `verify_archive` and every `ArchiveFormat::verify` share the rest.
pub(crate) fn list_for_verify<F>(
    config: &SecurityConfig,
    options: VerificationOptions,
    progress: &mut dyn ProgressCallback,
    list: F,
) -> Result<ListedForVerify>
where
    F: FnOnce(&mut ListPass<'_, '_>) -> Result<ArchiveManifest>,
{
    match options.integrity {
        IntegrityCheck::Skip => Ok(ListedForVerify {
            manifest: list(&mut ListPass::preflight(None).with_progress(progress))?,
            integrity: None,
        }),
        IntegrityCheck::DecodeToEof(budget) => {
            let mut pass = IntegrityPass::new(config, budget);
            let manifest = list(&mut ListPass::preflight(Some(&mut pass)).with_progress(progress))?;
            Ok(ListedForVerify {
                manifest,
                integrity: Some(pass.finish()),
            })
        }
    }
}

/// Lists with `list` and verifies the manifest, for formats whose manifest is
/// their whole content.
pub(crate) fn verify_with<F>(
    config: &SecurityConfig,
    options: VerificationOptions,
    progress: &mut dyn ProgressCallback,
    list: F,
) -> Result<VerificationReport>
where
    F: FnOnce(&mut ListPass<'_, '_>) -> Result<ArchiveManifest>,
{
    let listed = list_for_verify(config, options, progress, list)?;
    Ok(verify_manifest(&listed.manifest, config, listed.integrity))
}

/// Verifies `archive_path` without extracting; the public wrapper is
/// [`crate::verify_archive`], which carries the contract.
pub(crate) fn verify_archive<P: AsRef<Path>>(
    archive_path: P,
    config: &SecurityConfig,
) -> Result<VerificationReport> {
    verify_archive_with_progress(
        archive_path,
        config,
        VerificationOptions::default(),
        &mut NoopProgress,
        Credentials::NONE,
    )
}

/// Verifies `archive_path`, reporting progress; the body of
/// [`VerifyRequest::verify`](crate::VerifyRequest::verify).
///
/// Every entry of the verification scan is announced with `on_entry_start` and
/// closed with `on_entry_complete`, and `on_complete` fires once when a report
/// is returned. A report whose status is `Fail` is still a report.
///
/// With [`IntegrityCheck::DecodeToEof`] the events fire while each payload is
/// decoded, so they track the work; without it the scan reads metadata only
/// and the events fire at that speed. `total` is 0 for TAR and the declared
/// entry count for ZIP and 7z. `on_bytes_written` is never called. For a 7z
/// archive the entries that carry no payload are announced first, then the
/// payloads in decode order.
///
/// `on_complete` is not called on failure; every `on_entry_start` is still
/// paired with an `on_entry_complete`.
pub(crate) fn verify_archive_with_progress<P: AsRef<Path>>(
    archive_path: P,
    config: &SecurityConfig,
    options: VerificationOptions,
    progress: &mut dyn ProgressCallback,
    credentials: Credentials,
) -> Result<VerificationReport> {
    let archive_path = archive_path.as_ref();
    let format = detect_format(archive_path)?;
    let report = match format.family() {
        FormatFamily::Seekable(SeekableFormat::Zip) => {
            let file = open_archive(archive_path)?;
            ZipArchive::open(file, config, credentials)?
                .verify_with_progress(config, options, progress)?
        }
        FormatFamily::Seekable(SeekableFormat::SevenZ) => {
            let file = open_archive(archive_path)?;
            SevenZArchive::open(file, config, &credentials)?
                .verify_with_progress(config, options, progress)?
        }
        FormatFamily::Tar(_) => verify_with(config, options, progress, |listing| {
            list_detected(archive_path, format, config, listing)
        })?,
    };
    progress.on_complete();
    Ok(report)
}

/// A link entry whose target passed its first-pass check.
enum JudgedLink {
    /// A symlink, vetted at its landing.
    Placed(SafePath),
    /// A hardlink, placed after every other entry.
    Deferred(Unvetted<'static, Resolved>, HardlinkPlan),
}

struct EntryOutcome {
    issues: Vec<VerificationIssue>,
    /// A hardlink whose parents are vetted in phase two, after its target is
    /// known to exist.
    pending_hardlink: Option<(Unvetted<'static, Resolved>, HardlinkPlan)>,
    /// The selection leaves the entry out, so nothing of it lands.
    left_out: bool,
    /// Where extraction writes the entry, below the target of any symlink on
    /// the way, when it is a file it writes and a hardlink may copy it.
    landed_file: Option<SafePath>,
}

/// The selection `verify` applies, shared by every entry it judges: the same
/// decisions `extract` takes, on the manifest's own selection.
struct Routing<'a> {
    selection: &'a EntrySelection,
    /// The landings of the files admitted so far.
    claims: &'a LandingClaims,
    /// Where include matches are recorded; `None` for a second look at an
    /// entry that was already counted.
    hits: Option<&'a IncludeHits>,
}

impl Routing<'_> {
    /// Validates the entry's name as the archive gives it, applies the
    /// selection, and checks the landing's name lengths; the landing's
    /// parents are vetted by the caller.
    fn route<'e>(
        &self,
        entry: &'e ArchiveEntry,
        config: &SecurityConfig,
        dest: &VirtualRoot,
        tree: &VirtualTree,
    ) -> Result<Gated<Unvetted<'e, Resolved>>> {
        let original = SafePath::<Resolved>::original_name(&entry.path, config, PathModel::Host)?;
        let run = SelectionRun {
            selection: self.selection,
            hits: self.hits,
            claims: Some(self.claims),
        };
        let routed = route_validated(run, original, entry.kind.shape(), dest, config, tree)?;
        if let Gated::Admit(landing) = &routed {
            let is_file = matches!(entry.kind, ManifestEntryKind::File { .. });
            check_entry_name_limits(PathModel::Host, landing.as_path(), is_file, config)
                .map_err(ArchiveError::Io)?;
        }
        Ok(routed)
    }
}

/// Judges the target of the link `entry`, then vets a symlink's landing or
/// defers a hardlink, claiming its place.
fn judge_link(
    entry: &ArchiveEntry,
    link: Unvetted<'_, Resolved>,
    routing: &Routing<'_>,
    config: &SecurityConfig,
    dest: &VirtualRoot,
    tree: &VirtualTree,
) -> Result<JudgedLink> {
    let Some(checked) = check_link_target(entry, &link, routing.selection, config, dest, tree)?
    else {
        let ctx = ValidationContext::<VirtualTree>::new(config.allowed.symlinks.is_allowed());
        return link
            .vet_in(dest, config, &ctx, tree)
            .map(JudgedLink::Placed);
    };
    let plan = HardlinkPlan::from(checked);
    let target = plan.extracted().map(HardlinkTarget::as_path);
    routing.claims.claim_hardlink(link.as_path(), target);
    Ok(JudgedLink::Deferred(link.into_owned(), plan))
}

fn verify_entry(
    entry: &ArchiveEntry,
    config: &SecurityConfig,
    routing: &Routing<'_>,
    dest: &VirtualRoot,
    tree: &mut VirtualTree,
    quota_tracker: &mut QuotaTracker,
    declared: Uncompressed,
) -> EntryOutcome {
    if let Err(error) = require_stored_target(entry) {
        // Routing runs for its include-hit side effect only: the entry matched
        // its pattern, so the closing unmatched-include check must not fire.
        drop(routing.route(entry, config, dest, tree));
        return EntryOutcome {
            issues: vec![VerificationIssue::from_error(
                &error,
                Some(entry.path.clone()),
            )],
            pending_hardlink: None,
            left_out: true,
            landed_file: None,
        };
    }
    let mut issues = Vec::new();
    let mut pending_hardlink = None;

    // Name checks and selection; a link entry vets its landing after its
    // target was checked, so the first refusal is the one extraction gives.
    let ctx = ValidationContext::<VirtualTree>::new(config.allowed.symlinks.is_allowed());
    let routed = routing.route(entry, config, dest, tree);
    let left_out = matches!(routed, Ok(Gated::Skip(_)));
    let routed = match routed {
        Ok(Gated::Admit(unvetted)) => Some(unvetted),
        Ok(Gated::Skip(_)) => None,
        Err(e) => {
            issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone())));
            None
        }
    };
    let (landing, link) = match routed {
        Some(unvetted) if entry.kind.is_link() => (None, Some(unvetted)),
        Some(unvetted) => match unvetted.vet_in(dest, config, &ctx, tree) {
            Ok(safe_path) => (Some(safe_path), None),
            Err(e) => {
                issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone())));
                (None, None)
            }
        },
        None => (None, None),
    };
    let path_result: Option<&SafePath> = landing.as_ref();

    // Quota validation using reserve (combines all checks); an entry the
    // selection leaves out and a file the allowlist skips are charged to the
    // file count alone, as `list` does and extraction does not charge at all.
    let allowlist_skipped = matches!(entry.kind, ManifestEntryKind::File { .. })
        && path_result.is_some_and(|path| !is_extension_allowed(path.as_path(), config));
    if allowlist_skipped && let Some(landing) = path_result {
        routing
            .claims
            .note_left_out(landing.as_path(), LeftOut::Allowlist);
        if let Err(e) = tree.vet_unwritten_parents(&LandingName::of(landing), dest) {
            issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone())));
        }
    }
    let reserved = if left_out || allowlist_skipped {
        quota_tracker.reserve_count(config).map(drop)
    } else {
        quota_tracker.reserve(entry.size(), config).map(drop)
    };
    if let Err(e) = reserved {
        issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone())));
    }

    if let Err(e) = check_ratio_of(entry, left_out, declared, config) {
        issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone())));
    }

    let mut landed_file = None;
    let mut vetted_link = None;
    match link.map(|link| judge_link(entry, link, routing, config, dest, tree)) {
        Some(Ok(JudgedLink::Placed(safe_path))) => vetted_link = Some(safe_path),
        Some(Ok(JudgedLink::Deferred(pending, plan))) => pending_hardlink = Some((pending, plan)),
        Some(Err(e)) => issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone()))),
        None => {}
    }

    if let Some(safe_path) = landing.as_ref().or(vetted_link.as_ref()) {
        if !allowlist_skipped {
            claim_landing(entry, safe_path.as_path(), routing.claims, tree);
            if let Some(issue) = repeat_issue(tree, safe_path, entry, config) {
                issues.push(issue);
            }
        }
        let recorded = record_entry(tree, safe_path, &entry.kind, config);
        issues.extend(collision_issues(tree));
        match recorded {
            Ok(landing) => landed_file = landing,
            Err(error) => issues.push(place_error_issue(
                tree,
                dest,
                entry,
                safe_path.as_path(),
                error,
            )),
        }
    }

    // Extraction never applies a link entry's own recorded mode.
    if let Some(mode) = entry.mode
        && !left_out
        && !entry.kind.is_link()
        && let Err(e) = check_permissions(&entry.path, mode, &entry.kind, config)
    {
        issues.push(VerificationIssue::from_error(&e, Some(entry.path.clone())));
    }

    EntryOutcome {
        issues,
        pending_hardlink,
        left_out,
        landed_file,
    }
}

/// Compression ratio validation (zip bomb detection). Extraction checks the
/// data of a symlink or directory it takes, which the manifest gives no size.
fn check_ratio_of(
    entry: &ArchiveEntry,
    left_out: bool,
    declared: Uncompressed,
    config: &SecurityConfig,
) -> Result<()> {
    let size = if left_out {
        Uncompressed(entry.size())
    } else {
        declared
    };
    validate_entry_compression(&entry.compression, size, config)
}

/// Most over-long entries reported one by one; the rest are counted in a
/// closing issue so a hostile archive cannot inflate the report.
const OVERSIZED_ISSUE_CAP: usize = 16;

fn oversized_entry_issues(oversized: &[OversizedEntry]) -> Vec<VerificationIssue> {
    let name_too_long_issue = |detail: String| {
        let error = ArchiveError::Io(std::io::Error::new(
            name_too_long().kind(),
            crate::IoContext::new("file name too long", detail),
        ));
        VerificationIssue::from_error(&error, None)
    };
    let mut issues: Vec<_> = oversized
        .iter()
        .take(OVERSIZED_ISSUE_CAP)
        .map(|entry| {
            // The index and length stand in for the name, which is not kept.
            let detail = format!("entry {} has a path of {} bytes", entry.index, entry.bytes);
            match entry.refusal {
                None => name_too_long_issue(detail),
                Some(refusal) => refused_entry_issue(refusal, &detail),
            }
        })
        .collect();
    let omitted = oversized.len().saturating_sub(OVERSIZED_ISSUE_CAP);
    if omitted > 0 {
        issues.push(name_too_long_issue(format!(
            "{omitted} more entries have over-long paths (first {OVERSIZED_ISSUE_CAP} listed)"
        )));
    }
    issues
}

/// The issue of an over-long entry extraction refuses for another reason,
/// naming it by `detail`.
fn refused_entry_issue(refusal: LongNameRefusal, detail: &str) -> VerificationIssue {
    let error = refusal.into_error(Path::new(detail));
    let issue = VerificationIssue::from_error(&error, None);
    // Only the flatten refusal carries a name, so it already holds `detail`.
    match (refusal, issue.finding()) {
        (
            LongNameRefusal::MissingTarget(_),
            Finding::Refusal {
                category,
                kind,
                message,
                mode,
            },
        ) => VerificationIssue::new(
            issue.severity(),
            Finding::Refusal {
                category: *category,
                kind: kind.clone(),
                message: format!("{message}: {detail}"),
                mode: *mode,
            },
        ),
        _ => issue,
    }
}

/// Drains the name collisions the tree recorded since the last call into
/// report issues, so none is lost whichever insert produced it.
fn collision_issues(tree: &mut VirtualTree) -> Vec<VerificationIssue> {
    tree.take_collisions()
        .into_iter()
        .map(collision_issue)
        .collect()
}

fn collision_issue(collision: NameCollision) -> VerificationIssue {
    let severity = match collision.kind {
        CollisionKind::Directories => IssueSeverity::Low,
        CollisionKind::DirectoriesWithContents | CollisionKind::Files => IssueSeverity::Medium,
        CollisionKind::Mixed => IssueSeverity::High,
    };
    let entry_path = collision.incoming.clone();
    VerificationIssue::new(
        severity,
        Finding::Heuristic(Heuristic::NameCollision {
            existing: collision.existing,
            incoming: collision.incoming,
            kind: collision.kind,
        }),
    )
    .with_entry_path(Some(entry_path))
}

/// The issue for `entry` landing on an occupant an earlier entry made, when
/// `config` refuses repeated paths; `None` otherwise.
fn repeat_issue(
    tree: &VirtualTree,
    landing: &SafePath,
    entry: &ArchiveEntry,
    config: &SecurityConfig,
) -> Option<VerificationIssue> {
    if config.repeated_paths == RepeatedPaths::KeepFirst {
        return None;
    }
    let held = tree.occupant(landing.as_path())?;
    config
        .repeated_paths
        .refuse_repeat(
            entry.kind.shape(),
            landing.as_path(),
            held,
            || Maker::Run,
            OccupiedSite::Detached,
        )
        .err()
        .map(|error| VerificationIssue::from_error(&error, Some(entry.path.clone())))
}

/// Records a successfully validated non-hardlink entry in the tree.
fn record_entry(
    tree: &mut VirtualTree,
    path: &SafePath,
    kind: &ManifestEntryKind,
    config: &SecurityConfig,
) -> std::result::Result<Option<SafePath>, PlaceError> {
    let node = match kind {
        ManifestEntryKind::File { .. } => Node::File,
        ManifestEntryKind::Directory => Node::Dir,
        ManifestEntryKind::Symlink {
            target: LinkTarget::Recorded(t),
        } => Node::Symlink(t.clone()),
        ManifestEntryKind::Symlink {
            target: LinkTarget::Unread,
        } => Node::OpaqueSymlink,
        ManifestEntryKind::Symlink { .. } | ManifestEntryKind::Hardlink { .. } => {
            return Ok(None);
        }
    };
    let is_file = matches!(kind, ManifestEntryKind::File { .. });
    // Extraction writes nothing for a skipped file, whose parents the caller
    // already vetted, so it takes no place a later entry or link could find.
    if is_file && !is_extension_allowed(path.as_path(), config) {
        return Ok(None);
    }
    if is_file && config.allowed.hardlinks.is_allowed() {
        return tree.project_landing(path, node).map(Some);
    }
    tree.check_landing(path, node).map(|()| None)
}

/// A hardlink `verify` placed, and the file it copies.
struct CopiedLink {
    link: SafePath,
    source: PathBuf,
}

/// Phase two for a hardlink: validates its target against the final tree,
/// requires the target to exist, then materializes the link at `link_path`,
/// which phase one validated at the entry's own position.
///
/// The link's own leaf is never resolved against the final tree: extraction
/// creates it exclusively, so an occupant there is a duplicate or a refusal
/// (see `Placement`), not a path to follow.
///
/// An ambiguity found through the tree goes to `issues` and the link is still
/// placed, so the refusal of its placement, which extraction can raise first,
/// is reported too.
fn verify_deferred_hardlink(
    entry: &ArchiveEntry,
    (pending, plan): &(Unvetted<'static, Resolved>, HardlinkPlan),
    config: &SecurityConfig,
    routing: &Routing<'_>,
    dest: &VirtualRoot,
    tree: &mut VirtualTree,
    issues: &mut Vec<VerificationIssue>,
) -> std::result::Result<CopiedLink, VerificationIssue> {
    let issue = |e: ArchiveError| VerificationIssue::from_error(&e, Some(entry.path.clone()));
    let names = LinkNames {
        entry: &entry.path,
        landing: pending.as_path(),
    };
    let target = resolve_on_tree(names, plan, routing.claims, dest, config, tree).map_err(issue)?;
    if let Err(error) = require_no_collision(&entry.path, target.as_path(), tree) {
        issues.push(issue(error));
    }
    let source = resolved_link_target(pending.as_path(), target.as_path(), dest, tree);
    let ctx = ValidationContext::<VirtualTree>::new(config.allowed.symlinks.is_allowed());
    let link_path = pending.vet_in(dest, config, &ctx, tree).map_err(issue)?;
    // A file over a file is accepted by the tree, but a hardlink cannot
    // replace one: it is created exclusively.
    let occupant = tree.occupant(link_path.as_path());
    if let Some(issue) = repeat_issue(tree, &link_path, entry, config) {
        return Err(issue);
    }
    let landed = tree.project_landing(&link_path, Node::File);
    let error = match (landed, occupant) {
        (Err(error), _) => error,
        (Ok(_), Some(occupant)) => PlaceError::Conflict(Conflict::already_exists(occupant)),
        (Ok(landing), None) => {
            return Ok(CopiedLink {
                source: source.map_err(issue)?,
                link: landing,
            });
        }
    };
    Err(place_error_issue(
        tree,
        dest,
        entry,
        link_path.as_path(),
        error,
    ))
}

fn place_error_issue(
    tree: &VirtualTree,
    dest: &VirtualRoot,
    entry: &ArchiveEntry,
    rel: &Path,
    error: PlaceError,
) -> VerificationIssue {
    match error {
        PlaceError::Conflict(conflict) => placement_issue(tree, dest, entry, rel, conflict),
        PlaceError::Budget(exceeded) => {
            VerificationIssue::from_error(&exceeded.into(), Some(entry.path.clone()))
        }
        PlaceError::Landing(refusal) => {
            VerificationIssue::from_error(&refusal.into(), Some(entry.path.clone()))
        }
    }
}

/// What extraction does at a path an earlier entry already holds.
enum Placement {
    /// Fails with every option set, or the failure is in the parent chain.
    FailsAlways,
    /// Skipped by default, but overwriting replaces a file with a symlink and
    /// changes what the path resolves to.
    ReplacesUnderOverwrite,
    /// Skipped by default; overwriting fails closed and replaces nothing. A
    /// directory occupant also fails an extraction that refuses existing
    /// entries, which the finding's text says.
    RefusedUnderOverwrite(Occupant),
}

impl Placement {
    fn of(kind: &ManifestEntryKind, conflict: &Conflict) -> Self {
        match (kind, conflict.occupant) {
            (ManifestEntryKind::Directory, _) | (_, None) => Self::FailsAlways,
            (ManifestEntryKind::Symlink { .. }, Some(Occupant::File)) => {
                Self::ReplacesUnderOverwrite
            }
            (_, Some(occupant)) => Self::RefusedUnderOverwrite(occupant),
        }
    }
}

/// Reports a failed tree insert. A failure that involves a link (the entry is
/// one, or the path crosses or lands on one) depends on how extraction
/// resolves the link, so it is a security finding; any other failure is a
/// structural problem of the archive. A failure that only overwriting causes,
/// and that replaces nothing, is a Low note: default extraction skips the
/// entry.
fn placement_issue(
    tree: &VirtualTree,
    dest: &VirtualRoot,
    entry: &ArchiveEntry,
    rel: &Path,
    conflict: Conflict,
) -> VerificationIssue {
    let kind = &entry.kind;
    let entry_path = Some(entry.path.clone());
    if let Some(blocked) = &conflict.blocked {
        return VerificationIssue::from_error(&blocked.error(), entry_path);
    }
    if let (ManifestEntryKind::Directory, Some(occupant @ Occupant::File)) =
        (kind, conflict.occupant)
        && let Some(refusal) = tree_occupant_refusal(EntryShape::Directory, occupant, rel)
    {
        return VerificationIssue::medium_refusal(&refusal, entry_path);
    }
    if let (ManifestEntryKind::Directory, Some(occupant @ Occupant::Symlink)) =
        (kind, conflict.occupant)
        && let Some(refusal) = tree_occupant_refusal(EntryShape::Directory, occupant, rel)
    {
        return VerificationIssue::from_error(&refusal, entry_path);
    }
    let error = match Placement::of(kind, &conflict) {
        Placement::RefusedUnderOverwrite(occupant) => {
            return VerificationIssue::new(
                IssueSeverity::Low,
                Finding::Heuristic(Heuristic::OverwriteConflict {
                    rel: rel.to_path_buf(),
                    occupant,
                }),
            )
            .with_entry_path(entry_path);
        }
        Placement::ReplacesUnderOverwrite => ArchiveError::from(Violation::ConflictUnlessSkipped {
            rel: crate::path_text(rel).into(),
            cause: conflict.error.to_string().into(),
        }),
        Placement::FailsAlways => {
            let crosses_link = || {
                rel.ancestors()
                    .take_while(|p| !p.is_empty())
                    .any(|p| tree.is_symlink(&dest.as_path().join(p)).unwrap_or(false))
            };
            if kind.is_link() || crosses_link() {
                ArchiveError::from(Violation::ConflictFails {
                    rel: crate::path_text(rel).into(),
                    cause: conflict.error.to_string().into(),
                })
            } else {
                ArchiveError::Io(conflict.error)
            }
        }
    };
    VerificationIssue::from_error(&error, entry_path)
}

/// The one issue for the symlinks whose targets were not read although
/// symlinks are allowed, which `verify_entry` could not validate.
fn unread_targets_issue(
    manifest: &ArchiveManifest,
    config: &SecurityConfig,
) -> Option<VerificationIssue> {
    if !config.allowed.symlinks.is_allowed() {
        return None;
    }
    let unread = manifest
        .entries()
        .iter()
        .filter(|entry| {
            matches!(
                entry.kind,
                ManifestEntryKind::Symlink {
                    target: LinkTarget::Unread
                }
            )
        })
        .count();
    (unread > 0).then(|| {
        VerificationIssue::new(
            IssueSeverity::Medium,
            Finding::Heuristic(Heuristic::UnreadSymlinkTargets { count: unread }),
        )
    })
}

/// Directory modes are never restored, so a sticky bit on one is not an issue;
/// the sanitizer clears it only for regular files.
fn check_permissions(
    path: &Path,
    mode: RawMode,
    kind: &ManifestEntryKind,
    config: &SecurityConfig,
) -> Result<()> {
    let sanitized = sanitize_permissions(mode, config);
    let expected = match kind {
        ManifestEntryKind::Directory => sanitized.as_u32() | (mode.get() & 0o1000),
        _ => sanitized.as_u32(),
    };
    (expected == mode.get()).ok_or_else(|| ArchiveError::InvalidPermissions {
        path: path.to_path_buf(),
        mode,
    })
}

fn check_heuristics(entry: &ArchiveEntry) -> Vec<VerificationIssue> {
    let mut issues = Vec::new();

    // Executable file detection
    if let Some(mode) = entry.mode
        && mode.get() & 0o111 != 0
        && matches!(entry.kind, ManifestEntryKind::File { .. })
    {
        issues.push(
            VerificationIssue::new(
                IssueSeverity::Low,
                Finding::Heuristic(Heuristic::ExecutableFile { mode }),
            )
            .with_entry_path(Some(entry.path.clone())),
        );
    }

    // Suspicious extension detection
    if is_suspicious_extension(&entry.path) {
        issues.push(
            VerificationIssue::new(
                IssueSeverity::Info,
                Finding::Heuristic(Heuristic::SuspiciousExtension),
            )
            .with_entry_path(Some(entry.path.clone())),
        );
    }

    // Non-UTF8 name detection: TAR entry names are stored byte-exact, so a
    // name that isn't valid UTF-8 is a portability risk — it extracts fine
    // on filesystems that accept arbitrary byte-string names (e.g. Linux
    // ext4/xfs/btrfs) but can fail on ones that require valid UTF-8 (e.g.
    // APFS, NTFS). This check is host-agnostic by design: `verify` is also
    // used to vet archives before shipping them to a different host, so the
    // warning must not depend on which filesystem happens to be running it.
    if entry.path.to_str().is_none() {
        issues.push(
            VerificationIssue::new(
                IssueSeverity::Medium,
                Finding::Heuristic(Heuristic::NonUtf8Name),
            )
            .with_entry_path(Some(entry.path.clone())),
        );
    }

    issues
}

const SUSPICIOUS_EXTENSIONS: [&str; 5] = ["exe", "dll", "sh", "bat", "cmd"];

fn is_suspicious_extension(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        SUSPICIOUS_EXTENSIONS
            .iter()
            .any(|s| ext.eq_ignore_ascii_case(s))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspection::manifest::EntryCompression;
    use crate::inspection::manifest::EntryEncryption;
    use crate::inspection::report::CheckStatus;
    use crate::inspection::report::IssueCategory;
    use crate::inspection::report::VerificationStatus;
    use crate::test_utils::tar_with_pax_nul_path;
    use std::io::Write;
    use std::path::PathBuf;
    use tempfile::NamedTempFile;

    fn file() -> ManifestEntryKind {
        ManifestEntryKind::File {
            size: Uncompressed(0),
        }
    }

    fn manifest_of(entries: Vec<(&str, ManifestEntryKind)>) -> ArchiveManifest {
        let mut manifest = ArchiveManifest::new(crate::formats::detect::ArchiveType::Tar);
        for (path, kind) in entries {
            manifest
                .add_entry(ArchiveEntry::new(PathBuf::from(path), kind))
                .unwrap();
        }
        manifest
    }

    fn link_config() -> SecurityConfig {
        SecurityConfig::default()
            .with_allow_symlinks(true)
            .with_allow_hardlinks(true)
    }

    fn symlink_to(target: &str) -> ManifestEntryKind {
        ManifestEntryKind::Symlink {
            target: LinkTarget::Recorded(PathBuf::from(target)),
        }
    }

    fn hardlink_to(target: &str) -> ManifestEntryKind {
        ManifestEntryKind::Hardlink {
            target: LinkTarget::Recorded(PathBuf::from(target)),
        }
    }

    #[cfg(unix)]
    fn assert_link_placement_finding(entries: Vec<(&str, ManifestEntryKind)>, expected: &str) {
        let report = verify_manifest(&manifest_of(entries), &link_config(), None);
        assert_ne!(report.security_status(), CheckStatus::Pass);
        let issue = report
            .issues()
            .iter()
            .find(|i| i.category() == IssueCategory::SecurityPolicy)
            .unwrap_or_else(|| panic!("no SecurityPolicy issue: {:?}", report.issues()));
        assert_eq!(issue.severity(), IssueSeverity::High);
        assert!(
            issue.message().replace('\\', "/").contains(expected),
            "{}",
            issue.message()
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_link_used_as_a_parent_fails_the_security_status() {
        assert_link_placement_finding(
            vec![("d", symlink_to("sub")), ("d/f", file())],
            "refusing to create d/f under the existing symlink at d",
        );
    }

    #[cfg(unix)]
    fn assert_overwrite_note(entries: Vec<(&str, ManifestEntryKind)>, expected: &str) {
        let report = verify_manifest(&manifest_of(entries), &link_config(), None);
        assert_eq!(report.security_status(), CheckStatus::Pass, "{report:?}");
        let note: Vec<_> = report
            .issues()
            .iter()
            .filter(|i| i.severity() == IssueSeverity::Low)
            .collect();
        assert_eq!(note.len(), 1, "{:?}", report.issues());
        assert_eq!(note[0].category(), IssueCategory::InvalidArchive);
        assert!(
            note[0].message().contains(expected),
            "{}",
            note[0].message()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_over_an_implicit_dir_is_an_overwrite_note() {
        assert_overwrite_note(
            vec![
                ("sub", ManifestEntryKind::Directory),
                ("d/f", file()),
                ("d", symlink_to("sub")),
            ],
            "every CLI extract mode fails at d, as does any caller that does not skip existing entries: an earlier entry is a directory",
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_over_a_symlink_is_an_overwrite_note() {
        assert_overwrite_note(
            vec![("d", symlink_to("sub")), ("d", symlink_to("other"))],
            "fails at d: an earlier entry is a symlink",
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_repeating_the_same_target_is_not_noted() {
        let report = verify_manifest(
            &manifest_of(vec![("d", symlink_to("sub")), ("d", symlink_to("sub"))]),
            &link_config(),
            None,
        );
        assert_eq!(report.status(), VerificationStatus::Pass);
        assert!(report.issues().is_empty(), "{:?}", report.issues());
    }

    #[cfg(unix)]
    #[test]
    fn file_over_a_dir_or_symlink_is_an_overwrite_note() {
        assert_overwrite_note(
            vec![("d/f", file()), ("d", file())],
            "fails at d, as does any caller that does not skip existing entries: an earlier entry is a directory",
        );
        assert_overwrite_note(
            vec![("s", symlink_to("t")), ("s", file())],
            "fails at s: an earlier entry is a symlink",
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_over_any_earlier_entry_is_an_overwrite_note() {
        let target = ("t", file());
        for (earlier, noun) in [
            (file(), "file"),
            (ManifestEntryKind::Directory, "directory"),
            (symlink_to("t"), "symlink"),
        ] {
            let expected = if noun == "directory" {
                "fails at h, as does any caller that does not skip existing entries: an earlier entry is a directory"
                    .to_owned()
            } else {
                format!("fails at h: an earlier entry is a {noun}")
            };
            assert_overwrite_note(
                vec![target.clone(), ("h", earlier), ("h", hardlink_to("t"))],
                &expected,
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_over_a_file_stays_a_security_finding() {
        assert_link_placement_finding(
            vec![("d", file()), ("d", symlink_to("sub"))],
            "extraction can fail at d unless duplicates are skipped:",
        );
    }

    #[cfg(unix)]
    #[test]
    fn repointing_a_link_an_earlier_link_resolved_through_is_an_overwrite_note() {
        assert_overwrite_note(
            vec![
                ("sub", ManifestEntryKind::Directory),
                ("sub/deep", ManifestEntryKind::Directory),
                ("d", symlink_to("sub/deep")),
                ("e", symlink_to("d/../..")),
                ("d", symlink_to("sub")),
            ],
            "fails at d: an earlier entry is a symlink",
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_below_a_dangling_link_fails_the_security_status() {
        assert_link_placement_finding(
            vec![
                ("d", symlink_to("sub")),
                ("t", file()),
                ("d/h", hardlink_to("t")),
            ],
            "refusing to create d/h under the existing symlink at d",
        );
    }

    #[test]
    fn directory_over_a_file_is_not_a_security_finding() {
        let manifest = manifest_of(vec![("a", file()), ("a", ManifestEntryKind::Directory)]);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert_eq!(report.security_status(), CheckStatus::Pass);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::InvalidArchive)
        );
    }

    fn manifest_with_mode(path: &str, kind: ManifestEntryKind, mode: u32) -> ArchiveManifest {
        let mut manifest = ArchiveManifest::new(crate::formats::detect::ArchiveType::Tar);
        let mut entry = ArchiveEntry::new(PathBuf::from(path), kind);
        entry.mode = Some(RawMode::new(mode));
        manifest.add_entry(entry).unwrap();
        manifest
    }

    #[cfg(unix)]
    #[test]
    fn symlink_mode_is_not_a_permission_finding() {
        let manifest = manifest_with_mode("l", symlink_to("t"), 0o777);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert_eq!(report.status(), VerificationStatus::Pass);
        assert!(
            report
                .issues()
                .iter()
                .all(|i| i.category() != IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[test]
    fn hardlink_mode_is_not_a_permission_finding() {
        let mut manifest = ArchiveManifest::new(crate::formats::detect::ArchiveType::Tar);
        manifest
            .add_entry(ArchiveEntry::new(PathBuf::from("t"), file()))
            .unwrap();
        let mut link = ArchiveEntry::new(PathBuf::from("h"), hardlink_to("t"));
        link.mode = Some(RawMode::new(0o777));
        manifest.add_entry(link).unwrap();

        let report = verify_manifest(&manifest, &link_config(), None);
        assert_eq!(report.status(), VerificationStatus::Pass);
        assert!(
            report
                .issues()
                .iter()
                .all(|i| i.category() != IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[test]
    fn world_writable_regular_file_is_still_a_permission_finding() {
        let manifest = manifest_with_mode("f", file(), 0o666);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[test]
    fn sticky_regular_file_is_a_permission_finding() {
        let manifest = manifest_with_mode("f", file(), 0o1755);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[test]
    fn sticky_directory_is_not_a_permission_finding() {
        let manifest = manifest_with_mode("d", ManifestEntryKind::Directory, 0o1755);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert!(
            report
                .issues()
                .iter()
                .all(|i| i.category() != IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlong_link_targets_are_reported_without_resolution() {
        let long = "a".repeat(1 << 20);
        let manifest = manifest_of(vec![
            ("s", symlink_to(&long)),
            ("t", file()),
            ("h", hardlink_to(&long)),
        ]);
        let report = verify_manifest(&manifest, &link_config(), None);
        let too_long = report
            .issues()
            .iter()
            .filter(|i| i.category() == IssueCategory::InvalidArchive)
            .count();
        assert_eq!(too_long, 2, "{:?}", report.issues());
    }

    fn unread_symlink() -> ManifestEntryKind {
        ManifestEntryKind::Symlink {
            target: LinkTarget::Unread,
        }
    }

    #[cfg(unix)]
    #[test]
    fn unread_symlinks_warn_once_and_report_what_runs_through_them() {
        let alone = manifest_of(vec![("d", unread_symlink()), ("e", unread_symlink())]);
        let report = verify_manifest(&alone, &link_config(), None);
        assert_eq!(report.status(), VerificationStatus::Warning);
        assert_eq!(report.issues().len(), 1, "{:?}", report.issues());

        for entries in [
            vec![("d", unread_symlink()), ("d/f", file())],
            vec![("d", unread_symlink()), ("l", symlink_to("d/x"))],
            vec![("d", unread_symlink()), ("l", symlink_to("d"))],
        ] {
            let manifest = manifest_of(entries);
            let report = verify_manifest(&manifest, &link_config(), None);
            assert_eq!(report.status(), VerificationStatus::Fail, "{manifest:?}");
        }
    }

    #[test]
    fn unread_symlinks_are_a_policy_failure_when_symlinks_are_disallowed() {
        let manifest = manifest_of(vec![("d", unread_symlink())]);
        let config = SecurityConfig::default();
        let report = verify_manifest(&manifest, &config, None);
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert_eq!(report.issues().len(), 1, "{:?}", report.issues());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_symlinks_fail_without_a_warning_count() {
        let manifest = manifest_of(vec![(
            "d",
            ManifestEntryKind::Symlink {
                target: LinkTarget::Unreadable,
            },
        )]);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert_eq!(report.issues().len(), 1, "{:?}", report.issues());
        assert!(report.issues()[0].message().contains("could not be read"));
    }

    #[cfg(unix)]
    #[test]
    fn oversized_link_targets_from_the_preflight_are_reported() {
        let manifest = manifest_of(vec![
            (
                "s",
                ManifestEntryKind::Symlink {
                    target: LinkTarget::Oversized { bytes: 100_000 },
                },
            ),
            (
                "h",
                ManifestEntryKind::Hardlink {
                    target: LinkTarget::Oversized { bytes: 100_000 },
                },
            ),
        ]);
        let report = verify_manifest(&manifest, &link_config(), None);
        let too_long = report
            .issues()
            .iter()
            .filter(|i| i.category() == IssueCategory::InvalidArchive)
            .count();
        assert_eq!(too_long, 2, "{:?}", report.issues());
        assert_eq!(report.status(), VerificationStatus::Fail);
    }

    #[test]
    fn collision_severity_follows_the_kinds_involved() {
        let collision = |kind| NameCollision {
            existing: PathBuf::from("a"),
            incoming: PathBuf::from("A"),
            kind,
        };
        let severity = |kind| collision_issue(collision(kind)).severity();
        assert_eq!(severity(CollisionKind::Directories), IssueSeverity::Low);
        assert_eq!(
            severity(CollisionKind::DirectoriesWithContents),
            IssueSeverity::Medium
        );
        assert_eq!(severity(CollisionKind::Files), IssueSeverity::Medium);
        assert_eq!(severity(CollisionKind::Mixed), IssueSeverity::High);
    }

    fn ascii_upper(name: &std::ffi::OsStr) -> std::borrow::Cow<'_, std::ffi::OsStr> {
        std::borrow::Cow::Owned(name.to_string_lossy().to_ascii_uppercase().into())
    }

    /// Verifies as a host that compares names case-insensitively would.
    fn verify_folding(entries: Vec<(&str, ManifestEntryKind)>) -> VerificationReport {
        let manifest = manifest_of(entries);
        verify_with_tree(
            &manifest,
            &link_config(),
            &ArchiveStructure::of_manifest(&manifest),
            None,
            |root| VirtualTree::with_fold(root, ascii_upper),
        )
    }

    #[test]
    fn a_kept_repeat_costs_no_occupant_lookup_and_a_refused_one_does() {
        use crate::security::fs_view::occupant_lookups;

        let manifest = manifest_of(vec![
            ("a", file()),
            ("a", file()),
            ("d", ManifestEntryKind::Directory),
            ("d", ManifestEntryKind::Directory),
        ]);
        let verify = |repeats| {
            let config = link_config().with_repeated_paths(repeats);
            occupant_lookups::during(|| verify_manifest(&manifest, &config, None))
        };

        let (_, kept) = verify(RepeatedPaths::KeepFirst);
        let (report, refused) = verify(RepeatedPaths::Refuse);

        assert_eq!(kept, 0);
        assert!(refused > 0);
        assert_eq!(
            report
                .issues()
                .iter()
                .filter(|issue| issue.message().contains("is named twice"))
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn names_differing_in_invalid_bytes_are_not_a_collision() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let mut manifest = ArchiveManifest::new(crate::formats::detect::ArchiveType::Tar);
        for name in [&b"a\xffb"[..], &b"a\xfeb"[..]] {
            let path = PathBuf::from(OsStr::from_bytes(name));
            manifest.add_entry(ArchiveEntry::new(path, file())).unwrap();
        }
        let config = link_config();
        let report = verify_with_tree(
            &manifest,
            &config,
            &ArchiveStructure::of_manifest(&manifest),
            None,
            |root| {
                VirtualTree::new(
                    root,
                    LandingLimits::of(PathModel::Host, &config),
                    NodeBudget::from_config(&config),
                    CollisionRecording::Record,
                )
            },
        );
        assert!(
            report
                .issues()
                .iter()
                .all(|i| i.category() != IssueCategory::NameCollision),
            "{:?}",
            report.issues()
        );
    }

    fn collisions(report: &VerificationReport) -> Vec<IssueSeverity> {
        report
            .issues()
            .iter()
            .filter(|i| i.category() == IssueCategory::NameCollision)
            .map(super::super::report::VerificationIssue::severity)
            .collect()
    }

    #[test]
    fn hardlink_over_differently_spelled_file_is_not_a_pass() {
        let report = verify_folding(vec![("a.txt", file()), ("A.txt", hardlink_to("a.txt"))]);
        assert_ne!(report.status(), VerificationStatus::Pass);
        assert_eq!(collisions(&report), [IssueSeverity::Medium]);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_over_differently_spelled_file_is_reported_as_mixed() {
        let report = verify_folding(vec![("a", file()), ("A", symlink_to("x"))]);
        assert!(collisions(&report).contains(&IssueSeverity::High));
        assert_eq!(report.status(), VerificationStatus::Fail);
    }

    #[test]
    fn differently_spelled_files_and_directories_with_contents_are_reported() {
        let report = verify_folding(vec![
            ("Images/x", file()),
            ("images/y", file()),
            ("f", file()),
            ("F", file()),
        ]);
        assert_eq!(
            collisions(&report),
            [IssueSeverity::Medium, IssueSeverity::Medium]
        );
        assert_eq!(report.status(), VerificationStatus::Warning);
    }

    #[test]
    fn merged_directories_with_colliding_children_are_never_a_pass() {
        let entries: Vec<_> = (0..50)
            .flat_map(|i| [(format!("a/f{i}"), file()), (format!("A/f{i}"), file())])
            .collect();
        let manifest = manifest_of(
            entries
                .iter()
                .map(|(p, k)| (p.as_str(), k.clone()))
                .collect(),
        );
        let report = verify_with_tree(
            &manifest,
            &link_config(),
            &ArchiveStructure::of_manifest(&manifest),
            None,
            |root| VirtualTree::with_fold(root, ascii_upper),
        );
        assert_eq!(report.status(), VerificationStatus::Warning);
        assert_eq!(report.security_status(), crate::CheckStatus::Warning);
        assert_eq!(
            collisions(&report),
            [IssueSeverity::Medium],
            "reported once"
        );
    }

    #[test]
    fn merged_empty_directories_are_low_and_keep_security_ok() {
        let report = verify_folding(vec![
            ("Dir", ManifestEntryKind::Directory),
            ("dir", ManifestEntryKind::Directory),
        ]);
        assert_eq!(collisions(&report), [IssueSeverity::Low]);
        assert_eq!(report.status(), VerificationStatus::Pass);
        assert_eq!(report.security_status(), crate::CheckStatus::Pass);
    }

    #[test]
    fn empty_directory_merge_is_upgraded_when_an_entry_lands_in_it() {
        let report = verify_folding(vec![
            ("Dir", ManifestEntryKind::Directory),
            ("dir", ManifestEntryKind::Directory),
            ("Dir/f", file()),
        ]);
        assert_eq!(collisions(&report), [IssueSeverity::Medium]);
        assert_eq!(report.status(), VerificationStatus::Warning);
    }

    #[cfg(unix)]
    #[test]
    fn phase_two_resolves_link_path_through_tree() {
        let manifest = manifest_of(vec![
            ("real", ManifestEntryKind::Directory),
            ("alias", symlink_to("real")),
            ("real/t", file()),
            ("alias/h", hardlink_to("real/t")),
            ("again", hardlink_to("real/h")),
        ]);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert!(report.issues().is_empty(), "{:?}", report.issues());
    }

    #[test]
    fn phase_two_reports_absent_hardlink_target() {
        let manifest = manifest_of(vec![("h", hardlink_to("missing"))]);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert!(report.issues().iter().any(|i| {
            i.category() == IssueCategory::InvalidArchive
                && i.message().contains("hardlink target does not exist")
        }));
    }

    #[test]
    fn hardlink_to_a_file_shadowed_by_a_duplicate_symlink_is_not_an_escape() {
        let manifest = manifest_of(vec![
            ("x", file()),
            ("x", symlink_to("y")),
            ("h", hardlink_to("x")),
        ]);
        let report = verify_manifest(&manifest, &link_config(), None);
        let on_hardlink: Vec<_> = report
            .issues()
            .iter()
            .filter(|i| i.entry_path() == Some(Path::new("h")))
            .collect();
        assert!(on_hardlink.is_empty(), "{on_hardlink:?}");
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_through_a_shadowing_symlink_is_still_judged_on_the_file() {
        let manifest = manifest_of(vec![
            ("x", file()),
            ("x", symlink_to("../outside")),
            ("h", hardlink_to("x")),
        ]);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert!(
            report
                .issues()
                .iter()
                .all(|i| i.category() != IssueCategory::HardlinkEscape),
            "{:?}",
            report.issues()
        );
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.entry_path() == Some(Path::new("x")))
        );
    }

    #[test]
    fn phase_two_accepts_target_declared_later() {
        let manifest = manifest_of(vec![("h", hardlink_to("later")), ("later", file())]);
        let report = verify_manifest(&manifest, &link_config(), None);
        assert!(report.issues().is_empty(), "{:?}", report.issues());
    }

    #[test]
    fn phase_one_failure_is_not_reported_again_in_phase_two() {
        let manifest = manifest_of(vec![("t", file()), ("h", hardlink_to("../outside"))]);
        let report = verify_manifest(&manifest, &link_config(), None);
        let escapes = report
            .issues()
            .iter()
            .filter(|i| i.category() == IssueCategory::HardlinkEscape)
            .count();
        assert_eq!(escapes, 1);
    }

    #[test]
    fn test_is_suspicious_extension() {
        assert!(is_suspicious_extension(Path::new("file.exe")));
        assert!(is_suspicious_extension(Path::new("file.dll")));
        assert!(is_suspicious_extension(Path::new("file.sh")));
        assert!(is_suspicious_extension(Path::new("file.bat")));
        assert!(is_suspicious_extension(Path::new("FILE.EXE")));
        assert!(is_suspicious_extension(Path::new("run.Bat")));
        assert!(is_suspicious_extension(Path::new("x.CMD")));
        assert!(!is_suspicious_extension(Path::new("file.txt")));
        assert!(!is_suspicious_extension(Path::new("file.rs")));
    }

    #[test]
    fn test_check_heuristics_executable() {
        let entry = crate::inspection::manifest::ArchiveEntry {
            path: PathBuf::from("test.sh"),
            kind: ManifestEntryKind::File {
                size: Uncompressed(100),
            },
            compression: EntryCompression::Unknown,
            mode: Some(RawMode::new(0o755)),
            modified: None,
            encryption: EntryEncryption::Plain,
        };

        let issues = check_heuristics(&entry);
        assert!(!issues.is_empty());
        assert!(
            issues
                .iter()
                .any(|i| i.category() == IssueCategory::ExecutableFile)
        );
    }

    #[test]
    fn test_check_heuristics_suspicious_extension() {
        let entry = crate::inspection::manifest::ArchiveEntry {
            path: PathBuf::from("malware.exe"),
            kind: ManifestEntryKind::File {
                size: Uncompressed(100),
            },
            compression: EntryCompression::Unknown,
            mode: Some(RawMode::new(0o644)),
            modified: None,
            encryption: EntryEncryption::Plain,
        };

        let issues = check_heuristics(&entry);
        assert!(!issues.is_empty());
        assert!(
            issues
                .iter()
                .any(|i| i.category() == IssueCategory::SuspiciousPath)
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_check_heuristics_non_utf8_name() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let entry = crate::inspection::manifest::ArchiveEntry {
            path: PathBuf::from(OsStr::from_bytes(b"weird-\xFF\xFE-name.txt")),
            kind: ManifestEntryKind::File {
                size: Uncompressed(100),
            },
            compression: EntryCompression::Unknown,
            mode: Some(RawMode::new(0o644)),
            modified: None,
            encryption: EntryEncryption::Plain,
        };

        let issues = check_heuristics(&entry);
        assert!(!issues.is_empty());
        assert!(issues.iter().any(|i| {
            i.category() == IssueCategory::SuspiciousPath && i.severity() == IssueSeverity::Medium
        }));
    }

    // False-positive guard for #528: a plain, valid-UTF8, non-suspicious
    // entry name must not trigger the new non-UTF8-name heuristic.
    #[test]
    fn test_check_heuristics_valid_utf8_name_no_warning() {
        let entry = crate::inspection::manifest::ArchiveEntry {
            path: PathBuf::from("safe/file.txt"),
            kind: ManifestEntryKind::File {
                size: Uncompressed(100),
            },
            compression: EntryCompression::Unknown,
            mode: Some(RawMode::new(0o644)),
            modified: None,
            encryption: EntryEncryption::Plain,
        };

        let issues = check_heuristics(&entry);
        assert!(
            issues.is_empty(),
            "valid UTF-8 name must not trigger any heuristic issue, got: {issues:?}"
        );
    }

    #[test]
    fn test_verify_archive_safe() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = b"safe file content";
        let mut header = tar::Header::new_gnu();
        header.set_path("safe/file.txt").unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let report = verify_archive(temp_file.path(), &config).unwrap();

        assert_eq!(
            report.status(),
            VerificationStatus::Pass,
            "Safe archive should pass verification"
        );
        assert_eq!(report.total_entries(), 1);
        assert_eq!(report.suspicious_entries(), 0);
        assert!(
            report.issues().is_empty(),
            "Safe archive should have no issues"
        );
    }

    #[test]
    fn xl_type_divergence_is_bound_to_its_manifest_entry() {
        use crate::raw_zip::RawEntry;
        use crate::raw_zip::RawZip;
        use crate::raw_zip::SYMLINK_MODE;
        use crate::raw_zip::XL_FIELD_ID;
        use crate::raw_zip::xl_unix_attributes;

        let built = RawZip::new(vec![
            RawEntry::stored("a.txt", b"../../../../tmp/pwned")
                .with_local_unix_host()
                .with_local_extra_field(XL_FIELD_ID, &xl_unix_attributes(SYMLINK_MODE)),
            RawEntry::stored("b.txt", b"plain b\n"),
        ])
        .build();
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&built.bytes).unwrap();
        temp_file.flush().unwrap();

        let report = verify_archive(temp_file.path(), &SecurityConfig::default()).unwrap();

        assert_eq!(report.suspicious_entries(), 1);
        let issue = report
            .issues()
            .iter()
            .find(|i| i.message().contains("xl extra field"))
            .unwrap();
        assert_eq!(issue.entry_path(), Some(Path::new("a.txt")));
    }

    #[test]
    fn zip_finding_after_a_dropped_oversized_entry_names_its_own_entry() {
        use crate::raw_zip::RawEntry;
        use crate::raw_zip::RawZip;
        use crate::raw_zip::SYMLINK_MODE;
        use crate::raw_zip::XL_FIELD_ID;
        use crate::raw_zip::xl_unix_attributes;

        let long_name = "n".repeat(304);
        let built = RawZip::new(vec![
            RawEntry::stored(&long_name, b"long"),
            RawEntry::stored("a.txt", b"../../../../tmp/pwned")
                .with_local_unix_host()
                .with_local_extra_field(XL_FIELD_ID, &xl_unix_attributes(SYMLINK_MODE)),
            RawEntry::stored("b.txt", b"plain b\n"),
        ])
        .build();
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&built.bytes).unwrap();
        temp_file.flush().unwrap();

        let report = verify_archive(temp_file.path(), &SecurityConfig::default()).unwrap();

        let issue = report
            .issues()
            .iter()
            .find(|i| i.message().contains("xl extra field"))
            .unwrap();
        assert_eq!(issue.entry_path(), Some(Path::new("a.txt")));
    }

    #[test]
    fn descriptor_overrun_is_bound_to_its_manifest_entry() {
        use crate::raw_zip::RawEntry;
        use crate::raw_zip::RawZip;
        use crate::raw_zip::Signature;
        use crate::raw_zip::Sizes;

        let built = RawZip::new(vec![
            RawEntry::stored("p.txt", b"plain p\n"),
            RawEntry::stored("a.txt", b"stored a\n")
                .with_descriptor(Signature::Absent, Sizes::Zip32),
            RawEntry::stored("b.txt", b"stored b\n"),
            RawEntry::stored("c.txt", b"stored c\n"),
        ])
        .build();
        let mut temp_file = NamedTempFile::with_suffix(".zip").unwrap();
        temp_file.write_all(&built.bytes).unwrap();
        temp_file.flush().unwrap();

        let report = verify_archive(temp_file.path(), &SecurityConfig::default()).unwrap();

        assert_eq!(report.suspicious_entries(), 1);
        let issue = report
            .issues()
            .iter()
            .find(|i| i.message().contains("data descriptor of entry 1"))
            .unwrap();
        assert_eq!(issue.entry_path(), Some(Path::new("a.txt")));
    }

    // Regression test: verify_archive() must report an oversized entry as a
    // graceful VerificationIssue (Fail status with an itemized report), not
    // abort with a bare error during its internal pre-flight list_archive()
    // call. Before the pre-flight lifted the per-file limit, list_archive()
    // enforcing max_file_size (#396) made this scenario an Err with no
    // report, bypassing verify_entry's existing FileSize handling.
    #[test]
    fn test_verify_archive_oversized_entry_reports_issue_not_error() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = vec![0u8; 1000];
        let mut header = tar::Header::new_gnu();
        header.set_path("big.bin").unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default().with_max_file_size(crate::non_zero!(500));
        let report = verify_archive(temp_file.path(), &config)
            .expect("verify_archive must report oversized entries, not error out");

        assert_eq!(
            report.status(),
            VerificationStatus::Fail,
            "oversized entry must fail verification via a report, not a hard error"
        );
        assert_eq!(report.suspicious_entries(), 1);
        assert!(
            report.issues().iter().any(|i| {
                i.severity() == IssueSeverity::High
                    && i.category() == IssueCategory::QuotaExceeded
                    && i.message().contains("single file size")
            }),
            "expected a High-severity QuotaExceeded FileSize issue, got: {:?}",
            report.issues()
        );
    }

    // #430: a NUL-byte entry path must surface as a VerificationIssue, not a
    // hard `Err` from the verify pre-flight listing.
    #[test]
    fn test_verify_archive_nul_byte_path_reports_issue_not_error() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_pax_nul_path(b"foo\0bar.txt", b"hello"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let report = verify_archive(temp_file.path(), &config)
            .expect("verify_archive must report a NUL-byte entry path, not error out");

        assert_eq!(
            report.status(),
            VerificationStatus::Fail,
            "NUL-byte entry path must fail verification via a report, not a hard error"
        );
        assert_eq!(report.suspicious_entries(), 1);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.message().contains("null bytes")),
            "expected an issue mentioning null bytes, got: {:?}",
            report.issues()
        );
    }

    // Regression test for #528: a TAR entry name that is not valid UTF-8 is
    // stored byte-exact in the manifest and may fail to extract on this
    // filesystem, but previously nothing in the verification pipeline
    // checked for it, so `verify` reported `Pass` for an archive that
    // `extract` would later fail on.
    //
    // Unix-only: the `tar` crate's `bytes2path` requires valid UTF-8 on
    // non-Unix targets (see `tar::header::bytes2path`), so on Windows
    // `entry.path()` itself errors out during listing and `verify_archive`
    // returns `Err` before ever reaching `check_heuristics` — a different,
    // pre-existing cross-platform divergence outside this fix's scope.
    #[cfg(unix)]
    #[test]
    fn test_verify_archive_non_utf8_name_reports_warning_not_pass() {
        use crate::test_utils::tar_with_nonutf8_name;

        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        temp_file
            .write_all(&tar_with_nonutf8_name(b"weird-\xFF\xFE-name.txt", b"hello"))
            .unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let report = verify_archive(temp_file.path(), &config)
            .expect("verify_archive must report a non-UTF8 entry name, not error out");

        assert_eq!(
            report.status(),
            VerificationStatus::Warning,
            "non-UTF8 entry name must surface as a Warning, not silently Pass"
        );
        assert_eq!(
            report.suspicious_entries(),
            1,
            "a Medium+ heuristic issue must be reflected in suspicious_entries, \
             or the report is self-contradictory (Warning with 0 suspicious entries)"
        );
        assert!(
            report.issues().iter().any(|i| {
                i.category() == IssueCategory::SuspiciousPath
                    && i.message().contains("not valid UTF-8")
            }),
            "expected a SuspiciousPath issue mentioning UTF-8, got: {:?}",
            report.issues()
        );
    }

    // Regression test for #430 follow-up (round 3, item 2): a hardlink entry
    // with no link target at all must still surface as a graceful
    // VerificationIssue from verify_archive, not the InvalidArchive hard
    // error that bare `list_archive` now raises (see
    // `test_list_tar_hardlink_missing_target_rejected` in
    // `inspection::list::tests`). `ListPass::VerifyPreflight` lets the
    // missing target through the pre-flight listing pass as `None`;
    // `verify_entry` reports it as a SecurityPolicy issue.
    #[test]
    fn test_verify_archive_hardlink_missing_target_reports_issue_not_error() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Link);
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::Allow;
        let report = verify_archive(temp_file.path(), &config)
            .expect("verify_archive must report a missing hardlink target, not error out");

        assert_eq!(
            report.status(),
            VerificationStatus::Fail,
            "missing hardlink target must fail verification via a report, not a hard error"
        );
        assert_eq!(report.suspicious_entries(), 1);
        assert!(
            report.issues().iter().any(|i| {
                i.category() == IssueCategory::InvalidArchive
                    && i.message().contains("hardlink missing target")
            }),
            "expected an InvalidArchive issue citing the missing target, got: {:?}",
            report.issues()
        );
    }

    fn link_tar(
        entry_type: tar::EntryType,
        names_and_targets: &[(&str, Option<&str>)],
    ) -> NamedTempFile {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        for (name, target) in names_and_targets {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).unwrap();
            header.set_size(0);
            header.set_entry_type(entry_type);
            if let Some(target) = target {
                header.set_link_name(target).unwrap();
            }
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
        }
        temp_file.write_all(&builder.into_inner().unwrap()).unwrap();
        temp_file.flush().unwrap();
        temp_file
    }

    fn hardlink_config(allowed: bool) -> SecurityConfig {
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = crate::Admit::from_allowed(allowed);
        config
    }

    #[test]
    fn test_verify_hardlink_rejected_when_not_allowed() {
        let archive = link_tar(tar::EntryType::Link, &[("link", Some("target.txt"))]);
        let report = verify_archive(archive.path(), &hardlink_config(false)).unwrap();

        assert_eq!(report.status(), VerificationStatus::Fail);
        assert_eq!(report.security_status(), crate::CheckStatus::Fail);
        assert!(report.issues().iter().any(|i| {
            i.category() == IssueCategory::SecurityPolicy
                && i.message().contains("hardlinks not allowed")
        }));
    }

    #[test]
    fn test_verify_hardlink_inside_dest_passes_when_allowed() {
        let archive = link_tar(tar::EntryType::Link, &[("link", Some("target.txt"))]);
        let report = verify_archive(archive.path(), &hardlink_config(true)).unwrap();

        assert!(
            !report.issues().iter().any(|i| i.category().is_security()),
            "got: {:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_hardlink_duplicate_target_passes_when_allowed() {
        let archive = link_tar(
            tar::EntryType::Link,
            &[("a", Some("target.txt")), ("b", Some("target.txt"))],
        );
        let report = verify_archive(archive.path(), &hardlink_config(true)).unwrap();

        assert!(!report.issues().iter().any(|i| i.category().is_security()));
    }

    #[test]
    fn test_verify_hardlink_target_escaping_dest_flagged() {
        let archive = link_tar(tar::EntryType::Link, &[("link", Some("../outside.txt"))]);
        let report = verify_archive(archive.path(), &hardlink_config(true)).unwrap();

        assert_eq!(report.status(), VerificationStatus::Fail);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::HardlinkEscape),
            "got: {:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_hardlink_absolute_target_flagged() {
        let archive = link_tar(tar::EntryType::Link, &[("link", Some("/etc/passwd"))]);
        let report = verify_archive(archive.path(), &hardlink_config(true)).unwrap();

        assert_eq!(report.status(), VerificationStatus::Fail);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::HardlinkEscape),
            "got: {:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_symlink_missing_target_reports_policy_issue() {
        for allowed in [false, true] {
            let archive = link_tar(tar::EntryType::Symlink, &[("link", None)]);
            let mut config = SecurityConfig::default();
            config.allowed.symlinks = crate::Admit::from_allowed(allowed);
            let report = verify_archive(archive.path(), &config).unwrap();

            assert_eq!(report.status(), VerificationStatus::Fail);
            assert!(
                report.issues().iter().any(|i| {
                    i.category() == IssueCategory::InvalidArchive
                        && i.message().contains("symlink missing target")
                }),
                "allowed={allowed}, got: {:?}",
                report.issues()
            );
        }
    }

    #[test]
    fn test_verify_hardlink_missing_target_reports_policy_issue() {
        for allowed in [false, true] {
            let archive = link_tar(tar::EntryType::Link, &[("link", None)]);
            let config = SecurityConfig::default().with_allow_hardlinks(allowed);
            let report = verify_archive(archive.path(), &config).unwrap();

            assert_eq!(report.status(), VerificationStatus::Fail);
            assert!(
                report.issues().iter().any(|i| {
                    i.category() == IssueCategory::InvalidArchive
                        && i.message().contains("hardlink missing target")
                }),
                "allowed={allowed}, got: {:?}",
                report.issues()
            );
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn verify_reports_a_symlink_where_symlinks_cannot_be_created() {
        use crate::error::messages::FfiKind;
        use crate::error::messages::SubCode;

        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("s").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("ok.txt").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();
        let mut file = NamedTempFile::with_suffix(".tar").unwrap();
        file.write_all(&builder.into_inner().unwrap()).unwrap();
        file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_symlinks(true);
        let report = verify_archive(file.path(), &config).unwrap();
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert!(
            report.issues().iter().any(|i| i
                .ffi_kind()
                .and_then(FfiKind::sub_code)
                .map(SubCode::as_str)
                == Some("PLATFORM")),
            "{:?}",
            report.issues()
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn verify_reports_a_bad_link_target_before_missing_symlink_support() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path("s").unwrap();
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("../../out").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();
        let mut file = NamedTempFile::with_suffix(".tar").unwrap();
        file.write_all(&builder.into_inner().unwrap()).unwrap();
        file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_symlinks(true);
        let report = verify_archive(file.path(), &config).unwrap();
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::SymlinkEscape),
            "{:?}",
            report.issues()
        );
    }

    // Note: Full CVE regression tests for path traversal require real malicious
    // archives that cannot be created using the tar crate (it validates paths).
    // Those tests should be added in crates/exarch-core/tests/security/ with
    // pre-built malicious fixtures. This test verifies the workflow works with
    // archives that tar crate accepts.

    #[test]
    fn test_verify_archive_symlink_escape() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut header = tar::Header::new_gnu();
        header.set_path("evil_link").unwrap();
        header.set_size(0);
        header.set_mode(0o777);
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name("/etc/passwd").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        // Default config blocks ALL symlinks, so check that the issue is
        // detected
        let config = SecurityConfig::default();
        let report = verify_archive(temp_file.path(), &config).unwrap();

        assert_eq!(
            report.status(),
            VerificationStatus::Fail,
            "Symlink should fail verification with default config"
        );
        assert_eq!(report.total_entries(), 1);
        assert_eq!(report.suspicious_entries(), 1);
        assert!(!report.issues().is_empty(), "Should detect symlink");

        let has_symlink_issue = report.issues().iter().any(|i| {
            matches!(i.category(), IssueCategory::SecurityPolicy) && i.message().contains("symlink")
        });

        assert!(
            has_symlink_issue,
            "Should have symlink-related issue, got: {:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_archive_setuid_binary() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = b"fake binary";
        let mut header = tar::Header::new_gnu();
        header.set_path("bin/setuid_prog").unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o4755);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let report = verify_archive(temp_file.path(), &config).unwrap();

        assert!(
            !report.issues().is_empty(),
            "Should detect setuid permission issue"
        );
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::InvalidPermissions),
            "Should have InvalidPermissions issue for setuid"
        );
    }

    fn sticky_tar(entry_type: tar::EntryType, name: &str) -> NamedTempFile {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path(name).unwrap();
        header.set_entry_type(entry_type);
        header.set_size(0);
        header.set_mode(0o1755);
        header.set_cksum();
        builder.append(&header, &b""[..]).unwrap();
        temp_file.write_all(&builder.into_inner().unwrap()).unwrap();
        temp_file.flush().unwrap();
        temp_file
    }

    #[test]
    fn test_verify_archive_sticky_file_is_flagged() {
        let tar = sticky_tar(tar::EntryType::Regular, "sticky.txt");

        let report = verify_archive(tar.path(), &SecurityConfig::default()).unwrap();

        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_archive_sticky_directory_is_not_flagged() {
        let tar = sticky_tar(tar::EntryType::Directory, "tmpdir/");

        let report = verify_archive(tar.path(), &SecurityConfig::default()).unwrap();

        assert!(
            report
                .issues()
                .iter()
                .all(|i| i.category() != IssueCategory::InvalidPermissions),
            "{:?}",
            report.issues()
        );
    }

    #[test]
    fn test_verify_archive_executable_file() {
        let mut temp_file = NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let data = b"#!/bin/bash\necho 'hello'";
        let mut header = tar::Header::new_gnu();
        header.set_path("script.sh").unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append(&header, &data[..]).unwrap();

        let archive_data = builder.into_inner().unwrap();
        temp_file.write_all(&archive_data).unwrap();
        temp_file.flush().unwrap();

        let config = SecurityConfig::default();
        let report = verify_archive(temp_file.path(), &config).unwrap();

        assert!(!report.issues().is_empty(), "Should detect executable file");
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::ExecutableFile),
            "Should have ExecutableFile issue"
        );
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::SuspiciousPath),
            "Should have SuspiciousPath issue for .sh extension"
        );
        assert_eq!(
            report.suspicious_entries(),
            0,
            "Info/Low-severity heuristic issues (executable, suspicious extension) must not \
             count toward suspicious_entries — only Medium+ issues do"
        );
    }

    fn cloaked_zip_file() -> NamedTempFile {
        use crate::raw_zip::RawEntry;
        use crate::raw_zip::RawZip;

        let bytes = RawZip::new(vec![
            RawEntry::stored("cron_worker.sh", b"payload").with_central_name("doc_report.pdf"),
        ])
        .build()
        .bytes;
        let mut file = NamedTempFile::with_suffix(".zip").unwrap();
        file.write_all(&bytes).unwrap();
        file.flush().unwrap();
        file
    }

    #[test]
    fn verify_archive_fails_a_cloaked_zip_under_the_default_policy() {
        let file = cloaked_zip_file();
        let report = verify_archive(file.path(), &SecurityConfig::default()).unwrap();
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert_eq!(report.security_status(), crate::CheckStatus::Fail);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::HeaderMismatch)
        );
        assert_eq!(report.total_entries(), 1);
    }

    #[test]
    fn verify_archive_passes_a_cloaked_zip_when_ignored() {
        use crate::ZipConsistencyPolicy;

        let file = cloaked_zip_file();
        let config = SecurityConfig::default().with_zip_consistency(ZipConsistencyPolicy::Ignore);
        let report = verify_archive(file.path(), &config).unwrap();
        assert_eq!(report.status(), VerificationStatus::Pass);
    }

    #[test]
    fn permissive_config_enforces_zip_consistency_too() {
        let file = cloaked_zip_file();
        let report = verify_archive(file.path(), &SecurityConfig::permissive()).unwrap();
        assert_eq!(report.status(), VerificationStatus::Fail);
    }

    #[cfg(unix)]
    #[test]
    fn verify_archive_reports_an_oversized_zip_symlink_target() {
        use crate::test_utils::HOST_SYMLINK_TARGET_BYTES;
        use crate::test_utils::create_zip_with_symlink;

        let bytes = create_zip_with_symlink("link", &"a".repeat(HOST_SYMLINK_TARGET_BYTES + 1));
        let mut file = NamedTempFile::with_suffix(".zip").unwrap();
        file.write_all(&bytes).unwrap();
        file.flush().unwrap();

        let config = SecurityConfig::default().with_allow_symlinks(true);
        let report = verify_archive(file.path(), &config)
            .expect("an oversized target is a report issue, not an error");
        assert_eq!(report.status(), VerificationStatus::Fail);
        assert!(
            report
                .issues()
                .iter()
                .any(|i| i.category() == IssueCategory::InvalidArchive
                    && i.message().contains("file name too long")),
            "{:?}",
            report.issues()
        );
    }
}
