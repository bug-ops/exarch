//! Extract command implementation.

use crate::cli::BannedComponentsArg;
use crate::cli::DecodeReuseArg;
use crate::cli::ExtractArgs;
use crate::cli::ListToken;
use crate::commands::CommandError;
use crate::commands::CommandResult;
use crate::commands::Outcome;
use crate::commands::security_config;
use crate::error::ConflictAdvice;
use crate::error::Unreplaced;
use crate::error::convert_error_with_advice;
use crate::interrupt;
use crate::interrupt::InterruptGuard;
use crate::operation::Flag;
use crate::operation::Operation;
use crate::output::OutputFormatter;
use crate::output::OutputMode;
use crate::password;
use crate::progress::BarLength;
use crate::progress::progress_for;
use crate::sandbox;
use crate::sandbox::CreatedDestination;
use crate::sandbox::DestinationScope;
use crate::sandbox::ExtractPreflight;
use crate::sandbox::ExtractStaging;
use anyhow::Context;
use anyhow::Result;
use exarch_core::ArchiveError;
use exarch_core::ArchiveManifest;
use exarch_core::ArchiveType;
use exarch_core::ConfigProblem;
use exarch_core::ConfigSetting;
use exarch_core::DecodeReuse;
use exarch_core::DestDir;
use exarch_core::DestinationCheck;
use exarch_core::DestinationState;
use exarch_core::DestinationStep;
use exarch_core::ExistingFiles;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ExtractionReport;
use exarch_core::LandingKind;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::ListedArchive;
use exarch_core::ListedExtractOptions;
use exarch_core::MarkPropagation;
use exarch_core::OccupiedBy;
use exarch_core::OccupiedPath;
use exarch_core::OccupiedPaths;
use exarch_core::Password;
use exarch_core::PathComponentName;
use exarch_core::PathOccupant;
use exarch_core::ProgressCallback;
use exarch_core::SecurityConfig;
use exarch_core::Staging as CoreStaging;
use exarch_core::StagingReservation;
use exarch_core::StoredTargets;
use exarch_core::Violation;
use exarch_core::detect_format;
use exarch_core::non_zero_usize;
use std::env;
use std::mem::DropGuard;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

/// Parses the `--allowed-extensions` items into [`Extension`]s: blank items
/// are dropped and the rest are parsed by the core constructor.
///
/// # Errors
///
/// Returns the core refusal, naming the offending item, for an entry that
/// can never match (for example `tar.gz` or `a/b`), and an error when values
/// were given but hold no extension at all (an empty list would allow every
/// extension).
fn parse_extensions(tokens: &[ListToken]) -> Result<ExtensionFilter> {
    if tokens.is_empty() {
        return Ok(ExtensionFilter::Any);
    }
    let parsed = items(tokens)
        .map(|ext| {
            Extension::try_from(ext).with_context(|| {
                format!("invalid {} value {ext:?}", Flag::AllowedExtensions.long())
            })
        })
        .collect::<Result<Vec<_>>>()?;
    ExtensionFilter::only(parsed)
        .with_context(|| format!("{} names no extension", Flag::AllowedExtensions.long()))
}

fn items(tokens: &[ListToken]) -> impl Iterator<Item = &str> {
    tokens.iter().filter_map(|token| match token {
        ListToken::Item(item) => Some(item.as_str()),
        ListToken::Empty | ListToken::Blank => None,
    })
}

/// The ban list `--banned-component` asks for: `None` keeps the default list.
///
/// A lone empty value (`--banned-component ""`) is the documented idiom for
/// disabling the default ban list. Any other list must name a component, so a
/// typo such as `,` can never switch the bans off.
///
/// # Errors
///
/// Returns the core refusal, naming the offending value, for a component that
/// can never equal a single path component (for example `a/b` or `..`), and
/// an error for a list that names no component other than a lone `""`.
fn banned_components(tokens: &[ListToken]) -> Result<Option<Vec<PathComponentName>>> {
    match BannedComponentsArg::of(tokens) {
        BannedComponentsArg::Default => Ok(None),
        BannedComponentsArg::Replace(tokens) if tokens == [ListToken::Empty] => {
            Ok(Some(Vec::new()))
        }
        BannedComponentsArg::Replace(tokens) => {
            let components = items(&tokens)
                .map(|component| {
                    PathComponentName::try_from(component).with_context(|| {
                        format!(
                            "invalid {} value {component:?}",
                            Flag::BannedComponent.long()
                        )
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            if components.is_empty() {
                return Err(anyhow::Error::new(ArchiveError::InvalidConfiguration {
                    setting: ConfigSetting::BannedPathComponent,
                    problem: ConfigProblem::Empty,
                })
                .context(format!(
                    "{} names no component",
                    Flag::BannedComponent.long()
                )));
            }
            Ok(Some(components))
        }
    }
}

/// The configuration the flags of `extract` describe on top of `base`.
///
/// # Errors
///
/// `InvalidConfiguration` naming the setting of the flag core refuses.
fn extract_config(
    args: &ExtractArgs,
    base: SecurityConfig,
) -> Result<SecurityConfig, ArchiveError> {
    let base = match args.max_path_depth {
        Some(depth) => {
            base.with_max_path_depth(non_zero_usize(ConfigSetting::MaxPathDepth, depth)?)
        }
        None => base,
    };
    args.parallel.apply(security_config(&args.policy, base)?)
}

/// Lists the archive before extraction: for conflict detection and the entry
/// count that drives the progress bar. Extraction reads link targets itself, so
/// the listing decodes 7z ones only where [`targets_to_judge`] says the
/// destination check needs them.
///
/// A run in place also has the listing judge `output_dir`, so a path already
/// occupied there is reported when extraction would meet it before what failed
/// the listing. A staged run writes into an empty directory.
///
/// Every failure keeps the category message and hint extraction would give the
/// same error, since that is the error the user has to act on. The pass polls
/// `watcher` per entry, so a stop request cancels it instead of waiting for
/// the whole listing.
fn list_for_extract(
    archive: &Path,
    output_dir: &Path,
    config: &SecurityConfig,
    reuse: DecodeReuse,
    password: Option<Arc<Password>>,
    mode: WriteMode,
    watcher: &mut dyn ProgressCallback,
) -> Result<ListedArchive> {
    let targets = targets_to_judge(mode, config, output_dir);
    let list =
        |existing_files, password: Option<Arc<Password>>, watcher: &mut dyn ProgressCallback| {
            let options = ListOptions::default()
                .with_stored_targets(targets)
                .with_existing_files(existing_files);
            let request = ListRequest::new(config)
                .with_options(options)
                .with_progress(watcher)
                .with_password(password);
            if mode.stages() {
                request.for_extraction(archive, reuse)
            } else {
                request.for_extraction_into(archive, output_dir, reuse)
            }
        };
    let existing_files = mode.effective_existing_files();
    list(existing_files, password.clone(), &mut *watcher).map_err(|err| {
        let advised = match (mode, &err) {
            (
                WriteMode::Safe,
                ArchiveError::DestinationOccupied {
                    by: OccupiedBy::Existing,
                    ..
                },
            ) => {
                advice_after_relisting(list(ExistingFiles::Overwrite, password, watcher).map(drop))
            }
            _ => Ok(mode.write_advice()),
        };
        let (err, advice) = match advised {
            Ok(advice) => (err, advice),
            Err(stopped) => (stopped, mode.write_advice()),
        };
        convert_error_with_advice(Operation::Extract, err, archive, &advice)
    })
}

/// Whether the list pass reads the link targets a 7z archive keeps in entry
/// data: only the check of a destination that already holds something follows
/// links, and only a run in place that makes them is checked. It costs a second
/// decode of the blocks that hold them.
fn targets_to_judge(mode: WriteMode, config: &SecurityConfig, output_dir: &Path) -> StoredTargets {
    if !mode.stages() && config.allowed.symlinks.is_allowed() && output_dir.exists() {
        StoredTargets::Read
    } else {
        StoredTargets::Skip
    }
}

/// Whether `archive` is a TAR stream, the only family whose list pass costs a
/// second decode; ZIP and 7z list from their headers, and their list pass also
/// carries header-level diagnostics that extraction reports differently.
fn is_tar_archive(archive: &Path) -> bool {
    detect_format(archive).is_ok_and(ArchiveType::is_tar)
}

/// Number of entries the progress bar counts: every entry extraction lands.
fn listed_entry_count(manifest: &ArchiveManifest, config: &SecurityConfig) -> usize {
    manifest
        .landings(config)
        .filter(|landing| matches!(landing.kind(), LandingKind::Entry(_)))
        .count()
}

/// How `--force` and `--atomic` combine, resolved once from the arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteMode {
    /// Neither flag: existing files are conflicts and are refused up front.
    Safe,
    /// `--force`: existing files are overwritten in place.
    Force,
    /// `--atomic`: extraction is staged and renamed into place on success.
    Atomic,
    /// Both: staged, and swapped over an existing destination directory.
    AtomicReplace,
}

impl WriteMode {
    const fn of(args: &ExtractArgs) -> Self {
        match (args.force, args.atomic) {
            (false, false) => Self::Safe,
            (true, false) => Self::Force,
            (false, true) => Self::Atomic,
            (true, true) => Self::AtomicReplace,
        }
    }

    /// What an interrupted run leaves behind, for the forced-exit hint.
    const fn run(self) -> interrupt::Run {
        match self {
            Self::Safe | Self::Force => interrupt::Run::ExtractInPlace,
            Self::Atomic => interrupt::Run::ExtractAtomic,
            Self::AtomicReplace => interrupt::Run::ExtractReplace,
        }
    }

    const fn sandbox_staging(self) -> ExtractStaging {
        if self.stages() {
            ExtractStaging::Core
        } else {
            ExtractStaging::Destination
        }
    }

    const fn stages(self) -> bool {
        matches!(self, Self::Atomic | Self::AtomicReplace)
    }

    /// What core does with a path the destination already holds.
    const fn existing_files(self) -> ExistingFiles {
        match self {
            Self::Safe => ExistingFiles::Refuse,
            Self::Force | Self::AtomicReplace => ExistingFiles::Overwrite,
            Self::Atomic => ExistingFiles::Skip,
        }
    }

    /// The policy core applies where it writes: a staged extraction into a
    /// new directory refuses where it was asked to skip.
    const fn effective_existing_files(self) -> ExistingFiles {
        match self {
            Self::Atomic => ExistingFiles::Refuse,
            Self::Safe | Self::Force | Self::AtomicReplace => self.existing_files(),
        }
    }

    const fn staging(self) -> CoreStaging {
        match self {
            Self::Safe | Self::Force => CoreStaging::InPlace,
            Self::Atomic => CoreStaging::Atomic,
            Self::AtomicReplace => CoreStaging::AtomicReplace,
        }
    }

    /// The up-front destination check of an unstaged mode; staged modes write
    /// nothing into the destination until the end and need none.
    const fn destination_check(self) -> Option<DestinationCheck> {
        match self {
            Self::Safe => Some(DestinationCheck::Vacant),
            Self::Force => Some(DestinationCheck::Replaceable),
            Self::Atomic | Self::AtomicReplace => None,
        }
    }

    /// The advice for an occupant the write phase refused; where `--force` is
    /// already on it names no subset, since the occupant's maker may be the
    /// archive itself.
    fn write_advice(self) -> ConflictAdvice {
        match self {
            Self::Safe | Self::Atomic => ConflictAdvice::UseForce,
            Self::Force | Self::AtomicReplace => {
                ConflictAdvice::ForceCannotReplace(Unreplaced::All)
            }
        }
    }

    /// Fails with the refusal of this mode's destination check, advised for
    /// what the user can do about it.
    ///
    /// A refused run without `--force` is advised to use it only when
    /// `--force` would replace every occupant; otherwise the hint names the
    /// occupants it does not replace. The error keeps the first refusal's
    /// full conflict list either way.
    fn check_destination(
        self,
        listed: &ListedArchive,
        output_dir: &Path,
        archive: &Path,
    ) -> Result<()> {
        let Some(check) = self.destination_check() else {
            return Ok(());
        };
        let Err(refusal) = listed.check_destination(output_dir, check) else {
            return Ok(());
        };
        let advice = match (self, &refusal) {
            (Self::Safe, ArchiveError::DestinationOccupied { .. }) => advice_after_recheck(
                listed.check_destination(output_dir, DestinationCheck::Replaceable),
            ),
            _ => ConflictAdvice::ForceCannotReplace(Unreplaced::All),
        };
        Err(convert_error_with_advice(
            Operation::Extract,
            refusal,
            archive,
            &advice,
        ))
    }
}

/// The advice for a listing without `--force` that met an existing path, from
/// the same listing under `--force`: a refusal for an occupant there names what
/// is not replaced, and any other outcome means the listing got past them.
///
/// # Errors
///
/// The relisting's own error when a stop request cancelled it: the run was
/// stopped, so that is what it reports.
fn advice_after_relisting(
    relisted: std::result::Result<(), ArchiveError>,
) -> std::result::Result<ConflictAdvice, ArchiveError> {
    Ok(match relisted {
        Err(error) if error.is_cancelled() => return Err(error),
        Err(
            error @ (ArchiveError::DestinationOccupied { .. }
            | ArchiveError::SecurityViolation {
                kind: Violation::ReplacesSymlink { .. },
                ..
            }),
        ) => advice_after_recheck(Err(error)),
        _ => ConflictAdvice::UseForce,
    })
}

/// The advice for a refused run without `--force`, from the re-check that asks
/// whether `--force` would replace what the run met. A symlink is never
/// replaced in place, so it is named exactly; any other refusal is one
/// `--force` meets too, and a path that could not be inspected leaves the
/// unreplaced subset unknown.
fn advice_after_recheck(recheck: std::result::Result<(), ArchiveError>) -> ConflictAdvice {
    match recheck {
        Ok(()) => ConflictAdvice::UseForce,
        Err(ArchiveError::DestinationOccupied { conflicts, .. }) => {
            ConflictAdvice::ForceCannotReplace(Unreplaced::Only(conflicts))
        }
        Err(ArchiveError::SecurityViolation {
            kind: Violation::ReplacesSymlink { rel, .. },
            ..
        }) => ConflictAdvice::ForceCannotReplace(Unreplaced::Only(OccupiedPaths::one(
            OccupiedPath::new(PathBuf::from(&*rel), Some(PathOccupant::Symlink)),
        ))),
        Err(ArchiveError::Io(_) | ArchiveError::DestinationNotAccessible { .. }) => {
            ConflictAdvice::ForceCannotReplace(Unreplaced::Unknown)
        }
        Err(refusal) => ConflictAdvice::ForceRefused(refusal.to_string()),
    }
}

/// Names a refused staging directory as the creation of the destination the
/// user asked for, the step every other front end reports for an in-place run.
fn as_unstaged(error: ArchiveError) -> ArchiveError {
    match error {
        ArchiveError::DestinationNotAccessible {
            path,
            step: DestinationStep::Stage,
            error,
        } => ArchiveError::DestinationNotAccessible {
            path,
            step: DestinationStep::Create,
            error,
        },
        other => other,
    }
}

/// Whether the user asked for a staged run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Requested {
    /// `--atomic`: staging is the behaviour asked for.
    Staged,
    /// Neither staged flag: core stages only as the CLI's implementation of a
    /// fresh in-place destination.
    InPlace,
}

/// Which way an extraction runs, decided once from the write mode, the archive
/// signature and the destination.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtractRoute {
    /// One streaming pass over the archive.
    Stream(Requested),
    /// Extraction from a listing whose destination is checked up front.
    Listed,
}

impl ExtractRoute {
    /// A staged run refuses occupied paths on its own, and a fresh destination
    /// has nothing to conflict with, so neither needs the list pass. Only TAR
    /// streams: its list pass costs a second decode.
    fn decide(args: &ExtractArgs, mode: WriteMode, output_dir: &Path) -> Self {
        if !is_tar_archive(&args.archive) {
            return Self::Listed;
        }
        if mode.stages() {
            Self::Stream(Requested::Staged)
        } else if DestinationState::probe(output_dir) == DestinationState::Fresh {
            Self::Stream(Requested::InPlace)
        } else {
            Self::Listed
        }
    }
}

/// A route together with the stage the run already holds for it, if any.
struct Prepared {
    route: ExtractRoute,
    reservation: Option<Box<StagingReservation>>,
}

/// How an extraction runs, decided once from the write mode and the
/// destination.
enum ExtractPlan {
    /// One streaming pass over the archive; core stages it or refuses
    /// occupied paths as it writes. A `reservation` is the stage the run
    /// already holds.
    Stream {
        options: ExtractionOptions,
        staging: Requested,
        reservation: Option<Box<StagingReservation>>,
    },
    /// Extraction from a listing whose destination was checked up front.
    Listed {
        listed: Box<ListedArchive>,
        options: ListedExtractOptions,
    },
}

impl ExtractPlan {
    fn manifest(&self) -> Option<&ArchiveManifest> {
        match self {
            Self::Listed { listed, .. } => Some(listed.manifest()),
            Self::Stream { .. } => None,
        }
    }

    fn run(
        self,
        archive: &Path,
        output_dir: &Path,
        config: &SecurityConfig,
        password: Option<Arc<Password>>,
        progress: &mut dyn ProgressCallback,
        advice: &ConflictAdvice,
    ) -> Result<ExtractionReport> {
        let result = match self {
            Self::Stream {
                options,
                staging,
                reservation,
            } => {
                let request = ExtractRequest::new(config)
                    .with_options(options)
                    .with_progress(progress)
                    .with_password(password);
                match reservation {
                    Some(reservation) => request.extract_reserved(archive, *reservation),
                    None => request.extract(archive, output_dir),
                }
                .map_err(|err| match staging {
                    Requested::InPlace => as_unstaged(err),
                    Requested::Staged => err,
                })
            }
            Self::Listed { listed, options } => (*listed).extract(output_dir, &options, progress),
        };
        result.map_err(|err| convert_error_with_advice(Operation::Extract, err, archive, advice))
    }
}

fn plan_extraction(
    prepared: Prepared,
    args: &ExtractArgs,
    mode: WriteMode,
    output_dir: &Path,
    config: &SecurityConfig,
    password: Option<Arc<Password>>,
    guard: &InterruptGuard,
) -> Result<ExtractPlan> {
    let reuse = DecodeReuseArg::resolve(args.decode_reuse);
    let marks = MarkPropagation::from(args.mark_propagation);
    let options = |staging: CoreStaging| {
        ExtractionOptions::default()
            .with_staging(staging)
            .with_existing_files(mode.existing_files())
            .with_mark_propagation(marks)
            .with_decode_reuse(reuse)
    };

    let Prepared { route, reservation } = prepared;
    if let ExtractRoute::Stream(requested) = route {
        let staging = match requested {
            Requested::Staged => mode.staging(),
            Requested::InPlace => CoreStaging::Atomic,
        };
        return Ok(ExtractPlan::Stream {
            options: options(staging),
            staging: requested,
            reservation,
        });
    }

    let listed = list_for_extract(
        &args.archive,
        output_dir,
        config,
        reuse,
        password,
        mode,
        &mut guard.watcher(),
    )?;
    mode.check_destination(&listed, output_dir, &args.archive)?;
    Ok(ExtractPlan::Listed {
        listed: Box::new(listed),
        options: ListedExtractOptions::default()
            .with_staging(mode.staging())
            .with_existing_files(mode.existing_files())
            .with_mark_propagation(marks),
    })
}

/// What the run holds for its destination when it is about to be confined.
enum Held {
    /// Nothing of its own: the run is not confined, or writes into a directory
    /// that already existed.
    Nothing,
    /// A reserved stage, which core publishes.
    Stage(Box<StagingReservation>),
    /// The destination, created in an existing parent for the grant to attach
    /// to.
    Created(CreatedDestination),
}

/// Prepares the destination a sandbox grant attaches to, on Linux: a TAR
/// destination that is missing (parent existing) is reserved as a stage (core
/// publishes it, so a failed run discards its output), any other destination is
/// created in place.
fn destination_for_sandbox(
    preflight: Option<&ExtractPreflight>,
    route: ExtractRoute,
    mode: WriteMode,
    output_dir: &Path,
    archive: &Path,
) -> Result<Held, CommandError> {
    if !cfg!(target_os = "linux") || !matches!(preflight, Some(ExtractPreflight::Destination(_))) {
        return Ok(Held::Nothing);
    }
    let advised = |err: ArchiveError| {
        convert_error_with_advice(Operation::Extract, err, archive, &mode.write_advice())
    };
    if route == ExtractRoute::Stream(Requested::InPlace) {
        let reservation =
            StagingReservation::reserve(output_dir).map_err(|err| advised(as_unstaged(err)))?;
        return Ok(Held::Stage(Box::new(reservation)));
    }
    let fresh = DestinationState::probe(output_dir) == DestinationState::Fresh;
    // The grant needs a directory to attach to; core creates it with the same
    // call for an unsandboxed in-place run.
    DestDir::new_or_create(output_dir).map_err(advised)?;
    Ok(fresh
        .then(|| CreatedDestination::record(output_dir))
        .flatten()
        .map_or(Held::Nothing, Held::Created))
}

/// Runs `extract`: plans the extraction, runs it inside the armed interrupt
/// window and prints the report once the window is closed.
///
/// # Errors
///
/// The core failure of the run, or the CLI's own refusal of a flag value.
pub fn execute(
    args: &ExtractArgs,
    formatter: &mut dyn OutputFormatter,
    mode: OutputMode,
) -> CommandResult {
    let output_dir = match &args.output_dir {
        Some(dir) => dir.clone(),
        None => env::current_dir().context("failed to get current directory")?,
    };

    let write_mode = WriteMode::of(args);

    let allowed_extensions = parse_extensions(&args.allowed_extensions)?;

    let base = SecurityConfig::default()
        .with_allow_absolute_paths(args.allow_absolute_paths)
        .with_allow_world_writable(args.allow_world_writable)
        .with_preserve_permissions(args.preserve_permissions)
        .with_allowed_extensions(allowed_extensions);
    let base = match banned_components(&args.banned_components)? {
        Some(components) => base.with_banned_path_components(components),
        None => base,
    };
    let config = extract_config(args, base)?;
    let password = password::read(args.password.source().as_ref())?;
    let preflight = sandbox::preflight_extract(args.sandbox.mode, write_mode.sandbox_staging())
        .map_err(anyhow::Error::new)?;
    if preflight.is_some() {
        sandbox::require_parent(&output_dir)?;
    }
    let pending = interrupt::prepare(&output_dir, write_mode.run(), mode);
    let route = ExtractRoute::decide(args, write_mode, &output_dir);
    let held = destination_for_sandbox(
        preflight.as_ref(),
        route,
        write_mode,
        &output_dir,
        &args.archive,
    )?;
    // The guard removes a destination this run created unless the run succeeds.
    let (reservation, created) = match held {
        Held::Nothing => (None, None),
        Held::Stage(reservation) => (Some(reservation), None),
        Held::Created(created) => (
            None,
            Some(DropGuard::new(created, CreatedDestination::remove_if_empty)),
        ),
    };
    let status = preflight.map(|preflight| match preflight {
        ExtractPreflight::Destination(preflight) => preflight.confine(
            &args.archive,
            reservation
                .as_deref()
                .map(DestinationScope::Reserved)
                .or_else(|| created.as_deref().map(DestinationScope::Created))
                .unwrap_or(DestinationScope::InPlace(&output_dir)),
        ),
        ExtractPreflight::CoreStaged(unconfined) => unconfined.status(),
    });
    sandbox::report(status, formatter).map_err(anyhow::Error::new)?;

    let guard = pending.start();
    let plan = plan_extraction(
        Prepared { route, reservation },
        args,
        write_mode,
        &output_dir,
        &config,
        password.clone(),
        &guard,
    )?;
    let length = plan.manifest().map_or(BarLength::Discover, |manifest| {
        BarLength::Known(listed_entry_count(manifest, &config))
    });
    let mut progress = progress_for(mode, length, Operation::Extract, &guard);
    let result = plan.run(
        &args.archive,
        &output_dir,
        &config,
        password,
        progress.as_mut(),
        &write_mode.write_advice(),
    );
    drop(progress);
    drop(guard);
    let report = result?;
    created.map(DropGuard::dismiss);

    formatter.format_extraction_result(&report)?;

    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_during_the_relisting_is_reported_not_advised() {
        let stopped = advice_after_relisting(Err(ArchiveError::Cancelled));
        assert!(
            stopped.as_ref().is_err_and(ArchiveError::is_cancelled),
            "{stopped:?}"
        );
    }

    #[test]
    fn a_failed_recheck_leaves_the_unreplaced_subset_unknown() {
        let io = || ArchiveError::Io(std::io::Error::other("probe"));
        assert_eq!(
            advice_after_recheck(Err(io())),
            ConflictAdvice::ForceCannotReplace(Unreplaced::Unknown)
        );
        assert_eq!(advice_after_recheck(Ok(())), ConflictAdvice::UseForce);
        let refusal = ArchiveError::HardlinkEscape {
            path: std::path::PathBuf::from("h"),
        };
        let shown = refusal.to_string();
        assert_eq!(
            advice_after_recheck(Err(refusal)),
            ConflictAdvice::ForceRefused(shown)
        );
        let occupied = ArchiveError::DestinationOccupied {
            destination: None,
            conflicts: exarch_core::OccupiedPaths::one(exarch_core::OccupiedPath::new(
                std::path::PathBuf::from("a"),
                None,
            )),
            by: exarch_core::OccupiedBy::Existing,
        };
        assert_eq!(
            advice_after_recheck(Err(occupied)),
            ConflictAdvice::ForceCannotReplace(Unreplaced::Only(exarch_core::OccupiedPaths::one(
                exarch_core::OccupiedPath::new(std::path::PathBuf::from("a"), None)
            )))
        );
    }

    /// The items clap would produce for the given raw flag values.
    fn tokens(raw: &[&str]) -> Vec<ListToken> {
        raw.iter()
            .flat_map(|value| value.split(','))
            .map(|item| {
                if item.is_empty() {
                    ListToken::Empty
                } else if item.trim().is_empty() {
                    ListToken::Blank
                } else {
                    ListToken::Item(item.trim().to_owned())
                }
            })
            .collect()
    }

    fn extension_names(raw: &[&str]) -> Vec<String> {
        parse_extensions(&tokens(raw))
            .unwrap()
            .as_only()
            .map_or_default(|extensions| {
                extensions
                    .as_slice()
                    .iter()
                    .map(|e| e.as_str().to_owned())
                    .collect()
            })
    }

    #[test]
    fn parse_extensions_comma_split() {
        assert_eq!(extension_names(&["zip,tar,gz"]), vec!["zip", "tar", "gz"]);
    }

    #[test]
    fn parse_extensions_strips_leading_dot() {
        assert_eq!(extension_names(&[".zip", ".TAR"]), vec!["zip", "tar"]);
    }

    #[test]
    fn parse_extensions_trims_whitespace() {
        assert_eq!(
            extension_names(&[" zip , tar ", " gz"]),
            vec!["zip", "tar", "gz"]
        );
    }

    #[test]
    fn parse_extensions_lowercases() {
        assert_eq!(extension_names(&["ZIP", "Txt"]), vec!["zip", "txt"]);
    }

    #[test]
    fn parse_extensions_refuses_an_inner_dot() {
        for raw in ["tar.gz", "A.TXT", "a/b"] {
            let err = parse_extensions(&tokens(&[raw])).unwrap_err();
            assert!(format!("{err:#}").contains(raw), "{err:#}");
        }
    }

    #[test]
    fn parse_extensions_empty_input() {
        assert!(extension_names(&[]).is_empty());
    }

    #[test]
    fn parse_extensions_refuses_values_without_any_extension() {
        for raw in [",", " ", ""] {
            assert!(parse_extensions(&tokens(&[raw])).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn parse_extensions_filters_empty_tokens() {
        assert_eq!(extension_names(&["zip,,tar, ,"]), vec!["zip", "tar"]);
    }

    #[test]
    fn parse_extensions_mixed_repeatable_and_comma() {
        assert_eq!(
            extension_names(&["zip,tar", ".GZ"]),
            vec!["zip", "tar", "gz"]
        );
    }

    fn banned_names(raw: &[&str]) -> Option<Vec<String>> {
        banned_components(&tokens(raw))
            .unwrap()
            .map(|c| c.iter().map(|n| n.as_str().to_owned()).collect())
    }

    #[test]
    fn banned_components_absent_keeps_the_default_list() {
        assert_eq!(banned_names(&[]), None);
    }

    #[test]
    fn banned_components_lone_empty_value_disables_the_list() {
        assert_eq!(banned_names(&[""]), Some(Vec::new()));
    }

    #[test]
    fn banned_components_keep_non_empty_entries() {
        assert_eq!(
            banned_names(&[".git", "", ".ssh"]),
            Some(vec![".git".to_owned(), ".ssh".to_owned()])
        );
    }

    #[test]
    fn banned_components_refuse_a_separator() {
        for raw in ["a/b", ".."] {
            let err = banned_components(&tokens(&[raw])).unwrap_err();
            assert!(format!("{err:#}").contains("--banned-component"), "{err:#}");
        }
    }

    #[test]
    fn banned_components_refuse_a_list_without_any_component() {
        for raw in [",", " ", " , "] {
            assert!(banned_components(&tokens(&[raw])).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn banned_components_split_on_commas_and_trim() {
        assert_eq!(
            banned_names(&[".git, .ssh ,,.env"]),
            Some(vec![
                ".git".to_owned(),
                ".ssh".to_owned(),
                ".env".to_owned()
            ])
        );
    }

    #[test]
    fn write_mode_is_resolved_from_both_flags() {
        let mode = |force, atomic| {
            let mut args = extract_args();
            args.force = force;
            args.atomic = atomic;
            WriteMode::of(&args)
        };
        assert_eq!(mode(false, false), WriteMode::Safe);
        assert_eq!(mode(true, false), WriteMode::Force);
        assert_eq!(mode(false, true), WriteMode::Atomic);
        assert_eq!(mode(true, true), WriteMode::AtomicReplace);
        assert!(!WriteMode::Force.stages() && WriteMode::Atomic.stages());
        assert_eq!(WriteMode::Safe.existing_files(), ExistingFiles::Refuse);
        assert_eq!(WriteMode::Force.existing_files(), ExistingFiles::Overwrite);
        assert_eq!(WriteMode::Safe.staging(), CoreStaging::InPlace);
        assert_eq!(
            WriteMode::AtomicReplace.staging(),
            CoreStaging::AtomicReplace
        );
        assert!(WriteMode::Atomic.destination_check().is_none());
        assert_eq!(WriteMode::Safe.run(), interrupt::Run::ExtractInPlace);
        assert_eq!(WriteMode::Force.run(), interrupt::Run::ExtractInPlace);
        assert_eq!(WriteMode::Atomic.run(), interrupt::Run::ExtractAtomic);
        assert_eq!(
            WriteMode::AtomicReplace.run(),
            interrupt::Run::ExtractReplace
        );
    }

    #[test]
    fn the_selection_is_checked_against_the_path_depth_flag() {
        let config = |depth: &str| {
            let args = parsed_args(&["--strip-components", "5", "--max-path-depth", depth]);
            extract_config(&args, SecurityConfig::default())
        };
        assert!(
            config("3").is_err(),
            "strip above the depth limit is refused"
        );
        let within_depth = config("9");
        assert!(within_depth.is_ok(), "{within_depth:?}");
    }

    fn extract_args() -> ExtractArgs {
        parsed_args(&[])
    }

    fn parsed_args(extra: &[&str]) -> ExtractArgs {
        use clap::Parser as _;
        let words = ["exarch", "extract", "a.tar"]
            .into_iter()
            .chain(extra.iter().copied());
        let crate::cli::Commands::Extract(args) = crate::cli::Cli::parse_from(words).command else {
            panic!("expected extract command");
        };
        args
    }
}
