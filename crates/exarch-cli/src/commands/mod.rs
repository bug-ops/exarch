//! Command implementations.

use crate::cli::PolicyArgs;
use crate::error::convert_error;
use crate::operation::Operation;
use exarch_core::ArchiveError;
use exarch_core::SecurityConfig;
use std::path::Path;

pub mod completion;
pub mod create;
pub mod extract;
pub mod list;
pub mod verify;

/// How a command that ran to completion ended.
///
/// A successful run that nevertheless has a non-zero status is an outcome,
/// not an error: the exit status is chosen by one exhaustive match in `main`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing to report beyond the command's own output.
    Ok,
    /// The verification report has `Fail` status.
    VerifyFailed,
    /// `verify --strict` found a warning.
    StrictWarning,
}

/// Why a command failed.
///
/// A core failure is kept apart from the CLI's own errors so `main` can give
/// it the archive name and the hints of the operation exactly once; an
/// `anyhow` error already carries the context its producer chose.
#[derive(Debug)]
pub enum CommandError {
    /// An error returned by `exarch-core`, not yet given CLI context.
    Core(ArchiveError),
    /// An error the CLI built or already contextualized.
    Other(anyhow::Error),
}

impl From<ArchiveError> for CommandError {
    fn from(err: ArchiveError) -> Self {
        Self::Core(err)
    }
}

impl From<anyhow::Error> for CommandError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

impl CommandError {
    /// The error `main` reports for `operation` on `archive`.
    pub fn contextualize(self, operation: Operation, archive: &Path) -> anyhow::Error {
        match self {
            Self::Core(err) => convert_error(operation, err, archive),
            Self::Other(err) => err,
        }
    }
}

/// What a command returns.
pub type CommandResult = Result<Outcome, CommandError>;

/// The configuration `policy` describes on top of `base`.
///
/// The selection is applied last because core checks it against the path-depth
/// limit, so a command that declares `--max-path-depth` sets it on `base`.
///
/// # Errors
///
/// `InvalidConfiguration` naming the setting of the flag core refuses.
pub fn security_config(
    policy: &PolicyArgs,
    base: SecurityConfig,
) -> Result<SecurityConfig, ArchiveError> {
    let mut config = policy.limits.apply(base)?;
    config = policy.links.apply(config);
    config = policy.zip.apply(config);
    config = policy.tar_sparse.apply(config);
    config = policy.repeated.apply(config);
    policy.selection.apply(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use crate::cli::Commands;
    use clap::Parser as _;

    fn extract_flags(extra: &[&str]) -> crate::cli::ExtractArgs {
        let words = ["exarch", "extract", "a.tar"]
            .into_iter()
            .chain(extra.iter().copied());
        let Commands::Extract(args) = Cli::parse_from(words).command else {
            panic!("expected extract command");
        };
        args
    }

    #[test]
    fn tar_sparse_flag_maps_to_the_core_policy() {
        use exarch_core::TarSparsePolicy;
        let policy = |extra: &[&str]| {
            security_config(&extract_flags(extra).policy, SecurityConfig::default())
                .unwrap()
                .tar_sparse
        };
        assert_eq!(policy(&[]), TarSparsePolicy::Refuse);
        assert_eq!(policy(&["--tar-sparse", "refuse"]), TarSparsePolicy::Refuse);
        assert_eq!(policy(&["--tar-sparse", "expand"]), TarSparsePolicy::Expand);
    }

    #[test]
    fn repeated_paths_flag_maps_to_the_core_policy() {
        use exarch_core::RepeatedPaths;
        let config = |extra: &[&str]| {
            security_config(&extract_flags(extra).policy, SecurityConfig::default())
                .unwrap()
                .repeated_paths
        };
        assert_eq!(config(&[]), RepeatedPaths::KeepFirst);
        assert_eq!(
            config(&["--repeated-paths", "keep-first"]),
            RepeatedPaths::KeepFirst
        );
        assert_eq!(
            config(&["--repeated-paths", "refuse"]),
            RepeatedPaths::Refuse
        );
    }
}
