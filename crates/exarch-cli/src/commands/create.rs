//! Create command implementation.

use crate::cli::CreateArgs;
use crate::commands::CommandResult;
use crate::commands::Outcome;
use crate::interrupt;
use crate::operation::Operation;
use crate::output::OutputFormatter;
use crate::output::OutputMode;
use crate::progress::BarLength;
use crate::progress::progress_for;
use exarch_core::CompressionLevel;
use exarch_core::ConfigSetting;
use exarch_core::CreateRequest;
use exarch_core::CreationConfig;
use exarch_core::EntryPattern;
use exarch_core::Limit;
use exarch_core::OutputFile;
use exarch_core::Parallelism;
use exarch_core::non_zero_u64;
use std::num::NonZeroU64;
use std::num::NonZeroUsize;

/// Runs `create`: builds the archive inside the armed interrupt window and
/// prints the report once the window is closed.
///
/// # Errors
///
/// The core failure of the run, or the CLI's own refusal of a flag value.
pub fn execute(
    args: &CreateArgs,
    formatter: &mut dyn OutputFormatter,
    mode: OutputMode,
) -> CommandResult {
    let guard = interrupt::install(&args.output, interrupt::Run::Create, mode);

    let max_file_size: Limit<NonZeroU64> = args
        .max_file_size
        .map(|size| non_zero_u64(ConfigSetting::MaxFileSize, size))
        .transpose()?
        .into();

    // Build config
    let mut config = CreationConfig::default()
        .with_follow_symlinks(args.follow_symlinks)
        .with_include_hidden(args.include_hidden)
        .with_strip_prefix(args.strip_prefix.clone())
        .with_max_file_size(max_file_size)
        .with_preserve_permissions(args.preserve_permissions);
    if let Some(threads) = args.threads {
        config = config.with_parallelism(Parallelism::Threads(NonZeroUsize::from(threads)));
    }
    if let Some(requested) = args.compression_level {
        config = config.with_compression_level(CompressionLevel::try_from(requested)?);
    }

    // Add user exclude patterns to defaults
    for pattern in &args.exclude {
        let pattern = EntryPattern::try_from(pattern.as_str())?;
        config.exclude_patterns.push(pattern);
    }

    let mut progress = progress_for(mode, BarLength::Discover, Operation::Create, &guard);
    let output = if args.force {
        OutputFile::replace(&args.output)
    } else {
        OutputFile::create_new(&args.output)
    };
    let result = CreateRequest::new(&config)
        .with_progress(progress.as_mut())
        .create(&output, &args.sources);
    drop(progress);
    drop(guard);
    let report = result?;

    formatter.format_creation_result(&args.output, &report)?;

    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::JsonFormatter;
    use crate::output::ManifestView;
    use crate::output::OutputFormatter;
    use crate::output::Verbosity;
    use anyhow::Result;
    use exarch_core::ArchiveManifest;
    use exarch_core::CreationReport;
    use exarch_core::ExtractionReport;
    use exarch_core::VerificationReport;
    use std::path::Path;
    use std::path::PathBuf;

    /// Records the creation results `execute` hands over and nothing else.
    #[derive(Default)]
    struct RecordingFormatter {
        created: Vec<(PathBuf, usize)>,
    }

    impl OutputFormatter for RecordingFormatter {
        fn format_extraction_result(&mut self, _: &ExtractionReport) -> Result<()> {
            Ok(())
        }

        fn format_creation_result(&mut self, path: &Path, report: &CreationReport) -> Result<()> {
            self.created.push((path.to_path_buf(), report.files_added));
            Ok(())
        }

        fn format_manifest(
            &mut self,
            _: &ArchiveManifest,
            _: ManifestView,
            _: &crate::output::Dispositions,
        ) -> Result<()> {
            Ok(())
        }

        fn format_verification_report(&mut self, _: &VerificationReport) -> Result<()> {
            Ok(())
        }

        fn format_error(&mut self, _: Operation, _: &anyhow::Error) {}

        fn format_verification_failed(&mut self) {}

        fn format_sandbox(&mut self, _status: &crate::sandbox::SandboxStatus) {}
    }

    /// A directory with one source file, and the arguments that archive it.
    fn one_file_job() -> (tempfile::TempDir, CreateArgs) {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("hello.txt");
        std::fs::write(&src, b"hello").unwrap();
        let args = make_args(tmp.path().join("out.tar.gz"), src);
        (tmp, args)
    }

    fn make_args(output: PathBuf, source: PathBuf) -> CreateArgs {
        CreateArgs {
            output,
            sources: vec![source],
            compression_level: None,
            threads: None,
            follow_symlinks: false,
            include_hidden: false,
            exclude: vec![],
            strip_prefix: None,
            max_file_size: None,
            preserve_permissions: true,
            force: false,
        }
    }

    #[test]
    fn zero_max_file_size_is_refused_as_invalid_configuration() {
        let (_tmp, mut args) = one_file_job();
        args.max_file_size = Some(0);
        let mut formatter = RecordingFormatter::default();

        let err = execute(&args, &mut formatter, OutputMode::Human(Verbosity::Quiet))
            .unwrap_err()
            .contextualize(Operation::Create, &args.output);

        assert!(
            format!("{err:#}").contains("max_file_size must not be zero"),
            "unexpected error: {err:#}"
        );
        assert!(!args.output.exists(), "no archive may be created");
        assert!(formatter.created.is_empty());
    }

    // Regression for #357: the quiet rule belongs to the formatter, so
    // `execute` must not apply it itself.
    #[test]
    fn execute_hands_over_the_result_at_every_verbosity() {
        for verbosity in [Verbosity::Quiet, Verbosity::Normal, Verbosity::Verbose] {
            let (_tmp, args) = one_file_job();
            let mut formatter = RecordingFormatter::default();

            execute(&args, &mut formatter, OutputMode::Human(verbosity)).unwrap();

            assert_eq!(formatter.created, [(args.output, 1)], "{verbosity:?}");
        }
    }

    #[test]
    fn json_formatter_reports_the_created_archive() {
        let (_tmp, args) = one_file_job();
        let mut formatter = JsonFormatter::with_writer(Vec::new());

        execute(&args, &mut formatter, OutputMode::Json).unwrap();

        let json: serde_json::Value = serde_json::from_slice(formatter.writer()).unwrap();
        assert_eq!(json["status"], "success", "{json}");
        assert_eq!(json["data"]["files_added"], 1, "{json}");
    }
}
