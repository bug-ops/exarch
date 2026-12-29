//! Human-readable output formatter with colors and styling.

use super::Verbosity;
use super::emit_blank;
use super::emit_line;
use super::formatter::Dispositions;
use super::formatter::ManifestView;
use super::formatter::OutputFormatter;
use super::formatter::SizeUnits;
use super::humanize_bytes;
use super::skip_breakdown_lines;
use super::terminal::TerminalEntry;
use super::terminal::TerminalPath;
use super::terminal::TerminalText;
use crate::error::chain_hints;
use crate::error::cli_message;
use crate::error::join_chain;
use crate::error::terminal;
use crate::error::visible_chain;
use crate::operation::Operation;
use crate::sandbox::SandboxStatus;
use anyhow::Result;
use console::Term;
use console::style;
use exarch_core::ArchiveEntry;
use exarch_core::ArchiveManifest;
use exarch_core::CreationReport;
use exarch_core::Disposition;
use exarch_core::ExtractionReport;
use exarch_core::IssueSeverity;
use exarch_core::LinkTarget;
use exarch_core::ManifestEntryKind;
use exarch_core::MarkOutcome;
use exarch_core::MarkState;
use exarch_core::Skips;
use exarch_core::VerificationReport;
use exarch_core::VerificationStatus;
use std::io;
use std::io::Write;
use std::path::Path;

/// Human-readable formatter writing non-error output to `O` and error output
/// to `E`. Defaults to the process stdout/stderr terminals; tests can inject
/// in-memory writers (`with_writers`) to capture output.
pub struct HumanFormatter<O: Write = Term, E: Write = Term> {
    verbosity: Verbosity,
    styler: Styler,
    out: O,
    err: E,
}

impl HumanFormatter<Term, Term> {
    /// Creates a formatter writing to the process stdout/stderr terminals,
    /// with colors auto-detected from the environment.
    pub fn new(verbosity: Verbosity) -> Self {
        Self {
            verbosity,
            styler: Styler::new(console::colors_enabled()),
            out: Term::stdout(),
            err: Term::stderr(),
        }
    }
}

/// Applies the terminal styles of the output, or none when colors are off, so
/// call sites never branch on whether they are enabled.
#[derive(Clone, Copy)]
struct Styler {
    colors: bool,
}

impl Styler {
    const fn new(colors: bool) -> Self {
        Self { colors }
    }

    /// `text` led by a green check mark.
    fn done(self, text: &str) -> String {
        if self.colors {
            format!("{} {text}", style("✓").green().bold())
        } else {
            text.to_owned()
        }
    }

    fn warnings_heading(self) -> String {
        if self.colors {
            style("Warnings:").yellow().bold().to_string()
        } else {
            "Warnings:".to_owned()
        }
    }

    fn error_prefix(self) -> String {
        if self.colors {
            style("Error:").red().bold().to_string()
        } else {
            "Error:".to_owned()
        }
    }

    fn verification_status(self, status: VerificationStatus) -> String {
        let word = status.to_string();
        if !self.colors {
            return word;
        }
        match status {
            VerificationStatus::Pass => style(word).green().bold().to_string(),
            VerificationStatus::Warning => style(word).yellow().bold().to_string(),
            VerificationStatus::Fail => style(word).red().bold().to_string(),
        }
    }

    fn severity(self, severity: IssueSeverity) -> String {
        let word = format!("[{severity}]");
        if !self.colors {
            return word;
        }
        match severity {
            IssueSeverity::Critical => style(word).red().bold().to_string(),
            IssueSeverity::High => style(word).red().to_string(),
            IssueSeverity::Medium => style(word).yellow().to_string(),
            IssueSeverity::Low => style(word).blue().to_string(),
            IssueSeverity::Info => style(word).cyan().to_string(),
        }
    }
}

/// What follows a link's path in the long listing, one text per
/// [`LinkTarget`] state.
///
/// A target that is not a recorded path gets a parenthesised note without
/// `->`, a form no stored target can produce, so it is never mistaken for a
/// recorded one. `None` only for a state added to the `#[non_exhaustive]`
/// [`LinkTarget`] after this match was written, which
/// `every_link_target_state_has_dedicated_text` rejects.
fn dedicated_link_suffix(target: &LinkTarget) -> Option<String> {
    Some(match target {
        LinkTarget::Recorded(path) => format!(" -> {}", TerminalEntry::new(path)),
        LinkTarget::Missing => "  (target missing)".to_owned(),
        LinkTarget::Unread => "  (target not read)".to_owned(),
        LinkTarget::Unreadable => "  (target unreadable)".to_owned(),
        LinkTarget::Oversized { bytes } => format!("  (target too long: {bytes} bytes)"),
        _ => return None,
    })
}

/// The marker after an encrypted entry's path in the long listing.
const fn encryption_suffix(entry: &ArchiveEntry) -> &'static str {
    if entry.is_encrypted() {
        "  (encrypted)"
    } else {
        ""
    }
}

/// What follows an entry's name when a selection is active: where it lands
/// when that differs from its name, or why it is left out. Nothing for the
/// default selection.
fn disposition_suffix(disposition: Option<&Disposition>, name: &Path) -> String {
    match disposition {
        None => String::new(),
        Some(Disposition::Extract(landing)) if landing.as_path() == name => String::new(),
        Some(Disposition::Extract(landing)) => {
            format!("  [lands at {}]", TerminalEntry::new(landing.as_path()))
        }
        Some(Disposition::Skip(kind)) => format!("  [skipped: {kind}]"),
        Some(Disposition::Refuse) => "  [refused]".to_owned(),
        Some(_) => "  [disposition unknown]".to_owned(),
    }
}

fn link_suffix(kind: &ManifestEntryKind) -> String {
    match kind {
        ManifestEntryKind::Symlink { target } | ManifestEntryKind::Hardlink { target } => {
            dedicated_link_suffix(target).unwrap_or_else(|| "  (target state unknown)".to_owned())
        }
        _ => String::new(),
    }
}

impl<O: Write, E: Write> HumanFormatter<O, E> {
    /// Creates a formatter writing to the given writers, with `use_colors`
    /// set explicitly rather than auto-detected — lets tests assert on
    /// deterministic output regardless of TTY state.
    #[cfg(test)]
    pub fn with_writers(out: O, err: E, verbosity: Verbosity, use_colors: bool) -> Self {
        Self {
            verbosity,
            styler: Styler::new(use_colors),
            out,
            err,
        }
    }

    /// Returns a reference to the non-error output writer.
    #[must_use]
    #[cfg(test)]
    pub fn out(&self) -> &O {
        &self.out
    }

    /// Returns a reference to the error output writer.
    #[must_use]
    #[cfg(test)]
    pub fn err(&self) -> &E {
        &self.err
    }

    /// Runs `write` unless the output is quiet.
    fn unless_quiet(&mut self, write: impl FnOnce(&mut Self) -> io::Result<()>) -> Result<()> {
        if self.verbosity != Verbosity::Quiet {
            write(self)?;
        }
        Ok(())
    }

    /// A blank line, the warnings heading and one line per warning.
    fn write_warnings(&mut self, warnings: &[impl std::fmt::Display]) -> io::Result<()> {
        emit_blank(&mut self.out)?;
        emit_line(
            &mut self.out,
            format_args!("{}", self.styler.warnings_heading()),
        )?;
        for warning in warnings {
            emit_line(
                &mut self.out,
                format_args!("  - {}", TerminalText::new(&warning.to_string())),
            )?;
        }
        Ok(())
    }

    /// The one-line summary of mark propagation, nothing when it was not
    /// requested, and a warning line when the outcome is incomplete. A state
    /// without wording here prints its core token.
    fn write_mark_outcome(&mut self, outcome: MarkOutcome) -> io::Result<()> {
        let summary = match outcome {
            MarkOutcome::Propagated { marked, failed } => {
                format!("copied to {marked} items, {failed} failed")
            }
            other => match other.state() {
                MarkState::NotRequested => return Ok(()),
                MarkState::Unmarked => "archive is not marked, nothing copied".to_owned(),
                MarkState::Unreadable => "archive mark unreadable, nothing copied".to_owned(),
                MarkState::UnsupportedPlatform => {
                    "not supported on this platform, nothing copied".to_owned()
                }
                state => state.as_str().to_owned(),
            },
        };
        emit_line(&mut self.out, format_args!("  Download mark: {summary}"))?;
        if outcome.is_incomplete() {
            emit_line(
                &mut self.out,
                format_args!("  warning: some extracted items did not receive the download mark"),
            )?;
        }
        Ok(())
    }

    /// The skip total and, under it, one line per reason that occurred.
    /// `label` pads the total's label to the report's column.
    fn write_skips(&mut self, label: &str, skips: &Skips) -> io::Result<()> {
        if skips.is_empty() {
            return Ok(());
        }
        emit_line(&mut self.out, format_args!("{label}{}", skips.total()))?;
        for line in skip_breakdown_lines(skips) {
            emit_line(&mut self.out, format_args!("{line}"))?;
        }
        Ok(())
    }

    /// Always shown on stderr, even in quiet mode. The command has already
    /// failed, so a stderr that cannot be written has nothing left to change.
    fn emit_error_line(&mut self, message: &str) {
        let _ = emit_line(
            &mut self.err,
            format_args!("{} {message}", self.styler.error_prefix()),
        );
    }

    fn format_number(n: usize) -> String {
        let s = n.to_string();
        let mut result = String::new();
        let mut count = 0;

        for c in s.chars().rev() {
            if count == 3 {
                result.push(',');
                count = 0;
            }
            result.push(c);
            count += 1;
        }

        result.chars().rev().collect()
    }

    fn write_short_manifest(
        &mut self,
        manifest: &ArchiveManifest,
        dispositions: &Dispositions,
    ) -> io::Result<()> {
        for (index, entry) in manifest.entries().iter().enumerate() {
            emit_line(
                &mut self.out,
                format_args!(
                    "{}{}",
                    TerminalEntry::new(&entry.path),
                    disposition_suffix(dispositions.get(index), &entry.path)
                ),
            )?;
        }
        Ok(())
    }

    fn write_long_manifest(
        &mut self,
        manifest: &ArchiveManifest,
        units: SizeUnits,
        dispositions: &Dispositions,
    ) -> io::Result<()> {
        for (index, entry) in manifest.entries().iter().enumerate() {
            let size_str = match units {
                SizeUnits::Human => humanize_bytes(entry.size()),
                SizeUnits::Bytes => entry.size().to_string(),
            };

            let mode_str = entry
                .mode
                .map_or_else(|| "-".to_string(), |m| format!("{:o}", m.get()));

            let type_char = match entry.kind.entry_type() {
                exarch_core::ManifestEntryType::File => "-",
                exarch_core::ManifestEntryType::Directory => "d",
                exarch_core::ManifestEntryType::Symlink => "l",
                exarch_core::ManifestEntryType::Hardlink => "h",
            };

            emit_line(
                &mut self.out,
                format_args!(
                    "{}{:<6} {:>10}  {}{}{}{}",
                    type_char,
                    mode_str,
                    size_str,
                    TerminalEntry::new(&entry.path),
                    link_suffix(&entry.kind),
                    encryption_suffix(entry),
                    disposition_suffix(dispositions.get(index), &entry.path)
                ),
            )?;
        }

        emit_blank(&mut self.out)?;
        let entries = manifest.total_entries();
        emit_line(
            &mut self.out,
            format_args!(
                "Total: {} {}, {}",
                Self::format_number(entries),
                if entries == 1 { "entry" } else { "entries" },
                humanize_bytes(manifest.total_size())
            ),
        )
    }
}

/// Renders `error` and its sources joined by `": "`, the shape of `{:#}`, with
/// control and invisible format characters escaped.
///
/// The CLI's own error objects render from their structured parts, so only
/// archive-derived parts are escaped and their own line breaks stay; every
/// other link of the chain, including `ArchiveError` and `io::Error` sources
/// that carry entry paths, is rendered as a single escaped line.
fn escaped_chain(error: &anyhow::Error) -> String {
    join_chain(&visible_chain(error), |link| {
        cli_message(link).map_or_else(
            || TerminalText::new(&link.to_string()).to_string(),
            |parts| terminal(&parts),
        )
    })
}

impl<O: Write, E: Write> OutputFormatter for HumanFormatter<O, E> {
    fn format_extraction_result(&mut self, report: &ExtractionReport) -> Result<()> {
        self.unless_quiet(|f| {
            emit_line(
                &mut f.out,
                format_args!("{}", f.styler.done("Extraction complete")),
            )?;
            emit_line(
                &mut f.out,
                format_args!(
                    "  Files extracted: {}",
                    Self::format_number(report.files_extracted)
                ),
            )?;
            emit_line(
                &mut f.out,
                format_args!(
                    "  Directories: {}",
                    Self::format_number(report.directories_created)
                ),
            )?;
            emit_line(
                &mut f.out,
                format_args!("  Total size: {}", humanize_bytes(report.bytes_written)),
            )?;

            f.write_skips("  Files skipped: ", &report.skipped)?;
            f.write_mark_outcome(report.mark)?;

            if f.verbosity == Verbosity::Verbose {
                emit_line(
                    &mut f.out,
                    format_args!(
                        "  Symlinks: {}",
                        Self::format_number(report.symlinks_created)
                    ),
                )?;
                emit_line(
                    &mut f.out,
                    format_args!("  Duration: {:?}", report.duration),
                )?;
            }

            if report.has_warnings() {
                f.write_warnings(&report.warnings)?;
            }
            Ok(())
        })
    }

    fn format_creation_result(
        &mut self,
        output_path: &Path,
        report: &CreationReport,
    ) -> Result<()> {
        self.unless_quiet(|f| {
            let created = format!("Archive created: {}", TerminalPath::new(output_path));
            emit_line(&mut f.out, format_args!("{}", f.styler.done(&created)))?;

            emit_blank(&mut f.out)?;
            emit_line(
                &mut f.out,
                format_args!(
                    "  Files added:      {}",
                    Self::format_number(report.files_added)
                ),
            )?;
            emit_line(
                &mut f.out,
                format_args!(
                    "  Directories:      {}",
                    Self::format_number(report.directories_added)
                ),
            )?;
            if f.verbosity == Verbosity::Verbose {
                emit_line(
                    &mut f.out,
                    format_args!(
                        "  Symlinks:         {}",
                        Self::format_number(report.symlinks_added)
                    ),
                )?;
            }
            emit_line(
                &mut f.out,
                format_args!(
                    "  Total size:       {}",
                    humanize_bytes(report.bytes_written)
                ),
            )?;

            if report.bytes_compressed > 0 {
                emit_line(
                    &mut f.out,
                    format_args!(
                        "  Compressed size:  {}",
                        humanize_bytes(report.bytes_compressed)
                    ),
                )?;
                emit_line(
                    &mut f.out,
                    format_args!(
                        "  Compression:      {:.1}%",
                        report.compression_percentage()
                    ),
                )?;
            }

            f.write_skips("  Files skipped:    ", &report.skipped)?;

            if report.has_warnings() {
                f.write_warnings(&report.warnings)?;
            }
            Ok(())
        })
    }

    fn format_verification_failed(&mut self) {
        self.emit_error_line("Archive verification failed");
    }

    fn format_sandbox(&mut self, status: &SandboxStatus) {
        let silent =
            self.verbosity == Verbosity::Quiet && matches!(status, SandboxStatus::Enforced { .. });
        if !silent {
            let _ = emit_line(&mut self.err, format_args!("Sandbox: {status}"));
        }
    }

    fn format_error(&mut self, _operation: Operation, error: &anyhow::Error) {
        let mut text = escaped_chain(error);
        for hint in chain_hints(error, terminal) {
            text.push_str("\nHINT: ");
            text.push_str(&hint);
        }
        self.emit_error_line(&text);
    }

    fn format_manifest(
        &mut self,
        manifest: &ArchiveManifest,
        view: ManifestView,
        dispositions: &Dispositions,
    ) -> Result<()> {
        self.unless_quiet(|f| match view {
            ManifestView::Short => f.write_short_manifest(manifest, dispositions),
            ManifestView::Long(units) => f.write_long_manifest(manifest, units, dispositions),
        })
    }

    fn format_verification_report(&mut self, report: &VerificationReport) -> Result<()> {
        self.unless_quiet(|f| {
            emit_line(
                &mut f.out,
                format_args!(
                    "Archive verification: {}",
                    f.styler.verification_status(report.status())
                ),
            )?;

            emit_line(
                &mut f.out,
                format_args!("  Integrity: {}", report.integrity_status()),
            )?;
            emit_line(
                &mut f.out,
                format_args!("  Security: {}", report.security_status()),
            )?;
            emit_line(
                &mut f.out,
                format_args!(
                    "  Total entries: {}",
                    Self::format_number(report.total_entries())
                ),
            )?;

            if report.suspicious_entries() > 0 {
                emit_line(
                    &mut f.out,
                    format_args!(
                        "  Suspicious entries: {}",
                        Self::format_number(report.suspicious_entries())
                    ),
                )?;
            }

            if !report.issues().is_empty() {
                emit_blank(&mut f.out)?;
                emit_line(&mut f.out, format_args!("Issues:"))?;

                for issue in report.issues() {
                    let severity = f.styler.severity(issue.severity());
                    let message = issue.message();
                    if let Some(path) = issue.entry_path() {
                        emit_line(
                            &mut f.out,
                            format_args!(
                                "  {} {}: {}",
                                severity,
                                TerminalEntry::new(path),
                                TerminalText::new(&message)
                            ),
                        )?;
                    } else {
                        emit_line(
                            &mut f.out,
                            format_args!("  {} {}", severity, TerminalText::new(&message)),
                        )?;
                    }
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FailingWriter;
    use exarch_core::Compressed;
    use exarch_core::Uncompressed;
    use exarch_core::VolumeIdentity;

    fn formatter(verbosity: Verbosity, use_colors: bool) -> HumanFormatter<Vec<u8>, Vec<u8>> {
        HumanFormatter::with_writers(Vec::new(), Vec::new(), verbosity, use_colors)
    }

    fn out_text(f: &HumanFormatter<Vec<u8>, Vec<u8>>) -> String {
        String::from_utf8(f.out().clone()).unwrap()
    }

    fn err_text(f: &HumanFormatter<Vec<u8>, Vec<u8>>) -> String {
        String::from_utf8(f.err().clone()).unwrap()
    }

    type TestFormatter = HumanFormatter<Vec<u8>, Vec<u8>>;

    #[test]
    fn test_format_number_small() {
        assert_eq!(TestFormatter::format_number(0), "0");
        assert_eq!(TestFormatter::format_number(1), "1");
        assert_eq!(TestFormatter::format_number(42), "42");
        assert_eq!(TestFormatter::format_number(999), "999");
    }

    #[test]
    fn test_format_number_thousands() {
        assert_eq!(TestFormatter::format_number(1000), "1,000");
        assert_eq!(TestFormatter::format_number(1234), "1,234");
        assert_eq!(TestFormatter::format_number(9999), "9,999");
    }

    #[test]
    fn test_format_number_millions() {
        assert_eq!(TestFormatter::format_number(1_000_000), "1,000,000");
        assert_eq!(TestFormatter::format_number(1_234_567), "1,234,567");
        assert_eq!(TestFormatter::format_number(42_000_000), "42,000,000");
    }

    #[test]
    fn test_format_number_large() {
        assert_eq!(TestFormatter::format_number(1_000_000_000), "1,000,000,000");
        assert_eq!(
            TestFormatter::format_number(123_456_789_012),
            "123,456,789,012"
        );
        assert_eq!(TestFormatter::format_number(usize::MAX), {
            let s = usize::MAX.to_string();
            let mut result = String::new();
            let mut count = 0;
            for c in s.chars().rev() {
                if count == 3 {
                    result.push(',');
                    count = 0;
                }
                result.push(c);
                count += 1;
            }
            result.chars().rev().collect::<String>()
        });
    }

    fn sample_extraction_report() -> ExtractionReport {
        let mut r = ExtractionReport::new();
        r.files_extracted = 3;
        r.directories_created = 1;
        r.duration = std::time::Duration::from_secs(1);
        r.bytes_written = 2048;
        r
    }

    fn sample_creation_report() -> CreationReport {
        let mut r = CreationReport::new();
        r.files_added = 2;
        r.directories_added = 1;
        r.bytes_written = 1024;
        r.duration = std::time::Duration::from_secs(1);
        r
    }

    #[test]
    fn format_extraction_result_no_colors() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_extraction_result(&sample_extraction_report())
            .unwrap();
        let text = out_text(&f);
        assert!(text.contains("Extraction complete"));
        assert!(
            !text.contains('✓'),
            "no-colors branch must not print the check mark"
        );
        assert!(text.contains("Files extracted: 3"));
        assert!(text.contains("Directories: 1"));
        assert!(text.contains("Total size: 2.0 KiB"));
        assert!(!text.contains("Symlinks:"));
    }

    #[test]
    fn format_extraction_result_with_warnings_and_files_skipped() {
        let mut f = formatter(Verbosity::Normal, false);
        let mut report = sample_extraction_report();
        report.skipped = crate::test_support::skips(2);
        report
            .warnings
            .push(crate::test_support::extraction_warning(
                "skipped 2 entries with disallowed extensions",
            ));
        f.format_extraction_result(&report).unwrap();
        let text = out_text(&f);
        assert!(text.contains("Files skipped: 2"));
        assert!(text.contains("Warnings:"));
        assert!(text.contains("skipped 2 entries with disallowed extensions"));
    }

    #[test]
    fn format_extraction_result_renders_every_narrowing_reason() {
        for reason in exarch_core::NarrowingReason::ALL {
            let mut f = formatter(Verbosity::Normal, false);
            let mut report = sample_extraction_report();
            report
                .warnings
                .push(exarch_core::ExtractionWarning::RootAccessNarrowed { reason: *reason });
            f.format_extraction_result(&report).unwrap();
            let text = out_text(&f);
            assert!(text.contains("Warnings:"), "{reason}");
            assert!(
                text.contains(&format!(
                    "gives less access than the destination it replaced ({reason})"
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn format_extraction_result_no_warnings_section_when_empty() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_extraction_result(&sample_extraction_report())
            .unwrap();
        let text = out_text(&f);
        assert!(!text.contains("Warnings:"));
        assert!(!text.contains("Files skipped:"));
    }

    #[test]
    fn format_extraction_result_verbose() {
        let mut f = formatter(Verbosity::Verbose, false);
        f.format_extraction_result(&sample_extraction_report())
            .unwrap();
        let text = out_text(&f);
        assert!(text.contains("Symlinks: 0"));
        assert!(text.contains("Duration:"));
    }

    #[test]
    fn format_extraction_result_quiet_suppresses_output() {
        let mut f = formatter(Verbosity::Quiet, false);
        f.format_extraction_result(&sample_extraction_report())
            .unwrap();
        assert!(out_text(&f).is_empty());
    }

    #[test]
    fn format_extraction_result_with_colors() {
        let mut f = formatter(Verbosity::Normal, true);
        f.format_extraction_result(&sample_extraction_report())
            .unwrap();
        // A reset escape sits between the styled "✓" and the following
        // literal text, so the two are never byte-adjacent when real ANSI
        // codes are rendered (e.g. under `CLICOLOR_FORCE=1`); strip them
        // before asserting so the check holds regardless of whether colors
        // actually rendered in this environment.
        let text = console::strip_ansi_codes(&out_text(&f)).into_owned();
        assert!(
            text.contains("✓ Extraction complete"),
            "colors branch must prefix the success line with the check mark: {text}"
        );
    }

    #[test]
    fn format_creation_result_no_colors() {
        let mut f = formatter(Verbosity::Normal, false);
        let path = Path::new("out.tar.gz");
        f.format_creation_result(path, &sample_creation_report())
            .unwrap();
        let text = out_text(&f);
        assert!(text.contains("Archive created: out.tar.gz"));
        assert!(text.contains("Files added:      2"));
        assert!(text.contains("Directories:      1"));
        assert!(text.contains("Total size:       1.0 KiB"));
        assert!(!text.contains("Symlinks:"));
    }

    #[test]
    fn format_creation_result_verbose_counts_symlinks() {
        let mut f = formatter(Verbosity::Verbose, false);
        let mut report = sample_creation_report();
        report.symlinks_added = 3;
        f.format_creation_result(Path::new("out.tar.gz"), &report)
            .unwrap();
        assert!(out_text(&f).contains("Symlinks:         3"));
    }

    #[test]
    fn format_creation_result_with_compression_and_warnings() {
        let mut f = formatter(Verbosity::Normal, false);
        let mut report = sample_creation_report();
        report.bytes_compressed = 512;
        report.skipped = crate::test_support::skips(1);
        report.warnings.push(crate::test_support::creation_warning(
            "skipped a broken symlink",
        ));
        f.format_creation_result(Path::new("out.tar.gz"), &report)
            .unwrap();
        let text = out_text(&f);
        assert!(text.contains("Compressed size:  512 B"));
        assert!(text.contains("Compression:"));
        assert!(text.contains("Files skipped:    1"));
        assert!(text.contains("Warnings:"));
        assert!(text.contains("skipped a broken symlink"));
    }

    #[test]
    fn format_creation_result_quiet_suppresses_output() {
        let mut f = formatter(Verbosity::Quiet, false);
        f.format_creation_result(Path::new("out.tar.gz"), &sample_creation_report())
            .unwrap();
        assert!(out_text(&f).is_empty());
    }

    #[test]
    fn format_error_writes_to_stderr_not_stdout() {
        let mut f = formatter(Verbosity::Normal, false);
        let err = anyhow::anyhow!(exarch_core::ArchiveError::ZipBomb(
            exarch_core::ZipBombDetails::new(
                exarch_core::ZipBombScope::Entry,
                Compressed(1000),
                Uncompressed(1_000_000)
            )
        ));
        f.format_error(Operation::Extract, &err);
        assert!(out_text(&f).is_empty());
        let text = err_text(&f);
        assert!(text.starts_with("Error: "));
        assert!(!text.contains('{'), "human errors are plain text, not JSON");
    }

    // `format_error`'s two branches emit the identical literal "Error: " prefix
    // (unlike the extraction/verification branches, which use different
    // literals) — the only actual difference is the ANSI escape codes that
    // `style(..)` emits, and those are gated on console's *global*
    // `colors_enabled()`, not on `HumanFormatter::use_colors`. Force the
    // global flag for the duration of this test (nextest runs each test in
    // its own process, so this cannot leak into other tests) to make the
    // color branch observably different from the no-colors branch.
    #[test]
    fn format_error_with_colors() {
        let previous = console::colors_enabled();
        console::set_colors_enabled(true);

        let mut f = formatter(Verbosity::Normal, true);
        let err = anyhow::anyhow!("boom");
        f.format_error(Operation::Extract, &err);

        console::set_colors_enabled(previous);

        let text = err_text(&f);
        assert!(text.contains("boom"));
        assert!(
            text.contains("\x1b["),
            "colors branch must emit ANSI escape codes when colors are enabled: {text:?}"
        );
    }

    #[test]
    fn format_error_ignores_quiet() {
        let mut f = formatter(Verbosity::Quiet, false);
        let err = anyhow::anyhow!("boom");
        f.format_error(Operation::Extract, &err);
        assert!(err_text(&f).contains("boom"));
    }

    fn sample_manifest() -> ArchiveManifest {
        use exarch_core::ArchiveEntry;
        use exarch_core::ArchiveType;
        use exarch_core::ManifestEntryKind;

        let mut file = ArchiveEntry::new(
            std::path::PathBuf::from("file.txt"),
            ManifestEntryKind::File {
                size: exarch_core::Uncompressed(1024),
            },
        );
        file.mode = Some(exarch_core::RawMode::new(0o644));
        let mut link = ArchiveEntry::new(
            std::path::PathBuf::from("link.txt"),
            ManifestEntryKind::Symlink {
                target: exarch_core::LinkTarget::Recorded(std::path::PathBuf::from("file.txt")),
            },
        );
        link.mode = Some(exarch_core::RawMode::new(0o777));

        let directory = ArchiveEntry::new(
            std::path::PathBuf::from("dir"),
            ManifestEntryKind::Directory,
        );

        let mut manifest = ArchiveManifest::new(ArchiveType::TarGz);
        manifest.add_entry(file).unwrap();
        manifest.add_entry(link).unwrap();
        manifest.add_entry(directory).unwrap();
        manifest
    }

    #[test]
    fn format_manifest_short_lists_paths_only() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &sample_manifest(),
            ManifestView::Short,
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("file.txt"));
        assert!(text.contains("link.txt"));
        assert!(!text.contains("Total:"));
    }

    #[test]
    fn format_manifest_short_quiet_suppresses_output() {
        let mut f = formatter(Verbosity::Quiet, false);
        f.format_manifest(
            &sample_manifest(),
            ManifestView::Short,
            &Dispositions::none(),
        )
        .unwrap();
        assert!(out_text(&f).is_empty());
    }

    #[test]
    fn format_manifest_long_human_readable_size() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &sample_manifest(),
            ManifestView::Long(SizeUnits::Human),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("1.0 KiB"));
        assert!(text.contains("Total: 3 entries, 1.0 KiB"), "{text}");
    }

    #[test]
    fn format_manifest_long_counts_one_entry_in_the_singular() {
        let mut manifest = ArchiveManifest::new(exarch_core::ArchiveType::Tar);
        manifest
            .add_entry(exarch_core::ArchiveEntry::new(
                std::path::PathBuf::from("dir"),
                exarch_core::ManifestEntryKind::Directory,
            ))
            .unwrap();
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &manifest,
            ManifestView::Long(SizeUnits::Human),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("Total: 1 entry, "), "{text}");
    }

    #[test]
    fn format_manifest_long_raw_size() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &sample_manifest(),
            ManifestView::Long(SizeUnits::Bytes),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("1024"));
    }

    #[test]
    fn format_manifest_long_shows_symlink_target() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &sample_manifest(),
            ManifestView::Long(SizeUnits::Human),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("link.txt -> file.txt"));
    }

    #[test]
    fn format_manifest_long_marks_links_without_a_target() {
        use exarch_core::ArchiveEntry;
        use exarch_core::ArchiveType;
        use exarch_core::ManifestEntryKind;

        let mut manifest = ArchiveManifest::new(ArchiveType::SevenZ);
        for (path, target) in [
            ("unread", exarch_core::LinkTarget::Unread),
            ("unreadable", exarch_core::LinkTarget::Unreadable),
            (
                "spoof",
                exarch_core::LinkTarget::Recorded(std::path::PathBuf::from("<not read>")),
            ),
        ] {
            manifest
                .add_entry(ArchiveEntry::new(
                    std::path::PathBuf::from(path),
                    ManifestEntryKind::Symlink { target },
                ))
                .unwrap();
        }

        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &manifest,
            ManifestView::Long(SizeUnits::Bytes),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("unread  (target not read)"), "{text}");
        assert!(text.contains("unreadable  (target unreadable)"), "{text}");
        assert!(text.contains("spoof -> <not read>"), "{text}");
    }

    #[test]
    fn every_link_target_state_has_dedicated_text() {
        use exarch_core::LinkTarget;

        let samples = [
            LinkTarget::Recorded(std::path::PathBuf::from("t")),
            LinkTarget::Missing,
            LinkTarget::Unread,
            LinkTarget::Unreadable,
            LinkTarget::Oversized { bytes: 5000 },
        ];
        let texts: Vec<String> = samples
            .iter()
            .map(|t| dedicated_link_suffix(t).unwrap_or_default())
            .collect();
        assert!(
            texts.iter().all(|t| !t.is_empty()),
            "a state took the wildcard arm"
        );
        for (i, a) in texts.iter().enumerate() {
            for b in &texts[i + 1..] {
                assert_ne!(a, b, "two states render alike");
            }
        }
        assert!(texts[1].contains("missing"), "{texts:?}");
        assert!(texts[4].contains("5000"), "{texts:?}");
    }

    #[test]
    fn format_manifest_long_shows_hardlink_target() {
        use exarch_core::ArchiveEntry;
        use exarch_core::ArchiveType;
        use exarch_core::ManifestEntryKind;

        let mut hard = ArchiveEntry::new(
            std::path::PathBuf::from("hard.txt"),
            ManifestEntryKind::Hardlink {
                target: exarch_core::LinkTarget::Recorded(std::path::PathBuf::from("original.txt")),
            },
        );
        hard.mode = Some(exarch_core::RawMode::new(0o644));
        let mut manifest = ArchiveManifest::new(ArchiveType::TarGz);
        manifest.add_entry(hard).unwrap();

        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &manifest,
            ManifestView::Long(SizeUnits::Human),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(text.contains("hard.txt -> original.txt"));
    }

    #[test]
    fn format_manifest_long_quiet_suppresses_output() {
        let mut f = formatter(Verbosity::Quiet, false);
        f.format_manifest(
            &sample_manifest(),
            ManifestView::Long(SizeUnits::Human),
            &Dispositions::none(),
        )
        .unwrap();
        assert!(out_text(&f).is_empty());
    }

    fn sample_verification_report() -> VerificationReport {
        use exarch_core::ArchiveEntry;
        use exarch_core::ArchiveType;
        use exarch_core::ManifestEntryKind;

        let mut manifest = ArchiveManifest::new(ArchiveType::TarGz);
        for i in 0..5 {
            let path = std::path::PathBuf::from(format!("f{i}.txt"));
            let entry = ArchiveEntry::new(
                path,
                ManifestEntryKind::File {
                    size: exarch_core::Uncompressed(0),
                },
            );
            manifest.add_entry(entry).unwrap();
        }
        VerificationReport::from_entry_issues(&manifest, |_| Vec::new())
    }

    #[test]
    fn format_verification_report_pass_no_colors() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_verification_report(&sample_verification_report())
            .unwrap();
        let text = out_text(&f);
        assert!(text.contains("Archive verification: PASS\n"));
        assert!(
            !text.contains("PASSED"),
            "the word must not change with colors: {text}"
        );
        assert!(text.contains("Total entries: 5"));
    }

    #[test]
    fn format_verification_report_with_colors() {
        let mut f = formatter(Verbosity::Normal, true);
        f.format_verification_report(&sample_verification_report())
            .unwrap();
        let text = console::strip_ansi_codes(&out_text(&f)).into_owned();
        assert!(
            text.contains("Archive verification: PASS\n"),
            "colors must style the same word, not reword it: {text}"
        );
    }

    #[test]
    fn format_verification_report_quiet_suppresses_output() {
        let mut f = formatter(Verbosity::Quiet, false);
        f.format_verification_report(&sample_verification_report())
            .unwrap();
        assert!(out_text(&f).is_empty());
    }

    const HOSTILE: &str = "ev\x1b[2Jil\x07\n\u{9b}x";
    const HOSTILE_ESCAPED: &str = "ev\\x1b[2Jil\\x07\\x0a\\x9bx";

    fn hostile_manifest() -> ArchiveManifest {
        use exarch_core::ArchiveEntry;
        use exarch_core::ArchiveType;

        let mut manifest = ArchiveManifest::new(ArchiveType::TarGz);
        manifest
            .add_entry(ArchiveEntry::new(
                std::path::PathBuf::from(HOSTILE),
                ManifestEntryKind::Symlink {
                    target: exarch_core::LinkTarget::Recorded(std::path::PathBuf::from(HOSTILE)),
                },
            ))
            .unwrap();
        manifest
    }

    #[test]
    fn format_manifest_short_escapes_control_characters() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &hostile_manifest(),
            ManifestView::Short,
            &Dispositions::none(),
        )
        .unwrap();
        assert_eq!(out_text(&f), format!("{HOSTILE_ESCAPED}\n"));
    }

    #[test]
    fn format_manifest_long_escapes_path_and_link_target() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_manifest(
            &hostile_manifest(),
            ManifestView::Long(SizeUnits::Bytes),
            &Dispositions::none(),
        )
        .unwrap();
        let text = out_text(&f);
        assert!(
            text.contains(&format!("{HOSTILE_ESCAPED} -> {HOSTILE_ESCAPED}")),
            "{text:?}"
        );
        assert!(!text.contains('\x1b') && !text.contains('\x07') && !text.contains('\u{9b}'));
        assert_eq!(text.lines().count(), 3, "{text:?}");
    }

    #[test]
    fn format_verification_report_escapes_issue_path_and_message() {
        use exarch_core::VerificationIssue;

        let mut f = formatter(Verbosity::Normal, false);
        let report = VerificationReport::from_entry_issues(&hostile_manifest(), |entry| {
            vec![VerificationIssue::from_error(
                &exarch_core::ArchiveError::PathTraversal {
                    path: std::path::PathBuf::from(HOSTILE),
                },
                Some(entry.path.clone()),
            )]
        });
        f.format_verification_report(&report).unwrap();
        let text = out_text(&f);
        assert!(
            text.contains(&format!(
                "{HOSTILE_ESCAPED}: Path traversal detected: {HOSTILE_ESCAPED}"
            )),
            "{text:?}"
        );
        assert!(!text.contains('\x1b') && !text.contains('\u{9b}'));
    }

    #[test]
    fn format_extraction_and_creation_warnings_escape_control_characters() {
        let mut f = formatter(Verbosity::Normal, false);
        let mut report = sample_extraction_report();
        report
            .warnings
            .push(crate::test_support::extraction_warning(HOSTILE));
        f.format_extraction_result(&report).unwrap();
        let mut creation = sample_creation_report();
        creation
            .warnings
            .push(crate::test_support::creation_warning(HOSTILE));
        f.format_creation_result(Path::new(HOSTILE), &creation)
            .unwrap();
        let text = out_text(&f);
        assert_eq!(text.matches(HOSTILE_ESCAPED).count(), 3, "{text:?}");
        assert!(!text.contains('\x1b') && !text.contains('\u{9b}'));
    }

    #[test]
    fn format_error_escapes_archive_and_io_sources_but_keeps_cli_block_lines() {
        use crate::error::convert_error;
        use crate::operation::Operation;

        let mut f = formatter(Verbosity::Normal, false);
        let io = std::io::Error::other(format!("cannot write {HOSTILE}"));
        let err = convert_error(
            Operation::Extract,
            exarch_core::ArchiveError::Io(io),
            Path::new("a\x1b.tar"),
        );
        f.format_error(Operation::Extract, &err);
        let text = err_text(&f);
        assert!(text.contains("Failed to process 'a\\x1b.tar'"), "{text:?}");
        assert!(text.contains(HOSTILE_ESCAPED), "{text:?}");
        assert!(
            !text.contains('\x1b') && !text.contains('\u{9b}'),
            "{text:?}"
        );

        let err = convert_error(
            Operation::Extract,
            exarch_core::ArchiveError::PathTraversal {
                path: std::path::PathBuf::from(HOSTILE),
            },
            Path::new("a.tar"),
        );
        let mut f = formatter(Verbosity::Normal, false);
        f.format_error(Operation::Extract, &err);
        let text = err_text(&f);
        assert!(
            text.contains(": path traversal detected: ")
                && text
                    .trim_end()
                    .lines()
                    .last()
                    .is_some_and(|l| l.starts_with("HINT: ")),
            "the hint comes last, on its own line: {text:?}"
        );
        assert!(text.contains(HOSTILE_ESCAPED), "{text:?}");
        assert!(
            !text.contains('\x1b') && !text.contains('\u{9b}'),
            "{text:?}"
        );
    }

    #[test]
    fn format_error_plain_message_newline_is_escaped() {
        let mut f = formatter(Verbosity::Normal, false);
        f.format_error(Operation::Extract, &anyhow::anyhow!("a\nb"));
        assert_eq!(err_text(&f), "Error: a\\x0ab\n");
    }

    fn failing_formatter(kind: io::ErrorKind) -> HumanFormatter<FailingWriter, Vec<u8>> {
        HumanFormatter::with_writers(FailingWriter(kind), Vec::new(), Verbosity::Normal, false)
    }

    #[test]
    fn a_failed_stdout_write_fails_every_result_kind() {
        let mut f = failing_formatter(io::ErrorKind::StorageFull);
        assert!(
            f.format_extraction_result(&sample_extraction_report())
                .is_err()
        );
        assert!(
            f.format_creation_result(Path::new("o.tar"), &sample_creation_report())
                .is_err()
        );
        assert!(
            f.format_manifest(
                &sample_manifest(),
                ManifestView::Short,
                &Dispositions::none()
            )
            .is_err()
        );
        assert!(
            f.format_manifest(
                &sample_manifest(),
                ManifestView::Long(SizeUnits::Bytes),
                &Dispositions::none()
            )
            .is_err()
        );
        assert!(
            f.format_verification_report(&sample_verification_report())
                .is_err()
        );
    }

    #[test]
    fn a_closed_stdout_is_not_a_failure() {
        let mut f = failing_formatter(io::ErrorKind::BrokenPipe);
        assert!(
            f.format_manifest(
                &sample_manifest(),
                ManifestView::Short,
                &Dispositions::none()
            )
            .is_ok(),
            "a reader that stopped reading is not an error"
        );
    }

    #[test]
    fn quiet_output_never_touches_a_failing_stdout() {
        let mut f = HumanFormatter::with_writers(
            FailingWriter(io::ErrorKind::StorageFull),
            Vec::new(),
            Verbosity::Quiet,
            false,
        );
        assert!(
            f.format_extraction_result(&sample_extraction_report())
                .is_ok()
        );
    }

    #[test]
    fn a_refused_disposition_has_its_own_text() {
        assert_eq!(
            disposition_suffix(Some(&Disposition::Refuse), Path::new("x")),
            "  [refused]"
        );
    }

    #[test]
    fn every_disposition_has_dedicated_text() {
        let (manifest, config) = crate::test_support::selected_manifest();
        let dispositions = Dispositions::of(&manifest, &config, VolumeIdentity::default());
        let mut seen = vec![Disposition::Refuse.kind()];
        for (index, entry) in manifest.entries().iter().enumerate() {
            let disposition = dispositions.get(index).unwrap();
            let text = disposition_suffix(Some(disposition), Path::new("renamed"));
            assert!(!text.contains("unknown"), "{disposition:?}: {text}");
            assert_eq!(
                disposition_suffix(Some(disposition), &entry.path).is_empty(),
                matches!(disposition, Disposition::Extract(_)),
            );
            seen.push(disposition.kind());
        }
        for kind in exarch_core::DispositionKind::ALL {
            assert!(seen.contains(kind), "no fixture entry is {kind}");
        }
    }
}
