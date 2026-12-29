//! Output formatting module.

mod formatter;
mod human;
mod json;
pub mod terminal;

pub use formatter::Dispositions;
pub use formatter::HostPath;
pub use formatter::ManifestView;
pub use formatter::OutputFormatter;
pub use formatter::SizeUnits;
pub use json::JsonFormatter;

use exarch_core::SkipKind;
use exarch_core::Skips;
use human::HumanFormatter;
#[cfg(not(target_os = "wasi"))]
pub use json::forced_exit_envelope;
use std::io;
use std::io::Write;

/// Output verbosity level for human-readable formatters.
///
/// Replaces the CLI's `--verbose`/`--quiet` flags — two independent
/// booleans — with a single value, so formatter constructors can no longer
/// be handed the nonsensical `verbose: true, quiet: true` combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    /// Suppress all non-error output.
    Quiet,
    /// Default output level.
    Normal,
    /// Emit additional diagnostic detail.
    Verbose,
}

impl Verbosity {
    /// Derives a [`Verbosity`] from the CLI's `--verbose`/`--quiet` flags.
    ///
    /// `quiet` wins if both are set. This tie-break is real, reachable
    /// behavior, not dead code: `clap`'s `conflicts_with` on `--quiet` only
    /// rejects the pair when both flags land in the same `ArgMatches` level
    /// (e.g. `exarch list --verbose --quiet`). A global `--verbose` paired
    /// with a subcommand-level `--quiet` — or the reverse, e.g. `exarch
    /// --verbose extract archive.tar.gz out --quiet` — bypasses that check
    /// entirely, so both fields can genuinely be `true` at once.
    #[must_use]
    pub fn from_flags(verbose: bool, quiet: bool) -> Self {
        if quiet {
            Self::Quiet
        } else if verbose {
            Self::Verbose
        } else {
            Self::Normal
        }
    }
}

impl From<&crate::cli::Cli> for Verbosity {
    fn from(cli: &crate::cli::Cli) -> Self {
        Self::from_flags(cli.verbose, cli.quiet)
    }
}

/// How results are written, resolved once from the command line.
///
/// `--json` has no verbosity: its envelope is always written and its progress
/// is silent, so nothing downstream can mix the two modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Text for a person, at the given verbosity.
    Human(Verbosity),
    /// One JSON document per command on stdout.
    Json,
}

impl From<&crate::cli::Cli> for OutputMode {
    fn from(cli: &crate::cli::Cli) -> Self {
        if cli.json {
            Self::Json
        } else {
            Self::Human(Verbosity::from(cli))
        }
    }
}

/// Renders `args` to a line and issues a single [`Write::write_all`] call.
///
/// `write!`/`writeln!` on a multi-argument format string invoke the
/// underlying writer once per formatted fragment; for `console::Term`, each of
/// those calls flushes independently (`console::Term`'s `Write` impl has no
/// internal buffering), turning one logical line into several syscalls.
/// Formatting into a `String` first and writing it in one call restores the
/// single-write-per-line behavior of the old `Term::write_line`.
///
/// # Errors
///
/// Any write failure except a closed reader (see [`tolerate_closed`]).
pub fn emit_line<W: Write>(writer: &mut W, args: std::fmt::Arguments<'_>) -> io::Result<()> {
    let mut line = args.to_string();
    line.push('\n');
    tolerate_closed(writer.write_all(line.as_bytes()))
}

/// Writes `bytes` in one call, with the same policy as [`emit_line`].
///
/// # Errors
///
/// Any write failure except a closed reader (see [`tolerate_closed`]).
pub fn emit_bytes<W: Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    tolerate_closed(writer.write_all(bytes))
}

/// Writes a single blank line in one call. See [`emit_line`].
pub fn emit_blank<W: Write>(writer: &mut W) -> io::Result<()> {
    tolerate_closed(writer.write_all(b"\n"))
}

/// The one place that decides which stdout failures are not errors: a reader
/// that stopped reading (`BrokenPipe`, #981) is not a failure of the command.
fn tolerate_closed(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

/// One indented line per reason entries were skipped for, in the fixed order
/// of [`SkipKind::ALL`]; reasons that did not occur are left out.
pub fn skip_breakdown_lines(skips: &Skips) -> impl Iterator<Item = String> + '_ {
    SkipKind::ALL
        .iter()
        .map(|&kind| (kind, skips.count(kind)))
        .filter(|&(_, count)| count > 0)
        .map(|(kind, count)| format!("    {kind}: {count}"))
}

/// Creates the output formatter for `mode`.
pub fn create_formatter(mode: OutputMode) -> Box<dyn OutputFormatter> {
    match mode {
        OutputMode::Json => Box::new(JsonFormatter::stdout()),
        OutputMode::Human(verbosity) => Box::new(HumanFormatter::new(verbosity)),
    }
}

/// Converts a byte count into a human-readable string using binary
/// (1024-based) units labelled as such (`KiB` to `TiB`), as the help text
/// spells sizes.
pub fn humanize_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;

    if bytes >= TB {
        format!("{:.1} TiB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.1} GiB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MiB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KiB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::OutputMode;
    use super::Verbosity;
    use super::humanize_bytes;
    use clap::Parser;

    #[test]
    fn from_flags_neither_set_is_normal() {
        assert_eq!(Verbosity::from_flags(false, false), Verbosity::Normal);
    }

    #[test]
    fn from_flags_verbose_only_is_verbose() {
        assert_eq!(Verbosity::from_flags(true, false), Verbosity::Verbose);
    }

    #[test]
    fn from_flags_quiet_only_is_quiet() {
        assert_eq!(Verbosity::from_flags(false, true), Verbosity::Quiet);
    }

    #[test]
    fn from_flags_both_set_resolves_to_quiet() {
        // Reachable in practice, not just a defensive default: `clap`'s
        // `conflicts_with` only rejects `--verbose`/`--quiet` when both land
        // in the same `ArgMatches` level, so a split-level combination (e.g.
        // `exarch --verbose extract ... --quiet`) parses successfully with
        // both bools `true`. `from_flags` must resolve that deterministically.
        assert_eq!(Verbosity::from_flags(true, true), Verbosity::Quiet);
    }

    #[test]
    fn from_cli_resolves_split_level_verbose_quiet_deterministically() {
        // Regression for the split-level bypass: a global `--verbose`
        // combined with a subcommand-level `--quiet` is not rejected by
        // clap's `conflicts_with` (only same-level pairs are), so both
        // `cli.verbose` and `cli.quiet` end up `true` here.
        let cli = crate::cli::Cli::parse_from([
            "exarch",
            "--verbose",
            "extract",
            "archive.tar.gz",
            "--quiet",
        ]);
        assert!(cli.verbose && cli.quiet, "both flags must parse as true");
        assert_eq!(Verbosity::from(&cli), Verbosity::Quiet);
    }

    #[test]
    fn output_mode_is_json_whatever_the_verbosity_flags() {
        let cli = crate::cli::Cli::parse_from(["exarch", "--json", "--verbose", "list", "a.zip"]);
        assert_eq!(OutputMode::from(&cli), OutputMode::Json);
        let cli = crate::cli::Cli::parse_from(["exarch", "-q", "list", "a.zip"]);
        assert_eq!(OutputMode::from(&cli), OutputMode::Human(Verbosity::Quiet));
    }

    #[test]
    fn test_humanize_bytes_bytes() {
        assert_eq!(humanize_bytes(0), "0 B");
        assert_eq!(humanize_bytes(512), "512 B");
        assert_eq!(humanize_bytes(1023), "1023 B");
    }

    #[test]
    fn test_humanize_bytes_kilobytes() {
        assert_eq!(humanize_bytes(1024), "1.0 KiB");
        assert_eq!(humanize_bytes(1536), "1.5 KiB");
        assert_eq!(humanize_bytes(2048), "2.0 KiB");
    }

    #[test]
    fn test_humanize_bytes_megabytes() {
        assert_eq!(humanize_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(humanize_bytes(1536 * 1024), "1.5 MiB");
        assert_eq!(humanize_bytes(2 * 1024 * 1024), "2.0 MiB");
    }

    #[test]
    fn test_humanize_bytes_gigabytes() {
        assert_eq!(humanize_bytes(1024 * 1024 * 1024), "1.0 GiB");
        assert_eq!(humanize_bytes(1536 * 1024 * 1024), "1.5 GiB");
        assert_eq!(humanize_bytes(2 * 1024 * 1024 * 1024), "2.0 GiB");
    }

    #[test]
    fn test_humanize_bytes_terabytes() {
        assert_eq!(humanize_bytes(1024_u64.pow(4)), "1.0 TiB");
    }

    #[test]
    fn test_humanize_bytes_edge_cases() {
        // u64::MAX = 18446744073709551615 bytes = 16777216.0 TB (TB = 1024^4)
        assert_eq!(humanize_bytes(u64::MAX), "16777216.0 TiB");
    }
}
