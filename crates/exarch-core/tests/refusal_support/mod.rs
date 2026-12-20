//! First-refusal helpers shared by the acceptance tests of the verdict
//! contracts: what `verify` reports first, what strict `list` says, and typed
//! checks of one view's outcome.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ErrorCode;
use exarch_core::ExtractionReport;
use exarch_core::IssueSeverity;
use exarch_core::SecurityConfig;
use exarch_core::list_archive;
use exarch_core::verify_archive;

use crate::link_views::Refusal;
use crate::link_views::cause;
use crate::link_views::refusal;

/// One issue of a `verify` report, by its typed identity.
pub struct Issue {
    pub severity: IssueSeverity,
    pub refusal: Refusal,
    pub message: String,
}

/// Every refusal `verify` reports, in report order; a refused open is one
/// issue with no severity data, reported as `Critical`.
pub fn verify_issues(archive: &Path, config: &SecurityConfig) -> Vec<Issue> {
    match verify_archive(archive, config) {
        Ok(report) => report
            .issues()
            .iter()
            .filter_map(|issue| {
                let kind = issue.ffi_kind()?;
                Some(Issue {
                    severity: issue.severity(),
                    refusal: Refusal {
                        code: kind.code(),
                        sub_code: kind.sub_code().map(exarch_core::SubCode::as_str),
                        io_kind: kind.io_kind(),
                    },
                    message: issue.message(),
                })
            })
            .collect(),
        Err(error) => vec![Issue {
            severity: IssueSeverity::Critical,
            refusal: refusal(&error),
            message: error.to_string(),
        }],
    }
}

/// The refusal of strict `list`, or `None` when it lists the archive.
pub fn list_refusal(archive: &Path, config: &SecurityConfig) -> Option<Refusal> {
    list_archive(archive, config).err().map(|e| refusal(&e))
}

/// The first `verify` issue.
pub fn first_issue(archive: &Path, config: &SecurityConfig) -> Issue {
    verify_issues(archive, config).into_iter().next().unwrap()
}

/// Asserts that `outcome` is a refusal of `code`, and of `sub_code` when given.
pub fn assert_refusal(
    label: &str,
    outcome: &Result<ExtractionReport, ArchiveError>,
    code: ErrorCode,
    sub_code: Option<&str>,
) {
    let Err(error) = outcome else {
        panic!("{label}: accepted");
    };
    let seen = refusal(cause(error));
    assert_eq!(seen.code, code, "{label}: {error}");
    if let Some(sub_code) = sub_code {
        assert_eq!(seen.sub_code, Some(sub_code), "{label}: {error}");
    }
}

/// Asserts that a `verify` issue has `code` and, when given, `sub_code`.
pub fn assert_issue(label: &str, issue: &Issue, code: ErrorCode, sub_code: Option<&str>) {
    assert_eq!(issue.refusal.code, code, "{label}: {}", issue.message);
    if let Some(sub_code) = sub_code {
        assert_eq!(
            issue.refusal.sub_code,
            Some(sub_code),
            "{label}: {}",
            issue.message
        );
    }
}
