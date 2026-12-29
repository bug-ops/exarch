//! #1596: under a strip of one component, the refusal of extraction is one of
//! the refusals `verify` reports, in every order of the failing entry set.

#![cfg(any(target_os = "macos", windows))]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use std::num::NonZeroU64;

use exarch_core::ArchiveError;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;
use exarch_core::SubCode;
use exarch_core::verify_archive;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use sink_support::tar_symlink;

fn config() -> SecurityConfig {
    let base = SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true);
    let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth).unwrap();
    base.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

fn identity(error: &ArchiveError) -> (ErrorCode, Option<&'static str>) {
    match error {
        ArchiveError::PartialExtraction(partial) => identity(partial.cause()),
        other => {
            let kind = other.ffi_kind();
            (kind.code(), kind.sub_code().map(SubCode::as_str))
        }
    }
}

#[test]
fn verify_reports_the_refusal_of_extraction_in_every_order() {
    let members = [
        tar_file("x/d", b"data"),
        tar_hardlink("x/d/f", "x/a"),
        tar_hardlink("y/A", "x/g"),
        tar_symlink("x/a", "d"),
    ];
    let mut failures = Vec::new();
    for n in 0..24usize {
        let mut rest = vec![0, 1, 2, 3];
        let mut code = n;
        let order: Vec<usize> = (1..=4)
            .rev()
            .map(|len| {
                let at = code % len;
                code /= len;
                rest.remove(at)
            })
            .collect();
        let bytes = tar_archive(
            &order
                .iter()
                .map(|&i| members[i].clone())
                .collect::<Vec<_>>(),
        );
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, bytes).unwrap();

        let Err(error) = ExtractRequest::new(&config()).extract(&archive, dir.path().join("out"))
        else {
            continue;
        };
        let extracted = identity(&error);
        let verified: Vec<_> = verify_archive(&archive, &config())
            .unwrap()
            .issues()
            .iter()
            .filter_map(|issue| issue.ffi_kind())
            .map(|kind| (kind.code(), kind.sub_code().map(SubCode::as_str)))
            .collect();
        if !verified.contains(&extracted) {
            failures.push(format!(
                "{order:?}: extract {extracted:?} ({error}), verify {verified:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
