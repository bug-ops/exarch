//! #1535: a hardlink that lands on its own target and only spells it in another
//! case repeats that file, so a later hardlink to the place is not ambiguous.

#![cfg(any(target_os = "macos", windows))]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use std::num::NonZeroU64;

use exarch_core::EntrySelection;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::SecurityConfig;
use exarch_core::Staging;
use exarch_core::StripComponents;
use exarch_core::VerificationStatus;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;

fn config() -> SecurityConfig {
    let base = SecurityConfig::default().with_allow_hardlinks(true);
    let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth).unwrap();
    base.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

/// Whether the temporary volume folds case.
fn folds() -> bool {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("a"), b"").unwrap();
    dir.path().join("A").exists()
}

#[test]
fn a_self_link_in_another_case_leaves_a_later_link_unambiguous() {
    if !folds() {
        return;
    }
    let bytes = tar_archive(&[
        tar_file("p/x", b"body"),
        tar_hardlink("p/x", "p/X"),
        tar_hardlink("p/h", "p/x"),
    ]);
    for staging in [Staging::InPlace, Staging::Atomic] {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join("a.tar");
        std::fs::write(&archive, &bytes).unwrap();
        let out = dir.path().join("out");

        ExtractRequest::new(&config())
            .with_options(ExtractionOptions::default().with_staging(staging))
            .extract(&archive, &out)
            .unwrap_or_else(|error| panic!("{staging:?}: {error}"));
        for name in ["x", "h"] {
            assert_eq!(std::fs::read(out.join(name)).unwrap(), b"body", "{name}");
        }
        let report = verify_archive(&archive, &config()).unwrap();
        assert_eq!(report.status(), VerificationStatus::Pass, "{report:?}");
        list_archive(&archive, &config()).unwrap();
    }
}
