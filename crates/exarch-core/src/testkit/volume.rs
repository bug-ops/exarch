//! What the volume holding a test's files does with names.
//!
//! Not part of `mod testkit`: the library compiles that for its unit tests,
//! which do not use these. An integration test includes this file with
//! `#[path = "../src/testkit/volume.rs"]`.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::path::Path;

/// Whether the volume of `dir` takes two names that differ only in case as one.
pub fn folds_case(dir: &Path) -> bool {
    let probe = dir.join("case-probe");
    std::fs::write(&probe, b"").unwrap();
    let folded = dir.join("CASE-PROBE").exists();
    std::fs::remove_file(probe).unwrap();
    folded
}

/// Whether the volume of `dir` compares case as verification and a listing
/// without a destination assume for this platform: folded on Windows and macOS.
/// A case-sensitive macOS volume does not, so a case variant of a name is
/// judged one way and extracted another.
pub fn follows_platform_case(dir: &Path) -> bool {
    folds_case(dir) == cfg!(any(windows, target_os = "macos"))
}
