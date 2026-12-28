//! Compile-fail regression suite for the sealing guarantees introduced by
//! #433/#434/#435: the quota, mode and hardlink-target proofs must stay
//! non-constructible from outside their invariant-checked
//! construction paths. See `tests/ui/*.rs` for the individual cases.
//!
//! Each fixture ships a committed `.stderr` snapshot that trybuild compares
//! exactly (line/column plus rustc's help text), so this suite also pins
//! *which* sealing mechanism rejects each attempt, not just that compilation
//! failed. The snapshots follow the current stable toolchain: a rustc wording
//! change requires re-blessing them (`TRYBUILD=overwrite`), and an older
//! toolchain, the MSRV included, may then report a mismatch.

#[test]
fn ui() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}

/// A path whose parent is vetted at write time (`SafePath<Walked>`) must not
/// reach the path-based join. `Walked` is nameable only with the `testing`
/// feature, so this suite is gated on it.
#[cfg(all(feature = "testing", any(unix, target_os = "wasi")))]
#[test]
fn ui_walked_paths() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui_testing/*.rs");
}

/// A `Password` is neither `Clone` nor `Display` and cannot be forged, so the
/// secret cannot be copied or printed by accident. Gated on the `encryption`
/// feature that provides the type.
#[cfg(feature = "encryption")]
#[test]
fn ui_password() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui_encryption/*.rs");
}
