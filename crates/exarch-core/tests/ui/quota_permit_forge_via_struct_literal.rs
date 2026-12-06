//! A `QuotaPermit` must not be assemblable from outside the crate via
//! struct-literal syntax. Its `bytes` field is private, so
//! `QuotaPermit { bytes: .. }` cannot compile outside `exarch_core` — the only
//! producer of a real `QuotaPermit` is `QuotaTracker::reserve`.

use exarch_core::QuotaPermit;

#[expect(unreachable_code, reason = "the compile-fail case is never run")]
fn main() {
    let _permit = QuotaPermit { bytes: todo!() };
}
