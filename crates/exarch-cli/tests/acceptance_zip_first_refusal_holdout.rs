//! Holdout of the #1528 contract.

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod zip_first_refusal;

use zip_first_refusal::Entry::F;
use zip_first_refusal::assert_first_refusal_wins;

#[test]
fn zip_extract_reports_the_entry_below_a_file_before_a_later_long_target() {
    // The CLI's conflict report names the occupied path, as without the long
    // entry.
    assert_first_refusal_wins(
        &[F("a"), F("a/x")],
        "conflicts with an earlier entry:\n  a (file)",
    );
}
