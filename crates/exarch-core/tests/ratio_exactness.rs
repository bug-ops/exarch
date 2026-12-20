//! Acceptance contract of #1446 (001 FR-004): an entry is refused exactly when
//! its compression ratio exceeds the limit, at any size.

#![cfg(feature = "testing")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use exarch_core::Compressed;
use exarch_core::RatioLimit;
use exarch_core::SecurityConfig;
use exarch_core::Uncompressed;
use exarch_core::validate_compression_ratio;
use proptest::prelude::*;

fn refused(compressed: u64, uncompressed: u64, limit: f64) -> bool {
    let config =
        SecurityConfig::default().with_max_compression_ratio(RatioLimit::new(limit).unwrap());
    validate_compression_ratio(Compressed(compressed), Uncompressed(uncompressed), &config).is_err()
}

#[test]
fn validate_compression_ratio_one_byte_above_the_limit_past_2_pow_53_is_refused() {
    assert!(refused(9_007_199_254_947_152, 9_007_199_254_947_153, 1.0));
}

#[test]
fn validate_compression_ratio_exactly_at_the_limit_past_2_pow_53_is_admitted() {
    assert!(!refused(
        9_007_199_254_870_969,
        900_719_925_487_096_900,
        100.0
    ));
}

/// Guard: the extremes of the limit type stay total.
#[test]
fn validate_compression_ratio_extreme_limits_do_not_wrap() {
    assert!(!refused(u64::MAX, u64::MAX, f64::MAX));
    assert!(!refused(1, u64::MAX, f64::MAX));
    assert!(!refused(1, u64::MAX, 2.0_f64.powi(64)));
    assert!(!refused(1, u64::MAX, 1e20));
    assert!(refused(u64::MAX, 1, 1e-30));
    assert!(refused(1, 1, 5e-324));
    assert!(!refused(1, 0, 5e-324));
}

proptest! {
    /// Integer and quarter limits, at and next to the boundary, against exact
    /// integer arithmetic.
    #[test]
    fn validate_compression_ratio_matches_exact_arithmetic_at_the_boundary(
        quarters in 1u64..=4_000,
        compressed in 1u64..=u64::MAX / 4_000,
        delta in -2i64..=2,
    ) {
        let boundary = u128::from(compressed) * u128::from(quarters) / 4;
        let uncompressed = u64::try_from(boundary).unwrap().saturating_add_signed(delta);
        #[expect(clippy::cast_precision_loss, reason = "small integers are exact in f64")]
        let limit = quarters as f64 / 4.0;
        let exceeds =
            u128::from(uncompressed) * 4 > u128::from(compressed) * u128::from(quarters);
        prop_assert_eq!(refused(compressed, uncompressed, limit), exceeds);
    }
}
