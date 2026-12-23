//! Acceptance contract of #1475: `Limit` has a lossless `Option` view.

use std::num::NonZeroU64;

use exarch_core::Limit;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn limit_bound_and_from_option_are_inverses(value in prop::option::of(1_u64..)) {
        let option = value.and_then(NonZeroU64::new);
        let limit: Limit<NonZeroU64> = option.into();
        prop_assert_eq!(limit.bound(), option);
        prop_assert_eq!(limit == Limit::Unbounded, option.is_none());
    }
}

const BOUND: Option<NonZeroU64> = Limit::<NonZeroU64>::Unbounded.bound();

#[test]
fn limit_bound_is_usable_in_a_const() {
    assert_eq!(BOUND, None);
}
