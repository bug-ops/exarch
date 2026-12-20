//! Acceptance contract of #1440 (023 FR-010: padding is any Unicode
//! whitespace or control character) and #1441 row 4 (023 FR-011: a class left
//! open at the end of its component is unterminated).

use std::assert_matches;

use exarch_core::ArchiveError;
use exarch_core::ConfigProblem;
use exarch_core::EntryPattern;
use exarch_core::PatternRefusal;

fn refusal(text: &str) -> Option<PatternRefusal> {
    match EntryPattern::try_from(text) {
        Ok(_) => None,
        Err(ArchiveError::InvalidConfiguration {
            problem: ConfigProblem::PatternRefused { reason, .. },
            ..
        }) => Some(reason),
        Err(other) => panic!("{text:?}: {other}"),
    }
}

#[test]
fn try_from_pattern_padded_with_unicode_whitespace_or_control_is_refused() {
    for blank in ['\u{a0}', '\u{3000}', '\u{2003}', '\u{85}', '\u{9f}'] {
        for text in [format!("secret.key{blank}"), format!("{blank}secret.key")] {
            assert_eq!(
                refusal(&text),
                Some(PatternRefusal::PaddedWithBlank),
                "{text:?}"
            );
        }
    }
}

/// Guard: only padding is refused, and format characters are not blank.
#[test]
fn try_from_pattern_with_an_inner_blank_or_a_format_character_is_accepted() {
    for text in ["a\u{a0}b", "name\u{200b}", "name\u{feff}"] {
        assert_matches!(EntryPattern::try_from(text), Ok(_), "{text:?}");
    }
}

#[test]
fn try_from_pattern_with_a_range_cut_off_by_the_end_is_an_unterminated_class() {
    for text in ["[c-", "[a-", "x[a-/y"] {
        assert_eq!(
            refusal(text),
            Some(PatternRefusal::UnterminatedClass),
            "{text:?}"
        );
    }
}
