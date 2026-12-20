//! Acceptance contract of #1430: the three hand-rolled enums are closed enums,
//! and their spellings do not change.

use exarch_core::ClosedEnum;
use exarch_core::SeekableFormat;
use exarch_core::TarExtensionKind;
use exarch_core::TarPathKey;

fn assert_table<T>(expected: &[&str])
where
    T: ClosedEnum + std::fmt::Display,
{
    let mut names = T::NAMES.to_vec();
    names.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected);
    assert_eq!(T::ALL.len(), T::NAMES.len());
    for (&variant, &name) in T::ALL.iter().zip(T::NAMES) {
        assert_eq!(variant.as_str(), name);
        assert_eq!(variant.to_string(), name);
    }
}

#[test]
fn seekable_format_is_a_closed_enum() {
    assert_table::<SeekableFormat>(&["zip", "7z"]);
}

#[test]
fn tar_path_key_is_a_closed_enum() {
    assert_table::<TarPathKey>(&["path", "linkpath"]);
}

#[test]
fn tar_extension_kind_is_a_closed_enum() {
    assert_table::<TarExtensionKind>(&["PAX", "GNU long name", "GNU long link"]);
}
