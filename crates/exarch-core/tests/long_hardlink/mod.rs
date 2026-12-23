//! A file and a hardlink whose names may exceed the header fields, and the
//! selections that rewrite or narrow them.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::num::NonZeroU64;

use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::SecurityConfig;
use exarch_core::StripComponents;

use crate::link_views::config;

/// A TAR of the file `file` and the hardlink `link` to `target`.
pub fn archive(file: &str, link: &str, target: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(1);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, file, b"x".as_slice())
        .unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Link);
    header.set_size(0);
    header.set_mode(0o644);
    builder.append_link(&mut header, link, target).unwrap();
    builder.into_inner().unwrap()
}

pub fn stripped(count: u64) -> SecurityConfig {
    let base = config();
    let count = NonZeroU64::new(count).unwrap();
    let strip = StripComponents::new(count, base.max_path_depth).unwrap();
    base.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

pub fn included(names: &[&str]) -> SecurityConfig {
    let selection = names
        .iter()
        .fold(EntrySelection::default(), |selection, name| {
            selection
                .with_include(EntryPattern::parse_for(ConfigSetting::EntryInclude, name).unwrap())
        });
    config().with_selection(selection)
}
