//! #1537: the listing before an extraction reports the refusal extraction
//! raises first, past a replaced entry and for a replaced entry.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::io::Cursor;
use std::num::NonZeroU64;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

fn small_files() -> SecurityConfig {
    SecurityConfig::default().with_max_file_size(NonZeroU64::new(10).unwrap())
}

#[track_caller]
fn assert_alike(name: &str, bytes: &[u8], config: &SecurityConfig, existing: ExistingFiles) {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();

    let listed = ListRequest::new(config)
        .with_options(ListOptions::default().with_existing_files(existing))
        .for_extraction(&archive, DecodeReuse::default())
        .map(drop)
        .unwrap_err();
    let extracted = match ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing))
        .extract(&archive, dir.path().join("out"))
        .unwrap_err()
    {
        ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
        other => other,
    };
    assert_eq!(listed.to_string(), extracted.to_string(), "{name}");
}

#[test]
fn a_replaced_entry_does_not_hide_a_later_refusal_in_a_zip() {
    let options = zip::write::SimpleFileOptions::default();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let file = |writer: &mut zip::ZipWriter<Cursor<Vec<u8>>>, name: &str, len: usize| {
        writer.start_file(name, options).unwrap();
        std::io::Write::write_all(writer, &vec![b'y'; len]).unwrap();
    };
    file(&mut writer, "d/x", 1);
    writer.add_symlink("d//x", "b", options).unwrap();
    writer.add_symlink("b", "..", options).unwrap();
    file(&mut writer, "big", 100);
    let bytes = writer.finish().unwrap().into_inner();
    let config = small_files().with_allow_symlinks(true);
    assert_alike("a.zip", &bytes, &config, ExistingFiles::Overwrite);
}
