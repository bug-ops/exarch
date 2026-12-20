//! A file the extension allowlist skips is never written, so its name is not
//! held to the host limits: the archive is accepted and the allowed file
//! lands. The same name with an allowed extension is refused.

#![cfg(unix)]
#![expect(clippy::expect_used, reason = "test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use exarch_core::ErrorCode;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::SecurityConfig;
use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;

fn allowing_txt() -> SecurityConfig {
    config().with_allowed_extensions(
        ExtensionFilter::only(vec![Extension::try_from("txt").expect("extension")])
            .expect("filter"),
    )
}

fn tar_of(names: &[&str]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for name in names {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, &b"x"[..])
            .expect("entry");
    }
    builder.into_inner().expect("archive")
}

#[test]
fn an_over_long_file_with_a_disallowed_extension_is_skipped_in_every_view() {
    let long_component = format!("{}.bin", "a".repeat(300));
    let long_path = format!("{}/f.bin", vec!["d".repeat(200); 6].join("/"));
    for name in [long_component, long_path] {
        let bytes = tar_of(&[&name, "k.txt"]);

        run(Format::Tar, &bytes, &allowing_txt()).assert_accepted(&format!("{} bytes", name.len()));
    }
}

#[test]
fn an_over_long_file_with_an_allowed_extension_is_still_refused() {
    let name = format!("{}.txt", "a".repeat(300));
    let bytes = tar_of(&[&name, "k.txt"]);

    run(Format::Tar, &bytes, &allowing_txt()).assert_refused(
        &name,
        &Refusal {
            code: ErrorCode::IoError,
            sub_code: None,
            io_kind: Some(std::io::ErrorKind::InvalidFilename),
        },
    );
}
