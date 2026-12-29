//! #1556: a hardlink whose target the extension allowlist left out is refused
//! as that, on every surface, and not as an archive missing its target.

#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use exarch_core::ErrorCode;
use exarch_core::Extension;
use exarch_core::ExtensionFilter;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use link_views::Format;
use link_views::Refusal;
use link_views::config;
use link_views::run;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;

const LEFT_OUT: Refusal = Refusal {
    code: ErrorCode::SecurityViolation,
    sub_code: Some("LINK_TARGET"),
    io_kind: None,
};

fn txt_only() -> SecurityConfig {
    let filter = ExtensionFilter::only(vec![Extension::try_from("txt").unwrap()]).unwrap();
    config().with_allowed_extensions(filter)
}

#[test]
fn a_link_to_an_allowlist_skipped_file_is_refused_alike_everywhere() {
    let bytes = tar_archive(&[tar_file("f", b"data"), tar_hardlink("h.txt", "f")]);

    let views = run(Format::Tar, &bytes, &txt_only());

    views.assert_refused("skipped target", &LEFT_OUT);
    let error = views.extract.as_ref().unwrap_err();
    assert!(error.to_string().contains("extension"), "{error}");
    assert_occupant_is_not_left_out();
}

/// What already stands at the skipped place is not reported as left out.
fn assert_occupant_is_not_left_out() {
    let bytes = tar_archive(&[tar_file("f", b"data"), tar_hardlink("h.txt", "f")]);
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, &bytes).unwrap();
    for (name, is_dir) in [("file", false), ("dir", true)] {
        let out = dir.path().join(name);
        std::fs::create_dir(&out).unwrap();
        if is_dir {
            std::fs::create_dir(out.join("f")).unwrap();
        } else {
            std::fs::write(out.join("f"), b"mine").unwrap();
        }
        let outcome = exarch_core::ExtractRequest::new(&txt_only()).extract(&archive, &out);
        if let Err(error) = outcome {
            assert!(!error.to_string().contains("extension"), "{name}: {error}");
        }
        assert!(!out.join("h.txt").exists() || !is_dir, "{name}");
    }
}
