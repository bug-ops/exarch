//! Acceptance contract of #1456: when a file at a parent of the refused entry
//! blocks it, the hint says `--force` does not replace that parent, in the
//! preflight and in the write phase alike, with or without a left-out entry.
//! A refused landing keeps the plain `--force` advice.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

#[cfg_attr(
    unix,
    expect(dead_code, reason = "helpers are used by only some test binaries")
)]
mod common;

use common::Member;
use common::extract_error;
use common::write_tar;
use tempfile::TempDir;

fn hint(json: &serde_json::Value) -> String {
    json["error"]["hint"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn test_extract_entry_below_an_existing_file_hints_that_force_does_not_replace_the_parent() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    write_tar(&archive, &[Member::File("d/f/x"), Member::File("k")]);
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("d")).expect("parent dir");
    std::fs::write(out.join("d/f"), "old").expect("file occupant");

    for flags in [
        &[][..],
        &["--force"][..],
        &["--exclude", "d/f/x"][..],
        &["--force", "--exclude", "d/f/x"][..],
    ] {
        let json = extract_error(&archive, &out, flags);

        assert_eq!(json["error"]["kind"], "OutputExists", "{flags:?}: {json}");
        assert_eq!(
            hint(&json),
            "--force does not replace d/f; remove it or choose another destination.",
            "{flags:?}: {json}"
        );
    }

    let plain = temp.path().join("plain.tar");
    write_tar(&plain, &[Member::File("d/f")]);
    let json = extract_error(&plain, &out, &[]);
    assert_eq!(hint(&json), "Use --force to overwrite.", "{json}");
}
