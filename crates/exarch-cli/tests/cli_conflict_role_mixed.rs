//! Conflict hints when parents and landings are refused together, and under
//! `--force` over each kind of occupant.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

#[cfg_attr(
    unix,
    expect(dead_code, reason = "helpers are used by only some test binaries")
)]
mod common;

use common::Member;
use common::extract_error;
use common::run_json;
use common::write_tar;
use tempfile::TempDir;

fn hint(json: &serde_json::Value) -> String {
    json["error"]["hint"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn test_extract_parent_and_landing_conflicts_together_name_the_paths_force_cannot_replace() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    write_tar(&archive, &[Member::File("d/f/x"), Member::File("k")]);
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("d")).expect("parent dir");
    std::fs::write(out.join("d/f"), "old").expect("file parent");
    std::fs::create_dir(out.join("k")).expect("directory at the landing");

    for flags in [&[][..], &["--force"][..]] {
        let json = extract_error(&archive, &out, flags);

        assert_eq!(json["error"]["kind"], "OutputExists", "{flags:?}: {json}");
        assert_eq!(
            hint(&json),
            "--force does not replace d/f, k; remove them or choose another destination.",
            "{flags:?}: {json}"
        );
    }
}

#[test]
fn test_extract_force_over_a_file_parent_names_only_the_parent() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    write_tar(&archive, &[Member::File("d/f/x"), Member::File("k")]);
    let out = temp.path().join("out");
    std::fs::create_dir_all(out.join("d")).expect("parent dir");
    std::fs::write(out.join("d/f"), "old").expect("file parent");
    std::fs::write(out.join("k"), "old").expect("file at the landing");

    let json = extract_error(&archive, &out, &["--force"]);

    assert_eq!(
        hint(&json),
        "--force does not replace d/f; remove it or choose another destination.",
        "{json}"
    );
}

#[test]
fn test_extract_force_over_a_landing_file_succeeds_and_plain_run_advises_force() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    write_tar(&archive, &[Member::File("k")]);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("out dir");
    std::fs::write(out.join("k"), "old").expect("file at the landing");

    let json = extract_error(&archive, &out, &[]);
    assert_eq!(hint(&json), "Use --force to overwrite.", "{json}");

    let forced = run_json("extract", &archive, &out, &["--force"], 0);
    assert_eq!(forced["status"], "success", "{forced}");
    assert!(out.join("k").is_file());
}
