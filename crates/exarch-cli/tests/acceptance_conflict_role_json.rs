//! Acceptance contract of #1463: each `--json` conflict names its role.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod common;

use common::Member;
use common::extract_error;
use common::write_tar;
use tempfile::TempDir;

#[test]
fn test_extract_conflicts_carry_the_role() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("m.tar");
    write_tar(&archive, &[Member::File("f/x"), Member::File("g")]);
    let out = temp.path().join("out");
    std::fs::create_dir(&out).expect("destination");
    std::fs::write(out.join("f"), "old").expect("blocking parent");
    std::fs::write(out.join("g"), "old").expect("occupied landing");

    let json = extract_error(&archive, &out, &[]);

    let conflicts = json["error"]["conflicts"].as_array().expect("conflicts");
    for expected in [
        serde_json::json!({"path": "f", "occupant": "file", "role": "parent"}),
        serde_json::json!({"path": "g", "occupant": "file", "role": "landing"}),
    ] {
        assert!(conflicts.contains(&expected), "{expected}: {json}");
    }
}
