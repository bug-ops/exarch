//! Regression test of #1434: an over-long hardlink target is one `IoError` in
//! every extract mode and in `list`, including the listing preflight that
//! `extract` runs over an existing destination.

#![expect(clippy::expect_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

/// A TAR holding the hardlink `h` to a target past every host's name limit.
/// The excess is in one component, as the total path limit differs per host.
fn over_long_hardlink_tar() -> Vec<u8> {
    let target = "p".repeat(256);
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append_pax_extensions([("linkpath", target.as_bytes())])
        .expect("pax");
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Link);
    header.set_size(0);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "h", std::io::empty())
        .expect("hardlink");
    builder.into_inner().expect("tar")
}

#[test]
fn test_over_long_hardlink_target_is_one_io_error_in_every_mode() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    std::fs::write(&archive, over_long_hardlink_tar()).expect("archive");
    let existing = temp.path().join("existing");
    std::fs::create_dir(&existing).expect("existing dir");
    let fresh = temp.path().join("fresh");
    let atomic = temp.path().join("atomic");

    let extract = |out: &std::path::Path, flags: &[&str]| {
        let mut command = cargo_bin_cmd!("exarch");
        command
            .args(["--json", "extract", "--allow-hardlinks"])
            .args(flags)
            .arg(&archive)
            .arg(out);
        command
    };
    let mut list = cargo_bin_cmd!("exarch");
    list.args(["--json", "list", "--allow-hardlinks"])
        .arg(&archive);

    for (label, mut command) in [
        ("existing destination", extract(&existing, &[])),
        ("new destination", extract(&fresh, &[])),
        ("atomic", extract(&atomic, &["--atomic"])),
        ("list", list),
    ] {
        let output = command.output().expect("run");
        assert!(!output.status.success(), "{label}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(json["error"]["kind"], "IoError", "{label}: {json}");
        assert_eq!(
            json["error"]["io_kind"], "InvalidFilename",
            "{label}: {json}"
        );
    }
}

/// With hardlinks refused the policy wins over the target's length, in every
/// extract mode and in `list` (#1458).
#[test]
fn test_refused_over_long_hardlink_is_a_link_policy_refusal_in_every_mode() {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    std::fs::write(&archive, over_long_hardlink_tar()).expect("archive");
    let existing = temp.path().join("existing");
    std::fs::create_dir(&existing).expect("existing dir");

    let extract = |out: &std::path::Path, flags: &[&str]| {
        let mut command = cargo_bin_cmd!("exarch");
        command
            .args(["--json", "extract"])
            .args(flags)
            .arg(&archive)
            .arg(out);
        command
    };
    let mut list = cargo_bin_cmd!("exarch");
    list.args(["--json", "list"]).arg(&archive);

    for (label, mut command) in [
        ("existing destination", extract(&existing, &[])),
        ("new destination", extract(&temp.path().join("fresh"), &[])),
        (
            "atomic",
            extract(&temp.path().join("atomic"), &["--atomic"]),
        ),
        ("list", list),
    ] {
        let output = command.output().expect("run");
        assert!(!output.status.success(), "{label}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(
            json["error"]["kind"], "SecurityViolation",
            "{label}: {json}"
        );
        assert_eq!(json["error"]["sub_code"], "LINK_POLICY", "{label}: {json}");
    }
}
