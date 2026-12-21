//! Regression test of #1483: `verify` refuses a link without a target as an
//! invalid archive, as `extract` does, also when the selection leaves it out.

#![expect(clippy::expect_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

/// A TAR holding `keep.txt` and the link `skip/l` without a linkname.
fn tar_with_targetless_link(entry_type: tar::EntryType) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut file = tar::Header::new_ustar();
    file.set_size(1);
    file.set_mode(0o644);
    builder
        .append_data(&mut file, "keep.txt", &b"x"[..])
        .expect("file");
    let mut link = tar::Header::new_ustar();
    link.set_entry_type(entry_type);
    link.set_size(0);
    link.set_mode(0o644);
    builder
        .append_data(&mut link, "skip/l", std::io::empty())
        .expect("link");
    builder.into_inner().expect("tar")
}

fn verdict(entry_type: tar::EntryType, command: &str, flags: &[&str]) -> serde_json::Value {
    let temp = TempDir::new().expect("temp dir");
    let archive = temp.path().join("a.tar");
    std::fs::write(&archive, tar_with_targetless_link(entry_type)).expect("archive");
    let mut run = cargo_bin_cmd!("exarch");
    run.args(["--json", command, "--allow-symlinks", "--allow-hardlinks"])
        .args(flags)
        .arg(&archive);
    if command == "extract" {
        run.arg(temp.path().join("out"));
    }
    let output = run.output().expect("run");
    assert!(!output.status.success(), "{command}");
    serde_json::from_slice(&output.stdout).expect("json")
}

#[test]
fn verify_refuses_a_targetless_link_as_extract_and_list_do() {
    for entry_type in [tar::EntryType::Link, tar::EntryType::Symlink] {
        for include in ["keep.txt", "skip/l"] {
            let flags = ["--include", include];
            let verify = verdict(entry_type, "verify", &flags);
            let issues = verify["data"]["issues"].as_array().expect("issues");
            let ctx = format!("{entry_type:?} --include {include}: {verify}");
            assert_eq!(verify["data"]["status"], "FAIL", "{ctx}");
            assert_eq!(issues.len(), 1, "{ctx}");
            assert_eq!(issues[0]["code"], "InvalidArchive", "{ctx}");
            assert_eq!(issues[0]["sub_code"], "LINK_TARGET", "{ctx}");

            for command in ["extract", "list"] {
                let other = verdict(entry_type, command, &flags);
                assert_eq!(
                    other["error"]["kind"], "InvalidArchive",
                    "{command} {ctx}: {other}"
                );
            }
        }
    }
}
