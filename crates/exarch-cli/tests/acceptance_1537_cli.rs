//! #1537: CLI `extract` reports an occupied path that extraction refuses first,
//! also when the listing before it stops at a later entry.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

fn work() -> TempDir {
    let dir = TempDir::new().unwrap();
    let mut builder =
        tar::Builder::new(std::fs::File::create(dir.path().join("dest.tar")).unwrap());
    for (name, size) in [("d", 1), ("big", 100)] {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(size);
        let body = vec![b'y'; usize::try_from(size).unwrap()];
        builder
            .append_data(&mut header, name, body.as_slice())
            .unwrap();
    }
    builder.finish().unwrap();
    std::fs::create_dir(dir.path().join("out")).unwrap();
    std::fs::write(dir.path().join("out/d"), b"z").unwrap();
    dir
}

fn error(dir: &TempDir, flags: &[&str]) -> String {
    let output = cargo_bin_cmd!("exarch")
        .current_dir(dir.path())
        .args(["extract", "dest.tar", "out", "--max-file-size", "10"])
        .args(flags)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn the_occupied_path_comes_before_the_later_quota_refusal() {
    let dir = work();

    let message = error(&dir, &[]);

    assert!(!message.contains("quota exceeded"), "{message}");
    assert_eq!(std::fs::read(dir.path().join("out/d")).unwrap(), b"z");
    assert!(!dir.path().join("out/big").exists());

    // A staged run writes into an empty stage, where nothing is occupied.
    let message = error(&dir, &["--atomic", "--force"]);

    assert!(message.contains("quota exceeded"), "{message}");
}
