//! #1556: the CLI says that the allowlist left the hardlink target out and
//! does not call the archive corrupted.

#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

#[test]
fn the_hint_names_the_allowlist() {
    let dir = TempDir::new().unwrap();
    let mut builder = tar::Builder::new(std::fs::File::create(dir.path().join("ln.tar")).unwrap());
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(1);
    builder.append_data(&mut header, "f", &b"x"[..]).unwrap();
    header.set_entry_type(tar::EntryType::Link);
    header.set_size(0);
    builder.append_link(&mut header, "h.txt", "f").unwrap();
    builder.finish().unwrap();

    let output = cargo_bin_cmd!("exarch")
        .current_dir(dir.path())
        .args(["extract", "ln.tar", "out", "--allow-hardlinks", "--json"])
        .args(["--allowed-extensions", "txt"])
        .output()
        .unwrap();

    assert!(!output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("corrupted"), "{text}");
    assert!(text.contains("--allowed-extensions"), "{text}");
}
