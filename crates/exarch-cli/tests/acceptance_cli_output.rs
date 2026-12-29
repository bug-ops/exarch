//! Text and JSON output of `create` and `list`: #1554, #1564 and #1565.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

fn mixed_tar(dir: &TempDir) {
    let mut builder = tar::Builder::new(std::fs::File::create(dir.path().join("m.tar")).unwrap());
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o755);
    header.set_size(0);
    header.set_entry_type(tar::EntryType::Directory);
    builder
        .append_data(&mut header, "d/", std::io::empty())
        .unwrap();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(1);
    builder.append_data(&mut header, "d/f", &b"x"[..]).unwrap();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    builder.append_link(&mut header, "l", "d/f").unwrap();
    builder.finish().unwrap();
}

fn stdout(dir: &TempDir, args: &[&str]) -> String {
    let output = cargo_bin_cmd!("exarch")
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn create_verbose_reports_the_symlink_count() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("sl")).unwrap();
    std::fs::write(dir.path().join("sl/f"), b"y\n").unwrap();
    std::os::unix::fs::symlink("f", dir.path().join("sl/l")).unwrap();

    let text = stdout(&dir, &["create", "v.tar", "sl", "--verbose"]);

    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("Symlinks:"))
        .unwrap_or_else(|| panic!("no symlink line: {text}"));
    assert!(line.trim_end().ends_with('1'), "{line}");
}

#[test]
fn list_long_total_counts_entries_not_files() {
    let dir = TempDir::new().unwrap();
    mixed_tar(&dir);

    let text = stdout(&dir, &["list", "-l", "m.tar", "--allow-symlinks"]);

    assert!(text.contains("Total: 3 entries, 1 B"), "{text}");
}

#[test]
fn list_json_keeps_a_time_before_1970() {
    let dir = TempDir::new().unwrap();
    let mut builder = tar::Builder::new(std::fs::File::create(dir.path().join("o.tar")).unwrap());
    builder
        .append_pax_extensions([("mtime", &b"-315622800"[..])])
        .unwrap();
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o644);
    header.set_size(0);
    builder
        .append_data(&mut header, "old.txt", std::io::empty())
        .unwrap();
    builder.finish().unwrap();

    let text = stdout(&dir, &["list", "-l", "--json", "o.tar"]);

    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        json["data"]["entries"][0]["modified"],
        serde_json::json!(-315_622_800),
        "{text}"
    );
}
