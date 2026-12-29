//! #1602: a destination published by a staged extraction is one its owner can
//! enter, whatever the umask withholds.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use tempfile::TempDir;

#[test]
fn a_staged_destination_is_searchable_and_writable_by_its_owner() {
    for mask in ["0177", "0277", "0377"] {
        for flags in [&[][..], &["--atomic"][..]] {
            let work = TempDir::new().unwrap();
            let file = std::fs::File::create(work.path().join("a.tar")).unwrap();
            let mut builder = tar::Builder::new(file);
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, "a.txt", &b"data"[..])
                .unwrap();
            builder.finish().unwrap();

            let output = Command::new("sh")
                .args(["-c", "umask \"$1\"; shift; exec \"$@\"", "sh", mask])
                .arg(assert_cmd::cargo::cargo_bin!("exarch"))
                .args(["extract", "a.tar", "out"])
                .args(flags)
                .current_dir(work.path())
                .output()
                .unwrap();
            assert!(output.status.success(), "{mask} {flags:?}: {output:?}");

            let out = work.path().join("out");
            let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(mode & 0o300, 0o300, "{mask} {flags:?}: {mode:o}");
        }
    }
}
