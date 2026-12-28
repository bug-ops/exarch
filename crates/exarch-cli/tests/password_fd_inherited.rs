//! #1572: `--password-fd` reads the descriptor it inherited, with its offset
//! and access mode, the same on every Unix; it does not reopen the file.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

use tempfile::TempDir;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/encrypted-aes256.zip")
}

fn password_file(dir: &TempDir, content: &str) -> PathBuf {
    let path = dir.path().join("password.txt");
    std::fs::write(&path, content).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// Runs `script` in `sh`, with `$0` the binary, `$1` the archive, `$2` the
/// password file and `$3` a directory for the output.
fn shell(script: &str, password: &Path, dir: &TempDir) -> Output {
    Command::new("sh")
        .args(["-c", script])
        .arg(assert_cmd::cargo::cargo_bin!("exarch"))
        .arg(fixture())
        .arg(password)
        .arg(dir.path())
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn the_password_is_read_from_the_offset_the_caller_left() {
    let dir = TempDir::new().unwrap();
    let file = password_file(&dir, "not-the-password\ncorrect-horse\n");

    let output = shell(
        r#"exec 3<"$2"; read -r skipped <&3; exec "$0" extract --password-fd 3 "$1" "$3/out""#,
        &file,
        &dir,
    );

    assert!(output.status.success(), "{output:?}");
    assert!(dir.path().join("out/hello.txt").exists());
}

#[test]
fn a_second_run_on_the_same_descriptor_starts_where_the_first_stopped() {
    let dir = TempDir::new().unwrap();
    let file = password_file(&dir, "correct-horse\n");

    let output = shell(
        r#"exec 3<"$2"; "$0" extract --password-fd 3 "$1" "$3/one" || exit 9
           exec "$0" extract --password-fd 3 "$1" "$3/two""#,
        &file,
        &dir,
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(dir.path().join("one/hello.txt").exists());
    assert!(!dir.path().join("two").exists());
    assert!(stderr(&output).contains("must not be empty"), "{output:?}");
}

#[test]
fn a_closed_descriptor_is_reported_with_the_inheritance_hint() {
    let dir = TempDir::new().unwrap();
    let file = password_file(&dir, "correct-horse\n");

    let output = shell(
        r#"exec "$0" extract --password-fd 9 "$1" "$3/out" 9<&-"#,
        &file,
        &dir,
    );

    assert!(!output.status.success(), "{output:?}");
    let message = stderr(&output);
    assert!(message.contains("file descriptor 9"), "{message}");
    assert!(message.contains("inherited and open"), "{message}");
}

#[test]
fn a_write_only_descriptor_is_not_opened_again_for_reading() {
    let dir = TempDir::new().unwrap();
    let file = password_file(&dir, "correct-horse\n");

    let output = shell(
        r#"exec "$0" extract --password-fd 3 "$1" "$3/out" 3>>"$2""#,
        &file,
        &dir,
    );

    assert!(!output.status.success(), "{output:?}");
    let message = stderr(&output);
    assert!(message.contains("not readable"), "{message}");
    assert!(!message.contains("inherited"), "{message}");
    assert!(!dir.path().join("out").exists());
}
