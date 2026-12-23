//! Acceptance contract of #1462: creation succeeds on a tree deeper than the
//! process descriptor limit, also when the source is named as `link/` (#1477).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "integration test fixture setup")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

use std::path::Path;
use std::process::Command;

use assert_cmd::cargo::cargo_bin;
use tempfile::TempDir;

const LEVELS: usize = 300;
const DESCRIPTORS: usize = 256;

/// `real` holds 300 nested directories, a file in the innermost one and files
/// in the root itself; `lnk` is a symlink to it.
fn deep_tree(dir: &Path) {
    let real = dir.join("real");
    let mut deepest = real.clone();
    for _ in 0..LEVELS {
        deepest.push("d");
    }
    std::fs::create_dir_all(&deepest).expect("tree");
    std::fs::write(deepest.join("leaf"), b"leaf").expect("leaf");
    for name in ["a.txt", "z.txt"] {
        std::fs::write(real.join(name), b"root").expect("root file");
    }
    std::os::unix::fs::symlink("real", dir.join("lnk")).expect("link");
}

/// Creates an archive of `source` under the descriptor limit and returns the
/// files extracted from it.
fn create_under_the_limit(dir: &Path, source: &str, flags: &[&str]) {
    let output = Command::new("sh")
        .args([
            "-c",
            &format!("ulimit -n {DESCRIPTORS} && exec \"$0\" \"$@\""),
        ])
        .arg(cargo_bin("exarch"))
        .args(["create", "o.tar", source])
        .args(flags)
        .current_dir(dir)
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{source} {flags:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let out = dir.join("out");
    assert_cmd::cargo::cargo_bin_cmd!("exarch")
        .args(["extract", "--max-path-depth", "400", "o.tar", "out"])
        .current_dir(dir)
        .assert()
        .success();
    let mut leaf = out.clone();
    for _ in 0..LEVELS {
        leaf.push("d");
    }
    assert_eq!(std::fs::read(leaf.join("leaf")).expect("leaf"), b"leaf");
    for name in ["a.txt", "z.txt"] {
        assert_eq!(std::fs::read(out.join(name)).expect("root file"), b"root");
    }
}

#[test]
fn test_create_tree_deeper_than_the_descriptor_limit() {
    for flags in [&[][..], &["--follow-symlinks"][..]] {
        let temp = TempDir::new().expect("temp dir");
        deep_tree(temp.path());
        create_under_the_limit(temp.path(), "real", flags);
    }
}

#[test]
fn test_create_deep_tree_named_by_a_trailing_slash_link() {
    let temp = TempDir::new().expect("temp dir");
    deep_tree(temp.path());
    create_under_the_limit(temp.path(), "lnk/", &[]);
}
