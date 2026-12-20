//! Acceptance contract of #1455: an entry the selection leaves out gets
//! lexical checks plus the vetting of the parents of its would-be landing, and
//! nothing more. An unreadable directory below the landing does not refuse the
//! run, and a destination symlink at the landing itself, which nothing writes
//! through, does not either, with or without `--allow-symlinks`.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use exarch_core::ConfigSetting;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ExtractRequest;
use exarch_core::SecurityConfig;
use sink_support::tar_archive;
use sink_support::tar_file;
use tempfile::TempDir;

fn excluding(config: SecurityConfig, pattern: &str) -> SecurityConfig {
    config.with_selection(
        EntrySelection::default()
            .with_exclude(EntryPattern::parse_for(ConfigSetting::EntryExclude, pattern).unwrap()),
    )
}

fn archive(dir: &TempDir, names: &[&str]) -> std::path::PathBuf {
    let entries: Vec<_> = names.iter().map(|n| tar_file(n, b"x")).collect();
    let path = dir.path().join("a.tar");
    std::fs::write(&path, tar_archive(&entries)).unwrap();
    path
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn extract_left_out_entry_below_an_unreadable_directory_succeeds_and_writes_the_rest() {
    for allow_symlinks in [false, true] {
        let dir = TempDir::new().unwrap();
        let archive = archive(&dir, &["d/x", "k"]);
        let out = dir.path().join("out");
        std::fs::create_dir_all(out.join("d")).unwrap();
        set_mode(&out.join("d"), 0o000);
        let unreadable = std::fs::read_dir(out.join("d")).is_err();
        let config = excluding(
            SecurityConfig::default().with_allow_symlinks(allow_symlinks),
            "d/x",
        );

        let outcome = ExtractRequest::new(&config).extract(&archive, &out);

        set_mode(&out.join("d"), 0o755);
        if !unreadable {
            eprintln!("skipped: the directory stays readable for this user");
            return;
        }
        let report = outcome.unwrap_or_else(|e| panic!("allow_symlinks={allow_symlinks}: {e}"));
        assert_eq!(report.files_extracted, 1, "allow_symlinks={allow_symlinks}");
        assert_eq!(std::fs::read(out.join("k")).unwrap(), b"x");
    }
}
