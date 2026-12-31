//! A hardlink to a file the run wrote without owner read is made (#1652).

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ExtractionReport;
use exarch_core::Result;
use exarch_core::SecurityConfig;
use sink_support::tar_archive;
use sink_support::tar_entry_mode;
use sink_support::tar_hardlink;
use tempfile::TempDir;

fn sealed(name: &str, mode: u32) -> Vec<u8> {
    tar_entry_mode(name, tar::EntryType::Regular, b"data", None, mode)
}

/// Whether this user can read a file of mode 0, as root can.
fn reads_anything(dir: &Path) -> bool {
    let probe = dir.join("probe");
    std::fs::write(&probe, b"").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::File::open(probe).is_ok()
}

fn extract(dir: &Path, entries: &[Vec<u8>]) -> Result<ExtractionReport> {
    let archive = dir.join("a.tar");
    std::fs::write(&archive, tar_archive(entries)).unwrap();
    ExtractRequest::new(&SecurityConfig::default().with_allow_hardlinks(true))
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, dir.join("out"))
}

/// `link` has the mode of `target` and its bytes; both are made readable only
/// after the modes are compared, and then restored.
#[track_caller]
fn assert_linked(out: &Path, link: &str, target: &str, mode: u32) {
    let [link, target] = [link, target].map(|name| out.join(name));
    let modes = [&link, &target].map(|path| path.symlink_metadata().unwrap().mode() & 0o777);
    assert_eq!(modes, [mode; 2], "owner read was added");
    let [copied, written] = [&link, &target].map(|path| {
        let set = |mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set(0o600);
        let data = std::fs::read(path).unwrap();
        set(mode);
        data
    });
    assert_eq!(copied, written);
}

#[test]
fn extract_links_to_a_target_of_mode_zero_and_to_that_link() {
    let dir = TempDir::new().unwrap();
    if reads_anything(dir.path()) {
        return;
    }
    let entries = [
        sealed("z", 0),
        tar_hardlink("h", "z"),
        tar_hardlink("h2", "h"),
    ];

    extract(dir.path(), &entries).unwrap();

    let out = dir.path().join("out");
    assert_linked(&out, "h", "z", 0);
    assert_linked(&out, "h2", "z", 0);
}
