//! `check_destination` compares names by the case rule of each volume mounted
//! below the destination (#1656).
//!
//! The tests mount their own images with `hdiutil`. Where that fails they
//! return without checking, or fail when `EXARCH_REQUIRE_VOLUME_MOUNT` is set.

#![cfg(target_os = "macos")]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

mod refusal_kind;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;

use exarch_core::ArchiveError;
use exarch_core::DecodeReuse;
use exarch_core::DestinationCheck;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ListOptions;
use exarch_core::ListRequest;
use exarch_core::SecurityConfig;
use refusal_kind::kind;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_symlink;
use tempfile::TempDir;

const FOLDING: &str = "HFS+";
const SENSITIVE: &str = "Case-sensitive HFS+";

/// A disk image attached at a directory, detached on drop.
struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force"])
            .arg(&self.0)
            .stdout(Stdio::null())
            .status();
    }
}

fn hdiutil(command: &mut Command) -> bool {
    command
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Attaches a new image of `filesystem` at `point`, which must exist.
fn mount(images: &Path, filesystem: &str, label: &str, point: &Path) -> Option<Mounted> {
    let image = images.join(format!("{label}.dmg"));
    let attached = hdiutil(
        Command::new("hdiutil")
            .args([
                "create", "-size", "8m", "-volname", label, "-fs", filesystem,
            ])
            .arg(&image),
    ) && hdiutil(
        Command::new("hdiutil")
            .args(["attach", "-nobrowse", "-mountpoint"])
            .arg(point)
            .arg(&image),
    );
    if !attached {
        assert!(
            std::env::var_os("EXARCH_REQUIRE_VOLUME_MOUNT").is_none(),
            "EXARCH_REQUIRE_VOLUME_MOUNT is set, but no image can be mounted"
        );
        eprintln!("WARNING: no image can be mounted; #1656 was not exercised");
        return None;
    }
    Some(Mounted(point.to_path_buf()))
}

/// Writes `m/a` then `m/A/x` with the volume `inner` mounted at `dest/m`, the
/// destination itself on the volume `outer`: the run completes only where
/// `inner` keeps the two spellings apart.
fn assert_judged_by_the_mounted_volume(outer: &str, inner: &str) {
    let images = TempDir::new().unwrap();
    let dest = images.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    let Some(_outer) = mount(images.path(), outer, "exarch-outer", &dest) else {
        return;
    };
    std::fs::create_dir(dest.join("m")).unwrap();
    let Some(_inner) = mount(images.path(), inner, "exarch-inner", &dest.join("m")) else {
        return;
    };
    let archive = images.path().join("a.tar");
    std::fs::write(
        &archive,
        // The link makes the check replay the run.
        tar_archive(&[
            tar_symlink("l", "m"),
            tar_file("m/a", b"x"),
            tar_file("m/A/x", b"y"),
        ]),
    )
    .unwrap();
    let config = SecurityConfig::default().with_allow_symlinks(true);

    let checked = ListRequest::new(&config)
        .with_options(ListOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .for_extraction(&archive, DecodeReuse::default())
        .and_then(|listed| listed.check_destination(&dest, DestinationCheck::Replaceable));
    assert!(!dest.join("m/a").exists(), "the check wrote");
    let extracted = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite))
        .extract(&archive, &dest)
        .map(drop)
        .map_err(|error| match error {
            ArchiveError::PartialExtraction(partial) => partial.into_parts().0,
            other => other,
        });

    assert_eq!(extracted.is_ok(), inner == SENSITIVE, "{extracted:?}");
    assert_eq!(
        checked.as_ref().err().map(kind),
        extracted.as_ref().err().map(kind),
        "check: {checked:?}; extraction: {extracted:?}"
    );
}

#[test]
fn check_destination_keeps_case_on_a_sensitive_volume_below_a_folding_one() {
    assert_judged_by_the_mounted_volume(FOLDING, SENSITIVE);
}
