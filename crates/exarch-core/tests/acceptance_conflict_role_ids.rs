//! Acceptance contract of #1463: the conflict role has stable ids and crosses
//! the FFI boundary.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use exarch_core::ArchiveError;
use exarch_core::ClosedEnum;
use exarch_core::ConflictRole;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::FfiDetail;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[test]
fn conflict_role_has_the_ids_landing_and_parent() {
    assert_eq!(<ConflictRole as ClosedEnum>::NAMES, ["landing", "parent"]);
}

/// The conflicts of extracting the one file `entry` into a destination that
/// holds the file `occupied`.
fn ffi_roles(entry: &str, occupied: &str) -> Vec<(String, ConflictRole)> {
    let dir = TempDir::new().unwrap();
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_mode(0o644);
    builder.append_data(&mut header, entry, &b"x"[..]).unwrap();
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join(occupied), b"old").unwrap();

    let config = SecurityConfig::default();
    let error: ArchiveError = ExtractRequest::new(&config)
        .with_options(ExtractionOptions::default().with_existing_files(ExistingFiles::Refuse))
        .extract(&archive, &out)
        .unwrap_err();

    let message = error.into_ffi_message();
    let FfiDetail::Occupied { conflicts, .. } = message.detail else {
        panic!("not an occupancy refusal: {}", message.description);
    };
    conflicts
        .iter()
        .map(|conflict| (conflict.path.clone(), conflict.role))
        .collect()
}

#[test]
fn ffi_conflicts_carry_the_role_of_each_path() {
    assert_eq!(
        ffi_roles("f/x", "f"),
        [("f".to_owned(), ConflictRole::Parent)]
    );
    assert_eq!(
        ffi_roles("g", "g"),
        [("g".to_owned(), ConflictRole::Landing)]
    );
}
