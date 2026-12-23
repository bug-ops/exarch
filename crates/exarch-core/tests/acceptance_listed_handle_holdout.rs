//! Holdout of #1474: a listed TAR is extracted after its path is gone.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]

use exarch_core::DecodeReuse;
use exarch_core::ListRequest;
use exarch_core::ListedExtractOptions;
use exarch_core::NoopProgress;
use exarch_core::SecurityConfig;
use tempfile::TempDir;

#[test]
fn listed_tar_is_extracted_after_the_archive_is_removed() {
    let work = TempDir::new().unwrap();
    for (name, encode) in [("a.tar", false), ("a.tar.zst", true)] {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(6);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "a.txt", &b"listed"[..])
            .unwrap();
        let mut bytes = builder.into_inner().unwrap();
        if encode {
            bytes = zstd::encode_all(bytes.as_slice(), 1).unwrap();
        }
        let archive = work.path().join(name);
        std::fs::write(&archive, bytes).unwrap();
        let config = SecurityConfig::default();
        let listed = ListRequest::new(&config)
            .for_extraction(&archive, DecodeReuse::default())
            .unwrap();
        std::fs::remove_file(&archive).unwrap();

        let out = TempDir::new().unwrap();
        listed
            .extract(
                out.path(),
                &ListedExtractOptions::default(),
                &mut NoopProgress,
            )
            .unwrap();

        assert_eq!(std::fs::read(out.path().join("a.txt")).unwrap(), b"listed");
    }
}
