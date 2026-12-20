//! Acceptance contract of #1381: extracting an old GNU sparse entry under
//! `TarSparsePolicy::Expand` writes bytes identical to the dense expansion,
//! charges the quota on the real size, reports faults as before, and polls for
//! cancellation inside holes as well as inside segments.
//!
//! The differential and error tests pin today's behaviour on every platform.
//! The tests of `enabled_platforms` describe the map-guided write, which only
//! Linux uses. Every path polls for cancellation at the same 8 MiB interval.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod tar_sparse_support;

use std::assert_matches;
use std::num::NonZeroU64;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::SecurityConfig;
use exarch_core::TarSparsePolicy;
use exarch_core::extract_archive;
use tar_sparse_support::Sparse;
use tar_sparse_support::expanded;
use tar_sparse_support::filled;
use tar_sparse_support::regular;
use tar_sparse_support::tar_of;
use tempfile::TempDir;

const CHUNK: usize = 64 * 1024;

type Region = (u64, Vec<u8>);

fn expand() -> SecurityConfig {
    SecurityConfig::default().with_tar_sparse(TarSparsePolicy::Expand)
}

fn write_archive(dir: &TempDir, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join("a.tar");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn root(error: &ArchiveError) -> &ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => root(partial.cause()),
        other => other,
    }
}

/// A sparse member (every segment but the last a multiple of 512 bytes, as the
/// archived data is contiguous) followed by a regular one.
fn archive_of(regions: &[Region], realsize: u64) -> Vec<u8> {
    tar_of(&[
        Sparse::well_formed("sparse.bin", regions, realsize).bytes(),
        regular("after.txt", b"tail"),
    ])
}

#[test]
fn extract_with_expand_writes_the_dense_bytes_across_chunk_boundaries() {
    let cases: [(&str, Vec<Region>, u64); 5] = [
        (
            "a segment spanning three chunks, then a hole",
            vec![(0, filled(b'A', 2 * CHUNK + 512))],
            (3 * CHUNK) as u64,
        ),
        (
            "a leading hole of several chunks and a one byte final segment",
            vec![((3 * CHUNK + 7) as u64, vec![b'Z'])],
            (3 * CHUNK + 8) as u64,
        ),
        (
            "an interior hole that is not a chunk multiple",
            vec![
                (0, filled(b'A', 512)),
                ((512 + 2 * CHUNK + 1) as u64, filled(b'B', 7)),
            ],
            (512 + 2 * CHUNK + 1 + 7) as u64,
        ),
        (
            "a segment ending exactly on a chunk boundary, then a long hole",
            vec![(0, filled(b'C', CHUNK))],
            (5 * CHUNK) as u64,
        ),
        (
            "adjacent segments with no hole between them",
            vec![(0, filled(b'D', 512)), (512, filled(b'E', 100))],
            612,
        ),
    ];

    for (label, regions, realsize) in cases {
        let dir = TempDir::new().unwrap();
        let archive = write_archive(&dir, &archive_of(&regions, realsize));
        let out = dir.path().join("out");

        let report = extract_archive(&archive, &out, &expand()).unwrap();

        assert_eq!(
            std::fs::read(out.join("sparse.bin")).unwrap(),
            expanded(&regions, realsize),
            "{label}"
        );
        assert_eq!(std::fs::read(out.join("after.txt")).unwrap(), b"tail");
        assert_eq!(report.files_extracted, 2, "{label}");
        assert_eq!(report.bytes_written, realsize + 4, "{label}");
    }
}

#[test]
fn extract_with_expand_reserves_the_real_size_before_writing_a_large_hole() {
    let realsize = 8 * 1024 * 1024u64;
    let bytes = archive_of(&[(0, b"hello".to_vec())], realsize);
    let dir = TempDir::new().unwrap();
    let archive = write_archive(&dir, &bytes);
    let at = |limit: u64| expand().with_max_file_size(NonZeroU64::new(limit).unwrap());

    let error =
        extract_archive(&archive, dir.path().join("refused"), &at(realsize - 1)).unwrap_err();
    assert_matches!(
        root(&error),
        ArchiveError::QuotaExceeded { .. },
        "{error:?}"
    );
    assert!(
        !dir.path().join("refused/sparse.bin").exists(),
        "a refused entry leaves no file"
    );

    extract_archive(&archive, dir.path().join("fits"), &at(realsize)).unwrap();
    assert_eq!(
        std::fs::metadata(dir.path().join("fits/sparse.bin"))
            .unwrap()
            .len(),
        realsize
    );
}

/// An archive that ends inside a segment is refused as it is today, and the
/// partial entry is not left behind.
#[test]
fn extract_with_expand_refuses_a_segment_cut_short_as_an_invalid_archive() {
    let regions = vec![(CHUNK as u64, filled(b'S', 4 * CHUNK))];
    let full = Sparse::well_formed("sparse.bin", &regions, (6 * CHUNK) as u64).bytes();
    let cut = full[..512 + 2 * CHUNK].to_vec();
    let dir = TempDir::new().unwrap();
    let archive = write_archive(&dir, &cut);
    let out = dir.path().join("out");

    let error = extract_archive(&archive, &out, &expand()).unwrap_err();

    assert_matches!(
        root(&error),
        ArchiveError::InvalidArchive { .. } | ArchiveError::Io(_),
        "{error:?}"
    );
    assert!(!out.join("sparse.bin").exists(), "no partial file");
}

/// Linux only: the D0 measurement showed no hole preservation on APFS, so the
/// map-guided writer is gated by `WRITES_SPARSE = cfg!(target_os = "linux")`.
#[cfg(target_os = "linux")]
mod enabled_platforms {
    use std::path::Path;

    use exarch_core::ExistingFiles;
    use exarch_core::ExtractRequest;
    use exarch_core::ExtractionOptions;
    use exarch_core::ProgressCallback;
    use exarch_core::Staging;

    use super::*;

    /// Counts the cancellation polls after the first entry starts and says yes
    /// from the `cancel_at`-th one on.
    struct PollCounter {
        started: bool,
        polls: usize,
        cancel_at: Option<usize>,
    }

    impl PollCounter {
        const fn counting() -> Self {
            Self {
                started: false,
                polls: 0,
                cancel_at: None,
            }
        }

        const fn cancelling_at(poll: usize) -> Self {
            Self {
                started: false,
                polls: 0,
                cancel_at: Some(poll),
            }
        }
    }

    impl ProgressCallback for PollCounter {
        fn on_entry_start(&mut self, _path: &Path, _position: exarch_core::EntryPosition) {
            self.started = true;
        }

        fn on_bytes_written(&mut self, _bytes: u64) {}

        fn on_entry_complete(&mut self, _path: &Path) {}

        fn on_complete(&mut self) {}

        fn is_cancelled(&mut self) -> bool {
            if !self.started {
                return false;
            }
            self.polls += 1;
            self.cancel_at.is_some_and(|at| self.polls >= at)
        }
    }

    /// Bytes between two cancellation polls of one entry.
    const INTERVAL: u64 = 8 * 1024 * 1024;

    /// A 32 MiB file whose only archived bytes are 512 at the start.
    const HOLE: u64 = 4 * INTERVAL;

    fn mostly_hole() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let archive = write_archive(&dir, &archive_of(&[(0, filled(b'H', 512))], HOLE));
        (dir, archive)
    }

    #[test]
    fn extract_with_expand_polls_for_cancellation_once_per_interval_of_hole() {
        let (dir, archive) = mostly_hole();
        let mut progress = PollCounter::counting();

        ExtractRequest::new(&expand())
            .with_progress(&mut progress)
            .extract(&archive, dir.path().join("out"))
            .unwrap();

        // The extraction also polls outside the entry's copy, so only a bound
        // on either side of the interval count is pinned.
        let intervals = usize::try_from(HOLE / INTERVAL).unwrap();
        assert!(
            (intervals - 1..=intervals + 4).contains(&progress.polls),
            "{} polls for {intervals} intervals of hole",
            progress.polls
        );
    }

    #[test]
    fn extract_with_expand_is_cancelled_inside_a_hole_and_leaves_no_file() {
        let (dir, archive) = mostly_hole();
        let out = dir.path().join("out");
        let mut progress = PollCounter::cancelling_at(2);

        let error = ExtractRequest::new(&expand())
            .with_progress(&mut progress)
            .extract(&archive, &out)
            .unwrap_err();

        assert!(error.is_cancelled(), "{error:?}");
        assert!(
            progress.polls <= 3,
            "the cancellation is noticed within a poll or two, not at the end: {} polls",
            progress.polls
        );
        assert!(
            !out.join("sparse.bin").exists(),
            "a cancelled entry leaves no file"
        );
    }

    const REAL: u64 = 2 * 1024 * 1024;

    fn two_segments() -> Vec<Region> {
        vec![(0, filled(b'A', 512)), (REAL - 512 - 5, filled(b'B', 5))]
    }

    fn archive_with_two_segments(dir: &TempDir) -> PathBuf {
        write_archive(dir, &archive_of(&two_segments(), REAL))
    }

    fn options(staging: Staging, existing: ExistingFiles) -> ExtractionOptions {
        ExtractionOptions::default()
            .with_staging(staging)
            .with_existing_files(existing)
    }

    #[test]
    // Assumes a file system that keeps holes (ext4, overlayfs, tmpfs).
    fn extract_with_expand_allocates_only_the_archived_blocks() {
        use std::os::unix::fs::MetadataExt;

        let dir = TempDir::new().unwrap();
        let archive = archive_with_two_segments(&dir);
        let out = dir.path().join("out");

        extract_archive(&archive, &out, &expand()).unwrap();

        let meta = std::fs::metadata(out.join("sparse.bin")).unwrap();
        assert_eq!(meta.len(), REAL);
        assert!(
            meta.blocks() * 512 <= REAL / 2,
            "{} bytes allocated for {REAL} real bytes",
            meta.blocks() * 512
        );
    }

    /// Whether `tar` on the path is GNU tar. CI must have it, so there a
    /// missing one fails instead of skipping the comparison.
    fn has_gnu_tar() -> bool {
        let gnu = std::process::Command::new("tar")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.stdout.starts_with(b"tar (GNU tar)"));
        assert!(
            gnu || std::env::var_os("CI").is_none(),
            "GNU tar is required in CI"
        );
        gnu
    }

    fn gnu_tar(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("tar")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(status.success(), "tar {args:?}: {status}");
    }

    #[test]
    fn extract_with_expand_matches_gnu_tar_on_archives_it_wrote() {
        use std::os::unix::fs::FileExt;
        use std::os::unix::fs::MetadataExt;

        const MIB: u64 = 1024 * 1024;
        type Layout = (&'static str, Vec<(u64, u64)>, u64);

        if !has_gnu_tar() {
            return;
        }
        // More than four regions need extension blocks in the header.
        let many: Vec<(u64, u64)> = (0..30).map(|i| (i * MIB, 4096)).collect();
        let layouts: [Layout; 4] = [
            ("a leading hole", vec![(8 * MIB, 4096)], 8 * MIB + 4096),
            ("a trailing hole", vec![(0, 100_000)], 16 * MIB),
            ("many regions", many, 31 * MIB),
            ("no data at all", vec![], 4 * MIB),
        ];

        for (label, regions, realsize) in layouts {
            let dir = TempDir::new().unwrap();
            let source = std::fs::File::create(dir.path().join("sparse.bin")).unwrap();
            source.set_len(realsize).unwrap();
            for (offset, len) in regions {
                let data = filled(b'R', usize::try_from(len).unwrap());
                source.write_all_at(&data, offset).unwrap();
            }
            drop(source);
            gnu_tar(
                dir.path(),
                &["--format=gnu", "-S", "-cf", "a.tar", "sparse.bin"],
            );
            assert_eq!(
                std::fs::read(dir.path().join("a.tar")).unwrap()[156],
                b'S',
                "{label}: GNU tar wrote a sparse entry"
            );
            let reference = dir.path().join("gnu");
            std::fs::create_dir(&reference).unwrap();
            gnu_tar(&reference, &["-xSf", "../a.tar"]);
            let out = dir.path().join("out");

            extract_archive(dir.path().join("a.tar"), &out, &expand()).unwrap();

            let ours = out.join("sparse.bin");
            let theirs = reference.join("sparse.bin");
            assert_eq!(
                std::fs::read(&ours).unwrap(),
                std::fs::read(&theirs).unwrap(),
                "{label}"
            );
            let blocks = |path: &Path| std::fs::metadata(path).unwrap().blocks();
            assert!(
                blocks(&ours) <= blocks(&theirs),
                "{label}: {} blocks allocated, GNU tar allocates {}",
                blocks(&ours),
                blocks(&theirs)
            );
        }
    }

    #[test]
    fn extract_with_expand_writes_the_dense_bytes_under_every_staging() {
        for staging in [Staging::InPlace, Staging::Atomic, Staging::AtomicReplace] {
            let dir = TempDir::new().unwrap();
            let archive = archive_with_two_segments(&dir);
            let out = dir.path().join("out");

            let report = ExtractRequest::new(&expand())
                .with_options(options(staging, ExistingFiles::default()))
                .extract(&archive, &out)
                .unwrap();

            assert_eq!(
                std::fs::read(out.join("sparse.bin")).unwrap(),
                expanded(&two_segments(), REAL),
                "{staging:?}"
            );
            assert_eq!(report.bytes_written, REAL + 4, "{staging:?}");
        }
    }

    #[test]
    fn extract_with_expand_overwrite_replaces_a_larger_dense_file_without_stale_bytes() {
        for staging in [Staging::InPlace, Staging::AtomicReplace] {
            let dir = TempDir::new().unwrap();
            let archive = archive_with_two_segments(&dir);
            let out = dir.path().join("out");
            std::fs::create_dir(&out).unwrap();
            std::fs::write(
                out.join("sparse.bin"),
                vec![b'X'; 2 * usize::try_from(REAL).unwrap()],
            )
            .unwrap();

            ExtractRequest::new(&expand())
                .with_options(options(staging, ExistingFiles::Overwrite))
                .extract(&archive, &out)
                .unwrap();

            assert_eq!(
                std::fs::read(out.join("sparse.bin")).unwrap(),
                expanded(&two_segments(), REAL),
                "{staging:?}: holes must read as zeros, not as the old content"
            );
        }
    }

    #[test]
    fn extract_with_expand_skip_and_refuse_keep_the_existing_file() {
        for (policy, refused) in [(ExistingFiles::Skip, false), (ExistingFiles::Refuse, true)] {
            let dir = TempDir::new().unwrap();
            let archive = archive_with_two_segments(&dir);
            let out = dir.path().join("out");
            std::fs::create_dir(&out).unwrap();
            std::fs::write(out.join("sparse.bin"), b"kept").unwrap();

            let result = ExtractRequest::new(&expand())
                .with_options(options(Staging::InPlace, policy))
                .extract(&archive, &out);

            assert_eq!(result.is_err(), refused, "{policy:?}");
            assert_eq!(std::fs::read(out.join("sparse.bin")).unwrap(), b"kept");
        }
    }

    #[test]
    fn extract_with_expand_cancelled_under_atomic_staging_leaves_no_destination() {
        let (dir, archive) = mostly_hole();
        let out = dir.path().join("out");
        let mut progress = PollCounter::cancelling_at(2);

        let error = ExtractRequest::new(&expand())
            .with_options(options(Staging::Atomic, ExistingFiles::default()))
            .with_progress(&mut progress)
            .extract(&archive, &out)
            .unwrap_err();

        assert!(error.is_cancelled(), "{error:?}");
        assert!(
            !out.exists(),
            "an atomic extraction that is cancelled publishes nothing"
        );
    }
}
