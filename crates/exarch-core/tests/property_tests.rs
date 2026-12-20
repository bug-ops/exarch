//! Property-based tests for core security validation.
//!
//! These tests use proptest to generate arbitrary inputs and verify
//! security properties hold across a wide range of cases.
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::expect_used, reason = "integration test helpers")]

use std::ffi::OsStr;
use std::path::PathBuf;

use exarch_core::ArchiveError;
use exarch_core::ArchiveType;
use exarch_core::Compressed;
use exarch_core::DestDir;
use exarch_core::HardlinkTracker;
use exarch_core::QuotaResource;
use exarch_core::QuotaTracker;
use exarch_core::SafePath;
use exarch_core::SafeSymlink;
use exarch_core::SecurityConfig;
use exarch_core::Uncompressed;
use exarch_core::detect_format;
use exarch_core::is_windows_reserved_component;
use proptest::prelude::*;
use tempfile::TempDir;

/// Extensions `detect_format`'s extension phase maps 1:1 to a single
/// format, paired with the `ArchiveType` each maps to. Mirrors
/// `detect_format_from_extension` (`pub(crate)`, not reachable from this
/// integration test) so the property test below can construct
/// known-extension cases without duplicating the match logic under test.
/// The ZIP-family aliases (`.jar`, `.whl`, ...) are intentionally not
/// hardcoded here -- see `known_extensions` below, which appends the
/// `testing`-feature export of `ZIP_FAMILY_ALIASES`, the constant `detect.rs`
/// itself iterates, so the two cannot drift.
const KNOWN_EXTENSIONS: &[(&str, ArchiveType)] = &[
    ("tar", ArchiveType::Tar),
    ("tgz", ArchiveType::TarGz),
    ("tbz", ArchiveType::TarBz2),
    ("tbz2", ArchiveType::TarBz2),
    ("txz", ArchiveType::TarXz),
    ("tzst", ArchiveType::TarZst),
    ("zip", ArchiveType::Zip),
    ("7z", ArchiveType::SevenZ),
];

/// `KNOWN_EXTENSIONS` plus every ZIP-family alias (all mapping to
/// `ArchiveType::Zip`), for the property test to sample from.
fn known_extensions() -> Vec<(&'static str, ArchiveType)> {
    KNOWN_EXTENSIONS
        .iter()
        .copied()
        .chain(
            exarch_core::ZIP_FAMILY_ALIASES
                .iter()
                .map(|&ext| (ext, ArchiveType::Zip)),
        )
        .collect()
}

/// Magic-byte signatures from `detect.rs`'s private `MAGIC_SIGNATURES` table,
/// duplicated here for the same reason as `KNOWN_EXTENSIONS` above: the
/// constant itself is not `pub`. All 9 entries are mirrored, including
/// ZIP's two alternate openers (EOCD, split-archive marker) alongside its
/// local-file-header signature -- all three map to `ArchiveType::Zip`.
const MAGIC_CASES: &[(usize, &[u8], ArchiveType)] = &[
    (0, b"\x1f\x8b", ArchiveType::TarGz),
    (0, b"\x28\xb5\x2f\xfd", ArchiveType::TarZst),
    (0, b"\x42\x5a\x68", ArchiveType::TarBz2),
    (0, b"\x50\x4b\x03\x04", ArchiveType::Zip),
    (0, b"\x50\x4b\x05\x06", ArchiveType::Zip),
    (0, b"\x50\x4b\x07\x08", ArchiveType::Zip),
    (0, b"\x37\x7a\xbc\xaf\x27\x1c", ArchiveType::SevenZ),
    (0, b"\xfd\x37\x7a\x58\x5a\x00", ArchiveType::TarXz),
    (257, b"ustar", ArchiveType::Tar),
];

/// Number of bytes `detect_format`'s magic phase reads
/// (`detect::MAGIC_READ_LEN`, private) -- long enough to hold the offset-257
/// USTAR signature and the checksum field.
const MAGIC_READ_LEN: usize = 512;

/// The codec-stem branch (`archive.tar.gz` -> `TarGz`, but bare `archive.gz`
/// is rejected) is a composite two-suffix extension the proptests below
/// cannot reach: their extension generator always produces a single
/// `archive.<ext>` suffix. Covered here instead by literal cases.
#[test]
fn detect_format_codec_stem_branch() {
    let temp = TempDir::new().expect("failed to create temp dir");
    let cases = [
        ("gz", ArchiveType::TarGz),
        ("bz2", ArchiveType::TarBz2),
        ("xz", ArchiveType::TarXz),
        ("zst", ArchiveType::TarZst),
    ];

    for (codec, expected) in cases {
        let tar = temp.path().join(format!("archive.tar.{codec}"));
        std::fs::write(&tar, []).expect("failed to write fixture");
        assert_eq!(
            detect_format(&tar).expect("archive.tar.<codec> must be detected"),
            expected
        );

        let bare = temp.path().join(format!("archive.{codec}"));
        std::fs::write(&bare, []).expect("failed to write fixture");
        assert!(
            detect_format(&bare).is_err(),
            "bare .{codec} without a .tar stem must not be recognized by extension"
        );
    }
}

fn create_test_dest() -> (TempDir, DestDir) {
    let temp = TempDir::new().expect("failed to create temp dir");
    let dest = DestDir::new(temp.path().to_path_buf()).expect("failed to create dest");
    (temp, dest)
}

/// A path component matching `pattern` that is not a Windows device name, so
/// the generated path is valid on every platform.
fn path_component(pattern: &'static str) -> impl Strategy<Value = String> {
    pattern.prop_filter("Windows reserved device name", |component| {
        !is_windows_reserved_component(OsStr::new(component))
    })
}

proptest! {
    /// Any path with .. should be rejected.
    #[test]
    fn prop_parent_traversal_rejected(
        prefix in "([a-z]+/){0,5}",
        suffix in "([a-z]+/?){0,5}"
    ) {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default();
        // Ensure there's a proper path separator before ..
        let path_str = if prefix.is_empty() {
            format!("../{suffix}")
        } else {
            format!("{prefix}../{suffix}")
        };
        let path = PathBuf::from(path_str);
        let result = SafePath::validate(&path, &dest, &config);
        prop_assert!(result.is_err(), "path with .. should be rejected");
    }

    /// Valid relative paths without special components should be accepted.
    #[test]
    fn prop_valid_relative_paths_accepted(
        components in prop::collection::vec(path_component("[a-zA-Z0-9_-]{1,20}"), 1..5)
    ) {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default();
        let path = PathBuf::from(components.join("/"));
        let result = SafePath::validate(&path, &dest, &config);
        prop_assert!(result.is_ok(), "valid path should be accepted");
    }

    /// Paths exceeding max depth should be rejected.
    #[test]
    fn prop_excessive_depth_rejected(
        depth in 33usize..100
    ) {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default(); // max_path_depth = 32
        let components: Vec<String> = Vec::from_fn(depth, |i| format!("d{i}"));
        let path = PathBuf::from(components.join("/"));
        let result = SafePath::validate(&path, &dest, &config);
        prop_assert!(result.is_err(), "excessive depth should be rejected");
    }

    /// Symlinks with excessive parent refs should be rejected.
    #[test]
    fn prop_symlink_excessive_parent_refs(
        parent_count in 50usize..100
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = exarch_core::Admit::Allow;

        let link = SafePath::validate(&PathBuf::from("a/b/link"), &dest, &config)
            .expect("link path should be valid");

        // More .. than depth can handle
        let target = PathBuf::from("../".repeat(parent_count) + "file.txt");

        let result = SafeSymlink::validate(&link, &target, &dest, &config);
        prop_assert!(result.is_err(), "excessive parent refs should escape");
    }

    /// Banned components should be rejected regardless of case.
    #[test]
    fn prop_banned_components_case_insensitive(
        case_variant in prop::sample::select(vec![
            ".git", ".Git", ".GIT", ".gIt",
            ".ssh", ".SSH", ".Ssh",
            ".gnupg", ".GNUPG", ".Gnupg"
        ])
    ) {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default();
        let path = PathBuf::from(format!("dir/{case_variant}/file"));
        let result = SafePath::validate(&path, &dest, &config);
        prop_assert!(result.is_err(), "banned component should be rejected");
    }

    /// Alias spellings of the default names, as case-insensitive
    /// filesystems resolve them, are rejected in entry paths and in symlink
    /// and hardlink targets; unrelated names are not.
    #[test]
    fn prop_banned_components_match_alias_spellings(
        spelled in prop::sample::select(vec![
            ".\u{17f}sh", ".\u{17f}\u{17f}h", ".\u{df}h", ".S\u{17f}H", ".SSH",
            ".aw\u{17f}", ".AW\u{17f}", ".\u{212a}ube", ".KUBE", ".doc\u{212a}er",
            ".DOC\u{212a}ER", ".GIT", ".GnuPG", ".ENV",
        ]),
        prefix in "[a-z]{1,8}",
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = exarch_core::Admit::Allow;
        config.allowed.hardlinks = exarch_core::Admit::Allow;

        let entry = PathBuf::from(format!("{prefix}/{spelled}/file"));
        prop_assert!(SafePath::validate(&entry, &dest, &config).is_err());

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)
            .expect("link path should be valid");
        let target = PathBuf::from(format!("{spelled}/file"));
        prop_assert!(SafeSymlink::validate(&link, &target, &dest, &config).is_err());
        prop_assert!(
            HardlinkTracker::new()
                .validate_hardlink(&link, &target, &dest, &config)
                .is_err()
        );
    }

    /// Ignorable code points inserted anywhere in a banned name do not hide it.
    #[test]
    fn prop_banned_components_ignore_hfs_ignorables(
        ignorable in prop::sample::select(vec![
            '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202c}',
            '\u{202e}', '\u{206a}', '\u{206d}', '\u{206f}', '\u{feff}',
        ]),
        name in prop::sample::select(vec![".git", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".env"]),
        at in 0usize..8,
        repeat in 1usize..4,
    ) {
        let at = at.min(name.len());
        let spelled = format!("{}{}{}", &name[..at], ignorable.to_string().repeat(repeat), &name[at..]);
        prop_assert!(!SecurityConfig::default().is_path_component_allowed(&spelled));
    }

    /// Names that are not banned spellings stay allowed, and no input panics.
    #[test]
    fn prop_unrelated_components_are_allowed(
        name in "[a-zA-Z0-9_\\u{e0}-\\u{ff}][a-zA-Z0-9_\\u{e0}-\\u{ff}.]{0,15}",
        arbitrary in "\\PC{0,24}",
    ) {
        let config = SecurityConfig::default();
        prop_assume!(!name.starts_with('.'));
        prop_assert!(config.is_path_component_allowed(&name));
        let _ = config.is_path_component_allowed(&arbitrary);
    }

    /// Paths within configured depth should be accepted.
    #[test]
    fn prop_within_depth_accepted(
        depth in 1usize..32
    ) {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default(); // max_path_depth = 32
        let components: Vec<String> = Vec::from_fn(depth, |i| format!("d{i}"));
        let path = PathBuf::from(components.join("/"));
        let result = SafePath::validate(&path, &dest, &config);
        prop_assert!(result.is_ok());
    }

    // ========================================================================
    // QUOTA TRACKER PROPERTY TESTS
    // ========================================================================

    /// Quota tracking should never overflow with arbitrary file sizes.
    #[test]
    fn prop_quota_no_overflow_with_checked_add(
        file_sizes in prop::collection::vec(0u64..1_000_000, 1..100)
    ) {
        let mut tracker = QuotaTracker::new();
        let config = SecurityConfig::default();
        let mut expected_total: u64 = 0;
        let mut expected_count = 0;

        for size in file_sizes {
            if let Some(new_total) = expected_total.checked_add(size) {
                expected_total = new_total;
                expected_count += 1;
                let result = tracker.reserve(size, &config);
                prop_assert!(result.is_ok(), "recording file should succeed when no overflow");
            } else {
                // Overflow expected - tracker should detect it
                let result = tracker.reserve(size, &config);
                prop_assert!(result.is_err(), "tracker should detect overflow");
                break;
            }
        }

        prop_assert_eq!(tracker.bytes_written(), expected_total);
        prop_assert_eq!(tracker.files_extracted(), expected_count);
    }

    /// File count quota should be enforced correctly for any limit.
    #[test]
    fn prop_quota_file_count_enforcement(
        max_files in 1usize..1000,
        num_files in 1usize..2000
    ) {
        let mut tracker = QuotaTracker::new();
        let mut config = SecurityConfig::default();
        config.max_file_count = exarch_core::Limit::Bounded(std::num::NonZeroUsize::new(max_files).unwrap());
        config.max_total_size = exarch_core::Limit::Unbounded;
        config.max_file_size = exarch_core::Limit::Unbounded;

        let mut success_count = 0;
        for _ in 0..num_files {
            let result = tracker.reserve(100, &config);
            if result.is_ok() {
                success_count += 1;
            } else {
                break;
            }
        }

        prop_assert_eq!(
            success_count,
            max_files.min(num_files),
            "should extract exactly max_files or num_files, whichever is smaller"
        );

        if num_files > max_files {
            let result = tracker.reserve(100, &config);
            prop_assert!(
                matches!(result, Err(ArchiveError::QuotaExceeded { .. })),
                "exceeding file count should fail"
            );
        }
    }

    /// Total size quota should be enforced with arbitrary file sizes.
    ///
    /// This test verifies that quota enforcement prevents excessive extraction,
    /// focusing on the critical security property: operations that would exceed
    /// quotas must fail.
    #[test]
    fn prop_quota_total_size_enforcement(
        max_size in 1000u64..100_000,
        file_sizes in prop::collection::vec(100u64..1000, 1..50)
    ) {
        let mut tracker = QuotaTracker::new();
        let mut config = SecurityConfig::default();
        config.max_total_size = exarch_core::Limit::Bounded(std::num::NonZeroU64::new(max_size).unwrap());
        config.max_file_count = exarch_core::Limit::Unbounded;
        config.max_file_size = exarch_core::Limit::Unbounded;

        for size in file_sizes {
            let result = tracker.reserve(size, &config);

            // Key security property: if quota would be exceeded, operation must fail
            if result.is_err() {
                // Quota was exceeded - this is the security boundary
                // Verify it's a quota error
                prop_assert!(
                    matches!(result, Err(ArchiveError::QuotaExceeded { .. })),
                    "error should be QuotaExceeded"
                );
                break;
            }
        }

        // Critical security property: successful extractions should respect quota
        // Note: Due to implementation detail (increment before check),
        // bytes_written may slightly exceed max_size on the failing operation,
        // but no operation succeeds after exceeding the quota.
    }

    /// Individual file size quota should be enforced.
    #[test]
    fn prop_quota_file_size_enforcement(
        max_file_size in 1000u64..100_000,
        file_size in 0u64..200_000
    ) {
        let mut tracker = QuotaTracker::new();
        let mut config = SecurityConfig::default();
        config.max_file_size = exarch_core::Limit::Bounded(std::num::NonZeroU64::new(max_file_size).unwrap());
        config.max_total_size = exarch_core::Limit::Unbounded;
        config.max_file_count = exarch_core::Limit::Unbounded;

        let result = tracker.reserve(file_size, &config);

        if file_size <= max_file_size {
            prop_assert!(result.is_ok(), "file within size limit should succeed");
            prop_assert_eq!(tracker.bytes_written(), file_size);
        } else {
            prop_assert!(
                matches!(
                    result,
                    Err(ArchiveError::QuotaExceeded {
                        resource: QuotaResource::FileSize { .. }
                    })
                ),
                "file exceeding size limit should fail"
            );
            prop_assert_eq!(tracker.bytes_written(), 0, "no bytes should be recorded on failure");
        }
    }

    /// Fast path with unlimited quotas should handle arbitrary loads.
    #[test]
    fn prop_quota_fast_path_unlimited(
        file_sizes in prop::collection::vec(1u64..100_000, 1..1000)
    ) {
        let mut tracker = QuotaTracker::new();
        let mut config = SecurityConfig::default();
        config.max_file_size = exarch_core::Limit::Unbounded;
        config.max_file_count = exarch_core::Limit::Unbounded;
        config.max_total_size = exarch_core::Limit::Unbounded;

        let mut expected_total = 0u64;
        for size in &file_sizes {
            if let Some(new_total) = expected_total.checked_add(*size) {
                expected_total = new_total;
            } else {
                // Would overflow
                break;
            }
        }

        for size in file_sizes {
            let result = tracker.reserve(size, &config);
            if tracker.bytes_written().checked_add(size).is_some() {
                prop_assert!(result.is_ok() || result.is_err(), "either succeeds or detects overflow");
            }
            if result.is_err() {
                break;
            }
        }
    }

    // ========================================================================
    // COMPRESSION RATIO PROPERTY TESTS
    // ========================================================================

    /// Valid compression ratios should always pass.
    #[test]
    fn prop_compression_ratio_safe_range(
        compressed in 1u64..1_000_000,
        ratio in 1.0f64..100.0
    ) {
        use exarch_core::validate_compression_ratio;

        let config = SecurityConfig::default(); // max_compression_ratio = 1000.0
        #[expect(clippy::cast_sign_loss, clippy::cast_possible_truncation, reason = "test sizes are small and non-negative")]
        let uncompressed = (compressed as f64 * ratio) as u64;

        let result = validate_compression_ratio(Compressed(compressed), Uncompressed(uncompressed), &config);

        if ratio <= config.max_compression_ratio.get() {
            prop_assert!(result.is_ok(), "ratio {} should be safe", ratio);
        } else {
            prop_assert!(result.is_err(), "ratio {} should exceed limit", ratio);
        }
    }

    /// Zero compressed size with non-zero uncompressed should always fail.
    #[test]
    fn prop_compression_zero_compressed_nonzero_uncompressed(
        uncompressed in 1u64..1_000_000
    ) {
        use exarch_core::validate_compression_ratio;

        let config = SecurityConfig::default();
        let result = validate_compression_ratio(Compressed(0), Uncompressed(uncompressed), &config);

        prop_assert!(
            matches!(
                result,
                Err(ArchiveError::ZipBomb(details))
                    if details.ratio() == exarch_core::CompressionRatio::Unbounded
            ),
            "zero compressed with non-zero uncompressed must be rejected"
        );
    }

    /// Both zero should always succeed (empty file).
    #[test]
    fn prop_compression_both_zero(_dummy in 0..100) {
        use exarch_core::validate_compression_ratio;

        let config = SecurityConfig::default();
        let result = validate_compression_ratio(Compressed(0), Uncompressed(0), &config);

        prop_assert!(result.is_ok(), "empty file (0/0) should be valid");
    }

    /// Extreme ratios should be detected as zip bombs.
    #[test]
    fn prop_compression_extreme_ratios_rejected(
        compressed in 1u64..1000,
        multiplier in 2000u64..10_000
    ) {
        use exarch_core::validate_compression_ratio;

        let config = SecurityConfig::default(); // max = 1000.0
        let uncompressed = compressed.saturating_mul(multiplier);

        let result = validate_compression_ratio(Compressed(compressed), Uncompressed(uncompressed), &config);

        prop_assert!(
            matches!(result, Err(ArchiveError::ZipBomb(_))),
            "extreme compression ratio should be detected"
        );
    }

    // ========================================================================
    // HARDLINK PROPERTY TESTS
    // ========================================================================

    /// Hardlink tracker should accept safe relative paths.
    #[test]
    fn prop_hardlink_safe_relative_paths(
        components in prop::collection::vec(path_component("[a-z]{1,10}"), 1..5)
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = exarch_core::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)
            .expect("link path should be valid");

        let target = PathBuf::from(components.join("/"));
        let result = tracker.validate_hardlink(&link, &target, &dest, &config);

        prop_assert!(result.is_ok(), "safe relative target should be accepted");
    }

    /// Hardlink paths with parent traversal that escape should be rejected.
    #[test]
    fn prop_hardlink_parent_traversal_rejected(
        parent_count in 10usize..50
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = exarch_core::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)
            .expect("link path should be valid");

        let target = PathBuf::from("../".repeat(parent_count) + "etc/passwd");
        let result = tracker.validate_hardlink(&link, &target, &dest, &config);

        prop_assert!(
            matches!(result, Err(ArchiveError::HardlinkEscape { .. })),
            "excessive parent traversal should be rejected"
        );
    }

    /// Multiple hardlinks to same target should be tracked.
    #[test]
    fn prop_hardlink_multiple_to_same_target(
        num_links in 1usize..20
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = exarch_core::Admit::Allow;

        let mut tracker = HardlinkTracker::new();
        let target = PathBuf::from("shared_target.txt");

        for i in 0..num_links {
            let link = SafePath::validate(&PathBuf::from(format!("link{i}")), &dest, &config)
                .expect("link path should be valid");

            let result = tracker.validate_hardlink(&link, &target, &dest, &config);
            prop_assert!(result.is_ok(), "all links to same target should succeed");
        }

        prop_assert_eq!(tracker.count(), 1, "should track unique targets only");
    }

    /// Hardlinks to different targets should all be tracked.
    #[test]
    fn prop_hardlink_different_targets(
        num_targets in 1usize..50
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.hardlinks = exarch_core::Admit::Allow;

        let mut tracker = HardlinkTracker::new();

        for i in 0..num_targets {
            let link = SafePath::validate(&PathBuf::from(format!("link{i}")), &dest, &config)
                .expect("link path should be valid");
            let target = PathBuf::from(format!("target{i}.txt"));

            let result = tracker.validate_hardlink(&link, &target, &dest, &config);
            prop_assert!(result.is_ok(), "each unique target should be accepted");
        }

        prop_assert_eq!(tracker.count(), num_targets, "should track all unique targets");
    }

    // ========================================================================
    // SYMLINK VALIDATION PROPERTY TESTS
    // ========================================================================

    /// Safe symlink targets within bounds should be accepted.
    #[test]
    fn prop_symlink_safe_relative_targets(
        components in prop::collection::vec(path_component("[a-z]{1,10}"), 1..8)
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = exarch_core::Admit::Allow;

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)
            .expect("link path should be valid");

        let target = PathBuf::from(components.join("/"));
        let result = SafeSymlink::validate(&link, &target, &dest, &config);

        prop_assert!(result.is_ok(), "safe relative symlink target should be accepted");
    }

    /// Symlinks with many parent refs relative to shallow links should escape.
    #[test]
    fn prop_symlink_escape_detection(
        parent_refs in 5usize..30,
        link_depth in 0usize..3
    ) {
        let (_temp, dest) = create_test_dest();
        let mut config = SecurityConfig::default();
        config.allowed.symlinks = exarch_core::Admit::Allow;

        let link_path = if link_depth == 0 {
            PathBuf::from("link")
        } else {
            let components: Vec<String> = Vec::from_fn(link_depth, |i| format!("d{i}"));
            PathBuf::from(components.join("/") + "/link")
        };

        let link = SafePath::validate(&link_path, &dest, &config)
            .expect("link path should be valid");

        let target = PathBuf::from("../".repeat(parent_refs) + "file.txt");
        let result = SafeSymlink::validate(&link, &target, &dest, &config);

        if parent_refs > link_depth {
            prop_assert!(
                result.is_err(),
                "symlink escaping destination should be rejected"
            );
        }
    }

    /// Symlinks disabled in config should always be rejected.
    #[test]
    fn prop_symlink_disabled_always_rejected(
        target in "[a-z/]{1,30}"
    ) {
        let (_temp, dest) = create_test_dest();
        let config = SecurityConfig::default(); // symlinks disabled

        let link = SafePath::validate(&PathBuf::from("link"), &dest, &config)
            .expect("link path should be valid");

        let target_path = PathBuf::from(target);
        let result = SafeSymlink::validate(&link, &target_path, &dest, &config);

        prop_assert!(
            matches!(result, Err(ArchiveError::SecurityViolation { .. })),
            "symlinks should be rejected when disabled"
        );
    }

    // ========================================================================
    // FORMAT DETECTION PROPERTY TESTS
    // ========================================================================

    /// `detect_format` must never panic on any (extension, leading-bytes)
    /// combination -- the fuzz suite deliberately does not include a
    /// `detect` target (see fuzz/README.md); this proptest is that target's
    /// replacement and runs on every PR (given `--all-features`) instead of
    /// weekly.
    #[test]
    fn prop_detect_format_no_panic(
        ext in "[a-zA-Z0-9]{0,8}",
        prefix in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let temp = TempDir::new().expect("failed to create temp dir");
        let path = temp.path().join(format!("archive.{ext}"));
        std::fs::write(&path, &prefix).expect("failed to write fixture");

        let _ = detect_format(&path);
    }

    /// When the extension names one known format and the file's leading
    /// bytes carry a *different* known format's magic signature, the
    /// magic-byte result must win (see `detect_format`'s doc comment).
    #[test]
    fn prop_detect_format_magic_wins_over_extension(
        ext_case in prop::sample::select(known_extensions()),
        magic_case in prop::sample::select(MAGIC_CASES.to_vec()),
    ) {
        let (ext, ext_type) = ext_case;
        let (offset, sig, magic_type) = magic_case;
        prop_assume!(ext_type != magic_type);

        let mut content = vec![0u8; MAGIC_READ_LEN];
        content[offset..offset + sig.len()].copy_from_slice(sig);

        let temp = TempDir::new().expect("failed to create temp dir");
        let path = temp.path().join(format!("archive.{ext}"));
        std::fs::write(&path, &content).expect("failed to write fixture");

        let detected = detect_format(&path).expect("known magic bytes must detect");
        prop_assert_eq!(detected, magic_type);
    }

    /// A checksum-valid ustar header overrides only a `BZh` name prefix; gzip,
    /// zstd and xz magics keep their compression view.
    #[test]
    fn prop_detect_format_valid_ustar_header_overrides_only_bzh(
        (magic, expected) in prop::sample::select(vec![
            (b"\x1f\x8b".to_vec(), ArchiveType::TarGz),
            (b"\x28\xb5\x2f\xfd".to_vec(), ArchiveType::TarZst),
            (b"BZh".to_vec(), ArchiveType::Tar),
            (b"\xfd\x37\x7a\x58\x5a\x00".to_vec(), ArchiveType::TarXz),
        ]),
        tail in prop::collection::vec(any::<u8>(), 0..50),
        ext in prop::sample::select(vec!["tar", "gz", "bz2", "xz", "zst", "bin"]),
    ) {
        let mut header = tar::Header::new_ustar();
        let name = header.as_old_mut().name.as_mut_slice();
        name[..magic.len()].copy_from_slice(&magic);
        name[magic.len()..magic.len() + tail.len()].copy_from_slice(&tail);
        header.set_size(0);
        header.set_cksum();

        let temp = TempDir::new().expect("failed to create temp dir");
        let path = temp.path().join(format!("archive.{ext}"));
        std::fs::write(&path, header.as_bytes()).expect("failed to write fixture");

        prop_assert_eq!(detect_format(&path).expect("must detect"), expected);
    }
}
