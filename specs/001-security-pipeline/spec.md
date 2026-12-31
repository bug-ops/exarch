---
aliases:
  - Security Pipeline Spec
  - exarch Security Spec
tags:
  - sdd
  - spec
  - security
  - rust
created: 2026-05-20
updated: 2026-12-29
status: implemented
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[002-format-handlers/spec]]"
  - "[[003-config-api/spec]]"
  - "[[013-quota-permit-capability-token/spec]]"
  - "[[014-config-typestate-validation/spec]]"
  - "[[016-sanitized-mode-and-non-exhaustive-enums/spec]]"
  - "[[017-zip-header-consistency/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
  - "[[022-extract-entry-selection/spec]]"
  - "[[023-entry-selection-glob-patterns/spec]]"
---

# Feature: Security Pipeline

> [!note] Revision 2026-11-15: a file entry over an escaping symlink (#1221)
> A file entry that lands on an existing symlink whose target is outside the destination is the typed occupant refusal in every front end, not `PathTraversal` (FR-057).

> [!note] Revision 2026-11-14: directory over an escaping symlink, run records in every mode, long landings (#1204, #1215, #1216)
> A directory entry over a symlink that existed before the run and escapes is `ReplacesSymlink` for every format and spelling (FR-054); a directory landing is judged through its pinned parent whatever the host path length (FR-055); every mode records what it creates, so `by` is `Archive` under `Skip` too (FR-026).

> [!note] Revision 2026-11-04 (50-issue batch, shipped in 0.9.0)
> `EntryValidator`, `ValidatedEntry`, `ValidatedEntryType` and `ValidationReport` were removed (#900) and the `Unvalidated`/`Validated` typestate with them (#898); older notes below that name them describe the design of the release they mention. Current names: `ValidatorCore`, `ValidatedFile`, `ValidatedSymlink`, `ValidatedHardlink`, `AdmittedSize`, `CheckedLinkTarget`, `VirtualTree::project_landing`. See FR-018 and FR-036 to FR-043.

> [!info] Metadata
> **Subsystem**: exarch-core / security
> **MSRV**: Rust 1.100
> **Source**: extracted from [[001-exarch-system/spec]]

## 1. Overview

### Problem Statement

Archive extraction is a primary attack surface: path traversal, zip bombs,
symlink escapes, and hardlink attacks have affected nearly every major archive
library. Existing Rust crates expose raw decompression without integrated
validation, leaving each consumer to re-implement mitigations inconsistently.

### Goal

Provide a single, typed security pipeline inside `exarch-core` that validates
every archive entry before any bytes reach disk. The pipeline is the only
place where security decisions are made — format handlers and bindings must
route all entries through it.

### Out of Scope

- Security configuration API (see [[003-config-api/spec]])
- Format-specific parsing (see [[002-format-handlers/spec]])
- Progress reporting during validation (see [[004-progress-tracking/spec]])
- GUI or web interface

## 2. User Stories

### US-001: Path Traversal Prevention

AS A Rust developer using `extract_archive()`
I WANT every archive entry path to be validated before any file is written
SO THAT traversal sequences (`../`), absolute paths, null bytes, and banned
components are rejected before I/O begins

**Acceptance criteria:**
```
GIVEN an archive containing a path traversal entry (e.g. "../etc/passwd")
WHEN extract_archive() is called
THEN extraction fails with ArchiveError::PathTraversal before any file is written
```

```
GIVEN an archive entry path containing a banned component (e.g. ".git/config")
WHEN extract_archive() is called
THEN extraction fails with ArchiveError::SecurityViolation whose relaxable_by is
     PolicySetting::BannedComponents
```

### US-002: Zip Bomb Detection

AS A security engineer
I WANT archives with extreme compression ratios to be rejected
SO THAT a malicious archive cannot exhaust disk space or memory

**Acceptance criteria:**
```
GIVEN an archive entry where uncompressed_size / compressed_size > max_compression_ratio
WHEN the entry is validated
THEN the entry is rejected with ArchiveError::ZipBomb(ZipBombDetails) before any bytes are written
```

```
GIVEN an entry or solid block that claims data from zero compressed bytes
WHEN the entry is validated
THEN it is rejected with ArchiveError::ZipBomb whose ratio is CompressionRatio::Unbounded
     (never InvalidArchive)
```

### US-003: Symlink and Hardlink Control

AS A system administrator
I WANT symlinks and hardlinks to be denied by default
SO THAT attackers cannot use them to escape the extraction directory

**Acceptance criteria:**
```
GIVEN a symlink entry and SecurityConfig with allowed.symlinks = false
WHEN the entry is validated
THEN extraction fails with ArchiveError::SecurityViolation whose relaxable_by is
     PolicySetting::Symlinks
```

```
GIVEN a symlink entry and SecurityConfig with allowed.symlinks = true
WHEN the resolved target escapes output_dir
THEN extraction fails with ArchiveError::SymlinkEscape
```

```
GIVEN a link target whose ".." components leave a directory that does not exist yet
      (one the archive may create later) and is not part of the link's own parent chain
WHEN the entry is validated
THEN extraction fails with ArchiveError::SymlinkEscape (HardlinkEscape for a hardlink)
```

### US-004: Quota Enforcement

AS A server operator
I WANT per-file and total-size limits enforced during extraction
SO THAT a single archive cannot exhaust disk space

**Acceptance criteria:**
```
GIVEN a file entry whose uncompressed size exceeds max_file_size
WHEN the entry is validated
THEN extraction fails with ArchiveError::QuotaExceeded { resource: FileSize { .. } }
```

```
GIVEN cumulative uncompressed size across entries exceeds max_total_size
WHEN the next entry is validated
THEN extraction fails with ArchiveError::QuotaExceeded { resource: TotalSize { .. } }
```

### US-005: Permission Sanitization

AS A system administrator on Unix
I WANT setuid, setgid and sticky bits stripped from extracted files
SO THAT an archive cannot install privileged executables

**Acceptance criteria:**
```
GIVEN a regular file entry with setuid, setgid or sticky bits set (mode & 0o7000 != 0)
WHEN the entry is extracted on Unix
THEN the written file has those bits cleared; the mode carried by the validated file proof is the sanitized value
```

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | WHEN any archive entry path is validated, THE SYSTEM SHALL reject paths containing `../` or absolute paths (`PathTraversal`), null bytes (`SecurityViolation`), or components matching `banned_path_components` (`SecurityViolation`, `relaxable_by` `BannedComponents`); a component matches after the HFS+ ignorable code points U+200C-U+200F, U+202A-U+202E, U+206A-U+206F and U+FEFF are dropped, then NFD and a per-character upper/lower/upper case mapping (a superset of full case folding), and a configured name that folds to nothing is `InvalidConfiguration` (FR-059; [[003-config-api/spec]] FR-041) | must |
| FR-002 | WHEN a file entry's uncompressed size exceeds `max_file_size`, THE SYSTEM SHALL reject it with `QuotaExceeded` | must |
| FR-003 | WHEN the cumulative uncompressed size across all file entries exceeds `max_total_size`, THE SYSTEM SHALL reject further entries with `QuotaExceeded` | must |
| FR-004 | WHEN a file entry has a known compressed size and the ratio (uncompressed / compressed) exceeds `max_compression_ratio`, THE SYSTEM SHALL reject it with `ZipBomb(ZipBombDetails)` before writing any bytes; data claimed from zero compressed bytes is `ZipBomb` with an `Unbounded` ratio, and a whole 7z solid block is checked against `SolidLimits::max_ratio` (`ZipBombScope::SolidBlock`; the ratio check uses `SolidLimits::DEFAULT` while solid archives are refused); the comparison SHALL be exact for every `u64` size pair and every accepted limit (`RatioLimit::is_exceeded_by`): a ratio equal to the limit is admitted and any ratio above it is refused, also for sizes above 2^53 bytes, and only the ratio carried in `ZipBombDetails` for display is an approximate `f64` (#1446) | must |
| FR-005 | WHEN a symlink entry is encountered and `allowed.symlinks` is false, THE SYSTEM SHALL reject it with `SecurityViolation` whose `relaxable_by` is `PolicySetting::Symlinks` | must |
| FR-006 | WHEN a symlink entry is encountered and `allowed.symlinks` is true, THE SYSTEM SHALL validate that the resolved symlink target does not escape `output_dir`, following on-disk symlinks, and SHALL refuse, as unresolvable (FR-046, #1459), a target whose `..` leaves a missing name or a file that is not part of the link's own parent chain; a link chain that ends in a dangling archive symlink SHALL be resolved lexically and accepted while it stays inside `output_dir`, for symlink and hardlink targets alike: a `..` may cross a missing name only when that name is on the new link's own parent chain, and an absolute target in a followed link, a `..` above the root, an exhausted hop budget (a loop, refused as `LinkTargetUnresolvable`, FR-046) or a regular file crossed inside a followed link still refuses the link (#1443); once a `..` has left such a name, `SafeSymlink`, the handle-based resolver and `VirtualTree` look nothing up any more and follow only the depth: a target that climbs above the root is still an escape, any other one is unresolvable (#1459); the depth limit on link targets (FR-010) does not hide an escape by leading `..` alone, which stays `SymlinkEscape` (a hardlink `HardlinkEscape`), while a target with a name before a long `..` run can be reported as the depth refusal instead; resolution is further bounded by FR-064 | must |
| FR-007 | WHEN a hardlink entry is encountered and `allowed.hardlinks` is false, THE SYSTEM SHALL reject it with `SecurityViolation` whose `relaxable_by` is `PolicySetting::Hardlinks` | must |
| FR-008 | WHEN a hardlink entry is encountered and `allowed.hardlinks` is true, THE SYSTEM SHALL validate that the hardlink target path, resolved through on-disk symlinks, is within `output_dir` (`HardlinkEscape` otherwise); a target absent when the link is created is `InvalidArchive` | must |
| FR-009 | WHEN extracting files on Unix, THE SYSTEM SHALL strip setuid (0o4000), setgid (0o2000) and sticky (0o1000) bits from the permissions of every regular file, for every format, so that TAR, ZIP and 7z extract the same stored bits to the same mode, and apply the sanitized mode via `fchmod` on the already-open file descriptor (`File::set_permissions`), never via a path-based `set_permissions()` call after `open()`; `sanitize_permissions` itself clears 0o1000, directory modes are not restored by any format, and a hardlink copy whose target carries a sticky bit gets a copy without it; WHEN `verify` meets a TAR regular file whose stored mode carries a sticky bit, THE SYSTEM SHALL report `InvalidPermissions` as it does for setuid and setgid (a sticky bit on a directory is not flagged; setuid, setgid and world-writable bits on a directory still are); which of the sanitized modes a file ends with is decided by `PermissionPolicy` (FR-060, #1308) and sanitization applies under both policies (#1305) | must |
| FR-010 | WHEN the path depth of an entry exceeds `max_path_depth`, THE SYSTEM SHALL reject the entry with `ArchiveError::SecurityViolation` whose `relaxable_by` is `PolicySetting::MaxPathDepth`; the same limit and sub-code `PATH_DEPTH` SHALL apply (a) to where an entry lands when its parents run through a symlink of the archive or of the destination (`Violation::LandingDepth { depth, max }`, `entry lands N levels deep through a symlink, maximum M`), refused before anything is created below the link, and (b) to a symlink or hardlink target as written, which may hold at most `max_path_depth` names and at most `max_path_depth` `..`, counted separately (`Violation::LinkTargetDepth { kind: LinkKind, depth, max }`, formerly `SymlinkTargetDepth`; `depth` is the larger count); where a symlink points is not limited, so a dangling link and a link into an existing deeper directory extract; `verify`, the sinks, extraction and the destination check SHALL agree, except that `verify` cannot see links of a destination; `list` does not judge target depth; the length of a landing is judged before its depth; known limit: CLI `verify` and `list` have no `--max-path-depth` (#1670) | must |
| FR-011 | WHEN `allowed_extensions` is `ExtensionFilter::Only` (a non-empty list of normalized `Extension` values, lowercase, no leading dot; `ExtensionFilter::Any` is the default and an empty list is refused as `InvalidConfiguration`, #972) and a file entry's extension is not in the list or it has none, THE SYSTEM SHALL skip the entry and record it as `SkipKind::ExtensionNotAllowed` in `ExtractionReport::skipped` (counts per kind plus a bounded sample, see [[004-progress-tracking/spec]]); the predicate is `SecurityConfig::is_extension_allowed(Option<&str>)` | must |
| FR-012 | WHEN the count of entries exceeds `max_file_count` (every entry counts once, in every format and command: files, directories, symlinks, hardlinks, entries skipped by the extension allowlist or the selection, and duplicates skipped under `ExistingFiles::Skip`; #1038), THE SYSTEM SHALL reject further entries with `QuotaExceeded { resource: FileCount }`; a hardlink is counted in the first pass through an `EntryCount` token, so the second pass charges only its bytes | must |
| FR-013 | WHEN `allowed.world_writable` is false and a file entry has world-writable permissions (`mode & 0o002 != 0`), THE SYSTEM SHALL strip that bit or reject the entry | must |
| FR-014 | WHEN copying an entry's decompressed bytes to disk, THE SYSTEM SHALL enforce the entry's declared size as a hard streaming ceiling — checked after every buffered read, not only at EOF — aborting with `ArchiveError::SecurityViolation` the instant actual bytes exceed the declared size, and rejecting a short stream (fewer bytes than declared) once EOF is reached, closing GHSA-5j8q-wxg5-hj4r (a ZIP entry whose real DEFLATE stream inflates far beyond its declared `uncompressed_size`) | must |
| FR-015 | WHEN a symlink or hardlink target is validated, THE SYSTEM SHALL reject an empty target or one containing a null byte, in addition to the existing containment checks on the target path itself, and SHALL check each normal component of the target against `banned_path_components` (`Violation::LinkTargetBannedComponent { kind: LinkKind, component }`, `kind` `Symlink` or `Hardlink`, `relaxable_by` `BannedComponents`) | must |
| FR-016 | WHEN opening a destination path for a file, symlink-target read, or 7z temp-file write, THE SYSTEM SHALL use `O_EXCL`/`O_NOFOLLOW` (Unix) or an equivalent atomic create-exclusive open rather than a prior `Path::exists()` check, since `exists()` follows symlinks and reports `false` for a dangling one — letting a pre-planted symlink at the destination bypass duplicate detection and redirect the write outside the extraction root | must |
| FR-017 | WHEN a file entry is validated, THE SYSTEM SHALL produce a `QuotaPermit` capability token from `QuotaTracker::reserve` that the eventual write path must consume by value, so a validated `File` entry with no quota charge is unrepresentable and a reservation cannot be spent twice (see [[013-quota-permit-capability-token/spec]]) | must |
| FR-018 | THE SYSTEM SHALL hold every security limit in a typed field that cannot represent an invalid value (`NonZero*`, `Limit`, `RatioLimit`, `Admit`, `SolidArchives`); `SecurityConfig` and `CreationConfig` are plain structs and there is no `validate()` or `Unvalidated`/`Validated` typestate (removed in #898; the obsolete [[014-config-typestate-validation/spec]] describes the former design, see [[003-config-api/spec]]) | must |
| FR-019 | WHEN comparing a validated entry's canonicalized parent path against the destination root on macOS/Windows, THE SYSTEM SHALL compare `Path::components()` pairwise (case-folding each segment) rather than the raw lowercased path strings, so a sibling directory sharing the destination root's name as a string prefix (e.g. `/tmp/destevil` vs. `/tmp/dest`) is not treated as contained within it, closing GHSA-wcmx-7f9h-5mv5 | must |
| FR-020 | `ArchiveError::SecurityViolation` SHALL be `#[non_exhaustive]` and carry a typed `kind: Violation` (`error/violation.rs`, `#[non_exhaustive]`) instead of free-text reasons; the sub-code and relaxability SHALL derive from the kind via `Violation::sub_code()` and `Violation::relaxable_by() -> Option<PolicySetting>` (no setting lifts a refusal whose kind returns `None`), the kind SHALL be readable through `ArchiveError::security_violation()`, and `ArchiveError::relaxable_by()` SHALL return the setting, also through `PartialExtraction`. `PolicySetting` (`#[non_exhaustive]`) names the refusing `SecurityConfig` setting: `Symlinks`, `Hardlinks`, `SolidArchives`, `BannedComponents`, `MaxPathDepth`, `WindowsReservedNames`, `MaxTarMetadataBytes`; a refusal that no setting relaxes carries none | must |
| FR-021 | WHEN a path component or link-target component is validated on Windows, THE SYSTEM SHALL reject a component containing `:` or ending in `.` or a space with `SecurityViolation` (never relaxable), and a legacy device name (`CON`, `NUL`, `COM1`, ...) with `SecurityViolation` relaxable by `AllowedFeatures::windows_reserved_names` (`PolicySetting::WindowsReservedNames`); `is_windows_reserved_component` is public and `SecurityConfig::permissive()` does not enable the opt-out | must |
| FR-022 | WHEN an entry names the archive root (`.` or `./`), THE SYSTEM SHALL accept it only as a directory (for ZIP also an empty regular file, which the `zip` crate reads for a bare `.`) and reject any other kind or a payload with `SecurityViolation`; the rule is classified once (`EntryPath::Root`/`Child`, `NodeKind`) so `extract`, `list` and `verify` agree. An empty entry name is `SecurityViolation` | must |
| FR-023 | WHEN a decoder would exceed `max_decoder_memory` (xz dictionary and state, 7z decoder window, the zstd window as the largest power of two at or below the limit and at most 128 MiB), THE SYSTEM SHALL fail with `QuotaExceeded { resource: DecoderMemory { max } }`; the zstd window of a `.tar.zst` is set on the decoder, and that of a ZIP is read from the frame headers of its zstd entries and refused by `extract`, `list` and `verify` before any entry is listed or extracted; the open-time census decodes zstd entries only under the window limit of the config that opened the archive (`ZipArchive::new` opens at libzstd's default 128 MiB, so under `Enforce` it may decode a window the later config refuses, and skips none) and skips zstd entries whose window that limit does not admit (v0.8.0, #849); 7z parallel LZMA2 lookahead is bounded separately by `parallel_decode` (`ParallelDecode`); for 7z the limit also covers the memory the header is parsed into, so a header close to the limit is refused, and a header dictionary is charged only up to the size it decodes (`sevenz-rust2` 0.28, #1427) | must |
| FR-024 | THE SYSTEM SHALL validate every entry against a `PathModel` (`Host` or `Portable`, see [[020-reader-sink-and-in-memory-api/spec]]); `Host` applies the running platform's component rules and, on a Windows host, the `Portable` component rules, so a name or link target containing `<>"\|?*`, a control character, `:`, a trailing dot or space, or non-Unicode text is refused with `SecurityViolation` (never relaxable) and a symlink target with such a component no longer creates a dangling link; `Portable` applies the strictest rules of every platform on every host (v0.8.0, #778, #780, #787, #790) | must |
| FR-025 | `ValidatorCore` SHALL hand an extraction target one typed proof per entry kind (`ValidatedFile` carrying its `QuotaPermit`, `ValidatedSymlink`, `ValidatedHardlink`, `EntrySize`; `security::admitted`), constructed only by the validator, so the host filesystem and an `EntrySink` run the same gates and a target cannot write a file whose quota was not reserved (v0.8.0, #793, #808); `EntrySize` has private fields and the getters `uncompressed()` and `compressed()` (#905) | must |
| FR-026 | WHEN a directory entry targets a path held by a file or a symlink, THE SYSTEM SHALL refuse it with the same entry-naming message in `extract` and `verify`; `extract --force` over an existing directory or symlink SHALL name the entry (`refusing to replace the existing directory at d`) for TAR, ZIP and 7z; the same refusal applies to a symlink entry over a directory, whether it was already in the destination or created by the archive, under `ExistingFiles::Overwrite` (`Refuse` fails earlier as a conflict, `Skip` skips the entry), identically for TAR, ZIP and 7z; `--atomic` discards the staging; the same refusals in the write phase, the in-memory sink and the pre-check are typed and agree: a directory or file occupant gives `DestinationOccupied` (`OUTPUT_EXISTS`) with the entry in `conflicts` as an `OccupiedPath { path, occupant }` carrying the occupant kind (`directory`, `file`; `None` when the occupant vanished before it was probed) and `by` (who made it); a symlink occupant gives `SecurityViolation` `ReplacesSymlink { rel, by }` (`EXISTING_SYMLINK`) naming the entry in the violation text; a directory entry over a file is the same one typed refusal under every `ExistingFiles` policy (not an `Io` `AlreadyExists` error), and over a symlink it is refused when the link does not resolve to a directory inside the destination (a link to a file on every platform, a link out of the destination as an escape), while a link to a directory inside the destination is accepted; the host reads `by` from the run record only on the refusal path, the pre-check reports `Existing`, the sink and the `list` model report `Archive`; every mode records the files and symlinks it creates (`RunRecord::note` and `note_file` take no policy and `Recording` is gone, #1216), so a directory entry over a file or symlink made by the same run reports `Archive` in the host under `Skip`, `Refuse` and `Overwrite` alike, in place or staged (a staged run runs `Skip` as `Refuse` inside the staging directory), exactly up to the record budget of FR-056; the sink and the `list` model report `Archive` (v0.8.0, #765, #802, #803, #1139, #1176, #1181, #1183, #1186); a leaf symlink whose resolution loops or crosses a file is left to these occupant rules, so an entry landing on it gets the same typed outcome as on any other symlink (a name past the host limit, an I/O error or a resource error stays `Io`), and `verify` reports a directory over a looping archive symlink as `EXISTING_SYMLINK` like `extract`; a hardlink entry over an earlier self-looping symlink of the run is skipped as a duplicate under the default policy, as over any other symlink (#1444) | must |
| FR-027 | THE SYSTEM SHALL bound the in-memory destination model used by `verify` and `SinkExtractRequest::extract` by a node budget of `max_file_count * max_path_depth + 1` names, failing with `QuotaExceeded { resource: TreeNodes { max } }`, and SHALL treat a link path that leaves the root and returns as an escape (v0.8.0, #778, #779, #787) | must |
| FR-028 | WHEN the `zip` crate or the structural check built on it fails to open the archive or read an entry (archive or entry unreadable, census and reader disagree about the central directory, an entry's data range not representable, zstd entries not walkable within the archive extent), THE SYSTEM SHALL fail with `InvalidArchive` carrying the sub-code `ZIP_READER` (`InvalidArchiveSubCode::ZipReader`; Python `sub_code`, Node `subCode`, CLI `--json` `error.sub_code`); messages are unchanged, TAR reader failures carry `TAR_READER` and 7z reader failures `SEVENZ_READER` (`Malformation` kinds that mirror `ZipReader`, messages byte-identical, #930); the failures that are not reader failures (for example a creation refusal) stay `Malformation::Unclassified` and carry no sub-code (#889, #930, #946) | must |
| FR-029 | WHEN an entry lands through an archive symlink, THE SYSTEM SHALL accept or refuse it by its relative length (the directory walker's check, see [[019-verify-and-list-model/spec]] FR-048) on every platform, not by the host realpath of the destination, and a directory entry exactly at the limit SHALL be accepted; on Unix a pre-existing symlink among the destination's parent components SHALL be followed handle-relatively (`readlinkat`, `fstatat` and `openat` on held directory descriptors, with a handle stack so `..` pops a held handle instead of re-resolving, bounded by the shared `MAX_SYMLINK_HOPS`), independent of the destination's absolute length; an absolute link target SHALL be accepted only when spelled through the destination's written root (as the caller passed it) or its canonical root (a bind mount or any other alias of the destination is refused, fail-closed) and a target that leaves the root and re-enters it SHALL be refused; the measured residual cost is about +22 percent (1.2x) on a stress shape of 30 links of 31 components each (follow-up #952), and a directory chain of 30 links is faster than the base; WASI keeps the host realpath behind a `cfg` gate for the `canonical_within` length case (follow-up #949), and Windows resolves links handle-relatively since #958 (FR-050, FR-051); excluded: `SafeSymlink` target validation through an on-disk link whose host absolute path exceeds the host limit, which is still refused by absolute length (now with the length error, not `SymlinkEscape`) (#892, #895, #946) | must |
| FR-030 | THE SYSTEM SHALL classify every `InvalidArchive` and `SecurityViolation` error with a stable sub-code: `ArchiveError::InvalidArchive` SHALL carry a typed `Malformation` (`error/malformation.rs`, `#[non_exhaustive]`) whose `sub_code()` is an `InvalidArchiveSubCode` (`TAR_AMBIGUITY`, `TAR_TRAILER`, `LINK_TARGET`, `DUPLICATE_ENTRY`, `ENTRY_NAME`, `DECLARED_SIZE`, `INTEGRITY`, `ZIP_READER`, `TAR_READER`, `SEVENZ_READER`), and `Violation::sub_code()` SHALL be a `SecurityViolationSubCode` (`PATH_NAME`, `PATH_DEPTH`, `LINK_TARGET`, `LINK_POLICY`, `EXISTING_SYMLINK`, `ENTRY_TYPE`, `ROOT_ENTRY`, `ENCRYPTED`, `COMPRESSION_METHOD`, `SOLID_ARCHIVE`, `DECLARED_SIZE`, `CONCURRENT_CHANGE`, `TAR_METADATA`, `TAR_TRAILER`, `PLATFORM`, `OUTPUT_CONFLICT`, `SOURCE_PATH`); `ArchiveError::sub_code()` SHALL return the `SubCode` tagging the class, or `None`, `ArchiveError::ffi_kind()` SHALL be public and `FfiKind::{InvalidArchive, SecurityViolation}` SHALL carry the sub-code; `QuotaKind`, `SubCode` and `FfiKind::{relaxable_by, sub_code}` drive the error mapping of Python, Node and the CLI, with drift tests (v0.8.0, #865, #872, #877, #887, #888, #894); `FfiKind::QuotaExceeded { kind }` and `FfiKind::ZipBomb { scope }` SHALL carry the real `QuotaKind` or `ZipBombScope`, and `SubCode::{Quota, ZipBomb}` SHALL expose the stable literals `FILE_COUNT` ... `SOLID_BLOCK_MEMORY` (quota; `QuotaKind` also lists `INTEGER_OVERFLOW`, `COMPRESSED_MEMBERS`, `TREE_NODES`, `SINK_CAPACITY`) and `HEADER_SIZE` (#1024) and `ENTRY`, `SOLID_BLOCK`, `SKIPPED_ENTRIES` (zip bomb), unique within each set (#918) | must |
| FR-031 | WHEN extraction writes, renames, unlinks or creates a symlink below the destination, THE SYSTEM SHALL do so relative to a pinned directory descriptor (`VettedDir`, `formats/pinned_dir.rs`; a directory handle opened with `NtCreateFile` on Windows) obtained from `PinnedRoot` or the `DirWalker`, never by re-resolving a path vetted earlier, so swapping a vetted component for a symlink between check and use cannot redirect the operation; a target other than Unix, WASI or Windows SHALL NOT compile, a Windows destination that is itself a reparse point SHALL be refused, and the pinned root SHALL be lent to top-level entries instead of being reopened per entry; small-file extraction SHALL NOT resolve every parent with `realpath` on Unix and WASI (v0.8.0, #836, #842, #846, #848, #865) | must |
| FR-032 | WHEN a hardlink entry is extracted, THE SYSTEM SHALL refuse a target that is not a regular file as `InvalidArchive` (`Malformation::HardlinkTargetNotRegular`), refuse a target whose size changes during the copy as `SecurityViolation` (`Violation::HardlinkTargetChanged`, sub-code `CONCURRENT_CHANGE`), copy without `copy_file_range`, and give the copy the sanitized mode of its target; the target is always a file the run wrote ([[022-extract-entry-selection/spec]] FR-032), so a pre-existing destination file is never copied; a file created with a mode SHALL be created owner-only and then set to the exact mode (v0.8.0, #842) | must |
| FR-033 | WHEN path containment is compared on macOS, THE SYSTEM SHALL compare case-sensitively, so a planted symlink to a case-variant sibling of the destination is refused; an entry below a planted symlink that leaves the destination SHALL fail with `SymlinkEscape` as `verify` reports it, and a pre-existing dangling or file-pointing symlink in the destination SHALL be refused as not relaxable instead of suggesting `--allow-symlinks` (v0.8.0, #835, #846) | must |
| FR-034 | WHEN `extract` or `verify` refuses an entry below a file, a dangling symlink or a looping symlink, THE SYSTEM SHALL name the entry and the blocking file or symlink with the same category in both; in the bindings an entry below a dangling or looping symlink SHALL raise `SecurityViolation`, and below a contained non-directory link `SecurityViolation` instead of `SymlinkEscape` (v0.8.0, #828) | must |
| FR-035 | WHEN a landing through an archive symlink or an entry name exceeds the host path or name limit, THE SYSTEM SHALL refuse it on every platform before creating any directory below the link, and `extract` SHALL refuse an entry name above the host limit as `list` and `verify` do (v0.8.0, #864, #885, #894) | must |
| FR-036 | THE SYSTEM SHALL build every sink and verify landing as a `SafePath` from normalized components (`SafePath::from_normalized`, crate-private) and SHALL project a landing through in-archive links with one function, `VirtualTree::project_landing`, whose projected-length rule is the shared `projected_landing_within_limits` also used by the directory walker; `verify`, `extract` and the sinks SHALL give the same verdict for an entry whose landing through a symlink exceeds the host name limit (an entry of 1022 bytes passes, 1023 is refused in all three), and `verify` places no regular file whose extension the allowlist skips: as extraction creates nothing there, only its parents are vetted, it is exempt from the length rule and no later entry or link can find it (#1556); a landing reached through a symlink is also held to `max_path_depth` by that same rule (FR-010) (#903, #945) | must |
| FR-037 | `SafePath::new_unchecked` SHALL be private to `safe_path.rs`; `SafePath::from_normalized` SHALL accept only normalized `Normal` components (an empty path only for the root entry) | must |
| FR-037a | WHEN an entry path ends with a separator (a TAR directory entry spelled `d/`), THE SYSTEM SHALL judge the full containment check at the path rebuilt from the root-stripped normalized components (`dest` joined with the components of the stripped path, never the raw entry), which drops the trailing separator, so a link to a file inside the destination yields the symlink verdict and a link out of the destination an escape, not an `Io` `NotADirectory` error caused by the entry's own last component (#1186); a trailing `.` component (`l/.`, `l/./.`, `l/.//`) is dropped the same way and judged as `l`, while `l/..` stays `PathTraversal` (#1192) | must |
| FR-038 | `EntrySink::create_file` and `create_file_from` SHALL take `size: AdmittedSize` (a `Copy` view of the `QuotaPermit` bytes, built only by `QuotaPermit::admitted` and `QuotaPermit::into_admitted`) and `create_symlink` SHALL take `CheckedLinkTarget<'_>` (built only from a `SafeSymlink`), so a sink cannot receive a size or a link target that did not pass the gates; trybuild fixtures pin that neither can be forged (#909) | must |
| FR-039 | `EntryValidator`, `ValidatedEntry`, `ValidatedEntryType`, `ValidationReport` and `validate_entry_in` SHALL NOT exist; `types::EntryType` is crate-private; the pipeline is `ValidatorCore` handing out `ValidatedFile`, `ValidatedSymlink` and `ValidatedHardlink`, and the entry-validator tests and benches drive whole archives (`tests/security/entry_pipeline.rs`, `entry_pipeline/*` benches) (#900) | must |
| FR-040 | `BoundaryPath::parse(String)` SHALL replace `validate_raw_path_str` as the one boundary check of a path string from a binding (NUL byte, length) and hold the owned validated string (`as_str`, `into_string`, `AsRef<Path>`) (#927) | must |
| FR-041 | `ArchiveError::PartialExtraction(Partial)` SHALL wrap a `Partial` with private fields (`cause()`, `report()`, `writes()`, `into_parts()`); `Partial::new` SHALL flatten one nesting level with the rule: the innermost cause is kept, the outer report wins (it is a superset), and the more severe `writes` wins (`RolledBack` or `Discarded` over `Kept`); `Display` and `source()` forward to the cause (#907) | must |
| FR-042 | `CallbackError<E>` SHALL be exhaustive (closed by design) and `IntegrityCheck::budget()` SHALL be an exhaustive accessor, so bindings need no wildcard arm (#922) | must |
| FR-043 | THE SYSTEM SHALL check a 7z solid block against `SolidLimits::max_block_memory` per block (see [[003-config-api/spec]] FR-052); the evidence that a declared per-block sum bounds decoder output is that `admit_sevenz_block` refuses a block unless the sum of its files' declared sizes equals the block's unpack size (`BlockSizeUnaccounted`) and decoding is bounded by `take(file.size)` or `CrcChecked(unpack_size)` (#911, #896) | must |
| FR-044 | `exarch_core::path_text(&Path) -> String` SHALL render any path injectively: a backslash is `\x5C`, each invalid byte of a Unix path `\xNN`, each unpaired UTF-16 unit of a Windows path `\uNNNN`, so two distinct names never print alike (`exarch_core::bytes_text(&[u8])` does the same for names read as raw archive bytes and is used for archive-stored names in TAR and ZIP diagnostics); core messages for verify findings and for parent, replace, temp-file and strip-prefix refusals, the CLI (text and `--json`) and Node use it, while host paths in messages keep their native spelling and Python converts entry paths losslessly with `os.fsdecode` instead (#925) | must |
| FR-045 | `VirtualTree` SHALL track whether it holds any link or alias (`links_seen`, `aliases_seen`); `guard_landing` SHALL settle the projected landing length before an entry is inserted, and `check_landing` (used by `verify`) SHALL decide like `project_landing` (pinned by a test) while doing no second projection when the tree has no links or aliases; measured: `verify` is within 2 percent of the previous release (#903, #945, #895) | must |
| FR-046 | WHEN link validation probes a link's parent components or a target component, THE SYSTEM SHALL treat only `NotFound` and `NotADirectory` as absence; a probe that fails for any other reason (`InvalidFilename` is reported as the existing name-too-long `Io` refusal, everything else as `SymlinkEscape`, a hardlink keeping its `HardlinkEscape` wrapper) SHALL refuse the link; `verify_parent_not_symlink` SHALL NOT gate on `exists()`, and `VirtualTree` SHALL report absence as `NotFound`/`NotADirectory` so `verify` and `list` verdicts match the host. Link resolution reports its failures as a typed `Refusal` (the path-based resolver of `SafeSymlink` and the handle-based one alike), and `Refusal::into_link_error(link, target, LinkKind)` is the single mapping to `ArchiveError`: a resource failure (descriptor exhaustion, a name past the host limit, an unopenable destination) is `Io` for a symlink and for a hardlink alike, an 8.3 alias keeps its violation, and an escape is `SymlinkEscape` or `HardlinkEscape` by link kind, and a target that cannot be resolved (a loop of symlinks, an exhausted hop budget) is `SecurityViolation` `LinkTargetUnresolvable(LinkKind)` (sub-code `LINK_TARGET`, never relaxable, no target bytes in the text), never an escape; a target whose `..` leaves a missing name or a file off the link's own parent chain is `LinkTargetUnresolvable` too (symlinks `f, l->f/..`, `l->m/..`, `l->d/../f` with `d` later; hardlinks `h->f/..`, `h->f/../f`, `h->m/../f`), unless the rest of the target climbs above the root (`../x`, `m/../../x`, `f/../../x`), which stays `SymlinkEscape` or `HardlinkEscape`; for a hardlink, `h->f/x` and `h->nope` stay "hardlink target does not exist" (#1453, #1459). A hardlink whose resolution fails for a resource reason therefore reports `IO_ERROR` and no longer `HARDLINK_ESCAPE`; extraction still fails closed on it (#1389); a symlink target component longer than the host limit that the walk looks up SHALL be refused as `Io` (`InvalidFilename`) by `verify` and the in-memory sink as by `extract`, while a component below a missing name is accepted; a hardlink target past the host limit, and a symlink target whose total length is past the host symlink limit, are `Io` (`InvalidFilename`) in `list`, `verify` and every `extract` mode, and a ZIP or 7z stored target past the read cap is the same `Io` (an over-long stored target has no `LinkTargetTooLarge` and no `LinkTargetTooLong` form any more, #1450), and a hardlink target below a regular file, or through a dangling symlink, is absent (`InvalidArchive`, sub-code `LINK_TARGET`, "hardlink target does not exist") and not a `HardlinkEscape`; `NotFound` and `NotADirectory` met while following a symlink hop of a hardlink target are absence in `extract`, `list` and `verify`, host and tree alike (`Refusal::Absent`, mapped to `hardlink_target_missing`), even when an earlier hardlink put a regular file where the walk crosses (#1485), while for a symlink target a crossed file or missing component stays `LinkTargetUnresolvable` and loops are unchanged; a destination directory or other non-file that no entry writes is a hardlink target that is absent, not `HardlinkTargetNotRegular`, in `extract`, `list`, `verify` and the sink, and a `./`-spelled target resolves to the same written path as its plain spelling; a link entry with no linkname is `InvalidArchive`/`LINK_TARGET` (`Malformation::LinkTargetMissing`) in `verify`, `list` and `extract`, regardless of the selection and before any selection effect (#1483); a hardlink whose target runs through a symlink to a file that appears later in the archive is accepted (#1433, #1434). A strict `list` without an entry selection refuses a looked-up over-long component too: once a symlink target holds a component past the name limit that can be looked up (every component before it is `.`, `..` or, host-folded, a component of some entry path, #1461) it judges the archive once with `ArchiveManifest::judgements` with links allowed, after the link policy (a policy that forbids the link kind refuses first with `LinksNotAllowed`), and returns the first `Io` (`InvalidFilename`) on such an entry; archives without such a target pay nothing (#1450); the target of a link entry the selection leaves out is not judged, for a TAR symlink or hardlink and for a ZIP or 7z symlink alike (#1478): an over-long target, or an empty target given by a PAX linkpath record (in ZIP and 7z any empty target), is skipped as `not_selected` in `list`, while a TAR link with no linkname field is refused as a missing target, as in `extract`; a hardlink whose resolved target is the destination root is `InvalidArchive`, sub-code `LINK_TARGET`, "hardlink target is a directory", in `list`, `verify` and `extract` (#1452); for a link entry the name limits, ratio, link policy and target check run before the vetting of its parents, in `verify`, `ArchiveManifest::judgements` and `dispositions_on`, every `extract` target and the sinks, so all report the same first refusal, and a hardlink vets its parents after the target-presence check (#1451); a symlink entry below an existing destination symlink that leads outside is `SecurityViolation` `EXISTING_SYMLINK` on every host, Windows included, while a hardlink or file entry there stays `SymlinkEscape`; an entry below, or a directory over, a symlink whose target has a component past the host name limit is refused as `SecurityViolation`/`EXISTING_SYMLINK` instead of `Io`, in `verify`, `extract` and the sinks alike. The judging order for a link entry is the same in `verify`, `list`, `ArchiveManifest::judgements` and every `extract` target: (1) the linkname is read, and only a link without a linkname is `LinkTargetMissing` before any other check, an over-long or traversing name included; (2) the traversal check of the entry name (`PathTraversal`); (3) the selection and flatten refusal (`LinkUnderFlatten` and the like); (4) the link policy (`LinksNotAllowed`); (5) the name, path and target limits, in TAR, ZIP and 7z alike (a target past the host limit or the ZIP/7z read cap is `Io` `InvalidFilename` only when the link kind is allowed); (6) the target check; (7) the vetting of the parents (#1458, #1460, #1499); an over-long link name refused at step 1 or 3 is reported as that refusal, never as the name; the destination pre-check for extraction runs `list` on `SecurityConfig::for_listing`, which keeps the link policy because the list pass is read-only and must give the verdict `extract` gives, and under `ExistingFiles::Refuse` `list` and `extract` agree on every entry (#1484); the length of a link target past the host limit is judged directly after the link policy and before every other target check (depth, NUL, empty, escape), for symlinks and hardlinks, so it is `Io` `InvalidFilename` "file name too long" in every command also when the target is too deep; under a selection `extract` judges a hardlink target after mapping it (file `<300 bytes>/f` and hardlink `<300 bytes>/h` to it extract with strip 1), so it can differ from `list` and `verify`, which refuse that archive (#1510); the `verify` issue of a refused link entry with an over-long name carries the entry index and path length (`entry 0 has a path of 300 bytes`), never the name, with category, severity and codes unchanged (#1513) | must |
| FR-047 | On Unix, WASI and Windows, link targets SHALL be resolved handle-relatively by `LinkCursor` (`formats/handle_resolution.rs`) from a held directory handle instead of per-component path probes: the cursor consumes components while holding its handle, takes the link's parent components as a separate parent prefix (an existing symlink there is refused as `SecurityViolation` with `Violation::SymlinkParent` (sub-code `EXISTING_SYMLINK`, `verify` HIGH "Security Policy"), whether or not that link stays inside the destination, and not as `SymlinkEscape` (#1445); a missing name switches to a lexical tail, and a `..` in the target may pop any prefix component), keeps at most 32 ancestor handles (a `..` past the window re-opens from the root), follows at most `MAX_SYMLINK_HOPS` per top-level link, and refuses with `Io` rather than `SymlinkEscape` when a handle cannot be opened for resource reasons (`EMFILE`, `ENFILE`, `ENOMEM`); acceptance SHALL NOT depend on the absolute length of the destination path | must |
| FR-048 | `FsView::resolve_link_target(link_rel, target, root)` (with a `LinkBase` of `LinkDirectory` or `Destination` for hardlinks) SHALL be the single entry for parent check and target resolution: the default implementation (used by `VirtualTree` and test views) is the fail-closed path-based resolution of FR-046; `HostFs` overrides it on every target (Unix, WASI and Windows, since #958 removed the `cfg`) and opens the destination by path on each call, which serves the public `SafeSymlink::validate(&DestDir)` only; extraction SHALL validate links through `PinnedHostFs`, which runs the cursor on the extraction's own `PinnedRoot`, so a destination path swapped after the root was pinned does not change a verdict; extraction SHALL NOT construct plain `HostFs` for link validation | must |
| FR-049 | On Unix and WASI an absolute link target spelled through an alias other than the canonical or the written destination path SHALL be refused; on WASI only the canonical spelling is mapped | must |
| FR-050 | On Windows, `VettedDir::read_link` SHALL read the link handle-relatively: `nt::reparse_data_at` opens the name with `FILE_OPEN_REPARSE_POINT` and issues `FSCTL_GET_REPARSE_POINT` through `NtFsControlFile` (the only new `unsafe`, in `pinned_dir/nt.rs`), and the pure, host-independent `formats/reparse.rs` parser returns `ReparseTarget::{Relative, Absolute}`: a symlink (`0xA000000C`) is `Relative` when `SYMLINK_FLAG_RELATIVE` is set, otherwise its substitute name must start with `\??\` and is rewritten to the verbatim `\\?\` form; a mount point or junction (`0xA0000003`) is always `Absolute`; a truncated buffer, an odd or out-of-range length, a `\Device\` or other non-NT prefix and every other reparse tag (cloud, AppExecLink, WCI) is `Unresolvable` (blocker `Symlink`); an absolute target is mapped by a component-wise, case-insensitive prefix match against the verbatim canonical root, and `\x`, `C:x`, volume-GUID paths and 8.3 or other alias spellings of the destination are refused as `Escape`; `\??\UNC\...` is `Escape` unless the destination itself is on that share, because the prefix match runs against the verbatim canonical root; one resolver (`LinkCursor`) serves every supported target (#958) | must |
| FR-051 | The Windows resolver of FR-050 SHALL fail closed in these residual cases, documented in `pinned_dir.rs` and not weakening containment: (a) the prefix match lowercases a lossy string (`fs_view.rs`) instead of using NTFS's upcase table, and a false match still resolves the remainder handle-relatively from the pinned root, so the result stays contained; (b) a destination under `SUBST`, a mapped drive or a symlinked ancestor has a canonical path that differs from what junctions store, so links that the earlier realpath code followed are now refused; (c) Windows parent vetting stays on `canonicalize` (`HostParent = Resolved`, `safe_path.rs`, `target.rs`, `parent_check.rs` were not changed), so for a destination reached through an alias the validator behind `list` and `verify` and the extraction walker can disagree, and `extract` can refuse at write time what `list` and `verify` accepted (breaks verify/extract parity for that case; closing it needs a Windows test and either moving Windows parent vetting to `Walked` or a follow-up); (d) a non-NTFS volume that returns `STATUS_NOT_A_REPARSE_POINT` for a name that `probe` called a link is `Unresolvable`; (e) the Windows tests run only in CI (`windows-latest`; privileged symlink tests gated by `EXARCH_REQUIRE_PRIVILEGED_TESTS`), and the Windows code is checked locally only with `cargo clippy --target x86_64-pc-windows-gnu` | must |
| FR-052 | WHEN a 7z header would exceed the size derived from `max_file_count` (a fixed per-entry allowance plus a constant), THE SYSTEM SHALL refuse the archive when it is opened by `extract`, `list` and `verify` with `QuotaExceeded { resource: HeaderSize { .. } }` (`QuotaKind::HeaderSize`, sub-code `HEADER_SIZE`; `max_decoder_memory` also applies when the archive is opened), so an archive with very many entries or directories may need a higher `max_file_count` (`--max-files`); WHEN a 7z header declares more entries than `max_file_count` plus a fixed allowance of 1024 (for anti items, which extraction skips without counting; #1061), THE SYSTEM SHALL refuse it before the entry table is built with `QuotaExceeded { resource: HeaderEntryCount { .. } }` (`QuotaKind::HeaderEntryCount`, sub-code `HEADER_ENTRY_COUNT`), and a header whose entry count cannot be read is refused as `InvalidArchive` (`unsupported header layout`); see [[002-format-handlers/spec]] (#674, #1024) | must |
| FR-053 | WHEN an extraction selection is configured (`SecurityConfig::selection`, see [[022-extract-entry-selection/spec]] and [[023-entry-selection-glob-patterns/spec]]), THE SYSTEM SHALL validate the original entry path first, then apply the selection and path rewrite, then the extension allowlist, all ahead of any quota charge, so an unselected or disallowed entry named `../x` is refused rather than skipped; skipped entries are recorded as `SkipKind::NotSelected` or `StrippedAway`; an include pattern that matched no entry is `ArchiveError::UnmatchedInclude` once the whole scan ends (`ValidatorCore::finish_selection`); and a hardlink whose target landing several entries map to is `SecurityViolation` (`Violation::HardlinkTargetAmbiguous`, `ValidatorCore::require_unambiguous_target`) instead of copying the winner's bytes (#967, #976, #999) | must |
| FR-054 | WHEN a directory entry lands on a symlink that existed before the run and resolves outside the destination, THE SYSTEM SHALL refuse it as `ReplacesSymlink` (`EXISTING_SYMLINK`, `by` `Existing`) for a directory entry of any spelling (`d/`, `d/.`, a TAR directory type without a trailing separator, a 7z directory) in TAR, ZIP and 7z, on every front end, and not as the `PathTraversal` that canonicalizing the landing reports; the reclassification is `validator.rs::directory_over_existing_symlink`, keyed on the entry's `NodeKind::Directory` (a typed parameter, never a `bool`), and applies only when the error is a `PathTraversal`, the view's `occupant_maker()` is `Existing` (so `VirtualTree` and `verify` never reach it and `verify` severity is unchanged), every ancestor of the landing is a directory the destination holds and a no-follow probe of the final component finds a symlink; every other input keeps its error, so the branch changes which `Err` is returned and never produces `Ok` or `Io`; a symlink among the parents of a walker-vetted path is left to the walker (`parent_left_to_walker`), which knows who made it; for 7z the pre-pass `HostPrePass::directory` probes the landing leaf and, for a symlink only, applies the rule `common::refuse_unadmitted_symlink_landing` that `check_directory_occupant` shares (a file occupant stays with the write phase, a link that resolves inside the destination is unchanged, and the file entry `x/a` alone without a directory entry stays `PathTraversal`); under `Vacant` a symlink at a non-directory landing is an ordinary occupant ([[003-config-api/spec]] FR-060), while the `Replaceable` check of the same landing stays `ReplacesSymlink` carrying the exact relative path, which lets a front end name it in its hint ([[005-cli/spec]] FR-130) (#1204) | must |
| FR-055 | WHEN a directory entry meets an occupant, THE SYSTEM SHALL read the landing leaf through its pinned parent (`DirWalker::open_parent` then `probe`) in `check_directory_occupant`, so the verdict does not depend on the length of the host path: a file occupant is `DestinationOccupied` and a symlink occupant is judged by `vet_dir` (`SymlinkEscape` or `SymlinkParent` becomes `ReplacesSymlink`, anything else is left to `ensure_dir`); a parent that cannot be opened is left to the walk in `DirWalker::ensure_dir`, which refuses a blocking parent again; a directory entry over a symlink to a file whose host path exceeds `PATH_MAX` is `EXISTING_SYMLINK` as for a short path; measured cost of the pinned-parent read (instructions retired, 20k directories, origin/main to branch): depth 1 tar -0.8% and 7z +0.4%, depth 8 tar -0.6% and 7z +0.5%, so directory extraction is neutral (an earlier +11% at depth 8 from a second uncached parent walk per directory was removed) (#1215) | must |
| FR-056 | THE run record SHALL have a closed budget type `RecordBudget { Full, Diagnostic }` fixed when the run is constructed (`ExistingFiles::record_budget`): `Refuse`, `Overwrite` and every staged run use `Full` (4 Mi landings); `ExistingFiles::Skip` in place uses `Diagnostic` (16 Ki landings, about 1.5 MB); under `Skip` the record only attributes the maker in a refusal and never decides skip versus refuse, so bounding it has no security effect; past its budget the existing fail-closed saturation rule applies (nothing more is recorded and every check answers `by: existing`, maker unknown), so under `Skip` `by: archive` is exact for the first 16 Ki landings of a run and reads `existing` afterwards; the budget is a documented limit of the attribution, not of the extraction (#1216). Rationale: a ctime heuristic to recover the maker past the cap was rejected as unreliable, and keeping pre-cap entries as `archive` was rejected because it gives `by` a second meaning and risks inode reuse | must |
| FR-057 | WHEN a file entry (TAR, ZIP or 7z) lands on a symlink that existed before the run and whose target is outside the destination, with symlinks allowed, THE SYSTEM SHALL answer with the occupant outcome of the existing-files policy on every front end (CLI, Python, Node, Rust API): `OUTPUT_EXISTS` under `Refuse` and `SECURITY_VIOLATION` with sub-code `EXISTING_SYMLINK` under `Overwrite`, each with `by` `existing`, and not `PATH_TRAVERSAL`; validation takes a typed `LeafSymlink { Refuse, Defer }` in `ValidationContext` (never a `bool`): `Defer` leaves a symlink at the landing to the directory walker that writes the path (which never follows it and treats it as an occupant) and is set for the walker-backed contexts and the 7z host pre-pass (`HostPrePass`) on every host, Windows included, and only when the landing's parent canonicalizes inside the root (`leaf_symlink_in_vetted_parent`); the public `SafePath::validate` and `validate_in` always use `Refuse` and still reject such a path as `PathTraversal`; on Windows a junction or directory symlink at the landing is classed as a symlink occupant, so `Refuse` gives `OUTPUT_EXISTS`, `Overwrite` gives `SECURITY_VIOLATION` / `EXISTING_SYMLINK` and `Skip` succeeds with nothing written outside the destination, the same rows as Unix, and the 7z host keeps a symlink occupant on every host (7z `--force` on Windows refuses a pre-existing symlink as TAR and ZIP do); the Windows rows are proven by CI only (`existing_symlink_kinds_windows.rs`, gated by `EXARCH_REQUIRE_PRIVILEGED_TESTS`) (#1221, #1232) | must |
| FR-058 | WHEN an entry lands below an existing symlink that escapes the destination, THE SYSTEM SHALL refuse it as `SYMLINK_ESCAPE` (`ArchiveError::SymlinkEscape { path: <parent prefix> }`) in every format (TAR, ZIP, 7z), on every host and through every front end, instead of `PATH_TRAVERSAL` in the 7z pre-pass and the Windows resolved path; one private helper in `types/safe_path.rs` returns the escape error only when `first_blocking_ancestor` reports `ParentBlocker::Escape`, while a file parent, a dangling parent or a failed probe keeps its old kind; the rule is error-only (no path is admitted that was refused before), also reaches the public `SafePath::validate` (documented), and keeps the `verify` severity Critical (#1230) | must |
| FR-059 | WHEN an entry path, symlink target or hardlink target passes through a symlink, THE SYSTEM SHALL also check the banned components of the resolved location below `output_dir` (the directory walker's landing check, the canonical parent in `SafePath::validate`, and the resolved link target): an entry path is refused with `BannedComponent` and a link target with `LinkTargetBannedComponent`, and a resolved location outside `output_dir` stays `SymlinkEscape`/`HardlinkEscape`; the position is relative to `output_dir`, so a banned name among the destination's own ancestors never refuses; the leaf of an entry is replaced, not followed, and is not judged by its location | must |
| FR-060 | WHEN extracting a regular file on Unix, THE SYSTEM SHALL decide its mode from `SecurityConfig::permissions` (`--preserve-permissions` on the CLI), after sanitization (FR-009): `PermissionPolicy::Normalize` (default) gives the sanitized archive mode minus the process umask (the sanitized mode goes into the create call so the kernel applies the umask and the process never reads it; execute bits are kept; owner read and write bits the mode lacks, for example for `0o000` or `0o444`, are added for the create only and removed again afterwards from the mode the kernel actually gave, via `fchmod` on the open descriptor, so the file ends with the sanitized mode minus the umask; a file with no recorded mode, 7z without the Unix flag or ZIP from DOS, gets `0666` minus the umask); `PermissionPolicy::Preserve` gives the sanitized archive mode exactly, applied via `fchmod` on the open descriptor with no umask; setuid, setgid, sticky and world-writable (unless `allowed.world_writable`) are stripped under both policies; directory modes are never restored; the in-memory sink and the callback sink report the sanitized mode under both policies; the rule is the same for TAR, ZIP, 7z, the host target and `--atomic` / `--force` replacement (the temporary sibling carries the mode before the rename), and a hardlink copy takes the on-disk mode of its target (#1308) | must |
| FR-061 | WHEN `list` reads a ZIP entry, THE SYSTEM SHALL report the raw Unix mode word `external_attributes >> 16` for every host system except DOS (so setuid, setgid and sticky survive; the `zip` crate's `unix_mode()` clears 0o7000), and for DOS the library reading, so DOS attributes yield no false warning; WHEN `list` reads a 7z entry whose attributes carry the Unix extension flag (0x8000), THE SYSTEM SHALL report the attribute mode (the read extraction uses, FR-078 of [[002-format-handlers/spec]]) and without the flag no mode; `verify` therefore judges setuid, setgid and sticky identically for TAR, ZIP and 7z (a WARNING with `InvalidPermissions`, exit code 3 under `--strict`), and directory modes are not judged in any format (#1307) | must |
| FR-062 | WHEN a hardlink's target is absent because the extension allowlist left out the file at that place, THE SYSTEM SHALL refuse the link as `SecurityViolation` (`Violation::HardlinkTargetExtensionSkipped { link, target }`, sub-code `LINK_TARGET`, `relaxable_by()` is `None`) in extraction, the in-memory sink, `list` and `verify`; the left-out files are recorded apart from the written ones, under the host's name folding, so none of them implies a directory or counts as written, and a target reached through an archive symlink is looked up where it resolves through the chain of archive symlinks, within the bound of [[022-extract-entry-selection/spec]] FR-032; a target that no entry writes or leaves out stays `HardlinkTargetAbsent`; what stands in the destination at that place does not change the verdict (#1556, #1619) | must |
| FR-063 | WHEN `verify` finds through the archive tree that a hardlink's target may be ambiguous, THE SYSTEM SHALL record the finding and still place the link, so that the refusal of its placement, which extraction can raise first, is reported too; a definite ambiguity still ends the judging of the link; on a name-folding host the symlinks a target resolves through are matched under folded names, the first spelling winning, so `verify` and extraction agree about them under `--strip-components` (#1596, #1613) | must |
| FR-064 | THE SYSTEM SHALL limit how far one path (the whole target of a link, or the whole parent path of an entry) is resolved through symbolic links, independently of the hop limit; the limit depends on the links followed and the length of their targets, not on the host or on other entries, so `verify`, `list`, sinks, the destination check and extraction give one verdict for links the archive makes; a path past it is refused like a loop (a link target as `LinkTargetUnresolvable`, a directory component as a symlink parent), with no new public variant; links already in the destination are counted by extraction and the destination check only | must |
| FR-065 | WHEN hardlinks are allowed on Unix and the run writes a file whose sanitized mode denies its owner read, THE SYSTEM SHALL keep the file open so that a later hardlink can copy it, without relaxing its mode, for at most the first 64 such files of a run, whether or not a hardlink names them; a held file is used only while the name still has its identity; a hardlink to a later such file fails with `Permission denied` after entries were written (documented limit) | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Security | All security checks run before any bytes are written to disk for each entry |
| NFR-002 | Security | Path component matching is case-insensitive (NFD, case folding, ignorable code points dropped) and component-wise (not a raw string-prefix comparison) to prevent bypass on case-insensitive filesystems (GHSA-wcmx-7f9h-5mv5) |
| NFR-003 | Security | Default limits: 50 MB per file, 500 MB total, 100× compression ratio (1000× per 7z solid block), 10,000 files, depth 32, 256 MiB decoder memory |
| NFR-004 | Security | Default banned components: `.git`, `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.env` |
| NFR-005 | Safety | `deny(unsafe_code)` workspace-wide — no exceptions in this module |
| NFR-006 | Performance | `canonicalize()` is NOT called per-entry for path traversal; `PathBuf::components()` used instead |
| NFR-007 | Performance | `DirWalker` creates and `lstat`-checks every directory component of an entry, and path validation skips the parent `canonicalize()` when the parent is the destination root |
| NFR-008 | Reliability | Quota tracking (`QuotaTracker`) is not reversible — once exceeded, extraction halts |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `SafePath` | Newtype for a validated archive entry path; can only be constructed after all traversal, depth, and component checks pass | Wraps `PathBuf`; invariant: no traversal, within dest, depth within limit |
| `SafeSymlink` | Newtype for a symlink target confirmed to resolve within `output_dir` | `link()`, `target_path()`; sealed constructor |
| `ValidatedFile` / `ValidatedSymlink` / `ValidatedHardlink` | Typed proofs, one per entry kind, handed out only by `ValidatorCore` (`security::admitted`); they replace the removed `ValidatedEntry` and `ValidatedEntryType` (#900) | `ValidatedFile { path, permit, mode }`; `ValidatedSymlink` exposes `checked_target() -> CheckedLinkTarget`; `ValidatedHardlink { target, counted }` |
| `AdmittedSize` | `Copy` view of the bytes a `QuotaPermit` admitted; passed to `EntrySink::create_file*` (#909) and the write ceiling of every extraction copy (#1340) | `get()`; built only by `QuotaPermit::admitted` and `QuotaPermit::into_admitted` |
| `CheckedLinkTarget<'a>` | Link target that passed `SafeSymlink` validation; passed to `EntrySink::create_symlink` (#909) | `as_path()`; built only by `SafeSymlink::checked_target` |
| `ValidatorCore` | Crate-private stateful orchestrator running all security checks in order per entry; the public `EntryValidator` wrapper was removed (#900) | Holds `QuotaTracker`, `symlink_seen` flag, the selection state (`IncludeHits`, `LandingClaims`), `&SecurityConfig`; takes the root and `FsView` per call (`HostFs` for the disk, `VirtualTree` for verification and sinks); exposes `validate_file_in`/`validate_directory_in`/`validate_symlink_in`/`validate_hardlink_in` returning typed proofs, and keeps `validate_entry_path_in` + `reserve_file` split for 7z's duplicate check |
| `VirtualTree::project_landing` | The one projection of an entry's landing through in-archive links, with the projected length check (#903, #945) | `project_landing(&SafePath, Node) -> Result<SafePath, PlaceError>` |
| `BoundaryPath` | Owned, validated path string from a binding (#927) | `parse(String)`, `as_str`, `into_string`, `AsRef<Path>` |
| `PolicySetting` | `#[non_exhaustive]` enum naming the `SecurityConfig` setting whose current value refused an entry | `as_str()` identifier (`symlinks`, `hardlinks`, `solid_archives`, `banned_components`, `max_path_depth`, `windows_reserved_names`, `max_tar_metadata_bytes`); `PolicySetting::ALL` |
| `ZipBombDetails` | Payload of `ArchiveError::ZipBomb`: scope and compressed/uncompressed sizes | `scope()` is `ZipBombScope::{Entry, SolidBlock, SkippedEntries}`; `ratio()` derives a `CompressionRatio::{Finite, Unbounded}` so the ratio cannot contradict the sizes |
| `QuotaTracker` | Accumulates entry count (files, symlinks, hardlinks) and total bytes; rejects on limit exceeded | `reserve()` (renamed from `record_file()` in v0.6.0) produces `QuotaPermit`; crate-private `reserve_count()` produces `EntryCount` and `charge()` spends it |
| `QuotaPermit` | Capability token proving a file's size was reserved against a `QuotaTracker`; carries the reserved `bytes: Uncompressed`, non-`Clone`/non-`Copy` (v0.6.0, see [[013-quota-permit-capability-token/spec]]) | Private `bytes` field; produced by `QuotaTracker::reserve` and `charge`; read without spending by crate-private `admitted(&self)` and spent by `into_admitted(self)`, which yields the `AdmittedSize` that is the write ceiling of every extraction copy (`copy_cancellable` takes it; no `Option<u64>`, so no uncapped extraction copy is expressible; `into_bytes` is removed, #1340) |
| `EntryCount` | Capability token proving a hardlink was counted against `max_file_count` in the first pass; zero-sized, non-`Clone`/non-`Copy` | only producer is `QuotaTracker::reserve_count`; spent by `ValidatorCore::charge_hardlink` in the second pass (see [[013-quota-permit-capability-token/spec]]) |
| `check_target_in`, `settle_on_tree` | Stateless crate-private hardlink checks in `security/hardlink.rs`: target validation, and the second-pass verdict shared by `verify`, `list` and the sink (#1524) | `validate_hardlink` (free function, exported only with `testing`) runs the checks every hardlink entry gets |
| `DestDir` | Canonicalized output directory; used as the trust boundary for symlink/hardlink validation | Wraps `PathBuf`; a symlinked destination *root* is accepted and resolved via `canonicalize()` (matching `tar -C`/`unzip -d`), unaffected by the `--atomic --force` CLI hardening in [[015-atomic-force-destination-swap-hardening/spec]], which is scoped to that one CLI code path |

> [!note] v0.4.1 API changes
> `sanitize_permissions` return type changed from `Result<u32>` to `u32` — the function
> never fails; callers no longer need `?` or `.unwrap()`.
> The `_path: &Path` parameter previously accepted by `sanitize_permissions` has been
> removed; call sites must omit that argument.
> All security primitives (`validate_path`, `validate_symlink`, `sanitize_permissions`,
> `validate_compression_ratio`, `QuotaTracker`, `validate_hardlink`) are now `pub(crate)`;
> external benchmarks or integration tests that reference them directly must add
> `--features testing`.

> [!note] v0.5.0: centralized absolute-path stripping
> Absolute entry paths and Windows drive/UNC paths (e.g. `C:\...`, `\\server\share\...`) are
> now stripped centrally inside `SafePath::validate_with_context` when `allow_absolute_paths`
> is enabled. The per-format pre-stripping workarounds that previously existed in `tar.rs`,
> `zip.rs`, and `sevenz.rs` have been removed. Bare-slash entries (`/`) now return
> `PathTraversalError` instead of `io::Error`.

> [!note] v0.5.1: caller contract — entry names must be normalized before validation
> `SafePath::validate` now documents an explicit caller contract: raw archive entry names
> MUST have `\` normalized to `/` before `PathBuf` construction and before being passed to
> `SafePath::validate`. `SafePath` itself does not perform this normalization. The 7z handler
> is the current caller of concern — on Unix, `PathBuf::from("..\\..\\x")` collapses to a
> single path component, silently bypassing traversal detection (#365, #376). The shared
> `formats::common::normalize_entry_name` helper is the single normalization point; it is
> applied by the 7z handler in the pre-validation loop, the extraction callback, and the
> list/verify path (see [[002-format-handlers/spec]] for the format-level fix). ZIP is
> unaffected (exarch's own entry-name splitter handles Windows-style paths);
> TAR is intentionally left un-normalized because `\` is a legal Unix filename character in
> TAR archives.

> [!note] v0.5.1: `EntryValidator` restored as sole guard for 7z path security
> `sevenz-rust2` 0.21.1 added an internal path-safety check inside
> `decompress_with_extract_fn` that silently rejected absolute-path entries before
> `EntryValidator` ever ran, breaking `allowed.absolute_paths = true` for 7z archives
> (#374). The 7z handler now drives extraction via `ArchiveReader::for_each_entries`, which
> has no built-in path check, so `EntryValidator` is once again the sole and authoritative
> guard for 7z traversal, absolute-path, and symlink checks (#375). No change to
> `EntryValidator` or `SafePath` themselves was required — the fix is entirely in how the 7z
> handler drives the upstream crate.

> [!note] v0.6.0: ZIP decompression-bomb bypass closed (GHSA-5j8q-wxg5-hj4r, #517)
> ZIP extraction trusted the archive-declared `uncompressed_size` for both zip-bomb ratio
> detection and quota reservation but never verified it against what decompression actually
> produced. `formats::copy::copy_with_buffer` now takes the declared size as an `expected_size`
> parameter and enforces it as a hard streaming ceiling, checked after every buffered read —
> aborting with `SecurityViolation` (not `QuotaExceeded`, since `expected_size` is the archive's
> own possibly-forged size, not `config.max_file_size`) the instant actual bytes exceed it, and
> rejecting a short stream once EOF is reached. `extract_file_with_permit` (shared by TAR and
> ZIP) wraps the write in a `TempFileGuard` so an aborted copy removes the file it created. 7z's
> two write paths now route through the same function with `entry.size` as the declared size.
> TAR and 7z already cap reader bytes to the declared size upstream, so for those formats this
> is defense-in-depth; for ZIP it closes a live vulnerability.

> [!note] v0.6.0: dangling-symlink-at-destination write-through closed (#459, #471, #467)
> The duplicate-existence check used `Path::exists()`, which follows symlinks and returns `false`
> for a dangling one — so a symlink already present at the destination (planted by something
> other than the archive itself) was treated as "no duplicate," and a plain `File::create`
> followed the link outside the extraction root. Fixed by opening the destination with `O_EXCL`
> and, on Unix, `O_NOFOLLOW`, closing the escape for both `skip_duplicates` values across TAR/ZIP's
> shared write path, 7z's temp-file-then-rename path (predictable PID-based temp names replaced
> with `create_new` + retry), and TAR's hardlink copy path (`common::open_no_follow`). Precondition
> is an attacker-writable destination directory, not a malicious archive alone.

> [!note] v0.6.0: symlink/hardlink target NUL-byte and emptiness validation (#415, #491)
> `SafeSymlink::validate` and the hardlink target check (`validate_hardlink`) now reject a null byte or empty
> value in the *target* (linkname), matching the checks already applied to the link path itself.
> Separately, `SafeSymlink::validate` gained the same explicit Windows drive/UNC-prefix and
> root-relative rejection `SafeHardlink`/`SafePath` already had — a drive-relative target like
> `C:foo` or a root-relative target like `\evil` is not `is_absolute()` per Rust's definition but
> still resolves relative to the current directory/drive (a GHSA-9ppj-qmqm-q256-class bypass).

> [!note] v0.6.0: TAR metadata-record decompression bomb bounded (#414, #422)
> GNU long-name/long-link and PAX extended-header records are buffered fully in memory by the
> `tar` crate before any entry reaches this pipeline's validator or quota tracker. `SecurityConfig`
> gained `max_tar_metadata_bytes` (default 4 MiB) enforced by `formats::tar_metadata_limit`, a
> reader-wrapper that meters bytes read while searching for the next entry and errors before an
> oversized allocation completes — applied uniformly to `extract_archive`, `list_archive`, and
> `verify_archive`. A second, cumulative 1 GiB budget on *synthesized* (unread, zero-padded GNU
> sparse) bytes bounds the CPU cost of draining many skipped entries, without capping any
> legitimate entry's real content — see `formats::tar_metadata_limit::BudgetedReader` for the
> synthetic-vs-real byte accounting that makes this direction-independent.

> [!note] v0.6.1: sibling-directory containment bypass closed on macOS/Windows (GHSA-wcmx-7f9h-5mv5, #543)
> `paths_start_with` — used by `SafePath`'s macOS/Windows containment check — compared `path`/`base`
> as raw lowercased strings, so `/tmp/destevil` was wrongly treated as contained within `/tmp/dest`
> (`"...destevil".starts_with("...dest")` is true, since there is no component boundary between
> `dest` and `evil`). The non-macOS Unix arm was unaffected — it already used `Path::starts_with`,
> which is component-aware. Fixed by comparing `Path::components()` pairwise, case-folding each
> segment, matching the same semantics as the Unix arm. Covered by unit tests (sibling rejection,
> genuine-subdirectory acceptance, case-insensitivity, base-longer-than-path short-circuit) plus an
> end-to-end regression test driving the attack through a real on-disk symlink.

> [!note] v0.6.1: `SanitizedMode` newtype and `#[non_exhaustive]` enum hardening (#554)
> `sanitize_permissions` now returns `SanitizedMode` (`security::SanitizedMode`) instead of a plain
> `u32`; `ValidatedEntry::mode()`, `EntryValidator::validate_entry()`'s sanitized output, and
> `formats::common::create_file_with_mode`/`extract_file_with_permit` take `Option<SanitizedMode>`
> instead of `Option<u32>`, so an unsanitized mode read from an archive header can no longer reach
> permission-setting code by mistake — the invariant is enforced at compile time, matching the
> `SafePath`/`QuotaPermit` sealed-type pattern. Full detail, including the six enums newly marked
> `#[non_exhaustive]` (`ArchiveError`, `QuotaResource`, and others outside this pipeline), is tracked
> in [[016-sanitized-mode-and-non-exhaustive-enums/spec]].

> [!note] Revision 2026-11-05: link resolution is handle-relative and probes fail closed (#949, #952)
> A parent or target probe that fails for any reason other than absence refuses the link (FR-046);
> on Unix and WASI targets are resolved by a handle-holding `LinkCursor` and extraction validates
> against the descriptor it holds (FR-047, FR-048). Measured on macOS (criterion, release, 10
> samples): a deep-chain fixture (30 links, 31-component directories, 2000 files) 12.4 s at the base
> and about 0.5 to 0.6x of that after the change; 10k link entries at depth 20 within 1.03x of the
> base. About 40 percent of the remaining deep-chain time is `SafePath::validate_with_context_in`
> canonicalizing per file entry, left as a follow-up. Windows was path-based here and is handle-relative since #958 (FR-050, FR-051), with the residuals listed in FR-051.

> [!note] v0.7.0: typed `SecurityViolation`, link and root rules, counted links (#653, #714, #719, #723, #724, #741, #757)
> `ArchiveError::SecurityViolation` gained `relaxable_by: Option<PolicySetting>` and is
> `#[non_exhaustive]`: carries a typed `Violation` kind (`From<Violation> for ArchiveError`), read the
> kind with `ArchiveError::security_violation()` and the setting with `ArchiveError::relaxable_by()` (see FR-020). A symlink or hardlink without
> `allowed.symlinks`/`hardlinks`, a banned component and an excessive depth are `SecurityViolation`
> naming the setting that admits the entry (earlier spec text described them as skipped or
> `PathTraversal`, which the code did not do). `ArchiveError::ZipBomb` wraps `ZipBombDetails` (scope `Entry`, `SolidBlock` or `SkippedEntries`, derived
> `CompressionRatio`), and `QuotaResource` gained `DecoderMemory` (`SecurityConfig::max_decoder_memory`,
> default 256 MiB). `max_file_count` now counts symlinks and hardlinks in `extract`; a hardlink carries an
> `EntryCount` from the first pass. Link targets are resolved through on-disk symlinks and a `..` may only
> leave an existing directory or one of the link's own parent components, so a target cannot reach a
> directory the archive creates later; targets with unresolvable `..` are rejected in all formats. On
> Windows, components with `:` or a trailing dot or space are rejected for paths and link targets, and
> reserved device names are rejected unless `AllowedFeatures::windows_reserved_names` is set. `verify`
> validates against an in-memory model of the extracted tree (`security::fs_view`) instead of the host
> filesystem, and listing for `verify` carries its mode as a `ListPass` type instead of a
> `SecurityConfig` flag.

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Path traversal `../` or absolute path | `ArchiveError::PathTraversal` |
| Null byte in path | `ArchiveError::SecurityViolation` |
| Empty entry name | `ArchiveError::SecurityViolation` |
| Banned component (e.g. `.git`) in path | `ArchiveError::SecurityViolation`, `relaxable_by() == Some(PolicySetting::BannedComponents)` |
| Banned component in a symlink or hardlink target, or in the resolved location of a path or target that passes through a symlink | `ArchiveError::SecurityViolation` (`LinkTargetBannedComponent { kind, component }` for a target), `relaxable_by() == Some(PolicySetting::BannedComponents)` (FR-015, FR-059) |
| Path depth > `max_path_depth` | `ArchiveError::SecurityViolation`, `relaxable_by() == Some(PolicySetting::MaxPathDepth)` |
| Entry lands deeper than `max_path_depth` through a symlink | `SecurityViolation`/`PATH_DEPTH` (`LandingDepth`), relaxable by `MaxPathDepth` (FR-010) |
| Link target with more than `max_path_depth` names or `..` | `SecurityViolation`/`PATH_DEPTH` (`LinkTargetDepth`); an escape by leading `..` alone stays an escape (FR-006) |
| Path resolved too far through symbolic links | `LINK_TARGET` for a link target, symlink parent refusal for a directory component (FR-064) |
| Hardlink to a file without owner read | Extracted while its target is held (FR-065) |
| Root entry (`.`) that is not a directory | `ArchiveError::SecurityViolation` (no setting relaxes it) |
| Windows only: component with `:` or a trailing `.`/space | `ArchiveError::SecurityViolation` (never relaxable) |
| Windows host, or `PathModel::Portable` on any host: component with `<>"\|?*`, a control character or non-Unicode text | `ArchiveError::SecurityViolation` (never relaxable); CLI JSON `error.kind` is `SecurityViolation`, previously `IoError` on Windows (v0.8.0, FR-024) |
| Directory entry over a file or a symlink | Refused with an entry-naming message, identical in `extract` and `verify`; a file is `OUTPUT_EXISTS` with `occupant` `file`, a symlink to a file or out of the destination is `EXISTING_SYMLINK`, a symlink to a directory inside the destination is accepted (v0.8.0, FR-026, #1181, #1186) |
| Hardlink whose resolved target is the destination root (`a -> .`) | `InvalidArchive`/`LINK_TARGET` in `list`, `verify` and `extract` (FR-046, #1452) |
| Link whose target chain loops (`a -> b`, `b -> a`, `l -> a`) or cannot be resolved | `SecurityViolation`/`LINK_TARGET` (`LinkTargetUnresolvable`), never `SymlinkEscape`; `verify` rates it High (FR-046, #1453) |
| Link target whose `..` leaves a missing name or a file, off the link's parent chain | `SecurityViolation`/`LINK_TARGET`, "symlink target cannot be resolved" or "hardlink target cannot be resolved", HIGH; an escape if the rest climbs above the root (FR-006, FR-046, #1459) |
| Symlink target past the host symlink limit in total, or a looked-up component past the name limit, or a ZIP/7z stored target past the read cap | With the matching link policy off, `LinksNotAllowed` (`LINK_POLICY`) first, for TAR, ZIP and 7z, in every command and the CLI pre-check alike (#1458); with links allowed `Io` `InvalidFilename` in every command; a component below a missing name is accepted; a left-out entry's target is not judged (an over-long one is not read), in `list` for TAR hardlinks and ZIP/7z symlinks too (FR-046, #1450, #1478) |
| Link entry whose parent is occupied and whose own link check also fails | The link refusal is the first one, in `verify`, `extract` and the sinks alike (FR-046, #1451) |
| Symlink entry below an existing destination symlink that leads outside | `EXISTING_SYMLINK` on every host and in the CLI destination pre-check alike; a hardlink or file there is `SymlinkEscape` (FR-046, #1451, #1458) |
| Link whose target runs through a still-dangling archive symlink (`a -> b`, `l -> a`) | Accepted while it stays inside the destination (FR-006, #1443) |
| Hardlink whose target runs through a dangling symlink, or lies below a regular file | `InvalidArchive`/`LINK_TARGET` (FR-046, #1434) |
| Hardlink target whose symlink hop crosses a regular file that an earlier hardlink created | `InvalidArchive`/`LINK_TARGET` in `extract`, `list` and `verify` (FR-046, #1485) |
| Entry landing on a looping symlink (`m -> m`) | Same outcome as on any other symlink; an entry below it (`m/x`) is `EXISTING_SYMLINK` (FR-026, FR-034, #1444) |
| Symlink entry below an archive symlink (`l -> a`, then symlink `l/x`) | `SecurityViolation`/`EXISTING_SYMLINK` (FR-047); a regular file `l/x` still lands at `a/x` (FR-029) |
| Symlink entry over a directory, `--force` | Refused as a file over a directory is: a typed `DestinationOccupied` with the entry in `conflicts`, for TAR, ZIP and 7z (FR-026, #1139, #1176); the conflict names the occupant kind (#1183) |
| ZIP reader failure (archive or entry unreadable, census disagrees with reader) | `ArchiveError::InvalidArchive` with sub-code `ZIP_READER`, message unchanged (FR-028) |
| Landing through an archive symlink longer than the relative limit | Refused by relative length on every platform; a directory entry exactly at the limit is accepted (FR-029) |
| In-memory model exceeds its node budget | `ArchiveError::QuotaExceeded { resource: TreeNodes { max } }` (v0.8.0, FR-027) |
| Windows only: reserved device name (`CON`, `NUL.txt`) | `ArchiveError::SecurityViolation`, `relaxable_by() == Some(PolicySetting::WindowsReservedNames)` |
| File exceeds `max_file_size` | `ArchiveError::QuotaExceeded { resource: FileSize { .. } }` |
| Total size exceeds `max_total_size` | `ArchiveError::QuotaExceeded { resource: TotalSize { .. } }` |
| Entries (every kind, skipped ones included) exceed `max_file_count` | `ArchiveError::QuotaExceeded { resource: FileCount { .. } }` |
| Decoder memory exceeds `max_decoder_memory` | `ArchiveError::QuotaExceeded { resource: DecoderMemory { max } }` |
| Compression ratio > `max_compression_ratio` | `ArchiveError::ZipBomb` with `ZipBombScope::Entry` (before any bytes written) |
| 7z solid block ratio > `max_solid_compression_ratio` | `ArchiveError::ZipBomb` with `ZipBombScope::SolidBlock` |
| Data claimed from zero compressed bytes | `ArchiveError::ZipBomb` with an `Unbounded` ratio |
| Compression ratio not available (TAR streams) | Zip bomb check skipped for that entry; quota still enforced |
| ZIP entry's real decompressed byte count exceeds its declared `uncompressed_size` | `ArchiveError::SecurityViolation` the instant the ceiling is exceeded, not just at EOF (GHSA-5j8q-wxg5-hj4r) |
| Symlink with `allowed.symlinks = false` | `ArchiveError::SecurityViolation`, `relaxable_by() == Some(PolicySetting::Symlinks)` |
| Symlink pointing outside `output_dir` | `ArchiveError::SymlinkEscape` |
| Symlink or hardlink target is empty or contains a null byte | `ArchiveError::SecurityViolation` (raw target bytes never embedded in the error message) |
| Dangling symlink pre-planted at an entry's destination path | Rejected via `O_EXCL`/`O_NOFOLLOW` open, not silently followed; requires an attacker-writable destination directory |
| On macOS/Windows, a validated entry's canonicalized path resolves (e.g. via a symlink) into a sibling directory sharing the destination root's name as a string prefix (e.g. `/tmp/destevil` vs. `/tmp/dest`) | Rejected — `paths_start_with` compares `Path::components()` pairwise, not raw lowercased strings (GHSA-wcmx-7f9h-5mv5, v0.6.1) |
| Hardlink with `allowed.hardlinks = false` | `ArchiveError::SecurityViolation`, `relaxable_by() == Some(PolicySetting::Hardlinks)` |
| Hardlink target resolving outside `output_dir` | `ArchiveError::HardlinkEscape` |
| Hardlink target absent when the link is created | `ArchiveError::InvalidArchive` |
| setuid, setgid or sticky bits on a regular file on Unix | Stripped silently via `fchmod` on the open descriptor; the mode in `ValidatedFile` is the sanitized value (FR-009, #1305) |
| Regular file stored `0o755`, default config, umask `022` | Extracted `0755` (FR-060, #1308) |
| Regular file stored `0o4755`, default config, umask `022` | Extracted `0755`, setuid stripped (FR-060) |
| Regular file stored `0o000` or `0o444`, `Normalize` | Extracted with the sanitized mode minus the umask (`0000`, `0444`): owner read and write are on only for the create and are removed again by `fchmod` (FR-060, #1445) |
| Regular file stored `0o640`, `Preserve`, umask `077` | Extracted `0640`, umask not applied (FR-060) |
| `extract --force` over a `0600` file, default config | Replacement carries the archive mode minus umask (FR-060) |
| ZIP or 7z regular file with a setuid, setgid or sticky bit, `verify` | WARNING `InvalidPermissions`; exit 3 under `--strict` (FR-061, #1307) |
| A zero `max_file_size`, `max_total_size`, `max_path_depth`, `max_file_count`, solid block memory, `max_tar_metadata_bytes`, or `max_decoder_memory` | Unrepresentable; the boundary conversion returns `InvalidConfiguration` (see [[003-config-api/spec]]) |
| A `max_compression_ratio` or solid ratio of 0.0, negative, or non-finite | `RatioLimit::parse` returns `InvalidConfiguration` |
| A verify landing through a symlink whose projected length is one byte over the host name limit | `verify`, `extract` and the sinks all refuse it (#945) |
| A symlink among the destination's parent components whose absolute target is spelled through a bind mount or another alias of the destination | Refused, fail-closed (#895) |
| A 7z solid block above `max_block_memory`, including a single-file block | `QuotaExceeded { SolidBlockMemory { scope: Block, .. } }`; the archive-wide sum above it with `max_total_size` unbounded is scope `Archive` (#911) |
| A malformed `allowed_extensions`/`banned_path_components` entry is supplied (empty, contains a null byte, or exceeds 255 bytes) | `InvalidConfiguration`, raised by `Extension::try_from` / `PathComponentName::try_from` before the entry can be stored (v0.6.0, #449; v0.8.0) — see [[003-config-api/spec]] |
| A file entry is validated but its `QuotaPermit` is never consumed at a write site | Does not compile — `ValidatedFile` carries the token and `EntrySink::create_file` needs the `AdmittedSize` derived from it (v0.6.0, #909, see [[013-quota-permit-capability-token/spec]]) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Path traversal attempts blocked | 100% of known CVE-pattern archives rejected |
| SC-002 | Zip bomb detection | Archives with ratio > 100× rejected before first byte written |
| SC-003 | Symlink escape prevention | Symlinks resolving outside `output_dir` always rejected |
| SC-004 | Security checks have property-based or integration tests | All checks covered |
| SC-005 | `deny(unsafe_code)` in security module | Zero `unsafe` blocks |

## 8. Agent Boundaries

### Always (without asking)
- Run all security checks before any I/O for every entry
- Use `PathBuf::components()` for traversal detection — do not call `canonicalize()` per-entry
- Add `///` doc comments to every `pub` item in this module
- Keep security checks in `exarch-core/src/security/` — never in bindings or CLI

### Ask First
- Changing `SecurityConfig` default values (security policy change)
- Modifying the `ValidatedFile`/`ValidatedSymlink`/`ValidatedHardlink` proofs or `ValidatorCore` (breaking API change)
- Enabling any `AllowedFeatures` flag by default
- Raising or removing any quota default

### Never
- Remove existing security checks or lower default quota limits without a security review
- Add `#[allow(unsafe_code)]` in any security module
- Call `canonicalize()` inside the hot per-entry validation path
- Allow `ArchiveError` variants to be constructed outside `exarch-core`

## 9. Open Questions

- [NEEDS CLARIFICATION: Should `ProgressCallback` expose a cancellation mechanism (return bool) so callers can abort mid-stream from the security callback?]
- [NEEDS CLARIFICATION: Windows path separator handling (`\` vs `/`) — is there a CI job covering Windows path validation edge cases?]

> [!note] Partially addressed in v0.5.1
> The specific Unix-side bypass — a 7z entry name containing `\` collapsing into a single
> `PathBuf` component and evading traversal detection — is fixed via
> `formats::common::normalize_entry_name` (#365, #376; see the caller-contract note above).
> The broader question of dedicated Windows CI coverage for path validation edge cases
> remains open; `.claude/rules/continuous-improvement.md` flags this as a known gap to test
> before merging any path-related change.

> [!note] Resolved in v0.4.0
> World-writable entries: behavior clarified — the `allow_world_writable` bit is stripped (not rejection), matching setuid/setgid treatment. `allowed_extensions` filtering (FR-011) is now fully implemented across TAR, ZIP, and 7z in v0.4.0 (#230, #242). `SecurityConfig::validate()` now also rejects `max_file_count == 0` and `max_solid_block_memory == 0` in addition to the previously documented zero-limit fields (#181).

## 10. See Also

- [[constitution]] — project principles (security section)
- [[MOC-specs]] — all specifications
- [[002-format-handlers/spec]] — format handlers that route entries through this pipeline
- [[003-config-api/spec]] — `SecurityConfig`, `AllowedFeatures` configuration types
- [[013-quota-permit-capability-token/spec]] — `QuotaPermit` capability-token pattern in detail
- [[014-config-typestate-validation/spec]] — obsolete: the removed `Unvalidated`/`Validated` typestate
- [[015-atomic-force-destination-swap-hardening/spec]] — CLI-side `--atomic --force` symlink/TOCTOU hardening (GHSA-x8wr-7ww2-c94x)
- [[016-sanitized-mode-and-non-exhaustive-enums/spec]] — `SanitizedMode` capability-token newtype and `#[non_exhaustive]` enum hardening
- [[017-zip-header-consistency/spec]] — `ZipConsistencyPolicy` and ZIP structure checks
- [[020-reader-sink-and-in-memory-api/spec]] — `PathModel`, sink and in-memory destination model
- [[001-exarch-system/spec]] — original monolithic spec (archived)
- `crates/exarch-core/src/types/safe_path.rs` — `paths_start_with`
- Advisory GHSA-wcmx-7f9h-5mv5 — the macOS/Windows sibling-directory containment bypass fixed here
