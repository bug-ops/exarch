---
aliases:
  - Config API Spec
  - SecurityConfig Spec
tags:
  - sdd
  - spec
  - config
  - rust
created: 2026-05-20
updated: 2026-12-29
status: implemented
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[001-security-pipeline/spec]]"
  - "[[002-format-handlers/spec]]"
  - "[[014-config-typestate-validation/spec]]"
  - "[[021-create-staging-and-output-policy/spec]]"
  - "[[017-zip-header-consistency/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Feature: Configuration API

> [!note] Revision 2026-11-14: typed occupancy and destination steps (#1196, #1197, #1198, #1203, #1204, #1206, #1216)
> `DestinationOccupied.conflicts` is a non-empty `OccupiedPaths`; `by` is fixed when the refusal is built and is present on every `DestinationOccupied` and every `EXISTING_SYMLINK` (FR-059); `DestinationStep` is a closed enum with stable tokens, shared by every front end (FR-060); every staging mode answers a bad destination alike, and a destination without search permission is refused (FR-059a); the `Vacant` pre-check treats a symlink at a non-directory landing as an ordinary occupant and names the entry that follows an implied parent (FR-060).

> [!info] Metadata
> **Subsystem**: exarch-core / config, creation
> **MSRV**: Rust 1.100
> **Source**: extracted from [[001-exarch-system/spec]]

> [!note] Batch #981 amendments
> `ExistingFiles {Skip, Overwrite, Refuse}` replaces `skip_duplicates` and `DuplicatePolicy`; `Staging {InPlace, Atomic, AtomicReplace}` replaces `atomic: bool`; `PermissionPolicy`, `ExtensionFilter`, `DestinationCheck` and typed errors are new (FR-058 to FR-066). Selection and strip live in `SecurityConfig` (see [[022-extract-entry-selection/spec]]).

## 1. Overview

### Problem Statement

Security policy, creation options, and extraction behavior must be expressible
at the call site without mutating shared state. A single mutable global config
or stringly-typed options map would make it easy to accidentally weaken security
defaults or produce invalid configurations.

### Goal

Provide three immutable, builder-pattern configuration types — `SecurityConfig`,
`CreationConfig`, and `ExtractionOptions` — that encode all tunable parameters
with secure deny-by-default values. Since the 50-issue batch (#898) every value is valid by construction (typed limits), so there is no separate validation step.

### Out of Scope

- Runtime configuration file parsing (TOML/YAML/JSON)
- Environment-variable-driven configuration
- Dynamic config mutation after construction

## 2. User Stories

### US-001: Secure Default Extraction

AS A Rust developer
I WANT to call `extract_archive()` with `SecurityConfig::default()` and get safe behavior
SO THAT I do not need to know the security parameters to be protected

**Acceptance criteria:**
```
GIVEN SecurityConfig::default()
THEN symlinks, hardlinks, absolute paths, world-writable files, and solid archives are all denied;
     max_file_size is 50 MB, max_total_size is 500 MB, max_compression_ratio is 100.0,
     max_file_count is 10,000, max_path_depth is 32
```

### US-002: Custom Security Policy

AS A developer integrating exarch into a controlled environment
I WANT to override specific limits via a fluent builder
SO THAT I can raise or lower limits appropriate to my use case

**Acceptance criteria:**
```
GIVEN SecurityConfig::default().with_max_file_size(non_zero!(200 * 1024 * 1024)).with_allow_symlinks(true)
WHEN passed to extract_archive()
THEN extraction allows symlinks and accepts files up to 200 MB
```

### US-003: Invalid Limits Are Unrepresentable

AS A developer
I WANT limits typed so that a zero or non-finite value cannot be stored
SO THAT extraction does not start with a zero or non-finite limit

**Acceptance criteria:**
```
GIVEN a runtime value 0 for a size limit
WHEN it is converted with non_zero_u64 / positive_from_i128 / positive_from_f64 / RatioLimit::parse
THEN it returns ArchiveError::InvalidConfiguration (Zero, Negative, NotFinite, NotWholeNumber or TooLarge) and no SecurityConfig is built
```

```
GIVEN the string "\0evil"
WHEN Extension::try_from("\0evil") is called
THEN it returns ArchiveError::InvalidConfiguration (entry contains a null byte); an invalid entry cannot be stored in SecurityConfig
```

> [!note] v0.6.0: entry-level validation for allowlist/banlist fields (#449)
> Entry validation is encoded in types (v0.8.0): `allowed_extensions` holds `Extension` values and
> `banned_path_components` holds `PathComponentName` values (`types::config_entry`), each built only
> through `TryFrom<&str>`, which rejects invalid entries (`MAX_CONFIG_ENTRY_LENGTH` is re-exported
> from `exarch_core`). `Extension` is normalized: one leading dot is stripped and the value is
> ASCII-lowercased, so it never carries a leading dot.
> An entry that is empty, contains a null byte, or exceeds 255 bytes now fails validation —
> configs that previously passed with such entries now return `InvalidConfiguration`. Python's
> `add_allowed_extension`/`add_banned_component` and Node's `addAllowedExtension`/
> `addBannedComponent` delegate to the same helper, so both bindings additionally reject empty
> entries eagerly (previously accepted) and report length in bytes.

### US-006: No Validation Step To Forget

AS A library maintainer
I WANT `SecurityConfig` and `CreationConfig` to be plain structs whose typed fields cannot hold an invalid value
SO THAT there is no `validate()` call a caller or a refactor can skip

**Acceptance criteria:**
```
GIVEN a SecurityConfig built with the fluent builders
WHEN it is passed to extract_archive / ExtractRequest / ArchiveFormat handles
THEN no validation call is needed and the config is borrowed, not cloned
```

> [!note] #898 (50-issue batch)
> The `Unvalidated`/`Validated` typestate of v0.6.0 is gone; see the obsolete [[014-config-typestate-validation/spec]].
> `SecurityConfigFields` is now `SecurityConfig` (public typed fields, `#[non_exhaustive]`, no `Deref`); the same for `CreationConfig`.
> `validate()` always returned `Ok`, so no check was lost.

### US-004: Archive Creation Configuration

AS A developer building a packaging tool
I WANT to control compression level, file filtering, and symlink handling during creation
SO THAT I can produce well-formed archives without manual format handling

**Acceptance criteria:**
```
GIVEN CreationConfig::default().with_compression_level(CompressionLevel::try_from(9u8)?).with_exclude_patterns(vec![EntryPattern::try_from("*.log")?])
WHEN create_archive() is called
THEN all .log files are excluded and maximum compression is applied
```

> [!note] `with_compression_level` takes a `CompressionLevel`
> Since v0.8.0 `with_compression_level` takes a validated `CompressionLevel` and returns `Self`;
> construct the level with `CompressionLevel::try_from(9u8)?`.

### US-005: Atomic Extraction

AS A server operator
I WANT to enable atomic extraction so that no partial output is left on failure
SO THAT a failed extraction does not leave a half-written directory

**Acceptance criteria:**
```
GIVEN ExtractionOptions::default().with_staging(Staging::Atomic)
WHEN extraction fails mid-archive
THEN no files are present in the output directory; the temp dir is cleaned up
```

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-030 | `SecurityConfig` SHALL expose fluent builder methods: `with_max_file_size`, `with_max_total_size`, `with_max_compression_ratio`, `with_max_file_count`, `with_max_path_depth`, `with_allowed`, `with_allow_symlinks`, `with_allow_hardlinks`, `with_allow_absolute_paths`, `with_allow_world_writable`, `with_allow_windows_reserved_names`, `with_preserve_permissions`, `with_allowed_extensions`, `with_selection`, `with_path_rewrite`, `with_banned_path_components`, `with_solid_archives`, `with_allow_solid_archives`, `with_solid_limits`, `with_max_tar_metadata_bytes`, `with_max_decoder_memory`, `with_compressed_member_allowance`, `with_parallel_decode`, `with_zip_consistency`; each returns `Self` except `with_solid_limits`, which returns `Result<Self>` (`InvalidConfiguration { MaxSolidBlockMemory, NotSupported }` while solid archives are refused). `with_max_solid_block_memory` and `with_max_solid_compression_ratio` no longer exist (#911) | must |
| FR-031 | `SecurityConfig`, `AllowedFeatures`, and `ExtractionOptions` SHALL be annotated `#[non_exhaustive]`; external crates must use `Default::default()` plus builder methods — struct literal construction is a compile error | must |
| FR-032 | `SecurityConfig` limits SHALL be typed so that a zero or non-finite limit cannot be built: byte and count limits are `Limit<NonZeroU64>` (`Bounded` or `Unbounded`) or `NonZeroU64`/`NonZeroUsize`, ratio limits are `RatioLimit` (finite and greater than zero, built by `RatioLimit::new` for a constant or `RatioLimit::parse(ConfigSetting, f64)` for a runtime value), and `validate()` SHALL NOT exist (removed in #898; `u64::MAX` is a valid `max_tar_metadata_bytes`); runtime values SHALL enter through one boundary in `limit.rs`: `non_zero_u64`, `non_zero_usize`, `positive_from_i128(ConfigSetting, i128)` and `positive_from_f64(ConfigSetting, f64)` (refuse NaN and infinity with `NotFinite`, fractions with `NotWholeNumber`, negatives with `Negative`, zero with `Zero`, and values above 2^53-1 with `TooLarge { max }`), `RatioLimit::parse` (refuses `NotFinite`, `Negative`, `Zero`) and `ParallelDecode::from_bytes(Option<NonZeroU64>)`; the Node and Python setters and the CLI SHALL refuse an invalid limit at the point it is set, as `InvalidConfiguration` (v0.8.0, #848, #870, #894; #913, #921); `Limit::bound() -> Option<T>` and its inverse `From<Option<T>> for Limit<T>` are the lossless view front ends use (`ceiling()` is only for the `max` field of errors); a Python `repr` shows an unbounded limit as `None`, and `None`/`null` in a `SecurityConfig` setter still raises (#1475) | must |
| FR-033 | `CreationConfig` SHALL support: `follow_symlinks`, `include_hidden` (when false, creation never enters a hidden directory below a source root; see [[021-create-staging-and-output-policy/spec]] FR-026), `max_file_size` (`Limit<NonZeroU64>`, default `Limit::Unbounded`; `with_max_file_size` takes `impl Into<Limit<NonZeroU64>>`, so a zero limit is unrepresentable and files above a bound are skipped; the CLI (`create --max-file-size 0`), Node and Python refuse zero as `InvalidConfiguration`, Node `setMaxFileSize` takes `null` and Python `None` for no limit; v0.8.0, #893, #902, #946), `exclude_patterns: Vec<EntryPattern>` (parsed and validated, see [[021-create-staging-and-output-policy/spec]]), `strip_prefix`, `compression_level` (1–9), `preserve_permissions`; the format override moved to `OutputFile::with_format` (`CreatableFormat` has no 7z variant, so a 7z creation request is unrepresentable; `CreationConfig::format` and `with_format` were removed in #915); `compression_level` is a `CompressionLevel` newtype (default 6) obtained via `CompressionLevel::try_from(u8)`, and `with_compression_level` takes it and returns `Self`; a level outside 1–9 is rejected at `CompressionLevel` construction with `ArchiveError::InvalidCompressionLevel` | must |
| FR-034 | `ExtractionOptions` SHALL support: `staging: Staging` (default `InPlace`; `Atomic` extracts into a temp tree and renames; `AtomicReplace` swaps over an existing destination) via `with_staging`, and `existing_files: ExistingFiles` (default `Skip`) via `with_existing_files`; `decode_reuse` is unchanged | must |
| FR-035 | WHEN `ExtractionOptions::staging` is `Staging::Atomic`, THE SYSTEM SHALL extract to a temp dir in the same parent as the output directory and atomically rename on success | must |
| FR-036 | WHEN atomic extraction fails, THE SYSTEM SHALL delete the temp dir before returning the error, including when the failure is the umask refusal of FR-076 and the staged tree holds directories whose own mode withholds the owner's access; WHEN removal meets such a directory (`PermissionDenied` on open or list) that belongs to the effective user, THE SYSTEM SHALL give it the owner's read, write and search access (sticky and setgid bits kept) and retry once, through a descriptor checked against the identity just read, or by name with `SYMLINK_NOFOLLOW` and an identity recheck where no descriptor can be opened; a directory of another user, a non-directory and a swapped entry (identity changed) keep the first error and stay in place; the restoration applies to the removal of the run's own staging tree only, never to a destination or backup tree (#1339) | must |
| FR-037 | All three config types SHALL implement `Default` with documented defaults | must |
| FR-038 | `AllowedFeatures` SHALL be a separate struct whose five fields (`symlinks`, `hardlinks`, `absolute_paths`, `world_writable`, `windows_reserved_names`) are `Admit` (`Refuse` or `Allow`, `is_allowed()`) instead of `bool` (#911); the `with_allow_*(bool)` setters are unchanged; all default to `Refuse` (`permissive()` leaves `windows_reserved_names` false). `windows_reserved_names` is consulted only on Windows and has no CLI or binding opt-out | must |
| FR-039 | Creation SHALL reject an unusable output, format or source before any I/O (see [[021-create-staging-and-output-policy/spec]]); there is no `CreationConfig::validate()` | must |
| FR-040 | `SecurityConfig` and `CreationConfig` SHALL be plain `#[non_exhaustive]` structs with public typed fields; the `Unvalidated`/`Validated` typestate, `validate()` and the phantom markers SHALL NOT exist, and every entry point SHALL borrow the config without cloning it (#898; replaces the v0.6.0 typestate of [[014-config-typestate-validation/spec]], now obsolete) | must |
| FR-041 | `SecurityConfig` SHALL admit only `Extension` and `PathComponentName` entries in `allowed_extensions` / `banned_path_components`; their `TryFrom<&str>` constructors reject an entry that is empty (after an extension's leading dot), contains a null byte, ASCII whitespace or a control character, contains a path separator, is `.` or `..` (component), has an inner dot (extension), or exceeds 255 bytes, or (a `PathComponentName`) folds to nothing because it holds only ignorable code points (`InvalidConfiguration` with `ConfigSetting::BannedPathComponent` and `ConfigProblem::OnlyIgnoredCharacters`, message "must not consist only of characters that file name comparison ignores"; `ConfigProblem::Empty` stays for an entry that is empty as written), so an invalid entry is unrepresentable; a `PathComponentName` is folded once at construction (NFD and case folding, ignorable code points dropped, see [[001-security-pipeline/spec]] FR-001) and aliases that fold alike coexist without deduplication; an extension is normalized to lowercase without its leading dot (`.txt` matches `txt`) in core, Python, Node and CLI, and the CLI `--banned-component` takes comma-separated values, `""` disables the list, and a value naming no component or `--allowed-extensions` naming no extension is an error (v0.8.0, #871, #888) | must |
| FR-042 | Fields of `SecurityConfig` and `CreationConfig` SHALL be public and typed (no `Deref`/`DerefMut`), so any assignment keeps the config valid; struct-literal construction outside the crate is a compile error because of `#[non_exhaustive]` | must |
| FR-043 | The plain `extract_archive`, `list_archive`, `verify_archive` and `create_archive` functions SHALL stay and accept `&SecurityConfig`/`&CreationConfig`; every option and progress variant is a request type (`ExtractRequest`, `ListRequest`, `VerifyRequest`, `SinkExtractRequest`, `CreateRequest`) with `with_options` / `with_progress` setters and terminal methods, documented once on the request type (#912); `extract_archive_with_options*`, `extract_archive_with_progress`, `list_archive_with_options`, `list_archive_with_progress`, `verify_archive_with_options`, `verify_archive_with_progress`, `list_reader*`, `verify_reader*`, `extract_to_sink*`, `create_archive_with_progress`, `create_to_writer*`, `create_to_bytes` and `list_archive_for_extraction` SHALL NOT exist; `Archive` and `ArchiveBuilder` were removed (#897) | must |
| FR-044 | `SecurityConfig` SHALL expose `zip_consistency: ZipConsistencyPolicy` (`#[non_exhaustive]`: `Enforce`, the default also for `permissive()`; `Ignore`) deciding whether structurally ambiguous ZIP archives are rejected in `extract`/`list` and reported in `verify` (see [[017-zip-header-consistency/spec]]); the CLI exposes it as `--zip-consistency`, Python and Node as a config option | must |
| FR-045 | `SecurityConfig` SHALL expose `parallel_decode: ParallelDecode` (`Sequential` or `Bounded(NonZeroU64)`) bounding the lookahead memory of parallel 7z LZMA2 decoding, separately from `max_decoder_memory`; the CLI exposes it as `--parallel-decode-memory` | must |
| FR-046 | `SolidLimits::max_ratio` (7z solid blocks) and `max_decoder_memory` (xz and 7z decoder window, the 7z header read, see [[002-format-handlers/spec]] FR-069, zstd window of TAR and ZIP as the largest power of two within it, at most 128 MiB; breach is `QuotaExceeded { DecoderMemory }`, v0.8.0, #849) and `compressed_member_allowance` (base number of gzip members or bzip2 streams of a TAR, plus one per 16 KiB of output; breach is `QuotaExceeded { CompressedMembers }`, v0.8.0, #851) SHALL be Rust-API-only settings, not exposed by the CLI or the Python/Node bindings | must |
| FR-047 | `max_file_count` (`Limit<NonZeroUsize>`) SHALL bound the entries of an archive: every entry counts once, in every format and command (extract, list, verify, the CLI `extract`): files, directories, links, entries skipped by the allowlist or the selection, and duplicates skipped under `ExistingFiles::Skip` (#1038) | must |
| FR-048 | `SinkOptions` (`#[non_exhaustive]`, Copy; fields `existing_files: ExistingFiles`, default `Skip`, builder `with_existing_files`, and `decode_reuse: DecodeReuse`, default `DecodeReuse::Off`, builder `with_decode_reuse`, #890, #946) SHALL be the options of `SinkExtractRequest` and `extract_reader_to_callback`; Python and Node SHALL expose it as a `SinkOptions` class and the in-memory and callback entry points SHALL no longer accept `ExtractionOptions` (#926); `SinkOptions::try_from(&ExtractionOptions)` SHALL carry `existing_files` over, never `decode_reuse`, and fail with `InvalidConfiguration` when `staging` is `Atomic` or `AtomicReplace`; `MemoryLimit::from_config(&SecurityConfig)` SHALL derive a non-zero memory bound from `max_total_size` (v0.8.0, #794, #808; see [[020-reader-sink-and-in-memory-api/spec]]) | must |
| FR-049 | `ArchiveError::InvalidConfiguration` SHALL carry a `ConfigSetting` (`preflight` included; `#[non_exhaustive]`, `as_str()` and `label()`: the `max_*` limits, `decompression_budget`, `allowed_extension`, `banned_path_component`, `output_path`, `source_paths`, `strip_prefix`, `creation_format` (label "creation format"), `atomic_extraction`, `zip_output_writer`, `max_bytes`, `parallel_decode_memory`, `exclude_pattern`, and the enumerated binding arguments `zip_consistency`, `path_model`, `archive_format`, `decode_reuse`, `decode_reuse_limit`, `skip_kind`, `durability`, `stored_targets` (#1098); `archive_path`, `output_directory` and `zip_archive` were removed in #897 and #901) and a `ConfigProblem` (`#[non_exhaustive]`: `Zero`, `Negative`, `NotFinite`, `NotWholeNumber`, `TooLarge { max }`, `NotSet`, `NoneProvided`, `NoParent`, `NotSupported`, `CannotTargetSink`, `RemovesWholeName`, `NotAtStart`, and the entry problems `Empty`, `OnlyIgnoredCharacters`, `BlankOrControl`, `PaddedWithBlank`, `ContainsSeparator`, `InnerDot`, `DotEntry`, `ContainsNul`, `TooLong`, `NotOneOf { allowed: &'static [&'static str] }` (a value outside an enumerated set, used by the bindings; the message lists the accepted values), `NotCreatable { format: ExtractOnlyFormat }` (a format that can be read but not created; renders `7z archive creation is not supported`), `ExcludePatternRefused { pattern, reason: PatternRefusal }` (see [[021-create-staging-and-output-policy/spec]]); `NotPositive`, `NotGreaterThanZero`, `NotPositiveWholeNumber` were removed in #913 and `OpenedForOtherPolicy`, `OpenedUnderSmallerZstdWindow` in #901) instead of a reason string; `FfiKind::InvalidConfiguration` SHALL name the setting, exposed as `setting` in Python and Node and `error.setting` in CLI `--json` (v0.8.0, #870, #894) | must |
| FR-050 | `SecurityConfig::with_compressed_member_allowance` SHALL take a `NonZeroU64`; `ExtractionOptions` SHALL carry `decode_reuse: DecodeReuse` (default `Memory(ReuseLimit::DEFAULT)`, 32 MiB) and `ListRequest::for_extraction(path, DecodeReuse)` SHALL take the extraction config and store it in the `ListedArchive` it returns (see [[020-reader-sink-and-in-memory-api/spec]]); `DecodeReuse` is `Off`, `Memory(ReuseLimit)` or `TempFile(ReuseLimit)` with `ReuseLimit` at most 256 MiB (v0.8.0, #856, #857, #884) | must |
| FR-051 | `SolidArchives` SHALL be `Refuse` or `Allow(SolidLimits)` with `SolidLimits { max_block_memory: NonZeroU64, max_ratio: RatioLimit }`, `SolidLimits::DEFAULT` = 512 MiB / 1000 and `PERMISSIVE` = 1 GiB / 10000; `SecurityConfig::solid_archives` replaces `allow_solid_archives`, `max_solid_block_memory` and `max_solid_compression_ratio`; `Refuse` carries no limits; `SolidArchives::with_max_ratio(RatioLimit)` is owned by core, so the bindings no longer rebuild the limits themselves (#1097); `with_allow_solid_archives(true)` keeps existing `Allow` limits and turns `Refuse` into `Allow(DEFAULT)`; `with_allow_solid_archives(false)` gives `Refuse`; Python and Node `max_solid_block_memory` getters return `None`/`null` and their setters raise `InvalidConfiguration` while `Refuse` (#911) | must |
| FR-052 | The solid 7z block limit SHALL be checked per block, for every block of a solid archive including single-file blocks, against `max_block_memory` as `QuotaExceeded { SolidBlockMemory { scope, current, max } }` with `scope` a `SolidMemoryScope` (`Block`: one block, `Archive`: the archive-wide sum) (`QuotaKind::SolidBlockMemory`, sub-code `SOLID_BLOCK_MEMORY` for both scopes); the archive-wide sum of solid unpack sizes SHALL additionally be capped by `max_block_memory` (scope `Archive`) only while `max_total_size` is `Limit::Unbounded`; the limit bounds decoded volume per block, not resident memory (resident memory is bounded by `parallel_decode`). This is a deliberate, user-approved relaxation: with an explicitly raised `max_total_size` above `max_block_memory`, a multi-block solid archive whose total lies between the two now passes (each block still capped, the total capped by `max_total_size`); with the defaults and with `permissive()` the rule is equal or stricter (#911, #896) | must |
| FR-053 | `SecurityConfig::is_extension_allowed(Option<&str>)` SHALL be the single extension predicate; `is_path_extension_allowed` was removed (#913) | must |
| FR-054 | `ListRequest::for_extraction` SHALL list under `SecurityConfig::for_listing()` (a `pub(crate)` copy of the config with the write-time flags reset) and keep the extraction config inside the `ListedArchive`; `ListedArchive::extract(self, out, &ListedExtractOptions { staging, existing_files }, progress)` SHALL extract under the stored config, so `--allow-symlinks`, `--allow-hardlinks`, `--allow-world-writable` and `--preserve-permissions` hold for listed extraction; the census parameters are identical under `for_listing`, proven by `tests/listed_differential.rs` (504 comparisons), so the kept state always serves the stored config; the `serves`/`covers` checks still run in every build profile, and kept state that fails them is dropped and the archive decoded again ([[020-reader-sink-and-in-memory-api/spec]] FR-102) (#901, #1399) | must |
| FR-055 | Format handle constructors SHALL take the config they enforce (`ZipArchive::new(reader, &SecurityConfig)`, `TarArchive::new`, `SevenZArchive::new`, `open_tar_gz`/`bz2`/`zst`/`xz`), `ArchiveFormat::{extract, list, verify}` SHALL NOT take a config, and `ArchiveFormat` SHALL be sealed (#901, #908) | must |
| FR-056 | The closed enums that bindings parse from strings SHALL implement the sealed trait `ClosedEnum` (`ALL`, `NAMES`, `as_str`, and the provided `parse_for(ConfigSetting, &str)` returning `InvalidConfiguration { setting, NotOneOf { allowed: NAMES } }`), re-exported from the crate root; the Python binding SHALL parse every enumerated argument through `parse_for` except the creation format, which goes through `CreatableFormat::from_str` so that `"SevenZ"` is `NotCreatable` and `NotOneOf` lists only creatable formats; the binding-local `ReuseKind` is replaced by core `DecodeReuseKind` (`off`, `memory`, `temp_file`) with `DecodeReuse::kind()`; `SeekableFormat` (which also implements `Display`), `TarPathKey` and `TarExtensionKind` implement `ClosedEnum` too, with unchanged wire strings (#1430) | must |
| FR-057 | `ExtractOnlyFormat` (one variant, `SevenZ`, with `extension()`) SHALL make `TryFrom<ArchiveType> for CreatableFormat` a total partition of `ArchiveType`: every format is creatable or carries an `ExtractOnlyFormat`, so `NotCreatable` cannot name a creatable format; `CreatableFormat` SHALL implement `FromStr` (`Err = ArchiveError`) | must |
| FR-058 | `ExistingFiles` SHALL govern every on-disk occupant of a landing, including files that existed before the run, not only entries repeated in the archive; `Overwrite` (CLI `--force`) SHALL still refuse kind conflicts; `Refuse` SHALL never reach an overwrite or replace branch: every occupant decision SHALL be an exhaustive `match` over `ExistingFiles` (no `==`, no `_` arm) at the eight sites (`open_output_slot`, `create_symlink`, the 7z `validate_file` and pre-pass, the hardlink arm of `target.rs`, and the three sink matches). `Refuse` refuses only an occupant the run did not create (a pre-existing one) or a directory the run made; an in-archive file or symlink repeat is skipped as a duplicate, as under `Skip` (a run record keyed by `(dev, ino)`, by normalized landing path where no identity exists, capped at 4 Mi entries, past which every occupant fails closed; a case-folding mismatch fails closed); the 7z pre-pass keeps refusing every occupant because it runs before any write; sinks hold only this run's entries, so `Refuse` there equals `Skip`; inside core's own staging directory (`Atomic`, `AtomicReplace`) `Skip` is run as `Refuse`; the run record is kept for files under `Refuse` and `Overwrite` and never under `Skip` (directories always), so a hardlink refused under `Overwrite` at a path an earlier entry of the run wrote is a `DestinationOccupied` with `by` `Archive`, and one at a pre-existing file is `Existing`; under an in-place `Skip` the host records no file, so a directory or symlink entry over a file or symlink made by the same run reports `by` `Existing` in the host (on every platform), while a staged run runs `Skip` as `Refuse`, records the file and reports `Archive`, as do the in-memory sink and the `list` model, which hold only the run's own entries, report `Archive` (#1183); under `Overwrite` a hardlink never replaces an occupant: a file occupant gives `DestinationOccupied`, a directory or symlink occupant gives the typed refusal a file or symlink entry gets there (`DestinationOccupied` or `ReplacesSymlink`, #1154, #1176); the run record costs about 5 percent on small-file extraction (#996) | must |
| FR-059 | `ArchiveError::DestinationOccupied { destination, conflicts, by }` (`conflicts` is an `OccupiedPaths`, a non-empty list (`OccupiedPaths::one`, `from_vec` returning `None` only for an empty vector, `iter`, `len` as `NonZeroUsize`, order kept), so a refusal without a conflict cannot be built (#1198): each `OccupiedPath { path, occupant }` (public, `#[non_exhaustive]`, `OccupiedPath::new`) holds an archive-relative entry name and the kind of occupant observed there, `occupant: Option<PathOccupant>` with `PathOccupant {File, Directory, Symlink}` (closed, `#[non_exhaustive]`, `as_str`, `NAMES`, `ALL`), `None` when the occupant vanished before the refusal probed it; `OccupiedPath` also holds `role: ConflictRole` (public, `#[non_exhaustive]`, `Landing` or `Parent`): `Parent` when `path` is a strict ancestor of the refused entry's landing and a non-directory there blocked it, set at the two sites that refuse a file where a directory is needed (`ParentBlocker::error` in verify and the sinks, `dir_walker::file_parent` in the host write phase), `Landing` for every other constructor (`OccupiedPath::new`, `at`); equality includes `role`, and `FfiOccupiedPath` and the JSON `conflicts` carry no role (#1456); the pre-check mixes kinds across its conflicts; `by` is `OccupiedBy {Existing, Archive}`, public and `#[non_exhaustive]`: `Archive` when the run itself created the occupied path, so the conflict lies between two entries of the archive and no flag can resolve it, `Existing` for an entry that was there before the run or whose maker is unknown; error code `OutputExists`) SHALL report a refused occupant; `destination` is `Option<PathBuf>`: a host path, redacted in binding release builds like an `Io` path, naming the caller's destination also in staged (`Atomic`, `AtomicReplace`) runs, never a staging path (#1184), and `None` where there is no host destination (the in-memory sink and the `list` model), in which case the message and the FFI description omit it (#1159); the write phase, the in-memory sink and the `Replaceable` pre-check produce the same refusal for the same occupant, including a file or directory entry that meets the other kind (a directory entry over a file, and a file over a directory, are `DestinationOccupied` under every `ExistingFiles` policy, not an `Io` error); the message reads `[destination D: ]refusing to replace the existing <noun> at <entry>` for one conflict and `destination [D ]already holds N of the paths to extract, first: <noun> at <entry>` for several (the destination word stays when there is no host destination), `<noun>` being `file`, `directory`, `symlink` or `entry` when the kind is unknown, and a release build names the entry; the FFI detail is `FfiDetail::Occupied { conflicts: Box<[FfiOccupiedPath]>, by }` with `FfiOccupiedPath { path, occupant }`, and the symlink refusals carry who made the symlink (`FfiDetail::ExistingSymlink { by }`): `Violation::ReplacesSymlink { rel, by }`, `Violation::SymlinkParent { entry, parent, by }` and `Violation::SymlinkComponent { walked, by }`; `by` is decided when the refusal is built, by the one crate-private `OccupiedSite::refuse(rel, occupant, by)` (there is no `ArchiveError::occupied_by` setter after the fact), and is present on every `DestinationOccupied` and on every `EXISTING_SYMLINK`: `Archive` only when a run record proves the run made the occupant (the record notes every created file and symlink in every `ExistingFiles` mode, `Skip` included; under `Skip` it is bounded to 16 Ki landings, so `Archive` is exact for the first 16 Ki landings and `Existing` afterwards, [[001-security-pipeline/spec]] FR-056, #1216), `Existing` for a pre-existing occupant or an unknown maker; `ArchiveError::occupancy() -> Option<OccupancyDetail>` (`Occupied { conflicts, by }` for `DestinationOccupied`, `ExistingSymlink { by }` for the three symlink violations, looking through `PartialExtraction` once, `None` otherwise) is the one accessor the FFI detail and the CLI read; the creation-output `OutputExists` has no maker and carries no `by` (#1181, #1183, #1184, #1198, #1203, #1216); `ConflictRole` is a closed enum with the stable ids `landing` and `parent`, carried by `FfiOccupiedPath` to Python, Node and the CLI `--json` output (#1463) | must |
| FR-059a | `ArchiveError::DestinationNotAccessible { path, step: DestinationStep, error: io::Error }` SHALL be returned when the destination cannot be probed for the volume comparison of `list` (`VolumeIdentity::of_destination`; `VolumeIdentity::of_optional(Option<&Path>)` probes only when a destination is given) and when `extract` cannot resolve, create, pin or write its destination (`DestDir::new` and `new_or_create`, and the atomic, replace and staging paths: missing, canonicalization or creation failure, a path below a regular file, a destination or parent that is not writable, not searchable or not listable for the empty check) (#1163); every staging mode answers the same bad destination alike (#1206): a destination below a regular file is `NotADirectory` (errno 20) at step `Create` also under `Atomic` and `AtomicReplace` (the `AlreadyExists` that `create_dir_all` reports for a file parent is replaced by the real `ENOTDIR`), a destination whose leaf is too long for the host is typed with the step plain mode reports for the same leaf (the absent leaf is probed through the pinned parent; `AtomicReplace` treats a non-directory parent or a too-long name as nothing to replace and falls to the same code) and never names the archive, and `DestDir::new` checks `access(W_OK | X_OK)`, so a destination without search permission is step `WriteAccess` with errno 13 and `PermissionDenied`, naming the destination; `errno` and `filename` reach Python in all three; the errno of the first case on Windows is the platform's own `NotADirectory` and is otherwise undefined; an internal staging directory that fails the check is also a `DestinationNotAccessible` with step `Stage`, carrying the caller's destination (not the staging path) as `path`; `create` into an uncreatable output is unchanged (`Io`, naming the output path); its FFI kind is `Io(error.kind())` and its FFI path the redacted destination path, so the exit code and `io_kind` match an `Io` error and a binding release build still names the file (#1161) | must |
| FR-060 | `DestinationStep` (public `closed_enum!`, `#[non_exhaustive]`: `Resolve`, `Create`, `Open`, `List`, `WriteAccess`, `Stage`; `ALL`, `NAMES` and `as_str` give the tokens `resolve`, `create`, `open`, `list`, `write_access`, `stage`, and `Display` is the token, which was the phrase before #1197) names the step that failed; the message reads `destination is not accessible: {path}: {phrase}: {cause}` with `phrase()` the readable wording (for example `creating the directory`, public because the CLI renders it); `FfiDetail::Destination { step }` carries it, and `DestinationStep::NAMES` equals the Node `step` union, the Python `step` values and the CLI `error.step` values, each under a drift test, the field being present only on this error (#1197); only core builds the error, through one `pub(crate)` constructor taking the caller's destination path, a step and the `io::Error`, and a write-access failure keeps the real OS error (`last_os_error`, so a read-only mount is `ReadOnlyFilesystem`, not a synthetic `PermissionDenied`); `FfiErrorMessage.raw_os_error` carries the errno of this error and `OutputReservationLeft` (#1175, #1176, #1177). `ListedArchive::check_destination(&self, &Path, DestinationCheck) -> Result<()>` SHALL check the destination before anything is written (implemented in `listed/destination.rs` over `DirWalker::open_parent` and `vet_dir`): `Vacant` requires every file or link landing to be empty (a symlink there is an occupant like any other: `DestinationOccupied` with `occupant` `symlink`, not a symlink-specific refusal, #1204) and every directory landing to be a directory; `Replaceable` refuses up front every pre-existing occupant the in-place overwrite write phase refuses (a file at a directory landing, a directory at any non-directory landing, any file or directory at a hardlink landing, and, as the typed symlink refusal `ReplacesSymlink`, a symlink at a file or hardlink landing or at a symlink landing unless the archive's link target is `Recorded` and equal to the on-disk target), while a file at a file or symlink landing is replaced and a symlink with the same recorded target is skipped; a symlink landing over an existing symlink whose archive target is unread or not recorded (7z, `LinkTarget::Unread`) is `ReplacesSymlink`, as the write phase refuses it, so the pre-check never reports free what the write phase refuses (#1157, #1168); both return `DestinationOccupied` or the typed symlink refusal resolved through `canonical_within`; each `DestinationOccupied` conflict carries its own occupant kind (a `Vacant` check can mix files, directories and symlinks in path order) and the refusal reports `by` `Existing`, since the pre-check sees only what was there before the run; a directory landing over a symlink to a file, or to anything not a directory inside the destination, is `ReplacesSymlink` on every platform; an implied parent landing that holds a symlink is refused naming the entry that follows it (`refusing to create d/e/f under the existing symlink at d`), as the write phase does, which reads each implied parent together with the next entry landing (#1181, #1183, #1186, #1203); `Replaceable` SHALL answer for the run `ListOptions::existing_files` declares (`None` and `Overwrite` or `Refuse` as an overwrite run, a declared `Skip` as a skip run where the outcome depends on an earlier entry), without a new `DestinationCheck` variant or public item, and the check SHALL replay the write phase without writing where an earlier entry may change the outcome, as [[005-cli/spec]] FR-127 and FR-130 define, including the refusal of a hardlink whose target the run does not write and names compared as the destination volume does; `Ok` means an in-place run under the declared policy is not refused for a landing, parent, occupant or link target after it has written something, apart from the known limits of [[005-cli/spec]] FR-127, a path the check cannot decide, permissions, space, names the volume rejects, damaged content and a destination that does not exist (an absent destination is not simulated: only the hardlink targets of an archive without symlinks are judged); `Err` means nothing was written and is meant to be the refusal extraction raises first, although `DestinationOccupied` names every occupied landing and a run that would refuse more than one entry can be answered with another of them (#1667); a declared policy other than the one extracted with is undefined; the performance target for the check of a symlink archive into an empty destination is met (#1655) | must |
| FR-060a | THE destination pre-check of `ListedArchive::check_destination` SHALL keep a one-slot `ParentCache` of the last opened landing parent: it is reused only when the parent path is identical and the entry naming that directory is still the same inode (one `statat` through the holder handle); it SHALL NOT be kept for a parent reached through a symlink in any ancestor, a missing parent, a non-directory, or on a volume with unknown file identity (FAT), and such a parent walks afresh for every landing; the write phase SHALL NOT use it, so the `DirWalker` guarantees (GHSA-9r5q) are unchanged; the cost per landing does not grow with path depth for consecutive landings that share a parent; within one `check_destination` call the cache SHALL stop being consulted after four consecutive counted misses (a landing that hits neither the kept nor the unkept slot), a miss whose parent lies below the previous parent (a sorted archive entering a new directory chain) is not counted, a hit resets the run, and the verdicts are identical with and without the cache; measured status of #1173 (not a closed requirement, the issue stays open): the 25% gate on `sorted_depth_8/replaceable_populated` was missed, the quiet-run result is -9.8% (noisy runs -16% to -22%), and a profile of that group puts `fstatat` at about 42% of main-thread samples, two per landing (the identity re-stat of the cached parent and the leaf probe) (#1169, #1173) | must |
| FR-060b | `ExtractionOptions` and `ListedExtractOptions` SHALL carry `preflight: DestinationPreflight` (`#[non_exhaustive]` closed enum, `Off` = `off`, default; `Check` = `check`; setter `with_preflight`). WHEN it is `Check` and staging is `InPlace`, `ExtractRequest::extract` and `ListedArchive::extract` SHALL first list the archive and run the destination check under `existing_files` (`Refuse` as `Vacant`, `Skip` and `Overwrite` as `Replaceable`): a foreseen refusal is the plain typed error, never `PartialExtraction`, and leaves the destination unchanged; a passing run gives the result it gives without the option. The check is advisory and does not cover an absent destination, a concurrent process, a lookup limit, an undecidable path, a decode error, a full disk or a `max_total_size` quota spent by hardlink copies. The list pass SHALL report no progress events and SHALL honour cancellation. `Atomic`, `AtomicReplace`, `extract_reserved` and sinks ignore the option without a list pass. `ListedArchive::extract` judges what the listing recorded, so a 7z listed with `StoredTargets::Skip` has no link targets to check (#1654) | must |
| FR-061 | `PermissionPolicy {Normalize, Preserve}` SHALL replace the `preserve_permissions` bool field of `SecurityConfig` and `CreationConfig` (the bool builder `with_preserve_permissions` stays); `SecurityConfig::permissions` (CLI `extract --preserve-permissions`) governs extraction of regular files: `Normalize` gives the sanitized archive mode minus the umask, `Preserve` the sanitized archive mode exactly, and `Preserve` still strips setuid, setgid and sticky bits, and world-writable bits unless allowed; directory modes are not restored under either policy; full rule: [[001-security-pipeline/spec]] FR-060 (#1308) | must |
| FR-062 | `ExtensionFilter {Any, Only(Extensions)}` SHALL replace the empty-list sentinel of `allowed_extensions`; `Extensions` is a non-empty newtype and an empty list is refused as `InvalidConfiguration { AllowedExtension, Empty }`; builder `SecurityConfig::with_allowed_extensions(ExtensionFilter)` | must |
| FR-063 | `ConfigProblem` SHALL gain `NotADirectory`, `IsSymlink`, `EntryNameCollision { name, first, second }` and `ReplacesProtectedPath { path: ProtectedPath }` (`ProtectedPath {FilesystemRoot, ArchiveAncestor, WorkingDirectory}`); `ConfigSetting` SHALL gain `ExistingFiles`, `Staging`, `EntrySelection`, `EntryInclude`, `EntryExclude`, `StripComponents`; `OutputPath` covers the archive to create and the extraction destination | must |
| FR-064 | `ArchiveError::InvalidCompressionLevel { level: RequestedLevel }` SHALL carry `RequestedLevel {Integer(i64), OutOfRange, Fractional(f64), NonFinite}`, built by `CompressionLevel::from_i128` and `from_f64`; an integer outside `i64` is `OutOfRange` (the width is `i64`, not `i128`, to keep `ArchiveError` under the `result_large_err` limit on windows-gnu) | must |
| FR-065 | `BoundaryPath` SHALL hold a `PathBuf` (`parse(String)`, `parse_os(OsString)`, `as_path`, `into_path_buf`; `as_str` and `into_string` are removed) and `utf8_entry_path(&Path) -> Result<&str, Malformation>` SHALL be the single UTF-8 check for entry paths | must |
| FR-066 | `ErrorCode::Cancelled` (`"CANCELLED"`), `FfiKind::Cancelled`, `ArchiveError::OutputReservationLeft { path, error }`, `ArchiveError::ReplaceFailed(ReplaceFailure)` and `Violation::DestinationChanged` SHALL exist; host paths in `OutputReservationLeft` and `ReplaceFailed` SHALL be redacted in binding release builds ([[004-progress-tracking/spec]], [[015-atomic-force-destination-swap-hardening/spec]], [[021-create-staging-and-output-policy/spec]]) | must |
| FR-067 | The docs of `max_decoder_memory` SHALL state that for a 7z archive the limit also applies when the archive is opened (the raw header size, the decoded size of an encoded header and that header coder's declared dictionary or model), that a plain or encoded header larger than 256 bytes per `max_file_count` entry plus 64 KiB is refused too (directories count toward the size; an unbounded file count leaves `max_decoder_memory` as the only header cap), so the buffer that holds it is held in proportion to the permitted file count; that a header declaring more entries than `max_file_count` plus a small allowance is refused before its entry table is built as `QuotaExceeded { HeaderEntryCount }` (plain header, and encoded header with one copy, LZMA or LZMA2 coder), and a header whose count cannot be read (another coder, several coders, an unfollowable layout) as `InvalidArchive`; the decoded-header buffer is not separately bounded; the dictionary is held to `max_decoder_memory` alone whenever the header's declared size can be read, otherwise to the stricter cap, that a refusal is `QuotaExceeded { HeaderSize }` when the cap derived from `max_file_count` trips and `QuotaExceeded { DecoderMemory }` when `max_decoder_memory` or the library's own dictionary check trips, from `list`, `verify` and `extract`, that blocks are charged `min(dictionary, 2 * unpack size)` instead, and that a limit below roughly 26 KiB refuses every archive with an encoded header (7-Zip sizes the header dictionary to the header and the LZMA model adds about 22 KiB; measured, [[002-format-handlers/spec]] FR-069); the docs of `DecodeReuse::TempFile` SHALL state that a spool on Linux tmpfs or ramfs, FreeBSD tmpfs or `md` disks and macOS tmpfs mounts is charged as memory, that a macOS `hdiutil ram://` disk, a nullfs or unionfs over a tmpfs and ZFS on an `md` disk are not detected, that the Linux detection was not run on a Linux host by hand, and that Linux timings are not measured ([[002-format-handlers/spec]] FR-061; `skills/exarch-cli/SKILL.md` carries the same statements) | must |
| FR-068 | `SecurityConfig::selection: EntrySelection` (default: every entry, paths kept) SHALL be read by `extract`, `list`, `verify` and every sink; `with_selection` replaces it and `with_path_rewrite(PathRewrite)` replaces its rewrite; an entry is validated under its archive path, then selected, then stripped, and the stripped path is validated again, so a selection never admits a name plain extraction refuses ([[022-extract-entry-selection/spec]], [[023-entry-selection-glob-patterns/spec]]) | must |
| FR-071 | `DecodeReuse::from_parts(kind: DecodeReuseKind, limit: Option<ReuseLimit>) -> Result<DecodeReuse>` SHALL own the decode-reuse validation for every front end: a limit given with `Off` is refused as `InvalidConfiguration { DecodeReuseLimit, NotSupported }` and a missing limit falls back to `ReuseLimit::DEFAULT`; Python and Node only map their types into it (#1053) | must |
| FR-072 | The invalid-level message SHALL be owned by core: `invalid compression level: must be 1-9, got {level}` (`{level}` is the integer or fractional value as given, for example `10` or `1.5`, `a non-finite number` for NaN or an infinity, and `an out-of-range integer` for an integer beyond `i64`), used verbatim by the CLI, the Python and Node errors (the FFI arm is the error's `to_string()`); `CompressionLevel: TryFrom<RequestedLevel>` SHALL turn what a caller asked for into a level or `InvalidCompressionLevel`, and the CLI and Python route through it instead of re-validating (#1134) | must |
| FR-073 | `SecurityConfig` SHALL expose `repeated_paths: RepeatedPaths` (`KeepFirst` default, `Refuse`; `#[non_exhaustive]`, builder `with_repeated_paths`) read by extract, list, verify and the sinks, as specified in [[030-duplicate-entry-repeated-paths/spec]] (#1201) | must |
| FR-074 | `SecurityConfig` SHALL expose `max_kdf_work` (`NonZeroU64`, default 2^27; a Rust, Python and Node setting, with no CLI flag), and the extract, list, verify and sink requests SHALL take an optional `Password` per request, never stored in the `Clone` and `Debug` `SecurityConfig`, as specified in [[024-encrypted-archive-support/spec]] FR-001 and FR-032 (#1023); the `Password` type sits behind the core `encryption` feature | must |
| FR-075 | `CreationConfig` SHALL expose `parallelism: Parallelism` (`Sequential` default, `Threads(NonZeroUsize)`; `#[non_exhaustive]`, builder `with_parallelism`) as specified in [[027-zip-parallel-compression/spec]] (#1027) | must |
| FR-076 | WHEN an extraction, staged (`Atomic` or `AtomicReplace`) or `InPlace`, fails with `PermissionDenied` and the process umask leaves the directories the run creates without the owner's read, write or search access (the mode of a throwaway directory made inside the staging directory, probed after the failure in the staging directory or, for `InPlace`, in the destination, and removed there, lacks any of `0700`), THE SYSTEM SHALL return the error `the process umask removed owner permissions from the directories it creates (they get mode NNNN); set a umask that keeps owner read, write, and execute access (for example `umask 077` or `umask 022`) and retry` instead of the bare `Permission denied`; WHEN the error is a `PartialExtraction`, the same replacement applies to its cause and the report and the writes are kept; any other error, a `PermissionDenied` under a umask that keeps owner access, and a failed probe are returned unchanged; the directories an archive creates are not given owner access during the run, so an archive with a subdirectory under such a umask fails with this error while a flat archive extracts (the staging directory itself is restored to `0700`, FR-111 of [[015-atomic-force-destination-swap-hardening/spec]]); an `InPlace` run keeps the output it had written and reports it as any other in-place failure (`writes: kept`), and `Atomic` leaves none; Unix only (#1339, #1559) | must |
| FR-077 | THE SYSTEM SHALL expose `SecurityConfig::tar_sparse: TarSparsePolicy` and the builder `with_tar_sparse(TarSparsePolicy)` ([[002-format-handlers/spec]] FR-081); the default and `SecurityConfig::permissive()` are `TarSparsePolicy::Refuse`, and the value is immutable after construction like the rest of `SecurityConfig`; the extract, list, verify and sink requests honour it, so a `verify` or `list` of an archive and its extraction judge a sparse entry the same way; new public items: `TarSparsePolicy` (`#[non_exhaustive]`), `ConfigSetting::TarSparse`, `TarAmbiguity::SparseMap { defect }`, `SparseMapDefect`, and `TarHeaderField::{SparseOffset, SparseLength, RealSize}` (#1349) | must |
| FR-078 | WHEN `DestDir::new_or_create` or the parent creation of an atomic destination creates directories on the way to the destination, THE SYSTEM SHALL give each directory this run created that lacks owner write or search `u+wx` (no other bit changes), through a handle whose identity matches the directory just made and only when the caller owns it; a directory that already existed, or that another process created first, keeps its mode; WHEN creation, the mode change or validation of the destination fails, the directories this run created SHALL be removed, deepest first, only while empty and of the same identity, and the error names the umask when the umask caused it (step `create`); a destination published from staging into a missing path (`Atomic`, or a TAR into a missing destination) gets the mode the umask gives a new directory plus owner write and search (under `umask 0177`: `0700`, #1602); the mode rules are Unix only (#1559) | must |
| FR-079 | WHEN `DestDir::new_or_create` is given an existing non-directory, THE SYSTEM SHALL return `InvalidConfiguration { OutputPath, NotADirectory }`; a file as an ancestor stays `DestinationNotAccessible` with step `create` (#1563) | must |
| FR-080 | WHEN `allow_absolute_paths` is on, THE SYSTEM SHALL drop the root or drive prefix of an absolute hardlink target with or without an entry selection, so the link is resolved inside the destination; where it is off the path policy refuses the target ([[022-extract-entry-selection/spec]] FR-031, #1550) | must |
| FR-081 | WHEN the output name of `create` is a ZIP-family alias and no format is explicit, THE SYSTEM SHALL return `InvalidConfiguration` with the closed `ConfigProblem::RequiresExtraStructure { extension }` (setting `creation_format`) ([[002-format-handlers/spec]] FR-025, #1551) | must |
| FR-082 | WHEN an in-place extraction fails, THE SYSTEM SHALL remove the directories it created to reach the destination, the destination included, deepest first and only while empty, after the umask explanation is added to the error; a directory that existed before, or that holds what the run wrote, stays; a directory is removed only while its identity (device and inode, or the Windows file id) still matches and it is not a link; a volume without file ids removes by name; parallel runs into one missing destination can remove an empty directory another run is about to use; under `--sandbox` on Linux the CLI creates a ZIP or 7z destination itself and removes it again on failure when its parent already existed ([[025-cli-landlock-sandbox/spec]] FR-007); known gap: with missing parents such a run can leave empty directories (#1536, #1617, #1621) | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Safety | Configuration is immutable after construction — no interior mutability |
| NFR-002 | Reliability | Atomic extraction (`Staging::Atomic`) ensures all-or-nothing semantics on same filesystem |
| NFR-003 | Usability | Fluent builder chains are ergonomic: each `with_*` method returns `Self` |
| NFR-004 | Compatibility | `#[non_exhaustive]` on `SecurityConfig` prevents downstream struct literal construction |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `SecurityConfig` | Security policy for extraction and inspection operations; `#[non_exhaustive]` struct with public typed fields (#898) | `max_file_size`, `max_total_size`, `max_compression_ratio`, `max_file_count: Limit<NonZeroUsize>`, `max_path_depth`, `allowed: AllowedFeatures`, `permissions: PermissionPolicy`, `banned_path_components`, `allowed_extensions: ExtensionFilter`, `selection: EntrySelection`, `solid_archives: SolidArchives`, `max_tar_metadata_bytes`, `max_decoder_memory`, `compressed_member_allowance`, `parallel_decode`, `zip_consistency` |
| `AllowedFeatures` | Feature policy for deny-by-default | `symlinks`, `hardlinks`, `absolute_paths`, `world_writable`, `windows_reserved_names`, each `Admit` |
| `Admit` | Closed enum replacing a `bool` for an admitted feature | `Refuse`, `Allow`; `is_allowed()`, `from_allowed(bool)`, `ALL` |
| `SolidArchives` / `SolidLimits` | 7z solid-block policy; `Refuse` carries no limits | `Refuse`, `Allow(SolidLimits)`; `SolidLimits { max_block_memory, max_ratio }`, `DEFAULT`, `PERMISSIVE`; `with_allowed`, `with_limits`, `with_max_block_memory`, `with_max_ratio` |
| `ParallelDecode` | `#[non_exhaustive]` enum: how much lookahead memory a 7z block may use to decode LZMA2 runs on worker threads | `Sequential`, `Bounded(NonZeroU64)`; `lookahead()`; `DEFAULT_BYTES` = 128 MiB |
| `ZipConsistencyPolicy` | `#[non_exhaustive]` enum: handling of ZIP archives that different readers interpret differently | `Enforce` (default), `Ignore`; `as_str()` |
| `VerificationOptions` / `IntegrityCheck` / `DecompressionBudget` | Options of `VerifyRequest::with_options`; `IntegrityCheck::budget()` is exhaustive; the budget lives inside `IntegrityCheck::DecodeToEof`, so a budget without the check is unrepresentable | `integrity: IntegrityCheck` (`Skip` default, `DecodeToEof(DecompressionBudget)`); budget default 500 MiB, non-zero |
| `ListOptions` / `StoredTargets` | Options of `ListRequest::with_options`; whether 7z link targets kept in compressed entry data are read | `stored_targets: StoredTargets` (`Skip` default, `Read`) |
| `CreationConfig` | Configuration for archive creation; `#[non_exhaustive]` struct with public typed fields (#898) | `follow_symlinks`, `include_hidden`, `max_file_size: Limit<NonZeroU64>`, `exclude_patterns: Vec<EntryPattern>`, `strip_prefix`, `compression_level` (1–9), `preserve_permissions` |
| `ExtractionOptions` | Operational options for extraction (non-security) | `staging: Staging`, `existing_files: ExistingFiles`, `decode_reuse`, `preflight` |
| `SinkOptions` | Options of sink extraction (v0.8.0) | `existing_files: ExistingFiles` (default `Skip`), `decode_reuse`; `TryFrom<&ExtractionOptions>` rejects `Atomic` and `AtomicReplace` |
| `CreatableFormat` | `#[non_exhaustive]` archive formats that can be created (v0.8.0) | `Tar`, `TarGz`, `TarBz2`, `TarXz`, `TarZst`, `Zip`; converts into `ArchiveType`, the reverse fails for 7z |
| `ExtractRequest` / `ListRequest` / `VerifyRequest` / `SinkExtractRequest` / `CreateRequest` | Request values (#912): `config: &'a _`, options by value, optional `&mut dyn ProgressCallback` | `new`, `with_options`, `with_progress`; terminals `extract`, `list`, `list_reader`, `for_extraction`, `verify`, `verify_reader`, `SinkExtractRequest::extract`, `CreateRequest::{create, write, to_bytes}` |
| `ListedExtractOptions` | Options of `ListedArchive::extract` | `staging`, `existing_files`, `preflight` |
| `DestinationPreflight` | Whether an in-place run checks its destination before writing (FR-060b) | `Off` (default), `Check` |
| `ExistingFiles` | What extraction does with an occupant of a landing (`#[non_exhaustive]`) | `Skip`, `Overwrite`, `Refuse` |
| `Staging` | How extraction commits (`#[non_exhaustive]`) | `InPlace`, `Atomic`, `AtomicReplace` |
| `DestinationCheck` | What `ListedArchive::check_destination` requires of the destination | `Vacant`, `Replaceable` |
| `OutputFile` / `OutputPolicy` / `OutputFormat` | Archive output of `CreateRequest::create` | see [[021-create-staging-and-output-policy/spec]] |

### SecurityConfig Defaults

| Field | Default |
|-------|---------|
| `max_file_size` | 50 MB (52,428,800 bytes) |
| `max_total_size` | 500 MB (524,288,000 bytes) |
| `max_compression_ratio` | 100.0 |
| `max_file_count` | 10,000 |
| `max_path_depth` | 32 |
| `allowed.symlinks` | false |
| `allowed.hardlinks` | false |
| `allowed.absolute_paths` | false |
| `allowed.world_writable` | false |
| `allowed.windows_reserved_names` | false (also for `permissive()`) |
| `permissions` | `PermissionPolicy::Normalize` (`with_preserve_permissions(true)` selects `Preserve`); governs the mode of extracted regular files (FR-061) |
| `tar_sparse` | `TarSparsePolicy::Refuse` (also for `permissive()`; `Expand` extracts old GNU sparse entries, FR-077) |
| `allowed_extensions` | `ExtensionFilter::Any` |
| `selection` | every entry selected, paths kept (see [[022-extract-entry-selection/spec]]) |
| `banned_path_components` | `.git`, `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.env` |
| `solid_archives` | `Refuse`; under `Allow`, `SolidLimits::DEFAULT` = 512 MB block memory and ratio 1000.0 (`permissive()`: `Allow(PERMISSIVE)` = 1 GiB and 10,000.0) |
| `max_tar_metadata_bytes` | 4 MiB (16 MiB for `permissive()`) |
| `max_decoder_memory` | 256 MiB (1 GiB for `permissive()`) |
| `compressed_member_allowance` | 10,000 (100,000 for `permissive()`) |
| `zip_consistency` | `Enforce` (also for `permissive()`) |
| `parallel_decode` | `Bounded` 128 MiB (1 GiB for `permissive()`); `#[non_exhaustive] enum ParallelDecode { Sequential, Bounded(NonZeroU64) }`, no zero sentinel. Applies to one extraction: concurrent calls multiply threads (up to 16) and lookahead memory. A valid archive decodes to the same bytes in both modes; a corrupt one fails the same file, and only the failing file's leading bytes can differ |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| A zero `max_file_size`, `max_total_size`, `max_path_depth`, `max_file_count`, solid block memory, `max_tar_metadata_bytes`, `max_decoder_memory`, or `compressed_member_allowance` | Unrepresentable (`NonZero*`); the boundary conversion returns `InvalidConfiguration { Zero }` |
| A ratio of 0.0, negative, NaN or infinite | `RatioLimit::parse` returns `InvalidConfiguration` (`Zero`, `Negative` or `NotFinite`); fractional ratios such as 1.5 are accepted |
| A number above 2^53-1 from Node, or an integer beyond `i128` from Python | `InvalidConfiguration { TooLarge { max } }` (never `OverflowError`); a Python `bool` is a `TypeError` |
| An unknown creation format from a binding | `InvalidConfiguration { CreationFormat, NotOneOf { allowed } }`: `creation format is not one of the allowed values: Tar, TarGz, TarBz2, TarXz, TarZst, Zip` |
| `SevenZ` as a creation format | `InvalidConfiguration { CreationFormat, NotCreatable { SevenZ } }`: `7z archive creation is not supported` |
| A solid-limit setter while solid archives are refused | `InvalidConfiguration { MaxSolidBlockMemory, NotSupported }` |
| `DecompressionBudget::try_from_bytes(0)` | `InvalidConfiguration`; `ParallelDecode::Bounded` takes a `NonZeroU64`, so a zero lookahead is unrepresentable |
| `SecurityConfig` with an empty (or ignorable-only), null-byte-containing, or >255-byte `allowed_extensions`/`banned_path_components` entry | `Extension::try_from` / `PathComponentName::try_from` return `InvalidConfiguration` (v0.6.0, #449; moved into the entry types in v0.8.0) |
| `compression_level` outside 1–9 (0 or > 9) | `CompressionLevel::try_from` returns `Err(ArchiveError::InvalidCompressionLevel)`; `CreationConfig::with_compression_level` takes the already-validated `CompressionLevel` |
| A hand-built `CreationConfig` with a compression level of 200 reaches `flate2`/`liblzma` directly | Unrepresentable: the field is a `CompressionLevel`, constructible only by `CompressionLevel::try_from` (the v0.6.0 typestate that once guarded this was replaced by the type of the field in #898) |
| `Staging::Atomic` and output on a different filesystem than temp dir | `fs::rename` may fail; caller receives `ArchiveError::Io` |
| An occupant at a landing under `ExistingFiles::Skip` | The entry is skipped and counted as a duplicate |
| An occupant at a landing under `Overwrite` | Replaced where the kinds allow, including a symlink over a file (pre-existing or an earlier entry). Refused: a file over a directory or symlink, a symlink over a directory or over a symlink with another target, a hardlink over anything. A symlink repeating the existing link's target succeeds ([[019-verify-and-list-model/spec]] FR-044, #1441) |
| An occupant at a landing under `Refuse` | `ArchiveError::DestinationOccupied`, wrapped in `Partial` when entries were already written; an occupant this run created that is a file or symlink under an arriving file or link (an in-archive duplicate) is skipped as a duplicate, as under `Skip`, while one the run created as a directory is refused with `by: Archive` |
| Atomic extraction fails mid-archive | Temp dir deleted; `ArchiveError` returned; no files in output dir |
| `umask 0177`, `0377`, `0677` or `0127` (owner search bit withheld), archive with a subdirectory, `--atomic` | Umask error (FR-076); no `.exarch-*` directory remains; destination absent |
| `umask 0277` or `0227`, same archive | Same umask error; staging discarded |
| `umask 0477`, same archive | Extraction succeeds (directories keep owner write and search, only read is withheld); staging is gone |
| Flat archive under any of the above umasks | Extraction succeeds |
| Staged tree holds a directory owned by another user that cannot be opened | Not restored; removal leaves it and reports the leftover as before |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | `SecurityConfig::default()` covers all deny-by-default policies | Verified by unit test |
| SC-002 | Boundary conversions reject all invalid inputs | Property-based tests with zero/negative/NaN/fractional/oversized inputs |
| SC-003 | Atomic extraction leaves no partial output | Integration test: inject failure mid-archive |
| SC-004 | Fluent builder produces correct configuration | Unit tests for each `with_*` method |

## 8. Agent Boundaries

### Always (without asking)
- Convert runtime values through the `limit.rs` boundary functions before storing them in a config
- Use `Default` implementations as the canonical starting point for config construction
- Document the default value for every field in `///` doc comments

### Ask First
- Changing any `SecurityConfig` default value (security policy change)
- Adding a new field to `SecurityConfig` (must also update `#[non_exhaustive]` considerations)
- Enabling any `AllowedFeatures` flag by default

### Never
- Add mutable state to any config type after construction
- Store a runtime number in a config field without the typed boundary conversion
- Reintroduce a validation typestate or a `validate()` call
- Raise or remove quota defaults without a security review

## 9. Open Questions

- [NEEDS CLARIFICATION: Should `ExtractionOptions` include a `max_concurrency` field for future parallel extraction?]

> [!note] Resolved in v0.4.1 and v0.5.0
> `CreationConfig::with_compression_level` (and `ArchiveCreator::compression_level`) take a
> `CompressionLevel` newtype; passing a level of 0 or > 9 to `CompressionLevel::try_from` returns
> `ArchiveError::InvalidCompressionLevel`; the panic at the former call site is eliminated (#257, #308).
> (Between v0.4.1 and v0.8.0 the setters returned `Result<Self, ArchiveError>`.)

## 10. See Also

- [[constitution]] — immutable config and fluent builder principles
- [[MOC-specs]] — all specifications
- [[001-security-pipeline/spec]] — consumes `SecurityConfig` and `AllowedFeatures`
- [[002-format-handlers/spec]] — consumes `CreationConfig` and `ExtractionOptions`
- [[014-config-typestate-validation/spec]] — obsolete: the removed `Unvalidated`/`Validated` typestate
- [[021-create-staging-and-output-policy/spec]] — `OutputFile`, `EntryPattern` and staged creation
- [[020-reader-sink-and-in-memory-api/spec]] — `SinkOptions`, `CreatableFormat`, `MemoryLimit` consumers
- [[001-exarch-system/spec]] — original monolithic spec (archived)
