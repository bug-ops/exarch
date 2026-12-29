---
aliases:
  - Create Staging and Output Policy
  - Atomic Archive Creation
  - OutputFile and OutputPolicy
tags:
  - sdd
  - spec
  - creation
  - security
  - rust
created: 2026-11-04
updated: 2026-12-29
status: implemented
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[003-config-api/spec]]"
  - "[[004-progress-tracking/spec]]"
  - "[[005-cli/spec]]"
  - "[[006-python-bindings/spec]]"
  - "[[007-node-bindings/spec]]"
  - "[[015-atomic-force-destination-swap-hardening/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Feature: Create Staging and Output Policy

> [!note] Revision 2026-12-01: Windows re-reads directory metadata during the walk
> NTFS updates the times in directory listings lazily, so on Windows the walker re-reads a walked directory's metadata at walk time; write time still re-reads nothing (FR-053).

> [!note] Revision 2026-11-14: directory metadata comes from the walk (#1214)
> A directory entry keeps the metadata the walk used for its decision, so TAR and ZIP creation never re-read a directory by path (FR-053).

> [!info] Metadata
> **Subsystem**: exarch-core / `request` (`OutputFile`, `OutputPolicy`, `OutputFormat`, `CreateRequest`), `creation::staged`, `creation::filters`, `creation::walker`
> **MSRV**: Rust 1.100
> **Origin**: #931 (staged output), #915 (format moved off `CreationConfig`), #916 (typed exclude patterns) — 50-issue batch, 2026-11-04, shipped in 0.9.0 (#956, #953, #961 added typed source errors and durability)
> **Status**: implemented — documents the behavior that shipped in 0.9.0. FR-019 to FR-021 are superseded by [[023-entry-selection-glob-patterns/spec]] (glob grammar, #1000)

> [!note] Revision 2026-11-14: a source is read exactly as the walk saw it
> Each walked source is opened relative to its pinned parent directory and accepted only when it is the regular file the walk reported; a source that changes is a typed `SourceChanged` failure, a special file is a counted skip, and an entry's data always agrees with its header (FR-048 to FR-052).

> [!note] Batch #981 amendments
> A creation stop is the typed `ArchiveError::Cancelled` (FR-044); a duplicate entry name is refused before any write (FR-045); a leftover reservation and a failed directory sync are typed (FR-046).

## 1. Overview

### Problem Statement

`create_archive` wrote straight into the output path. A creation that failed
halfway (a missing source, a refused entry, a full disk) left an empty or
truncated archive at the path, and with `--force` the previous archive had
already been removed. The CLI protected itself with an `exists()` check and a
`remove_file` before the work started, a check that raced with other writers and
that bindings did not have at all. A source directory that contained the output
(`create out.tar.gz .`) archived the output into itself. The archive format
lived on `CreationConfig`, so a config could contradict the extension of the
file it was used for. Exclude patterns were bare strings matched against the
absolute source path, so `-x '*.tmp'` produced an empty archive whenever the
source sat under a directory that matched.

### Goal

Creating an archive is all-or-nothing at the output path, the caller states
whether an existing file may be replaced, the format belongs to the output
rather than to the config, and exclude patterns are typed, validated and matched
against the entry name the user sees in `list`.

### Out of Scope

- Atomic replace of an extraction destination (see [[015-atomic-force-destination-swap-hardening/spec]])
- Preserving owner, ACLs or extended attributes of a replaced archive
- Writing to a FIFO, a device or `/dev/stdout` (use `CreateRequest::write` with a writer)
- Durability beyond `Durability::Synced` (a stronger guarantee than `sync_all` of the file and a best-effort sync of the parent directory, FR-027)

## 2. User Stories

### US-001: A failed creation leaves the output untouched

AS A script author
I WANT a failed `exarch create out.tar.gz ./src` to leave `out.tar.gz` exactly as it was
SO THAT a retry loop or a backup job never destroys the last good archive

**Acceptance criteria:**
```
GIVEN out.tar.gz holds a previous archive and a source path that does not exist
WHEN create runs with --force
THEN it fails, out.tar.gz is byte-identical to before, and no temporary file remains beside it
```

```
GIVEN out.tar.gz does not exist and creation fails
WHEN create runs
THEN out.tar.gz still does not exist
```

### US-002: The caller states whether to replace

AS A library user
I WANT `OutputFile::create_new(path)` and `OutputFile::replace(path)` with no default
SO THAT overwriting a file is always a visible decision

**Acceptance criteria:**
```
GIVEN a regular file at the path
WHEN CreateRequest::create is called with OutputFile::create_new
THEN the result is ArchiveError::OutputExists and the file is unchanged
```

```
GIVEN a regular file with mode 0o640 at the path
WHEN CreateRequest::create is called with OutputFile::replace
THEN the new archive replaces it atomically and has mode 0o640
```

### US-003: The archive never contains itself

AS A developer
I WANT `create out.tar.gz .` to skip `out.tar.gz` and its staged temporary file
SO THAT an archive is not recursively included in itself

**Acceptance criteria:**
```
GIVEN a source directory that contains the output path (new or replaced)
WHEN create runs
THEN neither the target nor the staged file appears among the archive entries
```

### US-004: Format follows the output, explicitly when needed

AS A packager
I WANT `OutputFile::with_format(CreatableFormat::Zip)` for a `.apk`, `.whl` or `.epub` name
SO THAT I can write a plain ZIP under an extension exarch refuses to guess

**Acceptance criteria:**
```
GIVEN OutputFile::replace("app.apk") without an explicit format
WHEN create runs
THEN it is refused as a ZIP-family extension exarch does not produce
```

```
GIVEN OutputFile::create_new("app.apk").with_format(CreatableFormat::Zip)
WHEN create runs
THEN a plain ZIP is written
```

### US-005: Exclude patterns that cannot be honored are refused

AS A CLI user
I WANT `create -x 'build/*'` to fail instead of silently matching nothing
SO THAT a typo in a pattern never ships files I meant to leave out

**Acceptance criteria:**
```
GIVEN -x '*.tmp' and a source tree whose root sits under a directory called x.tmp
WHEN create runs
THEN the archive contains the tree minus files whose archive path component ends in .tmp; it is not empty
```

```
GIVEN -x 'build/*'
WHEN create runs
THEN it fails with InvalidConfiguration (setting exclude_pattern), exit 1, and no archive is written
```

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | `OutputPolicy` SHALL be `#[non_exhaustive]` with exactly `CreateNew` and `Replace`; there SHALL be no `Default` and no `bool` parameter standing for it | must |
| FR-002 | `OutputFile` SHALL be built only by `OutputFile::create_new(path)` and `OutputFile::replace(path)`, optionally followed by `with_format(CreatableFormat)`; accessors are `path()`, `policy()` and `format()` | must |
| FR-003 | `OutputFormat` SHALL be `#[non_exhaustive]` with `FromExtension` (default) and `Explicit(CreatableFormat)`; the ZIP-family extension refusal (`.apk`, `.whl`, `.epub`, ...) SHALL apply only to `FromExtension` | must |
| FR-004 | `CreationConfig::format` and `CreationConfig::with_format` SHALL NOT exist; `ArchiveCreator` SHALL NOT exist | must |
| FR-005 | WHEN `CreateRequest::create(&OutputFile, sources)` runs, THE SYSTEM SHALL write the archive to a temporary file (prefix `.exarch-`) in the canonical parent directory of the target and publish it by rename only after the archive is complete and, under the default `Durability::Synced`, `sync_all` of the file succeeded (the parent directory is synced after the rename) | must |
| FR-006 | WHEN creation fails for any reason before the rename, THE SYSTEM SHALL delete the temporary file and leave the target path exactly as it was (absent, or holding the previous file) | must |
| FR-007 | Everything that can refuse the target SHALL be decided before any source is read: the target kind, `OutputExists`, the parent directory | must |
| FR-008 | The target kind SHALL be decided by `symlink_metadata(target)` (and `metadata(target)` for a symlink): absent is accepted by both policies; a regular file, a symlink to a regular file and a dangling symlink are accepted by `Replace` and refused by `CreateNew` with `ArchiveError::OutputExists`; anything else (directory, FIFO, device, symlink to a non-regular file) SHALL be refused by both policies with `InvalidConfiguration { setting: OutputPath, problem: NotSupported }`, which takes precedence over `OutputExists` | must |
| FR-009 | WHEN `Replace` replaces a regular file (or a symlink that resolves to one), THE staged file SHALL get the replaced file's `mode & 0o777` (never setuid, setgid or sticky, never wider than before), applied after the write and `sync_all`, right before the rename; the staged file SHALL be `0o600` while it is written | must |
| FR-010 | WHEN the target is absent or a dangling symlink, THE staged file SHALL get `0o666` filtered by the umask, like `File::create` | must |
| FR-011 | WHEN the target is a symlink under `Replace`, THE SYSTEM SHALL replace the link itself, not its destination | must |
| FR-012 | `Replace` SHALL NOT preserve owner, ACLs or extended attributes of the replaced file; the doc comment SHALL say so | must |
| FR-013 | `CreateNew` SHALL publish with `persist_noclobber`; a file that appeared between staging and publishing SHALL yield `OutputExists` with the file untouched | must |
| FR-014 | WHEN `persist_noclobber` fails for a reason other than "already exists" (the hard-link primitive is missing on FAT and exFAT), THE SYSTEM SHALL reserve the name with `File::create_new` and rename the staged file over the reservation; a failed rename SHALL remove the reservation only after its identity (device and inode on Unix) is confirmed, and otherwise SHALL leave it and name it in the error | must |
| FR-015 | The walker SHALL exclude the staged file and the target from the archive by path, before the hidden-file filter and without counting them as skips (a staged `.exarch-*` file is hidden, and must not appear as a `Hidden` skip): the entry's file name is compared first, then its parent, by canonical path or else by directory identity; the name comparison is case-sensitive. An existing target SHALL also be excluded under another spelling its filesystem treats as the same name: an entry in the same parent whose name folds to the target's and whose identity (device and inode, or the Windows file id, a reparse point not followed) equals the existing target's (a hard link of the old output under a different name is still archived); identity alone decides nothing; names are folded under `PathModel::Host`, and under `PathModel::Portable` where the host folds none (Linux), where the entry must also have a link count of 1, since a case-insensitive mount may make two such names one file; known gap: there a hard-linked output is not recognized under another spelling (#1560, #1618) | must |
| FR-016 | `create_archive(path, sources, config)` SHALL mean `OutputFile::replace(path)` with `FromExtension` | must |
| FR-017 | `CreateRequest::write(ArchiveWriter, sources)` and `CreateRequest::to_bytes(CreatableFormat, sources)` SHALL be unaffected by staging; `CreationReport::bytes_compressed` for `create` SHALL be the size of the published file | must |
| FR-018 | WHEN `create` writes a ZIP, THE SYSTEM SHALL read the staged file back to compute the extraction-ratio warning (`CreationWarning::ZipRatioOverDefaultLimit` / `ZipRatioCheckFailed`) before the rename | should |
| FR-019 | Superseded by [[023-entry-selection-glob-patterns/spec]] FR-004 and FR-007 (`ExcludePattern` is an opaque struct, the four variants are gone; the text below is the 0.9.0 behavior). `ExcludePattern` (now `EntryPattern`) SHALL be a `#[non_exhaustive]` enum with variants `Exact { name }`, `Prefix { prefix }` (`name*`), `Suffix { suffix }` (`*name`) and `Path { relative }`; the variants are themselves `#[non_exhaustive]`, so values are built only by `TryFrom<&str>` / `FromStr` and printed by a round-tripping `Display` | must |
| FR-020 | Superseded by [[023-entry-selection-glob-patterns/spec]] FR-012 and FR-020 (every pattern accepted before keeps its meaning as a floating or anchored shape). A pattern without a separator and without `*` SHALL be `Exact`; one with a single leading or trailing `*` SHALL be `Suffix` or `Prefix`; one with a separator and no `*` SHALL be `Path`, anchored at the archive root, matching that relative path and its subtree. A bare name matches one path component at any depth | must |
| FR-021 | Superseded by [[023-entry-selection-glob-patterns/spec]] FR-010, FR-011 and FR-011a (`WildcardWithSeparator` and `GlobMetacharacter` are removed; `*`, `?`, classes and `**` are accepted, other shapes get new typed reasons). THE SYSTEM SHALL refuse with `InvalidConfiguration { setting: EntryPattern, problem: ExcludePatternRefused { pattern, reason } }`, where `reason` is an `PatternRefusal` (`empty`, `too_long`, `contains_nul`, `dot_entry`, `absolute`, `unsupported_wildcard`, `wildcard_with_separator`, `glob_metacharacter`, `padded_with_blank`, `contains_comma`) and the message names the pattern: an empty pattern, a NUL byte, a pattern over 255 bytes, `.` or `..`, an absolute path, a bare `*`, an inner or double `*`, a separator combined with `*` (e.g. `build/*`, `a*b`), any of `?`, `[`, `]`, `{`, `}` and `!` (glob look-alikes that would be matched literally), a comma (it reads as a list separator), and leading or trailing whitespace or control characters | must |
| FR-022 | Patterns SHALL match the archive entry path (after `strip_prefix` and multi-source naming), the name shown by `list`, and SHALL NOT match the ancestors of the source root | must |
| FR-023 | `CreationConfig::exclude_patterns` SHALL be `Vec<EntryPattern>`; `with_exclude_patterns` takes `Vec<EntryPattern>`; there SHALL be no unparsed-string setter, so a refused shape cannot be stored | must |
| FR-024 | Matching SHALL compare raw bytes of path components (`OsStr::as_encoded_bytes`), so a non-UTF-8 name is matched, not skipped or lossily converted. Entries dropped by an exclude pattern or by the hidden-file rule SHALL be counted in `CreationReport::skipped` as `SkipKind::Excluded` and `SkipKind::Hidden`; the other creation skips are `OverMaxFileSize` and `SymlinkUnsupported` | must |
| FR-025 | `CreateRequest` SHALL document `# Errors` once; `ArchiveCreator`, `FormatCreator`, `TarCreator`, `ZipCreator` and the public `creation::{tar,zip}::create_*` SHALL NOT exist; creation SHALL dispatch by `CreationFamily` | must |
| FR-026 | WITH `include_hidden = false`, THE walker SHALL NOT enter a hidden directory below a source root and SHALL count it once as `SkipKind::Hidden`; hidden is decided on the raw name bytes (a leading `.`); a hidden source root named by the caller, a file source and `include_hidden = true` SHALL be unchanged; with `follow_symlinks` the visible name of a link decides whether it is hidden, not its target's (BREAKING: contents of hidden directories that were previously archived and then filtered are no longer read) | must |
| FR-027 | `Durability` (`closed_enum!`, `#[non_exhaustive]`: `Synced` default, `Unsynced`; `ConfigSetting::Durability`) SHALL be set on `OutputFile` (`with_durability`, `durability()`) and passed to `StagedOutput::commit(self, Durability)`; `Synced` flushes the staged file and then the parent directory, `Unsynced` flushes neither; the rename stays atomic under both | must |
| FR-028 | The `Unsynced` documentation SHALL state that after a crash or power loss a `Replace` target can be empty or truncated and a `CreateNew` file can be empty, and that write-back errors (NFS, quota, delayed-allocation `ENOSPC`) are not reported, so an `Ok` result does not mean the bytes reached disk | must |
| FR-029 | WHEN a creation source exists but cannot be read (open, metadata, read, readlink, directory read, or the top-level `lstat`), THE SYSTEM SHALL fail with `ArchiveError::SourceNotAccessible { path, error: io::Error }` (Display `source path is not accessible: {path}: {error}`); `NotFound` and `NotADirectory` give `SourceNotFound` (a file removed mid-walk included); a directory-walk loop with no I/O cause keeps the `Io` `directory walk failed` context; one helper (`creation::source_error`) maps every site, and a reader wrapper records the first read fault that is not `Interrupted` so a failed copy is reported with its cause; the field is named `error`, not `#[source]`, keeping the error-chain rule | must |
| FR-048 | THE SYSTEM SHALL read a walked source only through its pinned parent directory: the parent is opened without following a symlink, non-blocking and search-only where the platform has it (a directory without read permission still works), and it SHALL be accepted only while its device and inode equal those the walk recorded; otherwise creation SHALL fail with `SourceChanged` without opening the source | must |
| FR-049 | THE SYSTEM SHALL open the source relative to the verified parent, non-blocking and without following a symlink (unless following links was requested), and SHALL accept the opened handle only as a regular file whose `FileIdentity` (device and inode) equals the one the walk recorded; a source that no longer matches the walk SHALL be rejected with `SourceChanged`; on a platform without a stable file identity only the regular-file check applies | must |
| FR-050 | THE SYSTEM SHALL NOT open a FIFO, socket or device for reading: such an entry SHALL be recorded as `SkipKind::SpecialFile` (kind name `special_file`), and a source that is not a regular file when opened SHALL be rejected under FR-049 | must |
| FR-051 | THE SYSTEM SHALL copy exactly the size the opened handle reported into the archive entry, so the data always matches the entry header; content that does not match that size SHALL fail with `SourceChanged` and publish nothing (FR-006) | must |
| FR-052 | THE SYSTEM SHALL report any mismatch of FR-048, FR-049 and FR-051 as `ArchiveError::SourceChanged { path }` (Display `source path changed during creation: {path}`, `ErrorCode` `SOURCE_CHANGED`, failure class, `path` redacted in binding release builds like any other path); the Python and Node bindings and the CLI JSON envelope SHALL expose it with that code; the staged output is deleted and the target is unchanged | must |

### Surfaces

| ID | Requirement | Priority |
|----|------------|----------|
| FR-040 | THE CLI `create` SHALL map `--force` to `OutputFile::replace` and its absence to `OutputFile::create_new`; it SHALL NOT call `exists()` or `remove_file`; `OutputExists` SHALL carry a hint naming `--force`; a directory, FIFO or device output SHALL be an `InvalidConfiguration` for `output_path` with and without `--force` | must |
| FR-041 | THE CLI `create -x` SHALL parse patterns with `EntryPattern::try_from` after clap; a refused shape SHALL exit 1 with the JSON envelope (`setting: exclude_pattern`) and write no archive; the `-x` help text SHALL name the shapes | must |
| FR-042 | Python `create_archive` and `create_archive_with_progress` SHALL take `format: str | None` and `overwrite: bool = True`; `overwrite=False` maps to `create_new` and raises `OutputExistsError` (a `FileExistsError`); a refused exclude pattern SHALL raise `InvalidConfigurationError` with `setting == "exclude_pattern"`; a progress callback that raises SHALL cancel the creation (nothing is committed, a previous archive stays); both take `durability: str = "synced"` (`"synced"` or `"unsynced"`, parsed with `ClosedEnum::parse_for`) | must |
| FR-043 | Node `createArchive*` SHALL replace an existing output atomically (`OutputFile::replace`); it takes an optional trailing `CreateOptions { format?: CreatableFormat, overwrite?: boolean, durability?: Durability }` (`CreatableFormat` is a napi string enum without `'SevenZ'`, `Durability` is `'synced' \| 'unsynced'` (#1561); a value outside either enum is refused by napi-rs with its own `InvalidArg` text, not `INVALID_CONFIGURATION`, the one intended divergence from the other bindings) (default replace; `overwrite: false` maps to `create_new`, `format` to `OutputFile::with_format`, `'SevenZ'` is refused); `addExcludePattern` SHALL throw `INVALID_CONFIGURATION` with `setting: 'exclude_pattern'` for a refused shape | must |
| FR-044 | A creation stopped through `ProgressCallback::is_cancelled` SHALL return `ArchiveError::Cancelled` (no longer the `Io(Interrupted)` sentinel, so a real `Interrupted` failure is never masked); creation polls per entry, once after the loop and before publishing ([[004-progress-tracking/spec]] FR-056, FR-057; #990) | must |
| FR-045 | `collect_entries` SHALL refuse two entries that produce the same archive name, before any write, as `InvalidConfiguration { SourcePaths, EntryNameCollision { name, first, second } }`, for TAR and ZIP alike; two same-named directories collide as well; a directory source contributes its contents only, so `create out proj other` collides on equal file names; the comparison is case-sensitive, so `A.txt` and `a.txt` still pass on a case-insensitive extraction target (#970) | must |
| FR-046 | A leftover output reservation SHALL be `ArchiveError::OutputReservationLeft { path, error }` (error code `IoError`, `path` redacted in binding release builds); `Durability::Synced` that cannot sync the parent directory SHALL push `CreationWarning::DirectoryNotSynced { io_kind }` into the report (`CreateRequest::create`), and `Durability` documents that Windows and WASI do not flush the directory and raise no warning (#976) | must |
| FR-047 | `CreationConfig.permissions` is a `PermissionPolicy`; ZIP directory entries carry the source directory mode as TAR does ([[008-tar-empty-directory-preservation/spec]]); an invalid level is `InvalidCompressionLevel { level: RequestedLevel }` ([[003-config-api/spec]] FR-064) | must |
| FR-053 | THE walker SHALL give every directory entry the metadata it used for the decision (walkdir's `DirEntry::metadata()`: `stat` of the object a followed link leads to under `follow_symlinks`, `lstat` otherwise; except that on Windows, for an entry that is a directory, the walker SHALL re-read it with `std::fs::symlink_metadata` at walk time (`current_directory_metadata`) and use that result, keeping the listed metadata if the re-read object is not a directory and failing with the typed source error if the re-read fails, because NTFS updates the times in directory listings lazily and two creations of an unchanged tree recorded different directory modification times (`create_other_formats_ignore_parallelism` failed in CI)), carried in the entry type as `EntryType::Directory { metadata: Box<Metadata> }` (boxed to keep the entry small; `EntryType` is no longer `PartialEq`), and TAR and ZIP creation SHALL take a directory entry's mode, owner and modification time from it and SHALL NOT call `std::fs::metadata` on the directory path at write time (`add_directory_to_tar`, the ZIP directory arm), so the recorded values describe the object the walk saw and a path that changes in between cannot change them, and one `stat` per directory is saved at write time when permissions are preserved (live test neutral, cost of one boxed `Metadata` clone per directory); pinned by a walker test that changes the mode after the walk and by a TAR round-trip of a followed `0700` directory reached through a symlink (#1214) | must |
| FR-054 | WHEN `CreationConfig` sets `Parallelism::Threads(n)`, THE SYSTEM SHALL prepare ZIP entries concurrently under [[027-zip-parallel-compression/spec]]: sources opened and verified on the main thread in walk order (FR-048, FR-049), workers never re-open by path, exact-length copy and `SourceChanged` unchanged (FR-051, FR-052), output through the staged path of FR-005 unchanged, output bytes equal to `Sequential`, and a worker panic surfaces on the calling thread; every regular file of at most 8 MiB takes the prepared-entry path in both modes, the walk is sorted by file name inside each directory for every format, and a ZIP entry stores the source modification time, so the output depends on the tree and the configuration only (breaking change of the sequential bytes relative to 0.10) (#1027) | must |
| FR-055 | THE walker SHALL resolve the link policy once, at walk time: `EntryType` is `Content { walked, links }`, `Directory` or `Symlink`, a followed top-level link is `Content` and a kept link is `Symlink`, and the TAR and ZIP writers SHALL NOT read `follow_symlinks` again (#1255) | must |
| FR-056 | THE SYSTEM SHALL classify every creation object (a file, link or directory found by a directory walk, and a file or link named directly as a source) in one function, so one object under one set of flags gets one decision whichever way it was reached; the function applies its rules in a fixed order and the first that applies wins: (1) the archive entry name is computed first (`--strip-prefix` and multi-source naming): a directory whose name is empty is not an entry and not an error, any other object whose name is empty fails with `InvalidConfiguration { StripPrefix, RemovesWholeName }` whatever its size or kind; (2) a FIFO, socket or device is skipped as `SkipKind::SpecialFile` (FR-050); (3) a regular file whose size exceeds `max_file_size` is skipped as `SkipKind::OverMaxFileSize` ([[002-format-handlers/spec]] FR-076); (4) an unfollowed link becomes `EntryType::Symlink`, a directory `EntryType::Directory`, and everything else `EntryType::Content` (FR-053, FR-055); the size is judged on the metadata the caller saw (walkdir's entry metadata for a walked object, and for a named source `stat` of a followed link under `follow_symlinks` or `lstat` otherwise); a skip always records the archive entry name, never the source path; a named source is checked against the excluded output once; the walker-only rules (hidden files, exclude patterns, the staged and target files, FR-015, FR-026) stay in the walk; name-first is deliberate, because the size limit must not change the outcome (#1292) | must |
| FR-057 | WHEN TAR or ZIP creation has opened a source (FR-049) and before it writes any of its data, THE SYSTEM SHALL check the size the opened handle reports against `max_file_size`, with the one size rule of FR-056 step 3; a file that grew past the limit after the walk is skipped as `SkipKind::OverMaxFileSize` with its archive entry name, nothing of it is written, it does not count in `files_added`, and its progress entry is completed, identically for ZIP and TAR; the check judges the opened handle and the walker judges an earlier `stat`, so both stay; a source whose content no longer matches the size it reported is still `SourceChanged` (FR-051, FR-052) (#1288) | must |
| FR-058 | THE walker SHALL walk a source through `walkdir` 3's cursor, which on Unix descends by parent descriptor: the root is opened by path once, in any spelling (`.`, `..`, `/`, `foo/..`), and a symlinked root is followed as before; each entry is stat'ed relative to its parent descriptor into the crate-private `SourceStat`, which classification, directory metadata, source checks and the TAR and ZIP headers all read; the first child of every walked directory, the root included, must come through a handle whose identity is the one recorded for the directory, or the walk fails with `SourceChanged` (two unknown identities pass); with `follow_symlinks` off a directory replaced after it was stat'ed is never descended by path; on Unix the walk keeps at most 64 directories open (a level of a followed walk can use two descriptors), so a tree deeper than the descriptor limit is archived; a directory closed early is reopened by path with `DIRECTORY|NONBLOCK|CLOEXEC`, plus `NOFOLLOW` below the root when links are not followed (the root is reopened through a link the caller named with a trailing slash), and accepted only when its identity is verifiably the one recorded for it (an unknown identity is refused, `SourceChanged`); device and inode do not pin an evicted directory for good, since its inode can be reused; a closed directory past `PATH_MAX` with unread entries fails as `SourceNotAccessible` "File name too long" and nothing is published, because `walkdir` itself opens the children of an evicted directory by path (#1462); Windows and WASI keep the path-based identity and symlink text of FR-049, and only the descent differs; on a static tree entries, order, skips and archive bytes are those of `walkdir` 2 (#1423); the walk takes one stat of its root (a second one only for a followed link), a root the cursor yields as a non-directory is `SourceChanged` and never an empty archive, and a link source spelled with a trailing slash archives the directory also with links not followed (#1477) | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Reliability | No creation outcome leaves a partial archive at the target; the only residue is the documented FAT/exFAT reservation window (FR-014) |
| NFR-002 | Security | The staged file is never wider than `0o600` while written when it will replace a file; a replaced file's mode is never widened and never gains setuid, setgid or sticky bits |
| NFR-003 | Compatibility | BREAKING: the parent directory of the output must be writable, and the output is replaced by rename (a hard link to the old file no longer sees the new content) |
| NFR-004 | Performance | `commit` fsyncs every created archive (`sync_all`) and then, best effort, its parent directory; creation of many small archives pays a fixed cost of about 4 to 10 ms each (measured) |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `OutputPolicy` | Whether an existing file may be replaced | `CreateNew`, `Replace` |
| `OutputFormat` | How the archive format is chosen | `FromExtension`, `Explicit(CreatableFormat)` |
| `OutputFile` | The archive file a creation writes | `create_new`, `replace`, `with_format`, `path`, `policy`, `format` |
| `StagedOutput` | Crate-private temporary file next to the target; deleted on drop | `begin(target, policy)`, `parts()`, `commit(Durability)` |
| `ExcludedOutput` | Crate-private pair of names (target, staged file) plus the canonical parent that the walker must skip | `excludes(path)` |
| `EntryPattern` | Parsed exclude pattern (opaque since #1000, see [[023-entry-selection-glob-patterns/spec]]) | `matches(&Path)`; `skip_reason(archive_path, config)`; was `Exact`, `Prefix`, `Suffix`, `Path` |
| `CreateRequest<'a>` | Creation under a `CreationConfig` with optional progress | `with_progress`, `create(&OutputFile, sources)`, `write(ArchiveWriter, sources)`, `to_bytes(CreatableFormat, sources)` |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Source does not exist | Fails before publishing; target unchanged; no temporary file |
| A source file or directory exists but is unreadable (for example mode 000) | `SourceNotAccessible { path, error }` naming the file and the OS error; nothing is published and the target is unchanged |
| A source vanishes during the walk | `SourceNotFound` |
| Target is a directory, FIFO, device or `/dev/stdout` | `InvalidConfiguration { OutputPath, NotSupported }` for both policies, before any work |
| Target is a directory and policy is `CreateNew` | Same `InvalidConfiguration`, not `OutputExists` |
| `CreateNew` and a file appears after staging | `OutputExists`; the raced file is untouched; temporary file deleted |
| Target path has no parent component or a missing parent | `InvalidConfiguration { OutputPath, NoParent }` or an I/O error from resolving the parent |
| Output sits inside a source directory | Target and staged file skipped by path (FR-015) |
| Output spelled in another case than its on-disk name on a case-insensitive filesystem | Excluded on macOS, Windows and case-insensitive Linux mounts (FR-015, #1560, #1618); on such a Linux mount a hard-linked output can still be archived into the new one |
| FAT or exFAT output with `CreateNew` | Reserve-then-rename fallback (FR-014); a crash between the two steps leaves an empty file at the target |
| `Replace` over a symlink to a regular file | The link itself is replaced; the mode comes from the file it pointed to |
| `Replace` of a read-only file | The new archive carries the read-only mode (set after the write); the rename still succeeds when the directory is writable |
| A hidden directory below a source root (`.git`, `.ssh`) without `include_hidden` | Never entered; one `hidden` skip for the directory, so a large hidden tree costs nothing (faster than walking and filtering it) |
| A hidden source root named by the caller, a file source, or `include_hidden = true` | Unchanged: archived |
| `--follow-symlinks` and a link `keys -> .ssh` | The visible name of the link decides: archived |
| Pattern `target/` or `src/gen` | Anchored at the archive root (a pattern with a `/`), matching that path and its subtree |
| Pattern `file?.txt`, `[ab]`, `build/*`, `src/**/*.o` | Accepted as globs (spec 023); before #1000 refused as `glob_metacharacter` or `wildcard_with_separator` |
| Pattern `*.{a,b}`, `a,b`, `!x` or `" a"` | Refused (`contains_comma`, `leading_negation`, `padded_with_blank`; `{a}` alone is `brace_alternation`); the message names the pattern |
| A non-UTF-8 file name and a pattern | Matched by raw bytes |
| The progress callback raises (or throws) during creation | Creation stops with `Cancelled`, the staged file is deleted and the previous archive is kept (Python and Node surface the callback's exception) |
| Pattern `*.tmp` and a source root under `x.tmp/` | Ancestors are not matched; the archive is not empty |
| A source that no longer matches what the walk reported (kind, identity or size) | `SourceChanged`; nothing is published and the creator never blocks (FR-048 to FR-051) |
| A source file in a directory without read permission (for example `0311`) | Archived normally (FR-048) |
| A source tree deeper than the process descriptor limit allows (Unix) | Archived; past `PATH_MAX` a closed directory with unread entries is `SourceNotAccessible` "File name too long", nothing published (FR-058, #1462) |
| A walked directory swapped for another directory after it was stat'ed (Unix, links not followed) | `SourceChanged` at its first child (FR-058) |
| An evicted directory, or a path component above it, replaced before its remaining entries are read (Unix) | `SourceChanged`, nothing published (FR-058, #1462) |
| Windows: no file identity is available | Only the regular-file and size checks apply (FR-049) |
| Single-file top-level source matching an exclude pattern | Not filtered (unchanged behavior) |
| A file over `max_file_size` whose name `--strip-prefix` empties, named as a source or found in a walked directory | Both runs fail with `InvalidConfiguration { StripPrefix, RemovesWholeName }` (FR-056, #1292); before this change the walked file was skipped as `over_max_file_size` |
| A FIFO whose name `--strip-prefix` empties | Fails with `InvalidConfiguration`, named or walked, not skipped (FR-056) |
| A skipped file (special or over the limit) | The skip names the archive entry, never the source path (FR-056) |
| A file under `max_file_size` at the walk that grows past it before the open, TAR or ZIP | Skipped as `over_max_file_size`, not written, not counted in `files_added` (FR-057, #1288) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Failed creation leaves the target path byte-identical | `tests/create_output.rs`, CLI and binding tests |
| SC-002 | Replaced file keeps its mode, stripped of setuid, setgid and sticky | Unix unit tests in `creation/staged.rs`, live CLI check |
| SC-003 | Every exclude shape the old matcher accepted is refused or matches the same files under a non-matching root | Legacy-equivalence tests in `creation/filters.rs` |
| SC-004 | Self-inclusion cannot loop | Python and CLI tests with the output inside the source directory |
| SC-005 | A source that does not match the walk never yields an inconsistent archive or a hang | `creation/source_tests.rs` for TAR, TAR.GZ and ZIP, Node and Python creation-error tests |

## 8. Agent Boundaries

### Always (without asking)
- Decide target refusals in `StagedOutput::begin` before reading sources
- Keep `StagedOutput` crate-private; route creation through `CreateRequest::create`
- Compare excluded names by path; file identity only confirms a case-folded match of the existing target (FR-015)
- Open every source relative to its verified parent and verify its `FileIdentity` against the walk before reading (FR-048, FR-049)
- Copy exactly the size the opened handle reported (FR-051)

### Ask First
- Preserving owner, ACLs or xattrs of a replaced file
- Making a failed parent directory sync an error instead of `DirectoryNotSynced`
- Adding an `OutputPolicy` variant (the enum is `#[non_exhaustive]`)

### Never
- Write the archive directly to the target path
- Add a `Default` for `OutputPolicy` or accept a `bool` for it
- Store an unparsed exclude string in `CreationConfig`
- Delete a reservation file without confirming its identity
- Open a walked source by path, follow a symlink for it under the refuse policy, or block on a FIFO, socket or device (FR-048 to FR-050)
- Write archive data that disagrees with the entry header

## 9. Open Questions

- [NEEDS CLARIFICATION: Should Python `overwrite: bool` become a `Literal["replace", "create_new"]` to match `OutputPolicy`?]
- [NEEDS CLARIFICATION: Should `Skip.io_kind` get a stable string table in Python (Node has `IoKind`)?]

> [!question] Follow-up issues
> #949 (Windows/WASI link walk and `canonical_within`), #950 (Linux spool and tmpfs measurement), #951 (`from_utf8_lossy_owned`, needs MSRV 1.99), #952 (symlink-chain cost, about +22 percent on the 30 x 31 stress shape), #953 (Node sync create cancellation and fsync opt-out).

## 10. See Also

- [[constitution]] — project principles
- [[003-config-api/spec]] — `CreationConfig` after the typestate removal
- [[004-progress-tracking/spec]] — `CreationReport` skips and entry positions
- [[005-cli/spec]] — `create` flags and exit codes
- [[015-atomic-force-destination-swap-hardening/spec]] — the extraction-side swap
- [[020-reader-sink-and-in-memory-api/spec]] — `CreateRequest::write` and `to_bytes`
