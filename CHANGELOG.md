# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking

- `exarch-rs` requires Node.js 22 or later (#1611).
- `list` and `verify` refuse an archive whose hardlink copies exceed the total size quota, as `extract` does (#1611).
- `create` with a ZIP-family extension such as `.jar` or `.whl` fails with `InvalidConfiguration` instead of `InvalidArchive` (#1611).
- `exarch-cli`: `--password-fd` on Linux reads the inherited descriptor from its current offset and moves it (open it again for each run), and fails on an empty nonblocking pipe (#1611).
- A destination that is a file is `InvalidConfiguration` from `extract --sandbox` and `DestDir::new_or_create`, as without `--sandbox` (#1611).
- With absolute paths allowed, an absolute hardlink target is relocated into the destination with or without a selection (#1611).
- A hardlink whose target the extension allowlist leaves out is `SecurityViolation` (`Violation::HardlinkTargetExtensionSkipped`), not `InvalidArchive` (#1628).
- `verify` checks the compression ratio of ZIP symlink data and can fail an archive it passed before (#1628).
- A hardlink whose target the selection or allowlist leaves out is refused as left out, not as a nonexistent target (`InvalidArchive`), also when a file stands there in the destination (#1638).
- `exarch-cli`: `extract --sandbox best-effort|require` refuses a destination whose parent directory is missing, before anything is created (#1649).
- A hardlink to a hardlink, symlink or directory the selection leaves out, reached through an archive symlink or a stripped prefix, is `SecurityViolation`, not `InvalidArchive` (#1649).
- The destination check refuses a directory or own-directory link that completes a dangling destination link when it is spelled in another case, also where extraction succeeded on a case-insensitive volume (#1649).
- On Unix with symlinks allowed, `check_destination` follows a declared skip policy when deciding whether a name can be replaced (#1663).
- `check_destination` without a declared existing-files policy can now refuse an archive that only one policy completes (#1663).
- `exarch-cli` and `check_destination` refuse a hardlink whose target is never written before writing anything (#1663).
- Entries that land deeper than `max_path_depth` through a symlink are refused, and hardlink targets and `..` in link targets are held to it (#1675).
- `Violation::SymlinkTargetDepth` is now `LinkTargetDepth` with the link kind, and `Violation::LandingDepth` is added (#1675).
- `list`, `verify` and extraction refuse a path that resolves too far through symbolic links (#1675).
- `check_destination` and a failed `ListRequest::for_extraction_into` listing prefer the refusal extraction raises first, so some error variants and verdicts change (#1675).

### Added

- `Extension` and `PathComponentName` implement `FromStr` (#1540).
- Python `CreationConfig.with_strip_prefix` and Node `CreationConfig.withStripPrefix` (#1611).
- musl artifacts for the CLI and npm, Windows arm64 artifacts, and free-threaded Python wheels (#1611).
- Build provenance for the CLI release archives (#1611).
- `ListRequest::for_extraction_into`: a failed listing reports the refusal an in-place extraction would raise first (#1628).
- Python and Node: `list` and `verify` with progress for archive paths; Node also takes an `AbortSignal` (#1628).
- Release binaries, addons and wheels embed their dependency list (`cargo auditable`) and trim build-machine paths (#1628).
- `ExtractionOptions::preflight` and `ListedExtractOptions::preflight` check the destination before writing, also in Python and Node; off by default (#1675).

### Changed

- Dependencies: `sevenz-rust2` 0.30, `lzma-rust2` 0.27 (#1542).
- Linux glibc artifacts need only glibc 2.28 (#1611).
- `exarch-cli`: `--sandbox` denies UDP on Landlock ABI 10 (#1611).
- CI and release use pinned pnpm 12, and the publish cooldown check covers `pnpm-lock.yaml` and `uv.lock` (#1611).
- Dependabot updates `sevenz-rust2` and `lzma-rust2` together and proposes `windows-sys` updates again (#1611).
- A failed in-place extraction removes the empty directories it created (#1628).
- A destination published from staging gives its owner write and search access (#1628).
- TAR creation stores a modification time before 1970 in a PAX `mtime` record instead of 0 (#1628).
- `exarch-cli`: `list --json` reports a negative `modified` for entries before 1970, `list -l` counts entries, `create --verbose` shows symlinks (#1628).
- Node `listArchiveBytesWithProgress` and `verifyArchiveBytesWithProgress` honor an abort without a progress callback (#1628).
- crates.io publishing builds and tests in a job without the publish identity (#1628).
- Dependencies: `smallvec` 2.0, `rpassword` 8.0 (#1638).
- TAR creation stores the modification time of symbolic links (#1638).
- `exarch-cli`: a refused ZIP or 7z under `--sandbox` removes the destination it created; the parent is granted `REMOVE_DIR` for that (#1638).
- Reduce the cost of collision tracking under a rewriting selection (#1649).
- The destination check passes more runs that extraction completes (#1649).
- CI creates a ZIP on a 128 KiB thread stack with a release wheel on glibc aarch64 (#1649).
- Extraction of duplicate-heavy archives does less collision tracking work (#1663).

### Fixed

- `install.sh` installs the musl binary on musl and old glibc hosts and runs it before replacing an install (#1611).
- `extract` reports a ZIP compression-ratio refusal ahead of a later listing error (#1611).
- 7z extraction reports a file in place of a destination directory as `DestinationOccupied` before writing (#1611).
- Extraction under a restrictive umask gives owner access to the parent directories it creates and to a destination it writes in place, and names the umask when it still fails (#1611).
- `exarch-cli`: `--sandbox` reports the Landlock ABI of the running kernel (#1611).
- Extraction no longer overflows a small thread stack through its copy buffer (#1628).
- `verify` and `list` report the refusals extraction gives for hardlink collisions under a strip, replaced entries and 7z links (#1628).
- `list` does not charge the data of a ZIP directory entry to size limits (#1628).
- A self-link spelled in another case no longer makes a later hardlink ambiguous (#1628).
- A damaged gzip trailer is reported as such (#1628).
- The 7z pre-pass agrees with TAR and ZIP about parents under earlier symlinks (#1628).
- `--atomic --force` removes the backup of an empty mode 000 destination (#1628).
- `create` no longer archives the previous output spelled in another case (#1628).
- `verify` no longer charges left-out files to the size limits (#1638).
- `exarch-cli`: the destination check accepts a dangling destination link completed by an earlier directory entry, and, under `--force`, a directory entry at an archive symlink to `.` (#1638).
- `verify` accepts a hardlink whose symlink is spelled in another case under a strip on name-folding hosts (#1638).
- A failed listing reports the refusal extraction raises first for 7z symlinks on Windows, parents of unselected entries and link targets through destination symlinks (#1638).
- The 7z pre-pass keeps judging the destination after a symlink lands below another (#1638).
- Windows: cleanup after a failed run removes only the directories it made (#1638).
- ZIP creation works on a 128 KiB thread stack in the Python extension on glibc aarch64 (#1638).
- `create` leaves its previous output out when spelled in another case on Windows and case-insensitive Linux mounts (#1638).
- `extract --force` and `check_destination` refuse, before anything is written, a symlink below an archive symlink and an occupant where an entry is written through an archive link that replaces a file (#1649).
- A failed listing for extraction into a destination judges a link target against the destination and the earlier archive entries together (#1649).
- The Lean oracle answers `unmodeled` for a symlink target deeper than `max_path_depth` (#1649).
- `extract --force` and `check_destination` refuse conflicts with archive symlinks and occupied parents before writing (#1663).
- `check_destination` no longer refuses archives extraction accepts because of an unreached landing or a dangling destination link, and folds names as the destination volume does (#1663).
- A failed listing judges link targets as the destination leaves them, including Windows short-name aliases (#1663).
- The destination check reads 7z link targets and refuses conflicts, disallowed hardlinks and collisions before writing (#1675).
- macOS: the destination check compares names by the case rule of each volume mounted below the destination (#1675).
- macOS: extraction into a case-sensitive volume no longer takes a name in another case for a hardlink target it left out or made a directory (#1675).
- `check_destination` of an archive with symlinks is faster (#1675).
- `verify` no longer reports a hardlink as ambiguous under `--strip-components` when its target differs only by case and the host folds names, and `list` and `verify` of hardlinks under a strip are faster (#1675).
- Unix: a hardlink to a file without owner read is extracted when the target is among the first 64 unreadable files of the run (#1675).

## [0.15.0] - 2026-12-24

Entries without a prefix are `exarch-core`.

### Breaking

- A link target whose `..` leaves a missing name or a file is `LINK_TARGET` "cannot be resolved" (HIGH), not an escape; climbing above the root stays an escape (#1519).
- Under `--include`/`--exclude` a hardlink target with `..` is resolved, not refused as `PathTraversal`; a missing or directory target is refused as HIGH, not CRITICAL (#1519).
- Under `--strip-components` a hardlink to a place where two entries collided is refused as ambiguous (#1534, #1538).
- The `testing` feature exports `validate_hardlink` instead of `HardlinkTracker` (#1534).
- Python, Node, CLI (`--json`): occupied paths carry `role` (`landing` or `parent`) (#1519).

### Added

- `ListOptions::existing_files`/`with_existing_files`, `Limit::bound` and `From<Option<T>> for Limit<T>` (#1519, #1538).

### Changed

- Listed TARs are extracted from the file the list pass opened (#1519).
- Creation keeps at most 64 directories open on Unix, so trees deeper than the descriptor limit work; a tree past the host path limit can now fail (#1519).
- GNU sparse extraction is linear in the slot count, and hardlink extraction is no longer quadratic in target depth (#1534).
- CI bans `ring`, enforces a dependency cooldown and runs the Lean oracle nightly (#1534).
- Dependencies: `windows-sys` 0.101 and lockfile updates (#1539).

### Fixed

- `extract` (library and CLI, 7z included) reports the first refused entry instead of a later listing error (#1534, #1538).
- `extract`, `list`, `verify` and the sink agree on hardlink targets behind a symlink loop, on the destination root or named as a directory (#1534).
- Case or normalization variants of a written path get one hardlink verdict (#1519).
- Over-long link targets are "file name too long" in every command, judged on the mapped target under a selection; `verify` names the entry (#1519, #1534).
- `list` no longer refuses over-long symlink target components that nothing can reach (#1519).
- A zstd stream starting with a skippable frame is detected without an extension (#1534).
- A 7z whose header ends past the file is reported as truncated or split, with a join hint for `.7z.001` (#1519).

## [0.14.1] - 2026-12-21

### Breaking

- Core: a link entry the link policy forbids is `LINK_POLICY` before any name or target length limit in `verify`, `list` and `extract` (TAR, ZIP, 7z); a hardlink target that is a directory is `HardlinkTargetDirectory` in every route, also when the destination already holds it; the in-memory sink announces a named directory once, also over an implied parent (#1458, #1490, #1500, #1515).

### Added

- Formal: `formal/trace.yaml` with three L1 statements (023/FR-013, 023/FR-021, 030/FR-002), vendored gate scripts and a gate step in the `Lean oracle` workflow (#1494, #1507).

### Changed

- CI: the formal workflow caches the Lean tarball and verifies its sha256 on every run before unpacking (#1496, #1507).

### Fixed

- Core: `verify`, `list` and `extract` give one first refusal for a link without a linkname, an over-long entry name and a link below a destination symlink (#1458, #1460, #1499, #1515).
- Tests: the `list` leg of the parity suite compares with `extract` under `ExistingFiles::Refuse` (#1484, #1515).
- Docs: spec 022 FR-020 agrees with the edge table on a symlink over a file under `Overwrite`; the `exarch-cli` skill names the directory hardlink target message (#1493, #1515).
- Formal: the Lean run model counts file entries only as hardlink target carriers, as 022 FR-032 says (#1502, #1507).
- Core: the docs.rs build no longer fails on `doc(cfg(unix))` (`doc_cfg` feature enabled under `docsrs`) (#1505, #1506).

## [0.14.0] - 2026-12-21

### Breaking

- Core: `verify`, `list`, `extract` (every mode) and the in-memory sinks now give one verdict for links, checked in the same order, and a link is judged before the occupancy of its parents (#1434, #1451, #1453, #1457, #1464, #1486, #1503).
- Core: a hardlink target must be a file the run itself wrote; a pre-existing file, a directory or a link written later is `InvalidArchive`/`LINK_TARGET` (`HardlinkTargetAbsent`), a target whose carrier was skipped under `ExistingFiles::Skip` is `HardlinkTargetNotExtracted`, and a hardlink to the destination root is refused (#1452, #1483, #1485, #1487, #1488, #1491, #1492, #1495, #1503).
- Core: a link target past the host limit, below a file, through a dangling symlink, a symlink loop or an unresolvable component is reported the same way in `extract`, `verify` and `list`; `Malformation::LinkTargetTooLong`, `Violation::LinkTargetTooLarge` and `Violation::LinkTargetMissing` are removed and `Violation::LinkTargetUnresolvable` is new (#1434, #1450, #1453, #1483, #1457, #1464, #1503).
- Core: an entry left out by selection or the extension allowlist is refused when its landing lies below a file or dangling symlink; under `--strip-components` and `--flatten` only landings are judged (#1439, #1457).
- Core: a symlink entry below a symlink is `SymlinkParent`, and on Windows below an escaping destination symlink it is `EXISTING_SYMLINK`, as on Unix (#1445, #1451, #1457, #1464).
- Core: an entry below, or a directory over, a symlink whose target has a component past the host name limit is `SecurityViolation`/`EXISTING_SYMLINK` (#1450, #1464).
- Core: `OccupiedPath` has a new `role` field (`ConflictRole`) separating a conflict at the landing from one at a parent (#1456, #1464).
- Core: entry patterns with leading or trailing Unicode whitespace or control characters are refused; a class cut off after `-` (`[c-`) is `UnterminatedClass` (#1440, #1441, #1457).
- Core: archive creation refuses a bare `.bz2`, `.xz` or `.zst` output name, as it did for `.gz`, and fails closed on a source tree deeper than the process descriptor limit (#1423, #1428, #1457, #1464).

### Added

- Core: `SeekableFormat`, `TarPathKey` and `TarExtensionKind` implement `ClosedEnum`; `SeekableFormat` also `Display` (#1430, #1457).
- Tests: `verify`, `list` and `extract` parity suite, and Lean 4 executable models under `formal/` as a differential-testing oracle with an opt-in `formal` CI job (#1436, #1442, #1480, #1486, #1497, #1503).

### Changed

- Core: archive creation walks sources with `walkdir` 3 through parent descriptors on Unix; the symlink loop error text changes (#1423, #1464).
- Core: 7z `max_decoder_memory` also covers the parsed header; on Linux, `expand` extraction of a sparse TAR entry checks for cancellation about every 8 MiB (#1427, #1431, #1457).
- Core: the `zip` crate is built without `deflate64`; READMEs and ZIP docs say Deflate64 is refused (#1471, #1486).
- Core: `tar` floor is 0.4.47; a TAR header checksum summed as signed bytes is refused as ambiguous (#1426, #1464).
- Core: `vet_unwritten_parents` takes a validated `LandingName` instead of a bare `Path` (#1476, #1486).
- Dependencies: `sevenz-rust2` 0.28, `zip` 9.10, minor and patch updates, Node (`@biomejs/biome`, `@napi-rs/cli`, `typescript`) and Python tooling, and CI action bumps (#1408-#1415, #1420, #1421, #1427, #1432, #1465-#1470, #1498, #1504).
- CI: Dependabot ignores `windows-sys` 0.62+ for `/fuzz` and no longer holds `walkdir` below 3 (#1418, #1423, #1424, #1464).

### Fixed

- Core: `list` with a selection no longer fails on an over-long hardlink target of a left-out entry; `verify` refuses a symlink entry on a host that cannot create symlinks, as `list` and `extract` do (#1473, #1478, #1486).
- Core: a link whose target runs through a still-dangling archive symlink is not refused as an escape; an entry landing on a looping archive symlink gets the typed occupant outcome (#1443, #1444, #1457).
- Core: `verify` and in-memory extraction refuse a symlink target component past the host limit, as `extract` does (#1433, #1457).
- Core: `extract --allow-symlinks` no longer fails on a left-out entry below an unreadable directory (#1455, #1464).
- Core: a missing archive is `SourceNotFound`, not `UnknownFormat`, when its name does not settle the format (#1428, #1457).
- Core: compression ratio limits are compared exactly, also above 2^53 bytes (#1446, #1457).
- Core: a listed ZIP or compressed TAR that has to be decoded again is read from the handle the listing opened (#1405, #1457).
- Core: a valid ZIP with a 13-byte extended timestamp field and fewer than three flags is no longer refused (#1432, #1457).
- Core: the typed TAR refusal for a global PAX header after an extension header no longer depends on the `tar` crate version (#1426, #1457).
- CLI: the `--force` hint is no longer given for a conflict at a parent of the entry (#1456, #1464).
- Node: the README states what a `null` `args` field throws and which functions lack `maxBytes` (#1435, #1457).

### Security

- Core: TAR `list`, `verify` and `extract` refuse a PAX record whose key starts with a space or tab or holds a NUL byte (#1449).
- Core: under `tar_sparse = expand`, a GNU sparse map with more than 16384 slots is refused (`SparseMapDefect::TooManySegments`) (#1449).
- Core: ZIP entries whose Unicode Path extra field has a version other than 1 are refused (`ZipHeaderField::UnicodePathVersion`) (#1449).
- Dependencies: `serde_json` 1.0.157 (RUSTSEC-2026-0649); yanked `serde` 1.0.229 replaced with 1.0.228 (#1410, #1417).

## [0.13.0] - 2026-12-06

### Breaking

- Node: eight in-memory functions (`extractArchiveToMemory*`, `extractArchiveToCallback*`, `list`/`verifyArchiveBytesWithProgress`) take their trailing arguments as one `args` object and throw `InvalidArg` on a positional tail, unknown field or non-object; a `null` field throws (#1398, #1403).
- Core: TAR ambiguity errors are `FfiKind::TarAmbiguity { refusal }` with the new `TarRefusalKind` instead of `InvalidArchive`; exposed as `tar_refusal` in Python and `tarRefusal` in Node (#1398).
- Core: an unresolvable hardlink target (resource limits, long name, unopenable destination) reports `IO_ERROR` instead of `HARDLINK_ESCAPE` (#1398).

### Changed

- CLI: the `--json` error object carries `tar_refusal` for TAR ambiguity refusals (#1403).
- Core: a link target spelled through an alternate 8.3 name is refused as `ShortNameAlias` instead of a destination escape (#1380).
- Core: 7z key derivation is charged once per distinct key pair, and `extract` derives an encrypted header key once (#1380, #1398).
- Core: cached 7z, ZIP and TAR listing state that does not serve the extraction config is discarded and the archive reopened, in every build profile (#1403, #1406).
- Core: on Linux, `expand` extraction of an old GNU sparse TAR entry writes only its data segments (#1403).
- Dependencies: `sevenz-rust2` 0.27 (closes the GHSA-98mg 7z header cost), `lzma-rust2` 0.26, `zip` 9.9, `zstd` floor 0.14.5, yanked crates replaced and now denied, routine patch updates (#1376, #1377, #1380, #1398, #1403, #1406).
- Internal: 7z wire module, `#[expect]` replaces every `#[allow]` with a CI check, new regression tests (#1380, #1398, #1403).

### Fixed

- Node: a refused call no longer leaves an `abort` listener on the `AbortSignal`, and a bad `password` in `args` is reported before a bad `signal` (#1406).
- Windows: the 7z pre-pass and symlink traversal vet alternate 8.3 spellings before any write, and long paths no longer exhaust the spelling budget (#1380).
- Windows: creation records a directory's current modification time, not the stale one from the directory listing (#1378).

## [0.12.0] - 2026-11-25

### Breaking

- Core API: new `TarAmbiguity::SparseMap`, `SparseMapDefect`, `TarSparsePolicy` and `TarHeaderField` variants, and a `tar_sparse` field on `SecurityConfig` (#1349, #1372).
- Core API: `Violation::UnsupportedTarType` carries a `TarTypeflag` (`unsupported entry type: 'D' (0x44)`), `Violation::LinkTargetBannedComponent` carries a `LinkKind`, and `Violation::ShortNameAlias` is new (#1306, #1348, #1364).
- Core API: `Malformation::EntryNameUnreadable`, `ZipEntryUnreadable`, `ZipEntryOpenFailed` and `ZipEntryRereadFailed` carry `ZipEntryIndex` instead of `usize`; a banned component made only of ignored characters is `ConfigProblem::OnlyIgnoredCharacters`, not `Empty` (#1306, #1363).
- 7z: archives whose AES coders in one block declare different key parameters, or whose encrypted header has several AES coders, are refused; 7-Zip does not write them (#1351, #1352, #1372).
- Windows: an existing entry named by an alternate 8.3 spelling is refused in extraction and link targets (#1364).
- Permissions: `extract` honors the permission policy in TAR, ZIP and 7z: without `--preserve-permissions` a file gets its archive mode minus the umask, with it the exact sanitized mode (#1312).
- Permissions: extraction clears the sticky bit of regular files in every format, and `verify` reports a stored sticky bit on a TAR regular file as `InvalidPermissions` (#1309).
- ZIP and 7z: `list` reports the stored setuid, setgid and sticky bits (ZIP) and the mode (7z), so `verify --strict` can exit 3 on archives that passed before (#1312).
- Creation: a file whose name `--strip-prefix` empties fails `InvalidConfiguration` whether named or walked, and skips name the entry, not the source path (#1306).

### Added

- TAR: opt-in `tar_sparse` / `--tar-sparse expand` extracts old GNU sparse entries, counting the real size against the size quotas, and refuses sparse maps that readers parse differently; PAX sparse records stay refused (#1349, #1372).
- Tests: a Docker recipe runs the Linux sandbox tests with Landlock enforced under an owner-restricting umask matrix, and the serial idle-host benchmark step is documented (#1312, #1346).

### Changed

- 7z: each operation derives its own AES keys, the encrypted header is read before any key is derived, and one KDF charge walk serves admission and the runtime check (#1351, #1352, #1363, #1372).
- Core: shared poisoned-lock recovery helper, one landing check for banned components, typed `DirMode` and owner/mode predicates for staging, `AdmittedSize` as the copy ceiling, one `FileWrite` bundle and `copy_and_finish_file` for TAR/ZIP/7z writes (#1313, #1314, #1317, #1340, #1341, #1343, #1347, #1362, #1363, #1372).
- Core: TAR parses each PAX header body once per entry, the GNU volume label skip lives on `CheckedTarEntry`, and creation decides named and walked sources with one classifier that re-checks `max_file_size` on the opened file (#1306, #1309).
- CLI: tar ambiguity refusals get a matching hint, counters saturate, and a `clippy.toml` method ban lints path-based filesystem calls (#1306, #1315, #1363).
- Bindings: `exarch-python` acquires the GIL once per error conversion and `exarch-node` crate docs point to `bug-ops/exarch` (#1316, #1319).
- Lints: `clippy.toml` exempts tests from `unwrap_used`/`expect_used`, escapes use `#[expect]` with a reason, test-only helpers are `#[cfg(test)]`, and Rust 1.93-1.100 APIs replace older patterns with `[workspace.lints.cargo]` (#1286, #1309, #1318, #1344, #1347).
- Dependencies: zstd 0.14.5 (CVE-2026-124851), `zip` ~9.8 with a weekly zip-drift job, refreshed Python (`uv.lock`) and Node (`pnpm-lock.yaml`, biome 2.6.9, `@napi-rs/cli` 3.11.1) lockfiles, and routine dependency and action bumps (#1306, #1329-#1334, #1363).
- CI: Dependabot and Cargo wait 7 days after publication (with `zip-drift` and `release` overrides), a weekly `floor-vs-cooldown` job flags an unresolvable `zip` floor, `pnpm audit` and `pip-audit` (hash-pinned) run in security, weekly `npm` Dependabot updates cover `exarch-node`, `--document-private-items` rustdoc and fuzz clippy are gated, and `fuzz/Cargo.lock` follows the workspace version (#1306, #1309, #1320-#1324, #1338, #1342, #1347).
- Docs: redundant explicit link targets are removed and `CONTRIBUTING.md` documents the `cargo hack --no-dev-deps` workaround (#1306, #1345).

### Fixed

- Paths: banned components match with Unicode normalization and case folding, ignoring characters HFS+ skips, and entry paths, symlink targets and hardlink targets are also checked on their resolved location when they pass through a symlink (#1348).
- 7z: KDF work is charged against `max_kdf_work` per operation and a refusal stays in force for the rest of the operation, including blocks with several AES coders on a non-linear layout (#1348).
- 7z: extraction restores stored Unix permission bits of regular files, and a wrong password on an AES PPMd block is `wrong_password_or_corrupt` in `extract`, like `verify` (#1306).
- TAR: a PAX record whose value contains a newline is accepted when its declared length frames it, `SUN.holesdata` is refused like `GNU.sparse.*`, a GNU volume label without data is skipped, and `list` reports a local PAX `mtime` (#1291, #1306).
- Staging: owner bits are recovered on staging directories under owner-restricting umasks, the umask is reported when the directory cannot be opened, and an atomic extract always removes its staging directory (#1311, #1325, #1339, #1347).
- Tests: umask-independent creation test, `--no-default-features` integration build, and the fuzz `encrypted` target accepts an empty file only for an unencrypted entry (#1283, #1310, #1326).

## [0.11.0] - 2026-11-16

### Breaking

- MSRV is 1.100 (#1247).
- Extraction: an entry below a symlink parent that resolves outside the destination is `SYMLINK_ESCAPE` in every format and on every host (7z and `SafePath::validate` included), not `PATH_TRAVERSAL` (#1247).
- Extraction: occupied destinations get one typed refusal in every format and on every host (7z and Windows included): a file or link over an existing symlink or junction is `EXISTING_SYMLINK` (`by` set) under `--force` and `OUTPUT_EXISTS` with `conflicts [{path, symlink}]` by default; a file over a directory, a directory over a file and an entry below a file are `DestinationOccupied` (`OUTPUT_EXISTS`, Python `NotADirectoryError` for the last) instead of an untyped `IoError`; a directory entry over an archive symlink to a file is `EXISTING_SYMLINK`; the text reads "refusing to replace the existing <kind> at <entry>" (#1190, #1217, #1218, #1247).
- Extraction, Core API, CLI, Python and Node: an archive path that is not a regular file (FIFO, pipe, `<(...)`, directory, device) is refused at once as `SourceNotAccessible` in `extract`, `list` and `verify`, instead of blocking or failing with `IO_ERROR` (#1235).
- Extraction: under `ExistingFiles::Skip`, `by: archive` in a refusal is exact for the first 16 Ki landings of a run and reads `existing` afterwards (#1218).
- Creation: the walk is sorted by file name and ZIP entries carry the source mtime, so archives are byte-identical across runs and `Parallelism` modes (#1247).
- Creation: a source that changed between the walk and the read fails with the new `ArchiveError::SourceChanged` (`SOURCE_CHANGED`, Python `SourceChangedError`, Node `SOURCE_CHANGED`), and FIFOs, sockets and devices are skipped as the new `SkipKind::SpecialFile` (`special_file`) (#1213).
- `verify`: a directory entry over an earlier file or non-directory entry is a Medium `InvalidArchive` finding (WARNING: exit 0, exit 3 with `--strict`, not FAIL), and an entry below a file the archive made is a High one (#1190, #1217, #1218).
- Core API: `Violation::EncryptedEntry`/`EncryptedArchive` become `Violation::Encrypted` carrying an `EncryptionRefusal`, `PolicySetting`/`ConfigSetting` gain the repeated-path setting, and `with_password` takes `Option<Arc<Password>>` (`Password::shared` builds one) (#1247, #1272).
- Core API: `DestinationOccupied.conflicts` is `OccupiedPaths` (path plus `Option<PathOccupant>`, which is `#[non_exhaustive]`), `Violation::ReplacesSymlink`, `SymlinkParent` and `SymlinkComponent` gain `by`, `FfiDetail::Occupied` carries `FfiOccupiedPath` conflicts and `FfiDetail::ExistingSymlink` is new (#1190, #1218).
- Core API: `DestinationStep` is a closed enum (`Display` is the token, `phrase` stays public) carried by `DestinationNotAccessible` and `FfiDetail::Destination` (#1218).
- CLI: `--json` `error.conflicts` is an array of `{path, occupant}` objects, `EXISTING_SYMLINK` errors carry `error.by`, and in `sandbox` `errno` is nullable and a failed rule path is `rule_path`, not `kernel` (#1190, #1272).
- Python: `OutputExistsError.conflicts` is `list[OccupiedPath]`, `SecurityViolationError.by` is set for `EXISTING_SYMLINK`, and `Skip`, `Skipped` and `NameCollision` have public constructors and a `step` stub (#1190, #1218).
- Node: `conflicts` entries are `{path, occupant?}` objects and the security violation carries `by` (#1190).

### Added

- Core API, CLI, Python and Node: extract, list and verify password-protected ZIP (AES) and 7z archives with `Password` (`--password-file`, `--password-fd`, `--password-prompt`, Cargo feature `encryption`), with typed refusals, a `reason` field on the error, a KDF work budget, `UnverifiedReason::Encrypted` in `verify` and the distinct refusal `unusable_password` for a password that is not valid UTF-8 for a 7z (#1247, #1251).
- Core API, CLI, Python and Node: `list` marks encrypted entries of a ZIP and a 7z (`EntryEncryption`, `encrypted` in the JSON and types) (#1251).
- Core API, Python and Node: `MemoryExtractRequest::with_password` and a `password` option on the `*_to_memory`, callback, `list` and `verify` functions on bytes (#1251, #1272).
- Core API, CLI, Python and Node: opt-in `RepeatedPaths::Refuse` (`--repeated-paths refuse`) refuses an archive that writes the same path twice, as `Violation::RepeatedPath` (#1247).
- CLI: `--sandbox off|best-effort|require` adds a Linux Landlock backstop to extract, list and verify and `--json` reports it under `sandbox`; a failed `--sandbox require` is the error kind `SandboxNotEnforced`; a sandboxed extraction into a missing destination keeps the all-or-nothing stage-and-discard outcome through `StagingReservation` and `ExtractRequest::extract_reserved` (#1247, #1251).
- Core API and CLI: `Parallelism` and `create --threads <N>` compress ZIP entries on worker threads with byte-identical output (#1247).
- Core API: `OccupancyDetail` and `ArchiveError::occupancy()` expose the typed occupant details of a refusal (#1218).
- CLI: the debug-only `test-hooks` feature stalls the read at a chosen entry so the forced exit is tested end to end (#1247, #1272).

### Changed

- Dependencies: `zip` ~9.5, and new `landlock`, `rpassword` and `zeroize`; the redundant `package.homepage` is dropped (#1218, #1247, #1272, #1275).
- Core: the clippy ban on `OsStr::is_empty`, the shared ZIP error mapping, `Completeness`, RAII temp-file guards and an executor-typed parallel ZIP staging tighten internals without a behavior change (#1272).

### Fixed

- Extraction: a ZIP no longer demands the password when the selection extracts no encrypted entry (library and CLI), and the payload of skipped encrypted entries is never read (#1272).
- Extraction: a decode failure in a plain block of a mixed 7z keeps its corrupt-data classification, a raw-key encrypted 7z header is `weak_encryption_refused`, and an AES-wrapped header meets the entry-size and decoder-memory limits as a plain one does, a header over them being a quota refusal (#1251, #1272).
- Extraction: a destination below a file, a name too long under `--atomic` and a destination without search permission are typed `DestinationNotAccessible` errors naming the destination (`errno` and `filename` in Python), and a destination below a `0555` directory reports step `create` unless `--atomic` was asked for (#1218, #1235).
- Extraction: a landing on a symlink the archive made and an entry below a symlinked parent report the maker (`by`) correctly, a directory over a symlink to a directory inside the destination is accepted on every host, `l/.` over a symlink to a file is refused like `l/`, and a directory over a file whose path exceeds `PATH_MAX` is `DestinationOccupied` (#1190, #1217, #1218).
- Extraction: staged (`--atomic`, `--force`) extractions name the caller's destination in `DestinationOccupied`, and an atomic `--force` removes the replaced destination's backup through the pinned parent handle with an identity check, reporting the real cause of a failed removal (#1190, #1213).
- Extraction: in Python and Node a file over an existing symlink that points outside the destination is `OUTPUT_EXISTS` or `EXISTING_SYMLINK` as in the CLI, not `PATH_TRAVERSAL` (#1235).
- Creation: each source file is opened relative to its pinned parent without following links, verified against the walk and copied for exactly its header size (TAR and ZIP); the walk's directory metadata is reused; a followed top-level link is resolved once at walk time; a ZIP mtime after 2107 is stored as 2107-12-31 (#1213, #1218, #1272).
- `verify`: a 7z with encrypted content and a plain header is unverified with reason `encrypted` (WARNING) without a password, and a wrong password for an AES 7z block reports the refusal per entry and marks the rest of the block not verified (#1251, #1272).
- `list`: a directory entry over an earlier symlink to a directory is marked refused under `--repeated-paths refuse`, agreeing with extract and verify (#1272).
- CLI: a SIGINT or SIGTERM buffered before the interrupt window starts is acted on at once, so it cancels a run that would finish before the reader thread starts (#1280).
- CLI: occupied-destination refusals name the occupant kind and its maker and `--json` carries the destination step; the existing-symlink hint no longer tells the user to remove a symlink the archive made; `--json` lists an incomplete mark outcome in `warnings`; `--password-fd` on a descriptor that is open but unreadable says so (#1190, #1218, #1272).
- Node: a committed loader requires only bundled addons, the unsupported-platform error lists the supported platforms, and the release gate compares the packed `package.json` and layout with the committed ones (#1218, #1235, #1247).
- Python: errors pickle and the stubtest gate passes (#1218).
- Release: the npm package is packed once, the gate checks that tarball against a loader generated from `napi.targets` and its addon file names, and the same tarball is published; the GitHub release is created with `gh release` only when the tag lookup returns 404 (#1190, #1217, #1235).
- Build: `tests/tar_minefield.rs` with its corpus and `tests/cli_tests.rs` are excluded from the packages, and the `exarch-core` tests read fixtures from an in-package testkit, so the packaged tests compile (#1218, #1235, #1247, #1251, #1272).
- CI: a check fails when a tracked file states an MSRV different from `rust-version`, dependabot proposes `lzma-rust2` updates again with `sevenz-rust2`, the clippy 1.100 lints no longer fail the build, and the forced-exit and SIGINT tests wait on a ready line or the child's write instead of a fixed sleep (#1190, #1251, #1272).
- Tests: the tar-minefield corpus, upstream regressions (zip2 GHSA-66qv, cpython gh-161955 and gh-161945, libarchive, sevenz-rust2) and an AES-CTR tamper case are replayed, Node and macOS cover the existing-symlink and incomplete-mark cases, and the release-only redaction test builds `OccupiedPaths` (#1218, #1235, #1236, #1272).
- Specs: `MOC-specs.md` hints name the last change each spec is synced through (#1190).

## [0.10.0] - 2026-11-10

### Breaking

- Core API: `with_staging` and `with_existing_files` replace `with_atomic` and `with_skip_duplicates`, an empty extension allowlist refuses (`ExtensionFilter`), every `exarch_core` module is private with items re-exported from the crate root, and format handlers and creation filter functions are no longer public (#999, #1019).
- Core API: `ExcludePattern`, `ExcludeRefusal` and `ConfigProblem::ExcludePatternRefused` become `EntryPattern`, `PatternRefusal` and `ConfigProblem::PatternRefused`, and `NarrowingReason::AclHasInheritableEntries` is removed (#1024, #1065, #1081).
- Core API: `ArchiveError::rolled_back_with` wraps `Cancelled`, `OutputExists` and `DestinationChanged` in `PartialExtraction` when a staging directory is left behind, and a failed publish of plain `--atomic` returns `PartialExtraction` with cause `OutputExists` (#1019, #1129).
- Core API: `DestinationOccupied` gains `by: OccupiedBy` and an optional `destination`, `FfiDetail::Occupied` gains `by`, `DestinationNotAccessible { path, error }` with a `DestinationStep` replaces `Io` for an unreachable destination, and `FfiErrorMessage` gains `raw_os_error` (#1141, #1170, #1174, #1185).
- Extraction: a corrupt or truncated payload is `InvalidArchive` whatever the destination state, `create` refuses two sources that map to one entry name, and atomic and replace extraction need search permission on the destination's parent instead of read (#999, #1019).
- Extraction: a file or link over a directory the archive created, a directory occupant under `ExistingFiles::Overwrite` and a symlink occupant are refused with typed errors (`OUTPUT_EXISTS`, `EXISTING_SYMLINK`) instead of skipped or an untyped `IoError`; an archive's own duplicate hardlink fails as `OutputExists` (#1141, #1170, #1185).
- Entry counting and listing: `max_file_count` counts every entry in every format, `list` fails with `UnmatchedInclude` in strict mode, and `ArchiveManifest::dispositions` reports every entry with `Refuse` where it used to omit one (#1065).
- 7z: `max_decoder_memory` applies when an archive is opened, the header is capped at `max_file_count` x 256 B + 64 KiB (an archive with many entries may need a higher `--max-files`), headers using a bzip2, PPMd or BCJ coder or several coders and Deflate blocks are refused as `InvalidArchive`, and `verify` of a Deflate archive fails (#1024, #1061, #1114).
- Patterns: `ExcludePattern::matches` is false for rooted, prefixed and `..` paths, `-x '*'` is accepted, and a drive-prefixed pattern is refused on every host (#1024).
- Windows: link and hardlink targets resolve handle-relatively, so targets through `SUBST`, mapped drives, 8.3 names, volume GUIDs, `\x`, `C:x` and reparse points other than symlinks and junctions are refused, and Windows `--atomic` onto an existing empty directory fails with `OutputExists` (#1019, #1024).
- CLI: the default extract mode refuses existing files with `OutputExists` and a sorted `error.conflicts`, `--atomic` refuses a non-empty directory, and `--atomic --force` refuses `.`, `..`, the archive's directory, the working directory and `/` (#999).
- CLI: `--json` warnings are objects `{kind, message, ...}`, hints move from `error.message` to `error.hint`, host paths are exact UTF-8, `-l` out of range exits 1, and sizes in human output are labelled KiB/MiB (#1019, #1065).
- CLI: only SIGINT was handled before; extract and create now exit 130 on SIGINT, remove the staging entry and exit at once with a hint on a second signal (#1019).
- Python: Python 3.10 is dropped, 3.11-3.15 are supported and abi3 wheels target `cp311-abi3` (#1095).
- Python: `existing_files` and `staging` replace `skip_duplicates` and `atomic`, `allowed_extensions` is `None` for any and refuses `[]`, `warnings` are typed objects, and several attributes become properties or lose their defaults (#999, #1019, #1141, #1170).
- Python and Node: every function takes its arguments in one order (required inputs, config, options, specific arguments, format, progress, signal), unknown core tokens pass through instead of raising, and stored-target and widened-string getters change type (#1065, #1114).
- Node: the 23 `set*` methods become `with*`, `withExistingFiles` and `withStaging` replace `skipDuplicates` and `withAtomic`, `allowedExtensions` is `null` for any, report fields are typed string enums, counts are exact numbers, and `OUTPUT_EXISTS` `path` is optional (#999, #1019, #1065, #1170).

### Added

- Entry selection: `EntrySelection`, `PathRewrite`, `StripComponents` and include and exclude patterns shared by extract, list, verify and sinks, with `ArchiveManifest::dispositions`, `Disposition::Refuse`, glob patterns (`*`, `?`, `[...]`, whole-component `**`) and the CLI flags `--include`, `--exclude`, `--strip-components` and `--flatten` (#999, #1019, #1024, #1065).
- Staging and existing files: `Staging::{InPlace, Atomic, AtomicReplace}` replaces the CLI atomic `--force` swap with directory-identity guards, `DestinationChanged` and restore on failure, `ExistingFiles::{Skip, Overwrite, Refuse}` tracks files created by the run, and `ListedArchive::check_destination` replaces the CLI conflict pre-check (#999, #1019).
- Cancellation: `ArchiveError::Cancelled` stops extract, list, verify and create at the next entry and about every 8 MiB inside a copy, and the CLI handles SIGINT (130) and SIGTERM (143) (#999, #1065).
- ACLs and marks: atomic extraction seeds the destination ACL onto the staging root, a typed `RootAccessNarrowed` warning reports a narrowed root, and `MarkPropagation::{Never, WhenMarked}` with `--mark-propagation` copies the Mark-of-the-Web or quarantine mark (#1065, #1077, #1081, #1151).
- Volumes: `VolumeIdentity`, `ArchiveManifest::dispositions_on` and `list --destination` model volumes without file IDs; `list` accepts `--allow-symlinks` and `--allow-hardlinks`; FreeBSD and macOS tmpfs and FreeBSD `md` spools are charged to the decoder memory limit (#1024, #1077, #1146, #1151).
- Quotas and findings: `QuotaResource::{HeaderSize, HeaderEntryCount}` with their sub-codes, typed `ZipHeaderField` findings, `CreationWarning::DirectoryNotSynced`, `Violation::HardlinkTargetAmbiguous` and `ArchiveError::UnmatchedInclude` (#999, #1024, #1061).
- Core types: `ConfigSetting::CompressedMemberAllowance`, `DecodeReuse::{from_parts, limit}`, `CompressionLevel::{MIN, MAX}` and `TryFrom<RequestedLevel>`, `StagingPlace`, `LinkTargetState`, `StoredTargets`, `UnixTime`, `DispositionKind`, `DestinationState` and `OccupiedBy` so the bindings reuse core rules (#995, #1065, #1114, #1141).
- CLI: `--json` errors carry `error.hint`, `error.conflicts`, `error.io_kind` and `error.leftover_path`, and a forced exit writes one `Cancelled` document (#999, #1019, #1065).
- Python: `staging`, `existing_files`, typed warnings, errno and filename on source errors, `leftover_path`, `suspicious_entries`, `stored_targets`, `ArchiveEntry.modified` and setters for compressed-member allowance, reserved names, TAR metadata, decoder memory and solid ratio (#999, #1019, #1065).
- Node: `withStaging`, `withExistingFiles`, typed warnings, `unmatchedPatterns`, `protectedPath`, `collision`, setters for the same limits, an optional `ListOptions`, `isSafe`, `hasCriticalIssues` and compression ratio fields (#999, #1065, #1141).
- CI: weekly `zip-drift.yml`, `freebsd.yml` and `netbsd-illumos.yml` workflows, and an opt-in `zip_parallel_prototype` benchmark (#999, #1077, #1151).
- Docs and tests: specifications 023 to 026 and the new `exarch-cli` skill layout with a `skills` CI job; regression tests for GHSA-m3j8 and GHSA-w2w4, a WinRAR ZIP corpus entry and `dispositions_match_extraction` (#994, #1024, #1065, #1066, #1077, #1141, #1151).

### Changed

- Core: `indexing_slicing` and `arithmetic_side_effects` are enforced crate-wide, `fs_view` and 7z entries use minted `NodeId` and `FileIndex`, pattern lists compile into one combined set with a hash index for literals, and shared helpers replace duplicated ACL, little-endian read, errno and Win32 checks (#1074, #1077, #1081, #1114, #1129, #1141, #1170).
- Core: atomic staging is created at 0700 and published with the destination's mode, hardlink targets are stripped like entry names under selection, decoder read errors share one typed classifier, and Windows reserved names also refuse `CLOCK$`, `CONFIG$` and superscript `COM`/`LPT` (#1019, #1065).
- Core: `list` and extraction share one run-occupant rule, `check_destination(Replaceable)` reuses the opened parent directory, and a caller-supplied reader that claims more bytes than it holds fails as an I/O error (#1114, #1141, #1174).
- CLI: forced-exit and `--force` hints are resolved through core and name what cannot be replaced, and a stop after the last poll reports the result and ends by the signal (#1114, #1141, #1185).
- Python and Node: error and report fields derive from core `FfiDetail`, the compression-level message is shared, and solid-ratio and decode-reuse rules come from core (#1019, #1114, #1141).
- CI: the MSRV job checks the whole workspace on Rust 1.99.1, maturin and Python tools install from the hash-locked `uv.lock`, Node installs use `--frozen-lockfile`, and release jobs have narrowed permissions without persisted credentials (#1065, #1114, #1146, #1151, #1174).
- Dependencies: `zip` `~9.4`, `sevenz-rust2` 0.25.0, `lzma-rust2` 0.25, `flate2`, ruff 0.17.4 and several GitHub Actions (#999, #1024, #1104, #1105, #1106, #1107, #1108, #1115, #1116).
- Docs: specifications 001-024 and the constitution are synced with the implemented behavior, and `DecodeReuse::TempFile` timings, the `0311` backup on BSD and illumos and macOS RAM-disk limits are documented (#1059, #1077, #1146, #1151).

### Fixed

- Core: atomic staging is pinned and verified by descriptor, rolled back through it at any depth, and holds the destination until publication so a replaced destination is reported as `destination_changed` (#1089, #1111, #1123).
- Core: atomic extraction no longer publishes a root more permissive than the destination, keeps the mode and ACL of a destination its owner cannot read, and copies the destination ACL after the publishing rename on macOS and through a handle-relative walk on Windows (#1065, #1086, #1129).
- Core: macOS atomic extraction works under parents with inheritable `deny` entries, removes staged children that inherited `deny delete`, sweeps without a depth cap and no longer fails on FAT32 or exFAT volumes (#1086, #1089, #1129, #1170).
- Core: Windows atomic and replace staging use a protected owner-only DACL, and the mark read treats a volume without named streams as unmarked (#1123, #1129, #1170).
- Core: `--atomic --force` removes the backup of a destination with mode 0311, 0600 or 0644, refuses an undeletable destination before extracting and restores a swapped destination with `DestinationChanged` (#1019, #1089, #1129).
- Core: `list` and `verify` agree with extraction on duplicate symlinks, hardlinks with missing, escaping or ambiguous targets, repeated names and hosts without symlink creation (#1114, #1123, #1129, #1141, #1170, #1174).
- Core: a 7z header with oversized block, sub-stream or pack-stream tables and a stream map that would shift file contents are refused before extraction, and a TAR listing spool on tmpfs is charged to the decoder memory limit (#999, #1024, #1111).
- Core: a symlink over a directory under `--force` is refused with a clear error, a hardlink over a collided selection is refused, and a destination symlink to an empty directory works with `--atomic` (#999, #1146).
- CLI: a forced exit no longer blocks on a full pipe or breaks `--json` output, an inherited ignored SIGINT stays ignored, `completion` no longer panics on a closed stdout, and messages state each fact once (#999, #1019, #1077, #1123, #1141).
- Python and Node: `leftover_path` survives a cancelled progress callback (#1019).
- CI: musl wheels build with the hash-locked maturin in a digest-pinned container, `test-release` builds with LTO off under a 30 minute timeout, and the release workflow no longer restores build caches (#1123, #1129, #1141, #1170).

## [0.9.0] - 2026-11-05

### Added

- Core: request types `ExtractRequest`, `ListRequest`, `VerifyRequest`, `SinkExtractRequest`, `MemoryExtractRequest` and `CreateRequest` carry options and progress as setters, with `OutputFile`, `OutputPolicy`, `OutputFormat`, `ListedExtractOptions` and `Durability` (`Synced` default, `Unsynced`) (#828, #901, #912, #915, #931, #953, #954, #961).
- Core: `list_archive_for_extraction` and `ListedArchive` reuse the list pass's decode (gz, bz2, xz TAR up to 256 MiB; a listed ZIP stays open), and `ArchiveReader::of_stream` opens a non-seekable TAR stream (#828, #884).
- Core: `CallbackSink`, `CallbackEntry`, `extract_reader_to_callback` and the typed `CallbackError<E>` hand each verified entry to a closure; a hardlink carries its validated `SafePath` target (#842, #860, #884).
- Core: `DecodeReuse`, `ReuseLimit`, `ExtractionOptions::decode_reuse` and `SinkOptions::decode_reuse` (off by default) keep the ZIP structure-check decode so extraction decodes an entry once; the CLI gains `extract --decode-reuse <off|memory|temp-file>`, default `memory` up to 256 MiB (#857, #866, #884, #890, #894, #946).
- Core: `ArchiveError::ffi_kind()` is public, and the sub-codes `InvalidArchiveSubCode`, `SecurityViolationSubCode`, `SubCode::{Quota, ZipBomb}`, `TAR_READER`, `SEVENZ_READER` and `ZIP_READER` classify errors, with `ZipBombScope::SkippedEntries`, `SolidMemoryScope` and new `ConfigSetting` variants with `ConfigProblem::NotOneOf` (#863, #865, #889, #911, #918, #919, #930, #884, #946, #954).
- Core: `ArchiveManifest::landings`, `landing_paths` and `LandingPath`; `path_text` and `bytes_text` render names injectively; `VerificationIssue::mode`, `ProgressCallback::is_cancelled`, `ArchiveEntry::utf8_path`, `positive_from_i128`, `positive_from_f64`, `ParallelDecode::from_bytes`, `ArchiveType::is_tar` and `IntegrityCheck::budget` (#899, #921, #922, #925, #931, #933, #941, #954).
- Python: in-memory functions accept binary file objects, `extract_archive_to_callback` re-raises the callable's exception unchanged, `sub_code` and `code` on exceptions with real `OutputExistsError` and `SourceNotFoundError` classes, `create_archive(format=, overwrite=, durability=)` and `skipped` on reports (#828, #842, #865, #906, #915, #919, #953, #954, #961).
- Node: `extractArchiveToCallback` (async and sync), `AsyncIterable` TAR input, sync `WithProgress` variants, trailing `signal` with the `ABORT_ERR` code, `STREAM_ERROR` and `ENTRY_CALLBACK_ERROR` codes, `subCode`, `ioKind`, `skipped` on reports, `createArchive*` options `{ format, overwrite, durability }` and `nonUtf8EntryPath` (#842, #848, #856, #865, #906, #915, #918, #920, #925, #953, #954, #961).
- CLI: skipped entries are reported by reason in text and `--json`, and `--json` errors carry `error.sub_code` (#865, #906, #954).
- Tests: Windows Explorer, 7-Zip reparse-point and WinRAR archives in the ZIP and 7z corpus (#828, #856).

### Changed

- **Breaking**: MSRV is 1.99.1 (#951, #961).
- **Breaking**: `SecurityConfig` and `CreationConfig` are plain structs without the `Validated` typestate; limits are typed (`Limit<NonZeroU64>`, `RatioLimit`, `NonZero*`, `CompressionLevel`), zero and non-finite values cannot be built, and `CreationConfig::format` moves to `OutputFile::with_format` (#870, #876, #894, #898, #915, #946, #954).
- **Breaking**: the option and progress function variants, `Archive`, `ArchiveBuilder`, the creator traits, `extract_bytes_to_memory`, `MemoryEntry::Hardlink` and the public `EntryValidator` pipeline are removed in favor of the request types; `ArchiveFormat` is sealed, takes `self` and is not dyn-usable (#828, #859, #875, #881, #888, #897, #900, #908, #912, #954).
- **Breaking**: sizes, modes, links and names are typed: `Compressed`, `Uncompressed`, `EntrySize`, `AdmittedSize`, `RawMode`, `HardlinkTarget`, `CheckedLinkTarget`, `Extension`, `PathComponentName`, `BoundaryPath`, with `SafePath` and the validated-entry types gaining a defaulted type parameter and `ArchiveEntry::size()` limited to regular files (#861, #869, #871, #873, #879, #884, #888, #900, #907, #910, #954).
- **Breaking**: errors are typed: `SecurityViolation` carries a `Violation`, `InvalidArchive` a `Malformation` with a stable `sub_code`, `InvalidConfiguration` a `ConfigSetting` and `ConfigProblem`, plus `TarAmbiguity`, `TarTrailer`, `FfiKind` with sub-codes, `VerificationIssue` with typed fields instead of `context`, and a never-nested `Partial` inside `PartialExtraction`; Python, Node and `--json` expose them as `sub_code`, `subCode`, `setting` and `error.setting` (#846, #856, #865, #870, #872, #887, #894, #899, #910, #954).
- **Breaking**: `ProgressCallback::on_entry_start` takes an `EntryPosition`, reports are `#[non_exhaustive]` with typed `Skips` and warnings, and creation no longer reports the source root as an entry, so progress and `total_entries` drop by one per source directory (#874, #880, #904, #905, #906, #954).
- **Breaking**: `ListedArchive` carries its extraction policy and `extract` takes `ListedExtractOptions`; `list_archive_for_extraction` takes a `DecodeReuse` with library default `Memory(32 MiB)` (#857, #884, #901, #954).
- **Breaking**: creation stages its output and renames it into place, replaces an existing file atomically with its mode, refuses non-regular outputs, never archives its own output, adds about 4-10 ms of fsync per archive, and a raising progress callback cancels it and keeps the previous archive (#931, #953, #954).
- **Breaking (security)**: creation with `include_hidden = false` no longer enters hidden directories, so `.ssh`, `.aws` and `.gnupg` content is not archived (#954).
- **Breaking (security, fail-closed)**: pre-existing destination symlinks resolve handle-relatively; an absolute target is accepted through the written or canonical root only, and other aliases and re-entering targets are refused (#895, #954).
- **Breaking (security relaxation)**: the solid memory limit is checked per block, so a multi-block solid archive passes when `max_total_size` exceeds `max_block_memory` (#911, #954).
- **Breaking**: `list`, `verify` and `extract` refuse TAR constructs that readers parse differently with `InvalidArchive`: payloads on directories, symlinks and hardlinks, GNU sparse entries, signed, control-character or non-canonical size and checksum fields, non-zero header-body padding, duplicate, empty-key, over-long, `GNU.sparse.*` or `SCHILY.realsize` PAX records, stacked PAX and GNU name records, and misplaced or overriding global PAX headers (#820, #829, #837, #848, #957).
- **Breaking**: compressed TAR is read to the end of its stream and refuses a bad gzip CRC or ISIZE, a corrupt later member, a zero tail on `.tar.zst` and a tail over `max_tar_metadata_bytes` (at least 1 MiB, relaxable); members beyond `with_compressed_member_allowance` and skipped entries decoding beyond `max_compression_ratio` are refused (#848, #856, #863, #884).
- **Breaking**: `max_decoder_memory` bounds the zstd window of TAR and ZIP (at most 128 MiB), and legacy pre-v0.8 zstd frames are no longer decoded (#856).
- **Breaking**: ZIP verification refuses directory and special entries with data, undecidable deflate ranges, record signatures behind a stream end, entries hidden behind a bzip2 or zstd descriptor entry and stored descriptor entries holding nested signed descriptors, with new `ZipInconsistency`, `HiddenRegion::StreamTail`, `ZipNonRegularKind` and `ZipStreamUndecided`; `--zip-consistency ignore` skips the entry-data checks (#821, #827, #837, #848).
- **Breaking (Windows)**: extraction writes, renames and deletes go through a pinned directory handle, and a target other than Unix, WASI or Windows no longer compiles (#865).
- **Breaking (bindings)**: an entry below a dangling, looping or contained non-directory link raises `SecurityViolation`, and an unreadable creation source is `SourceNotAccessible` or `SourceNotFound` instead of `Io` (#828, #956, #961).
- **Breaking (Python)**: limit setters raise `InvalidConfigurationError`, entries are per-kind classes, non-UTF-8 paths decode with `os.fsdecode`, `SourceNotAccessibleError` derives from `OSError`, and `ReuseKind` is replaced by `DecodeReuseKind` (#899, #910, #921, #923, #925, #926, #954, #956, #961).
- **Breaking (Node)**: setters refuse out-of-range numbers, `ExarchError` pairs `code` with its properties, listing entries are unions by kind, a non-UTF-8 entry name fails with `ENTRY_NAME`, `createArchiveWithProgressSync` is removed, `CreateOptions.format` is `CreatableFormat`, and `index.d.ts` needs the `es2018` lib (#842, #910, #917, #923, #924, #925, #926, #953, #954, #961).
- **Breaking (CLI)**: `verify --strict` exits 3, zero or non-finite limits exit 1 with the JSON envelope, `list -H` needs `-l`, `-x` refuses unsupported patterns, `--banned-component` takes comma-separated values and `""` disables the list, and `ExcludePattern` refuses `?[]{}!` and edge whitespace (#871, #899, #916, #932, #938, #940, #943, #954).
- Core: extraction writes, renames, unlinks and symlinks go through a pinned directory descriptor on Unix and WASI, links resolve handle-relatively from it, and the destination root is lent to top-level entries (#842, #848, #949, #952, #961).
- Core: `--force` replaces a TAR, ZIP or 7z destination through a sibling temp file and rename, even when read-only, losing owner, ACLs and xattrs; a created file is owner-only until its exact mode is set (#819, #822, #842).
- Core: the extension allowlist runs after path validation and before quota, skipped entries no longer count against `max_total_size`, and TAR and ZIP validate a skipped entry's path like 7z (#846).
- Core: ZIP extraction decodes deflate, bzip2 and zstd entries once within the reuse limit, and entry-data checks run once at open with a bounded budget (#837, #857, #866, #884).
- Core: a hardlink to a non-regular target is `InvalidArchive`, and a target changing size during the copy is a `SecurityViolation` (#842).
- Core: `extract` refuses a landing above the host path limit through an archive symlink on every platform before creating any directory below the link (#885, #894).
- Core: an entry below a planted escaping symlink fails with `SymlinkEscape` during extraction, as `verify` reports (#846).
- Core: entry names in findings and messages render through `path_text` (`\x5C`, `\xNN`) (#925, #954).
- Performance: a single link is as fast or faster, a 30-link x 31-component chain costs about 1.2x, and deep link chains extract about twice as fast (#895, #949, #952, #954, #961).
- CLI: `extract` decodes a compressed TAR once, `--atomic` reports a refusal as a `rolled_back` partial report, `create` keeps the previous archive on failure and `--force` swaps atomically (#828, #842, #931, #936, #954).
- Dependencies: `lzma-rust2` held at 0.23 so one LZMA2 decoder is linked, `half` 2.7.1, `windows-sys` 0.61 as a Windows dependency, and Node tooling `@biomejs/biome` 2.6.5, `@napi-rs/cli` 3.10.12 and TypeScript 7.0.2 (#963).
- CI: clippy runs on `windows-latest` with `EXARCH_REQUIRE_PRIVILEGED_TESTS`, and the release-profile tests run on `main` only (#865, #886).
- Docs: specifications in `specs/` synced with the changes since v0.8.0 (#947, #948).

### Fixed

- Core: `verify` and sinks share one landing projection with `extract`, so a landing through an archive symlink is accepted by its relative length on every platform and a directory at the limit is no longer refused one byte early (#892, #903, #945, #946, #954).
- Core and CLI: a failed `create` leaves no empty archive, `--force` no longer deletes the previous archive first, and an exclude pattern such as `*.tmp` no longer empties the archive of a source under a matching directory (#916, #931, #954).
- Core: a hardlink copy takes the sanitized mode of its target, a symlink probe failing for any reason but absence refuses the link, and path containment on macOS is case-sensitive (#842, #846, #961).
- Core: `extract` and `verify` name the entry and blocking file or symlink with one category, and 7z `--force` no longer deletes the file before the replacement is decoded (#828).
- Core: small-file extraction no longer resolves every parent with `realpath`, cutting a 11-15% slowdown to about 3% (#836, #846).
- Core and CLI: `--allowed-extensions` extracts the same files from 7z, ZIP and TAR and leaves no directories for skipped entries, and a dangling or file-pointing destination symlink is refused as not relaxable (#831, #835, #846).
- Core: source read errors, listed TAR spool replay errors and ZIP reader failures keep their errno and are `Io`, entries above the host name limit are refused as in `list`, quota-refused compressed TAR entries are not decoded to the end, and `on_entry_complete` fires for every started creation entry (#858, #864, #863, #874, #882, #884, #888, #889).
- Core: a ZIP `--decode-reuse temp-file` spool on tmpfs or ramfs is charged like `memory`, and extraction of a compressed TAR into an existing directory no longer panics on WASI (#867, #888, #950, #961).
- Node: out-of-range setter values no longer wrap into an unlimited quota, and `extractArchiveToCallback` keeps the abort reason raised from `onEntry` (#860, #884, #917, #954).
- Python: an unknown creation `format` is refused with a message listing the allowed values (#955, #961).
- CLI: the create progress bar follows the entry total core reports, and `--json` messages keep archive text exact (#934, #942, #954).

## [0.8.0] - 2026-11-02

### Added

- Core: `ArchiveReader` (`detect`, `detect_stream`, `of_type`, `from_bytes`), `list_reader` and `verify_reader` process TAR and ZIP archives, and 7z for list and verify, from a reader without a filesystem path (#754, #774, #771, #787).
- Core: `extract_to_sink` with the `EntrySink` trait extracts TAR, ZIP and 7z through the same gates as path-based extraction; `MemorySink` with `MemoryLimit` collects the output in memory, and `PathModel::Portable` validates sink names for any target OS (#772, #775, #777, #778, #787).
- Core: `create_to_writer` and `ArchiveWriter::of_type` create TAR and ZIP over `impl Write` (#773, #784, #787, #790).
- Core: `list_archive`, `verify_archive`, `list_reader`, `verify_reader` and `extract_to_sink` have `_with_progress` variants that report per-entry progress (#775, #782, #787, #790).
- Core: `PartialWrites::Discarded` reports in-memory extraction errors that wrote nothing, and `create` warns about ZIP entries over the default compression-ratio limit (#800, #801, #808).
- Python and Node: `list_archive_bytes`, `verify_archive_bytes`, `extract_archive_to_memory` and `create_archive_to_bytes` / `createArchiveToBytes` work on in-memory archives, with progress callbacks (#776, #783, #784, #787, #790).

### Changed

- **BREAKING:** `extract_to_sink*` take `&SinkOptions`, `MemorySinkFull` is replaced by `SinkFull`, `ArchiveWriter::of_type` is infallible and takes `CreatableFormat`, `CreationConfig::format` is `CreatableFormat`, and `ArchiveError::ReaderFormat` and `QuotaResource::{TreeNodes, SinkCapacity}` are new variants (#774, #777, #779, #787, #794, #795, #808).
- **BREAKING:** `ArchiveError::to_ffi_message` is replaced by the consuming `into_ffi_message`; `FfiErrorMessage` holds a typed `FfiKind` and `PartialOutcome`, `error_code()` returns `ErrorCode`, and `PartialWrites` gains `ALL` and `Display` (#758, #768).
- **BREAKING:** Node errors carry `err.code` and typed `relaxableBy`, `writes`, `filesExtracted`, `bytesWritten`, `filesSkipped`, `warnings` properties; `message` loses the `CODE: ` prefix, `[relaxableBy=]` token and `| writes=` suffix, and `ErrorCode`, `PolicySetting`, `PartialWrites` and `ExarchError` are exported (#760, #768).
- **BREAKING (Windows hosts):** `PathModel::Host` applies the `Portable` component rules, so names and link targets containing `<>"|?*`, control characters or non-Unicode text are refused as `SecurityViolation` (CLI JSON `error.kind` `IoError` -> `SecurityViolation`), in Python and Node in-memory sinks too (#780, #790).
- Core: `ExtractTarget` admits files, directories, symlinks and hardlinks through typed per-kind results, and 7z uses one extraction loop for host and sink targets (#792, #793, #808).
- Core: `verify` validates against an in-memory tree with a node budget tied to `max_file_count` and `max_path_depth`, creates no temporary directory, and treats a link path that leaves the root and returns as an escape (#754, #778, #779, #771, #787).
- Core: the `xz2` dependency is replaced by `liblzma` 0.4.9, which bundles xz 5.8 instead of 5.2.5 (#763, #771).
- 7z: `sevenz-rust2` 0.24.2 (minimum version now 0.24.2); solid blocks with a stream-less entry between files are listed, verified and extracted, and a block whose file sizes do not add up to its decoded size is refused (#675, #751, #770).
- Core: `extract_to_sink` on 7z checks name lengths before any block is decoded, and a TAR whose first member name starts with `BZh` is detected as TAR (#781, #785, #790).
- Core: a directory entry over a file or a symlink, and `extract --force` over a directory or symlink, are refused with a message naming the entry in `extract` and `verify` for TAR, ZIP and 7z; the core `Io` error no longer carries `raw_os_error()` there (#765, #768, #802, #803, #808).
- CLI: a TAR extracted into a missing destination is read once and extracted atomically, and a refusal leaves nothing behind and reports `writes: rolled_back` (#799, #808).
- CLI: errors from the pre-extraction list pass carry the category hint, the unknown-format hint lists 7z, and a link escape no longer hints at `--allow-symlinks` or `--allow-hardlinks` (#759, #768, #796, #808).
- CLI: human-readable output escapes all `Default_Ignorable_Code_Point` characters in entry names, keeping variation selectors only after the character they modify (#753, #768).
- Python and Node: quota errors use the core wording `single file size`; Node progress-callback failures drop the `| progressCallbackError` marker and expose `cause`, plus `filesAdded` and `bytesWritten` on creation (#758, #760, #768).
- Internal: `exarch-cli` skill documents the TAR directory-name payload failure, `exarch.pyi` drift guard covers all Literal aliases, cleanups after #752 and #757, and Windows regression tests cover UNC and device-namespace link targets (#761, #762, #764, #766, #768).

### Security

- **BREAKING:** `EntryValidator::validate_entry` drops the `dir_cache` parameter, and `ValidationContext` loses its lifetime parameter (#816).
- Core: extraction validates every parent component below the destination on each write and no longer follows a symlink that was already there; the host directory cache is removed (#786, #816).

### Dependencies

- Bumped `lzma-rust2` to 0.24, `napi` to 3.16, `napi-derive` to 3.7, `rustix` to 1.1.6, `zip` to 9.2 and `@biomejs/biome` to 2.6.4, refreshed `Cargo.lock` and `pnpm-lock.yaml`, and applied the minor and patch updates in `fuzz` (#811, #812, #814).

### CI

- A `wasm` job builds `exarch-cli` for `wasm32-wasip1` and runs a wasmtime smoke test (#755, #771).
- Fuzz targets `sink` and `detect` cover `extract_to_sink`, the in-memory path model and reader format detection (#798, #808).
- Tests: p7zip 16.02 7z symlink fixtures and a check that hardlink member attributes never reach a symlink target (#727, #791, #790, #808).
- Bumped `taiki-e/install-action` to 2.88.1, `astral-sh/setup-uv` to 10.3.3 and `pypa/gh-action-pypi-publish` to 1.14.3 (#809, #810, #813).

## [0.7.0] - 2026-10-26

### Added

- `verify --check-integrity` decodes the payload to verify checksums, via `verify_archive_with_options` and `VerificationOptions` in the core, Python and Node (#670).
- `VerificationReport::integrity_gaps()` with typed per-reason counts and unverified entry paths, and `data.integrity_gaps` in CLI JSON, Python and Node; `UnverifiedReason::PathTooLong` and `DescriptorTail` list entries `verify` could not check (#672, #684).
- `exarch verify --allow-symlinks` and `--allow-hardlinks`, sharing one link-policy argument group with `extract` (#653).
- `ZipConsistencyPolicy` and `--zip-consistency` (also in Python and Node) enforce or ignore ZIP structure checks; `ArchiveError::ZipInconsistency` and new `IssueCategory` variants report structure findings and name collisions (#671).
- ZIP structure checks cover a prefix before the archive start, stray central and end records, descriptor overruns, headers hidden in a descriptor entry, and `xl` extra-field type divergence (#672, #684, #688, #689, #690).
- `LinkTarget` for manifest link targets, with `Unread` and `Unreadable` variants for 7z targets not read or refused (#671, #717, #718).
- `list_archive_with_options` with `ListOptions` and `StoredTargets`, and `exarch list --read-link-targets`, read 7z link targets on request (#714, #718, #723).
- 7z Unix-mode symlinks are validated through the symlink policy: `extract` creates them under `allow_symlinks`, `list` reads the target on request, and `verify` validates it under `--check-integrity` (#714, #723).
- `IssueCategory::ArchiveNote` for informational findings that need no action, in the core, CLI, Python and Node (#716, #723).
- `ParallelDecode`, `SecurityConfig::with_parallel_decode` and `--parallel-decode-memory` bound the memory of parallel 7z LZMA2 decoding (#688).
- `PolicySetting` and `ArchiveError::relaxable_by()` name the `SecurityConfig` setting that refused an entry; the CLI `--json` error envelope carries `error.relaxable_by` and Python's `SecurityViolationError` has a `relaxable_by` attribute (#741, #757).

### Changed

- **BREAKING:** `verify` API and reports: `integrity_status()` returns `IntegrityStatus` with `INCOMPLETE`; `ArchiveFormat::verify` takes `&VerificationOptions`; reports may carry archive-level issues that are not suspicious entries; `HiddenLocalHeader` carries a `HiddenRegion`; `Unverified` is renamed `UnverifiedReason` (#670, #672).
- **BREAKING:** `ArchiveManifest` and `VerificationReport` expose accessors, `ArchiveManifest::add_entry` returns `Result`, `ArchiveEntry` and `VerificationIssue` are `#[non_exhaustive]`, and report status is derived from the issue list (#624).
- **BREAKING:** `ArchiveEntry` holds one `kind: ManifestEntryKind` whose link variants carry a `LinkTarget`, and `compressed_size` is replaced by `compression: EntryCompression` (#652, #671).
- **BREAKING:** `exarch verify` drops `--check-security`; `integrity_status` is `SKIPPED` in the CLI, Python and Node unless integrity is requested; `verify` of a solid 7z archive without `--allow-solid-archives` exits 1 (#624, #672).
- **BREAKING:** `verify` validates links against an in-memory model of the extracted tree, fails entries the host cannot extract (entry under a file, hardlink to a directory, components over 255 bytes, paths over 4096), folds names per host and reports `NameCollision`; over-long paths and link targets are rejected by `list` and reported by `verify` (#653, #671, #672, #684).
- **BREAKING:** `ArchiveError::ZipBomb` wraps `ZipBombDetails` with `ZipBombScope::{Entry, SolidBlock}` and a derived `CompressionRatio`; an entry claiming data from zero compressed bytes is `ZipBomb` instead of `InvalidArchive` (#653).
- **BREAKING:** ZIP `extract`, `list` and `verify` reject archives whose headers disagree or hide data, unless `ZipConsistencyPolicy::Ignore` is set: local versus central headers, stray central or end records, descriptor overruns, hidden headers in stored descriptor entries, and `xl` type divergence; `ZipHeaderField::Unrecognized` and `Unparseable` move to `ZipInconsistency::HeaderUncomparable` (#671, #684, #688, #689, #690, #728).
- **BREAKING:** ZIP rejects entries with a method other than Stored, Deflate, Bzip2 or Zstd at open, rejects absolute and `..` names by default like TAR (`--allow-absolute-paths` now applies), and treats an empty name or NUL byte as `SecurityViolation` (#652, #653, #717).
- **BREAKING:** ZIP `verify` counts raw central directory records and a count over `max_file_count` is `QuotaExceeded`; entry names are split by exarch with a direct `typed-path` dependency (#671, #700).
- **BREAKING:** TAR readers decode every gzip member, bzip2 stream and xz stream, accept only a zero tail and reject empty input; with integrity requested, undecodable TAR content is an error; `open_tar_*` return `TarArchive<Box<dyn Read + Send>>` and `open_tar_xz` takes a `SecurityConfig` (#624, #652, #670, #672).
- **BREAKING:** TAR `list` and `verify` refuse FIFO, device, socket and unknown typeflag entries and entries with an empty name, as `extract` does; a file entry with a directory name and a payload is `InvalidArchive` (#717, #721, #728, #744, #752).
- **BREAKING:** 7z `list`, `verify` and `extract` fail with `SecurityViolation` on a FIFO, socket, device, undefined Unix type, a mode that contradicts the entry kind, a reparse-point entry, a Unix symlink without `allow_symlinks`, or an empty name; 7z directories with the reparse attribute are listed as symlinks (#653, #708, #710, #715, #717, #723).
- **BREAKING:** 7z link targets: `StoredTargets` defaults to `Skip`, `verify --allow-symlinks` warns unless `--check-integrity` reads targets, a non-UTF-8 target is `InvalidArchive`, and `extract` decodes each block once so a refused target is a `PartialExtraction` (#714, #718, #723, #724).
- **BREAKING:** TAR and ZIP `extract` and `verify` refuse a link target that leaves a directory the archive creates later; targets with unresolvable `..` are rejected in all formats; 7z does the same even when the directory comes first (#714, #723).
- **BREAKING:** `max_file_count` counts symlinks and hardlinks in `extract`, and `ValidatedEntryType::Hardlink` carries a `counted: EntryCount` (#719, #724).
- **BREAKING:** The 7z anti-item finding moves to `IssueCategory::ArchiveNote` and `IssueCategory::is_security` is `false` for it (#716, #723).
- **BREAKING:** On Windows, path components with a trailing dot or space or a `:` are rejected as `SecurityViolation`, link targets get the same component checks, and `LinkTarget::classify` takes a `LinkKind` with host-specific limits (#653, #672, #700).
- **BREAKING:** `ArchiveError::SecurityViolation` gains `relaxable_by` and is `#[non_exhaustive]` (build it with `violation` or `relaxable_violation`); `FfiErrorMessage` is `#[non_exhaustive]`; a relaxable Node `SECURITY_VIOLATION` message starts `SECURITY_VIOLATION: [relaxableBy=<id>] ...` (#741, #757).
- **BREAKING:** `ArchiveError::PartialExtraction` carries `PartialWrites`; a symlink over a symlink with another target under overwrite fails with `Io` instead of `SymlinkEscape`; the Node error message gains `| writes=...` (#735, #747, #752).
- **BREAKING:** `SecurityConfig` gains `parallel_decode`, `max_decoder_memory` (default 256 MiB, `QuotaResource::DecoderMemory`) and a 7z `max_solid_compression_ratio` (Rust API only); `create_tar_with_progress(output, codec, ...)` replaces the per-codec functions and `creation::CompressionLevel` is removed (#652, #688).
- **BREAKING:** Node report enum fields are typed string unions in `index.d.ts` and Python report getters are annotated with `Literal` (#624).
- CLI escapes control and Unicode format characters, including bidirectional controls, in entry paths, link targets and other human-readable output; `SecurityViolation` hints name only the flag that admits the entry (#741, #745, #749, #752, #757).
- `zip` 9.1.0: ZIP creation reuses one DEFLATE compressor, cutting allocation for 500 x 1 KB files from ~207 MB to ~1 MB; ZIP64-directory consistency limitation now applies only to archives written before 9.1.0 (#50, #667, #700).
- 7z `extract` bounds multi-threaded LZMA2 decoder memory (96-98% lower peak) and decodes LZMA2 runs on worker threads within that bound; 7z `extract` follows archive order; ZIP `list` and `verify` are 2-3x faster through a windowed header reader (#672, #688, #728).
- `verify` pre-flight listing is a `ListPass` type instead of a `SecurityConfig` flag, and root-entry decisions come from one `EntryPath` and `NodeKind` (#704, #705, #709).
- Dependencies: `zip` 9.1.0 (floor 9.0.5 excludes versions with unpatched read-path vulnerabilities), `sevenz-rust2` 0.24, `zstd` 0.14, `pyo3` 0.30, `napi` 3.14, `smallvec` 1.16; `deny.toml` bans duplicate versions with scoped exceptions (#570, #584, #607, #608, #618, #620, #652, #700).
- Internal: ZIP census shares one extra-field walker and signature search, `sevenz.rs` is split into modules, the raw ZIP builder moves to the unpublished `exarch-testkit` crate, and `.TAR.GZ` stems and suspicious extensions are matched case-insensitively (#624, #694, #695, #696, #728).

### Fixed

- `verify` reports what `extract` refuses: a symlink over an earlier file, a dangling link used as a parent, a hardlink under it, solid policy, decoder memory, unknown coder, encrypted content and interleaved 7z blocks, as `SecurityViolation` where applicable (#656, #672, #726, #733).
- `verify` skips the mode of symlink and hardlink entries, no longer reports a false `SymlinkEscape` for a repeated symlink, binds ZIP findings to the right entry, and models overwrite conflicts; a symlink over a symlink is skipped by `extract` and never re-pointed under `--force` (#692, #702, #735, #736, #748, #750, #752, #757).
- `verify` validates hardlinks through `HardlinkTracker` and reports policy violations as `IssueCategory::SecurityPolicy`, failing `security_status` (#652).
- ZIP `extract`, `list` and `verify` accept a `./` or `.` root directory entry; ZIP, TAR and 7z reject a root entry that is not a directory or has a payload (#698, #701, #702, #703, #706, #709).
- 7z `extract`, `list` and `verify` classify entries with one shared classifier and skip anti-items, with one warning for `extract` and an informational finding for `verify`; a reparse-point entry is refused before any write (#707, #708, #710, #713, #717).
- 7z `extract`: refuses a header with streams but no files info instead of panicking, a block whose stream count disagrees with its files, and a stream-less entry between a block's files; drains skipped solid entries so the next is not corrupted; reports path traversal and quota breaches with their typed error; opens the header once (#672, #652, #720, #728, #740, #742, #743, #746, #752).
- 7z solid blocks are checked as a whole against `max_solid_compression_ratio`, the last block counts only the pack streams its coders consume, and `max_compression_ratio` applies to non-solid archives in `extract` (#624, #652, #684).
- ZIP, 7z declared compressed sizes are validated against the archive length when opened; ZIP I/O errors from the trailing directory probe are no longer lost; error classification uses typed upstream variants and keeps the 7z I/O kind (#624, #652, #672).
- `extract --atomic` no longer reports items written after rollback; JSON `partial_report` gains `writes` (`kept` or `rolled_back`) (#725, #728).
- `exarch create` TAR headers store permission bits only, so `list --long` matches ZIP and system tar (#652).
- Windows reserved device names are rejected, with a Rust-only opt-out `AllowedFeatures::windows_reserved_names` and a public `is_windows_reserved_component` (#652).
- `exarch-node` size getters clamp values above `i64::MAX`; its `napi` config uses `binaryName` and `targets` with the `aarch64-unknown-linux-gnu` target; `index.d.ts` doc comments match the runtime strings (#583, #697, #728).
- Documented that a `strip_prefix` mismatch is ignored, not an error, and that an all-zero tail after the last zstd frame fails `verify --check-integrity` (#609, #699, #706).

### Security

- Bumped transitive `js-yaml` in `exarch-node`'s dev toolchain from 4.3.1 to 5.4.2, fixing a CPU-exhaustion DoS in YAML merge-key handling (GHSA-2883-xcg3-v3hh) (#571).

### CI

- Added a `cargo-fuzz` harness for `tar`, `zip`, `sevenz`, `safe_path` and `extract_archive` (compile check plus weekly run) and `fuzz/oss-fuzz/` scaffolding; the scheduled job targets `x86_64-unknown-linux-gnu` (#585, #590, #616).
- Pinned every GitHub Actions reference in `ci.yml` and `release.yml` to a commit SHA, with a `pin-check` job that fails on unpinned `uses:` (#585, #624).
- Smoke-test the `exarch-rs` napi addon under Bun and Deno (#579).
- CI fails when the generated Node.js `index.d.ts` is out of date, and `@napi-rs/cli` is pinned (#652).
- Wired the orphaned root-level `tests/cve/` and `tests/security/` suites into `crates/exarch-core/tests/security/` (#590).
- ZIP structure corpus covers Java, Windows, Go, Python unseekable, `bsdtar`, Info-ZIP and `7z` streaming producers; added 7z BCJ2 bound fixtures and `scripts/sevenz-differential.sh` comparing exarch, `bsdtar`, `7z` and `7zz` (#672, #688, #722, #728).
- The extraction benchmark no longer panics on the 7z large-file fixture, and bz2, xz and zst benchmarks were added (#652).

## [0.6.1] - 2026-09-02

### Security

- **Case-insensitive containment check accepted a sibling of the destination root sharing a name prefix on macOS/Windows (GHSA-wcmx-7f9h-5mv5)**:
  `paths_start_with` (`crates/exarch-core/src/types/safe_path.rs`), used by `SafePath`'s macOS/Windows
  containment check, compared paths as raw lowercased strings, so `/tmp/destevil` was wrongly treated as
  contained within `/tmp/dest` (`"...destevil".starts_with("...dest")` is true with no component
  boundary). The check now compares `Path::components()` pairwise, case-folding each segment, matching
  the already-correct non-macOS Unix behavior except case-insensitively.

### Changed

- **BREAKING: Bumped MSRV from 1.96.0 to 1.98.0 (#558)**: raises the minimum supported Rust
  version across the workspace. Downstream consumers pinned to an older toolchain must upgrade
  before taking this release. `rust-version` in the root `Cargo.toml`, the MSRV job in
  `.github/workflows/ci.yml`, `clippy.toml`, and all README/CONTRIBUTING/spec references were
  updated accordingly. Also replaced all `path.as_os_str().is_empty()` call sites with the
  newly-stabilized `Path::is_empty()`.

- **`exarch-cli`'s output-formatter and progress-selection code took separate `verbose: bool, quiet: bool`
  parameters, allowing the nonsensical `verbose: true, quiet: true` state and, in `extract`, resolving it
  inconsistently between the formatter (quiet-wins) and the progress reporter (verbose-wins) (#550)**:
  `output::create_formatter`, `HumanFormatter::new`, `HumanFormatter::with_writers`,
  `commands::extract::execute`, and `commands::create::execute` now take a single `output::Verbosity`
  (`Quiet` | `Normal` | `Verbose`) instead, resolved once via `impl From<&cli::Cli> for Verbosity` in
  `main.rs` and threaded through every call site. `--verbose`/`--quiet` remain independent `clap` flags
  with `conflicts_with` on `--quiet`; that check only rejects the pair when both land in the same
  `ArgMatches` level (e.g. `exarch list --verbose --quiet`), so a split-level combination such as
  `exarch --verbose extract archive.tar.gz out --quiet` still parses with both `true` —
  `Verbosity::from_flags` resolves that case deterministically to `Quiet`, the same tie-break the
  formatter already used.

  **Behavior change**: `extract`'s progress reporter previously selected `VerboseProgress` whenever
  `--verbose` was passed, even together with `--quiet` (verbose-wins), while the formatter suppressed the
  summary (quiet-wins) — so `--verbose extract ... --quiet` printed per-entry progress lines but no
  summary. Both now consistently resolve to `Quiet` (no progress output, no summary) through the same
  `Verbosity` value.

- **`exarch-cli`'s `--atomic --force` swap path now bundles the pinned temp directory's
  `pin`/`name`/`id`/`parent_display` identifiers into a `TempOrphanRef` struct (#538)** instead of
  threading the same four parameters through `move_destination_to_backup` (7 params, down to 4) and
  `describe_final_swap_failure` (7 params, down to 4) to reach each of the six
  `disclose_if_orphaned` call sites individually. No behavior change.

- **Sanitized file permission modes are now a distinct type, `SanitizedMode` (#549)**:
  `security::sanitize_permissions` returns `SanitizedMode` instead of a plain `u32`, and
  `ValidatedEntry::mode()`, `EntryValidator::validate_entry()`'s sanitized output, and
  `formats::common::create_file_with_mode`/`extract_file_with_permit` now take `Option<SanitizedMode>`
  instead of `Option<u32>`. `SanitizedMode` can only be constructed by `sanitize_permissions`, so an
  unsanitized mode read from an archive header can no longer reach permission-setting code by mistake —
  the invariant is enforced at compile time instead of only in a doc comment. Call `.as_u32()` to
  recover the raw mode.
- **Six public enums expected to grow variants before v1.0.0 are now `#[non_exhaustive]` (#551)**:
  `ArchiveError`, `QuotaResource`, `formats::detect::ArchiveType`, `formats::compression::CompressionCodec`,
  `inspection::report::IssueCategory`, and `types::entry_type::EntryType`. (`creation::walker::EntryType`
  is `pub(crate)`-only and not part of this change — the attribute would have no effect on a type that is
  never nameable outside this crate.) Downstream crates matching on the six public enums exhaustively now
  need a wildcard arm; `exarch-cli`, `exarch-python`, and `exarch-node` have been updated accordingly.

- **Bumped `sevenz-rust2` from 0.21.4 to 0.21.5, pulling in a transitive `lzma-rust2` bump from
  0.18.0 to 0.19.0 (#548)**: `sevenz-rust2` 0.21.5 batches AES-CBC block decryption, a 7z-extraction
  performance improvement on AES-encrypted archives — currently unreachable in `exarch-core`, since
  every call site uses `Password::empty()` and encrypted 7z archives are rejected before decryption
  is attempted, so this is a forward-looking perf improvement rather than an observable behavior
  change. The transitive `lzma-rust2` bump picks up the out-of-bounds LZ encoder fix that actually
  landed in 0.18.1 (upstream #107, an encoder-only panic on single-stream encodes above roughly
  2 GiB); 0.19.0 itself minor-bumped separately to add sans-I/O LZMA1/LZIP decoders (upstream #109).
  `lzma-rust2`'s encoder surface is unreachable in `exarch-core` today, since 7z archive creation is
  unsupported, so the encoder fix is defense-in-depth for a currently-dormant code path. Only
  `Cargo.lock` changes; `sevenz-rust2 = "0.21.4"` in `Cargo.toml` is left as-is since the caret
  requirement already admits 0.21.5.

- **Bumped `sevenz-rust2` from 0.21.5 to 0.22.2 (#561)**: no RUSTSEC advisory or CVE prompted this
  bump; `cargo audit`/`cargo deny check` report no regression. `Cargo.toml`'s pinned requirement
  was updated to `"0.22.2"` alongside `Cargo.lock`.

## [0.6.0] - 2026-08-04

### Security

- **Reviewed and confirmed the symlinked-destination-root policy outside `--atomic --force` (#533)**:
  following GHSA-x8wr-7ww2-c94x's fix restricting `--atomic --force` (below), we audited whether the
  same rejection should extend elsewhere. It does not: `DestDir::new`/`new_or_create` — used by plain
  `extract` and by the Rust/Python/Node APIs — continue to accept a symlinked destination root and
  resolve it via `canonicalize()`, matching `tar -C`/`unzip -d`, with containment unaffected since
  every extracted path is still validated against the canonical root. (`--atomic` without `--force`
  also reaches `DestDir` unchanged, but a symlinked destination there still fails end-to-end with an
  I/O error at the later rename step — a pre-existing, separate limitation, not a rejection this
  change introduces or a case this policy needed to cover.) Documentation and test change only; no
  runtime behavior changes.

- **`extract --atomic --force` resolved the destination-swap rename/remove sequence by path on every
  call, leaving a TOCTOU window where replacing an intermediate path component with a symlink
  mid-extraction could redirect the swap outside the intended destination (#526)**:
  `run_atomic_force_extraction` (`crates/exarch-cli/src/commands/extract.rs`) now pins the
  destination's parent directory with an open file descriptor (`commands::atomic_swap::PinnedDir`,
  Unix only) once, and performs every subsequent rename/remove `*at`-relative to that descriptor
  instead of re-walking the path, closing the window for any *intermediate* path component. A
  `dev`/`ino` identity recheck immediately before the destructive swap narrows — it does not close —
  the much smaller remaining window around the *final* component itself changing between the initial
  snapshot and the swap; a mismatch aborts the swap with a distinct error instead of proceeding.
  Non-Unix targets keep the previous path-based behavior (documented residual, not a regression:
  symlink creation is a privileged operation on Windows). Adds `rustix` (already present transitively
  via `tempfile`/`xattr`) as a direct, Unix-only dependency of `exarch-cli`.

  **Behavior change on Unix**: `--atomic --force` now requires read permission on the destination's
  parent directory for every invocation, including when the destination does not yet exist (needed to
  obtain a real directory file descriptor; there is no portable Unix equivalent of Linux's
  permission-free `O_PATH` for this). It does **not** require read permission on the destination
  directory itself — the identity recheck uses `statat`, which needs only search permission on the
  already-open parent.

- **`extract --atomic --force` followed a destination that was itself a symlink (GHSA-x8wr-7ww2-c94x)**:
  the destination was resolved by path — `exists()`, `is_dir()`, then `canonicalize()` — and the swap's
  parent and entry name were both derived from the *canonicalized* result, so a symlink at the
  destination silently retargeted the swap at the directory it pointed to. Because the swap ends in
  `remove_dir_all` on the displaced backup, this destroyed the redirected directory's original
  contents: attacker-directed destructive replacement of any directory writable by the invoking user,
  requiring only write access to the destination's containing directory and no race to win. The
  destination's parent is now canonicalized and pinned by a file descriptor, while the destination's
  own name is taken lexically and never canonicalized; its type is checked with `statat(SYMLINK_NOFOLLOW)`,
  so every check and every rename names the same entry inside the same pinned parent.

  **Breaking change**: `--atomic --force` onto a destination that is itself a symlink (or, on Windows,
  a junction or other reparse point) is now rejected on all platforms — pass the resolved target path
  instead (`--atomic --force "$(readlink -f /path/to/link)"`). Symlinked *intermediate* path components
  remain supported, and a destination that is a symlink to a regular file now reports the symlink error
  rather than #525's "not a directory". **Scope**: only `--atomic --force` performs this swap and only
  it applies this restriction; plain `extract`, `--atomic` without `--force`, and the Rust/Python/Node
  APIs still resolve a symlinked destination root through `DestDir` (see #533).

- **`PartialExtraction`-wrapped errors lost their category-specific HINT text (#527)**:
  `convert_extraction_error` (`crates/exarch-cli/src/error.rs`) special-cased
  `ArchiveError::PartialExtraction` with an early return that discarded the per-variant `match` below
  it entirely, replacing every category-specific HINT (e.g. `--allow-symlinks`, or the "cannot be
  relaxed via any policy flag" wording for forged-size violations) with `PartialExtractionContext`'s
  generic one. It now recurses into `convert_extraction_error` for the wrapped source first, then
  layers `PartialExtractionContext` on top as additional context — preserving both the HINT and (for
  the variants whose CLI-authored context does not itself re-embed the inner error's data) the #204
  guarantee that the inner error text appears exactly once in `{:#}` output.

- **ZIP extraction trusted the archive-declared uncompressed size for zip-bomb ratio detection and
  quota reservation, but never verified it against what decompression actually produced
  (GHSA-5j8q-wxg5-hj4r)**: `formats/zip.rs`'s `ZipEntryAdapter::get_sizes` reads `uncompressed_size`
  straight from the entry's local/central-directory header — attacker-controlled bytes — and that
  same declared value fed both `security::zipbomb::validate_compression_ratio` and
  `QuotaTracker::reserve` before a single byte was decompressed. The actual copy
  (`copy::copy_with_buffer`, invoked from `formats::common::extract_file_with_permit`) then read from
  the real DEFLATE-decompressing stream in a loop with no ceiling tied to the declared/reserved size,
  so a ZIP entry declaring a small `uncompressed_size` alongside a real DEFLATE stream that inflated
  to a much larger payload extracted successfully, writing far more than the configured
  `max_file_size` to disk with no warning. `copy_with_buffer` now takes the declared size as an
  `expected_size` parameter and enforces it as a hard streaming ceiling — checked after every
  buffered read, not only at the end — aborting with `ArchiveError::SecurityViolation` the instant
  actual bytes exceed it, and rejecting a short stream (fewer bytes than declared) the same way once
  EOF is reached; a legitimate encoder never lies about this, so the post-copy check is exact-match,
  not a tolerance. (`SecurityViolation` rather than `QuotaExceeded`, deliberately: `expected_size` here
  is the archive's own possibly-forged size, not `config.max_file_size`, so a quota-shaped error would
  carry the CLI's "raise --max-file-size" hint — wrong advice for a metadata mismatch.)
  `extract_file_with_permit` (shared by TAR and ZIP) wraps the write in a `TempFileGuard` so an aborted
  copy removes the file it created instead of leaving a partial one on disk; when overwriting a
  pre-existing destination (`--force`, `skip_duplicates = false`) the guard is not armed, since that
  path already truncates the destination in place before any size check runs and deleting the
  now-truncated file on abort would only destroy more of what was there, not less.

  7z's two write paths (`write_file_direct`, `write_file_with_permit`) previously bypassed
  `copy_with_buffer` entirely via `std::io::copy`; both now route through it with `entry.size` as the
  declared size. TAR (via the `tar` crate's `Entry` reader) and 7z (via `sevenz-rust2`'s bounded
  reader) already cap how many bytes a single entry's reader yields to its own declared size upstream,
  so for those two formats the new ceiling is defense-in-depth against a future upstream regression
  rather than closing a live vulnerability the way it does for ZIP — only the short-stream/mismatch
  direction of the new check is reachable through them today. Applying it uniformly still closes the
  structural gap (no format-specific patch needed if that upstream guarantee ever changes) and keeps
  all three formats' extraction paths consistent.

- **`exarch-core`: 7z's `skip_duplicates = false` path silently replaced a pre-existing symlink at
  the destination instead of rejecting it, and quota was reserved before the duplicate-skip
  decision (#477, #478)**: the #468 fix below (`skip_duplicates.symlink_metadata()`) closed the
  duplicate-*detection* gap for `skip_duplicates = true`, but as that entry's own text noted,
  `skip_duplicates = false` was left unresolved and tracked separately here. `process_entry_inner`
  now `lstat`s the destination via a shared `lstat_dest` helper before doing anything else with it:
  with `skip_duplicates = false`, a symlink there (dangling or live) now fails with the same `ELOOP`
  I/O error TAR/ZIP's `O_NOFOLLOW` open produces, instead of `write_file_with_permit`'s
  temp-file-then-`rename` silently unlinking and replacing it — `rename(2)` itself never followed
  the symlink even pre-fix, so this was a silent-replacement bug, not a symlink-escape (content
  never wrote through the link to its target). A regular file or directory at the destination is
  still overwritten as before; only a symlink is now rejected. Separately, quota (`reserve_file`,
  a new `EntryValidator` method mirroring the existing `reserve_hardlink`) is now reserved *after*
  this check and after the duplicate-skip decision, not before: previously every entry's quota was
  reserved unconditionally via `validate_entry` before the destination was even inspected, so an
  entry skipped as a duplicate permanently consumed its file-count/byte-size allotment (`QuotaPermit`
  has no `Drop` impl to release it). Both fixes apply identically to `SevenZArchive::extract`'s Step
  1 pre-validation pass, which previously used neither check, so a symlink-at-destination or a
  since-skipped duplicate could pass pre-validation and only fail (or over-consume quota) partway
  through the later extraction pass. New `EntryValidator::validate_entry_path` splits path
  validation out of `validate_entry` so callers needing the destination path before deciding on
  quota (7z's duplicate check, mirroring `reserve_hardlink`'s existing decoupling for hardlinks) no
  longer have to reserve quota just to get it.
- **A pre-planted symlink at a predictable/checked destination path bypassed a `Path::exists()`-style
  duplicate check, and the subsequent non-exclusive write followed it outside the extraction root
  (#471, #467)**: two more instances of the vulnerability class fixed for TAR/ZIP's normal-file
  write path in #459 below, found in the two write paths that fix did not cover. In 7z's
  `write_file_with_permit` (`formats/sevenz.rs`), the temp-file-then-rename write path derived its
  temp file name from the process PID and a per-process monotonic counter — predictable — and opened
  it with a plain `File::create`, which follows an existing symlink (dangling or not) instead of
  refusing it; fixed by opening with `OpenOptions::create_new`, retrying with a fresh counter value
  on `AlreadyExists` up to `MAX_TEMP_FILE_CREATE_ATTEMPTS` (8) times. In TAR's `create_hardlink`
  (`formats/tar.rs`), `Path::exists()` returns `false` for a dangling symlink at the hardlink's
  destination, so a pre-planted one bypassed the duplicate-detection check entirely, and the
  subsequent `std::fs::copy` followed it; fixed by opening the destination with
  `OpenOptions::create_new` first — folding the duplicate check into the `open()` call itself — then
  copying the hardlink target's content into the already-open handle via a new
  `common::copy_file_content_with_permit`, which replaces the now-removed path-based
  `common::copy_file_with_permit`. Both fixes share a new `common::TempFileGuard` RAII cleanup type
  (hoisted out of `formats/sevenz.rs`, previously private to that module) so a fallible step between
  file creation and the operation's success point does not leave a partial artifact behind on the
  error path. Both preconditions require an attacker-writable destination directory, not a malicious
  archive alone. `create_hardlink`'s *read* side had a narrower version of the same class: hardlink
  targets are validated for containment in a first pass (`HardlinkTracker::validate_hardlink`,
  resolving on-disk symlinks as of that point in time) but the two-pass design defers actually
  reading the target to a later, second pass with nothing re-validating it in between — a plain
  path-based `File::open`/`std::fs::metadata` in that second pass would silently follow whatever
  ended up at the target path by then, which an attacker with write access to the destination could
  swap out after the first pass validated it (TOCTOU, not an unconditional read: a symlink present
  *before* the first pass runs is already rejected there, per #116). The same path-based `stat`
  also left quota sizing vulnerable to the same swap, independent of the read TOCTOU (bypassing
  #426's per-hardlink accounting). Both are closed by a new `common::open_no_follow`, which opens
  the target exactly once with `O_NOFOLLOW` (Unix), so any symlink present by the second pass
  fails the open instead of being followed; `copy_file_content_with_permit` now takes that
  already-open handle instead of a path, and the quota reservation is sized from the same handle's
  `fstat` rather than a separate `stat` call. A symlink at the target is not automatically treated
  as an attack, since it is a legitimate archive shape for a hardlink's target to be a symlink
  created earlier in the same extraction (already first-pass-validated): on `open_no_follow`
  returning `ELOOP`, `create_hardlink` re-runs the first pass's own `resolve_through_symlinks`
  containment check against the current on-disk state and, if it still resolves inside the
  destination, opens the resolved path instead of failing outright.
- **Dangling symlink at the extraction destination bypassed the duplicate-check and allowed
  writing outside the destination root (#459, pre-existing, TAR and ZIP)**: the duplicate-existence
  check used `Path::exists()`, which follows symlinks and returns `false` for a dangling one. A
  symlink already present at the destination path — planted by something other than the archive
  being extracted, since `SafeSymlink::validate` already prevents an in-archive symlink entry from
  escaping `dest` — was therefore treated as "no duplicate," and a plain `File::create` followed
  the link, writing the entry's content outside the extraction root. Fixed by opening the
  destination file with `O_EXCL` (via `OpenOptions::create_new`, already required for the
  `skip_duplicates=true` duplicate-detection path) and, on Unix, unconditionally with `O_NOFOLLOW`
  (`OpenOptionsExt::custom_flags`): both reject an existing symlink, dangling or not, instead of
  following it, closing the escape on both `skip_duplicates` values (the `skip_duplicates=false`
  overwrite path previously had no protection at all). Added regression tests planting a dangling
  symlink at the destination path before extraction for both `skip_duplicates` settings.
  Precondition is an attacker-writable destination directory, not a malicious archive alone.

- **File permissions were applied via a path-based `set_permissions()` after `open()`, reopening a
  TOCTOU window (#460)**: the same `formats::common::create_file_with_mode` helper enforced the
  sanitized (setuid/setgid-stripped) mode with `std::fs::set_permissions(path, ..)`, which
  re-resolves `path` from the filesystem root rather than operating on the already-open file
  descriptor, letting a concurrent attacker swap the path for a symlink between `open()` and
  `set_permissions()`. Switched to `File::set_permissions(&file, ..)`, which applies the mode via
  `fchmod` on the open descriptor and cannot be redirected by a later filesystem change.

- **`list` accepted NUL bytes, empty targets, and missing targets that `extract`/`verify` already
  rejected (#430)**: `list_tar_entries` and `list_zip_reader` validated entry paths for path
  traversal but not embedded NUL bytes, unlike `SafePath::validate` (used by `extract`). For TAR,
  this meant `exarch list`/`list_archive` silently returned a NUL-containing path as an ordinary
  entry instead of rejecting the archive. ZIP was affected differently: the `zip` crate's own
  `enclosed_name()` already rejects a NUL-containing name under the default configuration, so that
  case was already rejected pre-fix — just via the wrong mechanism (`PathTraversal`, from
  `enclosed_name()` returning `None`, rather than a NUL-specific error). Only ZIP's
  `allow_absolute_paths` fallback path — which reads the raw entry name directly, bypassing
  `enclosed_name()` — was genuinely silent pre-fix, the same way TAR was unconditionally. The same
  asymmetry existed for symlink/hardlink targets
  relative to the checks `extract` gained in #424: an empty or NUL-containing target, or (TAR
  only) a symlink/hardlink entry with no target at all (`link_name()` returns `None` — no ustar
  linkname field and no PAX `linkpath` override), was silently accepted by `list`. `list_tar_entries`
  and `list_zip_reader` now reject a NUL byte in the entry path (checked before path-traversal, in
  both formats, for consistent ordering), and a new `validate_link_target` helper (mirroring
  `SafeSymlink::validate`/`HardlinkTracker::validate_hardlink`'s wording, though it only checks
  emptiness and NUL bytes — it does not give `list` full parity with `extract`'s target validation)
  rejects an empty or NUL-containing `symlink_target`/`hardlink_target`; `list_tar_entries`
  separately rejects a `None` link target with the same `InvalidArchive` message `extract` uses
  (`"symlink missing target"` / `"hardlink missing target"`). 7z listing was not changed:
  `sevenz_rust2::Archive::read` decodes each entry name as UTF-16 and stops at the first zero code
  unit while parsing the header, so an embedded NUL cannot reach `list_sevenz_archive` in the first
  place.
  **`verify_archive`'s report-based behavior is preserved**: `verify_archive` lists the archive as
  a pre-flight step before building its report, and `verify_entry` already had its own working
  graceful handling for all of the above (a NUL-byte entry path via `validate_path`, and an empty/
  NUL/missing link target via `validate_symlink`/`validate_path`, added in #424) — surfacing each as
  a `VerificationIssue` rather than aborting. An earlier round of this fix let the new list-level
  checks abort that pre-flight step before `verify_entry` ever ran, silently turning those graceful
  reports into hard `Err` results (and, for the Python/Node bindings, a report object into a raised
  exception) — caught and reverted before merging. `listing_config_for_verify` now also relaxes the
  list-level NUL-byte/empty/missing-target checks (`SecurityConfig::relaxed_for_verify_preflight`,
  a crate-internal config flag, not part of the public builder API) for `verify_archive`'s pre-flight
  listing call specifically, so `verify` continues to report rather than abort. Bare `exarch list`/
  `list_archive` is unaffected by this flag and still hard-aborts on all of the above — that hard
  behavior is the actual #430 fix.
- **TAR metadata-entry decompression bomb (#414)**: GNU long-name (`L`), GNU long-link (`K`),
  and PAX extended header (`x`/`g`) records are buffered fully into memory by the `tar` crate's
  internals before any entry reaches `exarch-core`'s validator or quota tracker, so a crafted
  record declaring a multi-gigabyte length backed by a tiny compressed stream caused unbounded
  allocation with no quota enforcement (measured: a 765 KB `.tar.gz` reached 4.95 GB peak RSS on
  `extract`, 3.29 GB on `verify`, 2.49 GB on `list`). Added `SecurityConfig::max_tar_metadata_bytes`
  (default 4 MiB, 16 MiB for `SecurityConfig::permissive()`) enforced by a new
  `formats::tar_metadata_limit` read-budget mechanism: a reader wrapper meters bytes the `tar`
  crate reads while searching for the next entry (headers, long-name/long-link/PAX records, GNU
  sparse extension blocks) and errors once the budget is exceeded, before any oversized
  allocation completes. Applied uniformly to `extract_archive`, `list_archive`, and
  `verify_archive` (including `TarArchive`'s `ArchiveFormat` trait methods), since all three
  previously opened `tar::Archive` independently.

  An initial version of this fix re-parsed TAR headers in a shadow parser to reject an oversized
  *declared* size before the `tar` crate could buffer it. Three rounds of adversarial review each
  found a fresh case where that shadow parser's belief about entry framing diverged from the
  `tar` crate's own (an untracked PAX `size=` override hiding a bomb behind a mis-framed decoy
  entry; the same bypass again when the overriding PAX header had invalid magic, since `tar` only
  honors an override when the header is `is_recognized_header`; and again via a PAX global header
  draining `tar`'s override state without draining the shadow parser's mirrored state) — three
  independent divergences in three rounds, each closed individually but never provably
  exhaustive. The mechanism actually shipped replaces the shadow parser entirely: it never parses
  a header, typeflag, magic byte, or PAX record, so there is exactly one parser (the `tar`
  crate's own) and nothing left to diverge from it. Every yielded entry is fully drained (bounded,
  not run to true EOF — an unbounded drain would let a crafted GNU sparse entry's synthesized
  zero-padding become a separate unbounded CPU sink) before the budget re-arms for the next gap,
  so the budget never depends on any declared size, override, or magic validity.

  A follow-up review found that the drained-on-drop bound above was itself sourced from the
  caller's `max_file_size` quota — a value `inspection::verify::listing_config_for_verify` (the
  `verify_archive` pre-listing pass) legitimately relaxes to `u64::MAX` so metadata-only listing
  does not false-reject large files. A GNU old-format sparse entry (`typeflag 'S'`) can declare a
  `realsize` field up to `u64::MAX` (via GNU base-256 encoding) while backed by a single physical
  block, so the relaxed quota silently defeated the drain bound on `verify` specifically,
  reintroducing an unbounded, memory-invisible (drained to `io::sink`, so no corresponding heap
  growth) CPU-exhaustion hang scaling linearly with the attacker-chosen `realsize` (measured: a
  113-byte `.tar.gz` drove `verify` to 3.98 s at a 400 GiB `realsize`, with throughput implying a
  `u64::MAX` value would hang for years).

  Two successive fixes that instead sourced the drain bound from a fixed value (first
  `max_tar_metadata_bytes`, 4 MiB, on the shared `list`/`verify` path; then, after that turned out
  to false-reject any archive with a single entry over ~8 MiB, an "absolute cap" of 16 MiB applied
  everywhere) were each found to reopen the same class of bug in the opposite direction: `list`,
  `verify`, and even `extract` (via the CLI's `list_archive` pre-flight) rejected perfectly
  ordinary archives — a ~765 KB legitimate file was rejected with a `SecurityViolation` — because
  `list`/`verify` never read entry content at all, so the drain is the *only* thing consuming a
  legitimate entry's real bytes to reach the next header, and any *fixed* cap on total drained
  output eventually clips some legitimate entry's real content, however generous the cap.

  The mechanism that actually shipped bounds the drain by **synthesized** bytes instead of total
  output: `formats::tar_metadata_limit::BudgetedReader` now tracks a monotonic count of bytes
  actually read from the underlying reader, and `TarEntryGuard::drop` drains in a loop comparing
  bytes output so far against bytes actually read during the same drain. A legitimate entry's
  drain consumes real bytes 1:1 with what it outputs, so this "synthetic" gap stays at (or within
  a read-chunk's rounding of) zero regardless of entry size, and the entry always drains to
  completion; GNU sparse zero-padding is the opposite — `tar` yields it from `io::repeat(0)` with
  no corresponding read — so the gap grows every iteration and trips a small, fixed,
  non-configurable cap almost immediately regardless of the declared `realsize`. This closes both
  directions of the bug from one mechanism, without ever inspecting a header field to tell the two
  cases apart.
- **Symlink/hardlink targets were not validated for embedded NUL bytes or emptiness (#415)**:
  the link path was already checked for NUL bytes and emptiness via `SafePath::validate`, but
  the target (linkname) was not — a NUL byte in the target fell through to the OS as a raw
  `io::Error` instead of a structured `SecurityViolation`, an empty target was silently accepted
  (creating a dangling symlink on platforms that allow it), and a NUL-containing hardlink target
  could be embedded verbatim into a formatted error message further downstream. `SafeSymlink::validate`
  and `HardlinkTracker::validate_hardlink` now apply the same NUL-byte and emptiness checks to
  the target as the link path (`types::safe_path::has_null_bytes` made `pub(crate)` for reuse),
  without ever embedding the raw target bytes into an error message. A short (<=100 byte)
  linkname written through the `tar` crate's own header field cannot carry an embedded NUL byte
  or reach an empty value while non-`None`, so the regression tests use a GNU `LongLink` (`K`)
  record's raw payload to smuggle both past the header-field-level shortcuts, exercising the
  same path a real crafted archive would take.
- **TAR extension-filter skip has no cumulative bound on synthesized drain across many small
  sparse entries (#422)**: the per-entry synthetic-byte drain cap from #414 bounds the cost of any
  *single* unread GNU sparse entry, but when `SecurityConfig` has an extension allowlist
  configured, entries that fail the extension check are skipped before `QuotaTracker` ever runs
  (intentional, per #421's fix for quota double-counting) — so `max_total_size`/`max_file_count`
  provided no cumulative bound across many such pre-quota skips (measured: a ~20 MB archive of
  20,000 small extension-filtered GNU sparse entries took ~1.41 s to extract, versus ~150 ms for
  the same archive without an extension filter, which hits `QuotaExceeded` immediately). Added a
  second, cumulative counter to `formats::tar_metadata_limit::TarReadBudget`: every
  `TarEntryGuard::drop`'s own synthesized-byte count is now summed across the whole archive-open
  operation, and `BudgetedEntries::next_entry` fails fast with a `SecurityViolation` once the sum
  exceeds a fixed, non-configurable 1 GiB cap (roughly 128 maximally-saturating entries), rather
  than continuing to drain further entries. The check lives in `next_entry` itself, so it applies
  uniformly to `extract_archive`, `list_archive`, and `verify_archive` regardless of
  extension-filter ordering — including `list_archive`/`verify_archive`, which skip *every* entry
  unconditionally (they never read entry content at all), not only extension-filtered ones.

  An initial version of this fix used a much tighter 64 MiB cap (8x the per-entry cap). Adversarial
  review found that gave any legitimate archive of `list`/`verify`/extension-filtered-`extract`
  sparse entries only 8 entries of headroom before false-positiving with a `SecurityViolation`,
  since `list`/`verify` drain every entry unconditionally. The cap was raised to 1 GiB: worst-case
  cost stays a fixed, sub-second amount of wasted `io::sink` throughput regardless of entry count,
  while legitimate multi-entry sparse archives now have generous (~128-entry) headroom. This widens
  this module's existing documented residual limitation (a legitimate GNU sparse file with real
  holes larger than the per-entry cap is indistinguishable from an attack when skipped unread) from
  a single oversized entry to roughly a hundred such entries in aggregate — still an accepted,
  documented trade-off (P3), not a new bug.
- Bumped `sevenz-rust2` from 0.21.3 to 0.21.4, fixing an integer overflow when summing
  attacker-controlled coder stream counts while parsing a 7z block header (upstream #127).
  Malformed archives previously could panic in debug builds and bypassed the stream-count
  bound in release builds; they are now rejected with an error (#397). This also pulls in a
  transitive `lzma-rust2` bump from 0.16.5 to 0.18.0 (required by sevenz-rust2's own `^0.18`
  dependency), which rearchitects the LZMA2/XZ decoders into a sans-I/O design — no known
  advisories against either version; audited with no regressions found.
- **Release profile aborted on panic, silently disabling FFI panic guards (#395)**: the
  workspace `[profile.release]` set `panic = "abort"`, which made every `catch_unwind` guard in
  `exarch-python` and `exarch-node` dead code in published wheels and npm packages — a Rust
  panic inside `extract_archive`/`create_archive`/etc. aborted the whole Python or Node.js
  process instead of surfacing as a catchable exception/error. Removed `panic = "abort"` from
  `Cargo.toml` so release builds unwind (this also lets `exarch-cli`'s `Drop` impls run cleanup
  on panic). Added a compile-time `const _: () = assert!(cfg!(panic = "unwind"), ...)` guard near
  the top of both binding crates' `lib.rs` so any future reintroduction (workspace profile,
  `.cargo/config.toml`, or `RUSTFLAGS`) fails the build instead of silently reintroducing the
  vulnerability. Also closed a related gap in `exarch-python`: the progress-callback branches of
  `create_archive_with_progress` and `extract_archive_with_progress` had no `catch_unwind` at
  all (only the no-callback branch was guarded) — both branches are now wrapped, mirroring
  `exarch-node`'s existing helper shape. Added runtime regression coverage of the
  `catch_unwind` -> exception/error conversion itself: `exarch-node` gained a Rust-level test
  that calls the real `catch_panic_as_js_err` production helper with a panicking closure and
  asserts a catchable `Error` comes back; `exarch-python` gained an end-to-end pytest
  (`test_panic_safety.py`) that triggers a real panic through the compiled extension module via
  a `panic-injection`-feature-gated test hook and asserts a catchable `RuntimeError` is raised
  instead of the process aborting (the feature is only enabled by CI's `test-python` job, never
  in published wheels).

### Performance

- **7z extraction was 35-101% slower than `sevenz_rust2::decompress_file` on the same archive,
  scaling with file count (#492)**: `formats::sevenz::write_file_with_permit_using` always wrote
  through a temp-file-then-`rename` even when nothing occupied the destination path, costing two
  extra syscalls (`open`+`rename`) per extracted file — profiling attributed 45-54% of extraction
  CPU time to this path. `process_entry_inner` now writes directly to `dest_path` via
  `common::create_file_with_mode` (same `O_EXCL`+`O_NOFOLLOW` guarantee, mirroring TAR/ZIP's
  `common::extract_file_with_permit`) when no pre-existing file is found there, and keeps the
  atomic temp+rename path only for the overwrite case where a decode failure mid-stream must not
  leave a truncated file behind; both write paths now also buffer output through a 64KiB
  `BufWriter`, matching TAR/ZIP's `common::extract_file_with_permit`, and the direct-write path
  removes whatever it started writing if the copy fails partway, so a decode failure never leaves
  a truncated file at the final destination either. `SevenZArchive` also now retains its
  already-parsed `sevenz_rust2::Archive` from `new()` and clones it into `ArchiveReader::from_archive`
  at extraction time instead of re-parsing the archive header a second time (the clone, not a move,
  keeps a second `extract()` call on the same instance working correctly). Re-measured via a new
  `sevenz_vs_reference` criterion bench group (`crates/exarch-core/benches/extraction.rs`,
  `medium_files.7z`/`small_files.7z`): the gap against `sevenz_rust2::decompress_file` closed from
  35%/101% slower to within noise of parity (and `medium_files.7z` now edges ahead). A companion
  `sevenz_overwrite` bench group exercises the temp+rename path specifically.

  An earlier version of this fix also threaded `Some(dir_cache)` into both
  `EntryValidator::validate_entry_path` call sites in `sevenz.rs` (matching TAR) to enable the
  trusted-parent canonicalize-skip. Adversarial review found this let `DirCache` trust a directory
  that something outside the archive's own entries — e.g. a misbehaving `ProgressCallback` —
  swapped for a symlink between two entries sharing that parent, turning a hard-erroring symlink
  escape into a silent, unbounded one; both call sites were reverted to `None` before merge, so
  this specific optimization is not part of this change.

- **Extracting archives with many small files regressed ~15.8% after #436/#437/#439 (#446,
  partial recovery)**: `formats::common::extract_file_with_permit`'s duplicate-detection now
  folds the existence check into the file-creation `open()` call (see the `O_EXCL`/`O_NOFOLLOW`
  entry under Security below) instead of a separate `output_path.exists()` stat followed by a
  truncating create — one fewer syscall per extracted file. This is primarily the security fix
  described below; the syscall reduction is a side-benefit, not the reason it was made. Also added
  `#[inline]` to `EntryValidator::validate_entry`/`check_ratio` and `SecurityConfig`'s
  `Deref::deref`, on the hot per-entry validation path. Re-verified via a controlled same-session
  A/B (`criterion --save-baseline`): `many_small_files/10000` improved -8.3% to -8.9%
  (p <= 0.01, reproduced twice); `/100` and `/1000` showed no significant change. This is a
  **partial**, not full, recovery of the confirmed +15.8% regression — the regression's root cause
  was not otherwise identified, and full parity against the original CI baseline still needs
  confirmation on CI hardware rather than local benchmarks (which showed >20% same-commit swings
  during this investigation).

- **`many_small_files`/`file_count_scaling` benchmarks were timing `TempDir` cleanup as part of
  extraction cost (#446)**: `benchmark_many_small_files` and `benchmark_file_count_scaling` in
  `crates/exarch-core/benches/extraction.rs` timed `TempDir::drop()` (recursive deletion of every
  extracted file) inside criterion's `b.iter()`, alongside the `ZipArchive::extract()` call being
  measured — `sample` profiling attributed ~87% of the `many_small_files/10000` wall time to this
  cleanup, not to extraction. Switched both benchmarks to `b.iter_custom`, excluding only
  `TempDir::new()`/`drop()` from the timed window. dhat heap-allocation profiling showed
  byte-identical allocations across the regression window, and re-measurement on the corrected
  harness shows no residual regression vs. the ci-076 baseline: the originally reported +15.8% was
  inflated by this harness bug on top of the real regression already addressed above by #470's
  syscall reduction. This dev machine's benchmark noise floor (40-80% run-to-run variance under
  shared load, observed during this investigation) still exceeds the project's 10% regression
  threshold, and no CI workflow currently runs `cargo bench` (`bench-build` only compiles
  benchmarks) — the "confirmation on CI hardware" noted above is not currently achievable and
  should be read as aspirational pending a dedicated benchmark-running job, not a completed step.

### Added

- CI: add `bench-build` job to `.github/workflows/ci.yml` that compiles the
  `exarch-core` criterion benchmarks (`--all-features`, covering the
  `testing`-gated `validation` bench) without running them, catching
  benchmark compilation breakage in a fast parallel job.
- `exarch-node`: add `createArchiveWithProgress` and
  `createArchiveWithProgressSync`, mirroring the existing
  `extractArchiveWithProgress` async/sync pattern and `exarch-python`'s
  `create_archive_with_progress`. Both reuse `exarch_core::create_archive_with_progress`
  and the existing `NodeProgressAdapter` threadsafe-function bridge — no new
  core security logic (#455).
- `exarch-node`: add JS integration tests for `extractArchiveWithProgress`,
  `createArchiveWithProgress`, and `createArchiveWithProgressSync` covering
  the per-entry callback shape and the `progress=null`/omitted paths, closing
  a coverage gap where these APIs had no test exercising them (#456).

- Regression test coverage mapping node-tar GHSA vulnerability classes onto the TAR extraction
  pipeline (#399): GHSA-vmf3 (PAX/GNU long-name/long-link record smuggling and stream
  re-framing), GHSA-gvwx / GHSA-w8wr (NUL byte and malformed-field handling in PAX and GNU
  long-name records), and GHSA-23hp (declared-vs-actual entry size mismatches). All 13 cases
  currently pass — protection is inherited from the `tar` crate dependency, so these lock in
  that behavior against a future dependency bump.
- Regression test coverage for the `max_tar_metadata_bytes` read-budget mechanism (#414):
  `tests/security/tar_metadata_bomb.rs` covers `extract`/`list`/`verify`/`extract_archive`
  against oversized `L`/`K`/`x` records, a false-positive check for legitimate long paths, and
  the three historical shadow-parser bypass shapes (untracked PAX `size=` override,
  invalid-magic variant, and PAX-global-header state drain) reconstructed to confirm the budget
  mechanism rejects all three regardless — none of those shapes are individually meaningful to
  it any more, since it does not parse headers at all. `tests/tar_alloc_bound.rs` (its own
  top-level test binary, since `dhat`'s counting allocator is process-wide) measures actual peak
  heap usage — not just the returned error — across the historical shapes and ~100
  proptest-generated adversarial archives (random typeflags, magic validity, and declared sizes
  up to 4 GiB), asserting it stays orders of magnitude below the historical multi-GB measurements
  regardless of what the archive contains.
  `tests/security/tar_budget_parity.rs` guards against the mechanism's one real assumption (that
  `tar`'s iterator reads less than the budget between yields once every entry is drained) with a
  proptest comparing budgeted extraction output against a plain, unwrapped `tar::Archive` read
  for well-formed archives with long paths and many files, so a future `tar` crate bump that
  invalidates the assumption fails loudly here rather than silently rejecting legitimate archives
  in production.
- Regression test coverage for the synthesized-bytes drain bound above (#414): direct unit tests
  in `formats::tar_metadata_limit` confirm a legitimate entry (comfortably larger than the
  synthetic-bytes cap) drains to true completion, and that a real GNU old-format sparse header
  with an extreme `realsize` still stops draining within a small, bounded number of real bytes
  read. `tests/security/tar_metadata_bomb.rs` reconstructs the same sparse-header shape and
  asserts `verify_archive`, `list_archive`, and `extract_archive` all reject it within a bounded
  wall-clock time regardless of the claimed size, not just bounded heap usage. A companion test
  reproduces the exact false-positive size table found during this fix's own review (legitimate
  archives with a single 3/6/9/12/30/45 MiB entry) against `list_archive`, `verify_archive`, and
  `extract_archive`, and a further test confirms `extract` still fully skips a legitimately large
  (45 MiB) disallowed-extension entry and continues extracting the rest, checked through both
  `TarArchive::extract` directly and the public `extract_archive` API. `tests/tar_alloc_bound.rs`
  was extended to measure `list_archive` and `verify_archive` in addition to `extract`, and its
  random-archive generator now emits real GNU sparse header fields for typeflag `'S'` steps
  instead of an empty (and therefore non-sparse-triggering) header, so the fuzz corpus actually
  exercises the zero-padding code path this mechanism bounds.

  A known, accepted residual limitation of the synthesized-bytes design: a *legitimate* GNU
  sparse file with a real hole larger than the synthetic-bytes cap is indistinguishable, by pure
  byte accounting, from the attack shape when skipped unread on `list_archive`/`verify_archive` —
  both produce output with no corresponding read. This affects those two functions directly and,
  transitively, the `exarch` CLI's `extract` command (which runs its own `list_archive`
  pre-flight for progress-bar/conflict detection ahead of the actual extraction); it does *not*
  affect the `extract_archive`/`TarArchive::extract` library functions, which read the entry
  themselves and never reach the guard's drain unread. Accepted as a documented trade-off (P3
  follow-up filed separately) rather than fixed here, since it requires a real hole combined with
  several MiB of real data to reproduce and this PR has already been through four rounds of
  adversarial review. Pinned by a dedicated regression test in each of `tests/security/tar_metadata_bomb.rs`
  (`list_archive`/`verify_archive`/library `extract`) and `exarch-cli/tests/cli_tests.rs` (the CLI
  command specifically), so a future change to the cap cannot silently move this threshold
  without a test noticing.
- Regression test coverage for GHSA-qh76-45cr-8xrc / CVE-2026-61725 (7z Zip-Slip via
  `sevenz_rust2::decompress()`), confirming `SevenZArchive::extract` rejects both
  relative-traversal and absolute-path 7z entries via `EntryValidator` before any file is
  written, since exarch-core never calls the vulnerable upstream convenience API. A further
  test exercises the extraction-time re-validation layer directly, proving it independently
  rejects traversal as well (#398).
- Regression test for the #397 coder-stream-count overflow fix (upstream sevenz-rust2 issue
  #127), using the fixture ported from upstream's own regression test, confirming the
  malformed archive is now rejected gracefully instead of risking a panic (#397).
- **TAR hardlink extraction bypassed quota tracking entirely (#426)**: `EntryValidator::validate_entry`
  only ran `QuotaTracker::record_file` for `EntryType::File`, so hardlink entries (opt-in via
  `config.allowed.hardlinks`) never counted against `max_file_size`, `max_file_count`, or
  `max_total_size`, even though `TarArchive::create_hardlink` copies the target's full on-disk
  bytes via `std::fs::copy` for every hardlink entry. A crafted archive with one file within
  quota followed by many hardlink entries pointing at it extracted unlimited copies with zero
  enforcement. `EntryValidator` gained `record_hardlink`, and the TAR second pass now calls it
  with the target's on-disk size (read via `std::fs::metadata`) before copying, routing hardlink
  bytes and counts through the same `QuotaTracker` instance used for regular files.

### Changed

- **`exarch-cli`: `extract --help`'s `--atomic` text described a stale swap ordering and omitted
  the Unix permission requirement `--force` now has (#532)**: the `atomic` field's doc comment in
  `cli.rs` said the existing destination is "removed after successful extraction (just before
  rename), not before" — a description that predates the #519 fix and no longer matches
  `run_atomic_force_extraction`'s actual swap ordering (old destination renamed aside first, new
  content renamed into place second, old destination removed only once that swap succeeds). It also
  never mentioned #531's Unix-only change requiring read permission on the destination's parent
  directory. The doc comment now describes both accurately. No behavior change, `--help` text only.
- **Duplicate-file, duplicate-symlink, and duplicate-hardlink skip paths now share a
  `common::checked_increment_files_skipped` helper (#518)** instead of repeating the same
  checked-add-with-overflow-guard increment inline in `formats::common::extract_file_with_permit`,
  `formats::common::create_symlink`, and `formats::tar::create_hardlink`. No behavior change; 7z's
  analogous site is out of scope since it runs inside a `sevenz_rust2::Error`-returning closure and
  cannot share this helper's signature.
- **`formats::sevenz::extract_archive` now builds its duplicate-skip warning via the shared
  `common::push_duplicate_skip_warning` helper (#499)**, matching the TAR and ZIP handlers instead
  of re-implementing the singular/plural aggregation inline. No behavior or message change.
- **BREAKING: `ArchiveError::to_ffi_message` no longer takes a `sanitize_paths: bool` parameter
  (#463)**: the parameter's runtime toggle no longer maps onto anything real once the redaction
  policy became profile-gated (`cfg(debug_assertions)`) rather than caller-selected — see the
  `#463`/`#462` entry under `### Fixed` for why the policy changed. `to_ffi_message()` now takes
  no arguments and always applies the shared policy from the new `error::redaction` module via
  `ArchiveError::redacted_path()`. The method had zero callers anywhere in the workspace, so this
  has no runtime effect on `exarch-python`/`exarch-node`, but any direct Rust API consumer calling
  `to_ffi_message(sanitize_paths)` must drop the argument.
- **BREAKING: `SecurityConfig::validate()` now rejects malformed `allowed_extensions`/
  `banned_path_components` entries (#449)**: a new `validate_config_entry` helper in
  `exarch-core::security::boundary` (re-exported as `exarch_core::validate_config_entry`,
  alongside `MAX_CONFIG_ENTRY_LENGTH`) is called per-entry from `SecurityConfig::validate()`,
  which now returns `ArchiveError::InvalidConfiguration` for any entry that is empty, contains a
  null byte, or exceeds 255 bytes — configs that previously passed `validate()` with such entries
  now fail. `exarch-python`'s `add_allowed_extension`/`add_banned_component` and
  `exarch-node`'s `addAllowedExtension`/`addBannedComponent` now delegate to the same helper
  instead of duplicating the length/null-byte checks, so both bindings additionally reject empty
  entries eagerly (previously accepted) and report length in bytes rather than the previously
  inaccurate "characters" wording for multi-byte input. `exarch-node`'s error messages for these
  two setters now carry the crate-wide `INVALID_CONFIGURATION: invalid configuration: ` prefix
  (previously a bare reason string), matching every other error path in the binding.
- **`exarch-cli` output formatters now write through an injectable writer (#452)**:
  `OutputFormatter`'s six trait methods take `&mut self` instead of `&self`.
  `HumanFormatter<O: Write = Term, E: Write = Term>` writes non-error output to `O` and errors to
  `E` (`HumanFormatter::new` keeps the stdout/stderr default; `HumanFormatter::with_writers` injects
  custom writers and an explicit `use_colors` flag for deterministic tests). `JsonFormatter<W: Write
  = Stdout>` gained the same shape (`JsonFormatter::stdout()` replaces the old unit-struct
  constructor; `JsonFormatter::with_writer` injects a custom writer). `create_formatter`'s signature
  is unchanged. This unlocks unit tests that capture formatter output into an in-memory buffer
  instead of requiring a subprocess. `HumanFormatter` renders each line into a `String` first and
  issues a single `write_all` per line (`output::human::emit_line`/`emit_blank`) rather than calling
  `writeln!` directly on the writer, which would otherwise turn one multi-argument format line into
  several separate small writes against `console::Term` (no internal buffering) — output throughput
  on large manifests is unchanged from the pre-refactor `Term::write_line` behavior.
- **CLI size-limit defaults are no longer re-literalized across commands (#450)**: added
  `commands::apply_size_limits(config, max_total, max_file)` in `crates/exarch-cli/src/commands/mod.rs`,
  applying `--max-total-size`/`--max-file-size` overrides only when provided and otherwise leaving
  `SecurityConfig::default()`'s own limits in place. `extract`, `list`, and `verify` now route
  through this helper instead of each hardcoding `.unwrap_or(500 * 1024 * 1024)` /
  `.unwrap_or(50 * 1024 * 1024)`. No behavior change.
- **BREAKING: `exarch-node` boolean setters now take a mandatory `boolean` instead of an
  optional one (#442)**: `SecurityConfig.setAllowSymlinks`, `setAllowHardlinks`,
  `setAllowAbsolutePaths`, `setAllowWorldWritable`, `setAllowSolidArchives`,
  `setPreservePermissions`; `CreationConfig.setPreservePermissions`, `setFollowSymlinks`,
  `setIncludeHidden`; and `ExtractionOptions.withSkipDuplicates`, `withAtomic` no longer accept
  `Option<bool>` resolved via `.unwrap_or(true)`. Previously, calling one of these setters with
  zero arguments silently flipped the flag to the permissive `true` state instead of erroring,
  violating this project's secure-by-default posture. Callers must now pass an explicit
  `boolean`; omitting the argument is a compile-time TypeScript error and a runtime napi error
  from plain JavaScript. Explicit `undefined` or `null` are rejected the same way, which also
  catches the more realistic failure pattern of forwarding an optional property (e.g.
  `cfg.setAllowSymlinks(userOpts.allowSymlinks)`) that was never actually set.
- **BREAKING: `CreationConfig` is now a two-state typestate over `Unvalidated`/`Validated` (#443)**:
  mirrors the `SecurityConfig` typestate from #433-#435. `CreationConfig<State = Unvalidated>`
  carries a phantom marker (reusing the existing `Unvalidated`/`Validated` markers from
  `crate::config`, not a new pair); the fluent `with_*` builders remain available only on
  `CreationConfig<Unvalidated>`, and `CreationConfig::validate()` now consumes `self` and returns
  `Result<CreationConfig<Validated>>` instead of `Result<()>`. The low-level
  `creation::tar::*`/`creation::zip::*` functions and `FormatCreator::create` now require
  `&CreationConfig<Validated>`, so a forged or unvalidated `compression_level` can no longer reach
  `flate2`/`xz2`, closing a panic-based DoS: a hand-built `CreationConfig` with
  `compression_level: Some(200)` previously bypassed the `InvalidCompressionLevel` contract
  enforced only at the two high-level entry points and triggered an `assert!`/`unwrap()` panic
  inside `flate2`'s `zlib-rs` backend and `xz2` respectively, instead of returning an error.
  Fields are sealed behind a private inner `CreationConfigFields` struct
  (`#[non_exhaustive]`), reachable read-only via `Deref` for both typestates but mutable
  (`DerefMut`) only for `CreationConfig<Unvalidated>`. `creation::filters::should_skip` and
  `creation::filters::compute_archive_path` also gained a `State` type parameter, so any external
  caller invoking them with an explicit turbofish must update it. The top-level `create_archive*` functions
  and `ArchiveCreator::create` are unaffected: they still accept `&CreationConfig`/`CreationConfig`
  (defaulting to `Unvalidated`) and validate internally. `exarch-cli`, `exarch-python`, and
  `exarch-node` need only the CLI's `create` command updated (it built a `CreationConfig` via
  struct-literal syntax); both bindings mutate through `DerefMut` on `Unvalidated` and continue to
  compile unchanged.
- **BREAKING: `ValidatedEntryType::File` now carries a `QuotaPermit` capability token (#436)**:
  `QuotaTracker::record_file` is renamed to `reserve` and returns `Result<QuotaPermit>` instead
  of `Result<()>`; `EntryValidator::record_hardlink` is renamed to `reserve_hardlink` for the
  same reason. `QuotaPermit` is a zero-sized, non-`Clone`/non-`Copy` token whose only producer
  is `QuotaTracker::reserve`, and constructing `ValidatedEntryType::File` now requires one, so a
  `File`-typed validated entry with no quota charge is unrepresentable. `extract_file_generic`
  (shared by TAR and ZIP) additionally rejects any non-`File` entry before touching the
  filesystem, and TAR's hardlink-copy path now consumes its permit by value via a new
  `copy_file_with_permit` helper, so a single reservation cannot be spent twice. This closes the
  same class of gap as #428 (an unguarded quota-charge path) at the type level instead of by
  convention; behavior is unchanged for every caller that already went through
  `EntryValidator::validate_entry`.
- **BREAKING: `SecurityConfig` is now a two-state typestate over `Unvalidated`/`Validated`
  (#433, #434, #435)**: `SecurityConfig<State = Unvalidated>` carries a phantom marker; the
  fluent `with_*` builder methods remain available only on `SecurityConfig<Unvalidated>`, and
  `SecurityConfig::validate()` now consumes `self` and returns
  `Result<SecurityConfig<Validated>>` instead of `Result<()>`. The `ArchiveFormat` trait
  (`extract`, `list`, `verify`) and every function downstream of validation in `exarch-core`
  (`EntryValidator`, `SafePath::validate`, `SafeSymlink::validate`, `QuotaTracker::record_file`,
  `validate_symlink`, `validate_compression_ratio`, `HardlinkTracker::validate_hardlink`,
  `sanitize_permissions`, and the per-format `list`/`extract` helpers) now require
  `&SecurityConfig<Validated>`, so a config that skipped or failed validation can no longer
  reach extraction, listing, or verification — enforced by the compiler instead of by
  convention. Fields are sealed behind a private inner struct, reachable read-only via `Deref`
  for both typestates but mutable (`DerefMut`) only for `SecurityConfig<Unvalidated>`, so a
  `SecurityConfig<Validated>` cannot be mutated back into an invalid state after the fact while
  `cfg.max_file_size`-style field access keeps working unchanged for every existing caller. The
  top-level `extract_archive*`, `list_archive`, `verify_archive`, and `create_archive*`
  functions are unaffected: they still accept `&SecurityConfig` (defaulting to `Unvalidated`)
  and validate internally. `SecurityConfig::default()` continues to infer `Unvalidated` with no
  turbofish required. `Validated` and `Unvalidated` are re-exported from the crate root.
  `exarch-cli`, `exarch-python`, and `exarch-node` need no changes: they only ever hold
  `SecurityConfig<Unvalidated>` and pass it to the top-level API. `ValidatedEntry`
  (`security::validator`) becomes sealed: its fields are private, its constructor is
  `pub(crate)`, and `safe_path()`/`entry_type()`/`mode()` accessors replace direct field access,
  so it is assemblable only from inside this crate, and in practice only via
  `EntryValidator::validate_entry()`. `ValidatedEntryType` is now `#[non_exhaustive]`; its
  `Symlink`/`Hardlink` variants wrap the already-sealed `SafeSymlink`/`SafePath`, so their
  payloads cannot be forged even from within the crate. No validation logic changed — this is
  purely a compile-time hardening of the existing
  runtime checks.
- Extracted the duplicated extension-allowlist check from `formats/zip.rs`, `formats/tar.rs`,
  and `formats/sevenz.rs` into a shared, `#[must_use]` `formats::common::check_extension_allowed`
  helper (#413). Behavior is unchanged; each call site still returns its own type (`Ok(())`,
  `Ok(None)`, `Ok(0)`) on rejection. Added direct unit tests pinning the exact skip-warning
  message text so the wording cannot silently drift again.
- **BREAKING: Bumped MSRV from 1.93.0 to 1.96.0 (#401)**: raises the minimum supported Rust
  version across the workspace. Downstream consumers pinned to an older toolchain must upgrade
  before taking this release. `rust-version` in the root `Cargo.toml`, the `msrv` job in
  `.github/workflows/ci.yml`, `clippy.toml`, and all README/CONTRIBUTING/spec references were
  updated accordingly.
- Migrated 151 `assert!(matches!(value, Pattern))` test assertions in `exarch-core` to the
  now-stable `assert_matches!` macro (stabilized in Rust 1.96, imported via
  `use std::assert_matches;`), which prints the actual value via `Debug` on failure instead of
  just `"assertion failed: matches!(...)"`. 4 sites in `formats/zip.rs` matching on a
  non-`Debug` type (`Result<ZipArchive<_>, _>`) were kept as `assert!(matches!(..))` since
  `assert_matches!` requires the scrutinee to implement `Debug`; 7 sites in
  `tests/property_tests.rs` were left as `prop_assert!(matches!(..))` since proptest has no
  `assert_matches!`-equivalent macro.
- Applied `core::hint::cold_path()` (stabilized in Rust 1.95) to the quota-rejection and
  integer-overflow branches in `QuotaTracker::record_file`/`record_file_checked`
  (`crates/exarch-core/src/security/quota.rs`), reinforcing the existing OPT-C003 hot/cold path
  optimization for the optimizer.
- Internal: `exarch-python`'s `extract_archive`, `create_archive`, `list_archive`, and
  `verify_archive`, and `exarch-node`'s async/sync `extract_archive(_sync)`,
  `create_archive(_sync)`, `list_archive(_sync)`, and `verify_archive(_sync)` now route through
  the existing `catch_panic_as_py_err`/`catch_panic_as_js_err` panic-catch helpers (#395) instead
  of each reimplementing the identical `catch_unwind(...).map_err(...)` sequence inline (#454).
  Pure deduplication — no change to panic-catching semantics or error messages.
- **User-visible**: in release builds of `exarch-python` and `exarch-node`, an I/O error
  (`CoreError::Io`) raised by either binding now reports only the `std::io::ErrorKind`
  description (e.g. "permission denied") instead of the full underlying `io::Error` message text;
  the full message is still shown in debug builds. See the `#453` entry below for why.

- **Deduplicated `PartialExtraction` error-wrapping logic across format handlers (#394)**: the
  "wrap the error in `ArchiveError::PartialExtraction` if the report recorded any processed
  items, otherwise return it as-is" pattern was copy-pasted five times across `tar.rs`, `zip.rs`,
  and `sevenz.rs`. Consolidated into `ArchiveError::partial_or()`; behavior-equivalent at all
  current call sites (each site returns the error immediately afterwards, so evaluating
  `std::mem::take(report)` unconditionally rather than only inside the `total_items() > 0` branch
  is unobservable).
- **Deduplicated FFI boundary path validation between `exarch-python` and `exarch-node` (#406)**:
  both bindings independently rejected null bytes and paths over 4096 bytes for raw path strings
  supplied by callers, and the two implementations had drifted (a full-scan fold vs. a
  short-circuiting `contains` for the null-byte check, and no consistent check order). Both now
  call the new `exarch_core::validate_raw_path_str()`, which owns `MAX_PATH_LENGTH`, checks length
  before scanning for a null byte (rejecting oversized input in O(1) before the O(n) scan runs),
  and returns `ArchiveError::SecurityViolation`. Each binding routes that error through its
  existing `convert_error()` — the same converter used for every other security rejection — instead
  of hand-rolling a bespoke exception. This changes the concrete exception raised for null-byte and
  path-length rejections: Python now raises `SecurityViolationError` (previously a bare
  `ValueError`) and Node.js error messages now carry the `SECURITY_VIOLATION:` code prefix
  (previously unprefixed). Both were already documented as possible outcomes of these checks;
  acceptable pre-1.0 per the project's no-backward-compatibility policy.
- **`exarch-node`'s declared minimum Node.js version no longer matched what CI actually tests**:
  `package.json`'s `engines.node` field said `>= 18`, but `ci.yml`'s `test-node` job only ever
  runs against Node 20 and neither a version matrix nor an `.nvmrc` covers 18/19. Raised
  `engines.node` to `>= 20` to match, and updated the corresponding requirement notes in
  `README.md` and `crates/exarch-node/README.md`.

### Fixed

- **`exarch-cli`: `extract --atomic --force` did not disclose the location of a temp/backup
  directory left behind by a parent-directory redirect mid-extraction (#530)**:
  `run_atomic_force_extraction` creates its temp and backup directories with path-based calls
  (`tempfile::tempdir_in`), and its best-effort cleanup on failure (`std::fs::remove_dir_all`) is
  also path-based — if an intermediate component of the destination's parent is replaced with a
  symlink while extraction is in progress, that cleanup call can silently target a decoy at the
  redirected location instead of the real directory, leaving genuine content behind with no
  indication of where. Every failure site in `run_atomic_force_extraction` now captures each
  directory's `(dev, ino)` identity via `PinnedDir::entry_status` (fd-relative to the already-pinned
  parent, so unaffected by the redirect) right after creating it, and after the best-effort cleanup
  attempt, re-checks that identity: if the directory still exists and matches, its *current* path is
  resolved fresh from a freshly opened fd on the entry itself (`PinnedDir::open_entry` +
  `commands::atomic_swap::current_path`, using `/proc/self/fd` on Linux and `F_GETPATH` via
  `rustix::fs::getpath` on macOS) and disclosed in the error message — critical, since the *logical*
  path built from the (possibly still-redirected) parent does not necessarily lead there anymore,
  confirmed by live-reproducing a persisting mid-extraction redirect and checking that the disclosed
  path resolves to the real, surviving content rather than the decoy. If no fd-to-path facility is
  available (any Unix other than Linux/macOS), falls back to naming the `(dev, ino)` identity with a
  `find -inum` pointer instead of a path — Unix only, since `entry_status` always reports the
  identity `(0, 0)` on other platforms, which would make that pointer meaningless there. Capturing the
  backup directory's own identity (used only so a later failure to remove it can be disclosed) is
  itself best-effort: by the time it runs, the destination has already been renamed into the backup's
  place, so a failure there must not abort an otherwise-successful swap over and above what actually
  failed — it degrades to skipping that one disclosure opportunity instead. In the ordinary
  (non-redirected) case, cleanup succeeds and
  the identity recheck correctly finds nothing, so no directory is disclosed and none is left behind
  — this is deliberate: an earlier version of this fix instead persisted the temp directory
  unconditionally, which left one behind on *every* failed `--atomic --force`, not just the redirect
  race; the identity-recheck approach avoids that regression entirely. Non-Unix targets fall back to
  naming the (possibly stale) logical path unconditionally when content survives, since
  `PinnedDir::entry_status` cannot distinguish "our" directory from a replacement there (documented
  residual, same as #526). This does not, and cannot, discover content written directly to a
  redirect-created decoy directory if the redirect is reverted before this check runs — `exarch-core`'s
  own per-entry extraction writes are path-based and out of scope for this fix to make fd-relative;
  that narrower case remains a genuine, undisclosed orphan. Not a security escape (the fd-pinned swap
  logic from #526/GHSA-x8wr-7ww2-c94x still confines renames/removes correctly) and not new data
  loss, only a disclosure gap in the error/warning text.
- **`exarch-core`: `verify`/`list` reported `PASS` for a TAR archive containing a non-UTF8 entry
  name that may fail to extract on filesystems requiring UTF-8 names (#528)**: TAR entry names are
  stored byte-exact (no lossy conversion) in `ArchiveEntry.path`, but
  `inspection::verify::check_heuristics` never checked whether that path was valid UTF-8, so
  `verify_manifest` collected no issue for such an entry and `determine_status` returned `Pass`
  even though extraction could fail depending on the destination filesystem (e.g. APFS, NTFS —
  Linux ext4/xfs/btrfs accept arbitrary byte-string names and are unaffected). `check_heuristics`
  now pushes a `Medium`-severity `SuspiciousPath` issue — worded as a portability risk, not a
  claim about the host running `verify`, since an archive is often vetted on one machine before
  being shipped to another — for any entry whose path is not valid UTF-8, flipping the overall
  `status` to `Warning` and `suspicious_entries` accordingly. `security_status` is unaffected, since
  `SuspiciousPath` was already excluded from `determine_security_status`'s category filter (this is
  not a security issue, only a portability one).
- **`exarch-cli`: the `ArchiveError::Io` context duplicated the wrapped I/O error's own message,
  printing both the "I/O error" phrase and the OS error text twice (#528)**: `error.rs`'s
  `convert_extraction_error` built the `Io` arm's context by re-interpolating the inner `io::Error`'s
  Display text (`"I/O error while processing '{path}': {io_err}"`), but `ArchiveError::Io` itself
  already displays as `"I/O error: {io_err}"`, and anyhow's `{:#}` rendering appends that source after
  the context — doubling both the phrase and the OS error text in `--json` and human-text output
  alike. Same duplication class as #403's `SecurityViolation` fix, different arm. The context no
  longer re-embeds the inner error's text.
- **`exarch-cli`: `extract --atomic --force` deleted a pre-existing destination directory before
  extraction was known to succeed, defeating the point of `--atomic` (#519)**: `commands/extract.rs`
  pre-removed `output_dir` with `remove_dir_all` so the subsequent rename in `exarch-core`'s
  `extract_atomic` (which refuses to replace an existing directory by design) would succeed — but
  the removal ran before extraction was attempted, so a failed extraction (security violation,
  malformed archive, disk full, etc.) left the original destination permanently gone with no
  recovery, worse than plain `--force`. The CLI no longer pre-deletes; for this specific combination
  it now extracts into a temp directory beside the destination (non-atomic), and only after
  extraction fully succeeds does it perform its own swap: the existing destination is renamed aside
  to a backup path, the extracted content is renamed into place, and only then is the backup
  removed. If the final rename into place fails, the backup is renamed back and the CLI reports
  clearly whether that restore succeeded — including the backup path if it didn't, so the original
  content can still be recovered manually. A pre-existing destination that exists but is not a
  directory (e.g. a regular file) is now rejected with an explicit error instead of being silently
  replaced. Any other `--atomic`/`--force` combination is unaffected.
- **`exarch-cli`: the `SecurityViolation` HINT suggested policy flags (`--allow-symlinks`,
  `--allow-hardlinks`, `--allow-solid-archives`, `--banned-component`) even for violations none of
  those flags control — most notably the GHSA-5j8q-wxg5-hj4r declared/decompressed size mismatch,
  but also roughly ten other reasons such as password-protected archives, unsupported compression
  methods, or invalid entry paths (#520)**: `error.rs`'s `convert_extraction_error` attached the
  same generic HINT to every `SecurityViolation` regardless of `reason` (a free-form `String`, not
  a structured enum). It now checks `reason` against the known prefixes exarch-core uses for the
  four categories the flags actually relax and only shows the flag-specific HINT for those; every
  other `SecurityViolation` gets a HINT stating that it cannot be relaxed via any policy flag.
- **`exarch-core`: `files_skipped` was incremented via a plain `+= 1` in six sites across
  extraction and creation, inconsistent with the `checked_add`-based hardening already applied to
  TAR's own `files_skipped` counter (#515)**: `formats/common.rs`'s `check_extension_allowed`,
  `extract_file_with_permit`, and `create_symlink`, `formats/sevenz.rs`'s `process_entry_inner`,
  and `creation/zip.rs` and `creation/tar.rs`'s skip sites all used bare `+= 1`, while
  `formats/tar.rs:392` already used `checked_add(1).ok_or(ArchiveError::QuotaExceeded { resource:
  IntegerOverflow })?` after #506's `duplicate_skips` hardening. The two `Result`-returning
  extraction sites in `common.rs` and the one in `sevenz.rs` now match that same `checked_add` +
  fail-closed pattern; `check_extension_allowed` (a `bool`-returning function that cannot propagate
  `?`) and the `creation/`-side sites now use `saturating_add`, matching every sibling counter in
  those same functions (`disallowed_extension_skips`, and `CreationReport`'s `files_added`/
  `directories_added`/`symlinks_added`, none of which have a checked variant). Added a regression
  test proving the `checked_add` extraction path fails closed with `QuotaExceeded { resource:
  IntegerOverflow }` at `usize::MAX` instead of silently wrapping.
- **`exarch-core`: a symlink pointing at a directory, passed directly as a top-level `create`
  source, crashed with an internal path-normalization error instead of being archived as a link
  (#512)**: `creation::walker::collect_entries` classified the directory-walk vs. single-entry
  branch using `path.is_dir()` (stat, follows symlinks), so a symlink-to-directory source was
  routed into `FilteredWalker`/`WalkDir` instead of `EntryType::Symlink`. `WalkDir` always
  dereferences its root regardless of `follow_links(false)`, so walking through the symlink root
  produced an empty relative path for the root entry, later failing with `paths in archives must
  have at least one component when setting path for ""`. The branch selector now reuses the
  `symlink_metadata` (lstat) already fetched for existence checking and tests `metadata.is_dir()`
  instead, so a symlink-to-directory source classifies as `EntryType::Symlink` by default —
  consistent with how #510 fixed the analogous symlink-to-file case — without dereferencing the
  source at all. When `follow_symlinks` is explicitly enabled, the branch selector additionally
  checks `path.is_dir()` (stat) so the symlink is still walked as a directory, preserving the
  pre-existing dereferencing behavior for that config instead of regressing it into an I/O error
  (TAR) or an empty archive (ZIP). Under the default (non-follow) policy, TAR archives the
  directory symlink as a link entry; ZIP has no on-disk representation for symlinks and continues
  to skip it with a `Skipped symlink` warning, per the ZIP policy already established in #510 — for
  a directory symlink this means the entire target tree is omitted from the ZIP archive (exit code
  0, `files_skipped: 1`), so callers who need the tree's contents in a ZIP must pass
  `--follow-symlinks`.
- **`exarch-core`: a symlink passed directly as a top-level `create` source was silently
  dereferenced into its target's file content instead of being archived as a link (#510)**:
  `creation::walker::collect_entries`'s single-file branch (taken when a source argument is not a
  directory) used `std::fs::metadata` (stat, follows symlinks) to classify the source and check its
  existence, so a symlink argument was misclassified as `EntryType::File` and a dangling symlink
  (target missing) failed existence checks with `SourceNotFound`, even though the identical
  directory-walk path already used lstat semantics and archived symlinks under a directory
  correctly. Both checks now use `std::fs::symlink_metadata` (lstat), so a symlink source
  classifies as `EntryType::Symlink` and a dangling symlink is no longer rejected as missing.
  Because the fix makes ZIP's `EntryType::Symlink` arm reachable for the first time (previously
  dead code — `walkdir` always dereferences directory-walk roots), `create_zip_internal_with_progress`
  also gained the `follow_symlinks` handling ZIP creation was missing: with `--follow-symlinks` it
  now embeds the target file's content, matching TAR's existing behavior, instead of silently
  producing an empty archive with `files_added: 0` and no warning.

  This is a behavior change for `exarch-core`, `exarch create <archive> <symlink>`, and the
  Python/Node.js bindings that call it: `exarch create a.tar link.txt` now stores a real symlink
  entry rather than the target's dereferenced content, so extracting that archive requires
  `--allow-symlinks` (deny-by-default) where it previously round-tripped without it.
- **`exarch-core`: hardened ZIP's `by_index()`/`name()` error paths inside `extract()`'s entry loop
  to route through the same warning aggregation and `ArchiveError::partial_or` wrapping as other
  failures in the loop**: `formats/zip.rs`'s extraction loop opened each entry via
  `self.inner.by_index(i)?` and read its name via `zip_file.name()?`, both using a bare `?` that
  returned the raw error immediately, bypassing the duplicate/disallowed-extension warning
  aggregation and `ArchiveError::partial_or` wrapping used for `process_entry` failures a few lines
  below. In practice this path is not reachable through the public API today: `ZipArchive::new()`
  already scans every entry via `by_index()` during its password-protection check, so any entry
  that would fail `by_index()`/`name()` is caught at open time, before `extract()`'s loop ever
  runs — the gap would only matter if the underlying reader's data changed between that scan and
  extraction, or in a future refactor that removes or narrows the open-time scan. Both failure
  sites now aggregate the same warnings and route through `ArchiveError::partial_or` before
  returning, via a shared `push_duplicate_skip_warnings` helper (mirroring TAR's existing helper of
  the same name), giving ZIP the same structural handling as TAR and 7z as defense-in-depth, not as
  a fix for a demonstrated user-facing bug.
- **`exarch-core`: a mid-archive extraction failure where every entry processed beforehand was
  skipped (not written) discarded the entire partial report, including its warnings (#505)**:
  `ArchiveError::partial_or` only wrapped a failure into `PartialExtraction { report, .. }` when
  `report.total_items()` (`files_extracted + directories_created + symlinks_created`) was nonzero.
  An archive whose only processed entries before the failure were rejected — e.g. by
  `--allowed-extensions` or as pre-existing duplicates — left `total_items()` at `0`, so
  `partial_or` returned the original error unwrapped, silently dropping `report.warnings` and
  `report.files_skipped` even though both were populated. `partial_or` now also treats a report as
  worth surfacing when `files_skipped > 0` or `warnings` is non-empty, without changing
  `total_items()` itself (it remains "items written to disk", matching its existing Python binding
  semantics and tests).
- **`exarch-cli`: `extract`'s human and `--json` output never surfaced `ExtractionReport.warnings`
  or `files_skipped` (#498)**: both fields are populated correctly by `exarch-core` and already
  exposed by the Python and Node.js bindings, but `format_extraction_result` in `output/human.rs`
  and `output/json.rs` only read `files_extracted`/`directories_created`/`symlinks_created`/
  `bytes_written`/`duration`, silently dropping any warnings (e.g. capped disallowed-extension or
  duplicate-skip summaries from #495/#497) and the skipped-file count. `format_extraction_result`
  now prints a `Files skipped:` line and a `Warnings:` section (mirroring `create`'s existing
  formatter), and the JSON `ExtractionOutput` struct gained `files_skipped`/`warnings` fields
  (mirroring `CreationOutput`).
- **`exarch-cli`: `extract`'s pre-flight destination-conflict error listed every conflicting path
  with no cap (#500)**: the pre-flight check in `commands/extract.rs` (run before core extraction,
  when `--force`/`--atomic` are absent) built an `anyhow::bail!` message listing one line per
  pre-existing destination file: with `max_file_count` defaulting to 10000, extracting an archive
  with many same-named entries over a populated destination could dump up to 10000 lines to
  stderr — the same unbounded-output class already fixed for `exarch-core`'s warning aggregation
  in #484/#490/#495/#497. `conflict_error_message` now sorts the conflicting paths before listing
  at most 10 of them and collapsing the remainder into a single `... and N more` summary line —
  sorting first keeps "first 10 shown" a deterministic, reproducible subset rather than whatever
  order the archive manifest happened to yield.
- **`exarch-cli`: `files_skipped`/`warnings` were dropped from the error-path JSON and human
  output on a mid-archive extraction failure (#503)**: when extraction stopped partway through
  (e.g. a symlink escape after some entries already extracted), the partial `ExtractionReport`
  carried `files_skipped` and `warnings`, but neither `format_error`'s `JsonPartialReport`
  (`output/json.rs`, `output/formatter.rs`) nor `PartialExtractionContext`'s `Display` impl
  (`error.rs`, used for human-readable output) surfaced them — only `files_extracted`,
  `directories_created`, `symlinks_created`, and `bytes_written` were reported, silently hiding
  any disallowed-extension or duplicate skips that happened before the failure. Both paths now
  include `files_skipped` and `warnings` (the human path only when non-empty, mirroring the
  existing success-path convention), without changing the existing "WARNING: Extraction was
  stopped..." / "HINT: ..." wording.
- **`exarch-core`: 7z's `duplicate_skips` counter used a plain `+= 1` instead of `saturating_add`,
  the only non-saturating skip counter in the codebase (#502)**: every other skip-counter increment
  — `disallowed_extension_skips` (`common.rs:452`), TAR/ZIP's shared `duplicate_skips`
  (`common.rs:704`), and TAR's `hardlink_duplicate_skips` (`tar.rs:397`) — already used
  `saturating_add` to avoid wrapping after `u64::MAX` skips; 7z's own counter
  (`formats/sevenz.rs:575`) was the one site still using bare `+= 1`. Switched to
  `duplicate_skips.saturating_add(1)`, matching the existing idiom exactly.
- **`exarch-python` and `exarch-node`: a `PartialExtraction` error dropped `files_skipped` and
  `warnings` when converted to the language-level exception/error (#508)**: both bindings'
  `convert_error` (`crates/exarch-python/src/error.rs`, `crates/exarch-node/src/error.rs`) only
  forwarded `files_extracted`/`bytes_written` from the `ExtractionReport` attached to
  `CoreError::PartialExtraction`, even though `exarch-core` has populated `files_skipped`/
  `warnings` on that report since #505 — the CLI got the fix in #503, but the bindings were
  never updated. Python's `convert_error` now also attaches `files_skipped` (`int`) and `warnings`
  (`list[str]`) to the raised exception; Node's now also appends `filesSkipped=N` and a
  Rust-`Debug`-formatted `warnings=[...]` fragment to the thrown error's message, following the
  same `key=value` convention as the existing `filesExtracted`/`bytesWritten` suffix. The
  `warnings=[...]` fragment on the Node side is for human/log inspection only — it is not
  guaranteed valid JSON and must not be `JSON.parse`d.
- **`exarch-core`: TAR, ZIP, and 7z pushed one unbounded, path-bearing warning `String` per entry
  rejected by the extension allowlist (#495)**: `common::check_extension_allowed` (shared by all
  three format handlers) pushed a `"skipped entry with disallowed extension: {path}"` warning
  directly into `report.warnings` for every rejected entry, growing the report proportional to
  archive size with no cap — the same class of issue already fixed for pre-existing-duplicate skips
  in #484/#490. The function now increments a `disallowed_extension_skips` counter instead; each
  format's `extract()` aggregates it into at most one `"skipped N entries with disallowed
  extensions"` warning once extraction completes. `report.files_skipped`'s count is unaffected.
- **`exarch-python`: a raising progress callback was silently swallowed during extraction/creation
  (#489)**: `PyProgressAdapter::on_entry_start` discarded both the return value and any Python
  exception from `self.callback.call1(...)` via `let _ = ...`, so a callback raising to signal an
  abort (an anomaly check, a quota/policy decision, a cancellation request) had no effect —
  extraction or creation ran to completion as if nothing happened. The exception is now captured
  instead of discarded; consistent with `exarch-node`'s `NodeProgressAdapter` (#465/#485), the
  underlying `ProgressCallback` contract has no cancellation signal, so the operation still runs to
  completion (further callback dispatches are skipped once an exception is captured), and the
  result is merged once it returns: if the operation otherwise succeeded, the callback's exception
  now propagates to the caller, carrying `files_extracted`/`files_added` and `bytes_written`
  attributes describing what was written, plus a `progress_callback_error = True` marker
  attribute — needed because those two counter attribute names are the same ones a genuine
  partial extraction/creation failure carries (see `extract_archive`'s existing
  `hasattr(e, "files_extracted")` idiom), so the marker is what tells the two apart; if the
  operation also failed, the core error stays primary (a raising callback can never mask a
  security error) with the callback's exception chained onto it via `__cause__`.
- **`exarch-core`: `SafeSymlink::validate` did not explicitly reject Windows drive/UNC prefix or
  root-relative components in a symlink target, relying only on `is_absolute()` (#491)**: a
  drive-relative target like `C:foo` (no backslash after the colon, `Prefix` without `RootDir`) and
  a root-relative target like `\evil` (`RootDir` without `Prefix`) are both not `is_absolute()` per
  Rust's definition, which requires both components together, yet each still resolves relative to
  the current directory/drive — a GHSA-9ppj-qmqm-q256-class bypass. `SafeHardlink::validate`
  (`security/hardlink.rs`, tag `H-SEC-2`) and `SafePath::validate` already carry this explicit
  `Component::Prefix(_) | Component::RootDir` rejection; `SafeSymlink::validate` only carried it as
  an unstated side effect of `PathBuf::push`'s Windows prefix-without-root replacement behavior in
  `resolve_through_symlinks`. Added the same explicit guard so the rejection is deliberate rather
  than incidental.
- **`exarch-core`: TAR and ZIP `skip_duplicates = true` pushed one unbounded warning `String` per
  pre-existing-duplicate entry, symlink, or (TAR-only) hardlink (#490)**: `report.warnings` grew by
  one entry per skipped duplicate, proportional to archive size with no cap — the same class of
  issue already fixed for 7z in #484/#487. `common::extract_file_with_permit` and
  `common::create_symlink` (shared by both formats) and TAR's own inline hardlink duplicate-skip
  path in `create_hardlink` now accumulate counters instead, and each format's `extract()` pushes at
  most two aggregated warnings once extraction completes (one for file/symlink duplicates, plus one
  for hardlink duplicates on TAR, since ZIP has no hardlink entry type). `report.files_skipped`'s
  count is unaffected.
- **`exarch-core`: 7z `skip_duplicates = false` deleted a pre-existing destination directory tree
  instead of failing like TAR/ZIP's `EISDIR` (#483)**: when a 7z file entry's destination path was
  occupied by a pre-existing directory, extraction called `remove_dir_all` on it and wrote a fresh
  file in its place, recursively discarding the entire tree. TAR/ZIP instead fail with `EISDIR` via
  `create_file_with_mode` and leave the directory untouched. 7z now fails the same way instead of
  deleting anything, propagating `ArchiveError::Io` with `ErrorKind::IsADirectory` preserved (routed
  out-of-band around the lossy `sevenz_rust2::Error` string-based conversion, which would otherwise
  collapse the kind to `Other` and risk misclassifying certain destination paths as encryption
  errors). A pre-existing *symlink* at the destination — including one pointing at a directory — is
  handled separately by #477/#478's `ELOOP` rejection (see `### Security` below) and never reaches
  this check. **Behavior change**: callers relying on 7z silently overwriting a pre-existing
  destination directory must now handle an extraction failure for that entry instead.
- **`exarch-core`: 7z `skip_duplicates = true` pushed one unbounded warning `String` per
  pre-existing-duplicate entry (#484)**: `report.warnings` grew by one entry per skipped duplicate,
  proportional to archive size with no cap. Replaced with a single aggregated warning
  (`"skipped N entries as pre-existing duplicates"`) emitted once extraction completes, if any
  entries were skipped this way. `report.files_skipped`'s count is unaffected. TAR/ZIP's equivalent
  per-entry duplicate-skip warning was fixed the same way in #490.
- **`exarch-core`: 7z `skip_duplicates` check missed a dangling symlink at the destination path
  (#468)**: `dest_path.exists()` follows symlinks and returns `false` for a dangling symlink, so a
  pre-existing dangling symlink occupying an entry's destination silently passed the duplicate
  check instead of being detected. With `skip_duplicates = true` the entry is now correctly skipped
  rather than silently replacing the symlink; with `skip_duplicates = false`, this check's own
  destination is still replaced via `rename` rather than followed, so this specific check is not a
  symlink-escape vector (unlike TAR/ZIP, which hard-fail via `O_NOFOLLOW` here — that cross-format
  divergence is tracked separately in #477). This is unrelated to the temp-file creation step
  earlier in the same write path, which is a separate, open symlink-escape vector tracked as #471.
  Replaced the check with `dest_path.symlink_metadata().is_ok()`, matching the same simplification
  applied to `formats::common::create_symlink`'s equivalent duplicate check.
- **`sanitize_path_for_error`/`sanitize_io_error_for_error` duplicated verbatim across bindings
  (plus a third, unused copy in `exarch-core` itself), and over-redacted attacker-authored paths
  (#463, #462)**: the profile-gated redaction helpers added by #453 were byte-identical,
  independently-maintained copies in `crates/exarch-python/src/error.rs` and
  `crates/exarch-node/src/error.rs`, with no shared source or cross-binding test; a third,
  never-called copy of the same policy also lived in `ArchiveError::to_ffi_message` and carried
  the same bugs. Hoisted the two binding-local helpers into a new `exarch-core` module,
  `error::redaction` (re-exported as `exarch_core::sanitize_path_for_error`,
  `exarch_core::format_entry_path_for_error`, and `exarch_core::sanitize_io_error_for_error`) —
  both bindings' `convert_error` bind the path per match arm and call the correct algorithm
  directly (preserving the compiler's exhaustiveness guarantee that a new `ArchiveError` variant
  forces every call site to handle it explicitly), and `ArchiveError::to_ffi_message` (previously
  the buggy third copy, see `### Changed` for its resulting signature break) calls the same two
  algorithms via a new `ArchiveError::redacted_path()` helper. Only the two redaction algorithms
  are single-sourced this way — the variant-to-algorithm mapping itself is still applied
  independently in three places (`redacted_path()`, and each binding's `convert_error`), guarded
  by tests in each. While hoisting, fixed over-redaction: `PathTraversal`, `SymlinkEscape`, and
  `HardlinkEscape` carry an archive-relative path the attacker authored inside the archive entry,
  not a host filesystem path (see `exarch-core/src/types/safe_path.rs` and `safe_symlink.rs`), so
  redacting them to filename-only in release builds hid nothing from the attacker while destroying
  the defender's ability to identify the offending entry in redacted logs. These three variants —
  and `InvalidPermissions`, which carries the same kind of archive-relative entry path (see
  `inspection::verify`) — now keep the full path in both debug and release builds.
  `SourceNotFound`, `SourceNotAccessible`, `OutputExists`, `UnknownFormat`, and `Io` are unaffected
  and remain redacted to filename-only (or `ErrorKind` description, for `Io`) in release builds,
  since those genuinely carry host-derived paths. **Behavior change**: release-build error
  messages for `PathTraversal`, `SymlinkEscape`, `HardlinkEscape`, and `InvalidPermissions` now
  include the full archive entry path where they
  previously showed only the filename.

- **`io::Error::other(...)` call sites collapsed to the uninformative "other error" message in
  release builds after #453's redaction fix (#464)**: `#453` reduced `CoreError::Io` messages to
  their `std::io::ErrorKind` description in release builds to close a host-path leak, which is
  sound for OS-originated `ErrorKind`s but degraded every `ErrorKind::Other` call site (built via
  `std::io::Error::other(...)` in `creation::walker`, `creation::zip`, and the I/O-class branch of
  `formats::sevenz`'s error mapping) to the fixed string "other error", losing all diagnostic
  value. Added `exarch_core::IoContext`, which pairs a static, non-path-bearing summary (e.g.
  "failed to read entry metadata") with the dynamic detail (which may embed a host path) at each
  of those call sites. `exarch-core`'s shared `sanitize_io_error_for_error` (see the `#463`/`#462`
  entry above, which hoisted it out of both bindings into `error::redaction`) now recognizes
  `IoContext` via `io::Error::get_ref` downcasting and surfaces its static `context` in release
  builds instead of the generic `ErrorKind` description, while debug builds continue to show the
  full detail. Because both bindings call that one shared function, they pick this up without
  binding-local logic. No host path can leak through `context`, since it is always a `&'static
  str` fixed at the call site. The redaction itself is unit-tested in `error::redaction`, and the
  release-mode behaviour is asserted end-to-end against the compiled bindings by `exarch-python`'s
  `tests/test_error_redaction.py` and `exarch-node`'s `tests/error-redaction.test.js`, which
  trigger a real walkdir failure through `create_archive` and check that the `IoContext` summary
  survives while the host path and raw OS detail do not.

- **`exarch-node`: a throwing progress callback crashed the process uncatchably (#465)**:
  `NodeProgressAdapter` dispatched the JS progress callback via `ThreadsafeFunction::call` in
  fire-and-forget `NonBlocking` mode, which routes a JS throw through `napi_fatal_exception` —
  terminating the process with an uncatchable `uncaughtException`, even when the call site was
  wrapped in `try`/`catch`. The adapter now awaits `ThreadsafeFunction::call_async_catch` (via
  `Handle::block_on`, since the dispatch runs on a `spawn_blocking` worker thread) and captures a
  JS throw into the adapter instead; the captured error now rejects the returned promise rather
  than crashing the host process. This covers both `extractArchiveWithProgress` and — since the
  create-side progress API landed in #469 — `createArchiveWithProgress`, which share the adapter.
  Because the operation cannot be aborted from a progress callback (the `ProgressCallback`
  contract has no cancellation signal), a callback throw and a core failure can both occur in
  the same run — neither is discarded. When the core operation also failed, its error stays
  primary and keeps its error-code prefix (`SYMLINK_ESCAPE`, `QUOTA_EXCEEDED`, `IO_ERROR`, …) at
  the start of the message with a fixed ` | progressCallbackError: see cause` marker appended, so
  a throwing callback cannot mask a security violation from callers matching on that prefix. When
  the operation succeeded, the rejection is prefixed `PROGRESS_CALLBACK_ERROR` and carries
  `filesExtracted=N, bytesWritten=M` (extraction) or `filesAdded=N, bytesWritten=M` (creation), so
  callers can still tell what was written to disk. In both cases the original JS exception is
  preserved as the rejection's `cause` property, retaining its class and stack; its text and stack
  are never copied into the message, since the stack embeds an absolute host path (which #453
  redacts everywhere else in release builds) and the throw content is attacker-influenced whenever
  the callback echoes archive entry data — read `cause` for the callback's detail rather than
  parsing it out of `message`.
  At the time this landed, throwing a bare primitive (string, number, boolean) from the callback
  was a known, documented limitation that still crashed the process on both `*WithProgress`
  functions; see the following entry for the fix.
  `createArchiveWithProgressSync` cannot use the awaiting dispatch at all: it runs on the JS
  thread, so no tokio runtime is entered (`Handle::current()` panicked) and awaiting a call that
  only the blocked event loop can deliver would deadlock. It now dispatches unawaited and is
  documented accordingly — every call arrives after the function has already returned its
  `CreationReport`, so a throw cannot be merged into the result and instead surfaces as an
  ordinary `uncaughtException`, observable via `process.on('uncaughtException', …)`. Because that
  path never enters `call_async_catch`, the primitive-throw crash above never applied to it —
  string, number, and boolean throws already reached `uncaughtException` intact, exactly like an
  `Error` throw, so it needed no fix and is unaffected by the following entry.

- **`exarch-node`: throwing a bare primitive from a progress callback still crashed the process
  (#473, follow-up to #465)**: #465's fix above only covered `Error`/object throws on
  `extractArchiveWithProgress` and `createArchiveWithProgress` — a callback throwing `'oops'`,
  `42`, or `true` still crashed the process uncatchably, because the `napi_invalid_arg` status
  that `call_async_catch`'s dispatcher gets back from `napi_create_reference()` on a primitive
  exception value is escalated to `napi_fatal_exception` regardless of the exception having
  already been delivered correctly to the Rust side — an upstream napi-rs 3.12.0 defect that
  cannot be fixed from this crate. Both functions now wrap the user-supplied `progress` callback
  in a small JavaScript shim (built via `Env::run_script`, applied inside a shared
  `ProgressCallback::from_napi_value` impl before the `ThreadsafeFunction` is constructed) that
  catches any synchronous throw and, unless the thrown value is already an object or function
  `napi_create_reference()` can reference, re-throws a new `Error` carrying the original value as
  `cause` — so napi-rs's dispatcher never observes a primitive crossing the callback boundary in
  the first place. A non-function `progress` argument is now also rejected immediately via a
  `ValueType` check, instead of running the whole operation to completion first. Does not cover an
  `async` progress callback whose returned `Promise` rejects with a primitive — a `try`/`catch`
  only observes synchronous throws — nor `createArchiveWithProgressSync`, which was never affected
  by this class of bug (see the preceding entry).

- **`exarch-python` error messages leaked full absolute paths in release builds, and both
  bindings leaked host paths embedded in `CoreError::Io` messages (#453)**:
  `crates/exarch-python/src/error.rs` called `path.display()` directly and unconditionally for
  every path-carrying `ArchiveError` variant (`PathTraversal`, `SymlinkEscape`, `HardlinkEscape`,
  `InvalidPermissions`, `SourceNotFound`, `SourceNotAccessible`, `OutputExists`,
  `UnknownFormat`), unlike `exarch-node`'s equivalent module which already redacted paths to just
  the filename in release builds. Added a profile-gated `sanitize_path_for_error` helper matching
  `exarch-node`'s behavior (full path under `debug_assertions`, filename only otherwise) and
  routed every path-carrying variant through it. Separately, `CoreError::Io` was found to bypass
  redaction in **both** bindings: `exarch-core`'s `DestDir` validation (e.g. "directory is not
  writable: `{canonical_path}`") embeds a fully-canonicalized host path directly in the `io::Error`
  message text, reachable from every extraction call via `DestDir::new_or_create`, and neither
  binding's `Io` arm redacted it. Since the message is free-form text with no structured path
  field, added a `sanitize_io_error_for_error` helper to both bindings that keeps the full
  `Display` output under `debug_assertions` but reduces it to just the `std::io::ErrorKind`
  description in release builds, closing the same leak class at the one variant that had been
  missed. Neither `exarch-python` nor `exarch-node` now leaks internal directory structure in
  release-build error messages.
- **`exarch-cli` human-readable sizes >= 1 TB rendered as an inflated GB figure instead of TB
  (#451)**: `HumanFormatter::format_size` (`crates/exarch-cli/src/output/human.rs`) and
  `progress::humanize_bytes` (`crates/exarch-cli/src/progress.rs`) were two independent
  byte-humanization implementations; only the `progress` copy had a TB tier. Consolidated both into
  a single `output::humanize_bytes` (`crates/exarch-cli/src/output/mod.rs`) with the TB-inclusive
  ladder, so `extract`/`list --long --human-readable` output for archives or entries at or above 1
  TB now shows `"... TB"` instead of a misleadingly large GB number (e.g. `u64::MAX` bytes now
  renders `"16777216.0 TB"`, not `"17179869184.0 GB"`).
- **TAR/ZIP file writes only observed their `QuotaPermit` by shared reference instead of
  consuming it (#445)**: unlike 7z's `write_file_with_permit` (#440), `formats::common`'s shared
  `extract_file_generic` runtime-guarded `ValidatedEntryType::File(_)` against `&ValidatedEntry`
  and never took ownership of the permit. Renamed it to `extract_file_with_permit`, taking
  `safe_path: &SafePath`, `mode: Option<u32>`, and `permit: QuotaPermit` by value instead of
  `&ValidatedEntry`; `formats::common::create_directory` narrows to `&SafePath` for the same
  reason (its body only ever read `validated.safe_path()`). TAR's extraction dispatch now matches
  exhaustively on `ValidatedEntry::into_parts()`, so only the `File` arm can even bind a
  `QuotaPermit` — a compiler-enforced impossibility, not a runtime check. ZIP's dispatch also
  calls `into_parts()` and moves the permit by value, but retains a runtime
  `let ValidatedEntryType::File(permit) = entry_type else { return Err(..) }` fail-closed guard,
  since ZIP's file/directory/symlink branches aren't a single exhaustive match; this relies on
  `EntryValidator::validate_entry(&EntryType::File, ..)` always producing
  `ValidatedEntryType::File`, an invariant covered by the existing `test_validate_file_entry`. No
  quota arithmetic or validation behavior changed for either format.

- **7z file writes discarded their `QuotaPermit` instead of consuming it (#440)**: unlike TAR/ZIP,
  7z's `ValidatedEntryType::File(_)` write arm matched the permit and dropped it via `_`, so the
  capability-token guarantee introduced in #436 covered TAR and ZIP but not 7z. Added
  `ValidatedEntry::into_parts()` (a consuming accessor, since `QuotaPermit` is neither `Clone` nor
  `Copy` and `entry_type()` only lends a shared reference) and a new `write_file_with_permit`
  helper in `formats/sevenz.rs` that takes `QuotaPermit` by value, mirroring
  `formats::common::copy_file_with_permit`. 7z's atomic temp-file-then-rename write now cannot
  compile without a genuine permit obtained from `EntryValidator::validate_entry`. No quota
  arithmetic or validation behavior changed.

- **TAR creation silently dropped empty directories (#400)**: `create_tar_internal_with_progress`
  in `crates/exarch-core/src/creation/tar.rs` only incremented a counter for `EntryType::Directory`
  entries without ever writing a directory header to the TAR stream. All four TAR variants
  (`.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`) plus plain `.tar` now write an explicit directory
  entry for every directory in the source tree (including empty and nested-empty directories),
  matching the ZIP handler's existing behavior. As part of this fix, `directories_added` in
  `CreationReport` now excludes the archive root itself (consistent with ZIP), so it may report
  one fewer directory than before for the same source tree.
- **`bytes_compressed` in `CreationReport` was inaccurate for every creation format (#402)**: ZIP
  never assigned `bytes_compressed` (always `0`, causing `compression_percentage()` to always
  report the "perfect compression" `100.0` fallback). TAR measured the pre-compression TAR
  stream size (headers + padding, before the gzip/bzip2/xz/zstd encoder), not the actual
  compressed bytes on disk. Both are now measured from the real on-disk archive file size after
  the writer/encoder is fully flushed and finished, for ZIP and all TAR variants (including plain
  `.tar`). `compression_ratio()` and `compression_percentage()` now reflect real compression
  results. The now-unused `crate::io::CountingWriter` (crate-internal only) was removed.
- **`list_archive()` re-implemented quota checks instead of reusing `QuotaTracker` (#396)**:
  the three per-format listing functions in `exarch-core`'s `inspection::list` module each
  duplicated total-size and file-count quota logic inline, independently of the `QuotaTracker`
  used by extraction. This duplicate implementation was weaker than the original: it never
  checked `max_file_size` per entry, and computed the running total-size check with unchecked
  `+` instead of `checked_add`, so a crafted archive with entry sizes near `u64::MAX` could wrap
  `total_size` in a release build and silently bypass `max_total_size` during listing. All three
  listing functions (TAR, ZIP, 7z) now route every entry through the same `QuotaTracker` used by
  extraction, closing both gaps. This does not make listing and extraction fully equivalent:
  extraction's `QuotaTracker` only records `EntryType::File`, while listing records every entry
  type (directories, symlinks, hardlinks too) — a pre-existing, unrelated divergence.

  **BREAKING CHANGE:** `list_archive()` and `verify_archive()` — and by extension the `list`/
  `verify` CLI subcommands and the `exarch-python`/`exarch-node` bindings — now reject any single
  entry larger than `max_file_size` (default 50 MB) during listing; previously only file count
  and total size were enforced there. `list`/`verify` gain a new `--max-file-size` CLI flag
  (mirroring `extract`/`create`) to raise this limit; there was previously no way to configure it
  for these two commands. `verify_archive()`'s internal pre-flight listing pass keeps
  `max_file_size` unlimited so an oversized entry still surfaces as a `VerificationIssue`
  (`Fail` status with an itemized report) via the existing per-entry check in `verify_entry`,
  rather than aborting before any report exists — `verify`'s "report, don't hard-fail" contract
  is preserved.
- **`SecurityViolation` error text was duplicated for pre-extraction violations (#403)**:
  `convert_extraction_error` in `exarch-cli` rebuilt the wrapped `ArchiveError`'s own Display
  text as anyhow context, so the reason (e.g. "banned path component: .git") appeared twice in
  both `--json` and human text output whenever a violation was caught during listing/
  pre-validation (banned path components, disallowed symlinks/hardlinks, disallowed solid 7z
  archives). The reason now appears exactly once, and the CLI's own context adds a hint naming
  the actual policy flags (`--allow-symlinks`, `--allow-hardlinks`, `--allow-solid-archives`,
  `--banned-component`) instead of repeating the source error's text.
- **Redundant `unsafe impl Send` on `PyProgressAdapter` in `exarch-python` (#405)**: pyo3 0.29's
  `Py<T>` is `Send` for all `T` unconditionally, so `PyProgressAdapter { callback: Py<PyAny>, .. }`
  already auto-derives `Send`. Removed the manual `unsafe impl Send` block; no `unsafe` code was
  actually required.
- **Stale generated `exarch-node/index.d.ts` (#404)**: the napi-rs generated type declarations
  still listed only 2 of the 7 default `banned_path_components` entries in the `SecurityConfig`
  doc comment table, out of sync with the Rust source. Regenerated via `napi build`.
- **`test-python` CI job uploaded duplicate coverage to Codecov 5x per run**: the job's
  `python-version` matrix (3.10-3.14) ran `pytest --cov` and uploaded to Codecov under the same
  `exarch-python` flag on every leg, even though all 5 legs exercise the same Rust-backed
  bindings and test suite. Coverage generation and the Codecov upload now run only on the 3.12
  leg; the other 4 legs still run the full test suite without coverage instrumentation. Also
  fixed `.github/codecov.yml`'s `after_n_builds` (was `1`, which raced the real 6-upload count
  per run and could post PR comments before all uploads landed; now `2`, matching the `coverage`
  and `test-python` jobs' single upload each), and added the missing `flags: exarch-core,
  exarch-cli` to the `coverage` job's upload — those two flags were declared with their own
  thresholds in `codecov.yml` but never received any tagged data.
- **TAR hardlink byte/count accounting used unchecked `+=` (#427)**: `TarArchive::create_hardlink`
  incremented `ExtractionReport::files_extracted`/`bytes_written`/`files_skipped` with plain `+=`
  after copying a hardlink's target bytes, inconsistent with `formats::common::extract_file_generic`'s
  `checked_add`-guarded `bytes_written` accounting. All three counters in `create_hardlink` now use
  the same `checked_add(..).ok_or(ArchiveError::QuotaExceeded { resource: QuotaResource::IntegerOverflow })`
  pattern; this is not yet a crate-wide guarantee, since `formats/common.rs` and `formats/sevenz.rs`
  still increment their own `files_extracted` counters with unchecked `+=`.
- **`cargo doc --workspace` silently overwrote one target's docs (#429)**: `exarch-cli`'s
  `[[bin]]` target and `exarch-python`'s `[lib]` target both used the crate name `exarch`, so
  rustdoc wrote both targets' output to the same path and one silently clobbered the other. The
  build itself still exited 0 — this is a `cargo`-level warning, not a rustdoc lint, so
  `RUSTDOCFLAGS="-D warnings"` never caught it. Renamed the `exarch-python` Cargo `[lib]` target
  to `exarch_pylib`; the `exarch-cli` binary name is unchanged since it is the user-facing name
  installed via `cargo install`. Considered and rejected `doc = false` on `exarch-cli`'s
  `[[bin]]` as a smaller alternative fix: it would resolve the collision in one line without
  touching Python packaging, but sacrifices exarch-cli's own rustdoc output, which the rename
  preserves for both targets. Also added `module-name = "exarch"` under `[tool.maturin]` in
  `crates/exarch-python/pyproject.toml`, since maturin otherwise derives the expected `PyInit_*`
  symbol name from the Cargo `[lib]` name and would no longer find the `#[pymodule] fn
  exarch(...)` entry point, breaking the Python extension import. The CI `Documentation` job
  (`.github/workflows/ci.yml`) now fails if `cargo doc`'s output contains an "output filename
  collision" warning, closing the gap that let this regression ship silently in the first place.

## [0.5.2] - 2026-07-27

### Added

- **CLI binary releases**: `exarch-cli` release binaries are now built and attached to every
  GitHub release for Linux (x86_64, aarch64), macOS (x86_64, aarch64), and Windows (x86_64) as
  `exarch-<version>-<target>.tar.gz` / `.zip` archives with `.sha256` checksums.
- **`scripts/install.sh`**: a POSIX-sh installer that downloads, checksum-verifies, and installs
  the correct prebuilt `exarch` binary for the host platform. Also attached to every release.
- `skills/exarch-cli/SKILL.md` and `crates/exarch-cli/README.md` now document both install
  methods above as secondary alternatives to `cargo install exarch-cli`.

### Fixed

- **`verify --json` printed two concatenated top-level JSON documents on FAIL (#387)**: the
  verification report (with `data.status == "FAIL"`) was always printed, and then the command
  bailed with an error that `main`'s top-level handler also serialized to stdout, breaking
  single-document JSON parsing. `verify::execute` now returns a sentinel error that `main`
  recognizes and skips re-printing in `--json` mode; human-readable output still prints the
  "Archive verification failed" message on stderr as before. The command still exits non-zero
  on FAIL in both modes.
- **`extract --json` never populated `error.partial_report` (#386)**: `format_error` looked up
  `PartialExtractionContext` via `error.chain().find_map(downcast_ref)`, which never matches
  because `anyhow::Error::context(...)` requires a direct top-level `downcast_ref` to see
  through the context wrapper. Switched to `error.downcast_ref::<PartialExtractionContext>()`,
  so partial extraction progress is now correctly reported in JSON error output.
- **`exarch-python` CI failing `ruff format --check` on `README.md`**: ruff 0.16.0 started
  formatting Python code blocks embedded in Markdown files, which flagged pre-existing
  inline-comment spacing and blank-line inconsistencies in `crates/exarch-python/README.md`.
  Reformatted the file with the new ruff to match.

### Changed

- `anyhow`, `clap`, `libc`, `napi`/`napi-derive`, `serde_json`, `thiserror`, `time`, and `tokio`
  bumped to their latest compatible patch/minor releases via automated dependency updates
  (`Cargo.lock` only, no direct manifest changes).
- `@biomejs/biome` bumped from `^2.5.3` to `^2.5.5` in `exarch-node`.
- `@napi-rs/cli` bumped from `^3.7.2` to `^3.7.4` in `exarch-node`.
- Refreshed `exarch-python` dev dependencies via `uv lock` (lock-only, no manifest changes).

## [0.5.1] - 2026-07-09

### Fixed

- **7z `allow_absolute_paths` bypassed by upstream path check (#374, #375)**: `sevenz-rust2`
  0.21.1 added an internal path-safety check inside `decompress_with_extract_fn` that blocked
  absolute-path entries before `EntryValidator` ever saw them, breaking the
  `allow_absolute_paths` flag for 7z archives. `extract_with_callback` now uses
  `ArchiveReader::for_each_entries` directly, which has no built-in path check, restoring
  `EntryValidator` as the sole and authoritative guard for 7z path security (traversal,
  absolute paths, symlinks).

- **7z backslash path traversal (#376)**: Entry names with embedded `\` (e.g. `..\..\x`)
  are now normalized to `/`-separated paths before validation. Previously, on Unix, such
  names were treated as a single path component and slipped past traversal detection; they
  are now correctly rejected as `PathTraversal` errors.

- **DRY: centralized entry-name normalization (#365)**: Extracted
  `formats::common::normalize_entry_name` as the single shared point for `\` → `/`
  normalization. The 7z handler now calls this helper in the pre-validation loop, the
  extraction callback, and the list/verify path (`inspection/list.rs`), so that all three
  operations agree on traversal detection. `SafePath::validate` documents the caller contract
  that entry names must be normalized before `PathBuf` construction.

- **RUSTSEC-2026-0204 (#380)**: Bumped `crossbeam-epoch` (transitive, via criterion's
  `rayon` -> `crossbeam-deque` chain) from 0.9.18 to 0.9.20, remediating an invalid pointer
  dereference in its `fmt::Pointer`/`fmt::Display` implementations.

### Changed

- `pyo3` bumped from `0.28.3` to `0.29.0`.
- `sevenz-rust2` bumped to `0.21.3`; `napi`/`napi-derive`, `anyhow`, `time`, `rustc-hash`,
  `clap_complete`, `console`, and `indicatif` bumped to their latest compatible patch/minor
  releases.
- Refreshed transitive dependencies via `cargo update` (18 lock entries updated, no direct manifest changes).
- `@biomejs/biome` bumped from `^2.4.15` to `^2.5.3` in `exarch-node`.
- `@napi-rs/cli` bumped from `^3.6.2` to `^3.7.2` in `exarch-node`.
- `pytest-cov` minimum raised from `>=6.0` to `>=7.0` in `exarch-python`.
- `mypy` minimum raised from `>=1.0` to `>=2.0` in `exarch-python`.
- `ruff` minimum raised from `>=0.8` to `>=0.15` in `exarch-python`.
- `maturin` minimum raised from `>=1.0` to `>=1.14` in `exarch-python`.

## [0.5.0] - 2026-06-05

### Added

- `detect_format` now falls back to magic-byte inspection when the file extension
  is absent, unrecognised, or contradicts the file content. Seven signatures are
  recognised: ZIP (local-file header, EOCD, split-archive marker), GZIP, BZ2, XZ,
  Zstd, 7z, and TAR USTAR. When magic bytes and extension disagree, magic takes
  precedence. Archive creation is unaffected — `determine_creation_format` uses
  extension-only detection so stale on-disk bytes cannot override the caller's
  intent (#353).
- `extract` command now exposes three previously hidden `SecurityConfig` fields as CLI flags:
  `--max-path-depth <N>` (default 32), `--banned-component <COMPONENT>` (repeatable; replaces
  the default ban list when provided), and `--allow-absolute-paths` (flag). Operators can now
  tune path depth and component ban lists without recompiling (#303).
- `create` CLI subcommand: `--max-file-size <BYTES>` flag (supports K/M/G/T suffixes) skips
  source files larger than the given threshold during archive creation (#306).
- `create` CLI subcommand: `--preserve-permissions` flag (default: true) controls whether
  Unix file permissions are stored in the archive; pass `--preserve-permissions=false` to
  create a portable archive without platform-specific permission bits (#306).
- Python and Node.js bindings now expose `ExtractionOptions` with `skip_duplicates`. Python:
  `ExtractionOptions` class with `with_skip_duplicates(skip=True)` builder. Node.js:
  `ExtractionOptions` class with `withSkipDuplicates(skip?)` builder. Both `extract_archive`
  and `extract_archive_with_progress` accept an optional `options` parameter (#313).
- Python and Node.js bindings expose `ExtractionOptions.atomic`. Python: `with_atomic(bool)`
  builder and `atomic` getter/setter. Node.js: `withAtomic(bool?)` builder and `atomic` getter.
  Atomic mode extracts to a staging directory first, then renames it to the destination — the
  output directory must not pre-exist (#322).

### Changed

- ZIP extraction with `allow_absolute_paths = true`: entries whose raw name begins with `/`
  (e.g. `/etc/passwd`) are now written inside the destination directory after the leading
  slash is stripped (producing `<dest>/etc/passwd`), consistent with the TAR and 7z behavior
  introduced in #350. Without the flag the behavior is unchanged — such entries are still
  rejected with `PathTraversal`. This alignment was made explicit during the `process_entry`
  refactor (#352).

### Performance

- `ZipArchive::extract()` now calls `by_index()` exactly once per entry instead of twice.
  The local file header seek+read was previously performed once for the progress callback and
  again inside `process_entry`; the two calls are now merged, halving header I/O on archives
  with many small entries (#341).

### Fixed

- Absolute entry paths (e.g. `/etc/shadow`) and Windows drive/UNC paths (e.g. `C:\...`,
  `\\server\share\...`) are now stripped centrally in `SafePath::validate_with_context` when
  `allow_absolute_paths` is enabled, instead of in each format handler separately. The three
  per-format pre-stripping workarounds in `tar.rs`, `zip.rs`, and `sevenz.rs` have been
  removed. Also fixes bare-slash entries (`/`) returning `io::Error` instead of
  `PathTraversalError` (#347, #348).
- `exarch create --quiet --json` now emits JSON to stdout instead of
  suppressing it. `--quiet` no longer silences `--json` output for any
  command (#357).
- Node.js `SecurityConfig` JSDoc table now lists all 7 default `banned_path_components`
  (`.git`, `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.env`); previously only `.git` and
  `.ssh` were shown, which could mislead users into thinking the remaining five needed to be
  added manually (#355).
- `exarch list --json -l` now includes `symlink_target` and `hardlink_target` in
  the JSON output for symlink and hardlink entries. Previously the fields were
  populated in `exarch-core` but silently dropped by the CLI JSON formatter (#346).
- `exarch list -l` now displays symlink and hardlink targets in the long text format:
  entries render as `l755  0  link.txt -> target.txt` instead of omitting the target (#349).
- Python `ExtractionOptions` tests no longer unconditionally skip: replaced the
  `pytest.skip(...)` guard with `pytest.importorskip("exarch")` at module level so all 14
  round-trip assertions execute when the extension is built (#342).
- Roundtrip integration tests now verify extracted file contents against the source data for
  all supported formats (tar.gz, tar.bz2, tar.xz, tar.zst, zip). Previously, tests only
  asserted that extraction succeeded and files existed, which would have allowed silent data
  corruption to go undetected (#335).
- CLI roundtrip tests (`test_roundtrip_tar_gz_single_file`, `test_roundtrip_zip_directory`)
  now assert extracted file contents match the original source bytes (#335).
- Python: `exarch.pyi` `SecurityConfig` and `CreationConfig` builder methods
  (`max_file_size`, `max_total_size`, `max_compression_ratio`, `max_file_count`,
  `max_path_depth`, `max_solid_block_memory`, `preserve_permissions`,
  `compression_level`, `follow_symlinks`, `include_hidden`, `exclude_patterns`,
  `max_file_size`) were missing the `with_` prefix; renamed to match the Rust
  implementation (`with_max_file_size`, `with_compression_level`, etc.) so type
  checkers accept valid code (#334).
- Python: `SecurityConfig` and `CreationConfig` scalar getters (`max_file_size`, `max_total_size`, `max_compression_ratio`, `max_file_count`, `max_path_depth`, `max_solid_block_memory`, `preserve_permissions`, `compression_level`, `follow_symlinks`, `include_hidden`, `exclude_patterns`) now return their values correctly instead of a bound method. Builder methods were renamed to `with_<field>` (e.g. `with_max_file_size(...)`) to eliminate the PyO3 name collision (#315).
- 7z force-overwrite now removes existing file before re-extraction when `skip_duplicates=false`; previously it returned a `PartialExtraction` error instead of overwriting (#323).
- Node.js: `index.d.ts` now declares `setMaxSolidBlockMemory(size: number): this` and `get maxSolidBlockMemory(): number` for `SecurityConfig`; the file is committed to the repository so TypeScript consumers have correct types without building from source (#311).
- Node.js: `index.d.ts` regenerated to include `ExtractionOptions` class and the fourth
  `options` parameter on all `extract*` signatures; the file was stale after PR #324 (#330).
- Node.js: `extractArchiveWithProgress` JSDoc corrected — numeric callback arguments
  (`total`, `current`, `bytesWritten`) were documented as `bigint` but NAPI-RS maps `i64` to
  `number` (#326).
- Python: `exarch.pyi` now declares `allowed_extensions` and `banned_path_components` as `@property` with setters, replacing bare class-level annotations that did not express read/write semantics (#312).
- `list_archive` now respects `SecurityConfig::allowed.absolute_paths`; absolute paths in TAR
  and 7z archives are accepted during listing when the flag is set (previously silently rejected
  regardless of config) (#318). The `--allow-absolute-paths` CLI flag now consistently applies
  to both the listing and extraction phases.
- ZIP listing with `--allow-absolute-paths`: entries whose names return `None` from
  `enclosed_name()` (traversal-after-root patterns like `/../etc/passwd`) were always rejected
  with `PathTraversal` regardless of the flag. The listing side now checks the flag for this
  case, strips the leading `/`, and passes the result through `contains_traversal`; bare `/`
  or empty-after-strip paths are rejected. True traversal components (`..`) are still rejected
  even with the flag set (#325).
- ZIP extraction with `--allow-absolute-paths`: the extraction path in `zip.rs` previously built
  the entry path from the raw `name()` string, causing `SafePath::validate` to see an absolute
  path and subsequently `dest.join(absolute)` to discard `dest` — resulting in `PathTraversal`
  even when the flag was set. Extraction now uses `enclosed_name()` with the same fallback strip
  logic as listing, so the flag works end-to-end for ZIP (#325).
- Conflict scan during `exarch extract` now uses the same relative path that `list_archive`
  produces for each entry. Previously `output_dir.join(e.path)` silently discarded `output_dir`
  when `e.path` was absolute (stdlib `Path::join` semantics), causing conflict checks to probe
  real filesystem paths instead of the intended destination (#327).
- `verify --strict` no longer writes an unstructured message to stderr that bypassed `--quiet` suppression and `--json` mode. Exit code 2 already conveys the strict-warning condition (#298).
- `ProgressCallback::on_bytes_written` is now called during extraction for TAR, ZIP, and 7z formats; previously the method was documented but never invoked (#304).
- `ProgressCallback::on_entry_complete` is now guaranteed to be called for every entry for which `on_entry_start` was called, including entries that fail mid-extraction; previously a failure left the callback pair unbalanced (#305).
- 7z extraction with `skip_duplicates=false` now overwrites the existing file instead of
  returning an error. Previously a duplicate entry with `skip_duplicates=false` would fail;
  now it falls through to the atomic temp+rename overwrite path (#314).
- `list_archive` now reports the correct `symlink_target` for ZIP symlink entries. Previously
  `ArchiveManifest` entries were set to the entry's own path instead of reading the actual
  target from the entry data (where the ZIP spec stores it). The symlink detection mask in the
  listing path has also been corrected to use `S_IFMT & S_IFLNK`, matching the extraction path (#336).

### Breaking Changes

- **Python `SecurityConfig` builder methods** `allow_symlinks`, `allow_hardlinks`,
  `allow_absolute_paths`, `allow_world_writable`, and `allow_solid_archives` have been renamed
  to `with_allow_symlinks`, `with_allow_hardlinks`, `with_allow_absolute_paths`,
  `with_allow_world_writable`, and `with_allow_solid_archives` to match the `with_` prefix
  convention used by all other builder methods in the class. Update call sites by prepending
  `with_` to each method name (#354).

- **`ArchiveCreator::compression_level`** now returns `Result<Self, ArchiveError>` instead of
  `Self`. Call sites must propagate the error with `?` or handle it explicitly; passing an
  out-of-range level (0 or >9) now returns `ArchiveError::InvalidCompressionLevel` instead of
  silently clamping or panicking (#308).

### Tests

- Python and Node.js bindings: added round-trip tests for `ExtractionOptions.atomic`
  and `skip_duplicates` — each field is covered by a default-value test and a
  setter/getter round-trip test. Added `# Examples` doc section to the Python
  `with_atomic` method (#332).
- Added integration tests for `ExtractionOptions::skip_duplicates`: covers `skip_duplicates=true` (first entry kept, duplicate skipped with warning) and `skip_duplicates=false` (second entry overwrites first) for TAR archives. Documents that the `zip` crate 8.x deduplicates entries at parse time, making the flag a no-op for ZIP (#302).
- Added 7z integration tests for `skip_duplicates`: `skip_duplicates=true` keeps the first
  entry and records a warning; `skip_duplicates=false` overwrites with the last entry (#314).

## [0.4.1] - 2026-06-05

### Added

- `verify` CLI command now accepts a `--strict` flag. When set, a verification report with
  `Warning` status causes the process to exit with code 2 instead of 0. Without the flag,
  the previous behaviour (exit 0 on warnings) is unchanged (#269).
- `ValidationReport` is now re-exported at the crate root as `exarch_core::ValidationReport`
  (was only accessible as `exarch_core::security::ValidationReport`) (#256).

### Fixed

- CLI: `convert_extraction_error` now has explicit match arms for `OutputExists`,
  `InvalidPermissions`, `InvalidCompressionLevel`, and `SecurityViolation`, each producing an
  actionable message with the relevant path or reason. Previously these variants fell through to a
  generic wildcard arm (#295).
- `PyProgressAdapter` and `NodeProgressAdapter` now reset `bytes_written` to 0 at the start of each entry, eliminating stale values from previous entries (#285).
- `check_permissions` in `inspection/verify.rs` now passes the actual entry path to
  `InvalidPermissions` instead of an empty `PathBuf`, so error messages include the
  offending archive entry (#286).
- ZIP archives created via the non-progress `create_zip` path no longer include a spurious `"/"` root directory entry. The entry was an artefact of formatting an empty archive path as `"{}/"`; it has been absent from the `create_zip_with_progress` path since #289 (#290).

### Breaking Changes

- **`ExtractionError` renamed to `ArchiveError`** across the entire public API (#253). The error
  type now covers all archive operations (extraction, creation, listing, verification), not just
  extraction. Update all match arms, `use` imports, and type aliases:
  `use exarch_core::ArchiveError;`. The Python base exception is now `exarch.ArchiveError`
  (was `exarch.ExtractionError`).

### Changed

- `extract_archive_with_progress` now delegates to `extract_archive_with_options_and_progress`
  (the canonical implementation) instead of calling the internal `extract_impl` directly.
  All four `extract_archive*` convenience wrappers now form a clean delegation chain through the
  single canonical function (#259).
- Security primitives `validate_path`, `validate_symlink`, `sanitize_permissions`,
  `validate_compression_ratio`, `QuotaTracker`, and `HardlinkTracker` are now `pub(crate)`
  and no longer part of the public API. External benchmarks and integration tests that
  reference these directly must add `--features testing` (#281).
- `sanitize_permissions` return type changed from `Result<u32>` to `u32` — the function
  never fails; callers no longer need `?` or `.unwrap()`.
- Specifications in `specs/` updated to replace stale `UnsupportedFormat` references with
  `UnknownFormat { path }` (format-detection failures) and `InvalidConfiguration` (7z creation),
  matching the post-#255 Rust API. Python exception hierarchy updated to include
  `UnknownFormatError(UnsupportedFormatError)` (#265, #264).

- `creation/tar`: replace manual entry counter with `ProgressTracker`; add `ProgressTracker::callback()` accessor to enable byte-level progress in nested helpers without lifetime conflicts (#284).
- `creation/zip`: same `ProgressTracker` wiring as tar, removing manual `idx + 1` counter (#284).
- `creation/zip`: `create_zip_internal` now delegates to `create_zip_internal_with_progress` via `NoopProgress`, eliminating ~167 lines of duplicate traversal, compression-option, and file-add logic (#290).
- `creation/tar`: dead `_buffer: &mut [u8]` parameter removed from `add_file_to_tar_with_progress_impl`; the two 64 KB heap allocations at the former call sites are eliminated (#291).
- `api`: collapse five identical `extract_tar*` private functions into a single generic `extract_tar_with_decoder` helper parametrised by a decoder closure; eliminates ~80 lines of structural duplication (#254).
- `sevenz`: eliminate `Rc`/`RefCell` interior mutability in `extract_with_callback`; state is now owned by a local context struct, matching the `tar.rs` and `zip.rs` patterns (#273, #258).
- `sevenz`: narrow `std::process` import to `std::process::id` to prevent accidental use of `process::exit` in library code (#270).
- Internal creation helpers (`compression_level_to_*`, `ProgressReader`, `ProgressTracker`,
  `FilteredEntry`, `FilteredWalker`) are no longer accessible via `pub use` at the crate root;
  they remain available within `exarch-core` through their submodule paths but are internal
  implementation details. The parent modules `creation::compression`, `creation::progress`, and
  `creation::walker` are now `pub(crate)` (#280).
- `sanitize_permissions` signature no longer accepts a `_path: &Path` parameter that was
  unused. Call sites that passed a dummy path must be updated to omit the argument (#279).
- ZIP symlink extraction tests (`test_extract_symlink_via_unix_attributes`,
  `test_symlink_disabled_by_default`) are no longer ignored; they now use raw ZIP construction
  with correct unix mode bits to exercise the security-critical symlink detection path (#271).
- `test_hardlink_rejected` rewritten to perform a real extraction and assert successful completion,
  documenting that `ValidatedEntryType::Hardlink` is unreachable for any real ZIP entry (#272).
- Removed `test_debug_zip_unix_mode` debug test that was permanently ignored.

- **`ExtractionError::UnsupportedFormat`** has been removed. All format-detection failures now
  return `ExtractionError::UnknownFormat { path }`, which carries the path that could not be
  identified. Match arms on `UnsupportedFormat` must be updated to `UnknownFormat { .. }` (#255).
- **7z archive creation** now returns `ExtractionError::InvalidConfiguration` instead of
  `ExtractionError::UnsupportedFormat` when the output path has a `.7z` extension, since the
  format is recognised but creation is unsupported (#255).
- **`CreationConfig::with_compression_level`** now returns `Result<Self, ExtractionError>` instead
  of `Self`. Call sites must handle the error with `?` or `.unwrap()`; the method no longer panics
  on out-of-range input (#257). The real validation gate is `CreationConfig::validate()`, which is
  invoked by the creation pipeline; this change removes the panic from the public builder surface.
- **Python**: `PartialExtractionError` has been removed from the public API. In 0.4.0 it was
  always raised when extraction failed after some files were already written. Code written
  against 0.4.0 that used `except PartialExtractionError` must be updated: catch the specific
  exception type (`SymlinkEscapeError`, `QuotaExceededError`, etc.) or use `except
  ExtractionError` as the catch-all. To detect whether output was partial, use
  `getattr(e, "files_extracted", None) is not None` (#251).

- Node.js: `SecurityConfig` now exposes `allowSolidArchives` getter, consistent with all other
  boolean permission getters (`allowSymlinks`, `allowHardlinks`, `allowAbsolutePaths`,
  `allowWorldWritable`) (#261).
- Python: `UnknownFormatError` is now a distinct exception subclass of `UnsupportedFormatError`,
  raised when an archive format cannot be determined from the file path or magic bytes
  (`CoreError::UnknownFormat`). Callers catching `UnsupportedFormatError` continue to work
  unchanged; callers that need to distinguish "format unknown" from "format known but unsupported"
  can now catch the narrower type (#260).
- Python: `extract_archive_with_progress(archive_path, output_dir, config, progress)` binding
  added, mirroring `create_archive_with_progress`. The GIL is held when a callback is provided
  and released otherwise. `exarch.pyi` and the stub are updated (#263).
- Node.js: `extractArchiveWithProgress(archivePath, outputDir, config?, progress?)` async binding
  added, accepting an optional `ThreadsafeFunction` progress callback with signature
  `(path: string, total: bigint, current: bigint, bytesWritten: bigint) => void` (#263).

- CLI: `convert_extraction_error` now has explicit match arms for `InvalidConfiguration`,
  `SourceNotFound`, and `SourceNotAccessible`, each producing an actionable message with the
  relevant path or reason. Previously these variants fell through to a generic wildcard arm (#274).
- CLI: `SecurityConfig` quota parameters (`max_file_count`, `max_total_size`, `max_file_size`,
  `max_compression_ratio`, `allow_solid_archives`) are now defined once in `execute()` and
  reused for the pre-listing phase, eliminating silent drift if quota defaults change (#267).
- CLI: The four near-identical `run_extraction` call sites in `extract` are unified into a single
  call via `Box<dyn ProgressCallback>`, removing the copy-paste maintenance burden (#268).

- Node.js: async operations (`extractArchive`, `createArchive`, `listArchive`, `verifyArchive`)
  now wrap the core call with `catch_unwind` inside `spawn_blocking`, preventing panics in
  `exarch-core` from crossing the FFI boundary and aborting the Node.js process. Panics are
  converted to JavaScript errors with a descriptive message (#262).
- Python: `extract_archive` now raises the specific exception type (`SymlinkEscapeError`,
  `HardlinkEscapeError`, `QuotaExceededError`, etc.) instead of the generic
  `PartialExtractionError` when extraction fails after some files have been written to disk.
  The `files_extracted` and `bytes_written` report attributes from #210 are attached directly
  to the concrete exception (#251).
- Node.js: `extract_archive` error messages now begin with the specific error code
  (`SYMLINK_ESCAPE`, `QUOTA_EXCEEDED`, etc.) instead of always prefixing `PARTIAL_EXTRACTION`
  when the error occurs after partial output has been written. The `filesExtracted` and
  `bytesWritten` fields are still appended to the message (#251).

## [0.4.0] - 2026-05-20

### Added

- Shell completion generation via `exarch completion <shell>` (bash, zsh, fish, powershell, elvish). Output goes to stdout for piping into the appropriate completions directory (#232).
- `--verbose` flag now prints one line per extracted entry to stderr, including entry name, size, and type. `--quiet` takes precedence when both flags are provided (#233).
- `SecurityConfig::allowed_extensions` filter is now enforced during extraction across all three format handlers (TAR, ZIP, 7z). When the list is non-empty, files whose extension is not in the allowlist are skipped and recorded in `ExtractionReport::files_skipped` with a warning (#230).
- `extract` subcommand now accepts `--allowed-extensions <EXT>` (repeatable; comma-separated values also accepted) and passes the parsed list to `SecurityConfig::with_allowed_extensions()`, exposing the core extension filter at the CLI level (#246).
- `create_archive` now rejects ZIP-family alias extensions (`.apk`, `.jar`, `.whl`, `.epub`, `.war`, `.ear`, `.aab`, `.ipa`, `.appx`, `.msix`, `.vsix`, `.nbm`) when the output format is inferred (i.e., `CreationConfig::format` is `None`). Set `CreationConfig::format = Some(ArchiveType::Zip)` to override (#231).

### Breaking Changes

- **`Archive::open`** now returns `Self` instead of `Result<Self>`. Callers must remove `?` or `.unwrap()` (#243).
- `SecurityConfig`, `AllowedFeatures`, and `ExtractionOptions` are now `#[non_exhaustive]`. External crates can no longer construct these structs via struct literal syntax; use `Default::default()` or the new fluent builder methods instead (#221).
- Internal modules `copy`, `io`, and `test_utils` in `exarch-core` are now `pub(crate)` instead of `pub`. These were never part of the public API; any external code referencing `exarch_core::copy`, `exarch_core::io`, or `exarch_core::test_utils` directly will no longer compile (#173).

### Changed

- `verify_entry` in `exarch-core::inspection::verify` now calls `validate_path` once per entry and caches the result, eliminating a redundant second call (and the associated `canonicalize` syscalls) for symlink and hardlink entries (#236).
- Upgraded `zip` dependency from 8.6.0 to 9.0.0-pre2; adapted `ZipFile::name()` call sites to propagate the new `Result<Cow<str>, ZipError>` return type (#238).
- Refactored `TarArchive` internal extraction helpers: introduced a private `ExtractionContext<'_, '_>` struct that groups the six shared parameters (`validator`, `dest`, `report`, `copy_buffer`, `dir_cache`, `skip_duplicates`) previously threaded individually through `process_entry` (7 params), `extract_file` (7 params), and `create_hardlink` (5 params). Signatures now accept `ctx: &mut ExtractionContext<'_, '_>` instead (#222).
- `extract_archive_full` renamed to `extract_archive_with_options_and_progress` for API naming consistency. The old name was ambiguous; the new name describes both parameters the function accepts (#219).
- Introduced `FormatCreator` trait in `exarch-core::formats::traits` for archive creation dispatch. The trait mirrors `ArchiveFormat` on the write side and replaces the manual `match` in `create_archive_with_progress` with six unit struct implementors (`TarCreator`, `TarGzCreator`, `TarBz2Creator`, `TarXzCreator`, `TarZstCreator`, `ZipCreator`) and a `creator_for_format` helper (#220).
- Added 15 fluent builder methods to `SecurityConfig` (`with_max_file_size`, `with_max_total_size`, `with_max_compression_ratio`, `with_max_file_count`, `with_max_path_depth`, `with_allowed`, `with_allow_symlinks`, `with_allow_hardlinks`, `with_allow_absolute_paths`, `with_allow_world_writable`, `with_preserve_permissions`, `with_allowed_extensions`, `with_banned_path_components`, `with_allow_solid_archives`, `with_max_solid_block_memory`) and 2 to `ExtractionOptions` (`with_atomic`, `with_skip_duplicates`) (#218).
- `TarArchive::list()` and `TarArchive::extract()` now have `///` doc comments explaining that `list()` consumes the internal reader (TAR is forward-only) and that calling `extract()` on the same instance afterward returns `InvalidArchive`. Callers must open a fresh instance for extraction (#211).
- `CopyBuffer::size()` visibility corrected from `pub(crate)` to `pub`, consistent with the other items in the crate-internal `mod copy`. The `pub(crate)` module boundary in `lib.rs` already enforces the encapsulation; redundant `pub(crate)` on items inside a `pub(crate)` module triggers the `redundant_pub_crate` clippy lint (#203).
- `verify_archive` now delegates to `verify_manifest` after calling `list_archive`, eliminating ~80 lines of duplicated entry-processing logic (#190).
- `ProgressCallback::on_complete` doc comment clarified: the method is called only on successful completion; implementors must not use it for cleanup.
- `ArchiveFormat` trait extended with `fn list()` and `fn verify()` methods, providing a single implementation point for all format operations (#174).

### Removed

- Removed 5 non-progress public functions (`create_tar`, `create_tar_gz`, `create_tar_bz2`, `create_tar_xz`, `create_tar_zst`) from `exarch-core::creation::tar` that were annotated `#[allow(dead_code)]` and unreachable from the crate's public surface. The public API already routes through `FormatCreator` trait objects using the `_with_progress` variants (#227).
- Removed dead `format_success` and `format_warning` methods from the `OutputFormatter` trait and both implementations (`HumanFormatter`, `JsonFormatter`). Neither method was called from any command handler (#208).
- Removed dead constant `SEVENZ_MAGIC` and its `#[allow(dead_code)]` suppression from `formats/detect.rs`; the constant was unused in format detection logic (#175).

### Fixed

- `CliProgress` bar now receives the actual archive entry count instead of the hardcoded value of 100; byte throughput is shown via `set_message` so that the `{pos}/{len} files` counter tracks only entries and does not race with cumulative byte values (#245).
- `CliProgress` entry count is pre-filtered when `--allowed-extensions` is active, so the progress bar reaches 100% even when a subset of entries is extracted (#245, #246).

- `ArchiveBuilder::extract` now returns `ExtractionError::InvalidConfiguration` instead of `ExtractionError::SecurityViolation` when `archive_path` or `output_dir` are not set. The previous variant caused `error_code()` to return `"SECURITY_VIOLATION"` for what is a caller configuration mistake (#235).
- Corrected the `Archive::open` doc-comment which incorrectly claimed the constructor validates file existence. The function is infallible; I/O errors surface on `extract()` (#237).
- `create_tar_zst_with_progress` now calls `zstd::Encoder::finish()` explicitly and propagates any I/O error via `?`. Previously the encoder relied on `Drop` to call `try_finish()`, which silently discarded flush errors and could produce a truncated `.tar.zst` archive on disk-full or other I/O failure (#226).
- CLI no longer emits `"HINT: Use --allow-symlinks"` when `--allow-symlinks` is already active and a symlink escape is blocked. The hint is now suppressed when the flag is set, since the escape is a genuine security violation rather than a configuration issue (#213).
- `verify_archive` no longer shares a static `/tmp/exarch-verify` directory across concurrent calls. Each invocation now uses an isolated `tempfile::TempDir` scoped to its lifetime, eliminating the TOCTOU race and persistent state pollution (#200).
- 7z extraction callback now accumulates `bytes_written` via `checked_add` instead of unchecked `+=`, preventing silent integer wraparound in release builds and matching the project-wide convention established in `copy_with_buffer` (#201).
- JSON `message` field no longer repeats the inner error text for `PartialExtraction` variants (`HardlinkEscape`, `SymlinkEscape`). `PartialExtraction` is `#[error("{source}")]` with `#[source]`, so placing it directly in an anyhow chain caused the inner error display to appear twice in `{:#}` output. `convert_extraction_error` now extracts the inner error and wraps it with a dedicated `PartialExtractionContext` carrier that holds the partial report without re-emitting the inner text (#204).
- `JsonFormatter::format_success` and `format_warning` no longer emit `"operation":"unknown"` or `"operation":"warning"` in JSON output. Both methods now accept an `operation: &str` parameter propagated through the `OutputFormatter` trait (#202).
- JSON `message` field no longer duplicates the path for `PathTraversal` errors in `--json` CLI output. The path was embedded in both the anyhow context string and the `ExtractionError::Display` output, causing it to appear twice when formatted with `{:#}` (#198).
- JSON `message` field no longer duplicates the path for `SymlinkEscape` and `HardlinkEscape` errors in `--json` CLI output. The path was embedded in both the anyhow context string and the `ExtractionError::Display` output, causing it to appear twice when formatted with `{:#}` (#196).
- `SevenZArchive::extract` now fires `on_entry_start` and `on_entry_complete` per-entry, interleaved with actual I/O, instead of batching all start events before extraction and all complete events after (#191).
- `SevenZArchive::verify` now calls `config.validate()` before any archive I/O, matching the guard applied by the public `verify_archive` entrypoint (#191).
- JSON error output no longer duplicates the error message for `QuotaExceeded` and `ZipBomb` errors when using `--json`. The `message` field previously contained the `ExtractionError::Display` text twice due to `anyhow`'s `{:#}` formatter chaining the context string with the inner error display (#192).
- `extract_archive_with_progress` now correctly invokes the `ProgressCallback` for all archive formats (TAR, ZIP, 7z). Previously the callback was silently discarded because `ArchiveFormat::extract` did not accept a progress parameter (#170).
- `create_archive()` now returns `Error::UnsupportedFormat` instead of `Error::InvalidArchive` when a `.7z` output path is requested, correctly signaling that 7z creation is not supported (#182).
- ZIP password-protection detection now performs a full linear scan of all entries instead of a 3-sample strategy, preventing false negatives for archives with encrypted entries outside the first/middle/last 100 positions (#171).
- `SecurityConfig::validate()` added: construction-time validation rejects `max_compression_ratio <= 0`, `max_file_size == 0`, `max_total_size == 0`, and `max_path_depth == 0`; `extract_archive` and `create_archive` call `validate()` and return an error for invalid configs (#172).
- `CreationConfig::validate()` is now called in `create_archive_with_progress`, ensuring invalid creation configs are caught before any I/O occurs (#180).
- `SecurityConfig::validate()` now rejects `max_file_count == 0` and `max_solid_block_memory == 0` to prevent undefined extraction behavior (#181).

## [0.3.1] - 2026-05-19

### Changed

- Raised MSRV from 1.89.0 to 1.93.0 to accommodate `sevenz-rust2` 0.21.0 (required by `nt-time` 0.15) (#163).

### Fixed

- `extract` command now correctly applies user-supplied quota flags (`--max-total-size`, `--max-file-size`, `--max-files`, `--max-compression-ratio`) to the conflict-detection pre-pass. Previously the pre-pass used default limits, causing a spurious quota error for archives larger than 500 MiB even when a higher limit was specified (#166).

### CI

- Drop Python 3.9 (EOL October 2025) from the test matrix; add Python 3.14.
- Release workflow updated to build wheels against Python 3.10 minimum.

### Dependencies

- `sevenz-rust2` 0.20.2 → 0.21.0 (#162)
- `assert_cmd` 2.2.0 → 2.2.2, `clap` 4.6.0 → 4.6.1, `clap_complete` 4.6.2 → 4.6.5, `libc` 0.2.185 → 0.2.186, `napi` 3.8.4 → 3.9.0, `napi-build` 2.3.1 → 2.3.2, `napi-derive` 3.5.3 → 3.5.6, `tokio` 1.51.1 → 1.52.1, `zip` 8.5.1 → 8.6.0 (#161, #164, #165, #167)
- Python dev dependencies updated (`maturin` 1.13.3, `mypy` 2.1.0, `pytest` 9.0.3, `pytest-cov` 7.1.0, `ruff` 0.15.13); minimum Python version raised to 3.10 (3.9 EOL)
- Node.js dev dependencies updated (`@biomejs/biome` 2.4.15, `@napi-rs/cli` 3.6.2); migrated from npm to pnpm

## [0.3.0] - 2026-04-23

### Added

- Extract, list, and verify additional ZIP-based formats. JVM artifacts
  (`.jar`, `.war`, `.ear`), Java-ecosystem packaging (`.nar`, `.nbm`),
  mobile and desktop app bundles (`.apk`, `.aab`, `.ipa`, `.appx`,
  `.msix`), Python wheels (`.whl`), IDE/browser extensions (`.vsix`,
  `.xpi`), and EPUBs (`.epub`) now route through the existing ZIP
  extractor rather than returning `UnsupportedFormat`. Creation for
  these extensions is explicitly rejected (mirrors `.7z`): they all
  sit on ZIP but require extra structure - signing, manifests,
  ordering rules - that exarch doesn't produce, so silently emitting
  a bare ZIP would be misleading. Callers who need the override can
  set `CreationConfig::format = Some(exarch_core::formats::detect::ArchiveType::Zip)`.
### Fixed

- `detect_format` now uses `is_zip_family_alias` for ZIP-family extension
  matching, ensuring the dedicated case-insensitive helper is the single
  source of truth rather than a duplicated inline `contains` call.

- `detect_format` now returns `UnsupportedFormat` for bare `.gz` files (no `.tar`
  stem) instead of silently routing them to `open_tar_gz` and producing
  `InvalidArchive` at runtime. `.tar.gz` and `.tgz` paths are unaffected (#155).

### Security

- Update `unicode-segmentation` from 1.13.1 (yanked) to 1.13.2 via `cargo update`.
  Pulled transitively through `convert_case` (napi-derive) and `indicatif` (exarch-cli).
  `cargo deny check` now reports no yanked crates; advisories, bans, licenses, and
  sources all pass.

## [0.2.9] - 2026-03-25

### Tests

- Add regression tests for RUSTSEC-2026-0067 symlink+directory chmod attack
  (CVE-2026-33056 / GHSA-j4xf-2g29-59ph). Two new test cases verify that an
  archive combining `subdir -> ../external` (symlink) followed by a directory
  entry `subdir` is rejected before tar-rs can chmod the external directory —
  both with default config (symlinks disabled) and with `allow_symlinks = true`
  (#132).

### Security

- Confirm and test CVE-2026-24842: hardlink `linkpath` validation correctly uses the
  extraction root (`dest`) as the resolution base, not the entry's parent directory.
  A crafted entry `a/b/c/d/link` with `linkpath = ../../../../etc/passwd` is blocked
  because `dest/../../../../etc/passwd` escapes the root and is detected immediately.
  The mismatch described in the CVE does not exist in this implementation; added CVE
  regression test `tests/cve/cve_2026_24842.rs` to prevent future regressions (#131).

- Fix two-hop symlink chain bypass in `SafeSymlink` and `SafeHardlink` validation
  (GHSA-83g3-92jg-28cx variant — #116). String-based `..` normalization did not
  account for on-disk symlinks written by earlier archive entries; a second symlink
  whose target traversed through a previously extracted symlink could redirect
  subsequent `..` steps outside the extraction root. The fix replaces string
  normalization with a component-by-component on-disk walk that calls
  `fs::canonicalize` whenever an on-disk symlink is encountered, verifying
  containment within the destination directory after every step.
  Requires `--allow-symlinks` AND `--allow-hardlinks` (both non-default) to
  trigger; hardlink escape is additionally blocked by OS restrictions on
  macOS for root-owned files.

### Added

- Add CVE-2025-29787 regression test (ZIP symlink zip-slip). exarch is not
  vulnerable: `SafeSymlink::validate` rejects the escaping symlink before it is
  written to disk, so the follow-on file entry cannot escape the extraction
  root (#133).

- `exarch list` and `exarch verify` now accept `--max-files` and `--max-total-size`
  flags, mirroring `exarch extract`. Archives with more than 10 000 entries (e.g.
  ZIP64 archives) can now be listed or verified by passing `--max-files <N>` (#122).

- `list_archive` and `verify_archive` now support 7z archives, consistent with
  TAR and ZIP (#79). Entries are iterated via `sevenz-rust2::Archive::read`
  (no decompression); solid archives are safe to list. Quota limits, path
  traversal checks, and encryption rejection apply identically to other formats.

### Fixed

- TAR/ZIP extraction no longer aborts on duplicate entry names; conflicting entries are now
  skipped with a warning recorded in `ExtractionReport.files_skipped` (#129). The new
  `ExtractionOptions.skip_duplicates` field (default `true`) controls this behavior.

- Fix `list` and `verify` crash on valid empty 7z archives (#117)
- Fix `verify` false positive [HIGH] for solid 7z archive entries where
  `compressed_size=0` is a normal artifact of solid block compression (#118)
- Add `--allow-solid-archives` flag to CLI `extract` command (#119)
- `--allow-solid-archives` is now propagated to the conflict-detection `list_archive` call
  in `extract`, fixing a `SecurityViolation` at the list step when solid 7z archives are
  passed with `--allow-solid-archives` but without `--force` or `--atomic` (#124).
  `--allow-solid-archives` is also exposed in the `list` and `verify` subcommands.
- Expose `allow_solid_archives` in Python and Node.js bindings (`SecurityConfig`) (#127)
- TAR hardlink entries now copy file content instead of creating real OS hardlinks,
  preventing shared-inode corruption when a duplicate entry overwrites a hardlink path
  (GHSA-2367-c296-3mp2 variant, #130).
- Upgrade `tar` dependency to 0.4.45 to address RUSTSEC-2026-0067 (symlink
  `chmod` escape in `unpack_in`) and RUSTSEC-2026-0068 (PAX size header
  ignored when base header size is non-zero) (#112)
- `SafePath::validate` no longer returns a false positive `PathTraversal` error
  for archive root entries (`.` or `./`) produced by `tar -C /dir .` (#113)

## [0.2.8] - 2026-03-15


### Fixed

- When `--json` is specified and a command fails, the CLI now emits a structured JSON error object `{"operation":"...","status":"error","error":{"kind":"...","message":"..."}}` instead of plain text (#87)
- `SecurityConfig.allowed_extensions` and `SecurityConfig.banned_path_components` were missing from Python type stubs (`exarch.pyi`), causing pyright to report `reportAttributeAccessIssue` (#72)
- Use `entry.size()` instead of `entry.header().size()` for TAR quota enforcement to prevent PAX size bypass (#82)
- Honor `--force` flag in `extract` subcommand; without `--force`, fail with a clear error listing conflicting files (#77)
- Encrypted ZIP archives now correctly report a security violation instead of a misleading "corrupted or malformed" hint (#83)
- `list -l` showed raw Unix file-type bits (e.g. `100644`) for ZIP entries instead of normalized permission bits (e.g. `644`); `ArchiveEntry.mode` now strips `S_IFREG`/`S_IFDIR` bits from ZIP `external_attributes` (#80)
- World-writable files now have the write-other bit stripped by default instead of aborting extraction (consistent with setuid/setgid stripping) (#84)
- `list` quota error message reported `current` equal to the limit instead of the actual would-be count (e.g. `10000 > 10000` instead of `10001 > 10000`) for both TAR and ZIP archives (#91)
- `list` command reported a misleading "invalid archive" error for encrypted ZIP archives instead of a security violation; now correctly reports `SecurityViolation: archive is password-protected` (#96)
- Extracted file permissions now honor the sanitized mode, bypassing the process umask (#97)
- `list` command now rejects TAR entries with path traversal (`../`) and absolute paths, matching ZIP behavior (#104)

### Added

- `PartialExtraction` error variant wrapping the original error and a partial `ExtractionReport` snapshot when extraction fails after writing files to disk (#89)
- `ExtractionOptions` struct with `atomic: bool` field for controlling extraction behavior (#89)
- `extract_archive_full()` and `extract_archive_with_options()` public API functions accepting `ExtractionOptions` (#89)
- `--atomic` CLI flag: extracts into a temporary directory in the same parent, renames on success, and cleans up on failure to ensure the destination is never in a partial state (#89)
- JSON error output includes a `partial_report` field (`files_extracted`, `directories_created`, `symlinks_created`, `bytes_written`) when extraction is stopped mid-archive (#89)
- `--allow-world-writable` CLI flag and `allow_world_writable` `SecurityConfig` option to opt in to preserving world-writable permissions (#84)
- CVE regression tests for CVE-2024-12718 (Python tarfile filter bypass via `./..` paths), CVE-2024-12905 (tar-fs symlink chain escape), CVE-2025-48387 (tar-fs hardlink traversal outside destination), and Windows backslash path handling; archives with raw `..` paths are constructed at the byte level to reproduce real attacker-controlled inputs (#74)

### Changed

- `extract` now auto-creates the destination directory (including intermediate directories) if it does not exist, matching behavior of `tar`, `unzip`, and `7z` (#78)
- Removed stale `RUSTSEC-2025-0119` ignore entry from `deny.toml`; the advisory no longer matches any dependency in the tree (#76)
- Updated yanked transitive crates: `js-sys` 0.3.86 → 0.3.91, `wasm-bindgen` 0.2.109 → 0.2.114, `web-sys` 0.3.86 → 0.3.91 (#75)

## [0.2.7] - 2026-03-07

### Fixed

- PAX archive extraction fails with `SecurityViolation` for `XGlobalHeader` entries (#69)
- TAR `Continuous` and `GNUSparse` entry types incorrectly rejected as unsupported
- `list_archive()` inconsistently reported PAX metadata as regular files

### Changed

- Suppress `clippy::needless_bitwise_bool` for intentional constant-time null byte check in exarch-node

## [0.2.6] - 2026-03-04

### Fixed
- macOS ARM64 wheel no longer embeds a dynamic path to Homebrew's liblzma; xz2 is now statically linked via `xz2/static` feature (#66)

### Changed

- Bump `maturin` from 1.12.3 to 1.12.6
- Bump `biome` from 2.3.14 to 2.4.5

## [0.2.5] - 2026-02-20

### Changed
- Upgrade `zip` dependency from 7.x to 8.0 (breaking: removed deprecated `DateTime::to_time()`)
- Upgrade `tempfile` dependency from 3.24 to 3.25
- Replace deprecated `DateTime::to_time()` with `time::PrimitiveDateTime` conversion for ZIP timestamps
- Add `time` as direct dependency (previously transitive via `zip`)
- Bump `pyo3` from 0.28.1 to 0.28.2

## [0.2.4] - 2026-02-06

### Fixed
- ci-success gate now includes test-python and test-node jobs to prevent merging PRs with failing binding tests (#56)
- Python bindings now support Python 3.9-3.13 with proper CI testing and abi3 wheels (#55)

### Performance
- **Canonicalization optimization** — `ValidationContext` enables skipping redundant `canonicalize()` syscalls during path validation. Trusted-parent fast path (via `DirCache`) and symlink-free fast path eliminate ~17% CPU overhead in extraction hot path.

### Added
- `ValidationContext` type for carrying optimization state through extraction pipeline
- `SafePath::validate_with_context()` internal method for optimized path validation
- `DirCache::contains()` method for trusted-parent lookups

### Changed
- `EntryValidator::validate_entry()` accepts optional `DirCache` reference for trusted-parent optimization
- `DirCache` visibility elevated to `pub(crate)` for cross-module access

## [0.2.3] - 2026-02-06

### Added
- Python musllinux wheel builds for x86_64 and aarch64 (Alpine Linux support)

### Security
- Fix CVE-2026-25727: update `zip` 7.4.0 to resolve stack exhaustion DoS in transitive `time` dependency

### Changed
- Bump `pyo3` to 0.28, `clap` to latest minor, `zip` to 7.4.0
- Bump CI actions: `lewagon/wait-on-check-action` 1.5.0, `softprops/action-gh-release` v2, `codecov/codecov-action` v5
- Migrate biome config to v2 format

## [0.2.2] - 2026-01-03

### Added
- **Directory caching** — `DirCache` struct with `FxHashSet` reduces mkdir syscalls by ~95%
- **Atomic permission setting** — `create_file_with_mode()` sets Unix permissions during file creation (1 syscall instead of 2)
- Comprehensive benchmark suite comparing with Python tarfile/zipfile and Node.js tar/adm-zip
- `benchmark_config()` helper for stress test scenarios in benchmarks

### Performance
- TAR extraction throughput: 2,136 MB/s (4x target of 500 MB/s)
- ZIP extraction throughput: 1,444 MB/s (5x target of 300 MB/s)
- Python comparison: **1.10x** average speedup (max 1.43x)
- Node.js comparison: **1.75x** average speedup (max 4.69x)
- ~8% improvement from atomic permission setting vs separate chmod

### Changed
- Updated benchmark results in all READMEs with v0.2.2 measurements
- Added `rustc-hash` dependency for faster HashSet operations

## [0.2.1] - 2026-01-03

### Changed
- Remove unused `extraction/` module (stub implementations)
- Remove unused `add_file_to_zip_with_progress` function (superseded by buffer-reusing version)
- Clean up verbose comments across core library
- Remove outdated TODO comments

### Internal
- Code cleanup: -176 lines of dead code and verbose comments
- Improved code maintainability and readability

## [0.2.0] - 2026-01-02

### Added
- **7z format support** (extraction only) via `sevenz-rust2` crate
  - LZMA, LZMA2, and BCJ filter support
  - Solid archive extraction with configurable memory limits
  - Windows symlink detection via reparse point attributes
  - Directory junction detection and rejection
- Encrypted archive detection with actionable error messages
- Updated documentation to highlight both extraction and creation capabilities

### Security
- Reject encrypted 7z archives by default (no password support for security)
- Reject solid archives exceeding memory limits (default: 100 MB)
- Windows symlink/junction detection prevents escape attacks
- Unix symlinks in 7z archives extracted as regular files (safe default)

### Documentation
- Updated all package READMEs to show extraction and creation examples
- Added 7z format to supported formats tables across all packages
- Clarified 7z limitations (extraction only, no encrypted/solid with high memory)

## [0.1.2] - 2026-01-01

### Added
- CVE test fixtures for path traversal, symlink escape, and hardlink attacks
- FFI panic safety wrapper for Node.js `extractArchiveSync` function
- Test cleanup (afterEach) to Node.js integration tests
- Enabled CLI extraction integration tests

### Fixed
- ZIP creation root directory bug causing incorrect archive structure
- Python CVE regression tests now fully enabled (7 tests)

### Changed
- Test infrastructure improvements for better reliability

## [0.1.1] - 2026-01-01

### Changed
- Update dependency versions to latest minor releases
- Update Node.js minimum version to 18+
- Add Python 3.13 support

### Fixed
- Fix repository URLs in documentation (rabax → bug-ops)
- Update CLI README roadmap status

## [0.1.0] - 2026-01-01

### Added

#### Core Library (`exarch-core`)
- Memory-safe archive extraction with security-first design
- Support for TAR archives with gzip, bzip2, xz, and zstd compression
- Support for ZIP archives with deflate, deflate64, bzip2, and zstd
- Security validation layer with protection against:
  - Path traversal attacks (`../` and absolute paths)
  - Symlink escape attacks
  - Hardlink escape attacks
  - Zip bomb detection (configurable compression ratio limit)
  - Permission escalation (setuid/setgid stripping)
  - Resource exhaustion (file count and size quotas)
- `SecurityConfig` for customizable security policies
- `ExtractionReport` with detailed extraction statistics
- Archive creation with `CreationConfig` and progress callbacks
- Type-driven safety with `SafePath` validated path type
- Zero unsafe code in core library
- Streaming extraction without full archive buffering
- Performance optimizations: reusable buffers, buffered I/O, SmallVec

#### CLI (`exarch-cli`)
- `extract` command for secure archive extraction
- `create` command for archive creation
- `list` command to view archive contents
- `verify` command for integrity and security verification
- Human-readable and JSON output modes
- Progress bars with file-level detail
- Shell completions for bash, zsh, fish, PowerShell
- Configurable security options via command-line flags

#### Python Bindings (`exarch`)
- PyO3-based Python bindings
- `extract_archive()` function with optional `SecurityConfig`
- `create_archive()` function with optional `CreationConfig`
- `list_archive()` and `verify_archive()` functions
- Progress callback support for long-running operations
- Type stubs (`.pyi`) for IDE support
- Exception hierarchy matching Rust error types
- Support for `pathlib.Path` arguments

#### Node.js Bindings (`exarch-rs`)
- napi-rs based Node.js bindings
- Async and sync API variants (`extractArchive`, `extractArchiveSync`)
- `createArchive`, `listArchive`, `verifyArchive` functions
- TypeScript definitions included
- Builder-pattern configuration classes
- Non-blocking async operations via tokio

### Security
- Default-deny security model (symlinks, hardlinks blocked by default)
- CVE regression tests for known vulnerabilities:
  - CVE-2025-4517 (Python tarfile path traversal)
  - CVE-2024-12718 (Python tarfile filter bypass)
  - CVE-2024-12905 (tar-fs symlink escape)
  - CVE-2025-48387 (tar-fs hardlink traversal)
  - 42.zip (zip bomb attack)

### Performance
- TAR extraction: ~500 MB/s throughput
- ZIP extraction: ~300 MB/s throughput
- Path validation: <1 µs per entry
- 64KB reusable copy buffers
- LRU cache for symlink target resolution

[Unreleased]: https://github.com/bug-ops/exarch/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/bug-ops/exarch/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/bug-ops/exarch/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/bug-ops/exarch/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/bug-ops/exarch/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/bug-ops/exarch/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/bug-ops/exarch/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/bug-ops/exarch/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/bug-ops/exarch/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/bug-ops/exarch/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/bug-ops/exarch/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/bug-ops/exarch/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/bug-ops/exarch/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/bug-ops/exarch/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/bug-ops/exarch/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/bug-ops/exarch/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/bug-ops/exarch/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/bug-ops/exarch/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/bug-ops/exarch/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/bug-ops/exarch/compare/v0.2.9...v0.3.0
[0.2.9]: https://github.com/bug-ops/exarch/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/bug-ops/exarch/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/bug-ops/exarch/compare/v0.2.6...v0.2.7
[0.2.6]: https://github.com/bug-ops/exarch/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/bug-ops/exarch/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/bug-ops/exarch/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/bug-ops/exarch/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/bug-ops/exarch/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/bug-ops/exarch/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/bug-ops/exarch/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/bug-ops/exarch/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/bug-ops/exarch/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bug-ops/exarch/releases/tag/v0.1.0
