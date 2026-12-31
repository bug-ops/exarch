# verify: full reference

`exarch verify <ARCHIVE>` runs the full validation pipeline (path traversal, links, permissions, structure) without extracting. Run it before `extract` on untrusted archives.

## Flags

| Flag | Default | Notes |
|---|---|---|
| `--strict` | off | Warning-level findings exit `3` (not `0`); `2` stays the usage-error code. |
| `--check-integrity` | off | Decode payload to the decoder's EOF. |
| `--decompression-budget <SIZE>` | 500 MiB | Extra bytes `--check-integrity` may decode beyond listing. Requires `--check-integrity`; `0` refused. Does not follow `--max-total-size`; raise both for archives over 500 MiB. |
| `--allow-symlinks` / `--allow-hardlinks` | off | As `extract`; pass the ones you will extract with. |
| `--include`, `--exclude`, `--strip-components`, `--flatten` | off | As `extract`. An include matching nothing, and a hardlink to an unselected target, are `HIGH` issues. No per-entry rows, so no `disposition`. |
| `--zip-consistency <enforce\|ignore>` | enforce | Structural findings become issues under `enforce`. |
| `--tar-sparse <refuse\|expand>` | refuse | TAR only. Under `expand` a sparse entry is verified without generating its holes: only the archived bytes are read, and a truncated or corrupt payload fails the run. See [formats.md](formats.md). |
| `--repeated-paths <keep-first\|refuse>` | keep-first | Under `refuse` a repeated landing is a `HIGH` `Security Policy` issue (`sub_code` `REPEATED_PATH`, `relaxable_by` `repeated_paths`), also for a ZIP name repeat under both `--zip-consistency` policies (there it replaces the `Duplicate Entry` finding). |
| `--sandbox`, `--password-file` / `--password-fd` / `--password-prompt` | as `extract` | See [extract.md](extract.md). |
| `--parallel-decode-memory`, `--max-files`, `--max-total-size`, `--max-file-size`, `--max-compression-ratio`, `--allow-solid-archives` | as `list` | File count and total size fail with `QuotaExceeded` past the cap. With `--allow-hardlinks`, a hardlink whose copy of its target passes `--max-total-size` is instead a `HIGH` `Quota Exceeded` issue on that link (exit `1`), as `extract` refuses it. |

`verify` has no `--max-path-depth`, `--banned-component`, `--allow-absolute-paths`, `--allow-world-writable`, or `--allowed-extensions`. It applies the defaults of the first four, so it can disagree with an `extract` that changes them:

- a banned component (`.git/config`), more than 32 path components (of an entry, or of where it lands through a symlink of the archive), or a link target with more than 32 names or 32 `..`, is a `HIGH` issue (`FAIL`), also when `extract --max-path-depth 64` accepts it;
- an absolute path or a `..` name aborts the run: `status` `"error"`, `PathTraversal`, no `data`, exit `1`;
- a world-writable mode is a `MEDIUM` `Invalid Permissions` issue (`WARNING`), while `extract` only removes the bit.

## Result

- `--check-integrity` without a password: encrypted ZIP entries are unverified (`WARNING`, `INCOMPLETE`, reason `encrypted`); so are the files of a 7z with encrypted content and a plain header (same `WARNING`, `INCOMPLETE`, reason `encrypted`, exit `0`). With the right password both are `PASS`/`OK`.
- `--check-integrity` of an AES 7z block under a wrong password (or with corrupt encrypted data) reports a `HIGH` `ENCRYPTED` issue "the password is wrong or the encrypted data is corrupt" per affected entry (`FAIL`, `INCOMPLETE`, reason `not_decodable`, exit `1`), as `extract` does; it is never a corrupt-data issue. Check the password before treating the archive as damaged. Only a checksum, truncation or malformed-stream failure gets this reason: a declared-size overrun or a coder method exarch cannot decode keeps its own report, so do not blame the password for it.

- `data.status`: `PASS` / `WARNING` / `FAIL`. Envelope `status` stays `"success"`; exit `1` on `FAIL`. Text: `Archive verification: PASS|WARNING|FAIL`, issue tags `[HIGH]`/`[MEDIUM]`/`[LOW]` (same words with and without color).
- `security_status` (`Security: OK|WARNING|FAILED`) and `integrity_status` (`OK|FAILED|INCOMPLETE|SKIPPED`).
- `--json` prints exactly one JSON document, also on `FAIL`.
- Declared compressed sizes exceeding the archive length is an `InvalidArchive` error (`status: "error"`, no `data`, exit `1`), not an issue.
- `--max-file-size` is the exception to "`QuotaExceeded` aborts": an oversized entry is recorded as a `HIGH` `Quota Exceeded` issue and `data.status` becomes `FAIL`.
- Issue fields: `category`, severity, `entry_path` (null when archive-level). A refusal `extract` would also raise carries `code`, `sub_code`, and where relaxable `relaxable_by`, `setting`. An executable or invalid-permissions finding carries numeric `mode`.

### Issue categories

`Path Traversal`, `Symlink Escape`, `Hardlink Escape`, `Zip Bomb`, `Invalid Permissions`, `Quota Exceeded`, `Security Policy`, `Invalid Archive`, `Suspicious Path`, `Executable File`, `Corrupt Data`, `Integrity Incomplete`, `Header Mismatch`, `Duplicate Entry`, `Overlapping Entries`, `Hidden Entry`, `Name Collision`, `Archive Note`.

- `Archive Note` is informational, never a security finding.
- `Corrupt Data` and `Integrity Incomplete` come only from `--check-integrity` and are not security findings; the flag can still add security issues (`Security Policy` for a forged ZIP size, `Quota Exceeded` for 7z decoder memory), so `Security:` can be `FAILED` with the flag on an archive that is `OK` without it.
- `Security Policy` covers entries rejected by configured policy: links under the default config, NUL bytes, banned components. These make `security_status` `FAILED`. A TAR with a symlink or hardlink therefore exits `1` unless `--allow-symlinks` / `--allow-hardlinks` is passed; a link that escapes the destination fails with either flag.

## Payload integrity (`--check-integrity`)

| `integrity_status` | Meaning | Exit |
|---|---|---|
| `OK` | Every payload byte decoded and every format checksum matched. | `0` |
| `FAILED` | A checksum or decoder error proved corruption: `HIGH` `Corrupt Data`, attributed to the entry (`entry_path` null for a stream trailer such as a gzip CRC). | `1` |
| `INCOMPLETE` | Part of the payload was not verified: one `MEDIUM` `Integrity Incomplete` issue, `status` at least `WARNING`. | `0`, `3` with `--strict` |
| `SKIPPED` | Flag not passed. | n/a |

Reasons an item is unverified: budget exhausted, quota/ratio/decoder-memory limit, solid 7z without `--allow-solid-archives`, an uncovered 7z block checksum, unsupported 7z coder, a TAR stream with no end-of-archive marker, an entry dropped for an over-long path, and an unsearched ZIP data-descriptor tail.

`--json` adds `data.integrity_gaps` (`null` without the flag): `counts` maps each reason (`over_budget`, `resource_limit`, `solid_policy`, `size_ceiling`, `uncovered_block_crc`, `not_decodable`, `no_end_marker`, `path_too_long`, `encrypted`, `descriptor_tail`) to a number; `entries` lists up to 256 `{path, reason}`; `omitted` counts the rest. `no_end_marker` and `path_too_long` have counts but no path.

What `OK` covers:

| Format | Checked |
|---|---|
| ZIP | Per-entry CRC-32 and exact declared size; a corrupt entry is reported and the scan continues. |
| TAR | Header checksums and presence of every declared data byte (no payload checksum exists). |
| tar.gz/bz2/xz/zst | The above plus codec framing and checksums (zstd content checksum only if the frame has one). |
| 7z | Per-entry CRC-32 where stored, else the block CRC (attributed to the block's last entry); LZMA/LZMA2/PPMd validity. |

- "To EOF" means every gzip member, bzip2 stream, xz stream, and zstd frame; concatenated archives are read in full. An all-zero tail after the last gzip/bzip2/xz stream is accepted, after the last zstd frame it is an error; other trailing bytes are an error. TAR bytes after the end marker are bounded by `max_tar_metadata_bytes` (at least 1 MiB).
- ZIP entries and 7z blocks are charged their declared size to the budget before decoding; TAR entries are not charged.
- A TAR entry whose content fails to decode is a hard error (exit `1`, `invalid archive: integrity check failed at <path>: ...`); trailer-only corruption is a `FAILED` report.
- For a compressed TAR, `extract`, `list`, and `verify --check-integrity` read to the stream end after the marker; a corrupt later member fails with `integrity check failed after the TAR end-of-archive marker`, and the partial extraction is discarded.

`verify` reports as archive-level issues, exit `1`, everything `extract` refuses in a 7z archive: solid without the flag (`Security Policy`), coder memory over the limit (`Quota Exceeded`), an unknown coder, a block whose files do not add up to its decoded size, and a sub-stream count that differs from the streamed-file count (`Invalid Archive`).

## 7z link targets

Targets live in compressed data: plain `verify --allow-symlinks` of a 7z with symlinks reports one `MEDIUM` issue (`N symlink target(s) were not read`) and status `WARNING` (exit `0`, or `3` with `--strict`), even if a link escapes. A `verify && extract` gate does not stop it; gate with `verify --strict` or `verify --check-integrity` (exit `1` on escape), and use `extract --atomic` for all-or-nothing.

## Limitations

- `verify` models only the archive's entries; it cannot see files already in the destination, so `PASS` does not guarantee extraction into a non-empty destination. It judges a repeated name as `extract` without `--force` does (hardlink copies charged to `--max-total-size` included).
- Symlink chains use a per-OS hop limit (macOS 33, Linux glibc 40, musl 39, Windows 63, other Unix 32); a deep chain can still disagree with the real filesystem.
- Independently of the hop limit, `extract`, `verify`, `list`, sinks and the destination check limit how far a path is resolved through symbolic links. A path past it is refused like a loop: a link target `cannot be resolved` (`LINK_TARGET`), a directory component as a symlink parent. Links already in the destination are counted by `extract` and the destination check only, since `verify` does not see them.
- A hardlink whose target is absent fails `InvalidArchive`/`LINK_TARGET` (`hardlink target does not exist: <target>`), like `extract`; absent includes a path below a file, a path through a symlink that dangles, and a target no entry writes (a destination file does not count). `./t` and `t` name the same target. A target whose `..` leaves a file or a missing name is not absent but `cannot be resolved` (below).
- A symlink or hardlink entry with no linkname is a `HIGH` `Invalid Archive` issue (`InvalidArchive`/`LINK_TARGET`, `hardlink missing target` or `symlink missing target`), even when `--include`/`--exclude` leave the entry out; `list` and `extract` fail the same way.
- A link target that cannot be resolved (a loop of archive symlinks, a `..` that leaves a file or a name no earlier entry made a directory, or a run that cannot complete) is a `HIGH` `Security Policy` issue, `Security: FAILED`, JSON `code` `SecurityViolation`, `sub_code` `LINK_TARGET`, message `symlink target cannot be resolved` or `hardlink target cannot be resolved`; only a target that climbs above the destination root is `Symlink Escape` / `Hardlink Escape`.
- A symlink whose target runs through an earlier, still-dangling symlink of the archive passes if the lexical result stays inside the destination, unless a `..` leaves the dangling name (`s -> x`, `l -> s/..` cannot be resolved).
- Entry shapes the host rejects are `HIGH` issues (exit `1`): an entry beneath a regular file (message `refusing to replace the existing file at x`, JSON `code` `OutputExists`), a directory over a non-directory-resolving symlink, a looping or escaping parent chain, a hardlink to a directory (the destination root `.` included: `InvalidArchive`/`LINK_TARGET`, `hardlink target is a directory: .`), a link placement that can make extraction fail (reported as `Security Policy`, `Security: FAILED`), and a name, hardlink-target or looked-up symlink-target component over 255 bytes, for symlinks and hardlinks in TAR, ZIP and 7z (`I/O error: file name too long`, `code` `IoError`; a 7z symlink target is only read under `--check-integrity`) or a path over the host limit (4095 bytes Linux, 1023 macOS/other Unix, 32767 UTF-16 units Windows). Over-long paths: `list` fails `I/O error: file name too long`; `verify` reports up to 16 archive-level `HIGH` issues then one summary, and with `--check-integrity` the dropped entries count as `path_too_long` (so `INCOMPLETE`).
- `verify` checks the entry's relative path, not the destination prefix: it can `PASS` while `extract` fails with `File name too long` for a long destination.
- A directory entry over an earlier file of the archive is a `MEDIUM` `Invalid Archive` issue with the same typed text `refusing to replace the existing file at x` and JSON `code` `OutputExists`: `data.status` `WARNING`, exit `0` (`3` with `--strict`), while `extract` of the same archive fails.
- First-entry-wins: without `--force`, `extract` skips a later entry at a path the same archive already wrote (`duplicate`); with `--force` the later entry overwrites. `verify` cannot model `--force`; where an overwrite would fail it adds a `LOW` `Invalid Archive` note and status stays `PASS`. For a file or link over a directory the archive made, the note says extraction fails there unless existing entries are skipped: every CLI `extract` mode (`--force` and `--atomic` included) fails there, and only a Rust or binding caller that extracts in place, or into a sink, with `existing_files` set to skip, skips it. A file already present in the destination is refused (`OutputExists`), not skipped.
- Case/Unicode collisions: names are compared after NFD plus case fold on macOS, case fold on Windows, exactly elsewhere. Colliding names are a `Name Collision` issue: `HIGH` when kinds differ or a symlink is involved, `MEDIUM` for two files or two non-empty directories, `LOW` for two empty directories. The host's rule is used, so on macOS and Windows `verify` can pass a hardlink whose target differs only by case and that extraction to a case-sensitive volume refuses.
- A symlink's or hardlink's recorded mode is not checked (`--strict` still exits `0`).
- Windows component checks (reserved device names, alternate data streams, trailing dot/space, `<>"|?*`, control characters) run only when `verify` runs on Windows.
