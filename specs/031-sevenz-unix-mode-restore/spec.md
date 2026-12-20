---
aliases:
  - 7z Unix Mode Restore
  - sevenz-mode
tags:
  - sdd
  - spec
  - extraction/permissions
  - formats/sevenz
created: 2026-11-22
updated: 2026-12-20
status: implemented
related:
  - "[[constitution]]"
---

# Feature: 7z Unix Mode Restore

> [!important] Historical record
> Implemented via #1296 (sticky-bit handling via #1305) and merged into [[002-format-handlers/spec]] FR-078.
> That spec, with [[001-security-pipeline/spec]] FR-009, FR-060 and FR-061, is the source of truth and wins wherever it differs from this text.
> The body below is the original draft. Known differences are listed in section 9.

> [!info] Metadata
> **Priority**: P2 (parity gap)
> **Baseline**: exarch 47d91b39 (v0.11.0 plus #1291); code references below describe that baseline
> **Related specs**: [[002-format-handlers/spec]] (FR-043 classification, FR-047 shared loop, FR-078), [[016-sanitized-mode-and-non-exhaustive-enums/spec]], [[019-verify-and-list-model/spec]], [[020-reader-sink-and-in-memory-api/spec]], [[015-atomic-force-destination-swap-hardening/spec]]

## 1. Overview

### Problem Statement

TAR and ZIP extraction pass each entry's stored permission bits through `SanitizedMode` (setuid and setgid stripped, world-writable governed by `allowed.world_writable`) before the file is created. 7z extraction does not: the shared 7z loop (`formats/sevenz/extract.rs`, the `SevenZKind::File` arm, about line 434) builds `FileRequest { mode: None }`, so every extracted 7z regular file gets the default mode (0644 under a normal umask).

7-Zip on Unix (7zz, p7zip) records `st_mode` in the high 16 bits of the entry's Windows attributes and sets the `0x8000` Unix-extension flag. exarch already reads that field for the file type (`classify.rs::unix_file_type`, used by FR-043) but ignores the permission bits in the same word. The visible effect: an executable (`run.sh`, 0755) extracted from a 7z loses its execute bit, and a deliberately restrictive file (0444, 0640) becomes 0644, which is a confidentiality regression relative to `7zz x` and `bsdtar -xf`.

Evidence (macOS, 47d91b39 debug build): source files `run.sh` 0755, `ro.txt` 0444, `plain.txt` 0640 archived with `7zz a -ms=off -snl b.7z .` (attributes `-rwxr-xr-x`, `-r--r--r--`, `-rw-r-----`). `exarch extract b.7z out/` yields 0644 for all three; `7zz x` and `bsdtar -xf` yield 0755/0444/0640; exarch on the equivalent tar.gz and zip yields 0755/0444/0640.

### Goal

A 7z regular file whose attributes carry the Unix-extension flag is extracted with its permission bits restored through the same `SanitizedMode` pipeline as TAR and ZIP, identically in host extraction and the in-memory sink path, while entries without the flag keep today's default.

### Out of Scope

> [!danger] Explicit exclusions
> - **Directory modes.** Directories continue to be created with the existing default directory mode. Restoring a stored directory mode (including 0555 directories that block later child creation, and directory mode deferral to after children are written) is a separate decision, as TAR and ZIP in exarch do not restore it either (parity with the sibling formats, see FR-008). (Resolved, see section 9.)
> - **The Windows read-only attribute** (`FILE_ATTRIBUTE_READONLY`, 0x1). It is not mapped to a Unix mode, matching sevenz-rust2 master and keeping Windows-made archives on the default. Reason: it is a Windows-side convention with no agreed Unix translation, and mapping it would change the result for every archive produced on Windows.
> - **Symlink modes.** A Unix-mode symlink keeps FR-043 handling (validated through the symlink policy, created only under `allow_symlinks`); its mode bits are never applied.
> - **setuid, setgid and sticky restoration.** Never restored; no opt-in flag.
> - **Ownership (uid/gid), timestamps, ACLs and extended attributes.**
> - **Creation.** Writing the Unix mode when creating 7z archives (exarch has no 7z creation).
> - **New public configuration.** No new `bool` option, no new CLI flag.
> - **Waiting for a `sevenz-rust2` release.** The behaviour is implemented in exarch's own loop from the attributes it already reads; the upstream change is a reference only.

## 2. User Stories

### US-001: Executables stay executable
AS A developer extracting a 7z built by 7-Zip on Linux or macOS
I WANT scripts and binaries to keep their execute bit
SO THAT the extracted tree works without a manual `chmod -R`.

**Acceptance criteria:**
```
GIVEN a 7z made by 7zz on Unix containing run.sh recorded as 0755
WHEN exarch extracts it with default SecurityConfig
THEN run.sh on disk has mode 0755 (subject to the process umask only where the platform applies it, see NFR-COM-001)
```

### US-002: Restrictive modes are not widened
AS A user archiving private files (0600 keys, 0444 read-only data)
I WANT extraction not to relax them to 0644
SO THAT extracting an archive never exposes more than `7zz x` or `bsdtar` would.

**Acceptance criteria:**
```
GIVEN a 7z with ro.txt recorded 0444 and plain.txt recorded 0640
WHEN exarch extracts it
THEN ro.txt is 0444 and plain.txt is 0640
```

### US-003: Hostile modes stay sanitized
AS A security-conscious integrator
I WANT a crafted 7z that claims setuid, setgid or world-writable modes to be treated exactly as a crafted TAR or ZIP would
SO THAT adding mode restore opens no privilege-escalation path.

**Acceptance criteria:**
```
GIVEN a 7z whose attributes carry the Unix flag and st_mode 0o106777 (regular, setuid, setgid, sticky bits possible, world-writable)
WHEN exarch extracts it with default SecurityConfig
THEN the file is created with setuid and setgid cleared and the world-writable bit cleared, and the sticky bit is not set
AND with allowed.world_writable = Allow only the world-writable bit survives
```

### US-004: Windows-made archives are unchanged
AS A user extracting 7z archives produced on Windows
I WANT no change in the result
SO THAT existing workflows and tests keep their current mode.

**Acceptance criteria:**
```
GIVEN a 7z whose entries have no Unix-extension flag (or no attributes at all)
WHEN exarch extracts it
THEN files get the same default mode as before this change
```

### US-005: Same result in every API
AS A library user of the in-memory sink and the reader APIs
I WANT the sink to receive the same sanitized mode the host path would write
SO THAT host, sink, list and verify never disagree about an entry.

**Acceptance criteria:**
```
GIVEN one 7z with modes 0755, 0444, 0640
WHEN extracted to the host, extracted to an EntrySink, and listed and verified
THEN the host modes, the sink-recorded modes and the list/verify reported modes (where mode is reported) are identical
```

## 3. Functional Requirements

### FR-001

WHEN a 7z entry classified as `SevenZKind::File` has `has_windows_attributes` set and the `0x8000` Unix-extension flag set in `windows_attributes`, THE SYSTEM SHALL derive the entry's raw mode as `(windows_attributes >> 16) & 0o7777` and carry it as `FileRequest.mode = Some(RawMode)`.

**Priority**: must

### FR-002

WHEN a 7z regular file has no attributes, or attributes without the `0x8000` flag, THE SYSTEM SHALL pass `FileRequest.mode = None`, preserving today's default mode.

**Priority**: must

### FR-003

THE SYSTEM SHALL pass every derived 7z mode through the existing `sanitize_permissions` / `SanitizedMode` path used by TAR and ZIP (`formats/target.rs`), so that setuid (04000) and setgid (02000) are stripped and the world-writable bit (0002) is stripped unless `allowed.world_writable` is allow, with no separate 7z sanitizer and no new configuration field.

**Priority**: must

### FR-004

THE SYSTEM SHALL strip the sticky bit (01000) from a 7z-derived mode before the file is created, and SHALL NOT restore setuid, setgid or sticky bits under any configuration.

**Priority**: must

> [!note] Resolved
> See section 9: `sanitize_permissions` clears the sticky bit for every format; the mask stays `0o7777`.

### FR-005

WHEN the same 7z entry is extracted to the host filesystem and to an `EntrySink`, THE SYSTEM SHALL derive and sanitize the mode in the shared 7z loop (`formats::sevenz::extract`, FR-047) before the `SevenZTarget` hook, so both targets receive the same `SanitizedMode`; the host target SHALL apply it with `fchmod` on the open descriptor (constitution V), never a path-based `set_permissions`.

**Priority**: must

### FR-006

WHEN a 7z entry is classified as a Unix-mode symlink, a reparse point, a special file, a kind contradiction, an undefined type or an anti-item, THE SYSTEM SHALL keep the FR-043 outcome unchanged and SHALL NOT derive or apply a mode for it; a mode field on such an entry SHALL NOT influence whether it is refused.

**Priority**: must

### FR-007

WHEN a 7z entry's Unix-extension flag is set and the type bits describe a regular file, THE SYSTEM SHALL read permission bits from the same attribute word and under the same flag condition that `classify::unix_file_type` uses, through one shared helper, so that type and permission are never read from different conditions.

**Priority**: must

### FR-008

WHEN a 7z entry is classified as `SevenZKind::Directory`, THE SYSTEM SHALL create it exactly as before and SHALL ignore any stored mode.

**Priority**: must

### FR-009

WHEN a 7z entry carries only the Windows read-only attribute without the Unix-extension flag, THE SYSTEM SHALL treat it as having no mode (FR-002) and SHALL NOT make the extracted file read-only.

**Priority**: must

### FR-010

WHEN `extract --force` (or the library equivalent) replaces an existing file with a 7z entry that has a restored mode, THE SYSTEM SHALL write the replacement through the existing temp-file-then-rename path with the new `SanitizedMode` set on the temp file before the rename, so the replaced file ends with the archive's mode, not the previous occupant's mode.

**Priority**: must

### FR-011

WHEN a 7z entry is a duplicate resolved under the duplicate-entry policy, THE SYSTEM SHALL apply the mode of the entry that is actually written, and a skipped duplicate SHALL NOT change the mode of the already-written file.

**Priority**: must

### FR-012

WHEN `list` or `verify` reports an entry's mode (if the report model carries one), THE SYSTEM SHALL report the same value extraction would write for that entry (the sanitized mode, or no mode when FR-002 applies), computed by the same helper.

**Priority**: should

> [!note] Resolved
> See section 9: `list` reports the unsanitized attribute mode.

### FR-013

WHEN a mode is restored, THE SYSTEM SHALL NOT change the entry's admission outcome, quota accounting, compression-ratio checks, duplicate detection or any refusal; mode restore SHALL affect only the permission bits of the file after creation.

**Priority**: must

### FR-014

WHEN the platform has no Unix permission model (Windows host, or a sink without mode support), THE SYSTEM SHALL ignore the mode silently, as TAR and ZIP do.

**Priority**: must

## 4. Non-Functional Requirements

### NFR-SEC-001

Mode restore SHALL add no path by which an archive can produce a setuid, setgid or sticky file, or a world-writable file under default configuration. Verified by tests for modes `0o4755`, `0o2755`, `0o6755`, `0o1777`, `0o777` on 7z, asserting parity with the TAR and ZIP results for the same bits (except where FR-004 documents a deliberate difference).

### NFR-SEC-002

A hostile mode word SHALL NOT cause a panic, an out-of-range shift or an arithmetic overflow: attributes with the flag set and arbitrary high 16 bits, and a mode with only type bits and zero permission bits (a regular file with mode 0, producing an unreadable file), SHALL be handled. (Resolved, see section 9.)

### NFR-SEC-003

The permission bits SHALL be applied on the open descriptor created with `O_EXCL`/`O_NOFOLLOW` (constitution V), with no window in which the file exists with wider permissions than the final mode that a concurrent local process could exploit beyond what TAR and ZIP already allow (create with the sanitized mode, or `fchmod` before data is written when the mode is more restrictive than the default). (Resolved, see section 9.)

### NFR-COM-001

Results SHALL match `7zz x` and `bsdtar -xf` for the permission bits of regular files under the same umask semantics exarch already applies to TAR and ZIP (exarch's TAR/ZIP behaviour is the reference where it differs from 7-Zip, e.g. world-writable stripping). The Unix umask applies unless TAR/ZIP bypass it today. (Resolved, see section 9.)

### NFR-MNT-001

The change SHALL reuse `FileRequest.mode`, `RawMode` and `SanitizedMode`; SHALL add no new `bool` flag or config field (constitution); and SHALL read the Unix-extension flag in exactly one place shared with `unix_file_type` (FR-007).

### NFR-PERF-001

Mode derivation is a bit operation per entry; extraction throughput on the existing 7z benchmarks SHALL NOT regress by more than 10%.

### NFR-REL-001

Existing tests for Windows-made and flagless archives SHALL pass unchanged (FR-002 regression guard).

### NFR-USE-001

The `exarch-cli` skill (`skills/exarch-cli/SKILL.md`) and 002 spec rows that state or imply that 7z modes are not restored SHALL be updated in the same change, verified against the running binary.

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| 7z entry attributes | 32-bit Windows attributes word of one 7z entry | `has_windows_attributes`, bit `0x8000` Unix-extension flag, high 16 bits = `st_mode` (type bits + permission bits) |
| `RawMode` | Unsanitized permission bits from an archive | `u32`, constructed from `st_mode & mask` (FR-001, FR-004) |
| `SanitizedMode` | Mode after `sanitize_permissions` | only constructible through the sanitizer; carried to the write path |
| `FileRequest` | Per-entry request into the target hook | `path`, `size`, `mode: Option<RawMode>` (`None` = default) |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Windows-made archive, no `0x8000` flag | Mode `None`, default mode (FR-002) |
| Flag set, type bits zero (only permission bits) | `unix_file_type` yields no type; treat as Regular for mode purposes and restore permission bits. (Resolved, see section 9.) |
| Flag set, type bits regular, mode `0o4755` | `0o755` after sanitize (FR-003) |
| Flag set, mode `0o1777` | Sticky removed, world-writable per config (FR-004) |
| Flag set, mode `0o000` | File created with mode 0 (NFR-SEC-002 clarification) |
| Flag set, type says symlink / special / directory-on-file | FR-043 outcome unchanged; no mode applied (FR-006) |
| Directory entry with stored mode `0o555` | Directory created with default mode, children writable (FR-008) |
| Empty regular file (no stream) with mode 0755 | Created and given the mode, same as a streamed file |
| Windows read-only attribute only | Default mode (FR-009) |
| `--force` over an existing 0600 file, archive says 0644 | Result 0644 (FR-010) |
| Same path twice with different modes | Mode of the entry that is written (FR-011) |
| Entry skipped by selection, glob or extension filter | No file, no mode |
| Windows host or sink without modes | Mode ignored (FR-014) |
| Attributes word with flag set and huge high bits (`0xFFFF_8000`) | Masked to permission bits; no panic (NFR-SEC-002) |
| Encrypted 7z | Same mode handling after decryption; header-only attributes are unaffected by encryption mode |
| Solid vs non-solid, parallel LZMA2 decode | Same mode (mode is per entry metadata, independent of decode strategy) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Modes 0755 / 0444 / 0640 from the evidence archive after exarch extract | exactly 0755 / 0444 / 0640, matching `7zz x` and `bsdtar -xf` |
| SC-002 | Hostile-mode matrix (`0o4755`, `0o2755`, `0o6755`, `0o1777`, `0o777`) result vs TAR and ZIP for the same bits | identical, except documented FR-004 decision |
| SC-003 | Flagless (Windows-made) fixtures | mode unchanged vs baseline, 100% of existing tests pass |
| SC-004 | Host vs sink mode for the same archive | identical for every entry |
| SC-005 | Live test on macOS and Linux per `.claude/rules/continuous-improvement.md` critical path "Permission sanitization on Unix" | pass |
| SC-006 | 7z extract benchmark | within 10% of baseline |

## 8. Agent Boundaries

### Always (without asking)
- Reuse `FileRequest.mode`, `RawMode`, `SanitizedMode`; derive the mode in the shared loop only (FR-005).
- Run the mandatory security maintenance pass and live-test the Unix permission critical path.
- Add tests for hostile modes, flagless archives, `--force`, sink parity.
- Update `skills/exarch-cli/SKILL.md`, the 002 spec rows and CHANGELOG `[Unreleased]` in the same PR.

### Ask First
- Widening `sanitize_permissions` so TAR and ZIP also lose the sticky bit (FR-004 open question).
- Restoring directory modes or mapping the read-only attribute (currently out of scope).
- Adding a reported mode to list/verify output or to Python/Node types.
- Any new dependency or an upgrade of `sevenz-rust2` to pick up the upstream change.

### Never
- Restore setuid, setgid or sticky bits, or add a flag to allow it.
- Add a new `bool` option to `SecurityConfig`, `ExtractionOptions` or the CLI.
- Apply a mode through a path-based `chmod` after open.
- Let a mode field change admission, refusal, quota or duplicate outcomes.
- Edit existing files under `specs/` by hand (spec changes go through the spec maintenance process).

## 9. Open Questions (resolved)

None remain open. Checked against [[002-format-handlers/spec]], [[001-security-pipeline/spec]] and the code at b18cfa1e.

| Question | Resolution |
|----------|------------|
| Sticky bit (FR-004) | `sanitize_permissions` was widened to clear `0o1000` for TAR, ZIP and 7z (#1305; 001 FR-009). The 7z derivation masks `0o7777`, as TAR does (002 FR-078), so FR-001 keeps `0o7777` |
| Umask and create path (NFR-COM-001, NFR-SEC-003) | `PermissionPolicy::Normalize` (default) subtracts the umask, `Preserve` sets the sanitized mode exactly; the mode goes into the create call and `fchmod` on the open descriptor (001 FR-060, #1308) |
| Reported mode (FR-012) | `list` reports the attribute mode (`ArchiveEntry.mode`) and `verify` judges it like TAR and ZIP (002 FR-078; 001 FR-061, #1307). It is the unsanitized permission bits, not the sanitized value FR-012 asks for |
| Flag set, no file-type bits (section 6) | Treated as a regular file and restored (002 FR-078). The draft's assumption about older p7zip output was not verified |
| Mode `0` (NFR-SEC-002) | Applied as-is (002 FR-078) |
| Directory modes (Out of Scope) | No format restores directory modes on extraction (001 FR-009, FR-060) |
| Delta or standalone package | Merged into 002 as FR-078; this package is kept as a record only |
| Upstream `sevenz-rust2` commit fb910632 | Not verified and not needed: the behaviour is implemented in exarch's own loop |

## 10. See Also

- [[constitution]] — project principles (section V: `fchmod` on open descriptor, `O_EXCL`/`O_NOFOLLOW`, deny-by-default)
- [[MOC-specs]] — all specifications
- [[002-format-handlers/spec]] — FR-043 (7z classification, symlinks and directories), FR-047 (shared 7z loop)
- [[016-sanitized-mode-and-non-exhaustive-enums/spec]] — `SanitizedMode` / `RawMode` contract
- [[020-reader-sink-and-in-memory-api/spec]] — sink path parity
- [[019-verify-and-list-model/spec]] — list/verify reporting
- [[015-atomic-force-destination-swap-hardening/spec]] — `--force` replacement
- Code: `crates/exarch-core/src/formats/sevenz/extract.rs` (`FileRequest { mode: None }`), `formats/sevenz/classify.rs` (`unix_file_type`), `formats/target.rs` (`FileRequest`, sanitization), `security/permissions.rs` (`sanitize_permissions`)
- 7-Zip `7zz` (reference extractor): restores the Unix mode from the attributes high word
- libarchive / `bsdtar` 7z reader: restores the mode (reference behaviour in the evidence run)
- `hasenbanck/sevenz-rust2` commit fb910632 (2026-11-16, unreleased): regular files only, `st_mode & 0o777`, umask applies, setuid/setgid/sticky dropped, read-only attribute not mapped
