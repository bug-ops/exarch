---
aliases:
  - Windows Reserved Device Name Validation
  - SafePath Windows Device Name Rejection
tags:
  - sdd
  - spec
  - security
  - path-validation
  - windows
  - rust
created: 2026-08-03
updated: 2026-12-20
status: implemented
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[001-security-pipeline/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Feature: Windows Reserved Device Name Validation in SafePath

> [!info] Metadata
> **Type**: bug (path-validation robustness gap, Windows-specific)
> **Priority**: P2
> **Subsystem**: exarch-core (`crates/exarch-core/src/types/safe_path.rs`)
> **Status**: implemented in 0.7.0 (#652): `is_windows_reserved_component` and `check_windows_component` in `safe_path.rs`, opt-out `AllowedFeatures::windows_reserved_names` via `SecurityConfig::with_allow_windows_reserved_names` (see section 9 for the resolved decisions and deviations); extended in 0.8.0 (#780, #790): the check now runs through a `PathModel` (see below)
> **Origin**: CVE/vulnerability-class monitoring cycle against the tracked
> Reference Project `python/cpython` (tarfile module), per
> `.claude/rules/continuous-improvement.md`. Commit `8b430d6f` (2026-07-02,
> gh-152691) added guidance to `Doc/library/tarfile.rst` that safe
> extraction implementations should check extracted filenames against
> platform-specific semantics, "on Windows some names can have reserved
> meanings." This is a documentation-driven parity finding, not an observed
> exploit or externally reported vulnerability.

## 1. Overview

### Problem Statement

`SafePath::validate` (`crates/exarch-core/src/types/safe_path.rs`) is
exarch-core's central pre-extraction path gate: every archive entry
(TAR/gz/bz2/xz/zst, ZIP, 7z) passes through it before any filesystem write
occurs. It already rejects several explicit classes of unsafe path: path
traversal (`..`), null bytes, unauthorized absolute paths, excessive depth,
and banned path components (`.git`, `.ssh`, `.gnupg`, `.aws`, `.kube`,
`.docker`, `.env`, via `SecurityConfig::banned_path_components` /
`is_path_component_allowed`, config.rs line 754 — case-insensitive exact
match per component).

It has no equivalent check for Windows reserved device names. On Windows,
`CreateFileW` (which `std::fs` calls into for non-`\\?\`-prefixed paths)
maps the classic MS-DOS/Win32 device names — `CON`, `PRN`, `AUX`, `NUL`,
`COM0`-`COM9`, `LPT0`-`LPT9` (also with the digits `¹`, `²`, `³`, `⁴`-`⁹`),
`CONIN$`, `CONOUT$`, `CLOCK$`, `CONFIG$` — to legacy device objects instead of
creating a regular file, both bare (`CON`) and followed by any extension
(`CON.txt`, `aux.log`, `NUL.tar.gz`), case-insensitively. An archive entry
whose base filename matches one of these names can cause extraction of
that entry to fail unpredictably, hang, or interact with a device object
instead of writing ordinary file content — rather than being cleanly
rejected up front like every other unsafe-path class this pipeline already
handles explicitly.

This gap is already self-documented in the codebase. A Windows-only test,
`test_safe_path_windows_reserved_names` (`safe_path.rs` lines 723-736),
iterates the six classic reserved names (`CON`, `PRN`, `AUX`, `NUL`,
`COM1`, `LPT1`) but only asserts the call does not panic; its own comment
states: *"Note: Windows filesystem may reject these, but we don't
explicitly block."* This confirms the gap is known but unaddressed, not
merely theoretical.

This is a correctness/robustness gap in the security validation pipeline,
**not** a directory-traversal or sandbox-escape bypass — it does not allow
writing outside the destination directory. Impact is limited to Windows
extraction targets and requires an archive containing an entry whose base
filename (case-insensitive, with or without extension, at any path depth)
matches a reserved device name. This can occur both from adversarially
crafted archives and from legitimate archives originating from legacy
Windows-authored content.

### Goal

`SafePath::validate` explicitly detects archive entries whose path
components (any depth, not just the final component) case-insensitively
match a Windows reserved device name, with or without a trailing
extension, and rejects them with a typed `ArchiveError` consistent with
how `validate_path` already rejects traversal, null-byte, and
banned-component violations — gated to Windows extraction targets and
configurable via the existing `SecurityConfig` builder pattern. The
existing Windows-only test is updated to assert the actual, now-defined
behavior instead of only "does not panic."

### Out of Scope

- Other Windows filename quirks not related to reserved device names
  (e.g., trailing dot/space stripping, `NTFS` alternate data stream
  syntax `file.txt:stream`) — originally not bundled into this fix; both
  were added to the same Windows component check in 0.7.0 (see section 9)
- macOS/Unix reserved-name equivalents — none exist; this finding is
  Windows-specific only (see NFR-001)
- Sanitizing/renaming the entry automatically as an alternative to
  rejection — this spec scopes to reject-with-typed-error as the primary
  behavior, with a config opt-out (FR-003), not silent renaming
- Detecting or working around the reserved-name behavior after the fact
  via filesystem error inspection post-write attempt — validation must
  happen in `SafePath::validate`, before any write is attempted
- Auditing `exarch-python` / `exarch-node` bindings directly — per the
  project's Core Security Pipeline architecture, all security logic lives
  exclusively in `exarch-core`; bindings inherit this fix automatically
  through their existing `ArchiveError` conversion layer

## 2. User Stories

### US-001: Windows user extracting an untrusted archive gets a clear rejection

AS A Windows user extracting an archive from an untrusted or unknown source
I WANT an entry named after a reserved device name (e.g., `CON.txt`,
`NUL`, `COM1.log`) to be rejected up front with a clear security error
SO THAT I do not encounter unpredictable extraction failures, hangs, or
unintended interaction with OS device objects partway through an
extraction

**Acceptance criteria:**
```
GIVEN a Windows extraction target and an archive containing an entry named
  "CON.txt" (or any case-insensitive variant of CON, PRN, AUX, NUL,
  COM0-9, LPT0-9 and the rest of the FR-001 set, with or without extensions)
WHEN extract_archive() (or the CLI/Python/Node.js equivalent) processes
  that entry
THEN SafePath::validate rejects it with a typed ArchiveError before any
  filesystem write is attempted, and the rejection is surfaced consistent
  with how other SecurityViolation errors are reported (skipped entry with
  a warning in partial-extraction mode, or a hard error, per existing
  ExtractionOptions behavior)
```

### US-002: Windows user with legitimate legacy content can opt out

AS A Windows user who needs to extract a legacy archive that legitimately
contains an entry matching a reserved device name (e.g., an old DOS-era
archive)
I WANT an explicit, documented way to allow such entries through
`SecurityConfig`
SO THAT I am not permanently blocked from extracting content I have
consciously chosen to trust, without weakening the default-deny posture
for everyone else

**Acceptance criteria:**
```
GIVEN a SecurityConfig built with the reserved-name check explicitly
  disabled (opt-out, off by default)
WHEN an entry named "CON.txt" is validated
THEN SafePath::validate does not reject it on reserved-name grounds (other
  validation steps still apply unchanged)
```

## 3. Functional Requirements

Use EARS notation. Prefix with FR-NNN.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | WHEN a path component (`Component::Normal`, at any depth — not only the final component) names a Windows reserved device (FR-004): `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `CONFIG$`, or `COM`/`LPT` followed by exactly one of `0`-`9`, `¹`, `²`, `³`, `⁴`-`⁹`, with or without extensions, THE SYSTEM SHALL reject the entry with `ArchiveError::SecurityViolation`, consistent with the existing `banned_path_components` rejection path in the same component loop | must |
| FR-002 | WHEN the extraction target platform is not Windows THE SYSTEM SHALL NOT apply reserved-device-name validation, since no equivalent reserved names exist on Unix/macOS filesystems and applying the check there would be a pure behavior regression with no security benefit; the reserved-name check is part of the component rules of `PathModel` (see [[020-reader-sink-and-in-memory-api/spec]]): `Host` applies them only on a Windows host, `PathModel::Portable` applies them on every host (for example for an in-memory sink whose output is read on Windows) | must |
| FR-003 | WHEN a `SecurityConfig` is constructed via the builder, callers SHALL be able to explicitly opt out of reserved-device-name rejection (default: enabled/reject), analogous to how `with_banned_path_components` customizes the existing banned-component list | should |
| FR-004 | WHEN validating a path component against the reserved-name set THE SYSTEM SHALL compare, ASCII case-insensitively, the text before the first `.` with trailing spaces trimmed, so that `CON`, `CON.txt`, `NUL.tar.gz`, `aux.` and `com1 .txt` match but `file.CON` and `CONTACT.txt` (a superstring, not an exact reserved base name) does not falsely match | must |
| FR-005 | WHEN a reserved-name violation occurs during `list_archive` or `verify_archive` preflight in the verify pre-flight (`ListPass::VerifyPreflight`, `inspection/list.rs`) THE SYSTEM SHALL surface it as a graceful `VerificationIssue`, matching how other list-level security violations already degrade in that mode, rather than hard-aborting | should |
| FR-006 | THE SYSTEM SHALL update `test_safe_path_windows_reserved_names` (`safe_path.rs` lines 723-736) to assert the defined reject/allow outcome for each case (bare name, name with extension, lowercase variant, intermediate path component, opt-out config) instead of only asserting the call does not panic | must |
| FR-007 | WHEN, on Windows, an existing directory component, an existing file leaf (including a file a 7z extraction overwrites) or an existing link-target component is named by an alternate 8.3 short-name spelling of another entry, THE SYSTEM SHALL refuse it with `Violation::ShortNameAlias` (text `path component is an alternate 8.3 spelling: {component}`); the violation is a `SecurityViolation` with sub-code `PATH_NAME`, classed `PathName` like its siblings, config-independent and not relaxable (no `relaxable_by` setting, no opt-out, unlike FR-003); a name is suspect only when it has the 8.3 shape (a stem of 1 to 6 characters, `~`, digits, and an optional extension of at most 3 characters), and the decision compares the spelling with the names its parent directory lists: a suspect name that the parent does not list under that spelling is refused, a listed spelling is accepted; the check is listing-based and uses no `unsafe` code, and off Windows a name is its own stored name, so nothing is refused; names the extraction run itself created are remembered as a spelling set keyed by (parent identity, exact name) so the parent is not listed again for them, and the set is bounded by a 16 MiB budget (each name is charged its length plus twice the key size, plus the parent path bytes when the parent is keyed by path), past which nothing more is remembered and the parent is listed again, which is slower but equally strict; on a volume without file ids (FAT32) the parent is keyed by its spelled path, so the cost of a name grows with its depth (a recorded limit, memory stays bounded by the budget); a violation reached while resolving a link target (symlink or hardlink, at validation or at write time) reaches the caller as `ShortNameAlias` (`SecurityViolation`, sub-code `PATH_NAME`), not as a link escape or an unresolvable link; the symlink-following directory walker and the 7z pre-pass (file entries, their parents and directory entries) vet alternate spellings too, on Windows only, so an entry whose parent or leaf already existed before extraction is refused before any write, while a name created by an earlier entry of the same archive is caught at write time; no check runs after a fresh file create, because the name of a file the run has just created is the spelling the run used | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Portability | This validation is Windows-specific by definition (per FR-002); the existing cross-platform test suite (Unix/macOS CI) must show zero behavior change — no new rejections, no new syscalls, no new branches taken on non-Windows builds |
| NFR-002 | Performance | The check must be folded into the existing single-pass `for component in path.components()` loop in `validate_with_context` (safe_path.rs lines 182-224) — the same loop that already performs the `banned_path_components` check — rather than adding a second full-path traversal. It must not add a canonicalize()/syscall to the already-documented "~300-500 ns for non-existing paths" fast path (safe_path.rs lines 64-66) |
| NFR-003 | Consistency | The rejection must use the existing `ArchiveError::SecurityViolation` variant (same as banned-component rejections), not a new error variant — this keeps the error taxonomy stable for downstream consumers (`exarch-cli` formatters, `exarch-python`/`exarch-node` error conversion layers) without requiring changes outside `exarch-core` |
| NFR-004 | Maintainability | Any new public `SecurityConfig` builder method introduced for FR-003 must carry a `///` doc comment with a runnable `# Examples` section, per the workspace's mandatory rustdoc policy (`deny(missing_docs)`-equivalent convention already followed by `with_banned_path_components`) |
| NFR-005 | Testability | Windows-specific test coverage must remain gated behind `#[cfg(windows)]` (as the existing test already is) so it exercises real reserved-name semantics on Windows CI runners without affecting non-Windows test counts or runtime |
| NFR-006 | Portability | The listing step of FR-007 is Windows-only; the decision (`judge`) and the shape test are pure and platform-independent, so they are unit-tested on every host; non-Windows behavior is unchanged (consistent with NFR-001) |

## 5. Data Model

Not applicable — this is a validation-logic change to `SafePath::validate`
and, if FR-003 is adopted, one new field/flag on `SecurityConfigFields`. No
new persisted or transmitted entity is introduced.

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Entry named exactly `CON` (no extension) | Rejected (`ArchiveError::SecurityViolation`) |
| Entry named `con.txt` (lowercase) | Rejected — comparison is case-insensitive, matching the existing `is_path_component_allowed` precedent |
| Entry named `CONTACT.txt` | Allowed — must not falsely match on names that merely contain a reserved name as a substring/prefix (FR-004) |
| Entry named `COM10.txt` | Allowed — `COM` and `LPT` are reserved only with exactly one digit `0`-`9` or superscript digit |
| Entry named `NUL.tar.gz`, `com1 .txt` or `LPT0` | Rejected (FR-004) |
| Entry named `file.CON` | Allowed: only the text before the first `.` is compared |
| Reserved name as an intermediate directory component, e.g. `CON/file.txt` | Rejected — validation must check every `Component::Normal`, not only the final one (FR-001) |
| `SecurityConfig` built with the opt-out flag set (FR-003) | Entry allowed through on reserved-name grounds; all other validation steps (traversal, null bytes, depth, other banned components) still apply unchanged |
| Same archive extracted on a non-Windows target | No reserved-name rejection occurs (FR-002); behavior is unchanged from today |
| Reserved-name violation encountered during `list_archive`/`verify_archive` in the verify pre-flight (`ListPass::VerifyPreflight`) | Surfaced as a `VerificationIssue` in the report rather than a hard abort (FR-005), matching the pre-flight behavior for other violations |
| Reserved name combined with a path-traversal or null-byte violation in the same entry | Existing validation order in `validate_with_context` (null bytes → absolute path → per-component loop) already runs earlier checks first; the reserved-name check is folded into the same per-component loop as `banned_path_components` and does not need new ordering rules |
| An existing entry named by an alternate 8.3 spelling, as a directory component, file leaf (including a 7z overwrite) or link-target component, on Windows | Refused with `Violation::ShortNameAlias` (for a link target too: `PATH_NAME`, not an escape); the same name is accepted when the parent lists it as spelled; no effect off Windows (FR-007) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | `test_safe_path_windows_reserved_names` updated to assert concrete reject/allow outcomes | 100% of the 6 existing names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`, `LPT1`) assert rejection; no remaining "does not panic only" assertions |
| SC-002 | New unit test coverage added | Tests exist for: no-extension match, lowercase-case match, intermediate-path-component match, substring false-positive guard (`CONTACT.txt` allowed), `COM10`/`LPT10` non-match, and opt-out config allowing a reserved name through |
| SC-003 | Non-Windows regression | Full `cargo nextest run --workspace --all-features --exclude exarch-python --exclude exarch-node` passes unchanged on non-Windows CI, with no new test failures or skipped counts attributable to this change |
| SC-004 | Hot-path overhead | No new syscall or second path traversal added; validation reuses the existing per-component loop (NFR-002) — confirmed by code review, not a new benchmark (this is not a hot-path-sensitive change per `rust-performance-engineer` triggers) |

## 8. Agent Boundaries

### Always (without asking)
- Fold the reserved-name check into the existing per-component loop in
  `validate_with_context` rather than adding a separate traversal pass
- Use `ArchiveError::SecurityViolation` for the rejection, matching the
  existing banned-component error shape
- Run the full pre-commit check suite (`cargo +nightly fmt --check`,
  `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
  `cargo nextest run --workspace --all-features --exclude exarch-python
  --exclude exarch-node`, `cargo test --doc --workspace --all-features`,
  the rustdoc gate) before any commit touching `safe_path.rs` or
  `config.rs`
- Update `CHANGELOG.md` under `[Unreleased]`
- Route this through the mandatory `rust-security-maintenance` review
  before merge, since it modifies the security-sensitive path-validation
  pipeline

### Ask First
- Adding a new public `SecurityConfig` builder method for FR-003 (new
  public API surface requires a naming decision and doc-comment
  `# Examples`, consistent with NFR-004)
- Changing the default (reject vs. allow) for the reserved-name check —
  this spec proposes default-reject (consistent with the existing
  non-empty default `banned_path_components` list), but this should be
  confirmed before implementation, not assumed

### Never
- Implement this check in `exarch-cli`, `exarch-python`, or `exarch-node`
  directly — all security logic lives exclusively in `exarch-core` per the
  project's Core Security Pipeline architecture; bindings must inherit the
  fix through the existing `ArchiveError` conversion layer
- Remove or weaken the existing `#[cfg(windows)]` gate on the reserved-name
  test — it must continue to exercise real Windows semantics on Windows CI
- Silently change `test_safe_path_windows_reserved_names`'s scope without
  updating its comment — the current comment documenting the gap must be
  replaced with one documenting the resolved behavior, not left stale

## 9. Open Questions

- **Resolved in 0.8.0: Windows hosts apply the full `Portable` component rules (#780, #790).**
  `PathModel::Host` on a Windows host now also refuses, as a never-relaxable
  `SecurityViolation`, any entry name or link target component containing
  `<>"|?*`, a control character or non-Unicode text (previously only
  device names, `:` and a trailing dot or space were checked there; the others
  failed later as an `IoError` at create time, which is now `SecurityViolation` in the CLI
  `--json` `error.kind`). A symlink target with such a component no longer
  creates a dangling link. Other hosts are unchanged under `Host`. Error messages
  escape control characters in the offending component.
- **Resolved: reject by default.** `AllowedFeatures::windows_reserved_names`
  defaults to `false`; `SecurityConfig::with_allow_windows_reserved_names(true)`
  is the Rust-only opt-out (no CLI flag, no Python or Node setter), and the
  permissive preset does not enable it. The rejection is a
  `SecurityViolation` whose `relaxable_by` is `PolicySetting::WindowsReservedNames`.
- **Resolved: bundled for trailing dot or space and `:`.** On Windows,
  `check_windows_component` also rejects a component with a trailing dot or
  space and a component containing `:` as `SecurityViolation`, with no
  opt-out, so the opt-out admits only reserved device names (0.7.0, #652,
  #653, #700).
- **Resolved: Windows host or `PathModel::Portable` only.** The component check
  (`check_component_for`, `types/safe_path.rs`) applies the reserved-name rule on a
  Windows host under `Host` and on every host under `Portable`; the pure helpers
  are platform-independent and a Unix test pins that `folder/CON.txt` is accepted
  off Windows under `Host`.
- FR-001 and FR-004 state the shipped rule (#1445). The set beyond the classic
  Win32 names comes from #1030: a superset of the lists of zip2 9.4.1 and 9.4.2;
  whether Windows 10/11 treat the extra names as devices is unconfirmed, so the
  list errs on the side of refusal).
  Link targets of symlinks and hardlinks get the same component check
  (`safe_symlink.rs`, `security/hardlink.rs`).
- Deviations from FR-007 as shipped (#1364, closed by #1365 to #1367): the three gaps listed
  at #1364 (a link-target refusal surfacing as an unresolvable link, a 7z pre-pass that did
  not vet spellings, an unbounded path-keyed spelling set) are closed; "refused before any
  write" covers only entries that existed before extraction, and on a volume without file
  ids the spelling key is the parent path, so its cost grows with depth.

## 10. See Also

- [[constitution]] — project principles (Core Security Pipeline: all
  security logic lives exclusively in `exarch-core`; validation agents
  section mandates `rust-security-maintenance` review for path-validation
  changes)
- [[MOC-specs]] — all specifications
- [[changes/archive/2026-11-25-short-name-alias]] — merged delta: alternate 8.3 spellings of existing entries (FR-007)
- [[changes/archive/2026-12-06-short-name-alias-hardening]] — merged delta: spelling-set key and budget, link targets, walker and 7z pre-pass (FR-007; #1365 to #1367)
- [[001-security-pipeline/spec]] — parent security pipeline spec covering
  `SafePath`, `validate_path`, symlink/hardlink validation, and quota
  tracking that this finding extends
- cpython commit [`8b430d6f`](https://github.com/python/cpython/commit/8b430d6f740541f1b9045a89dde43abee2c54bc5)
  (2026-07-02, gh-152691) — added `Doc/library/tarfile.rst` guidance that
  safe extraction should check platform-specific filename semantics,
  citing Windows reserved names as an example; the trigger for this
  finding
- `crates/exarch-core/src/types/safe_path.rs` — `is_windows_reserved_component`,
  `check_windows_component` and the per-component loop of FR-001 and NFR-002
  (the original `#[cfg(windows)]` test that only asserted no panic was replaced
  by tests asserting the outcomes of FR-006)
- `crates/exarch-core/src/config.rs` — `AllowedFeatures::windows_reserved_names`,
  `with_allow_windows_reserved_names` (FR-003) and `is_path_component_allowed`,
  the case-insensitive exact-match precedent
- `.claude/rules/continuous-improvement.md` — Reference Projects section
  tracking `python/cpython tarfile` for CVE/vulnerability-class monitoring;
  CVE & Vulnerability-Class Monitoring section defining the sweep process
  that surfaced this finding
