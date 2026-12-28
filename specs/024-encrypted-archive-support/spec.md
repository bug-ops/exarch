---
aliases:
  - Encrypted Archive Support
  - Password-Protected ZIP and 7z
  - Archive Passphrase Input
tags:
  - sdd
  - spec
  - encryption
  - security
  - parity
  - rust
created: 2026-11-06
updated: 2026-12-28
status: implemented
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[001-security-pipeline/spec]]"
  - "[[002-format-handlers/spec]]"
  - "[[003-config-api/spec]]"
  - "[[005-cli/spec]]"
  - "[[006-python-bindings/spec]]"
  - "[[007-node-bindings/spec]]"
  - "[[019-verify-and-list-model/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Feature: Encrypted Archive Support (Password Input for ZIP and 7z)

> [!info] Metadata
> **Subsystem**: exarch-core / `formats::{zip,sevenz}`, `config`, `request`, `security` (`QuotaTracker`, `validate_compression_ratio`), error classification; surfaces in `exarch-cli`, `exarch-python`, `exarch-node`
> **MSRV**: Rust 1.100
> **Origin**: #1001 (competitive parity research, P4). Classification history: closed #83, #96, #171, #658.
> **Status**: implemented in the batch PR #1230 (branch `feat/1230-batch-11-issues`, issue #1023) and refined in the batch of #1237 to #1246 (branch `feat/1244-batch-10-issues`), released in 0.11.0. The three Ask First items of section 9 were decided by the user on 2026-11-15. The deviations that remain are listed in section 9 ("Deviations"); the requirements carry the live behavior.
> **Decision**: implement (user decision, recorded in plan rev 2; recommendations accepted 2026-11-15), read-only, not `wontfix`. The criteria of the research draft (DC-1 to DC-5) are replaced by the go/no-go criteria of section 7 that the implementation PR must meet.

## 1. Overview

### Problem Statement

exarch refuses encrypted content by policy. The README states "Solid and encrypted 7z archives are rejected for security reasons", and encrypted ZIP entries are reported as encrypted and not extracted. No surface (CLI, Rust API, Python, Node) accepts a password, so a user holding a legitimate password-protected archive and its password cannot use exarch and falls back to a tool with weaker extraction safety.

| Tool | ZIP ZipCrypto | ZIP WinZip AES | 7z AES-256 | Password input |
|------|---------------|----------------|------------|----------------|
| bsdtar / libarchive | read | read | read | `--passphrase` |
| 7-Zip | yes | yes | yes | `-p` |
| cpython `zipfile` | read (`pwd=`) | no | n/a | `extractall(pwd=...)` |
| zip crate | yes | yes (`aes-crypto` feature) | n/a | `ZipArchive::by_index_decrypt` |
| sevenz-rust2 crate | n/a | n/a | yes (AES-256/SHA-256 coder `06F10701`) | password-based decoder |
| libarchive_oxide 0.2.0 | not stated | read/write | read | file or prompt, never argv |

exarch builds zip with `default-features = false`, so AES is compiled out today; sevenz-rust2's `aes256` is already on (default features).

#### Behavior in the code today (verified 2026-11-08)

| Aspect | Current behavior |
|--------|------------------|
| Error | Any encrypted ZIP entry or 7z archive is refused as `ArchiveError::SecurityViolation` carrying `Violation::EncryptedEntry { name }` (ZIP, per entry) or `Violation::EncryptedArchive` (ZIP archive-level and 7z); machine code `SECURITY_VIOLATION`, `sub_code` `ENCRYPTED`, no `relaxable_by`. There is no `PasswordRequired`, `WrongPassword` or other encryption error type |
| Password input | None on any surface: no CLI flag, no config or request field, no binding argument. The 7z handlers open archives with `sevenz_rust2::Password::empty()`, and `is_password_error` maps upstream `PasswordRequired` and `MaybeBadPassword` to the refusal above |
| ZIP | `zip` is `~9.4` (lockfile 9.4.1) without the `aes-crypto` feature; `entry.encrypted()` is refused in list, verify and extract |
| `list` and `verify` | They refuse an encrypted ZIP the same way as `extract`; entries are not listed with an "encrypted" mark, and verify reports the refusal as an issue |
| Docs | README and the CLI skill state that encrypted 7z archives are rejected |

Enabling decryption turns exarch from "refuses opaque content" into "processes attacker-influenced ciphertext plus a secret". The upstream history shows the risk: zip 9.x fixed GHSA-8hxf-qr8p-62x4 (AES HMAC bypass on premature EOF), GHSA-c9rm-qm35-rhqf (HMAC skipped when the decompressor stops early) and GHSA-v59p-pxfc-8xvf (non-constant-time AES password verification).

### Goal

A caller who supplies the correct password can extract, list and verify password-protected ZIP and 7z archives with the same path, symlink, quota and ratio guarantees as unencrypted archives, without the password ever appearing in argv or the environment, with a bounded KDF cost, and with typed errors that separate a missing password, a wrong one and tampering.

### Decisions

| Topic | Decision (plan rev 2 and rev 3) |
|-------|-------------------------------|
| Scope v1 | Read only. ZIP WinZip AES (AE-1, AE-2; 128, 192, 256) through zip's `aes-crypto` feature; 7z AES-256/SHA-256 content and header-encrypted 7z through sevenz-rust2 (`Archive::is_file_encrypted`; 0.27 since #1398, 0.28 since #1427). ZipCrypto stays refused with a typed reason (weak cipher, 1-in-256 verifier false accepts); opt-in is a later decision. Creating encrypted archives is out of scope |
| Solid 7z | Refused independently of encryption |
| Advisory floor | zip at least 9.0.5; the workspace pins `zip = "~9.10"` (lockfile 9.10.0), which exceeds it. The three GHSA ids above are the record; no researcher step is needed |
| Bindings | Python accepts `bytearray` only; Node accepts `Buffer` only. `bytes` and `str` (Python) and strings (Node) are refused: immutable, cannot be wiped |

### Out of Scope

- Creating encrypted archives; ZipCrypto decryption (a later opt-in); PKZIP strong encryption, X.509, GPG; RAR; encrypted TAR variants.
- Password recovery or guessing; keyring or password-manager integration.
- A per-derivation KDF knob (sevenz-rust2 fixes it, FR-030).

## 2. User Stories

### US-001: Extract a password-protected ZIP
AS A user holding an AES-encrypted ZIP and its password
I WANT to supply the password out of band
SO THAT I keep exarch's traversal, symlink and quota protections

```
GIVEN a ZIP with WinZip AES-256 entries and the correct password
WHEN extract runs
THEN every entry is decrypted, validated through the standard pipeline and written
AND the report matches the unencrypted twin
```

### US-002: Extract a password-protected 7z
AS A user with a non-solid AES-256 7z
I WANT to supply its password
SO THAT it extracts like any other 7z

```
GIVEN a non-solid 7z with AES-256 content (header encrypted or not) and the correct password
WHEN extract runs
THEN entries are decrypted and validated through the standard pipeline
```

### US-003: Keep the password out of process listings and logs
AS A security-conscious operator
I WANT the password accepted only through a file, a file descriptor or an interactive prompt
SO THAT it never leaks through `ps`, shell history, `/proc/<pid>/environ` or logs

```
GIVEN the CLI
WHEN a password is passed as an argument value or an environment variable
THEN it is not accepted, and no error, log line or JSON output contains a password
```

### US-004: Distinguish a missing, wrong and tampered password
AS A tooling author
I WANT distinct machine-readable failures
SO THAT I can retry on a wrong password but quarantine tampered data

```
GIVEN an AES-encrypted archive
WHEN the password is wrong, or the ciphertext or HMAC is altered, or the data is truncated
THEN each case yields its own error on every surface (FR-020)
```

### US-005: Encryption cannot smuggle content past the pipeline
AS A maintainer
I WANT decrypted payloads validated like any other
SO THAT encryption cannot hide a traversal, a bomb or a link escape

```
GIVEN an encrypted ZIP with a "../" entry, an over-quota entry and a forged-size bomb entry, each with the correct password
WHEN extraction runs
THEN each is rejected exactly as in the unencrypted case
```

### US-006: List and verify an encrypted archive
AS A user
I WANT `list` and `verify` to work with and without a password
SO THAT I can inspect an archive before extracting

```
GIVEN an encrypted ZIP and no password
WHEN list runs
THEN names are listed and each encrypted entry is marked encrypted; verify --check-integrity counts the entries as unverified (reason encrypted, WARNING)
```

### US-007: A clear refusal without a password
AS A user who forgot the password
I WANT a stable error that says a password is needed
SO THAT I know what to do

```
GIVEN an encrypted archive and no password
WHEN extract runs
THEN PasswordRequired is returned (it replaces today's `SECURITY_VIOLATION` / `ENCRYPTED` refusal, see Q11) and the destination is untouched
```

### US-008: A hostile archive cannot burn CPU through the KDF
AS A service operator
I WANT the key-derivation work of one operation bounded
SO THAT a crafted 7z cannot cost minutes of CPU

```
GIVEN a 7z whose every block carries a different salt at power 24
WHEN extract runs with the default budget
THEN the operation fails with KdfCostExceeded before the first content derivation, having derived at most the header key
```

## 3. Functional Requirements

### Input and types

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | THE SYSTEM SHALL provide `Password` in exarch-core (using `zeroize`, a direct dependency of exarch-core behind the `encryption` feature): bytes in a zeroizing buffer, redacted `Debug`, no `Display`, no `Clone` (shared as `Arc<Password>` where needed), a constructor that refuses empty and over-long input; it is passed per request (`with_password(Option<Arc<Password>>)` on the extract, list, verify, sink-extract and memory-extract requests of [[020-reader-sink-and-in-memory-api/spec]], where `None` means no password and `Password::shared` builds the shared handle) and never stored in `SecurityConfig`, which is `Clone` and `Debug` | must |
| FR-002 | THE CLI SHALL accept the password only from `--password-file <PATH>` (a regular file, first line, trailing `\n` or `\r\n` stripped, at most 1 KiB, refused on Unix when group- or world-readable), `--password-fd <N>` (Unix; any N >= 0, read through a `fcntl(F_DUPFD_CLOEXEC)` duplicate of the inherited descriptor, at its current offset and with its access mode; the read takes up to 1 KiB and moves the offset, so a second run needs the descriptor opened again; the caller's descriptor stays open; a closed N fails with the inheritance hint and an empty nonblocking pipe fails at once, #1572) or `--password-prompt` (no-echo TTY through the `rpassword` crate, a dependency of exarch-cli only; non-interactive stdin is an error, never a hang); the flags are mutually exclusive; there SHALL be no argv value and no environment variable; WHEN `--password-fd` names a descriptor that is open but not readable (for example a write-only descriptor such as 1 or 2) THE CLI SHALL say so in its error instead of a generic read failure (#1264) | must |
| FR-003 | THE Python binding SHALL take `password: bytearray | None` and THE Node binding `password?: Uint8Array` (a `Buffer` is one); a `bytes`, `str` or string SHALL be refused with a typed error. The in-memory `list` and `verify` functions of both bindings take the password as their last parameter too, validated before the archive is read (#1256). exarch zeroizes its own copy; the caller wipes theirs (the docs show `password[:] = bytes(len(password))` and `buf.fill(0)`); zeroization across the binding boundary is best-effort and documented | must |
| FR-005 | The password, derived keys and any key material SHALL NOT appear in argv, the environment, progress callbacks, reports, JSON, error messages, logs, `Debug` output or panic payloads; grep-style tests SHALL enforce it | must |

### Pipeline

| ID | Requirement | Priority |
|----|------------|----------|
| FR-010 | THE SYSTEM SHALL classify a 7z decode failure by the block that raised it, not by the archive: in a non-solid 7z that mixes AES and plain blocks, a failure in a plain block carries the same error kind and `sub_code` as in an all-plain 7z, and a failure in an AES block stays `WrongPasswordOrCorrupt`; a failure outside any block (container hand-over) is classified as plain. THE SYSTEM SHALL order work as decrypt, then decompress, then the existing pipeline unchanged: `SafePath` on names (including names decrypted from a 7z header), quotas and the compression ratio on decrypted, decompressed sizes, with the ciphertext overhead subtracted from the compressed size; no declared size from the encrypted container is trusted | must |
| FR-011 | EVERY decrypted entry SHALL be read to its end so the AES HMAC is always checked (the GHSA-8hxf class), before the atomic rename publishes it; unauthenticated plaintext SHALL NOT be released to the destination | must |
| FR-012 | The solid 7z policy SHALL apply independently of encryption (spec 002 FR-044) | must |
| FR-013 | Decryption SHALL sit behind an additive `encryption` Cargo feature of exarch-core (zip `aes-crypto`), enabled by exarch-cli and the bindings; a default core build keeps AES compiled out; wasm targets SHALL keep building | must |
| FR-014 | `list` and `verify` SHALL follow [[019-verify-and-list-model/spec]]. ZIP names are plaintext, so `list` works without a password. `list` marks encrypted entries: core `ArchiveEntry.encryption` is the `#[non_exhaustive]` enum `EntryEncryption { Plain, Encrypted }` (token `plain` or `encrypted`), set for every entry whether or not a password was given (ZIP from the entry header's encryption flag; 7z `Encrypted` when the entry's block has an AES coder, so an empty file or directory is `Plain` unless it falls inside an AES block's run; TAR always `Plain`); the CLI `--json` entries carry a boolean `encrypted` (always present), the human `list -l` line ends with `(encrypted)`, and Python `ArchiveEntry.encrypted` and Node `encrypted` (on every kind interface) are booleans. `verify --check-integrity` without a password counts encrypted entries as unverified (`UnverifiedReason::Encrypted`, token `encrypted`, WARNING, `IntegrityStatus::Incomplete`) and with one decrypts and checks. This holds for a 7z with AES content under a plain header as for an AES ZIP: without a password `verify` reports each file of the AES block as unverified with reason `encrypted` (WARNING, exit 0, no `ENCRYPTED` issue), while `extract` of it still fails with `password_required` before anything is written. A 7z with a plain header lists without a password; one with an encrypted header is `password_required` for every command. WHEN a `verify` password is wrong for an AES 7z block, or its ciphertext is tampered, THE SYSTEM SHALL report each affected entry as an `ENCRYPTED` issue with reason `wrong_password_or_corrupt`, as `extract` does, only for the decode failures such a cause can produce (checksum mismatch, malformed stream, truncation); a declared-size overrun and a coder that cannot be decoded keep their own report, not a password one (#1270), mark the remaining entries of that block as not verified, and continue with the later blocks; the failure of one block does not stop `verify` (#1248) | must |
| FR-015 | WHEN an archive mixes encrypted and unencrypted entries THE SYSTEM SHALL handle each by its own state, and a failure SHALL follow the existing atomic and partial extraction policies. WHEN the entry selection of an `extract` (library and CLI) extracts no encrypted ZIP entry, THE SYSTEM SHALL NOT demand a password: an encrypted entry that the selection does not certainly extract (a file, a symlink or a directory entry) is routed by its name only through a sealed route, so its path error or skip equals that of its unencrypted twin, and its payload is never read; an entry skipped only by the extension allowlist still needs the password. An entry the selection extracts keeps `password_required`, `wrong_password` and the other refusals of FR-020, and a selected entry whose name is invalid fails with its path error at that entry. The relaxation applies only to the list pass that precedes `extract`: standalone `list` and `verify` still check a supplied password against every encrypted entry. ZipCrypto stays `WeakEncryptionRefused` at open, even for an unselected entry (#1261) | should |

### Errors

| ID | Requirement | Priority |
|----|------------|----------|
| FR-020 | Errors SHALL be typed as `Violation::Encrypted { reason: EncryptionRefusal, name: Option<..> }` (`EncryptionRefusal` is a `#[non_exhaustive]` closed enum with snake_case tokens; `ArchiveError::encryption_refusal()` returns it), machine code `SECURITY_VIOLATION` with `sub_code` `ENCRYPTED` (the bindings' `SecurityViolationSubCode` stays stable; a plain `PasswordRequired` keeps `SECURITY_VIOLATION`), with these reasons: `PasswordRequired` (no password; replaces today's `Violation::EncryptedArchive` and `EncryptedEntry` refusal), `WrongPassword` (ZIP AES verifier mismatch), `AuthenticationFailed` (HMAC mismatch: tampered, or a wrong password that passed the 2-byte verifier), `WrongPasswordOrCorrupt` (7z has no verifier: a supplied password plus a CRC or decoder failure), `WeakEncryptionRefused` (ZipCrypto, and 7z "raw key" mode, FR-031), `KdfCostExceeded` (FR-032), `UnusablePassword` (a 7z that has an AES block or an encrypted header and was given a password that is not valid UTF-8, which cannot be encoded as the UTF-16LE 7z needs; ZIP is unaffected). Distinguishing wrong from tampered is accepted: whoever holds the archive can guess offline anyway, and rate limiting belongs to the caller. The reason is machine-readable on every surface: the `--json` error `reason` key, the Python `SecurityViolationError.reason` attribute and the Node error `reason` property, with the snake_case tokens `password_required`, `wrong_password`, `authentication_failed`, `wrong_password_or_corrupt`, `weak_encryption_refused`, `kdf_cost_exceeded`, `unusable_password`. On every 7z path (content block and encrypted header) the refusals are checked in one order, and the first that applies wins: `password_required`, `unusable_password`, `weak_encryption_refused`, `kdf_cost_exceeded`. The `unusable_password` refusal is raised during admission, before any decode | must |

### KDF cost

| ID | Requirement | Priority |
|----|------------|----------|
| FR-030 | Per derivation, THE SYSTEM SHALL inherit sevenz-rust2's bound (unchanged in 0.28): `NumCyclesPower` above 24 (`MAX_AES_CYCLES_POWER`, `encryption/aes.rs`) is rejected upstream, at most 2^24 SHA-256 rounds. For a header-encrypted 7z the key is derived inside `Archive::read`, before exarch sees any coder, so v1 has no per-derivation knob; a test pins the upstream cap | must |
| FR-031 | Power `0x3F` ("raw key" mode, no KDF) in a content coder SHALL be refused as `WeakEncryptionRefused`, detected from the coder properties during admission. It cannot be refused for an encrypted header before the header is read, because the key is built inside `Archive::read`, and after the read exarch no longer sees the header coder properties, so the check is made by the header probe instead: WHEN the probe models the encoded header, ANY AES coder of it (every coder with the AES method id, not only the first) whose properties select raw-key mode (power `0x3F`) SHALL be refused as `WeakEncryptionRefused` in `list`, `verify` and `extract`, given a UTF-8 password, before `Archive::read`; with no password it stays `PasswordRequired` (FR-020 order). Coder properties that do not parse count as a derived key. WHEN the probe does not model the header (unmodelled or not applicable) behavior is unchanged and no raw-key check is claimed; refusing it there would need an upstream change. Raw-key mode runs no KDF, so it adds no CPU risk; it only means the key is the password bytes themselves | must |
| FR-032 | `SecurityConfig::max_kdf_work` (a Rust, Python and Node setting; the CLI has no flag for it) (`NonZeroU64`, SHA-256 rounds; default 2^27) SHALL bound the key-derivation work of one operation, and the meaning is per operation: the operation's own derivations are the only ones charged. Accounting (below) is charged at admission, before any content block is decoded; over budget is `KdfCostExceeded`. There is no mid-operation re-charge, because no key slot is shared. A nested operation has its own budget and is not charged to the outer one. Admission SHALL refuse any power above 24 as FR-047 states (power `0x3F` as `WeakEncryptionRefused` per FR-031, powers 25 to `0x3E` as `KdfCostExceeded`) before computing `2^power`, and SHALL sum with saturating addition (#1351, #1352, #1372) | must |
| FR-033 | ZIP AES uses PBKDF2-HMAC-SHA1 at a fixed 1000 iterations per entry; its cost is bounded by `max_file_count`, stated in the docs and not charged against `max_kdf_work` | must |
| FR-034 | WHILE a 7z has AES blocks THE SYSTEM SHALL decode its blocks in archive order within one operation, so the order of derivations is the order the accounting assumes. No process-wide lock is taken. An encrypted header is read into memory before it is parsed (FR-045), so the caller's `Read`/`Seek` code never runs under a lock. The process-wide AES turn, its non-FIFO limit and the held-through-set-up layouts no longer exist (#1372) | must |
| FR-035 | WHEN a 7z has an encrypted header THE SYSTEM SHALL bound the header before it is decoded: the next-header record and the size the header decodes to SHALL be checked against the per-entry size cap before the header is read into memory, the packed header SHALL be held to the decoded size plus one AES block (16 bytes) when AES is the header's only coder and to the cap plus 16 bytes otherwise, and the record and packed header together SHALL be charged to `max_decoder_memory`; the parse then runs from the buffered bytes under `max_decoder_memory`, exactly as for a plain encoded header. A header too large for those limits, or whose decoder would exceed the memory limit, SHALL be reported as a quota refusal and never as a wrong password (the memory-limit verdict is taken before the encrypted-header verdict); a parse failure with a password that stays within the limits remains `WrongPasswordOrCorrupt` (#1262) | must |
| FR-036 | REMOVED (#1372), replaced by FR-044 and FR-045: there is no process key slot and no mirror of one. A block that `sevenz-rust2` may build as a coder graph is no longer charged for every AES coder in full: all AES coders of a block share one (power, salt) pair (FR-047), so the block costs at most one derivation, shared with every other block of that pair | must |
| FR-037 | Admission SHALL charge the budget by one walk over the AES content blocks in archive order: `2^power` for each (power, salt) pair the first time it is seen in the operation (the header pair counts as seen, FR-045). `KdfCostExceeded` SHALL be surfaced by `extract`, `verify` and `list`, including the 7z link walk. No replay and no graph-block full-charge rule remain (#1372) | must |

#### Accounting of `max_kdf_work`

The budget bounds the key-derivation work that an operation performs (FR-032). Admission walks the AES content blocks in archive order and charges `2^power` once per distinct (power, salt) pair, also when the pair returns after another one (FR-044, FR-049). For a header-encrypted 7z, `2^24` is reserved up front for the header derivation, and the header pair is prepaid: an archive whose content blocks reuse it needs only the reservation (FR-045, FR-049).

Consequences:

- A default-config encrypted 7z has one block per file (`SolidArchives::Refuse`). A local `7z` run (`7z a -t7z -ms=off -mhc=off -p...`, 4 files) writes one (power, empty salt) pair for every block, so such an archive requests one derivation at any file count; the plaintext-twin test with 300 files pins this.
- An archive whose blocks declare many distinct pairs is charged once for each distinct pair and fails with `KdfCostExceeded` before the first content derivation once the budget is spent. A writer that uses a distinct salt per file therefore meets a file-count limit at `max_kdf_work / 2^power` blocks; `max_kdf_work` raises it, and the default is accepted as documented (Q4).
- Concurrent operations never affect each other's budget: each derives its own keys (FR-044).
- A nested operation (an encrypted 7z extracted from a callback or sink of the outer one) is charged to its own budget only; the nested-pipeline boundary of #1348 is removed on purpose.
- Residual limits: other `sevenz-rust2` users in the process are outside the accounting.

### Dependencies and a possible refinement

| ID | Requirement | Priority |
|----|------------|----------|
| FR-040 | The budget of FR-032 counts the derivations the operation performs, each pair once (FR-044). The per-reader key cache that this requirement once asked of the upstream 7z library is achieved locally by raw-key hand-off, so an upstream report is no longer a requirement of this feature. A public constructor for `Coder` or a derived-key API in `sevenz-rust2` would replace the donor-coder workaround and is tracked as a follow-up (enhancement, P3) | must |
| FR-041 | THE DOCS SHALL state that `max_kdf_work` bounds the key-derivation work one operation performs, that nested and concurrent operations each have their own budget, and that the zeroization requirement of FR-001 and FR-005 is scoped to buffers exarch owns (its password copy, and the 32 derived key bytes of FR-044; the `sevenz_rust2::Password` copies inside the decode view are a library type that `sevenz-rust2` (0.30.0 and later) overwrites with zeros on drop, keys it derives and caches being wiped when the last clone drops; stack copies and cipher key schedules are not wiped). The residual limits of the accounting section hold. The zip crate wipes AES round keys and key streams on drop (zip 9.x, PRs 1196 and 1204) | must |
| FR-042 | The zip dependency floor SHALL include the fixes for GHSA-8hxf-qr8p-62x4 (patched 9.0.0), GHSA-c9rm-qm35-rhqf (9.0.1) and GHSA-v59p-pxfc-8xvf (9.0.5): zip at least 9.0.5 | must |
| FR-043 | WHEN a 7z block with an AES coder fails to decode and the failure is not an I/O error, THE SYSTEM SHALL report `Violation::Encrypted { reason: WrongPasswordOrCorrupt }` in `extract` and in `verify` alike, by one rule: the decoder errors that map to a key verdict (checksum mismatch, and any other non-I/O decoder error of that block) are that refusal for an AES block; in particular an AES-wrapped PPMd block whose range decoder cannot start under a wrong password is `wrong_password_or_corrupt` in `extract`, as `verify` already reported it; an I/O error keeps its read classification (FR-063): `Io` for a source or destination fault, never a key verdict; the rule applies to AES blocks only, so a plain block keeps its own error kind and text (`InvalidArchive`), including in a non-solid archive that mixes AES and plain blocks (FR-010); the rule is error-only and changes no admission decision, no quota charge and no successful extraction; every non-I/O decoder error of an AES block counts, including an error caused by key-independent coder properties (a PPMd parameter or memory error), because `verify` already maps it to a key verdict; a declared-size overrun and a coder that admission refuses (FR-073) keep their own reports, as FR-014 states; the classification is typed, never by message text, and one test asserts that the AES-block predicate and the `verify` classification agree for every decoder error shape (#1289) | must |
| FR-044 | THE SYSTEM SHALL derive every 7z AES key itself, once per operation, and hand it to `sevenz-rust2` in raw-key form, so no key, key slot or lock is shared between operations: each operation (`extract`, `list`, `verify`, a sink or callback operation) owns its keys, and nothing derived by one operation is visible to another, including an operation nested inside a callback or sink of the outer one and operations running concurrently with other passwords; a key is derived lazily, at most once per distinct (power, salt) pair per operation, when the first block that needs it is decoded, blocks declaring the same pair share the one derived key, and a block that is never decoded costs nothing; the `sevenz-rust2` archive view used for decoding carries, in each AES coder, the properties of its derived key in raw-key form (power `0x3F`, the 32 key bytes in the password position), so `sevenz-rust2` runs no KDF of its own and its process-wide cache is never consulted, and the coders are built from public `sevenz-rust2` API only (donor coders parsed from a synthesised header; no fork and no `[patch]`); the process-wide key slot, its mirror and the AES turn are removed, together with the guarantee they provided, so encrypted 7z blocks of unrelated operations decode concurrently; the 32 key bytes are zeroized on drop (#1351, #1352, #1372) | must |
| FR-045 | WHEN an encrypted 7z header is read, THE SYSTEM SHALL work in this order, so that a header that cannot be opened costs nothing: (1) admission on the probe's mode (a missing password is refused before more of the source is read); (2) prefetch of the header bytes into memory (the caller's `Read`/`Seek` never runs under a lock; the FR-035 bounds still apply); (3) verification of the header CRCs (start header and next-header) on the prefetched bytes, before any key derivation; (4) admission on the fetched mode; (5) derivation of the header key; (6) the encrypted header is decoded and patched in place, then parsed; the header key seeds the (power, salt) pair cache of FR-044, so a content block declaring the same pair reuses it and derives nothing (#1363, #1372) | must |
| FR-046 | WHEN a 7z block cannot be decoded because of its own refused state (its AES coders declare different (power, salt) pairs, a coder with a raw-key power, a power the budget refuses, unparseable AES properties, or a coder without a faithful raw-key twin), THE SYSTEM SHALL fail that block alone: building the decode view never fails as a whole, the other blocks stay decodable, and `verify` reports the refused block's entries and nothing else; the error kinds are those of the corresponding admission rule (FR-047) (#1372) | must |
| FR-047 | THE SYSTEM SHALL apply these refusals for 7z AES, in every command: a block whose AES coders declare different (power, salt) pairs is refused as unsupported (`Malformation::SevenZUnsupportedCoder`, `InvalidArchive`), a user-approved narrowing (L1) of the earlier behaviour, which decoded such a block; an encrypted header with more than one AES coder is refused as unsupported in the same way (L1); a header AES coder with power 25 to `0x3E` is refused as `KdfCostExceeded` before any derivation; a header AES coder with power `0x3F` (raw key) is refused as `WeakEncryptionRefused`, as FR-031 already states for content coders (#1351, #1352, #1372) | must |
| FR-048 | WHEN a `ListedArchive` is listed for extraction and the archive is a 7z, THE SYSTEM SHALL keep the opened handle (`Kept::SevenZ`, like `Kept::Zip`) and extract from it, so a list-then-extract of an encrypted-header 7z derives the header key once (the header key seeds the (power, salt) pair cache of FR-044); there is no process-wide key cache and nothing derived by one operation is visible to another (FR-044); `admit()` still runs at extraction, so `KdfRuns` is charged exactly as without a listing (FR-032, FR-040); measured: list-then-extract of a small encrypted-header 7z 16.1 ms to 10.0 ms (#1370) | must |
| FR-049 | THE SYSTEM SHALL take the 7z key-derivation budget of admission and of decoding from one source, the budget of the opened header (`SevenZHeader::kdf_budget()`: the limit given when the header was opened, the header reservation and the header pair already paid), and SHALL NOT read `max_kdf_work` again at block admission; a header opened under one limit is therefore admitted under that limit whatever config is passed later. A (power, salt) pair is charged `2^power` once, the first time admission meets it, including a pair that comes back after another pair (A-B-A), and the header pair is prepaid and never charged again. Every AES admission checks the budget, also for a pair already charged, so a refused charge stays counted and every later key-needing block is refused (the refusal is sticky). A block's AES coders are admitted in listed order, each one checked for password, parse, raw-key and power cap and then charged, and only then is the block's single shared pair checked (a mismatch is `SevenZUnsupportedCoder`, FR-047). The decoder derives each distinct pair at most once and never exceeds what admission accepted (#1385) | must |
| FR-050 | `SevenZArchive::rebind(self, config, credentials) -> Result<Self>` SHALL, when the kept header `serves(config)`, only swap the config, and otherwise re-open the archive from its source under the new config and credentials (`Self::open`), in every build profile (it replaces the earlier debug-only assertion): a stricter `max_kdf_work` is refused and a looser one re-reads the header, so a header opened under one limit is never extracted under a different one unchecked; `ListedArchive::extract` propagates the error with `?`. A BCJ2 block whose coders are AES-encrypted (`BCJ2 LZMA2 LZMA LZMA 7zAES x4`, under a plain or an encrypted header) SHALL derive its key once, because its AES coders share one (power, salt) pair (FR-047), and tests pin the bound with fixtures from the local `7z` (`bcj2-aes.7z`, `bcj2-aes-header.7z`, generated by `generate_7z_fixtures.sh`): the extraction succeeds with a budget of exactly one derivation (plus the header reservation for the encrypted-header fixture) and is refused as `KdfCostExceeded` with one round less | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Security | Plaintext reaches the destination only after per-entry authentication succeeds (ZIP AES HMAC) or integrity is verified (7z CRC); no streaming of unauthenticated plaintext |
| NFR-002 | Security | Password verification, MAC checks and key derivation use the dependencies' constant-time primitives; exarch adds no timing oracle beyond the classification of FR-020 |
| NFR-003 | Security | KDF work per operation is bounded by FR-030 to FR-037; the budget semantics of FR-041 are documented |
| NFR-004 | Resource limits | Memory and quota behavior of decrypted entries equals unencrypted entries; decryption adds no unbounded buffering |
| NFR-005 | Performance | The throughput of unencrypted archives regresses by less than 10%; the decryption overhead target is not set (Q6) |
| NFR-006 | Compatibility | Interoperable with 7-Zip and libarchive archives for the supported methods |
| NFR-007 | Maintainability | All security logic stays in `exarch-core`; bindings only map types and errors |
| NFR-008 | Dependencies | `cargo deny --all-features check` is clean; the direct dependencies `zeroize` (core) and `rpassword` (cli) are the decided additions of section 9; any other new one is Ask First |
| NFR-009 | Testing | Correct and wrong password, truncated and bit-flipped ciphertext, forged sizes, traversal and bomb payloads inside encrypted entries, mixed-entry archives, KDF-bomb archives (distinct salt per block, power above 24, power `0x3F`), per format |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `Password` | Opaque secret, per request | zeroizing bytes, redacted `Debug`, no `Clone`, non-empty, length-bounded |
| `PasswordSource` (CLI) | Channel the password is read from | file path, file descriptor, prompt |
| `max_kdf_work` | `SecurityConfig` field | `NonZeroU64` rounds, default 2^27 |
| Derivation run | Accounting unit (FR-032) | (power, salt) pair changed since the previous AES block |
| Encryption error family | `sub_code` `ENCRYPTED` | `PasswordRequired`, `WrongPassword`, `AuthenticationFailed`, `WrongPasswordOrCorrupt`, `WeakEncryptionRefused`, `KdfCostExceeded`, `UnusablePassword` |
| `EntryEncryption` | Per-entry marker on `ArchiveEntry` | `Plain` (default), `Encrypted`; token `plain` or `encrypted`; a boolean `encrypted` on the CLI JSON, Python and Node surfaces |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Wrong password, WinZip AES | `WrongPassword`; destination untouched |
| Wrong password that passes the 2-byte verifier | `AuthenticationFailed` (HMAC) |
| 7z with a wrong password | `WrongPasswordOrCorrupt` (no verifier) |
| AES ciphertext truncated (premature EOF) | `AuthenticationFailed`; no plaintext released |
| Declared size forged in an encrypted entry | Ratio and quota on actual decrypted bytes; rejected as unencrypted |
| Encrypted entry with `../`, absolute path or link escape | Rejected by the standard pipeline after decryption |
| 7z power above 24 | Admission refuses powers 25 to `0x3E` first (`KdfCostExceeded`); power `0x3F` is `WeakEncryptionRefused` (FR-047) |
| 7z content coder at power `0x3F` | `WeakEncryptionRefused` |
| 7z header with a raw-key AES coder (power `0x3F`) | `WeakEncryptionRefused` for the header's AES coder, before `Archive::read`; no password stays `PasswordRequired`; an encrypted header with several AES coders is refused as unsupported first (FR-047) |
| Distinct salt per block | `KdfCostExceeded` after at most `max_kdf_work / 2^power` runs (minus the header reservation) |
| Header-encrypted 7z, no password | `PasswordRequired` for list, verify and extract |
| Solid and encrypted 7z | Refused as solid regardless of password |
| ZipCrypto entry | `WeakEncryptionRefused` |
| Password file missing, unreadable, over 1 KiB or group/world-readable (Unix) | CLI error before any archive access |
| Password with a trailing newline in the file | One trailing `\n` or `\r\n` stripped |
| 7z password that is not valid UTF-8, archive with an AES block or an encrypted header | `UnusablePassword`, before any decode; order `password_required`, `unusable_password`, `weak_encryption_refused`, `kdf_cost_exceeded` |
| 7z with AES content under a plain header, no password | `verify` unverified `encrypted` (WARNING); `extract` `PasswordRequired` |
| Non-solid 7z mixing one AES block and one plain block, plain block corrupted, right password | Same error kind and `sub_code` as the same corruption in an all-plain 7z; a corrupted AES block stays `WrongPasswordOrCorrupt` |
| `list` of an archive with encrypted entries | Each encrypted entry is marked (`encrypted` true, `(encrypted)` in `list -l`) |
| Empty password | Refused at construction |
| Prompt requested with non-interactive stdin | Error, no hang |
| Python `bytes` or `str`, Node string | Refused with a typed error |
| Atomic extraction fails on authentication | Existing atomic rollback |
| AES-wrapped PPMd 7z block, wrong password that fails at the range decoder | `WrongPasswordOrCorrupt` from `extract` and from `verify` (FR-043, #1289); before this change `extract` reported `InvalidArchive` |
| Plain PPMd 7z block with corrupt data | `InvalidArchive`, text unchanged (FR-043) |
| Two operations with different passwords run concurrently on encrypted 7z archives under a tight `max_kdf_work` | Both succeed; neither is charged for the other (FR-032, FR-044) |
| Encrypted 7z extracted from a sink or callback of another 7z operation | Own budget, no charge to the outer operation (FR-032) |
| 7z block whose AES coders declare different (power, salt) | The block is refused as unsupported (`InvalidArchive`); other blocks still decode; `verify` reports that block alone (FR-046, FR-047) |
| Encrypted 7z header with several AES coders | Refused as unsupported (FR-047) |
| Encrypted 7z header with power 25 to `0x3E` | `KdfCostExceeded` before any derivation (FR-047) |
| Encrypted 7z header with a bad start-header or next-header CRC | Refused before any key derivation (FR-045) |

## 7. Success Criteria

### Go/no-go criteria

The implementation PR meets all of these or does not merge:

| ID | Criterion |
|----|-----------|
| GN-1 | zip at least 9.0.5 (GHSA-8hxf-qr8p-62x4, GHSA-c9rm-qm35-rhqf, GHSA-v59p-pxfc-8xvf) |
| GN-2 | `max_kdf_work` enforced before the first content derivation, with the per-pair accounting of FR-032 and FR-037 (derivations performed, not requested), and no state shared between operations (FR-044) |
| GN-4 | No password in argv, environment, logs, `Debug`, errors or JSON (grep tests) |
| GN-5 | (met: `tests/fixtures/enc-many.7z`, 300 non-solid AES files, with a test at the default budget and one at a budget of exactly one derivation) Plaintext-twin property test: an encrypted archive extracts to exactly what its plaintext twin extracts to, including a many-file non-solid 7z written by the local `7z` (well beyond 224 files) |
| GN-6 | Unencrypted throughput regression under 10% |
| GN-7 | `cargo deny` clean |
| GN-8 | Fuzz target over encrypted ZIP and 7z inputs; bindings refuse `str`, `bytes` and strings |

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Archives from 7-Zip (and bsdtar where supported) extract byte-identically with the correct password | 100% of the fixture matrix |
| SC-002 | Traversal, symlink, bomb and quota payloads inside encryption | Rejected identically to unencrypted |
| SC-003 | Password occurrences in argv, environment, logs, JSON, error text, Python and Node `repr` | 0 |
| SC-004 | Bit-flipped or truncated AES payloads that release plaintext | 0 across the fuzz corpus |
| SC-005 | Fixtures | Generated by the local `7z` (`7z a -tzip -mem=AES256 -p...`, `7z a -p... -mhe=on`) through a committed generator script, plus hand-built KDF-bomb and truncated-AES-entry archives |

## 8. Agent Boundaries

### Always (without asking)
- Run the full CI-parity gate suite and `rust-security-maintenance` after any change in this area.
- Keep all security logic in `exarch-core`; keep bindings thin.
- Update `skills/exarch-cli/SKILL.md` when flags, exit codes or JSON change, verified against the running binary.

### Ask First
- Enabling any new zip feature beyond `aes-crypto`, or changing zip or sevenz-rust2 versions or features.
- Allowing ZipCrypto in any form.
- Changing the public error taxonomy or the `max_kdf_work` default.

### Never
- Accept a password via argv or an environment variable.
- Log, serialize, print or include a password or key in any output or panic message.
- Release unauthenticated plaintext, or bypass `SafePath`, quota or ratio checks for decrypted content.
- Add password guessing or recovery.
- Edit `specs/` by hand or commit directly to `main`.

## 9. Open Questions

> [!success] Ask First items resolved (user, 2026-11-15)
> 1. **Prompt dependency**: `rpassword` in exarch-cli only (no `unsafe` on Windows).
> 2. **`zeroize`**: a new direct dependency of exarch-core, behind the `encryption` feature.
> 3. **`max_kdf_work` on the CLI**: no flag; it stays a Rust, Python and Node setting.

> [!question] Left open
> - **Q4**: the `max_kdf_work` default (2^27) is confirmed only against the local `7z`, which writes one salt (empty) per archive; the file-count cliff for a writer with a salt per file is accepted and documented.
> - **Q6**: no decryption overhead target is set; the `Password` maximum length is the file limit of 1 KiB.

> [!success] Closed by the implementation
> - **Q5**: an encrypted 7z header is detected on open and refused as `password_required` without a password; `2^24` is reserved against `max_kdf_work` before the parse; any parse failure with a password is `WrongPasswordOrCorrupt`.
> - **Q7**: admission refuses powers 25 to 62 as `KdfCostExceeded` and power `0x3F` in a content coder as `WeakEncryptionRefused`.
> - **Q8**: a password supplied for an archive with no encrypted entries is ignored.
> - **Q9**: `list` works without a password for a 7z with a plain header; a header-encrypted 7z is `password_required` for every command.
> - **Q10** (closed): the KDF charge is taken once at admission per (power, salt) pair, before any block is decoded; there is no slot, no re-charge and no interference between operations (FR-032, FR-044).
> - **Q12**: an encrypted 7z header is limited like a plain one: declared sizes against the entry cap before parsing, then the parse under `max_decoder_memory`; exceeding either is a quota refusal, not `wrong_password_or_corrupt` (FR-035).
> - **Q11**: the reasons are `Violation::Encrypted` variants under `SECURITY_VIOLATION` with sub-code `ENCRYPTED` (see FR-020).

### Deviations (approved by the lead during the batch)

| Requirement | Specified | Implemented |
|-------------|-----------|-------------|
| FR-020 | `Violation::Encryption(EncryptionRefusal)` | `Violation::Encrypted { reason, name }`, reason exposed on every surface |
| FR-003 | Node `Buffer` | `Uint8Array` (a `Buffer` is accepted) |
| FR-004 | typed refusal for a non-UTF-8 7z password | `WrongPasswordOrCorrupt` |
| FR-002 | `--password-fd` | duplicates the inherited descriptor (one documented `unsafe` block under `#[expect(unsafe_code)]`) instead of reopening `/dev/fd/N`, and keeps it open until exit (#1572) |
| FR-013 | additive feature | the module is always compiled; the feature gates `Password` |
| FR-016 | in-memory API | `SinkExtractRequest::with_password` exists; `MemoryExtractRequest` and the binding `*_to_memory` functions take no password (follow-up) |
| FR-014 | verify stops at the first failing AES block | verify records a per-entry issue for the failing block, marks the rest of that block as not verified, and continues with later blocks (more information than extract, no weaker) |
| FR-015 | selection scope counts an unresolvable name as selected | every encrypted entry the selection does not certainly extract is read raw and routed by name, so its path error equals the plain twin; a selected entry with an invalid name fails with its path error at that entry |
| FR-010 | decrypt then the unchanged pipeline | an AES ZIP entry with a data descriptor is checked by the same signature scan as stored data, before any write |

## 10. See Also

- [[constitution]] — project principles
- [[MOC-specs]] — all specifications
- [[001-security-pipeline/spec]] — validation pipeline decrypted content traverses
- [[002-format-handlers/spec]] — 7z and ZIP handlers, solid policy (FR-044)
- [[019-verify-and-list-model/spec]] — list and verify model
- [[020-reader-sink-and-in-memory-api/spec]] — in-memory API and request types
- [[025-cli-landlock-sandbox/spec]] — the sandbox grant never widens for a password source
- [zip-rs/zip2](https://github.com/zip-rs/zip2) — advisories GHSA-8hxf-qr8p-62x4, GHSA-c9rm-qm35-rhqf, GHSA-v59p-pxfc-8xvf
- [sevenz-rust2](https://github.com/hasenbanck/sevenz-rust2) 0.28.0 — `encryption/aes.rs` (`MAX_AES_CYCLES_POWER`)
- Issue #1001; closed classification history #83, #96, #171, #658
