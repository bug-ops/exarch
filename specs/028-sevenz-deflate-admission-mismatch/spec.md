---
aliases:
  - 7z Deflate Admission Mismatch
  - Admitted vs Decodable 7z Coders
tags:
  - sdd
  - spec
  - sevenz
  - security
  - admission
created: 2026-11-09
updated: 2026-12-20
status: implemented
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
---

# Feature: 7z Admission Set Equals Decodable Set (Deflate Mismatch)

> [!important] Historical record
> Implemented as option (b) for #1091 (PR #1114) and merged into [[002-format-handlers/spec]] FR-073, which wins wherever it differs from this text.
> The body below is the original draft; its code references and versions describe 2c53cbb8. Differences are listed in section 9.

> [!info] Metadata
> **Priority**: P3 (defect found in live testing)

## 1. Overview

### Problem Statement

`coder_memory` in `crates/exarch-core/src/formats/sevenz/admit.rs` (around line 310) lists `EncoderMethod::ID_DEFLATE` among the admitted methods with zero decoder memory. The workspace dependency `sevenz-rust2 = "0.25.0"` (`Cargo.toml` line 53, inherited at `crates/exarch-core/Cargo.toml` line 20) uses default features (`aes256`, `bzip2`, `compress`, `ppmd`, `util`). The `deflate` feature is not enabled, so the decoder returns `UnsupportedCompressionMethod("DEFLATE")`.

The result is an inconsistency between the admission gate and the build:

- Deflate64, zstd and lz4 are rejected early at admission ("7z block uses an unsupported coder or malformed coder properties") and nothing is written.
- Deflate passes admission, extraction starts, creates directories, and fails late. Extraction stops with a partial write on the destination.

Evidence (release CLI at 2c53cbb8, 7-Zip from Homebrew, `7z a -m0=deflate t.7z src` with two files, 200 KB random and 300 KB text):

| Command | Observed |
|---------|----------|
| `exarch list t.7z` | lists 3 entries |
| `exarch verify t.7z` | PASS, Integrity SKIPPED, Security OK |
| `exarch verify --check-integrity --json t.7z` | FAIL, `integrity_status` INCOMPLETE, 2 entries `not_decodable` (correct) |
| `exarch extract t.7z out` | exit 1, "Extraction was stopped. 1 items (0 files, 1 directories, 0 symlinks) were written to disk before the error", `UnsupportedCompressionMethod("DEFLATE")`; `out/src/` exists and is empty |
| `exarch extract --atomic t.7z out` | exit 1, partial extraction discarded, destination absent (correct) |
| `-m0=deflate64` | rejected up front with the unsupported-coder message, no write |

Deflate is a standard method of mainline 7-Zip (`7z a -m0=deflate`) and is read by the libarchive 7z reader, so real archives hit this path. The lasting defect is structural: the admitted set and the decodable set are two hand-maintained lists with no check tying them together, so they can drift again whenever `sevenz-rust2` features or versions change.

### Goal

For every 7z coder method, the set admitted by `admit.rs` equals the set the build can decode: an admitted block decodes, and a non-decodable block is rejected at admission with a message that names the method, before anything is written. A test guards the equality so the lists cannot drift silently.

### Out of Scope

- Deflate64, zstd, lz4, Brotli and other methods not supported today (they stay rejected at admission; supporting them is a separate decision).
- Encrypted 7z (AES) handling (spec 024).
- Changes to non-atomic extraction semantics for other late failures (a mid-stream corrupt archive still leaves a partial tree; that is documented behavior).
- Creating 7z archives with Deflate.
- Python and Node.js binding changes beyond what falls out of the core error mapping.

## 2. User Stories

### US-001: Fail before writing on an undecodable method
AS A CLI user extracting a 7z archive produced by 7-Zip with Deflate
I WANT extraction to fail at admission, or to succeed
SO THAT no partial tree is left in my destination.

**Acceptance criteria:**
```
GIVEN a 7z archive whose blocks use Deflate and the build cannot decode Deflate
WHEN I run exarch extract (without --atomic)
THEN extraction fails before any entry is written
AND the error names the method (Deflate) as unsupported
```

### US-002: Deflate 7z archives extract (option a only)
AS A user receiving 7z archives from mainline 7-Zip
I WANT Deflate blocks to extract like LZMA2 blocks
SO THAT common archives are not rejected.

**Acceptance criteria:**
```
GIVEN a 7z archive created with 7z a -m0=deflate
WHEN I run exarch extract
THEN all entries are extracted with correct contents
AND ratio, memory and size limits apply as for other coders
```

### US-003: No drift between admission and decoder
AS A maintainer
I WANT a test that fails when a method is admitted but not decodable
SO THAT a dependency feature or version change cannot reintroduce this class of defect.

**Acceptance criteria:**
```
GIVEN the list of methods admit.rs admits
WHEN the test builds a minimal block per admitted method and decodes it
THEN every block decodes without UnsupportedCompressionMethod
AND removing a decoder feature makes the test fail
```

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | WHEN a 7z block uses a coder method that the build cannot decode THE SYSTEM SHALL reject the archive at admission, before any destination write, with an error that names the method. | must |
| FR-002 | THE SYSTEM SHALL admit exactly the coder methods the build can decode: `coder_memory` SHALL return `Some` only for methods whose decoder is compiled in. | must |
| FR-003 | THE SYSTEM SHALL fail the build or the test suite WHEN a method is admitted by `coder_memory` and the decoder returns `UnsupportedCompressionMethod` for a valid block of that method. | must |
| FR-004 | WHEN option (a) is chosen THE SYSTEM SHALL enable the `sevenz-rust2` `deflate` feature and apply the same compression-ratio, decoder-memory and bounded-read treatment to Deflate as to LZMA2, PPMd and BZip2 (issues #657 and #674). | must (if a) |
| FR-005 | WHEN option (a) is chosen THE SYSTEM SHALL provide a round-trip fixture produced by mainline 7-Zip (`-m0=deflate`) that extracts to the expected bytes. | must (if a) |
| FR-006 | WHEN option (b) is chosen THE SYSTEM SHALL remove `ID_DEFLATE` from the admitted list so Deflate takes the same rejection path and message shape as Deflate64, zstd and lz4. | must (if b) |
| FR-007 | WHEN `verify --check-integrity` meets a non-decodable block THE SYSTEM SHALL keep reporting `not_decodable` with status INCOMPLETE (current behavior preserved). | must |
| FR-008 | WHEN `list` or `verify` (without integrity) meets a non-decodable method THE SYSTEM SHOULD still list entries and report Integrity SKIPPED; whether plain `verify` should instead warn about the method is open. (Resolved, see section 9.) | should |
| FR-009 | THE SYSTEM SHOULD update `skills/exarch-cli/SKILL.md` and any supported-methods documentation to match the chosen option, verified against the running binary. | should |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Security | Fail closed: an unknown or undecodable method is never admitted. Deflate decoding (option a) must not weaken ratio, memory or size enforcement. |
| NFR-002 | Security | Option (a): a Deflate stream inside a 7z block must be decoded with bounded reads and the ratio check that guards LZMA2, PPMd and BZip2; no unbounded allocation from stream-controlled input. |
| NFR-003 | Type safety | Admission outcome stays a typed result (`Option<u64>` today); avoid a stringly or boolean "supported" side list. Prefer deriving admitted and decodable sets from one source of truth. |
| NFR-004 | Maintainability | The drift guard must run in the default `cargo nextest` invocation, with no extra tooling or network. |
| NFR-005 | Dependencies | Option (a): enabling `deflate` pulls in `flate2` for `sevenz-rust2` (already in the tree); confirm via `cargo tree` and `cargo deny` that no new crate or duplicate version appears. |
| NFR-006 | Performance | No measurable regression in 7z extract throughput for LZMA2 and other admitted methods (threshold 10 percent). |
| NFR-007 | Compatibility | MSRV and CI targets (including `wasm32-wasip1`) unchanged. (Moot, see section 9.) |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| Coder method | A 7z coder identified by `EncoderMethod` id | method id, properties, decoder available (build-dependent) |
| Admission result | Decoder memory estimate for a coder, or fail-closed rejection | `Option<u64>`: `Some(bytes)` admitted, `None` rejected |
| Decoder capability | Whether `sevenz-rust2` can decode a method in this build | derived from enabled crate features |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Deflate block, option (b) | Rejected at admission, no write, message names Deflate. |
| Deflate block, option (a) | Decoded under ratio, memory and bounded-read limits. |
| Deflate coder inside a multi-coder chain (for example BCJ + Deflate) | Whole block follows the method's outcome; an undecodable coder anywhere in the chain rejects the block (option b). |
| Mixed archive: LZMA2 block and Deflate block | Option (b): whole archive rejected up front, nothing written (consistent with fail-closed admission). Option (a): all extract. |
| Deflate block with zero or malformed properties | Rejected at admission as malformed coder properties. |
| Deflate stream that expands beyond the declared unpack size or ratio limit (option a) | Aborted by the ratio and size checks; same error class as other coders. |
| `--atomic` extraction | Unchanged: failure discards the stage; destination absent. |
| `verify --check-integrity` on a rejected method | `not_decodable`, INCOMPLETE (FR-007). |
| Dependency update flips default features of `sevenz-rust2` | Drift guard fails the test suite (FR-003). |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Archive from `7z a -m0=deflate` on non-atomic extract | Option (a): extracts byte-identical; option (b): fails at admission with zero bytes and zero directories written |
| SC-002 | Drift guard | A test enumerates every admitted method and fails if any is undecodable; verified by temporarily disabling a feature |
| SC-003 | Admitted set equals decodable set | 100 percent for the methods covered by `coder_memory` |
| SC-004 | Existing 7z tests and benchmarks | No regression (NFR-006) |
| SC-005 | Documentation | Skill and docs state the supported method list matching the binary |

## 8. Agent Boundaries

### Always (without asking)
- Run the full pre-PR check suite (`cargo +nightly fmt`, clippy with `-D warnings`, nextest, doc tests, rustdoc).
- Run the security maintenance pass after any code change.
- Verify claims against the running binary, including a real `7z a -m0=deflate` archive.
- Keep all security logic in `exarch-core`.
- Update `skills/exarch-cli/SKILL.md` if documented behavior changes.

### Ask First
- Choosing option (a) versus (b) (see section 9 trade-off).
- Enabling any additional `sevenz-rust2` feature or changing its version.
- Admitting any additional coder method.

### Never
- Admit a method whose decoder is not compiled in.
- Weaken or bypass ratio, memory, quota or path checks to make Deflate decode.
- Edit files under the root `specs/` directly (specs change only through the spec maintenance process).
- Bundle a workspace version bump into the fix PR.

## 9. Open Questions (resolved)

| Question | Resolution |
|----------|------------|
| Option (a) or (b) | (b): Deflate is not admitted and is refused before any write, like Deflate64, zstd and lz4 (002 FR-073). FR-004, FR-005 and US-002 do not apply |
| Single source of truth | One `ADMITTED` table in `formats/sevenz/admit.rs`, pinned by the test `every_admitted_method_decodes` |
| Rejection message naming the method (FR-001, US-001) | Not implemented: the message is still "7z block uses an unsupported coder or malformed coder properties" and names no method |
| Decoder availability query | The guard encodes, admits and extracts per admitted id (BCJ2 through a fixture) |
| Plain `verify` on a non-decodable method (FR-008) | It reports FAIL; `verify --check-integrity` reports INCOMPLETE; `list` works (002 FR-073) |
| `deflate` feature on wasip1 (NFR-007) | Moot under option (b) |

## 10. See Also

- [[constitution]] — project principles
- [[MOC-specs]] — all specifications
- `crates/exarch-core/src/formats/sevenz/admit.rs` — `coder_memory`, admission gate
- [[024-encrypted-archive-support/spec]] — sibling spec touching 7z coder handling (AES)
- Parity references: 7-Zip (mainline; Deflate and Deflate64 are 7z methods), libarchive 7z reader (Deflate supported)
- Issues #657 and #674 — decoder ratio, memory and bounded-read treatment for LZMA2, PPMd, BZip2
