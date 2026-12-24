---
aliases:
  - Lean conformance oracle tasks
tags:
  - sdd
  - tasks
  - formal-verification
created: 2026-12-21
status: in-progress
related:
  - "[[spec]]"
  - "[[plan]]"
---

# Implementation Tasks: Lean 4 conformance oracle

> [!info] References
> **Spec**: [[spec]]. **Plan**: [[plan]]. **Issue**: [#1442](https://github.com/bug-ops/exarch/issues/1442).
> Rollout steps 1-2 are delivered by branch `feat/1442-lean4-conformance-oracle`; steps 3-4 were delivered under #1494; step 5 is tracked by [#1509](https://github.com/bug-ops/exarch/issues/1509).

## Progress

- [x] T001: Formal package skeleton (step 1)
- [x] T002: `pattern` and `select` operations (step 1)
- [x] T003: Differential test for `pattern` and `select` (step 1)
- [x] T004: CI job `formal.yml` (step 1)
- [x] T005: `run` model and operation (step 2)
- [x] T006: Run differential with host, sink, `list` and `verify` legs (step 2)
- [x] T007: Regression lists (steps 1-2; the known-divergence list was removed)
- [x] T008: Seeded-mutation check (SC-003, steps 1-2)
- [x] T009: Spec delta, `Formal` tags and `### FR-NNN` headings (step 3, #1494)
- [x] T010: L1 statements, witnesses, proof stubs, `trace.yaml` and gate scripts (step 4, #1494)
- [x] T011: Human approval and the gate in CI (step 4, #1494)
- [ ] T012: Make the job required (step 5, #1509)

```mermaid
graph TD
    T001 --> T002 --> T003 --> T004
    T002 --> T005 --> T006 --> T007
    T003 --> T008
    T006 --> T008
    T007 --> T009 --> T010 --> T011 --> T012
```

---

### T001: Formal package skeleton

**Context**: One `formal/` package, no Mathlib.
**Spec reference**: [[spec#FR-001]], [[spec#FR-002]], [[spec#NFR-MNT-001]]
**Acceptance criteria**:
- [x] `formal/` has a pinned `lean-toolchain` (v4.37.1), `lakefile.toml`, committed `lake-manifest.json` and no dependencies
- [x] `lake build --wfail` is clean; `formal/.lake/` is git-ignored
- [x] No Rust build, test or release path invokes Lean
- [ ] `trace.yaml` and vendored gate scripts (moved to T010)
**Dependencies**: none
**Files**: `formal/lean-toolchain`, `formal/lakefile.toml`, `formal/lake-manifest.json`, `formal/Exarch.lean`, `formal/Exarch/Model.lean`, `.gitignore`
**Complexity**: low

### T002: `pattern` and `select` operations

**Context**: Executable model of 023 and the JSON Lines oracle.
**Spec reference**: [[spec#FR-003]], [[spec#FR-007]]
**Acceptance criteria**:
- [x] `Model/Pattern.lean` models grammar, refusals, `Display` and matching, including the combined include and exclude list
- [x] `Oracle.lean` answers `pattern`, `select`, `version`; unknown operation, malformed input and missing or ill-typed fields yield `error`
- [x] Shared strict decoding in `Wire/Json.lean`, per-area decoding in `Wire/Pattern.lean`
**Dependencies**: T001
**Files**: `formal/Exarch/Model/Pattern.lean`, `formal/Exarch/Wire/{Json,Pattern}.lean`, `formal/Oracle.lean`
**Complexity**: high

### T003: Differential test for `pattern` and `select`

**Context**: Public-API-only proptest, ignored by default.
**Spec reference**: [[spec#FR-008]], [[spec#FR-009]], [[spec#NFR-REL-001]]
**Acceptance criteria**:
- [x] `tests/oracle_diff.rs` and `tests/oracle_support/mod.rs`; ignored without `FORMAL_ORACLE`, which fails with a message naming the build step
- [x] Configurable case count and seed; the seed and tally are printed
- [x] Unmodeled share for `pattern` and `select` is limited to 0
- [x] 0 divergences on several seeds at 20000 cases
**Dependencies**: T002
**Files**: `crates/exarch-core/tests/oracle_diff.rs`, `crates/exarch-core/tests/oracle_support/mod.rs`, `crates/exarch-core/Cargo.toml`
**Complexity**: medium

### T004: CI job

**Context**: Non-required job with a pinned tarball toolchain.
**Spec reference**: [[spec#FR-013]], [[spec#NFR-PERF-001]], [[spec#NFR-SEC-001]]
**Acceptance criteria**:
- [x] Actions pinned by commit SHA; `contents: read`; `timeout-minutes: 20`
- [x] Lean from a sha256-verified tarball, extracted directory cached on the digest; no `lean-action`, no elan
- [x] `PROPTEST_CASES=1024`; fixed seed on `pull_request`, `github.run_id` on push to `main`
- [ ] The job has run on GitHub Actions and the warm-cache time is measured against NFR-PERF-001 (not verified locally)
- [x] Hardening ([#1496](https://github.com/bug-ops/exarch/issues/1496))
**Dependencies**: T003
**Files**: `.github/workflows/formal.yml`
**Complexity**: medium

### T005: `run` model and operation

**Context**: Model of 022 and 030 over TAR entries, Linux and Unix semantics, UTF-8 names.
**Spec reference**: [[spec#FR-004]], [[spec#FR-005]]
**Acceptance criteria**:
- [x] `Model/Run.lean` covers selection, strip, flatten, collisions, repeated paths and two-pass hardlinks
- [x] The `run` operation answers `unmodeled` only for shapes outside the model (link in path, directory over symlink, `..` in a hardlink target) (#1490 and #1493 are decided and modeled); #1487, #1488, #1489, #1491, #1492 and #1495 are modeled
- [x] `Wire/Run.lean` decodes strictly; no default for a missing field
**Dependencies**: T002
**Files**: `formal/Exarch/Model/Run.lean`, `formal/Exarch/Wire/Run.lean`, `formal/Oracle.lean`
**Complexity**: high

### T006: Run differential

**Context**: Compare the code with the model on host extract, sink, `list` and `verify`.
**Spec reference**: [[spec#FR-009]], [[spec#FR-010]], [[spec#SC-006]]
**Acceptance criteria**:
- [x] Host and sink legs compare accept or refuse, error class, tree and skip counts; `list` dispositions are compared for `ExistingFiles::Refuse`; `verify` is required to be non-silent or to carry the matching finding
- [x] FR-009 limit 0.15 for `run`, measured share about 0.075
- [x] 0 divergences on seeds 12 and 20261221 at 15000-20000 cases
**Dependencies**: T005
**Files**: `crates/exarch-core/tests/oracle_run/mod.rs`, `crates/exarch-core/tests/oracle_diff.rs`
**Complexity**: high

### T007: Regression lists

**Context**: Shrunk inputs replay on every run; the known-divergence list is empty and removed.
**Spec reference**: [[spec#FR-008]]
**Acceptance criteria**:
- [x] Regression lists for `pattern`, `select` and `run` replay on every run and each needs a real model answer
- [x] Shapes behind #1439, #1440 and #1441 are regressions, not exclusions
- [x] No known-divergence entries remain; the shapes of the closed issues are regressions
**Dependencies**: T006
**Files**: `crates/exarch-core/tests/oracle_diff.rs`, `crates/exarch-core/tests/oracle_run/mod.rs`
**Complexity**: medium

### T008: Seeded-mutation check

**Context**: SC-003, recorded in the PR.
**Spec reference**: [[spec#SC-003]]
**Acceptance criteria**:
- [x] A matching mutation and a class-range mutation are detected by the job
- [x] A collision-handling mutation (repeats refuse inverted) is detected
- [x] Each mutation was reverted and the build re-verified
**Dependencies**: T003, T006
**Files**: none (manual, recorded in the PR)
**Complexity**: low

### T009: Spec delta for the traced requirements

**Context**: Spec 023 lists its requirements in tables; the gate needs `### FR-NNN` headings. Trace id uniqueness is decided: keys are `NNN/FR-NNN` (plan section 11). Spec 022 is not edited: its FR-020 is deferred.
**Spec reference**: [[spec#FR-011]]
**Acceptance criteria**:
- [x] `### FR-013` and `### FR-021` headings in spec 023 with the requirement text unchanged and `Formal` and `Formal target` lines; the table rows point to them
- [x] `Formal` and `Formal target` lines on spec 030 FR-002
- [x] Trace id collision decided: `NNN/FR-NNN`, limitation recorded in plan section 11
**Dependencies**: T007
**Files**: `specs/023-entry-selection-glob-patterns/spec.md`, `specs/030-duplicate-entry-repeated-paths/spec.md`, `specs/032-lean4-conformance-oracle/{spec,plan,tasks}.md`
**Complexity**: medium

### T010: L1 statements, witnesses, trace and gate

**Context**: Three statements at L1 (023 FR-013, 023 FR-021, 030 FR-002), proof stubs only; keys `NNN/FR-NNN`; the vendored `trace-check.py` fails on a duplicate key.
**Spec reference**: [[spec#FR-011]], [[spec#FR-014]]
**Acceptance criteria**:
- [x] Statements, witnesses and stubs under `formal/Exarch/Spec/` and `Proofs/`
- [x] `formal/trace.yaml` and vendored `check-gate.sh`, `trace-check.py`
- [x] `check-gate.sh --allow-unapproved --level L1` is green
**Dependencies**: T009
**Files**: `formal/Exarch/Spec/`, `formal/Exarch/Proofs/`, `formal/trace.yaml`, `formal/scripts/`
**Complexity**: high

### T011: Human approval and gate in CI

**Context**: Only a human (the maintainer) records approval, last: after the critic's `spec_strength` review and the implementation review, for the final digest. An edit to `Model/` or `Spec/` afterwards voids it; ask again before the commit. The prompt named #1493 and the 022 FR-020 contradiction as open readings embedded in the approved model; #1493 was decided afterwards in 022 FR-020 (a symlink over a file replaces it under `Overwrite`, the model's reading), so only the hardlink second pass stays open.
**Spec reference**: [[spec#FR-012]], [[spec#US-003]]
**Acceptance criteria**:
- [x] Approval event recorded by a human for the current digest
- [x] The gate runs in the CI job
**Dependencies**: T010
**Files**: `formal/events/`, `.github/workflows/formal.yml`
**Complexity**: low

### T012: Make the job required

**Context**: Rollout step 5.
**Spec reference**: [[spec#FR-013]]
**Acceptance criteria**:
- [ ] The job is a required check after a measured stable period
**Dependencies**: T011
**Files**: repository settings
**Complexity**: low

### T013: Scheduled seed sweep and script lint

**Context**: #1530 items 1 and 4.
**Spec reference**: [[spec#FR-015]], [[spec#FR-016]]
**Acceptance criteria**:
- [x] `schedule` trigger with 20 seeds, each printed, in `formal.yml`
- [x] `ruff` and `mypy` pass on `trace-check.py` and `.github/scripts/`, in a `script-lint` job
- [ ] The first scheduled run fits the job timeout
**Dependencies**: T011
**Files**: `.github/workflows/formal.yml`, `formal/scripts/trace-check.py`
**Complexity**: low
