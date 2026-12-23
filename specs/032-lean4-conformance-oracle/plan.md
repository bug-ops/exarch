---
aliases:
  - Lean conformance oracle plan
tags:
  - sdd
  - plan
  - formal-verification
created: 2026-12-20
status: in-progress
related:
  - "[[spec]]"
  - "[[tasks]]"
---

# Technical Plan: Lean 4 conformance oracle

> [!info] References
> **Spec**: [[spec]]
> **Issue**: [#1442](https://github.com/bug-ops/exarch/issues/1442)
> **Tasks**: [[tasks]]
> **Status**: rollout steps 1-4 implemented; step 5 (required check) pending (#1509)

## 1. Architecture

### Approach

L0 first: executable models plus a differential test in CI. L1 statements follow once the model is stable and the open spec points are decided. The prototype is rewritten into the layout below, not copied: its oracle defaults missing fields silently, and its run model has flags that reproduce per-surface differences without citing a decision.

```mermaid
graph LR
    S[Spec text] --> M[Lean model]
    M --> O[oracle binary]
    G[proptest generator] --> O
    G --> C[exarch-core public API]
    O --> D[compare]
    C --> D
    M --> T[statements and proofs]
    T --> K[gate script and Lean kernel]
    H[human approval] --> K
```

### Key Design Decisions

| Decision | Choice | Rationale | Alternatives |
|---|---|---|---|
| Verification link | Differential testing | Works with `globset`, std paths and decoders as they are | Aeneas or hax extraction: rejected for now ([[spec]] 1.1) |
| Package | One `formal/` package, name `Exarch` | Shared with the security models (001, 012, 016) | One package per feature: duplicates toolchain, CI and gate |
| Test location | `crates/exarch-core/tests/oracle_diff.rs` | The repository has a virtual workspace; a root `tests/` is never compiled | Root `tests/oracle_diff.rs` as in the generic template |
| Toolchain | `leanprover/lean4:v4.37.1`, no Mathlib | Measured in the prototype; fast build | Mathlib: not needed by any listed statement |
| Lean in Rust build | None | NFR-MNT-001 | `build.rs` invoking Lake: rejected |

## 2. Project Structure

```
formal/
├── lean-toolchain
├── lakefile.toml            # lean_lib Exarch, lean_exe oracle, autoImplicit off
├── lake-manifest.json
├── trace.yaml
├── Exarch.lean              # imports every module
├── Exarch/
│   ├── Model.lean           # imports Model/*
│   ├── Model/Pattern.lean   # 023
│   ├── Model/Run.lean       # 022 + 030
│   ├── Wire/{Json,Pattern,Run}.lean  # JSON decoding, outside the hashed Model/ tree
│   ├── Model/...            # Path, Links, Quota, Perm (security effort)
│   ├── Spec/{Pattern,Run}.lean
│   └── Proofs/{Pattern,Run}.lean
├── Oracle.lean              # dispatch only; decoding per area
├── events/                  # approvals and agent events (committed)
└── scripts/                 # check-gate.sh, trace-check.py (vendored)
crates/exarch-core/tests/oracle_diff.rs
crates/exarch-core/tests/oracle_run/mod.rs      # run generator, comparison, open-issue shapes
crates/exarch-core/tests/oracle_support/mod.rs  # process client, seed and config helpers
.github/workflows/formal.yml
.gitignore                   # formal/.lake/
```

`trace-check.py` hashes `Exarch/Model.lean`, `Exarch/Model/` and `Exarch/Spec/`, so area files are covered by approval.

## 3. Data Model

```lean
inductive Shape | all | floating (seg : Seg) | anchored (segs : List Seg)
inductive Existing | skip | overwrite | refuse
inductive Rewrite | keep | strip (n : Nat) | flatten
inductive Kind | file (tag : String) | dir | symlink (target : String) | hardlink (target : String)
inductive Outcome | refused (e : ErrClass) | done (tree : List Slot) (skips : Skips) | unmodeled
```

Invalid combinations are unrepresentable (strip and flatten share one type); strings at the JSON boundary are decoded once into these types, and an unknown value is an `error` reply.

## 4. API Design

Oracle operations, one JSON line each way:

| Op | Input | Output (`ok`) |
|---|---|---|
| `pattern` | pattern text, list of paths as byte arrays | refusal set, or canonical display and one match flag per path |
| `select` | include list, exclude list, paths | refusal set, or one selected flag per path |
| `run` | configuration, pre-existing tree, entries | error class, or tree and skip counts |

The security effort adds its own operations; names are unique across areas.

No Rust public API changes. If a comparison needs something `exarch-core` does not expose, that is a separate decision (Ask First).

## 5. Integration Points

| System | Direction | Notes |
|---|---|---|
| `exarch-core` | test calls public API | pattern parse and match, extract, list, verify, memory sink |
| Oracle process | test to Lean | one long-lived process, stdin and stdout |
| GitHub Actions | runs job | Pinned tarball `lean-4.37.1-linux.tar.zst` verified by sha256; no `lean-action`, no elan; extracted dir cached keyed on the digest; Rust toolchain and `rust-cache` in the job; `timeout-minutes: 20`; hardening follow-up #1496 |

## 6. Security

- Input validation: the oracle reads only lines produced by the test; it opens no files.
- Extraction cases run in per-case temporary directories with small entries; generated traversal and link names must never resolve outside that directory, so host runs use default security policies plus explicitly listed relaxations.
- Supply chain: toolchain and actions are pinned; no third-party Lean packages. The workflow has `contents: read` only.
- Cryptography: the feature adds none; toolchain download transport is that of the CI action.

## 7. Testing Strategy

| Level | Tool | What | Target |
|---|---|---|---|
| Model build | `lake build` | models, proofs, oracle | no errors or unexpected `sorry` |
| Differential | proptest, ignored tests | `pattern`, `select`, `run` | fixed case count; 0 unexplained divergences |
| Regression | same file | shrunk inputs, including those behind #1439, #1440, #1441 | every run |
| Negative | seeded mutations of model or comparison, done once per operation | the job detects them (SC-003) | manual, recorded in the PR |
| Gate | `check-gate.sh` | trace, axioms, approval | green |

Generators must be biased toward collisions (small name alphabet, shared prefixes), link entries, and pattern metacharacters; uniform random names exercise almost nothing. CI command: `cargo test -p exarch-core --test oracle_diff -- --ignored --nocapture` with `FORMAL_ORACLE`, `PROPTEST_CASES=1024` and `PROPTEST_RNG_SEED` set (fixed on `pull_request`, `github.run_id` on push to `main`, 20 seeds derived from the run id on the nightly schedule, FR-015); the job is not a required check.

## 8. Performance Considerations

- Prototype: cold build 1.8 s with the toolchain installed; `.lake` 115 MB.
- The toolchain is 3.3 GB installed; download or cache restore dominates the job and competes for the repository Actions cache quota with Rust caches.
- Extraction cases are filesystem-bound; set the case count from a measured CI run against NFR-PERF-001.

## 9. Rollout Plan

1. Package skeleton, `pattern` and `select` operations, differential test, CI job (non-required). **Done.**
2. `run` operation; `list`, `verify` and sink comparisons; known-divergence entries for open issues (later removed: the list is empty). **Done**; the run model's bounds and approved deviations are in [[spec]] section 9.1.
3. Spec delta: `Formal` tags and `### FR-NNN` headings for the traced requirements, through the spec maintenance process.
4. L1 statements, witnesses, proof stubs, critic review, human approval, `trace.yaml`, gate in CI.
5. Make the job required. L2 and L3 are decided separately; revisit L3 when a pure core is separated and Aeneas covers it.

The three L1 statements (023 FR-013, 023 FR-021, 030 FR-002) are partly proved in the prototype only: `..` non-matching (not the rooted case) and repeat refusal for a single step. The `Display` round-trip was tested, not proved. Do not count these as discharged. The fourth candidate, 022 FR-020, stays untraced; its contradiction with the model and the CLI was settled by #1508 ([[spec]] FR-011).

Approval order for step 4: statements proposed, then the critic's `spec_strength` review, then adjustments, then the implementation review; the maintainer is asked last and the approval is recorded for the final digest. Any edit to `formal/Exarch/Model/` or `formal/Exarch/Spec/` after approval voids it, so the maintainer is asked again before the commit. The CI gate runs with `--allow-unapproved` until an approval exists for the final digest, then in strict mode.

## 10. Constitution Compliance

| Principle (`specs/constitution.md`) | Status | Notes |
|---|---|---|
| Testing | Compliant | adds proptest-based checks, opt-in because of the external toolchain |
| `deny(unsafe_code)`, lints | Compliant | no new Rust production code |
| Simplicity | Needs acceptance | a second language and toolchain; limited to `formal/` and one CI job |

## 11. Risks and Mitigations

| Risk | Impact | Probability | Mitigation |
|---|---|---|---|
| Trace ids collide: requirement ids repeat across specs (FR-002, FR-013, FR-020, FR-021 exist in 001 and in 022, 023, 030) | high | high | Decided: trace keys are `NNN/FR-NNN` and headings stay `### FR-NNN`. The vendored `trace-check.py` fails on a duplicate key or a key-count mismatch instead of keeping the last one silently. Known limitation: `specs/001-exarch-system` and `specs/001-security-pipeline` share the number 001, so `001/FR-NNN` stays ambiguous if both trace the same id; tracing anything in 001 needs a new key rule first |
| 022 FR-020 contradicted the model and the CLI for a hardlink before a file on one landing | medium | settled | #1508 changed the spec text to the implemented behavior; still not tagged `Formal` or traced, exercised at L0 |
| Approving the digest also approves open readings embedded in `Model/` (#1493 symlink over a file under `Overwrite`, decided afterwards in 022 FR-020 as the reading the model already follows; the hardlink second pass of the 022 FR-020 contradiction) | medium | certain | The approval prompt named both as open readings; both are now decided (the second by #1508) |
| Specs 022 and 023 list requirements in tables; the gate needs a `### FR-NNN` heading | medium | certain | Spec delta in step 3 |
| Model copies the code instead of the spec | high | medium | FR-005; review model diffs against requirement text |
| Open contradictions (#1441) block a final model | medium | certain | FR-005: decide in an issue before approval; no exclusion list |
| Shared approval digest: an edit in any area voids approval for all | medium | high | Batch model edits; reconsider per-area digests if it becomes a burden |
| Weak generators give false confidence | high | medium | Bias, seeded-mutation check, FR-009 limit |
| 030 FR-010 ("identical to today") has no model-checkable form | low | certain | Check `KeepFirst` outcomes against the model; keep existing Rust tests for identity |
| 022 FR-010 order includes path validation, modelled by the security effort | medium | medium | Compose the two models in `Run`, or document the run model as covering post-validation steps only |
| Toolchain cache too large or slow | medium | medium | Measure; restrict the job by changed paths if it stays optional |
| Nobody maintains the Lean code | medium | medium | Keep models small, no Mathlib; the job can be removed without touching the crates |

Resolved in [[spec]] section 9: the approver (the maintainer), the L2 scope (out of scope here) and id uniqueness (`NNN/FR-NNN`). Resolved earlier: #1439, #1440, #1441 (PR #1457) and the CI case count, seed policy and non-required status.

## 12. Contracts

| Item | Preconditions | Postconditions | Undefined behaviour |
|---|---|---|---|
| Oracle `pattern` | valid UTF-8 pattern text; paths as byte values 0..255 | all construction refusals, or display and one flag per path in order | none: bad input yields `error` |
| Oracle `select` | as above for lists | one flag per path; exclude wins; any refused pattern yields refusals | none: bad input yields `error` |
| Oracle `run` | UTF-8 names; pre-existing tree consistent (parents present) | one outcome per request; unsupported cases yield `error` marked unmodeled | inconsistent pre-existing tree: result unspecified, generator must not produce it |
| Differential test | `FORMAL_ORACLE` points to a built oracle | pass only if every compared case agrees or matches a listed divergence | platforms other than the CI one |
| `check-gate.sh` | package builds with the pinned toolchain | non-zero exit on any FR-014 condition | hand-edited gate events |

## See Also

- [[spec]] — feature specification
- [[tasks]] — implementation tasks
