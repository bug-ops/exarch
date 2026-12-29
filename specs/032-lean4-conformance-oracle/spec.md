---
aliases:
  - Lean conformance oracle
tags:
  - sdd
  - spec
  - formal-verification
  - testing
created: 2026-12-20
status: in-progress
related:
  - "[[plan]]"
  - "[[tasks]]"
---

# Feature: Lean 4 executable models as a conformance oracle

> [!info] Tracking
> Rollout steps 1-4 implemented (pattern, select and run operations, differential test, CI job, `Formal` tags, approved L1 statements and the gate); step 5 (required check) pending, tracked by [#1509](https://github.com/bug-ops/exarch/issues/1509). Tracked by [#1442](https://github.com/bug-ops/exarch/issues/1442). See [[tasks]].

## 1. Overview

### Problem Statement

A mismatch between a spec requirement and the code is found only by manual review and live testing. There is no `formal/` directory, no `Formal` tag, and no automated parity test between `verify` and `extract` (#1436).

A prototype (untracked local evidence under `.local/formal/`) wrote Lean 4 models from the text of specs 023 and 022+030 and differential-tested them against `exarch-core`:

| Measure | Result |
|---|---|
| Size and toolchain | 594 lines of model and oracle, Lean 4.37.1, no Mathlib |
| Theorems over the models | 7, kernel-checked, 0 `sorry`, axioms only `propext`, `Classical.choice`, `Quot.sound` |
| Cost | cold `lake build` 1.8 s (toolchain installed), `.lake` 115 MB, toolchain 3.3 GB |
| Glob matcher | 200000 patterns, 802368 match checks, 0 matcher, `Display` or round-trip divergences; construction divergences led to real findings |
| Run model | 40000 TAR cases, no unexplained tree or accept/refuse divergence after two adjudications |
| Cross-checks | 20000+ sink, `list` and `verify` cases exposed disagreements |
| Combined pattern list | 205128 entry checks, 0 divergences |
| Findings filed | #1439, #1440, #1441 |

### Goal

CI fails when `exarch-core` and an executable Lean model of the listed requirements disagree, and a small set of statements about the model is checked by the Lean kernel.

### Out of Scope

- L3: extracting Rust code into Lean and proving refinement (see 1.1).
- Proofs beyond stubs (L2) until a human has approved the statements.
- Modelling archive codecs, container parsers or the host filesystem.
- Any Lean requirement for `cargo build`, `cargo test` or the published crates and bindings.
- Models for specs 001, 012 and 016; they are a separate effort that shares the layout defined here.
- Fixing the findings #1439, #1440, #1441.

### 1.1 Why no code-linked verification now

State of the tools as researched in late 2026. No extraction spike was run.

- `AeneasVerif/aeneas` with Charon translates a subset of safe Rust. Its README excludes unsafe code, concurrency, `return` inside nested loops, `break`/`continue` to outer loops, and instantiating generics with mutable references.
- Charon is beta and pins nightly-2026-11-25 (which compiles 1.100 code). The Aeneas Lean library pins Lean 4.36.0, not the 4.37.1 used by the prototype.
- The Lean backend of `cryspen/hax` (0.4 and later) is built on Charon and Aeneas; hax 0.5.1 was released 2026-12-16.
- In exarch the matcher delegates to `globset` (opaque or hand-modelled), path code is built on std `Path`/`OsStr` (no models), and format handlers are I/O over `Read` and third-party decoders.

Differential testing against an executable Lean model is the approach used for AWS Cedar (arXiv 2407.01688). Verified DEFLATE exists in Lean (lean-zip), but it is a Lean codec: it proves nothing about Rust crates and does not cover containers or paths.

## 2. User Stories

### US-001: Catch spec drift in CI

AS A maintainer
I WANT the code compared with a model written from the spec on generated inputs
SO THAT a behaviour change that contradicts a requirement fails a pull request

**Acceptance criteria:**

```
GIVEN a change that alters matching or selection behaviour against a modelled requirement
WHEN the formal CI job runs
THEN it fails and reports the failing input, the code output and the model output
```

### US-002: Contribute without Lean

AS A contributor
I WANT build and test commands to work without a Lean toolchain
SO THAT formal verification costs nothing when I do not touch it

**Acceptance criteria:**

```
GIVEN a machine without Lean
WHEN `cargo build` and `cargo nextest run` run over the workspace
THEN both succeed and the oracle tests are reported as ignored
```

### US-003: Approve what is claimed

AS A maintainer
I WANT to read and approve each theorem statement
SO THAT a kernel-checked proof cannot stand for a claim I did not intend

**Acceptance criteria:**

```
GIVEN an approved statement set
WHEN the model or a statement is edited
THEN the gate fails until a human approves the new digest
```

## 3. Functional Requirements

"The formal package" is the Lean project under `formal/`; "the oracle" is its executable.

### FR-001

THE SYSTEM SHALL provide one formal package under `formal/` with a pinned toolchain, a committed Lake manifest, no Mathlib, separate model areas, statement and proof directories, a JSON Lines oracle, a trace file and vendored gate scripts.

**Priority**: must

### FR-002

WHEN another effort adds models (specs 001, 012, 016) THE SYSTEM SHALL host them in the same package as additional areas, with one lakefile, one oracle executable, one trace file and one gate.

**Priority**: must

### FR-003

THE SYSTEM SHALL model, at L0, pattern grammar, construction refusals, `Display` and matching for `specs/023-entry-selection-glob-patterns` FR-001..FR-003, FR-010..FR-013 and FR-020..FR-023, including the combined include and exclude list.

**Priority**: must

### FR-004

THE SYSTEM SHALL model, at L0, the run over an entry sequence for `specs/022-extract-entry-selection` FR-006, FR-010, FR-014, FR-020 and `specs/030-duplicate-entry-repeated-paths` FR-002, FR-010: selection, strip, flatten, collisions, repeated paths and two-pass hardlinks.

**Priority**: must

### FR-005

THE model SHALL be written from the requirement text. WHEN the text is ambiguous or contradicts the shipped behaviour THE SYSTEM SHALL record the point as an issue and have the spec or the code decided before the model adopts either reading.

**Priority**: must

### FR-006

Removed (#1487, #1488, #1489, #1491, #1492, #1495): the known-divergence mechanism no longer exists because the list is empty and all six shapes are modeled. A new open divergence is recorded as an issue and the spec or the code is decided first (FR-005); the harness has no exclusion list.

**Priority**: must (the id is kept so that references stay valid)

### FR-007

THE oracle SHALL answer one JSON line per request line, `{"op", "input"}` to `{"ok"}` or `{"error"}`, and SHALL answer `error` for an unknown operation, malformed input or a case outside the model; it SHALL NOT substitute a default value for a missing or ill-typed field. For `run`, a case outside the path validation domain SHALL be answered `unmodeled` with a reason: an absolute entry name or link target, an empty link target, an empty entry name, a file or link whose name has no component, a banned component, a non-ASCII entry name or link target (`non_ascii_name`), a NUL in a name or link target, and an entry name of more than 32 components, counted before stripping; a symlink target of more than 32 components, `..` not counted, is `path_depth`; a hardlink target has no depth limit (#1576, #1622, #1630).

**Priority**: must

### FR-008

THE SYSTEM SHALL provide a Rust differential test that compares `exarch-core` with the oracle through public API only, is `#[ignore]`d by default, generates a configurable number of cases, shrinks a failure, and replays a fixed list of regression inputs on every run.

**Priority**: must

### FR-009

WHEN the oracle answers that a case is outside the model THE test SHALL count it, and SHALL fail if the share of such cases for any operation exceeds a committed limit.

**Priority**: must

### FR-010

THE run comparison SHALL compare accept or refuse, the error class, the resulting tree (paths, kinds, link targets, contents) and the skip counts; `list`, `verify` and the in-memory sink SHALL be compared for the same case where their contract claims agreement.

**Priority**: should

### FR-011

THE SYSTEM SHALL state, at L1, at most 3 requirements per source feature:

| Source requirement | Statement over the model |
|---|---|
| 023 FR-013 | parsing the `Display` of an accepted pattern yields the same pattern |
| 023 FR-021 | a rooted path or a path with a `..` component matches no pattern |
| 030 FR-002 | under `Refuse`, an entry over an occupant made by this run is refused, except a directory over a directory |

Each statement SHALL have a witness showing its premise is satisfiable, or be declared unconditional.

> [!note] Decision: 022 FR-020 deferred (settled by #1508 on 2026-12-23)
> 022 FR-020 now states the hardlink second pass, which matches the model and the CLI. FR-020 stays untagged and untraced. The text below records the earlier state.
>
> `specs/022-extract-entry-selection` FR-020 ("under `Skip` the first entry wins") contradicts the model and the CLI for a hardlink that precedes a file on the same landing (hardlinks are placed in the second pass, so `[file t, hardlink x->t, file x]` ends with `x` holding the file and one duplicate). Under FR-005 the model adopts no reading until the spec or the code is decided, so FR-020 is neither tagged `Formal` nor traced. It stays exercised at L0 through FR-004. It is tagged again once that contradiction is decided; the statement count then rises to 4.

**Priority**: should

### FR-012

THE statements SHALL count as approved only after an explicit human decision recorded for the current digest of model and statements; no agent or script SHALL record that decision on its own.

**Priority**: must

### FR-013

THE CI SHALL run, on every pull request and on pushes to `main`, a job that builds the package, runs the gate and runs the ignored differential tests with a fixed case count, using actions pinned by commit SHA and a cached Lean toolchain.

**Priority**: must

### FR-014

THE gate SHALL fail on a Lean build error, a disallowed axiom, `sorry` in model, statements or oracle, a dangling trace link, or missing or stale approval for statements at L1 or above.

**Priority**: must

### FR-015

THE CI SHALL run the differential test nightly on 20 seeds derived from the run id, print each seed, run all of them and fail the step if any fails, under a concurrency group that keeps a push to `main` from cancelling the sweep. Pull requests keep the one fixed seed and pushes the one drawn from the run id (#1530).

**Priority**: should

### FR-016

THE CI SHALL lint the vendored `trace-check.py` with `ruff` and `mypy`, and the scripts under `.github/scripts/` with the same pinned versions. `trace-check.py` carries two local patches (`NNN/REQ_ID` keys with a duplicate-key check, and the lint fixes), named in its header; a re-vendored copy without the lint fixes fails this job. The patched script needs Python 3.11 or newer.

**Priority**: should

## 4. Non-Functional Requirements

### NFR-MNT-001

No build, test, packaging or release path of the Rust workspace, Python or Node packages SHALL invoke or require Lean.

### NFR-PERF-001

The formal CI job SHALL finish within 15 minutes with a warm toolchain cache. The 1.8 s build figure is from the prototype on one machine and is not a CI baseline.

### NFR-SEC-001

The oracle and the differential test SHALL write only below a fresh temporary directory, SHALL bound generated entry counts and sizes, and SHALL use no network. The toolchain SHALL be fetched only in CI setup or by an explicit developer action.

### NFR-REL-001

A failing run SHALL be reproducible from its output: seed, case count, toolchain version and the shrunk input.

## 5. Data Model

| Entity | Description | Key attributes |
|---|---|---|
| Pattern shape | Parsed selection pattern | match-all, floating or anchored; components |
| Run configuration | Policies of one run | existing-files mode, repeated-paths mode, rewrite, includes, excludes |
| Entry | One archive member | name, kind, content tag or link target |
| Run outcome | Result of a run | error class, or tree and skip counts |
| Trace record | Requirement to Lean link | source file, kind, target level, modules, operations, statements, witnesses |
| Approval event | Human decision | requirements, statement digest, decision |

## 6. Edge Cases and Error Handling

| Scenario | Expected behaviour |
|---|---|
| Oracle binary missing while ignored tests run | Test fails with a message naming the build step; it never passes silently |
| Oracle exits or emits invalid JSON | Test fails with the request line |
| Non-UTF-8 names or `\` separators | Glob operations pass bytes; the run model covers ASCII entry names and link targets only and this is documented |
| Behaviour that differs by platform | The job runs on Linux; other platforms are not covered by the oracle |
| Code changes under a traced module | The gate result must be current for the new inputs |
| Spec requirement renamed or removed | The trace is updated in the same change, else the gate fails |
| Toolchain upgrade | A separate change; approvals stay valid only if model and statements are unchanged and the gate is green |

## 7. Success Criteria

| ID | Metric | Target |
|---|---|---|
| SC-001 | Requirements of FR-003 and FR-004 with an oracle operation exercising them | 17 of 17 |
| SC-002 | Unexplained divergences per CI run | 0 |
| SC-003 | A deliberately seeded behaviour change in matching and in collision handling | each detected by the job |
| SC-004 | Workspace build and tests on a host without Lean | pass |
| SC-005 | L1 statements approved by a human | 3 |
| SC-006 | Cases outside the model, per operation | at or below the committed limit |

## 8. Agent Boundaries

### Always (without asking)

- Report gate results from the gate script, not from reading the proofs.
- Add every shrunk divergence to the regression list.

### Ask First

- Adding a Lean dependency (including Mathlib), a Rust dependency, or a traced requirement beyond the limit.
- Changing `exarch-core` public API to make it testable.

### Never

- Record a statement approval without an explicit human answer.
- Resolve a divergence by weakening the comparison or narrowing the generator without a decision recorded in an issue (FR-005).
- Edit specs or `Formal` tags outside the spec maintenance process (dedicated worktree and pull request).

## 9. Open Questions

- [x] Resolved: #1439, #1440 and #1441 were decided by PR #1457 (closed); their shapes are regression inputs, not exclusions.
- [x] Resolved (user decision): CI uses a fixed seed on `pull_request` and `github.run_id` on push to `main`, `PROPTEST_CASES=1024`, and the job is not a required check until rollout step 5.
- [x] Resolved (user decision): statement approval is given by the maintainer, as an explicit human decision recorded for the current digest (FR-012). L2 proofs are out of scope for this change and decided separately (plan section 9, step 5); the statements stay `sorry` stubs at L1.
- [x] Resolved (user decision): trace keys are `NNN/FR-NNN` (spec number and requirement id). Known limitation: `specs/001-exarch-system` and `specs/001-security-pipeline` share the number 001, so `001/FR-NNN` is ambiguous; `trace-check.py` fails on a duplicate key, never overwrites silently.

## 9.1 Implementation Notes (rollout steps 1-2)

Facts recorded from the implementing branch; requirement text above is unchanged.

**Approved deviations**

- L1: the `list` disposition comparison of the `run` operation runs only for `ExistingFiles::Refuse`, the policy `ArchiveManifest::dispositions` models (its rustdoc); the list error rules (path traversal, unmatched include) apply in every mode (FR-010).
- L3: generic JSON field and type helpers live in a shared `formal/Exarch/Wire/Json.lean`, and the Rust process client and helpers in `tests/oracle_support/mod.rs` (DRY); per-area decoding stays in `Wire/Pattern.lean` and `Wire/Run.lean`, outside the hashed `Model/` tree.
- D2: no `occupantConflict` class; the class follows the occupant kind, with `replacesSymlink` added to the run model's `ErrClass` members.
- D3: the sink leg compares directories by origin (named, implicit, named over implicit), since 020 FR-013 says parents are not announced; a named directory over an implied parent is delivered once, so the oracle skips no directory on the sink leg (020 FR-013, #1490).
- D4: for `[a-b-` followed by a non-ASCII member after a completed range, the model allows both `unsupported_class` and `invalid_class_range` (023 FR-011 gives no order); the pattern scan returns a list of allowed refusals.
- The run model adds the `ErrClass` members `replacesSymlink` and `hardlinkTargetAbsent` beyond the spec's classes; details are in the developer handoffs of the run.

**Bounds of the run model**: TAR only; Linux and Unix semantics; ASCII entry names and link targets. The model answers `unmodeled` for narrow shapes it does not cover: links resolved through another link in the path (001 resolution), a directory over a symlink, and a hardlink target with `..`; #1490 and #1493 are decided (020 FR-013, 022 FR-020). The behaviour of #1487, #1488, #1489, #1491, #1492 and #1495 is decided (hardlink target must be a file written by the run, `HardlinkTargetAbsent` / `HardlinkTargetNotExtracted`, second-pass order, [[022-extract-entry-selection/spec]] FR-032 and FR-043) and modeled, with the shapes in the regression list; the `ErrClass` `hardlinkTargetAbsent` was added to the run model.

**FR-009 limit**: 0 for `pattern` and `select`; 0.15 for `run`. The measured `run` share is about 0.075 (20 seeds at 1024 cases: 0.065-0.093); the limit is about 3 standard deviations above the mean at 256 cases.

**FR-006 as implemented**: the known-divergence entries, `known_divergences_still_hold` and its helpers were removed with the last entry; `oracle_diff` keeps its ignored differential tests and the regression lists.

**CI (FR-013)**: the job `Lean oracle` in `.github/workflows/formal.yml` installs a pinned `lean-4.37.1-linux.tar.zst` tarball verified by sha256, with no `lean-action` and no elan (supply chain); the extracted directory is cached keyed on the digest. The job installs the Rust toolchain, uses `rust-cache`, and has `timeout-minutes: 20`. Hardening follow-up: #1496.

## 9.2 Implementation Notes (rollout steps 3-4)

Facts recorded from the implementing branch (#1494); requirement text above is unchanged.

- Three L1 statements are traced in `formal/trace.yaml` (`023/FR-013`, `023/FR-021`, `030/FR-002`), with `sorry` proof stubs. The maintainer approved all three for the final digest (`formal/events/` holds the `formal_candidates_marked`, `formal_statements_proposed` and `statements_approved` events). The gate runs in `.github/workflows/formal.yml` and switches to strict mode by itself once an approval event exists.
- 022 FR-020 is not traced; its contradiction with the model and the CLI was settled by #1508 (spec text changed, see FR-011).
- Step 5 (T012) is open: making `Lean oracle` a required check is a repository settings action, tracked by #1509.

**Approved deviations**

- The witness for `030/FR-002` also proves that the premises are satisfiable, beyond the single real collision the plan asked for.
- Strict-mode artifact upload and the automatic switch to strict mode live in `formal.yml`.
- A test library `ExarchTest` with a `lake test` step was added (regression guards for #1502; outside the hashed model tree, so edits do not void approval).
- `formal/Oracle.lean` imports `Exarch.Model`, `Exarch.Wire.Pattern` and `Exarch.Wire.Run` instead of `Exarch`, so the `--wfail` build never reaches the `sorry` proof stubs.
- The toolchain cache (#1496) holds the verified tarball and the verify step runs on every run; this supersedes the unpacked-directory cache described under CI (FR-013) in section 9.1.

## 10. See Also

- [[plan]] — technical plan
- `specs/022-extract-entry-selection/spec.md`, `specs/023-entry-selection-glob-patterns/spec.md`, `specs/030-duplicate-entry-repeated-paths/spec.md`
- [[tasks]] — implementation tasks
- #1436, #1439, #1440, #1441, #1494
