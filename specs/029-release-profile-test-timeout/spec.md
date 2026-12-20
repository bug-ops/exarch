---
aliases:
  - Release-Profile Test Timeout
tags:
  - sdd
  - spec
  - ci
  - performance
created: 2026-11-10
updated: 2026-12-20
status: implemented
related:
  - "[[MOC-specs]]"
---

# Feature: Release-Profile Test Job Finishes Within Its Timeout

> [!important] Historical record
> Implemented for #1156 (PR #1170): `test-release` builds with LTO off, 256 codegen units and opt-level 1 (options A and C) under a 30 minute timeout, with the reason commented in `.github/workflows/ci.yml`.
> The workflow file is the source of truth. The body below is the original draft; its figures describe the state before the fix.

> [!info] Metadata
> **Priority**: P2 (CI bug)
> **Component**: `.github/workflows/ci.yml`, job `test-release` (main only)

## 1. Overview

### Problem Statement

The `test-release` job runs `cargo nextest run -p exarch-core --release --all-features --no-fail-fast` with `timeout-minutes: 20`. Of the last 12 pushes to main, 7 were cancelled at the timeout (d0b4a2b0, 8b077871, e126c6a1, f56b604e, 528dac48, 2c53cbb8, 79b2bdb8). The other 5 passed in 16m54s to 19m52s (8f28f00b, 8396525e, bc72e3b9, 772210f0, 5966e2a9), within 0 to 3 minutes of the limit.

A cancelled job fails the "CI Success" gate, so main shows red. The release-only tests (`cfg(not(debug_assertions))`, see #476) give no signal. The Swatinem/rust-cache post step is skipped on cancellation, so a timed-out run saves no cache.

Cost is compilation, not testing. In passing run 42715362022 the dependency cache was a full hit (restored in 4 s). The step then compiled for about 16.5 minutes before nextest printed "Starting 3003 tests across 77 binaries", and the tests ran in 15.8 s. Each of the 78 files under `crates/exarch-core/tests/*.rs` is its own test binary. All are built with the release profile (opt-level 3, `lto = "thin"`, `codegen-units = 16`, `strip = true`) and all features. The workspace crate and its test binaries are rebuilt on every push, so the dependency cache does not help.

### Goal

The `test-release` job completes with clear margin under its timeout on every main push, or its timeout and profile are a documented, deliberate choice.

### Out of Scope

- Changing which tests run in the release job or their assertions.
- Changing the `release` profile used for shipped artifacts.
- PR-time CI jobs (this job runs on main only).

## 2. User Stories

### US-001: Reliable main signal
AS A maintainer
I WANT the main release-profile test job to finish instead of timing out
SO THAT main is green when code is healthy and a red main means a real failure.

**Acceptance criteria:**
```
GIVEN a push to main
WHEN the test-release job runs
THEN it completes (pass or fail on test results) before its timeout, with margin
```

### US-002: Release-only tests give signal
AS A maintainer
I WANT the `cfg(not(debug_assertions))` tests to execute on every main push
SO THAT regressions in release-only behavior are caught.

**Acceptance criteria:**
```
GIVEN a push to main
WHEN the job finishes
THEN the release-only tests ran with debug_assertions off
```

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | WHEN a commit is pushed to main THE SYSTEM SHALL complete the `test-release` job without hitting its timeout. | must |
| FR-002 | WHEN the job runs THE SYSTEM SHALL build and run the tests with `debug_assertions` disabled. | must |
| FR-003 | WHEN the job is cancelled or fails THE SYSTEM SHALL NOT be the cause of a red "CI Success" gate unless a test failed. | must |
| FR-004 | WHERE the timeout or build profile for this job differs from the shipped `release` profile THE SYSTEM SHALL document the reason next to the setting. | should |
| FR-005 | WHEN a run is cancelled THE SYSTEM SHOULD still preserve reusable build artifacts for the next run. | could |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Performance | Job wall-clock p95 at most 15 minutes (margin of at least 5 minutes under the current 20-minute limit). |
| NFR-002 | Fidelity | The profile used must keep `debug_assertions` off. (Resolved, see section 9.) |
| NFR-003 | Security | Changes must not weaken any security test. Tests on the validation pipeline must keep running in this job. |
| NFR-004 | Maintainability | No change reduces the number of tests executed (3003 across 77 binaries at the time of the finding) unless the reduction is a pure consolidation. |

## 5. Options (not decisions)

| Option | What changes | Trade-off |
|--------|--------------|-----------|
| A | Dedicated cargo profile for this job: `debug_assertions` off, lower opt-level, no or lighter LTO. | Less faithful to shipped codegen; large expected compile-time saving. |
| B | Consolidate the 78 integration-test files into fewer test binaries. | Fewer links and less duplicated compilation; larger refactor, helps all jobs. |
| C | Raise `timeout-minutes` as a stopgap. | Trivial; passing runs already take up to 19m52s, so margin stays thin and the red-gate risk remains. |
| D | Cache built test artifacts on main with `save-if` even when the run is cancelled. | Warm runs get faster; cache size and key churn per push. Not pursued. |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Cold cache on main | Job still completes within the timeout. |
| A test genuinely fails | Job fails on the test result, not on a timeout. |
| Runner slower than usual | Margin absorbs normal runner variance. |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Share of main pushes where `test-release` is cancelled by timeout | 0 over 20 consecutive main pushes (baseline: 7 of 12) |
| SC-002 | Job wall-clock | Below NFR-001 target (baseline: 16m54s to cancelled at 20m16s) |
| SC-003 | Release-only tests executed | Count unchanged versus baseline |

## 8. Agent Boundaries

### Always (without asking)
- Verify a proposed change with a measured job duration, not an estimate.
- Keep `debug_assertions` off in this job.

### Ask First
- Changing the shipped `release` profile.
- Consolidating test binaries (touches many files).
- Adding a CI cache step or a new third-party action (must be SHA-pinned).

### Never
- Remove or skip release-only tests to save time.
- Mark the job `continue-on-error` to hide the timeout.

## 9. Open Questions (resolved)

| Question | Resolution |
|----------|------------|
| Is the timeout deliberate | Yes: the workflow comment calls the 30 minute limit a budget with margin |
| Which option | A, through `CARGO_PROFILE_RELEASE_*` variables on the job rather than a new cargo profile, plus C. B and D were not done, so FR-005 is not implemented |
| Dependence on LTO or opt-level 3 | The workflow comment states that only `debug_assertions` off matters |
| Duration target (NFR-001, SC-002) | Met in the runs checked: successful jobs of 2026-12-15 and 2026-12-20 took about 3 to 4.5 minutes |
| Timeout cancellations (SC-001) | No timeout cancellation among the last 25 pushes to `main` as of 2026-12-20; the cancelled jobs checked ran under 3 minutes, consistent with `cancel-in-progress` |
| Executed test count (SC-003) | Not verified |

## 10. See Also

- [[MOC-specs]] — all specifications
- Issue #476 — release-only tests (`cfg(not(debug_assertions))`)
- `.github/workflows/ci.yml` — `test-release` job
- Run 42715362022 — passing run with the compile-time breakdown
