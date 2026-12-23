---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[032-lean4-conformance-oracle/spec]]"
---

# Delta: link collision batch

> [!info] Merged into [[032-lean4-conformance-oracle/spec]] on 2026-12-23.

## ADDED

### FR-015

THE CI SHALL run the differential test nightly on 20 seeds derived from the run id, print each seed, run all of them and fail the step if any fails, under a concurrency group that keeps a push to `main` from cancelling the sweep. Pull requests keep the one fixed seed and pushes the one drawn from the run id (#1530).

**Priority**: should

### FR-016

THE CI SHALL lint the vendored `trace-check.py` with `ruff` and `mypy`, and the scripts under `.github/scripts/` with the same pinned versions. `trace-check.py` carries two local patches (`NNN/REQ_ID` keys with a duplicate-key check, and the lint fixes), named in its header; a re-vendored copy without the lint fixes fails this job. The patched script needs Python 3.11 or newer.

**Priority**: should
