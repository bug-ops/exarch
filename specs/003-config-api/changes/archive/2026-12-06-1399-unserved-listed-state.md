---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[003-config-api/spec]]"
---

# Delta: unserved listed state (#1399)

> [!info] Merged into `spec.md` at spec sync of this change.

## MODIFIED

### FR-054

**Old**: so only `debug_assert!`s remain where `serves`/`covers` were run-time guards (#901)

**New**: so the kept state always serves the stored config; the `serves`/`covers` checks still run in every build profile, and kept state that fails them is dropped and the archive decoded again ([[020-reader-sink-and-in-memory-api/spec]] FR-102) (#901, #1399)
