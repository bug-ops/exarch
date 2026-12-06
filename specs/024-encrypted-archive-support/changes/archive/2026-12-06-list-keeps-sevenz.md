---
tags:
  - sdd
  - delta
  - encryption
  - formats/sevenz
created: 2026-12-06
status: merged
related:
  - "[[024-encrypted-archive-support/spec]]"
  - "[[019-verify-and-list-model/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Delta: ListedArchive keeps an opened 7z (#1370)

> [!info] Merged into `spec.md` at spec sync of this change. One clause each landed in 019 FR-056 and 020 FR-103.

## ADDED

### FR-048

A 7z listed for extraction is kept open (`Kept::SevenZ`) like a ZIP; list-then-extract derives the header key once; no process-wide key cache; `KdfRuns` admission unchanged.
