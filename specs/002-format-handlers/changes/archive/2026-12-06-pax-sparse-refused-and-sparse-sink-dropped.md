---
tags:
  - sdd
  - delta
  - formats/tar
created: 2026-12-06
status: merged
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: PAX sparse forms stay refused (#1369); seek sink dropped (#1371)

> [!info] Merged into `spec.md` at spec sync of this change.

## MODIFIED

### FR-081

- New text records the #1369 decision: `GNU.sparse.*` (0.0, 0.1, 1.0), `SCHILY.realsize` and `SUN.holesdata` stay refused under both policies; accepting them needs an exarch-owned map parser and expander because the `tar` crate applies neither the map nor `GNU.sparse.name`.

## ADDED

### Decision #1371

A seek-over-zero-chunks sink was measured on Linux (40 MiB fixture +8%, 1 GiB +3%, plain and dense unchanged; macOS APFS 3x slower) and dropped: it saved disk, not time. A real speedup needs an exarch-owned sparse reader. Recorded under section 9 of the spec.
