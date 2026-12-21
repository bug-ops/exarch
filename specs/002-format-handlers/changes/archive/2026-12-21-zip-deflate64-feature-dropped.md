---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: zip deflate64 feature dropped (#1471)

> [!info] Merged into [[002-format-handlers/spec]] on 2026-12-21.

## MODIFIED

### FR-041

Old: only Stored, Deflate, Bzip2 and Zstd ZIP entries are admitted; Deflate64 is `SecurityViolation`.

New: same, and the `deflate64` feature of the `zip` dependency is no longer enabled.

