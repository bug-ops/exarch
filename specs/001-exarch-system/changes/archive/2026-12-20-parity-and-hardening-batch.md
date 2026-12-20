---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[001-exarch-system/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[001-exarch-system/spec]] on 2026-12-20.

## MODIFIED

### FR-020

Old: (unchanged text; a clause is appended)

Added: a bare `.gz`, `.bz2`, `.xz` or `.zst` without a `.tar` stem is `UnknownFormat` for detection by extension and as a creation output (#1428)

### edge: bare codec

Old: bare `.gz` without `.tar` stem

New: a bare `.gz`, `.bz2`, `.xz` or `.zst` without `.tar` stem

### plan.md detection table

Old: `.gz` (no `.tar` stem)

New: `.gz`, `.bz2`, `.xz`, `.zst` (no `.tar` stem)
