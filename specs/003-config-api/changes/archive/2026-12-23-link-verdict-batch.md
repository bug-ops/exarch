---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[003-config-api/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[003-config-api/spec]] on 2026-12-23.

## MODIFIED

### FR-032

Old: (unchanged text; a clause is appended)

Added: `Limit::bound() -> Option<T>` and its inverse `From<Option<T>> for Limit<T>` are the lossless view front ends use (`ceiling()` is only for the `max` field of errors); a Python `repr` shows an unbounded limit as `None`, and `None`/`null` in a `SecurityConfig` setter still raises (#1475)

### FR-059

Old: (unchanged text; a clause is appended)

Added: `ConflictRole` is a closed enum with the stable ids `landing` and `parent`, carried by `FfiOccupiedPath` to Python, Node and the CLI `--json` output (#1463)
