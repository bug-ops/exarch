---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[007-node-bindings/spec]]"
---

# Delta: Node args object and tarRefusal (#1387, #1388)

> [!info] Merged into `spec.md` at spec sync of this change.

## ADDED

### FR-137

`tarRefusal` on `TAR_AMBIGUITY` errors.

### FR-138

Eight in-memory functions take a trailing `args` object (BREAKING).

## MODIFIED

### FR-101, FR-103, FR-105, FR-129

Positional tails of the eight functions are replaced by `args` (see FR-138).
