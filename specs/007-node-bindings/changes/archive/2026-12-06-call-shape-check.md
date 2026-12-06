---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[007-node-bindings/spec]]"
---

# Delta: Node call shape check and tail grouping (#1393)

> [!info] Merged into `spec.md` at spec sync of this change.

## ADDED

### FR-139

Synchronous `InvalidArg` for a non-plain `args`, unknown keys and extra positional arguments in the eight functions.

### FR-140

Node groups the tail into `args`, Python keeps it positional; intended, with the reason.
