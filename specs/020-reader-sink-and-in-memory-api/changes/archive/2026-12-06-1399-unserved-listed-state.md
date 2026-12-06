---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Delta: unserved listed state (#1399)

> [!info] Merged into `spec.md` at spec sync of this change.

## MODIFIED

### FR-102

**Old**: since #901 the extraction runs under the config the `ListedArchive` stores, a mismatch is unrepresentable and `Kept::serves` is a `debug_assert!`;

**New**: since #901 the extraction runs under the config the `ListedArchive` stores, which the kept state always serves; WHEN a kept TAR spool or ZIP handle nevertheless does not serve that config, it SHALL be dropped and the archive decoded again from its path, in every build profile (#1399);

### FR-103

**Old**: reuse of the kept ZIP handle had no condition.

**New**: a kept ZIP handle is reused only while it serves the extraction config (FR-102).

### FR-110

**Old**: the semantics and the order of the fields are the same in Node and Python.

**New**: the same, except that in the async Node `args` objects `password` precedes `signal` (#1400).
