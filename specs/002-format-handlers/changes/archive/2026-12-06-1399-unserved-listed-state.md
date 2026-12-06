---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: unserved listed state (#1399)

> [!info] Merged into `spec.md` at spec sync of this change.

## MODIFIED

### FR-060

**Old**: the TAR spool is replayed unconditionally by `ListedArchive::extract` and `Kept::serves` is a `debug_assert!`;

**New**: `ListedArchive::extract` replays the TAR spool only when the extraction's decoder limits cover those it was decoded under, and otherwise decodes the archive again, in every build profile (#1399);

### Data Model `ZipArchive`

**Old**: `rebind(config)` (crate-private) swaps the stored config and `debug_assert!`s `serves`;

**New**: `rebind(config)` (crate-private) returns the handle under the new config, or `None` when it does not `serve` it, and the caller opens the archive again;
