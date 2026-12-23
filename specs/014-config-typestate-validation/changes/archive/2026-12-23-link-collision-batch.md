---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[014-config-typestate-validation/spec]]"
---

# Delta: link collision batch

> [!info] Merged into [[014-config-typestate-validation/spec]] on 2026-12-23.

## MODIFIED

### FR-004

Old: `HardlinkTracker::validate_hardlink`

New: `validate_hardlink` (crate-private checks; exported only with the `testing` feature)
