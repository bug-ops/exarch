---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[001-exarch-system/spec]]"
---

# Delta: link collision batch

> [!info] Merged into [[001-exarch-system/spec]] on 2026-12-23.

## MODIFIED

### Data model: EntryValidator

Old: | Holds `QuotaTracker`, `HardlinkTracker`, `symlink_seen` flag |

New: | Holds `QuotaTracker`, `symlink_seen` flag |


> [!info] Merged into [[001-exarch-system/plan]] on 2026-12-23.

## MODIFIED

### Component diagram

Old: HARDLINK[security::HardlinkTracker]

New: HARDLINK[security::hardlink]

### Module tree

Old: # HardlinkTracker

New: # hardlink target checks
