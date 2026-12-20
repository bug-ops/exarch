---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[020-reader-sink-and-in-memory-api/spec]] on 2026-12-20.

## MODIFIED

### FR-102

Old: it SHALL be dropped and the archive decoded again from its path, in every build profile (#1399)

New: it SHALL be dropped and the archive decoded again, in every build profile (#1399): a ZIP and a spooled compressed TAR are decoded from the handle the listing opened, so another file renamed over the path is not read, while a plain TAR, a zstd TAR and an unspooled TAR are reopened by path (#1405)
