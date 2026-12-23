---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[026-mark-of-the-web-propagation/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[026-mark-of-the-web-propagation/spec]] on 2026-12-23.

## MODIFIED

### FR-005

Old: it is the list-time `Arc<File>` kept in `Kept::TarSpool` / `Kept::Zip`,

New: it is the list-time `Arc<File>` kept for every format (`Kept::Tar`, `Kept::Zip`, `Kept::SevenZ`; #1474),
