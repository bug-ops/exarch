---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[020-reader-sink-and-in-memory-api/spec]] on 2026-12-23.

## MODIFIED

### FR-101

Old: plain TAR and zstd TAR (a codec that decodes faster than a disk round trip) SHALL keep nothing

New: plain TAR and zstd TAR (a codec that decodes faster than a disk round trip) SHALL keep no spool; every listed TAR keeps the file the list pass opened, and `extract` reads that handle and never opens the path again (#1474)

### FR-102

Old: a ZIP and a spooled compressed TAR are decoded from the handle the listing opened, so another file renamed over the path is not read, while a plain TAR, a zstd TAR and an unspooled TAR are reopened by path (#1405);

New: every format, spooled or not, is decoded from the handle the listing opened, so another file renamed over the path is not read (#1405, #1474);
