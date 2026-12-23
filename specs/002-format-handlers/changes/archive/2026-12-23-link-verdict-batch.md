---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[002-format-handlers/spec]] on 2026-12-23.

## ADDED

- edge rows: 7z whose next header ends past the file (truncated, or the first volume of a split archive) | `InvalidArchive(SevenZHeaderBeyondEnd { end, len })`, sub-code `SEVENZ_READER`, "the header ends at byte {end}, past the end of the file"; for a name like `name.7z.001` the CLI hint says to join the volumes (on Windows with `copy /b`); a start-header checksum failure or an unsupported version keeps its earlier error (#1472)
