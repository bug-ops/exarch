---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-29
status: done
related:
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Delta: verdict and CLI batch

> [!info] Merged into [[020-reader-sink-and-in-memory-api/spec]] on 2026-12-29.

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-100

Old:

the Python and Node bindings do not expose it (#1532)

New:

the Python and Node bindings do not expose it (#1532); a `ListRequest::for_extraction_into` listing that fails judges a refused link target on the destination overlaid with the earlier entries ([[005-cli/spec]] FR-098, #1637)

## Deviations

- None.
