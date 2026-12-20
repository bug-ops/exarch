---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: PAX key and GNU sparse map refusals

> [!info] Merged into [[002-format-handlers/spec]] on 2026-12-20.

## ADDED

- FR-082: `SparseMapDefect::TooManySegments`, refusing a map with more than 16384 used slots, refusal kind `UNSUPPORTED`. Matching edge-case row.

## MODIFIED

### FR-075

Old: (a) a key holding a newline is refused.

New: (a) a key that holds a newline or a NUL byte, or that starts with a space or tab, is refused (`TarAmbiguity::MalformedRecord`).

### FR-051

Old: an expanded sparse entry whose map is not canonical is `TarAmbiguity::SparseMap`.

New: an expanded sparse entry whose map is not canonical, or uses more than 16384 slots, is `TarAmbiguity::SparseMap`.

## REMOVED

(none)
