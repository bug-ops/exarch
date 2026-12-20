---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[017-zip-header-consistency/spec]]"
---

# Delta: Unicode Path extra field version

> [!info] Merged into [[017-zip-header-consistency/spec]] on 2026-12-20.

## ADDED

- FR-020: a Unicode Path extra field, in either header, whose version is not 1 is refused under `Enforce` as `HeaderMismatch` with `ZipHeaderField::UnicodePathVersion`. Matching types-table and edge-case entries.

## MODIFIED

(none)

## REMOVED

(none)
