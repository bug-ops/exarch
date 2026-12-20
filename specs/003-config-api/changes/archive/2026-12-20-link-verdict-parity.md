---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[003-config-api/spec]]"
---

# Delta: ConflictRole on OccupiedPath (#1456)

> [!info] Merged into [[003-config-api/spec]] on 2026-12-20.

## MODIFIED

### FR-059

Old: each `OccupiedPath { path, occupant }` ...

New: each `OccupiedPath { path, occupant, role }`, `role: ConflictRole { Landing, Parent }` (public, `#[non_exhaustive]`); `Parent` is set where a file is refused in place of a directory (`ParentBlocker::error`, `dir_walker::file_parent`); equality includes `role`; FFI and JSON shapes unchanged.

