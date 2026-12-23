---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[006-python-bindings/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[006-python-bindings/spec]] on 2026-12-23.

## MODIFIED

### FR-121

Old: (unchanged text; a clause is appended)

Added: `OccupiedPath(path, occupant=None, role="landing")` exposes `.role` (`landing` or `parent`), shows it in `repr` and keeps it through pickling (#1463)
