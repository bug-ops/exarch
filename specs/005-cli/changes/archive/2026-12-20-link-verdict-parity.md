---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[005-cli/spec]]"
---

# Delta: --force hint by conflict role (#1456)

> [!info] Merged into [[005-cli/spec]] on 2026-12-20.

## MODIFIED

### FR-138

Old: `UseForce` or `ForceCannotReplace` advice chosen only from the second `Replaceable` check.

New: when any conflict has `ConflictRole::Parent`, `UseForce` becomes `ForceCannotReplace` naming only the parent conflicts, and a whole-set `ForceCannotReplace` (under `--force`) names every refused conflict; in the pre-check and the write phase; other advice unchanged.

