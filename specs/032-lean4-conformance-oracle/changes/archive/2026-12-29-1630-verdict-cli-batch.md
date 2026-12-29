---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-29
status: done
related:
  - "[[032-lean4-conformance-oracle/spec]]"
---

# Delta: verdict and CLI batch

> [!info] Merged into [[032-lean4-conformance-oracle/spec]] on 2026-12-29.

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-007

Old:

the depth of a link target is not checked, a known gap (#1576, #1622).

New:

a symlink target of more than 32 components, `..` not counted, is `path_depth`; a hardlink target has no depth limit (#1576, #1622, #1630).

## Deviations

- None.
