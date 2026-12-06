---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: Linux map-guided TAR sparse writer

> [!info] Merged into `spec.md` at spec sync of this change.

## ADDED

### FR-087

On Linux, `tar_sparse = expand` writes only the data segments (sparse on file systems with holes); other hosts keep the dense streaming path.

## MODIFIED

### FR-083, note of #1371, FR-085

FR-083: holes are real holes on Linux (FR-087). Note of #1371: superseded on Linux by FR-087. FR-085: the CLI `--json` schema gained `error.tar_refusal` (005 FR-153).
