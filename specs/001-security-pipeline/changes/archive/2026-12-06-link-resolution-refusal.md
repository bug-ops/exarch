---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: Typed link-resolution refusal (#1389)

> [!info] Merged into `spec.md` at spec sync of this change.

## MODIFIED

### FR-046

Old: probe failures other than absence refuse the link (hardlink keeps its escape wrapper). New: resolution returns a typed `Refusal`; `Refusal::into_link_error` maps resource failures to `Io` for both link kinds (a hardlink I/O failure is no longer `HARDLINK_ESCAPE`).
