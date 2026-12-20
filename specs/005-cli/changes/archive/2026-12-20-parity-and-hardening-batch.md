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

# Delta: parity and hardening batch

> [!info] Merged into [[005-cli/spec]] on 2026-12-20.

## MODIFIED

### FR-153

Old: A `verify --json` issue refusal (`JsonRefusal`, FR-120) carries the same field next to `sub_code`. The value comes from `FfiKind::tar_refusal()` ([[002-format-handlers/spec]] FR-085) through the sealed `StableId` impl of `TarRefusalKind`

New: `verify` reports a TAR ambiguity as this top-level error, not as a report issue, so no `verify --json` issue carries the field. The value comes from `FfiKind::tar_refusal()` ([[002-format-handlers/spec]] FR-085) and is serialized as `JsonId<TarRefusalKind>` (`ClosedEnum::as_str`, #1430)
