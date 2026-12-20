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

# Delta: parity and hardening batch

> [!info] Merged into [[003-config-api/spec]] on 2026-12-20.

## MODIFIED

### edge: `Overwrite` occupant

Old: Replaced where the kinds allow; a kind conflict (file over directory, symlink over file or link, hardlink over anything) is refused under every variant

New: Replaced where the kinds allow, including a symlink over a file (pre-existing or an earlier entry). Refused: a file over a directory or symlink, a symlink over a directory or over a symlink with another target, a hardlink over anything. A symlink repeating the existing link's target succeeds ([[019-verify-and-list-model/spec]] FR-044, #1441)

### FR-056

Old: (unchanged text; a clause is appended)

Added: `SeekableFormat` (which also implements `Display`), `TarPathKey` and `TarExtensionKind` implement `ClosedEnum` too, with unchanged wire strings (#1430)
