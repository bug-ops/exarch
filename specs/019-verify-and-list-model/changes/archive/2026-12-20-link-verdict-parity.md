---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: unresolvable links and link-before-vet order (#1451 #1452 #1453)

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-20.

## ADDED

- edge: link whose target loops or cannot be resolved | `SecurityViolation` (`LINK_TARGET`) High (#1453)
- edge: hardlink to the destination root | `InvalidArchive` (`LINK_TARGET`) High (#1452)

## MODIFIED

### FR-041

Old: ... compression-ratio check, then link validation against the tree; link escapes SHALL be reported as `SymlinkEscape` / `HardlinkEscape`.

New: ... then link validation, and only then the vetting of the entry's parents (`Unvetted::vet_in`); an unresolvable target is `LinkTargetUnresolvable`, rated High, not Critical.

