---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-23.

## ADDED

- edge rows: Link target whose `..` leaves a missing name or a file, off the link's parent chain | `SecurityViolation`/`LINK_TARGET`, "symlink target cannot be resolved" or "hardlink target cannot be resolved", HIGH; an escape if the rest climbs above the root (FR-006, FR-046, #1459)

## MODIFIED

### FR-006

Old: and SHALL reject a target whose `..` leaves a directory that does not exist yet and is not part of the link's own parent chain;

New: and SHALL refuse, as unresolvable (FR-046, #1459), a target whose `..` leaves a missing name or a file that is not part of the link's own parent chain;

### FR-006

Old: (unchanged text; a clause is appended)

Added: once a `..` has left such a name, `SafeSymlink`, the handle-based resolver and `VirtualTree` look nothing up any more and follow only the depth: a target that climbs above the root is still an escape, any other one is unresolvable (#1459)

### FR-046

Old: the path-based resolver still reports a `..` that leaves a non-directory or pops past the root as an escape (#1453)

New: a target whose `..` leaves a missing name or a file off the link's own parent chain is `LinkTargetUnresolvable` too (symlinks `f, l->f/..`, `l->m/..`, `l->d/../f` with `d` later; hardlinks `h->f/..`, `h->f/../f`, `h->m/../f`), unless the rest of the target climbs above the root (`../x`, `m/../../x`, `f/../../x`), which stays `SymlinkEscape` or `HardlinkEscape`; for a hardlink, `h->f/x` and `h->nope` stay "hardlink target does not exist" (#1453, #1459)

### FR-046

Old: once a symlink target holds a component past the name limit it judges

New: once a symlink target holds a component past the name limit that can be looked up (every component before it is `.`, `..` or, host-folded, a component of some entry path, #1461) it judges

### FR-046

Old: (unchanged text; a clause is appended)

Added: the length of a link target past the host limit is judged directly after the link policy and before every other target check (depth, NUL, empty, escape), for symlinks and hardlinks, so it is `Io` `InvalidFilename` "file name too long" in every command also when the target is too deep; under a selection `extract` judges a hardlink target after mapping it (file `<300 bytes>/f` and hardlink `<300 bytes>/h` to it extract with strip 1), so it can differ from `list` and `verify`, which refuse that archive (#1510)

### FR-046

Old: (unchanged text; a clause is appended)

Added: the `verify` issue of a refused link entry with an over-long name carries the entry index and path length (`entry 0 has a path of 300 bytes`), never the name, with category, severity and codes unchanged (#1513)
