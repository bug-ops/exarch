---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: left-out entry vetting and unread targets (#1450 #1455)

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-20.

## MODIFIED

### FR-011

Old: A directory the run cannot read while judging a left-out entry is not a blocker; with `allow_symlinks` such a directory still refuses the run (#1455).

New: a left-out entry is judged by lexical checks plus the vetting of the parents of its would-be landing; an unreadable directory below is tolerated with or without `allow_symlinks`; a left-out directory entry whose landing is an escaping destination symlink is skipped with `allow_symlinks` as without it; a default selection is vetted in full and unchanged.

### FR-054

Old: (unchanged text; a clause is appended)

Added: the target of a left-out link is never read (#1450).

## Deviations

- The planned "escaping leaf symlink at a left-out landing" row was dropped: it already passed on the base.

