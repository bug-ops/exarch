---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: left-out link target never read in list (#1478, #1476)

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-21.

## MODIFIED

### FR-046

Old: a link entry the selection leaves out is never read, so its oversized stored target is no error.

New: the target of a left-out link entry is not judged: an over-long target, or an empty target given by a PAX linkpath record (in ZIP and 7z any empty target), is skipped as `not_selected` in `list` for TAR symlinks and hardlinks and ZIP/7z symlinks; a TAR link with no linkname field is refused as a missing target, as in `extract`.
