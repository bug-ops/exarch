---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: one link-target judgement for list and verify (#1473)

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-21.

## MODIFIED

### FR-043

Old: `list` refuses every symlink on a host that cannot create symlinks through `require_symlink_creation` (#1125).

New: `list` and `verify` share `check_link_target` (`inspection/landing.rs`); for a symlink entry, they check the symlink policy first, then the link target (a missing, unreadable, over-long or escaping target is refused), and only then, on a host that cannot create symlinks, refuse the link with `Platform` / `SymlinksUnsupported` (`require_symlink_creation`), the same order as extraction; on such a host `verify` reports the `Platform` category, sub-code `PLATFORM` (`SymlinksUnsupported`).

