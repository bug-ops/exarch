---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: link collision batch

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-23.

## ADDED

### Over-long hardlink targets (FR-004)

| FR-008 | WHEN a TAR hardlink's recorded target is over the host's name limits, THE SYSTEM SHALL judge its length as the selection maps it, as extraction does: a target mapped within the limits, left out (`NotExtracted`) or refused as `PathTraversal` by the mapping stays `Recorded` and gets the verdict of the mapped target, while an unchanged, landing-matched or still over-long one is refused as too long; a hardlink the selection itself leaves out keeps `Oversized`. All recorded over-long targets of one listing share one budget of `max_tar_metadata_bytes`; past it they are `Oversized`, so a mapped-short target is then still refused (#1518) | must |

## MODIFIED

### FR-004

Old: variants `Recorded(PathBuf)` (within the host's name limits)

New: variants `Recorded(PathBuf)` (within the host's name limits, except for the TAR hardlink targets below)

### FR-041

Old: then link validation (`SafeSymlink::validate_in` / `HardlinkTracker::validate_hardlink_in`)

New: then link validation (`SafeSymlink::validate_in` / the crate-private hardlink check `check_target_in`)

### FR-065 (first step)

Old: (1) at the link's own position, `HardlinkTracker::validate_hardlink_in` against the entries before it

New: (1) at the link's own position, `check_target_in` against the entries before it

### FR-065 (second step)

Old: (2) after every entry has landed, `require_target_present` and `LandingClaims::require_unambiguous`,

New: (2) after every entry has landed, one settle step shared by `verify`, `list` and the sink (`settle_on_tree`: selection keeps the target, unambiguous by spelling, resolves inside the root, present and not a directory, no collided place on the way, [[022-extract-entry-selection/spec]] FR-032; #1523, #1524),

### FR-065 (tracker)

Old: `HardlinkTracker::check_hardlink_target` is used only by `verify`); the selection

New: the selection

### Revision note #1120

Old: `list` reports a validated symlink that lands on an earlier archive file as `skip` with kind `duplicate`, as default extraction does, instead of `refuse` (FR-043, FR-065); `verify` is unchanged.

New: `list` reports a validated symlink that lands on an earlier archive file as `skip` with kind `duplicate`, as default extraction does, instead of `refuse` (FR-043, FR-065); `verify` is unchanged.

> [!note] Revision 2026-12-23: symlink over a file under a rewriting selection (#1517)
> Under strip with hardlinks allowed, a file and a symlink on one place are a collision, so a later hardlink to that place is refused as ambiguous ([[022-extract-entry-selection/spec]] FR-032). The disposition of the symlink itself is unchanged (`skip` / `duplicate`), and without a rewrite nothing changes.

## Deviations

- The over-long hardlink target table applies to hardlinks the selection extracts; a left-out one stays `Oversized` (approved by architect).
