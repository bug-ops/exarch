---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: self-link through a destination symlink

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-23.

## MODIFIED

### Hardlink target collisions (FR-032), second rule

Old: A hardlink that lands on its own target, or on the place that target resolves to through the archive's symlinks, repeats the content it finds and does not collide. So the snapshot shape `v1/a`, `v2/a -> v1/a`, `v3/b -> v1/a` extracts under strip 1. A symlink that already stands in the destination is not an entry: a self-link spelled through it still marks the place in `extract` (#1533).

New: A hardlink that lands on its own target, or on the place that target resolves to through the archive's symlinks, repeats the content it finds and does not collide. So the snapshot shape `v1/a`, `v2/a -> v1/a`, `v3/b -> v1/a` extracts under strip 1. In `extract` the same holds through a symlink that already stands in the destination (`s -> .`, and a hardlink `x -> s/x` after the strip), followed under the containment rules of the hardlink pass; a path that cannot be followed or leads elsewhere still counts. This concerns `--strip-components` only, since `--flatten` refuses every link, and an in-place extraction only, since a staged one starts empty. The destination is asked only about a contested landing (already claimed, or shared by several pending hardlinks). `list`, `verify` and the sink have no destination and mark such a place, so there they refuse what `extract` accepts, an exception to the common verdict of FR-032 (#1533). Where the volume folds names, a self-link spelled in another case than its landing still marks the place.

## Deviations

- `list`, `verify` and the sink still refuse the destination self-link as ambiguous: they have no destination.

### Known remainders

- On a case-insensitive volume, `[p/x, hardlink p/x -> p/X, hardlink p/h -> p/x]` under strip 1 is still ambiguous; it predates #1533 and involves no destination symlink.
