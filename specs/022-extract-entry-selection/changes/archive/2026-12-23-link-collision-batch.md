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

# Delta: link collision batch

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-23.

## ADDED

### Hardlink target collisions (FR-032)

Collisions are tracked only when hardlinks are allowed and the selection rewrites paths (`strip`; under `flatten` every link is refused earlier). Without a rewrite a repeated name is a duplicate, handled by the existing-files policy. A hardlink is refused as ambiguous when two entries collided on its target, or on a symlink its target resolves through (#1517).

| Arriving entry | Meets a file | Meets a symlink |
|---|---|---|
| File | Collision | Collision |
| Hardlink | Collision | Collision |
| Symlink | Collision | Collision, unless both have the same target text |

- A directory entry never collides. "A file" includes one made by an earlier hardlink entry.
- A hardlink that lands on its own target, or on the place that target resolves to through the archive's symlinks, repeats the content it finds and does not collide. So the snapshot shape `v1/a`, `v2/a -> v1/a`, `v3/b -> v1/a` extracts under strip 1. A symlink that already stands in the destination is not an entry: a self-link spelled through it still marks the place in `extract` (#1533).
- Extraction decides whether two names are one place by file identity, so a case-insensitive mount is covered wherever the volume gives stable file ids, and names that differ only in case extract on a case-sensitive volume. It also refuses on the exact spelling alone, before the target is opened.
- `list`, `verify` and the sink have no destination and fold names by their `PathModel`: on macOS and Windows they may refuse what a case-sensitive volume accepts, and on Linux they cannot see a case collision.
- A new file the run creates is never marked by an earlier entry of the same identity (the volume may reuse a freed one), a replacement inherits the mark, and replacing or skipping a file the run did not make is not a collision.
- A collision that only the second pass can see (by identity, after an earlier hardlink already copied from that place) refuses the earlier link. In place that link stays written, as after any second-pass failure; `Atomic` staging discards it.
- A failed identity lookup while marking stops the run with `ArchiveError::Io`; an opened target without a file id while marks by id exist is refused as ambiguous. On a volume without file ids, or past the run-record budget, only exact spellings are certain to be found. Marks do not count against that budget; `max_file_count` bounds them.

### Edge cases

| Strip 1, `p/A`, `q/A`, hardlink `h -> p/A` (also file and symlink, or two hardlinks, on one place) | Refused `HardlinkTargetAmbiguous` (FR-032, #1517) |
| Strip 1, `[dir p/x, file q/x skipped, hardlink -> x]` or the directory implied | `HardlinkTargetDirectory`; `[dir, file, file]` stays `HardlinkTargetAmbiguous` (#1527) |

## MODIFIED

### FR-021

Old: so `a/X` and `b/x` collide whenever the destination would treat them as one name | must |

New: so `a/X` and `b/x` collide whenever the destination would treat them as one name; for the ambiguity of a hardlink target (FR-032) extraction on the host decides "one place" by file identity, while `list`, `verify` and the sink decide it by their `PathModel` (#1517) | must |

### FR-032 (ambiguity)

Old: a hardlink whose target several entries collided on under a strip SHALL be refused with `Violation::HardlinkTargetAmbiguous` (sub-code `LinkTarget`)

New: a hardlink whose target, or a symlink on the way to it, is a place where two entries collided under a rewriting selection SHALL be refused with `Violation::HardlinkTargetAmbiguous` (sub-code `LinkTarget`), by the rules of "Hardlink target collisions" below (#1517)

### FR-032 (directory)

Old: while `HardlinkTargetAbsent` stays for a node no entry writes (#1500)

New: while `HardlinkTargetAbsent` stays for a node no entry writes (#1500); an admitted entry that names or implies the target as a directory wins over a skipped file carrier, since only file entries are carriers, while two file entries on the target stay ambiguous (#1527); a target that resolves through a symlink to the destination itself (`f -> .`) is `HardlinkTargetDirectory`, not `PathTraversal`

### FR-043

Old: the second pass then refuses in archive order: not extracted, ambiguous, absent, directory or not regular, parent vetting, copy (#1489)

New: the second pass then refuses in archive order: not extracted, ambiguous by exact spelling, absent, directory, ambiguous by identity or through a symlink (such a target exists, so the two verdicts before it cannot apply), not regular, parent vetting, copy (#1489, #1517)

## Deviations

- Collision marks are switched by a crate-private `Collisions {Tracked, Ignored}` on the run record and the virtual tree instead of `SinkOptions` (approved by architect).
- A symlink that meets a file is a collision, which revises #1120/#1123 for hardlinks only (user decision); breaking under `--strip-components`.
- A self-link is judged with the entries' symlinks followed, so the chain `x/f`, `z/B -> f`, `y/f -> z/B`, `w/h -> y/f` is accepted under strip 1, contrary to the earlier architect note.
