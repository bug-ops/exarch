---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-31 (#1650-#1662, #1664).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-032

Old:

> known limits: a hardlink to a file entry whose mode gives the owner no read access fails after entries are written (#1652), hardlink collisions under `--strip-components` are not predicted by the check (#1659), and `verify` reports such a hardlink as ambiguous when a target differs only by case (#1661) | must |

New:

> known limits: a hardlink to a file without owner read is extracted only while the run holds its target ([[001-security-pipeline/spec]] FR-065, #1652), and `verify` can pass a hardlink that a case-sensitive destination refuses ("Hardlink target collisions" below, #1669) | must |

### Hardlink target collisions

Old:

> without a destination (`list`, `verify`, the sink), where they are folded and a file or directory entry landed there that no symlink could stand in place of (#1535).

New:

> without a destination (`list`, `verify`, the sink), where they are folded and no symlink entry claims that landing under any spelling, an absent target still being refused (#1535, #1661).

### Hardlink target collisions

Old:

> on macOS and Windows they may refuse what a case-sensitive volume accepts, and on Linux they cannot see a case collision.

New:

> on macOS and Windows they may refuse what a case-sensitive volume accepts, and can also pass a hardlink whose target differs only by case that extraction to such a volume refuses (#1669), and on Linux they cannot see a case collision.

### FR-032, case rule of the destination volume (#1675)

Old:

> on a volume without file identity such a variant is refused (#1501, #1511);

New:

> on a volume without file identity such a variant is refused (#1501, #1511); on a case-sensitive macOS destination volume extraction, in place or staged, judges a target the run did not write as spelled by the volume's case rule, as `check_destination` does, so a name in another case neither makes the target a directory nor counts as left out, while symlink following and self-link detection keep the host rule; a case-folding volume mounted below such a destination is judged by the destination root's rule in extraction (#1675);

### FR-052

Old:

> placement conflicts, over-long landings), so a passing `verify` with a selection never precedes a failing `extract` with it | must |

New:

> placement conflicts, over-long landings, landings too deep through a symlink, [[001-security-pipeline/spec]] FR-010), so a passing `verify` with a selection never precedes a failing `extract` with it, apart from the destination-dependent cases of "Hardlink target collisions" above (names are compared by the host rule, #1669) and links only the destination holds | must |

## Deviations

- #1660 stays slightly over its performance target in one case (#1672); the `verify` case limit is accepted (#1669).
- Approved behaviour change: extraction on a case-sensitive macOS volume follows the volume's case rule for an unwritten hardlink target. Accepted narrowing: below a case-folding volume mounted under such a destination, extraction keeps the destination root's rule and can refuse differently from the check (#1675).
