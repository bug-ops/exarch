---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-30
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: destination check and listing batch

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-30 (#1639-#1648).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-021

Added to the requirement:

a destination-bound listing and `check_destination` fold names as the destination volume does, one without a destination is unchanged (#1641); CI SHALL run the core and CLI tests on a case-sensitive APFS volume as well as on the default one (#1647)

### FR-032

Added to the requirement:

`ListedArchive::check_destination` SHALL refuse a hardlink whose target the run does not write before anything is written ([[005-cli/spec]] FR-130, which lists the callers this covers, #1654); known limits: a hardlink to a file entry whose mode gives the owner no read access fails after entries are written (#1652), hardlink collisions under `--strip-components` are not predicted by the check (#1659), and `verify` reports such a hardlink as ambiguous when a target differs only by case (#1661)

### As-built Notes

Added to the requirement:

Collision tracking cost, measured against 3249c959 (accepted miss, #1660): `list` and `verify` of hardlink and duplicate archives under `--strip-components` stay about 23 to 35% slower (target +15%); extraction of the same archives meets its +10% target (#1642).

## Deviations

- Accepted by the user: the `list` and `verify` performance target of #1642 is missed (#1660); the check of a symlink archive into an empty destination is 18% slower (#1655).
- Accepted narrowings: hardlinks are not admitted under `--strip-components`; #1639 stays partly open, paths through 7z links included (#1651); one case rule for Linux casefold, Windows case-sensitive directories and mounted volumes (#1656); only the CLI and Rust `check_destination` refuse a doomed hardlink early (#1654).
- As built: a replay is bounded by a lookup budget and then decides nothing; symlink names and targets count towards it up to `max_path_depth`, hardlink targets in full when hardlinks are allowed.
