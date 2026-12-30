---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-30
status: done
related:
  - "[[003-config-api/spec]]"
---

# Delta: destination check and listing batch

> [!info] Merged into [[003-config-api/spec]] on 2026-12-30 (#1639-#1648).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-060

Added to the requirement:

`Replaceable` SHALL answer for the run `ListOptions::existing_files` declares (`None` and `Overwrite` or `Refuse` as an overwrite run, a declared `Skip` as a skip run where the outcome depends on an earlier entry), without a new `DestinationCheck` variant or public item, and the check SHALL replay the write phase without writing where an earlier entry may change the outcome, as [[005-cli/spec]] FR-127 and FR-130 define, including the refusal of a hardlink whose target the run does not write and names compared as the destination volume does; `Ok` means an in-place run under the declared policy is not refused for a landing, parent, occupant or link target after it has written something, apart from the known limits of FR-127, permissions, space, names the volume rejects, damaged content and a destination that does not exist; `Err` means nothing was written; a declared policy other than the one extracted with is undefined; measured status (accepted, not met): the check of a symlink archive into an empty destination is 18% slower than before the replay (#1655)

## Deviations

- Accepted by the user: the `list` and `verify` performance target of #1642 is missed (#1660); the check of a symlink archive into an empty destination is 18% slower (#1655).
- Accepted narrowings: hardlinks are not admitted under `--strip-components`; #1639 stays partly open, paths through 7z links included (#1651); one case rule for Linux casefold, Windows case-sensitive directories and mounted volumes (#1656); only the CLI and Rust `check_destination` refuse a doomed hardlink early (#1654).
- As built: a replay is bounded by a lookup budget and then decides nothing; symlink names and targets count towards it up to `max_path_depth`, hardlink targets in full when hardlinks are allowed.
