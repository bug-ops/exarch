---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-30
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: destination check and listing batch

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-30 (#1639-#1648).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-031

Old:

`ListOptions` also has `existing_files: Option<ExistingFiles>`

New:

`ListOptions` also has `existing_files: Option<ExistingFiles>` (also read by `ListedArchive::check_destination`, [[005-cli/spec]] FR-127)

### FR-056

Old:

includes judging a refused link target on the destination overlaid with the earlier entries (#1637)

New:

includes judging every link target on the destination overlaid with the earlier entries (#1637, #1645)

### FR-049

Added to the requirement:

a destination-bound judgement (`check_destination` and a failed listing for extraction into a destination) SHALL compare names as the destination volume does instead, so case is kept apart on a case-sensitive macOS volume; `verify` and destination-less listings keep the rule above (#1641)

## Deviations

- Accepted by the user: the `list` and `verify` performance target of #1642 is missed (#1660); the check of a symlink archive into an empty destination is 18% slower (#1655).
- Accepted narrowings: hardlinks are not admitted under `--strip-components`; #1639 stays partly open, paths through 7z links included (#1651); one case rule for Linux casefold, Windows case-sensitive directories and mounted volumes (#1656); only the CLI and Rust `check_destination` refuse a doomed hardlink early (#1654).
- As built: a replay is bounded by a lookup budget and then decides nothing; symlink names and targets count towards it up to `max_path_depth`, hardlink targets in full when hardlinks are allowed.
