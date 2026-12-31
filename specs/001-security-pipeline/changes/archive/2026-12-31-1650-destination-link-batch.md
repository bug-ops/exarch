---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-31 (#1650-#1662, #1664).

## ADDED

### FR-064, FR-065

| FR-064 | THE SYSTEM SHALL limit how far one path (the whole target of a link, or the whole parent path of an entry) is resolved through symbolic links, independently of the hop limit; the limit depends on the links followed and the length of their targets, not on the host or on other entries, so `verify`, `list`, sinks, the destination check and extraction give one verdict for links the archive makes; a path past it is refused like a loop (a link target as `LinkTargetUnresolvable`, a directory component as a symlink parent), with no new public variant; links already in the destination are counted by extraction and the destination check only | must |
| FR-065 | WHEN hardlinks are allowed on Unix and the run writes a file whose sanitized mode denies its owner read, THE SYSTEM SHALL keep the file open so that a later hardlink can copy it, without relaxing its mode, for at most the first 64 such files of a run, whether or not a hardlink names them; a held file is used only while the name still has its identity; a hardlink to a later such file fails with `Permission denied` after entries were written (documented limit) | must |

### edge case rows

| Entry lands deeper than `max_path_depth` through a symlink | `SecurityViolation`/`PATH_DEPTH` (`LandingDepth`), relaxable by `MaxPathDepth` (FR-010) |
| Link target with more than `max_path_depth` names or `..` | `SecurityViolation`/`PATH_DEPTH` (`LinkTargetDepth`); an escape by leading `..` alone stays an escape (FR-006) |
| Path resolved too far through symbolic links | `LINK_TARGET` for a link target, symlink parent refusal for a directory component (FR-064) |
| Hardlink to a file without owner read | Extracted while its target is held (FR-065) |

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-006

Old:

> a target that climbs above the root is still an escape, any other one is unresolvable (#1459) | must |

New:

> a target that climbs above the root is still an escape, any other one is unresolvable (#1459); the depth limit on link targets (FR-010) does not hide an escape by leading `..` alone, which stays `SymlinkEscape` (a hardlink `HardlinkEscape`), while a target with a name before a long `..` run can be reported as the depth refusal instead; resolution is further bounded by FR-064 | must |

### FR-010

Old:

> | FR-010 | WHEN the path depth of an entry exceeds `max_path_depth`, THE SYSTEM SHALL reject the entry with `ArchiveError::SecurityViolation` whose `relaxable_by` is `PolicySetting::MaxPathDepth` | must |

New:

> | FR-010 | WHEN the path depth of an entry exceeds `max_path_depth`, THE SYSTEM SHALL reject the entry with `ArchiveError::SecurityViolation` whose `relaxable_by` is `PolicySetting::MaxPathDepth`; the same limit and sub-code `PATH_DEPTH` SHALL apply (a) to where an entry lands when its parents run through a symlink of the archive or of the destination (`Violation::LandingDepth { depth, max }`, `entry lands N levels deep through a symlink, maximum M`), refused before anything is created below the link, and (b) to a symlink or hardlink target as written, which may hold at most `max_path_depth` names and at most `max_path_depth` `..`, counted separately (`Violation::LinkTargetDepth { kind: LinkKind, depth, max }`, formerly `SymlinkTargetDepth`; `depth` is the larger count); where a symlink points is not limited, so a dangling link and a link into an existing deeper directory extract; `verify`, the sinks, extraction and the destination check SHALL agree, except that `verify` cannot see links of a destination; `list` does not judge target depth; the length of a landing is judged before its depth; known limit: CLI `verify` and `list` have no `--max-path-depth` (#1670) | must |

### FR-036

Old:

> a placed path is not re-checked against `max_path_depth` (#903, #945)

New:

> a landing reached through a symlink is also held to `max_path_depth` by that same rule (FR-010) (#903, #945)

## Deviations

- The depth refusals are breaking and were approved by the user.
