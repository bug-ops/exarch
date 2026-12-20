---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-20.

## MODIFIED

### FR-010

Old: THE SYSTEM SHALL process each entry in this fixed order: validate the original archive path as today (`SafePath`: traversal, absolute, banned components, depth, length, reserved names, placement through existing links), then selection, then stripping, then validation of the rewritten path, then the extension allowlist, then quota

New: THE SYSTEM SHALL process each entry in this fixed order: validate the original archive path (`SafePath`), then selection, then stripping, then validation of the rewritten path, then the extension allowlist, then quota. Without a rewrite the original path gets the full validation (traversal, absolute, banned components, depth, length, reserved names, placement through existing links); under `--strip-components` or `--flatten` it gets the name checks only (traversal, absolute, banned components, depth and component rules), with no lookup in the destination or the archive tree, and the rewritten path gets the full validation (#1439)

### FR-011

Old: WHEN an entry is not selected but its original path is unsafe (`../x.bin`, or below an existing file or dangling symlink), THE SYSTEM SHALL refuse it, not skip it, as the allowlist does today ([[002-format-handlers/spec]] FR-054)

New: WHEN an entry is left out by selection or by the extension allowlist, THE SYSTEM SHALL refuse it, not skip it, if its name is unsafe (`../x.bin`) or if its would-be landing (the path the rewrite alone would give it, without the patterns) lies below a file or dangling symlink ([[002-format-handlers/spec]] FR-054). "Below" is judged against the destination as it stands: the pre-existing content plus every landing written so far. An entry the rewrite strips away has no landing and is not judged, and a written entry is judged by validating its landing; the parent directories a rewrite removes are never judged, so `tool/tool` and `tool/LICENSE` extract with strip 1 or flatten, also over an installed `tool`. A directory the run cannot read while judging a left-out entry is not a blocker. With `allow_symlinks` such an unreadable directory still refuses the run, because path validation itself reports the permission error (#1455). A hardlink entry is materialized only after every other entry, so a hardlink entry standing at a parent of the would-be landing is not yet an existing file: the skipped entry is accepted, whereas a file entry there refuses it (#1439)

### FR-015

Old: WHEN the original path validates but the rewritten path does not (a re-check failure), THE SYSTEM SHALL refuse it with the typed error validation would raise for that name on its own

New: WHEN the original name passes (FR-010) but the rewritten path does not (a re-check failure), THE SYSTEM SHALL refuse it with the typed error validation would raise for that name on its own

### FR-054

Old: `verify` SHALL keep validating the original path of every entry, selected or not, as `extract` does (FR-011); unselected entries SHALL NOT produce link, placement or collision findings of their own

New: `verify` SHALL judge every entry, selected or not, as `extract` does: the original path as in FR-010 and, for a left-out entry, the would-be landing as in FR-011; unselected entries SHALL NOT produce link, placement or collision findings of their own

### NFR-002

Old: An archive that extracts without a selection and is refused under selection SHALL be refused with the typed error of its cause, never with a generic I/O error; the new feature SHALL NOT be able to turn a refused entry into an accepted one (a refused original path stays refused under any selection)

New: An archive that extracts without a selection and is refused under selection SHALL be refused with the typed error of its cause, never with a generic I/O error; the new feature SHALL NOT be able to turn a refused entry into an accepted one (a refused original path stays refused under any selection). Under `--strip-components` or `--flatten` this holds for the name checks and for the landing, not for the parent directories the rewrite removes: an archive with `a/d` (file) then `a/d/b` is refused without a rewrite and accepted under flatten (`d`, `b`), with every landing inside the destination (#1439)

### edge: left-out entry

Old: Unselected entry with a path under an existing file or dangling symlink | Refused, not skipped (FR-011)

New: Unselected entry whose would-be landing is under an existing file or dangling symlink | Refused, not skipped (FR-011); parents removed by strip or flatten are not judged
