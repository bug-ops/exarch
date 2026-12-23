---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[005-cli/spec]]"
---

# Delta: listed first refusal

> [!info] Merged into [[005-cli/spec]] on 2026-12-23.

## MODIFIED

### FR-098

Old: WHEN the pre-extraction list pass fails, THE CLI SHALL report the error with the category message and hint `extract` would give the same error (not a generic "failed to list archive" wrapper), and the unknown-format hint SHALL list every supported archive extension, including 7z (v0.8.0, #796, #808); WHEN the TAR or ZIP listing before an extraction (CLI and `ListedArchive`) fails in its scan or in its final checks, and the entries scanned so far hold one that extraction refuses at its own position in every existing-files mode, THE SYSTEM SHALL report that refusal instead of the listing's error, without a second archive pass or any write; cancellation is never replaced, and `list` is unchanged. It keeps the listing's error once an earlier entry lands on an occupant of the same archive (a directory over a directory excepted), when the listing stops inside the refused entry, and for 7z (#1528, #1532)

New: WHEN the pre-extraction list pass fails, THE CLI SHALL report the error with the category message and hint `extract` would give the same error (not a generic "failed to list archive" wrapper), and the unknown-format hint SHALL list every supported archive extension, including 7z (v0.8.0, #796, #808); WHEN the listing before an extraction (CLI and `ListedArchive`) fails, THE SYSTEM SHALL report, instead of the listing's error, the refusal extraction raises first as far as it can be told without decoding further or writing; cancellation is never replaced, and `list` is unchanged (#1528, #1532). TAR and ZIP: the entries scanned so far are judged at their own positions (name, selection, policy, link target, landing), then the entry the scan stopped inside by what extraction checks before quota and link target (name, selection, name limits, link policy). That entry is not judged when it is a TAR link without a readable linkname, has an unsupported or ambiguous type or an unreadable path, or when the ZIP listing stopped before it resolved its path and type. Over an occupant of the same archive: an identical overlap (directory over directory, file over file, symlink over a symlink with the same target) and every repeat under `RepeatedPaths::Refuse` are judged; under `Skip` a file or link over a directory is skipped and any other overlap is judged; under `Refuse` it is judged; under `Overwrite` (`--force`) a file or link over a symlink is the refusal to replace a symlink (`OccupiedBy::Archive`, except a file the extension filter drops), a symlink over a file ends the judging and every other overlap is judged; with no policy given, a non-identical overlap ends the judging. Where judging ends without a refusal the listing's error stands; quota and second-pass hardlink refusals are never reported this way. 7z: the archive admission refusals come first, then those of extraction's own pre-pass over an empty destination, in file order (name, selection, reparse point, compression ratio, link policy and host symlink support, link target known from the file table, name limits, quota, repeats under `RepeatedPaths::Refuse`); destination content, placement conflicts, `existing_files` and targets stored in entry data are not consulted. A link the listing itself refused for a target known from the file table is judged by name only, so the link policy does not replace that error. The CLI passes the policy it extracts with (`Refuse` for `--atomic` without `--force`) and gives that write mode's advice

## Deviations

- A 7z link the listing refused for a target known from the file table is judged by name only (accepted by the implementation critic). With symlinks disallowed, an empty or over-long 7z target is therefore "symlink target is empty" or "file name too long" in the CLI, while the library `extract` says "symlinks not allowed"; an over-long target that also breaks a quota keeps "file name too long".
- A 7z reparse point is reported as extraction reports it.

### Known remainders

- TAR and ZIP keep the listing's error where an entry really replaces an earlier one (a symlink over a file under `--force`).
- Refusals of the second hardlink pass are not reported by a failed listing.
- 7z verdicts ignore the destination and placement conflicts.
