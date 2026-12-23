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

# Delta: link collision batch

> [!info] Merged into [[005-cli/spec]] on 2026-12-23.

## MODIFIED

### FR-098

Old: and the unknown-format hint SHALL list every supported archive extension, including 7z (v0.8.0, #796, #808) | must |

New: and the unknown-format hint SHALL list every supported archive extension, including 7z (v0.8.0, #796, #808); WHEN the TAR or ZIP listing before an extraction (CLI and `ListedArchive`) fails in its scan or in its final checks, and the entries scanned so far hold one that extraction refuses at its own position in every existing-files mode, THE SYSTEM SHALL report that refusal instead of the listing's error, without a second archive pass or any write; cancellation is never replaced, and `list` is unchanged. It keeps the listing's error once an earlier entry lands on an occupant of the same archive (a directory over a directory excepted), when the listing stops inside the refused entry, and for 7z (#1528, #1532) | must |
