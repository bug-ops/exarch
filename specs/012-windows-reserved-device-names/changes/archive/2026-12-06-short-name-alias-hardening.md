---
tags:
  - sdd
  - delta
  - security
  - windows
created: 2026-12-06
status: merged
related:
  - "[[012-windows-reserved-device-names/spec]]"
---

# Delta: 8.3 spelling set, link targets, walker and 7z pre-pass (#1365, #1366, #1367)

> [!info] Merged into `spec.md` at spec sync of this change (#1365 to #1367).

## MODIFIED

### FR-007

- Old: spellings the run created were remembered by exact path spelling, bounded by total bytes; a link-target refusal surfaced as an unresolvable link; the 7z pre-pass did not vet.
- New: the set is keyed by (parent identity, exact name) with a 16 MiB budget; on a volume without file ids (FAT32) the key is the parent path, so cost grows with depth (recorded limit). `ShortNameAlias` reaches users for link targets as `SecurityViolation` / `PATH_NAME`, not an escape. `DirWalker::follow` and the 7z `HostPrePass` (files and directory entries) vet alternate spellings, Windows only.

## Deviations

- "Refused before any write" covers only entries that existed before extraction; a name created by an earlier entry of the same archive is caught at write time.
