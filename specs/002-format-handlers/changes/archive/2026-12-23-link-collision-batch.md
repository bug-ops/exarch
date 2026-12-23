---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: link collision batch

> [!info] Merged into [[002-format-handlers/spec]] on 2026-12-23.

## ADDED

### FR-088

| FR-088 | WHEN magic bytes are inspected (path, stream and seekable detection) and the header opens with a zstd skippable frame (magic `0x184D2A50` to `0x184D2A5F`, as `pzstd` writes it), THE SYSTEM SHALL step over the skippable frames within the 512 header bytes and report `TarZst` only when a zstd frame follows (LZ4 uses the same frame numbers), otherwise no type: such a header is never reported as plain TAR by magic bytes, and the extension rules of the other cases are unchanged (#1522) | must |

### FR-089

| FR-089 | WHEN a TAR sparse entry is read under `Expand`, THE SYSTEM SHALL take its archived bytes from the input under the `tar` reader, walking the `SparseMap` (holes are zeros that no archive byte backs), so the cost is linear in the bytes read and the number of map slots; the bytes so taken are repaid to `tar` as filler that only its skip to the next header consumes, and the expanded content, length and quota charge are unchanged (#1482) | must |

## MODIFIED

### FR-087 (holes)

Old: (a hole is read from the archive into the scratch buffer and discarded, never written)

New: (a hole takes no archive byte and is never written, FR-089)

### FR-087 (cross-check)

Old: cross-checks the bytes it consumed against the map (a mismatch is `TarEntriesUnreadable`), and the real size

New: and the real size

## Deviations

- The read-meter cross-check of FR-087 is gone: the state it detected no longer type-checks (approved by architect plan).
