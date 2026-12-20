---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[002-format-handlers/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[002-format-handlers/spec]] on 2026-12-20.

## ADDED

- edge: extended timestamp: ZIP `0x5455` extended timestamp field of 13 bytes that flags fewer than three times | Accepted by `list`, `verify` and `extract` (`zip` 9.10, #1432)

## MODIFIED

### FR-020

Old: (unchanged text; a clause is appended)

Added: a bare `.gz`, `.bz2`, `.xz` or `.zst` without a `.tar` stem is not a TAR extension, so extension detection and archive creation give `UnknownFormat` (the short forms `.tgz`, `.tbz`, `.tbz2`, `.txz`, `.tzst` need no stem), while reading such a file still works through the magic-byte fallback (#1428)

### detection table: bare codec

Old: `.gz` (no `.tar` stem), anything else

New: `.gz`, `.bz2`, `.xz`, `.zst` (no `.tar` stem), anything else

### edge: bare codec

Old: bare `.gz` without `.tar` stem

New: a bare `.gz`, `.bz2`, `.xz` or `.zst` without `.tar` stem, with no matching magic bytes (and every such name as a creation output)

### FR-051

Old: (unchanged text; a clause is appended)

Added: a global `g` header that directly follows an extension header chain and that the reader itself refuses to read is still reported as this ambiguity (`LocalBeforeGlobal` for a PAX chain, `LongRecordBeforeGlobal` for GNU long records), classified from the header bytes and independent of the `tar` crate version (#1426)

### FR-054

Old: (unchanged text; a clause is appended)

Added: "below an existing file or dangling symlink" is judged on the would-be landing of the skipped entry (after `--strip-components` or `--flatten`) against the destination as it stands, which is the pre-existing content plus every landing written so far; parent directories the rewrite removes are not judged ([[022-extract-entry-selection/spec]] FR-011, #1439)

### FR-087

Old: The writer polls cancellation before every scratch fill.

New: The writer polls cancellation at the standard copy interval (8 MiB) of expanded bytes, holes included (#1431).

### Dependency versions (overview, FR-064, FR-070)

Old: `zip` `~9.9` (locked 9.9.0), `sevenz-rust2` 0.27.0.

New: `zip` `~9.10` (locked 9.10.0, #1432), `sevenz-rust2` 0.28.0 (#1427). The same current-version statements are updated in the constitution and specs 018, 024 and 027.
