---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[012-windows-reserved-device-names/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[012-windows-reserved-device-names/spec]] on 2026-12-20.

## ADDED

- edge rows: Entry named `NUL.tar.gz`, `com1 .txt` or `LPT0` | Rejected (FR-004)
- edge rows: Entry named `file.CON` | Allowed: only the text before the first `.` is compared

## MODIFIED

### overview

Old: `COM1`-`COM9`, `LPT1`-`LPT9` — to legacy device objects instead of creating
a regular file, both bare (`CON`) and with any trailing extension
(`CON.txt`, `aux.log`, `com1.dat`), case-insensitively.

New: `COM0`-`COM9`, `LPT0`-`LPT9` (also with the digits `¹`, `²`, `³`, `⁴`-`⁹`),
`CONIN$`, `CONOUT$`, `CLOCK$`, `CONFIG$` — to legacy device objects instead of
creating a regular file, both bare (`CON`) and followed by any extension
(`CON.txt`, `aux.log`, `NUL.tar.gz`), case-insensitively.

### US-001 criteria

Old: COM1-9, LPT1-9, with or without extension)

New: COM0-9, LPT0-9 and the rest of the FR-001 set, with or without extensions)

### FR-001

Old: case-insensitively matches a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), with or without a trailing extension,

New: names a Windows reserved device (FR-004): `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `CONFIG$`, or `COM`/`LPT` followed by exactly one of `0`-`9`, `¹`, `²`, `³`, `⁴`-`⁹`, with or without extensions,

### FR-004

Old: strip only a single trailing extension (text after the last `.`) before comparison, so that `CON.txt` and `CON` both match but

New: compare, ASCII case-insensitively, the text before the first `.` with trailing spaces trimmed, so that `CON`, `CON.txt`, `NUL.tar.gz`, `aux.` and `com1 .txt` match but `file.CON` and

### edge: `COM10.txt`

Old: only `COM1`-`COM9` and `LPT1`-`LPT9` are reserved in the classic Win32 semantics; `COM10` is not

New: `COM` and `LPT` are reserved only with exactly one digit `0`-`9` or superscript digit

### section 9 note

Old: - Deviations from FR-001 and FR-004 as shipped: the compared name is the
  text before the first `.` with trailing spaces trimmed (so `NUL.tar.gz`,
  `aux.` and `CON ` match, while `file.CON` and `COM10` do not), and the set
  is `CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`, the superscript
  forms `COM` and `LPT` followed by `¹`, `²`, `³` or `⁴` to `⁹`, `CONIN$`, `CONOUT$`,
  `CLOCK$` and `CONFIG$` (#1030:

New: - FR-001 and FR-004 state the shipped rule (#1445). The set beyond the classic
  Win32 names comes from #1030:
