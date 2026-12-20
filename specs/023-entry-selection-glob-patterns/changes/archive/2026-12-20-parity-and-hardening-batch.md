---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[023-entry-selection-glob-patterns/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[023-entry-selection-glob-patterns/spec]] on 2026-12-20.

## MODIFIED

### FR-002

Old: (unchanged text; a clause is appended)

Added: a `-` directly after a completed range that is not the last member (`[a-c-e]`) is refused as `InvalidClassRange`

### FR-010

Old: a `.` or `..` component,

New: a `..` component, a pattern that is only `.` (other `.` segments are dropped, FR-012, so `c/.` equals `c/`),

### FR-010

Old: leading or trailing whitespace or control characters

New: leading or trailing whitespace or control characters (Unicode `char::is_whitespace` or `char::is_control`; format characters such as U+200B and U+FEFF are not blank)

### FR-011

Old: (`UnterminatedClass`)

New: (`UnterminatedClass`, including one that ends right after `-`, `[c-`)
