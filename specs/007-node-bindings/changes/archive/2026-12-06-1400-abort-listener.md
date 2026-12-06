---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[007-node-bindings/spec]]"
---

# Delta: abort listener (#1400)

> [!info] Merged into `spec.md` at spec sync of this change.

## MODIFIED

### FR-104

**Old**: no statement about listeners of a refused call.

**New**: a call refused for any argument SHALL leave no `abort` listener attached to `signal`.

### FR-138

**Old**: `args` fields follow the FR-129 order (`signal?, password?`).

**New**: `password` precedes `signal`, which is converted last.

### FR-139

**Old**: no statement about listeners of a refused call.

**New**: a call refused for any argument SHALL leave no `abort` listener attached to `signal`.
