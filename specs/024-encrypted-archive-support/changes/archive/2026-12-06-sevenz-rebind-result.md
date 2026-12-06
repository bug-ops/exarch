---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[024-encrypted-archive-support/spec]]"
---

# Delta: 7z rebind returns Result, BCJ2 plus AES bound

> [!info] Merged into `spec.md` at spec sync of this change.

## ADDED

### FR-050

`SevenZArchive::rebind` returns `Result` and re-opens when the kept header does not serve the config, in every build profile; BCJ2 plus AES derivation bound pinned by tests.
