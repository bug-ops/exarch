---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[021-create-staging-and-output-policy/spec]]"
---

# Delta: descriptor-relative creation walk (#1423)

> [!info] Merged into [[021-create-staging-and-output-policy/spec]] on 2026-12-20.

## ADDED

- FR-058: walk through `walkdir` 3 by parent descriptor on Unix; root opened by path once in any spelling, symlinked root followed; `SourceStat`; first-child identity check (`SourceChanged`); fail-closed descriptor depth (about 250 levels at the macOS default); Windows and WASI keep path-based identity
- edge: tree deeper than the descriptor limit | source error naming the path
- edge: walked directory swapped after its stat | `SourceChanged` at its first child

## Deviations

- Windows and WASI gain only the relative descent; identity and symlink text stay path-based, so there is no 64-bit `file_index` and no `nt.rs` change.

