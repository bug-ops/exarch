---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: listed first refusal

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-23.

## MODIFIED

### FR-031

Old: (unchanged text; a clause is appended)

Added: `ListOptions` also has `existing_files: Option<ExistingFiles>` with `with_existing_files()`, default `None`, read only by `ListRequest::for_extraction` (FR-056, #1532)

### FR-056

Old: (unchanged text; a clause is appended)

Added: when its list pass fails, the error SHALL be extraction's first refusal as [[005-cli/spec]] FR-098 defines it, under `ListOptions::existing_files` (#1532)

## Deviations

- None beyond those recorded in [[005-cli/spec]] FR-098.
