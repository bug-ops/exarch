---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[020-reader-sink-and-in-memory-api/spec]]"
---

# Delta: listed first refusal

> [!info] Merged into [[020-reader-sink-and-in-memory-api/spec]] on 2026-12-23.

## MODIFIED

### FR-100

Old: (unchanged text; a clause is appended)

Added: `ListOptions::existing_files` states what the later extraction does with an occupied path and SHALL only select the error of a failed list pass ([[005-cli/spec]] FR-098): it changes neither the manifest nor the extraction, which `ListedExtractOptions` governs; a caller using `Staging::Atomic` passes `Refuse` where it asks for `Skip`; the Python and Node bindings do not expose it (#1532)

## Deviations

- `existing_files` is not read for 7z, whose verdict does not consult placement ([[005-cli/spec]] FR-098).
