---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[006-python-bindings/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[006-python-bindings/spec]] on 2026-12-31 (#1650-#1662, #1664).

## ADDED

### FR-132

| FR-132 | `ExtractionOptions.with_preflight(str)` and the `preflight` property SHALL take `"off"` (default) or `"check"`, mapping to core `DestinationPreflight` ([[003-config-api/spec]] FR-060b); an unknown token raises `InvalidConfigurationError` with setting `preflight`; the literal type in the stubs is checked against core (#1654) | must |

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-131

Old:

> SHALL state that extraction does not check the destination before the first write,

New:

> SHALL state that extraction does not by default check the destination before the first write (the opt-in of FR-132 does),

### stubs

Old:

>     def with_existing_files(self, value: Literal["skip", "overwrite", "refuse"]) -> ExtractionOptions
>     def build

New:

>     def with_existing_files(self, value: Literal["skip", "overwrite", "refuse"]) -> ExtractionOptions
>     def with_preflight(self, value: Literal["off", "check"]) -> ExtractionOptions
>     def build

## Deviations

- None.
