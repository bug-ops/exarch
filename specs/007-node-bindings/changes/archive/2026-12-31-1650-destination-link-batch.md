---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[007-node-bindings/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[007-node-bindings/spec]] on 2026-12-31 (#1650-#1662, #1664).

## ADDED

### FR-144

| FR-144 | `ExtractionOptions.withPreflight` and the `preflight` getter SHALL take the string union `DestinationPreflight` (`'off'` default, `'check'`), mapping to core `DestinationPreflight` ([[003-config-api/spec]] FR-060b); an unknown value is `INVALID_CONFIGURATION` with setting `preflight`; the union in `index.d.ts` is checked against core (#1654) | must |

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-143

Old:

> SHALL state that extraction does not check the destination before the first write,

New:

> SHALL state that extraction does not by default check the destination before the first write (the opt-in of FR-144 does),

## Deviations

- None.
