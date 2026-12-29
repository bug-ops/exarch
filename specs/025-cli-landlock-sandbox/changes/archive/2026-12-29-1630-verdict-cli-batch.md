---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-29
status: done
related:
  - "[[025-cli-landlock-sandbox/spec]]"
---

# Delta: verdict and CLI batch

> [!info] Merged into [[025-cli-landlock-sandbox/spec]] on 2026-12-29.

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### Grants table

Old:

(an existing destination, a missing destination with a missing parent, ZIP, 7z)

New:

(an existing destination, ZIP, 7z)

### FR-005

Old:

Existing destinations and missing parents get no parent grant.

New:

Existing destinations get no parent grant; a missing parent is refused before confinement (FR-007).

### FR-006

Old:

`sandbox::preflight`, `interrupt::prepare`,

New:

`sandbox::preflight`, the missing-parent check (FR-007), `interrupt::prepare`,

### FR-007

Old:

An existing destination (even an empty one), a missing parent, ZIP and 7z SHALL be created or used before confinement and written in place, as before.

New:

An existing destination (even an empty one), ZIP and 7z SHALL be created or used before confinement and written in place, as before. WHEN `--sandbox` is not `off` and the destination's parent does not exist, THE CLI SHALL refuse (`DestinationNotAccessible`, step `create`, `NotFound`) before creating anything, in every format, write mode and platform, also where `best-effort` cannot confine (#1633, user decision 2026-12-29).

### Edge case: in-place destinations

Old:

| Destination exists (even empty), parent missing, ZIP, 7z |

New:

| Destination exists (even empty), ZIP, 7z |

### Edge case: missing parent

Old:

| 7z or ZIP spool |

New:

| Destination parent missing, `--sandbox` not `off` | Refused `DestinationNotAccessible` (`NotFound`) before anything is created (FR-007, #1633) |
| 7z or ZIP spool |

## Deviations

- A missing destination parent is refused under `--sandbox` instead of being written in place (#1633, user-approved 2026-12-29).
