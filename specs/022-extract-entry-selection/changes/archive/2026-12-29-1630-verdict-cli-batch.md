---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-29
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: verdict and CLI batch

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-29.

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-032

Old:

when a file entry the selection leaves out lands at the target's place

New:

when an entry of any kind that the selection leaves out lands at the target's place

### FR-032

Old:

(only left-out file entries are recorded: a left-out symlink, hardlink or directory reached that way stays `HardlinkTargetAbsent`; a file the extension allowlist leaves out gives `HardlinkTargetExtensionSkipped`,

New:

(a file the extension allowlist leaves out gives `HardlinkTargetExtensionSkipped`, which also wins where such a file and an unselected entry share a landing,

### FR-032

Old:

#1619; the lookup

New:

#1619, #1632; the lookup

### FR-032

Old:

unless a left-out file lands there

New:

unless a left-out entry lands there

## Deviations

- The allowlist reason wins over selection at a shared landing (#1632, user-approved 2026-12-29).
