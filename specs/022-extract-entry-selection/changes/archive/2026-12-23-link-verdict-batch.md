---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-23.

## MODIFIED

### FR-020

Old: (unchanged text; a clause is appended)

Added: hardlink entries are placed in the second pass, after every file entry, so under `Skip` and `Refuse` a file entry on the same landing wins over a hardlink listed before it and the hardlink counts as a duplicate (`[file t, hardlink x->t, file x]` ends with `x` holding the file) (#1508)

### FR-031

Old: under a non-default selection a target that holds a `..` component cannot be matched lexically and SHALL be refused as `PathTraversal`, while without a selection a `..` in a link target is resolved through the real tree, so `list`, `verify` and `extract` agree in both cases (#1479, by design);

New: without a selection, a `..` in a link target is resolved through the real tree; under `--include`/`--exclude` with names kept, a hardlink target with `..` SHALL be resolved first and the location it lands at matched against the patterns: a left-out landing is `HardlinkTargetNotExtracted`, an escape wins over the selection, and for an unresolvable target (001 FR-046) the lexical normal form is matched only to pick the refusal, never to accept; under `--strip-components` a `..` target SHALL be refused as `PathTraversal` (under `--flatten` every link is refused earlier as `LINK_POLICY`); `list` and `verify` judge the second pass from the first pass's plan, as `extract` does (#1479);

### FR-032

Old: (unchanged text; a clause is appended)

Added: where the host folds names (macOS, Windows), a target spelled in another case or normalization than its entry gets the same verdict past the run record and over an existing destination: a folded directory (named or implied) is `HardlinkTargetDirectory`, a folded written file passes only when the opened target is the very file of the written spelling (`IdentityCheck::Same`), a folded file claimed but not written is `HardlinkTargetNotExtracted`; on a volume without file identity such a variant is refused (#1501, #1511)

### Edge rules

Old: - A hardlink target containing `..` is refused as `PathTraversal` under a non-default selection.

New: - A hardlink target containing `..` is refused as `PathTraversal` under `--strip-components`; under include/exclude it is matched at its landing (FR-031).
