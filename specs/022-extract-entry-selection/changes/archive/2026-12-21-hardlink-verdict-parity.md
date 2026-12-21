---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
---

# Delta: hardlink verdict parity

> [!info] Merged into [[022-extract-entry-selection/spec]] on 2026-12-21 (#1503).

## MODIFIED

### FR-032

Hardlink target must be a file written by the run; a pre-existing destination file is never a target (user decision, variant A). No entry writes the target: `InvalidArchive`/`HardlinkTargetAbsent`; excluded by selection, strip or flatten, or carrier skipped under `ExistingFiles::Skip`: `HardlinkTargetNotExtracted`. Forward hardlink target: `HardlinkTargetAbsent`. Breaking for library callers extracting over a destination that holds the target (#1487, #1488, #1491, #1492, #1495).

### FR-043

Second-pass hardlink refusals never win over the unmatched-include error; second pass order: not extracted, ambiguous, absent, directory, not regular, parent vetting, copy (#1489).

### Q6 and edge table

A carrier is a file entry only: a skipped link carrier, a destination directory or non-file, and a missing entry give `HardlinkTargetAbsent`; the target is matched by its normalized landing (`./` spelling). A file carrier in the archive skipped over a file or directory under `Skip` is `NotExtracted` (`pre [c Dir]`, `[file c, hardlink a->c]`); a destination directory, FIFO or file no entry writes is `Absent` (`pre [a Dir]`, strip 1, `[hardlink a/a->a/a]`).

Rows added or reworded for the same cases.

## Deviations

Approved by the user (relayed by the lead, 2026-12-21):

- `crates/exarch-core/src/formats/run_record.rs`: the cfg gate on `RunRecord::created_with` is removed (identity fallback for case variants on every Unix host).
- Tests rewritten: the #818 pre-existing-target test (`tests/security/entry_pipeline.rs`, `formats/tar.rs`) carries the target as an archive entry, and the hardlink mode test no longer uses a pre-existing setuid target.
- Oracle known-divergence machinery deleted (`known_divergences`, `KnownDivergence`, `CodeAnswer`, `host_result`, `known_divergences_still_hold`); [[032-lean4-conformance-oracle/spec]] FR-006 removed.
