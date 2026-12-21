---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: hardlink verdict parity

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-21 (#1503).

## MODIFIED

### FR-065

Second step runs in archive order (NotExtracted, Ambiguous, Absent/Directory/NotRegular, parent vetting); target must be written by the run; forward hardlink target is `HardlinkTargetAbsent`; symlink target resolving to a written file is accepted; the `ExistingFiles::Skip` carrier is `NotExtracted` in `extract` only (#1487, #1488, #1489, #1491, #1492, #1495).

### edge table

Added rows: pre-existing or forward hardlink target; link without linkname reported by `verify` as `InvalidArchive`/`LINK_TARGET` regardless of selection (#1483). `Violation::LinkTargetMissing` is removed (breaking).

## Deviations

Approved by the user (relayed by the lead, 2026-12-21):

- `crates/exarch-core/src/formats/run_record.rs`: the cfg gate on `RunRecord::created_with` is removed (identity fallback for case variants on every Unix host).
- Tests rewritten: the #818 pre-existing-target test (`tests/security/entry_pipeline.rs`, `formats/tar.rs`) carries the target as an archive entry, and the hardlink mode test no longer uses a pre-existing setuid target.
- Oracle known-divergence machinery deleted (`known_divergences`, `KnownDivergence`, `CodeAnswer`, `host_result`, `known_divergences_still_hold`); [[032-lean4-conformance-oracle/spec]] FR-006 removed.
