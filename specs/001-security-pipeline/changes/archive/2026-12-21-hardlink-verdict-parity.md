---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: hardlink verdict parity

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-21 (#1503).

## MODIFIED

### FR-032

The sentence on pre-existing setuid, setgid or world-writable targets is replaced: the target is always a file the run wrote.

### FR-046

NotFound and NotADirectory met in a symlink hop of a hardlink target are absence (`Refusal::Absent`, `InvalidArchive`/`LINK_TARGET`) in `extract`, `list` and `verify` (#1485); a link without linkname is `InvalidArchive`/`LINK_TARGET` regardless of selection (#1483); edge row added; the single mapping `Refusal::into_link_error` now takes the link target too (`into_link_error(link, target, LinkKind)`).

## Deviations

Approved by the user (relayed by the lead, 2026-12-21):

- `crates/exarch-core/src/formats/run_record.rs`: the cfg gate on `RunRecord::created_with` is removed (identity fallback for case variants on every Unix host).
- Tests rewritten: the #818 pre-existing-target test (`tests/security/entry_pipeline.rs`, `formats/tar.rs`) carries the target as an archive entry, and the hardlink mode test no longer uses a pre-existing setuid target.
- Oracle known-divergence machinery deleted (`known_divergences`, `KnownDivergence`, `CodeAnswer`, `host_result`, `known_divergences_still_hold`); [[032-lean4-conformance-oracle/spec]] FR-006 removed.
