---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[019-verify-and-list-model/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[019-verify-and-list-model/spec]] on 2026-12-31 (#1650-#1662, #1664).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-032

Old:

> | FR-032 | Only 7z keeps link targets in compressed entry data; TAR and ZIP always report their targets. `StoredTargets` SHALL be a Rust API and CLI (`list --read-link-targets`) option; Python and Node `list_archive` skip 7z targets | must |

New:

> | FR-032 | Only 7z keeps link targets in compressed entry data; TAR and ZIP always report their targets. `StoredTargets` SHALL be a Rust API and CLI (`list --read-link-targets`) option; Python and Node `list_archive` skip 7z targets; a listing made before an in-place extraction with symlinks allowed into an existing destination (CLI `extract`, preflight) uses `Read` so that the destination check can judge the targets (#1651) | must |

### FR-056

Old:

> includes judging every link target on the destination overlaid with the earlier entries (#1637, #1645)

New:

> is a replay of the listed entries over the destination when it exists, which judges occupants, link targets and left-out parents over the merged view ([[005-cli/spec]] FR-098) (#1637, #1645, #1657, #1658); `list` and `verify` apply the link resolution limit and the depth limit of [[001-security-pipeline/spec]] FR-010 and FR-064 as extraction does

## Deviations

- None.
