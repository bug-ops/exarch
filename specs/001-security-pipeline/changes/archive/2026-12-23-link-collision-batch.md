---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: link collision batch

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-23.

## MODIFIED

### Data model: ValidatorCore

Old: | Holds `QuotaTracker`, `HardlinkTracker`, `symlink_seen` flag

New: | Holds `QuotaTracker`, `symlink_seen` flag

### Data model: hardlink checks

Old: | `HardlinkTracker` | Validates hardlink targets and records each resolved target | `seen_targets: HashMap<PathBuf, PathBuf>` (resolved target to first link); `validate_hardlink` resolves the target through on-disk symlinks |

New: | `check_target_in`, `settle_on_tree` | Stateless crate-private hardlink checks in `security/hardlink.rs`: target validation, and the second-pass verdict shared by `verify`, `list` and the sink (#1524) | `validate_hardlink` (free function, exported only with `testing`) runs the checks every hardlink entry gets |

### Visibility note

Old: > `validate_compression_ratio`, `QuotaTracker`, `HardlinkTracker`) are now `pub(crate)`;

New: > `validate_compression_ratio`, `QuotaTracker`, `validate_hardlink`) are now `pub(crate)`;

### v0.6.0 note

Old: `SafeSymlink::validate` and `HardlinkTracker::validate_hardlink` now reject

New: `SafeSymlink::validate` and the hardlink target check (`validate_hardlink`) now reject

## Deviations

- Breaking under the `testing` feature only: `HardlinkTracker` is replaced by `validate_hardlink`.
