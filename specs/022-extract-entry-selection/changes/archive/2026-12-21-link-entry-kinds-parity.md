---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-21
status: done
related:
  - "[[022-extract-entry-selection/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
  - "[[001-security-pipeline/spec]]"
---

# Delta: link entry kinds parity

> [!info] Merged into the specs on 2026-12-21 (#1493, #1490, #1500, #1458).

## MODIFIED

### 022 FR-020 (#1493)

Refusals are a file over a directory or symlink, a symlink over a directory or over a symlink with another target, and a hardlink over anything; a symlink over a file replaces it under `Overwrite` (003 section 6).

### 022 FR-032 (#1500)

A hardlink target that an archive entry makes a directory, named or implied, is `HardlinkTargetDirectory` on every route and independent of the destination; `HardlinkTargetAbsent` only for a node no entry writes; `HardlinkTargetNotRegular` only for a non-regular, non-directory target the run created.

### 020 FR-013 (#1490)

A directory entry the archive names is delivered exactly once, also over an implied parent; implied parents are never delivered; sink and host follow the rule. 032 D3, the bounds paragraph and tasks no longer name #1490 and #1493 as open.

### 001 FR-046 matrix (#1458)

CLI destination pre-check and core agree: a symlink entry below an outward destination symlink is `EXISTING_SYMLINK`; with the link policy off an over-long link target is `LINK_POLICY` first. No known-deviation note remains in 001 FR-046.

### 022 FR-032 (developer-b)

An implied directory (an ancestor of any admitted entry), also over a pre-existing destination directory, is `HardlinkTargetDirectory`; an unclaimed destination directory stays `HardlinkTargetAbsent`.

### 001 FR-046 and 022 FR-031 (developer-a)

FR-046 states the judging order of a link entry (linkname, selection and flatten refusal, link policy, limits, target check, parents); only a link without a linkname is `LinkTargetMissing` first; `PathTraversal` precedes flatten and policy; the link policy precedes the length limits in TAR, ZIP and 7z (`Io` only when the kind is allowed); an over-long name refused earlier is reported as that refusal. 022 FR-031 notes that without a selection `..` resolves through the real tree (#1479 closed as by-design).

## Deviations

- `crates/exarch-core/src/config.rs`: `SecurityConfig::for_listing` keeps the link policy (`allowed.symlinks` and `allowed.hardlinks`) instead of resetting it, because the CLI pre-extraction listing runs on it and would otherwise report `LINK_POLICY` for an over-long target even when links are allowed; the list pass is read-only. Approver: pending (lead).
