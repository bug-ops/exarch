---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[001-security-pipeline/spec]]"
---

# Delta: link verdict parity (#1450 #1451 #1452 #1453)

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-20.

## ADDED

- edge: hardlink to the destination root | `InvalidArchive`/`LINK_TARGET` in `list`, `verify` and `extract` (#1452)
- edge: link loop or unresolvable target | `SecurityViolation`/`LINK_TARGET` (`LinkTargetUnresolvable`), never `SymlinkEscape` (#1453)
- edge: over-long link target, total or looked-up component, ZIP/7z stored target | `Io` `InvalidFilename` in every command (#1450)
- edge: link entry with an occupied parent and a failing link check | the link refusal is first (#1451)
- edge: symlink entry below an escaping destination symlink | `EXISTING_SYMLINK` on every host (#1451)

## MODIFIED

### FR-046

Old: an escape or an unresolvable target is `SymlinkEscape` or `HardlinkEscape` by link kind; a hardlink target past the host limit is `Io` (`InvalidFilename`); "Known gap: a `list` without an entry selection does not refuse an over-long symlink target component".

New: an unresolvable target is `SecurityViolation` `LinkTargetUnresolvable(LinkKind)` (`LINK_TARGET`, not relaxable) and only an escape is `SymlinkEscape`/`HardlinkEscape`; a symlink target over the host symlink limit in total and a ZIP/7z stored target over the read cap are `Io` (`InvalidFilename`) like a hardlink target; strict `list` runs one `judgements` pass with links allowed when a symlink target holds a component past the name limit, so the known gap is closed; a left-out link's target is never read; a hardlink to the destination root is `LINK_TARGET`; link checks precede parent vetting in `verify`, `judgements`, `dispositions_on`, every extract target and the sinks; a symlink entry below an escaping destination symlink is `EXISTING_SYMLINK` on every host, a hardlink or file there stays `SymlinkEscape`. An entry below, or a directory over, a symlink whose target has a component past the host name limit is refused as `SecurityViolation`/`EXISTING_SYMLINK` instead of `Io`, in `verify`, `extract` and the sinks alike.

### FR-006

Old: an exhausted hop budget (a loop) still refuses the link.

New: the same, refused as `LinkTargetUnresolvable`.

## REMOVED

- `Violation::LinkTargetTooLarge` (an over-long stored target is `Io`/`InvalidFilename`) and `Malformation::LinkTargetTooLong` (no producer left).

## Deviations

- A narrow `Divergence::OverLongEntryName` stays in `tests/verify_extract_parity.rs`: an entry name itself past the host limit is refused by both commands, `verify` as `Io` and `extract` earlier at routing. `extract` is not tightened, because a raw-name check before the selection would refuse names that `strip-components` shortens.
- The destination pre-check and core still differ in kind for a link below an escaping destination symlink (CLI `SymlinkEscape`, core `EXISTING_SYMLINK`); a known follow-up, not fixed here.

