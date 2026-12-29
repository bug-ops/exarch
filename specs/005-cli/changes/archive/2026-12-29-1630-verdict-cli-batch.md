---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-29
status: done
related:
  - "[[005-cli/spec]]"
---

# Delta: verdict and CLI batch

> [!info] Merged into [[005-cli/spec]] on 2026-12-29.

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-098

Old:

A relative link target that would be refused as an escape but runs through a symlink of the destination is not reported, so the listing's error stands (a symlink target is walked from the link's parent, a hardlink target from the archive root, #1620); any other verdict on a target is formed as if the destination symlink did not exist, a known gap (#1537).

New:

A link target the archive tree alone refuses is judged again, for an extraction in place, on the destination overlaid with the earlier entries, where the destination keeps a name it holds, except under `Overwrite` where the archive put a file or symlink there: the refusal of that judgement is reported, and where the target passes it the listing's error stands (#1620, #1637). A target the archive tree accepts is not judged against the destination, so a link the destination makes unusable is not named; on Windows the overlay resolves by path and does not detect a short-name alias (both known gaps: the run is refused either way, only the reported reason can differ).

### FR-127

Old:

a symlink entry below any destination symlink SHALL be refused up front;

New:

a symlink entry below any destination symlink SHALL be refused up front; WHEN the archive makes a symlink, a symlink entry below a symlink of the archive SHALL be refused up front with extraction's error, whichever refusal the run would meet first (`Replaceable` judges the trees of both a skip-existing and an overwrite run), `Replaceable` SHALL also check what an overwrite run writes through a link that replaced a file, and an entry spelled in another case of an archive link SHALL be checked under its own name where the volume tells the two apart; a symlink entry below such a spelling SHALL be refused up front only where the destination's volume is known to ignore case (#1631);

### FR-127

Old:

when every entry is extracted under its own name, no path

New:

when every entry is extracted under its own name or its stripped name, or is removed entirely by `--strip-components`, no path

### FR-127

Old:

(a) each destination symlink it meets dangles, has a relative target of plain names that passes no symlink, and is completed by an explicit directory entry before any entry reaches the link,

New:

(a) each destination symlink it meets dangles, has a relative target of plain names and `.` that passes no symlink, and is completed by a directory entry or an implied parent, spelled exactly (case included), before any entry reaches the link,

### FR-127

Old:

nothing lands at or below such a link except a directory entry at it, and no other

New:

nothing lands at or below such a link except a directory entry at it (spelled exactly, case included), and no other

### FR-127

Old:

so #1615 is covered for these two shapes only

New:

so #1615 is covered for these two shapes only (#1634)

### FR-148

Old:

while an existing destination, a missing parent, ZIP and 7z are written in place

New:

while an existing destination, ZIP and 7z are written in place

### FR-148

Old:

known gap: with missing parents such a run can leave empty directories (#1617, #1536)

New:

WHEN `--sandbox` is not `off` and the destination's parent does not exist, `extract` fails with `DestinationNotAccessible` (step `create`, `NotFound`, exit 1) before creating anything (#1633)

## Deviations

- FR-098, FR-127, FR-148: see the changed fragments; #1633 refuses a missing parent under `--sandbox` (user-approved 2026-12-29).
