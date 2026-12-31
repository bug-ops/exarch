---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[005-cli/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[005-cli/spec]] on 2026-12-31 (#1650-#1662, #1664).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-098

Old:

> For an extraction in place (the CLI without `--atomic`, and `ListRequest::for_extraction_into`) each admitted TAR or ZIP entry is also judged against the destination under the given policy (`Skip` when none is given), so an occupied path that extraction refuses first is reported; hardlink landings and the entry the scan stopped inside are not checked for an occupant. The parents of an entry the selection or the extension allowlist leaves out, the entry the scan stopped inside included, are judged the same way, without an occupant check of the entry itself (#1626). That run is refused either way, so the listing reports no refusal for a path an earlier entry changes: below a symlink of the archive or a directory arriving at it, and likewise a destination symlink that dangles until an earlier directory entry creates the directory inside the destination that it leads to (where symlinks are allowed; whatever the policy for an entry that is not written); the pre-check of FR-127 decides such runs by replaying them (#1615). Judging ends at an archive symlink whose path the destination already occupies under `Skip`, and at an entry refused below an archive symlink that leads, through the chain of archive symlinks, to something the destination holds (#1615). For an extraction in place every link target, whether or not the archive tree alone accepts it, is also judged on the destination overlaid with the earlier entries, where the destination keeps a name it holds, except under `Overwrite` where the archive put a file or symlink there: a refusal of that judgement is reported, and where only the archive tree refuses the target the listing's error stands (#1620, #1637, #1645). On Windows the overlay refuses a short-name alias in a link target as extraction does (#1646). The walks of this judgement look up a bounded number of names, which grows with the entries of the listing and the components of their names and link targets; a pass that spends the bound reports nothing and the listing's error stands. Known gap: the parents of a left-out entry are not judged over that overlay, so a left-out entry below an archive symlink that leads to a destination directory can be named instead of the refusal extraction raises (#1657).

New:

> For an extraction in place (the CLI without `--atomic`, and `ListRequest::for_extraction_into`) into an existing destination, the judging above is replaced for TAR and ZIP by a replay of the listed entries through extraction's first pass over the destination, with the decision functions of the FR-127 replay and under the given policy (`Skip` when none is given), then the judging of the entry the scan stopped inside; occupants, link targets and the parents of left-out entries are judged over the merged view, so the reported refusal is the one extraction raises (#1620, #1637, #1645, #1657, #1658); a replay that cannot decide or spends its lookup bound leaves the listing's error. On Windows the overlay refuses a short-name alias in a link target as extraction does (#1646). The listing's own error also stands for a name too long only once joined to the destination.

### FR-098

Old:

> targets stored in entry data are not consulted, and destination content

New:

> the pre-pass does not consult targets stored in entry data, and destination content

### FR-098

Old:

> The CLI passes the policy it extracts with

New:

> A listing made for an extraction SHALL NOT read the target of a ZIP or 7z symlink the selection leaves out; a 7z target that cannot be decoded stays unread, and one decoded and then refused keeps its refusal. For a 7z listed before an in-place run declared `Skip` whose table exceeds `max_file_size` or `max_total_size` while the pre-pass over the destination admits the run, the listing SHALL lift those two quotas. The link decode SHALL honour cancellation. The CLI passes the policy it extracts with

### FR-127

Old:

> A replay is made when the static walk refuses and the refusal can be lifted, or when it passes and the archive has a symlink entry, a file or hardlink name spelled as a directory (ending in a separator or `/.`), a left-out entry whose parent the destination refuses, or a hardlink in doubt (FR-130); otherwise the static verdict stands.

New:

> Under a declared `Skip` the static walk SHALL NOT refuse an occupied file or link landing. A replay is made when the static walk refuses with anything but `DestinationOccupied` (which keeps naming every occupied landing; a certain replay refusal otherwise replaces the static one, so the check reports the refusal extraction raises first), or refuses in a way that can be lifted, or passes and the archive has a symlink entry, a non-directory name spelled as a directory (ending in a separator or `/.`), an entry refused by its own judgement, a left-out entry whose parent is refused or that lies below a file entry, or a hardlink in doubt (FR-130); otherwise the static verdict stands.

### FR-127

Old:

> `Overwrite` when it declares `Overwrite` or `Refuse`, and, when nothing is declared, `Overwrite`, with a `Skip` replay added where a static refusal is to be lifted, both having to complete.

New:

> `Overwrite` when it declares `Overwrite` or `Refuse`, and, when nothing is declared, `Overwrite`, with a `Skip` replay added where needed: a static refusal is lifted only when both complete, and a refusal only a replay finds counts only when both refuse, the `Overwrite` one being returned.

### FR-127

Old:

> (a link whose target the listing did not read, or a path through one; a hardlink that may be refused as ambiguous; an I/O error or a spent lookup bound)

New:

> (a link whose target the listing did not read, or a path through one; a place that cannot be resolved; an I/O error or a spent lookup bound). The replay SHALL mark collisions under a rewriting selection as the write phase does, so a hardlink the run would refuse as ambiguous is refused before writing (#1659)

### FR-127

Old:

> Names SHALL be compared as the destination volume does: on macOS the volume of the destination, or of its nearest ancestor that answers, is asked, and one that keeps case apart is judged so;

New:

> Names SHALL be compared as the destination volume does: on macOS the volume of the destination, or of its nearest ancestor that answers, is asked, and so is each volume mounted below the destination, and one that keeps case apart is judged so (#1656);

### FR-127

Old:

> a run that keeps what exists is refused only if no earlier entry names a directory, its own or a parent, with the last name of that upper link. Known limits: an archive without symlinks whose entries conflict with each other, or with a hardlink where hardlinks are not allowed, can still be refused after a partial write (#1650); unread 7z link targets give late refusals, and a left-out symlink below such a link can be refused although extraction completes (#1651); under a rewriting selection hardlink collisions are not predicted and such runs are not admitted through a dangling destination link (#1659); Linux casefold directories, Windows case-sensitive directories and volumes mounted below the destination are judged by one case rule (#1656); a name spelled as a directory over a destination link that leaves the destination can be refused by the check with `ReplacesSymlink` where extraction reports `PathTraversal` (#1653); with a declared `Skip`, the check can pass a 7z with a symlink below an archive symlink that extraction refuses after a partial write (it was refused up front before), when an unrelated earlier entry names a directory with the upper link's last name and the replay lost its place (accepted by the user, #1662) | must |

New:

> a run that keeps what exists compares the full folded paths of the directories earlier entries name, falling back to the last name only for a directory spelled through a symlink of the archive or of the destination (#1662). The check SHALL read 7z link targets for the CLI and `ExtractRequest` preflight when the run is in place, symlinks are allowed and the destination exists (#1651). Known limits: an absent destination is not simulated; unread 7z link targets give late refusals; a link that resolves through a regular file can pass and be refused after entries are written (#1665); a conflict made only by a symlink already in the destination, with no symlink in the archive, is not replayed (#1666); where a run would refuse more than one entry another refusal than extraction's first can be named (#1667); Linux casefold directories and case-insensitive mounts, and Windows case-sensitive directories and mounted volumes, are judged by the platform rule (#1671) | must |

### FR-130

Old:

> A hardlink is in doubt, and is replayed, when hardlinks are allowed, the entry is not left out, and either the declared policy is `Skip` or

New:

> A hardlink is in doubt, and is replayed, when hardlinks are allowed and either another entry writes where a hardlink lands, or the entry is not left out and either the declared policy is `Skip` or

### FR-130

Old:

> Only the CLI and callers of `ListedArchive::check_destination` get this refusal: `ExtractRequest`, `ListedArchive::extract` without the check and the Python and Node bindings write before refusing (#1654) | must |

New:

> The CLI and callers of `ListedArchive::check_destination` get this refusal; `ExtractRequest`, `ListedArchive::extract` and the Python and Node bindings get it only with the opt-in preflight ([[003-config-api/spec]] FR-060b, default off) and otherwise write before refusing (#1654). `extract` SHALL list 7z link targets for the check when not staged, symlinks are allowed and the destination exists (#1651). Known limit: where `--force` would be refused too for a conflict inside the archive, the hint can name a destination path that does not exist (#1673) | must |

## Deviations

- #1656 covers macOS only, by user decision; Linux and Windows are #1671.
- Follow-ups recorded as known limits: #1665, #1666, #1667, #1673.
