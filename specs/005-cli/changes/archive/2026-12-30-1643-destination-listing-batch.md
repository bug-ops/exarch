---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-30
status: done
related:
  - "[[005-cli/spec]]"
---

# Delta: destination check and listing batch

> [!info] Merged into [[005-cli/spec]] on 2026-12-30 (#1639-#1648).

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-098

Old:

A link target the archive tree alone refuses is judged again, for an extraction in place, on the destination overlaid with the earlier entries, where the destination keeps a name it holds, except under `Overwrite` where the archive put a file or symlink there: the refusal of that judgement is reported, and where the target passes it the listing's error stands (#1620, #1637). A target the archive tree accepts is not judged against the destination, so a link the destination makes unusable is not named; on Windows the overlay resolves by path and does not detect a short-name alias (both known gaps: the run is refused either way, only the reported reason can differ).

New:

For an extraction in place every link target, whether or not the archive tree alone accepts it, is also judged on the destination overlaid with the earlier entries, where the destination keeps a name it holds, except under `Overwrite` where the archive put a file or symlink there: a refusal of that judgement is reported, and where only the archive tree refuses the target the listing's error stands (#1620, #1637, #1645). On Windows the overlay refuses a short-name alias in a link target as extraction does (#1646). The walks of this judgement look up a bounded number of names, which grows with the entries of the listing and the components of their names and link targets; a pass that spends the bound reports nothing and the listing's error stands. Known gap: the parents of a left-out entry are not judged over that overlay, so a left-out entry below an archive symlink that leads to a destination directory can be named instead of the refusal extraction raises (#1657).

### FR-098

Old:

unlike the `--force` pre-check of FR-127, this is not limited to two shapes (#1615)

New:

the pre-check of FR-127 decides such runs by replaying them (#1615)

### FR-127

Old:

(`Replaceable` judges the trees of both a skip-existing and an overwrite run)

New:

(`Replaceable` follows the declared existing-files policy, below)

### FR-127

Old:

in both pre-check modes every landing is judged against the destination as it is before the run, and a run one of whose entries that refuses SHALL pass only on unix, with symlinks allowed, when every entry is extracted under its own name or its stripped name, or is removed entirely by `--strip-components`, no path is needed both as a file and as a directory, and the whole archive has one of two shapes: (a) each destination symlink it meets dangles, has a relative target of plain names and `.` that passes no symlink, and is completed by a directory entry or an implied parent, spelled exactly (case included), before any entry reaches the link, the archive holding only directories and files and only directories arriving at the link; (b) `Replaceable` mode only: the archive holds only directories, files and symlinks to `.`, nothing lands at or below such a link except a directory entry at it (spelled exactly, case included), and no other destination symlink is written through; every other run keeps the refusal, so #1615 is covered for these two shapes only (#1634)

New:

in both pre-check modes THE check SHALL first judge every landing against the destination as it is before the run (the static walk) and then, where an earlier entry may change the outcome, SHALL replay the write phase without writing, over the destination with the run's own creations laid over it, using extraction's own decision functions (a 7z is replayed in file order as its write phase; its pre-pass runs before anything is written). A replay is made when the static walk refuses and the refusal can be lifted, or when it passes and the archive has a symlink entry, a file or hardlink name spelled as a directory (ending in a separator or `/.`), a left-out entry whose parent the destination refuses, or a hardlink in doubt (FR-130); otherwise the static verdict stands. The policy replayed is `Refuse` for `Vacant`; for `Replaceable` it is `Skip` when `ListOptions::existing_files` declares `Skip`, `Overwrite` when it declares `Overwrite` or `Refuse`, and, when nothing is declared, `Overwrite`, with a `Skip` replay added where a static refusal is to be lifted, both having to complete. A replay refuses, completes or is undecided (a link whose target the listing did not read, or a path through one; a hardlink that may be refused as ambiguous; an I/O error or a spent lookup bound): after a static pass a refusal is the verdict, and undecided neither refuses nor admits, while a refusal met before an entry's place becomes unknown is still certain and reported. A static refusal SHALL be lifted only on unix, with symlinks allowed, when the refusal is about what the destination holds, when no hardlink that the run does not skip lands on a name the destination holds, and when the replay completes; every other static refusal stands. This replaces the admission of two fixed archive shapes (#1615, #1634, #1639, #1640, #1643, #1644). Names SHALL be compared as the destination volume does: on macOS the volume of the destination, or of its nearest ancestor that answers, is asked, and one that keeps case apart is judged so; destination-less APIs and extraction are unchanged (#1641). A replay looks up a bounded number of names (FR-098); one that spends the bound decides nothing and the static verdict stands, except that a symlink entry written below the name of a symlink entry is still refused; a run that keeps what exists is refused only if no earlier entry names a directory, its own or a parent, with the last name of that upper link. Known limits: an archive without symlinks whose entries conflict with each other, or with a hardlink where hardlinks are not allowed, can still be refused after a partial write (#1650); unread 7z link targets give late refusals, and a left-out symlink below such a link can be refused although extraction completes (#1651); under a rewriting selection hardlink collisions are not predicted and such runs are not admitted through a dangling destination link (#1659); Linux casefold directories, Windows case-sensitive directories and volumes mounted below the destination are judged by one case rule (#1656); a name spelled as a directory over a destination link that leaves the destination can be refused by the check with `ReplacesSymlink` where extraction reports `PathTraversal` (#1653); with a declared `Skip`, the check can pass a 7z with a symlink below an archive symlink that extraction refuses after a partial write (it was refused up front before), when an unrelated earlier entry names a directory with the upper link's last name and the replay lost its place (accepted by the user, #1662)

### FR-130

Old:

a run the destination alone would refuse passes only in the two shapes of FR-127

New:

a run the destination alone would refuse passes only where the replay of FR-127 admits it

### FR-130

Added to the requirement:

THE check SHALL also refuse before writing, in both modes, a hardlink whose target the run does not write, with extraction's own error (absent, held only by the destination, below a file, a directory, not a regular file, left out by the selection or the extension allowlist, written only by a later hardlink, unresolvable, escaping, or naming a banned component). A hardlink is in doubt, and is replayed, when hardlinks are allowed, the entry is not left out, and either the declared policy is `Skip` or its mapped target, `.` components dropped and compared as spelled, is not the landing of an extracted file entry. For a destination that does not exist the listing's judgement is used: in an archive without symlinks with hardlinks allowed the first refusal given to a hardlink's target is returned (an ambiguous target and a refusal of the link's own landing are not), names compared as the volume of the nearest existing ancestor does; every other archive passes there. With no declared policy the check answers for an overwrite run, so a caller that extracts with the default `Skip` over a kept target can still fail late. Only the CLI and callers of `ListedArchive::check_destination` get this refusal: `ExtractRequest`, `ListedArchive::extract` without the check and the Python and Node bindings write before refusing (#1654)

### FR-138

Old:

and any other failure of it keeps the first refusal with the neutral advice

New:

and any other failure of it keeps the first refusal: an I/O error or an inaccessible destination gives the neutral advice (`ForceCannotReplace` with an unknown subset), and any other typed refusal except an existing symlink gives `ConflictAdvice::ForceRefused` (`--force would be refused too: <refusal>.`, the `error.kind` staying that of the first refusal)

## Deviations

- Accepted by the user: the `list` and `verify` performance target of #1642 is missed (#1660); the check of a symlink archive into an empty destination is 18% slower (#1655).
- Accepted narrowings: hardlinks are not admitted under `--strip-components`; #1639 stays partly open, paths through 7z links included (#1651); one case rule for Linux casefold, Windows case-sensitive directories and mounted volumes (#1656); only the CLI and Rust `check_destination` refuse a doomed hardlink early (#1654).
- As built: a replay is bounded by a lookup budget and then decides nothing; symlink names and targets count towards it up to `max_path_depth`, hardlink targets in full when hardlinks are allowed.
