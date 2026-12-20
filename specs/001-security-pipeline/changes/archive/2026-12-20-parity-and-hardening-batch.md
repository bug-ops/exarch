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

# Delta: parity and hardening batch

> [!info] Merged into [[001-security-pipeline/spec]] on 2026-12-20.

## ADDED

- edge rows: Link whose target runs through a still-dangling archive symlink (`a -> b`, `l -> a`) | Accepted while it stays inside the destination (FR-006, #1443)
- edge rows: Hardlink whose target runs through a dangling symlink, or lies below a regular file | `InvalidArchive`/`LINK_TARGET` (FR-046, #1434)
- edge rows: Entry landing on a looping symlink (`m -> m`) | Same outcome as on any other symlink; an entry below it (`m/x`) is `EXISTING_SYMLINK` (FR-026, FR-034, #1444)
- edge rows: Symlink entry below an archive symlink (`l -> a`, then symlink `l/x`) | `SecurityViolation`/`EXISTING_SYMLINK` (FR-047); a regular file `l/x` still lands at `a/x` (FR-029)

## MODIFIED

### FR-004

Old: (unchanged text; a clause is appended)

Added: the comparison SHALL be exact for every `u64` size pair and every accepted limit (`RatioLimit::is_exceeded_by`): a ratio equal to the limit is admitted and any ratio above it is refused, also for sizes above 2^53 bytes, and only the ratio carried in `ZipBombDetails` for display is an approximate `f64` (#1446)

### FR-006

Old: (unchanged text; a clause is appended)

Added: a link chain that ends in a dangling archive symlink SHALL be resolved lexically and accepted while it stays inside `output_dir`, for symlink and hardlink targets alike: a `..` may cross a missing name only when that name is on the new link's own parent chain, and an absolute target in a followed link, a `..` above the root, an exhausted hop budget (a loop) or a regular file crossed inside a followed link still refuses the link (#1443)

### FR-023

Old: (unchanged text; a clause is appended)

Added: for 7z the limit also covers the memory the header is parsed into, so a header close to the limit is refused, and a header dictionary is charged only up to the size it decodes (`sevenz-rust2` 0.28, #1427)

### FR-026

Old: (unchanged text; a clause is appended)

Added: a leaf symlink whose resolution loops or crosses a file is left to these occupant rules, so an entry landing on it gets the same typed outcome as on any other symlink (a name past the host limit, an I/O error or a resource error stays `Io`), and `verify` reports a directory over a looping archive symlink as `EXISTING_SYMLINK` like `extract`; a hardlink entry over an earlier self-looping symlink of the run is skipped as a duplicate under the default policy, as over any other symlink (#1444)

### FR-046

Old: (unchanged text; a clause is appended)

Added: a symlink target component longer than the host limit that the walk looks up SHALL be refused as `Io` (`InvalidFilename`) by `verify` and the in-memory sink as by `extract`, while a component below a missing name is accepted; a hardlink target past the host limit is `Io` (`InvalidFilename`) in `list`, `verify` and every `extract` mode, and a hardlink target below a regular file, or through a dangling symlink, is absent (`InvalidArchive`, sub-code `LINK_TARGET`, "hardlink target does not exist") and not a `HardlinkEscape`; a hardlink whose target runs through a symlink to a file that appears later in the archive is accepted (#1433, #1434). Known gap: a `list` without an entry selection does not refuse an over-long symlink target component

### FR-047

Old: (an existing symlink there is refused, a missing name

New: (an existing symlink there is refused as `SecurityViolation` with `Violation::SymlinkParent` (sub-code `EXISTING_SYMLINK`, `verify` HIGH "Security Policy"), whether or not that link stays inside the destination, and not as `SymlinkEscape` (#1445); a missing name

### FR-060

Old: only the owner read and write bits the mode lacks, for example for `0o000` or `0o444`, are taken back after the create from the mode the kernel actually gave, via `fchmod` on the open descriptor;

New: owner read and write bits the mode lacks, for example for `0o000` or `0o444`, are added for the create only and removed again afterwards from the mode the kernel actually gave, via `fchmod` on the open descriptor, so the file ends with the sanitized mode minus the umask;

### edge: `0o000`/`0o444` under `Normalize`

Old: Owner read and write restored by `fchmod`; the other bits follow the umask (FR-060)

New: Extracted with the sanitized mode minus the umask (`0000`, `0444`): owner read and write are on only for the create and are removed again by `fchmod` (FR-060, #1445)
