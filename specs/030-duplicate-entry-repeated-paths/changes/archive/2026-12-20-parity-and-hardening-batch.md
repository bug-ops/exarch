---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-20
status: done
related:
  - "[[030-duplicate-entry-repeated-paths/spec]]"
---

# Delta: parity and hardening batch

> [!info] Merged into [[030-duplicate-entry-repeated-paths/spec]] on 2026-12-20.

## MODIFIED

### table S14

Old: | keeps the symlink |

New: | keeps the symlink when its target directory exists; with a dangling target extraction refuses |

### table S17

Old: | hardlink `a` to `b`, then file `a` | keeps the hardlink-made `a` |

New: | file `a`, hardlink `b` to `a`, file `a` | keeps the first `a` |

### edge: links

Old: Symlink then file, symlink then directory, hardlink then file (S10, S14, S17)

New: Symlink then file, symlink then directory, hardlink then file (S10, S14)

### edge: file then file

Old: (S07)

New: (S07, S17)

## Deviations

- In the order file `b`, hardlink `a` to `b`, file `a`, the file `a` is kept because hardlinks are materialized last (#1441).
