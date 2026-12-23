---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-23
status: done
related:
  - "[[021-create-staging-and-output-policy/spec]]"
---

# Delta: link verdict batch

> [!info] Merged into [[021-create-staging-and-output-policy/spec]] on 2026-12-23.

## ADDED

- edge rows: An evicted directory, or a path component above it, replaced before its remaining entries are read (Unix) | `SourceChanged`, nothing published (FR-058, #1462)

## MODIFIED

### FR-058

Old: the walk costs one descriptor per depth level (two with `follow_symlinks`), so a tree deeper than the descriptor limit allows (about 250 levels at the macOS default soft limit) fails closed with a source error naming the path;

New: on Unix the walk keeps at most 64 directories open (a level of a followed walk can use two descriptors), so a tree deeper than the descriptor limit is archived; a directory closed early is reopened by path with `DIRECTORY|NONBLOCK|CLOEXEC`, plus `NOFOLLOW` below the root when links are not followed (the root is reopened through a link the caller named with a trailing slash), and accepted only when its identity is verifiably the one recorded for it (an unknown identity is refused, `SourceChanged`); device and inode do not pin an evicted directory for good, since its inode can be reused; a closed directory past `PATH_MAX` with unread entries fails as `SourceNotAccessible` "File name too long" and nothing is published, because `walkdir` itself opens the children of an evicted directory by path (#1462);

### FR-058

Old: (unchanged text; a clause is appended)

Added: the walk takes one stat of its root (a second one only for a followed link), a root the cursor yields as a non-directory is `SourceChanged` and never an empty archive, and a link source spelled with a trailing slash archives the directory also with links not followed (#1477)

### Edge row: deep tree

Old: | A source tree deeper than the process descriptor limit allows (Unix) | A source error naming the path, nothing published (FR-058, #1423) |

New: | A source tree deeper than the process descriptor limit allows (Unix) | Archived; past `PATH_MAX` a closed directory with unread entries is `SourceNotAccessible` "File name too long", nothing published (FR-058, #1462) |
