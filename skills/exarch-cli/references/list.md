# list: full reference

`exarch list <ARCHIVE>`.

## Flags

| Flag | Default | Notes |
|---|---|---|
| `-l, --long` | off | Per-entry type, size, mode, timestamps, link targets. Sizes count regular files only (links and directories show `0`). Text ends with `Total: N entries, SIZE`; `N` counts directories and links too. With `--json`, `modified` is whole seconds since the Unix epoch, negative before 1970, absent when the archive stores no time. |
| `-H, --human-readable` | off | Text mode only; requires `--long` (`-H` alone is exit `2`). `--json` always emits raw bytes. |
| `--max-files` / `--max-total-size` / `--max-file-size` | 10000 / 500 MiB / 50 MiB | Hard limits; `QuotaExceeded` past them, never truncation. Entries that `extract --allowed-extensions` skips still count toward `--max-files`, but not toward size limits. With `--allow-hardlinks`, each hardlink `extract` would create in an empty destination also counts the size of its target toward `--max-total-size`, as `extract` copies it. `list` and `verify` model the default keep-first handling of a repeated name (no `--force`), so they can refuse such an archive for size although `extract --force` accepts it. |
| `--max-compression-ratio` | 100 | Accepted and validated, but `list` does not judge ZIP or 7z entry ratios: a zip bomb is listed with exit `0`. Use `verify` for that verdict. |
| `--allow-solid-archives` | off | List solid 7z (higher memory). |
| `--allow-symlinks` / `--allow-hardlinks` | off | As `extract`: they set the link dispositions of the [selection preview](#selection-preview), so a link shows `[refused]` unless `extract` with the same flags would place it. `--allow-symlinks` implies `--read-link-targets`. |
| `--read-link-targets` | off | Read 7z symlink targets (decodes the blocks that hold them, in a large solid block most of the archive). Otherwise `link_target` state is `unread`. TAR and ZIP always show targets. |
| `--destination <DIR>` | none | Destination `extract` would write to. It only affects the [selection preview](#selection-preview), so it changes nothing without a selection flag. With one, on a volume that reports no file ids (Windows without `FileIdInfo`) a differently spelled repeat of a name (`x` then `X`) shows `[refused]` instead of `duplicate`, as `extract` refuses it; on every other volume the output is unchanged. `list` probes the volume of the nearest existing ancestor and creates nothing, only when a selection flag is given. A path that cannot be resolved (for example below a file) then fails `list` before the archive is read, with `IoError` (`io_kind` such as `NotADirectory`) naming the destination, exit `1`; without a selection flag the destination is ignored and never fails the listing. |
| `--zip-consistency <enforce\|ignore>` | enforce | Under `enforce` an ambiguous ZIP fails `ZipInconsistency` instead of being listed. |
| `--tar-sparse <refuse\|expand>` | refuse | TAR only. Under `expand` a sparse entry is listed with its real size, which counts against the size limits; reading the archive costs its archived bytes, not the holes. See [formats.md](formats.md). |
| `--repeated-paths <keep-first\|refuse>` | keep-first | Under `refuse` a TAR or 7z repeat shows `refuse` in its `disposition` (also without a selection flag) instead of `skip`/`duplicate`. A ZIP that repeats a name fails `list` with `SecurityViolation` `REPEATED_PATH` (exit `1`). |
| `--sandbox`, `--password-file` / `--password-fd` / `--password-prompt` | as `extract` | See [extract.md](extract.md). Encrypted entries are listed without a password and marked (see [Encrypted entries](#encrypted-entries)); an encrypted 7z header fails `password_required`. |
| `--include`, `--exclude`, `--strip-components`, `--flatten` | off | Same grammar as `extract` ([extract.md](extract.md)). |

## Selection preview

Under any selection flag `list` shows what extraction would do:

- Text: `  [lands at <path>]` (written under another name), `  [skipped: <kind>]` (`not_selected`, `stripped_away`, or `duplicate`), or `  [refused]`. `list` has no `--allowed-extensions`, so it does not preview the allowlist.
- `--json`: each entry gets `disposition`: `{"action": "extract", "landing": "x.txt"}`, `{"action": "skip", "kind": "not_selected"}`, or `{"action": "refuse"}`.
- `duplicate` marks a file, symlink or hardlink entry whose name an earlier file or symlink entry took. It models default extraction, which skips it (`--force` replaces the file instead). A symlink is a duplicate only on hosts that create symlinks (Unix; elsewhere every symlink is `refuse`, as `extract` fails with it) and only when its target was read and validated: TAR and ZIP targets always are, 7z targets only with `--read-link-targets` or `--allow-symlinks`. An unread target stays `refuse`.
- `refuse` marks an entry that validation refuses or extraction cannot place (for example `f/g` below a file entry `f`, or a file `d` after `d/g` made the directory `d`). `list` reports and does not judge: it still exits `0` while `extract` fails and `verify` reports the issue.
- An entry that would land below a file or dangling symlink of the archive is `refuse`, selected or not; the preview does not inspect what is already in the destination.
- A selected link that escapes the destination or cannot be resolved is `refuse`, as is a selected hardlink whose target is missing, escapes, is a directory, is not extracted (unselected or stripped away), or lands where several entries land (for example after `--strip-components`), as `extract` and `verify` refuse it. A left-out or stripped-away link is not judged: it shows `skip` even when its target escapes or is not in the archive. A 7z link whose target cannot be decoded (for example a solid archive without `--allow-solid-archives`) does not fail the listing: its `link_target` state is `unreadable` and its disposition `refuse`.
- With default selection (link flags alone do not count as a selection) neither suffix nor field appears. `total_entries` and `total_size` still count every entry. An include matching nothing fails `list` like `extract`.

## Link targets

A symlink or hardlink target past the host name limits fails `list` with `IoError` (`file name too long`), in TAR, ZIP and 7z, as `verify` and `extract` report it, ahead of every other target check. A hardlink target under a selection is judged as mapped (see [extract.md](extract.md)). If the link flag for that kind is off, `list` fails on such a target with `SecurityViolation` `LINK_POLICY` instead. A left-out link does not fail. A symlink target is checked only when a component past 255 bytes is looked up at a path the archive holds (`d` a directory entry, target `d/<300 bytes>`); below a name the archive lacks (`nope/<300 bytes>`) it is accepted. A 7z target counts only once read (`--read-link-targets` or `--allow-symlinks`).

With `--json -l`, each symlink/hardlink entry has a `link_target` object tagged by `state`: `{"state": "recorded", "path": "..."}`, or without a path `missing`, `unread` (7z, not decoded), `unreadable`, `{"state": "oversized", "bytes": N}`. Files and directories have no `link_target` key. Text `list -l` prints `(target missing)`, `(target not read)`, `(target unreadable)`, `(target too long: N bytes)`.

## Encrypted entries

An entry whose data is encrypted (a ZIP entry with the encryption flag, every file of a 7z AES block) is marked, whether or not a password was given. A directory, an empty 7z file and every TAR entry are not. With `-l`, text appends `  (encrypted)` to the entry's line; with `--json -l`, every entry has `"encrypted": true|false` (always present).

## Failure modes

- A TAR entry that is not a file, directory, or link (FIFO, device, undefined typeflag such as GNU `V`, `M`, `D`) fails `list`, `verify`, and `extract` alike: `SecurityViolation`, exit `1`.
- Ambiguous TAR/ZIP structure and unsupported entries: see [formats.md](formats.md).
- Entry names with control or invisible characters are escaped in text output; use `--json` for exact paths ([json-output.md](json-output.md)).
