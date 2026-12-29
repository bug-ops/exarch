# create: full reference

`exarch create <OUTPUT> <SOURCE>...`. The format comes from the `OUTPUT` extension (case-insensitive): `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz`/`.tbz2`, `.tar.xz`/`.txz`, `.tar.zst`/`.tzst`, `.zip`. Any other name, a bare `.gz`, `.bz2`, `.xz` or `.zst` included, fails `UnknownFormat` (exit `1`, nothing written). Common flags are in `SKILL.md`.

## Flags

| Flag | Default | Notes |
|---|---|---|
| `-f, --force` | off | Replace `OUTPUT`. The archive is written to a temp file in `OUTPUT`'s directory (must be writable) and renamed when complete, so a failed run leaves the previous archive untouched; a replaced file keeps its permission bits. Without it an existing `OUTPUT` fails `OutputExists` (exit `1`). A directory, FIFO, or device as `OUTPUT` is refused even with `--force` (`InvalidConfiguration`, setting `output_path`). The output is never archived into itself, also when `OUTPUT` differs only in letter case from the existing file on a case-insensitive filesystem. Exceptions that match the exact name only: on Linux an existing output with more than one hard link, on Windows a volume that reports no file identity; there, spell `OUTPUT` as on disk or keep it outside the sources. |
| `-l, --compression-level <1-9>` | 6 | Outside 1-9 (negative or beyond 64 bits included) is `InvalidCompressionLevel`, exit `1`, message `Invalid compression level: must be 1-9, got -1` (`got an out-of-range integer` beyond 64 bits); text that is not a whole number is a usage error (exit `2`). |
| `-x, --exclude <PATTERN>` | `.git`, `.DS_Store`, `*.tmp` | Repeatable; grammar below. Applies only to entries found by walking a source directory: a file named as a source is archived even if a pattern matches it. Counted in `skipped_by_kind.excluded`. |
| `--strip-prefix <PREFIX>` | none | Strip a path prefix from entry names. A prefix that matches no entry is ignored without a warning. A file whose whole name the prefix removes fails `InvalidConfiguration` (setting `strip_prefix`, exit `1`, no archive), whether the file is named or found by the walk, also when it is over `--max-file-size` or special. |
| `--include-hidden` | off | Include dotfiles. Otherwise hidden files are skipped and a hidden directory below a source directory is skipped whole (counted once in `skipped_by_kind.hidden`). A hidden directory given as a source, and a source file given directly, are archived regardless. With `--follow-symlinks` a link is judged by its own name. |
| `--follow-symlinks` | off | Store target contents, not the link. |
| `--max-file-size <BYTES>` | none | Skip larger source files, including a file that grew past the limit after the walk (`over_max_file_size`, TAR and ZIP); `0` refused (`InvalidConfiguration`). |
| `--preserve-permissions[=true\|false]` | true | `=false` gives a portable archive. |
| `--threads <N>` | 1 | ZIP only, other formats ignore it. Compresses entries on up to `N` worker threads, capped at the number of available cores; `0` or a non-number is a usage error (exit `2`). The archive is byte-identical for every `N`. Files over 8 MiB are streamed on the main thread. |

On Unix the walk of a source directory is descriptor-relative. Tree depth is not bounded by the process descriptor limit, since the walk keeps a bounded number of directories open; a very low `ulimit -n` can still fail `SourceNotAccessible` (`Too many open files`). Nesting past the host path length limit can fail `SourceNotAccessible` (`File name too long`). A failed run leaves no archive. A source spelled `.` or `..` works (`create x.tar .` archives the directory's contents).

Missing or unreadable sources fail with `SourceNotFound` / `SourceNotAccessible` (message names the path and OS error); no archive is left behind.

FIFOs, sockets and devices in a source are not archived and not opened: each is counted in `skipped_by_kind.special_file`; `skipped_sample` paths name the archive entry (after `--strip-prefix`), not the source path (with `--follow-symlinks`, also a link to one). A source that stops matching what the walk saw (replaced by a link or another file type, or grown or shrunk while copied) fails the run with `SourceChanged`; no archive is left behind. A link is never followed to open a source unless `--follow-symlinks` is set.

## Summary and timestamps

- The text summary shows `Symlinks: N` only with `--verbose`; `--json` always has `symlinks_added`.
- TAR keeps a modification time before 1970 (PAX `mtime` record, whole seconds). ZIP cannot: its dates start at 1980, and earlier times are stored as 1980-01-01.

## Exclude grammar

- `*`: any run of bytes within one component. `?`: exactly one byte (`caf?` does not match `café`). `[a-c]`, `[0-9]`: one byte from a positive ASCII class (range ends in `0-9`, `a-z`, or `A-Z`). `**` as a whole component: any number of components, none included.
- Matching is case-sensitive, on raw bytes; `\` is a separator, not an escape.
- No `/` in the pattern (`node_modules`, `*.log`): matches any path component, excluding that directory and everything below it. A `/` anywhere (`build/out`, `target/`, `./x`, `build/**`): anchored at the archive root; everything below a match is excluded. The archive path has no leading source-directory name: for source `src` write `c/**/*.rs`, not `src/c/**/*.rs`.
- `**` and `./**` alone, or a bare `*`, exclude everything.
- Refused as `InvalidConfiguration` (setting `exclude_pattern`, exit `1`, no archive written): `{}` alternation, `**` glued to other characters, leading `!`, negated/POSIX/non-ASCII classes, unterminated classes, ranges outside `0-9`/`a-z`/`A-Z`, commas, leading/trailing Unicode whitespace or control characters (no-break space included), a `..` component or a pattern that is only `.`, absolute paths or drive prefixes, empty, over-long, or NUL-containing values.
- Quote patterns so the shell does not expand them.

## Overwrite defaults differ between front ends

The CLI refuses an existing `OUTPUT` without `--force`. The Node and Python bindings default `overwrite` to `true` (`overwrite: false` / `overwrite=False` to refuse). All front ends write through a staged temp file and rename.

## Symlinks

With `--follow-symlinks` off, a symlink passed directly as a source is archived as a link in TAR; ZIP has no link entry, so it is skipped (`symlink_unsupported`). With it on, TAR and ZIP store the target's content; a directory symlink walks the entire target tree.

## ZIP ratio warning

A ZIP entry compressing beyond 100x is refused by default `extract`/`verify` as a zip bomb, while the same data in a `.tar.gz` extracts. `create` of a `.zip` therefore adds a warning (`data.warnings` object `kind` `zip_ratio_over_default_limit` with `entries`, `limit`, `needed_ratio`). Extract or verify that archive with `--max-compression-ratio` at least `needed_ratio`. Only a path create is scanned.

## Name collisions

Two sources producing the same entry name are refused before writing, for TAR and ZIP: `InvalidConfiguration`, setting `source_paths`, hint `Rename or exclude one of the colliding sources, or strip a different prefix.`, exit `1`, no output left. A directory source contributes its contents only, so `create out c1 c2` collides on equal file names. Comparison is case-sensitive. ZIP directory entries carry the source directory's mode like TAR.

If the archive is published but its directory cannot be synced, `create` still succeeds and adds a `directory_not_synced` warning (not raised on Windows/WASI).

## Refused outputs

- 7z: extract-only (`InvalidConfiguration`, setting `creation_format`).
- ZIP-family extensions with extra semantics: `.jar`, `.war`, `.ear`, `.nar`, `.nbm`, `.apk`, `.aab`, `.ipa`, `.appx`, `.msix`, `.whl`, `.vsix`, `.xpi`, `.epub` (`InvalidConfiguration`, setting `creation_format`, exit `1`, no file). Use plain `.zip`; the CLI has no flag that forces the format.
