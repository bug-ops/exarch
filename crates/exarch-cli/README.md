# exarch

[![Crates.io](https://img.shields.io/crates/v/exarch-cli)](https://crates.io/crates/exarch-cli)
[![CI](https://img.shields.io/github/actions/workflow/status/bug-ops/exarch/ci.yml?branch=main)](https://github.com/bug-ops/exarch/actions)
[![codecov](https://codecov.io/gh/bug-ops/exarch/graph/badge.svg?flag=exarch-cli)](https://codecov.io/gh/bug-ops/exarch)
[![License](https://img.shields.io/crates/l/exarch-cli)](LICENSE)

Command-line utility for secure archive extraction and creation. Built on [exarch-core](../exarch-core/), providing memory-safe archive handling with built-in protection against path traversal, zip bombs, and symlink escape attacks.

## Features

- **Secure by default** - All security checks enabled out of the box
- **Path traversal protection** - Blocks `../` escape attempts
- **Zip bomb detection** - Configurable compression ratio limits
- **Symlink/hardlink validation** - Prevents symlink escape attacks
- **Quota enforcement** - File count, total size, and per-file limits
- **Multiple formats** - TAR (gz, bz2, xz, zstd), ZIP, and 7z support
- **Encrypted archives** - Reads password-protected ZIP (AES) and 7z archives with a password that never touches argv or the environment
- **Optional sandbox** - `--sandbox` adds a Linux Landlock backstop on top of the path checks
- **Multiple output modes** - Human-readable and JSON output

## Installation

### From crates.io

```bash
cargo install exarch-cli
```

### From source

```bash
git clone https://github.com/bug-ops/exarch
cd exarch
cargo install --path crates/exarch-cli
```

> [!TIP]
> Use `cargo binstall exarch-cli` for faster installation without compilation.

<details>
<summary>Pre-built binaries</summary>

**Linux / macOS** — run the install script, no Rust toolchain required, checksum-verified:

```bash
curl -fsSL https://raw.githubusercontent.com/bug-ops/exarch/main/scripts/install.sh | sh
```

Installs to `~/.local/bin` (override with `EXARCH_INSTALL_DIR`). On Linux it installs the `gnu` binary with glibc 2.28 or later and the static `musl` binary otherwise.

**Manual download** — get the archive and its `.sha256` checksum from
[GitHub Releases](https://github.com/bug-ops/exarch/releases/latest):

| Platform | Architecture | Download |
|----------|--------------|----------|
| Linux, glibc 2.28+ | x86_64 | [exarch-x86_64-unknown-linux-gnu.tar.gz](https://github.com/bug-ops/exarch/releases/latest) |
| Linux, glibc 2.28+ | aarch64 | [exarch-aarch64-unknown-linux-gnu.tar.gz](https://github.com/bug-ops/exarch/releases/latest) |
| Linux, static (musl) | x86_64 | [exarch-x86_64-unknown-linux-musl.tar.gz](https://github.com/bug-ops/exarch/releases/latest) |
| Linux, static (musl) | aarch64 | [exarch-aarch64-unknown-linux-musl.tar.gz](https://github.com/bug-ops/exarch/releases/latest) |
| macOS | x86_64 | [exarch-x86_64-apple-darwin.tar.gz](https://github.com/bug-ops/exarch/releases/latest) |
| macOS | aarch64 | [exarch-aarch64-apple-darwin.tar.gz](https://github.com/bug-ops/exarch/releases/latest) |
| Windows | x86_64 | [exarch-x86_64-pc-windows-msvc.zip](https://github.com/bug-ops/exarch/releases/latest) |
| Windows | aarch64 | [exarch-aarch64-pc-windows-msvc.zip](https://github.com/bug-ops/exarch/releases/latest) |

After downloading:

```bash
# Linux/macOS
sha256sum -c exarch-*.tar.gz.sha256   # macOS: shasum -a 256 -c
tar -xzf exarch-*.tar.gz
chmod +x exarch
sudo mv exarch /usr/local/bin/

# Windows - extract zip and add to PATH
```

The checksum comes from the same release as the archive, so it detects a damaged download, not a replaced one. Releases after 0.15.0 also carry build provenance:

```bash
gh attestation verify exarch-<version>-<target>.tar.gz -R bug-ops/exarch
```

</details>

> [!IMPORTANT]
> Requires Rust 1.100 or later for building from source.

## Usage

```bash
exarch [OPTIONS] <COMMAND>
```

### Commands

| Command | Description |
|---------|-------------|
| `extract` | Extract archive contents |
| `create` | Create a new archive |
| `list` | List archive contents |
| `verify` | Verify archive security without extracting |
| `completion` | Generate shell completion script (bash, zsh, fish, powershell, elvish) |

### Global Options

| Option | Short | Description |
|--------|-------|-------------|
| `--verbose` | `-v` | Print one line per entry to stderr (name, size, type). Overridden by `--quiet`. |
| `--quiet` | `-q` | Suppress non-error output |
| `--json` | `-j` | Output results in JSON format |
| `--help` | `-h` | Print help |
| `--version` | `-V` | Print version |

## Extract Command

```bash
exarch extract [OPTIONS] <ARCHIVE> [OUTPUT_DIR]
```

### Examples

```bash
# Extract archive to current directory
exarch extract archive.tar.gz

# Extract to specific directory
exarch extract archive.zip /tmp/output

# Extract with JSON output for scripting
exarch extract --json archive.tar.xz | jq '.data.files_extracted'

# Extract with verbose output
exarch extract --verbose archive.tar.gz

# Increase security limits for large archives
exarch extract --max-files 50000 --max-total-size 50G large-archive.tar.gz

# Allow symlinks for trusted archives
exarch extract --allow-symlinks trusted-source.tar

# Atomically replace an existing directory: old content is only removed
# after the new content has been fully extracted and swapped into place
exarch extract --atomic --force archive.tar.gz /var/www/current
```

### Security Options

| Option | Default | Description |
|--------|---------|-------------|
| `--max-files` | 10000 | Maximum number of entries to extract (files, symlinks, hardlinks and directories) |
| `--max-total-size` | 500M | Maximum total extracted size (supports K/M/G/T suffixes, either case) |
| `--max-file-size` | 50M | Maximum single file size (supports K/M/G/T suffixes, either case) |
| `--max-compression-ratio` | 100 | Maximum compression ratio (zip bomb protection); does not apply to solid 7z blocks, which use a fixed 1000x limit |
| `--allowed-extensions` | — | Extract only entries whose extension is in the allowlist (repeatable; comma-separated values accepted; leading dots optional). A hardlink whose target is left out is refused as `SECURITY_VIOLATION` / `LINK_TARGET`; `list` and `verify` do not take this option |
| `--max-path-depth` | 32 | Maximum path depth of an entry, of where it lands through a symlink, and of the names and the `..` of a link target |
| `--banned-component` | `.git`, `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.env` | Banned path component (repeatable; comma-separated values accepted; replaces the default ban list when provided; an exactly empty value `""` allows all) |
| `--allow-absolute-paths` | false | Allow entries with absolute paths (stripped to relative on extraction) |
| `--allow-symlinks` | false | Allow symlinks (within extraction directory) |
| `--allow-hardlinks` | false | Allow hardlinks (within extraction directory); the target must be a file the same run wrote |
| `--allow-solid-archives` | false | Allow solid 7z archives (multiple files compressed as one block) |
| `--zip-consistency` | enforce | `enforce` rejects ZIP archives whose local and central headers disagree, that repeat a name, overlap entries or hide records; `ignore` keeps the central directory interpretation (also accepted by `list` and `verify`) |
| `--tar-sparse` | refuse | `refuse` rejects old GNU sparse TAR entries; `expand` reads one as a regular file of its real size, holes read as zeros (the file is sparse on Linux where the file system supports holes, and takes its full real size on disk elsewhere), when `bsdtar`, Python `tarfile` and the `tar` crate read its map the same way. The real size counts against `--max-file-size` and `--max-total-size` and against nothing else, because a TAR entry has no compressed size to take a ratio against. Other maps, a PAX `size` record on a sparse entry and PAX sparse forms stay refused. Also accepted by `list` and `verify` |
| `--parallel-decode-memory` | 128M | Memory for decoding independent LZMA2 runs of a 7z block ahead on worker threads (K/M/G/T suffixes), or `off` to decode on one thread (also accepted by `verify`). A stock 7-Zip archive has 64 MiB runs and needs about 100 MiB per extra concurrent run; archives with small runs need far less |
| `--decode-reuse` | memory | Where ZIP structure-check output is kept so compressed entries are not decoded twice: `off`, `memory` (up to 256 MiB) or `temp-file` (up to 256 MiB in an unnamed temporary file). No effect with `--zip-consistency ignore` |
| `--allow-world-writable` | false | Allow world-writable files in extracted archives; the umask (022 by default) removes the bit again unless `--preserve-permissions` is set |
| `--preserve-permissions` | false | Set archive file modes exactly instead of reducing them by the umask |
| `--mark-propagation` | never | Copy the archive file's download-origin mark (macOS quarantine attribute, Windows Mark-of-the-Web) onto extracted files: `never` copies nothing, `when-marked` copies it when the archive bears one. A no-op on Linux |
| `--repeated-paths` | keep-first | How an archive that names one path twice is handled (also accepted by `list` and `verify`): `keep-first` keeps the first copy and lets `--force` decide each repeat; `refuse` rejects the archive (`extract`, `list`) or reports it (`verify`) instead. With `--atomic` nothing is left behind |
| `--sandbox` | off | Confine the process with Linux Landlock (Linux 5.19 or newer; also accepted by `list` and `verify`): `off`, `best-effort` (reports the outcome) or `require` (fails with `SandboxNotEnforced` unless fully enforced). Not combinable with `--atomic`. Unless `off`, the parent of the output directory must exist |
| `--force` | false | Overwrite existing files |
| `--atomic` | false | Extract atomically: write to a temp directory and rename into place on success, cleaning up on failure. The destination must be missing or empty (a non-empty one is refused with `OutputExists`). Combined with `--force`, the existing destination is renamed aside first, the new content renamed into its place second, and only once that swap succeeds is the old destination removed — a failure at any point leaves either the old or the new content in place under the destination name. |
| `--include` | — | Act only on entries matching the pattern (repeatable; a component, a `tmp*` prefix, a `*.rs` suffix or a relative path); a pattern that matches no entry is an error. Also accepted by `list` and `verify` |
| `--exclude` | — | Leave out entries matching the pattern (repeatable, same grammar, applied after `--include`; also accepted by `list` and `verify`) |
| `--strip-components` | — | Drop the first N path components of every entry; shorter entries are skipped (also accepted by `list` and `verify`) |
| `--flatten` | false | Land every file directly in the destination under its final name; directories are skipped and links are refused. Conflicts with `--strip-components` (also accepted by `list` and `verify`) |

With `--allow-hardlinks`, a selection also affects hardlink targets. Under `--include`/`--exclude`, a `..` in the target is resolved and the result must be a selected entry. Under `--strip-components`, a target with `..` is refused as `PathTraversal`, and a hardlink to a place where several file or link entries land is refused as ambiguous (`LINK_TARGET`).

> [!CAUTION]
> Only use `--allow-symlinks` and `--allow-hardlinks` with archives from trusted sources. These options can be exploited by malicious archives.

> [!NOTE]
> A TAR extracted into a destination that does not exist yet, under an existing parent directory, is read once and extracted atomically without `--atomic`: a refused archive leaves nothing behind and reports `writes: rolled_back`. A run that writes in place (ZIP, 7z, or an existing destination) keeps the entries it wrote, and removes the directories it created that are still empty; under `--sandbox` on Linux, where the destination is created before confinement, a failed ZIP or 7z run removes it again (the parent is granted empty-directory removal).

> [!IMPORTANT]
> `--atomic --force` rejects a destination that is itself a symlink (or, on Windows, a junction/reparse point) — pass the resolved target path instead. It also refuses `.`, `..`, any directory that contains the working directory or the archive, a filesystem root, and any use of `--include`, `--exclude`, `--strip-components` or `--flatten`. On Unix it also requires read permission on the destination's parent directory (used to pin it by file descriptor for the swap); the destination itself does not need to be readable.

### Occupied Destinations

An entry that would land on something already in the destination is refused with a typed error in every format and on every platform, and the message names the kind of occupant. By default the error is `OutputExists` and lists every conflict. With `--force`, a file or link over an existing symlink is refused as `SECURITY_VIOLATION` / `EXISTING_SYMLINK` ("refusing to replace the existing symlink at <entry>"), because a symlink is never replaced in place; a file over a directory, a directory over a file and an entry below a file stay `OutputExists`. With `--json`, `error.conflicts` is an array of `{path, occupant, role}` objects (`role` is `landing` or `parent`) and an error about a symlink carries `error.by`, telling who made it. Without `--atomic`, an occupied path that extraction would meet first is reported ahead of a later refusal such as a quota.

An archive path that is not a regular file (a FIFO, a pipe, a directory, a device) is refused at once with `SourceNotAccessible` instead of blocking.

### Sandbox

```bash
exarch extract --sandbox best-effort archive.tar.gz out/
exarch extract --sandbox require archive.tar.gz out/
```

`--sandbox` restricts the process with Linux Landlock so that a bug in a parser cannot write outside the destination. `best-effort` never fails the run and reports what the kernel enforced; `require` stops with `SandboxNotEnforced` (exit 1) before any entry is read unless the confinement is complete, and always does off Linux. Full enforcement needs Landlock ABI v3 (Linux 6.2); Linux 5.19 enforces part of it. `--json` adds a top-level `sandbox` object that says what was enforced. `create` does not accept the flag.

With either mode, `extract` needs the parent of the output directory to exist, on every platform and for every format; a missing one is refused before anything is created (`mkdir -p` it first, or leave `--sandbox` off).

## Encrypted Archives

`extract`, `list` and `verify` read password-protected ZIP archives (WinZip AES-128/192/256) and 7z archives (AES-256, content or header). The password is never an argument value or an environment variable, so it cannot leak through `ps`, shell history or `/proc/<pid>/environ`. Give it through exactly one of:

| Flag | Source |
|------|--------|
| `--password-file <PATH>` | The first line of a regular file, at most 1 KiB; on Unix the file must not be readable by group or others (`chmod 600`) |
| `--password-fd <N>` | The first line read from an inherited file descriptor (Unix), for example `--password-fd 3 3< secret.txt`; read from the descriptor's current offset |
| `--password-prompt` | A no-echo prompt on the terminal; without a terminal it fails instead of waiting |

```bash
exarch extract --password-file ~/.secrets/archive.pw backup.zip out/
exarch list --password-prompt backup.7z
```

A password for an archive that is not encrypted is ignored. Without a password, `list` shows a ZIP's entries (encrypted entries are not decrypted; `verify --check-integrity` reports them as unverified with reason `encrypted`), and `extract` refuses with `SECURITY_VIOLATION` / `ENCRYPTED` before it writes anything. A wrong password and tampered data are different errors (`wrong_password`, `authentication_failed`, `wrong_password_or_corrupt`); a 7z password that is not UTF-8 text is refused as `unusable_password`. `list -l` marks every encrypted entry `(encrypted)` and `list --json -l` carries `"encrypted": true|false` on every entry, with or without a password. ZipCrypto, the legacy ZIP cipher, and 7z raw-key mode are refused as too weak. Solid 7z archives stay refused whether or not they are encrypted.

Key derivation is bounded: a 7z may not cost more than `max_kdf_work` (default 2^27 SHA-256 rounds, a library setting with no CLI flag). 7z keys are held per operation (the 32-byte keys are zeroized on drop); the raw `sevenz_rust2::Password` copies inside the decode view are not wiped.

## Create Command

Create archives from files and directories:

```bash
exarch create [OPTIONS] <OUTPUT> <SOURCES>...
```

### Examples

```bash
# Create tar.gz from directory
exarch create backup.tar.gz ./src

# Create from multiple sources
exarch create project.tar.gz src/ Cargo.toml README.md

# Create ZIP with maximum compression
exarch create -l 9 archive.zip ./data

# Exclude patterns
exarch create backup.tar.gz ./project --exclude "*.log" --exclude "target/"

# Include hidden files
exarch create backup.tar.gz ./project --include-hidden

# Overwrite existing archive
exarch create -f backup.tar.gz ./src

# Compress ZIP entries on four threads
exarch create --threads 4 archive.zip ./data
```

### Create Options

| Option | Short | Description |
|--------|-------|-------------|
| `--compression-level` | `-l` | Compression level (1-9, default: 6) |
| `--follow-symlinks` | | Follow symbolic links |
| `--include-hidden` | | Include hidden files |
| `--exclude` | `-x` | Exclude pattern (repeatable) |
| `--strip-prefix` | | Strip path prefix; a file whose name the prefix empties fails with `InvalidConfiguration` |
| `--max-file-size` | — | Skip source files larger than this threshold (supports K/M/G/T suffixes) |
| `--preserve-permissions` | true | Store Unix permissions in the archive; pass `--preserve-permissions=false` for a portable archive |
| `--threads` | | Compress ZIP entries on up to N threads; the archive bytes do not change and other formats ignore it (default: one thread) |
| `--force` | `-f` | Overwrite existing file |
| `--quiet` | `-q` | Suppress output |
| `--json` | | Output JSON format |

> [!NOTE]
> The text summary shows the symlink count only with `--verbose`. TAR keeps modification times before 1970; ZIP stores them as 1980-01-01. An existing output inside a source is not archived into itself, also when it is spelled in another case on a case-insensitive filesystem (on Linux only if the output is not hard-linked).

> [!NOTE]
> Two sources that would produce the same entry name (for example `create out.tar c1 c2` where both hold `same.txt`) are refused before anything is written. The archive is byte-identical across runs: sources are walked in file-name order and ZIP entries carry the source modification time. A source that changes while it is archived fails with `SourceChanged`, and FIFOs, sockets and devices are skipped.

> [!TIP]
> Archive format is detected from the output file extension. Supported formats: `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, `.zip`. A bare `.gz`, `.bz2`, `.xz` or `.zst` output name is refused as an unknown format; use the `.tar.*` form or a short alias (`.tgz`, `.tbz2`, `.txz`, `.tzst`).

> [!CAUTION]
> Since v0.4.0, `create` rejects ZIP-family alias extensions (`.apk`, `.jar`, `.whl`, `.epub`, `.war`, `.ear`, `.aab`, `.ipa`, `.appx`, `.msix`, `.vsix`, `.nbm`) when format inference is left to the file extension. These containers require extra structure (signing, manifests, ordering) that exarch doesn't produce.

## List Command

List archive contents without extracting:

```bash
exarch list [OPTIONS] <ARCHIVE>
```

| Option | Description |
|--------|-------------|
| `--long`, `-l` | Show detailed file information; the total counts all entries. With `--json`, `modified` is seconds since the Unix epoch, negative before 1970 |
| `--human-readable`, `-H` | Show sizes in human-readable format (requires `--long`) |
| `--read-link-targets` | Read 7z symlink targets, which decodes the blocks that hold them; without it a 7z link shows `(target not read)` |
| `--destination <DIR>` | Destination `extract` would write to. Only matters together with a selection flag, and only on a volume without file ids (Windows), where a repeated name spelled differently is previewed as `[refused]` instead of `duplicate`; elsewhere it only checks that the path resolves. Nothing is created |
| `--zip-consistency` | `enforce` (default) rejects ZIP archives whose headers disagree; `ignore` keeps the central directory interpretation |
| `--tar-sparse` | `refuse` (default) rejects old GNU sparse TAR entries; `expand` lists them with their real size. Listing an entry reads only its archived bytes |
| `--include`, `--exclude`, `--strip-components`, `--flatten` | Preview what `extract` would do: each entry is annotated `[lands at <path>]` or `[skipped: <kind>]`, and `--json` adds a `disposition` per entry |
| `--max-files`, `--max-total-size`, `--max-file-size` | Limits applied while listing. Hardlink copies are counted as an extraction without `--force` would make them |
| `--repeated-paths`, `--sandbox`, `--password-file`, `--password-fd`, `--password-prompt` | Same as `extract` |
| `--allow-solid-archives` | Allow solid 7z archives (higher memory usage during listing) |
| `--json`, `-j` | Output results in JSON format |

## Verify Command

Check archive security before extraction. By default payload checksums are not verified and `Integrity` is reported as `SKIPPED`; add `--check-integrity` to decode the payload and verify them:

```bash
exarch verify [OPTIONS] <ARCHIVE>
```

### Examples

```bash
# Report any security warnings
exarch verify archive.tar.gz

# Treat warnings as errors (exit 3 on warnings, exit 1 on failure)
exarch verify --strict archive.tar.gz

# Also decode the payload to verify checksums (Integrity: OK, FAILED or INCOMPLETE)
exarch verify --check-integrity archive.zip

# Treat an incomplete integrity check as an error (exit 3)
exarch verify --check-integrity --strict archive.7z

# Verify with JSON output for scripting
exarch verify --json archive.tar.gz | jq '.data.status'
```

### Verify Options

| Option | Description |
|--------|-------------|
| `--strict` | Exit with code 3 if the report contains warnings (e.g. setuid, setgid or sticky bits, world-writable files; ZIP and 7z modes are reported like TAR). Without this flag, warnings result in exit 0. |
| `--check-integrity` | Decode the payload to its end to verify checksums and codec framing. Integrity is `INCOMPLETE` when part of it could not be verified (budget, resource limit, solid 7z without `--allow-solid-archives`, TAR without an end-of-archive marker); exit code 0 does not mean integrity `OK`, use `--strict` to exit 3 |
| `--decompression-budget` | Extra bytes `--check-integrity` may decode beyond listing (default 500M, independent of `--max-total-size`); requires `--check-integrity` |
| `--max-files` | Maximum number of entries to scan |
| `--max-total-size` | Maximum total archive size to scan |
| `--max-file-size` | Maximum size of any single entry |
| `--allow-symlinks` | Allow symlinks that resolve within the extraction directory (same as `extract`) |
| `--allow-hardlinks` | Allow hardlinks that resolve within the extraction directory (same as `extract`); `verify` and `list` give the same link verdict as `extract` |
| `--allow-solid-archives` | Allow solid 7z archives during verification |
| `--zip-consistency` | `enforce` (default) reports ZIP structure that different readers interpret differently as issues; `ignore` raises no structural issue |
| `--tar-sparse` | `refuse` (default) rejects old GNU sparse TAR entries; `expand` verifies them as regular files of their real size, reading only their archived bytes |
| `--parallel-decode-memory` | Memory for decoding 7z LZMA2 runs ahead on worker threads with `--check-integrity` (default 128M, K/M/G/T suffixes), or `off` (same as `extract`) |
| `--repeated-paths`, `--sandbox`, `--password-file`, `--password-fd`, `--password-prompt` | Same as `extract` |
| `--json` | Output results in JSON format |

> [!TIP]
> Use `--strict` in CI pipelines to fail on archives with suspicious permissions or other non-fatal anomalies.

## Shell Completion

Generate completion scripts for your shell:

```bash
# bash
exarch completion bash > /usr/local/etc/bash_completion.d/exarch

# zsh
exarch completion zsh > ${fpath[1]}/_exarch

# fish
exarch completion fish > ~/.config/fish/completions/exarch.fish

# PowerShell
exarch completion powershell | Out-String | Invoke-Expression

# elvish
exarch completion elvish > ~/.config/elvish/lib/exarch.elv
```

## Output Modes

### Human-readable (default)

```
Extraction complete
  Files extracted: 1,523
  Directories: 87
  Total size: 42.3 MB
```

### JSON output (`--json`)

```json
{
  "operation": "extract",
  "status": "success",
  "data": {
    "files_extracted": 1523,
    "directories_created": 87,
    "symlinks_created": 0,
    "bytes_written": 44396032,
    "files_skipped": 0,
    "skipped_by_kind": {},
    "skipped_sample": [],
    "duration_ms": 842,
    "warnings": []
  }
}
```

`files_skipped`, `skipped_by_kind` and `skipped_sample` are populated whenever entries are skipped
without failing the extraction — e.g. `--allowed-extensions` rejecting entries by extension, or a
later entry of the archive that repeats an earlier path (skipped as a duplicate by default; `--force`
overwrites it instead). `warnings` holds other conditions. A file that was already in the destination
before the run is not skipped: it is refused with an `OutputExists` error that lists every conflict in
`error.conflicts` (`--force` replaces it).

```json
{
  "files_skipped": 2,
  "skipped_by_kind": {
    "extension_not_allowed": 2
  },
  "skipped_sample": [
    {"kind": "extension_not_allowed", "path": "a.bin"},
    {"kind": "extension_not_allowed", "path": "b.bin"}
  ]
}
```

A failed operation prints an error envelope. For a `SecurityViolation` that a `SecurityConfig` setting would admit, `error.relaxable_by` names that setting (the field is absent otherwise):

```json
{
  "operation": "extract",
  "status": "error",
  "error": {
    "kind": "SecurityViolation",
    "message": "Security violation while processing 'archive.tar': operation denied by security policy: symlinks not allowed",
    "hint": "If this archive is from a trusted source, pass --allow-symlinks.",
    "sub_code": "LINK_POLICY",
    "relaxable_by": "symlinks"
  }
}
```

When an error has `sub_code` `TAR_AMBIGUITY` (a TAR header that tools read differently), `error.tar_refusal` says why the header was refused: `MALFORMED`, `AMBIGUOUS`, `UNSUPPORTED`, `METADATA_LIMIT` or `SPARSE_OPT_IN`. The field is absent for every other error, and the Python and Node bindings report the same values.

> [!TIP]
> Use JSON output with `jq` for scripting: `exarch extract --json archive.tar.gz | jq '.data.files_extracted'`

## Interrupting

`extract` and `create` treat SIGINT and SIGTERM as a cancelled run: they stop at the next entry, discard their staging entry and exit with status 130 (SIGINT) or 143 (SIGTERM), ending by the signal itself. A second signal exits at once with a hint naming anything left behind; under `--json` one `Cancelled` error document is written.

## Security

exarch is designed with security as a primary concern, protecting against common archive vulnerabilities:

| Vulnerability | Protection |
|--------------|------------|
| **Path traversal** (CVE-2025-4517) | Blocks `../` and absolute paths by default |
| **Symlink escape** (CVE-2024-12905) | Validates symlink targets stay within extraction dir |
| **Hardlink attacks** (CVE-2025-48387) | Validates hardlink targets; a target must be a file the same run wrote |
| **Zip bombs** (42.zip) | Configurable compression ratio limit (default: 100:1) |
| **Resource exhaustion** | File count and size quotas |
| **Permission escalation** | Permission sanitization by default |

> [!NOTE]
> All security checks are enabled by default. Use `--allow-*` flags only for trusted archives.

## Supported Formats

| Format | Extension | Extract | Create | List | Verify |
|--------|-----------|:-------:|:------:|:----:|:------:|
| TAR | `.tar` | ✅ | ✅ | ✅ | ✅ |
| TAR + gzip | `.tar.gz`, `.tgz` | ✅ | ✅ | ✅ | ✅ |
| TAR + bzip2 | `.tar.bz2`, `.tbz2` | ✅ | ✅ | ✅ | ✅ |
| TAR + xz | `.tar.xz`, `.txz` | ✅ | ✅ | ✅ | ✅ |
| TAR + zstd | `.tar.zst`, `.tzst` | ✅ | ✅ | ✅ | ✅ |
| ZIP | `.zip` | ✅ | ✅ | ✅ | ✅ |
| ZIP-family | `.jar`, `.war`, `.ear`, `.nar`, `.nbm`, `.apk`, `.aab`, `.ipa`, `.appx`, `.msix`, `.whl`, `.vsix`, `.xpi`, `.epub` | ✅ | — | ✅ | ✅ |
| 7z | `.7z` | ✅ | — | ✅ | ✅ |

> [!NOTE]
> 7z creation is not yet supported. Solid 7z archives are rejected for security reasons. Password-protected ZIP (WinZip AES) and 7z archives are read with `--password-file`, `--password-fd` or `--password-prompt`; see [Encrypted Archives](#encrypted-archives).

## Development

```bash
# Build
cargo build -p exarch-cli

# Run tests
cargo nextest run -p exarch-cli

# Run CLI directly
cargo run -p exarch-cli -- extract tests/fixtures/sample.tar.gz

# Check formatting and lints
cargo +nightly fmt --all -- --check
cargo clippy -p exarch-cli -- -D warnings
```

## Roadmap

- [x] **Phase 1**: Foundation - CLI parsing, error handling, output formatting
- [x] **Phase 2**: Archive creation functionality
- [x] **Phase 3**: List and verify commands
- [x] **Phase 4**: Progress bars, shell completions, per-entry verbose output
- [ ] **Phase 5**: Distribution (Homebrew, apt, releases)

## Related Crates

- [exarch-core](../exarch-core/) - Core extraction library
- [exarch-python](../exarch-python/) - Python bindings
- [exarch-node](../exarch-node/) - Node.js bindings

## License

Licensed under MIT OR Apache-2.0 - see [LICENSE-MIT](../../LICENSE-MIT) or [LICENSE-APACHE](../../LICENSE-APACHE).
