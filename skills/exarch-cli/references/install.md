# Install without cargo

Use when `cargo` is unavailable or on Windows. Verify the checksum before extracting.

## Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/bug-ops/exarch/main/scripts/install.sh | sh
```

Checksum-verified; installs to `~/.local/bin` (override with `EXARCH_INSTALL_DIR`). It installs the latest release; `EXARCH_VERSION` pins one, without the `v` (`curl -fsSL <url> | EXARCH_VERSION=0.15.0 sh`). On Linux it takes the `gnu` binary when the system has glibc 2.28 or later and the static `musl` binary otherwise (Alpine, older glibc). It installs only a binary that runs; an existing `exarch` stays as it is when it does not. Releases up to 0.15.0 have no `musl` binary and their `gnu` binaries need glibc 2.34: use `cargo install exarch-cli` there.

If the script cannot run (restricted shell), download `exarch-<version>-<target>.tar.gz` and its `.sha256` from GitHub Releases (`https://github.com/bug-ops/exarch/releases`). `<target>` is one of `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (glibc 2.28 or later), `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (static, any Linux), `x86_64-apple-darwin`, `aarch64-apple-darwin`.

```bash
sha256sum -c exarch-<version>-<target>.tar.gz.sha256   # macOS: shasum -a 256 -c
tar -xzf exarch-<version>-<target>.tar.gz
```

Releases after 0.15.0 also carry build provenance, which a checksum from the same release cannot replace: `gh attestation verify <archive> -R bug-ops/exarch`.

## Windows

No install script. Download `exarch-<version>-x86_64-pc-windows-msvc.zip` (or `aarch64-pc-windows-msvc`) and its `.sha256` from the same releases page, then in PowerShell:

```powershell
(Get-FileHash exarch-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash
# compare case-insensitively with the .sha256 file, then:
Expand-Archive exarch-<version>-x86_64-pc-windows-msvc.zip -DestinationPath .
```

`CertUtil -hashfile <zip> SHA256` is a cmd-only alternative to `Get-FileHash`.
