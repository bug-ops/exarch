"""Tests for scripts/install.sh against stand-ins for `curl`, `getconf` and `uname`."""

from __future__ import annotations

import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

INSTALL_SH = Path(__file__).parents[2] / "scripts" / "install.sh"
VERSION = "1.2.3"

UNAME = """#!/bin/sh
if [ "$1" = -s ]; then echo "$STUB_OS"; else echo "$STUB_ARCH"; fi
"""

# A musl system has no GNU_LIBC_VERSION; an empty STUB_GLIBC stands for it.
GETCONF = """#!/bin/sh
[ "$1" = GNU_LIBC_VERSION ] && [ -n "$STUB_GLIBC" ] || exit 1
echo "glibc $STUB_GLIBC"
"""

# Serves the files of STUB_ASSETS by the last URL segment and fails like
# `curl -f` for any other, recording each URL.
CURL = f"""#!{sys.executable}
import os, shutil, sys
from pathlib import Path

args = sys.argv[1:]
url = args[-1]
with Path(os.environ["STUB_LOG"]).open("a") as log:
    log.write(url + "\\n")
if url.endswith("/releases/latest"):
    print('  "tag_name": "v{VERSION}",')
    sys.exit()
asset = Path(os.environ["STUB_ASSETS"], url.rsplit("/", 1)[1])
if not asset.is_file():
    sys.exit(22)
shutil.copyfile(asset, args[args.index("-o") + 1])
"""


def binary(label: str, *, runs: bool = True) -> str:
    return f"#!/bin/sh\necho '{label}'\n" if runs else "#!/bin/sh\nexit 126\n"


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class InstallScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.stubs = root / "stubs"
        self.assets = root / "assets"
        self.install_dir = root / "bin"
        self.log = root / "urls.log"
        for path in (self.stubs, self.assets):
            path.mkdir()
        for name, text in (("uname", UNAME), ("getconf", GETCONF), ("curl", CURL)):
            stub = self.stubs / name
            stub.write_text(text, encoding="utf-8")
            stub.chmod(0o755)

    def release(self, target: str, content: str, *, checksum: str | None = None) -> None:
        name = f"exarch-{VERSION}-{target}"
        archive = self.assets / f"{name}.tar.gz"
        member = tarfile.TarInfo(f"{name}/exarch")
        member.mode = 0o755
        data = content.encode()
        member.size = len(data)
        with tarfile.open(archive, "w:gz") as tar:
            tar.addfile(member, io.BytesIO(data))
        digest = checksum or hashlib.sha256(archive.read_bytes()).hexdigest()
        Path(f"{archive}.sha256").write_text(f"{digest}  {archive.name}\n", encoding="utf-8")

    def install(
        self, *, system: str = "Linux", machine: str = "x86_64", glibc: str = "", version: str = VERSION
    ) -> tuple[int, str]:
        env = {
            **os.environ,
            "PATH": f"{self.stubs}{os.pathsep}{os.environ['PATH']}",
            "EXARCH_INSTALL_DIR": str(self.install_dir),
            "EXARCH_VERSION": version,
            "STUB_OS": system,
            "STUB_ARCH": machine,
            "STUB_GLIBC": glibc,
            "STUB_ASSETS": str(self.assets),
            "STUB_LOG": str(self.log),
        }
        run = subprocess.run(["sh", str(INSTALL_SH)], capture_output=True, text=True, env=env, check=False)
        return run.returncode, run.stdout + run.stderr

    def assert_installs(self, target: str, *, system: str = "Linux", machine: str = "x86_64", glibc: str = "") -> None:
        self.release(target, binary(target))
        code, output = self.install(system=system, machine=machine, glibc=glibc)
        self.assertEqual(code, 0, output)
        installed = self.install_dir / "exarch"
        self.assertEqual(installed.read_text(encoding="utf-8"), binary(target))
        self.assertTrue(os.access(installed, os.X_OK))

    def assert_no_leftovers(self, *expected: str) -> None:
        present = sorted(path.name for path in self.install_dir.glob("*")) if self.install_dir.exists() else []
        self.assertEqual(present, sorted(expected))

    def test_musl_system_gets_the_musl_binary(self) -> None:
        self.assert_installs("x86_64-unknown-linux-musl")

    def test_glibc_below_the_baseline_gets_the_musl_binary(self) -> None:
        for glibc in ("2.17", "2.27", "1.99"):
            with self.subTest(glibc=glibc):
                self.assert_installs("x86_64-unknown-linux-musl", glibc=glibc)

    def test_glibc_from_the_baseline_up_gets_the_gnu_binary(self) -> None:
        for glibc in ("2.28", "2.39", "3.0"):
            with self.subTest(glibc=glibc):
                self.assert_installs("aarch64-unknown-linux-gnu", machine="aarch64", glibc=glibc)

    def test_macos_ignores_the_libc(self) -> None:
        self.assert_installs("aarch64-apple-darwin", system="Darwin", machine="arm64", glibc="2.39")

    def test_latest_release_is_resolved_when_no_version_is_given(self) -> None:
        self.release("x86_64-unknown-linux-gnu", binary("latest"))
        code, output = self.install(glibc="2.39", version="")
        self.assertEqual(code, 0, output)
        self.assertIn(f"/releases/download/v{VERSION}/", self.log.read_text(encoding="utf-8"))

    def test_missing_musl_asset_points_to_the_releases_without_one(self) -> None:
        code, output = self.install()
        self.assertNotEqual(code, 0, output)
        self.assertIn("releases up to 0.15.0 have no musl binary", output)
        self.assert_no_leftovers()

    def test_missing_gnu_asset_fails(self) -> None:
        code, output = self.install(glibc="2.39")
        self.assertNotEqual(code, 0, output)
        self.assertIn(f"failed to download exarch-{VERSION}-x86_64-unknown-linux-gnu.tar.gz", output)
        self.assertNotIn("musl", output)
        self.assert_no_leftovers()

    def test_bad_checksum_installs_nothing(self) -> None:
        self.release("x86_64-unknown-linux-musl", binary("tampered"), checksum="0" * 64)
        code, output = self.install()
        self.assertNotEqual(code, 0, output)
        self.assertIn("checksum verification failed", output)
        self.assert_no_leftovers()

    def test_binary_that_does_not_run_keeps_the_old_install(self) -> None:
        self.install_dir.mkdir()
        (self.install_dir / "exarch").write_text("old", encoding="utf-8")
        self.release("x86_64-unknown-linux-musl", binary("broken", runs=False))
        code, output = self.install()
        self.assertNotEqual(code, 0, output)
        self.assertIn("does not run on this system", output)
        self.assertEqual((self.install_dir / "exarch").read_text(encoding="utf-8"), "old")
        self.assert_no_leftovers("exarch")

    def test_unsupported_system_downloads_nothing(self) -> None:
        code, output = self.install(system="FreeBSD")
        self.assertNotEqual(code, 0, output)
        self.assertIn("unsupported OS: FreeBSD", output)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
