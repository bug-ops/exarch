"""Tests for the release scripts against stand-ins for `gh`, `readelf` and built files."""

from __future__ import annotations

import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

SCRIPTS = Path(__file__).parent

# Keeps one release per `releases.json` entry and records every command.
GH = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path

state = Path(os.environ["GH_STATE"])
releases = json.loads(state.read_text())
args = sys.argv[1:]
with state.with_name("calls.log").open("a") as log:
    log.write(" ".join(args[:2]) + "\\n")
if args[0] == "api":
    for release in releases:
        print(str(release["draft"]).lower())
elif args[1] == "create":
    releases.append({{"draft": True, "assets": []}})
elif args[1] == "upload":
    names = [Path(a).name for a in args[3:] if a != "--clobber"]
    releases[0]["assets"] = sorted(set(releases[0]["assets"]) | set(names))
elif args[1] == "view":
    print("\\n".join(releases[0]["assets"]))
elif args[1] == "edit" and "--draft=false" in args:
    releases[0]["draft"] = False
state.write_text(json.dumps(releases))
"""


@unittest.skipIf(os.name == "nt", "needs bash")
class PublishReleaseTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        gh = self.root / "gh"
        gh.write_text(GH, encoding="utf-8")
        gh.chmod(0o755)
        self.state = self.root / "releases.json"

    def publish(self, releases: list[dict]) -> tuple[int, str, list[dict], list[str]]:
        self.state.write_text(json.dumps(releases), encoding="utf-8")
        env = {
            **os.environ,
            "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}",
            "GH_STATE": str(self.state),
            "GH_REPO": "owner/repo",
        }
        command = ["bash", str(SCRIPTS / "release-publish-github.sh"), "v1", "title", "notes", "dist/a", "dist/b"]
        run = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
        calls = (self.root / "calls.log").read_text(encoding="utf-8").splitlines()
        return run.returncode, run.stdout + run.stderr, json.loads(self.state.read_text()), calls

    def test_new_release_is_published_after_the_upload(self) -> None:
        code, output, releases, calls = self.publish([])
        self.assertEqual(code, 0, output)
        self.assertEqual(releases, [{"draft": False, "assets": ["a", "b"]}])
        self.assertIn("release create", calls)
        self.assertLess(calls.index("release upload"), len(calls) - 1)

    def test_draft_of_an_earlier_run_is_completed(self) -> None:
        code, output, releases, calls = self.publish([{"draft": True, "assets": ["a"]}])
        self.assertEqual(code, 0, output)
        self.assertEqual(releases, [{"draft": False, "assets": ["a", "b"]}])
        self.assertNotIn("release create", calls)

    def test_draft_with_an_unexpected_asset_stays_a_draft(self) -> None:
        code, output, releases, _ = self.publish([{"draft": True, "assets": ["stray"]}])
        self.assertEqual(code, 1, output)
        self.assertIn("> stray", output)
        self.assertTrue(releases[0]["draft"])

    def test_published_release_is_only_checked(self) -> None:
        code, output, _, calls = self.publish([{"draft": False, "assets": ["a", "b"]}])
        self.assertEqual(code, 0, output)
        self.assertNotIn("release upload", calls)
        self.assertNotIn("release edit", calls)

    def test_published_release_missing_an_asset_fails(self) -> None:
        code, output, releases, calls = self.publish([{"draft": False, "assets": ["a"]}])
        self.assertEqual(code, 1, output)
        self.assertIn("< b", output)
        self.assertEqual(releases[0]["assets"], ["a"])
        self.assertNotIn("release upload", calls)


@unittest.skipIf(os.name == "nt", "needs bash")
class GlibcFloorTest(unittest.TestCase):
    def check(self, *names: str) -> int:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lines = "".join(f"  0x0010:   Name: {name}  Flags: none\n" for name in names)
            (root / "out").write_text(lines, encoding="utf-8")
            readelf = root / "readelf"
            readelf.write_text(f'#!/bin/sh\ncat "{root}/out"\n', encoding="utf-8")
            readelf.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}
            command = ["bash", str(SCRIPTS / "check-glibc-floor.sh"), "2.28", "binary"]
            return subprocess.run(command, capture_output=True, env=env, check=False).returncode

    def test_versions_up_to_the_baseline_pass(self) -> None:
        self.assertEqual(self.check("GLIBC_2.2.5", "GLIBC_2.28", "GCC_3.0"), 0)

    def test_newer_version_fails(self) -> None:
        self.assertEqual(self.check("GLIBC_2.17", "GLIBC_2.34"), 1)

    def test_non_numeric_requirement_fails(self) -> None:
        self.assertEqual(self.check("GLIBC_2.17", "GLIBC_ABI_DT_RELR"), 1)

    def test_file_without_requirements_fails(self) -> None:
        self.assertEqual(self.check(), 1)


def elf_with_dependency_list(section: bytes, packages: list[str]) -> bytes:
    """A 64-bit ELF file that holds nothing but the named section."""
    payload = zlib.compress(json.dumps({"packages": [{"name": name} for name in packages]}).encode())
    names = b"\0" + section + b"\0.shstrtab\0"
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    body = payload + names
    struct.pack_into("<Q", header, 0x28, len(header) + len(body))
    struct.pack_into("<HHH", header, 0x3A, 64, 3, 2)
    table = bytearray(3 * 64)
    struct.pack_into("<I20xQQ", table, 64, 1, len(header), len(payload))
    struct.pack_into("<I20xQQ", table, 128, len(section) + 2, len(header) + len(payload), len(names))
    return bytes(header) + body + bytes(table)


class DependencyListTest(unittest.TestCase):
    def check(self, name: str, data: bytes) -> int:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / name
            path.write_bytes(data)
            command = [sys.executable, str(SCRIPTS / "check-dependency-list.py"), str(path)]
            return subprocess.run(command, capture_output=True, check=False).returncode

    def wheel(self, **members: bytes) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as wheel:
            for name, data in members.items():
                wheel.writestr(f"exarch/{name}.so", data)
        return buffer.getvalue()

    def test_binary_and_wheel_with_the_list_pass(self) -> None:
        elf = elf_with_dependency_list(b".dep-v0", ["exarch-core", "tar"])
        self.assertEqual(self.check("exarch", elf), 0)
        self.assertEqual(self.check("exarch.whl", self.wheel(exarch=elf)), 0)

    def test_missing_or_foreign_list_fails(self) -> None:
        without = elf_with_dependency_list(b".comment", ["exarch-core"])
        foreign = elf_with_dependency_list(b".dep-v0", ["serde"])
        for data in (without, foreign, b"\x7fELF\x02\x01", b"not a binary"):
            with self.subTest(data=data[:8]):
                self.assertEqual(self.check("exarch", data), 1)

    def test_one_module_without_the_list_fails_the_wheel(self) -> None:
        good = elf_with_dependency_list(b".dep-v0", ["exarch-core"])
        bad = elf_with_dependency_list(b".comment", ["exarch-core"])
        self.assertEqual(self.check("exarch.whl", self.wheel(good=good, bad=bad)), 1)
        self.assertEqual(self.check("exarch.whl", self.wheel()), 1)


if __name__ == "__main__":
    unittest.main()
