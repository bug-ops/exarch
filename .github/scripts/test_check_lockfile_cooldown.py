"""Tests for check-lockfile-cooldown.py on throwaway repositories, without network access."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location("cooldown", Path(__file__).with_name("check-lockfile-cooldown.py"))
assert _SPEC and _SPEC.loader
cooldown = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cooldown)

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
PUBLISHED = {"1.54.1": "2026-12-01T00:00:00Z", "1.55.0": "2026-12-20T19:49:08Z"}
BOT_COMMIT_TIME = "2026-12-20T22:07:00Z"


def lock(*packages: tuple[str, str]) -> str:
    entry = '\n[[package]]\nname = "{}"\nversion = "{}"\nsource = "{}"\n'
    return "version = 4\n" + "".join(entry.format(name, version, CRATES_IO) for name, version in packages)


PNPM = "crates/exarch-node/pnpm-lock.yaml"
UV = "crates/exarch-python/uv.lock"
EXCEPTION = '[[exception]]\necosystem = "{}"\nname = "{}"\nversion = "{}"\nreason = "security fix"\n'


def pnpm_lock(*keys: str, resolution: str = "{integrity: sha512-AAAA=}") -> str:
    entries = "".join(f"\n  '{key}':\n    resolution: {resolution}\n    engines: {{node: '>=1'}}\n" for key in keys)
    return (
        "---\nlockfileVersion: '9.0'\n\npackages:\n\n  pnpm@12.0.0:\n    resolution: {integrity: sha512-BBBB=}\n"
        f"\n---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .: {{}}\n\npackages:\n{entries}\nsnapshots:\n\n  a@1.0.0: {{}}\n"
    )


def uv_lock(version: str, *hashes: str) -> str:
    wheels = "".join(f'  {{ url = "https://example.invalid/{h}", hash = "sha256:{h}" }},\n' for h in hashes)
    return (
        'version = 1\n\n[[package]]\nname = "root"\nversion = "0.1.0"\nsource = { editable = "." }\n'
        f'\n[[package]]\nname = "maturin"\nversion = "{version}"\n'
        f'source = {{ registry = "https://pypi.org/simple" }}\nwheels = [\n{wheels}]\n'
    )


def registry(url: str) -> str:
    """Stands in for the crates.io index, the npm registry and the PyPI JSON API."""
    if url.startswith(cooldown.NPM_URL):
        return json.dumps({"time": PUBLISHED})
    if url.startswith(cooldown.PYPI_URL):
        version = url.split("/")[-2]
        files = [{"digests": {"sha256": "old"}, "upload_time_iso_8601": PUBLISHED["1.54.1"]}]
        files.append({"digests": {"sha256": "new"}, "upload_time_iso_8601": PUBLISHED[version]})
        return json.dumps({"urls": files})
    return "\n".join(json.dumps({"vers": v, "pubtime": t}) for v, t in PUBLISHED.items())


class Repo:
    """A repository whose `HEAD` can be made into a pull request merge commit."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.git("init", "-q", "-b", "main")
        self.commit(
            {
                "Cargo.lock": lock(("tokio", "1.54.1")),
                "fuzz/Cargo.lock": lock(("tokio", "1.54.1")),
                PNPM: pnpm_lock("@scope/tool@1.54.1"),
                UV: uv_lock("1.54.1", "old"),
                ".cargo/config.toml": '[registry]\nglobal-min-publish-age = "7 days"\n',
            }
        )

    def git(self, *args: str) -> None:
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
        subprocess.run(["git", "-C", str(self.root), *identity, *args], check=True, env=env)

    def commit(self, files: dict[str, str | None]) -> None:
        """Commits the given contents; `None` deletes the file."""
        for path, content in files.items():
            target = self.root / path
            if content is None:
                target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change")

    def pull_request(self, files: dict[str, str | None], base_files: dict[str, str | None] | None = None) -> None:
        """Commits `files` on a branch and `base_files` on `main`, then merges the branch."""
        self.git("switch", "-q", "-c", "pr")
        self.commit(files)
        self.git("switch", "-q", "main")
        if base_files:
            self.commit(base_files)
        self.git("merge", "-q", "--no-ff", "-m", "merge", "pr")


class CooldownTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Repo(Path(directory.name))

    def run_check(self, now: str = BOT_COMMIT_TIME, fetch=registry) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = cooldown.main(["--root", str(self.repo.root), "--now", now], fetch=fetch)
        return code, output.getvalue()

    def test_young_version_is_refused(self) -> None:
        self.repo.pull_request({"Cargo.lock": lock(("tokio", "1.55.0"))})
        code, output = self.run_check()
        self.assertEqual(code, 1, output)
        self.assertIn("::error file=Cargo.lock::tokio 1.55.0 was published 2026-12-20T19:49:08Z", output)

    def test_fuzz_lockfile_is_checked(self) -> None:
        self.repo.pull_request({"fuzz/Cargo.lock": lock(("tokio", "1.55.0"))})
        code, output = self.run_check()
        self.assertEqual(code, 1, output)
        self.assertIn("::error file=fuzz/Cargo.lock::", output)

    def test_exception_allows_the_version(self) -> None:
        exception = EXCEPTION.format("crates", "tokio", "1.55.0")
        self.repo.pull_request(
            {"Cargo.lock": lock(("tokio", "1.55.0")), ".github/lockfile-cooldown-exceptions.toml": exception}
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertIn("excepted: tokio 1.55.0 (security fix)", output)

    def test_exception_without_reason_is_an_error(self) -> None:
        exception = '[[exception]]\necosystem = "crates"\nname = "tokio"\nversion = "1.55.0"\n'
        self.repo.pull_request({".github/lockfile-cooldown-exceptions.toml": exception})
        self.assertEqual(self.run_check()[0], 2)

    def test_version_passes_after_the_cooldown(self) -> None:
        self.repo.pull_request({"Cargo.lock": lock(("tokio", "1.55.0"))})
        self.assertEqual(self.run_check(now="2026-12-27T19:49:07Z")[0], 1)
        self.assertEqual(self.run_check(now="2026-12-27T19:49:08Z")[0], 0)

    def test_branch_behind_main_answers_only_for_its_own_versions(self) -> None:
        self.repo.pull_request({"src.rs": ""}, base_files={"Cargo.lock": lock(("tokio", "1.55.0"))})
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertIn("checked 0 newly added versions", output)

    def test_head_that_is_not_a_merge_is_an_error(self) -> None:
        self.repo.commit({"Cargo.lock": lock(("tokio", "1.55.0"))})
        code, output = self.run_check()
        self.assertEqual(code, 2, output)
        self.assertIn("two-parent", output)

    def test_missing_publish_time_is_refused(self) -> None:
        self.repo.pull_request({"Cargo.lock": lock(("tokio", "1.55.0"))})
        code, output = self.run_check(fetch=lambda _: json.dumps({"vers": "1.55.0"}))
        self.assertEqual(code, 1, output)
        self.assertIn("no publish time", output)

    def test_unknown_version_is_refused(self) -> None:
        self.repo.pull_request({"Cargo.lock": lock(("tokio", "9.9.9"))})
        code, output = self.run_check()
        self.assertEqual(code, 1, output)
        self.assertIn("not found in the index", output)

    def test_packages_without_a_source_are_ignored(self) -> None:
        member = '\n[[package]]\nname = "local"\nversion = "1.0.0"\n'
        self.repo.pull_request({"Cargo.lock": lock(("tokio", "1.54.1")) + member})
        self.assertEqual(self.run_check()[0], 0)

    def test_other_sources_are_refused(self) -> None:
        for number, source in enumerate((f"{CRATES_IO}/", "git+https://example.invalid/tokio#0123456")):
            with self.subTest(source=source):
                self.setUp()
                path = ("Cargo.lock", "fuzz/Cargo.lock")[number]
                self.repo.pull_request({path: lock(("tokio", "1.55.0")).replace(CRATES_IO, source)})
                code, output = self.run_check()
                self.assertEqual(code, 2, output)
                self.assertIn(f"{path}: tokio 1.55.0 comes from {source}", output)

    def test_missing_lockfile_is_an_error(self) -> None:
        self.repo.pull_request({"fuzz/Cargo.lock": None})
        code, output = self.run_check()
        self.assertEqual(code, 2, output)
        self.assertIn("fuzz/Cargo.lock: missing or lists no packages", output)

    def test_lockfile_without_packages_is_an_error(self) -> None:
        self.repo.pull_request({"Cargo.lock": "version = 4\n"})
        code, output = self.run_check()
        self.assertEqual(code, 2, output)
        self.assertIn("Cargo.lock: missing or lists no packages", output)

    def test_pull_request_may_remove_a_foreign_source_of_its_base(self) -> None:
        foreign = lock(("tokio", "1.54.1")).replace(CRATES_IO, "git+https://example.invalid/tokio#0123456")
        self.repo.commit({"Cargo.lock": foreign})
        self.repo.pull_request({"Cargo.lock": lock(("tokio", "1.54.1"))})
        code, output = self.run_check(now="2027-01-01T00:00:00Z")
        self.assertEqual(code, 0, output)

    def test_exception_without_a_known_ecosystem_is_an_error(self) -> None:
        for exception in (EXCEPTION.format("cargo", "tokio", "1.55.0"), EXCEPTION.replace('ecosystem = "{}"\n', "")):
            with self.subTest(exception=exception):
                self.setUp()
                self.repo.pull_request({".github/lockfile-cooldown-exceptions.toml": exception})
                self.assertEqual(self.run_check()[0], 2)

    def test_exception_of_another_ecosystem_does_not_apply(self) -> None:
        exception = EXCEPTION.format("npm", "tokio", "1.55.0")
        self.repo.pull_request(
            {"Cargo.lock": lock(("tokio", "1.55.0")), ".github/lockfile-cooldown-exceptions.toml": exception}
        )
        self.assertEqual(self.run_check()[0], 1)

    def test_young_npm_version_is_refused(self) -> None:
        self.repo.pull_request({PNPM: pnpm_lock("@scope/tool@1.55.0")})
        code, output = self.run_check()
        self.assertEqual(code, 1, output)
        self.assertIn(f"::error file={PNPM}::@scope/tool 1.55.0 was published 2026-12-20T19:49:08Z", output)
        self.assertEqual(self.run_check(now="2026-12-27T19:49:08Z")[0], 0)

    def test_npm_entry_from_elsewhere_is_refused(self) -> None:
        resolutions = (
            "{integrity: sha512-AAAA=, tarball: https://example.invalid/x.tgz}",
            "{tarball: https://example.invalid/x.tgz}",
            "{directory: ../x, type: directory}",
        )
        for resolution in resolutions:
            with self.subTest(resolution=resolution):
                self.setUp()
                self.repo.pull_request({PNPM: pnpm_lock("tool@1.54.1", resolution=resolution)})
                code, output = self.run_check()
                self.assertEqual(code, 2, output)
                self.assertIn("tool@1.54.1 is not a plain registry release", output)

    def test_pnpm_shapes_the_reader_cannot_follow_are_refused(self) -> None:
        good = pnpm_lock("tool@1.54.1")
        lockfiles = {
            "flow mapping": good + "packages: {evil@1.0.0: {}}\n",
            "quoted section": good.replace("snapshots:", '"packages":'),
            "other indent": good.replace("\n  'tool@1.54.1':", "\n   evil@1.0.0:\n  'tool@1.54.1':"),
            "bare carriage return": good.replace("snapshots:", "snapshots:\rpackages:"),
        }
        for label, content in lockfiles.items():
            with self.subTest(label):
                self.setUp()
                self.repo.pull_request({PNPM: content})
                self.assertEqual(self.run_check()[0], 2)

    def test_pnpm_lines_that_do_not_end_on_their_own_are_refused(self) -> None:
        good = pnpm_lock("tool@1.54.1")
        engines = "    engines: {node: '>=1'}\n"
        remote = "{tarball: https://example.invalid/x.tgz}"
        plain = "resolution: {integrity: sha512-AAAA=}"
        attributes = {
            "double-quoted scalar hiding an entry": f'    d: "x\nsnapshots:\n  "\n  evil@9.9.9:\n    resolution: {remote}\n',
            "single-quoted scalar hiding an entry": f"    d: 'x\nsnapshots:\n  '\n  evil@9.9.9:\n    resolution: {remote}\n",
            "flow mapping hiding an entry": f"    d: {{a: b,\nsnapshots:\n  }}\n  evil@9.9.9:\n    resolution: {remote}\n",
            "quoted resolution key": f'    d: "x\n    {plain}\n    "\n    "resolution": {remote}\n',
            "single-quoted attribute key": f"    'resolution': {remote}\n",
            "block scalar": f"    d: |\n      {plain}\n",
            "block scalar in a list": "    - d: |\n        text: x\n",
            "anchor": "    d: &a x\n",
            "complex key": "    ? resolution\n",
        }
        lockfiles = {label: good.replace(engines, lines) for label, lines in attributes.items()}
        lockfiles["open quote in another section"] = good.replace("  .: {}", '  .: "x')
        lockfiles["open quote at the top level"] = good.replace("lockfileVersion: '9.0'", 'lockfileVersion: "9.0')
        for label, content in lockfiles.items():
            with self.subTest(label):
                self.setUp()
                self.assertNotEqual(content, good)
                self.repo.pull_request({PNPM: content})
                code, output = self.run_check()
                self.assertEqual(code, 2, output)
                self.assertIn("unsupported", output)

    def test_pnpm_values_that_end_on_their_line_are_read(self) -> None:
        engines = "    engines: {node: '>=1'}\n"
        attributes = (
            "    deprecated: 'It''s gone, see https://example.invalid'\n"
            "    cpu: [x64]\n"
            "    peerDependencies:\n"
            "      '@types/node': ^20.0.0 || >=22\n"
            "    transitivePeerDependencies:\n"
            "      - '@scope/name'\n"
            "      - supports-color\n"
        )
        self.repo.pull_request({PNPM: pnpm_lock("tool@1.54.1").replace(engines, attributes)})
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_new_file_of_a_locked_pypi_version_is_dated_on_its_own(self) -> None:
        self.repo.commit({UV: uv_lock("1.55.0", "old")})
        self.repo.pull_request({UV: uv_lock("1.55.0", "old", "new")})
        code, output = self.run_check()
        self.assertEqual(code, 1, output)
        self.assertIn(f"::error file={UV}::maturin 1.55.0 (file sha256 new) was published 2026-12-20", output)

    def test_pypi_file_the_registry_does_not_list_is_refused(self) -> None:
        self.repo.pull_request({UV: uv_lock("1.54.1", "old", "unknown")})
        code, output = self.run_check()
        self.assertEqual(code, 1, output)
        self.assertIn("not found on PyPI", output)

    def test_pypi_exception_covers_every_file_of_the_version(self) -> None:
        exception = EXCEPTION.format("pypi", "maturin", "1.55.0")
        self.repo.pull_request(
            {UV: uv_lock("1.55.0", "new", "other"), ".github/lockfile-cooldown-exceptions.toml": exception}
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count("excepted: maturin 1.55.0"), 1)

    def test_uv_package_from_elsewhere_is_refused(self) -> None:
        foreign = uv_lock("1.54.1", "old").replace(
            'registry = "https://pypi.org/simple"', 'git = "https://example.invalid"'
        )
        self.repo.pull_request({UV: foreign})
        code, output = self.run_check()
        self.assertEqual(code, 2, output)
        self.assertIn("maturin 1.54.1 comes from", output)

    def test_unreadable_registry_answer_is_refused(self) -> None:
        self.repo.pull_request({PNPM: pnpm_lock("tool@1.54.1")})
        code, output = self.run_check(fetch=lambda _: "<html>")
        self.assertEqual(code, 1, output)
        self.assertIn("unreadable registry answer", output)

    def test_lockfiles_of_this_repository_are_read(self) -> None:
        root = Path(__file__).resolve().parents[2]
        for path, read in cooldown.LOCKFILES.items():
            with self.subTest(path):
                content = read(path, (root / path).read_text(encoding="utf-8"))
                self.assertEqual(content.foreign, [])
                self.assertGreater(len(content.releases), 30)


class IndexTest(unittest.TestCase):
    def test_index_paths(self) -> None:
        for name, path in (("a", "1/a"), ("cc", "2/cc"), ("Syn", "3/s/syn"), ("tokio", "to/ki/tokio")):
            self.assertEqual(cooldown.index_path(name), path)

    def test_failure_after_retries_is_an_error(self) -> None:
        with (
            mock.patch.object(cooldown.urllib.request, "urlopen", side_effect=OSError("down")) as urlopen,
            mock.patch.object(cooldown.time, "sleep"),
            self.assertRaisesRegex(cooldown.CheckError, "after 3 attempts"),
        ):
            cooldown.fetch_url("https://index.crates.io/to/ki/tokio")
        self.assertEqual(urlopen.call_count, cooldown.ATTEMPTS)

    def test_unsupported_age_is_an_error(self) -> None:
        with self.assertRaises(cooldown.CheckError):
            cooldown.parse_age("1 fortnight")


if __name__ == "__main__":
    unittest.main()
