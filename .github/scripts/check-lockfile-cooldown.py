#!/usr/bin/env python3
"""Fail when a pull request adds to a lockfile a registry release younger than the cooldown.

Cargo applies `registry.global-min-publish-age` only while it resolves and exempts
versions already in a lockfile, so a bot can commit a version published hours earlier.
pnpm-lock.yaml and uv.lock have no resolver limit at all, so the same age applies to
their npm and PyPI releases. The checked-out pull request merge commit is compared with
its first parent, so a branch behind its base answers only for what it adds itself.
PyPI accepts new files for an existing version, so uv.lock is compared file by file,
and every date comes from the registry, never from the lockfile.

Exit codes: 0 passed, 1 a version is refused, 2 the check could not run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import enum
import http.client
import json
import re
import subprocess
import sys
import time
import tomllib
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

CARGO_CONFIG = ".cargo/config.toml"
EXCEPTIONS = ".github/lockfile-cooldown-exceptions.toml"
CRATES_IO_SOURCES = frozenset(
    {
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
    }
)
PYPI_SOURCE = {"registry": "https://pypi.org/simple"}
INDEX_URL = "https://index.crates.io"
NPM_URL = "https://registry.npmjs.org"
PYPI_URL = "https://pypi.org/pypi"
USER_AGENT = "lockfile-cooldown-check"
ATTEMPTS = 3
UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800}
EXCEPTION_KEYS = frozenset({"ecosystem", "name", "version", "reason"})

# The pnpm-lock.yaml shapes the reader accepts; anything else is refused. It reads
# line by line, so every value must end on its own line: an open quote or bracket,
# a block scalar or an anchor would make a YAML parser see other entries than it does.
PNPM_QUOTED = r"'(?:[^']|'')*'"
PNPM_FLOW_ITEM = rf"(?:{PNPM_QUOTED}|[^'\"{{}}\[\]#])"
PNPM_PLAIN = r"[^\s'\"#&*!?{}\[\]|>%@`,](?:(?!: )[^#])*(?<!:)"
PNPM_VALUE = rf"(?:{PNPM_QUOTED}|\{{{PNPM_FLOW_ITEM}*\}}|\[{PNPM_FLOW_ITEM}*\]|{PNPM_PLAIN})"
PNPM_NAME = rf"(?:{PNPM_QUOTED}|[^\s'\"#&*!?{{}}\[\]|>%@`,-][^\s#]*)"
PNPM_LINE = re.compile(rf" +(?:{PNPM_NAME}:(?: {PNPM_VALUE})?|- {PNPM_VALUE})")
PNPM_SECTIONS = re.compile(
    r"---|(importers|packages|snapshots|settings|overrides|patchedDependencies|catalogs|time):( \{\})?"
    rf"|(lockfileVersion|pnpmfileChecksum|packageExtensionsChecksum): {PNPM_VALUE}"
)
PNPM_KEY = re.compile(r"  (?:'([^'\\]+)'|([^\s'\"#&*!?{\[][^\s#]*)):")
PNPM_RESOLUTION = re.compile(r"    resolution: \{integrity: sha(1|256|512)-[A-Za-z0-9+/=]+\}")
YAML_BREAKS = ("\r", "\t", "\x85", "\u2028", "\u2029")


class CheckError(Exception):
    """A condition under which a release cannot be approved."""


class Ecosystem(enum.Enum):
    CRATES = "crates"
    NPM = "npm"
    PYPI = "pypi"


class Package(NamedTuple):
    ecosystem: Ecosystem
    name: str
    version: str


class Release(NamedTuple):
    """One thing a lockfile can add. `sha256` names a single PyPI file and is empty elsewhere."""

    package: Package
    sha256: str = ""

    def __str__(self) -> str:
        file = f" (file sha256 {self.sha256[:12]})" if self.sha256 else ""
        return f"{self.package.name} {self.package.version}{file}"


class Locked(NamedTuple):
    """The releases of a lockfile and the entries that come from somewhere the check cannot date."""

    releases: set[Release]
    foreign: list[str]


Fetch = Callable[[str], str]


def git(root: Path, *args: str) -> str:
    run = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    if run.returncode != 0:
        raise CheckError(f"git {' '.join(args)} failed: {run.stderr.strip()}")
    return run.stdout


def file_at(root: Path, rev: str, path: str) -> str | None:
    """Content of `path` in commit `rev`, or `None` when the commit has no such file."""
    if not git(root, "ls-tree", "--name-only", rev, "--", path).strip():
        return None
    return git(root, "show", f"{rev}:{path}")


def require_merge_commit(root: Path) -> None:
    commits = git(root, "rev-list", "--parents", "-n", "1", "HEAD").split()
    if len(commits) != 3:
        raise CheckError(
            f"HEAD has {len(commits) - 1} parents, expected a two-parent pull request merge commit (fetch-depth: 2)"
        )


def read_cargo(path: str, text: str) -> Locked:
    releases: set[Release] = set()
    foreign: list[str] = []
    for entry in tomllib.loads(text).get("package", []):
        # Entries without a source are path and workspace crates.
        if "source" not in entry:
            continue
        if entry["source"] in CRATES_IO_SOURCES:
            releases.add(Release(Package(Ecosystem.CRATES, entry["name"], entry["version"])))
        else:
            foreign.append(f"{entry.get('name')} {entry.get('version')} comes from {entry['source']}")
    return Locked(releases, foreign)


def pnpm_entries(path: str, text: str) -> dict[str, list[str]]:
    """The attribute lines of every `packages:` entry, over all documents of the lockfile."""
    text = text.replace("\r\n", "\n")
    if any(char in text for char in YAML_BREAKS):
        raise CheckError(f"{path}: contains a tab or an unusual line break")
    entries: dict[str, list[str]] = {}
    section = ""
    attributes: list[str] | None = None
    for number, line in enumerate(text.split("\n"), start=1):
        if not line:
            continue
        if not line.startswith(" "):
            match = PNPM_SECTIONS.fullmatch(line)
            if match is None:
                raise CheckError(f"{path}:{number}: unsupported top-level line")
            section = match[1] or ""
            attributes = None
        elif PNPM_LINE.fullmatch(line) is None:
            raise CheckError(f"{path}:{number}: unsupported line")
        elif section != "packages":
            continue
        elif key := PNPM_KEY.fullmatch(line):
            attributes = entries.setdefault(key[1] or key[2], [])
        elif line.startswith("    ") and not line.startswith("    '") and attributes is not None:
            attributes.append(line)
        else:
            raise CheckError(f"{path}:{number}: unsupported line under packages")
    return entries


def read_pnpm(path: str, text: str) -> Locked:
    releases: set[Release] = set()
    foreign: list[str] = []
    for key, attributes in pnpm_entries(path, text).items():
        name, separator, version = key.rpartition("@")
        resolutions = [line for line in attributes if line.lstrip().startswith("resolution")]
        registry = len(resolutions) == 1 and PNPM_RESOLUTION.fullmatch(resolutions[0])
        if name and separator and registry and re.fullmatch(r"\d+\.\d+\.\d+[0-9A-Za-z.+-]*", version):
            releases.add(Release(Package(Ecosystem.NPM, name, version)))
        else:
            foreign.append(f"{key} is not a plain registry release")
    return Locked(releases, foreign)


def read_uv(path: str, text: str) -> Locked:
    releases: set[Release] = set()
    foreign: list[str] = []
    for entry in tomllib.loads(text).get("package", []):
        source = entry.get("source")
        # The project itself.
        if source in ({"editable": "."}, {"virtual": "."}):
            continue
        label = f"{entry.get('name')} {entry.get('version')}"
        if source != PYPI_SOURCE:
            foreign.append(f"{label} comes from {source}")
            continue
        files = entry.get("wheels", []) + ([entry["sdist"]] if "sdist" in entry else [])
        hashes = [file.get("hash", "") for file in files]
        if not hashes or not all(h.startswith("sha256:") for h in hashes):
            foreign.append(f"{label} lists no file or a file without a sha256")
            continue
        package = Package(Ecosystem.PYPI, entry["name"], entry["version"])
        releases.update(Release(package, h.removeprefix("sha256:")) for h in hashes)
    return Locked(releases, foreign)


LOCKFILES: dict[str, Callable[[str, str], Locked]] = {
    "Cargo.lock": read_cargo,
    "fuzz/Cargo.lock": read_cargo,
    "crates/exarch-node/pnpm-lock.yaml": read_pnpm,
    "crates/exarch-python/uv.lock": read_uv,
}


def locked(root: Path, rev: str, path: str) -> Locked:
    text = file_at(root, rev, path)
    return Locked(set(), []) if text is None else LOCKFILES[path](path, text)


def head_releases(root: Path, path: str) -> set[Release]:
    """The releases of a lockfile in `HEAD`, which must list packages and name no other source."""
    head = locked(root, "HEAD", path)
    if head.foreign:
        raise CheckError(f"{path}: {head.foreign[0]}, which the check cannot date")
    if not head.releases:
        raise CheckError(f"{path}: missing or lists no packages")
    return head.releases


def added_releases(root: Path) -> dict[Release, list[str]]:
    """Releases that `HEAD` has and its first parent lacks, with the lockfiles that gained them."""
    added: dict[Release, list[str]] = {}
    for path in LOCKFILES:
        for release in head_releases(root, path) - locked(root, "HEAD^1", path).releases:
            added.setdefault(release, []).append(path)
    return added


def parse_age(text: str) -> dt.timedelta:
    if text == "0":
        return dt.timedelta()
    match = re.fullmatch(r"(\d+) (second|minute|hour|day|week)s?", text)
    if not match:
        raise CheckError(f"unsupported publish age '{text}' in {CARGO_CONFIG}")
    return dt.timedelta(seconds=int(match[1]) * UNIT_SECONDS[match[2]])


def cooldown(root: Path) -> dt.timedelta:
    config = file_at(root, "HEAD", CARGO_CONFIG)
    age = tomllib.loads(config or "").get("registry", {}).get("global-min-publish-age")
    if not isinstance(age, str):
        raise CheckError(f"registry.global-min-publish-age is not set in {CARGO_CONFIG}")
    return parse_age(age)


def exceptions(root: Path) -> dict[Package, str]:
    """Versions allowed before the cooldown has passed, with the stated reason."""
    text = file_at(root, "HEAD", EXCEPTIONS)
    data = tomllib.loads(text or "")
    if set(data) - {"exception"}:
        raise CheckError(f"{EXCEPTIONS}: only [[exception]] tables are allowed")
    ecosystems = {ecosystem.value: ecosystem for ecosystem in Ecosystem}
    allowed: dict[Package, str] = {}
    for entry in data.get("exception", []):
        if (
            set(entry) != EXCEPTION_KEYS
            or not all(isinstance(v, str) and v.strip() for v in entry.values())
            or entry["ecosystem"] not in ecosystems
        ):
            raise CheckError(
                f"{EXCEPTIONS}: each [[exception]] needs an ecosystem ({', '.join(ecosystems)}), "
                "and a non-empty name, version, and reason"
            )
        allowed[Package(ecosystems[entry["ecosystem"]], entry["name"], entry["version"])] = entry["reason"]
    return allowed


def index_path(name: str) -> str:
    """Path of a crate's file in the sparse index."""
    lower = name.lower()
    if len(lower) <= 2:
        return f"{len(lower)}/{lower}"
    if len(lower) == 3:
        return f"3/{lower[0]}/{lower}"
    return f"{lower[:2]}/{lower[2:4]}/{lower}"


def metadata_url(package: Package) -> str:
    """The registry document that records when `package` was published."""
    name = urllib.parse.quote(package.name, safe="@")
    match package.ecosystem:
        case Ecosystem.CRATES:
            return f"{INDEX_URL}/{index_path(package.name)}"
        case Ecosystem.NPM:
            return f"{NPM_URL}/{name}"
        case Ecosystem.PYPI:
            return f"{PYPI_URL}/{name}/{urllib.parse.quote(package.version, safe='')}/json"


def fetch_url(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    failure: Exception | None = None
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(2**attempt)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8")
        except (OSError, http.client.HTTPException) as error:
            failure = error
    raise CheckError(f"cannot read {url} after {ATTEMPTS} attempts: {failure}") from failure


def publish_time(document: str, release: Release) -> dt.datetime:
    package = release.package
    recorded: str | None = None
    try:
        match package.ecosystem:
            case Ecosystem.CRATES:
                entries = (json.loads(line) for line in document.splitlines())
                entry = next((e for e in entries if e["vers"] == package.version), None)
                if entry is None:
                    raise CheckError(f"{release}: not found in the index")
                recorded = entry.get("pubtime")
            case Ecosystem.NPM:
                recorded = json.loads(document)["time"].get(package.version)
            case Ecosystem.PYPI:
                files = json.loads(document)["urls"]
                file = next((f for f in files if f["digests"]["sha256"] == release.sha256), None)
                if file is None:
                    raise CheckError(f"{release}: not found on PyPI")
                recorded = file.get("upload_time_iso_8601")
        if recorded is None:
            raise CheckError(f"{release}: the registry records no publish time")
        return dt.datetime.fromisoformat(recorded)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise CheckError(f"{release}: unreadable registry answer ({error!r})") from error


def refusals(root: Path, now: dt.datetime, fetch: Fetch) -> list[tuple[str, str]]:
    """`(lockfile, reason)` for every newly added release that may not be merged."""
    require_merge_commit(root)
    period = cooldown(root)
    allowed = exceptions(root)
    added = added_releases(root)
    documents: dict[str, str] = {}
    excepted: set[Package] = set()
    refused: list[tuple[str, str]] = []
    for release, lockfiles in sorted(added.items(), key=lambda item: (item[0].package[1:], item[0].sha256)):
        package = release.package
        if package in allowed:
            if package not in excepted:
                print(f"excepted: {package.name} {package.version} ({allowed[package]})")
                excepted.add(package)
            continue
        url = metadata_url(package)
        try:
            if url not in documents:
                documents[url] = fetch(url)
            published = publish_time(documents[url], release)
        except CheckError as error:
            refused += [(lockfile, str(error)) for lockfile in lockfiles]
            continue
        if now - published < period:
            reason = (
                f"{release} was published {published:%Y-%m-%dT%H:%M:%SZ}, "
                f"the cooldown of {period.total_seconds() / 86400:g} days ends {published + period:%Y-%m-%dT%H:%M:%SZ}"
            )
            refused += [(lockfile, reason) for lockfile in lockfiles]
    print(f"checked {len(added)} newly added versions, {len(refused)} refusals")
    return refused


def parse_now(text: str) -> dt.datetime:
    now = dt.datetime.fromisoformat(text)
    return now if now.tzinfo else now.replace(tzinfo=dt.UTC)


def main(argv: list[str] | None = None, fetch: Fetch = fetch_url) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."), help="repository to check")
    parser.add_argument("--now", type=parse_now, default=dt.datetime.now(dt.UTC), help="ISO 8601 clock override")
    args = parser.parse_args(argv)
    try:
        refused = refusals(args.root, args.now, fetch)
    except (CheckError, tomllib.TOMLDecodeError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 2
    for lockfile, reason in refused:
        print(f"::error file={lockfile}::{reason}", file=sys.stderr)
    if refused:
        print(f"Wait for the cooldown, or add a reviewed [[exception]] to {EXCEPTIONS}.", file=sys.stderr)
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
