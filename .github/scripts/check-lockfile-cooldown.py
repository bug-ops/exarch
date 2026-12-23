#!/usr/bin/env python3
"""Fail when a pull request adds to a lockfile a crates.io version younger than the cooldown.

Cargo applies `registry.global-min-publish-age` only while it resolves and exempts
versions already in a lockfile, so a bot can commit a version published hours earlier.
The checked-out pull request merge commit is compared with its first parent, so a
branch behind its base answers only for the versions it adds itself.

Exit codes: 0 passed, 1 a version is refused, 2 the check could not run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import re
import subprocess
import sys
import time
import tomllib
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

LOCKFILES = ("Cargo.lock", "fuzz/Cargo.lock")
CARGO_CONFIG = ".cargo/config.toml"
EXCEPTIONS = ".github/lockfile-cooldown-exceptions.toml"
CRATES_IO_SOURCES = frozenset(
    {
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
    }
)
INDEX_URL = "https://index.crates.io"
USER_AGENT = "lockfile-cooldown-check"
ATTEMPTS = 3
UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800}
EXCEPTION_KEYS = frozenset({"name", "version", "reason"})


class CheckError(Exception):
    """A condition under which a version cannot be approved."""


class Package(NamedTuple):
    name: str
    version: str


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


def lock_entries(root: Path, rev: str, path: str) -> list[dict]:
    lock = file_at(root, rev, path)
    return [] if lock is None else tomllib.loads(lock).get("package", [])


def crates_io_packages(entries: list[dict]) -> set[Package]:
    return {Package(e["name"], e["version"]) for e in entries if e.get("source") in CRATES_IO_SOURCES}


def head_packages(root: Path, path: str) -> set[Package]:
    """Crates.io versions of a lockfile in `HEAD`, which must list packages and name no other source."""
    entries = lock_entries(root, "HEAD", path)
    if not entries:
        raise CheckError(f"{path}: missing or lists no packages")
    for entry in entries:
        # Entries without a source are path and workspace crates.
        if "source" in entry and entry["source"] not in CRATES_IO_SOURCES:
            raise CheckError(
                f"{path}: {entry.get('name')} {entry.get('version')} comes from {entry['source']}, "
                "which the check cannot date"
            )
    return crates_io_packages(entries)


def added_packages(root: Path) -> dict[Package, list[str]]:
    """Versions that `HEAD` has and its first parent lacks, with the lockfiles that gained them."""
    added: dict[Package, list[str]] = {}
    for path in LOCKFILES:
        for package in head_packages(root, path) - crates_io_packages(lock_entries(root, "HEAD^1", path)):
            added.setdefault(package, []).append(path)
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
    allowed: dict[Package, str] = {}
    for entry in data.get("exception", []):
        if set(entry) != EXCEPTION_KEYS or not all(isinstance(v, str) and v.strip() for v in entry.values()):
            raise CheckError(f"{EXCEPTIONS}: each [[exception]] needs a non-empty name, version, and reason")
        allowed[Package(entry["name"], entry["version"])] = entry["reason"]
    return allowed


def index_path(name: str) -> str:
    """Path of a crate's file in the sparse index."""
    lower = name.lower()
    if len(lower) <= 2:
        return f"{len(lower)}/{lower}"
    if len(lower) == 3:
        return f"3/{lower[0]}/{lower}"
    return f"{lower[:2]}/{lower[2:4]}/{lower}"


def fetch_index(name: str) -> str:
    url = f"{INDEX_URL}/{index_path(name)}"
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


def publish_time(index: str, package: Package) -> dt.datetime:
    for line in index.splitlines():
        entry = json.loads(line)
        if entry["vers"] != package.version:
            continue
        if "pubtime" not in entry:
            raise CheckError(f"{package.name} {package.version}: the index records no publish time")
        return dt.datetime.fromisoformat(entry["pubtime"])
    raise CheckError(f"{package.name} {package.version}: not found in the index")


def refusals(root: Path, now: dt.datetime, fetch: Fetch) -> list[tuple[str, str]]:
    """`(lockfile, reason)` for every newly added version that may not be merged."""
    require_merge_commit(root)
    period = cooldown(root)
    allowed = exceptions(root)
    added = added_packages(root)
    indexes: dict[str, str] = {}
    refused: list[tuple[str, str]] = []
    for package, lockfiles in sorted(added.items()):
        if package in allowed:
            print(f"excepted: {package.name} {package.version} ({allowed[package]})")
            continue
        try:
            if package.name not in indexes:
                indexes[package.name] = fetch(package.name)
            published = publish_time(indexes[package.name], package)
        except CheckError as error:
            refused += [(lockfile, str(error)) for lockfile in lockfiles]
            continue
        if now - published < period:
            reason = (
                f"{package.name} {package.version} was published {published:%Y-%m-%dT%H:%M:%SZ}, "
                f"the cooldown of {period.total_seconds() / 86400:g} days ends {published + period:%Y-%m-%dT%H:%M:%SZ}"
            )
            refused += [(lockfile, reason) for lockfile in lockfiles]
    print(f"checked {len(added)} newly added versions, {len(refused)} refusals")
    return refused


def parse_now(text: str) -> dt.datetime:
    now = dt.datetime.fromisoformat(text)
    return now if now.tzinfo else now.replace(tzinfo=dt.UTC)


def main(argv: list[str] | None = None, fetch: Fetch = fetch_index) -> int:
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
