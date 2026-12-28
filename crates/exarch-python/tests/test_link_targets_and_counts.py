"""7z symlink targets stay unread by `list_archive`, and links count against
`max_file_count` in `extract_archive` (issues #718, #719); directories count
too (#1038)."""

import io
import sys
import tarfile
from pathlib import Path

import pytest

import exarch

# Written with sevenz-rust2: `a.txt` and a Unix-mode symlink `link` -> `a.txt`.
_CORE_FIXTURES = Path(__file__).resolve().parents[2] / "exarch-core" / "tests" / "fixtures"
SYMLINK_7Z = _CORE_FIXTURES / "symlink-mode.7z"


def _tar_with_symlinks(path, count):
    with tarfile.open(path, "w") as tar:
        for i in range(count):
            link = tarfile.TarInfo(name=f"link{i}")
            link.type = tarfile.SYMTYPE
            link.linkname = "target"
            tar.addfile(link)
    return path


def test_7z_list_archive_leaves_symlink_targets_unread():
    manifest = exarch.list_archive(str(SYMLINK_7Z))

    link = next(e for e in manifest.entries if e.entry_type == "Symlink")
    assert isinstance(link, exarch.ArchiveSymlink)
    assert link.path == "link"
    assert isinstance(link.target, exarch.UnreadLinkTarget)
    assert link.target.state == "unread"


def test_tar_list_archive_records_link_targets_and_only_files_have_a_size(temp_dir):
    archive = _tar_with_symlinks(temp_dir / "links.tar", 1)

    entries = {e.path: e for e in exarch.list_archive(str(archive)).entries}

    link = next(e for e in entries.values() if isinstance(e, exarch.ArchiveSymlink))
    assert isinstance(link.target, exarch.RecordedLinkTarget)
    assert (link.target.state, link.target.path) == ("recorded", "target")
    assert not hasattr(link, "size")
    assert not hasattr(link, "is_symlink")
    for entry in entries.values():
        assert isinstance(entry, exarch.ArchiveEntry)
        assert hasattr(entry, "size") == isinstance(entry, exarch.ArchiveFile)


def test_verify_issue_carries_the_typed_refusal(temp_dir):
    archive = _tar_with_symlinks(temp_dir / "links.tar", 1)

    report = exarch.verify_archive(str(archive))

    issue = next(i for i in report.issues if i.code == "SECURITY_VIOLATION")
    assert issue.sub_code == "LINK_POLICY"
    assert issue.relaxable_by == "symlinks"
    assert issue.mode is None
    assert not hasattr(issue, "context")


def test_verify_executable_finding_carries_its_mode(temp_dir):
    archive = temp_dir / "exec.tar"
    with tarfile.open(archive, "w") as tar:
        info = tarfile.TarInfo("run.sh")
        info.size = 1
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(b"x"))

    report = exarch.verify_archive(str(archive))

    issue = next(i for i in report.issues if i.category == "Executable File")
    assert issue.code is None
    assert issue.mode == 0o755


@pytest.mark.skipif(sys.platform == "win32", reason="non-UTF-8 names need a Unix filesystem")
def test_non_utf8_entry_names_are_not_listed_lossily(temp_dir):
    archive = temp_dir / "raw.tar"
    with tarfile.open(archive, "w", encoding="utf-8", errors="surrogateescape") as tar:
        for raw in ("a\udcff", "a\udcfe"):
            info = tarfile.TarInfo(raw)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))

    names = [e.path for e in exarch.list_archive(str(archive)).entries]

    assert len(set(names)) == len(names) == 2
    assert all("\ufffd" not in name for name in names)


def test_extract_counts_symlinks_against_max_file_count(temp_dir):
    archive = _tar_with_symlinks(temp_dir / "links.tar", 3)
    config = exarch.SecurityConfig().with_allow_symlinks(True).with_max_file_count(2)

    with pytest.raises(exarch.QuotaExceededError):
        exarch.extract_archive(str(archive), str(temp_dir / "out"), config)


def test_extract_accepts_symlinks_at_max_file_count(temp_dir):
    archive = _tar_with_symlinks(temp_dir / "links.tar", 2)
    config = exarch.SecurityConfig().with_allow_symlinks(True).with_max_file_count(2)

    exarch.extract_archive(str(archive), str(temp_dir / "out"), config)

    assert sorted(p.name for p in (temp_dir / "out").iterdir()) == ["link0", "link1"]


def _tar_with_dirs_and_file(path):
    with tarfile.open(path, "w") as tar:
        for name in ("a", "b", "c"):
            tar.addfile(_dir_info(name))
        data = b"x"
        info = tarfile.TarInfo(name="a/f.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return path


def test_extract_counts_directories_against_max_file_count(temp_dir):
    archive = _tar_with_dirs_and_file(temp_dir / "dirs.tar")
    config = exarch.SecurityConfig().with_max_file_count(3)

    with pytest.raises(exarch.QuotaExceededError):
        exarch.extract_archive(str(archive), str(temp_dir / "out"), config)


def test_extract_accepts_directories_at_max_file_count(temp_dir):
    archive = _tar_with_dirs_and_file(temp_dir / "dirs.tar")
    config = exarch.SecurityConfig().with_max_file_count(4)

    exarch.extract_archive(str(archive), str(temp_dir / "out"), config)

    assert (temp_dir / "out" / "a" / "f.txt").exists()


def _dir_info(name):
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE
    return info


@pytest.mark.parametrize("mode", [0o666, 0o4755])
def test_verify_invalid_permissions_issue_carries_its_mode(temp_dir, mode):
    archive = temp_dir / "perm.tar"
    with tarfile.open(archive, "w") as tar:
        info = tarfile.TarInfo("f.txt")
        info.size = 1
        info.mode = mode
        tar.addfile(info, io.BytesIO(b"x"))

    report = exarch.verify_archive(str(archive))

    issue = next(i for i in report.issues if i.code == "INVALID_PERMISSIONS")
    assert issue.mode == mode


def _tar_with_absolute_hardlink(path, target="/t"):
    with tarfile.open(path, "w") as tar:
        info = tarfile.TarInfo("t")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"x\n"))
        link = tarfile.TarInfo("h")
        link.type = tarfile.LNKTYPE
        link.linkname = target
        tar.addfile(link)
    return path


@pytest.mark.parametrize(
    ("allow_absolute", "action", "codes"),
    [(True, "extract", []), (False, "refuse", ["HARDLINK_ESCAPE"])],
)
def test_list_and_verify_judge_an_absolute_hardlink_target_by_the_absolute_path_policy(
    temp_dir, allow_absolute, action, codes
):
    archive = _tar_with_absolute_hardlink(temp_dir / "abshl.tar")
    config = (
        exarch.SecurityConfig().with_allow_hardlinks().with_allow_absolute_paths(allow_absolute)
    )

    manifest = exarch.list_archive(archive, config)
    report = exarch.verify_archive(archive, config)

    assert [d.action for d in manifest.dispositions] == ["extract", action]
    assert [issue.code for issue in report.issues] == codes
    assert report.status == ("PASS" if allow_absolute else "FAIL")


def _absolute_paths_allowed():
    return exarch.SecurityConfig().with_allow_hardlinks().with_allow_absolute_paths()


def test_extract_links_an_absolute_hardlink_target_inside_the_destination(temp_dir):
    archive = _tar_with_absolute_hardlink(temp_dir / "abshl.tar")

    exarch.extract_archive(archive, temp_dir / "out", _absolute_paths_allowed())

    assert (temp_dir / "out" / "h").read_bytes() == b"x\n"


def test_absolute_hardlink_target_outside_the_destination_is_missing_inside_it(temp_dir):
    archive = _tar_with_absolute_hardlink(temp_dir / "abshl.tar", "/elsewhere/outside.txt")

    with pytest.raises(exarch.InvalidArchiveError, match="hardlink target does not exist") as info:
        exarch.extract_archive(archive, temp_dir / "out", _absolute_paths_allowed())
    report = exarch.verify_archive(archive, _absolute_paths_allowed())

    assert info.value.sub_code == "LINK_TARGET"
    assert not (temp_dir / "out" / "h").exists()
    assert report.status == "FAIL"
    assert [issue.code for issue in report.issues] == ["INVALID_ARCHIVE"]
