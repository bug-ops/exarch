"""Progress for the path-based list_archive and verify_archive (#1553)."""

import io
import tarfile

import pytest

import exarch


@pytest.fixture
def archive(tmp_path):
    path = tmp_path / "a.tar"
    with tarfile.open(path, "w") as tar:
        for name in ("a.txt", "b.txt", "c.txt"):
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    return path


class Recorder:
    def __init__(self):
        self.paths = []

    def __call__(self, path, total, current, bytes_written):
        self.paths.append((path, current))


def test_list_reports_each_entry_and_returns_the_plain_result(archive):
    progress = Recorder()

    manifest = exarch.list_archive_with_progress(archive, progress=progress)

    plain = exarch.list_archive(archive)
    assert [e.path for e in manifest.entries] == [e.path for e in plain.entries]
    assert progress.paths == [("a.txt", 1), ("b.txt", 2), ("c.txt", 3)]


def test_verify_reports_each_entry_and_returns_the_plain_result(archive):
    progress = Recorder()

    report = exarch.verify_archive_with_progress(archive, progress=progress)

    assert report.status == exarch.verify_archive(archive).status
    assert progress.paths == [("a.txt", 1), ("b.txt", 2), ("c.txt", 3)]


@pytest.mark.parametrize("name", ["list_archive_with_progress", "verify_archive_with_progress"])
def test_no_callback_equals_the_plain_function(archive, name):
    assert getattr(exarch, name)(archive, progress=None) is not None
