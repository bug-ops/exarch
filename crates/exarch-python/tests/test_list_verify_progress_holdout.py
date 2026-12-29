"""Progress for the path-based list_archive and verify_archive (#1553), held-out cases."""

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


@pytest.mark.parametrize("name", ["list_archive_with_progress", "verify_archive_with_progress"])
def test_an_exception_from_the_callback_stops_the_run_and_propagates(archive, name):
    calls = []

    def fail(*args):
        calls.append(args)
        raise KeyError("stop")

    with pytest.raises(KeyError, match="stop"):
        getattr(exarch, name)(archive, progress=fail)
    assert len(calls) == 1
