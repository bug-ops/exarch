"""Concurrent use of the bindings (#1585), which the free-threaded builds run without the GIL."""

import io
import os
import sys
import sysconfig
import tarfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, Thread

import pytest

import exarch

THREADS = 8
ROUNDS = 20
FILE_SIZE = 64 * 1024


def _tar(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _filled(byte: bytes) -> bytes:
    return _tar({name: byte * FILE_SIZE for name in ("first.bin", "second.bin")})


def _contents(extraction) -> set[bytes]:
    return {entry.data for entry in extraction.entries}


def _concurrently(work) -> list:
    """Runs `work(index)` on every thread at once and returns the results in index order."""
    barrier = Barrier(THREADS)

    def start_together(index: int):
        barrier.wait()
        return work(index)

    with ThreadPoolExecutor(max_workers=THREADS) as pool:
        return list(pool.map(start_together, range(THREADS)))


@pytest.mark.skipif(
    not sysconfig.get_config_var("Py_GIL_DISABLED") or os.environ.get("PYTHON_GIL") == "1",
    reason="needs a free-threaded interpreter running without the GIL",
)
def test_import_does_not_enable_the_gil():
    assert not sys._is_gil_enabled()


def test_threads_share_one_bytes_object():
    data = _filled(b"A")

    def work(_index: int):
        for _ in range(ROUNDS):
            manifest = exarch.list_archive_bytes(data)
            assert [entry.path for entry in manifest.entries] == ["first.bin", "second.bin"]
            assert _contents(exarch.extract_archive_to_memory(data)) == {b"A" * FILE_SIZE}

    _concurrently(work)


def test_extraction_reads_one_snapshot_of_a_mutated_bytearray():
    before, after = _filled(b"A"), _filled(b"B")
    assert len(before) == len(after)
    data = bytearray(before)
    stop = Event()

    def mutate() -> None:
        while not stop.is_set():
            data[:] = after
            data[:] = before

    writer = Thread(target=mutate)
    writer.start()
    try:

        def work(_index: int):
            for _ in range(ROUNDS):
                contents = _contents(exarch.extract_archive_to_memory(data))
                assert contents in ({b"A" * FILE_SIZE}, {b"B" * FILE_SIZE})

        _concurrently(work)
    finally:
        stop.set()
        writer.join()


def test_threads_share_one_config(temp_dir):
    archive = temp_dir / "shared.tar"
    archive.write_bytes(_filled(b"A"))
    config = exarch.SecurityConfig().with_max_file_count(2)

    def work(index: int):
        output = temp_dir / f"out-{index}"
        return exarch.extract_archive(archive, output, config).files_extracted

    assert _concurrently(work) == [2] * THREADS


def test_progress_callbacks_stay_with_their_call(temp_dir):
    def work(index: int):
        names = [f"thread-{index}-{number}.txt" for number in range(ROUNDS)]
        archive = temp_dir / f"in-{index}.tar"
        archive.write_bytes(_tar(dict.fromkeys(names, b"x")))
        seen: list[str] = []
        exarch.extract_archive_with_progress(
            archive,
            temp_dir / f"progress-{index}",
            progress=lambda path, total, current, bytes_written: seen.append(path),
        )
        assert seen == names

    _concurrently(work)
