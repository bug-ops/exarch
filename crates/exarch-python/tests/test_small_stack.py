"""ZIP creation on a small thread stack (#1614, #1636).

At 128 KiB on glibc aarch64 a release build fits only while the ZIP builder stays
boxed. A smaller stack or a debug build overflows either way, so the size is fixed
and the test runs only where `EXARCH_SMALL_STACK=1` says a release wheel is
installed (the `test-python-small-stack` CI job).
"""

import os
import platform
import subprocess
import sys

import pytest

STACK_SIZE = 128 * 1024

CHILD = """
import sys
import threading

import exarch

source, archive, stack_size = sys.argv[1], sys.argv[2], int(sys.argv[3])
threading.stack_size(stack_size)
reports = []
worker = threading.Thread(
    target=lambda: reports.append(exarch.create_archive(archive, [source]))
)
worker.start()
worker.join()
sys.exit(0 if reports and reports[0].files_added == 1 else 1)
"""


@pytest.mark.skipif(
    os.environ.get("EXARCH_SMALL_STACK") != "1",
    reason="needs a release wheel on glibc aarch64",
)
def test_zip_is_created_on_a_128_kib_thread_stack(temp_dir):
    assert (sys.platform, platform.machine(), platform.libc_ver()[0]) == (
        "linux",
        "aarch64",
        "glibc",
    )
    source = temp_dir / "src"
    source.mkdir()
    (source / "a.txt").write_bytes(b"content")

    child = subprocess.run(
        [sys.executable, "-c", CHILD, source, temp_dir / "out.zip", str(STACK_SIZE)],
        capture_output=True,
        text=True,
        check=False,
    )

    # A stack overflow kills the child with SIGSEGV: returncode -11.
    assert child.returncode == 0, (child.returncode, child.stderr)
