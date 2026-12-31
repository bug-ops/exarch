"""An extraction asked to check its destination first refuses before writing (#1654)."""

import io
import sys
import tarfile

import pytest

import exarch

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="unix names and links")


def _doomed(temp_dir):
    """A hardlink whose target is never written, after a file the destination holds."""
    archive = temp_dir / "a.tar"
    with tarfile.open(archive, "w") as tar:
        info = tarfile.TarInfo("notes.txt")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"new"))
        link = tarfile.TarInfo("h")
        link.type = tarfile.LNKTYPE
        link.linkname = "gone"
        tar.addfile(link)
    dest = temp_dir / "dest"
    dest.mkdir()
    (dest / "notes.txt").write_bytes(b"old")
    return archive, dest


def test_preflight_defaults_to_off():
    assert exarch.ExtractionOptions().preflight == "off"


def test_preflight_check_leaves_the_destination_of_a_doomed_run_unchanged(temp_dir):
    archive, dest = _doomed(temp_dir)
    config = exarch.SecurityConfig().with_allow_hardlinks(True)
    options = exarch.ExtractionOptions().with_existing_files("overwrite").with_preflight("check")

    with pytest.raises(exarch.ArchiveError) as info:
        exarch.extract_archive(archive, dest, config, options)

    assert not hasattr(info.value, "files_extracted")
    assert [p.name for p in dest.iterdir()] == ["notes.txt"]
    assert (dest / "notes.txt").read_bytes() == b"old"
