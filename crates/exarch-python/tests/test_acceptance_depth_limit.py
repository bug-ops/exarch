"""A link target over ``max_path_depth`` is refused and names that setting."""

import sys
import tarfile

import pytest

import exarch

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="unix links")


def test_link_target_over_the_depth_limit_names_max_path_depth(temp_dir):
    archive = temp_dir / "a.tar"
    with tarfile.open(archive, "w") as tar:
        info = tarfile.TarInfo("l")
        info.type = tarfile.SYMTYPE
        info.linkname = "a/b/c/d"
        tar.addfile(info)
    config = exarch.SecurityConfig().with_allow_symlinks(True).with_max_path_depth(3)

    with pytest.raises(exarch.SecurityViolationError) as caught:
        exarch.extract_archive(archive, temp_dir / "out", config)

    assert caught.value.sub_code == "PATH_DEPTH"
    assert caught.value.relaxable_by == "max_path_depth"
    assert not (temp_dir / "out" / "l").is_symlink()

    exarch.extract_archive(archive, temp_dir / "raised", config.with_max_path_depth(4))
    assert (temp_dir / "raised" / "l").is_symlink()
