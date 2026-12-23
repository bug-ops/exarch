"""`OccupiedPath.role` tells a blocking parent from a landing conflict (#1463)."""

import io
import tarfile

import pytest

import exarch


def _tar(path, names):
    with tarfile.open(path, "w") as tar:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))


@pytest.mark.parametrize(
    ("entry", "occupied", "role"),
    [("f/x", "f", "parent"), ("g", "g", "landing")],
)
def test_extraction_conflicts_carry_the_role(temp_dir, entry, occupied, role):
    archive = temp_dir / "a.tar"
    _tar(archive, [entry])
    destination = temp_dir / "out"
    destination.mkdir()
    (destination / occupied).write_text("old")
    options = exarch.ExtractionOptions().with_existing_files("refuse")

    with pytest.raises(exarch.OutputExistsError) as info:
        exarch.extract_archive(archive, destination, options=options)

    roles = [(conflict.path, conflict.role) for conflict in info.value.conflicts]
    assert roles == [(occupied, role)]


def test_hand_built_conflict_defaults_to_the_landing_role():
    conflict = exarch.OccupiedPath("d", "directory")

    assert conflict.role == "landing"
    assert repr(conflict) == 'OccupiedPath(path="d", occupant="directory", role="landing")'
