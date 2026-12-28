"""Integration tests for CreationConfig settings."""

import os
import tarfile
from pathlib import Path

import pytest

exarch = pytest.importorskip("exarch")
from exarch import CreationConfig  # noqa: E402


class TestCompressionLevel:
    def test_default_is_six(self):
        assert CreationConfig().compression_level == 6

    def test_builder_and_setter_accept_the_whole_scale(self):
        for level in range(1, 10):
            assert CreationConfig().with_compression_level(level).compression_level == level
            config = CreationConfig()
            config.compression_level = level
            assert config.compression_level == level

    @pytest.mark.parametrize("level", [0, 10, 200, 256, -1, 2**40])
    def test_out_of_range_is_a_value_error(self, level):
        with pytest.raises(ValueError):
            CreationConfig().with_compression_level(level)
        config = CreationConfig()
        with pytest.raises(ValueError):
            config.compression_level = level
        assert config.compression_level == 6

    def test_none_resets_to_six(self):
        config = CreationConfig().with_compression_level(9)
        config.compression_level = None
        assert config.compression_level == 6


class TestMaxFileSize:
    def test_default_is_unbounded(self):
        assert CreationConfig().max_file_size is None

    def test_builder_and_setter_round_trip(self):
        assert CreationConfig().with_max_file_size(1024).max_file_size == 1024
        config = CreationConfig()
        config.max_file_size = 2048
        assert config.max_file_size == 2048

    def test_none_removes_the_limit(self):
        config = CreationConfig().with_max_file_size(1024).with_max_file_size(None)
        assert config.max_file_size is None
        config = CreationConfig().with_max_file_size(1024)
        config.max_file_size = None
        assert config.max_file_size is None

    def test_zero_is_refused_and_names_its_setting(self):
        with pytest.raises(ValueError, match="max_file_size") as caught:
            CreationConfig().with_max_file_size(0)
        assert caught.value.setting == "max_file_size"
        config = CreationConfig().with_max_file_size(1024)
        with pytest.raises(ValueError, match="max_file_size"):
            config.max_file_size = 0
        assert config.max_file_size == 1024


class TestStripPrefix:
    def test_default_is_none(self):
        assert CreationConfig().strip_prefix is None

    @pytest.mark.parametrize("prefix", ["base", Path("base/dir")])
    def test_builder_and_property_round_trip(self, prefix):
        config = CreationConfig().with_strip_prefix(prefix)
        assert config.strip_prefix == os.fspath(prefix)
        assert config.with_strip_prefix(None).strip_prefix is None
        config.strip_prefix = prefix
        assert config.strip_prefix == os.fspath(prefix)
        config.strip_prefix = None
        assert config.strip_prefix is None

    @pytest.mark.parametrize("refused", ["a\0b", "x" * 4097])
    def test_boundary_checks_keep_the_previous_prefix(self, refused):
        config = CreationConfig().with_strip_prefix("base")
        with pytest.raises(exarch.SecurityViolationError):
            config.with_strip_prefix(refused)
        with pytest.raises(exarch.SecurityViolationError):
            config.strip_prefix = refused
        assert config.strip_prefix == "base"

    def test_creation_strips_the_prefix(self, tmp_path):
        nested = tmp_path / "src" / "nested" / "deep"
        nested.mkdir(parents=True)
        (nested / "a.txt").write_text("alpha")
        out = tmp_path / "out.tar"

        exarch.create_archive(out, [tmp_path / "src"], CreationConfig().with_strip_prefix("nested"))

        with tarfile.open(out) as archive:
            assert sorted(archive.getnames()) == ["deep", "deep/a.txt"]

    def test_prefix_naming_a_whole_file_is_refused(self, tmp_path):
        source = tmp_path / "src"
        source.mkdir()
        (source / "a.txt").write_text("alpha")
        config = CreationConfig().with_strip_prefix("a.txt")

        with pytest.raises(exarch.InvalidConfigurationError) as caught:
            exarch.create_archive(tmp_path / "out.tar", [source], config)

        assert caught.value.setting == "strip_prefix"
