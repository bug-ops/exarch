"""Fails unless each release artifact carries the dependency list of cargo-auditable.

Usage: check-dependency-list.py <binary or wheel>...

Reads the `.dep-v0` section of an ELF, Mach-O or PE file (64-bit little-endian,
as every release target is), and of each native module inside a wheel.
"""

from __future__ import annotations

import json
import struct
import sys
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path

SECTION = b".dep-v0"
# Every artifact links the core crate, so a list without it is not ours.
REQUIRED_PACKAGE = "exarch-core"


def elf_section(data: bytes) -> bytes | None:
    if data[4:6] != b"\x02\x01":
        raise ValueError("not a 64-bit little-endian ELF file")
    (table,) = struct.unpack_from("<Q", data, 0x28)
    entry_size, count, names_index = struct.unpack_from("<HHH", data, 0x3A)
    # (name offset, file offset, size)
    sections = [struct.unpack_from("<I20xQQ", data, table + index * entry_size) for index in range(count)]
    names = sections[names_index][1]
    for name, offset, size in sections:
        if data[names + name :].startswith(SECTION + b"\0"):
            return data[offset : offset + size]
    return None


def macho_section(data: bytes) -> bytes | None:
    (commands,) = struct.unpack_from("<I", data, 16)
    position = 32
    for _ in range(commands):
        command, command_size = struct.unpack_from("<II", data, position)
        if command == 0x19:  # LC_SEGMENT_64
            (sections,) = struct.unpack_from("<I", data, position + 64)
            for index in range(sections):
                name, size, offset = struct.unpack_from("<16s24xQI", data, position + 72 + index * 80)
                if name.rstrip(b"\0") == SECTION:
                    return data[offset : offset + size]
        position += command_size
    return None


def pe_section(data: bytes) -> bytes | None:
    (header,) = struct.unpack_from("<I", data, 0x3C)
    if data[header : header + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    (count,) = struct.unpack_from("<H", data, header + 6)
    (optional_size,) = struct.unpack_from("<H", data, header + 20)
    table = header + 24 + optional_size
    for index in range(count):
        name, size, offset = struct.unpack_from("<8sI8xI", data, table + index * 40)
        if name.rstrip(b"\0") == SECTION:
            return data[offset : offset + size]
    return None


def check(data: bytes) -> int:
    """Returns the number of listed packages."""
    if data.startswith(b"\x7fELF"):
        section = elf_section(data)
    elif data.startswith(b"\xcf\xfa\xed\xfe"):
        section = macho_section(data)
    elif data.startswith(b"MZ"):
        section = pe_section(data)
    else:
        raise ValueError("unknown file format")
    if section is None:
        raise ValueError("no .dep-v0 section")
    # decompressobj ignores the padding PE puts after the stream.
    packages = json.loads(zlib.decompressobj().decompress(section))["packages"]
    if not any(package["name"] == REQUIRED_PACKAGE for package in packages):
        raise ValueError(f"the dependency list does not name {REQUIRED_PACKAGE}")
    return len(packages)


def binaries(path: Path) -> Iterator[tuple[str, bytes]]:
    if path.suffix != ".whl":
        yield str(path), path.read_bytes()
        return
    with zipfile.ZipFile(path) as wheel:
        modules = [name for name in wheel.namelist() if name.endswith((".so", ".pyd"))]
        if not modules:
            raise ValueError("the wheel holds no native module")
        for name in modules:
            yield f"{path}:{name}", wheel.read(name)


def main(arguments: list[str]) -> int:
    if not arguments:
        print("usage: check-dependency-list.py <binary or wheel>...", file=sys.stderr)
        return 2
    failed = False
    for argument in arguments:
        label = argument
        try:
            for label, data in binaries(Path(argument)):
                print(f"{label}: {check(data)} packages in .dep-v0")
        except (OSError, ValueError, KeyError, IndexError, struct.error, zlib.error, zipfile.BadZipFile) as error:
            print(f"error: {label}: {error}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
