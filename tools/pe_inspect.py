"""Read-only PE hardening report for Windows executables and libraries.

This tool parses the PE headers without changing the input.  It reports
mitigation flags and signing/debug directory presence so a release process can
reject weak binaries before distribution.  It intentionally does not pack,
encrypt, or inject a loader into an executable.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys


MAX_INPUT = 128 * 1024 * 1024
PE32 = 0x10B
PE32_PLUS = 0x20B
MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C4: "ARM",
    0xAA64: "ARM64",
}
DLL_CHARACTERISTICS = {
    "aslr": 0x0040,
    "dynamic_base": 0x0040,
    "nx_compat": 0x0100,
    "cfg": 0x4000,
}


class PEFormatError(ValueError):
    pass


def read_u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise PEFormatError("truncated PE header")
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise PEFormatError("truncated PE header")
    return struct.unpack_from("<I", data, offset)[0]


def read_u64(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise PEFormatError("truncated PE header")
    return struct.unpack_from("<Q", data, offset)[0]


def parse_pe(path: Path) -> dict:
    size = path.stat().st_size
    if size > MAX_INPUT:
        raise PEFormatError(f"input exceeds {MAX_INPUT} byte safety limit")
    data = path.read_bytes()
    if len(data) > MAX_INPUT:
        raise PEFormatError(f"input exceeds {MAX_INPUT} byte safety limit")
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEFormatError("missing DOS MZ signature")
    pe_offset = read_u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise PEFormatError("missing PE signature")
    coff = pe_offset + 4
    machine = read_u16(data, coff)
    section_count = read_u16(data, coff + 2)
    if section_count > 4096:
        raise PEFormatError("unreasonable section count")
    timestamp = read_u32(data, coff + 4)
    optional_size = read_u16(data, coff + 16)
    optional = coff + 20
    if optional + optional_size > len(data) or optional_size < 72:
        raise PEFormatError("truncated optional header")
    magic = read_u16(data, optional)
    if magic == PE32:
        bits = 32
        if optional_size < 96:
            raise PEFormatError("truncated PE32 optional header")
        image_base = read_u32(data, optional + 28)
        directories_offset = optional + 96
    elif magic == PE32_PLUS:
        bits = 64
        if optional_size < 112:
            raise PEFormatError("truncated PE32+ optional header")
        image_base = read_u64(data, optional + 24)
        directories_offset = optional + 112
    else:
        raise PEFormatError(f"unsupported optional header magic 0x{magic:04x}")
    entrypoint = read_u32(data, optional + 16)
    section_alignment = read_u32(data, optional + 32)
    file_alignment = read_u32(data, optional + 36)
    checksum = read_u32(data, optional + 64)
    dll_flags = read_u16(data, optional + 70)
    directory_count = read_u32(data, directories_offset - 4)

    def directory(index: int) -> tuple[int, int]:
        if index >= directory_count or directories_offset + 8 * (index + 1) > optional + optional_size:
            return (0, 0)
        return (read_u32(data, directories_offset + 8 * index),
                read_u32(data, directories_offset + 8 * index + 4))

    security_rva, security_size = directory(4)
    debug_rva, debug_size = directory(6)
    sections_offset = optional + optional_size
    sections = []
    for index in range(section_count):
        section = sections_offset + index * 40
        if section + 40 > len(data):
            raise PEFormatError("truncated section table")
        name = data[section:section + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        sections.append({
            "name": name,
            "virtual_size": read_u32(data, section + 8),
            "virtual_address": read_u32(data, section + 12),
            "raw_size": read_u32(data, section + 16),
            "raw_offset": read_u32(data, section + 20),
            "characteristics": f"0x{read_u32(data, section + 36):08x}",
        })
    flags = {name: bool(dll_flags & mask) for name, mask in DLL_CHARACTERISTICS.items()
             if name not in {"aslr"}}
    return {
        "path": str(path),
        "format": "PE32+" if bits == 64 else "PE32",
        "architecture": MACHINE_NAMES.get(machine, f"machine-0x{machine:04x}"),
        "machine": f"0x{machine:04x}",
        "timestamp": timestamp,
        "entrypoint_rva": f"0x{entrypoint:08x}",
        "image_base": f"0x{image_base:x}",
        "section_alignment": section_alignment,
        "file_alignment": file_alignment,
        "checksum": f"0x{checksum:08x}",
        "authenticode_directory": {"offset": security_rva, "size": security_size,
                                   "present": bool(security_rva and security_size)},
        "debug_directory": {"rva": debug_rva, "size": debug_size,
                            "present": bool(debug_rva and debug_size)},
        "mitigations": flags,
        "sections": sections,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect PE hardening flags without modifying a binary")
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    try:
        report = parse_pe(args.input)
    except (OSError, PEFormatError) as exc:
        print(f"pe_inspect: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
