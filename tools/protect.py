"""Dispatch conservative source protection by file extension.

The dispatcher deliberately keeps each backend's safety boundary intact.  It
never rewrites an unsupported file and it forwards extra options only to the
C++ backend, whose command line is already established by the native CLI.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


BACKENDS = {
    ".go": "go_protector.py",
    ".java": "java_protector.py",
    ".rs": "rust_protector.py",
}
CPP_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def find_cpp_tool(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit
    configured = os.environ.get("CODEPROTECTOR_CPP")
    if configured:
        return Path(configured)
    sibling_names = ("codeprotector.exe", "codeprotector")
    for name in sibling_names:
        candidate = Path(__file__).resolve().parent.parent / name
        if candidate.is_file():
            return candidate
    for name in sibling_names:
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Dispatch CodeProtector's conservative source backends"
    )
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--cpp-tool",
        type=Path,
        help="native codeprotector executable for C/C++ input",
    )
    return parser


def dispatch(input_path: Path, output_path: Path, cpp_tool: Path | None,
             forwarded: list[str]) -> int:
    suffix = input_path.suffix.lower()
    if suffix in CPP_SUFFIXES:
        tool = find_cpp_tool(cpp_tool)
        if tool is None:
            raise SystemExit(
                "C/C++ input requires --cpp-tool, CODEPROTECTOR_CPP, or a "
                "codeprotector executable on PATH"
            )
        command = [str(tool), "obfuscate", str(input_path), str(output_path)]
        command.extend(forwarded)
    elif suffix in BACKENDS:
        if forwarded:
            raise SystemExit(
                f"{suffix} backend does not accept native options: "
                + " ".join(forwarded)
            )
        command = [sys.executable, str(Path(__file__).with_name(BACKENDS[suffix])),
                   str(input_path), str(output_path)]
    else:
        raise SystemExit(
            f"unsupported source extension {suffix or '<none>'}. "
            "Supported extensions are C/C++, .go, .java, and .rs"
        )
    return subprocess.run(command, check=False).returncode


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, forwarded = parser.parse_known_args(argv)
    if not args.input.is_file():
        parser.error(f"input file does not exist: {args.input}")
    return dispatch(args.input, args.output, args.cpp_tool, forwarded)


if __name__ == "__main__":
    raise SystemExit(main())
