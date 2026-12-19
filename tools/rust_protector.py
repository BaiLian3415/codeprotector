"""Conservative Rust source protection without changing identifiers or raw strings."""

from __future__ import annotations

import argparse
from pathlib import Path


def escaped_value(c: str) -> int | None:
    return {"a": 7, "b": 8, "e": 27, "f": 12, "n": 10, "r": 13,
            "t": 9, "v": 11, "\\": 92, '"': 34, "'": 39}.get(c)


def literal(body: str, quote: str) -> str:
    out = [quote]
    i = 0
    while i < len(body):
        if body[i] == "\\":
            if i + 1 >= len(body):
                return quote + body + quote
            value = escaped_value(body[i + 1])
            if value is None or body[i + 1] in "xuU":
                out.append(body[i:i + 2])
            else:
                out.append(f"\\x{value:02x}")
            i += 2
        elif 32 <= ord(body[i]) < 127 and body[i] != quote:
            out.append(f"\\x{ord(body[i]):02x}")
            i += 1
        else:
            out.append(body[i])
            i += 1
    out.append(quote)
    return "".join(out)


def raw_end(source: str, start: int) -> int | None:
    mark = start + (2 if source.startswith("br", start) else 1)
    hashes = 0
    while mark < len(source) and source[mark] == "#":
        hashes += 1
        mark += 1
    if mark >= len(source) or source[mark] != '"':
        return None
    close = '"' + ('#' * hashes)
    end = source.find(close, mark + 1)
    return None if end < 0 else end + len(close)


def protect(source: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(source):
        if source.startswith("//", i):
            end = source.find("\n", i)
            end = len(source) if end < 0 else end
            comment = source[i:end]
            if comment.startswith(("///", "//!")) or "SPDX-" in comment or "Copyright" in comment:
                out.append(comment)
            else:
                out.append(" ")
            i = end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = len(source) if end < 0 else end + 2
            comment = source[i:end]
            if comment.startswith(("/**", "/*!")) or "SPDX-" in comment or "Copyright" in comment:
                out.append(comment)
            else:
                out.append("".join("\n" if c == "\n" else " " for c in comment))
            i = end
        elif source[i] == "r" or source.startswith("br", i):
            end = raw_end(source, i)
            if end is None:
                out.append(source[i])
                i += 1
            else:
                out.append(source[i:end])
                i = end
        elif source[i] in ('"', "'") or (source[i] == "b" and i + 1 < len(source) and source[i + 1] == '"'):
            prefix = "b" if source[i] == "b" else ""
            quote_at = i + len(prefix)
            quote = source[quote_at]
            j = quote_at + 1
            while j < len(source):
                if source[j] == "\\":
                    j += 2
                elif source[j] == quote:
                    break
                else:
                    j += 1
            # A lifetime such as 'a has no close quote and is left untouched.
            if j >= len(source):
                out.append(source[i])
                i += 1
            else:
                out.append(prefix + literal(source[quote_at + 1:j], quote))
                i = j + 1
        else:
            out.append(source[i])
            i += 1
    result = "".join(out)
    if result == source:
        raise ValueError("no safe Rust rewrite was found")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Conservatively protect Rust source")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("output file already exists")
    args.output.write_text(protect(args.input.read_text(encoding="utf-8")), encoding="utf-8", newline="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
