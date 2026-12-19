"""Conservative Go source obfuscation without changing identifiers or raw strings."""

from __future__ import annotations

import argparse
from pathlib import Path


def escape_literal(body: str, quote: str) -> str:
    out = [quote]
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            if i + 1 >= len(body):
                return quote + body + quote
            # Preserve Go escapes whose value or width needs parser context.
            if body[i + 1] in "01234567xuU":
                out.append(body[i:i + 2])
            else:
                values = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13,
                          "t": 9, "v": 11, "\\": 92, '"': 34, "'": 39}
                value = values.get(body[i + 1])
                if value is None:
                    out.append(body[i:i + 2])
                else:
                    out.append(f"\\x{value:02x}")
            i += 2
        elif 32 <= ord(c) < 127 and c != quote:
            out.append(f"\\x{ord(c):02x}")
            i += 1
        else:
            out.append(c)
            i += 1
    out.append(quote)
    return "".join(out)


def protect(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            if end < 0:
                end = n
            comment = source[i:end]
            if comment.startswith("//go:") or comment.startswith("//line") or "SPDX-" in comment or "Copyright" in comment:
                out.append(comment)
            else:
                out.append("" if "\n" not in source[end:end + 1] else " ")
            i = end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            comment = source[i:end]
            if "SPDX-" in comment or "Copyright" in comment or comment.startswith("/*! "):
                out.append(comment)
            else:
                out.append("".join("\n" if c == "\n" else " " for c in comment))
            i = end
        elif source[i] == '`':
            end = source.find('`', i + 1)
            end = n - 1 if end < 0 else end
            out.append(source[i:end + 1])
            i = end + 1
        elif source[i] in ('"', "'"):
            quote = source[i]
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                elif source[j] == quote:
                    break
                else:
                    j += 1
            if j >= n:
                out.append(source[i:])
                break
            out.append(escape_literal(source[i + 1:j], quote))
            i = j + 1
        else:
            out.append(source[i])
            i += 1
    result = "".join(out)
    if result == source:
        raise ValueError("no safe Go rewrite was found")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Conservatively protect Go source")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("output file already exists")
    source = args.input.read_text(encoding="utf-8")
    args.output.write_text(protect(source), encoding="utf-8", newline="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
