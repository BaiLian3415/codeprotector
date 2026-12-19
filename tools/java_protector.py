"""Conservative Java source protection without changing identifiers or text blocks."""

from __future__ import annotations

import argparse
from pathlib import Path


def value(c: str) -> int | None:
    return {"b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "\\": 92,
            '"': 34, "'": 39}.get(c)


def literal(body: str, quote: str) -> str:
    out = [quote]
    i = 0
    while i < len(body):
        if body[i] == "\\":
            if i + 1 >= len(body):
                return quote + body + quote
            if body[i + 1] == "u":
                out.append(body[i:i + 2])
            else:
                escaped = value(body[i + 1])
                out.append(body[i:i + 2] if escaped is None else f"\\u{escaped:04x}")
            i += 2
        elif 32 <= ord(body[i]) < 127 and body[i] != quote:
            out.append(f"\\u{ord(body[i]):04x}")
            i += 1
        else:
            out.append(body[i])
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
            end = n if end < 0 else end
            comment = source[i:end]
            if comment.startswith("///") or "SPDX-" in comment or "Copyright" in comment:
                out.append(comment)
            else:
                out.append(" ")
            i = end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            comment = source[i:end]
            if comment.startswith("/**") or "SPDX-" in comment or "Copyright" in comment:
                out.append(comment)
            else:
                out.append("".join("\n" if c == "\n" else " " for c in comment))
            i = end
        elif source.startswith('"""', i):
            end = source.find('"""', i + 3)
            end = n - 3 if end < 0 else end
            out.append(source[i:end + 3])
            i = end + 3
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
            out.append(literal(source[i + 1:j], quote))
            i = j + 1
        else:
            out.append(source[i])
            i += 1
    result = "".join(out)
    if result == source:
        raise ValueError("no safe Java rewrite was found")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Conservatively protect Java source")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("output file already exists")
    args.output.write_text(protect(args.input.read_text(encoding="utf-8")), encoding="utf-8", newline="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
