"""Increment the patch number once for a CodeProtector update."""

from pathlib import Path
import re


def main():
    path = Path(__file__).resolve().parents[1] / "src" / "version.hpp"
    text = path.read_text(encoding="utf-8")
    pattern = r'^#define CODEPROTECTOR_VERSION "([0-9]+\.[0-9]+\.)([0-9]+)(?:stable)?"$'
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        raise SystemExit("Expected one CODEPROTECTOR_VERSION in src/version.hpp")
    match = matches[0]
    prefix, patch = match.groups()
    updated = str(int(patch) + 1)
    path.write_text(text[:match.start(2)] + updated + text[match.end(2):], encoding="utf-8")
    print(f"{prefix}{patch} -> {prefix}{updated}")


if __name__ == "__main__":
    main()
