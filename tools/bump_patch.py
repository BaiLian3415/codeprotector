"""Start the next patch's preview series or advance its fourth component."""

from pathlib import Path
import re


def next_preview(version):
    match = re.fullmatch(r"([0-9]+\.[0-9]+\.)([0-9]+)(?:stable|\.([1-9][0-9]*))", version)
    if not match:
        raise ValueError("Expected a stable version or a four-component preview")
    prefix, patch, preview = match.groups()
    if preview is None:
        return f"{prefix}{int(patch) + 1}.1"
    return f"{prefix}{patch}.{int(preview) + 1}"


def main():
    path = Path(__file__).resolve().parents[1] / "src" / "version.hpp"
    text = path.read_text(encoding="utf-8")
    matches = list(re.finditer(r'^#define CODEPROTECTOR_VERSION "([^"]+)"$', text, re.MULTILINE))
    if len(matches) != 1:
        raise SystemExit("Expected one CODEPROTECTOR_VERSION in src/version.hpp")
    match = matches[0]
    try:
        updated = next_preview(match.group(1))
    except ValueError as error:
        raise SystemExit(str(error)) from error
    path.write_text(text[:match.start(1)] + updated + text[match.end(1):], encoding="utf-8")
    print(f"{match.group(1)} -> {updated}")


if __name__ == "__main__":
    main()
