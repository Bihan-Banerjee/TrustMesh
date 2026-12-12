"""Print the CHANGELOG.md section for one version (used as GitHub Release notes).

Usage:
    python scripts/changelog_section.py 1.0.0            # print to stdout
    python scripts/changelog_section.py v1.0.0 -o notes.md

The leading ``v`` of a tag is accepted. Exits non-zero when the version has no
section or the section is empty, so a release can never ship without notes.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADING = re.compile(r"^## \[(?P<version>[^\]]+)\]")


def extract(changelog: str, version: str) -> str:
    """Return the body of ``## [version]`` up to the next ``## [`` heading."""

    version = version.removeprefix("v")
    lines = changelog.splitlines()
    start: int | None = None
    end = len(lines)
    for index, line in enumerate(lines):
        match = HEADING.match(line)
        if not match:
            continue
        if start is not None:
            end = index
            break
        if match.group("version") == version:
            start = index + 1
    if start is None:
        raise LookupError(f"no '## [{version}]' section in CHANGELOG.md")
    # Drop the link-reference footer if this is the last section.
    body = [
        line for line in lines[start:end] if not re.match(r"^\[[^\]]+\]: https?://", line)
    ]
    text = "\n".join(body).strip()
    if not text:
        raise LookupError(f"the '## [{version}]' section is empty")
    return text + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", help="version or tag, e.g. 1.0.0 or v1.0.0")
    parser.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    parser.add_argument("-o", "--output", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        notes = extract(args.changelog.read_text("utf-8"), args.version)
    except LookupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.output:
        args.output.write_text(notes, encoding="utf-8")
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
