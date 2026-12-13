"""Build the web console and bundle it into the Python package.

``trustmesh serve --ui`` serves the console from ``trustmesh/ui_static``. That
directory is git-ignored and produced by this script; the release workflow runs it
before ``python -m build`` so every wheel and sdist carries the console.

Usage (from the repository root):

    python scripts/bundle_ui.py               # npm ci, npm run build, copy
    python scripts/bundle_ui.py --no-install  # reuse frontend/node_modules
    python scripts/bundle_ui.py --no-build    # copy an existing frontend/dist
    python scripts/bundle_ui.py --clean       # remove the bundle
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
DIST = FRONTEND / "dist"
TARGET = ROOT / "packages" / "trustmesh" / "trustmesh" / "ui_static"

# Files the server needs; a build missing any of them is not shipped.
REQUIRED = ("index.html", "favicon.svg", "sample.json")


def _npm(*args: str) -> None:
    npm = shutil.which("npm")
    if npm is None:
        sys.exit("npm is not on PATH; install Node.js 22.12 or later")
    print("$ npm " + " ".join(args), flush=True)
    subprocess.run([npm, *args], cwd=FRONTEND, check=True)


def _check(directory: Path) -> None:
    missing = [name for name in REQUIRED if not (directory / name).is_file()]
    if missing:
        sys.exit(f"{directory} is not a complete console build; missing {missing}")
    index = (directory / "index.html").read_text("utf-8")
    if 'src="/' in index or 'href="/' in index:
        sys.exit("index.html uses absolute asset paths; vite.config.ts needs base './'")
    if "fonts.googleapis.com" in index:
        sys.exit("index.html loads remote fonts; the bundled console must be offline")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-install", action="store_true", help="skip npm ci")
    parser.add_argument("--no-build", action="store_true", help="skip npm run build")
    parser.add_argument("--clean", action="store_true", help="remove the bundle")
    args = parser.parse_args(argv)

    if TARGET.exists():
        shutil.rmtree(TARGET)
    if args.clean:
        print(f"removed {TARGET.relative_to(ROOT)}")
        return 0

    if not args.no_build:
        if not args.no_install:
            _npm("ci", "--no-audit", "--no-fund")
        _npm("run", "build")
    _check(DIST)
    shutil.copytree(DIST, TARGET)
    files = [p for p in TARGET.rglob("*") if p.is_file()]
    size = sum(p.stat().st_size for p in files)
    print(
        f"bundled {len(files)} files ({size / 1_048_576:.1f} MiB) into "
        f"{TARGET.relative_to(ROOT).as_posix()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
