"""Install the built distributions into a clean virtualenv and exercise them.

This is what a user gets from ``pip install``: no source tree, no editable
install. It checks that

- the wheel carries everything it should (migrations, action catalog, py.typed,
  the bundled console),
- the native core installs from its wheel and is the active matcher,
- ``trustmesh version``, ``analyze``, ``db upgrade``, and ``doctor`` work,
- ``trustmesh serve --ui`` serves the console, already pointed at itself.

Usage:

    python scripts/wheel_smoke.py --dist dist [--expect-native] [--expect-ui]

``--dist`` holds the ``trustmesh`` wheel and, for ``--expect-native``, a
``trustmesh-core`` wheel for this platform. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCENARIO = ROOT / "scenarios" / "starter-org" / "environment.json"

REQUIRED_IN_WHEEL = (
    "trustmesh/__init__.py",
    "trustmesh/py.typed",
    "trustmesh/data/actions.json",
    "trustmesh/migrations/env.py",
    "trustmesh/migrations/versions/0001_initial.py",
)
FORBIDDEN_IN_WHEEL = ("__pycache__", ".pyc", ".db", "node_modules")


def ok(message: str) -> None:
    print(f"ok  {message}", flush=True)


def fail(message: str) -> None:
    print(f"FAIL {message}", flush=True)
    sys.exit(1)


def _wheel(dist: Path, name: str) -> Path | None:
    found = sorted(dist.glob(f"{name}-*.whl"))
    return found[-1] if found else None


def check_wheel(wheel: Path, expect_ui: bool) -> None:
    names = set(zipfile.ZipFile(wheel).namelist())
    missing = [n for n in REQUIRED_IN_WHEEL if n not in names]
    if expect_ui:
        missing += [n for n in ("trustmesh/ui_static/index.html",) if n not in names]
    if missing:
        fail(f"{wheel.name} is missing {missing}")
    junk = sorted(n for n in names if any(bad in n for bad in FORBIDDEN_IN_WHEEL))
    if junk:
        fail(f"{wheel.name} ships unwanted files: {junk[:5]}")
    ok(f"{wheel.name}: {len(names)} files, nothing missing, nothing unwanted")


def run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kwargs
    )  # type: ignore[call-overload]
    if result.returncode != 0:
        print(result.stdout[-3000:], result.stderr[-3000:], sep="\n")
        fail(f"{' '.join(str(c) for c in cmd[:4])} exited {result.returncode}")
    return result


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--expect-native", action="store_true")
    parser.add_argument("--expect-ui", action="store_true")
    parser.add_argument("--keep", action="store_true", help="keep the virtualenv")
    args = parser.parse_args(argv)

    dist = args.dist.resolve()
    wheel = _wheel(dist, "trustmesh")
    if wheel is None:
        fail(f"no trustmesh wheel in {dist}")
    assert wheel is not None
    check_wheel(wheel, args.expect_ui)

    work = Path(tempfile.mkdtemp(prefix="tm-wheel-smoke-"))
    env_dir = work / "venv"
    venv.create(env_dir, with_pip=True)
    bindir = env_dir / ("Scripts" if os.name == "nt" else "bin")
    python = bindir / ("python.exe" if os.name == "nt" else "python")
    trustmesh = bindir / ("trustmesh.exe" if os.name == "nt" else "trustmesh")
    pip = [str(python), "-m", "pip", "--disable-pip-version-check", "-q"]
    # Run from an empty directory so nothing resolves against the source tree.
    cwd = work
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRUSTMESH_")} | {
        "TRUSTMESH_DATABASE_URL": f"sqlite:///{(work / 'smoke.db').as_posix()}"
    }

    try:
        if args.expect_native:
            # The platform's core wheel, from the dist directory only.
            run(
                [
                    *pip,
                    "install",
                    "--no-index",
                    "--find-links",
                    str(dist),
                    "trustmesh-core",
                ]
            )
        # First a base install, with no extras: the CLI must work on its own.
        run([*pip, "install", str(wheel)])
        run([str(trustmesh), "version"], cwd=cwd, env=env)
        run([str(trustmesh), "doctor"], cwd=cwd, env=env)
        run(
            [str(trustmesh), "analyze", str(SCENARIO), "-o", str(work / "base.json")],
            cwd=cwd,
            env=env,
        )
        serve = subprocess.run(
            [str(trustmesh), "serve", "--dev"],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=120,
        )
        if serve.returncode == 0 or "trustmesh[api]" not in serve.stdout + serve.stderr:
            fail(
                f"serve without the api extra should name it:\n{serve.stdout}{serve.stderr}"
            )
        render = subprocess.run(
            [str(trustmesh), "graph", "render", str(SCENARIO)],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=120,
        )
        if (
            render.returncode == 0
            or "trustmesh[tui]" not in render.stdout + render.stderr
        ):
            fail(
                f"graph render without the tui extra should name it:\n{render.stdout}{render.stderr}"
            )
        ok(
            "base install (no extras): version, doctor, and analyze run; "
            "serve and graph render name their extras"
        )

        run([*pip, "install", f"{wheel}[api,tui]"])
        ok(f"installed {wheel.name}[api,tui] into a clean virtualenv")
        frame = work / "frame.txt"
        run(
            [
                str(trustmesh),
                "graph",
                "render",
                str(SCENARIO),
                "--out",
                str(frame),
                "--no-cache",
            ],
            cwd=cwd,
            env=env,
        )
        if "admin" not in frame.read_text(encoding="utf-8"):
            fail("graph render wrote a frame without the admin label")
        ok("graph render draws the starter scenario")

        version = run([str(trustmesh), "version"], cwd=cwd, env=env).stdout
        if args.expect_native and "native trustmesh_core" not in version:
            fail(f"native matcher not active:\n{version}")
        ok(" / ".join(line.strip() for line in version.splitlines() if line.strip()))

        out = work / "findings.json"
        run([str(trustmesh), "analyze", str(SCENARIO), "-o", str(out)], cwd=cwd, env=env)
        findings = json.loads(out.read_text("utf-8"))
        count = (
            len(findings)
            if isinstance(findings, list)
            else len(findings.get("findings", []))
        )
        if count == 0:
            fail("analyze found nothing in the starter scenario")
        ok(f"analyze: {count} findings in the starter scenario")

        run([str(trustmesh), "db", "upgrade"], cwd=cwd, env=env)
        report = json.loads(
            run([str(trustmesh), "doctor", "--json"], cwd=cwd, env=env).stdout
        )
        statuses = {f"{c['section']}/{c['name']}": c["status"] for c in report["checks"]}
        if statuses.get("database/schema") != "ok":
            fail(f"doctor database check: {statuses.get('database/schema')}")
        if args.expect_native and statuses.get("matcher/backend") != "ok":
            fail(f"doctor matcher check: {statuses.get('matcher/backend')}")
        if args.expect_ui and statuses.get("web console/bundle") != "ok":
            fail("doctor does not see the bundled console")
        ok(
            f"doctor: {sum(s == 'fail' for s in statuses.values())} failures, schema at head"
        )

        if args.expect_ui:
            port = free_port()
            server = subprocess.Popen(
                [str(trustmesh), "serve", "--dev", "--ui", "--port", str(port)],
                cwd=cwd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            base = f"http://127.0.0.1:{port}"
            try:
                for _ in range(60):
                    try:
                        if get(f"{base}/healthz")[0] == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.5)
                else:
                    fail("serve --ui did not become healthy")
                status, html = get(f"{base}/ui/")
                if status != 200 or 'name="trustmesh-api"' not in html:
                    fail(f"/ui/ answered {status} without the API meta tag")
                asset = html.split('src="./', 1)[1].split('"', 1)[0]
                if get(f"{base}/ui/{asset}")[0] != 200:
                    fail(f"/ui/{asset} is not served")
                ok("serve --ui: console served at /ui/, pointed at its own API")
            finally:
                server.terminate()
                server.wait(15)
    finally:
        if args.keep:
            print(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print("PASS wheel smoke")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
