"""``trustmesh doctor``: what is installed, configured, reachable, and supported.

Every check returns a :class:`Check` with one of four statuses:

- ``ok``: works as configured.
- ``info``: optional and absent, or purely descriptive.
- ``warn``: works, but something should change (a deprecated setting, a schema
  behind the code, an open API).
- ``fail``: configured but broken (an unreachable database or Redis, invalid
  settings). ``trustmesh doctor`` exits 1 when any check fails.

The checks never change anything: no database file is created, no migration runs,
no key is printed. Optional dependencies are only imported when they are installed.
"""

from __future__ import annotations

import importlib.metadata as metadata
import importlib.util
import logging
import os
import platform
import re
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from trustmesh import __version__

Status = Literal["ok", "info", "warn", "fail"]
STATUSES: tuple[Status, ...] = ("ok", "info", "warn", "fail")

PACKAGE_DIR = Path(__file__).resolve().parent
CONNECT_TIMEOUT = 3  # seconds, for Postgres and Redis


@dataclass(frozen=True)
class Check:
    section: str
    name: str
    status: Status
    detail: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


# --- helpers -------------------------------------------------------------------


def redact_url(url: str) -> str:
    """``url`` with any password replaced, for display."""

    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparseable url>"
    if parts.password is None:
        return url
    user = parts.username or ""
    host = parts.hostname or ""
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return urlunsplit(parts._replace(netloc=f"{user}:***@{host}"))


def _short(exc: BaseException) -> str:
    text = " ".join(str(exc).split())
    if len(text) > 160:
        text = text[:157] + "..."
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_EXTRA_MARKER = re.compile(r"""extra\s*==\s*["']([^"']+)["']""")


def declared_extras() -> dict[str, list[str]]:
    """The package's optional extras and the distributions each one needs.

    Read from the installed metadata, so the report always matches the release.
    ``all`` and the development-only extras are left out.
    """

    try:
        requirements = metadata.requires("trustmesh") or []
    except metadata.PackageNotFoundError:
        return {}
    extras: dict[str, list[str]] = {}
    for requirement in requirements:
        marker = _EXTRA_MARKER.search(requirement)
        name = _REQUIREMENT.match(requirement)
        if marker is None or name is None:
            continue
        extra, dist = marker.group(1), name.group(1)
        if extra in {"all", "dev", "bench"} or dist.lower() == "trustmesh":
            continue
        extras.setdefault(extra, []).append(dist)
    return dict(sorted(extras.items()))


def _dist_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


# --- checks --------------------------------------------------------------------


def check_runtime() -> list[Check]:
    section = "runtime"
    impl = platform.python_implementation()
    return [
        Check(section, "trustmesh", "ok", f"{__version__} ({PACKAGE_DIR})"),
        Check(
            section,
            "python",
            "ok",
            f"{impl} {platform.python_version()} ({sys.executable})",
        ),
        Check(section, "platform", "info", f"{platform.system()} {platform.machine()}"),
    ]


def check_matcher() -> list[Check]:
    from trustmesh.policy.matching import backend_name

    backend = backend_name()
    if not backend.startswith("native"):
        return [
            Check(
                "matcher",
                "backend",
                "info",
                f"{backend} (pip install 'trustmesh[native]' for the Rust matcher)",
            )
        ]
    core = _dist_version("trustmesh-core") or backend.rsplit(" ", 1)[-1]
    if core.split("+")[0] != __version__:
        return [
            Check(
                "matcher",
                "backend",
                "warn",
                f"{backend}; trustmesh-core {core} differs from trustmesh {__version__}",
            )
        ]
    return [Check("matcher", "backend", "ok", backend)]


def check_extras(extras: dict[str, list[str]] | None = None) -> list[Check]:
    extras = declared_extras() if extras is None else extras
    if not extras:
        return [
            Check(
                "extras",
                "metadata",
                "info",
                "package metadata not found (running from a source tree?)",
            )
        ]
    checks: list[Check] = []
    for extra, dists in extras.items():
        versions = {dist: _dist_version(dist) for dist in dists}
        present = {d: v for d, v in versions.items() if v}
        missing = [d for d, v in versions.items() if not v]
        hint = f"pip install 'trustmesh[{extra}]'"
        if not missing:
            listed = ", ".join(f"{d} {v}" for d, v in present.items())
            checks.append(Check("extras", extra, "ok", listed))
        elif present:
            checks.append(
                Check(
                    "extras",
                    extra,
                    "warn",
                    f"partly installed, missing {', '.join(missing)} ({hint})",
                )
            )
        else:
            checks.append(Check("extras", extra, "info", f"not installed ({hint})"))
    return checks


def check_web_console() -> list[Check]:
    index = PACKAGE_DIR / "ui_static" / "index.html"
    if index.is_file():
        return [
            Check(
                "web console", "bundle", "ok", "bundled; 'trustmesh serve --ui' serves it"
            )
        ]
    return [
        Check(
            "web console",
            "bundle",
            "info",
            "not bundled (release wheels include it; from source: "
            "python scripts/bundle_ui.py)",
        )
    ]


def _sqlite_missing(url: str) -> Path | None:
    """The path of a file-backed SQLite database that does not exist yet."""

    if not url.startswith("sqlite"):
        return None
    from sqlalchemy.engine import make_url

    database = make_url(url).database
    if not database or database == ":memory:" or database.startswith("file:"):
        return None
    path = Path(database)
    return None if path.exists() else path


def check_database(settings: Any) -> list[Check]:
    section = "database"
    url: str = settings.database_url
    shown = redact_url(url)
    if not (_installed("sqlalchemy") and _installed("alembic")):
        return [Check(section, "schema", "info", f"{shown}: needs the 'api' extra")]
    missing = _sqlite_missing(url)
    if missing is not None:
        return [
            Check(
                section,
                "schema",
                "info",
                f"{shown}: not created yet; 'trustmesh db upgrade' creates it",
            )
        ]

    # Alembic logs its plugin setup at INFO when imported; keep the report clean.
    logging.getLogger("alembic").setLevel(logging.WARNING)
    from trustmesh.store.migrate import migration_status

    try:
        status = migration_status(url, connect_timeout=CONNECT_TIMEOUT)
    except Exception as exc:
        return [Check(section, "schema", "fail", f"{shown}: {_short(exc)}")]
    if status.up_to_date:
        return [Check(section, "schema", "ok", f"{shown}: at {status.head}")]
    if status.unversioned_tables:
        detail = "created without migrations; 'trustmesh db upgrade' adopts it"
    elif status.current is None:
        detail = "empty; run 'trustmesh db upgrade'"
    else:
        detail = (
            f"at {status.current}, code expects {status.head}; run 'trustmesh db upgrade'"
        )
    return [Check(section, "schema", "warn", f"{shown}: {detail}")]


def _redis_ping(url: str) -> None:
    import redis

    client = redis.Redis.from_url(
        url, socket_connect_timeout=CONNECT_TIMEOUT, socket_timeout=CONNECT_TIMEOUT
    )
    try:
        client.ping()
    finally:
        client.close()


def check_queue(settings: Any, ping: Callable[[str], None] = _redis_ping) -> list[Check]:
    section = "queue"
    uses_redis = (
        settings.queue_backend == "redis" or settings.rate_limit_backend == "redis"
    )
    checks = [
        Check(
            section,
            "jobs",
            "ok",
            "redis stream ('trustmesh worker' runs them)"
            if settings.queue_backend == "redis"
            else "in-process thread pool (not durable; fine for one API process)",
        ),
        Check(
            section,
            "rate limits",
            "ok",
            "shared in Redis"
            if settings.rate_limit_backend == "redis"
            else "per process (memory)",
        ),
    ]
    if not uses_redis:
        return checks
    shown = redact_url(settings.redis_url or "")
    if not _installed("redis"):
        checks.append(
            Check(section, "redis", "fail", f"{shown}: needs the 'redis' extra")
        )
        return checks
    try:
        ping(settings.redis_url)
    except Exception as exc:
        checks.append(Check(section, "redis", "fail", f"{shown}: {_short(exc)}"))
    else:
        checks.append(Check(section, "redis", "ok", f"{shown}: reachable"))
    return checks


def check_auth(settings: Any) -> list[Check]:
    section = "auth"
    if not _installed("fastapi"):
        return [Check(section, "api keys", "info", "the API needs the 'api' extra")]
    from trustmesh.api.keys import KeyConfigError, load_keyring

    try:
        keyring = load_keyring(settings)
    except KeyConfigError as exc:
        return [Check(section, "api keys", "fail", str(exc))]
    tenants = len(keyring.tenants())
    if not keyring:
        if settings.require_auth:
            return [
                Check(
                    section,
                    "api keys",
                    "fail",
                    "TRUSTMESH_REQUIRE_AUTH is set but no keys are configured; "
                    "'trustmesh serve' will refuse to start",
                )
            ]
        return [
            Check(
                section,
                "api keys",
                "warn",
                "none configured: the API is open (deprecated outside "
                "'trustmesh serve --dev'; see 'trustmesh keys generate')",
            )
        ]
    detail = f"{len(keyring)} key(s) for {tenants} tenant(s)"
    if keyring.plaintext_count:
        return [
            Check(
                section,
                "api keys",
                "warn",
                f"{detail}; {keyring.plaintext_count} plaintext entr"
                f"{'y' if keyring.plaintext_count == 1 else 'ies'} (deprecated: use "
                "'trustmesh keys hash')",
            )
        ]
    required = (
        "required" if settings.require_auth else "optional (set TRUSTMESH_REQUIRE_AUTH)"
    )
    return [Check(section, "api keys", "ok", f"{detail}; auth {required}")]


def check_tracing(settings: Any) -> list[Check]:
    if not settings.otel_enabled:
        return [Check("tracing", "opentelemetry", "info", "disabled")]
    if not _installed("opentelemetry.sdk"):
        return [
            Check(
                "tracing",
                "opentelemetry",
                "fail",
                "TRUSTMESH_OTEL_ENABLED is set but the 'otel' extra is not installed",
            )
        ]
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "the OTLP default")
    return [Check("tracing", "opentelemetry", "ok", f"exporting to {endpoint}")]


def check_terminal(env: dict[str, str] | None = None, console: Any = None) -> list[Check]:
    """What the terminal supports, for the CLI views and terminal graphics."""

    from rich.console import Console

    env = dict(os.environ) if env is None else env
    console = console or Console()
    section = "terminal"
    width, height = console.size
    checks = [
        Check(
            section,
            "output",
            "info",
            f"{'interactive terminal' if console.is_terminal else 'not a terminal'}, "
            f"{width}x{height}, encoding {console.encoding}",
        ),
        Check(
            section,
            "color",
            "info",
            "disabled by NO_COLOR"
            if env.get("NO_COLOR")
            else (console.color_system or "none"),
        ),
    ]
    try:
        from trustmesh.render3d.detect import detect
    except ImportError:
        graphics = "3D rendering needs numpy (pip install 'trustmesh[tui]')"
    else:
        # No active probe here: doctor output may be piped or logged.
        from types import SimpleNamespace

        stream = SimpleNamespace(
            isatty=lambda: bool(console.is_terminal), encoding=console.encoding
        )
        caps = detect(env=env, stream=stream, probe=False)  # type: ignore[arg-type]
        graphics = f"graph render would use {caps.renderer} ({caps.reason})"
    hints = [
        f"{name}={env[name]}"
        for name in ("TERM", "COLORTERM", "TERM_PROGRAM", "WT_SESSION")
        if env.get(name)
    ]
    detail = graphics + (f" ({', '.join(hints)})" if hints else "")
    checks.append(Check(section, "graphics", "info", detail))
    return checks


def run_checks(load_settings: Callable[[], Any] | None = None) -> list[Check]:
    """Every check, in display order."""

    checks = check_runtime() + check_matcher() + check_extras() + check_web_console()
    if load_settings is None:
        from trustmesh.config import get_settings

        load_settings = get_settings
    try:
        settings = load_settings()
    except Exception as exc:
        checks.append(
            Check("configuration", "TRUSTMESH_*", "fail", f"invalid: {_short(exc)}")
        )
    else:
        checks.append(Check("configuration", "TRUSTMESH_*", "ok", "valid"))
        checks += check_database(settings)
        checks += check_queue(settings)
        checks += check_auth(settings)
        checks += check_tracing(settings)
    checks += check_terminal()
    return checks


def exit_code(checks: list[Check], strict: bool = False) -> int:
    failing = {"fail", "warn"} if strict else {"fail"}
    return 1 if any(check.status in failing for check in checks) else 0
