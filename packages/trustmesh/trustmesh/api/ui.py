"""Serve the bundled web console from the API (``trustmesh serve --ui``).

Release wheels carry the built console in ``trustmesh/ui_static`` (see
``scripts/bundle_ui.py``). It is mounted at ``/ui/``, and ``/`` redirects there.

The console's static files are public: they hold no data, and the console asks for
an API key when an API call needs one. Its HTML is served with a ``trustmesh-api``
meta tag that points the console at this server (same origin), and with a strict
Content-Security-Policy that allows only same-origin scripts, styles, fonts, and
API calls. Hashed build assets are cached for a year; everything else revalidates.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response
from starlette.staticfiles import StaticFiles
from starlette.types import Scope

UI_DIR = Path(__file__).resolve().parent.parent / "ui_static"
UI_PREFIX = "/ui"

# The meta tag the console reads to call the API on its own origin.
API_META = '<meta name="trustmesh-api" content="same-origin" />'

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        # React and the graph libraries set inline style attributes.
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'self'",
        "worker-src 'self' blob:",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]
)

_IMMUTABLE = "public, max-age=31536000, immutable"
_REVALIDATE = "no-cache"


class UIBundleMissingError(RuntimeError):
    """``--ui`` was requested but this installation has no bundled console."""


def ui_available(directory: Path | None = None) -> bool:
    """Whether a built console is bundled with this installation."""

    return ((directory or UI_DIR) / "index.html").is_file()


def is_public_ui_path(method: str, path: str) -> bool:
    """Requests for the console's static files, which need no API key.

    Only reads are public. The paths are public whether or not the console is
    mounted: without it they answer 404, which reveals nothing.
    """

    if method not in {"GET", "HEAD"}:
        return False
    return path in {"/", UI_PREFIX} or path.startswith(UI_PREFIX + "/")


class _ConsoleFiles(StaticFiles):
    """Static files with cache headers suited to Vite's hashed build output."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        immutable = path.replace("\\", "/").startswith("assets/")
        response.headers["Cache-Control"] = _IMMUTABLE if immutable else _REVALIDATE
        return response


def _console_html(directory: Path) -> str:
    html = (directory / "index.html").read_text("utf-8")
    if "<head>" not in html:
        raise UIBundleMissingError(f"{directory / 'index.html'} has no <head> element")
    return html.replace("<head>", "<head>\n    " + API_META, 1)


def install_ui(app: FastAPI, directory: Path | None = None) -> None:
    """Mount the bundled console at ``/ui/`` and redirect ``/`` to it."""

    directory = directory or UI_DIR
    if not ui_available(directory):
        raise UIBundleMissingError(
            "this installation has no bundled web console. Install a release wheel, "
            "or build it from a source checkout with 'python scripts/bundle_ui.py'."
        )
    html = _console_html(directory)
    headers = {
        "Content-Security-Policy": CONTENT_SECURITY_POLICY,
        "Cache-Control": _REVALIDATE,
    }

    def console() -> HTMLResponse:
        return HTMLResponse(html, headers=headers)

    def to_console() -> RedirectResponse:
        return RedirectResponse(UI_PREFIX + "/", status_code=307)

    # Routes are matched before the mount, so the HTML always carries the meta tag.
    app.add_api_route("/", to_console, methods=["GET"], include_in_schema=False)
    app.add_api_route(UI_PREFIX, to_console, methods=["GET"], include_in_schema=False)
    for path in (UI_PREFIX + "/", UI_PREFIX + "/index.html"):
        app.add_api_route(path, console, methods=["GET"], include_in_schema=False)
    app.mount(UI_PREFIX, _ConsoleFiles(directory=directory), name="ui")
