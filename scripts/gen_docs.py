"""Generate the docs site's reference pages from the code.

- ``docs/reference/cli.md``: every ``trustmesh`` command, from the Typer app.
- ``docs/reference/api.md`` and ``docs/reference/openapi.json``: every HTTP
  endpoint, from the FastAPI app's OpenAPI schema.

``python scripts/gen_docs.py`` writes them; ``--check`` exits 1 when a committed
page is stale (CI runs it, and so does ``tests/test_docs.py``). The pages carry no
version number, so a release bump does not make them stale.
"""

from __future__ import annotations

import argparse
import enum
import json
import sys
import types
import typing
from pathlib import Path, PurePath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "docs" / "reference"
METHODS = ("get", "post", "put", "patch", "delete")


def _clean(text: str | None) -> str:
    """Help text as plain Markdown: no Rich markup escapes, normalized space."""

    if not text:
        return ""
    lines = [line.rstrip() for line in text.replace("\\[", "[").strip().splitlines()]
    # Typer joins the docstring's paragraphs with blank lines; keep them.
    return "\n".join(lines).replace("\b\n", "")


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def _option_rows(command: Any) -> list[str]:
    # Typer may vendor its own Click, so parameters are told apart by attribute.
    rows: list[str] = []
    for param in command.params:
        if param.name == "help":
            continue
        if param.param_type_name == "argument":
            name = f"`{_argument_name(param)}`"
            kind = "argument" + ("" if param.required else " (optional)")
            rows.append(f"| {name} | {kind} | {_cell(_argument_help(command, param))} |")
            continue
        names = ", ".join(f"`{n}`" for n in [*param.opts, *param.secondary_opts])
        detail = _cell(_clean(param.help))
        if param.envvar:
            envvars = [param.envvar] if isinstance(param.envvar, str) else param.envvar
            detail += f" (env: {', '.join(f'`{e}`' for e in envvars)})"
        if param.required:
            kind = "required"
        elif param.is_flag:
            kind = "flag"
        else:
            kind = _cell(_type_name(param))
        rows.append(f"| {names} | {kind} | {detail.strip()} |")
    return rows


def _argument_name(param: Any) -> str:
    # What Typer's Click shows for an argument (``human_readable_name``, which
    # Typer 0.28 and later no longer have): its metavar, else its name.
    return str(param.metavar) if param.metavar is not None else str(param.name)


_SCALAR_NAMES = {int: "int", float: "float", str: "str", bool: "bool"}


def _type_name(param: Any) -> str:
    """The Click type name of an option (``int``, ``path``, ``float range``...).

    Typer before 0.28 builds a Click type for each parameter. Later versions keep
    only the annotation (``type_descriptor``), so the same names come from that.
    """

    click_type = getattr(param, "type", None)
    if click_type is not None:
        return str(click_type.name)
    descriptor = param.type_descriptor
    annotation = _unwrap_optional(descriptor.annotation)
    if typing.get_origin(annotation) is list:
        # A repeatable option: Click names it by the type of each item.
        annotation = _unwrap_optional(typing.get_args(annotation)[0])
    if isinstance(annotation, type) and issubclass(annotation, PurePath):
        return "path"
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        return "choice"
    name = _SCALAR_NAMES.get(annotation, getattr(annotation, "__name__", "text"))
    return f"{name} range" if descriptor.is_ranged else name


def _unwrap_optional(annotation: Any) -> Any:
    if typing.get_origin(annotation) in (typing.Union, types.UnionType):
        members = [arg for arg in typing.get_args(annotation) if arg is not type(None)]
        if len(members) == 1:
            return members[0]
    return annotation


def _argument_help(command: Any, param: Any) -> str:
    # Typer keeps an argument's help on the parameter object it builds.
    return str(getattr(param, "help", "") or "")


def _walk(group: Any, path: list[str], out: list[str]) -> None:
    for name in sorted(group.commands):
        command = group.commands[name]
        if getattr(command, "hidden", False):
            continue
        full = [*path, name]
        level = "#" * min(2 + len(path), 4)
        out.append(f"{level} `trustmesh {' '.join(full)}`\n")
        help_text = _clean(command.help)
        if help_text:
            out.append(help_text + "\n")
        if hasattr(command, "commands"):
            out.append(
                "Subcommands: "
                + ", ".join(f"`{sub}`" for sub in sorted(command.commands))
                + ".\n"
            )
            _walk(command, full, out)
            continue
        rows = _option_rows(command)
        if rows:
            out.append("| Option | Kind | Description |\n| --- | --- | --- |")
            out.append("\n".join(rows) + "\n")


def cli_reference() -> str:
    import typer

    from trustmesh.cli.main import app

    root = typer.main.get_command(app)
    out = [
        "# CLI reference\n",
        "Generated from the Typer app by `scripts/gen_docs.py`; run "
        "`trustmesh <command> --help` for the same text in the terminal.\n",
    ]
    _walk(root, [], out)
    return "\n".join(out).rstrip() + "\n"


def openapi_schema() -> dict[str, Any]:
    from trustmesh.api import create_app
    from trustmesh.store import Database

    # An in-memory database: generating docs never touches a configured one.
    app = create_app(db=Database(url="sqlite://"), dev=True, synchronous=True)
    schema = app.openapi()
    # The pages are version independent; /version reports the running build.
    schema["info"]["version"] = "2"
    return schema


def api_reference(schema: dict[str, Any]) -> str:
    out = [
        "# HTTP API reference\n",
        "Generated from the FastAPI app by `scripts/gen_docs.py`. The full schema is "
        "[openapi.json](openapi.json); a running server also serves it at "
        "`/openapi.json` and interactive docs at `/docs`.\n",
        "Every endpoint except `/healthz`, `/readyz`, `/metrics` and `/version` "
        "needs an API key (`X-API-Key` or `Authorization: Bearer`), and errors are "
        "`application/problem+json`.\n",
    ]
    by_tag: dict[str, list[tuple[str, str, str]]] = {}
    for path, item in sorted(schema.get("paths", {}).items()):
        for method in METHODS:
            operation = item.get(method)
            if not operation:
                continue
            tag = (operation.get("tags") or ["other"])[0]
            summary = operation.get("summary") or ""
            by_tag.setdefault(tag, []).append((method.upper(), path, summary))
    for tag in sorted(by_tag):
        out.append(f"## {tag}\n")
        out.append("| Method | Path | Summary |\n| --- | --- | --- |")
        out.append(
            "\n".join(f"| {m} | `{p}` | {_cell(s)} |" for m, p, s in by_tag[tag]) + "\n"
        )
    return "\n".join(out).rstrip() + "\n"


def pages() -> dict[Path, str]:
    schema = openapi_schema()
    return {
        REFERENCE / "cli.md": cli_reference(),
        REFERENCE / "api.md": api_reference(schema),
        REFERENCE / "openapi.json": json.dumps(schema, indent=2, sort_keys=True) + "\n",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail on a stale page")
    args = parser.parse_args(argv)
    stale = []
    for path, text in pages().items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current == text:
            continue
        if args.check:
            stale.append(path.relative_to(ROOT).as_posix())
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(ROOT).as_posix()}")
    if stale:
        print("stale (run python scripts/gen_docs.py): " + ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
