"""``trustmesh keys``: create and hash API keys for ``TRUSTMESH_API_KEYS``.

Keys are shown exactly once, at generation. The service only ever needs the
hashed entry (``sha256:<hex>:<tenant>``), so the configuration and the process
hold no usable credential.
"""

from __future__ import annotations

import sys

import typer
from rich.console import Console

from trustmesh.api.keys import (
    KeyConfigError,
    config_entry,
    generate_key,
    hash_key,
    key_id_for_digest,
)

keys_app = typer.Typer(help="Create and hash API keys for the HTTP API.")

# Windows PowerShell 5.1 prefixes piped text with a UTF-8 byte order mark. It is
# invisible, so hashing it along with the key would silently produce an entry
# that never matches. Strip it, whether decoded as UTF-8 or as a legacy code page.
_BOMS = ("\ufeff", "\u00ef\u00bb\u00bf")


def _strip_bom(text: str) -> str:
    for bom in _BOMS:
        if text.startswith(bom):
            return text[len(bom) :]
    return text


console = Console()
err = Console(stderr=True)


@keys_app.command("generate")
def keys_generate(
    tenant: str = typer.Option(..., "--tenant", "-t", help="tenant the key belongs to"),
    count: int = typer.Option(1, min=1, max=50, help="how many keys to create"),
) -> None:
    """Create random API keys and print each key with its hashed config entry.

    Give the key to the client, and put only the hashed entry in
    TRUSTMESH_API_KEYS (comma separated).
    """

    entries: list[str] = []
    for _ in range(count):
        key = generate_key()
        try:
            entry = config_entry(key, tenant)
        except KeyConfigError as exc:
            raise typer.BadParameter(str(exc), param_hint="--tenant") from exc
        entries.append(entry)
        key_id = key_id_for_digest(hash_key(key))
        console.print(f"[bold]key id[/bold]   {key_id}  (tenant {tenant})")
        console.print(f"[bold]api key[/bold]  {key}", soft_wrap=True)
        console.print(f"[bold]entry[/bold]    {entry}", soft_wrap=True)
        console.print()
    err.print(
        "[yellow]The API keys above are shown once and are not stored anywhere. "
        "Give each to its client now.[/yellow]"
    )
    err.print(f"TRUSTMESH_API_KEYS={','.join(entries)}", soft_wrap=True)


@keys_app.command("hash")
def keys_hash(
    tenant: str = typer.Option(..., "--tenant", "-t", help="tenant the key belongs to"),
) -> None:
    """Print the hashed config entry for an existing key read from stdin.

    Use this to migrate deprecated plaintext entries without rotating the key:
    `echo -n "$KEY" | trustmesh keys hash --tenant team-a`. The key is read from
    standard input so it never appears in the shell history or process list.
    """

    if sys.stdin.isatty():
        err.print("Paste the key, then press Enter:")
    key = _strip_bom(sys.stdin.readline()).strip()
    if not key:
        raise typer.BadParameter("no key on standard input")
    try:
        entry = config_entry(key, tenant)
    except KeyConfigError as exc:
        raise typer.BadParameter(str(exc), param_hint="--tenant") from exc
    console.print(entry, soft_wrap=True)
