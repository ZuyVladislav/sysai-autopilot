"""CLI-интерфейс `sysai` (базовый каркас PR #1; полный функционал добавляется в PR #4)."""

from __future__ import annotations

import json

import typer

from sysai_brain import __version__
from sysai_brain.protocol import PROTOCOL_VERSION

app = typer.Typer(
    name="sysai",
    help="SysAI v2 — Open-Source AI Ops / AI-сисадмин (Read-Only First + Policy-Gate).",
    no_args_is_help=True,
)


@app.callback()
def main_callback() -> None:
    """Точка входа CLI SysAI v2."""


@app.command("info")
def info() -> None:
    """Вывести версию `sysai-brain` и версию протокола."""
    payload = {
        "component": "sysai-brain",
        "version": __version__,
        "protocol_version": PROTOCOL_VERSION,
        "principle": "read_only_first",
    }
    typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    app()
