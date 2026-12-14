# tests/unit/cli/test_cmd_diag.py
"""Тесты CLI-команды ``uniconn diag``."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from tests.helpers import make_result
from uniconn import Connection, PingResult, cli
from uniconn.cli import CliRunner
from uniconn.config.models import ConnectionConfig


def test_cli_diag_help() -> None:
    """``uniconn diag --help`` отображает справку и ключевые опции."""
    app = cli.create_cli_app()
    res = CliRunner().invoke(app, ["diag", "--help"])
    assert res.exit_code == 0
    assert "--cmd" in res.stdout
    assert "--stream" in res.stdout
    assert "--archive-format" in res.stdout
    assert "--duration" in res.stdout


def test_cli_diag_single_host_json_and_archive(tmp_path: Path) -> None:
    """``uniconn diag`` собирает static cmd + stream на одиночном хосте и выдаёт JSON-отчёт."""
    conn = Connection.from_uri("local://")
    conn.run = AsyncMock(return_value=make_result("BIOS F10\n"))  # type: ignore[method-assign]
    conn.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="srv-cli", alive=True, latency_ms=1.0, transport="local")
    )

    async def fake_stream(command: str, timeout: float | None = None, **kw: Any) -> AsyncIterator[str]:
        del command, timeout, kw
        yield "runtime line 1\n"

    conn.stream = fake_stream  # type: ignore[method-assign]

    app = cli.create_cli_app()
    arch_file = tmp_path / "cli_diag.tar.gz"
    with patch.object(cli.Connection, "from_uri", return_value=conn):
        res = CliRunner().invoke(
            app,
            [
                "diag",
                "ssh://root@srv-cli",
                "--cmd",
                "dmi=dmidecode -t 0",
                "--stream",
                "dmesg=dmesg -w",
                "--duration",
                "0.1",
                "--out-dir",
                str(tmp_path / "ws"),
                "--archive-format",
                "tar.gz",
                "--archive-path",
                str(arch_file),
                "--sha256",
                "--no-pre-facts",
                "--no-post-facts",
                "--format",
                "json",
            ],
        )

    assert res.exit_code == 0, res.stderr
    assert arch_file.exists()
    assert arch_file.with_name("cli_diag.tar.gz.sha256").exists()
    payload = json.loads(res.stdout)
    assert payload["host"] == "localhost"
    assert "pre/dmi" in payload["static_artifacts"]
    assert payload["archive_sha256"] is not None


def test_cli_diag_fleet_pool_json(tmp_path: Path) -> None:
    """``uniconn diag`` при нескольких URI автоматически запускает групповую диагностику пула."""
    c1 = Connection.from_config(ConnectionConfig(host="h1", transport="local"))
    c1.run = AsyncMock(return_value=make_result("ok1\n"))  # type: ignore[method-assign]
    c1.ping = AsyncMock(return_value=PingResult(host="h1", alive=True, latency_ms=1.0, transport="local"))  # type: ignore[method-assign]

    c2 = Connection.from_config(ConnectionConfig(host="h2", transport="local"))
    c2.run = AsyncMock(return_value=make_result("ok2\n"))  # type: ignore[method-assign]
    c2.ping = AsyncMock(return_value=PingResult(host="h2", alive=True, latency_ms=1.0, transport="local"))  # type: ignore[method-assign]

    app = cli.create_cli_app()
    fake_pool = cli.ConnectionPool([c1, c2])
    fake_pool._target_keys = ["h1", "h2"]
    mock_pool_cls = MagicMock(return_value=fake_pool)

    with patch.object(cli, "ConnectionPool", mock_pool_cls):
        res = CliRunner().invoke(
            app,
            [
                "diag",
                "ssh://root@h1",
                "ssh://root@h2",
                "--cmd",
                "uname=uname -r",
                "--out-dir",
                str(tmp_path / "fleet_ws"),
                "--archive-format",
                "zip",
                "--no-pre-facts",
                "--no-post-facts",
                "--format",
                "json",
            ],
        )

    assert res.exit_code == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["all_survived"] is True
    assert set(data["hosts"].keys()) == {"h1", "h2"}
