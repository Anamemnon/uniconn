# tests/unit/cli/test_cmd_files.py
"""Unit-тесты CLI-команд передачи файлов, синхронизации, шаблонизации и expect."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn import cli
from uniconn.cli import CliRunner


def test_cli_sync_template_and_expect_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CLI-команды sync, template и expect корректно выполняются на local://."""
    src = tmp_path / "cli_src"
    dst = tmp_path / "cli_dst"
    src.mkdir()
    (src / "hello.txt").write_text("hello template", encoding="utf-8")

    monkeypatch.setattr("sys.argv", ["uniconn", "sync", str(src), str(dst), "local://", "--format", "json"])
    with pytest.raises(SystemExit) as exc_sync:
        cli.main()
    assert exc_sync.value.code == 0
    assert (dst / "hello.txt").read_text(encoding="utf-8") == "hello template"

    tpl_out = tmp_path / "cli_rendered.conf"
    monkeypatch.setattr(
        "sys.argv",
        [
            "uniconn",
            "template",
            "env=$env",
            str(tpl_out),
            "local://",
            "-D",
            "env=staging",
            "--format",
            "json",
        ],
    )
    with pytest.raises(SystemExit) as exc_tpl:
        cli.main()
    assert exc_tpl.value.code == 0
    assert tpl_out.read_text(encoding="utf-8") == "env=staging"

    monkeypatch.setattr(
        "sys.argv",
        [
            "uniconn",
            "expect",
            "local://",
            "python3 -u -c \"x = input('Ask: '); print('ANS=' + x)\"",
            "-p",
            "Ask:=ok\\n",
            "--final-prompt",
            "ANS=ok",
            "--format",
            "json",
        ],
    )
    with pytest.raises(SystemExit) as exc_exp:
        cli.main()
    assert exc_exp.value.code == 0


def test_cli_upload_and_download_commands() -> None:
    """Команды uniconn upload и uniconn download вызывают методы ConnectionPool."""
    app = cli.create_cli_app()
    runner = CliRunner()

    mock_pool = MagicMock()
    mock_pool._uris = ["ssh://node1", "ssh://node2"]
    mock_pool._target_key = lambda x: str(x)
    mock_pool.files.upload = AsyncMock(return_value=None)
    mock_pool.files.download = AsyncMock(
        return_value={
            "ssh://node1": "/tmp/node1.log",
            "ssh://node2": "/tmp/node2.log",
        }
    )

    with patch("uniconn.cli.ConnectionPool", return_value=mock_pool):
        up_res = runner.invoke(
            app,
            [
                "upload",
                "./local.txt",
                "/remote.txt",
                "ssh://node1",
                "ssh://node2",
                "--format",
                "json",
            ],
        )
        assert up_res.exit_code == 0, up_res.output
        up_json = json.loads(up_res.output)
        assert up_json["action"] == "upload"
        assert up_json["ok"] is True
        mock_pool.files.upload.assert_awaited_once_with(
            "./local.txt", "/remote.txt", recurse=False
        )

        down_res = runner.invoke(
            app,
            [
                "download",
                "/var/log/syslog",
                "/tmp/{host}.log",
                "ssh://node1",
                "ssh://node2",
                "--format",
                "json",
            ],
        )
        assert down_res.exit_code == 0, down_res.output
        down_json = json.loads(down_res.output)
        assert down_json["action"] == "download"
        assert down_json["saved"]["ssh://node1"] == "/tmp/node1.log"
