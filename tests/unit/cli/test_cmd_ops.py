# tests/unit/cli/test_cmd_ops.py
"""Unit-тесты CLI-команд эксплуатации (policy, ping, facts, tail, exec-script, bmc)."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from rich.console import Console

from uniconn import Result, cli
from uniconn.cli import CliRunner
from uniconn.cli.app import create_cli_app


class TestPolicyCLI:
    """Проверка CLI-команд `uniconn policy parse` и `uniconn policy eval`."""

    def test_cli_policy_parse_and_eval_json(self) -> None:
        buf = io.StringIO()
        con = Console(file=buf, force_terminal=False, color_system=None)
        app = create_cli_app(console=con)

        app(
            [
                "policy",
                "parse",
                "sudo find /tmp -name '*.tmp' -exec rm -f {} \\;",
                "--format",
                "json",
            ],
            result_action="return_value",
        )
        parsed_out = json.loads(buf.getvalue())
        assert "find" in parsed_out["verbs"]
        assert "rm" in parsed_out["verbs"]

        buf.seek(0)
        buf.truncate(0)
        app(
            [
                "policy",
                "eval",
                "systemctl restart postgresql",
                "--host",
                "prod-db-01",
                "--env",
                "prod",
                "--role",
                "operator",
                "--sudo",
                "--preset",
                "prod-guard",
                "--format",
                "json",
            ],
            result_action="return_value",
        )
        eval_out = json.loads(buf.getvalue())
        assert eval_out["decision"] == "REQUIRE_APPROVAL"
        assert eval_out["requires_approval"] is True


class TestOpsCLICommands:
    """Тесты CLI-команд эксплуатации (ping, facts --diff, exec-script)."""

    def test_cli_ping_facts_diff_and_exec_script(self, tmp_path) -> None:
        """Проверить работу CLI-команд ping, facts --diff и exec-script через CliRunner."""
        import sys

        from uniconn.cli import CliRunner

        runner = CliRunner()
        app = create_cli_app()

        res_ping = runner.invoke(app, ["ping", "local://", "--format", "json"])
        assert res_ping.exit_code == 0
        ping_data = json.loads(res_ping.stdout)
        assert ping_data["local://"]["alive"] is True

        res_diff = runner.invoke(app, ["facts", "local://", "--diff", "--format", "json"])
        assert res_diff.exit_code == 0
        diff_data = json.loads(res_diff.stdout)
        assert diff_data["has_drift"] is False
        assert diff_data["baseline_host"] == "local://"

        if sys.platform == "win32":
            script = tmp_path / "cli_hello.bat"
            script.write_text("@echo off\necho CLI_SCRIPT_OK:%1\n", encoding="utf-8")
        else:
            script = tmp_path / "cli_hello.sh"
            script.write_text('#!/bin/sh\necho "CLI_SCRIPT_OK:$1"\n', encoding="utf-8")
        res_scr = runner.invoke(
            app,
            ["exec-script", str(script), "local://", "--args", "cli-arg", "--format", "json"],
        )
        assert res_scr.exit_code == 0
        scr_data = json.loads(res_scr.stdout, strict=False)
        assert scr_data["local://"]["ok"] is True
        assert "CLI_SCRIPT_OK:cli-arg" in scr_data["local://"]["stdout"]


class TestExecutionAndOpsCLI:
    """Тесты CLI-команд run, run-multi, bmc и bg-status."""

    def test_cli_run_json_and_sudo(self) -> None:
        """uniconn run поддерживает --format json."""
        app = create_cli_app()
        runner = CliRunner()

        res = runner.invoke(
            app,
            ["run", "local://", "echo hello_cli_json", "--format", "json"],
        )
        assert res.exit_code == 0, res.output
        data = json.loads(res.output)
        assert data["exit_code"] == 0
        assert data["stdout"].strip() == "hello_cli_json"

    def test_cli_run_multi_with_inventory_and_group(self, tmp_path: Path) -> None:
        """uniconn run-multi работает с --inventory и --group и возвращает JSON."""
        inv_file = tmp_path / "hosts.yaml"
        inv_file.write_text(
            "hosts:\n"
            "  local1:\n"
            "    uri: local://\n"
            "    groups: [local_group]\n"
            "  local2:\n"
            "    uri: local://\n"
            "    groups: [other_group]\n",
            encoding="utf-8",
        )
        app = create_cli_app()
        runner = CliRunner()

        res = runner.invoke(
            app,
            [
                "run-multi",
                "--inventory",
                str(inv_file),
                "--group",
                "local_group",
                "-c",
                "echo inv_ok",
                "--format",
                "json",
            ],
        )
        assert res.exit_code == 0, res.output
        parsed = json.loads(res.output)
        assert len(parsed) == 1
        assert parsed[0]["stdout"].strip() == "inv_ok"

    def test_cli_bmc_and_bg_status_json_format(self) -> None:
        """Команды bmc и bg-status поддерживают --format json."""
        app = create_cli_app()
        runner = CliRunner()

        conn = MagicMock()
        conn.run = AsyncMock(
            return_value=Result(
                exit_code=0,
                stdout="\t1234.uniconn_pool1_0\t(Detached)\n",
                stderr="",
                duration=0.1,
                command="screen -ls",
                timestamp=datetime.now(),
                host="server",
            )
        )
        conn_cm = MagicMock()
        conn_cm.__aenter__ = AsyncMock(return_value=conn)
        conn_cm.__aexit__ = AsyncMock(return_value=False)

        conn_cls = MagicMock()
        conn_cls.from_uri.return_value = conn_cm

        with patch("uniconn.cli.Connection", conn_cls):
            res_status = runner.invoke(
                app,
                ["bg-status", "ssh://user@host", "--backend", "screen", "--format", "json"],
            )
            assert res_status.exit_code == 0, res_status.output
            status_data = json.loads(res_status.output)
            assert status_data == [
                {
                    "session_id": "uniconn_pool1_0",
                    "pid": "1234",
                    "status": "Running",
                    "backend": "screen",
                }
            ]

            res_bmc = runner.invoke(
                app,
                ["bmc", "ipmi://admin:pass@bmc", "power status", "--format", "json"],
            )
            assert res_bmc.exit_code == 0, res_bmc.output
            bmc_data = json.loads(res_bmc.output)
            assert bmc_data["exit_code"] == 0


class TestFactsAndTailCLI:
    """Тесты CLI-команд `uniconn facts` и `uniconn tail`."""

    def test_cli_facts_and_tail_commands(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr("sys.argv", ["uniconn", "facts", "local://", "--format", "json"])
        with pytest.raises(SystemExit) as exc_facts:
            cli.main()
        assert exc_facts.value.code == 0
        out_facts = capsys.readouterr().out
        assert "os_family" in out_facts

        monkeypatch.setattr("sys.argv", ["uniconn", "facts", "local://", "--format", "table"])
        with pytest.raises(SystemExit) as exc_tbl:
            cli.main()
        assert exc_tbl.value.code == 0
        out_tbl = capsys.readouterr().out
        assert "Host Facts" in out_tbl

        log_file = tmp_path / "access.log"
        log_file.write_text("GET /health 200\nPOST /api/health 200\n", encoding="utf-8")
        monkeypatch.setattr(
            "sys.argv",
            ["uniconn", "tail", str(log_file), "local://", "-n", "2", "--format", "json"],
        )
        with pytest.raises(SystemExit) as exc_tail:
            cli.main()
        assert exc_tail.value.code == 0
        out_tail = capsys.readouterr().out
        assert "POST /api/health 200" in out_tail


def test_cli_checksum_and_ensure_sysctl(tmp_path: Path) -> None:
    """CLI поддерживает подкоманды checksum и ensure-sysctl."""
    cli_app = create_cli_app()
    runner = CliRunner()

    sample = tmp_path / "cli_sample.txt"
    sample.write_bytes(b"cli-test-bytes")
    expected = hashlib.sha256(b"cli-test-bytes").hexdigest()

    res_checksum = runner.invoke(
        cli_app,
        [
            "checksum",
            str(sample),
            "local://localhost",
            "--algorithm",
            "sha256",
            "--format",
            "json",
        ],
    )
    assert res_checksum.exit_code == 0
    assert expected in res_checksum.output

    sysctl_file = tmp_path / "cli_sysctl.conf"
    res_sysctl = runner.invoke(
        cli_app,
        [
            "ensure-sysctl",
            "net.core.somaxconn",
            "4096",
            "local://localhost",
            "--config-file",
            str(sysctl_file),
            "--dry-run",
            "--format",
            "json",
        ],
    )
    assert res_sysctl.exit_code == 0
    assert "net.core.somaxconn" in res_sysctl.output
    assert "changed" in res_sysctl.output


def test_cli_wait_for_ensure_unit_and_bmc_error_validation(tmp_path: Path) -> None:
    """Проверки валидации wait-for (--state/--check-from/порт), конфликта --content/--file и ошибок bmc."""
    app = create_cli_app()
    runner = CliRunner()

    # Некорректный --state и --check-from, и порт вне 1..65535 должны завершаться с кодом 1
    res_bad_port = runner.invoke(app, ["wait-for", "port", "99999", "local://"])
    assert res_bad_port.exit_code == 1
    assert "1..65535" in res_bad_port.output

    res_underscore_port = runner.invoke(app, ["wait-for", "port", "80_0", "local://"])
    assert res_underscore_port.exit_code == 1
    assert "1..65535" in res_underscore_port.output

    res_bad_state = runner.invoke(app, ["wait-for", "port", "80", "local://", "--state", "close"])
    assert res_bad_state.exit_code == 1
    assert "Invalid --state" in res_bad_state.output

    res_bad_from = runner.invoke(app, ["wait-for", "port", "80", "local://", "--check-from", "proxy"])
    assert res_bad_from.exit_code == 1
    assert "Invalid --check-from" in res_bad_from.output

    res_bad_path_state = runner.invoke(app, ["wait-for", "path", "/tmp/x", "local://", "--state", "open"])
    assert res_bad_path_state.exit_code == 1
    assert "Invalid --state" in res_bad_path_state.output

    # Конфликт --content и --file в ensure-unit
    unit_file = tmp_path / "demo.service"
    unit_file.write_text("[Unit]\nDescription=demo\n", encoding="utf-8")
    res_conflict = runner.invoke(
        app,
        ["ensure-unit", "demo.service", "local://", "--file", str(unit_file), "--content", "inline"],
    )
    assert res_conflict.exit_code == 1
    assert "not both" in res_conflict.output

    # --format JSON (верхний регистр) поддерживается в ping
    res_ping = runner.invoke(app, ["ping", "local://", "--format", "JSON"])
    assert res_ping.exit_code == 0
    assert json.loads(res_ping.stdout)["local://"]["alive"] is True

    # bmc возвращает ненулевой код при result.ok == False
    conn = MagicMock()
    conn.run = AsyncMock(
        return_value=Result(
            exit_code=2,
            stdout="",
            stderr="[0xC1] BMC auth failed",
            duration=0.05,
            command="power status",
            timestamp=datetime.now(),
            host="bmc",
        )
    )
    conn_cm = MagicMock()
    conn_cm.__aenter__ = AsyncMock(return_value=conn)
    conn_cm.__aexit__ = AsyncMock(return_value=False)
    conn_cls = MagicMock()
    conn_cls.from_uri.return_value = conn_cm

    with patch("uniconn.cli.Connection", conn_cls):
        res_bmc_fail = runner.invoke(app, ["bmc", "ipmi://admin:pass@bmc", "power status"])
        assert res_bmc_fail.exit_code == 2
        assert "FAILED" in res_bmc_fail.output
        assert "[0xC1] BMC auth failed" in res_bmc_fail.output

        res_bmc_fail_json = runner.invoke(
            app, ["bmc", "ipmi://admin:pass@bmc", "power status", "--format", "JSON"]
        )
        assert res_bmc_fail_json.exit_code == 2
        assert json.loads(res_bmc_fail_json.stdout)["exit_code"] == 2

