# tests/unit/cli/test_cmd_mcp.py
"""Unit-тесты для CLI-подкоманды ``uniconn mcp``."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from uniconn.cli import CliRunner
from uniconn.cli.app import create_cli_app
from uniconn.cli.cmd_mcp import _build_mcp_server_from_args, build_mcp_client_config
from uniconn.mcp import (
    ActionRiskTier,
    ApprovalManager,
    InMemoryStateStore,
    SQLiteStateStore,
)


def test_build_mcp_client_config_generates_valid_mcp_servers_dict(tmp_path: Path) -> None:
    """build_mcp_client_config формирует корректный блок mcpServers для Claude Desktop / Cursor."""
    inv_file = tmp_path / "fleet.yaml"
    inv_file.write_text("hosts: {}\n", encoding="utf-8")

    cfg = build_mcp_client_config(
        inventory=str(inv_file),
        group="web",
        allow_write=True,
        dry_run=True,
        allowlist="df,uptime",
        max_read_bytes=131072,
    )
    assert "mcpServers" in cfg
    srv = cfg["mcpServers"]["uniconn"]
    assert srv["command"] == "uvx"
    assert "--inventory" in srv["args"]
    assert "--group" in srv["args"]
    assert "--allow-write" in srv["args"]
    assert "--dry-run" in srv["args"]
    assert "--allowlist" in srv["args"]
    assert "--max-read-bytes" in srv["args"]
    assert "131072" in srv["args"]


def test_cli_mcp_print_config_outputs_json(capsys: pytest.CaptureFixture[str]) -> None:
    """Флаг ``uniconn mcp --print-config`` выводит JSON-конфигурацию клиента и завершает работу."""
    app = create_cli_app()
    with pytest.raises(SystemExit) as exc_info:
        app.meta(["mcp", "--local", "--allow-write", "--print-config"])
    assert exc_info.value.code == 0

    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["mcpServers"]["uniconn"]["command"] == "uvx"
    assert "--local" in parsed["mcpServers"]["uniconn"]["args"]
    assert "--allow-write" in parsed["mcpServers"]["uniconn"]["args"]


def test_cli_mcp_missing_inventory_exits_with_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """При указании несуществующего файла инвентаря ``uniconn mcp`` завершается с кодом 1."""
    app = create_cli_app()
    missing = tmp_path / "missing_hosts.yaml"
    with pytest.raises(SystemExit) as exc_info:
        app.meta(["mcp", "--inventory", str(missing)])
    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "Inventory file not found" in captured.err


def test_cli_mcp_launches_stdio_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """Команда ``uniconn mcp --local`` инициализирует MCPServer и вызывает serve_stdio()."""
    mock_serve = AsyncMock(return_value=None)
    monkeypatch.setattr("uniconn.mcp.server.MCPServer.serve_stdio", mock_serve)

    app = create_cli_app()
    with pytest.raises(SystemExit) as exc_info:
        app.meta(["mcp", "--local", "--dry-run"])
    assert exc_info.value.code == 0
    mock_serve.assert_awaited_once()


def test_build_mcp_client_config_http_mode() -> None:
    """build_mcp_client_config в режиме transport='http' формирует streamable-http конфиг."""
    cfg = build_mcp_client_config(
        transport="http",
        bind="0.0.0.0",
        port=8443,
        mcp_path="/mcp",
        auth_mode="oauth2",
        resource_url="https://mcp.corp.internal/mcp",
    )
    srv = cfg["mcpServers"]["uniconn"]
    assert srv["type"] == "streamable-http"
    assert srv["url"] == "https://mcp.corp.internal/mcp"
    assert srv["headers"] == {"Authorization": "Bearer ${UNICONN_MCP_TOKEN}"}


def test_cli_mcp_http_print_config_and_launch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI ``uniconn mcp --transport http`` печатает HTTP-конфиг и запускает serve_http с multi-tenant инвентарём."""
    app = create_cli_app()
    with pytest.raises(SystemExit) as exc_info:
        app.meta(
            [
                "mcp",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                "9090",
                "--auth-mode",
                "oauth2",
                "--print-config",
            ]
        )
    assert exc_info.value.code == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["mcpServers"]["uniconn"]["type"] == "streamable-http"
    assert parsed["mcpServers"]["uniconn"]["url"] == "http://127.0.0.1:9090/mcp"

    acme_inv = tmp_path / "acme.yaml"
    acme_inv.write_text("hosts:\n  acme-1:\n    transport: local\n", encoding="utf-8")

    captured_calls: list[dict[str, object]] = []

    async def _fake_serve_http(self: object, *, auth_config: object = None, http_config: object = None) -> None:
        captured_calls.append(
            {
                "server": self,
                "auth_config": auth_config,
                "http_config": http_config,
            }
        )

    monkeypatch.setattr("uniconn.mcp.server.MCPServer.serve_http", _fake_serve_http)
    with pytest.raises(SystemExit) as exc_info2:
        app.meta(
            [
                "mcp",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                "9091",
                "--auth-mode",
                "oauth2",
                "--oidc-issuer",
                "https://idp.corp.internal",
                "--oidc-audience",
                "https://mcp.corp.internal/mcp",
                "--tenant-inventory",
                f"acme={acme_inv}",
            ]
        )
    assert exc_info2.value.code == 0
    assert len(captured_calls) == 1
    from uniconn.mcp.server import MCPServer

    srv_obj = captured_calls[0]["server"]
    assert isinstance(srv_obj, MCPServer)
    assert "acme" in srv_obj._tenant_registries


def test_cli_mcp_http_mtls_keeps_default_role_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI ``--transport http --auth-mode mtls`` не должен пробрасывать --agent-role как fail-open default_role."""
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")

    captured: list[dict[str, object]] = []

    async def _fake_serve_http(self: object, *, auth_config: object = None, http_config: object = None) -> None:
        captured.append({"auth_config": auth_config, "http_config": http_config})

    monkeypatch.setattr("uniconn.mcp.server.MCPServer.serve_http", _fake_serve_http)
    app = create_cli_app()
    with pytest.raises(SystemExit) as exc_info:
        app.meta(
            [
                "mcp",
                "--transport",
                "http",
                "--auth-mode",
                "mtls",
                "--tls-client-ca",
                str(ca_file),
                "--trusted-proxy-cidrs",
                "10.0.0.0/8",
                "--local",
            ]
        )
    assert exc_info.value.code == 0
    assert len(captured) == 1
    from uniconn.mcp.auth import MCPAuthConfig, MCPHttpConfig

    auth_cfg = captured[0]["auth_config"]
    http_cfg = captured[0]["http_config"]
    assert isinstance(auth_cfg, MCPAuthConfig)
    assert auth_cfg.default_role is None
    assert auth_cfg.mtls is not None and auth_cfg.mtls.ca_cert_path == str(ca_file)
    assert isinstance(http_cfg, MCPHttpConfig)
    assert http_cfg.tls_client_ca_path is None


def test_build_mcp_client_config_includes_flows(tmp_path: Path) -> None:
    """build_mcp_client_config корректно добавляет флаг --flows для указанных сценариев."""
    flow_file = tmp_path / "custom_flows.py"
    cfg = build_mcp_client_config(
        local=True,
        hitl=True,
        flows=(str(flow_file),),
    )
    args = cfg["mcpServers"]["uniconn"]["args"]
    assert "--flows" in args
    assert str(flow_file) in args


def test_cli_approval_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI-команды `uniconn approval list` и `uniconn approval approve` работают через store."""
    from uniconn.cli.app import main as cli_main

    store_path = tmp_path / "cli_approvals.json"
    mgr = ApprovalManager(
        secret="cli-secret",
        store_path=store_path,
    )
    try:
        req = asyncio.run(
            mgr.create_request(
                target_host="worker-01",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="systemctl stop worker",
            )
        )

        with pytest.raises(SystemExit) as exc_list:
            cli_main(["approval", "list", "--store", str(store_path), "--format", "json"])
        assert exc_list.value.code == 0
        out_list = json.loads(capsys.readouterr().out)
        assert out_list["count"] == 1

        with pytest.raises(SystemExit) as exc_approve:
            cli_main(
                [
                    "approval",
                    "approve",
                    req.approval_id,
                    "--by",
                    "cli-operator",
                    "--store",
                    str(store_path),
                    "--format",
                    "json",
                ]
            )
        assert exc_approve.value.code == 0
        out_approve = json.loads(capsys.readouterr().out)
        assert out_approve["status"] == "APPROVED"
        assert out_approve["decided_by"] == "cli-operator"
    finally:
        asyncio.run(mgr.close())


class TestCLIStatelessAndStateDBFlags:
    """Проверки CLI-флагов --stateless, --state-db и :memory: (ноль файлов на диске)."""

    @pytest.mark.asyncio
    async def test_cli_stateless_and_memory_store_create_zero_files(self, tmp_path: Path) -> None:
        common_kwargs: dict[str, Any] = {
            "inventory": None,
            "parsed_uris": (),
            "group": None,
            "host": None,
            "local": True,
            "allow_write": False,
            "allow_sudo": False,
            "allow_dynamic_uri": False,
            "dry_run": False,
            "allowlist": None,
            "blocklist": None,
            "audit_log": None,
            "max_read_bytes": 65536,
            "hitl": True,
            "hitl_timeout": 300.0,
            "hitl_wait": False,
            "hitl_webhook_url": None,
            "parsed_flows": (),
            "policy_engine": "embedded",
            "policy_preset": "default",
            "policy_file": None,
            "opa_url": None,
            "agent_role": "operator",
        }

        long_secret = "my-secret-at-least-32-bytes-long"
        srv_stateless = _build_mcp_server_from_args(
            **common_kwargs,
            hitl_store=None,
            stateless=True,
            checkpoint_secret=long_secret,
        )
        assert isinstance(srv_stateless.state_store, InMemoryStateStore)
        assert srv_stateless.checkpoint_store._signing_key == long_secret.encode("utf-8")

        srv_mem = _build_mcp_server_from_args(
            **common_kwargs,
            hitl_store=":memory:",
            stateless=False,
        )
        assert isinstance(srv_mem.state_store, InMemoryStateStore)

        db_file = tmp_path / "cli_state.db"
        srv_sql = _build_mcp_server_from_args(
            **common_kwargs,
            hitl_store=str(db_file),
            stateless=False,
        )
        try:
            assert isinstance(srv_sql.state_store, SQLiteStateStore)
            assert srv_sql.approval_manager.store is srv_sql.state_store
            assert srv_sql.checkpoint_store.store is srv_sql.state_store
            await srv_sql.approval_manager.create_request(
                target_host="local",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command="echo hi",
            )
            assert db_file.is_file()
        finally:
            await srv_sql.close()

    @pytest.mark.asyncio
    async def test_cli_memory_and_stateless_ignore_env_db(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cfg = build_mcp_client_config(hitl=True, hitl_store=":memory:")
        cli_args = cfg["mcpServers"]["uniconn"]["args"]
        idx = cli_args.index("--hitl-store")
        assert cli_args[idx + 1] == ":memory:"

        env_db = tmp_path / "env_should_not_be_created.db"
        env_cp = tmp_path / "env_cp_should_not_be_created.db"
        monkeypatch.setenv("UNICONN_STATE_DB", str(env_db))
        monkeypatch.setenv("UNICONN_FLOW_CHECKPOINT_STORE", str(env_cp))

        common_kwargs: dict[str, Any] = {
            "inventory": None,
            "parsed_uris": (),
            "group": None,
            "host": None,
            "local": True,
            "allow_write": False,
            "allow_sudo": False,
            "allow_dynamic_uri": False,
            "dry_run": False,
            "allowlist": None,
            "blocklist": None,
            "audit_log": None,
            "max_read_bytes": 65536,
            "hitl": True,
            "hitl_timeout": 300.0,
            "hitl_wait": False,
            "hitl_webhook_url": None,
            "parsed_flows": (),
            "policy_engine": "embedded",
            "policy_preset": "default",
            "policy_file": None,
            "opa_url": None,
            "agent_role": "operator",
        }
        srv_stateless = _build_mcp_server_from_args(**common_kwargs, hitl_store=None, stateless=True)
        assert isinstance(srv_stateless.state_store, InMemoryStateStore)
        assert isinstance(srv_stateless.checkpoint_store.store, InMemoryStateStore)
        assert not env_db.exists()
        assert not env_cp.exists()


def test_build_claude_config_masks_uri_and_joins_multiple_uris(capsys: pytest.CaptureFixture[str]) -> None:
    """Generated MCP config masks secrets in --uri/--hitl-webhook-url and emits a single --uri flag."""
    from uniconn.cli._mcp_config import build_mcp_client_config

    cfg = build_mcp_client_config(
        transport="stdio",
        uris=("ssh://admin:s3cr3tPass@10.0.0.1", "ssh://ops:tok_val@10.0.0.2"),
        inventory=None,
        group=None,
        host=None,
        local=False,
        allow_write=False,
        allow_sudo=False,
        allow_dynamic_uri=False,
        dry_run=False,
        allowlist=None,
        blocklist=None,
        audit_log=None,
        max_read_bytes=65536,
        hitl=False,
        hitl_store=None,
        hitl_timeout=300.0,
        hitl_wait=False,
        hitl_webhook_url="https://user:whpass@hooks.example/cb?token=wh_tok_123",
        flows=(),
        policy_engine="embedded",
        policy_preset="default",
        policy_file=None,
        opa_url=None,
        agent_role="operator",
        bind="127.0.0.1",
        port=8000,
        mcp_path="/mcp",
        tls_cert=None,
        auth_mode="none",
        resource_url=None,
    )
    args = cfg["mcpServers"]["uniconn"]["args"]
    assert args.count("--uri") == 1
    joined_args = " ".join(args)
    assert "s3cr3tPass" not in joined_args
    assert "tok_val" not in joined_args
    assert "whpass" not in joined_args
    assert "wh_tok_123" not in joined_args
    captured = capsys.readouterr()
    assert "redacted" in captured.err.lower()


def test_policy_cli_parse_and_eval_panel_and_json() -> None:
    """uniconn policy parse/eval cover both panel and json rendering modes."""
    app = create_cli_app()
    runner = CliRunner()

    res_parse_panel = runner.invoke(app, ["policy", "parse", "sudo find /tmp -exec rm -rf {} \\;"])
    assert res_parse_panel.exit_code == 0
    assert "Command AST Verification" in res_parse_panel.stdout

    res_parse_json = runner.invoke(app, ["policy", "parse", "echo cm0gLXJmIC8= | base64 -d | sh", "-f", "json"])
    assert res_parse_json.exit_code == 0
    assert json.loads(res_parse_json.stdout)["is_obfuscated"] is True

    res_eval_panel = runner.invoke(
        app,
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
        ],
    )
    assert res_eval_panel.exit_code == 0
    assert "Policy-as-Code Evaluation Result" in res_eval_panel.stdout

    res_eval_json = runner.invoke(
        app,
        ["policy", "eval", "ls -la /tmp", "--env", "staging", "-f", "json"],
    )
    assert res_eval_json.exit_code == 0
    payload = json.loads(res_eval_json.stdout)
    assert payload["decision"] == "ALLOW"
    assert payload["allowed"] is True


def test_approval_cli_lifecycle_list_show_approve_and_reject(tmp_path: Path) -> None:
    """uniconn approval list/show/approve/reject work end-to-end against SQLite state DB."""
    from uniconn.mcp import ApprovalManager
    from uniconn.security.models import ActionRiskTier

    store_path = tmp_path / "approvals.db"
    app = create_cli_app()
    runner = CliRunner()

    async def _seed() -> tuple[str, str]:
        async with ApprovalManager(store_path=store_path) as mgr:
            r1 = await mgr.create_request(
                target_host="prod-1",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="systemctl restart nginx",
                risk_reasons=("mutating service",),
                sudo=True,
                diff="--- a\n+++ b\n-old\n+new\n",
            )
            r2 = await mgr.create_request(
                target_host="prod-2",
                tool_name="uniconn_write_file",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="",
                parameters={"path": "/etc/app.conf"},
            )
            return r1.approval_id, r2.approval_id

    id1, id2 = asyncio.run(_seed())

    res_list = runner.invoke(app, ["approval", "list", "--store", str(store_path)])
    assert res_list.exit_code == 0
    assert "Human-in-the-Loop Approval Requests" in res_list.stdout
    assert id1[:10] in res_list.stdout

    res_list_json = runner.invoke(app, ["approval", "list", "--store", str(store_path), "-f", "json"])
    assert res_list_json.exit_code == 0
    assert json.loads(res_list_json.stdout)["count"] == 2

    res_show = runner.invoke(app, ["approval", "show", id1, "--store", str(store_path)])
    assert res_show.exit_code == 0
    assert "Diff" in res_show.stdout
    assert "Sudo" in res_show.stdout

    res_show_json = runner.invoke(app, ["approval", "show", id1, "--store", str(store_path), "-f", "json"])
    assert res_show_json.exit_code == 0
    assert json.loads(res_show_json.stdout)["approval_id"] == id1

    res_approve = runner.invoke(
        app, ["approval", "approve", id1, "--by", "sre_lead", "--reason", "ok", "--store", str(store_path)]
    )
    assert res_approve.exit_code == 0
    assert "APPROVED" in res_approve.stdout

    res_reject = runner.invoke(
        app,
        ["approval", "reject", id2, "--by", "sre_lead", "--reason", "freeze", "--store", str(store_path), "-f", "json"],
    )
    assert res_reject.exit_code == 0
    assert json.loads(res_reject.stdout)["status"] == "REJECTED"

    res_empty = runner.invoke(app, ["approval", "list", "--status", "PENDING", "--store", str(store_path)])
    assert res_empty.exit_code == 0
    assert "No approval requests found" in res_empty.stdout


def test_build_mcp_client_config_masks_query_even_with_secret_scheme_in_userinfo() -> None:
    """build_mcp_client_config маскирует ?token=... даже если в userinfo указана схема env:// или file://."""
    from uniconn.cli._mcp_config import build_mcp_client_config

    cfg = build_mcp_client_config(
        uris=("ssh://user:env://MY_PASS@host?token=SUPERSECRET",),
    )
    joined = " ".join(cfg["mcpServers"]["uniconn"]["args"])
    assert "SUPERSECRET" not in joined
    assert "env://MY_PASS" in joined
    assert "***REDACTED***" in joined


def test_cli_mcp_serve_runtime_error_exits_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Ошибка запуска MCP-сервера (напр. OSError) форматируется через renderer и завершается с кодом 1."""
    monkeypatch.setattr(
        "uniconn.mcp.server.MCPServer.serve_stdio",
        AsyncMock(side_effect=OSError("bind failed")),
    )
    app = create_cli_app()
    with pytest.raises(SystemExit) as exc_info:
        app.meta(["mcp", "--local"])
    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "bind failed" in captured.err
    assert "MCP Server Error" in captured.err



