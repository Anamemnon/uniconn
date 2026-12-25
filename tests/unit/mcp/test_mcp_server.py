# tests/unit/mcp/test_mcp_server.py
"""Unit-тесты встроенного MCP-сервера (Model Context Protocol) uniconn."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest

from uniconn.mcp import (
    MCPHostEntry,
    MCPHostRegistry,
    MCPSecurityPolicy,
    MCPServer,
    mask_uri_secrets,
)
from uniconn.mcp.server import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSION,
)


def _extract_tool_payload(response: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Распаковать JSON-payload из ответа ``tools/call``."""
    result = response["result"]
    is_error = bool(result.get("isError", False))
    text = result["content"][0]["text"]
    return json.loads(text), is_error


@pytest.fixture
async def mcp_server_factory() -> AsyncIterator[Callable[..., MCPServer]]:
    """Создаёт MCPServer и закрывает его хранилища по завершении теста."""
    servers: list[MCPServer] = []

    def _create(**kwargs: Any) -> MCPServer:
        server = MCPServer(**kwargs)
        servers.append(server)
        return server

    yield _create
    for server in reversed(servers):
        await server.close()


def test_mask_uri_secrets_redacts_credentials_and_tokens() -> None:
    """mask_uri_secrets скрывает пароли в userinfo и секретные параметры query."""
    raw = "ssh://admin:MySuperSecret123@10.0.0.5:22?sudo_password=RootPass99&keepalive=30"
    masked = mask_uri_secrets(raw)
    assert "MySuperSecret123" not in masked
    assert "RootPass99" not in masked
    assert "admin:***REDACTED***@10.0.0.5:22" in masked
    assert "sudo_password=***REDACTED***" in masked
    assert "keepalive=30" in masked


def test_registry_loads_inventory_top_level_groups_and_masks_dict_secrets(tmp_path: Path) -> None:
    """MCPHostRegistry загружает YAML-инвентарь (включая секцию groups) и скрывает raw_config."""
    inv_file = tmp_path / "hosts.yaml"
    inv_file.write_text(
        """
groups:
  cluster: ["local-1", "ssh-prod"]
hosts:
  local-1:
    uri: "local://"
    groups: ["dev", "edge"]
  ssh-prod:
    transport: "ssh"
    host: "192.168.1.10"
    port: 2222
    username: "deploy"
    password: "TopSecretPass"
""",
        encoding="utf-8",
    )

    reg = MCPHostRegistry.from_sources(inventory=inv_file)
    entries = reg.list_entries()
    assert len(entries) == 2

    prod_entry = reg.get_entry("ssh-prod")
    assert prod_entry.transport == "ssh"
    assert prod_entry.masked_uri == "ssh://deploy:***REDACTED***@192.168.1.10:2222"
    assert "TopSecretPass" not in prod_entry.masked_uri
    assert "TopSecretPass" not in repr(prod_entry)
    assert "raw_config" not in prod_entry.model_dump()
    assert "TopSecretPass" not in json.dumps(prod_entry.to_public_dict())

    # Top-level group 'cluster' is merged with inline groups
    assert set(prod_entry.groups) == {"cluster"}
    assert set(reg.get_entry("local-1").groups) == {"dev", "edge", "cluster"}

    # Intersection of group and targets in resolve_targets
    intersected = reg.resolve_targets(["local-1"], group="cluster")
    assert [e.name for e in intersected] == ["local-1"]

    with pytest.raises(KeyError, match="None of the requested targets belong to group"):
        reg.resolve_targets(["ssh-prod"], group="dev")


def test_registry_dynamic_uri_guardrail() -> None:
    """По умолчанию незарегистрированные URI блокируются, а с allow_dynamic_uri=True разрешаются."""
    strict_reg = MCPHostRegistry.from_sources(include_local=True)
    with pytest.raises(PermissionError, match="dynamic URIs are disabled"):
        strict_reg.get_entry("local://?timeout=10")

    with pytest.raises(KeyError, match="not found in MCP registry"):
        strict_reg.get_entry("nonexistent-host")

    dyn_policy = MCPSecurityPolicy(allow_dynamic_uri=True)
    dyn_reg = MCPHostRegistry.from_sources(include_local=True, policy=dyn_policy)
    entry = dyn_reg.get_entry("ssh://ops@10.0.0.99?timeout=10")
    assert entry.transport == "ssh"
    assert entry.host == "10.0.0.99"

    with pytest.raises(PermissionError, match="forbidden by security policy"):
        dyn_reg.get_entry("local://?timeout=10")
    assert dyn_reg.get_entry("local").transport == "local"


@pytest.mark.asyncio
async def test_mcp_initialize_ping_and_notifications(
    mcp_server_factory: Callable[..., MCPServer],
) -> None:
    """Проверка JSON-RPC рукопожатия initialize, уведомлений и метода ping."""
    server = mcp_server_factory()

    init_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": SUPPORTED_PROTOCOL_VERSION},
        }
    )
    assert isinstance(init_resp, dict)
    assert init_resp["id"] == 1
    assert init_resp["result"]["protocolVersion"] == SUPPORTED_PROTOCOL_VERSION
    assert "tools" in init_resp["result"]["capabilities"]
    assert "resources" in init_resp["result"]["capabilities"]
    assert init_resp["result"]["serverInfo"]["name"] == "uniconn-mcp"

    # Notification without id returns None
    notif_resp = await server.handle_message(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    assert notif_resp is None

    ping_resp = await server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}


@pytest.mark.asyncio
async def test_mcp_tools_list_and_resources_discovery(
    mcp_server_factory: Callable[..., MCPServer],
) -> None:
    """Проверка tools/list, resources/list, resources/templates/list и resources/read."""
    server = mcp_server_factory()

    tools_resp = await server.handle_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
    assert isinstance(tools_resp, dict)
    tools = tools_resp["result"]["tools"]
    tool_names = {t["name"] for t in tools}
    assert {
        "uniconn_list_hosts",
        "uniconn_ping",
        "uniconn_run",
        "uniconn_gather_facts",
        "uniconn_diff_facts",
        "uniconn_read_file",
        "uniconn_stat_path",
        "uniconn_checksum",
        "uniconn_write_file",
    } <= tool_names

    res_list = await server.handle_message({"jsonrpc": "2.0", "id": 11, "method": "resources/list"})
    assert isinstance(res_list, dict)
    assert res_list["result"]["resources"][0]["uri"] == "uniconn://inventory/hosts"

    tpl_list = await server.handle_message(
        {"jsonrpc": "2.0", "id": 12, "method": "resources/templates/list"}
    )
    assert isinstance(tpl_list, dict)
    assert tpl_list["result"]["resourceTemplates"][0]["uriTemplate"] == "uniconn://hosts/{host}/facts"

    read_inv = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "resources/read",
            "params": {"uri": "uniconn://inventory/hosts"},
        }
    )
    assert isinstance(read_inv, dict)
    inv_payload = json.loads(read_inv["result"]["contents"][0]["text"])
    assert inv_payload["hosts"][0]["name"] == "local"

    read_facts = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 14,
            "method": "resources/read",
            "params": {"uri": "uniconn://hosts/local/facts"},
        }
    )
    assert isinstance(read_facts, dict)
    facts_payload = json.loads(read_facts["result"]["contents"][0]["text"])
    assert facts_payload["target"] == "local"
    assert "os_family" in facts_payload["facts"]


@pytest.mark.asyncio
async def test_mcp_execution_and_facts_tools(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """Проверка инструментов uniconn_list_hosts, uniconn_ping, uniconn_run, gather_facts и diff_facts."""
    entries = [
        MCPHostEntry(
            name="node-a",
            uri="local://",
            masked_uri="local://",
            transport="local",
            host="localhost",
            groups=("cluster",),
            raw_config={"uri": "local://", "name": "node-a"},
        ),
        MCPHostEntry(
            name="node-b",
            uri="local://",
            masked_uri="local://",
            transport="local",
            host="localhost",
            groups=("cluster",),
            raw_config={"uri": "local://", "name": "node-b"},
        ),
        MCPHostEntry(
            name="broken-node",
            uri="replay://broken?cassette=/nonexistent/cassette.yaml",
            masked_uri="replay://broken?cassette=/nonexistent/cassette.yaml",
            transport="replay",
            host="broken",
            groups=(),
            raw_config={"uri": "replay://broken?cassette=/nonexistent/cassette.yaml"},
        ),
    ]
    registry = MCPHostRegistry(entries=entries)
    server = mcp_server_factory(registry=registry)

    # 1. uniconn_list_hosts
    resp_hosts = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "uniconn_list_hosts", "arguments": {"group": "cluster"}},
        }
    )
    assert isinstance(resp_hosts, dict)
    payload_hosts, is_err = _extract_tool_payload(resp_hosts)
    assert not is_err
    assert len(payload_hosts["hosts"]) == 2

    # 2. uniconn_ping (concurrent across healthy and broken nodes without crashing)
    resp_ping = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "uniconn_ping",
                "arguments": {"targets": ["node-a", "node-b", "broken-node"]},
            },
        }
    )
    assert isinstance(resp_ping, dict)
    payload_ping, is_err = _extract_tool_payload(resp_ping)
    assert not is_err
    assert payload_ping["results"]["node-a"]["reachable"] is True
    assert payload_ping["results"]["node-b"]["reachable"] is True
    assert payload_ping["results"]["broken-node"]["reachable"] is False

    # 3. uniconn_run with JSON auto-parsing
    resp_run = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run",
                "arguments": {
                    "target": "node-a",
                    "command": 'echo \'{"status": "healthy", "workers": 4}\'',
                    "parse": True,
                },
            },
        }
    )
    assert isinstance(resp_run, dict)
    payload_run, is_err = _extract_tool_payload(resp_run)
    assert not is_err
    assert payload_run["ok"] is True
    assert payload_run["parsed"] == {"status": "healthy", "workers": 4}

    # 4. uniconn_diff_facts across group
    resp_diff = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "uniconn_diff_facts", "arguments": {"group": "cluster"}},
        }
    )
    assert isinstance(resp_diff, dict)
    payload_diff, is_err = _extract_tool_payload(resp_diff)
    assert not is_err
    assert payload_diff["hosts"] == ["node-a", "node-b"]
    assert isinstance(payload_diff["is_identical"], bool)


@pytest.mark.asyncio
async def test_mcp_file_tools_and_security_guardrails(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """Проверка файловых инструментов (read, stat, checksum, write) и политик безопасности."""
    sample = tmp_path / "config.txt"
    sample.write_bytes(b"service_port=8080\n")

    # 1. Safe Mode by Default (allow_write=False, allow_sudo=False)
    safe_server = mcp_server_factory()

    # Write blocked by default
    write_blocked = await safe_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "uniconn_write_file",
                "arguments": {
                    "target": "local",
                    "path": str(tmp_path / "forbidden.txt"),
                    "content": "hacked",
                },
            },
        }
    )
    assert isinstance(write_blocked, dict)
    err_payload, is_err = _extract_tool_payload(write_blocked)
    assert is_err is True
    assert "disabled by default MCP security" in err_payload["message"]

    # Sudo blocked by default
    sudo_blocked = await safe_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run",
                "arguments": {"target": "local", "command": "id", "sudo": True},
            },
        }
    )
    assert isinstance(sudo_blocked, dict)
    sudo_payload, is_err = _extract_tool_payload(sudo_blocked)
    assert is_err is True
    assert "sudo=True" in sudo_payload["message"]

    # Destructive command blocked by default blocklist_hook
    rm_blocked = await safe_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run",
                "arguments": {"target": "local", "command": "rm -rf /"},
            },
        }
    )
    assert isinstance(rm_blocked, dict)
    rm_payload, is_err = _extract_tool_payload(rm_blocked)
    assert is_err is True
    assert rm_payload["error"] == "PermissionError"

    # Read, stat, checksum work in Safe Mode (including max_bytes=None default fallback)
    stat_resp = await safe_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "uniconn_stat_path",
                "arguments": {"target": "local", "path": str(sample)},
            },
        }
    )
    assert isinstance(stat_resp, dict)
    stat_payload, is_err = _extract_tool_payload(stat_resp)
    assert not is_err
    assert stat_payload["exists"] is True
    assert stat_payload["stat"]["size"] == 18

    read_resp = await safe_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "uniconn_read_file",
                "arguments": {"target": "local", "path": str(sample), "max_bytes": 12},
            },
        }
    )
    assert isinstance(read_resp, dict)
    read_payload, is_err = _extract_tool_payload(read_resp)
    assert not is_err
    assert read_payload["content"] == "service_port"
    assert read_payload["truncated"] is True

    csum_resp = await safe_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "uniconn_checksum",
                "arguments": {"targets": "local", "path": str(sample), "algorithm": "sha256"},
            },
        }
    )
    assert isinstance(csum_resp, dict)
    csum_payload, is_err = _extract_tool_payload(csum_resp)
    assert not is_err
    assert csum_payload["all_match"] is True
    assert len(csum_payload["checksums"]["local"]) == 64

    # 2. Server with allow_write=True, allowlist, and audit_log_path
    audit_file = tmp_path / "audit.jsonl"
    write_policy = MCPSecurityPolicy(
        allow_write=True,
        allowlist=("echo",),
        audit_log_path=str(audit_file),
    )
    write_reg = MCPHostRegistry.from_sources(include_local=True, policy=write_policy)
    write_server = mcp_server_factory(registry=write_reg)

    dest_file = tmp_path / "written.txt"
    write_ok = await write_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "uniconn_write_file",
                "arguments": {
                    "target": "local",
                    "path": str(dest_file),
                    "content": "updated_by_mcp\n",
                },
            },
        }
    )
    assert isinstance(write_ok, dict)
    write_ok_payload, is_err = _extract_tool_payload(write_ok)
    assert not is_err
    assert write_ok_payload["bytes_written"] == 15
    assert dest_file.read_text(encoding="utf-8") == "updated_by_mcp\n"

    # Command not in allowlist is rejected
    disallowed = await write_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run",
                "arguments": {"target": "local", "command": "uname -a"},
            },
        }
    )
    assert isinstance(disallowed, dict)
    disallowed_payload, is_err = _extract_tool_payload(disallowed)
    assert is_err is True
    assert "not permitted by allowlist" in disallowed_payload["message"]

    # Command in allowlist succeeds and writes to audit log
    allowed = await write_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run",
                "arguments": {"target": "local", "command": "echo allowed_ok"},
            },
        }
    )
    assert isinstance(allowed, dict)
    allowed_payload, is_err = _extract_tool_payload(allowed)
    assert not is_err
    assert allowed_payload["stdout"].strip() == "allowed_ok"
    assert audit_file.is_file()
    assert "echo allowed_ok" in audit_file.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_mcp_jsonrpc_batch_error_handling_and_stream_loop(
    mcp_server_factory: Callable[..., MCPServer],
) -> None:
    """Проверка батчей JSON-RPC 2.0, строгой валидации params и потокового цикла serve_streams."""
    server = mcp_server_factory()

    # Parse error
    bad_json = await server.handle_json_line("{not valid json")
    assert bad_json is not None
    assert json.loads(bad_json)["error"]["code"] == JSONRPC_PARSE_ERROR

    # Empty batch is invalid request
    empty_batch = await server.handle_message([])
    assert isinstance(empty_batch, dict)
    assert empty_batch["error"]["code"] == JSONRPC_INVALID_REQUEST

    # Valid batch mixing requests and notifications
    batch_resp = await server.handle_message(
        [
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
        ]
    )
    assert isinstance(batch_resp, list)
    assert len(batch_resp) == 2
    assert batch_resp[0]["id"] == 10
    assert batch_resp[1]["id"] == 11

    # Invalid request version
    inv_req = await server.handle_message({"jsonrpc": "1.0", "id": 1, "method": "ping"})
    assert isinstance(inv_req, dict)
    assert inv_req["error"]["code"] == JSONRPC_INVALID_REQUEST

    # Missing method even without id returns invalid request
    missing_method = await server.handle_message({"jsonrpc": "2.0"})
    assert isinstance(missing_method, dict)
    assert missing_method["error"]["code"] == JSONRPC_INVALID_REQUEST

    # Non-dict params (e.g. empty list []) rejected as invalid params
    list_params = await server.handle_message(
        {"jsonrpc": "2.0", "id": 99, "method": "ping", "params": []}
    )
    assert isinstance(list_params, dict)
    assert list_params["error"]["code"] == JSONRPC_INVALID_PARAMS

    # Method not found
    not_found = await server.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "nonexistent/method"}
    )
    assert isinstance(not_found, dict)
    assert not_found["error"]["code"] == JSONRPC_METHOD_NOT_FOUND

    # Invalid params inside tools/call
    inv_params = await server.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"arguments": {}}}
    )
    assert isinstance(inv_params, dict)
    assert inv_params["error"]["code"] == JSONRPC_INVALID_PARAMS

    # Stream reader / writer test
    written_lines: list[str] = []

    class _DummyWriter:
        def write(self, data: str) -> None:
            written_lines.append(data)

        def flush(self) -> None:
            pass

    async def _input_lines():
        yield json.dumps({"jsonrpc": "2.0", "id": 100, "method": "ping"}) + "\n"
        yield json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"

    await server.serve_streams(_input_lines(), _DummyWriter())
    assert len(written_lines) == 1
    assert json.loads(written_lines[0]) == {"jsonrpc": "2.0", "id": 100, "result": {}}
    await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_mcp_blocks_obfuscated_tier3_commands_even_without_guardrails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mcp_server_factory: Callable[..., MCPServer],
) -> None:
    """TIER_3_FORBIDDEN команды (в т.ч. обфусцированные) блокируются в uniconn_run и uniconn_propose_action."""
    from uniconn.mcp.models import HITLPolicy
    from uniconn.security.models import PolicyGuardrailConfig

    executed_cmds: list[str] = []

    async def _never_run(*args: Any, **kwargs: Any) -> Any:
        executed_cmds.append(str(args))
        raise AssertionError("TIER_3 command must never reach connection.run")

    policy = MCPSecurityPolicy(
        allow_write=True,
        guardrails=PolicyGuardrailConfig(enabled=False),
        hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "approvals.json")),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(registry=registry)

    entry = registry.get_entry("local")
    assert entry is not None
    monkeypatch.setattr("uniconn.core.connection.Connection.run", _never_run)

    for obf_cmd in (
        "eval $(echo cm0gLXJmIC8= | base64 -d)",
        "rm$IFS-rf$IFS/",
        "{rm,-rf,/}",
    ):
        run_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_run",
                    "arguments": {"target": "local", "command": obf_cmd},
                },
            }
        )
        assert isinstance(run_resp, dict)
        payload, is_err = _extract_tool_payload(run_resp)
        assert is_err is True
        assert payload["error"] == "PermissionError"

        propose_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_propose_action",
                    "arguments": {"target": "local", "command": obf_cmd, "reason": "test"},
                },
            }
        )
        assert isinstance(propose_resp, dict)
        propose_payload, propose_err = _extract_tool_payload(propose_resp)
        assert propose_err is True
        assert propose_payload["error"] == "PermissionError"

    assert executed_cmds == []


@pytest.mark.asyncio
async def test_mcp_read_file_enforces_sensitive_path_blocklist_and_policy_guardrails(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """uniconn_read_file блокирует чувствительные системные файлы, path traversal и правила policy DENY."""
    from uniconn.security.models import PolicyGuardrailConfig

    safe_file = tmp_path / "app.conf"
    safe_file.write_text("port = 8080\n", encoding="utf-8", newline="\n")
    blocked_custom = tmp_path / "secret.key"
    blocked_custom.write_text("PRIVATE\n", encoding="utf-8", newline="\n")

    policy_file = tmp_path / "rules.yaml"
    policy_file.write_text(
        "rules:\n"
        "  - id: deny_secret_key_reads\n"
        "    decision: DENY\n"
        "    tool_name: uniconn_read_file\n"
        "    path_regex: 'secret\\.key'\n"
        "    message: 'Reading .key files is forbidden'\n",
        encoding="utf-8",
        newline="\n",
    )

    policy = MCPSecurityPolicy(
        guardrails=PolicyGuardrailConfig(
            enabled=True,
            preset="default",
            policy_file=str(policy_file),
        ),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(registry=registry)

    # 1. Sensitive system paths and traversals are blocked with PermissionError
    for dangerous_path in (
        "/etc/shadow",
        "/tmp/../etc/shadow",
        "/root/.ssh/id_rsa",
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "/proc/self/environ",
        "C:\\Windows\\System32\\config\\SAM",
    ):
        resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_read_file",
                    "arguments": {"target": "local", "path": dangerous_path},
                },
            }
        )
        assert isinstance(resp, dict)
        payload, is_err = _extract_tool_payload(resp)
        assert is_err is True
        assert payload["error"] == "PermissionError"

    # 2. Custom Policy-as-Code DENY rule blocks uniconn_read_file via _evaluate_policy_gate
    deny_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "uniconn_read_file",
                "arguments": {"target": "local", "path": str(blocked_custom)},
            },
        }
    )
    assert isinstance(deny_resp, dict)
    deny_payload, deny_err = _extract_tool_payload(deny_resp)
    assert deny_err is True
    assert deny_payload["error"] == "PolicyViolationError"
    assert "deny_secret_key_reads" in deny_payload["rule_names"]

    # 3. uniconn_evaluate_policy sets action_type='file_read' for uniconn_read_file
    eval_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {
                "name": "uniconn_evaluate_policy",
                "arguments": {
                    "target": "local",
                    "tool_name": "uniconn_read_file",
                    "path": str(blocked_custom),
                },
            },
        }
    )
    assert isinstance(eval_resp, dict)
    eval_payload, eval_err = _extract_tool_payload(eval_resp)
    assert not eval_err
    assert eval_payload["decision"] == "DENY"
    assert eval_payload["auth_context"]["action"]["type"] == "file_read"

    # 4. Safe file read succeeds normally
    ok_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 304,
            "method": "tools/call",
            "params": {
                "name": "uniconn_read_file",
                "arguments": {"target": "local", "path": str(safe_file)},
            },
        }
    )
    assert isinstance(ok_resp, dict)
    ok_payload, ok_err = _extract_tool_payload(ok_resp)
    assert not ok_err
    assert ok_payload["content"] == "port = 8080\n"


@pytest.mark.asyncio
async def test_mcp_evaluate_policy_denies_forbidden_when_guardrails_disabled_and_propose_read(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """evaluate_policy всегда отклоняет TIER_3_FORBIDDEN, а propose_action поддерживает uniconn_read_file."""
    from uniconn.security.models import PolicyGuardrailConfig

    safe_file = tmp_path / "readme.txt"
    safe_file.write_text("ok\n", encoding="utf-8", newline="\n")

    policy = MCPSecurityPolicy(
        guardrails=PolicyGuardrailConfig(enabled=False),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(registry=registry)

    # 1. evaluate_policy with guardrails disabled still reports DENY / allowed=False for TIER_3_FORBIDDEN
    eval_cmd_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 401,
            "method": "tools/call",
            "params": {
                "name": "uniconn_evaluate_policy",
                "arguments": {"target": "local", "tool_name": "uniconn_run", "command": "rm -rf /"},
            },
        }
    )
    assert isinstance(eval_cmd_resp, dict)
    cmd_payload, cmd_err = _extract_tool_payload(eval_cmd_resp)
    assert not cmd_err
    assert cmd_payload["decision"] == "DENY"
    assert cmd_payload["allowed"] is False
    assert cmd_payload["requires_approval"] is False

    eval_read_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 402,
            "method": "tools/call",
            "params": {
                "name": "uniconn_evaluate_policy",
                "arguments": {
                    "target": "local",
                    "tool_name": "uniconn_read_file",
                    "path": "/etc/shadow",
                },
            },
        }
    )
    assert isinstance(eval_read_resp, dict)
    read_eval_payload, read_eval_err = _extract_tool_payload(eval_read_resp)
    assert not read_eval_err
    assert read_eval_payload["decision"] == "DENY"
    assert read_eval_payload["allowed"] is False

    # 2. propose_action supports uniconn_read_file
    propose_ok_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 403,
            "method": "tools/call",
            "params": {
                "name": "uniconn_propose_action",
                "arguments": {
                    "target": "local",
                    "tool_name": "uniconn_read_file",
                    "path": str(safe_file),
                },
            },
        }
    )
    assert isinstance(propose_ok_resp, dict)
    propose_ok_payload, propose_ok_err = _extract_tool_payload(propose_ok_resp)
    assert not propose_ok_err
    assert propose_ok_payload["approval"]["tool_name"] == "uniconn_read_file"
    assert propose_ok_payload["approval"]["status"] == "PENDING"

    propose_bad_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 404,
            "method": "tools/call",
            "params": {
                "name": "uniconn_propose_action",
                "arguments": {
                    "target": "local",
                    "tool_name": "uniconn_read_file",
                    "path": "/etc/shadow",
                },
            },
        }
    )
    assert isinstance(propose_bad_resp, dict)
    propose_bad_payload, propose_bad_err = _extract_tool_payload(propose_bad_resp)
    assert propose_bad_err is True
    assert propose_bad_payload["error"] == "PermissionError"


@pytest.mark.asyncio
async def test_mcp_write_file_and_propose_authorize_before_diff_and_enforce_stat_limits(
    tmp_path: Path,
) -> None:
    """write_file и propose_action проверяют политики/запрещённые пути до чтения и соблюдают stat()."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.exceptions import PolicyViolationError
    from uniconn.mcp import HITLPolicy
    from uniconn.security.models import PolicyGuardrailConfig

    policy = MCPSecurityPolicy(
        allow_write=True,
        max_diff_preview_bytes=1024,
        hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "hitl.json")),
        guardrails=PolicyGuardrailConfig(
            enabled=True,
            preset="strict",
            default_role="readonly",
        ),
    )
    reg = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = MCPServer(registry=reg)
    op_server: MCPServer | None = None
    try:
        conn_calls = 0
        orig_create = reg.create_connection

        def _spy_create(*args: Any, **kwargs: Any) -> Any:
            nonlocal conn_calls
            conn_calls += 1
            return orig_create(*args, **kwargs)

        reg.create_connection = _spy_create  # type: ignore[method-assign]

        # 1. Запрещённый путь (/etc/shadow, /dev/zero -> PermissionError) и отказ политики (readonly -> PolicyViolationError) не открывают соединение
        for bad_path, expected_exc in (
            ("/etc/shadow", PermissionError),
            ("/dev/zero", PermissionError),
            (str(tmp_path / "app.conf"), PolicyViolationError),
        ):
            for tool_name, args in (
                ("uniconn_write_file", {"target": "local", "path": bad_path, "content": "x"}),
                (
                    "uniconn_propose_action",
                    {"tool_name": "uniconn_write_file", "target": "local", "path": bad_path, "content": "x"},
                ),
            ):
                with pytest.raises(expected_exc):
                    if tool_name == "uniconn_write_file":
                        await server._tool_write_file(args)
                    else:
                        await server._tool_propose_action(args)
        assert conn_calls == 0

        # 2. Файл > max_diff_preview_bytes: проверяется через stat(), содержимое не вычитывается
        big_file = tmp_path / "huge.log"
        big_file.write_bytes(b"A" * 4096)

        op_policy = MCPSecurityPolicy(
            allow_write=True,
            max_diff_preview_bytes=1024,
            hitl=HITLPolicy(
                enabled=True,
                require_approval_for=("MUTATING", "DESTRUCTIVE"),
                store_path=str(tmp_path / "hitl2.json"),
            ),
        )
        op_reg = MCPHostRegistry.from_sources(include_local=True, policy=op_policy)
        op_server = MCPServer(registry=op_reg)
        res_big = await op_server._tool_write_file(
            {"target": "local", "path": str(big_file), "content": "replaced\n"}
        )
        assert res_big["status"] == "PENDING_APPROVAL"
        assert "exceeds max_diff_preview_bytes" in str(res_big["diff"])

        # 3. Устройство (is_file=False, is_symlink=False) блокируется через stat() без чтения файла
        dev_conn = MagicMock()
        dev_conn.files = MagicMock()
        dev_conn.files.exists = AsyncMock(return_value=True)
        dev_conn.files.stat = AsyncMock(return_value={"is_file": False, "is_dir": False, "is_symlink": False, "size": 0})
        dev_conn.files.read_file = AsyncMock(side_effect=AssertionError("read_file must not be called on device"))

        class _FakeCM:
            async def __aenter__(self) -> Any:
                return dev_conn

            async def __aexit__(self, *_: Any) -> None:
                return None

        op_reg.create_connection = lambda *_a, **_kw: _FakeCM()  # type: ignore[method-assign]
        with pytest.raises(PermissionError, match="non-regular file or device"):
            await op_server._tool_write_file(
                {"target": "local", "path": str(tmp_path / "fake_dev"), "content": "x"}
            )

        # 4. Симлинк (is_symlink=True, is_file=False) также отклоняется без чтения/записи цели
        dev_conn.files.stat = AsyncMock(
            return_value={"is_file": False, "is_dir": False, "is_symlink": True, "size": 9}
        )
        with pytest.raises(PermissionError, match="non-regular file or device"):
            await op_server._tool_write_file(
                {"target": "local", "path": str(tmp_path / "fake_symlink"), "content": "x"}
            )
        with pytest.raises(PermissionError, match="non-regular file or device"):
            await op_server._tool_read_file({"target": "local", "path": str(tmp_path / "fake_symlink")})
    finally:
        await server.close()
        if op_server is not None:
            await op_server.close()



@pytest.mark.asyncio
async def test_mcp_ping_facts_and_diff_facts_enforce_policy_and_concurrency_cap(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """uniconn_ping, gather_facts, diff_facts и resource /facts проверяют Policy-as-Code и max_concurrent_hosts."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.exceptions import PolicyViolationError
    from uniconn.result import PingResult
    from uniconn.security.models import PolicyGuardrailConfig

    rules_file = tmp_path / "read_rules.yaml"
    rules_file.write_text(
        "rules:\n"
        "  - id: deny_prod_inspection\n"
        "    decision: DENY\n"
        "    action_type: read\n"
        "    host: db-prod\n"
        "    message: 'Read inspection on db-prod is denied'\n",
        encoding="utf-8",
        newline="\n",
    )
    hosts_cfg: dict[str, Any] = {
        "hosts": {
            "db-prod": {"transport": "local", "groups": ["prod"]},
            "web-1": {"transport": "local"},
            "web-2": {"transport": "local"},
            "web-3": {"transport": "local"},
            "web-4": {"transport": "local"},
            "web-5": {"transport": "local"},
        }
    }
    policy = MCPSecurityPolicy(
        max_concurrent_hosts=2,
        guardrails=PolicyGuardrailConfig(
            enabled=True,
            preset="default",
            policy_file=str(rules_file),
        ),
    )
    reg = MCPHostRegistry.from_dict(hosts_cfg, policy=policy)
    server = mcp_server_factory(registry=reg)

    # 1. Policy DENY blocks ping (even in multi-target batch), gather_facts, resource /facts, and diff_facts
    with pytest.raises(PolicyViolationError, match="db-prod"):
        await server._tool_ping({"targets": ["web-1", "db-prod"]})
    with pytest.raises(PolicyViolationError, match="db-prod"):
        await server._tool_gather_facts({"target": "db-prod"})
    with pytest.raises(PolicyViolationError, match="db-prod"):
        await server._read_resource("uniconn://hosts/db-prod/facts")
    with pytest.raises(PolicyViolationError, match="db-prod"):
        await server._tool_diff_facts({"targets": ["web-1", "db-prod"]})

    # 2. Semaphore caps concurrent ping connections at max_concurrent_hosts=2
    active = 0
    max_active = 0

    class _TrackedConnCM:
        def __init__(self, name: str) -> None:
            self._name = name

        async def __aenter__(self) -> Any:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            await asyncio.sleep(0.02)
            conn = MagicMock()
            conn.ping = AsyncMock(
                return_value=PingResult(alive=True, latency_ms=1.0, host=self._name, transport="local")
            )
            return conn

        async def __aexit__(self, *_: Any) -> None:
            nonlocal active
            active -= 1

    reg.create_connection = lambda entry, **_kw: _TrackedConnCM(entry.name)  # type: ignore[method-assign]
    ping_out = await server._tool_ping({"targets": ["web-1", "web-2", "web-3", "web-4", "web-5"]})
    assert len(ping_out["results"]) == 5
    assert max_active <= 2


@pytest.mark.asyncio
async def test_mcp_read_file_streams_bounded_chunks_and_skips_head_fallback(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """_tool_read_file читает чанками через iter_file_chunks с досрочным закрытием, не трогая shell."""
    from unittest.mock import AsyncMock, MagicMock

    big_file = tmp_path / "large.txt"
    big_file.write_bytes(b"HEAD_LINE\n" + (b"X" * 16384))

    policy = MCPSecurityPolicy(max_read_bytes=2048)
    reg = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(registry=reg)

    # 1. На LocalTransport (FileCapableTransport) читает потоково без вызова conn.run("head -c ...")
    orig_create = reg.create_connection
    shell_calls: list[str] = []

    class _SpyConnCM:
        def __init__(self, entry: Any) -> None:
            self._inner = orig_create(entry)

        async def __aenter__(self) -> Any:
            conn = await self._inner.__aenter__()
            orig_run = conn.run

            async def _spy_run(cmd: str, **kw: Any) -> Any:
                shell_calls.append(cmd)
                return await orig_run(cmd, **kw)

            conn.run = _spy_run
            return conn

        async def __aexit__(self, *exc_info: Any) -> Any:
            return await self._inner.__aexit__(*exc_info)

    reg.create_connection = lambda entry, **_kw: _SpyConnCM(entry)  # type: ignore[method-assign]
    payload = await server._tool_read_file({"target": "local", "path": str(big_file), "max_bytes": 64})
    assert len(payload["content"]) == 64
    assert payload["truncated"] is True
    assert payload["total_bytes"] == 16394
    assert shell_calls == []

    # 2. На транспорте без FileCapableTransport срабатывает shell fallback (head -c)
    from uniconn.result import Result
    from uniconn.transports.base import BaseTransport, CommandTransport

    class _ShellOnlyTransport(BaseTransport, CommandTransport):
        @property
        def name(self) -> str:
            return "ssh"

        async def connect(self) -> None:
            self._connected = True

        async def disconnect(self) -> None:
            self._connected = False

        async def run(self, command: str, timeout: float | None = None, **kwargs: Any) -> Result:
            return Result(exit_code=0, stdout="fallback_data", stderr="", duration=0.0, command=command)

        async def stream(self, command: str, timeout: float | None = None, **kwargs: Any) -> Any:
            if False:
                yield ""

    shell_conn = MagicMock()
    shell_conn.transport = _ShellOnlyTransport(reg.get_entry("local"))
    shell_conn.context = MagicMock()
    shell_conn.context.resolve_path = lambda p: str(p)
    shell_conn.files = MagicMock()
    shell_conn.files.stat = AsyncMock(
        return_value={"is_file": True, "is_dir": False, "is_symlink": False, "size": 50000}
    )
    shell_conn.run = AsyncMock(
        return_value=Result(exit_code=0, stdout="fallback_head_prefix", stderr="", duration=0.0, command="head")
    )

    class _ShellCM:
        async def __aenter__(self) -> Any:
            return shell_conn

        async def __aexit__(self, *_: Any) -> None:
            return None

    reg.create_connection = lambda *_a, **_kw: _ShellCM()  # type: ignore[method-assign]
    fb_payload = await server._tool_read_file({"target": "local", "path": "/var/log/huge.log", "max_bytes": 12})
    assert fb_payload["content"] == "fallback_hea"
    assert fb_payload["truncated"] is True
    shell_conn.run.assert_awaited_once()


@pytest.mark.asyncio
async def test_mcp_checksum_per_host_policy_and_streaming_diff_truncation(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """Per-host policy в checksum, diff truncation без stat.size и FileNotFoundError."""
    from uniconn.exceptions import PolicyViolationError
    from uniconn.mcp import HITLPolicy
    from uniconn.result import Result
    from uniconn.security.models import PolicyGuardrailConfig
    from uniconn.transports.base import BaseTransport, CommandTransport

    # 1. uniconn_checksum проверяет каждого целевого хоста отдельно (не обходится бандлом с dev-хостом)
    rules_path = tmp_path / "checksum_rules.yaml"
    rules_path.write_text(
        "rules:\n"
        "  - id: deny_prod_checksum\n"
        "    decision: DENY\n"
        "    host: prod-secret\n"
        "    action_type: file_read\n"
        "    message: 'Checksum denied on prod-secret'\n",
        encoding="utf-8",
        newline="\n",
    )
    f_ok = tmp_path / "data.txt"
    f_ok.write_text("hello", encoding="utf-8")
    chk_reg = MCPHostRegistry.from_dict(
        {
            "hosts": {
                "dev-ok": {"transport": "local"},
                "prod-secret": {"transport": "local"},
            }
        },
        policy=MCPSecurityPolicy(
            guardrails=PolicyGuardrailConfig(
                enabled=True,
                preset="default",
                rules_path=str(rules_path),
            )
        ),
    )
    chk_srv = mcp_server_factory(registry=chk_reg)
    with pytest.raises(PolicyViolationError, match="prod-secret"):
        await chk_srv._tool_checksum(
            {"targets": ["dev-ok", "prod-secret"], "path": str(f_ok)}
        )

    # 2. _inspect_remote_file_for_diff возвращает omitted banner, если stat не дал size, а поток обрезался
    big_file = tmp_path / "unknown_size_big.log"
    big_file.write_bytes(b"Z" * 4096)
    diff_reg = MCPHostRegistry.from_sources(
        include_local=True,
        policy=MCPSecurityPolicy(
            allow_write=True,
            max_diff_preview_bytes=1024,
            hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "hitl_diff.json")),
        ),
    )
    diff_srv = mcp_server_factory(registry=diff_reg)
    orig_create = diff_reg.create_connection

    class _NoSizeStatCM:
        def __init__(self, entry: Any) -> None:
            self._inner = orig_create(entry)

        async def __aenter__(self) -> Any:
            conn = await self._inner.__aenter__()

            async def _stat_no_size(_p: str) -> dict[str, Any]:
                return {"is_file": True, "is_dir": False, "is_symlink": False}

            conn.files.stat = _stat_no_size
            return conn

        async def __aexit__(self, *exc_info: Any) -> Any:
            return await self._inner.__aexit__(*exc_info)

    diff_reg.create_connection = lambda e, **_kw: _NoSizeStatCM(e)  # type: ignore[method-assign]
    exists_flag, diff_out = await diff_srv._inspect_remote_file_for_diff(
        diff_reg.get_entry("local"),
        str(big_file),
        "new\n",
    )
    assert exists_flag is True
    assert "exceeds max_diff_preview_bytes (1024)" in diff_out

    # 3. FileNotFoundError из stat() в _tool_read_file на non-streaming транспорте не маскируется под limit error
    from unittest.mock import AsyncMock, MagicMock

    class _CmdOnlyTransport(BaseTransport, CommandTransport):
        @property
        def name(self) -> str:
            return "telnet"

        async def connect(self) -> None:
            self._connected = True

        async def disconnect(self) -> None:
            self._connected = False

        async def run(self, command: str, timeout: float | None = None, **kwargs: Any) -> Result:
            return Result(exit_code=1, stdout="", stderr="", duration=0.0, command=command)

        async def stream(self, command: str, timeout: float | None = None, **kwargs: Any) -> Any:
            if False:
                yield ""

    fnf_conn = MagicMock()
    fnf_conn.transport = _CmdOnlyTransport(diff_reg.get_entry("local"))
    fnf_conn.files = MagicMock()
    fnf_conn.files.stat = AsyncMock(side_effect=FileNotFoundError("no such file"))

    class _FnfCM:
        async def __aenter__(self) -> Any:
            return fnf_conn

        async def __aexit__(self, *_: Any) -> None:
            return None

    read_srv = mcp_server_factory(registry=MCPHostRegistry.from_sources(include_local=True))
    read_srv.registry.create_connection = lambda *_a, **_kw: _FnfCM()  # type: ignore[method-assign]
    with pytest.raises(FileNotFoundError):
        await read_srv._tool_read_file({"target": "local", "path": "/missing.txt"})

    # 4. uniconn_write_file с approval_id (из propose_action) сверяет HMAC по diff даже при hitl.enabled=False
    target_wfile = tmp_path / "proposed_write.txt"
    target_wfile.write_text("old-line\n", encoding="utf-8")
    propose_srv = mcp_server_factory(
        registry=MCPHostRegistry.from_sources(
            include_local=True,
            policy=MCPSecurityPolicy(
                allow_write=True,
                hitl=HITLPolicy(enabled=False, store_path=str(tmp_path / "hitl_no_auto.json")),
            ),
        )
    )
    prop = await propose_srv._tool_propose_action(
        {
            "tool_name": "uniconn_write_file",
            "target": "local",
            "path": str(target_wfile),
            "content": "new-line\n",
            "atomic": True,
        }
    )
    appr_id = prop["approval"]["approval_id"]
    await propose_srv.approval_manager.approve(appr_id, decided_by="admin", reason="ok")
    write_out = await propose_srv._tool_write_file(
        {
            "target": "local",
            "path": str(target_wfile),
            "content": "new-line\n",
            "atomic": True,
            "approval_id": appr_id,
        }
    )
    assert write_out["approval"]["approval_id"] == appr_id
    assert target_wfile.read_text(encoding="utf-8") == "new-line\n"


@pytest.mark.asyncio
async def test_mcp_server_evaluate_policy_tool_and_guardrails_resource(
    tmp_path: Path,
) -> None:
    """MCPServer: uniconn_evaluate_policy, отказ uniconn_run и ресурс uniconn://security/guardrails."""
    from uniconn.mcp import HITLPolicy
    from uniconn.security import PolicyGuardrailConfig

    store_path = tmp_path / "mcp_approvals.json"
    pol = MCPSecurityPolicy(
        allow_write=True,
        allow_sudo=True,
        hitl=HITLPolicy(enabled=True, store_path=str(store_path)),
        guardrails=PolicyGuardrailConfig(
            enabled=True,
            preset="least-privilege",
            default_role="readonly",
        ),
    )
    entry = MCPHostEntry(
        name="prod-node",
        uri="local://",
        masked_uri="local://",
        transport="local",
        groups=("prod",),
    )
    registry = MCPHostRegistry(policy=pol, entries=[entry])
    server = MCPServer(registry=registry)
    try:
        eval_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_evaluate_policy",
                    "arguments": {
                        "target": "prod-node",
                        "command": "apt-get update && apt-get install -y curl",
                        "role": "readonly",
                    },
                },
            }
        )
        assert isinstance(eval_resp, dict)
        eval_data = json.loads(eval_resp["result"]["content"][0]["text"])
        assert eval_data["decision"] == "DENY"
        assert eval_data["allowed"] is False

        run_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_run",
                    "arguments": {
                        "target": "prod-node",
                        "command": "apt-get install -y nginx",
                        "role": "readonly",
                    },
                },
            }
        )
        assert isinstance(run_resp, dict)
        assert run_resp["result"]["isError"] is True
        err_data = json.loads(run_resp["result"]["content"][0]["text"])
        assert err_data["error"] == "PolicyViolationError"
        assert err_data["decision"] == "DENY"
        assert "readonly_role_guard" in err_data["rule_names"]

        res_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "uniconn://security/guardrails"},
            }
        )
        assert isinstance(res_resp, dict)
        res_data = json.loads(res_resp["result"]["contents"][0]["text"])
        assert res_data["guardrails"]["preset"] == "least-privilege"
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_mcp_evaluate_unregistered_prod_target_and_declarative_flow_rule() -> None:
    """uniconn_evaluate_policy классифицирует незарегистрированный prod-таргет, а flow-правило блокирует role."""
    from uniconn.security import (
        EmbeddedPolicyEngine,
        PolicyDecision,
        PolicyGuardrailConfig,
        build_auth_context,
        load_declarative_rules,
    )

    rules = load_declarative_rules(
        {
            "rules": [
                {
                    "id": "block-db-flow-for-junior",
                    "decision": "DENY",
                    "flow_name": "db_migrate",
                    "role": "junior-ai",
                    "message": "Junior AI cannot run db_migrate flow",
                }
            ]
        }
    )
    engine = EmbeddedPolicyEngine(preset="prod-guard", declarative_rules=rules)
    ctx = build_auth_context(
        role="junior-ai",
        host="prod-db-99",
        environment="prod",
        tool_name="uniconn_run_flow",
        flow_name="db_migrate",
        flow_tasks=("backup", "migrate"),
        risk_tier="MUTATING",
    )
    res = await engine.evaluate(ctx)
    assert res.decision == PolicyDecision.DENY
    assert "block-db-flow-for-junior" in res.rule_names

    policy = MCPSecurityPolicy(
        guardrails=PolicyGuardrailConfig(enabled=True, preset="prod-guard"),
    )
    entry = MCPHostEntry(
        name="dev-box",
        uri="local://",
        masked_uri="local://",
        transport="local",
        groups=("dev",),
    )
    registry = MCPHostRegistry(policy=policy, entries=[entry])
    server = MCPServer(registry=registry)
    try:
        eval_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_evaluate_policy",
                    "arguments": {
                        "target": "prod-db-99",
                        "command": "systemctl restart nginx",
                        "sudo": True,
                        "role": "operator",
                    },
                },
            }
        )
        assert isinstance(eval_resp, dict)
        eval_data = json.loads(eval_resp["result"]["content"][0]["text"])
        assert eval_data["auth_context"]["resource"]["host"] == "prod-db-99"
        assert eval_data["auth_context"]["resource"]["environment"] == "production"
        assert eval_data["decision"] == "REQUIRE_APPROVAL"
    finally:
        await server.close()


def test_mcp_dynamic_uri_blocks_dangerous_transports_and_options() -> None:
    """MCPHostRegistry отклоняет локальные/интерактивные транспорты и опасные query-опции при allow_dynamic_uri=True."""
    registry = MCPHostRegistry(policy=MCPSecurityPolicy(allow_dynamic_uri=True))
    for bad_uri in (
        "local://",
        "replay:///tmp/cassette.json",
        "serial:///dev/ttyUSB0",
        "uart://COM3",
        "qga:///var/run/qemu-ga.sock",
        "qemu-ga://hypervisor/vm1?backend=virsh",
        "qga://?backend=pipe&pipe=\\\\.\\pipe\\qga-vm1",
        "ssh://ops@10.0.0.1?proxy_command=id",
        "ssh://ops@10.0.0.1?proxy=bastion.internal",
        "ssh://ops@10.0.0.1?use_agent=true",
        "ssh://ops@10.0.0.1?agent_path=/tmp/agent.sock",
        "ssh://ops@10.0.0.1?client_cert=/root/.ssh/id.cert",
        "ssh://ops@10.0.0.1?client_key=/root/.ssh/id_rsa",
        "winrm://ops@10.0.0.1?ca_cert=/etc/ca.pem",
        "pve://ops@10.0.0.1?verify_ssl=/etc/ca.pem",
        "gnmi://10.0.0.1?verify_tls=/etc/ca.pem",
        "ssh://ops@10.0.0.1?client_keys=id_rsa",
        "ssh://ops@10.0.0.1?agent_forwarding=true",
        "ssh://ops@10.0.0.1?_adaptive_session_pool=true",
        "ssh://ops@10.0.0.1?password=file:///etc/passwd",
        "ssh://ops:file%3A%2F%2F%2Fetc%2Fpasswd@10.0.0.1",
        "ssh://ops@10.0.0.1?key_file=/root/.ssh/id_rsa",
        "ssh://ops@10.0.0.1?known_hosts=/tmp/kh",
        "ssh://ops@10.0.0.1?socks_proxy=127.0.0.1:1080",
    ):
        with pytest.raises(PermissionError):
            registry.get_entry(bad_uri)

    telnet_entry = registry.get_entry("telnet://10.0.0.1")
    assert telnet_entry.transport == "telnet"
    wsman_entry = registry.get_entry("wsman://admin:pw@10.0.0.2")
    assert wsman_entry.transport == "wsman"
    pve_entry = registry.get_entry("pve://ops@10.0.0.3?verify_ssl=false")
    assert pve_entry.transport == "pve"
    ssh_conn = registry.create_connection("ssh://ops@10.0.0.1")
    assert ssh_conn.config.options.get("use_agent") is False
    assert ssh_conn.config.ssh_config is False
    assert ssh_conn.config.options.get("ssh_config") is False

    netconf_conn = registry.create_connection("netconf://ops@10.0.0.1")
    assert netconf_conn.config.options.get("use_agent") is False
    assert netconf_conn.config.ssh_config is False


@pytest.mark.asyncio
async def test_mcp_run_ignores_client_supplied_role_override() -> None:
    """uniconn_run игнорирует роль admin из аргументов клиента при strict default_role=readonly."""
    from uniconn.exceptions import PolicyViolationError
    from uniconn.security import PolicyGuardrailConfig

    entry = MCPHostEntry(
        name="prod1",
        uri="local://",
        masked_uri="local://",
        transport="local",
        host="prod1",
        groups=("production",),
        raw_config={"uri": "local://", "environment": "production"},
    )
    registry = MCPHostRegistry(
        policy=MCPSecurityPolicy(
            guardrails=PolicyGuardrailConfig(
                enabled=True,
                preset="strict",
                default_role="readonly",
            )
        ),
        entries=[entry],
    )
    server = MCPServer(registry=registry)
    try:
        with pytest.raises(PolicyViolationError, match="readonly"):
            await server._tool_run(
                {
                    "target": "prod1",
                    "command": "mkdir /tmp/should_be_denied",
                    "role": "admin",
                }
            )
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_dynamic_uri_ssrf_stream_url_checksum_dry_run_and_timeout_bounds(tmp_path: Path) -> None:
    """Dynamic URIs block stream_url/localhost/metadata, checksum respects dry_run, timeout validates bounds."""
    from uniconn.mcp._tools_hosts import _validate_tool_timeout
    from uniconn.security.models import HITLPolicy, PolicyGuardrailConfig

    reg = MCPHostRegistry.from_sources(
        policy=MCPSecurityPolicy(allow_dynamic_uri=True),
        default_to_local=False,
    )
    for bad_uri in (
        "ssh://admin@127.0.0.1",
        "ssh://admin@localhost",
        "ssh://admin@localhost.",
        "ssh://admin@2130706433",
        "ssh://admin@0x7f000001",
        "ssh://admin@127.1",
        "ssh://admin@[::ffff:127.0.0.1]",
        "ssh://admin@[64:ff9b::127.0.0.1]",
        "ssh://admin@169.254.169.254",
        "ssh://admin@10.0.0.5?stream_url=http://169.254.169.254/",
    ):
        with pytest.raises(PermissionError):
            reg.get_entry(bad_uri)

    # RFC1918 LAN target remains allowed for dynamic URIs
    lan_entry = reg.get_entry("ssh://admin@10.0.0.5")
    assert lan_entry.host == "10.0.0.5"

    for bad_timeout in (0, -5, 9999, float("nan"), float("inf"), True, "abc"):
        with pytest.raises(ValueError, match="timeout"):
            _validate_tool_timeout(bad_timeout, 5.0)

    sample = tmp_path / "f.txt"
    sample.write_text("hello", encoding="utf-8")
    dry_srv = MCPServer(
        registry=MCPHostRegistry.from_sources(
            include_local=True,
            policy=MCPSecurityPolicy(dry_run=True),
        )
    )
    try:
        res = await dry_srv._tool_checksum({"targets": ["local"], "path": str(sample)})
        assert res["checksums"]["local"] is None
    finally:
        await dry_srv.close()

    g_sum = PolicyGuardrailConfig(
        enabled=True,
        opa_url="https://user:secret@opa.internal/v1/data",
        rules_path="/secret/rules.yaml",
    ).to_summary_dict()
    assert "secret" not in str(g_sum.get("opa_url"))
    assert "rules_path" not in g_sum
    assert g_sum["rules_path_configured"] is True

    h_sum = HITLPolicy(enabled=True, store_path="/var/lib/secret.db").to_summary_dict()
    assert "store_path" not in h_sum
    assert h_sum["store_configured"] is True





