# tests/unit/mcp/test_hitl_approvals.py
"""Unit-тесты двухфазного HITL-workflow (propose -> approve -> run) в MCPServer."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from uniconn.mcp import (
    ApprovalManager,
    HITLPolicy,
    MCPHostEntry,
    MCPHostRegistry,
    MCPSecurityPolicy,
    MCPServer,
)


class TestMCPServerHITL:
    """Tests for two-phase HITL workflow inside MCPServer."""

    @pytest.fixture
    async def hitl_server(self, tmp_path: Path) -> AsyncIterator[MCPServer]:
        policy = MCPSecurityPolicy(
            allow_write=False,
            allow_sudo=False,
            hitl=HITLPolicy(
                enabled=True,
                timeout_seconds=60.0,
                store_path=str(tmp_path / "approvals.json"),
                audit_log_path=str(tmp_path / "audit.jsonl"),
                allow_operator_override=True,
            ),
        )
        entry = MCPHostEntry(
            name="local",
            uri="local://",
            masked_uri="local://",
            transport="local",
            host="localhost",
            groups=("prod",),
            raw_config={"uri": "local://", "name": "local"},
        )
        registry = MCPHostRegistry(policy=policy, entries=(entry,))
        server = MCPServer(registry=registry)
        try:
            yield server
        finally:
            await server.close()

    async def test_two_phase_run_command_flow(
        self, hitl_server: MCPServer, tmp_path: Path
    ) -> None:
        target_dir = tmp_path / "hitl_created_dir"
        cmd = f'mkdir "{target_dir}"'

        # Step 1: mutating command on prod host returns PENDING_APPROVAL ticket without executing
        resp1 = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_run",
                    "arguments": {
                        "target": "local",
                        "command": cmd,
                    },
                },
            }
        )
        assert isinstance(resp1, dict)
        payload1 = json.loads(resp1["result"]["content"][0]["text"])
        assert payload1["status"] == "PENDING_APPROVAL"
        assert not target_dir.exists()
        approval_id = payload1["approval_id"]

        # Resource uniconn://approvals/pending lists the ticket
        res_pending = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "uniconn://approvals/pending"},
            }
        )
        assert isinstance(res_pending, dict)
        pending_data = json.loads(res_pending["result"]["contents"][0]["text"])
        assert any(item["approval_id"] == approval_id for item in pending_data["pending_approvals"])

        # Check status via uniconn_check_approval tool
        check_resp = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_check_approval",
                    "arguments": {"approval_id": approval_id},
                },
            }
        )
        assert isinstance(check_resp, dict)
        check_payload = json.loads(check_resp["result"]["content"][0]["text"])
        assert check_payload["approval"]["status"] == "PENDING"

        # Approve via ApprovalManager (simulating operator CLI)
        await hitl_server.approval_manager.approve(approval_id, decided_by="operator")

        # Step 2: re-call uniconn_run with approval_id
        resp2 = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_run",
                    "arguments": {
                        "target": "local",
                        "command": cmd,
                        "approval_id": approval_id,
                    },
                },
            }
        )
        assert isinstance(resp2, dict)
        assert not resp2["result"]["isError"]
        payload2 = json.loads(resp2["result"]["content"][0]["text"])
        assert payload2["exit_code"] == 0
        assert payload2["approval"]["status"] == "CONSUMED"
        assert target_dir.is_dir()

    async def test_two_phase_write_file_generates_diff_and_writes_on_approval(
        self, hitl_server: MCPServer, tmp_path: Path
    ) -> None:
        target_file = tmp_path / "app.conf"
        target_file.write_text("port = 8080\n", encoding="utf-8")

        # Step 1: write_file without approval_id generates diff and PENDING_APPROVAL
        resp1 = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_write_file",
                    "arguments": {
                        "target": "local",
                        "path": str(target_file),
                        "content": "port = 9090\n",
                    },
                },
            }
        )
        assert isinstance(resp1, dict)
        payload1 = json.loads(resp1["result"]["content"][0]["text"])
        assert payload1["status"] == "PENDING_APPROVAL"
        assert "-port = 8080" in payload1["diff"]
        assert "+port = 9090" in payload1["diff"]
        assert target_file.read_text(encoding="utf-8") == "port = 8080\n"

        approval_id = payload1["approval_id"]
        await hitl_server.approval_manager.approve(approval_id, decided_by="sre")

        # Step 2: write_file with approval_id succeeds
        resp2 = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_write_file",
                    "arguments": {
                        "target": "local",
                        "path": str(target_file),
                        "content": "port = 9090\n",
                        "approval_id": approval_id,
                    },
                },
            }
        )
        assert isinstance(resp2, dict)
        assert not resp2["result"]["isError"]
        assert target_file.read_text(encoding="utf-8") == "port = 9090\n"

    async def test_propose_and_wait_approval_tools(self, hitl_server: MCPServer) -> None:
        prop_resp = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_propose_action",
                    "arguments": {
                        "target": "local",
                        "tool_name": "uniconn_run",
                        "command": "systemctl restart redis",
                    },
                },
            }
        )
        assert isinstance(prop_resp, dict)
        prop_data = json.loads(prop_resp["result"]["content"][0]["text"])
        assert prop_data["approval"]["status"] == "PENDING"
        approval_id = prop_data["approval"]["approval_id"]

        async def _delayed_approve() -> None:
            await asyncio.sleep(0.05)
            await hitl_server.approval_manager.approve(approval_id, decided_by="async-reviewer")

        task = asyncio.create_task(_delayed_approve())
        wait_resp = await hitl_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_wait_approval",
                    "arguments": {"approval_id": approval_id, "timeout": 2.0},
                },
            }
        )
        await task
        assert isinstance(wait_resp, dict)
        wait_data = json.loads(wait_resp["result"]["content"][0]["text"])
        assert wait_data["status"] == "APPROVED"
        assert wait_data["approved"] is True
        assert wait_data["approval"]["decided_by"] == "async-reviewer"


@pytest.mark.asyncio
async def test_mcp_inline_sudo_policy_and_propose_run_hmac(tmp_path: Path) -> None:
    """Инлайн-команда 'sudo env' уважает allow_sudo, требует HITL и не даёт двойной sudo."""
    from uniconn.mcp import HITLPolicy, MCPHostRegistry, MCPSecurityPolicy, MCPServer
    from uniconn.result import Result
    from uniconn.transports._local import LocalTransport

    # 1. allow_sudo=False + allow_operator_override=False блокирует 'sudo env' даже при sudo=False
    deny_policy = MCPSecurityPolicy(
        allow_sudo=False,
        hitl=HITLPolicy(enabled=False, allow_operator_override=False),
    )
    deny_reg = MCPHostRegistry.from_sources(include_local=True, policy=deny_policy)
    deny_server = MCPServer(registry=deny_reg)
    try:
        deny_resp = await deny_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 901,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_run",
                    "arguments": {"target": "local", "command": "sudo env", "sudo": False},
                },
            }
        )
    finally:
        await deny_server.close()
    assert isinstance(deny_resp, dict)
    assert deny_resp["result"].get("isError") is True
    deny_payload = json.loads(deny_resp["result"]["content"][0]["text"])
    assert deny_payload["error"] == "PermissionError"
    assert "sudo=True" in deny_payload["message"]

    # 2. propose_action -> approve -> uniconn_run сходится по HMAC и не заворачивает sudo дважды
    mgr = ApprovalManager(
        secret="aud01-secret",
        store_path=tmp_path / "aud01_hitl.json",
    )
    hitl_policy = MCPSecurityPolicy(
        allow_sudo=True,
        hitl=HITLPolicy(
            enabled=True,
            allow_operator_override=False,
            require_approval_for=("MUTATING", "DESTRUCTIVE"),
            store_path=str(tmp_path / "aud01_hitl.json"),
        ),
    )
    hitl_reg = MCPHostRegistry.from_sources(include_local=True, policy=hitl_policy)
    server = MCPServer(registry=hitl_reg, approval_manager=mgr)

    try:
        propose_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 902,
                "method": "tools/call",
                "params": {
                    "name": "uniconn_propose_action",
                    "arguments": {
                        "target": "local",
                        "tool_name": "uniconn_run",
                        "command": "sudo env",
                        "sudo": False,
                    },
                },
            }
        )
        assert isinstance(propose_resp, dict)
        assert not propose_resp["result"].get("isError", False)
        propose_payload = json.loads(propose_resp["result"]["content"][0]["text"])
        approval_id = propose_payload["approval"]["approval_id"]
        assert propose_payload["approval"]["status"] == "PENDING"
        assert propose_payload["assessment"]["risk_tier"] != "TIER_0_SAFE"

        await mgr.approve(approval_id, decided_by="sec-admin")

        with patch.object(LocalTransport, "run", new_callable=AsyncMock) as mock_transport_run:
            mock_transport_run.return_value = Result(
                command="sudo env",
                stdout="USER=root\n",
                stderr="",
                exit_code=0,
                duration=0.01,
                host="local",
            )
            run_resp = await server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 903,
                    "method": "tools/call",
                    "params": {
                        "name": "uniconn_run",
                        "arguments": {
                            "target": "local",
                            "command": "sudo env",
                            "sudo": False,
                            "approval_id": approval_id,
                        },
                    },
                }
            )
        assert isinstance(run_resp, dict)
        assert not run_resp["result"].get("isError", False)
        run_payload = json.loads(run_resp["result"]["content"][0]["text"])
        assert run_payload["ok"] is True
        mock_transport_run.assert_awaited_once()
        sent_command = mock_transport_run.call_args.args[0]
        assert sent_command == "sudo env"
    finally:
        await server.close()
        await mgr.close()


