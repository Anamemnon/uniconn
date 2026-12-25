# tests/unit/security/test_shell_quoting_and_approval.py
"""Unit-тесты экранирования PowerShell/env, менеджера HITL-одобрений, HMAC-подписей и каналов уведомлений."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import json
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from uniconn.core._shell_quoting import (
    ps_encoded_command,
    ps_quote,
    validate_env_key,
    validate_windows_interpreter,
)
from uniconn.mcp import (
    ActionRiskTier,
    ApprovalAlreadyConsumedError,
    ApprovalExpiredError,
    ApprovalManager,
    ApprovalRejectedError,
    ApprovalStatus,
    ApprovalTamperingError,
    HITLPolicy,
    TerminalApprovalChannel,
    WebhookApprovalChannel,
)


class TestShellAndPowerShellQuoting:
    """Тесты безопасного экранирования PowerShell (включая Unicode-апострофы) и валидации ключей env."""

    def test_ps_encoded_command_roundtrips_payload_safely(self) -> None:
        malicious = "C:\\temp\\a'; Start-Process calc.exe; 'b"
        cmd = ps_encoded_command(f"Get-Item -LiteralPath {ps_quote(malicious)}")
        assert cmd.startswith("powershell -NoProfile -NonInteractive -EncodedCommand ")
        b64 = cmd.rsplit(" ", 1)[-1]
        decoded = base64.b64decode(b64).decode("utf-16-le")
        assert "Start-Process calc.exe" in decoded
        assert "''" in decoded

    def test_validate_env_key_and_windows_interpreter(self) -> None:
        assert validate_env_key("APP_ENV") == "APP_ENV"
        with pytest.raises(ValueError):
            validate_env_key("FOO&calc")
        assert validate_windows_interpreter("python3") == "python3"
        assert validate_windows_interpreter("C:\\Python311\\python.exe") == "C:\\Python311\\python.exe"
        with pytest.raises(ValueError):
            validate_windows_interpreter("python.exe; calc.exe")

    @pytest.mark.parametrize("quote_char", ["'", "\u2018", "\u2019", "\u201a", "\u201b"])
    def test_ps_quote_escapes_all_powershell_single_quote_delimiters(self, quote_char: str) -> None:
        payload = f"foo{quote_char}; whoami"
        quoted = ps_quote(payload)
        assert quoted.startswith("'") and quoted.endswith("'")
        inner = quoted[1:-1]
        assert quote_char * 2 in inner

    def test_validate_windows_interpreter_blocks_unicode_quotes(self) -> None:
        with pytest.raises(ValueError):
            validate_windows_interpreter("powershell\u2019;calc")
        for bad in ("py%PATH%.exe", "py!var!.exe", "py^n.exe", "py\x00.exe"):
            with pytest.raises(ValueError):
                validate_windows_interpreter(bad)

    def test_shared_validators_cmd_quotes_identifiers_operands_and_ipv6_host(self) -> None:
        from uniconn._utils import (
            has_cmd_metacharacters,
            short_host_name,
            validate_cli_operand,
            validate_safe_identifier,
        )

        for q in ("\u201c", "\u201d", "\u201e"):
            assert has_cmd_metacharacters(f"C:\\tmp\\{q}evil.txt") is True

        assert validate_safe_identifier("bg_job-1.log") == "bg_job-1.log"
        for bad_id in ("", "../etc/passwd", "a/b", "a\\b", "-flag", "a..b"):
            with pytest.raises(ValueError):
                validate_safe_identifier(bad_id)
        with pytest.raises(ValueError):
            validate_safe_identifier(None)  # type: ignore[arg-type]

        assert validate_cli_operand("nginx") == "nginx"
        for bad_op in ("", "   ", "-oAPT::Update::Pre-Invoke=id", "--force", "pkg\nrm", "pkg\x00"):
            with pytest.raises(ValueError):
                validate_cli_operand(bad_op)
        with pytest.raises(ValueError):
            validate_cli_operand(None)  # type: ignore[arg-type]

        assert short_host_name("ssh://admin@[::1]:2222/path") == "[::1]"
        assert short_host_name("ssh://admin@web-01:22") == "web-01"
        assert short_host_name("ssh://admin@host?foo=bar") == "host"
        assert short_host_name("ssh://user@host?a=b@c") == "host"
        assert short_host_name("2001:db8::1") == "2001:db8::1"
        assert short_host_name("db.internal:5432") == "db.internal"



class TestApprovalManager:
    """Тесты криптографической привязки HMAC, одноразовых токенов и изоляции ключей в ApprovalManager."""

    @pytest.mark.asyncio
    async def test_create_approve_and_consume_single_use(self, tmp_path: Path) -> None:
        store_file = tmp_path / "approvals.json"
        audit_file = tmp_path / "audit.jsonl"
        policy = HITLPolicy(
            enabled=True,
            store_path=str(store_file),
            audit_log_path=str(audit_file),
        )
        mgr = ApprovalManager(
            policy=policy,
            secret="unit-test-secret",
            store_path=store_file,
        )
        cli_mgr = ApprovalManager(policy=policy, store_path=store_file)
        try:
            req = await mgr.create_request(
                target_host="prod-web",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                risk_reasons=("Restart service",),
                command="systemctl restart nginx",
                sudo=True,
                parameters={"command": "systemctl restart nginx", "sudo": True, "cwd": ""},
            )
            assert req.status == ApprovalStatus.PENDING
            assert len(req.hmac_signature) == 64

            approved = await cli_mgr.approve(req.approval_id, decided_by="sre-alice")
            assert approved.status == ApprovalStatus.APPROVED
            assert approved.decided_by == "sre-alice"

            consumed = await mgr.verify_and_consume(
                req.approval_id,
                target_host="prod-web",
                tool_name="uniconn_run",
                command="systemctl restart nginx",
                sudo=True,
                parameters={"command": "systemctl restart nginx", "sudo": True, "cwd": ""},
            )
            assert consumed.status == ApprovalStatus.CONSUMED

            with pytest.raises(ApprovalAlreadyConsumedError):
                await mgr.verify_and_consume(
                    req.approval_id,
                    target_host="prod-web",
                    tool_name="uniconn_run",
                    command="systemctl restart nginx",
                    sudo=True,
                    parameters={"command": "systemctl restart nginx", "sudo": True, "cwd": ""},
                )

            assert audit_file.exists()
            audit_lines = [json.loads(line) for line in audit_file.read_text().splitlines()]
            events = [entry["event"] for entry in audit_lines]
            assert "approval.requested" in events
            assert "approval.approved" in events
            assert "approval.consumed" in events
        finally:
            await cli_mgr.close()
            await mgr.close()

    @pytest.mark.asyncio
    async def test_tampering_detection_blocks_modified_parameters(self, tmp_path: Path) -> None:
        mgr = ApprovalManager(
            secret="tamper-secret",
            store_path=tmp_path / "approvals.json",
        )
        try:
            req = await mgr.create_request(
                target_host="web-01",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command="systemctl restart nginx",
                sudo=False,
            )
            await mgr.approve(req.approval_id, decided_by="admin")

            with pytest.raises(ApprovalTamperingError):
                await mgr.verify_and_consume(
                    req.approval_id,
                    target_host="web-01",
                    tool_name="uniconn_run",
                    command="systemctl stop nginx",
                    sudo=False,
                )

            with pytest.raises(ApprovalTamperingError):
                await mgr.verify_and_consume(
                    req.approval_id,
                    target_host="db-01",
                    tool_name="uniconn_run",
                    command="systemctl restart nginx",
                    sudo=False,
                )

            with pytest.raises(ApprovalTamperingError):
                await mgr.verify_and_consume(
                    req.approval_id,
                    target_host="web-01",
                    tool_name="uniconn_run",
                    command="systemctl restart nginx",
                    sudo=True,
                )
        finally:
            await mgr.close()

    @pytest.mark.asyncio
    async def test_rejected_and_expired_requests_raise_specific_errors(self, tmp_path: Path) -> None:
        mgr = ApprovalManager(
            secret="expiry-secret",
            store_path=tmp_path / "approvals.json",
        )
        try:
            req_exp = await mgr.create_request(
                target_host="web-01",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="reboot",
                timeout_seconds=0.1,
            )
            await asyncio.sleep(0.15)
            with pytest.raises(ApprovalExpiredError):
                await mgr.verify_and_consume(
                    req_exp.approval_id,
                    target_host="web-01",
                    tool_name="uniconn_run",
                    command="reboot",
                )

            req_rej = await mgr.create_request(
                target_host="web-01",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="systemctl stop nginx",
                timeout_seconds=300.0,
            )
            await mgr.reject(req_rej.approval_id, decided_by="secops", reason="Maintenance window closed")
            with pytest.raises(ApprovalRejectedError, match="Maintenance window closed"):
                await mgr.verify_and_consume(
                    req_rej.approval_id,
                    target_host="web-01",
                    tool_name="uniconn_run",
                    command="systemctl stop nginx",
                )
        finally:
            await mgr.close()

    @pytest.mark.asyncio
    async def test_hitl_key_isolation_and_unmasked_tampering_detection(self, tmp_path: Path) -> None:
        """Секрет HMAC изолирован в _uniconn_meta SQLite WAL (0600), а подмена замаскированного пароля блокируется."""
        store_file = tmp_path / "state.db"
        mgr = ApprovalManager(store_path=store_file)
        mgr2: ApprovalManager | None = None
        try:
            cmd_a = "mysql -u root --password=SecretAlpha -e 'FLUSH PRIVILEGES'"
            cmd_b = "mysql -u root --password=SecretBravo -e 'FLUSH PRIVILEGES'"

            req = await mgr.create_request(
                target_host="prod-db",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command=cmd_a,
                parameters={"command": cmd_a},
                diff="--- old\n+++ new_a\n",
            )
            assert store_file.is_file()
            if sys.platform != "win32":
                assert stat.S_IMODE(store_file.stat().st_mode) == 0o600

            import contextlib

            with contextlib.closing(sqlite3.connect(str(store_file))) as conn:
                rows = conn.execute(
                    "SELECT value_json FROM state_entries WHERE namespace = 'hitl_approvals'"
                ).fetchall()
                assert len(rows) == 1
                payload_text = str(rows[0][0])
                assert "hmac_secret" not in payload_text
                assert "SecretAlpha" not in payload_text

            mgr2 = ApprovalManager(store_path=store_file)
            await mgr2.approve(req.approval_id, decided_by="sec-admin")

            with pytest.raises(ApprovalTamperingError):
                await mgr2.verify_and_consume(
                    req.approval_id,
                    target_host="prod-db",
                    tool_name="uniconn_run",
                    command=cmd_b,
                    parameters={"command": cmd_b},
                    diff="--- old\n+++ new_a\n",
                )

            with pytest.raises(ApprovalTamperingError):
                await mgr2.verify_and_consume(
                    req.approval_id,
                    target_host="prod-db",
                    tool_name="uniconn_run",
                    command=cmd_a,
                    parameters={"command": cmd_a},
                    diff="--- old\n+++ tampered\n",
                )
        finally:
            await mgr.close()
            if mgr2 is not None:
                await mgr2.close()

    @pytest.mark.asyncio
    async def test_hitl_whitespace_approval_id_wakes_event_and_file_lock(self, tmp_path: Path) -> None:
        store = tmp_path / "state.db"
        mgr = ApprovalManager(policy=HITLPolicy(enabled=True), store_path=store)
        try:
            req = await mgr.create_request(
                target_host="host1",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="reboot",
            )
            await mgr.approve(f"  {req.approval_id}  ", decided_by="alice")
            assert mgr._events[req.approval_id].is_set()
            assert store.is_file()
        finally:
            await mgr.close()

    @pytest.mark.asyncio
    async def test_deduplication_and_parameter_secret_masking(self, tmp_path: Path) -> None:
        store_file = tmp_path / "approvals.db"
        async with ApprovalManager(secret="dedup-secret", store_path=store_file) as mgr:
            req1 = await mgr.create_request(
                target_host="prod-db",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command="mysql -u root --password=supersecret_db_pass -e 'FLUSH PRIVILEGES'",
                parameters={"command": "mysql -u root --password=supersecret_db_pass -e 'FLUSH PRIVILEGES'"},
            )
            req2 = await mgr.create_request(
                target_host="prod-db",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command="mysql -u root --password=supersecret_db_pass -e 'FLUSH PRIVILEGES'",
                parameters={"command": "mysql -u root --password=supersecret_db_pass -e 'FLUSH PRIVILEGES'"},
            )
            assert req1.approval_id == req2.approval_id

        raw_disk = store_file.read_bytes()
        wal_file = Path(f"{store_file}-wal")
        if wal_file.exists():
            raw_disk += wal_file.read_bytes()
        assert b"supersecret_db_pass" not in raw_disk

    def test_approval_manager_reusable_across_multiple_asyncio_run_loops(self) -> None:
        """ApprovalManager и InMemoryStateStore переиспользуются между разными asyncio.run()."""
        mgr = ApprovalManager(policy=HITLPolicy(enabled=True))
        req_id_holder: list[str] = []

        async def _run_first_loop() -> None:
            r1, r2 = await asyncio.gather(
                mgr.create_request(
                    target_host="db-01",
                    tool_name="uniconn_run",
                    risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                    command="systemctl restart postgresql",
                ),
                mgr.create_request(
                    target_host="db-02",
                    tool_name="uniconn_run",
                    risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                    command="systemctl restart redis",
                ),
            )
            req_id_holder.append(r1.approval_id)
            req_id_holder.append(r2.approval_id)

            async def _approve_delayed() -> None:
                await asyncio.sleep(0.02)
                await mgr.approve(r1.approval_id, decided_by="op-1")

            t = asyncio.create_task(_approve_delayed())
            decided = await mgr.wait_for_decision(r1.approval_id, timeout=1.0, poll_interval=0.5)
            await t
            assert decided.status == ApprovalStatus.APPROVED

        async def _run_second_loop() -> None:
            pending_id = req_id_holder[1]

            async def _approve_delayed2() -> None:
                await asyncio.sleep(0.02)
                await mgr.approve(pending_id, decided_by="op-2")

            t2 = asyncio.create_task(_approve_delayed2())
            decided2 = await mgr.wait_for_decision(pending_id, timeout=1.0, poll_interval=0.5)
            await t2
            assert decided2.status == ApprovalStatus.APPROVED
            consumed = await mgr.verify_and_consume(
                pending_id,
                target_host="db-02",
                tool_name="uniconn_run",
                command="systemctl restart redis",
            )
            assert consumed.status == ApprovalStatus.CONSUMED

        try:
            asyncio.run(_run_first_loop())
            asyncio.run(_run_second_loop())
        finally:
            asyncio.run(mgr.close())


class TestApprovalChannels:
    """Тесты терминального stderr-канала и webhook-канала с проверкой HMAC-подписи."""

    @pytest.mark.asyncio
    async def test_terminal_channel_writes_strictly_to_stderr(self, tmp_path: Path) -> None:
        stderr_buf = io.StringIO()
        async with ApprovalManager(
            secret="term-secret",
            store_path=tmp_path / "approvals.json",
        ) as mgr:
            channel = TerminalApprovalChannel(stream=stderr_buf, interactive_tty=False)
            req = await mgr.create_request(
                target_host="prod-db",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                risk_reasons=("System reboot",),
                command="reboot",
            )
            await channel.notify(req)
            output = stderr_buf.getvalue()
            assert req.approval_id in output
            assert "prod-db" in output
            assert "uniconn approval approve" in output

    @pytest.mark.asyncio
    async def test_webhook_channel_sends_hmac_signature(self, tmp_path: Path) -> None:
        async with ApprovalManager(
            secret="webhook-secret",
            store_path=tmp_path / "approvals.json",
        ) as mgr:
            captured: dict[str, object] = {}

            def _fake_sender(
                url: str,
                body: bytes,
                headers: dict[str, str],
                timeout: float,
            ) -> dict[str, object] | None:
                captured["url"] = url
                captured["body"] = body
                captured["headers"] = headers
                captured["timeout"] = timeout
                return None

            channel = WebhookApprovalChannel(
                "https://hooks.example.internal/hitl",
                secret="webhook-secret",
                sender=_fake_sender,
            )
            req = await mgr.create_request(
                target_host="app-01",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command="systemctl restart app",
            )
            await channel.notify(req)
            headers = captured["headers"]
            assert isinstance(headers, dict)
            assert "X-Uniconn-Signature" in headers
            assert str(headers["X-Uniconn-Signature"]).startswith("sha256=")

    def test_webhook_rejects_unsigned_and_accepts_signed_sync_decision(self) -> None:
        import time

        secret = "top-secret-webhook-key"
        now_ts = str(int(time.time()))
        stale_ts = str(int(time.time()) - 120)
        nonce = "nonce-1234"
        appr_id = "appr_test_1"
        payload_bytes = json.dumps(
            {
                "decision": "APPROVED",
                "decided_by": "secops",
                "approval_id": appr_id,
                "nonce": nonce,
            }
        ).encode("utf-8")
        good_sig = (
            "sha256="
            + hmac.new(
                secret.encode("utf-8"),
                f"{now_ts}.{nonce}.".encode() + payload_bytes,
                hashlib.sha256,
            ).hexdigest()
        )
        stale_sig = (
            "sha256="
            + hmac.new(
                secret.encode("utf-8"),
                f"{stale_ts}.{nonce}.".encode() + payload_bytes,
                hashlib.sha256,
            ).hexdigest()
        )

        class _FakeResp:
            def __init__(self, body: bytes, hdrs: dict[str, str]) -> None:
                self._body = body
                self.headers = hdrs

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

        # Missing signature -> rejected
        with patch(
            "uniconn.mcp.hitl.open_ssrf_safe_url",
            return_value=_FakeResp(payload_bytes, {"X-Uniconn-Timestamp": now_ts}),
        ):
            assert (
                WebhookApprovalChannel._default_send(
                    "https://hooks.example.com/hitl",
                    b"{}",
                    {},
                    5.0,
                    secret=secret,
                    require_signed_response=True,
                    expected_approval_id=appr_id,
                    expected_nonce=nonce,
                )
                is None
            )

        # Invalid signature -> rejected
        with patch(
            "uniconn.mcp.hitl.open_ssrf_safe_url",
            return_value=_FakeResp(
                payload_bytes,
                {"X-Uniconn-Timestamp": now_ts, "X-Uniconn-Response-Signature": "sha256=deadbeef"},
            ),
        ):
            assert (
                WebhookApprovalChannel._default_send(
                    "https://hooks.example.com/hitl",
                    b"{}",
                    {},
                    5.0,
                    secret=secret,
                    require_signed_response=True,
                    expected_approval_id=appr_id,
                    expected_nonce=nonce,
                )
                is None
            )

        # Stale timestamp (> 60s skew) -> rejected
        with patch(
            "uniconn.mcp.hitl.open_ssrf_safe_url",
            return_value=_FakeResp(
                payload_bytes,
                {"X-Uniconn-Timestamp": stale_ts, "X-Uniconn-Response-Signature": stale_sig},
            ),
        ):
            assert (
                WebhookApprovalChannel._default_send(
                    "https://hooks.example.com/hitl",
                    b"{}",
                    {},
                    5.0,
                    secret=secret,
                    require_signed_response=True,
                    expected_approval_id=appr_id,
                    expected_nonce=nonce,
                )
                is None
            )

        # Wrong approval_id or nonce -> rejected
        with patch(
            "uniconn.mcp.hitl.open_ssrf_safe_url",
            return_value=_FakeResp(
                payload_bytes,
                {"X-Uniconn-Timestamp": now_ts, "X-Uniconn-Response-Signature": good_sig},
            ),
        ):
            assert (
                WebhookApprovalChannel._default_send(
                    "https://hooks.example.com/hitl",
                    b"{}",
                    {},
                    5.0,
                    secret=secret,
                    require_signed_response=True,
                    expected_approval_id="appr_other",
                    expected_nonce=nonce,
                )
                is None
            )
            assert (
                WebhookApprovalChannel._default_send(
                    "https://hooks.example.com/hitl",
                    b"{}",
                    {},
                    5.0,
                    secret=secret,
                    require_signed_response=True,
                    expected_approval_id=appr_id,
                    expected_nonce="wrong-nonce",
                )
                is None
            )

        # Valid fresh signed decision matching approval_id & nonce -> accepted
        with patch(
            "uniconn.mcp.hitl.open_ssrf_safe_url",
            return_value=_FakeResp(
                payload_bytes,
                {"X-Uniconn-Timestamp": now_ts, "X-Uniconn-Response-Signature": good_sig},
            ),
        ):
            res = WebhookApprovalChannel._default_send(
                "https://hooks.example.com/hitl",
                b"{}",
                {},
                5.0,
                secret=secret,
                require_signed_response=True,
                expected_approval_id=appr_id,
                expected_nonce=nonce,
            )
            assert res is not None
            assert res["decision"] == "APPROVED"

    def test_approval_manager_isolates_internal_secret_from_webhook_secret(self) -> None:
        policy = HITLPolicy(
            enabled=True,
            channels=["webhook"],
            webhook_url="https://hooks.example.com/hitl",
            webhook_secret="shared-external-webhook-token",
        )
        mgr = ApprovalManager(policy=policy)
        assert mgr._secret != "shared-external-webhook-token"
        assert len(mgr._channels) == 1
        ch = mgr._channels[0]
        assert isinstance(ch, WebhookApprovalChannel)
        assert ch.secret == "shared-external-webhook-token"

    @pytest.mark.asyncio
    async def test_webhook_custom_sender_verifies_signature_and_timestamp_keys(self) -> None:
        import time

        secret = "sender-hmac-secret-key"
        ts = str(int(time.time()))

        async with ApprovalManager(policy=HITLPolicy(enabled=True, channels=())) as mgr:
            req = await mgr.create_request(
                target_host="app-02",
                tool_name="uniconn_run",
                risk_tier=ActionRiskTier.TIER_1_MUTATING,
                command="systemctl reload nginx",
            )

            def _good_sender(_url: str, _body: bytes, hdrs: dict[str, str], _timeout: float) -> dict[str, Any]:
                signed_obj = {
                    "decision": "APPROVED",
                    "decided_by": "secops",
                    "approval_id": req.approval_id,
                    "nonce": hdrs["X-Uniconn-Nonce"],
                }
                raw = json.dumps(signed_obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
                sig = (
                    "sha256="
                    + hmac.new(
                        secret.encode("utf-8"),
                        f"{ts}.{hdrs['X-Uniconn-Nonce']}.".encode() + raw,
                        hashlib.sha256,
                    ).hexdigest()
                )
                return {**signed_obj, "timestamp": ts, "signature": sig}

            ch = WebhookApprovalChannel(
                "https://hooks.example.internal/hitl",
                secret=secret,
                sender=_good_sender,
            )
            res = await ch.notify(req)
            assert res is not None
            assert res["decision"] == "APPROVED"

