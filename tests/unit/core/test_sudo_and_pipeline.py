# tests/unit/core/test_sudo_and_pipeline.py
"""Unit-тесты CommandPipeline, SudoMiddleware, RetryMiddleware, HITLApprovalMiddleware и пользовательских middleware."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import SecretStr

from uniconn import (
    CommandMiddleware,
    CommandPipeline,
    CommandRequest,
    Connection,
    ConnectionConfig,
    InMemoryTracer,
    Result,
    otel_tracing_hook,
)
from uniconn.core._hitl_contracts import (
    ApprovalGateProtocol,
    RiskClassifierProtocol,
    create_default_approval_gate,
)
from uniconn.core._middlewares import (
    AutoDiagnosticMiddleware,
    CircuitBreakerMiddleware,
    DryRunMiddleware,
    HITLApprovalMiddleware,
    HookMiddleware,
    ObservabilityMiddleware,
    RateLimitMiddleware,
    RetryMiddleware,
    SudoMiddleware,
)
from uniconn.exceptions import ApprovalRejectedError, ExecutionError
from uniconn.exceptions import ConnectionError as UniconnConnectionError
from uniconn.security.approval import HITLPolicy, derive_webhook_secret
from uniconn.transports.base import BaseTransport


class CustomHeaderMiddleware:
    """Тестовый middleware, модифицирующий команду и результат."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.calls: list[str] = []

    async def __call__(self, request: CommandRequest, call_next: Any) -> Result:
        self.calls.append(request.command)
        res = await call_next(request)
        return Result(
            command=res.command,
            stdout=f"[{self.tag}] {res.stdout}",
            stderr=res.stderr,
            exit_code=res.exit_code,
            duration=res.duration,
            host=res.host,
        )


@pytest.mark.asyncio
async def test_custom_command_pipeline_middleware() -> None:
    """Тестирование кастомного middleware в CommandPipeline."""
    mw: CommandMiddleware = CustomHeaderMiddleware("CUSTOM")
    pipeline = CommandPipeline([mw])

    async def terminal(req: CommandRequest) -> Result:
        return Result(command=req.exec_command, stdout="hello", stderr="", exit_code=0, duration=0.01)

    req = CommandRequest(raw_command="echo hello", command="echo hello", exec_command="echo hello")
    res = await pipeline.execute(req, terminal)
    assert res.stdout == "[CUSTOM] hello"
    assert isinstance(mw, CustomHeaderMiddleware)
    assert mw.calls == ["echo hello"]


@pytest.mark.asyncio
async def test_sudo_with_password_via_stdin() -> None:
    """При sudo=True сначала проверяется NOPASSWD без утечки пароля, затем передаётся пароль в stdin и кэшируется."""
    config = ConnectionConfig(
        transport="local",
        password=SecretStr("my_sudo_secret"),
    )
    conn = Connection.from_config(config)

    async def fake_run(cmd: str, **kwargs: object) -> MagicMock:
        if cmd.startswith("sudo -n "):
            return MagicMock(
                exit_code=1,
                stdout="",
                stderr="sudo: a password is required\n",
                duration=0.01,
                command=cmd,
                ok=False,
            )
        return MagicMock(
            exit_code=0,
            stdout="root\n",
            stderr="",
            duration=0.01,
            command=cmd,
            ok=True,
        )

    mock_run = AsyncMock(side_effect=fake_run)
    conn._transport.run = mock_run  # type: ignore[method-assign]
    conn._transport._connected = True

    res = await conn.run("whoami", sudo=True)
    assert res.ok
    assert len(mock_run.call_args_list) == 2

    probe_call, retry_call = mock_run.call_args_list
    assert probe_call.args[0] == "sudo -n -- sh -c whoami"
    assert "input" not in probe_call.kwargs

    executed_cmd = retry_call.args[0]
    passed_input = retry_call.kwargs["input"]
    assert "my_sudo_secret" not in executed_cmd
    assert executed_cmd == "sudo -S -k -p '' -- sh -c whoami"
    assert passed_input == "my_sudo_secret\n"

    res2 = await conn.run("id", sudo=True)
    assert res2.ok
    assert len(mock_run.call_args_list) == 3
    assert mock_run.call_args_list[2].args[0] == "sudo -S -k -p '' -- sh -c id"


@pytest.mark.asyncio
async def test_sudo_with_custom_user_and_combined_stdin() -> None:
    """sudo_user и sudo_password корректно комбинируются с пользовательским input после sudo -n."""
    conn = Connection.from_uri("local://")

    async def fake_run(cmd: str, **kwargs: object) -> MagicMock:
        if cmd.startswith("sudo -n "):
            return MagicMock(
                exit_code=1,
                stdout="",
                stderr="sudo: a password is required\n",
                duration=0.01,
                command=cmd,
                ok=False,
            )
        return MagicMock(
            exit_code=0,
            stdout="ok\n",
            stderr="",
            duration=0.01,
            command=cmd,
            ok=True,
        )

    mock_run = AsyncMock(side_effect=fake_run)
    conn._transport.run = mock_run  # type: ignore[method-assign]
    conn._transport._connected = True

    await conn.run(
        ["cat"],
        sudo=True,
        sudo_user="postgres",
        sudo_password="pg_secret",
        input="SELECT 1;\n",
    )

    assert len(mock_run.call_args_list) == 2
    assert mock_run.call_args_list[0].kwargs.get("input") == "SELECT 1;\n"
    retry_call = mock_run.call_args_list[1]
    assert retry_call.args[0] == "sudo -S -k -p '' -u postgres -- sh -c cat"
    assert retry_call.kwargs["input"] == "pg_secret\nSELECT 1;\n"


@pytest.mark.asyncio
async def test_sudo_nopasswd_never_leaks_password_to_stdin() -> None:
    """При активном NOPASSWD даже при заданном sudo_password пароль не попадает в stdin команды."""
    conn = Connection.from_uri("local://")
    mock_run = AsyncMock(
        return_value=MagicMock(
            exit_code=0,
            stdout="",
            stderr="",
            duration=0.01,
            command="sudo -n -- sh -c cat",
            ok=True,
        )
    )
    conn._transport.run = mock_run  # type: ignore[method-assign]
    conn._transport._connected = True

    await conn.run("cat", sudo=True, sudo_password="top_secret_should_not_leak")
    assert mock_run.call_count == 1
    assert mock_run.call_args.args[0] == "sudo -n -- sh -c cat"
    assert "input" not in mock_run.call_args.kwargs


@pytest.mark.asyncio
async def test_sudo_passwordless_when_no_password() -> None:
    """Если пароль не задан, используется неинтерактивный флаг sudo -n."""
    conn = Connection.from_uri("local://")
    mock_run = AsyncMock(
        return_value=MagicMock(
            exit_code=0,
            stdout="root\n",
            stderr="",
            duration=0.01,
            command="sudo -n -- sh -c id",
            ok=True,
        )
    )
    conn._transport.run = mock_run  # type: ignore[method-assign]
    conn._transport._connected = True

    await conn.run("id", sudo=True)
    assert mock_run.call_args.args[0] == "sudo -n -- sh -c id"
    assert "input" not in mock_run.call_args.kwargs


@pytest.mark.asyncio
async def test_sudo_pipeline_order_places_sudo_after_observability_and_diagnostics() -> None:
    """SudoMiddleware находится после Hook/DryRun/Observability/AutoDiagnostic и до CircuitBreaker/Retry."""
    conn = Connection.from_uri("local://")
    mw_types = [type(mw) for mw in conn.pipeline.middlewares]

    sudo_idx = mw_types.index(SudoMiddleware)
    assert mw_types.index(HookMiddleware) < sudo_idx
    assert mw_types.index(DryRunMiddleware) < sudo_idx
    assert mw_types.index(ObservabilityMiddleware) < sudo_idx
    assert mw_types.index(AutoDiagnosticMiddleware) < sudo_idx
    assert sudo_idx < mw_types.index(CircuitBreakerMiddleware)
    assert sudo_idx < mw_types.index(RateLimitMiddleware)
    assert sudo_idx < mw_types.index(RetryMiddleware)
    await conn.close()


@pytest.mark.asyncio
async def test_sudo_fallback_with_raise_on_error_and_single_hook_invocation() -> None:
    """Спекулятивный sudo -n не ломает raise_on_error=True, не дублирует хуки/спаны и не утекает в before_run."""
    before_calls: list[tuple[str, dict]] = []
    after_calls: list[int] = []
    error_calls: list[tuple[str, int | None]] = []

    tracer = InMemoryTracer()
    conn = Connection.from_uri(
        "local://",
        before_run=[lambda cmd, _host, kw: before_calls.append((cmd, dict(kw)))],
        after_run=[lambda res: after_calls.append(res.exit_code)],
        on_error=[lambda exc, cmd, _host: error_calls.append((cmd, getattr(exc, "exit_code", None)))],
    )
    otel_tracing_hook(tracer=tracer).attach(conn)

    async def fake_run(cmd: str, **kwargs: object) -> Result:
        if cmd.startswith("sudo -n "):
            return Result(
                exit_code=1,
                stdout="",
                stderr="sudo: a password is required\n",
                duration=0.01,
                command=cmd,
                host="localhost",
            )
        if "fail_cmd" in cmd:
            return Result(
                exit_code=2,
                stdout="",
                stderr="command failed\n",
                duration=0.01,
                command=cmd,
                host="localhost",
            )
        return Result(
            exit_code=0,
            stdout="root\n",
            stderr="",
            duration=0.01,
            command=cmd,
            host="localhost",
        )

    conn._transport.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
    conn._transport._connected = True

    res = await conn.run("whoami", sudo=True, sudo_password="secret_pw", raise_on_error=True)
    assert res.ok
    assert res.text == "root"
    assert getattr(conn, "_sudo_nopasswd_cache", {}).get(None) is False
    assert before_calls == [("whoami", {})]
    assert after_calls == [0]
    assert error_calls == []
    assert len(tracer.spans) == 1
    assert tracer.spans[0].status_code == "OK"

    conn._sudo_nopasswd_cache.clear()  # type: ignore[attr-defined]
    before_calls.clear()
    after_calls.clear()
    error_calls.clear()
    tracer.clear()

    with pytest.raises(ExecutionError) as exc_info:
        await conn.run("fail_cmd", sudo=True, sudo_password="secret_pw", raise_on_error=True)

    assert exc_info.value.exit_code == 2
    assert before_calls == [("fail_cmd", {})]
    assert after_calls == []
    assert error_calls == [("fail_cmd", 2)]
    assert len(tracer.spans) == 1
    assert tracer.spans[0].status_code == "ERROR"


@pytest.mark.asyncio
async def test_sudo_speculative_probe_skips_auto_diagnostics_and_caches_nopasswd_for_probes() -> None:
    """AutoDiagnosticMiddleware не запускается на спекулятивном sudo -n и учитывает NOPASSWD-кэш в зондах."""
    conn = Connection.from_uri("ssh://admin@host.example?sudo_password=diag_secret", auto_diagnostics=True)
    executed: list[tuple[str, object]] = []

    async def fake_run(cmd: str, **kwargs: object) -> Result:
        executed.append((cmd, kwargs.get("input")))
        if cmd.startswith("sudo -n ") and "whoami" in cmd:
            return Result(
                exit_code=1,
                stdout="",
                stderr="sudo: a password is required\n",
                duration=0.01,
                command=cmd,
                host="host.example",
            )
        if "systemctl restart broken" in cmd:
            return Result(
                exit_code=5,
                stdout="",
                stderr="Failed to restart broken.service: Unit broken.service not found.\n",
                duration=0.01,
                command=cmd,
                host="host.example",
            )
        return Result(exit_code=0, stdout="ok\n", stderr="", duration=0.01, command=cmd, host="host.example")

    conn._transport.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
    conn._transport._connected = True

    res = await conn.run("whoami", sudo=True)
    assert res.ok
    assert res.diagnostic is None
    assert len(executed) == 2
    assert executed[0][0].startswith("sudo -n ")
    assert executed[1][0].startswith("sudo -S ")

    executed.clear()
    with pytest.raises(ExecutionError) as exc_info:
        await conn.run("systemctl restart broken", sudo=True, raise_on_error=True, diagnose=True)
    assert exc_info.value.exit_code == 5
    assert exc_info.value.diagnostic is not None
    assert any(cmd.startswith("sudo -S ") for cmd, _ in executed[1:])

    conn._sudo_nopasswd_cache.clear()  # type: ignore[attr-defined]
    executed.clear()
    await conn.run("echo ok", sudo=True)
    assert getattr(conn, "_sudo_nopasswd_cache", {}).get(None) is True

    executed.clear()
    fail_res = await conn.run("systemctl restart broken", sudo=True, diagnose=True)
    assert fail_res.diagnostic is not None
    assert all(inp is None for _, inp in executed)
    assert all(cmd.startswith("sudo -n ") for cmd, _ in executed)


@pytest.mark.asyncio
async def test_sudo_stream_and_run_bytes_fallback() -> None:
    """stream() и run_bytes(..., sudo=True, raise_on_error=True/False) корректно работают с конвейером."""
    conn = Connection.from_uri("ssh://admin@host.example?sudo_password=stream_secret")
    conn._transport._connected = True

    stream_calls: list[tuple[object, object]] = []

    async def fake_stream(cmd: object, timeout: float | None = None, **kwargs: object):
        stream_calls.append((cmd, kwargs.get("input")))
        yield "line1"

    conn._transport.stream = fake_stream  # type: ignore[method-assign]
    lines = [line async for line in conn.stream("tail -f /var/log/syslog", sudo=True)]
    assert lines == ["line1"]
    assert stream_calls == [("sudo -S -k -p '' -- sh -c 'tail -f /var/log/syslog'", "stream_secret\n")]

    conn._sudo_nopasswd_cache.clear()  # type: ignore[attr-defined]
    bytes_calls: list[tuple[str, bool, object]] = []

    async def fake_run_bytes(cmd: str, timeout: float | None = None, **kwargs: object) -> bytes:
        raise_flag = bool(kwargs.get("raise_on_error", False))
        bytes_calls.append((cmd, raise_flag, kwargs.get("input")))
        if cmd.startswith("sudo -n "):
            if raise_flag:
                raise ExecutionError(
                    "Command failed with exit code 1",
                    command=cmd,
                    exit_code=1,
                    stdout="",
                    stderr="sudo: a password is required\n",
                    host="host.example",
                )
            return b""
        return b"secret-bytes"

    conn._transport.run_bytes = AsyncMock(side_effect=fake_run_bytes)  # type: ignore[method-assign]
    raw = await conn.run_bytes("cat /root/file", sudo=True, raise_on_error=True)
    assert raw == b"secret-bytes"
    assert bytes_calls[0][0].startswith("sudo -n ")
    assert bytes_calls[1][0].startswith("sudo -S ")
    assert bytes_calls[1][2] == "stream_secret\n"

    conn._sudo_nopasswd_cache.clear()  # type: ignore[attr-defined]

    async def fake_run_bytes_missing(cmd: str, timeout: float | None = None, **kwargs: object) -> bytes:
        if kwargs.get("raise_on_error"):
            raise ExecutionError(
                "Command failed with exit code 1",
                command=cmd,
                exit_code=1,
                stdout="",
                stderr="cat: /root/missing: No such file or directory\n",
                host="host.example",
            )
        return b""

    conn._transport.run_bytes = AsyncMock(side_effect=fake_run_bytes_missing)  # type: ignore[method-assign]
    raw_missing = await conn.run_bytes("cat /root/missing", sudo=True, raise_on_error=False)
    assert raw_missing == b""


@pytest.mark.asyncio
async def test_sudo_run_bytes_basetransport_fallback_and_sensitive_redaction() -> None:
    """BaseTransport.run_bytes поддерживает raise_on_error для фоллбэка sudo, а sensitive=True маскирует ExecutionError."""

    class MinimalRunTransport(BaseTransport):
        name = "minimal"

        async def connect(self) -> None:
            self._connected = True

        async def disconnect(self) -> None:
            self._connected = False

        async def stream(self, command: str, timeout: float | None = None, **kwargs: object):
            if False:  # pragma: no cover
                yield ""

        async def run(self, command: str, timeout: float | None = None, **kwargs: object) -> Result:
            if command.startswith("sudo -n "):
                return Result(
                    exit_code=1,
                    stdout="",
                    stderr="sudo: a password is required\n",
                    duration=0.01,
                    command=command,
                    host=self.config.host,
                )
            if "secret_fail" in command:
                return Result(
                    exit_code=2,
                    stdout="leaked_stdout_secret",
                    stderr="leaked_stderr_secret",
                    duration=0.01,
                    command=command,
                    host=self.config.host,
                )
            return Result(
                exit_code=0,
                stdout="ok_bytes",
                stderr="",
                duration=0.01,
                command=command,
                host=self.config.host,
            )

    cfg = ConnectionConfig(transport="local", host="minimal-host", options={"sudo_password": "pw"})
    transport = MinimalRunTransport(cfg)
    conn = Connection(transport, cfg)
    await transport.connect()

    data = await conn.run_bytes("cat /etc/shadow", sudo=True, raise_on_error=False)
    assert data == b"ok_bytes"
    assert getattr(conn, "_sudo_nopasswd_cache", {}).get(None) is False

    with pytest.raises(ExecutionError) as exc_info:
        await conn.run_bytes("secret_fail", sudo=True, sensitive=True, raise_on_error=True)
    assert exc_info.value.command == "***REDACTED***"
    assert exc_info.value.stdout == "***REDACTED***"
    assert exc_info.value.stderr == "***REDACTED***"

    seen_req: list[tuple[str, object]] = []

    async def capture_terminal(req: CommandRequest) -> Result:
        seen_req.append((req.exec_command, req.transport_kwargs.get("input")))
        return Result(exit_code=0, stdout="ok", stderr="", duration=0.01, command=req.command)

    custom_req = CommandRequest(
        raw_command="logical",
        command="logical",
        exec_command="custom_rewritten_cmd",
        input_data="payload",
        sudo=False,
    )
    await conn.pipeline.execute(custom_req, terminal_handler=capture_terminal)
    assert seen_req == [("custom_rewritten_cmd", "payload")]

    hook_inputs: list[object] = []
    conn.add_hook("before_run", lambda _cmd, _host, kw: hook_inputs.append(kw.get("input")))
    conn._sudo_nopasswd_cache.clear()  # type: ignore[attr-defined]
    await conn.run("cat", sudo=True, input="user_stdin")
    assert hook_inputs == ["user_stdin"]


@pytest.mark.asyncio
async def test_sudo_middleware_does_not_cache_nopasswd_on_generic_sudo_error() -> None:
    """Ошибки sudo вида 'unknown user' не кэшируются как NOPASSWD."""
    conn = Connection.from_uri("ssh://admin:pass@10.0.0.1?sudo_password=secret")
    mw = SudoMiddleware(conn)
    req = CommandRequest(
        raw_command="id",
        command="id",
        exec_command="id",
        sudo=True,
        sudo_user="root",
    )

    async def _call_next(_r: CommandRequest) -> Result:
        return Result(
            exit_code=1,
            stdout="",
            stderr="sudo: unknown user: root\n",
            duration=0.01,
            command="sudo -n -u root -- id",
            host="10.0.0.1",
        )

    res = await mw(req, _call_next)
    assert res.exit_code == 1
    assert getattr(conn, "_sudo_nopasswd_cache", {}).get("root") is None


@pytest.mark.asyncio
async def test_retry_middleware_logs_disconnect_error_and_continues_retry(
    caplog: pytest.LogCaptureFixture, no_retry_wait: list[dict[str, object]]
) -> None:
    """Сбой disconnect() внутри RetryMiddleware логируется, но не срывает повторную попытку."""
    conn = Connection.from_uri("local://", retry_attempts=2)
    conn.logger.setLevel(logging.DEBUG)
    mock_transport = MagicMock()
    mock_transport.is_connected = True
    mock_transport.connect = AsyncMock()
    mock_transport.disconnect = AsyncMock(side_effect=OSError("broken socket"))
    conn.swap_transport(mock_transport)

    mw = RetryMiddleware(conn)
    req = CommandRequest(raw_command="uptime", command="uptime", exec_command="uptime")
    attempts = 0

    async def _call_next(_r: CommandRequest) -> Result:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise UniconnConnectionError("transient drop", host="localhost")
        return Result(exit_code=0, stdout="up\n", stderr="", duration=0.01, command="uptime", host="localhost")

    with caplog.at_level(logging.DEBUG):
        res = await mw(req, _call_next)

    assert res.exit_code == 0
    assert res.text == "up"
    assert attempts == 2
    assert no_retry_wait, "Patching uniconn.core._middlewares.wait_exponential_jitter must be honored"
    conn.transport.disconnect.assert_awaited_once()
    assert any(
        "command.retry_disconnect_failed" in r.getMessage() or "broken socket" in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("attempts", [0, 1])
async def test_retry_middleware_single_attempt_fast_path_auto_connect_and_disconnect(
    attempts: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """При retry_attempts <= 1 RetryMiddleware обходит AsyncRetrying, но сохраняет connect/disconnect."""

    def _forbid_retrying(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("AsyncRetrying must not be used when retry_attempts <= 1")

    monkeypatch.setattr("uniconn.core._middlewares.AsyncRetrying", _forbid_retrying)

    conn = Connection.from_uri("local://", retry_attempts=attempts)
    mock_transport = MagicMock()
    mock_transport.is_connected = False

    async def _connect() -> None:
        mock_transport.is_connected = True

    mock_transport.connect = AsyncMock(side_effect=_connect)
    mock_transport.disconnect = AsyncMock()
    conn.swap_transport(mock_transport)

    mw = RetryMiddleware(conn)
    req = CommandRequest(raw_command="id", command="id", exec_command="id")
    expected = Result(exit_code=0, stdout="ok", stderr="", duration=0.01, command="id", host="localhost")

    res = await mw(req, AsyncMock(return_value=expected))
    assert res is expected
    mock_transport.connect.assert_awaited_once()
    mock_transport.disconnect.assert_not_awaited()

    failing_next = AsyncMock(side_effect=UniconnConnectionError("socket reset", host="localhost"))
    with pytest.raises(UniconnConnectionError, match="socket reset"):
        await mw(req, failing_next)
    assert failing_next.await_count == 1
    mock_transport.disconnect.assert_awaited_once()

    conn_pool = Connection.from_uri("ssh://u@h?_adaptive_session_pool=true", retry_attempts=attempts)
    pool_transport = MagicMock()
    pool_transport.is_connected = True
    pool_transport.connect = AsyncMock()
    pool_transport.disconnect = AsyncMock()
    conn_pool.swap_transport(pool_transport)

    pool_mw = RetryMiddleware(conn_pool)
    with pytest.raises(UniconnConnectionError, match="channel open failed"):
        await pool_mw(
            req,
            AsyncMock(
                side_effect=UniconnConnectionError(
                    "SSH channel open failed (administratively prohibited)",
                    host="h",
                )
            ),
        )
    pool_transport.disconnect.assert_not_awaited()

    std_mw = RetryMiddleware(conn)
    mock_transport.disconnect.reset_mock()
    with pytest.raises(UniconnConnectionError, match="channel open failed"):
        await std_mw(
            req,
            AsyncMock(
                side_effect=UniconnConnectionError(
                    "SSH channel open failed (administratively prohibited)",
                    host="localhost",
                )
            ),
        )
    mock_transport.disconnect.assert_not_awaited()


@pytest.mark.asyncio
async def test_hitl_approval_middleware_works_with_protocol_only_without_mcp() -> None:
    """HITLApprovalMiddleware работает через абстрактные Protocol-контракты без импорта security/mcp."""

    class _StubClassifier:
        def classify_command(
            self,
            command: str,
            *,
            sudo: bool = False,
            is_production: bool = False,
            policy: object = None,
        ) -> SimpleNamespace:
            del sudo, is_production, policy
            if "mkfs" in command:
                return SimpleNamespace(risk_tier="FORBIDDEN", reasons=("forbidden op",), requires_approval=False)
            if "systemctl" in command:
                return SimpleNamespace(risk_tier="DESTRUCTIVE", reasons=("needs review",), requires_approval=True)
            return SimpleNamespace(risk_tier="SAFE", reasons=("read-only",), requires_approval=False)

    class _StubGate:
        def __init__(self, decision: str = "APPROVED") -> None:
            self.policy = SimpleNamespace(enabled=True, wait_for_approval=True, wait_timeout_seconds=1.0)
            self._decision = decision
            self.consumed: list[str] = []

        async def create_request(self, **kwargs: object) -> SimpleNamespace:
            del kwargs
            return SimpleNamespace(
                approval_id="appr_proto_1",
                status="PENDING",
                decided_by=None,
                decision_reason=None,
                risk_tier="DESTRUCTIVE",
            )

        async def wait_for_decision(self, approval_id: str, *, timeout: float | None = None) -> SimpleNamespace:
            del timeout
            return SimpleNamespace(
                approval_id=approval_id,
                status=self._decision,
                decided_by="proto-op",
                decision_reason="ok" if self._decision == "APPROVED" else "denied",
                risk_tier="DESTRUCTIVE",
            )

        async def verify_and_consume(self, approval_id: str, **kwargs: object) -> SimpleNamespace:
            del kwargs
            self.consumed.append(approval_id)
            return SimpleNamespace(
                approval_id=approval_id,
                status="CONSUMED",
                decided_by="proto-op",
                decision_reason="ok",
                risk_tier="DESTRUCTIVE",
            )

    classifier = _StubClassifier()
    gate_ok = _StubGate(decision="APPROVED")
    assert isinstance(classifier, RiskClassifierProtocol)
    assert isinstance(gate_ok, ApprovalGateProtocol)

    conn = Connection.from_uri("local://")
    mw = HITLApprovalMiddleware(
        conn,
        policy=gate_ok.policy,
        manager=gate_ok,
        classifier=classifier,
    ).attach(conn)

    async def _next_ok(r: CommandRequest) -> Result:
        return Result(exit_code=0, stdout="done", stderr="", duration=0.01, command=r.command, host="localhost")

    with pytest.raises(PermissionError, match="forbidden"):
        await mw(CommandRequest(raw_command="mkfs.ext4 /dev/sda", command="mkfs.ext4 /dev/sda", exec_command="mkfs.ext4 /dev/sda"), _next_ok)

    res = await mw(CommandRequest(raw_command="systemctl stop nginx", command="systemctl stop nginx", exec_command="systemctl stop nginx"), _next_ok)
    assert res.ok is True
    assert gate_ok.consumed == ["appr_proto_1"]

    cloned = conn.copy()
    cloned_mws = [m for m in cloned.pipeline.middlewares if isinstance(m, HITLApprovalMiddleware)]
    assert len(cloned_mws) == 1
    assert cloned_mws[0]._classifier is classifier

    gate_deny = _StubGate(decision="REJECTED")
    mw_deny = HITLApprovalMiddleware(conn, policy=gate_deny.policy, manager=gate_deny, classifier=classifier)
    with pytest.raises(ApprovalRejectedError, match="denied"):
        await mw_deny(CommandRequest(raw_command="systemctl stop nginx", command="systemctl stop nginx", exec_command="systemctl stop nginx"), _next_ok)


def test_coerce_hitl_policy_preserves_duck_typed_fields() -> None:
    """Провайдер _create_default_gate сохраняет поля duck-typed политики при конвертации в HITLPolicy."""
    duck = SimpleNamespace(enabled=True, wait_for_approval=True, wait_timeout_seconds=12.5)
    gate = create_default_approval_gate(duck)
    assert isinstance(gate.policy, HITLPolicy)
    assert gate.policy.enabled is True
    assert gate.policy.wait_for_approval is True
    assert gate.policy.wait_timeout_seconds == 12.5

    sig1 = derive_webhook_secret(HITLPolicy(enabled=True), "master-secret")
    sig2 = derive_webhook_secret(HITLPolicy(enabled=True), "master-secret")
    assert sig1 == sig2 and len(sig1) == 64


@pytest.mark.asyncio
async def test_zero_timeout_and_cancelled_error_and_retry_order(
    no_retry_wait: list[dict[str, object]],
) -> None:
    """Явный timeout=0.0 сохраняется, CancelledError не вызывает on_error, а Retry коннектится после backoff."""
    seen_timeouts: list[float | None] = []
    hook_errors: list[str] = []
    lifecycle_events: list[str] = []

    transport = MagicMock()
    transport.name = "mock"
    transport.is_connected = True

    async def mock_connect() -> None:
        lifecycle_events.append("connect")
        transport.is_connected = True

    async def mock_disconnect() -> None:
        lifecycle_events.append("disconnect")
        transport.is_connected = False

    async def mock_run(cmd: str, timeout: float | None = None, **kw: object) -> Result:
        seen_timeouts.append(timeout)
        if cmd == "cancel_me":
            raise asyncio.CancelledError()
        if len(lifecycle_events) == 0:
            lifecycle_events.append("fail_run")
            raise UniconnConnectionError("drop once", host="h1")
        lifecycle_events.append("ok_run")
        return Result(exit_code=0, stdout="ok", stderr="", duration=0.01, command=cmd, host="h1")

    transport.connect = AsyncMock(side_effect=mock_connect)
    transport.disconnect = AsyncMock(side_effect=mock_disconnect)
    transport.run = AsyncMock(side_effect=mock_run)

    conn = Connection(transport, ConnectionConfig(transport="ssh", host="h1", timeout=30.0), retry_attempts=2)
    conn.add_hook("on_error", lambda exc, cmd, host: hook_errors.append(cmd))

    res = await conn.run("zero_to", timeout=0.0)
    assert res.ok
    assert seen_timeouts[0] == 0.0
    assert no_retry_wait
    assert lifecycle_events == ["fail_run", "disconnect", "connect", "ok_run"]

    with pytest.raises(asyncio.CancelledError):
        await conn.run("cancel_me")
    assert hook_errors == []


@pytest.mark.asyncio
async def test_hitl_approval_middleware_in_connection_pipeline(tmp_path: Path) -> None:
    """HITLApprovalMiddleware в Connection требует approval_id для mutating команд и пропускает одобренные."""
    from unittest.mock import patch

    from uniconn.core._middlewares import HITLApprovalMiddleware
    from uniconn.mcp import ApprovalManager, ApprovalRequiredError, HITLPolicy

    policy = HITLPolicy(
        enabled=True,
        store_path=str(tmp_path / "approvals.json"),
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    async with ApprovalManager(
        policy=policy,
        secret="pipeline-secret",
        store_path=tmp_path / "approvals.json",
    ) as mgr:
        conn = Connection.from_uri("local://")
        HITLApprovalMiddleware(conn, policy=policy, manager=mgr, is_production=True).attach(conn)

        async with conn:
            res_safe = await conn.run("echo safe")
            assert res_safe.ok

            with pytest.raises(ApprovalRequiredError) as exc_info:
                await conn.run("systemctl restart nginx")

            approval_id = exc_info.value.approval_id
            assert approval_id is not None
            assert approval_id.startswith("appr_")

            await mgr.approve(approval_id, decided_by="pipeline-admin")
            with patch.object(conn.transport, "run", new_callable=AsyncMock) as mock_run:
                mock_run.return_value = Result(
                    command="systemctl restart nginx",
                    stdout="restarted",
                    stderr="",
                    exit_code=0,
                    duration=0.01,
                    host="local",
                )
                res_mut = await conn.run("systemctl restart nginx", approval_id=approval_id)
                assert res_mut.ok
                assert res_mut.stdout == "restarted"


@pytest.mark.asyncio
async def test_command_request_bytes_output_format() -> None:
    """CommandRequest(output_format='bytes') сохраняет сырые байты в Result.raw_bytes."""
    import sys

    from uniconn.core.pipeline import CommandRequest

    conn = Connection.from_uri("local://")
    try:
        req = CommandRequest(
            raw_command="python3 -c 'import sys; sys.stdout.buffer.write(b\"\\x01\\x02ok\")'",
            command="python3 -c 'import sys; sys.stdout.buffer.write(b\"\\x01\\x02ok\")'",
            exec_command=f"{sys.executable} -c \"import sys; sys.stdout.buffer.write(b'\\x01\\x02ok')\"",
            output_format="bytes",
        )
        res_bytes = await conn.pipeline.execute(req)
        assert res_bytes.raw_bytes == b"\x01\x02ok"
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_sudo_password_fallback_requires_sudo_prefix() -> None:
    """Generic app stderr containing 'password is required' does not trigger sudo -S fallback."""
    from uniconn.core._middlewares import SudoMiddleware, _get_sudo_nopasswd_cache

    conn = Connection.from_uri("local://")
    try:
        mw = SudoMiddleware(conn)
        assert mw._needs_password_fallback(None, "app error: password is required") is False
        assert _get_sudo_nopasswd_cache(conn)[None] is True
        assert mw._needs_password_fallback(None, "sudo: a password is required") is True
        assert _get_sudo_nopasswd_cache(conn)[None] is False
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_hitl_hmac_binds_sudo_user_and_tool_name(tmp_path: Path) -> None:
    """HITL approval bound to sudo_user='nobody' is rejected for sudo_user='root'."""
    from uniconn.core._middlewares import enforce_pipeline_hitl
    from uniconn.core.pipeline import CommandRequest
    from uniconn.exceptions import ApprovalTamperingError
    from uniconn.security.approval import ApprovalManager
    from uniconn.security.models import HITLPolicy

    store_path = tmp_path / "approvals.json"
    mgr = ApprovalManager(
        policy=HITLPolicy(enabled=True, store_path=str(store_path)),
        store_path=store_path,
    )
    try:
        req = await mgr.create_request(
            target_host="host1",
            tool_name="conn.run",
            risk_tier="MUTATING",
            command="id",
            sudo=True,
            cwd=None,
            parameters={"command": "id", "sudo": True, "sudo_user": "nobody", "cwd": ""},
        )
        await mgr.approve(req.approval_id, decided_by="ops")

        cmd_req = CommandRequest(
            raw_command="id",
            command="id",
            exec_command="id",
            sudo=True,
            sudo_user="root",
            approval_id=req.approval_id,
        )

        async def _next(_r: CommandRequest) -> Result:
            return Result(exit_code=0, stdout="", stderr="", duration=0.0, command="id")

        with pytest.raises(ApprovalTamperingError):
            await enforce_pipeline_hitl(
                cmd_req,
                _next,
                manager=mgr,
                host="host1",
                cwd=None,
                requires_approval=True,
                risk_tier="MUTATING",
                risk_reasons=(),
                tool_name="conn.run",
            )
    finally:
        await mgr.close()


@pytest.mark.asyncio
async def test_wait_for_approval_binds_custom_tool_name(tmp_path: Path) -> None:
    """wait_for_approval=True creates the HITL request with the caller's tool_name, not hardcoded conn.run."""
    from uniconn.core._middlewares import enforce_pipeline_hitl
    from uniconn.core.pipeline import CommandRequest
    from uniconn.exceptions import ApprovalRequiredError
    from uniconn.security.approval import ApprovalManager
    from uniconn.security.models import HITLPolicy

    store_path = tmp_path / "approvals_wait.json"
    mgr = ApprovalManager(
        policy=HITLPolicy(enabled=True, store_path=str(store_path), wait_for_approval=True, wait_timeout_seconds=0.05),
        store_path=store_path,
    )
    try:
        cmd_req = CommandRequest(raw_command="write", command="write", exec_command="write")

        async def _next(_r: CommandRequest) -> Result:
            return Result(exit_code=0, stdout="", stderr="", duration=0.0, command="write")

        with pytest.raises(ApprovalRequiredError):
            await enforce_pipeline_hitl(
                cmd_req,
                _next,
                manager=mgr,
                host="host1",
                cwd=None,
                requires_approval=True,
                risk_tier="MUTATING",
                risk_reasons=(),
                policy=mgr.policy,
                tool_name="conn.files.write_file",
            )
        reqs = await mgr.list_requests()
        assert len(reqs) == 1
        assert reqs[0].tool_name == "conn.files.write_file"
    finally:
        await mgr.close()


def test_sudo_password_fallback_requires_sudo_line_prefix() -> None:
    """Command output mentioning 'a password is required' without a 'sudo:' prefix does not trigger fallback."""
    from uniconn.core._middlewares import SudoMiddleware

    conn = Connection.local()
    mw = SudoMiddleware(conn)
    assert mw._needs_password_fallback(None, "sudo: a password is required\n") is True
    assert mw._needs_password_fallback(None, "app error: a password is required\n") is False
    assert mw._needs_password_fallback(None, "info: sudo: a password is required") is False


@pytest.mark.asyncio
async def test_observability_clears_exception_cause_for_sensitive_command() -> None:
    """ObservabilityMiddleware strips chained __cause__/__context__ when sensitive=True."""
    from uniconn.core._middlewares import HookMiddleware, ObservabilityMiddleware
    from uniconn.core.pipeline import CommandRequest

    conn = Connection.local()
    mw = ObservabilityMiddleware(conn, HookMiddleware(conn))
    req = CommandRequest(raw_command="login", command="login", exec_command="login", sensitive=True)

    async def _fail(_r: CommandRequest) -> Result:
        root = ValueError("secret-token-leak")
        outer = RuntimeError("outer failure")
        outer.__cause__ = root
        raise outer

    with pytest.raises(RuntimeError) as exc_info:
        await mw(req, _fail)
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__context__ is None
    assert exc_info.value.__suppress_context__ is True


