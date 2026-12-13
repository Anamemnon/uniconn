# tests/unit/core/test_hooks_and_context.py
"""Unit-тесты контекстных менеджеров (cd, env, ExecutionContext), HostTempManager, хуков, dry_run и sensitive."""

from __future__ import annotations

import asyncio
import functools
import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from uniconn import (
    Connection,
    MetricsCollector,
    Result,
    allowlist_hook,
    audit_log_hook,
    blocklist_hook,
    metrics_collector_hook,
)
from uniconn.core.context import ExecutionContext
from uniconn.core.resilience import CircuitBreaker, CircuitState
from uniconn.exceptions import CircuitOpenError, ExecutionError
from uniconn.exceptions import ConnectionError as UniconnConnectionError
from uniconn.exceptions import TimeoutError as UniconnTimeoutError
from uniconn.services.facts_models import HostFacts


@pytest.mark.asyncio
async def test_sensitive_mode_redacts_repr_and_exception() -> None:
    """При sensitive=True реальный вывод доступен в .stdout, но скрыт в repr() и ExecutionError."""
    async with Connection.from_uri("local://") as conn:
        res = await conn.run("echo super_secret_token", sensitive=True)
        assert res.sensitive is True
        assert res.stdout.strip() == "super_secret_token"
        assert "super_secret_token" not in repr(res)
        assert "***REDACTED***" in repr(res)

        with pytest.raises(ExecutionError) as exc_info:
            await conn.run(
                "echo leaked_secret && exit 1",
                sensitive=True,
                raise_on_error=True,
            )
        err = exc_info.value
        assert "leaked_secret" not in str(err)
        assert err.stdout == "***REDACTED***"
        assert err.stderr == "***REDACTED***"


@pytest.mark.asyncio
async def test_cd_and_env_context_managers_nested(tmp_path: Path) -> None:
    """Вложенные conn.cd() и conn.env() корректно разрешают относительные пути и переменные."""
    sub = tmp_path / "level1" / "level2"
    sub.mkdir(parents=True)

    async with Connection.from_uri("local://") as conn:
        async with conn.cd(tmp_path), conn.env(VAR_A="alpha", VAR_B="1"):
            res1 = await conn.run("pwd")
            assert Path(res1.stdout.strip()).resolve() == tmp_path.resolve()

            async with conn.cd("level1/level2"), conn.env(VAR_B="2", VAR_C="gamma"):
                py_code = (
                    "import os; print(os.getcwd(), "
                    "os.environ['VAR_A'], os.environ['VAR_B'], os.environ['VAR_C'])"
                )
                res2 = await conn.run(["python3", "-c", py_code])
                parts = res2.stdout.strip().split()
                assert Path(parts[0]).resolve() == sub.resolve()
                assert parts[1:] == ["alpha", "2", "gamma"]

        assert conn.current_cwd is None
        assert conn.current_env == {}


def test_execution_context_uses_target_path_semantics() -> None:
    """ExecutionContext.resolve_path использует posixpath/ntpath без примеси локальной ОС."""
    ctx = ExecutionContext()
    with ctx.cd("/var/log"):
        assert ctx.resolve_path("nginx/error.log") == "/var/log/nginx/error.log"
    with ctx.cd(r"C:\ProgramData\App"):
        assert ctx.resolve_path("logs/app.log") == r"C:\ProgramData\App\logs\app.log"


@pytest.mark.asyncio
async def test_lifecycle_hooks_before_after_and_on_error() -> None:
    """Хуки before_run, after_run и on_error вызываются в правильном порядке."""
    events: list[str] = []

    def on_before(command: str, host: str | None, kwargs: dict) -> None:
        events.append(f"before:{command}:{host}")

    async def on_after(result: Result) -> None:
        events.append(f"after:{result.command}:{result.exit_code}")

    def on_err(exc: BaseException, command: str, host: str | None) -> None:
        events.append(f"error:{command}:{type(exc).__name__}")

    async with Connection.from_uri(
        "local://",
        before_run=[on_before],
        after_run=[on_after],
        on_error=[on_err],
    ) as conn:
        res = await conn.run("echo hello")
        assert res.ok

        with pytest.raises(ExecutionError):
            await conn.run("exit 2", raise_on_error=True)

    assert events == [
        "before:echo hello:localhost",
        "after:echo hello:0",
        "before:exit 2:localhost",
        "error:exit 2:ExecutionError",
    ]


@pytest.mark.asyncio
async def test_dry_run_mode_skips_execution_and_triggers_hooks(tmp_path: Path) -> None:
    """В режиме dry_run=True команды и write_file не выполняются реально, но хуки срабатывают."""
    marker_file = tmp_path / "should_not_exist.txt"
    hook_calls: list[str] = []

    async with Connection.from_uri("local://", dry_run=True) as conn:
        conn.add_hook("before_run", lambda cmd, host, kw: hook_calls.append(f"before:{cmd}"))
        conn.add_hook("after_run", lambda res: hook_calls.append(f"after:{res.exit_code}"))

        res = await conn.run(["touch", str(marker_file)])
        assert res.ok
        assert res.stdout == ""
        assert not marker_file.exists()

        await conn.files.write_file(str(marker_file), "data")
        assert not marker_file.exists()

        raw = await conn.run_bytes("echo bytes")
        assert raw == b""

    from uniconn.core.connection import format_command

    expected_cmd = format_command(["touch", str(marker_file)])
    assert hook_calls == [
        f"before:{expected_cmd}",
        "after:0",
        "before:echo bytes",
        "after:0",
    ]


def test_allowlist_hook_blocks_shell_operators_by_default() -> None:
    """allowlist_hook по умолчанию блокирует шелл-операторы (;, |, &&, $(), `), кроме точного совпадения."""
    hook = allowlist_hook(["ls", "df -h", "cat /etc/os-release | head -n 1"])
    hook("ls -la /tmp", "localhost", {})
    hook("df -h", "localhost", {})
    hook("cat /etc/os-release | head -n 1", "localhost", {})

    for malicious in [
        "ls; rm -rf /",
        "ls | sh",
        "ls && id",
        "ls $(whoami)",
        "ls `whoami`",
        "ls > /etc/passwd",
        "ls\nid",
    ]:
        with pytest.raises(PermissionError, match="shell operator"):
            hook(malicious, "localhost", {})

    permissive_hook = allowlist_hook(["ls"], allow_shell_operators=True)
    permissive_hook("ls | wc -l", "localhost", {})


def test_allowlist_hook_blocks_null_byte_injection() -> None:
    hook = allowlist_hook(["uptime", "ls"])
    with pytest.raises(PermissionError, match="null byte"):
        hook("uptime\x00; rm -rf /", "localhost", {})


def test_blocklist_hook_normalizes_whitespace_against_bypass() -> None:
    """blocklist_hook нормализует множественные пробелы и табуляции для защиты от обхода."""
    hook = blocklist_hook(["rm -rf /", "shutdown"])
    with pytest.raises(PermissionError, match="blocked by pattern"):
        hook("rm   -rf\t  /", "localhost", {})
    with pytest.raises(PermissionError, match="blocked by pattern"):
        hook("sudo   rm   -rf   /var", "localhost", {})


@pytest.mark.parametrize(
    "dangerous_cmd",
    [
        "rm -rf /",
        "rm -fr /",
        "rm -r -f /",
        "rm -f -r /",
        "rm -rf /*",
        "rm -fr /*",
    ],
)
def test_blocklist_hook_catches_all_rm_root_variants(dangerous_cmd: str) -> None:
    hook = blocklist_hook()
    with pytest.raises(PermissionError, match="blocked by pattern"):
        hook(dangerous_cmd, "localhost", {})


@pytest.mark.asyncio
async def test_stream_executes_through_command_pipeline_hooks_dry_run_and_sensitive() -> None:
    """conn.stream() проходит через CommandPipeline (before_run, blocklist, dry_run, sensitive)."""
    events: list[str] = []
    async with Connection.from_uri("local://") as conn:
        conn.add_hook("before_run", lambda cmd, host, kw: events.append(f"before:{cmd}"))
        conn.add_hook("after_run", lambda res: events.append(f"after:{res.command}"))
        conn.add_hook("before_run", blocklist_hook(["rm -rf /"]))

        with pytest.raises(PermissionError, match="blocked by pattern"):
            async for _ in conn.stream("rm -rf /"):
                pass

        dry_lines = [line async for line in conn.stream("echo should_skip", dry_run=True)]
        assert dry_lines == []
        assert "before:echo should_skip" in events
        assert not any(e.startswith("after:") for e in events)

        redacted = [line async for line in conn.stream("echo secret_line", sensitive=True)]
        assert redacted == ["***REDACTED***"]

        multiplier = 7
        offset = 5

        def closure_calc(x: int) -> int:
            return x * multiplier + offset

        res_closure = await conn.run_python(closure_calc, 6)
        assert res_closure == 47

        def base_add(a: int, b: int, c: int = 1) -> int:
            return (a + b) * c

        partial_fn = functools.partial(base_add, 10, c=3)
        res_partial = await conn.run_python(partial_fn, 4)
        assert res_partial == 42


@pytest.mark.asyncio
async def test_stream_circuit_breaker_on_error_early_break_and_env() -> None:
    """conn.stream(): корректный CircuitBreaker, on_error, ранний break и сохранение PATH в env."""
    errors: list[tuple[str, str]] = []

    cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0)
    conn = Connection.from_uri("local://", circuit_breaker=cb)
    conn._transport._connected = True
    conn.add_hook("on_error", lambda exc, cmd, host: errors.append((type(exc).__name__, cmd)))

    async def failing_stream(*_args: object, **_kwargs: object):
        yield "partial"
        raise UniconnConnectionError("stream dropped")

    conn._transport.stream = failing_stream  # type: ignore[method-assign]

    with pytest.raises(UniconnConnectionError, match="stream dropped"):
        async for _ in conn.stream("tail -f /var/log/syslog"):
            pass
    assert cb.failure_count == 1
    assert cb.state == CircuitState.CLOSED
    assert errors == [("ConnectionError", "tail -f /var/log/syslog")]

    with pytest.raises(UniconnConnectionError, match="stream dropped"):
        async for _ in conn.stream("tail -f /var/log/syslog"):
            pass
    assert cb.state == CircuitState.OPEN

    with pytest.raises(CircuitOpenError):
        async for _ in conn.stream("echo blocked"):
            pass

    errors_local: list[str] = []
    cb_local = CircuitBreaker(failure_threshold=2)
    async with Connection.from_uri("local://", circuit_breaker=cb_local) as local_conn:
        local_conn.add_hook("on_error", lambda exc, cmd, host: errors_local.append(cmd))
        async for _ in local_conn.stream(
            [sys.executable, "-c", "print('one'); print('two')"]
        ):
            break
        assert errors_local == []
        assert cb_local.failure_count == 0

        async with local_conn.env(UNICONN_STREAM_VAR="preserved"):
            env_lines = [
                line
                async for line in local_conn.stream(
                    [
                        sys.executable,
                        "-c",
                        "import os; print(bool(os.environ.get('PATH'))); print(os.environ['UNICONN_STREAM_VAR'])",
                    ]
                )
            ]
        assert env_lines == ["True", "preserved"]


@pytest.mark.asyncio
async def test_host_temp_manager_uses_windows_detection_for_ssh_hosts() -> None:
    """HostTempManager использует PowerShell TEMP для SSH-хостов с Windows HostFacts или ?os_family=windows."""
    ssh_facts_conn = Connection.from_uri("ssh://admin@win-ssh")
    ssh_facts_conn._transport._connected = True
    ssh_facts_conn._cached_facts = HostFacts(os_family="Windows", distro="Windows Server 2022")
    ran_cmds: list[str] = []

    async def fake_run(cmd: str, **kwargs: object) -> Result:
        ran_cmds.append(cmd)
        if "$env:TEMP" in cmd:
            return Result(
                exit_code=0,
                stdout="C:\\Users\\admin\\AppData\\Local\\Temp\\uniconn_abc\n",
                stderr="",
                duration=0.01,
                command=cmd,
                host="win-ssh",
            )
        return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd, host="win-ssh")

    ssh_facts_conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
    async with ssh_facts_conn.temp_dir() as tmp_dir:
        assert tmp_dir == "C:\\Users\\admin\\AppData\\Local\\Temp\\uniconn_abc"
    assert any("$env:TEMP" in c for c in ran_cmds)
    assert any("Remove-Item" in c for c in ran_cmds)

    ssh_opt_conn = Connection.from_uri("ssh://admin@win-opt?os_family=windows")
    ssh_opt_conn._transport._connected = True
    opt_cmds: list[str] = []

    async def fake_opt_run(cmd: str, **kwargs: object) -> Result:
        opt_cmds.append(cmd)
        return Result(exit_code=0, stdout="C:\\Temp\\u1\n", stderr="", duration=0.01, command=cmd, host="win-opt")

    ssh_opt_conn.run = AsyncMock(side_effect=fake_opt_run)  # type: ignore[method-assign]
    created = await ssh_opt_conn._create_temp_dir(prefix="u_")
    assert created == "C:\\Temp\\u1"
    await ssh_opt_conn._remove_temp_dir(created)
    assert any("$env:TEMP" in c for c in opt_cmds)
    assert any("Remove-Item" in c for c in opt_cmds)


@pytest.mark.asyncio
async def test_host_temp_manager_portable_temp_suffix() -> None:
    """_create_temp_dir на удалённых хостах корректно экранирует суффикс без шаблона XXXXXX."""
    ssh_conn = Connection.from_uri("ssh://ops@host.example")
    ssh_conn._transport._connected = True
    calls: list[Any] = []

    async def fake_run(cmd: Any, **kwargs: Any) -> Result:
        calls.append(cmd)
        return Result(exit_code=0, stdout="/tmp/uniconn_abc.d\n", stderr="", duration=0.01, command=str(cmd))

    ssh_conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
    res_plain = await ssh_conn._create_temp_dir(prefix="u_", suffix="")
    assert res_plain == "/tmp/uniconn_abc.d"
    assert calls[-1] == ["mktemp", "-d", "/tmp/u_XXXXXX"]

    res_suf = await ssh_conn._create_temp_dir(prefix="u_", suffix=".d")
    assert res_suf == "/tmp/uniconn_abc.d"
    assert isinstance(calls[-1], str) and "mktemp -d /tmp/u_XXXXXX" in calls[-1] and 'out="${d}".d' in calls[-1]

    res_spaced = await ssh_conn._create_temp_dir(prefix="u_", suffix=" .tmp")
    assert res_spaced == "/tmp/uniconn_abc.d"
    assert isinstance(calls[-1], str) and "' .tmp'" in calls[-1]


@pytest.mark.asyncio
async def test_concurrent_cd_and_env_contexts_isolated_across_tasks() -> None:
    """Конкурентные asyncio-задачи на одном Connection изолированы и не ломают стек при out-of-order выходе."""
    conn = Connection.from_uri("local://")
    a_entered = asyncio.Event()
    b_entered = asyncio.Event()
    a_exited = asyncio.Event()

    observed: dict[str, object] = {}

    async def task_a() -> None:
        async with conn.cd("/srv/alpha"), conn.env(ROLE="alpha"):
            observed["a_inside_cwd"] = conn.current_cwd
            observed["a_inside_env"] = conn.current_env
            a_entered.set()
            await b_entered.wait()
            observed["a_before_exit_cwd"] = conn.current_cwd
            observed["a_before_exit_env"] = conn.current_env
        observed["a_after_exit_cwd"] = conn.current_cwd
        observed["a_after_exit_env"] = conn.current_env
        a_exited.set()

    async def task_b() -> None:
        await a_entered.wait()
        async with conn.cd("/srv/beta"), conn.env(ROLE="beta"):
            observed["b_inside_cwd"] = conn.current_cwd
            observed["b_inside_env"] = conn.current_env
            b_entered.set()
            await a_exited.wait()
            observed["b_still_inside_cwd"] = conn.current_cwd
            observed["b_still_inside_env"] = conn.current_env
        observed["b_after_exit_cwd"] = conn.current_cwd
        observed["b_after_exit_env"] = conn.current_env

    await asyncio.gather(task_a(), task_b())

    assert observed["a_inside_cwd"] == "/srv/alpha"
    assert observed["a_before_exit_cwd"] == "/srv/alpha"
    assert observed["a_inside_env"] == {"ROLE": "alpha"}
    assert observed["a_before_exit_env"] == {"ROLE": "alpha"}
    assert observed["b_inside_cwd"] == "/srv/beta"
    assert observed["b_still_inside_cwd"] == "/srv/beta"
    assert observed["b_inside_env"] == {"ROLE": "beta"}
    assert observed["b_still_inside_env"] == {"ROLE": "beta"}
    assert observed["a_after_exit_cwd"] is None
    assert observed["b_after_exit_cwd"] is None
    assert observed["a_after_exit_env"] == {}
    assert observed["b_after_exit_env"] == {}
    assert conn.current_cwd is None
    assert conn.current_env == {}
    assert conn._cwd_stack == []
    assert conn._env_stack == []


@pytest.mark.asyncio
async def test_reentrant_shared_context_manager() -> None:
    """Повторный (re-entrant) вход в один и тот же CwdContext/EnvContext корректно восстанавливает стек."""
    conn = Connection.from_uri("local://")
    cwd_ctx = conn.cd("/tmp/reentrant")
    env_ctx = conn.env(SHARED="1")

    async with cwd_ctx, env_ctx:
        assert conn.current_cwd == "/tmp/reentrant"
        assert conn.current_env == {"SHARED": "1"}
        async with cwd_ctx, env_ctx:
            assert conn.current_cwd == "/tmp/reentrant"
            assert conn.current_env == {"SHARED": "1"}
            assert len(conn._cwd_stack) == 2
            assert len(conn._env_stack) == 2
        assert conn.current_cwd == "/tmp/reentrant"
        assert len(conn._cwd_stack) == 1
        assert len(conn._env_stack) == 1

    assert conn.current_cwd is None
    assert conn.current_env == {}
    assert conn._cwd_stack == []
    assert conn._env_stack == []


@pytest.mark.asyncio
async def test_run_bytes_dry_run_executes_pipeline_hooks_and_returns_empty() -> None:
    """run_bytes(..., dry_run=True) проходит через CommandPipeline (before_run/after_run/DryRun)."""
    seen_before: list[str] = []
    seen_after: list[Result] = []
    conn = Connection.from_uri("local://", dry_run=True)
    conn.add_hook("before_run", lambda cmd, _host, _kw: seen_before.append(cmd))
    conn.add_hook("before_run", blocklist_hook(["rm -rf *"]))
    conn.add_hook("after_run", lambda res: seen_after.append(res))

    with pytest.raises(PermissionError):
        await conn.run_bytes("rm -rf /tmp/forbidden")

    out = await conn.run_bytes("echo hello")
    assert out == b""
    assert seen_before == ["rm -rf /tmp/forbidden", "echo hello"]
    assert len(seen_after) == 1
    assert seen_after[0]._dry_run is True


@pytest.mark.asyncio
async def test_run_bytes_executes_before_run_security_hooks() -> None:
    """run_bytes() вызывает before_run хуки безопасности до выполнения."""
    async with Connection.from_uri("local://") as conn:
        conn.add_hook("before_run", blocklist_hook())
        with pytest.raises(PermissionError, match="blocked by pattern"):
            await conn.run_bytes("rm -rf /")

        out = await conn.run_bytes("echo safe", dry_run=True)
        assert out == b""


@pytest.mark.asyncio
async def test_sensitive_redacts_timeout_and_connection_errors_and_stream_sudo_nopasswd() -> None:
    """sensitive=True маскирует TimeoutError/ConnectionError.command; sudo_nopasswd=True в stream пропускает sudo -S."""
    conn = Connection.from_uri("ssh://admin@host.example?sudo_password=stream_secret", retry_attempts=1)
    conn._transport._connected = True
    conn._transport._conn = MagicMock()
    conn._transport.connect = AsyncMock()  # type: ignore[method-assign]
    conn._transport.run = AsyncMock(
        side_effect=UniconnTimeoutError("timed out", command="curl -H 'Bearer secret123'", host="host.example")
    )  # type: ignore[method-assign]

    with pytest.raises(UniconnTimeoutError) as exc_to:
        await conn.run("curl -H 'Bearer secret123'", sensitive=True)
    assert exc_to.value.command == "***REDACTED***"
    assert "secret123" not in str(exc_to.value)

    conn._transport.run = AsyncMock(
        side_effect=UniconnConnectionError("lost", command="echo top_secret_cmd", host="host.example")
    )  # type: ignore[method-assign]
    with pytest.raises(UniconnConnectionError) as exc_conn:
        await conn.run("echo top_secret_cmd", sensitive=True)
    assert exc_conn.value.command == "***REDACTED***"
    assert "top_secret_cmd" not in str(exc_conn.value)

    stream_calls: list[tuple[object, object]] = []

    async def fake_stream(cmd: object, timeout: float | None = None, **kwargs: object):
        stream_calls.append((cmd, kwargs.get("input")))
        yield "ok"

    conn._transport.stream = fake_stream  # type: ignore[method-assign]
    lines = [line async for line in conn.stream("tail -n 1 /var/log/syslog", sudo=True, sudo_nopasswd=True)]
    assert lines == ["ok"]
    assert stream_calls == [("sudo -n -- sh -c 'tail -n 1 /var/log/syslog'", None)]


class TestBuiltinHooks:
    """Тесты готовых пресетов хуков (uniconn.hooks)."""

    @pytest.mark.asyncio
    async def test_audit_log_hook_writes_jsonl_and_masks_sensitive(self, tmp_path: Path):
        """audit_log_hook записывает JSONL и маскирует sensitive=True."""
        audit_file = tmp_path / "logs" / "audit.jsonl"
        async with Connection.from_uri("local://") as conn:
            conn.add_hook(
                "after_run",
                audit_log_hook(audit_file, include_output=True),
            )
            await conn.run("echo public_value")
            await conn.run("echo super_secret_token", sensitive=True)

        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2

        entry1 = json.loads(lines[0])
        assert entry1["command"] == "echo public_value"
        assert entry1["ok"] is True
        assert entry1["sensitive"] is False
        assert entry1["stdout"].strip() == "public_value"

        entry2 = json.loads(lines[1])
        assert entry2["command"] == "***REDACTED***"
        assert entry2["sensitive"] is True
        assert entry2["stdout"] == "***REDACTED***"
        assert entry2["stderr"] == "***REDACTED***"

    @pytest.mark.asyncio
    async def test_audit_log_hook_masks_secrets_when_enabled(self, tmp_path: Path):
        """audit_log_hook маскирует токены и пароли при mask_secrets=True даже если sensitive=False."""
        audit_file = tmp_path / "logs" / "audit_masked.jsonl"
        async with Connection.from_uri("local://") as conn:
            conn.add_hook(
                "after_run",
                audit_log_hook(audit_file, include_output=True, mask_secrets=True),
            )
            await conn.run("echo token=ghp_super_secret_123 password=my_db_pass")

        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["sensitive"] is False
        assert "token=***" in entry["command"]
        assert "password=***" in entry["command"]
        assert "ghp_super_secret_123" not in entry["command"]
        assert "my_db_pass" not in entry["command"]
        assert "token=***" in entry["stdout"]
        assert "password=***" in entry["stdout"]

    @pytest.mark.asyncio
    async def test_audit_log_hook_does_not_mask_secrets_when_disabled(self, tmp_path: Path):
        """audit_log_hook сохраняет токены без изменений при mask_secrets=False (обратная совместимость)."""
        audit_file = tmp_path / "logs" / "audit_unmasked.jsonl"
        async with Connection.from_uri("local://") as conn:
            conn.add_hook(
                "after_run",
                audit_log_hook(audit_file, include_output=True, mask_secrets=False),
            )
            await conn.run("echo token=public_token_sample")

        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["sensitive"] is False
        assert "token=public_token_sample" in entry["command"]
        assert "public_token_sample" in entry["stdout"]

    @pytest.mark.asyncio
    async def test_allowlist_hook_permits_and_blocks(self):
        """allowlist_hook разрешает команды из белого списка и блокирует остальные."""
        async with Connection.from_uri("local://") as conn:
            conn.add_hook("before_run", allowlist_hook(["echo", "uname -s"]))

            res = await conn.run("echo allowed")
            assert res.text == "allowed"

            with pytest.raises(PermissionError, match="not permitted by allowlist"):
                await conn.run("whoami")

    @pytest.mark.asyncio
    async def test_blocklist_hook_blocks_destructive_commands(self):
        """blocklist_hook блокирует опасные команды до обращения к транспорту."""
        async with Connection.from_uri("local://") as conn:
            conn.add_hook("before_run", blocklist_hook())

            res = await conn.run("echo safe")
            assert res.text == "safe"

            with pytest.raises(PermissionError, match="blocked by pattern"):
                await conn.run("rm -rf /")

            with pytest.raises(PermissionError, match="blocked by pattern"):
                await conn.run("mkfs.ext4 /dev/sda1")

    @pytest.mark.asyncio
    async def test_metrics_collector_hook_tracks_runs_and_errors(self):
        """metrics_collector_hook собирает статистику успешных, неуспешных и ошибочных вызовов."""
        metrics = metrics_collector_hook()
        assert isinstance(metrics, MetricsCollector)
        assert metrics.avg_duration == 0.0

        async with Connection.from_uri("local://") as conn:
            metrics.attach(conn)
            await conn.run("echo ok")
            await conn.run("exit 2")
            with pytest.raises(ExecutionError):
                await conn.run("exit 3", raise_on_error=True)

        summary = metrics.to_dict()
        assert summary["total_runs"] == 2
        assert summary["failed_runs"] == 1
        assert summary["errors_count"] == 1
        assert summary["avg_duration"] >= 0.0
        assert "localhost" in summary["by_host"]
        assert summary["by_host"]["localhost"]["runs"] == 2
        assert summary["by_host"]["localhost"]["failed"] == 1
        assert summary["by_host"]["localhost"]["errors"] == 1

        metrics.reset()
        assert metrics.total_runs == 0
        assert metrics.by_host == {}


@pytest.mark.asyncio
async def test_run_bytes_executes_through_command_pipeline_and_cassette(tmp_path: Path) -> None:
    """run_bytes проходит через CommandPipeline (хуки, OTel-трассировка) и записывается в кассету."""
    from uniconn import InMemoryTracer, otel_tracing_hook

    tracer = InMemoryTracer()
    hook = otel_tracing_hook(tracer=tracer)
    before_called: list[str] = []

    conn = Connection.from_uri("local://")
    hook.attach(conn)
    conn.add_hook("before_run", lambda cmd, host, kw: before_called.append(cmd))
    conn.add_hook("before_run", blocklist_hook(["rm -rf *"]))

    with pytest.raises(PermissionError):
        await conn.run_bytes("rm -rf /tmp/forbidden")

    cassette_file = tmp_path / "bytes_cassette.yaml"
    async with conn.use_cassette(cassette_file, mode="all"):
        out = await conn.run_bytes(["python3", "-c", "import sys; sys.stdout.buffer.write(b'\\x00\\xffok')"])
        assert out == b"\x00\xffok"

    assert any("sys.stdout.buffer.write" in c for c in before_called)
    assert any(s.name == "uniconn.run" for s in tracer.spans)

    async with conn.use_cassette(cassette_file, mode="none"):
        replayed = await conn.run_bytes(["python3", "-c", "import sys; sys.stdout.buffer.write(b'\\x00\\xffok')"])
        assert replayed == b"\x00\xffok"

    await conn.close()
