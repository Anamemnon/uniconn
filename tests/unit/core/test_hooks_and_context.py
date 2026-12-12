# tests/unit/test_v040_features.py
"""Unit-тесты для функциональности этапа v0.4.0.

Охватывают:
- Безопасное повышение привилегий: sudo=True, sudo_user, sudo_password (через stdin)
- Поддержку passphrase (SecretStr) для зашифрованных SSH-ключей и маскировку в логах
- Режим sensitive=True (маскировка вывода в repr(Result), ExecutionError и логах)
- Контекстные менеджеры conn.cd() и conn.env() (включая вложенные вызовы и sync-обёртку)
- Lifecycle-хуки (before_run, after_run, on_error) и режим dry_run=True
- Файловые операции в памяти (read_file, write_file) и байтовый вывод run_bytes()
"""

from __future__ import annotations

import logging
import stat
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import SecretStr

from uniconn import Connection, ConnectionConfig, Result, SecretMaskingFilter
from uniconn.exceptions import ExecutionError
from uniconn.hooks import blocklist_hook
from uniconn.transports._ssh import SSHTransport

# ─── 1. Безопасность: sudo, passphrase, sensitive ───────────────────────


@pytest.mark.asyncio
async def test_sudo_with_password_via_stdin():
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

    # Повторный вызов использует кэш nopasswd=False и не тратит лишний запрос на пробу
    res2 = await conn.run("id", sudo=True)
    assert res2.ok
    assert len(mock_run.call_args_list) == 3
    assert mock_run.call_args_list[2].args[0] == "sudo -S -k -p '' -- sh -c id"


@pytest.mark.asyncio
async def test_sudo_with_custom_user_and_combined_stdin():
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
async def test_sudo_nopasswd_never_leaks_password_to_stdin():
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
async def test_sudo_passwordless_when_no_password():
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
async def test_ssh_passphrase_in_config_uri_and_connect():
    """Поле passphrase (SecretStr) парсится из URI, копируется в copy() и передаётся в asyncssh."""
    conn = Connection.from_uri(
        "ssh://admin@example.com?key_file=/tmp/id_ed25519&passphrase=key_secret&known_hosts=no"
    )
    assert conn.config.key_file == "/tmp/id_ed25519"
    assert conn.config.passphrase is not None
    assert conn.config.passphrase.get_secret_value() == "key_secret"
    assert "key_secret" not in repr(conn.config.passphrase)

    cloned = conn.copy(passphrase="new_key_secret")
    assert cloned.config.passphrase is not None
    assert cloned.config.passphrase.get_secret_value() == "new_key_secret"

    transport = SSHTransport(conn.config)
    with patch("uniconn.transports._ssh.asyncssh.connect", new_callable=AsyncMock) as mock_connect:
        await transport.connect()
        kwargs = mock_connect.call_args.kwargs
        assert kwargs["client_keys"] == ["/tmp/id_ed25519"]
        assert kwargs["passphrase"] == "key_secret"


def test_secret_masking_filter_masks_passphrase_and_sudo_password():
    """SecretMaskingFilter маскирует passphrase=... и sudo_password=... в логах."""
    flt = SecretMaskingFilter()
    record = logging.LogRecord(
        name="uniconn",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Auth with passphrase=my_key_pass and sudo_password:root_pass",
        args=(),
        exc_info=None,
    )
    flt.filter(record)
    assert "my_key_pass" not in record.msg
    assert "root_pass" not in record.msg
    assert "passphrase=***" in record.msg
    assert "sudo_password=***" in record.msg


@pytest.mark.asyncio
async def test_sensitive_mode_redacts_repr_and_exception():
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


# ─── 2. Контекстные менеджеры conn.cd() и conn.env() ────────────────────


@pytest.mark.asyncio
async def test_cd_and_env_context_managers_nested(tmp_path: Path):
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


def test_sync_connection_cd_and_env(tmp_path: Path):
    """SyncConnection поддерживает with conn.cd(...) и with conn.env(...)."""
    with (
        Connection.from_uri("local://").to_sync() as conn,
        conn.cd(tmp_path),
        conn.env(SYNC_KEY="sync_val"),
    ):
        res = conn.run(
            ["python3", "-c", "import os; print(os.getcwd(), os.environ['SYNC_KEY'])"]
        )
        cwd_out, val_out = res.stdout.strip().split()
        assert Path(cwd_out).resolve() == tmp_path.resolve()
        assert val_out == "sync_val"


# ─── 3. Lifecycle Hooks и режим dry_run ────────────────────────────────


@pytest.mark.asyncio
async def test_lifecycle_hooks_before_after_and_on_error():
    """Хуки before_run, after_run и on_error вызываются в правильном порядке (sync и async)."""
    events: list[str] = []

    def on_before(command: str, host: str | None, kwargs: dict) -> None:
        events.append(f"before:{command}:{host}")

    async def on_after(result) -> None:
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
async def test_dry_run_mode_skips_execution_and_triggers_hooks(tmp_path: Path):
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


# ─── 4. Файловые операции в памяти (read_file, write_file) и run_bytes ──


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_local_read_write_file_and_run_bytes(tmp_path: Path):
    """read_file, write_file (с mode и conn.cd) и run_bytes корректно работают на LocalTransport."""
    async with Connection.from_uri("local://") as conn, conn.cd(tmp_path):
        await conn.files.write_file("config.yaml", "key: value\n", mode=0o600)
        target = tmp_path / "config.yaml"
        assert target.exists()
        if sys.platform != "win32":
            assert stat.S_IMODE(target.stat().st_mode) == 0o600

        text = await conn.files.read_file("config.yaml")
        assert text == "key: value\n"

        raw_bytes = await conn.files.read_file("config.yaml", encoding=None)
        assert raw_bytes == b"key: value\n"

        # Проверка бинарного вывода, не являющегося валидным UTF-8
        out_bytes = await conn.run_bytes(
            ["python3", "-c", "import sys; sys.stdout.buffer.write(b'\\x80\\xfe\\xff\\x00')"]
        )
        assert out_bytes == b"\x80\xfe\xff\x00"


@pytest.mark.asyncio
async def test_ssh_transport_read_write_file_and_run_bytes():
    """SSHTransport реализует read_file, write_file через SFTP и run_bytes без потери байтов."""
    config = ConnectionConfig(transport="ssh", host="example.com", username="root")
    transport = SSHTransport(config)
    transport._connected = True

    mock_file = MagicMock()
    mock_file.read = AsyncMock(return_value=b"remote-binary-content")
    mock_file.write = AsyncMock()

    mock_file_cm = MagicMock()
    mock_file_cm.__aenter__ = AsyncMock(return_value=mock_file)
    mock_file_cm.__aexit__ = AsyncMock(return_value=None)

    mock_sftp = MagicMock()
    mock_sftp.open = MagicMock(return_value=mock_file_cm)
    mock_sftp.chmod = AsyncMock()

    mock_sftp_cm = MagicMock()
    mock_sftp_cm.__aenter__ = AsyncMock(return_value=mock_sftp)
    mock_sftp_cm.__aexit__ = AsyncMock(return_value=None)

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.stdout.read = AsyncMock(return_value=b"\x89PNG\r\n\x1a\n")
    mock_proc.stderr.read = AsyncMock(return_value=b"")
    mock_proc.wait = AsyncMock()

    mock_proc_cm = MagicMock()
    mock_proc_cm.__aenter__ = AsyncMock(return_value=mock_proc)
    mock_proc_cm.__aexit__ = AsyncMock(return_value=None)

    mock_conn = MagicMock()
    mock_conn.start_sftp_client = MagicMock(return_value=mock_sftp_cm)
    mock_conn.create_process = MagicMock(return_value=mock_proc_cm)
    transport._conn = mock_conn

    await transport.write_file("/etc/app.conf", b"secret=1\n", mode=0o600)
    mock_file.write.assert_awaited_once_with(b"secret=1\n")
    mock_sftp.chmod.assert_awaited_once_with("/etc/app.conf", 0o600)

    data = await transport.read_file("/etc/app.conf")
    assert data == b"remote-binary-content"

    png_bytes = await transport.run_bytes("cat /tmp/image.png")
    assert png_bytes == b"\x89PNG\r\n\x1a\n"


def test_sync_connection_read_write_and_run_bytes(tmp_path: Path):
    """SyncConnection поддерживает files.write_file, files.read_file и run_bytes."""
    target = tmp_path / "sync.txt"
    with Connection.from_uri("local://").to_sync() as conn:
        conn.files.write_file(str(target), "sync content")
        assert conn.files.read_file(str(target)) == "sync content"
        raw = conn.run_bytes(["python3", "-c", "import sys; sys.stdout.buffer.write(b'raw_ok')"])
        assert raw == b"raw_ok"


def test_allowlist_hook_blocks_shell_operators_by_default():
    """allowlist_hook по умолчанию блокирует шелл-операторы (;, |, &&, $(), `), кроме точного совпадения."""
    from uniconn.hooks import allowlist_hook

    hook = allowlist_hook(["ls", "df -h", "cat /etc/os-release | head -n 1"])
    hook("ls -la /tmp", "localhost", {})
    hook("df -h", "localhost", {})
    # Точное совпадение с разрешённой строкой пропускается даже с пайпом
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

    # С флагом allow_shell_operators=True разрешается префиксное совпадение с пайпами
    permissive_hook = allowlist_hook(["ls"], allow_shell_operators=True)
    permissive_hook("ls | wc -l", "localhost", {})


def test_blocklist_hook_normalizes_whitespace_against_bypass():
    """blocklist_hook нормализует множественные пробелы и табуляции для защиты от обхода."""
    from uniconn.hooks import blocklist_hook

    hook = blocklist_hook(["rm -rf /", "shutdown"])
    with pytest.raises(PermissionError, match="blocked by pattern"):
        hook("rm   -rf\t  /", "localhost", {})
    with pytest.raises(PermissionError, match="blocked by pattern"):
        hook("sudo   rm   -rf   /var", "localhost", {})


@pytest.mark.asyncio
async def test_stream_executes_through_command_pipeline_hooks_dry_run_and_sensitive():
    """conn.stream() проходит через CommandPipeline (before_run, blocklist, dry_run, sensitive)."""
    import functools

    from uniconn.hooks import blocklist_hook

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

        # Проверка замыканий и functools.partial в conn.run_python()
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


def test_uri_parser_round_trip_preserves_key_file_and_ssh_config():
    """URIParser.build и URIParser.from_config сохраняют key_file и ssh_config."""
    from uniconn.config.uri import URIParser

    parsed = URIParser.parse(
        "ssh://deploy@10.0.0.5:2222?key_file=/home/deploy/.ssh/id_ed25519&ssh_config=true"
    )
    assert parsed.key_file == "/home/deploy/.ssh/id_ed25519"
    assert parsed.ssh_config is True

    rebuilt = URIParser.from_config(parsed)
    reparsed = URIParser.parse(rebuilt)
    assert reparsed.host == "10.0.0.5"
    assert reparsed.port == 2222
    assert reparsed.username == "deploy"
    assert reparsed.key_file == "/home/deploy/.ssh/id_ed25519"
    assert reparsed.ssh_config is True


@pytest.mark.asyncio
async def test_stream_circuit_breaker_on_error_early_break_and_env():
    """conn.stream(): корректный CircuitBreaker, on_error, ранний break и сохранение PATH в env."""
    import sys

    from uniconn.core.resilience import CircuitBreaker, CircuitState
    from uniconn.exceptions import CircuitOpenError
    from uniconn.exceptions import ConnectionError as UniconnConnectionError

    errors: list[tuple[str, str]] = []

    # 1. Ошибка во время стриминга записывается как failure (не success!) и вызывает on_error
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0)
    conn = Connection.from_uri("local://", circuit_breaker=cb)
    conn._transport._connected = True
    conn.add_hook("on_error", lambda exc, cmd, host: errors.append((type(exc).__name__, cmd)))

    async def failing_stream(*_args, **_kwargs):
        yield "partial"
        raise UniconnConnectionError("stream dropped")

    conn._transport.stream = failing_stream  # type: ignore[method-assign]

    with pytest.raises(UniconnConnectionError, match="stream dropped"):
        async for _ in conn.stream("tail -f /var/log/syslog"):
            pass
    assert cb.failure_count == 1
    assert cb.state == CircuitState.CLOSED
    assert errors == [("ConnectionError", "tail -f /var/log/syslog")]

    # Второй сбой открывает цепь
    with pytest.raises(UniconnConnectionError, match="stream dropped"):
        async for _ in conn.stream("tail -f /var/log/syslog"):
            pass
    assert cb.state == CircuitState.OPEN

    with pytest.raises(CircuitOpenError):
        async for _ in conn.stream("echo blocked"):
            pass

    # 2. Ранний break не вызывает on_error и не портит счётчик сбоев, а conn.env сохраняет PATH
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
    from uniconn.result import Result
    from uniconn.services.facts_models import HostFacts

    # 1. SSH connection with cached Windows HostFacts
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

    # 2. SSH connection configured with ?os_family=windows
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
async def test_sudo_pipeline_order_places_sudo_after_observability_and_diagnostics() -> None:
    """SudoMiddleware находится после Hook/DryRun/Observability/AutoDiagnostic и до CircuitBreaker/Retry."""
    from uniconn.core._middlewares import (
        AutoDiagnosticMiddleware,
        CircuitBreakerMiddleware,
        DryRunMiddleware,
        HookMiddleware,
        ObservabilityMiddleware,
        RateLimitMiddleware,
        RetryMiddleware,
        SudoMiddleware,
    )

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
    from uniconn import InMemoryTracer, otel_tracing_hook
    from uniconn.result import Result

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

    # Сбрасываем кэш и проверяем реальный сбой финального sudo -S при raise_on_error=True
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
    from uniconn.result import Result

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

    # 1. Первый вызов sudo=True с фоллбэком: диагностика не должна запускаться на sudo -n
    res = await conn.run("whoami", sudo=True)
    assert res.ok
    assert res.diagnostic is None
    assert len(executed) == 2
    assert executed[0][0].startswith("sudo -n ")
    assert executed[1][0].startswith("sudo -S ")

    # 2. Реальный сбой sudo -S при raise_on_error=True заполняет ExecutionError.diagnostic
    executed.clear()
    with pytest.raises(ExecutionError) as exc_info:
        await conn.run("systemctl restart broken", sudo=True, raise_on_error=True, diagnose=True)
    assert exc_info.value.exit_code == 5
    assert exc_info.value.diagnostic is not None
    assert any(cmd.startswith("sudo -S ") for cmd, _ in executed[1:])

    # 3. На хосте с NOPASSWD диагностические зонды не передают пароль в stdin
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
    """stream() и run_bytes(..., sudo=True, raise_on_error=True/False) корректно работают с новым порядком."""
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

    # Проверяем run_bytes с первым зондом sudo -n -> ExecutionError -> фоллбэк на sudo -S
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

    # Не-sudo ошибка в run_bytes при raise_on_error=False не выбрасывает ExecutionError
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
    from uniconn.config.models import ConnectionConfig
    from uniconn.core.pipeline import CommandRequest
    from uniconn.result import Result
    from uniconn.transports.base import BaseTransport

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

    # 1. BaseTransport.run_bytes должен корректно откатиться с sudo -n на sudo -S (а не кэшировать True)
    data = await conn.run_bytes("cat /etc/shadow", sudo=True, raise_on_error=False)
    assert data == b"ok_bytes"
    assert getattr(conn, "_sudo_nopasswd_cache", {}).get(None) is False

    # 2. run_bytes с sensitive=True и raise_on_error=True должен маскировать ExecutionError
    with pytest.raises(ExecutionError) as exc_info:
        await conn.run_bytes("secret_fail", sudo=True, sensitive=True, raise_on_error=True)
    assert exc_info.value.command == "***REDACTED***"
    assert exc_info.value.stdout == "***REDACTED***"
    assert exc_info.value.stderr == "***REDACTED***"

    # 3. При sudo=False SudoMiddleware сохраняет кастомный exec_command и переносит input_data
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

    # 4. При sudo=True + user input, before_run видит user input, но НЕ sudo_password
    hook_inputs: list[object] = []
    conn.add_hook("before_run", lambda _cmd, _host, kw: hook_inputs.append(kw.get("input")))
    conn._sudo_nopasswd_cache.clear()  # type: ignore[attr-defined]
    await conn.run("cat", sudo=True, input="user_stdin")
    assert hook_inputs == ["user_stdin"]


@pytest.mark.asyncio
async def test_aud09_concurrent_cd_and_env_contexts_isolated_across_tasks() -> None:
    """AUD-09: Конкурентные asyncio-задачи на одном Connection изолированы и не ломают стек при out-of-order выходе."""
    import asyncio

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
async def test_aud09_reentrant_shared_context_manager() -> None:
    """AUD-09: Повторный (re-entrant) вход в один и тот же CwdContext/EnvContext корректно восстанавливает стек."""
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
async def test_sensitive_redacts_timeout_and_connection_errors_and_stream_sudo_nopasswd() -> None:
    """sensitive=True маскирует TimeoutError/ConnectionError.command; sudo_nopasswd=True в stream пропускает sudo -S."""
    from uniconn.exceptions import ConnectionError as UniconnConnectionError
    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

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


