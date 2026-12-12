# tests/unit/test_ssh_transport.py
"""Unit-тесты SSH транспорта с моком asyncssh (без реальных соединений)."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.exceptions import AuthenticationError, ConnectionError
from uniconn.exceptions import TimeoutError as UniconnTimeoutError
from uniconn.transports._ssh import SSHTransport


@pytest.fixture
def asyncssh_mock(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Мок модуля asyncssh с классами исключений (изолирован от ~/.ssh окружения)."""
    empty_home = tmp_path / "home"
    empty_home.mkdir(exist_ok=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: empty_home))
    mock = MagicMock()
    mock.PermissionDenied = type("PermissionDenied", (Exception,), {})
    mock.DisconnectError = type("DisconnectError", (Exception,), {})
    with patch("uniconn.transports._ssh.asyncssh", mock):
        yield mock


@pytest.fixture
def ssh_config():
    """Базовая SSH-конфигурация."""
    return ConnectionConfig(
        transport="ssh",
        host="example.com",
        username="admin",
        password="secret",
        timeout=10.0,
    )


def _make_conn() -> MagicMock:
    """Фейковое SSHClientConnection (close синхронный, wait_closed async)."""
    conn = MagicMock()
    conn.close = MagicMock()
    conn.wait_closed = AsyncMock()
    return conn


def _make_proc(stdout: str = "out", stderr: str = "err", returncode: int = 0):
    """Фейковый процесс для create_process (async context manager)."""
    proc = MagicMock()
    proc.stdout = MagicMock()
    proc.stdout.read = AsyncMock(return_value=stdout)
    proc.stderr = MagicMock()
    proc.stderr.read = AsyncMock(return_value=stderr)
    proc.wait = AsyncMock()
    proc.terminate = MagicMock()
    proc.returncode = returncode

    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=proc)
    cm.__aexit__ = AsyncMock(return_value=None)
    return cm, proc


class TestSSHConnect:
    """Тесты подключения."""

    @pytest.mark.asyncio
    async def test_connect_success(self, asyncssh_mock, ssh_config):
        """Успешное подключение с базовыми параметрами."""
        conn = _make_conn()
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()

        assert transport.is_connected
        asyncssh_mock.connect.assert_awaited_once()
        kwargs = asyncssh_mock.connect.await_args.kwargs
        assert kwargs["host"] == "example.com"
        assert kwargs["port"] == 22
        assert kwargs["username"] == "admin"
        assert kwargs["password"] == "secret"
        assert kwargs["known_hosts"] == ()  # strict режим по умолчанию (без доверенных ключей)

    @pytest.mark.asyncio
    async def test_connect_permission_denied(self, asyncssh_mock, ssh_config):
        """Ошибка аутентификации → AuthenticationError."""
        asyncssh_mock.connect = AsyncMock(
            side_effect=asyncssh_mock.PermissionDenied("denied")
        )

        transport = SSHTransport(ssh_config)
        with pytest.raises(AuthenticationError, match="authentication failed"):
            await transport.connect()
        assert not transport.is_connected

    @pytest.mark.asyncio
    async def test_connect_generic_error(self, asyncssh_mock, ssh_config):
        """Прочая ошибка подключения → ConnectionError."""
        asyncssh_mock.connect = AsyncMock(side_effect=OSError("no route"))

        transport = SSHTransport(ssh_config)
        with pytest.raises(ConnectionError, match="connection error"):
            await transport.connect()
        assert not transport.is_connected


class TestSSHKnownHosts:
    """Тесты режимов known_hosts."""

    def test_known_hosts_strict_default(self, asyncssh_mock, ssh_config):
        """По умолчанию без ~/.ssh/known_hosts включена строгая проверка (пустой tuple)."""
        transport = SSHTransport(ssh_config)
        assert transport._resolve_known_hosts() == ()

    def test_known_hosts_no(self, asyncssh_mock, ssh_config):
        """Режим "no" (insecure opt-out) — проверка отключена."""
        config = ssh_config.model_copy(update={"options": {"known_hosts": "no"}})
        transport = SSHTransport(config)
        assert transport._resolve_known_hosts() is None

    def test_known_hosts_explicit_file(self, asyncssh_mock, ssh_config, tmp_path):
        """Явный путь к существующему файлу."""
        kh_file = tmp_path / "known_hosts"
        kh_file.write_text("example.com ssh-ed25519 AAAA\n")
        config = ssh_config.model_copy(
            update={"options": {"known_hosts": str(kh_file)}}
        )
        transport = SSHTransport(config)
        assert transport._resolve_known_hosts() == str(kh_file)

    def test_known_hosts_missing_file(self, asyncssh_mock, ssh_config, tmp_path):
        """Явный путь к несуществующему файлу → ConnectionError."""
        config = ssh_config.model_copy(
            update={"options": {"known_hosts": str(tmp_path / "absent")}}
        )
        transport = SSHTransport(config)
        with pytest.raises(ConnectionError, match="known_hosts file not found"):
            transport._resolve_known_hosts()


class TestSSHProxy:
    """Тесты proxy/jump hosts (в т.ч. multi-hop)."""

    @pytest.mark.asyncio
    async def test_single_jump(self, asyncssh_mock, ssh_config):
        """Один jump-хост: цель подключается через tunnel=proxy."""
        proxy_conn = _make_conn()
        target_conn = _make_conn()
        asyncssh_mock.connect = AsyncMock(side_effect=[proxy_conn, target_conn])

        config = ssh_config.model_copy(update={"options": {"proxy": "jump@h1"}})
        transport = SSHTransport(config)
        await transport.connect()

        assert asyncssh_mock.connect.await_count == 2
        proxy_kwargs = asyncssh_mock.connect.await_args_list[0].kwargs
        target_kwargs = asyncssh_mock.connect.await_args_list[1].kwargs
        assert proxy_kwargs["host"] == "h1"
        assert proxy_kwargs["username"] == "jump"
        assert "tunnel" not in proxy_kwargs
        assert target_kwargs["host"] == "example.com"
        assert target_kwargs["tunnel"] is proxy_conn

    @pytest.mark.asyncio
    async def test_multi_jump_chain(self, asyncssh_mock, ssh_config):
        """Multi-hop: каждый hop идёт через предыдущий (tunnel=)."""
        hop1, hop2, target_conn = _make_conn(), _make_conn(), _make_conn()
        asyncssh_mock.connect = AsyncMock(side_effect=[hop1, hop2, target_conn])

        config = ssh_config.model_copy(
            update={"options": {"proxy": "u1@h1,u2@h2"}}
        )
        transport = SSHTransport(config)
        await transport.connect()

        calls = asyncssh_mock.connect.await_args_list
        assert calls[0].kwargs["host"] == "h1"
        assert "tunnel" not in calls[0].kwargs
        assert calls[1].kwargs["host"] == "h2"
        assert calls[1].kwargs["tunnel"] is hop1
        assert calls[2].kwargs["host"] == "example.com"
        assert calls[2].kwargs["tunnel"] is hop2

    @pytest.mark.asyncio
    async def test_disconnect_closes_all_hops(self, asyncssh_mock, ssh_config):
        """Disconnect закрывает цель и все промежуточные hop'ы."""
        hop1, hop2, target_conn = _make_conn(), _make_conn(), _make_conn()
        asyncssh_mock.connect = AsyncMock(side_effect=[hop1, hop2, target_conn])

        config = ssh_config.model_copy(
            update={"options": {"proxy": "u1@h1,u2@h2"}}
        )
        transport = SSHTransport(config)
        await transport.connect()
        await transport.disconnect()

        target_conn.close.assert_called_once()
        hop1.close.assert_called_once()
        hop2.close.assert_called_once()
        assert not transport.is_connected

    @pytest.mark.asyncio
    async def test_connect_error_closes_hops(self, asyncssh_mock, ssh_config):
        """Ошибка подключения к цели — промежуточные hop'ы закрываются."""
        hop1 = _make_conn()
        asyncssh_mock.connect = AsyncMock(
            side_effect=[hop1, OSError("target unreachable")]
        )

        config = ssh_config.model_copy(update={"options": {"proxy": "u1@h1"}})
        transport = SSHTransport(config)
        with pytest.raises(ConnectionError):
            await transport.connect()

        hop1.close.assert_called_once()


class TestSSHRunStream:
    """Тесты run()/stream()."""

    @pytest.mark.asyncio
    async def test_run_not_connected(self, asyncssh_mock, ssh_config):
        """run() без connect() → ConnectionError, а не AttributeError."""
        transport = SSHTransport(ssh_config)
        with pytest.raises(ConnectionError, match="not connected"):
            await transport.run("uptime")

    @pytest.mark.asyncio
    async def test_stream_not_connected(self, asyncssh_mock, ssh_config):
        """stream() без connect() → ConnectionError, а не AttributeError."""
        transport = SSHTransport(ssh_config)
        with pytest.raises(ConnectionError, match="not connected"):
            async for _ in transport.stream("uptime"):
                pass

    @pytest.mark.asyncio
    async def test_run_success(self, asyncssh_mock, ssh_config):
        """Успешное выполнение команды."""
        conn = _make_conn()
        cm, _proc = _make_proc(stdout="hello", stderr="", returncode=0)
        conn.create_process = MagicMock(return_value=cm)
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()
        result = await transport.run("echo hello", timeout=5.0)

        assert result.exit_code == 0
        assert result.stdout == "hello"
        assert result.stderr == ""
        assert result.command == "echo hello"

    @pytest.mark.asyncio
    async def test_run_timeout_terminates(self, asyncssh_mock, ssh_config):
        """Таймаут чтения — процесс терминируется, TimeoutError пробрасывается."""
        conn = _make_conn()
        cm, proc = _make_proc()
        proc.stdout.read = AsyncMock(side_effect=TimeoutError("slow"))
        conn.create_process = MagicMock(return_value=cm)
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()
        with pytest.raises(TimeoutError):
            await transport.run("sleep 100", timeout=5.0)
        proc.terminate.assert_called_once()

    @pytest.mark.asyncio
    async def test_stream_lines(self, asyncssh_mock, ssh_config):
        """Стриминг отдаёт строки инкрементально."""

        class _AsyncLines:
            def __init__(self, lines):
                self._lines = lines

            def __aiter__(self):
                async def _gen():
                    for line in self._lines:
                        yield line

                return _gen()

        conn = _make_conn()
        cm, proc = _make_proc()
        proc.stdout = _AsyncLines(["line1\n", "line2\n"])
        conn.create_process = MagicMock(return_value=cm)
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()

        lines = [line async for line in transport.stream("cat file")]
        assert lines == ["line1", "line2"]

    @pytest.mark.asyncio
    async def test_stream_timeout_terminates(self, asyncssh_mock, ssh_config):
        """Таймаут чтения stream() — процесс терминируется, пробрасывается TimeoutError."""

        class _SlowAsyncLines:
            def __aiter__(self):
                async def _gen():
                    await asyncio.sleep(1.0)
                    yield "never\n"

                return _gen()

        conn = _make_conn()
        cm, proc = _make_proc()
        proc.stdout = _SlowAsyncLines()
        conn.create_process = MagicMock(return_value=cm)
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()
        with pytest.raises(UniconnTimeoutError, match="timed out"):
            async for _ in transport.stream("tail -f app.log", timeout=0.05):
                pass
        proc.terminate.assert_called_once()



class TestSSHPing:
    """Тесты ping()."""

    @pytest.mark.asyncio
    async def test_ping_not_connected(self, asyncssh_mock, ssh_config):
        """Без подключения ping → False."""
        transport = SSHTransport(ssh_config)
        assert await transport.ping() is False

    @pytest.mark.asyncio
    async def test_ping_success(self, asyncssh_mock, ssh_config):
        """Живое подключение: `true` с exit_status=0 → True."""
        conn = _make_conn()
        conn.run = AsyncMock(return_value=MagicMock(exit_status=0))
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()
        assert await transport.ping() is True
        conn.run.assert_awaited_once_with("true")

    @pytest.mark.asyncio
    async def test_ping_error_returns_false(self, asyncssh_mock, ssh_config):
        """Ошибка выполнения `true` → False (исключение не пробрасывается)."""
        conn = _make_conn()
        conn.run = AsyncMock(side_effect=OSError("broken pipe"))
        asyncssh_mock.connect = AsyncMock(return_value=conn)

        transport = SSHTransport(ssh_config)
        await transport.connect()
        assert await transport.ping() is False


@pytest.mark.asyncio
async def test_aud08_ssh_connect_cancellation_and_disconnect_partial_failure() -> None:
    """AUD-08: Отмена SSHTransport.connect закрывает туннели, а disconnect дозакрывает ресурсы при сбое SFTP."""
    import asyncio
    from unittest.mock import AsyncMock, MagicMock, patch

    from uniconn.config.models import ConnectionConfig
    from uniconn.transports._ssh import SSHTransport

    # 1. Отмена SSHTransport.connect закрывает уже открытые tunnel_conns
    cfg = ConnectionConfig(transport="ssh", host="10.0.0.10", username="ops", port=22)
    transport = SSHTransport(cfg)
    tunnel_conn = MagicMock()
    tunnel_conn.close = MagicMock()
    tunnel_conn.wait_closed = AsyncMock()
    transport._tunnel_conns.append(tunnel_conn)

    connect_started = asyncio.Event()

    async def _blocking_connect(**_kwargs: object) -> object:
        connect_started.set()
        await asyncio.sleep(5.0)
        return MagicMock()

    with patch("asyncssh.connect", AsyncMock(side_effect=_blocking_connect)):
        task = asyncio.create_task(transport.connect())
        await connect_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert transport.is_connected is False
    tunnel_conn.close.assert_called_once()
    assert transport._tunnel_conns == []

    # 2. Частичный сбой при закрытии SFTP в disconnect() не мешает закрыть conn, shell и туннели
    t2 = SSHTransport(cfg)
    t2._connected = True
    conn_mock = MagicMock()
    conn_mock.close = MagicMock()
    conn_mock.wait_closed = AsyncMock()
    shell_mock = MagicMock()
    shell_mock.close = MagicMock()
    tunnel_mock = MagicMock()
    tunnel_mock.close = MagicMock()
    tunnel_mock.wait_closed = AsyncMock()

    t2._sftp.close = AsyncMock(side_effect=RuntimeError("sftp close error"))  # type: ignore[method-assign]
    t2._conn = conn_mock
    t2._shell_procs.append(shell_mock)
    t2._tunnel_conns.append(tunnel_mock)

    await t2.disconnect()

    assert t2.is_connected is False
    assert t2._conn is None
    assert len(t2._shell_procs) == 0
    assert t2._tunnel_conns == []
    t2._sftp.close.assert_awaited_once()
    shell_mock.close.assert_called_once()
    conn_mock.close.assert_called_once()
    tunnel_mock.close.assert_called_once()


@pytest.mark.asyncio
async def test_stage5_ssh_utf8_replace_multi_cfg_priority_and_proxy_options(
    tmp_path: Path, asyncssh_mock: object
) -> None:
    """Stage 5: encoding/errors='replace' в connect/run/stream, first-match в ssh_config и proxy options."""
    from unittest.mock import AsyncMock, MagicMock

    cfg1 = tmp_path / "cfg1"
    cfg2 = tmp_path / "cfg2"
    cfg1.write_text("Host alias1\n  HostName first.internal\n  User firstuser\n  Port 2201\n", encoding="utf-8")
    cfg2.write_text("Host alias1\n  HostName second.internal\n  User seconduser\n  Port 2202\n", encoding="utf-8")

    hop_conn = _make_conn()
    target_conn = _make_conn()
    cm, _proc = _make_proc(stdout=b"bad-\xff-utf8\n", stderr=b"err-\xfe\n")
    target_conn.create_process = MagicMock(return_value=cm)
    asyncssh_mock.connect = AsyncMock(side_effect=[hop_conn, target_conn])

    cfg = ConnectionConfig(
        transport="ssh",
        host="alias1",
        options={
            "known_hosts": "no",
            "ssh_config": [str(cfg1), str(cfg2)],
            "proxy": "jumpuser@bastion",
            "proxy_password": "jump_only_secret",
            "use_agent": False,
        },
    )
    transport = SSHTransport(cfg)
    await transport.connect()

    proxy_kw = asyncssh_mock.connect.await_args_list[0].kwargs
    target_kw = asyncssh_mock.connect.await_args_list[1].kwargs
    assert proxy_kw["password"] == "jump_only_secret"
    assert proxy_kw["agent_path"] is None
    assert proxy_kw["encoding"] == "utf-8"
    assert proxy_kw["errors"] == "replace"
    assert target_kw["host"] == "first.internal"
    assert target_kw["username"] == "firstuser"
    assert target_kw["port"] == 2201
    assert target_kw["encoding"] == "utf-8"
    assert target_kw["errors"] == "replace"

    res = await transport.run("echo test")
    assert "\ufffd" in res.stdout
    assert "\ufffd" in res.stderr

    # stream() decodes bytes input safely without TypeError
    cm2, proc2 = _make_proc()
    written_inputs: list[object] = []
    proc2.stdin.write = MagicMock(side_effect=lambda d: written_inputs.append(d))

    class _Lines:
        def __aiter__(self):
            async def _g():
                yield "ok\n"

            return _g()

    proc2.stdout = _Lines()
    target_conn.create_process = MagicMock(return_value=cm2)
    out_lines = [line async for line in transport.stream("cat", input=b"raw-bytes")]
    assert out_lines == ["ok"]
    assert written_inputs == ["raw-bytes"]


