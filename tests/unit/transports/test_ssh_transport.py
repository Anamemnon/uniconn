# tests/unit/transports/test_ssh_transport.py
"""Unit-тесты SSH транспорта с моком asyncssh (без реальных соединений)."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn import Connection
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
async def test_ssh_connect_cancellation_and_disconnect_partial_failure() -> None:
    """Отмена SSHTransport.connect закрывает туннели, а disconnect дозакрывает ресурсы при сбое SFTP."""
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
async def test_ssh_utf8_replace_multi_cfg_priority_and_proxy_options(
    tmp_path: Path, asyncssh_mock: object
) -> None:
    """encoding/errors='replace' в connect/run/stream, first-match в ssh_config и proxy options."""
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


@pytest.mark.asyncio
async def test_openssh_config_parsing_and_connect(tmp_path: Path):
    """SSHTransport парсит директивы User, Port, IdentityFile из файла OpenSSH config."""
    key_path = tmp_path / "id_ed25519"
    key_path.write_text("DUMMY KEY", encoding="utf-8")

    ssh_cfg = tmp_path / "ssh_config"
    ssh_cfg.write_text(
        f"""
        # Комментарий
        Host prod-* !prod-legacy
            User deploy
            Port 2222
            IdentityFile {key_path}

        Host *
            User fallback_user
            Port 2200
        """,
        encoding="utf-8",
    )

    parsed = SSHTransport.parse_openssh_config(ssh_cfg, "prod-db")
    assert parsed["user"] == "deploy"
    assert parsed["port"] == 2222
    assert parsed["identityfile"] == str(key_path)

    # Проверяем правило исключения !prod-legacy (должен сработать только блок Host *)
    parsed_legacy = SSHTransport.parse_openssh_config(ssh_cfg, "prod-legacy")
    assert parsed_legacy["user"] == "fallback_user"
    assert parsed_legacy["port"] == 2200

    # Проверяем применение в SSHTransport.connect()
    conn = Connection.from_uri(f"ssh://prod-db?ssh_config={ssh_cfg}")
    assert conn.config.ssh_config == str(ssh_cfg)

    with patch("uniconn.transports._ssh.asyncssh.connect", new_callable=AsyncMock) as mock_connect:
        await conn._transport.connect()
        kwargs = mock_connect.call_args.kwargs
        assert kwargs["config"] == [str(ssh_cfg)]
        assert kwargs["username"] == "deploy"
        assert kwargs["port"] == 2222
        assert kwargs["client_keys"] == [str(key_path)]


@pytest.mark.asyncio
async def test_ssh_transport_run_with_cwd() -> None:
    """SSHTransport.run() оборачивает команду в cd <quoted_cwd> && <cmd> при передаче cwd."""
    config = ConnectionConfig(transport="ssh", host="example.com", username="root")
    transport = SSHTransport(config)
    transport._connected = True

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.stdout.read = AsyncMock(return_value="/var/log/my app\n")
    mock_proc.stderr.read = AsyncMock(return_value="")
    mock_proc.wait = AsyncMock()

    mock_proc_cm = MagicMock()
    mock_proc_cm.__aenter__ = AsyncMock(return_value=mock_proc)
    mock_proc_cm.__aexit__ = AsyncMock(return_value=None)

    mock_conn = MagicMock()
    mock_conn.create_process = MagicMock(return_value=mock_proc_cm)
    transport._conn = mock_conn

    res = await transport.run("pwd", cwd="/var/log/my app")
    assert res.ok
    assert res.stdout == "/var/log/my app\n"
    mock_conn.create_process.assert_called_once_with(
        "cd '/var/log/my app' && pwd",
        env=None,
    )


@pytest.mark.asyncio
async def test_ssh_transport_stream_with_cwd() -> None:
    """SSHTransport.stream() оборачивает команду в cd <quoted_cwd> && <cmd> при передаче cwd."""
    config = ConnectionConfig(transport="ssh", host="example.com", username="root")
    transport = SSHTransport(config)
    transport._connected = True

    class FakeStdout:
        def __init__(self) -> None:
            self._lines = ["line1\n", "line2\n"]

        def __aiter__(self):
            return self

        async def __anext__(self) -> str:
            if not self._lines:
                raise StopAsyncIteration
            return self._lines.pop(0)

    mock_process = MagicMock()
    mock_process.stdout = FakeStdout()

    mock_process_cm = MagicMock()
    mock_process_cm.__aenter__ = AsyncMock(return_value=mock_process)
    mock_process_cm.__aexit__ = AsyncMock(return_value=None)

    mock_conn = MagicMock()
    mock_conn.create_process = MagicMock(return_value=mock_process_cm)
    transport._conn = mock_conn

    collected = []
    async for line in transport.stream("tail -n 2 app.log", cwd="/srv/app dir"):
        collected.append(line.strip())

    assert collected == ["line1", "line2"]
    mock_conn.create_process.assert_called_once_with(
        "cd '/srv/app dir' && tail -n 2 app.log",
        env=None,
    )


@pytest.mark.asyncio
async def test_ssh_transport_run_with_input() -> None:
    """SSHTransport.run() передаёт input (str и bytes) в stdin процесса asyncssh."""
    config = ConnectionConfig(transport="ssh", host="example.com", username="root")
    transport = SSHTransport(config)
    transport._connected = True

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.stdin = MagicMock()
    mock_proc.stdout.read = AsyncMock(return_value="received\n")
    mock_proc.stderr.read = AsyncMock(return_value="")
    mock_proc.wait = AsyncMock()

    mock_proc_cm = MagicMock()
    mock_proc_cm.__aenter__ = AsyncMock(return_value=mock_proc)
    mock_proc_cm.__aexit__ = AsyncMock(return_value=None)

    mock_conn = MagicMock()
    mock_conn.create_process = MagicMock(return_value=mock_proc_cm)
    transport._conn = mock_conn

    res = await transport.run("cat > /tmp/out", input=b"payload bytes")
    assert res.ok
    mock_proc.stdin.write.assert_called_once_with("payload bytes")
    mock_proc.stdin.write_eof.assert_called_once_with()


@pytest.mark.asyncio
async def test_ssh_transport_keepalive_options() -> None:
    """Опции keepalive / keepalive_interval и keepalive_count_max передаются в asyncssh."""
    config = ConnectionConfig(
        transport="ssh",
        host="example.com",
        username="admin",
        options={
            "known_hosts": "no",
            "keepalive": 25,
            "keepalive_count_max": 4,
        },
    )
    transport = SSHTransport(config)

    with patch("uniconn.transports._ssh.asyncssh.connect", new_callable=AsyncMock) as mock_connect:
        await transport.connect()
        call_kwargs = mock_connect.call_args.kwargs
        assert call_kwargs["keepalive_interval"] == 25.0
        assert call_kwargs["keepalive_count_max"] == 4


@pytest.mark.asyncio
async def test_ssh_transport_ssh_config_custom_file(tmp_path: Path) -> None:
    """Опция ssh_config принимает путь к существующему файлу конфигурации OpenSSH."""
    ssh_cfg = tmp_path / "custom_ssh_config"
    ssh_cfg.write_text("Host example.com\n  Port 2222\n", encoding="utf-8")

    config = ConnectionConfig(
        transport="ssh",
        host="example.com",
        options={
            "known_hosts": "no",
            "ssh_config": str(ssh_cfg),
        },
    )
    transport = SSHTransport(config)

    with patch("uniconn.transports._ssh.asyncssh.connect", new_callable=AsyncMock) as mock_connect:
        await transport.connect()
        call_kwargs = mock_connect.call_args.kwargs
        assert call_kwargs["config"] == [str(ssh_cfg)]


@pytest.mark.asyncio
async def test_ssh_transport_ssh_config_missing_file_raises() -> None:
    """Если указанный в ssh_config файл не существует, выбрасывается ConnectionError."""
    config = ConnectionConfig(
        transport="ssh",
        host="example.com",
        options={
            "known_hosts": "no",
            "ssh_config": "/nonexistent/path/ssh_config",
        },
    )
    transport = SSHTransport(config)

    with pytest.raises(ConnectionError, match="ssh_config file not found"):
        await transport.connect()


@pytest.mark.asyncio
async def test_ssh_transport_agent_and_client_cert_options(tmp_path: Path) -> None:
    """Опции use_agent=False, agent_path и client_cert корректно настраивают asyncssh."""
    cert_file = tmp_path / "id_ed25519-cert.pub"
    cert_file.write_text("ssh-ed25519-cert-v01@openssh.com AAAA...", encoding="utf-8")

    config = ConnectionConfig(
        transport="ssh",
        host="example.com",
        options={
            "known_hosts": "no",
            "use_agent": False,
            "client_cert": str(cert_file),
        },
    )
    transport = SSHTransport(config)

    with patch("uniconn.transports._ssh.asyncssh.connect", new_callable=AsyncMock) as mock_connect:
        await transport.connect()
        call_kwargs = mock_connect.call_args.kwargs
        assert call_kwargs["agent_path"] is None
        assert call_kwargs["client_certs"] == [str(cert_file)]


@pytest.mark.asyncio
async def test_ssh_transport_missing_client_cert_raises() -> None:
    """Если указанный client_cert не существует, выбрасывается ConnectionError."""
    config = ConnectionConfig(
        transport="ssh",
        host="example.com",
        options={
            "known_hosts": "no",
            "client_cert": "/nonexistent/id_rsa-cert.pub",
        },
    )
    transport = SSHTransport(config)

    with pytest.raises(ConnectionError, match="client_cert file not found"):
        await transport.connect()


@pytest.mark.asyncio
async def test_ssh_passphrase_in_config_uri_and_connect() -> None:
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


@pytest.mark.asyncio
async def test_ssh_transport_read_write_file_and_run_bytes() -> None:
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


def test_openssh_config_parser_parse_file(tmp_path: Path) -> None:
    """OpenSSHConfigParser.parse_file разрешает Host-шаблон, User, Port и HostName."""
    from uniconn import OpenSSHConfigParser

    ssh_cfg = tmp_path / "ssh_config"
    ssh_cfg.write_text("Host prod-*\n  User deploy\n  Port 2200\n  HostName 192.168.1.50\n", encoding="utf-8")
    resolved = OpenSSHConfigParser.parse_file(ssh_cfg, "prod-web")
    assert resolved["hostname"] == "192.168.1.50"
    assert resolved["user"] == "deploy"
    assert resolved["port"] == 2200


class TestSSHProxyCommand:
    """Тесты ProxyCommand и SOCKS5/HTTP прокси в SSHTransport."""

    def test_expand_proxy_command_tokens(self):
        """Токены %h, %p, %r и %% корректно подставляются в строку ProxyCommand."""
        expanded = SSHTransport.expand_proxy_command(
            "nc -X 5 -x 127.0.0.1:1080 %h %p --user=%r --literal=%%h",
            host="10.20.30.40",
            port=2222,
            username="deploy",
        )
        assert expanded == (
            "nc -X 5 -x 127.0.0.1:1080 10.20.30.40 2222 --user=deploy --literal=%h"
        )

    def test_parse_openssh_config_proxycommand(self, tmp_path: Path):
        """parse_openssh_config извлекает ProxyCommand для подходящего хоста."""
        cfg_file = tmp_path / "ssh_config"
        cfg_file.write_text(
            "Host corp-*\n"
            "    HostName 10.10.0.5\n"
            "    User root\n"
            "    Port 2202\n"
            "    ProxyCommand nc -X connect -x proxy.corp:8080 %h %p\n",
            encoding="utf-8",
        )
        parsed = SSHTransport.parse_openssh_config(cfg_file, "corp-web1")
        assert parsed["hostname"] == "10.10.0.5"
        assert parsed["user"] == "root"
        assert parsed["port"] == 2202
        assert parsed["proxycommand"] == "nc -X connect -x proxy.corp:8080 %h %p"

    @pytest.mark.asyncio
    async def test_connect_with_proxy_command_option_and_disconnect_cleanup(self):
        """SSHTransport передаёт proxy_command напрямую в asyncssh.connect() (а не Process в tunnel)."""
        mock_asyncssh = MagicMock()
        mock_conn = MagicMock()
        mock_conn.close = MagicMock()
        mock_conn.wait_closed = AsyncMock()
        mock_asyncssh.connect = AsyncMock(return_value=mock_conn)

        cfg = ConnectionConfig(
            transport="ssh",
            host="target.internal",
            port=2222,
            username="ops",
            options={"proxy_command": "nc -X 5 -x socks.local:1080 %h %p"},
        )
        with (
            patch("uniconn.transports._ssh.asyncssh", mock_asyncssh),
            patch("asyncio.create_subprocess_shell", new=AsyncMock()) as mock_subproc,
        ):
            transport = SSHTransport(cfg)
            await transport.connect()

            expected_cmd = "nc -X 5 -x socks.local:1080 target.internal 2222"
            assert transport._active_proxy_command == expected_cmd
            mock_subproc.assert_not_awaited()
            connect_kwargs = mock_asyncssh.connect.await_args.kwargs
            assert connect_kwargs["proxy_command"] == expected_cmd
            assert "tunnel" not in connect_kwargs

            await transport.disconnect()
            assert transport._active_proxy_command is None

    @pytest.mark.asyncio
    async def test_connect_with_ssh_config_proxycommand(self, tmp_path: Path):
        """Директива ProxyCommand из ssh_config передаётся напрямую в asyncssh.connect()."""
        cfg_file = tmp_path / "config"
        cfg_file.write_text(
            "Host prod-db\n"
            "    HostName 192.168.50.10\n"
            "    User postgres\n"
            "    Port 2222\n"
            "    ProxyCommand socat - SOCKS4A:127.0.0.1:%h:%p,socksport=9050\n",
            encoding="utf-8",
        )
        mock_asyncssh = MagicMock()
        mock_conn = MagicMock()
        mock_conn.close = MagicMock()
        mock_conn.wait_closed = AsyncMock()
        mock_asyncssh.connect = AsyncMock(return_value=mock_conn)

        cfg = ConnectionConfig(
            transport="ssh",
            host="prod-db",
            ssh_config=str(cfg_file),
        )
        with (
            patch("uniconn.transports._ssh.asyncssh", mock_asyncssh),
            patch("asyncio.create_subprocess_shell", new=AsyncMock()) as mock_subproc,
        ):
            transport = SSHTransport(cfg)
            await transport.connect()

            expected_cmd = "socat - SOCKS4A:127.0.0.1:192.168.50.10:2222,socksport=9050"
            assert transport._active_proxy_command == expected_cmd
            mock_subproc.assert_not_awaited()
            connect_kwargs = mock_asyncssh.connect.await_args.kwargs
            assert connect_kwargs["proxy_command"] == expected_cmd
            assert "tunnel" not in connect_kwargs
            await transport.disconnect()

    def test_proxy_command_expansion_rejects_shell_injection(self) -> None:
        """OpenSSHConfigParser.expand_proxy_command отклоняет метасимволы оболочки в host/username/port."""
        from uniconn.exceptions import ConfigurationError
        from uniconn.transports.ssh.config_parser import OpenSSHConfigParser

        safe = OpenSSHConfigParser.expand_proxy_command("ssh -W %h:%p %r", "10.0.0.10", 2222, "ops")
        assert safe == "ssh -W 10.0.0.10:2222 ops"

        for bad_host in ("host;rm -rf /", "host$(id)", "host|nc", "host\nwhoami", "host'quoted"):
            with pytest.raises(ConfigurationError, match="Unsafe host"):
                OpenSSHConfigParser.expand_proxy_command("ssh -W %h:%p %r", bad_host, 22, "ops")

        for bad_user in ("user;id", "user`id`", "user name"):
            with pytest.raises(ConfigurationError, match="Unsafe username"):
                OpenSSHConfigParser.expand_proxy_command("ssh -W %h:%p %r", "10.0.0.1", 22, bad_user)

        with pytest.raises(ConfigurationError, match="Invalid port"):
            OpenSSHConfigParser.expand_proxy_command("ssh -W %h:%p %r", "10.0.0.1", 70000, "ops")


def test_openssh_config_parser_resets_match_block(tmp_path: Path) -> None:
    """OpenSSHConfigParser.parse_file прекращает действие блока Host при встрече Match."""
    from uniconn.transports.ssh.config_parser import OpenSSHConfigParser

    cfg_file = tmp_path / "ssh_config"
    cfg_file.write_text(
        "Host prod-app\n"
        "    User deploy\n"
        "Match host *.bastion\n"
        "    ProxyCommand nc evil 22\n"
        "    Port 9999\n",
        encoding="utf-8",
    )
    parsed = OpenSSHConfigParser.parse_file(cfg_file, "prod-app")
    assert parsed == {"user": "deploy"}


@pytest.mark.asyncio
async def test_ssh_jump_chain_close_all_closes_remaining_on_error() -> None:
    """SSHJumpChainManager.close_all закрывает остальные туннели и процессы при ошибке одного."""
    from uniconn.transports.ssh.tunnel_chain import SSHJumpChainManager

    mgr = SSHJumpChainManager(ConnectionConfig(transport="ssh", host="target"))
    c1 = MagicMock()
    c1.close = MagicMock()
    c1.wait_closed = AsyncMock()
    c2 = MagicMock()
    c2.close = MagicMock(side_effect=RuntimeError("broken"))
    c2.wait_closed = AsyncMock(side_effect=RuntimeError("broken"))
    proc = MagicMock()
    proc.terminate = MagicMock()
    proc.wait = AsyncMock()

    mgr.tunnel_conns = [c1, c2]
    mgr.proxy_procs = [proc]
    mgr.active_proxy_command = "nc h 22"

    await mgr.close_all()
    c1.close.assert_called_once()
    proc.terminate.assert_called_once()
    assert mgr.active_proxy_command is None


@pytest.mark.asyncio
async def test_ssh_jump_chain_close_all_timeout_kills_and_cleans_remaining() -> None:
    """SSHJumpChainManager.close_all при таймауте terminate добивает процесс через kill()."""
    from uniconn.transports.ssh.tunnel_chain import SSHJumpChainManager

    mgr = SSHJumpChainManager(ConnectionConfig(transport="ssh", host="target"))
    c1 = MagicMock()
    c1.close = MagicMock()
    c1.wait_closed = AsyncMock(side_effect=TimeoutError("tunnel close timed out"))

    hung_proc = MagicMock()
    hung_proc.terminate = MagicMock()
    hung_proc.kill = MagicMock()
    hung_proc.wait = AsyncMock(side_effect=[TimeoutError("wait 1 timeout"), None])

    second_proc = MagicMock()
    second_proc.terminate = MagicMock()
    second_proc.kill = MagicMock()
    second_proc.wait = AsyncMock(side_effect=TimeoutError("still hung"))

    mgr.tunnel_conns = [c1]
    mgr.proxy_procs = [second_proc, hung_proc]
    mgr.active_proxy_command = "nc h 22"

    await mgr.close_all(close_timeout=0.05)
    c1.close.assert_called_once()
    hung_proc.terminate.assert_called_once()
    hung_proc.kill.assert_called_once()
    assert hung_proc.wait.await_count == 2
    second_proc.terminate.assert_called_once()
    second_proc.kill.assert_called_once()
    assert mgr.active_proxy_command is None


@pytest.mark.asyncio
async def test_ssh_jump_chain_close_all_cancellation_reaps_remaining() -> None:
    """SSHJumpChainManager.close_all при CancelledError убивает оставшиеся процессы и пробрасывает отмену."""
    import asyncio

    from uniconn.transports.ssh.tunnel_chain import SSHJumpChainManager

    mgr = SSHJumpChainManager(ConnectionConfig(transport="ssh", host="target"))
    rem_tunnel = MagicMock()
    rem_tunnel.close = MagicMock()

    rem_proc = MagicMock()
    rem_proc.terminate = MagicMock()
    rem_proc.kill = MagicMock()

    active_proc = MagicMock()
    active_proc.terminate = MagicMock()
    active_proc.kill = MagicMock()
    active_proc.wait = AsyncMock(side_effect=asyncio.CancelledError())

    mgr.tunnel_conns = [rem_tunnel]
    mgr.proxy_procs = [rem_proc, active_proc]
    mgr.active_proxy_command = "nc h 22"

    with pytest.raises(asyncio.CancelledError):
        await mgr.close_all(close_timeout=0.05)

    active_proc.kill.assert_called_once()
    rem_proc.terminate.assert_called_once()
    rem_proc.kill.assert_called_once()
    rem_tunnel.close.assert_called_once()
    assert mgr.proxy_procs == []
    assert mgr.tunnel_conns == []
    assert mgr.active_proxy_command is None


@pytest.mark.asyncio
async def test_ssh_timeout_wrapped_in_domain_timeout_error() -> None:
    """Таймаут выполнения в SSHTransport выбрасывает uniconn.exceptions.TimeoutError."""
    import builtins

    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

    ssh_t = SSHTransport(ConnectionConfig(transport="ssh", host="127.0.0.1"))
    ssh_t._connected = True
    mock_conn = MagicMock()
    mock_proc_cm = MagicMock()
    mock_proc_cm.__aenter__ = AsyncMock(side_effect=builtins.TimeoutError("raw timeout"))
    mock_proc_cm.__aexit__ = AsyncMock(return_value=None)
    mock_conn.create_process = MagicMock(return_value=mock_proc_cm)
    ssh_t._conn = mock_conn

    with pytest.raises(UniconnTimeoutError):
        await ssh_t.run("hostname", timeout=0.1)


def test_openssh_config_parser_bool_port_tab_separator_and_port_range(tmp_path: Path) -> None:
    """OpenSSHConfigParser отклоняет bool/нечисловой порт, парсит табуляцию с '=' и отбрасывает порт вне 1..65535."""
    from uniconn.exceptions import ConfigurationError
    from uniconn.transports.ssh.config_parser import OpenSSHConfigParser

    with pytest.raises(ConfigurationError, match="Invalid port"):
        OpenSSHConfigParser.expand_proxy_command("nc %h %p", "host", True, "ops")  # type: ignore[arg-type]

    with pytest.raises(ConfigurationError, match="Invalid port"):
        OpenSSHConfigParser.expand_proxy_command("nc %h %p", "host", 22.9, "ops")  # type: ignore[arg-type]

    with pytest.raises(ConfigurationError, match="Invalid port"):
        OpenSSHConfigParser.expand_proxy_command("nc %h %p", "host", "abc", "ops")  # type: ignore[arg-type]

    cfg_file = tmp_path / "ssh_config"
    cfg_file.write_text(
        "Host\tapp-1\n"
        "\tHostName\t10.0.0.5\n"
        "\tPort\t22_0\n"
        "\tProxyCommand\tssh -o StrictHostKeyChecking=no jump\n",
        encoding="utf-8",
    )
    parsed = OpenSSHConfigParser.parse_file(cfg_file, "app-1")
    assert parsed["hostname"] == "10.0.0.5"
    assert "port" not in parsed
    assert parsed["proxycommand"] == "ssh -o StrictHostKeyChecking=no jump"



