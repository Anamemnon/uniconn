# tests/unit/transports/test_base_transport.py
"""Тесты BaseTransport: ping() и NotImplementedError-ветки файловых операций."""

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.result import Result
from uniconn.transports.base import BaseTransport


class DummyTransport(BaseTransport):
    """Минимальная конкретная реализация для тестов базового класса."""

    def __init__(self, config, run_result: Result | None = None, run_error=None):
        """Инициализировать транспорт с заготовленным результатом/ошибкой run."""
        super().__init__(config)
        self._run_result = run_result
        self._run_error = run_error
        self.connected_calls = 0
        self.disconnected_calls = 0

    @property
    def name(self) -> str:
        """Название транспорта."""
        return "dummy"

    async def connect(self) -> None:
        """Установить подключение (счётчик вызовов)."""
        self.connected_calls += 1
        self._connected = True

    async def disconnect(self) -> None:
        """Закрыть подключение (счётчик вызовов)."""
        self.disconnected_calls += 1
        self._connected = False

    async def run(self, command, timeout=None, **kwargs):
        """Вернуть заготовленный Result или бросить заготовленную ошибку."""
        if self._run_error is not None:
            raise self._run_error
        return self._run_result

    async def stream(self, command, timeout=None, **kwargs):
        """Потоковое выполнение (одна строка)."""
        yield "line"


@pytest.fixture
def config():
    """Конфигурация для DummyTransport."""
    return ConnectionConfig(transport="dummy", host="example.com")


def _ok_result() -> Result:
    return Result(
        exit_code=0, stdout="ok", stderr="", duration=0.1, command="echo ping"
    )


class TestBaseTransportPing:
    """Тесты BaseTransport.ping()."""

    @pytest.mark.asyncio
    async def test_ping_not_connected(self, config):
        """Без подключения ping → False (run не вызывается)."""
        transport = DummyTransport(config, run_result=_ok_result())
        assert await transport.ping() is False

    @pytest.mark.asyncio
    async def test_ping_ok(self, config):
        """Подключён и команда успешна → True."""
        transport = DummyTransport(config, run_result=_ok_result())
        await transport.connect()
        assert await transport.ping() is True

    @pytest.mark.asyncio
    async def test_ping_nonzero_exit(self, config):
        """Ненулевой exit_code → False."""
        result = Result(
            exit_code=1, stdout="", stderr="", duration=0.1, command="echo ping"
        )
        transport = DummyTransport(config, run_result=result)
        await transport.connect()
        assert await transport.ping() is False

    @pytest.mark.asyncio
    async def test_ping_exception(self, config):
        """Исключение в run → False (не пробрасывается)."""
        transport = DummyTransport(config, run_error=OSError("boom"))
        await transport.connect()
        assert await transport.ping() is False


class TestBaseTransportNotImplemented:
    """Файловые операции базового класса бросают NotImplementedError."""

    @pytest.mark.asyncio
    async def test_upload_not_implemented(self, config):
        """Upload → NotImplementedError."""
        transport = DummyTransport(config)
        with pytest.raises(NotImplementedError, match="Upload not supported"):
            await transport.upload("/a", "/b")

    @pytest.mark.asyncio
    async def test_download_not_implemented(self, config):
        """Download → NotImplementedError."""
        transport = DummyTransport(config)
        with pytest.raises(NotImplementedError, match="Download not supported"):
            await transport.download("/a", "/b")

    @pytest.mark.asyncio
    async def test_chmod_not_implemented(self, config):
        """Chmod → NotImplementedError."""
        transport = DummyTransport(config)
        with pytest.raises(NotImplementedError, match="chmod not supported"):
            await transport.chmod("/a", 0o755)

    @pytest.mark.asyncio
    async def test_stat_not_implemented(self, config):
        """Stat → NotImplementedError."""
        transport = DummyTransport(config)
        with pytest.raises(NotImplementedError, match="stat not supported"):
            await transport.stat("/a")

    @pytest.mark.asyncio
    async def test_listdir_not_implemented(self, config):
        """Listdir → NotImplementedError."""
        transport = DummyTransport(config)
        with pytest.raises(NotImplementedError, match="listdir not supported"):
            await transport.listdir("/a")

    @pytest.mark.asyncio
    async def test_open_shell_not_implemented(self, config):
        """Open_shell → NotImplementedError."""
        transport = DummyTransport(config)
        with pytest.raises(NotImplementedError, match="open_shell not supported"):
            await transport.open_shell()


class TestBaseTransportContextManager:
    """Async context manager вызывает connect/disconnect."""

    @pytest.mark.asyncio
    async def test_async_with(self, config):
        """Вход/выход из `async with` вызывают connect/disconnect."""
        transport = DummyTransport(config)
        async with transport as t:
            assert t is transport
            assert transport.is_connected
            assert transport.connected_calls == 1
        assert transport.disconnected_calls == 1
        assert not transport.is_connected


class TestTunnelServiceCapabilityCheck:
    """TunnelService должен проверять TunnelCapableTransport до подключения к транспорту."""

    @pytest.mark.asyncio
    async def test_tunnels_raise_capability_error_before_connect(self, config) -> None:
        from uniconn.core.connection import Connection
        from uniconn.exceptions import CapabilityNotSupportedError

        transport = DummyTransport(config)
        conn = Connection(transport, config)

        with pytest.raises(CapabilityNotSupportedError, match="forward_local_port"):
            async with conn.tunnels.forward_local_port("127.0.0.1", 8080):
                pass
        assert transport.connected_calls == 0

        with pytest.raises(CapabilityNotSupportedError, match="forward_remote_port"):
            async with conn.tunnels.forward_remote_port("127.0.0.1", 9090):
                pass
        assert transport.connected_calls == 0

    @pytest.mark.asyncio
    async def test_local_transport_tunnels_raise_capability_error(self) -> None:
        from uniconn.core.connection import Connection
        from uniconn.exceptions import CapabilityNotSupportedError

        conn = Connection.local()
        with pytest.raises(CapabilityNotSupportedError, match="forward_local_port"):
            async with conn.tunnels.forward_local_port("127.0.0.1", 80):
                pass


class _MinimalCommandTransport:
    """Минимальный структурный транспорт без BaseTransport для проверки ISP-протоколов."""

    name = "minimal"
    is_connected = True

    async def connect(self) -> None:
        return None

    async def disconnect(self) -> None:
        return None

    async def run(self, command: str, timeout: float | None = None, **kwargs):
        return Result(exit_code=0, stdout=command, command=command)

    async def stream(self, command: str, timeout: float | None = None, **kwargs):
        yield command

    async def ping(self, timeout: float | None = None) -> bool:
        return True


def test_capability_protocols_runtime_check() -> None:
    """Проверка соответствия транспортов протоколам возможностей (ISP)."""
    from uniconn import (
        CommandTransport,
        FileCapableTransport,
        ShellCapableTransport,
        TunnelCapableTransport,
        supports_capability,
    )
    from uniconn.transports._local import LocalTransport
    from uniconn.transports._serial import SerialTransport
    from uniconn.transports._ssh import SSHTransport
    from uniconn.transports._telnet import TelnetTransport

    local = LocalTransport(ConnectionConfig(transport="local"))
    ssh = SSHTransport(ConnectionConfig(transport="ssh", host="example.com"))
    telnet = TelnetTransport(ConnectionConfig(transport="telnet", host="example.com"))
    serial = SerialTransport(ConnectionConfig.from_uri("serial:///dev/ttyUSB0"))
    minimal = _MinimalCommandTransport()
    dummy = DummyTransport(ConnectionConfig(transport="local"))

    assert supports_capability(local, CommandTransport)
    assert supports_capability(local, FileCapableTransport)
    assert supports_capability(local, ShellCapableTransport)
    assert not supports_capability(local, TunnelCapableTransport)

    assert supports_capability(ssh, CommandTransport)
    assert supports_capability(ssh, FileCapableTransport)
    assert supports_capability(ssh, ShellCapableTransport)
    assert supports_capability(ssh, TunnelCapableTransport)

    assert supports_capability(telnet, CommandTransport)
    assert supports_capability(telnet, ShellCapableTransport)
    assert not supports_capability(telnet, FileCapableTransport)
    assert not supports_capability(telnet, TunnelCapableTransport)

    assert supports_capability(serial, CommandTransport)
    assert supports_capability(serial, ShellCapableTransport)
    assert not supports_capability(serial, FileCapableTransport)
    assert not supports_capability(serial, TunnelCapableTransport)

    assert isinstance(minimal, CommandTransport)
    assert not isinstance(minimal, FileCapableTransport)
    assert supports_capability(dummy, CommandTransport)
    assert not supports_capability(dummy, FileCapableTransport)


def test_require_capability_raises_not_supported() -> None:
    """require_capability выбрасывает CapabilityNotSupportedError (подкласс NotImplementedError)."""
    from uniconn import CapabilityNotSupportedError, CommandTransport, FileCapableTransport, require_capability

    minimal = _MinimalCommandTransport()
    checked = require_capability(minimal, CommandTransport, "run")
    assert checked is minimal

    for target in (minimal, DummyTransport(ConnectionConfig(transport="local"))):
        with pytest.raises(CapabilityNotSupportedError) as exc_info:
            require_capability(target, FileCapableTransport, "upload")
        assert isinstance(exc_info.value, NotImplementedError)
        assert "upload" in str(exc_info.value)

