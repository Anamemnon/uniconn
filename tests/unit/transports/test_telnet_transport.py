# tests/unit/transports/test_telnet_transport.py
"""Тесты для TelnetTransport"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn import (
    Cassette,
    Connection,
    RecordedExecInteraction,
    RecordedShellInteraction,
    ShellDialogStep,
)
from uniconn.config.models import ConnectionConfig
from uniconn.exceptions import AuthenticationError, ConfigurationError, ConnectionError
from uniconn.mock import MockTelnetServer
from uniconn.transports._telnet import TelnetTransport


@pytest.fixture
def telnet_config():
    """Фикстура конфигурации для Telnet"""
    return ConnectionConfig(
        transport="telnet",
        host="localhost",
        port=23,
        username=None,
        password=None,
        timeout=5.0
    )


@pytest.fixture
def telnet_config_with_auth():
    """Фикстура конфигурации с аутентификацией"""
    from pydantic import SecretStr
    return ConnectionConfig(
        transport="telnet",
        host="localhost",
        port=23,
        username="admin",
        password=SecretStr("password"),
        timeout=5.0
    )


@pytest.fixture
def mock_telnetlib(mocker):
    """Мок telnetlib3"""
    telnetlib3_mock = mocker.MagicMock()

    # Создаём моки reader/writer
    reader = mocker.AsyncMock()
    writer = MagicMock()
    writer.drain = mocker.AsyncMock()
    writer.wait_closed = mocker.AsyncMock()
    writer.is_closing = MagicMock(return_value=False)

    telnetlib3_mock.open_connection = mocker.AsyncMock(
        return_value=(reader, writer)
    )

    return telnetlib3_mock, reader, writer


class TestTelnetTransportCreation:
    """Тесты создания транспорта"""

    def test_telnet_transport_without_telnetlib(self):
        """Ошибка при отсутствии telnetlib3"""
        with patch("uniconn.transports._telnet.telnetlib3", None):
            config = ConnectionConfig(transport="telnet", host="localhost")
            with pytest.raises(ImportError, match="telnetlib3 not installed"):
                TelnetTransport(config)

    def test_telnet_transport_name(self, telnet_config):
        """Название транспорта"""
        with patch("uniconn.transports._telnet.telnetlib3", MagicMock()):
            transport = TelnetTransport(telnet_config)
            assert transport.name == "telnet"


class TestTelnetConnect:
    """Тесты подключения"""

    @pytest.mark.asyncio
    async def test_connect_basic(self, telnet_config, mock_telnetlib):
        """Базовое подключение"""
        telnetlib3_mock, _reader, _writer = mock_telnetlib

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)
            await transport.connect()

            assert transport.is_connected is True
            telnetlib3_mock.open_connection.assert_called_once()

    @pytest.mark.asyncio
    async def test_connect_warns_unencrypted(self, telnet_config, mock_telnetlib, caplog):
        """Предупреждение о незашифрованном протоколе при подключении."""
        import logging

        telnetlib3_mock, _, _ = mock_telnetlib

        with (
            patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock),
            caplog.at_level(logging.WARNING, logger="uniconn"),
        ):
            transport = TelnetTransport(telnet_config)
            await transport.connect()

            assert any(
                "незашифрованный" in record.message for record in caplog.records
            )

    @pytest.mark.asyncio
    async def test_connect_with_auth(self, telnet_config_with_auth, mock_telnetlib, mocker):
        """Подключение с аутентификацией"""
        telnetlib3_mock, reader, writer = mock_telnetlib

        # Имитируем prompts
        reader.read = mocker.AsyncMock(side_effect=[
            b"login: ",
            b"Password: ",
            b"Welcome!\n$ ",
        ])

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config_with_auth)
            await transport.connect()

            assert transport.is_connected is True
            writer.write.assert_called()

    @pytest.mark.asyncio
    async def test_connect_timeout(self, telnet_config, mock_telnetlib, mocker):
        """Таймаут подключения"""
        telnetlib3_mock, _, _ = mock_telnetlib
        telnetlib3_mock.open_connection = mocker.AsyncMock(
            side_effect=asyncio.TimeoutError
        )

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)

            with pytest.raises(ConnectionError, match="timeout"):
                await transport.connect()

    @pytest.mark.asyncio
    async def test_connect_refused(self, telnet_config, mock_telnetlib, mocker):
        """Отказ подключения"""
        telnetlib3_mock, _, _ = mock_telnetlib
        telnetlib3_mock.open_connection = mocker.AsyncMock(
            side_effect=ConnectionRefusedError("Connection refused")
        )

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)

            with pytest.raises(ConnectionError, match="failed"):
                await transport.connect()


class TestTelnetDisconnect:
    """Тесты отключения"""

    @pytest.mark.asyncio
    async def test_disconnect(self, telnet_config, mock_telnetlib):
        """Отключение"""
        telnetlib3_mock, _reader, writer = mock_telnetlib

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)
            await transport.connect()
            await transport.disconnect()

            assert transport.is_connected is False
            writer.close.assert_called()


class TestTelnetRun:
    """Тесты выполнения команд"""

    @pytest.mark.asyncio
    async def test_run_basic_command(self, telnet_config, mock_telnetlib, mocker):
        """Выполнение базовой команды"""
        telnetlib3_mock, reader, _writer = mock_telnetlib

        # readline должен возвращать строки, пока не вернёт пустой
        lines_to_return = [b"$ ", b"hello\n", b"$ "]
        call_idx = 0

        async def fake_readline():
            nonlocal call_idx
            if call_idx < len(lines_to_return):
                line = lines_to_return[call_idx]
                call_idx += 1
                return line
            return b""

        reader.readline = fake_readline

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)
            await transport.connect()

            result = await transport.run("echo hello")

            assert result.exit_code == 0
            assert result.command == "echo hello"
            assert result.host == "localhost"
            assert result.duration >= 0

    @pytest.mark.asyncio
    async def test_run_not_connected(self, telnet_config):
        """Выполнение без подключения"""
        with patch("uniconn.transports._telnet.telnetlib3", MagicMock()):
            transport = TelnetTransport(telnet_config)

            with pytest.raises(ConnectionError, match="Not connected"):
                await transport.run("echo test")

    @pytest.mark.asyncio
    async def test_run_timeout(self, telnet_config, mock_telnetlib, mocker):
        """Таймаут чтения — uniconn TimeoutError, а не молчаливый exit_code=0"""
        from uniconn.exceptions import TimeoutError as UniconnTimeoutError

        telnetlib3_mock, reader, _writer = mock_telnetlib

        reader.readline = mocker.AsyncMock(
            side_effect=asyncio.TimeoutError
        )

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)
            await transport.connect()

            with pytest.raises(UniconnTimeoutError, match="timeout"):
                await transport.run("slow_command", timeout=0.1)


class TestTelnetStream:
    """Тесты потокового выполнения"""

    @pytest.mark.asyncio
    async def test_stream_basic(self, telnet_config, mock_telnetlib, mocker):
        """Базовый стриминг"""
        telnetlib3_mock, reader, _writer = mock_telnetlib

        lines_to_return = [b"line1\n", b"line2\n", b"$ "]
        call_idx = 0

        async def fake_readline():
            nonlocal call_idx
            if call_idx < len(lines_to_return):
                line = lines_to_return[call_idx]
                call_idx += 1
                return line
            return b""

        reader.readline = fake_readline

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)
            await transport.connect()

            lines = []
            async for line in transport.stream("cat file"):
                lines.append(line)

            assert len(lines) >= 1

    @pytest.mark.asyncio
    async def test_stream_not_connected(self, telnet_config):
        """Стриминг без подключения"""
        with patch("uniconn.transports._telnet.telnetlib3", MagicMock()):
            transport = TelnetTransport(telnet_config)

            with pytest.raises(ConnectionError, match="Not connected"):
                async for _ in transport.stream("test"):
                    pass


class TestTelnetContextManager:
    """Тесты контекстного менеджера"""

    @pytest.mark.asyncio
    async def test_context_manager(self, telnet_config, mock_telnetlib):
        """Контекстный менеджер"""
        telnetlib3_mock, _reader, _writer = mock_telnetlib

        with patch("uniconn.transports._telnet.telnetlib3", telnetlib3_mock):
            transport = TelnetTransport(telnet_config)

            async with transport as t:
                assert t.is_connected is True

            assert transport.is_connected is False


@pytest.mark.asyncio
async def test_telnet_eol_prompt_matching_stream_timeout_and_disconnect_cleanup() -> None:
    """TelnetTransport не прерывается на '$ '/'# '/'> ' в середине строки, пробрасывает TimeoutError в stream и чистится."""
    from unittest.mock import AsyncMock

    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

    transport = TelnetTransport(ConnectionConfig(transport="telnet", host="10.0.0.8", timeout=10.0))
    transport._connected = True

    lines = [
        b"show balance\r\n",
        b"Price: $ 100 and a > b and # comment\r\n",
        b"router# ",
    ]
    line_iter = iter(lines)
    reader = MagicMock()

    async def fake_readline() -> bytes:
        return next(line_iter, b"")

    reader.readline = AsyncMock(side_effect=fake_readline)
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock(side_effect=RuntimeError("close boom"))
    writer.is_closing = MagicMock(return_value=False)
    transport._reader = reader
    transport._writer = writer

    res = await transport.run("show balance")
    assert "Price: $ 100 and a > b and # comment" in res.stdout

    reader.readline = AsyncMock(side_effect=UniconnTimeoutError("read timed out"))
    with pytest.raises(UniconnTimeoutError, match="Telnet stream timeout"):
        async for _ in transport.stream("tail -f /var/log/messages", timeout=0.1):
            pass

    await transport.disconnect()
    assert transport.is_connected is False
    assert transport._reader is None
    assert transport._writer is None


@pytest.mark.asyncio
async def test_telnet_propagates_authentication_error_and_closes_writer() -> None:
    """TelnetTransport пробрасывает AuthenticationError при неверном пароле и закрывает writer."""
    reader = MagicMock()
    reader.read = AsyncMock(side_effect=[b"login: ", b"Password: ", b"Login incorrect\r\nlogin: "])
    writer = MagicMock()
    writer.write = MagicMock()
    writer.drain = AsyncMock()
    writer.close = MagicMock()
    writer.wait_closed = AsyncMock()

    fake_telnetlib3 = MagicMock()
    fake_telnetlib3.open_connection = AsyncMock(return_value=(reader, writer))

    cfg = ConnectionConfig(
        transport="telnet",
        host="10.0.0.2",
        username="admin",
        password="wrong",  # type: ignore[arg-type]
    )
    with patch("uniconn.transports._telnet.telnetlib3", fake_telnetlib3):
        tr = TelnetTransport(cfg)
        with pytest.raises(AuthenticationError):
            await tr.connect()
    writer.close.assert_called_once()
    assert tr.is_connected is False


class _DuplexTelnetPeer:
    """Асинхронный дуплексный имитатор Telnet reader/writer для POSIX и OOB CLI устройств."""

    def __init__(self, handler: Callable[[str, _DuplexTelnetPeer], None]) -> None:
        self._handler = handler
        self._rx_queue: asyncio.Queue[str] = asyncio.Queue()
        self.sent: list[str] = []
        self.closed = False

    def push(self, chunk: str) -> None:
        self._rx_queue.put_nowait(chunk)

    def make_reader_writer(self) -> tuple[Any, Any]:
        peer = self

        class _Reader:
            async def read(self, n: int = 4096) -> str:
                _ = n
                if peer.closed and peer._rx_queue.empty():
                    return ""
                return await peer._rx_queue.get()

            async def readline(self) -> str:
                return await self.read(4096)

        class _Writer:
            def write(self, data: str) -> None:
                peer.sent.append(data)
                peer._handler(data, peer)

            async def drain(self) -> None:
                return None

            def close(self) -> None:
                peer.closed = True
                peer._rx_queue.put_nowait("")

            async def wait_closed(self) -> None:
                return None

        return _Reader(), _Writer()


class TestTelnetPosixAndCliModes:
    """Тесты POSIX-маркеров, автоопределения и OOB CLI-режима (профили, пагинация, ошибки)."""

    def test_invalid_shell_mode_or_profile_raises(self) -> None:
        with patch("uniconn.transports._telnet.telnetlib3", MagicMock()):
            with pytest.raises(ConfigurationError, match="Unsupported telnet shell_mode"):
                TelnetTransport(
                    ConnectionConfig(transport="telnet", host="127.0.0.1", options={"shell_mode": "fish"})
                )
            with pytest.raises(ConfigurationError, match="Unsupported telnet profile"):
                TelnetTransport(
                    ConnectionConfig(transport="telnet", host="127.0.0.1", options={"profile": "unknown_os"})
                )

    @pytest.mark.asyncio
    async def test_telnet_auto_detects_posix_and_returns_real_exit_codes(self) -> None:
        """В режиме auto пробник подтверждает POSIX, после чего run() возвращает реальный exit_code."""
        marker_cmd_re = re.compile(
            r"^(.*)(?:\nprintf\s+'\\n|;\s*echo\s+\"\\n)(__UNICONN_[0-9a-f]+__)(?:%d\\n'\s+\$\?|\$\?\")$",
            re.DOTALL,
        )

        def _posix_handler(data: str, peer: _DuplexTelnetPeer) -> None:
            cmd_line = data.strip()
            m = marker_cmd_re.match(cmd_line)
            if not m:
                peer.push(f"{cmd_line}\r\n$ ")
                return
            inner, prefix = m.group(1).strip(), m.group(2)
            if inner == ":":
                peer.push(f"user@box:~$ {cmd_line}\r\n\r\n{prefix}0\r\nuser@box:~$ ")
            elif inner == "echo hello":
                peer.push(
                    f"user@box:~$ {cmd_line}\r\n"
                    f"\x1b[32mhello\x1b[0m\r\n"
                    f"line2\r\n"
                    f"\r\n{prefix}0\r\nuser@box:~$ "
                )
            elif inner == "false":
                peer.push(f"{cmd_line}\r\n\r\n{prefix}1\r\n$ ")
            elif inner == "exit 42":
                peer.push(f"{cmd_line}\r\nfailed detail\r\n\r\n{prefix}42\r\n$ ")

        peer = _DuplexTelnetPeer(_posix_handler)
        telnet_mock = MagicMock()
        telnet_mock.open_connection = MagicMock(
            side_effect=lambda **kw: asyncio.sleep(0, result=peer.make_reader_writer())
        )

        cfg = ConnectionConfig(transport="telnet", host="posix-box", timeout=3.0)
        with patch("uniconn.transports._telnet.telnetlib3", telnet_mock):
            transport = TelnetTransport(cfg)
            assert transport.shell_mode == "auto"
            assert transport.resolved_shell_mode is None

            await transport.connect()
            try:
                res_ok = await transport.run("echo hello")
                assert transport.resolved_shell_mode == "posix"
                assert res_ok.exit_code == 0
                assert res_ok.ok is True
                assert res_ok.text == "hello\nline2"

                res_fail = await transport.run("false")
                assert res_fail.exit_code == 1
                assert res_fail.ok is False

                res_42 = await transport.run("exit 42")
                assert res_42.exit_code == 42
                assert res_42.text == "failed detail"
            finally:
                await transport.disconnect()
            assert transport.resolved_shell_mode is None

    @pytest.mark.asyncio
    async def test_telnet_auto_fallback_to_cli_cisco_pagination_and_errors(self) -> None:
        """На не-POSIX Cisco CLI auto откатывается в cli, пролистывает --More-- и ловит % Invalid input."""
        page_idx = {"n": 0}

        def _cisco_handler(data: str, peer: _DuplexTelnetPeer) -> None:
            if data == " ":
                page_idx["n"] += 1
                if page_idx["n"] == 1:
                    peer.push("\r        \rinterface Gi0/2\r\n description Uplink\r\n--More--")
                else:
                    peer.push("\r        \rend\r\nCoreSW01# ")
                return

            cmd = data.strip()
            if "__UNICONN_" in cmd:
                peer.push(f"{cmd}\r\n% Invalid input detected at '^' marker.\r\nCoreSW01# ")
            elif cmd == "show running-config":
                page_idx["n"] = 0
                peer.push(
                    "CoreSW01# show running-config\r\n"
                    "interface Gi0/1\r\n"
                    " description Access\r\n"
                    "--More--"
                )
            elif cmd == "show bogus":
                peer.push(
                    "show bogus\r\n"
                    "           ^\r\n"
                    "% Invalid input detected at '^' marker.\r\n"
                    "CoreSW01# "
                )

        peer = _DuplexTelnetPeer(_cisco_handler)
        telnet_mock = MagicMock()
        telnet_mock.open_connection = MagicMock(
            side_effect=lambda **kw: asyncio.sleep(0, result=peer.make_reader_writer())
        )

        cfg = ConnectionConfig(
            transport="telnet",
            host="core-sw01",
            timeout=3.0,
            options={"shell_mode": "auto", "profile": "cisco", "pagination": True},
        )
        with patch("uniconn.transports._telnet.telnetlib3", telnet_mock):
            transport = TelnetTransport(cfg)
            await transport.connect()
            try:
                res = await transport.run("show running-config")
                assert transport.resolved_shell_mode == "cli"
                assert res.exit_code == 0
                assert "--More--" not in res.stdout
                assert "interface Gi0/1" in res.stdout
                assert "interface Gi0/2" in res.stdout
                assert "end" in res.stdout
                assert "CoreSW01#" not in res.stdout
                assert peer.sent.count(" ") == 2

                res_err = await transport.run("show bogus")
                assert res_err.exit_code == 1
                assert res_err.ok is False
                assert "% Invalid input detected" in res_err.stderr

                streamed: list[str] = []
                async for line in transport.stream("show running-config"):
                    if line.strip():
                        streamed.append(line.strip())
                assert "interface Gi0/1" in streamed
                assert "interface Gi0/2" in streamed
                assert "end" in streamed
                assert all("--More--" not in ln for ln in streamed)
            finally:
                await transport.disconnect()

    @pytest.mark.asyncio
    async def test_telnet_cli_uboot_and_custom_prompt_regex(self) -> None:
        """Явный shell_mode=cli с профилем uboot и кастомным prompt_regex."""

        def _uboot_handler(data: str, peer: _DuplexTelnetPeer) -> None:
            cmd = data.strip()
            if cmd == "printenv":
                peer.push("printenv\r\nbaudrate=115200\r\nbootcmd=run distro_bootcmd\r\n=> ")
            elif cmd == "badcmd":
                peer.push("badcmd\r\nUnknown command 'badcmd' - try 'help'\r\n=> ")

        peer = _DuplexTelnetPeer(_uboot_handler)
        telnet_mock = MagicMock()
        telnet_mock.open_connection = MagicMock(
            side_effect=lambda **kw: asyncio.sleep(0, result=peer.make_reader_writer())
        )

        cfg = ConnectionConfig(
            transport="telnet",
            host="board-console",
            timeout=2.0,
            options={"shell_mode": "cli", "profile": "uboot"},
        )
        with patch("uniconn.transports._telnet.telnetlib3", telnet_mock):
            transport = TelnetTransport(cfg)
            assert transport.resolved_shell_mode == "cli"
            await transport.connect()
            try:
                res = await transport.run("printenv")
                assert res.ok
                assert "baudrate=115200" in res.stdout
                assert "=>" not in res.stdout

                res_bad = await transport.run("badcmd")
                assert res_bad.exit_code == 1
                assert "Unknown command" in res_bad.stderr
            finally:
                await transport.disconnect()

    @pytest.mark.asyncio
    async def test_telnet_with_real_mock_telnet_server_posix_exit_codes(self) -> None:
        """Интеграция обновлённого TelnetTransport с MockTelnetServer (реальные exit_code через auto/posix)."""
        cassette = Cassette(
            transport="telnet",
            host="mock-router",
            capabilities=["exec", "shell"],
            interactions=[
                RecordedShellInteraction(
                    steps=[
                        ShellDialogStep(
                            expect_input="uname -s",
                            response_output="Linux\n",
                            exit_code=0,
                        ),
                        ShellDialogStep(
                            expect_input="systemctl status missing",
                            response_output="Unit missing.service could not be found.\n",
                            exit_code=4,
                        ),
                    ]
                ),
                RecordedExecInteraction(
                    command="id",
                    exit_code=0,
                    stdout="uid=0(root)\n",
                ),
            ],
        )

        async with MockTelnetServer.from_cassette(cassette) as srv:
            async with Connection.from_uri(srv.uri, retry_attempts=1) as conn:
                res1 = await conn.run("uname -s", timeout=5.0)
                assert res1.ok
                assert res1.exit_code == 0
                assert res1.text == "Linux"

                res2 = await conn.run("systemctl status missing", timeout=5.0)
                assert res2.exit_code == 4
                assert res2.ok is False
                assert "could not be found" in res2.text

                res3 = await conn.run("id", timeout=5.0)
                assert res3.ok
                assert res3.text == "uid=0(root)"

    @pytest.mark.asyncio
    async def test_telnet_posix_split_packets_and_following_stream(self) -> None:
        """Разбитый на пакеты промпт в POSIX-режиме не протекает в stdout и не ломает последующий stream()."""
        marker_cmd_re = re.compile(
            r"^(.*)(?:\nprintf\s+'\\n|;\s*echo\s+\"\\n)(__UNICONN_[0-9a-f]+__)(?:%d\\n'\s+\$\?|\$\?\")$",
            re.DOTALL,
        )

        def _split_posix_handler(data: str, peer: _DuplexTelnetPeer) -> None:
            cmd_line = data.strip()
            m = marker_cmd_re.match(cmd_line)
            if m:
                inner, prefix = m.group(1).strip(), m.group(2)
                if inner == ":":
                    peer.push(f"{cmd_line}\r\n\r\n{prefix}0")
                    peer.push("\r\nuser@box:~$ ")
                elif inner == "echo first":
                    peer.push(f"{cmd_line}\r\nfirst-out\r\n\r\n{prefix}0")
                    peer.push("\r\nuser@box:~$ ")
                elif inner == "echo second":
                    peer.push(f"{cmd_line}\r\nsecond-out\r\n\r\n{prefix}0\r\nuser@box:~$ ")
                return
            if cmd_line == "tail -n 2 app.log":
                peer.push("tail -n 2 app.log\r\nlog-1\r\nlog-2\r\nuser@box:~$ ")

        peer = _DuplexTelnetPeer(_split_posix_handler)
        telnet_mock = MagicMock()
        telnet_mock.open_connection = MagicMock(
            side_effect=lambda **kw: asyncio.sleep(0, result=peer.make_reader_writer())
        )

        cfg = ConnectionConfig(transport="telnet", host="split-posix", timeout=3.0)
        with patch("uniconn.transports._telnet.telnetlib3", telnet_mock):
            transport = TelnetTransport(cfg)
            await transport.connect()
            try:
                r1 = await transport.run("echo first")
                assert r1.ok
                assert r1.text == "first-out"

                r2 = await transport.run("echo second")
                assert r2.ok
                assert r2.text == "second-out"

                streamed = [line async for line in transport.stream("tail -n 2 app.log")]
                assert streamed == ["log-1", "log-2"]
            finally:
                await transport.disconnect()

    @pytest.mark.asyncio
    async def test_telnet_cli_split_pager_cr_overwrite_and_embedded_prompt_chars(self) -> None:
        """Разбитый --More--, перезапись \\r и строки с '>'/'#' внутри вывода не обрывают CLI-команду."""
        page_idx = {"n": 0}

        def _edge_cisco_handler(data: str, peer: _DuplexTelnetPeer) -> None:
            if data == " ":
                page_idx["n"] += 1
                peer.push("\r        \rinterface Gi0/2\r\n# trailing comment\r\nCoreSW01# ")
                return
            cmd = data.strip()
            if cmd == "show xml":
                page_idx["n"] = 0
                peer.push("CoreSW01# show xml\r\n<config>\r\n# header\r\ninterface Gi0/1\r\n--Mo")
                peer.push("re--")

        peer = _DuplexTelnetPeer(_edge_cisco_handler)
        telnet_mock = MagicMock()
        telnet_mock.open_connection = MagicMock(
            side_effect=lambda **kw: asyncio.sleep(0, result=peer.make_reader_writer())
        )

        cfg = ConnectionConfig(
            transport="telnet",
            host="edge-sw01",
            timeout=3.0,
            options={"shell_mode": "cli", "profile": "cisco", "pagination": True},
        )
        with patch("uniconn.transports._telnet.telnetlib3", telnet_mock):
            transport = TelnetTransport(cfg)
            await transport.connect()
            try:
                res = await transport.run("show xml")
                assert res.ok
                assert res.stdout == "<config>\n# header\ninterface Gi0/1\ninterface Gi0/2\n# trailing comment"
                assert "\n\n" not in res.stdout
                assert peer.sent.count(" ") == 1
            finally:
                await transport.disconnect()


def test_telnet_clean_posix_output_strips_prompt_and_ps2_echo() -> None:
    """_clean_posix_output удаляет эхо wrapped-команды с промптом и PS2 '>' продолжением."""
    transport = TelnetTransport(ConnectionConfig(transport="telnet", host="t1"))
    wrapped = "echo hi\nprintf '\\n__UNICONN_0123456789ab__%d\\n' $?\n"
    raw = "user@box:~$ echo hi\r\n> printf '\\n__UNICONN_0123456789ab__%d\\n' $?\r\nhello\r\n"
    assert transport._clean_posix_output(raw, "echo hi", wrapped, strip_ansi=False) == "hello"
