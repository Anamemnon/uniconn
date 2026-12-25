# tests/unit/core/test_expect.py
"""Unit-тесты для декларативного expect() поверх ShellSession, Local PTY и SerialTransport."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import SecretStr

from uniconn import Connection, ConnectionConfig, ShellSession, TimeoutError
from uniconn.transports._serial import SerialTransport


class FakeInteractiveProcess:
    """Фейковый интерактивный процесс без POSIX-маркеров (имитация Cisco IOS / fdisk / прошивальщика)."""

    def __init__(self, script_steps: list[tuple[str, str]], initial_banner: str = "") -> None:
        self._steps = list(script_steps)
        self._queue: asyncio.Queue[str] = asyncio.Queue()
        self.written: list[str] = []
        self.returncode: int | None = None
        if initial_banner:
            self._queue.put_nowait(initial_banner)

        self.stdin = MagicMock()
        self.stdin.write = MagicMock(side_effect=self._on_write)
        self.stdin.drain = AsyncMock()
        self.stdin.close = MagicMock()

        self.stdout = MagicMock()
        self.stdout.read = AsyncMock(side_effect=self._on_read)

    def _on_write(self, data: str) -> None:
        self.written.append(data)
        for idx, (expected_in, reply_out) in enumerate(self._steps):
            if expected_in in data:
                self._steps.pop(idx)
                self._queue.put_nowait(reply_out)
                break

    async def _on_read(self, _n: int = 4096) -> str:
        return await self._queue.get()

    def close(self) -> None:
        self.returncode = 0

    async def wait_closed(self) -> None:
        self.returncode = 0


class TestDeclarativeExpect:
    """Тесты декларативного expect() для интерактивных CLI и сетевого оборудования."""

    @pytest.mark.asyncio
    async def test_shell_session_expect_with_secret_and_final_prompt(self) -> None:
        """ShellSession.expect() автоматически отвечает на промпты и поддерживает SecretStr."""
        proc = FakeInteractiveProcess(
            script_steps=[
                ("sysupgrade firmware.bin\n", "Proceed with flash? [y/N]: "),
                ("y\n", "Password: "),
                ("superSecret!\n", "Flashing 100%...\nRouter# "),
            ]
        )
        session = ShellSession(proc, host="router.local", default_timeout=5.0)
        res = await session.expect(
            "sysupgrade firmware.bin",
            patterns={
                r"\[y/N\]:": "y\n",
                r"Password:": SecretStr("superSecret!\n"),
            },
            final_prompt=r"Router#\s*$",
        )
        assert res.ok
        assert "Flashing 100%..." in res.stdout
        assert "Router#" in res.stdout
        assert proc.written == ["sysupgrade firmware.bin\n", "y\n", "superSecret!\n"]

    @pytest.mark.asyncio
    async def test_shell_session_expect_without_final_prompt_settles(self) -> None:
        """Если final_prompt не задан, expect() завершается после срабатывания всех паттернов."""
        proc = FakeInteractiveProcess(
            script_steps=[
                ("fdisk /dev/sda\n", "Command (m for help): "),
                ("p\n", "Disk /dev/sda: 100 GiB\nCommand (m for help): "),
                ("q\n", "Exiting fdisk.\n"),
            ]
        )
        session = ShellSession(proc, host="storage-node", default_timeout=2.0)
        res = await session.expect(
            "fdisk /dev/sda",
            patterns={
                r"Command \(m for help\):": "p\n",
                r"Disk /dev/sda:[^\n]*\nCommand \(m for help\):": "q\n",
            },
            final_prompt=None,
        )
        assert res.ok
        assert "Disk /dev/sda: 100 GiB" in res.stdout
        assert "Exiting fdisk." in res.stdout

    @pytest.mark.asyncio
    async def test_shell_session_expect_timeout_raises(self) -> None:
        """При непоявлении ожидаемого промпта expect() выбрасывает TimeoutError и шлёт Ctrl-C."""
        proc = FakeInteractiveProcess(
            script_steps=[
                ("hang_cmd\n", "Waiting forever...\n"),
            ]
        )
        session = ShellSession(proc, host="switch-01", default_timeout=0.2)
        with pytest.raises(TimeoutError, match="Expect dialog timed out"):
            await session.expect(
                "hang_cmd",
                patterns={r"NeverMatches:": "yes\n"},
                final_prompt=r"Switch#",
                timeout=0.15,
            )
        assert "\x03" in proc.written

    @pytest.mark.asyncio
    async def test_connection_expect_local_pty_and_sync_parity(self) -> None:
        """Connection.expect() и SyncConnection.expect() работают поверх реального Local PTY."""
        py_cmd = (
            "python3 -u -c \""
            "a = input('Confirm [y/N]: '); "
            "b = input('Code: '); "
            "print('DONE:' + a + ':' + b)"
            "\""
        )
        async with Connection.from_uri("local://") as conn:
            res = await conn.expect(
                py_cmd,
                patterns={
                    r"Confirm \[y/N\]:": "y\n",
                    r"Code:": "42\n",
                },
                final_prompt=r"DONE:y:42",
                timeout=5.0,
            )
            assert res.ok
            assert "DONE:y:42" in res.stdout

        def _check_sync_expect() -> None:
            with Connection.from_uri("local://").to_sync() as sync_conn:
                res_sync = sync_conn.expect(
                    py_cmd,
                    patterns={
                        r"Confirm \[y/N\]:": "y\n",
                        r"Code:": "99\n",
                    },
                    final_prompt=r"DONE:y:99",
                    timeout=5.0,
                )
                assert res_sync.ok
                assert "DONE:y:99" in res_sync.stdout

        await asyncio.to_thread(_check_sync_expect)

    @pytest.mark.asyncio
    async def test_serial_transport_open_shell_and_expect(self) -> None:
        """SerialTransport.open_shell() позволяет выполнять интерактивный expect() поверх UART."""
        cfg = ConnectionConfig(transport="serial", host="/dev/ttyUSB0")
        transport = SerialTransport(cfg)
        transport._connected = True

        reader = MagicMock()
        queue: asyncio.Queue[bytes] = asyncio.Queue()

        writer = MagicMock()

        def _on_serial_write(data: bytes) -> None:
            text = data.decode("utf-8")
            if "AT+CPIN?" in text:
                queue.put_nowait(b"+CPIN: SIM PIN\r\nEnter PIN: ")
            elif "1234" in text:
                queue.put_nowait(b"\r\nOK\r\n")

        writer.write = MagicMock(side_effect=_on_serial_write)
        writer.drain = AsyncMock()
        writer.close = MagicMock()

        async def _serial_read(_n: int = 4096) -> bytes:
            return await queue.get()

        reader.read = AsyncMock(side_effect=_serial_read)
        transport._reader = reader
        transport._writer = writer

        conn = Connection.from_config(cfg)
        conn._transport = transport

        res = await conn.expect(
            "AT+CPIN?",
            patterns={r"Enter PIN:": "1234\r\n"},
            final_prompt=r"OK",
            line_ending="\r\n",
            timeout=2.0,
        )
        assert res.ok
        assert "+CPIN: SIM PIN" in res.stdout
        assert "OK" in res.stdout

    @pytest.mark.asyncio
    async def test_zero_width_patterns_do_not_spin_indefinitely(self) -> None:
        """Zero-width регулярные выражения (^, a*, \\b) срабатывают без бесконечного цикла."""
        for empty_case in (False, True):
            conn = Connection.from_dict({"transport": "ssh", "host": "expect-node"})
            conn._transport._connected = True  # type: ignore[attr-defined]
            written: list[bytes] = []

            fake_proc = MagicMock()
            fake_proc.stdin = MagicMock()
            fake_proc.stdin.write = MagicMock(
                side_effect=lambda data, buf=written: buf.append(
                    data.encode() if isinstance(data, str) else bytes(data)
                )
            )
            fake_proc.stdin.drain = AsyncMock()
            fake_proc.stdout = MagicMock()
            chunks = [b"DONE\n"] if empty_case else [b"banner ", b"DONE\n"]
            fake_proc.stdout.read = AsyncMock(side_effect=[*chunks, b""])
            fake_proc.stderr = MagicMock()
            fake_proc.stderr.read = AsyncMock(return_value=b"")
            fake_proc.close = MagicMock()
            fake_proc.wait_closed = AsyncMock()
            conn._transport.open_shell = AsyncMock(return_value=fake_proc)  # type: ignore[attr-defined]

            res = await conn.expect(
                "probe",
                patterns={r"^": "A\n", r"a*": "B\n", r"\b": "C\n"},
                final_prompt=r"DONE",
                timeout=1.5,
            )
            assert res.ok
            assert "DONE" in res.stdout
            assert written.count(b"A\n") <= 1
            assert written.count(b"B\n") <= 1
            assert written.count(b"C\n") <= 1
