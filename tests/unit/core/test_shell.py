# tests/unit/core/test_shell.py
"""Unit-тесты для PTY shell (ShellSession, SSHTransport.open_shell, Connection.open_shell)."""

from __future__ import annotations

import asyncio
import re
from unittest.mock import AsyncMock, MagicMock, patch

try:
    import pytest
except ImportError:
    pytest = None  # type: ignore[assignment]

from uniconn.config.models import ConnectionConfig
from uniconn.core.connection import Connection
from uniconn.exceptions import ConnectionError, TimeoutError
from uniconn.result import Result
from uniconn.shell.session import ShellSession
from uniconn.transports._local import LocalTransport
from uniconn.transports._serial import SerialTransport
from uniconn.transports._ssh import SSHTransport
from uniconn.transports._telnet import TelnetTransport
from uniconn.transports.bmc._ipmi import IPMITransport


class FakeShellProcess:
    """Фейковый asyncssh PTY-процесс с эмуляцией stateful оболочки (cwd и env)."""

    def __init__(self, echo_commands: bool = False) -> None:
        """Инициализировать фейковый процесс оболочки."""
        self.cwd = "/home/user"
        self.env: dict[str, str] = {}
        self.echo_commands = echo_commands
        self.returncode: int | None = None
        self.exit_status: int | None = None
        self.terminated = False
        self.closed = False
        self.term_size = (80, 24)
        self.written_chunks: list[str] = []
        self._out_queue: asyncio.Queue[str] = asyncio.Queue()

        self.stdin = MagicMock()
        self.stdin.write = MagicMock(side_effect=self._on_stdin_write)
        self.stdin.drain = AsyncMock()

        self.stdout = MagicMock()
        self.stdout.read = AsyncMock(side_effect=self._on_stdout_read)

    def _on_stdin_write(self, text: str) -> None:
        self.written_chunks.append(text)
        stripped = text.strip()
        if stripped in ("", "\x03", "exit", "export PS1=''; stty -echo"):
            return

        # Парсим обёрнутую команду вида: {cmd}\nprintf '\n__UNICONN_{uuid}__%d\n' $?
        m = re.match(
            r"^(.*)(?:\nprintf\s+'\\n|;\s*echo\s+\"\\n)(__UNICONN_[a-f0-9]+__)(?:%d\\n'\s+\$\?|\$\?\")$",
            stripped,
            re.DOTALL,
        )
        if not m:
            return
        cmd, marker_prefix = m.group(1).strip(), m.group(2)

        output, exit_code = self._eval_command(cmd)
        prefix = f"{stripped}\r\n" if self.echo_commands else ""
        payload = f"{prefix}{output}\n{marker_prefix}{exit_code}\n"
        self._out_queue.put_nowait(payload)

    def _eval_command(self, cmd: str) -> tuple[str, int]:
        if cmd.startswith("cd "):
            target = cmd[3:].strip()
            self.cwd = target
            return "", 0
        if cmd == "pwd":
            return self.cwd, 0
        if cmd.startswith("export "):
            assignment = cmd[7:].strip()
            if "=" in assignment:
                k, v = assignment.split("=", 1)
                self.env[k.strip()] = v.strip().strip("'\"")
            return "", 0
        if cmd.startswith("echo $"):
            var_name = cmd[6:].strip()
            return self.env.get(var_name, ""), 0
        if cmd.startswith("echo "):
            return cmd[5:].strip().strip("'\""), 0
        if cmd == "false":
            return "error occurred", 127
        return f"ran:{cmd}", 0

    async def _on_stdout_read(self, _n: int = 4096) -> str:
        if self.returncode is not None:
            return ""
        return await self._out_queue.get()

    def change_terminal_size(self, cols: int, rows: int) -> None:
        """Обновить размер терминала."""
        self.term_size = (cols, rows)

    def terminate(self) -> None:
        """Терминировать процесс."""
        self.terminated = True
        self.returncode = -15

    def close(self) -> None:
        """Закрыть канал процесса."""
        self.closed = True


class TestShellSessionExecute:
    """Тесты выполнения команд и маркерного протокола в ShellSession."""

    @pytest.mark.asyncio
    async def test_execute_returns_result_and_parses_exit_code(self):
        """execute() возвращает корректный Result и парсит exit_code из маркера."""
        proc = FakeShellProcess()
        session = ShellSession(proc, host="node1", session_uuid="abc123def456")

        res_ok = await session.execute("echo hello world")
        assert res_ok.ok
        assert res_ok.exit_code == 0
        assert res_ok.stdout == "hello world"
        assert res_ok.stderr == ""
        assert res_ok.command == "echo hello world"
        assert res_ok.host == "node1"

        res_fail = await session.execute("false")
        assert not res_fail.ok
        assert res_fail.exit_code == 127
        assert res_fail.stdout == "error occurred"

    @pytest.mark.asyncio
    async def test_statefulness_cd_and_export(self):
        """Состояние (cd, export) сохраняется между вызовами execute()."""
        proc = FakeShellProcess()
        session = ShellSession(proc, host="node1")

        await session.execute("cd /tmp")
        pwd_res = await session.execute("pwd")
        assert pwd_res.stdout == "/tmp"

        await session.execute("export X=1")
        env_res = await session.execute("echo $X")
        assert env_res.stdout == "1"

    @pytest.mark.asyncio
    async def test_echo_fallback_strips_echoed_command(self):
        """Если stty -echo не сработал и команда продублировалась, первая строка срезается."""
        proc = FakeShellProcess(echo_commands=True)
        session = ShellSession(proc, host="node1")

        res = await session.execute("pwd")
        assert res.stdout == "/home/user"
        assert res.exit_code == 0

    @pytest.mark.asyncio
    async def test_uuid_marker_does_not_collide_with_similar_output(self):
        """Маркер с UUID не ломается на выводе, содержащем похожий текст с другим UUID."""
        proc = FakeShellProcess()
        session = ShellSession(proc, host="node1", session_uuid="realuuid0001")
        captured_token: list[str] = []

        def _capture_write(text: str) -> None:
            m = re.search(r"(__UNICONN_[A-Za-z0-9]+__)", text)
            if m:
                captured_token.append(m.group(1))

        proc.stdin.write = MagicMock(side_effect=_capture_write)
        read_idx = 0

        async def _fake_read(_n: int = 4096) -> str:
            nonlocal read_idx
            read_idx += 1
            if read_idx == 1:
                return "line1\n__UNICONN_fakeuuid9999__99\nline2"
            return f"\n{captured_token[-1]}0\n"

        proc.stdout.read = AsyncMock(side_effect=_fake_read)

        res = await session.execute("cat tricky.txt")
        assert res.exit_code == 0
        assert "__UNICONN_fakeuuid9999__99" in res.stdout
        assert "line2" in res.stdout

    @pytest.mark.asyncio
    async def test_execute_timeout_sends_ctrl_c_and_raises(self):
        r"""Таймаут execute() отправляет Ctrl-C (\x03) и бросает uniconn.TimeoutError."""
        proc = FakeShellProcess()

        async def slow_read(_n: int = 4096) -> str:
            await asyncio.sleep(5.0)
            return ""

        proc.stdout.read = AsyncMock(side_effect=slow_read)
        session = ShellSession(proc, host="node1", default_timeout=0.05)

        with pytest.raises(TimeoutError, match="timed out"):
            await session.execute("sleep 100", timeout=0.05)

        assert "\x03" in proc.written_chunks

    @pytest.mark.asyncio
    async def test_process_death_raises_connection_error(self):
        """Смерть процесса (EOF или returncode != None) бросает ConnectionError."""
        proc = FakeShellProcess()
        proc.stdout.read = AsyncMock(return_value="")  # EOF
        session = ShellSession(proc, host="node1")

        with pytest.raises(ConnectionError, match="closed stdout unexpectedly"):
            await session.execute("uptime")

        assert not session.is_alive

        # Следующий execute() также бросает ConnectionError
        with pytest.raises(ConnectionError, match="closed or terminated"):
            await session.execute("uptime")

    @pytest.mark.asyncio
    async def test_parallel_execute_serialized_by_lock(self):
        """Параллельные вызовы execute() в одной сессии сериализуются через lock."""
        proc = FakeShellProcess()
        session = ShellSession(proc, host="node1", session_uuid="lockuuid1234")

        order: list[str] = []
        last_token: list[str] = []

        def custom_write(text: str) -> None:
            m = re.search(r"(__UNICONN_[A-Za-z0-9]+__)", text)
            if m:
                last_token.append(m.group(1))
            if "cmd1" in text:
                order.append("write_cmd1")
            elif "cmd2" in text:
                order.append("write_cmd2")

        async def custom_read(_n: int = 4096) -> str:
            await asyncio.sleep(0.03)
            if len(order) == 1:
                order.append("read_cmd1")
                return f"out1\n{last_token[-1]}0\n"
            order.append("read_cmd2")
            return f"out2\n{last_token[-1]}0\n"

        proc.stdin.write = MagicMock(side_effect=custom_write)
        proc.stdout.read = AsyncMock(side_effect=custom_read)

        r1, r2 = await asyncio.gather(
            session.execute("cmd1"),
            session.execute("cmd2"),
        )
        assert r1.stdout == "out1"
        assert r2.stdout == "out2"
        # cmd2 не должна отправляться в stdin, пока не прочитан маркер cmd1
        assert order == ["write_cmd1", "read_cmd1", "write_cmd2", "read_cmd2"]

    @pytest.mark.asyncio
    async def test_low_level_send_receive_resize_and_close(self):
        """Низкоуровневые методы send(), receive(), resize() и close()."""
        proc = FakeShellProcess()
        proc._out_queue.put_nowait("custom prompt> ")
        session = ShellSession(proc, host="node1")

        async with session as s:
            assert s is session
            assert s.is_alive
            await s.send("raw input\n")
            assert "raw input\n" in proc.written_chunks

            out = await s.receive(timeout=1.0)
            assert out == "custom prompt> "

            await s.resize(120, 40)
            assert proc.term_size == (120, 40)

        assert not session.is_alive
        assert proc.terminated
        assert "\x03" in proc.written_chunks
        assert "exit\n" in proc.written_chunks


class TestTransportsOpenShell:
    """Тесты open_shell() на уровне транспортов и Connection."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "transport_cls,transport_name",
        [
            (IPMITransport, "ipmi"),
        ],
    )
    async def test_unsupported_transports_raise_not_implemented(
        self, transport_cls, transport_name
    ):
        """IPMI бросает NotImplementedError при open_shell()."""
        config = ConnectionConfig(transport=transport_name, host="localhost")
        transport = transport_cls(config)
        with pytest.raises(NotImplementedError, match="open_shell not supported"):
            await transport.open_shell()

    @pytest.mark.asyncio
    async def test_local_and_telnet_open_shell_not_connected_raises(self):
        """LocalTransport, TelnetTransport и SerialTransport без connect() бросают ConnectionError."""
        local_transport = LocalTransport(
            ConnectionConfig(transport="local", host="localhost")
        )
        with pytest.raises(ConnectionError, match="not connected"):
            await local_transport.open_shell()

        telnet_transport = TelnetTransport(
            ConnectionConfig(transport="telnet", host="localhost")
        )
        with pytest.raises(ConnectionError, match="not connected"):
            await telnet_transport.open_shell()

        serial_transport = SerialTransport(
            ConnectionConfig(transport="serial", host="/dev/ttyUSB0")
        )
        with pytest.raises(ConnectionError, match="not connected"):
            await serial_transport.open_shell()

    @pytest.mark.posix_only
    @pytest.mark.asyncio
    async def test_local_open_shell_stateful_session(self, tmp_path):
        """Connection('local://').open_shell() создаёт рабочую stateful сессию."""
        async with Connection.from_uri("local://") as conn:
            async with await conn.open_shell() as shell:
                await shell.execute(f"cd {tmp_path}")
                pwd_res = await shell.execute("pwd")
                from pathlib import Path

                assert Path(pwd_res.text).resolve() == tmp_path.resolve()

                await shell.execute("export LOCAL_SHELL_VAR=hello_v060")
                env_res = await shell.execute("echo $LOCAL_SHELL_VAR")
                assert env_res.text == "hello_v060"

                await shell.resize(132, 43)

    @pytest.mark.asyncio
    async def test_telnet_open_shell_adapter(self):
        """TelnetTransport.open_shell() возвращает адаптер поверх reader/writer."""
        config = ConnectionConfig(transport="telnet", host="10.0.0.5")
        transport = TelnetTransport(config)
        transport._connected = True
        transport._reader = MagicMock()
        transport._writer = MagicMock()

        proc = await transport.open_shell(term_size=(100, 30))
        assert proc.term_size == (100, 30)
        proc.change_terminal_size(120, 40)
        assert proc.term_size == (120, 40)

        await transport.disconnect()
        assert proc.terminated
        assert proc.closed

    @pytest.mark.asyncio
    async def test_ssh_open_shell_not_connected_raises(self):
        """SSHTransport.open_shell() без connect() бросает ConnectionError."""
        config = ConnectionConfig(transport="ssh", host="example.com")
        with patch("uniconn.transports._ssh.asyncssh", MagicMock()):
            transport = SSHTransport(config)
            with pytest.raises(ConnectionError, match="not connected"):
                await transport.open_shell()

    @pytest.mark.asyncio
    async def test_ssh_disconnect_terminates_active_shell_processes(self):
        """SSHTransport.disconnect() терминирует все открытые shell-процессы."""
        mock_asyncssh = MagicMock()
        conn = MagicMock()
        conn.close = MagicMock()
        conn.wait_closed = AsyncMock()
        proc1 = FakeShellProcess()
        proc2 = FakeShellProcess()
        conn.create_process = AsyncMock(side_effect=[proc1, proc2])
        mock_asyncssh.connect = AsyncMock(return_value=conn)

        config = ConnectionConfig(transport="ssh", host="example.com")
        with patch("uniconn.transports._ssh.asyncssh", mock_asyncssh):
            transport = SSHTransport(config)
            await transport.connect()

            p1 = await transport.open_shell()
            p2 = await transport.open_shell(term_type="vt100", term_size=(100, 30))
            assert p1 is proc1
            assert p2 is proc2

            await transport.disconnect()

        assert proc1.terminated
        assert proc2.terminated
        assert proc1.closed
        assert proc2.closed

    @pytest.mark.asyncio
    async def test_connection_open_shell_lazy_connect_and_multiple_sessions(self):
        """Connection.open_shell() делает lazy connect, поддерживает несколько сессий и run()."""
        proc1 = FakeShellProcess()
        proc2 = FakeShellProcess()

        transport = AsyncMock()
        transport.name = "ssh"
        transport.is_connected = False

        async def do_connect():
            transport.is_connected = True

        transport.connect = AsyncMock(side_effect=do_connect)
        transport.disconnect = AsyncMock()
        transport.open_shell = AsyncMock(side_effect=[proc1, proc2])
        transport.run = AsyncMock(
            return_value=Result(
                exit_code=0,
                stdout="from_run",
                stderr="",
                duration=0.05,
                command="uptime",
                host="example.com",
            )
        )

        config = ConnectionConfig(transport="ssh", host="example.com")
        conn = Connection(transport, config)

        # Lazy connect при вызове open_shell без предварительного connect
        s1 = await conn.open_shell()
        transport.connect.assert_awaited_once()
        assert "export PS1=''; stty -echo\n" in proc1.written_chunks

        # Вторая независимая shell-сессия на том же подключении (без реконнекта)
        s2 = await conn.open_shell(term_type="vt100", term_size=(120, 40))
        assert transport.connect.await_count == 1

        await s1.execute("cd /var")
        await s2.execute("cd /opt")

        assert (await s1.execute("pwd")).stdout == "/var"
        assert (await s2.execute("pwd")).stdout == "/opt"

        # Переключение на обычный run() на том же подключении без реконнекта
        run_res = await conn.run("uptime")
        assert run_res.stdout == "from_run"
        assert transport.connect.await_count == 1

        await s1.close()
        await s2.close()
        await conn.close()


@pytest.mark.asyncio
async def test_posix_marker_comments_bg_literal_newlines_and_split_utf8() -> None:
    """Комментарии, '&', литеральный '\\n' и разрыв UTF-8 чанков обрабатываются корректно."""
    import asyncio
    import re
    from unittest.mock import AsyncMock, MagicMock

    conn = Connection.from_dict({"transport": "ssh", "host": "shell-utf8"})
    conn._transport._connected = True  # type: ignore[attr-defined]
    written: list[bytes] = []
    out_queue: asyncio.Queue[bytes] = asyncio.Queue()

    utf8_text = "Привет 🚀 line1\\nline2"
    utf8_bytes = utf8_text.encode("utf-8")
    split_at = 4  # разрыв посередине кириллического/эмодзи символа

    def _on_write(data: str | bytes) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        written.append(raw)
        match = re.search(rb"__UNICONN_([A-Za-z0-9_]+)__", raw)
        if match:
            marker = match.group(1)
            if len(written) == 1:
                out_queue.put_nowait(utf8_bytes[:split_at])
                out_queue.put_nowait(utf8_bytes[split_at:])
            else:
                out_queue.put_nowait(b"bg-started")
            out_queue.put_nowait(b"\n__UNICONN_" + marker + b"__0\n")

    async def _queue_read(_n: int = 65536) -> bytes:
        return await out_queue.get()

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock(side_effect=_on_write)
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(side_effect=_queue_read)
    fake_proc.stderr = MagicMock()
    fake_proc.stderr.read = AsyncMock(return_value=b"")
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()
    conn._transport.open_shell = AsyncMock(return_value=fake_proc)  # type: ignore[attr-defined]

    session = await conn.open_shell()
    written.clear()
    try:
        res1 = await session.execute("echo hi # comment with hash")
        assert res1.exit_code == 0
        assert utf8_text in res1.stdout
        assert "\ufffd" not in res1.stdout
        assert "line1\\nline2" in res1.stdout
        assert "# comment with hash\nprintf " in written[0].decode("utf-8")

        res2 = await session.execute("sleep 1 &")
        assert res2.exit_code == 0
        assert "sleep 1 &\nprintf " in written[1].decode("utf-8")
    finally:
        await session.close()


@pytest.mark.asyncio
async def test_resync_runs_before_next_command_after_cancellation() -> None:
    """Отмена ожидания выставляет _needs_resync=True и синхронизация идёт ДО следующей команды."""
    import asyncio
    import re
    from unittest.mock import AsyncMock, MagicMock

    conn = Connection.from_dict({"transport": "ssh", "host": "shell-resync"})
    conn._transport._connected = True  # type: ignore[attr-defined]
    written: list[bytes] = []
    read_started = asyncio.Event()
    unblock = asyncio.Event()

    async def _blocking_or_queued_read(_n: int = 65536) -> bytes:
        if not unblock.is_set():
            read_started.set()
            await asyncio.sleep(5.0)
        return _next_responses.pop(0) if _next_responses else b""

    _next_responses: list[bytes] = []

    def _on_write(data: str | bytes) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        written.append(raw)
        if unblock.is_set():
            match = re.search(rb"__UNICONN_([A-Za-z0-9_]+)__", raw)
            if match:
                marker = match.group(1)
                if b"\n:\n" in b"\n" + raw:
                    _next_responses.append(b"__UNICONN_" + marker + b"__0\n")
                else:
                    _next_responses.append(b"clean-after-resync\n__UNICONN_" + marker + b"__0\n")

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock(side_effect=_on_write)
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(side_effect=_blocking_or_queued_read)
    fake_proc.stderr = MagicMock()
    fake_proc.stderr.read = AsyncMock(return_value=b"")
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()
    conn._transport.open_shell = AsyncMock(return_value=fake_proc)  # type: ignore[attr-defined]

    session = await conn.open_shell()
    session._needs_resync = False
    written.clear()
    read_started.clear()
    try:
        task = asyncio.create_task(session.execute("slow-cmd", timeout=5.0))
        await read_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert session._needs_resync is True
        unblock.set()
        res = await session.execute("pwd", timeout=2.0)
        assert res.exit_code == 0
        assert "clean-after-resync" in res.stdout
        decoded = [w.decode("utf-8") for w in written]
        assert len(decoded) >= 4
        assert decoded[0].startswith("slow-cmd\n")
        assert decoded[1] == "\x03"
        assert decoded[2].lstrip("\n").startswith(":\n")
        assert decoded[3].startswith("pwd\n")
    finally:
        await session.close()


@pytest.mark.asyncio
async def test_shell_session_execute_list_command() -> None:
    """ShellSession.execute() принимает список аргументов и экранирует их через shlex.join."""
    proc = MagicMock()
    proc.returncode = None
    proc.exit_status = None
    proc.stdin = MagicMock()
    proc.stdout = MagicMock()

    written: list[str] = []
    proc.stdin.write.side_effect = lambda data: written.append(data)

    async def _reply_with_nonce(_n: int = 4096) -> str:
        m = re.search(r"(__UNICONN_[A-Za-z0-9]+__)", written[-1])
        assert m is not None
        return f"hello world\n{m.group(1)}0\n"

    proc.stdout.read = AsyncMock(side_effect=_reply_with_nonce)

    session = ShellSession(proc=proc, host="testhost", session_uuid="fixeduuid")
    result = await session.execute(["echo", "hello world"])

    assert result.ok
    assert result.stdout == "hello world"
    assert result.command == "echo 'hello world'"
    assert re.fullmatch(
        r"echo 'hello world'\nprintf '\\n__UNICONN_fixeduuid[a-f0-9]{8}__%d\\n' \$\?\n",
        written[-1],
    )


def test_marker_protocol_wrap_search_and_clean() -> None:
    """Проверка PosixMarkerProtocol: wrap_command, search и clean_output."""
    from uniconn.shell.marker_protocol import PosixMarkerProtocol

    marker = PosixMarkerProtocol()
    wrapped = marker.wrap_command("ls -la")
    assert marker.uuid in wrapped
    sample_buf = f"ls -la\nfile1\n__UNICONN_{marker.uuid}__0\n"
    match = marker.search(sample_buf)
    assert match is not None
    assert int(match.group(1)) == 0
    cleaned = marker.clean_output("ls -la\nfile1\n", "ls -la", wrapped)
    assert cleaned == "file1"


@pytest.mark.asyncio
async def test_shell_session_non_posix_and_resync_after_timeout() -> None:
    """ShellSession с shell_type='network' не шлёт export PS1, а после таймаута сбрасывает устаревший буфер."""
    proc = MagicMock()
    proc.returncode = None
    proc.exit_status = None
    written: list[str] = []
    proc.stdin = MagicMock()
    proc.stdin.write = MagicMock(side_effect=lambda s: written.append(s))
    proc.stdin.drain = AsyncMock()
    proc.close = MagicMock()
    proc.terminate = MagicMock()
    proc.wait_closed = AsyncMock()

    net_session = ShellSession(proc, host="sw1", shell_type="cisco_ios")
    await net_session.initialize()
    assert not any("export PS1" in w for w in written)

    posix_session = ShellSession(proc, host="srv1", session_uuid="sync1234", default_timeout=0.05)
    call_idx = 0

    async def fake_read(_n: int = 4096) -> str:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            await asyncio.Event().wait()
            return "stale slow output\n"
        m = re.search(r"(__UNICONN_[A-Za-z0-9]+__)", written[-1])
        assert m is not None
        tok = m.group(1)
        if call_idx == 2:
            return f"stale residual chunk\n{tok}0\n"
        return f"fresh_ok\n{tok}0\n"

    proc.stdout = MagicMock()
    proc.stdout.read = AsyncMock(side_effect=fake_read)

    with pytest.raises(TimeoutError):
        await posix_session.execute("slow_cmd", timeout=0.05)
    assert posix_session._needs_resync is True

    res2 = await posix_session.execute("echo fresh_ok", timeout=1.0)
    assert res2.stdout == "fresh_ok"
    assert "stale residual chunk" not in res2.stdout


@pytest.mark.fuzz
def test_fuzz_posix_marker_protocol_extracts_exact_exit_code() -> None:
    """PosixMarkerProtocol корректно выделяет маркер и код возврата из произвольного вывода."""
    from hypothesis import given, settings
    from hypothesis import strategies as st

    from uniconn.shell.marker_protocol import PosixMarkerProtocol

    @settings(max_examples=80, deadline=None)
    @given(
        body=st.text(
            alphabet=st.characters(blacklist_characters="\r\x00"),
            min_size=0,
            max_size=120,
        ),
        exit_code=st.integers(min_value=0, max_value=255),
    )
    def _run_case(body: str, exit_code: int) -> None:
        proto = PosixMarkerProtocol()
        wrapped = proto.wrap_command("echo test")
        assert proto.uuid in wrapped

        simulated_output = f"{wrapped}{body}\n__UNICONN_{proto.uuid}__{exit_code}\n"
        match = proto.search(simulated_output)
        assert match is not None
        assert int(match.group(1)) == exit_code

        cleaned = proto.clean_output(simulated_output[: match.start()], "echo test", wrapped)
        assert f"__UNICONN_{proto.uuid}__" not in cleaned

    _run_case()


@pytest.mark.asyncio
async def test_shell_marker_ansi_buffer_limit_and_sensitive_timeout() -> None:
    """PosixMarkerProtocol requires trailing newline, strips ANSI, ExpectStateMachine limits buffer, sensitive hides tail."""
    from uniconn.exceptions import ExecutionError
    from uniconn.shell.expect_engine import ExpectStateMachine
    from uniconn.shell.marker_protocol import PosixMarkerProtocol

    proto = PosixMarkerProtocol(session_uuid="abc123")
    # Split multi-digit exit code without trailing newline does not match prematurely
    assert proto.search("__UNICONN_abc123__12") is None
    # Literal backslash-n is NOT consumed as a newline separator
    m = proto.search(r"prefix\n__UNICONN_abc123__0" + "\n")
    assert m is not None and m.group(0).startswith("__UNICONN_")

    assert PosixMarkerProtocol.clean_output("\x1b[32mgreen\x1b[0m\r\nline2\r", "cmd", "cmd", strip_ansi=True) == (
        "green\nline2"
    )

    sm = ExpectStateMachine(final_prompt="NEVER", max_buffer_bytes=10)
    with pytest.raises(ExecutionError, match="buffer exceeded"):
        await sm.run_dialog(
            initial_buffer="",
            send_fn=AsyncMock(),
            read_chunk_fn=AsyncMock(return_value="0123456789abcdef"),
            is_alive_fn=lambda: True,
            mark_closed_fn=lambda: None,
            effective_timeout=1.0,
            cmd_for_error="cmd",
            host="h1",
        )

    proc = FakeShellProcess()
    call_count = 0

    async def _slow_secret_read(_n: int = 4096) -> str:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return "SECRET_TAIL_999"
        await asyncio.sleep(2.0)
        return ""

    proc.stdout.read = AsyncMock(side_effect=_slow_secret_read)
    session = ShellSession(proc, host="h1")
    with pytest.raises(TimeoutError) as exc_info:
        await session.expect("login", patterns={"pw:": "x"}, timeout=0.05, sensitive=True)
    assert "SECRET_TAIL_999" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_shell_resync_keeps_flag_when_alive_and_logs_debug(caplog: pytest.LogCaptureFixture) -> None:
    """_resync_after_timeout оставляет _needs_resync=True при живом PTY и сбое drain, сбрасывает при мёртвом."""
    proc = FakeShellProcess()
    session = ShellSession(proc, host="h-resync")
    session._needs_resync = True
    session._drain_sync_marker = AsyncMock(side_effect=OSError("drain failed"))  # type: ignore[method-assign]

    with caplog.at_level("DEBUG"):
        await session._resync_after_timeout()
    assert session._needs_resync is True
    assert any("Shell resync after timeout failed" in r.message for r in caplog.records)

    proc.returncode = 1
    await session._resync_after_timeout()
    assert session._needs_resync is False

