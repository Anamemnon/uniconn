# tests/unit/transports/test_local_transport.py
"""Тесты для LocalTransport"""

import asyncio
import sys
from pathlib import Path

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.transports._local import LocalTransport


@pytest.fixture
def local_transport():
    """Фикстура LocalTransport"""
    config = ConnectionConfig(transport="local", host="localhost")
    return LocalTransport(config)


@pytest.mark.asyncio
async def test_local_transport_name(local_transport):
    """Название транспорта"""
    assert local_transport.name == "local"


@pytest.mark.asyncio
async def test_local_connect_disconnect(local_transport):
    """Подключение и отключение"""
    await local_transport.connect()
    assert local_transport.is_connected is True

    await local_transport.disconnect()
    assert local_transport.is_connected is False


@pytest.mark.asyncio
async def test_local_run_basic_command(local_transport):
    """Выполнение базовой команды"""
    await local_transport.connect()

    result = await local_transport.run("echo hello")

    assert result.exit_code == 0
    assert result.stdout.strip() == "hello"
    assert result.stderr == ""
    assert result.command == "echo hello"
    assert result.host == "localhost"
    assert result.duration >= 0

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_run_with_stderr(local_transport):
    """Команда с выводом в stderr"""
    await local_transport.connect()

    result = await local_transport.run("echo error >&2")

    assert result.exit_code == 0
    assert "error" in result.stderr.strip()

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_run_failing_command(local_transport):
    """Команда с ненулевым exit code"""
    await local_transport.connect()

    result = await local_transport.run("false")

    assert result.exit_code == 1
    assert result.ok is False

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_run_timeout(local_transport):
    """Таймаут выполнения команды"""
    await local_transport.connect()

    cmd = [sys.executable, "-c", "import time; time.sleep(1)"]
    with pytest.raises(asyncio.TimeoutError):
        await local_transport.run(cmd, timeout=0.05)

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_run_with_env(local_transport):
    """Команда с переменными окружения"""
    await local_transport.connect()

    cmd = [sys.executable, "-c", "import os; print(os.environ['MY_VAR'])"]
    result = await local_transport.run(cmd, env={"MY_VAR": "test_value"})
    assert "test_value" in result.stdout.strip()

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_stream(local_transport):
    """Потоковое выполнение"""
    await local_transport.connect()

    lines = []
    async for line in local_transport.stream("echo line1 && echo line2"):
        lines.append(line)

    assert len(lines) == 2
    assert "line1" in lines[0]
    assert "line2" in lines[1]

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_run_multiline_command(local_transport):
    """Многострочная команда"""
    await local_transport.connect()

    result = await local_transport.run("echo -e 'line1\\nline2'")

    assert result.exit_code == 0
    assert "line1" in result.stdout
    assert "line2" in result.stdout

    await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_context_manager(local_transport):
    """Контекстный менеджер"""
    async with local_transport as transport:
        assert transport.is_connected is True
        result = await transport.run("echo test")
        assert result.exit_code == 0

    assert local_transport.is_connected is False


@pytest.mark.asyncio
async def test_local_run_without_connect(local_transport):
    """Выполнение без подключения — должно работать (local не требует подключения)"""
    result = await local_transport.run("echo test")
    assert result.exit_code == 0


@pytest.mark.asyncio
async def test_local_run_with_timeout_parameter(local_transport):
    """Параметр timeout переопределяет дефолтный"""
    await local_transport.connect()

    result = await local_transport.run("echo quick", timeout=5.0)
    assert result.exit_code == 0
    assert result.duration < 5.0

    await local_transport.disconnect()


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_local_open_shell_default_posix(local_transport):
    """LocalTransport.open_shell() на POSIX запускает /bin/sh."""
    await local_transport.connect()
    shell_proc = await local_transport.open_shell()
    try:
        assert shell_proc is not None
        assert shell_proc._proc is not None
        assert shell_proc.shell == "/bin/sh"
        assert shell_proc.returncode is None
    finally:
        shell_proc.terminate()
        await shell_proc.wait_closed()
        await local_transport.disconnect()


@pytest.mark.windows_only
@pytest.mark.asyncio
async def test_local_open_shell_default_windows(local_transport):
    """LocalTransport.open_shell() на Windows запускает cmd.exe или powershell.exe."""
    await local_transport.connect()
    shell_proc = await local_transport.open_shell()
    try:
        assert shell_proc is not None
        assert shell_proc._proc is not None
        cmd_line = shell_proc.shell.lower()
        assert "cmd.exe" in cmd_line or "powershell" in cmd_line or "cmd" in cmd_line
        assert shell_proc.returncode is None
    finally:
        shell_proc.terminate()
        await shell_proc.wait_closed()
        await local_transport.disconnect()


def test_local_prepare_cmd_for_windows(monkeypatch: pytest.MonkeyPatch):
    """LocalTransport._prepare_cmd_for_platform экранирует под Windows."""
    monkeypatch.setattr(sys, "platform", "win32")

    seq_cmd = ["python", "-c", "import sys; print(sys.argv[1])", "hello world"]
    prepared_seq = LocalTransport._prepare_cmd_for_platform(seq_cmd)
    assert '"hello world"' in prepared_seq

    echo_seq = ["echo", "first item"]
    prepared_echo = LocalTransport._prepare_cmd_for_platform(echo_seq)
    assert "first item" in prepared_echo

    posix_quoted_str = "python3 -c 'import sys; print(sys.argv[1])' 'arg with spaces'"
    prepared_str = LocalTransport._prepare_cmd_for_platform(posix_quoted_str)
    assert '"arg with spaces"' in prepared_str
    assert "'" not in prepared_str


def test_local_prepare_cmd_for_posix(monkeypatch: pytest.MonkeyPatch):
    """LocalTransport._prepare_cmd_for_platform экранирует под POSIX."""
    monkeypatch.setattr(sys, "platform", "linux")

    seq_cmd = ["python", "-c", "import sys; print(sys.argv[1])", "hello world"]
    prepared_seq = LocalTransport._prepare_cmd_for_platform(seq_cmd)
    assert "'hello world'" in prepared_seq


@pytest.mark.asyncio
async def test_local_stream_timeout_and_env(local_transport):
    """LocalTransport.stream() соблюдает timeout и объединяет env с os.environ."""
    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

    await local_transport.connect()
    try:
        env_lines = [
            line
            async for line in local_transport.stream(
                [
                    sys.executable,
                    "-c",
                    "import os; print(os.environ['X_STREAM'], 'PATH' in os.environ)",
                ],
                env={"X_STREAM": "ok"},
            )
        ]
        assert env_lines == ["ok True"]

        with pytest.raises(UniconnTimeoutError, match="timed out"):
            async for _ in local_transport.stream(
                [sys.executable, "-c", "import time; time.sleep(2)"],
                timeout=0.05,
            ):
                pass
    finally:
        await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_iter_file_chunks_and_base_fallback(local_transport, tmp_path: Path):
    """LocalTransport.iter_file_chunks читает файл чанками заданного размера."""
    sample = tmp_path / "chunks.bin"
    sample.write_bytes(b"0123456789abcdef")

    await local_transport.connect()
    try:
        chunks = [c async for c in local_transport.iter_file_chunks(str(sample), chunk_size=5)]
        assert chunks == [b"01234", b"56789", b"abcde", b"f"]

        with pytest.raises(ValueError, match="chunk_size"):
            async for _ in local_transport.iter_file_chunks(str(sample), chunk_size=0):
                pass
    finally:
        await local_transport.disconnect()


@pytest.mark.asyncio
async def test_local_transport_and_guest_base_offload_fs_io_via_to_thread(
    local_transport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LocalTransport, HostTempManager и GuestAgentTransportBase выносят локальный FS I/O в asyncio.to_thread."""
    from uniconn import Connection
    from uniconn.exceptions import FileTransferError
    from uniconn.transports.virtualization.guest_base import GuestAgentTransportBase

    orig_to_thread = asyncio.to_thread
    thread_calls = 0

    async def _counting_to_thread(func, /, *args, **kwargs):
        nonlocal thread_calls
        thread_calls += 1
        return await orig_to_thread(func, *args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", _counting_to_thread)

    await local_transport.connect()
    try:
        sub = tmp_path / "nested" / "sub"
        await local_transport.mkdir(str(sub), parents=True)
        target = sub / "payload.bin"
        await local_transport.write_file(str(target), b"hello-local-world", mode=0o644)
        assert await local_transport.exists(str(target)) is True
        st = await local_transport.stat(str(target))
        assert st["size"] == len(b"hello-local-world")
        assert await local_transport.listdir(str(sub)) == ["payload.bin"]
        assert await local_transport.read_file(str(target)) == b"hello-local-world"

        # Досрочный выход из iter_file_chunks корректно закрывает открытый файловый дескриптор в потоке
        async for chunk in local_transport.iter_file_chunks(str(target), chunk_size=5):
            assert chunk == b"hello"
            break

        # Отсутствующий локальный файл корректно маппится в ConnectionError
        with pytest.raises(ConnectionError, match="Local read_file failed"):
            async for _ in local_transport.iter_file_chunks(str(sub / "missing.bin")):
                pass

        uploaded = sub / "uploaded.bin"
        await local_transport.upload(str(target), str(uploaded))
        assert uploaded.read_bytes() == b"hello-local-world"
        await local_transport.remove_file(str(uploaded))
        assert not uploaded.exists()
    finally:
        await local_transport.disconnect()

    assert thread_calls >= 8

    # HostTempManager для локального транспорта использует asyncio.to_thread
    before_temp = thread_calls
    async with Connection.local() as conn:
        async with conn.temp_dir() as td:
            assert Path(td).is_dir()
        assert not Path(td).exists()
    assert thread_calls >= before_temp + 2

    # GuestAgentTransportBase upload/download также используют asyncio.to_thread
    class _DummyGuest(GuestAgentTransportBase):
        @property
        def name(self) -> str:
            return "qga"

        async def connect(self) -> None:
            self._connected = True

        async def disconnect(self) -> None:
            self._connected = False

        async def run(self, command: str, timeout: float | None = None, **kwargs: object):
            raise NotImplementedError

        async def _guest_exec_raw(
            self,
            prog: str,
            args: list[str],
            *,
            input_data: bytes | None = None,
            timeout: float | None = None,
            capture_output: bool = True,
        ) -> tuple[int, bytes, bytes]:
            _ = prog, args, input_data, timeout, capture_output
            return 0, b"", b""

        async def read_file(self, remote_path: str) -> bytes:
            _ = remote_path
            return b"guest-downloaded"

        async def write_file(self, remote_path: str, content: bytes, mode: int | None = None) -> None:
            _ = mode
            self.written: dict[str, bytes] = getattr(self, "written", {})
            self.written[remote_path] = content

    guest = _DummyGuest(ConnectionConfig(transport="qga", host="vm-1"))
    before_guest = thread_calls
    src = tmp_path / "guest_up.bin"
    src.write_bytes(b"guest-upload")
    await guest.upload(str(src), "/tmp/up.bin")
    assert guest.written["/tmp/up.bin"] == b"guest-upload"

    dst = tmp_path / "guest_dl_dir" / "dl.bin"
    await guest.download("/tmp/dl.bin", str(dst))
    assert dst.read_bytes() == b"guest-downloaded"
    with pytest.raises(FileTransferError, match="Local file not found"):
        await guest.upload(str(tmp_path / "absent.bin"), "/tmp/nope.bin")
    assert thread_calls >= before_guest + 3


@pytest.mark.asyncio
async def test_local_exec_cancellation_kills_subprocess_and_shell_decodes_split_utf8() -> None:
    """Отмена _exec_raw убивает подпроцесс, а _LocalShellStdout собирает split UTF-8."""
    from unittest.mock import AsyncMock, MagicMock, patch

    # 1. Отмена во время выполнения команды принудительно убивает proc и закрывает его транспорт
    transport = LocalTransport(ConnectionConfig(transport="local", host="localhost"))
    await transport.connect()

    started = asyncio.Event()

    async def _hanging_communicate(_input: bytes | None = None) -> tuple[bytes, bytes]:
        started.set()
        await asyncio.sleep(5.0)
        return b"", b""

    fake_proc = MagicMock()
    fake_proc.returncode = None
    fake_proc.communicate = AsyncMock(side_effect=_hanging_communicate)
    fake_proc.kill = MagicMock()
    fake_proc.wait = AsyncMock(return_value=-9)
    fake_proc._transport = MagicMock()
    fake_proc._transport.close = MagicMock()

    with (
        patch("asyncio.create_subprocess_shell", AsyncMock(return_value=fake_proc)),
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)),
    ):
        task = asyncio.create_task(transport.run("sleep 10", timeout=5.0))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    fake_proc.kill.assert_called_once()
    fake_proc.wait.assert_awaited()
    fake_proc._transport.close.assert_called_once()

    # 2. _LocalShellStdout собирает многобайтовые UTF-8 символы, разорванные между чанками
    raw_bytes = "Привет 🚀".encode()
    fake_shell_proc = MagicMock()
    fake_shell_proc.returncode = None
    fake_shell_proc.stdin = MagicMock()
    fake_shell_proc.stdout = MagicMock()
    fake_shell_proc.stdout.read = AsyncMock(
        side_effect=[raw_bytes[:3], raw_bytes[3:], b""]
    )
    fake_shell_proc.stderr = MagicMock()
    fake_shell_proc.stderr.read = AsyncMock(return_value=b"")
    fake_shell_proc.terminate = MagicMock()
    fake_shell_proc.kill = MagicMock()
    fake_shell_proc.wait = AsyncMock(return_value=0)

    with (
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=fake_shell_proc)),
        patch("asyncio.create_subprocess_shell", AsyncMock(return_value=fake_shell_proc)),
    ):
        shell = await transport.open_shell(command="cat")
        c1 = await shell.stdout.read(64)
        c2 = await shell.stdout.read(64)
        c3 = await shell.stdout.read(64)
        if isinstance(c1, bytes):
            assert isinstance(c2, bytes) and isinstance(c3, bytes)
            decoded = (c1 + c2 + c3).decode()
        else:
            decoded = f"{c1}{c2}{c3}"
        assert "Привет 🚀" in decoded
        assert "\ufffd" not in decoded
        shell.close()
        await shell.wait_closed()

    await transport.disconnect()


@pytest.mark.asyncio
async def test_local_transport_upload_and_download_require_recurse_for_directory(tmp_path: Path) -> None:
    """LocalTransport.upload/download требуют recurse=True для директории и отклоняют recurse=False."""
    from uniconn.exceptions import FileTransferError

    src_dir = tmp_path / "src_dir"
    src_dir.mkdir()
    (src_dir / "item.txt").write_text("payload", encoding="utf-8")
    dst_dir = tmp_path / "dst_dir"
    dl_dir = tmp_path / "dl_dir"

    transport = LocalTransport(ConnectionConfig(transport="local", host="localhost"))
    await transport.connect()
    try:
        with pytest.raises(FileTransferError, match="recurse=True"):
            await transport.upload(str(src_dir), str(dst_dir))

        with pytest.raises(FileTransferError, match="recurse=True"):
            await transport.download(str(src_dir), str(dl_dir))

        await transport.upload(str(src_dir), str(dst_dir), recurse=True)
        assert (dst_dir / "item.txt").read_text(encoding="utf-8") == "payload"

        await transport.download(str(dst_dir), str(dl_dir), recurse=True)
        assert (dl_dir / "item.txt").read_text(encoding="utf-8") == "payload"
    finally:
        await transport.disconnect()


@pytest.mark.asyncio
async def test_local_transport_posix_omits_creationflags_and_stream_cleans_on_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """На POSIX creationflags не передаётся; отмена stream() завершает подпроцесс через terminate_subprocess_on_abort."""
    import sys
    from unittest.mock import AsyncMock, MagicMock, patch

    transport = LocalTransport(ConnectionConfig(transport="local", host="localhost"))
    orig_platform = sys.platform
    monkeypatch.setattr(sys, "platform", "linux")
    _, _, posix_kw, _, _ = transport._prepare_subprocess_call("echo hi")
    assert "creationflags" not in posix_kw
    monkeypatch.setattr(sys, "platform", orig_platform)

    await transport.connect()
    fake_proc = MagicMock()
    fake_proc.returncode = None
    fake_proc.stdin = None
    started = asyncio.Event()

    async def _blocking_readline() -> bytes:
        started.set()
        await asyncio.sleep(5.0)
        return b""

    fake_proc.stdout = MagicMock()
    fake_proc.stdout.readline = AsyncMock(side_effect=_blocking_readline)
    fake_proc.terminate = MagicMock()
    fake_proc.kill = MagicMock()
    fake_proc.wait = AsyncMock(return_value=0)
    fake_proc._transport = MagicMock()
    fake_proc._transport.close = MagicMock()

    with (
        patch("asyncio.create_subprocess_shell", AsyncMock(return_value=fake_proc)),
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)),
    ):
        async def _consume() -> None:
            async for _ in transport.stream("sleep 5"):
                pass

        task = asyncio.create_task(_consume())
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    fake_proc.kill.assert_called_once()
    fake_proc._transport.close.assert_called_once()
    await transport.disconnect()


@pytest.mark.asyncio
async def test_local_transport_run_with_str_and_bytes_input() -> None:
    """LocalTransport.run() передаёт строковый и байтовый input в stdin подпроцесса."""
    config = ConnectionConfig(transport="local")
    transport = LocalTransport(config)
    await transport.connect()

    res_str = await transport.run("cat", input="hello from str stdin\n")
    assert res_str.ok
    assert res_str.stdout == "hello from str stdin\n"

    res_bytes = await transport.run("cat", input=b"hello from bytes stdin\n")
    assert res_bytes.ok
    assert res_bytes.stdout == "hello from bytes stdin\n"

    await transport.disconnect()


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_local_read_write_file_and_run_bytes(tmp_path: Path) -> None:
    """read_file, write_file (с mode и conn.cd) и run_bytes корректно работают на LocalTransport."""
    import stat

    from uniconn import Connection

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

        out_bytes = await conn.run_bytes(
            ["python3", "-c", "import sys; sys.stdout.buffer.write(b'\\x80\\xfe\\xff\\x00')"]
        )
        assert out_bytes == b"\x80\xfe\xff\x00"


@pytest.mark.asyncio
async def test_local_timeout_wrapped_in_domain_timeout_error() -> None:
    """Таймаут выполнения в LocalTransport выбрасывает uniconn.exceptions.TimeoutError."""
    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

    local_t = LocalTransport(ConnectionConfig(transport="local"))
    await local_t.connect()
    try:
        with pytest.raises(UniconnTimeoutError):
            await local_t.run([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.05)
    finally:
        await local_t.disconnect()


@pytest.mark.asyncio
async def test_local_timeout_terminates_child_process_tree(tmp_path: Path) -> None:
    """Таймаут в LocalTransport завершает не только родителя, но и дочерний процесс-внук."""
    import os
    import time

    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

    pid_file = tmp_path / "grandchild.pid"
    parent_script = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(p.pid)); "
        "time.sleep(30)"
    )

    local_t = LocalTransport(ConnectionConfig(transport="local"))
    await local_t.connect()
    try:
        with pytest.raises(UniconnTimeoutError):
            await local_t.run([sys.executable, "-c", parent_script], timeout=0.6)
    finally:
        await local_t.disconnect()

    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    try:
        while time.monotonic() < deadline:
            if sys.platform == "win32":
                import ctypes

                handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, grandchild_pid)
                if not handle:
                    alive = False
                    break
                exit_code = ctypes.c_ulong()
                ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                ctypes.windll.kernel32.CloseHandle(handle)
                if exit_code.value != 259:  # STILL_ACTIVE
                    alive = False
                    break
            else:
                try:
                    os.kill(grandchild_pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
            await asyncio.sleep(0.05)
        assert alive is False, f"Grandchild process {grandchild_pid} survived timeout termination"
    finally:
        if alive:
            if sys.platform == "win32":
                import ctypes

                h_kill = ctypes.windll.kernel32.OpenProcess(0x0001, False, grandchild_pid)
                if h_kill:
                    ctypes.windll.kernel32.TerminateProcess(h_kill, 1)
                    ctypes.windll.kernel32.CloseHandle(h_kill)
            else:
                import contextlib

                with contextlib.suppress(ProcessLookupError):
                    os.kill(grandchild_pid, 9)


def test_kill_process_tree_posix_refuses_to_kill_own_pgrp(monkeypatch: pytest.MonkeyPatch) -> None:
    """POSIX process-tree kill никогда не вызывает os.killpg на текущей группе процесса."""
    from unittest.mock import MagicMock

    from uniconn.transports.base import _kill_process_tree_posix

    mock_killpg = MagicMock()
    monkeypatch.setattr("uniconn.transports.base.os.killpg", mock_killpg, raising=False)
    monkeypatch.setattr("uniconn.transports.base.os.getpgid", lambda _pid: 1234, raising=False)
    monkeypatch.setattr("uniconn.transports.base.os.getpgrp", lambda: 1234, raising=False)
    monkeypatch.setattr("uniconn.transports.base.signal.SIGKILL", 9, raising=False)

    assert _kill_process_tree_posix(1234) is False
    mock_killpg.assert_not_called()


def test_win32_process_tree_api_declares_64bit_safe_signatures() -> None:
    """Win32 Toolhelp32 API кэшируется и задаёт явные argtypes/restype для 64-bit HANDLE."""
    if sys.platform != "win32":
        pytest.skip("Windows-only Win32 ctypes check")
    import ctypes
    from ctypes import wintypes

    from uniconn.transports.base import _get_win32_process_tree_api

    k1, cls1 = _get_win32_process_tree_api()
    k2, cls2 = _get_win32_process_tree_api()
    assert k1 is k2 and cls1 is cls2
    assert k1.CreateToolhelp32Snapshot.restype is wintypes.HANDLE
    assert k1.OpenProcess.restype is wintypes.HANDLE
    assert k1.TerminateProcess.argtypes == [wintypes.HANDLE, wintypes.UINT]
    assert k1.CloseHandle.argtypes == [wintypes.HANDLE]
    assert ctypes.sizeof(cls1) > 0


