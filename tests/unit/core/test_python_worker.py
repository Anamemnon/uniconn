# tests/unit/core/test_python_worker.py
"""Unit-тесты для Persistent Remote Python Worker (conn.run_python, ускорение фактов и Cassette)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from uniconn import (
    CallableSerializer,
    Connection,
    ConnectionPool,
    ExecutionError,
    RecordedPyRpcInteraction,
)


def _sample_add(a: int, b: int, *, multiplier: int = 1) -> int:
    return (a + b) * multiplier


def _sample_env_and_cwd() -> dict[str, str]:
    import os

    return {
        "cwd": os.getcwd(),
        "custom_var": os.environ.get("UNICONN_TEST_VAR", ""),
    }


def _sample_failing_func() -> None:
    msg = "intentional remote worker error"
    raise ValueError(msg)


def test_callable_serializer_handles_lambda_function_and_source() -> None:
    """CallableSerializer корректно извлекает исходный код из lambda, def и строк."""
    src_fn, name_fn, is_expr_fn = CallableSerializer.serialize(_sample_add)
    assert name_fn == "_sample_add"
    assert "def _sample_add" in src_fn
    assert is_expr_fn is False

    fn_lambda = lambda x, y=2: x * y  # noqa: E731
    src_l, name_l, is_expr_l = CallableSerializer.serialize(fn_lambda)
    assert name_l == "<lambda>"
    assert src_l.startswith("lambda x, y=2: x * y")
    assert is_expr_l is True

    src_expr, name_expr, is_expr_str = CallableSerializer.serialize("os.uname().sysname")
    assert name_expr == "<expr>"
    assert src_expr == "os.uname().sysname"
    assert is_expr_str is True


async def test_run_python_persistent_worker_reuses_single_process(tmp_path: Path) -> None:
    """conn.run_python запускает постоянный Python-воркер один раз и переиспользует его между вызовами."""
    async with Connection.from_uri("local://") as conn:
        pid1 = await conn.run_python(lambda: os.getpid())
        pid2 = await conn.run_python(lambda: os.getpid())
        assert isinstance(pid1, int)
        assert pid1 == pid2
        assert conn.python_worker.is_running is True

        # Передача позиционных и именованных аргументов в обычную функцию
        calc = await conn.run_python(_sample_add, 10, 5, multiplier=3)
        assert calc == 45

        # Учёт контекстных менеджеров conn.cd() и conn.env()
        async with conn.cd(str(tmp_path)), conn.env(UNICONN_TEST_VAR="hello_worker"):
            ctx_info = await conn.run_python(_sample_env_and_cwd)
            assert Path(ctx_info["cwd"]).resolve() == tmp_path.resolve()
            assert ctx_info["custom_var"] == "hello_worker"

    # После закрытия соединения воркер автоматически остановлен
    assert conn.python_worker.is_running is False


async def test_run_python_propagates_remote_exceptions_and_hooks() -> None:
    """Исключения внутри удалённой функции преобразуются в ExecutionError и вызывают хуки."""
    events: list[str] = []

    async with Connection.from_uri("local://") as conn:
        conn.add_hook("before_run", lambda cmd, host, kw: events.append(f"before:{cmd}"))
        conn.add_hook("after_run", lambda res: events.append(f"after:{res.command}:{res.exit_code}"))
        conn.add_hook("on_error", lambda exc, cmd, host: events.append(f"error:{cmd}"))

        val = await conn.run_python(lambda: 2 + 2)
        assert val == 4
        assert "before:run_python:<lambda>" in events
        assert "after:run_python:<lambda>:0" in events

        with pytest.raises(ExecutionError, match="intentional remote worker error"):
            await conn.run_python(_sample_failing_func)

        assert "error:run_python:_sample_failing_func" in events


async def test_gather_facts_accelerated_by_worker_with_transparent_fallback() -> None:
    """gather_facts автоматически использует Python-воркер и прозрачно откатывается при его отключении."""
    async with Connection.from_uri("local://") as conn:
        facts = await conn.gather_facts(refresh=True)
        assert facts.hostname != ""
        assert facts.cpu_count >= 1
        assert conn.python_worker.is_running is True

        # Проверим прозрачный fallback, если воркер помечен как недоступный на целевом хосте
        await conn.python_worker.close()
        conn.python_worker._unavailable = True
        facts_fallback = await conn.gather_facts(refresh=True)
        assert facts_fallback.hostname == facts.hostname
        assert conn.python_worker.is_running is False


async def test_sync_connection_and_pool_run_python() -> None:
    """SyncConnection, ConnectionPool и SyncConnectionPool поддерживают run_python."""
    import asyncio

    def _check_sync_conn() -> None:
        with Connection.from_uri("local://").to_sync() as sync_conn:
            res = sync_conn.run_python(_sample_add, 3, 4, multiplier=2)
            assert res == 14

    await asyncio.to_thread(_check_sync_conn)

    async with ConnectionPool(["local://", "local://"]) as pool:
        pool_res = await pool.run_python(_sample_add, 7, 8)
        assert all(v == 15 for v in pool_res.values())

    def _check_sync_pool() -> None:
        with ConnectionPool(["local://"]).to_sync() as sync_pool:
            sync_pool_res = sync_pool.run_python(lambda: "pool_ok")
            assert list(sync_pool_res.values()) == ["pool_ok"]

    await asyncio.to_thread(_check_sync_pool)


async def test_run_python_cassette_record_and_replay(tmp_path: Path) -> None:
    """Вызовы conn.run_python записываются в Cassette как RecordedPyRpcInteraction и воспроизводятся без воркера."""
    cassette_file = tmp_path / "py_rpc_cassette.yaml"

    # 1. Запись взаимодействия
    async with Connection.from_uri("local://") as conn:
        async with conn.use_cassette(cassette_file, mode="all") as cassette:
            recorded_val = await conn.run_python(_sample_add, 20, 22, multiplier=2)
            assert recorded_val == 84
            assert cassette.py_rpc_count == 1
            assert isinstance(cassette.interactions[0], RecordedPyRpcInteraction)

    # 2. Воспроизведение из кассеты в режиме mode="none" без запуска реального воркера
    async with Connection.from_uri(f"replay://localhost?cassette={cassette_file}&mode=none") as replay_conn:
        replayed_val: Any = await replay_conn.run_python(_sample_add, 20, 22, multiplier=2)
        assert replayed_val == 84
        assert replay_conn.python_worker.is_running is False


def _sample_binary_and_path_handler(payload: bytes, target_path: str, tags: list[str]) -> bytes:
    return payload + b":" + target_path.encode("utf-8") + b":" + ",".join(sorted(tags)).encode("utf-8")


async def _sample_async_coroutine(x: int, y: int) -> dict[str, int]:
    import asyncio

    await asyncio.sleep(0.001)
    return {"sum": x + y}


async def test_run_python_supports_bytes_path_args_and_async_coroutines(tmp_path: Path) -> None:
    """conn.run_python сериализует bytes, Path, RemotePath, set и исполняет async def корутины."""
    cassette_file = tmp_path / "binary_py_rpc.yaml"

    async with Connection.from_uri("local://") as conn:
        remote_p = conn.path("/etc/nginx/nginx.conf")
        async with conn.use_cassette(cassette_file, mode="all"):
            raw_res = await conn.run_python(
                _sample_binary_and_path_handler,
                b"\x00\xffheader",
                remote_p,
                {"b", "a"},
            )
            assert isinstance(raw_res, bytes)
            assert raw_res == b"\x00\xffheader:/etc/nginx/nginx.conf:a,b"

        async_res = await conn.run_python(_sample_async_coroutine, 15, 27)
        assert async_res == {"sum": 42}

        # Проверим автоматический перезапуск воркера при неожиданном завершении его процесса
        await conn.python_worker.close()
        assert conn.python_worker.is_running is False
        recovered_val = await conn.run_python(lambda: "restarted_ok")
        assert recovered_val == "restarted_ok"
        assert conn.python_worker.is_running is True

    # Проверим воспроизведение бинарного ответа из кассеты
    async with Connection.from_uri(f"replay://localhost?cassette={cassette_file}&mode=none") as replay_conn:
        replayed_bytes = await replay_conn.run_python(
            _sample_binary_and_path_handler,
            b"\x00\xffheader",
            replay_conn.path("/etc/nginx/nginx.conf"),
            {"b", "a"},
        )
        assert isinstance(replayed_bytes, bytes)
        assert replayed_bytes == b"\x00\xffheader:/etc/nginx/nginx.conf:a,b"


async def test_run_python_passes_through_command_pipeline_and_escapes_interpreter() -> None:
    """RemotePythonWorker экранирует python_interpreter и проходит через CommandPipeline (dry_run, middlewares)."""
    conn = Connection.from_dict(
        {
            "transport": "ssh",
            "host": "127.0.0.1",
            "options": {"python_interpreter": "/opt/my python/bin/python3; id"},
        }
    )
    cmd_str = conn.python_worker._build_bootstrap_command()
    # Интерпретатор обязан быть экранирован через shlex.quote, чтобы точка с запятой не исполнялась шеллом
    assert "'/opt/my python/bin/python3; id'" in cmd_str

    # В режиме dry_run=True вызов run_python перехватывается DryRunMiddleware без запуска процесса
    async with Connection.from_uri("local://", dry_run=True) as dry_conn:
        dry_res = await dry_conn.run_python(_sample_add, 1, 2)
        assert dry_res is None
        assert dry_conn.python_worker.is_running is False


def _kwonly_calc(x: int, *, scale: int = 1, offset: int = 0) -> int:
    return x * scale + offset


async def test_run_python_partial_kwonly_override_and_closure() -> None:
    """functools.partial корректно работает с kwonly-аргументами, переопределением kwargs и замыканиями."""
    import functools

    factor = 10
    p_kwonly = functools.partial(_kwonly_calc, scale=3)
    p_override = functools.partial(_kwonly_calc, 5, scale=3)
    p_closure = functools.partial(lambda a, b: (a + b) * factor, 3)

    async with Connection.from_uri("local://") as conn:
        assert await conn.run_python(p_kwonly, 5) == 15
        assert await conn.run_python(p_override, scale=4, offset=2) == 22
        assert await conn.run_python(p_closure, 4) == 70


async def test_python_worker_byte_framing_utf8_split_and_tail_preservation() -> None:
    """_send_over_pipe декодирует UTF-8 после поиска b'\\n' и сохраняет хвост буфера."""
    import json
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.core.python_worker import WORKER_RPC_PREFIX, RemotePythonWorker

    conn = Connection.from_uri("ssh://user@host")
    worker = RemotePythonWorker(conn)

    msg = "Привет 🚀 мир"
    frame1 = f"{WORKER_RPC_PREFIX}{json.dumps({'id': 1, 'ok': True, 'result': msg}, ensure_ascii=False)}\n".encode()
    frame2 = f"{WORKER_RPC_PREFIX}{json.dumps({'id': 2, 'ok': True, 'result': 'second_ok'})}\n".encode()

    # Разрезаем ровно посередине 4-байтового эмодзи 🚀 в frame1 и склеиваем хвост frame1 с началом frame2
    rocket_pos = frame1.index("🚀".encode())
    split_pos = rocket_pos + 2
    part1 = frame1[:split_pos]
    part2 = frame1[split_pos:] + frame2[:10]
    part3 = frame2[10:]

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock()
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(side_effect=[part1, part2, part3])
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()

    worker._shell_proc = fake_proc
    worker._active = True

    res1 = await worker._send_over_pipe({"id": 1, "op": "call"}, timeout=2.0)
    assert res1["result"] == msg
    assert "\ufffd" not in res1["result"]

    res2 = await worker._send_over_pipe({"id": 2, "op": "call"}, timeout=2.0)
    assert res2["result"] == "second_ok"
    assert len(worker._shell_rx_buf) == 0

    await worker._reset_worker()
    assert len(worker._shell_rx_buf) == 0


async def test_python_worker_max_response_bytes_and_local_large_payload() -> None:
    """Ограничение max_response_bytes защищает от переполнения, а локальный пайп принимает > 64 КБ."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.core.python_worker import RemotePythonWorker

    # 1. Превышение max_response_bytes на shell-пайпе сбрасывает воркер и бросает ExecutionError
    conn = Connection.from_uri("ssh://user@host")
    worker = RemotePythonWorker(conn, max_response_bytes=256)

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock()
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(return_value=b"A" * 512)
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()

    worker._shell_proc = fake_proc
    worker._active = True

    with pytest.raises(ExecutionError, match="exceeded 256 bytes"):
        await worker._send_over_pipe({"id": 1, "op": "call"}, timeout=2.0)
    assert worker._shell_proc is None
    assert len(worker._shell_rx_buf) == 0

    # 2. Локальный постоянный воркер корректно читает JSON-ответы больше 64 KiB
    async with Connection.from_uri("local://") as local_conn:
        big_str = await local_conn.run_python(lambda: "x" * 100_000)
        assert len(big_str) == 100_000


async def test_python_worker_windows_shell_launch_avoids_stty_and_exec() -> None:
    """_start_remote_shell_worker на Windows не использует POSIX stty/exec и фильтрует эхо."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.core.python_worker import WORKER_READY_MARKER, RemotePythonWorker
    from uniconn.services.facts_models import HostFacts
    from uniconn.transports.base import ShellCapableTransport

    # 1. Windows-путь с обратными слэшами (cmd.exe/powershell.exe) -> EncodedCommand без stty/exec
    win_conn = Connection.from_dict(
        {
            "transport": "ssh",
            "host": "win-host",
            "options": {"python_interpreter": r"C:\Python 313\python.exe"},
        }
    )
    win_conn._cached_facts = HostFacts(os_family="Windows", distro="Windows Server 2022")
    win_conn._transport._connected = True  # type: ignore[attr-defined]

    written_lines: list[str] = []
    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock(side_effect=lambda data: written_lines.append(str(data)))
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(
        side_effect=[
            b"C:\\Users\\admin> powershell ...\r\n",
            f"{WORKER_READY_MARKER}\r\n".encode(),
        ]
    )
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()

    assert isinstance(win_conn.transport, ShellCapableTransport)
    win_conn._transport.open_shell = AsyncMock(return_value=fake_proc)  # type: ignore[method-assign]

    worker = RemotePythonWorker(win_conn)
    read_calls = 0

    async def _dynamic_stdout_read(_n: int) -> bytes:
        nonlocal read_calls
        read_calls += 1
        if read_calls == 1:
            return b"C:\\Users\\admin> powershell ...\r\n"
        return f"{worker._ready_marker}\r\n".encode()

    fake_proc.stdout.read = AsyncMock(side_effect=_dynamic_stdout_read)
    started = await worker._start_remote_shell_worker(timeout=2.0)
    assert started is True
    assert len(written_lines) == 1
    assert "stty" not in written_lines[0]
    assert "exec " not in written_lines[0]
    assert "powershell -NoProfile -NonInteractive -EncodedCommand " in written_lines[0]

    # 2. Простой интерпретатор на Windows с явным shell=powershell -> прямой вызов без stty/exec
    win_conn_ps = Connection.from_dict(
        {
            "transport": "ssh",
            "host": "win-ps",
            "options": {"python_interpreter": "python", "shell": "powershell"},
        }
    )
    win_conn_ps._cached_facts = HostFacts(os_family="Windows", distro="Windows Server 2022")
    ps_launch = RemotePythonWorker(win_conn_ps)._build_remote_shell_launch_command()
    assert "stty" not in ps_launch
    assert not ps_launch.startswith("exec ")
    assert ps_launch.startswith("python -u -c ")


async def test_python_worker_respects_small_timeout_precisely() -> None:
    """_read_shell_line соблюдает короткий timeout (< 0.05s) без завышенной нижней границы."""
    import asyncio
    import time
    from unittest.mock import MagicMock

    from uniconn.core.python_worker import RemotePythonWorker
    from uniconn.exceptions import TimeoutError as UniconnTimeoutError

    conn = Connection.from_uri("ssh://user@host")
    worker = RemotePythonWorker(conn)

    async def slow_read(_n: int) -> bytes:
        await asyncio.sleep(1.0)
        return b""

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock()
    fake_proc.stdin.drain = MagicMock(side_effect=lambda: asyncio.sleep(0))
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = slow_read
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = MagicMock(side_effect=lambda: asyncio.sleep(0))

    worker._shell_proc = fake_proc
    worker._active = True

    t0 = time.monotonic()
    with pytest.raises(UniconnTimeoutError):
        await worker._send_over_pipe({"id": 1, "op": "call"}, timeout=0.015)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25


def test_python_worker_reusable_across_multiple_asyncio_run_loops() -> None:
    """RemotePythonWorker и Connection переиспользуются между последовательными asyncio.run()."""
    import asyncio

    conn = Connection.from_uri("local://")

    async def _run_pass(x: int) -> int:
        async with conn:
            res = await asyncio.gather(
                conn.run_python(lambda n: n + 1, x),
                conn.run_python(lambda n: n * 2, x),
            )
            return res[0] + res[1]

    assert asyncio.run(_run_pass(3)) == 10
    assert asyncio.run(_run_pass(5)) == 16


@pytest.mark.asyncio
async def test_worker_cancellation_resets_shell_and_local_procs_without_stale_leak() -> None:
    """Отмена (CancelledError) во время RPC сбрасывает воркер и не пропускает устаревший ответ."""
    import asyncio
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.core.python_worker import RemotePythonWorker

    # 1. Remote shell worker: отмена _send_over_pipe вызывает _abort_worker_sync и очищает буфер
    conn_ssh = Connection.from_uri("ssh://user@host")
    worker = RemotePythonWorker(conn_ssh)

    read_started = asyncio.Event()
    unblock_read = asyncio.Event()

    async def _blocking_read(_n: int = 65536) -> bytes:
        read_started.set()
        await unblock_read.wait()
        return b'{"id": 1, "ok": true, "result": "stale"}\n'

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock()
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(side_effect=_blocking_read)
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()

    worker._shell_proc = fake_proc
    worker._active = True
    worker._shell_rx_buf.extend(b"partial-stale-")

    rpc_task = asyncio.create_task(worker._send_over_pipe({"id": 1, "op": "call"}, timeout=5.0))
    await read_started.wait()
    rpc_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await rpc_task

    assert worker._shell_proc is None
    assert worker.is_running is False
    assert len(worker._shell_rx_buf) == 0
    fake_proc.close.assert_called()

    # 2. Local worker: отмена run_python завершает старый процесс, следующий вызов стартует заново
    async with Connection.from_uri("local://") as local_conn:
        pid_before = await local_conn.run_python(lambda: os.getpid())
        assert local_conn.python_worker.is_running is True

        slow_task = asyncio.create_task(
            local_conn.run_python(lambda: __import__("time").sleep(5.0))
        )
        await asyncio.sleep(0.05)
        slow_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await slow_task

        assert local_conn.python_worker.is_running is False

        fresh_res = await local_conn.run_python(lambda: ("fresh", os.getpid()))
        assert fresh_res[0] == "fresh"
        assert fresh_res[1] != pid_before


@pytest.mark.asyncio
async def test_python_worker_windows_quoting_and_malformed_json_frame() -> None:
    """RemotePythonWorker использует безопасное экранирование под WinRM и корректно оборачивает битый JSON."""
    from unittest.mock import MagicMock

    from uniconn import ConnectionConfig, Result

    win_conn = Connection(
        transport=MagicMock(name="winrm"),
        config=ConnectionConfig(
            transport="winrm",
            host="win01",
            options={"python_interpreter": r"C:\Program Files\Python312\python.exe"},
        ),
    )
    win_conn._transport.name = "winrm"
    boot = win_conn.python_worker._build_bootstrap_command()
    assert "& 'C:\\Program Files\\Python312\\python.exe'" in boot
    assert '& "C:' not in boot

    async def _malformed_run(cmd: str, **_kwargs: Any) -> Result:
        import base64
        import re

        b64_m = re.search(r"b64decode\('([A-Za-z0-9+/=]+)'\)", cmd)
        assert b64_m is not None
        decoded = base64.b64decode(b64_m.group(1)).decode("utf-8")
        prefix_m = re.search(r'_PREFIX = "([^"]+)"', decoded)
        assert prefix_m is not None
        return Result(
            exit_code=0,
            stdout=f"{prefix_m.group(1)}{{not-valid-json",
            stderr="",
            duration=0.01,
            command="mock",
        )

    local_conn = Connection.from_uri("local://")
    local_conn.run = _malformed_run  # type: ignore[method-assign]
    with pytest.raises(ExecutionError, match="Malformed JSON-RPC frame"):
        await local_conn.python_worker._execute_oneshot_via_run({"id": 1, "op": "ping"})


@pytest.mark.asyncio
async def test_send_over_pipe_resets_worker_on_malformed_json() -> None:
    """При битом JSON-RPC фрейме воркер сбрасывает shell-процесс и активный флаг."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.core.python_worker import WORKER_BOOTSTRAP_SCRIPT, WORKER_RPC_PREFIX, RemotePythonWorker

    assert WORKER_RPC_PREFIX in WORKER_BOOTSTRAP_SCRIPT
    conn = Connection.from_uri("local://")
    worker = RemotePythonWorker(conn)

    shell_proc = MagicMock()
    shell_proc.stdin = MagicMock()
    shell_proc.stdin.write = MagicMock()
    shell_proc.stdin.drain = AsyncMock()
    shell_proc.stdout = MagicMock()
    shell_proc.stdout.read = AsyncMock(return_value=f"{WORKER_RPC_PREFIX}{{not-valid-json\n".encode())
    shell_proc.close = MagicMock()
    shell_proc.wait_closed = AsyncMock()

    worker._shell_proc = shell_proc
    worker._active = True

    with pytest.raises(ExecutionError, match="Malformed JSON-RPC frame"):
        await worker._send_over_pipe({"id": 1, "op": "ping"}, timeout=2.0)

    assert worker._shell_proc is None
    assert worker._active is False
    shell_proc.close.assert_called_once()
    shell_proc.wait_closed.assert_awaited_once()
    await conn.close()


def test_op_sync_scan_handles_broken_symlinks(tmp_path: Path) -> None:
    """_op_sync_scan в bootstrap-скрипте воркера корректно обрабатывает битые симлинки."""
    from uniconn.core.python_worker import WORKER_BOOTSTRAP_SCRIPT

    ns: dict[str, Any] = {}
    exec(WORKER_BOOTSTRAP_SCRIPT.split("def _handle_request", 1)[0], ns)
    _op_sync_scan = ns["_op_sync_scan"]

    (tmp_path / "good.txt").write_text("hello", encoding="utf-8")
    broken_link = tmp_path / "stale_link"
    try:
        os.symlink("/nonexistent/uniconn_missing_target", broken_link)
    except OSError as exc:
        pytest.skip(f"Symlink creation unavailable on this platform: {exc}")

    scan = _op_sync_scan({"path": str(tmp_path), "checksum": True, "scan": True})
    assert scan["exists"] is True
    assert "good.txt" in scan["entries"]
    assert "sha256" in scan["entries"]["good.txt"]
    assert "stale_link" in scan["entries"]
    assert scan["entries"]["stale_link"]["is_dir"] is False
    assert "sha256" not in scan["entries"]["stale_link"]


def test_worker_sync_scan_rejects_traversal_outside_base(tmp_path: Path) -> None:
    """Воркер _op_sync_scan блокирует path traversal и абсолютные пути в delete_paths/mkdirs."""
    import ast

    from uniconn.core._worker_runtime import WORKER_BOOTSTRAP_SCRIPT

    tree = ast.parse(WORKER_BOOTSTRAP_SCRIPT)
    tree.body = [
        node
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))
    ]
    ns: dict[str, Any] = {}
    exec(compile(tree, "<worker_bootstrap>", "exec"), ns)

    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("keep-me", encoding="utf-8")
    sync_root = tmp_path / "sync_root"
    sync_root.mkdir()

    with pytest.raises(ValueError, match="Path traversal blocked"):
        ns["_op_sync_scan"]({"path": str(sync_root), "delete_paths": ["../outside.txt"]})
    assert outside_file.exists()

    with pytest.raises(ValueError, match="Path traversal blocked"):
        ns["_op_sync_scan"]({"path": str(sync_root), "mkdirs": ["../escaped_dir"]})
    assert not (tmp_path / "escaped_dir").exists()

    with pytest.raises(ValueError, match="Absolute path not allowed"):
        ns["_op_sync_scan"]({"path": str(sync_root), "delete_paths": [str(outside_file)]})
    assert outside_file.exists()


async def test_python_worker_session_nonce_and_id_matching() -> None:
    """_rotate_session_nonce generates unique markers and _send_over_pipe ignores wrong-id frames."""
    import json
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.core.python_worker import RemotePythonWorker

    conn = Connection.from_uri("ssh://user@host")
    worker = RemotePythonWorker(conn)
    ready1, prefix1 = worker._rotate_session_nonce()
    ready2, prefix2 = worker._rotate_session_nonce()
    assert ready1 != ready2
    assert prefix1 != prefix2
    assert ready2 in worker._render_bootstrap_script()
    assert prefix2 in worker._render_bootstrap_script()

    spoofed = f"{prefix2}{json.dumps({'id': 999, 'ok': True, 'result': 'spoof'})}\n".encode()
    expected = f"{prefix2}{json.dumps({'id': 7, 'ok': True, 'result': 'legit'})}\n".encode()

    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock()
    fake_proc.stdin.drain = AsyncMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(side_effect=[spoofed, expected])
    fake_proc.close = MagicMock()
    fake_proc.wait_closed = AsyncMock()

    worker._shell_proc = fake_proc
    worker._active = True
    res = await worker._send_over_pipe({"id": 7, "op": "call"}, timeout=2.0)
    assert res["result"] == "legit"
    await worker._reset_worker()


def test_worker_runtime_glob_race_depth_cycle_and_lazy_imports(tmp_path: Path) -> None:
    """_op_glob skips vanished files, RPC codecs guard cycles/depth, and heavy modules stay lazy."""
    import os
    from unittest.mock import patch

    from uniconn.core._worker_runtime import WORKER_BOOTSTRAP_SCRIPT

    ns: dict[str, Any] = {}
    prefix = WORKER_BOOTSTRAP_SCRIPT.split("_REAL_STDOUT.write(_READY")[0]
    exec(compile(prefix, "<worker_bootstrap>", "exec"), ns, ns)

    # Heavy stdlib modules are not eagerly placed into _BASE_NS, and substrings don't trigger imports
    for heavy in ("asyncio", "platform", "difflib"):
        assert heavy not in ns["_BASE_NS"]
        assert heavy not in ns["_build_exec_ns"](f"return 'my_{heavy}_app'")
        exec_ns = ns["_build_exec_ns"](f"return {heavy}.__name__")
        assert heavy in exec_ns

    # _op_facts works with lazily imported platform module
    facts = ns["_op_facts"]({})
    assert isinstance(facts, dict) and "hostname" in facts

    # Shared non-cyclic objects (DAG) are preserved, while true cycles become "<circular>"
    shared = {"k": 1}
    assert ns["_normalize_value"]([shared, shared]) == [{"k": 1}, {"k": 1}]

    # _decode_input guards against deeply nested payloads
    nested: Any = "leaf"
    for _ in range(80):
        nested = [nested]
    with pytest.raises(ValueError, match="max depth"):
        ns["_decode_input"](nested)

    # _normalize_value guards against circular references without RecursionError
    cyc: list[Any] = []
    cyc.append(cyc)
    assert ns["_normalize_value"](cyc) == ["<circular>"]

    cyc_dict: dict[str, Any] = {}
    cyc_dict["self"] = cyc_dict
    assert ns["_normalize_value"](cyc_dict) == {"self": "<circular>"}

    # _op_glob(iterdir_only=True) skips entries that vanish before fallback lstat
    (tmp_path / "keep.txt").write_text("ok", encoding="utf-8")
    (tmp_path / "ghost.txt").write_text("bye", encoding="utf-8")
    orig_scandir = os.scandir

    class _VanishingEntry:
        def __init__(self, inner: os.DirEntry[str]) -> None:
            self._inner = inner
            self.name = inner.name
            self.path = inner.path

        def is_symlink(self) -> bool:
            return self._inner.is_symlink()

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            if self.name == "ghost.txt":
                raise FileNotFoundError("vanished")
            return self._inner.stat(follow_symlinks=follow_symlinks)

    class _ScandirCtx:
        def __init__(self, p: Any) -> None:
            self._ctx = orig_scandir(p)

        def __enter__(self) -> Any:
            return (_VanishingEntry(e) for e in self._ctx.__enter__())

        def __exit__(self, *args: Any) -> Any:
            return self._ctx.__exit__(*args)

    with patch("os.scandir", side_effect=lambda p: _ScandirCtx(p)):
        items = ns["_op_glob"]({"path": str(tmp_path), "iterdir_only": True})
    assert [it["name"] for it in items] == ["keep.txt"]


async def test_local_worker_uses_stdin_loader_and_lazy_imports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Локальный воркер запускается через короткий stdin-loader и лениво подгружает stdlib-модули."""
    import asyncio

    orig_create = asyncio.create_subprocess_exec
    captured_cmds: list[tuple[Any, ...]] = []

    async def _spy_create(*args: Any, **kwargs: Any) -> Any:
        captured_cmds.append(args)
        return await orig_create(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spy_create)

    src = (
        "def _use_lazy_modules(payload):\n"
        "    return {\n"
        "        'sha': hashlib.sha256(payload).hexdigest()[:8],\n"
        "        'name': str(Path('dir') / 'file.txt'),\n"
        "        'raw': payload,\n"
        "    }\n"
    )

    async with Connection.from_uri("local://") as conn:
        result = await conn.run_python(src, b"hello")
        assert result["raw"] == b"hello"
        assert result["sha"] == "2cf24dba"
        assert result["name"].endswith("file.txt")
        assert len(captured_cmds) == 1
        assert "sys.stdin.buffer.read(" in str(captured_cmds[0][3])
        assert len(str(captured_cmds[0][3])) < 200

        with pytest.raises(ExecutionError, match="boom"):
            await conn.run_python("def _boom():\n    raise RuntimeError('boom')")


def test_op_facts_windows_zero_wmi_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """На Windows _op_facts не вызывает platform.uname() (WMI) и корректно определяет версии ОС."""
    import platform
    import types

    from uniconn.core._worker_runtime import WORKER_BOOTSTRAP_SCRIPT

    ns: dict[str, Any] = {}
    prefix = WORKER_BOOTSTRAP_SCRIPT.split("_REAL_STDOUT.write(_READY")[0]
    exec(compile(prefix, "<worker_bootstrap>", "exec"), ns, ns)

    def _forbid_uname() -> Any:
        raise AssertionError("WMI platform.uname() must not be called on Windows")

    monkeypatch.setattr(platform, "uname", _forbid_uname)
    monkeypatch.setattr(ns["os"], "name", "nt")
    monkeypatch.setenv("COMPUTERNAME", "WIN-TEST-HOST")
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "AMD64")
    monkeypatch.delenv("PROCESSOR_ARCHITEW6432", raising=False)

    cases = [
        (10, 0, 26300, 1, "11"),
        (10, 0, 19045, 1, "10"),
        (10, 0, 26100, 3, "2025Server"),
        (10, 0, 20348, 3, "2022Server"),
        (6, 3, 9600, 1, "8.1"),
    ]
    for major, minor, build, product_type, expected_rel in cases:
        monkeypatch.setattr(
            ns["sys"],
            "getwindowsversion",
            lambda maj=major, mn=minor, bld=build, pt=product_type: types.SimpleNamespace(
                major=maj, minor=mn, build=bld, product_type=pt
            ),
            raising=False,
        )
        facts = ns["_op_facts"]({"force_windows": True})
        assert facts["os_family"] == "Windows"
        assert facts["distro"] == f"Windows {expected_rel}"
        assert facts["kernel"] == expected_rel
        assert facts["arch"] == "AMD64"
        assert facts["hostname"] == "WIN-TEST-HOST"

    # COMPUTERNAME >= 15 chars may be NetBIOS-truncated; fall back to socket.gethostname()
    import socket

    monkeypatch.setenv("COMPUTERNAME", "VERY-LONG-NETBI")
    monkeypatch.setattr(socket, "gethostname", lambda: "very-long-netbios-host.example")
    monkeypatch.setattr(
        ns["sys"],
        "getwindowsversion",
        lambda: types.SimpleNamespace(major=10, minor=0, build=26300, product_type=1),
        raising=False,
    )
    facts_long = ns["_op_facts"]({"force_windows": True})
    assert facts_long["hostname"] == "very-long-netbios-host.example"


async def test_local_worker_start_times_out_on_stalled_stdin_drain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_start_local_worker соблюдает общий таймаут, если зависает proc.stdin.drain()."""
    import asyncio
    from unittest.mock import AsyncMock, MagicMock

    fake_proc = MagicMock()
    fake_proc.returncode = None
    fake_proc.stdin = MagicMock()
    fake_proc.stdin.write = MagicMock()

    async def _hang_drain() -> None:
        await asyncio.sleep(5.0)

    fake_proc.stdin.drain = AsyncMock(side_effect=_hang_drain)
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.readline = AsyncMock(return_value=b"")
    fake_proc.kill = MagicMock()
    fake_proc.wait = AsyncMock(return_value=-9)
    fake_proc._transport = MagicMock()
    fake_proc._transport.close = MagicMock()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=fake_proc))

    conn = Connection.from_uri("local://")
    started = await conn.python_worker._start_local_worker(timeout=0.05)
    assert started is False
    assert conn.python_worker.is_unavailable is True
    fake_proc.kill.assert_called_once()


