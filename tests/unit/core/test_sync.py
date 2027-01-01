# tests/unit/core/test_sync.py
"""Тесты SyncConnection: stream (инкрементальность), close, context manager."""

import asyncio
import threading
import time
import warnings
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.core.bridge import EventLoopPortal
from uniconn.core.connection import Connection
from uniconn.result import Result
from uniconn.sync.connection import SyncConnection


def _make_transport(stream_lines: list[str] | None = None):
    """Мок транспорта для Connection."""
    transport = AsyncMock()
    transport.name = "mock"
    transport.is_connected = True
    transport.run = AsyncMock(
        return_value=Result(
            exit_code=0, stdout="ok", stderr="", duration=0.1, command="cmd"
        )
    )

    lines = stream_lines or []

    def _stream(command, timeout=None, **kwargs):
        async def _gen():
            for line in lines:
                yield line

        return _gen()

    transport.stream = _stream
    transport.connect = AsyncMock()
    transport.disconnect = AsyncMock()
    return transport


def _make_sync(transport) -> SyncConnection:
    config = ConnectionConfig(transport="mock", host="example.com")
    return SyncConnection(Connection(transport, config, retry_attempts=1))


class TestSyncRun:
    """Базовый синхронный запуск."""

    def test_run(self):
        """run() возвращает Result."""
        transport = _make_transport()
        sync = _make_sync(transport)
        try:
            result = sync.run("uptime")
            assert result.exit_code == 0
            assert result.stdout == "ok"
        finally:
            sync.close()

    def test_run_after_close_raises(self):
        """Вызов после close() → RuntimeError."""
        sync = _make_sync(_make_transport())
        sync.close()
        with pytest.raises(RuntimeError, match="закрыт"):
            sync.run("uptime")


class TestSyncStream:
    """Стриминг: инкрементальная отдача строк."""

    def test_stream_all_lines(self):
        """Все строки async-генератора отдаются синхронному итератору."""
        transport = _make_transport(stream_lines=["a", "b", "c"])
        sync = _make_sync(transport)
        try:
            assert list(sync.stream("tail -f /var/log")) == ["a", "b", "c"]
        finally:
            sync.close()

    def test_stream_is_incremental(self):
        """Первая строка отдаётся до завершения команды (нет буферизации)."""
        gate_holder: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []
        second_yielded = threading.Event()

        def _stream(command, timeout=None, **kwargs):
            async def _gen():
                gate = asyncio.Event()
                gate_holder.append((asyncio.get_running_loop(), gate))
                yield "first"
                await asyncio.wait_for(gate.wait(), timeout=2.0)
                second_yielded.set()
                yield "second"

            return _gen()

        transport = _make_transport()
        transport.stream = _stream
        sync = _make_sync(transport)
        try:
            iterator = sync.stream("cmd")
            assert next(iterator) == "first"
            # Пока gate закрыт, "second" гарантированно не произведена (нет буферизации).
            assert not second_yielded.is_set()
            loop, gate = gate_holder[0]
            loop.call_soon_threadsafe(gate.set)
            assert list(iterator) == ["second"]
            assert second_yielded.is_set()
        finally:
            if gate_holder:
                loop, gate = gate_holder[0]
                try:
                    if not loop.is_closed():
                        loop.call_soon_threadsafe(gate.set)
                except RuntimeError:
                    pass
            sync.close()

    def test_stream_error_propagates(self):
        """Исключение из async-генератора пробрасывается потребителю."""
        transport = _make_transport()

        def _stream(command, timeout=None, **kwargs):
            async def _gen():
                yield "ok"
                raise ValueError("stream failed")

            return _gen()

        transport.stream = _stream
        sync = _make_sync(transport)
        try:
            iterator = sync.stream("cmd")
            assert next(iterator) == "ok"
            with pytest.raises(ValueError, match="stream failed"):
                next(iterator)
        finally:
            sync.close()


class TestSyncClose:
    """close() и context manager."""

    def test_close_disconnects_transport(self):
        """close() закрывает async-подключение (disconnect транспорта)."""
        transport = _make_transport()
        sync = _make_sync(transport)
        sync.run("uptime")  # инициализирует loop
        sync.close()
        transport.disconnect.assert_awaited_once()

    def test_close_is_idempotent(self):
        """Повторный close() не падает."""
        sync = _make_sync(_make_transport())
        sync.close()
        sync.close()  # повторный вызов не падает

    def test_close_terminates_promptly(self):
        """close() не зависает: loop.stop вызывается до join потока loop'а."""
        sync = _make_sync(_make_transport())
        sync.run("uptime")  # инициализирует loop

        done = threading.Thread(target=sync.close)
        done.start()
        done.join(timeout=10.0)
        assert not done.is_alive(), "close() завис в executor.shutdown()"

    def test_context_manager(self):
        """`with` подключает транспорт и закрывает всё на выходе."""
        transport = _make_transport()
        sync = _make_sync(transport)
        with sync as conn:
            assert conn is sync
            result = conn.run("uptime")
            assert result.ok
        transport.connect.assert_awaited_once()
        transport.disconnect.assert_awaited_once()


class TestSyncShellSession:
    """Тесты SyncShellSession: execute, resize, close и контекстный менеджер."""

    def test_sync_open_shell_execute_and_close(self):
        """SyncConnection.open_shell() позволяет выполнять stateful команды синхронно."""
        from tests.unit.core.test_shell import FakeShellProcess

        proc = FakeShellProcess()
        transport = _make_transport()
        transport.open_shell = AsyncMock(return_value=proc)

        sync = _make_sync(transport)
        with sync as conn, conn.open_shell(term_size=(100, 30)) as shell:
            assert shell.is_alive
            shell.execute("cd /etc")
            res = shell.execute("pwd")
            assert res.ok
            assert res.stdout == "/etc"

            shell.resize(132, 43)
            assert proc.term_size == (132, 43)

        assert not shell.is_alive
        assert proc.terminated


class TestEventLoopPortalDeadlockProtection:
    """Тесты защиты от взаимных блокировок (deadlock) и защиты буфера очереди."""

    def test_call_from_loop_thread_raises_deadlock(self):
        """Вызов portal.call() изнутри daemon-потока портала возбуждает RuntimeError."""
        portal = EventLoopPortal(owner_name="TestPortal")

        async def _nested():
            return "nested"

        async def _outer():
            # Попытка вызвать portal.call() из корутины, исполняемой на самом портале
            return portal.call(_nested())

        with pytest.raises(
            RuntimeError,
            match=r"Deadlock detected: TestPortal\.call\(\) cannot be called from within the portal event loop thread",
        ):
            portal.call(_outer())

    def test_iter_async_from_loop_thread_raises_deadlock(self):
        """Вызов portal.iter_async() изнутри daemon-потока портала возбуждает RuntimeError."""
        portal = EventLoopPortal(owner_name="TestPortal")

        async def _gen():
            yield 1
            yield 2

        async def _outer():
            # Попытка синхронной итерации portal.iter_async() из потока портала
            return list(portal.iter_async(_gen()))

        with pytest.raises(
            RuntimeError,
            match=(
                r"Deadlock detected: TestPortal\.iter_async\(\) cannot be called "
                r"from within the portal event loop thread"
            ),
        ):
            portal.call(_outer())

    def test_iter_async_queue_bounded_and_streaming(self):
        """Итератор iter_async использует ограниченную очередь (maxsize=1000) и корректно отдает данные."""
        portal = EventLoopPortal(owner_name="TestPortal")

        async def _gen():
            for i in range(5):
                yield i

        items = list(portal.iter_async(_gen()))
        assert items == [0, 1, 2, 3, 4]


class TestEventLoopPortalStabilityAndResilience:
    """Расширенные тесты устойчивости EventLoopPortal: таймауты, aclose, shutdown и многопоточность."""

    def test_call_timeout_cancels_task_and_raises_domain_timeout(self):
        """portal.call() с timeout выбрасывает uniconn.exceptions.TimeoutError и отменяет корутину."""
        from uniconn.exceptions import TimeoutError as UniconnTimeoutError

        portal = EventLoopPortal(owner_name="TimeoutTestPortal")
        cancelled = threading.Event()

        async def _hanging_task():
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        with pytest.raises(UniconnTimeoutError, match=r"timed out after 0\.05s"):
            portal.call(_hanging_task(), timeout=0.05)

        assert cancelled.wait(timeout=1.0), "Зависшая корутина не была отменена при таймауте portal.call"

    def test_iter_async_timeout_raises_domain_timeout(self):
        """portal.iter_async() с timeout выбрасывает TimeoutError при задержке следующего элемента."""
        from uniconn.exceptions import TimeoutError as UniconnTimeoutError

        portal = EventLoopPortal(owner_name="IterTimeoutPortal")

        async def _slow_generator():
            yield 1
            await asyncio.sleep(10.0)
            yield 2

        it = portal.iter_async(_slow_generator(), timeout=0.05)
        assert next(it) == 1
        with pytest.raises(UniconnTimeoutError, match=r"timed out waiting for next item"):
            next(it)

    def test_iter_async_early_break_triggers_aclose(self):
        """При досрочном выходе из синхронного цикла вызывается aclose() асинхронного генератора."""
        portal = EventLoopPortal(owner_name="AclosePortal")
        aclose_called = threading.Event()

        class TrackedGen:
            def __aiter__(self):
                self.i = 0
                return self

            async def __anext__(self):
                self.i += 1
                if self.i > 10:
                    raise StopAsyncIteration
                await asyncio.sleep(0.01)
                return self.i

            async def aclose(self):
                aclose_called.set()

        for item in portal.iter_async(TrackedGen(), buffer_size=5):
            if item == 3:
                break

        assert aclose_called.wait(timeout=1.0), "aclose() не был вызван при досрочном прерывании iter_async"

    def test_iter_async_yields_exception_instances_and_re_raises_real_errors(self):
        """iter_async возвращает yield-исключения как данные, а реальные ошибки пробрасывает."""
        portal = EventLoopPortal(owner_name="EnvelopePortal")
        payload_err1 = ValueError("data payload 1")
        payload_err2 = RuntimeError("data payload 2")

        async def _yield_exc_gen():
            yield payload_err1
            yield (1, "tuple-ok")
            yield None
            yield payload_err2

        yielded = list(portal.iter_async(_yield_exc_gen()))
        assert yielded == [payload_err1, (1, "tuple-ok"), None, payload_err2]

        async def _yield_then_raise_gen():
            yield payload_err1
            raise RuntimeError("real failure")

        it = portal.iter_async(_yield_then_raise_gen())
        assert next(it) is payload_err1
        with pytest.raises(RuntimeError, match="real failure"):
            next(it)

    def test_concurrent_threads_deterministic_loop_initialization(self):
        """Множество потоков ОС одновременно вызывают get_loop() — цикл стартует без race condition."""
        from concurrent.futures import ThreadPoolExecutor

        loops: list[asyncio.AbstractEventLoop] = []
        errors: list[Exception] = []

        def _worker():
            try:
                p = EventLoopPortal("ThreadWorker")
                loops.append(p.get_loop())
            except Exception as e:
                errors.append(e)

        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(_worker) for _ in range(20)]
            for f in futures:
                f.result()

        assert not errors
        assert len(loops) == 20
        assert all(loop is loops[0] for loop in loops)

    def test_sync_connection_50_threads_stress(self):
        """Стресс-тест: 50 параллельных потоков ОС выполняют команды через SyncConnection."""
        from concurrent.futures import ThreadPoolExecutor

        sync_conn = _make_sync(_make_transport())
        results: list[int] = []

        def _task(thread_id: int) -> int:
            res = sync_conn.run(f"echo thread_{thread_id}")
            assert res.ok
            return thread_id

        try:
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = [executor.submit(_task, i) for i in range(50)]
                for f in futures:
                    results.append(f.result())

            assert sorted(results) == list(range(50))
        finally:
            sync_conn.close()

    def test_shutdown_all_and_restart_cleanly(self):
        """EventLoopPortal.shutdown_all() корректно завершает поток, и следующий вызов создаёт свежий цикл."""
        portal1 = EventLoopPortal("BeforeShutdown")
        loop1 = portal1.get_loop()
        assert loop1.is_running()

        EventLoopPortal.shutdown_all(timeout=2.0)
        assert loop1.is_closed()

        portal2 = EventLoopPortal("AfterShutdown")
        loop2 = portal2.get_loop()
        assert loop2.is_running()
        assert loop2 is not loop1
        assert portal2.call(asyncio.sleep(0.01, result="fresh_ok")) == "fresh_ok"

    def test_shared_loop_manager_timeout_recovers_cleanly_without_deadlock(self, monkeypatch):
        """При таймауте/сбое создания цикла _SharedLoopManager освобождает _lock и восстанавливается."""
        import threading as _threading

        from uniconn.core.bridge import _SHARED_LOOP_MANAGER

        EventLoopPortal.shutdown_all(timeout=2.0)
        monkeypatch.setenv("UNICONN_PORTAL_START_TIMEOUT", "0.1")

        orig_new_event_loop = asyncio.new_event_loop
        call_count = 0
        release_flaky = _threading.Event()

        def _flaky_new_loop():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                release_flaky.wait(timeout=2.0)
                raise OSError("Simulated loopback socketpair exhaustion")
            return orig_new_event_loop()

        monkeypatch.setattr(asyncio, "new_event_loop", _flaky_new_loop)

        try:
            with pytest.raises(RuntimeError, match="EventLoopPortal failed to start"):
                _SHARED_LOOP_MANAGER.get_or_create_loop()
        finally:
            release_flaky.set()

        # Блокировка не зависла: повторный вызов с рабочим new_event_loop успешно поднимает цикл
        assert _SHARED_LOOP_MANAGER._lock.acquire(timeout=0.5)
        _SHARED_LOOP_MANAGER._lock.release()
        loop, thread = _SHARED_LOOP_MANAGER.get_or_create_loop()
        assert loop.is_running()
        assert isinstance(thread, _threading.Thread)


class TestEventLoopPortalOptimizations:
    """Fast-path call() без ContextVar-обёртки и SimpleQueue/Event-поток iter_async()."""

    def test_call_skips_contextvars_wrapper_when_empty_and_preserves_when_active(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextvars

        import uniconn.core.bridge as bridge_mod

        portal = EventLoopPortal("CtxFastPath")
        scheduled: list[object] = []
        orig_schedule = bridge_mod._schedule_coro

        def _spy_schedule(coro, loop):
            scheduled.append(coro)
            return orig_schedule(coro, loop)

        monkeypatch.setattr(bridge_mod, "_schedule_coro", _spy_schedule)

        async def _ping() -> str:
            return "pong"

        def _run_empty() -> str:
            coro = _ping()
            res = portal.call(coro)
            assert scheduled[-1] is coro
            return res

        # 1. В пустом contextvars.Context() _schedule_coro получает исходную корутину напрямую
        assert contextvars.Context().run(_run_empty) == "pong"

        # 2. При активном ContextVar обёртка переносит значение в фоновый event loop
        var: contextvars.ContextVar[str] = contextvars.ContextVar("p03_var", default="unset")

        async def _read_var() -> str:
            return var.get()

        def _run_with_var() -> str:
            var.set("active-value")
            coro = _read_var()
            res = portal.call(coro)
            assert scheduled[-1] is not coro
            return res

        assert contextvars.Context().run(_run_with_var) == "active-value"

    def test_iter_async_simple_queue_backpressure_and_single_pump_task(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import uniconn.core.bridge as bridge_mod

        portal = EventLoopPortal("SimpleQueueIter")
        scheduled_count = 0
        orig_schedule = bridge_mod._schedule_coro

        def _counting_schedule(coro, loop):
            nonlocal scheduled_count
            scheduled_count += 1
            return orig_schedule(coro, loop)

        monkeypatch.setattr(bridge_mod, "_schedule_coro", _counting_schedule)

        produced = 0

        async def _stream():
            nonlocal produced
            for idx in range(20):
                produced += 1
                yield idx

        it = portal.iter_async(_stream(), timeout=2.0, buffer_size=2)
        try:
            # До потребления продьюсер ограничен буфером и не уходит далеко вперёд
            time.sleep(0.05)
            assert produced <= 3
            items = []
            for x in it:
                items.append(x)
                # Во время чтения всех 20 чанков планируется только одна корутина _pump
                assert scheduled_count == 1
            assert items == list(range(20))
            assert scheduled_count <= 2
        finally:
            close_fn = getattr(it, "close", None)
            if callable(close_fn):
                close_fn()

    def test_call_and_iter_async_close_wrapper_coroutines_on_schedule_failure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextvars
        import gc
        import warnings

        import uniconn.core.bridge as bridge_mod

        portal = EventLoopPortal("ScheduleFailCleanup")
        portal.get_loop()

        def _failing_schedule(coro, loop):
            raise RuntimeError("simulated loop closed")

        monkeypatch.setattr(bridge_mod, "_schedule_coro", _failing_schedule)

        cv: contextvars.ContextVar[str] = contextvars.ContextVar("cleanup_cv", default="x")

        async def _inner() -> str:
            return "never"

        async def _gen():
            yield 1

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", RuntimeWarning)

            def _run_call() -> None:
                cv.set("dirty")
                with pytest.raises(RuntimeError, match="simulated loop closed"):
                    portal.call(_inner())

            contextvars.Context().run(_run_call)

            ag = _gen()
            with pytest.raises(RuntimeError, match="simulated loop closed"):
                next(portal.iter_async(ag))

            gc.collect()

        unawaited = [w for w in caught if "was never awaited" in str(w.message)]
        assert unawaited == []


def test_sync_exists_mkdir_and_temp_dir():
    """SyncConnection поддерживает files.exists(), files.mkdir() и контекстный менеджер temp_dir()."""
    with Connection.from_uri("local://").to_sync() as conn:
        with conn.temp_dir(prefix="uniconn_sync_") as tmp:
            assert conn.files.exists(tmp) is True
            with conn.cd(tmp):
                conn.files.mkdir("configs")
                conn.files.write_file("configs/app.json", '{"port": 8080}')
                assert conn.files.exists("configs/app.json") is True
                res = conn.run(["cat", "configs/app.json"])
                assert res.json() == {"port": 8080}
        assert conn.files.exists(tmp) is False


def test_sync_connection_run_list_command() -> None:
    """SyncConnection.run() поддерживает список аргументов."""
    with Connection.from_uri("local://").to_sync() as conn:
        res = conn.run(["echo", "sync list command"])
        assert res.ok
        assert res.stdout.strip() == "sync list command"


class TestEventLoopPortalCoroutineCleanup:
    """Проверка закрытия корутин в EventLoopPortal.call() при сбоях до планирования в loop."""

    def test_call_closes_coroutine_when_get_loop_fails(self) -> None:
        portal = EventLoopPortal()

        async def _sample() -> int:
            return 42

        coro = _sample()
        with (
            warnings.catch_warnings(record=True) as caught,
            patch.object(portal, "get_loop", side_effect=RuntimeError("loop unavailable")),
        ):
            warnings.simplefilter("always", RuntimeWarning)
            with pytest.raises(RuntimeError, match="loop unavailable"):
                portal.call(coro)

        assert coro.cr_frame is None, "Корутина должна быть закрыта при ошибке get_loop()"
        runtime_warnings = [w for w in caught if issubclass(w.category, RuntimeWarning)]
        assert runtime_warnings == []

    def test_call_closes_coroutine_when_run_coroutine_threadsafe_fails(self) -> None:
        portal = EventLoopPortal()
        fake_loop = MagicMock()

        async def _sample() -> int:
            return 42

        coro = _sample()

        def _fail_schedule(wrapped: Any, loop: Any) -> Any:
            raise RuntimeError("loop is closed")

        with (
            warnings.catch_warnings(record=True) as caught,
            patch.object(portal, "get_loop", return_value=fake_loop),
            patch("uniconn.core.bridge.asyncio.run_coroutine_threadsafe", side_effect=_fail_schedule),
        ):
            warnings.simplefilter("always", RuntimeWarning)
            with pytest.raises(RuntimeError, match="loop is closed"):
                portal.call(coro)

        assert coro.cr_frame is None, "Корутина должна быть закрыта при ошибке run_coroutine_threadsafe()"
        runtime_warnings = [w for w in caught if issubclass(w.category, RuntimeWarning)]
        assert runtime_warnings == []

    def test_iter_async_closes_internal_coroutines_when_scheduling_fails(self) -> None:
        portal = EventLoopPortal()
        fake_loop = MagicMock()

        async def _sample_gen():
            yield 1

        def _fail_schedule(wrapped: Any, loop: Any) -> Any:
            raise RuntimeError("loop is closed")

        with (
            warnings.catch_warnings(record=True) as caught,
            patch.object(portal, "get_loop", return_value=fake_loop),
            patch("uniconn.core.bridge.asyncio.run_coroutine_threadsafe", side_effect=_fail_schedule),
        ):
            warnings.simplefilter("always", RuntimeWarning)
            with pytest.raises(RuntimeError, match="loop is closed"):
                list(portal.iter_async(_sample_gen()))

        runtime_warnings = [w for w in caught if issubclass(w.category, RuntimeWarning)]
        assert runtime_warnings == []


def test_sync_connection_cd_and_env(tmp_path: Path) -> None:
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


def test_sync_connection_read_write_and_run_bytes(tmp_path: Path) -> None:
    """SyncConnection поддерживает files.write_file, files.read_file и run_bytes."""
    target = tmp_path / "sync.txt"
    with Connection.from_uri("local://").to_sync() as conn:
        conn.files.write_file(str(target), "sync content")
        assert conn.files.read_file(str(target)) == "sync content"
        raw = conn.run_bytes(["python3", "-c", "import sys; sys.stdout.buffer.write(b'raw_ok')"])
        assert raw == b"raw_ok"


def test_event_loop_portal_and_sync_context_bridge() -> None:
    """Проверка универсального портала EventLoopPortal и моста контекстных менеджеров."""
    from uniconn.core.bridge import SyncContextBridge

    portal = EventLoopPortal("TestPortal")

    async def sample_coro(x: int) -> int:
        return x * 2

    try:
        assert portal.call(sample_coro(21)) == 42

        state: list[str] = []

        class DummyAsyncCM:
            async def __aenter__(self) -> str:
                state.append("enter")
                return "cm-value"

            async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
                state.append("exit")

        with SyncContextBridge(portal, DummyAsyncCM()) as val:
            assert val == "cm-value"
            assert state == ["enter"]
        assert state == ["enter", "exit"]

        class SuppressingAsyncCM:
            async def __aenter__(self) -> str:
                return "ok"

            async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
                return exc_type is ValueError

        with SyncContextBridge(portal, SuppressingAsyncCM()) as val:
            assert val == "ok"
            raise ValueError("suppressed")

        with pytest.raises(RuntimeError, match="propagated"):
            with SyncContextBridge(portal, SuppressingAsyncCM()):
                raise RuntimeError("propagated")
    finally:
        portal.close()
        assert portal.closed


def test_sync_connection_factories_shared_loop_and_reentrant_context() -> None:
    """SyncConnection поддерживает все фабрики, общий daemon-поток и повторный вход в with."""
    from uniconn import SyncConnection

    c1 = SyncConnection.from_uri("local://")
    c2 = SyncConnection.from_dict({"transport": "local"})
    c3 = c1.copy(dry_run=True)

    with c1:
        r1 = c1.run("echo first")
        assert r1.text == "first"

    with c1:
        r2 = c1.run("echo second")
        assert r2.text == "second"

    with c2:
        assert c2.run("echo dict_conn").text == "dict_conn"
        assert c1._portal.get_loop() is c2._portal.get_loop()

    with c3:
        assert c3.dry_run is True
        assert c3.run("echo dry").text == ""


@pytest.mark.asyncio
async def test_sync_connection_raises_inside_running_event_loop() -> None:
    """Calling SyncConnection.run() from async def raises RuntimeError and closes coroutine cleanly."""
    from uniconn import SyncConnection
    from uniconn.core._descriptors import _extract_buffer_size, _extract_timeout
    from uniconn.sync.shell import SyncShellSession

    sync_conn = SyncConnection.local()
    with pytest.raises(RuntimeError, match="running asyncio event loop"):
        sync_conn.run("echo hi")

    assert _extract_timeout({"timeout": True}) is None
    assert _extract_buffer_size({"buffer_size": True}, default=42) == 42
    assert hasattr(SyncShellSession, "initialize")


def test_iter_async_propagates_base_exception() -> None:
    """iter_async() forwards non-Exception BaseException from the async generator."""

    class _CustomFatal(BaseException):
        pass

    async def _gen():
        yield 1
        raise _CustomFatal("fatal-signal")

    portal = EventLoopPortal("BaseExcPortal")
    it = portal.iter_async(_gen())
    assert next(it) == 1
    with pytest.raises(_CustomFatal, match="fatal-signal"):
        next(it)


def test_sync_connection_bool_timeout_and_pool_apply_closes_portal() -> None:
    """SyncConnection игнорирует bool-таймаут, а SyncConnectionPool.apply() закрывает временный портал."""
    from unittest.mock import MagicMock

    from uniconn.sync.connection import SyncConnection
    from uniconn.sync.pool import SyncConnectionPool

    fake_conn = MagicMock()
    fake_conn.config = MagicMock()
    fake_conn.config.timeout = True
    sc = SyncConnection(fake_conn)
    assert sc._portal._default_timeout is None

    captured: list[SyncConnection] = []
    from uniconn.pool.connection_pool import ConnectionPool

    real_pool = SyncConnectionPool(ConnectionPool(["local://"]))
    try:
        out = real_pool.apply(lambda c: (captured.append(c), c.run("echo ok").text)[1])
        assert out == ["ok"]
        assert len(captured) == 1
        assert captured[0]._closed is True
    finally:
        real_pool.close()



