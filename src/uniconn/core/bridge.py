# src/uniconn/core/bridge.py
"""Универсальный портал исполнения асинхронных корутин и типизированные дескрипторы Sync-слоя.

Устраняет дублирование кода и сигнатур между ``Connection``, доменными сервисами,
``SyncConnection``, ``SyncConnectionPool`` и ``SyncShellSession``, переиспользуя единый
разделяемый фоновый цикл событий (Singleton Event Loop Portal) и ``ParamSpec``-дескрипторы.
"""

from __future__ import annotations

import asyncio
import atexit
import builtins
import concurrent.futures
import contextlib
import contextvars
import inspect
import math
import os
import queue
import threading
from collections.abc import AsyncIterator, Coroutine, Iterator
from typing import Any, ClassVar, Generic, TypeVar

from ..exceptions import TimeoutError

R = TypeVar("R")
T = TypeVar("T")
_STREAM_DONE = object()
_STREAM_ITEM = object()
_STREAM_ERROR = object()


def _close_coro(coro: Any) -> None:
    """Безопасно закрыть незапланированную корутину без выброса исключений."""
    close_fn = getattr(coro, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def _close_async_gen_sync(async_gen: Any) -> None:
    """Закрыть корутину ``aclose()`` асинхронного генератора до его запуска."""
    aclose_fn = getattr(async_gen, "aclose", None)
    if callable(aclose_fn):
        with contextlib.suppress(Exception):
            _close_coro(aclose_fn())


def _schedule_coro(coro: Coroutine[Any, Any, Any], loop: asyncio.AbstractEventLoop) -> concurrent.futures.Future[Any]:
    """Запланировать корутину в event loop, гарантированно закрывая её при сбое."""
    try:
        return asyncio.run_coroutine_threadsafe(coro, loop)
    except BaseException:
        _close_coro(coro)
        raise


class _SharedLoopManager:
    """Синглтон управления фоновым daemon-потоком с asyncio event loop."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._ready_event: threading.Event | None = None
        self._pid: int | None = None

    @property
    def loop(self) -> asyncio.AbstractEventLoop | None:
        return self._loop

    @property
    def thread(self) -> threading.Thread | None:
        return self._thread

    @property
    def pid(self) -> int | None:
        return self._pid

    def is_running(self) -> bool:
        return (
            self._pid == os.getpid()
            and self._loop is not None
            and not self._loop.is_closed()
            and self._thread is not None
            and self._thread.is_alive()
        )

    def reset_after_fork(self) -> None:
        """Сбросить состояние менеджера в дочернем процессе после os.fork()."""
        self._lock = threading.Lock()
        self._loop = None
        self._thread = None
        self._ready_event = None
        self._pid = os.getpid()

    def get_or_create_loop(self) -> tuple[asyncio.AbstractEventLoop, threading.Thread]:
        if self._pid is not None and self._pid != os.getpid():
            self.reset_after_fork()

        with self._lock:
            if not self.is_running():
                ready_event = threading.Event()
                self._ready_event = ready_event
                created_loop: list[asyncio.AbstractEventLoop] = []
                creation_errors: list[BaseException] = []

                def _create_loop_safe() -> asyncio.AbstractEventLoop:
                    try:
                        return asyncio.new_event_loop()
                    except OSError:
                        if os.name == "nt":
                            selector_policy = getattr(asyncio, "WindowsSelectorEventLoopPolicy", None)
                            if selector_policy is not None:
                                return selector_policy().new_event_loop()
                        raise

                def _run_loop_worker() -> None:
                    loop: asyncio.AbstractEventLoop | None = None
                    try:
                        loop = _create_loop_safe()
                        created_loop.append(loop)
                        asyncio.set_event_loop(loop)
                        loop.call_soon(ready_event.set)
                        loop.run_forever()
                    except BaseException as exc:
                        creation_errors.append(exc)
                        ready_event.set()
                    finally:
                        asyncio.set_event_loop(None)

                thread = threading.Thread(
                    target=_run_loop_worker,
                    name="uniconn-event-loop-portal",
                    daemon=True,
                )
                thread.start()

                raw_timeout = os.environ.get("UNICONN_PORTAL_START_TIMEOUT", "5.0")
                try:
                    start_timeout = max(0.1, float(raw_timeout))
                except ValueError:
                    start_timeout = 5.0

                if not ready_event.wait(timeout=start_timeout):
                    if created_loop:
                        with contextlib.suppress(Exception):
                            created_loop[0].call_soon_threadsafe(created_loop[0].stop)
                    raise RuntimeError(
                        f"EventLoopPortal failed to start background event loop within {start_timeout:.1f}s "
                        "(check Windows loopback socket isolation or firewall policy)"
                    )

                if creation_errors:
                    if created_loop and not created_loop[0].is_closed():
                        with contextlib.suppress(Exception):
                            created_loop[0].close()
                    raise RuntimeError(
                        f"EventLoopPortal failed to initialize background event loop: {creation_errors[0]}"
                    ) from creation_errors[0]

                self._loop = created_loop[0]
                self._thread = thread
                self._pid = os.getpid()

            if self._loop is None or self._thread is None:
                raise RuntimeError("EventLoopPortal failed to initialize background event loop")
            return self._loop, self._thread

    def shutdown(self, timeout: float = 3.0) -> None:
        with self._lock:
            loop = self._loop
            thread = self._thread
            if loop is not None and not loop.is_closed():
                if loop.is_running() and threading.current_thread() is not thread:
                    async def _cancel_all_tasks() -> None:
                        current = asyncio.current_task()
                        pending = [t for t in asyncio.all_tasks() if t is not current and not t.done()]
                        for task in pending:
                            task.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)

                    with contextlib.suppress(Exception):
                        fut = asyncio.run_coroutine_threadsafe(_cancel_all_tasks(), loop)
                        fut.result(timeout=min(float(timeout), 1.0))
                with contextlib.suppress(Exception):
                    loop.call_soon_threadsafe(loop.stop)

            if (
                thread is not None
                and thread.is_alive()
                and threading.current_thread() is not thread
            ):
                thread.join(timeout=timeout)

            if loop is not None and not loop.is_closed():
                with contextlib.suppress(Exception):
                    loop.close()

            self._loop = None
            self._thread = None
            self._ready_event = None
            self._pid = None


_SHARED_LOOP_MANAGER = _SharedLoopManager()


class EventLoopPortal:
    """Управляет разделяемым ``asyncio.AbstractEventLoop`` в фоновом daemon-потоке.

    Безопасно исполняет корутины, асинхронные контекстные менеджеры и
    асинхронные генераторы из синхронного кода через ``run_coroutine_threadsafe``.
    Все экземпляры ``EventLoopPortal`` разделяют один общий daemon-поток,
    предотвращая создание десятков потоков ОС при работе с множеством ``SyncConnection``.
    """

    _shared_loop: ClassVar[asyncio.AbstractEventLoop | None] = None
    _shared_thread: ClassVar[threading.Thread | None] = None
    _shared_lock: ClassVar[threading.Lock] = _SHARED_LOOP_MANAGER._lock

    def __init__(
        self,
        owner_name: str = "SyncPortal",
        default_timeout: float | None = None,
    ) -> None:
        """Инициализировать портал фонового цикла событий."""
        self._owner_name = owner_name
        self._default_timeout = (
            float(default_timeout)
            if isinstance(default_timeout, (int, float))
            and not isinstance(default_timeout, bool)
            and math.isfinite(default_timeout)
            else None
        )
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: threading.Thread | None = None
        self._loop_lock = self._shared_lock
        self._closed = False

    @property
    def closed(self) -> bool:
        """Признак того, что портал закрыт."""
        return self._closed

    def reopen(self) -> None:
        """Повторно активировать портал (например, при повторном входе в ``with sync_conn:``)."""
        self._closed = False

    @staticmethod
    def _run_loop_forever(loop: asyncio.AbstractEventLoop) -> None:
        """Запустить event loop до вызова ``loop.stop()``."""
        asyncio.set_event_loop(loop)
        try:
            loop.run_forever()
        finally:
            asyncio.set_event_loop(None)

    @classmethod
    def _ensure_shared_loop(
        cls,
    ) -> tuple[asyncio.AbstractEventLoop, threading.Thread]:
        """Лениво создать и запустить единый фоновый event loop в daemon-потоке."""
        loop, thread = _SHARED_LOOP_MANAGER.get_or_create_loop()
        cls._shared_loop = loop
        cls._shared_thread = thread
        cls._shared_lock = _SHARED_LOOP_MANAGER._lock
        return loop, thread

    @classmethod
    def reset_after_fork(cls) -> None:
        """Сбросить разделяемый фоновый event loop в дочернем процессе после ``os.fork()``."""
        _SHARED_LOOP_MANAGER.reset_after_fork()
        cls._shared_loop = None
        cls._shared_thread = None
        cls._shared_lock = _SHARED_LOOP_MANAGER._lock

    @classmethod
    def shutdown_all(cls, timeout: float = 3.0) -> None:
        """Остановить общий фоновый event loop и завершить поток (для тестов или shutdown)."""
        _SHARED_LOOP_MANAGER.shutdown(timeout=timeout)
        cls._shared_loop = None
        cls._shared_thread = None

    def get_loop(self) -> asyncio.AbstractEventLoop:
        """Вернуть активный фоновый event loop в daemon-потоке."""
        loop, thread = self._ensure_shared_loop()
        self._loop = loop
        self._loop_thread = thread
        return loop

    def _check_not_in_event_loop(self, method_name: str, cleanup: Any) -> None:
        shared_thread = _SHARED_LOOP_MANAGER.thread
        current_thread = threading.current_thread()
        if (
            (self._loop_thread is not None and current_thread is self._loop_thread)
            or (shared_thread is not None and current_thread is shared_thread)
        ):
            cleanup()
            raise RuntimeError(
                f"Deadlock detected: {self._owner_name}.{method_name}() cannot be called "
                "from within the portal event loop thread. Await the coroutine directly instead."
            )
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not None:
            cleanup()
            raise RuntimeError(
                f"Deadlock detected: {self._owner_name}.{method_name}() cannot be called "
                "from within a running asyncio event loop. Await the async API directly instead."
            )

    def call(self, coro: Any, timeout: float | None = None) -> Any:
        """Синхронно выполнить корутину в фоновом event loop и вернуть результат."""
        if (
            self._loop_thread is not None
            and not self._loop_thread.is_alive()
            and threading.current_thread() is not self._loop_thread
        ):
            self._loop = None
            self._loop_thread = None

        shared_thread = _SHARED_LOOP_MANAGER.thread
        if self._loop_thread is None and shared_thread is not None and shared_thread.is_alive():
            self._loop_thread = shared_thread

        self._check_not_in_event_loop("call", lambda: _close_coro(coro))

        if self._closed:
            _close_coro(coro)
            raise RuntimeError(f"{self._owner_name} уже закрыт")

        raw_timeout = timeout if timeout is not None else self._default_timeout
        effective_timeout = (
            float(raw_timeout)
            if isinstance(raw_timeout, (int, float))
            and not isinstance(raw_timeout, bool)
            and math.isfinite(raw_timeout)
            else None
        )
        try:
            loop = self.get_loop()
            caller_ctx = contextvars.copy_context()
        except BaseException:
            _close_coro(coro)
            raise

        if caller_ctx:
            async def _run_in_caller_context() -> Any:
                for var, val in caller_ctx.items():
                    var.set(val)
                return await coro

            target_coro: Coroutine[Any, Any, Any] = _run_in_caller_context()
        else:
            target_coro = coro

        try:
            future = _schedule_coro(target_coro, loop)
        except BaseException:
            _close_coro(target_coro)
            if target_coro is not coro:
                _close_coro(coro)
            raise
        try:
            return future.result(timeout=effective_timeout)
        except (concurrent.futures.TimeoutError, builtins.TimeoutError):
            future.cancel()
            raise TimeoutError(
                f"{self._owner_name}.call() timed out after {effective_timeout}s"
            ) from None

    def iter_async(
        self,
        async_gen: AsyncIterator[T],
        buffer_size: int = 1000,
        timeout: float | None = None,
    ) -> Iterator[T]:
        """Преобразовать асинхронный генератор в синхронный итератор через очередь."""
        if (
            self._loop_thread is not None
            and not self._loop_thread.is_alive()
            and threading.current_thread() is not self._loop_thread
        ):
            self._loop = None
            self._loop_thread = None

        shared_thread = _SHARED_LOOP_MANAGER.thread
        if self._loop_thread is None and shared_thread is not None and shared_thread.is_alive():
            self._loop_thread = shared_thread

        self._check_not_in_event_loop("iter_async", lambda: _close_async_gen_sync(async_gen))

        if self._closed:
            _close_async_gen_sync(async_gen)
            raise RuntimeError(f"{self._owner_name} уже закрыт")

        raw_timeout = timeout if timeout is not None else self._default_timeout
        effective_timeout = (
            float(raw_timeout)
            if isinstance(raw_timeout, (int, float))
            and not isinstance(raw_timeout, bool)
            and math.isfinite(raw_timeout)
            else None
        )
        try:
            loop = self.get_loop()
            caller_ctx = contextvars.copy_context()
        except BaseException:
            _close_async_gen_sync(async_gen)
            raise
        limit = max(1, int(buffer_size))
        sync_q: queue.SimpleQueue[tuple[object, Any] | object] = queue.SimpleQueue()
        state_lock = threading.Lock()
        inflight = 0
        waiting_for_space = False
        space_event_holder: list[asyncio.Event | None] = [None]

        async def _pump() -> None:
            for var, val in caller_ctx.items():
                var.set(val)
            space_event = asyncio.Event()
            space_event_holder[0] = space_event
            nonlocal inflight, waiting_for_space
            try:
                async for item in async_gen:
                    while True:
                        with state_lock:
                            if inflight < limit:
                                waiting_for_space = False
                                inflight += 1
                                break
                            space_event.clear()
                            waiting_for_space = True
                        await space_event.wait()
                    sync_q.put((_STREAM_ITEM, item))
            except (asyncio.CancelledError, KeyboardInterrupt, SystemExit):
                raise
            except BaseException as exc:
                sync_q.put((_STREAM_ERROR, exc))
            else:
                sync_q.put(_STREAM_DONE)

        pump_coro = _pump()
        try:
            pump_future = _schedule_coro(pump_coro, loop)
        except BaseException:
            _close_coro(pump_coro)
            _close_async_gen_sync(async_gen)
            raise

        try:
            while True:
                try:
                    envelope = sync_q.get(timeout=effective_timeout)
                except queue.Empty:
                    raise TimeoutError(
                        f"{self._owner_name}.iter_async() timed out waiting for next item after {effective_timeout}s"
                    ) from None
                if envelope is _STREAM_DONE:
                    break
                if isinstance(envelope, tuple):
                    tag, payload = envelope
                    if tag is _STREAM_ERROR:
                        raise payload
                    if tag is _STREAM_ITEM:
                        ev_to_wake: asyncio.Event | None = None
                        with state_lock:
                            inflight = max(0, inflight - 1)
                            if waiting_for_space and inflight < limit:
                                waiting_for_space = False
                                ev_to_wake = space_event_holder[0]
                        if ev_to_wake is not None and not loop.is_closed():
                            with contextlib.suppress(RuntimeError):
                                loop.call_soon_threadsafe(ev_to_wake.set)
                        yield payload
        finally:
            if not pump_future.done():
                pump_future.cancel()
                with contextlib.suppress(BaseException):
                    pump_future.result(timeout=2.0)
            close_fn = getattr(async_gen, "aclose", None)
            if callable(close_fn):
                async def _do_aclose() -> None:
                    res = close_fn()
                    if inspect.isawaitable(res):
                        await res

                with contextlib.suppress(Exception):
                    aclose_fut = _schedule_coro(_do_aclose(), loop)
                    with contextlib.suppress(BaseException):
                        aclose_fut.result(timeout=2.0)

    def close(self, cleanup_coro: Any = None) -> None:
        """Выполнить финальную корутину очистки и пометить портал закрытым."""
        if self._closed:
            if cleanup_coro is not None:
                with contextlib.suppress(Exception):
                    cleanup_coro.close()
            return

        if cleanup_coro is not None:
            with contextlib.suppress(Exception):
                self.call(cleanup_coro)

        self._closed = True
        self._loop = None
        self._loop_thread = None


_register_at_fork = getattr(os, "register_at_fork", None)
if callable(_register_at_fork):
    _register_at_fork(after_in_child=EventLoopPortal.reset_after_fork)


def _atexit_shutdown_portal() -> None:
    with contextlib.suppress(Exception):
        EventLoopPortal.shutdown_all(timeout=1.0)


atexit.register(_atexit_shutdown_portal)


class SyncContextBridge(Generic[T]):
    """Адаптер произвольного ``AsyncContextManager[T]`` в синхронный контекстный менеджер."""

    def __init__(
        self,
        portal_or_owner: EventLoopPortal | Any,
        async_cm: Any,
        cast_fn: Any = None,
    ) -> None:
        """Инициализировать синхронный мост для асинхронного контекстного менеджера."""
        self._portal: EventLoopPortal = (
            portal_or_owner
            if isinstance(portal_or_owner, EventLoopPortal)
            else portal_or_owner._portal
        )
        self._async_cm = async_cm
        self._cast_fn = cast_fn

    def __enter__(self) -> T:
        """Войти в контекстный менеджер синхронно."""
        val = self._portal.call(self._async_cm.__aenter__())
        return self._cast_fn(val) if self._cast_fn is not None else val

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        """Выйти из контекстного менеджера синхронно, сохраняя подавление исключений."""
        return bool(self._portal.call(self._async_cm.__aexit__(exc_type, exc_val, exc_tb)))


from ._descriptors import (  # noqa: E402
    LazyAttr,
    SyncProxyMixin,
    _AsyncDelegateDescriptor,
    _ContextDelegateDescriptor,
    _extract_buffer_size,
    _extract_timeout,
    _PoolFanOutDictDescriptor,
    _resolve_attr_path,
    _SyncCloneDescriptor,
    _SyncContextDescriptor,
    _SyncFactoryDescriptor,
    _SyncIterDescriptor,
    _SyncListFactoryDescriptor,
    _SyncMethodDescriptor,
    async_delegate,
    context_delegate,
    lazy_module_attr,
    lazy_service,
    pool_fan_out_dict,
    sync_clone_method,
    sync_context,
    sync_factory,
    sync_iter,
    sync_list_factory,
    sync_method,
)

_ = (
    _AsyncDelegateDescriptor,
    _ContextDelegateDescriptor,
    _PoolFanOutDictDescriptor,
    _SyncCloneDescriptor,
    _SyncContextDescriptor,
    _SyncFactoryDescriptor,
    _SyncIterDescriptor,
    _SyncListFactoryDescriptor,
    _SyncMethodDescriptor,
    _extract_buffer_size,
    _extract_timeout,
    _resolve_attr_path,
)

__all__ = [
    "_SHARED_LOOP_MANAGER",
    "EventLoopPortal",
    "LazyAttr",
    "SyncContextBridge",
    "SyncProxyMixin",
    "_schedule_coro",
    "async_delegate",
    "context_delegate",
    "lazy_module_attr",
    "lazy_service",
    "pool_fan_out_dict",
    "sync_clone_method",
    "sync_context",
    "sync_factory",
    "sync_iter",
    "sync_list_factory",
    "sync_method",
]

