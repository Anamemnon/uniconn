# src/uniconn/sync/pool.py
"""Синхронная обёртка над ``ConnectionPool`` на базе ``EventLoopPortal`` и ``ParamSpec``-дескрипторов."""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self, TypeVar, overload

from ..config.inventory_providers import InventoryProvider
from ..core.bridge import (
    EventLoopPortal,
    LazyAttr,
    SyncProxyMixin,
    lazy_module_attr,
    sync_context,
    sync_iter,
    sync_method,
)
from ..core.connection import Connection
from ..core.resilience import CircuitBreaker, RateLimiter
from ..pool.connection_pool import ConnectionPool

if TYPE_CHECKING:
    from ._files_service import SyncPoolFileOperationsService
    from ._net_service import SyncPoolNetworkOperationsService
    from ._state_service import SyncPoolStateManagementService
    from .connection import SyncConnection

T = TypeVar("T")


class SyncConnectionPool(SyncProxyMixin):
    """Синхронная обёртка над ``ConnectionPool`` на базе ``EventLoopPortal``.

    Предоставляет групповое выполнение команд и проверок (``sync_pool.map``,
    ``sync_pool.apply``, ``sync_pool.stream``, ``sync_pool.ping``, ``sync_pool.wait_for_*``,
    ``sync_pool.gather_facts``), а также доменные пространства имён:

    - ``sync_pool.files`` (``SyncPoolFileOperationsService``)
    - ``sync_pool.state`` (``SyncPoolStateManagementService``)
    - ``sync_pool.net`` (``SyncPoolNetworkOperationsService``)
    """

    def __init__(self, async_pool: ConnectionPool) -> None:
        self._async_pool = async_pool
        self._async_target = async_pool
        self._portal = EventLoopPortal(owner_name="SyncConnectionPool")

    files: LazyAttr[SyncPoolFileOperationsService] = lazy_module_attr(
        "_files_service", "uniconn.sync._files_service", "SyncPoolFileOperationsService"
    )
    state: LazyAttr[SyncPoolStateManagementService] = lazy_module_attr(
        "_state_service", "uniconn.sync._state_service", "SyncPoolStateManagementService"
    )
    net: LazyAttr[SyncPoolNetworkOperationsService] = lazy_module_attr(
        "_net_service", "uniconn.sync._net_service", "SyncPoolNetworkOperationsService"
    )

    @property
    def _closed(self) -> bool:
        """Признак закрытия синхронного пула."""
        return self._portal.closed

    @property
    def targets(self) -> list[Any]:
        """Список целевых хостов/конфигураций/соединений пула."""
        return self._async_pool.targets

    @property
    def dry_run(self) -> bool:
        """Включён ли режим ``dry_run`` для синхронного пула подключений."""
        return self._async_pool.dry_run

    @property
    def auto_diagnostics(self) -> bool | None:
        """Настройка автоматического сбора диагностики при сбоях команд в пуле."""
        return self._async_pool.auto_diagnostics

    @property
    def batch_size(self) -> int | None:
        """Размер батча волновой раскатки пула (если настроен)."""
        return self._async_pool.batch_size

    @property
    def max_fail_ratio(self) -> float:
        """Максимально допустимая доля ошибок в батче пула."""
        return self._async_pool.max_fail_ratio

    @property
    def rate_limiter(self) -> RateLimiter | None:
        """Общий ограничитель частоты команд пула (если настроен)."""
        return self._async_pool.rate_limiter

    @property
    def circuit_breakers(self) -> dict[str, CircuitBreaker]:
        """Словарь предохранителей ``CircuitBreaker`` по ключам хостов пула."""
        return self._async_pool.circuit_breakers

    def target_key(self, target: Any) -> str:
        """Публичный метод получения строкового ключа хоста для элемента пула."""
        return self._async_pool.target_key(target)

    def add_connection_initializer(
        self, initializer: Callable[[Connection], None]
    ) -> None:
        """Зарегистрировать колбэк инициализации каждого соединения пула."""
        self._async_pool.add_connection_initializer(initializer)

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        group: str | None = None,
        host: str | None = None,
        base_dir: str | Path | None = None,
        max_concurrent: int = 10,
        retry_attempts: int = 3,
        logger: logging.Logger | None = None,
        dry_run: bool = False,
        rate_limit: float | RateLimiter | None = None,
        circuit_breaker: bool = False,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        batch_size: int | None = None,
        max_fail_ratio: float = 0.0,
        auto_diagnostics: bool | None = None,
    ) -> Self:
        """Создать синхронный пул подключений из JSON или YAML инвентарного файла."""
        pool = ConnectionPool.from_file(
            path,
            group=group,
            host=host,
            base_dir=base_dir,
            max_concurrent=max_concurrent,
            retry_attempts=retry_attempts,
            logger=logger,
            dry_run=dry_run,
            rate_limit=rate_limit,
            circuit_breaker=circuit_breaker,
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
            auto_diagnostics=auto_diagnostics,
        )
        return cls(pool)

    @classmethod
    def from_inventory(
        cls,
        source: InventoryProvider | str | Path,
        *,
        group: str | None = None,
        host: str | None = None,
        base_dir: str | Path | None = None,
        provider_options: Mapping[str, Any] | None = None,
        max_concurrent: int = 10,
        retry_attempts: int = 3,
        logger: logging.Logger | None = None,
        dry_run: bool = False,
        rate_limit: float | RateLimiter | None = None,
        circuit_breaker: bool = False,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        batch_size: int | None = None,
        max_fail_ratio: float = 0.0,
        auto_diagnostics: bool | None = None,
    ) -> Self:
        """Синхронно создать пул подключений из ``InventoryProvider``, файла или плагина ``uniconn.inventory``."""
        portal = EventLoopPortal(owner_name="SyncConnectionPool.from_inventory")
        try:
            pool = portal.call(
                ConnectionPool.from_inventory(
                    source,
                    group=group,
                    host=host,
                    base_dir=base_dir,
                    provider_options=provider_options,
                    max_concurrent=max_concurrent,
                    retry_attempts=retry_attempts,
                    logger=logger,
                    dry_run=dry_run,
                    rate_limit=rate_limit,
                    circuit_breaker=circuit_breaker,
                    failure_threshold=failure_threshold,
                    recovery_timeout=recovery_timeout,
                    batch_size=batch_size,
                    max_fail_ratio=max_fail_ratio,
                    auto_diagnostics=auto_diagnostics,
                )
            )
        finally:
            portal.close()
        return cls(pool)

    def select(
        self,
        hosts: Sequence[str] | Callable[[str], bool] | None = None,
        *,
        predicate: Callable[[str, Connection], bool] | None = None,
    ) -> SyncConnectionPool:
        """Выбрать подмножество хостов из синхронного пула с сохранением открытых сессий."""
        sub_async = self._async_pool.select(hosts=hosts, predicate=predicate)
        return SyncConnectionPool(sub_async)

    def _run_coro(self, coro: Any) -> Any:
        """Выполнить корутину пула в фоновом event loop."""
        return self._portal.call(coro)

    def connect(self) -> None:
        """Открыть и удерживать соединения ко всем хостам пула (синхронно)."""
        self._portal.reopen()
        self._run_coro(self._async_pool.connect())

    def close(self) -> None:
        """Закрыть все соединения пула и остановить фоновый event loop."""
        cleanup = self._async_pool.close() if self._async_pool else None
        self._portal.close(cleanup_coro=cleanup)

    def __enter__(self) -> Self:
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @overload
    def apply(
        self,
        func: Callable[[Connection], Awaitable[T]],
        *,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> list[T]: ...

    @overload
    def apply(
        self,
        func: Callable[[SyncConnection], T],
        *,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> list[T]: ...

    def apply(
        self,
        func: Callable[[Any], Any],
        *,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> list[Any]:
        """Параллельно выполнить синхронную ``func(sync_conn)`` или async ``func(conn)`` на всех хостах пула."""
        if inspect.iscoroutinefunction(func):
            return self._run_coro(
                self._async_pool.apply(
                    func,
                    batch_size=batch_size,
                    max_fail_ratio=max_fail_ratio,
                )
            )

        from .connection import SyncConnection

        async def _sync_or_awaitable_runner(conn: Connection) -> Any:
            sync_conn = SyncConnection(conn)
            res = await asyncio.to_thread(func, sync_conn)
            if inspect.isawaitable(res):
                return await res
            return res

        return self._run_coro(
            self._async_pool.apply(
                _sync_or_awaitable_runner,
                batch_size=batch_size,
                max_fail_ratio=max_fail_ratio,
            )
        )

    # ─── Fan-out операции ядра пула (ParamSpec-дескрипторы к ConnectionPool) ─

    run = sync_method(ConnectionPool.run)
    map = sync_method(ConnectionPool.map)
    map_safe = sync_method(ConnectionPool.map_safe)
    map_with_callback = sync_method(ConnectionPool.map_with_callback)
    gather_facts = sync_method(ConnectionPool.gather_facts)
    diff_facts = sync_method(ConnectionPool.diff_facts)
    ping = sync_method(ConnectionPool.ping)
    wait_for_connection = sync_method(ConnectionPool.wait_for_connection)
    wait_for_port = sync_method(ConnectionPool.wait_for_port)
    wait_for_path = sync_method(ConnectionPool.wait_for_path)
    run_script = sync_method(ConnectionPool.run_script)
    run_python = sync_method(ConnectionPool.run_python)
    expect = sync_method(ConnectionPool.expect)
    run_flow = sync_method(ConnectionPool.run_flow)
    use_cassette = sync_context(ConnectionPool.use_cassette, reopen_portal=True)
    stream = sync_iter(ConnectionPool.stream)
