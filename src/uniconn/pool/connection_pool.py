# src/uniconn/pool/connection_pool.py
"""Пул подключений для параллельного выполнения команд и групповых операций.

Использует обобщённый движок параллельного распределения задач (``_fan_out_list`` /
``_fan_out_dict``), мультиплексор потоков ``PoolStreamMultiplexer`` и выделенные
доменные сервисы:
- ``pool.files`` (``PoolFileOperationsService``)
- ``pool.state`` (``PoolStateManagementService``)
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self, TypeVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..config.inventory import InventoryLoader
from ..config.inventory_providers import (
    InventoryProvider,
    provider_resolves_secrets,
    resolve_inventory_provider,
    validate_inventory_entries,
)
from ..config.models import ConnectionConfig
from ..core.bridge import LazyAttr, lazy_module_attr, pool_fan_out_dict
from ..core.connection import Connection, _resolve_rate_limiter, format_command
from ..core.resilience import CircuitBreaker, LoopBoundResource, RateLimiter
from ..exceptions import ConfigurationError
from ..result import EnsureResult, NetResult, PingResult, Result
from ..services.facts_models import FactsDiffReport, FactSpec, diff_facts
from .stream_mux import PoolStreamMultiplexer

if TYPE_CHECKING:
    from ..background._diagnostic import DiagnosticConfig, StreamSourceSpec
    from ..background._fleet_diagnostic import FleetDiagnosticSession
    from ..background._log_pipeline import LogWatchRule, MatchCallback, StallCallback
    from ..sync.pool import SyncConnectionPool
    from ._files_service import PoolFileOperationsService
    from ._net_service import PoolNetworkOperationsService
    from ._state_service import PoolStateManagementService

logger = logging.getLogger(__name__)

PoolTarget = str | ConnectionConfig | Connection
T = TypeVar("T")


class ConnectionPool:
    """Пул подключений для параллельного выполнения команд и групповых операций.

    Предоставляет групповое выполнение команд и проверок (``pool.map``, ``pool.apply``,
    ``pool.stream``, ``pool.ping``, ``pool.wait_for_*``, ``pool.gather_facts``), а также
    модульные доменные пространства имён:

    - ``pool.files`` — параллельные файловые операции, шаблоны и ``sync_dir``
    - ``pool.state`` — параллельное идемпотентное управление состоянием (``ensure_*``)
    """

    def __init__(
        self,
        uris: Sequence[PoolTarget],
        max_concurrent: int = 10,
        retry_attempts: int = 3,
        logger: logging.Logger | None = None,
        rate_limit: float | RateLimiter | None = None,
        circuit_breaker: bool = False,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        *,
        batch_size: int | None = None,
        max_fail_ratio: float = 0.0,
        dry_run: bool = False,
        auto_diagnostics: bool | None = None,
    ) -> None:
        self._validate_pool_bounds(
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
        )
        self._uris = list(uris)
        self._max_concurrent = max_concurrent
        self._retry_attempts = retry_attempts
        self._logger = logger or logging.getLogger(__name__)
        self._dry_run = dry_run
        self._auto_diagnostics = auto_diagnostics
        self._semaphore_holder: LoopBoundResource[asyncio.Semaphore] = LoopBoundResource(
            lambda: asyncio.Semaphore(max_concurrent)
        )
        self._semaphore_override: asyncio.Semaphore | None = None
        self._active_conns: dict[int, Connection] = {}
        self._cassette_conns: dict[int, Connection] = {}
        self._is_entered = False
        self._owns_active_conns = True
        self._batch_size = batch_size
        self._max_fail_ratio = max_fail_ratio
        self._stream_mux = PoolStreamMultiplexer(self)
        self._rate_limiter = _resolve_rate_limiter(rate_limit, {})
        self._circuit_breaker_enabled = circuit_breaker
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._circuit_breakers: dict[str, CircuitBreaker] = {}
        self._conn_initializers: list[Callable[[Connection], None]] = []
        host_counts: dict[str, int] = {}
        for target in self._uris:
            h = self._raw_target_host(target)
            if h:
                host_counts[h] = host_counts.get(h, 0) + 1
        self._colliding_hosts: frozenset[str] = frozenset(
            h for h, count in host_counts.items() if count > 1
        )
        base_keys = [self._resolve_target_key(t) for t in self._uris]
        key_counts: dict[str, int] = {}
        for bk in base_keys:
            key_counts[bk] = key_counts.get(bk, 0) + 1
        self._target_keys: list[str] = []
        seen_keys: dict[str, int] = {}
        for bk in base_keys:
            if key_counts[bk] == 1:
                self._target_keys.append(bk)
            else:
                occ = seen_keys.get(bk, 0) + 1
                seen_keys[bk] = occ
                self._target_keys.append(f"{bk}#{occ}")
        for idx, target in enumerate(self._uris):
            key = self._target_keys[idx]
            if isinstance(target, Connection):
                if self._dry_run:
                    target._dry_run = True
                    target._force_dry_run = True
                if self._auto_diagnostics is not None:
                    target.auto_diagnostics = self._auto_diagnostics
                if self._rate_limiter is not None and not isinstance(
                    getattr(target, "rate_limiter", None), RateLimiter
                ):
                    target.rate_limiter = self._rate_limiter
                target_cb = getattr(target, "circuit_breaker", None)
                if isinstance(target_cb, CircuitBreaker):
                    self._circuit_breakers[key] = target_cb
                elif self._circuit_breaker_enabled:
                    cb = CircuitBreaker(
                        failure_threshold=self._failure_threshold,
                        recovery_timeout=self._recovery_timeout,
                    )
                    self._circuit_breakers[key] = cb
                    target.circuit_breaker = cb
            elif self._circuit_breaker_enabled and key not in self._circuit_breakers:
                self._circuit_breakers[key] = CircuitBreaker(
                    failure_threshold=self._failure_threshold,
                    recovery_timeout=self._recovery_timeout,
                )

    files: LazyAttr[PoolFileOperationsService] = lazy_module_attr(
        "_files_service", "uniconn.pool._files_service", "PoolFileOperationsService"
    )
    state: LazyAttr[PoolStateManagementService] = lazy_module_attr(
        "_state_service", "uniconn.pool._state_service", "PoolStateManagementService"
    )
    net: LazyAttr[PoolNetworkOperationsService] = lazy_module_attr(
        "_net_service", "uniconn.pool._net_service", "PoolNetworkOperationsService"
    )

    @property
    def targets(self) -> list[PoolTarget]:
        """Список целевых хостов/конфигураций/соединений пула."""
        return list(self._uris)

    @property
    def dry_run(self) -> bool:
        """Включён ли режим ``dry_run`` для пула подключений."""
        return self._dry_run

    @property
    def auto_diagnostics(self) -> bool | None:
        """Настройка автоматического сбора диагностики при сбоях команд в пуле."""
        return self._auto_diagnostics

    @property
    def batch_size(self) -> int | None:
        """Размер батча волновой раскатки пула (если настроен)."""
        return self._batch_size

    @property
    def max_fail_ratio(self) -> float:
        """Максимально допустимая доля ошибок в батче пула."""
        return self._max_fail_ratio

    @property
    def _semaphore(self) -> asyncio.Semaphore:
        """Семафор пула, привязанный к текущему циклу событий (или явная подмена)."""
        if self._semaphore_override is not None:
            return self._semaphore_override
        return self._semaphore_holder.get()

    @_semaphore.setter
    def _semaphore(self, value: asyncio.Semaphore | None) -> None:
        self._semaphore_override = value

    @property
    def semaphore(self) -> asyncio.Semaphore:
        """Семафор ограничения параллелизма пула."""
        return self._semaphore

    @property
    def rate_limiter(self) -> RateLimiter | None:
        """Общий ограничитель частоты команд пула (если настроен)."""
        return self._rate_limiter

    @property
    def circuit_breakers(self) -> dict[str, CircuitBreaker]:
        """Словарь предохранителей ``CircuitBreaker`` по ключам хостов пула."""
        return self._circuit_breakers

    def add_connection_initializer(
        self, initializer: Callable[[Connection], None]
    ) -> None:
        """Зарегистрировать колбэк инициализации каждого соединения пула."""
        if initializer not in self._conn_initializers:
            self._conn_initializers.append(initializer)
        for target in self._uris:
            if isinstance(target, Connection):
                initializer(target)
        for conn in self._active_conns.values():
            initializer(conn)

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
        """Создать пул подключений из JSON или YAML инвентарного файла."""
        conns = Connection.from_file(
            path,
            retry_attempts=retry_attempts,
            logger=logger,
            host=host,
            group=group,
            dry_run=dry_run,
            auto_diagnostics=auto_diagnostics,
            base_dir=base_dir,
        )
        return cls(
            conns,
            max_concurrent=max_concurrent,
            retry_attempts=retry_attempts,
            logger=logger,
            rate_limit=rate_limit,
            circuit_breaker=circuit_breaker,
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
            dry_run=dry_run,
            auto_diagnostics=auto_diagnostics,
        )

    @classmethod
    async def from_inventory(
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
        """Асинхронно создать пул подключений из ``InventoryProvider``, файла или плагина ``uniconn.inventory``."""
        provider = resolve_inventory_provider(
            source,
            base_dir=base_dir,
            provider_options=provider_options,
        )
        raw_entries = validate_inventory_entries(await provider.load())
        normalized = InventoryLoader.parse_data(
            raw_entries,
            host=host,
            group=group,
            base_dir=base_dir,
            resolve_secrets=not provider_resolves_secrets(provider),
        )
        conns = [
            Connection.from_dict(
                data,
                retry_attempts=retry_attempts,
                logger=logger,
                dry_run=dry_run,
                auto_diagnostics=auto_diagnostics,
                resolve_secrets=False,
                base_dir=base_dir,
                _resolve_uri_secrets=True,
            )
            for data in normalized
        ]
        return cls(
            conns,
            max_concurrent=max_concurrent,
            retry_attempts=retry_attempts,
            logger=logger,
            rate_limit=rate_limit,
            circuit_breaker=circuit_breaker,
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
            dry_run=dry_run,
            auto_diagnostics=auto_diagnostics,
        )

    def select(
        self,
        hosts: Sequence[str] | Callable[[str], bool] | None = None,
        *,
        predicate: Callable[[str, Connection], bool] | None = None,
    ) -> ConnectionPool:
        """Выбрать подмножество хостов из пула с сохранением открытых сессий и лимитов."""
        host_filter_fn: Callable[[str], bool] | None = None
        host_set: set[str] | None = None
        if callable(hosts):
            host_filter_fn = hosts
        elif hosts is not None:
            host_set = set(hosts)

        selected_uris: list[PoolTarget] = []
        selected_keys: list[str] = []
        selected_active: dict[int, Connection] = {}
        selected_cassette: dict[int, Connection] = {}

        for old_idx, target in enumerate(self._uris):
            key = self._key_for_index(old_idx, target)
            conn_obj: Connection | None = (
                self._active_conns[old_idx]
                if (self._is_entered and old_idx in self._active_conns)
                else (
                    self._cassette_conns[old_idx]
                    if old_idx in self._cassette_conns
                    else (target if isinstance(target, Connection) else None)
                )
            )
            if conn_obj is not None:
                short_host = conn_obj.config.host or key.split("://", 1)[-1]
            elif isinstance(target, ConnectionConfig):
                short_host = target.host or key.split("://", 1)[-1]
            else:
                short_host = self._raw_target_host(target) or key.split("://", 1)[-1]

            matched = True
            if host_set is not None:
                matched = (
                    key in host_set
                    or short_host in host_set
                    or key.split("://", 1)[-1] in host_set
                )
            if matched and host_filter_fn is not None:
                matched = bool(host_filter_fn(key) or host_filter_fn(short_host))
            if matched and predicate is not None:
                if conn_obj is None:
                    conn_obj = self._build_conn(target, with_defaults=True, key=key)
                matched = bool(predicate(key, conn_obj))

            if matched:
                new_idx = len(selected_uris)
                selected_uris.append(target)
                selected_keys.append(key)
                if self._is_entered and old_idx in self._active_conns:
                    selected_active[new_idx] = self._active_conns[old_idx]
                if old_idx in self._cassette_conns:
                    selected_cassette[new_idx] = self._cassette_conns[old_idx]

        sub_pool = ConnectionPool(
            selected_uris,
            max_concurrent=self._max_concurrent,
            retry_attempts=self._retry_attempts,
            logger=self._logger,
            rate_limit=self._rate_limiter,
            circuit_breaker=self._circuit_breaker_enabled,
            failure_threshold=self._failure_threshold,
            recovery_timeout=self._recovery_timeout,
            batch_size=self._batch_size,
            max_fail_ratio=self._max_fail_ratio,
            dry_run=self._dry_run,
            auto_diagnostics=self._auto_diagnostics,
        )
        sub_pool._colliding_hosts = self._colliding_hosts
        sub_pool._target_keys = selected_keys
        sub_pool._semaphore_holder = self._semaphore_holder
        sub_pool._semaphore_override = self._semaphore_override
        sub_pool._circuit_breakers = self._circuit_breakers
        sub_pool._conn_initializers = list(self._conn_initializers)
        if selected_cassette:
            sub_pool._cassette_conns = selected_cassette
        if self._is_entered:
            sub_pool._active_conns = selected_active
            sub_pool._is_entered = True
            sub_pool._owns_active_conns = False
        return sub_pool

    @staticmethod
    def _sanitize_uri_key(uri: str) -> str:
        """Удалить пароль и секретные query-параметры из URI без искажения схемы/хоста."""
        if "://" not in uri:
            return uri
        try:
            parts = urlsplit(uri)
        except ValueError:
            return uri
        netloc = parts.netloc
        if "@" in netloc:
            userinfo, hostinfo = netloc.rsplit("@", 1)
            user_only = userinfo.split(":", 1)[0]
            netloc = f"{user_only}@{hostinfo}" if user_only else hostinfo
        query = parts.query
        if query:
            secret_params = {
                "password",
                "passphrase",
                "sudo_password",
                "secret",
                "token",
                "token_secret",
                "api_key",
                "key",
            }
            filtered = [
                (k, v)
                for k, v in parse_qsl(query, keep_blank_values=True)
                if k.lower() not in secret_params
            ]
            query = urlencode(filtered)
        if parts.scheme and uri.lower().startswith(f"{parts.scheme.lower()}://"):
            rebuilt = f"{parts.scheme}://{netloc}{parts.path}"
            if query:
                rebuilt += f"?{query}"
            if parts.fragment:
                rebuilt += f"#{parts.fragment}"
            return rebuilt
        return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))

    @staticmethod
    def _raw_target_host(target: PoolTarget) -> str | None:
        """Извлечь имя хоста из элемента пула для обнаружения коллизий."""
        if isinstance(target, str):
            with contextlib.suppress(Exception):
                return ConnectionConfig.from_uri(target, resolve_secrets=False).host
            return None
        if isinstance(target, ConnectionConfig):
            return target.host
        return target.config.host

    def _resolve_target_key(self, target: PoolTarget) -> str:
        """Вернуть безопасный строковый ключ хоста без утечки паролей и секретов."""
        if isinstance(target, str):
            return self._sanitize_uri_key(target)
        cfg = target if isinstance(target, ConnectionConfig) else target.config
        if cfg.host and cfg.host in getattr(self, "_colliding_hosts", ()):
            return cfg.uri_safe
        return cfg.host or cfg.uri_safe

    def _key_for_index(self, idx: int, target: PoolTarget) -> str:
        """Вернуть уникальный безопасный ключ цели для индекса в пуле."""
        keys = getattr(self, "_target_keys", None)
        if isinstance(keys, list) and 0 <= idx < len(keys):
            return keys[idx]
        return self._resolve_target_key(target)

    def _target_key(self, target: PoolTarget) -> str:
        """Вернуть строковый ключ хоста для словаря результатов."""
        for idx, item in enumerate(self._uris):
            if item is target or item == target:
                return self._key_for_index(idx, target)
        return self._resolve_target_key(target)

    def target_key(self, target: PoolTarget) -> str:
        """Публичный метод получения строкового ключа хоста для элемента пула."""
        return self._target_key(target)

    def _attach_resilience(self, target: PoolTarget, conn: Connection, *, key: str | None = None) -> Connection:
        """Привязать пуловый ``RateLimiter``, ``CircuitBreaker``, ``dry_run`` и инициализаторы к соединению."""
        resolved_key = key or self._target_key(target)
        if self._dry_run and hasattr(conn, "_dry_run"):
            conn._dry_run = True
            conn._force_dry_run = True
        if self._auto_diagnostics is not None and hasattr(conn, "auto_diagnostics"):
            conn.auto_diagnostics = self._auto_diagnostics
        if self._rate_limiter is not None and not isinstance(
            getattr(conn, "rate_limiter", None), RateLimiter
        ):
            conn.rate_limiter = self._rate_limiter
        conn_cb = getattr(conn, "circuit_breaker", None)
        if isinstance(conn_cb, CircuitBreaker):
            self._circuit_breakers.setdefault(resolved_key, conn_cb)
        elif self._circuit_breaker_enabled:
            cb = self._circuit_breakers.setdefault(
                resolved_key,
                CircuitBreaker(
                    failure_threshold=self._failure_threshold,
                    recovery_timeout=self._recovery_timeout,
                ),
            )
            conn.circuit_breaker = cb
        for initializer in self._conn_initializers:
            initializer(conn)
        return conn

    def _build_conn(
        self, target: PoolTarget, *, with_defaults: bool = True, key: str | None = None
    ) -> Connection:
        """Создать экземпляр Connection из элемента пула."""
        if isinstance(target, Connection):
            return self._attach_resilience(target, target, key=key)
        if isinstance(target, ConnectionConfig):
            conn = Connection.from_config(
                target,
                retry_attempts=self._retry_attempts,
                logger=self._logger,
            )
            return self._attach_resilience(target, conn, key=key)
        if with_defaults:
            conn = Connection.from_uri(
                target,
                retry_attempts=self._retry_attempts,
                logger=self._logger,
            )
            return self._attach_resilience(target, conn, key=key)
        conn = Connection.from_uri(target)
        return self._attach_resilience(target, conn, key=key)

    @contextlib.asynccontextmanager
    async def _use_conn(
        self,
        idx: int,
        target: PoolTarget,
        *,
        with_defaults: bool = True,
    ) -> AsyncIterator[Connection]:
        """Получить открытое соединение (из пула или временное)."""
        if self._is_entered and idx in self._active_conns:
            yield self._active_conns[idx]
            return
        if idx in self._cassette_conns:
            yield self._cassette_conns[idx]
            return

        key = self._key_for_index(idx, target)
        conn = self._build_conn(target, with_defaults=with_defaults, key=key)
        if isinstance(target, Connection) and target.transport.is_connected:
            yield conn
            return
        cb = getattr(conn, "circuit_breaker", None)
        if not isinstance(cb, CircuitBreaker):
            cb = self._circuit_breakers.get(key)
        ho_epoch: int | None = None
        cb_recorded = False
        if isinstance(cb, CircuitBreaker):
            cfg = getattr(conn, "config", None)
            cfg_host = getattr(cfg, "host", None)
            host = cfg_host if isinstance(cfg_host, str) and cfg_host else key
            ho_epoch = cb.check_or_raise_with_epoch(host=host, command="<connect>")
        try:
            async with conn as active:
                # Release any connect-time HALF_OPEN probe before yielding so commands
                # hitting CircuitBreakerMiddleware on the same cb do not self-deadlock.
                if isinstance(cb, CircuitBreaker) and ho_epoch is not None and not cb_recorded:
                    cb.release_half_open(ho_epoch)
                    ho_epoch = None
                yield active
        except BaseException as exc:
            from ..core.resilience import is_transient_connection_error

            if (
                isinstance(exc, Exception)
                and isinstance(cb, CircuitBreaker)
                and ho_epoch is not None
                and is_transient_connection_error(exc, include_os_error=True)
            ):
                cb.record_failure(epoch=ho_epoch)
                cb_recorded = True
            raise
        finally:
            if isinstance(cb, CircuitBreaker) and ho_epoch is not None and not cb_recorded:
                cb.release_half_open(ho_epoch)

    def use_target_connection(
        self,
        idx: int,
        target: PoolTarget,
        *,
        with_defaults: bool = True,
    ) -> contextlib.AbstractAsyncContextManager[Connection]:
        """Публичный контекстный менеджер получения открытого соединения для элемента пула."""
        return self._use_conn(idx, target, with_defaults=with_defaults)

    @staticmethod
    def _is_failed_outcome(val: Any) -> bool:
        """Определить, является ли результат выполнения на хосте неуспешным для батчевой раскатки."""
        if isinstance(val, BaseException):
            return True
        if isinstance(val, Result | EnsureResult | NetResult):
            return not val.ok
        if isinstance(val, PingResult):
            return not val.alive
        return False

    @staticmethod
    def _validate_pool_bounds(
        *,
        max_concurrent: int | None = None,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> None:
        if max_concurrent is not None and (
            isinstance(max_concurrent, bool)
            or not isinstance(max_concurrent, int)
            or max_concurrent < 1
        ):
            raise ConfigurationError("max_concurrent must be an int >= 1")
        if batch_size is not None and (
            isinstance(batch_size, bool)
            or not isinstance(batch_size, int)
            or batch_size < 1
        ):
            raise ConfigurationError("batch_size must be an int >= 1")
        if max_fail_ratio is not None and (
            isinstance(max_fail_ratio, bool)
            or not isinstance(max_fail_ratio, (int, float))
            or not math.isfinite(max_fail_ratio)
            or not (0.0 <= float(max_fail_ratio) <= 1.0)
        ):
            raise ConfigurationError("max_fail_ratio must be a finite number between 0.0 and 1.0")

    async def _execute_in_batches(
        self,
        worker: Callable[[str, Connection], Awaitable[T]],
        *,
        with_defaults: bool = True,
        log_errors: bool = False,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> list[tuple[str, T]]:
        """Выполнить задачи последовательными волнами ``batch_size`` с контролем ``max_fail_ratio``."""
        from ..exceptions import BatchAbortedError

        eff_batch = self._batch_size if batch_size is None else batch_size
        eff_ratio = self._max_fail_ratio if max_fail_ratio is None else max_fail_ratio
        self._validate_pool_bounds(batch_size=eff_batch, max_fail_ratio=eff_ratio)
        if eff_batch is None or eff_batch <= 0:
            eff_batch = max(1, len(self._uris))

        items = list(enumerate(self._uris))
        batches = [
            items[i : i + eff_batch] for i in range(0, len(items), eff_batch)
        ]
        completed_results: dict[str, Any] = {}
        ordered_pairs: list[tuple[str, T]] = []

        async def _run_batch_item(
            idx: int, target: PoolTarget
        ) -> tuple[str, Any, bool]:
            key = self._key_for_index(idx, target)
            async with self._semaphore:
                try:
                    async with self._use_conn(
                        idx, target, with_defaults=with_defaults
                    ) as conn:
                        val = await worker(key, conn)
                        return key, val, False
                except Exception as exc:
                    if log_errors:
                        self._logger.error(f"Failed to execute on {key}: {exc}")
                    return key, exc, True

        for batch_idx, batch_items in enumerate(batches):
            outcomes = await asyncio.gather(
                *(_run_batch_item(idx, target) for idx, target in batch_items)
            )
            batch_failures: dict[str, Any] = {}
            first_exc: Exception | None = None

            for key, outcome, is_exc in outcomes:
                if is_exc:
                    batch_failures[key] = outcome
                    if first_exc is None and isinstance(outcome, Exception):
                        first_exc = outcome
                else:
                    completed_results[key] = outcome
                    ordered_pairs.append((key, outcome))
                    if self._is_failed_outcome(outcome):
                        batch_failures[key] = outcome

            if batch_items and batch_failures:
                fail_ratio = len(batch_failures) / len(batch_items)
                if fail_ratio > eff_ratio:
                    raise BatchAbortedError(
                        f"Batch {batch_idx} aborted: fail_ratio={fail_ratio:.2f} "
                        f"exceeded max_fail_ratio={eff_ratio:.2f} "
                        f"({len(batch_failures)}/{len(batch_items)} failed)",
                        batch_index=batch_idx,
                        fail_ratio=fail_ratio,
                        max_fail_ratio=eff_ratio,
                        completed_results=completed_results,
                        failed_hosts=batch_failures,
                    )
                self._logger.warning(
                    f"Batch {batch_idx} completed with {len(batch_failures)}/{len(batch_items)} "
                    f"failures within max_fail_ratio={eff_ratio:.2f}"
                )

        return ordered_pairs

    async def _fan_out_list(
        self,
        worker: Callable[[Connection], Awaitable[T]],
        *,
        with_defaults: bool = True,
        log_errors: bool = False,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> list[T]:
        """Выполнить ``worker(conn)`` параллельно на всех хостах и вернуть список в порядке пула."""
        eff_batch = self._batch_size if batch_size is None else batch_size
        if eff_batch is not None or max_fail_ratio is not None:
            pairs = await self._execute_in_batches(
                lambda _key, conn: worker(conn),
                with_defaults=with_defaults,
                log_errors=log_errors,
                batch_size=batch_size,
                max_fail_ratio=max_fail_ratio,
            )
            return [val for _key, val in pairs]

        async def _run_one(idx: int, target: PoolTarget) -> T:
            async with self._semaphore:
                try:
                    async with self._use_conn(
                        idx, target, with_defaults=with_defaults
                    ) as conn:
                        return await worker(conn)
                except Exception as exc:
                    if log_errors:
                        self._logger.error(
                            f"Failed to execute on {self._key_for_index(idx, target)}: {exc}"
                        )
                    raise

        try:
            async with asyncio.TaskGroup() as tg:
                tasks = [
                    tg.create_task(_run_one(idx, target))
                    for idx, target in enumerate(self._uris)
                ]
            return [task.result() for task in tasks]
        except BaseException as eg:
            if log_errors:
                err_count = len(getattr(eg, "exceptions", [eg]))
                self._logger.error(
                    f"Multiple failures: {err_count} errors"
                )
            raise

    async def _fan_out_dict(
        self,
        worker: Callable[[str, Connection], Awaitable[T]],
        *,
        with_defaults: bool = True,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> dict[str, T]:
        """Выполнить ``worker(key, conn)`` параллельно на всех хостах и вернуть словарь ``{key: T}``."""
        eff_batch = self._batch_size if batch_size is None else batch_size
        if eff_batch is not None or max_fail_ratio is not None:
            pairs = await self._execute_in_batches(
                worker,
                with_defaults=with_defaults,
                batch_size=batch_size,
                max_fail_ratio=max_fail_ratio,
            )
            return dict(pairs)

        results: dict[str, T] = {}

        async def _run_one(idx: int, target: PoolTarget) -> None:
            key = self._key_for_index(idx, target)
            async with (
                self._semaphore,
                self._use_conn(idx, target, with_defaults=with_defaults) as conn,
            ):
                results[key] = await worker(key, conn)

        async with asyncio.TaskGroup() as tg:
            for idx, target in enumerate(self._uris):
                tg.create_task(_run_one(idx, target))

        return results

    async def connect(self) -> None:
        """Открыть и удерживать соединения ко всем хостам пула."""
        if self._is_entered:
            return

        async def _open_one(idx: int, target: PoolTarget) -> None:
            async with self._semaphore:
                key = self._key_for_index(idx, target)
                conn = self._build_conn(target, with_defaults=True, key=key)
                await conn.__aenter__()
                self._active_conns[idx] = conn

        self._owns_active_conns = True
        try:
            async with asyncio.TaskGroup() as tg:
                for idx, target in enumerate(self._uris):
                    tg.create_task(_open_one(idx, target))
            self._is_entered = True
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        """Закрыть все удерживаемые пулом соединения параллельно с ограниченным семафором."""
        if not self._owns_active_conns:
            self._active_conns.clear()
            self._is_entered = False
            return
        conns = list(self._active_conns.values())
        self._active_conns.clear()
        self._is_entered = False
        if not conns:
            return

        sem = asyncio.Semaphore(max(1, self._max_concurrent))

        async def _close_one(conn: Connection) -> None:
            raw_timeout = getattr(getattr(conn, "config", None), "timeout", None)
            close_timeout = (
                max(1.0, min(float(raw_timeout), 15.0))
                if isinstance(raw_timeout, int | float) and not isinstance(raw_timeout, bool)
                else 10.0
            )
            async with sem:
                await asyncio.wait_for(conn.__aexit__(None, None, None), timeout=close_timeout)

        results = await asyncio.gather(*(_close_one(conn) for conn in conns), return_exceptions=True)
        for conn, outcome in zip(conns, results, strict=False):
            if isinstance(outcome, BaseException):
                self._logger.debug(
                    "Connection close ignored error for %s: %r",
                    getattr(getattr(conn, "config", None), "uri_safe", conn),
                    outcome,
                )

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()

    async def run(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        raise_on_error: bool = False,
        *,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
        parse: Any = None,
        eager_parse: bool = False,
        diagnose: bool | None = None,
        **kwargs: Any,
    ) -> dict[str, Result]:
        """Выполнить команду на всех хостах пула и вернуть словарь ``{host_key: Result}``."""
        return await self._fan_out_dict(
            lambda _key, conn: conn.run(
                command,
                timeout=timeout,
                raise_on_error=raise_on_error,
                parse=parse,
                eager_parse=eager_parse,
                diagnose=diagnose,
                **kwargs,
            ),
            with_defaults=True,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
        )

    async def map(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        raise_on_error: bool = False,
        *,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
        parse: Any = None,
        eager_parse: bool = False,
        diagnose: bool | None = None,
        **kwargs: Any,
    ) -> list[Result]:
        """Выполнить команду на всех хостах пула."""
        return await self._fan_out_list(
            lambda conn: conn.run(
                command,
                timeout=timeout,
                raise_on_error=raise_on_error,
                parse=parse,
                eager_parse=eager_parse,
                diagnose=diagnose,
                **kwargs,
            ),
            with_defaults=True,
            log_errors=True,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
        )

    async def map_with_callback(
        self,
        command: str | Sequence[str],
        callback: Callable[[str, Result], None],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> None:
        """Выполнить команду с callback по мере готовности результатов."""
        cmd_str = format_command(command)

        async def _run_and_notify(idx: int, target: PoolTarget) -> None:
            key = self._key_for_index(idx, target)
            async with self._semaphore:
                try:
                    async with self._use_conn(
                        idx, target, with_defaults=True
                    ) as conn:
                        result = await conn.run(command, timeout=timeout, **kwargs)
                        callback(key, result)
                except Exception as e:
                    self._logger.error(f"Failed on {key}: {e}")
                    error_result = Result(
                        exit_code=-1,
                        stdout="",
                        stderr=str(e),
                        duration=0.0,
                        command=cmd_str,
                        timestamp=datetime.now(),
                        host=key,
                    )
                    callback(key, error_result)

        async with asyncio.TaskGroup() as tg:
            for idx, target in enumerate(self._uris):
                tg.create_task(_run_and_notify(idx, target))

    async def map_safe(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Result | Exception]:
        """Выполнить команду, возвращая результаты или исключения без выброса."""
        results: dict[str, Result | Exception] = {}

        async def _run_single(idx: int, target: PoolTarget) -> None:
            key = self._key_for_index(idx, target)
            try:
                async with (
                    self._semaphore,
                    self._use_conn(idx, target, with_defaults=True) as conn,
                ):
                    results[key] = await conn.run(
                        command, timeout=timeout, **kwargs
                    )
            except Exception as e:
                results[key] = e

        try:
            async with asyncio.TaskGroup() as tg:
                for idx, target in enumerate(self._uris):
                    tg.create_task(_run_single(idx, target))
        except* Exception as eg:
            for exc in eg.exceptions:
                logger.warning("Unexpected pool.map_safe error outside host guard: %s", exc)

        return results

    async def apply(
        self,
        func: Callable[[Connection], Awaitable[T]],
        *,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
    ) -> list[T]:
        """Параллельно выполнить произвольную async-функцию ``func(conn)`` на всех хостах пула."""
        return await self._fan_out_list(
            func,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
        )

    # ─── Факты, проверки доступности и скрипты ─────────────────────

    gather_facts = pool_fan_out_dict(Connection.gather_facts)
    wait_for_port = pool_fan_out_dict(Connection.wait_for_port)
    wait_for_path = pool_fan_out_dict(Connection.wait_for_path)
    run_script = pool_fan_out_dict(Connection.run_script)
    run_python = pool_fan_out_dict(Connection.run_python)
    expect = pool_fan_out_dict(Connection.expect)

    async def diff_facts(
        self,
        *,
        baseline_host: str | None = None,
        fields: Sequence[str] | None = None,
        refresh: bool = False,
        timeout: float | None = None,
        spec: FactSpec | Mapping[str, Any] | str | Path | None = None,
        ttl: float | None = None,
    ) -> FactsDiffReport:
        """Собрать системные факты со всех хостов пула и найти расхождения с эталоном."""
        facts_map = await self.gather_facts(
            refresh=refresh,
            timeout=timeout,
            spec=spec,
            ttl=ttl,
        )
        return diff_facts(
            facts_map,
            baseline_host=baseline_host,
            fields=fields,
        )

    async def _fan_out_unconnected_dict(
        self,
        op: Callable[[Connection], Awaitable[T]],
    ) -> dict[str, T]:
        """Параллельно выполнить операцию, не требующую предварительного ``async with conn`` (ping/wait)."""
        results: dict[str, T] = {}

        async def _run_one(idx: int, target: PoolTarget) -> None:
            key = self._key_for_index(idx, target)
            async with self._semaphore:
                if self._is_entered and idx in self._active_conns:
                    results[key] = await op(self._active_conns[idx])
                    return
                if idx in self._cassette_conns:
                    results[key] = await op(self._cassette_conns[idx])
                    return

                conn = self._build_conn(target, with_defaults=True, key=key)
                try:
                    results[key] = await op(conn)
                finally:
                    with contextlib.suppress(Exception):
                        await conn.close()

        async with asyncio.TaskGroup() as tg:
            for idx, target in enumerate(self._uris):
                tg.create_task(_run_one(idx, target))

        return results

    async def ping(
        self,
        timeout: float | None = None,
    ) -> dict[str, PingResult]:
        """Параллельно проверить доступность всех хостов пула с измерением задержки."""
        return await self._fan_out_unconnected_dict(lambda conn: conn.ping(timeout=timeout))

    async def wait_for_connection(
        self,
        timeout: float = 120.0,
        interval: float = 2.0,
        delay: float = 0.0,
    ) -> dict[str, PingResult]:
        """Параллельно ожидать восстановления доступности всех хостов пула."""
        return await self._fan_out_unconnected_dict(
            lambda conn: conn.wait_for_connection(timeout=timeout, interval=interval, delay=delay)
        )

    def use_cassette(
        self,
        path: str | Path,
        *,
        mode: Any = "once",
        match_on: Sequence[Literal["command", "cwd", "sudo"]] = (
            "command",
            "cwd",
            "sudo",
        ),
        normalize_temp: bool = True,
        allow_playback_repeats: bool = True,
        mask_secrets: bool = True,
    ) -> contextlib.AbstractAsyncContextManager[dict[str, Any]]:
        """Асинхронный контекстный менеджер записи/воспроизведения кассет для всего пула хостов."""
        from ..transports.replay import pool_use_cassette

        return pool_use_cassette(
            self,
            path,
            mode=mode,
            match_on=match_on,
            normalize_temp=normalize_temp,
            allow_playback_repeats=allow_playback_repeats,
            mask_secrets=mask_secrets,
        )

    def stream(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[tuple[str, str]]:
        """Мультиплексировать потоковый вывод команды со всех хостов пула в реальном времени."""
        return self._stream_mux.stream(command, timeout=timeout, **kwargs)

    async def run_flow(
        self,
        flow: Any,
        *,
        context: Any = None,
        vars: Mapping[str, Any] | None = None,
        tags: Sequence[str] | None = None,
        dry_run: bool | None = None,
        mode: Literal["barrier", "independent"] | None = None,
        batch_size: int | None = None,
        max_fail_ratio: float | None = None,
        connection_window: int | None = None,
        expected_plan: Any = None,
        strict_plan: bool = True,
        rollback_on_failure: bool | None = None,
    ) -> Any:
        """Выполнить сценарий ``Flow`` (или задачу ``@task`` / список задач) на всём пуле хостов."""
        from ..orchestration.scheduler import run_pool_flow

        return await run_pool_flow(
            self,
            flow,
            context=context,
            vars=dict(vars) if vars else None,
            tags=tags,
            dry_run=dry_run,
            mode=mode,
            batch_size=batch_size,
            max_fail_ratio=max_fail_ratio,
            connection_window=connection_window,
            expected_plan=expected_plan,
            strict_plan=strict_plan,
            rollback_on_failure=rollback_on_failure,
        )

    def diagnostic_session(
        self,
        config: DiagnosticConfig | Mapping[str, Any] | str | Path | None = None,
        *,
        spec: FactSpec | Mapping[str, Any] | str | Path | None = None,
        static_logs: FactSpec | Sequence[Any] | Mapping[str, Any] | None = None,
        streams: Sequence[StreamSourceSpec | Mapping[str, Any] | str] | None = None,
        watch_rules: Sequence[LogWatchRule | Mapping[str, Any] | str]
        | Mapping[str, Any]
        | str
        | None = None,
        on_match: MatchCallback | None = None,
        on_stall: StallCallback | None = None,
        enable_timeline: bool | None = None,
        local_dir: str | Path | None = None,
        archive_path: str | Path | None = None,
        archive_format: Literal[
            "tar", "tar.gz", "tgz", "tar.bz2", "tar.xz", "zip", "7z", "none"
        ]
        | None = None,
        forward_to: Connection | str | None = None,
        forward_remote_dir: str | None = None,
        fsync_realtime: bool | None = None,
        gather_pre_facts: bool | None = None,
        gather_post_facts: bool | None = None,
        handle_signals: bool | None = None,
        stop_event: asyncio.Event | None = None,
        finalize_timeout: float | None = None,
        fail_fast: bool = False,
        max_concurrent_setup: int | None = None,
    ) -> FleetDiagnosticSession:
        """Открыть комплексную групповую диагностику ``FleetDiagnosticSession`` для всех хостов пула."""
        from ..background._fleet_diagnostic import FleetDiagnosticSession

        return FleetDiagnosticSession(
            self,
            config=config,
            spec=spec,
            static_logs=static_logs,
            streams=streams,
            watch_rules=watch_rules,
            on_match=on_match,
            on_stall=on_stall,
            enable_timeline=enable_timeline,
            local_dir=local_dir,
            archive_path=archive_path,
            archive_format=archive_format,
            forward_to=forward_to,
            forward_remote_dir=forward_remote_dir,
            fsync_realtime=fsync_realtime,
            gather_pre_facts=gather_pre_facts,
            gather_post_facts=gather_post_facts,
            handle_signals=handle_signals,
            stop_event=stop_event,
            finalize_timeout=finalize_timeout,
            fail_fast=fail_fast,
            max_concurrent_setup=max_concurrent_setup,
        )

    def to_sync(self) -> SyncConnectionPool:
        """Конвертировать пул в синхронную обёртку ``SyncConnectionPool``."""
        from ..sync.pool import SyncConnectionPool

        return SyncConnectionPool(self)
