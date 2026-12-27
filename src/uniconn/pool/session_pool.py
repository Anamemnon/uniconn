# src/uniconn/pool/session_pool.py
"""Пул SSH-сессий для одного хоста с адаптивным управлением лимитами.

Позволяет выполнять множество команд через ограниченное число
SSH-соединений, каждое из которых мультиплексирует каналы.
Поддерживает автоматическое снижение ``max_sessions_per_conn`` (при упоре в
``MaxSessions`` на сервере) и ``max_connections`` (при упоре в ``MaxStartups``),
а также динамическое изменение лимитов ``resize()`` с мягким дренажем.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Self

from ..core.connection import Connection, _resolve_rate_limiter
from ..core.resilience import (
    CircuitBreaker,
    LoopBoundResource,
    RateLimiter,
    is_transient_connection_error,
)
from ..exceptions import (
    AuthenticationError,
    CircuitOpenError,
    ConfigurationError,
    ConnectionError,
    TimeoutError,
)
from ..result import Result

_CHANNEL_LIMIT_HINTS: tuple[str, ...] = (
    "channel",
    "administratively prohibited",
    "maxsessions",
    "open failed",
    "no more sessions",
    "session request failed",
)


@dataclass(slots=True)
class _PooledConnectionSlot:
    """Слот одного TCP/SSH-соединения в ``SSHSessionPool``."""

    conn: Connection
    in_flight: int = 0
    opening_or_running: int = 0
    connecting: bool = False
    draining: bool = False
    closed: bool = False
    ever_succeeded: bool = False


class SSHSessionPool:
    """Пул SSH-соединений с динамическим и адаптивным ограничением числа каналов и соединений."""

    def __init__(
        self,
        uri: str,
        max_sessions_per_conn: int = 6,
        max_connections: int = 6,
        retry_attempts: int = 3,
        logger: logging.Logger | None = None,
        health_check: bool = False,
        rate_limit: float | RateLimiter | None = None,
        circuit_breaker: CircuitBreaker | bool = False,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        adaptive: bool = True,
        min_sessions_per_conn: int = 1,
        dry_run: bool = False,
        auto_diagnostics: bool | None = None,
    ) -> None:
        """Инициализировать SSHSessionPool."""
        if max_sessions_per_conn < 1:
            raise ConfigurationError("max_sessions_per_conn must be >= 1")
        if max_connections < 1:
            raise ConfigurationError("max_connections must be >= 1")
        if min_sessions_per_conn < 1:
            raise ConfigurationError("min_sessions_per_conn must be >= 1")

        self._uri = uri
        self._uri_safe = self._sanitize_uri(uri)
        self._max_sessions = max_sessions_per_conn
        self._max_connections = max_connections
        self._min_sessions = min(min_sessions_per_conn, max_sessions_per_conn)
        self._adaptive = adaptive
        self._retry_attempts = retry_attempts
        self._dry_run = dry_run
        self._auto_diagnostics = auto_diagnostics
        self._logger = logger or logging.getLogger(__name__)
        self._health_check = health_check
        self._rate_limiter = _resolve_rate_limiter(rate_limit, {})
        if isinstance(circuit_breaker, CircuitBreaker):
            self._circuit_breaker: CircuitBreaker | None = circuit_breaker
        elif circuit_breaker is True:
            self._circuit_breaker = CircuitBreaker(
                failure_threshold=failure_threshold,
                recovery_timeout=recovery_timeout,
            )
        else:
            self._circuit_breaker = None

        self._slots: list[_PooledConnectionSlot] = []
        self._pending_releases: set[asyncio.Task[None]] = set()
        self._condition_holder: LoopBoundResource[asyncio.Condition] = LoopBoundResource(asyncio.Condition)
        self._scale_down_events = 0

    @property
    def _condition(self) -> asyncio.Condition:
        return self._condition_holder.get()

    @property
    def _connections(self) -> list[Connection]:
        """Список открытых соединений пула (для обратной совместимости)."""
        return [s.conn for s in self._slots if not s.closed]

    @_connections.setter
    def _connections(self, value: Sequence[Connection]) -> None:
        """Установить список соединений пула (для обратной совместимости в тестах)."""
        self._slots = [_PooledConnectionSlot(conn=c) for c in value]

    @property
    def max_sessions_per_conn(self) -> int:
        """Текущий эффективный лимит одновременных каналов на одно соединение."""
        return self._max_sessions

    @property
    def max_connections(self) -> int:
        """Текущий эффективный лимит количества SSH-соединений в пуле."""
        return self._max_connections

    @property
    def min_sessions_per_conn(self) -> int:
        """Минимальный порог автоматического снижения каналов на соединение."""
        return self._min_sessions

    @property
    def adaptive(self) -> bool:
        """Включено ли автоматическое снижение лимитов при отказах сервера."""
        return self._adaptive

    @property
    def scale_down_events(self) -> int:
        """Количество срабатываний автоматического понижения лимитов."""
        return self._scale_down_events

    @property
    def active_connections(self) -> int:
        """Количество активных (не находящихся в дренаже) открытых соединений."""
        return sum(1 for s in self._slots if not s.draining and not s.closed)

    @property
    def draining_connections(self) -> int:
        """Количество соединений, ожидающих завершения текущих команд перед закрытием."""
        return sum(1 for s in self._slots if s.draining and not s.closed)

    @property
    def in_flight_sessions(self) -> int:
        """Суммарное количество выполняющихся в данный момент команд во всех слотах."""
        return sum(s.in_flight for s in self._slots if not s.closed)

    @property
    def rate_limiter(self) -> RateLimiter | None:
        """Ограничитель скорости команд пула SSH-сессий (если настроен)."""
        return self._rate_limiter

    @property
    def circuit_breaker(self) -> CircuitBreaker | None:
        """Автоматический предохранитель пула SSH-сессий (если настроен)."""
        return self._circuit_breaker

    @staticmethod
    def _sanitize_uri(uri: str) -> str:
        from .._logging import SecretMaskingFilter
        from ..config.models import ConnectionConfig

        try:
            return ConnectionConfig.from_uri(uri, resolve_secrets=False).uri_safe
        except Exception:
            return SecretMaskingFilter._mask_string(uri)

    def stats(self) -> dict[str, Any]:
        """Вернуть сводку текущих лимитов и телеметрии пула."""
        return {
            "uri": self._uri_safe,
            "max_sessions_per_conn": self._max_sessions,
            "max_connections": self._max_connections,
            "min_sessions_per_conn": self._min_sessions,
            "adaptive": self._adaptive,
            "active_connections": self.active_connections,
            "draining_connections": self.draining_connections,
            "in_flight_sessions": self.in_flight_sessions,
            "scale_down_events": self._scale_down_events,
        }

    @staticmethod
    async def _close_conns_safely(
        conns: Sequence[Connection],
        *,
        timeout: float = 5.0,
        logger: logging.Logger | None = None,
    ) -> None:
        """Безопасно закрыть соединения параллельно с таймаутом и перехватом ошибок."""
        if not conns:
            return

        async def _close_one(conn: Connection) -> None:
            await asyncio.wait_for(conn.close(), timeout=timeout)

        results = await asyncio.gather(
            *(_close_one(conn) for conn in conns),
            return_exceptions=True,
        )
        if logger is not None:
            for res in results:
                if isinstance(res, Exception):
                    logger.debug(f"SSHSessionPool close error ignored: {res}")

    async def resize(
        self,
        *,
        max_sessions_per_conn: int | None = None,
        max_connections: int | None = None,
    ) -> dict[str, Any]:
        """Динамически изменить лимиты каналов и соединений на лету."""
        if max_sessions_per_conn is not None and max_sessions_per_conn < 1:
            raise ConfigurationError("max_sessions_per_conn must be >= 1")
        if max_connections is not None and max_connections < 1:
            raise ConfigurationError("max_connections must be >= 1")

        idle_to_close: list[Connection] = []
        async with self._condition:
            if max_sessions_per_conn is not None:
                self._max_sessions = max_sessions_per_conn
                if self._min_sessions > self._max_sessions:
                    self._min_sessions = self._max_sessions

            if max_connections is not None:
                self._max_connections = max_connections
                active_slots = [
                    s for s in self._slots if not s.draining and not s.closed
                ]
                excess = len(active_slots) - self._max_connections
                if excess > 0:
                    candidates = sorted(
                        active_slots,
                        key=lambda s: s.in_flight,
                    )
                    for slot in candidates[:excess]:
                        slot.draining = True
                        if slot.in_flight == 0 and not slot.closed:
                            slot.closed = True
                            if slot in self._slots:
                                self._slots.remove(slot)
                            idle_to_close.append(slot.conn)

            self._condition.notify_all()

        await self._close_conns_safely(idle_to_close, logger=self._logger)

        return self.stats()

    async def _acquire_slot(self) -> tuple[_PooledConnectionSlot, bool]:
        """Получить наименее загруженный слот соединения или создать новое при наличии квоты."""
        async with self._condition:
            while True:
                eligible = [
                    slot
                    for slot in self._slots
                    if (
                        not slot.connecting
                        and not slot.draining
                        and not slot.closed
                        and slot.in_flight < self._max_sessions
                    )
                ]
                if eligible:
                    best_slot = min(eligible, key=lambda s: s.in_flight)
                    best_slot.in_flight += 1
                    return best_slot, False

                # Если есть инициализирующийся слот со свободной ёмкостью каналов,
                # ждём завершения его handshake вместо открытия дублирующего соединения.
                has_connecting_capacity = any(
                    s.connecting
                    and not s.draining
                    and not s.closed
                    and s.in_flight < self._max_sessions
                    for s in self._slots
                )
                if has_connecting_capacity:
                    await self._condition.wait()
                    continue

                active_count = sum(
                    1 for s in self._slots if not s.draining and not s.closed
                )
                if active_count < self._max_connections:
                    self._logger.debug(
                        f"Creating SSH connection #{active_count + 1} for {self._uri_safe}"
                    )
                    conn_kwargs: dict[str, Any] = {
                        "retry_attempts": self._retry_attempts,
                        "logger": self._logger,
                    }
                    if self._dry_run:
                        conn_kwargs["dry_run"] = True
                    if self._auto_diagnostics is not None:
                        conn_kwargs["auto_diagnostics"] = self._auto_diagnostics
                    conn = Connection.from_uri(self._uri, **conn_kwargs)
                    if self._adaptive:
                        conn_cfg = getattr(conn, "config", None)
                        conn_opts = getattr(conn_cfg, "options", None)
                        if isinstance(conn_opts, dict):
                            conn_opts["_adaptive_session_pool"] = True
                    new_slot = _PooledConnectionSlot(
                        conn=conn,
                        in_flight=1,
                        connecting=True,
                    )
                    self._slots.append(new_slot)
                    return new_slot, True

                await self._condition.wait()

    async def _release_slot(self, slot: _PooledConnectionSlot) -> None:
        """Освободить слот и закрыть соединение, если оно в режиме дренажа и не имеет задач."""
        conn_to_close: Connection | None = None
        async with self._condition:
            slot.in_flight = max(0, slot.in_flight - 1)
            if slot.in_flight == 0 and slot.connecting:
                slot.connecting = False
            if slot.draining and slot.in_flight == 0 and not slot.closed:
                slot.closed = True
                if slot in self._slots:
                    self._slots.remove(slot)
                conn_to_close = slot.conn
            self._condition.notify_all()

        if conn_to_close is not None:
            await self._close_conns_safely([conn_to_close], logger=self._logger)

    @staticmethod
    async def _is_conn_alive_safe(conn: Connection) -> bool:
        """Безопасно проверить живость соединения без выброса исключений."""
        is_alive_fn = getattr(conn, "is_alive", None)
        if not callable(is_alive_fn):
            return True
        try:
            res = is_alive_fn()
            if asyncio.iscoroutine(res):
                return bool(await res)
            return bool(res)
        except Exception:
            return False

    @staticmethod
    def _has_channel_limit_hint(exc: BaseException) -> bool:
        """Проверить, содержит ли ошибка признаки отказа открытия SSH-канала (MaxSessions)."""
        msg = str(exc).lower()
        return any(hint in msg for hint in _CHANNEL_LIMIT_HINTS)

    async def _try_adaptive_recovery(
        self,
        slot: _PooledConnectionSlot,
        exc: Exception,
        channel_idx: int,
    ) -> bool:
        """Попытаться адаптировать лимиты пула при отказе канала или нового соединения."""
        if not self._adaptive or isinstance(exc, (CircuitOpenError, AuthenticationError)):
            return False

        if not slot.ever_succeeded and channel_idx == 1:
            async with self._condition:
                other_active = [
                    s
                    for s in self._slots
                    if s is not slot and not s.draining and not s.closed
                ]
                if len(other_active) >= 1:
                    slot.draining = True
                    new_max_conns = max(1, len(other_active))
                    if new_max_conns < self._max_connections:
                        old_max = self._max_connections
                        self._max_connections = new_max_conns
                        self._scale_down_events += 1
                        self._logger.warning(
                            f"Adaptive SSHSessionPool ({self._uri_safe}): new connection rejected; "
                            f"scaling down max_connections {old_max} -> {new_max_conns}"
                        )
                    self._condition.notify_all()
                    return True

        has_hint = self._has_channel_limit_hint(exc)
        if channel_idx > 1 or (
            slot.ever_succeeded
            and has_hint
            and self._max_sessions > self._min_sessions
        ):
            conn_alive = (
                True if has_hint else await self._is_conn_alive_safe(slot.conn)
            )
            if conn_alive:
                async with self._condition:
                    if channel_idx > 1:
                        target_sessions = max(self._min_sessions, channel_idx - 1)
                    else:
                        target_sessions = max(
                            self._min_sessions, self._max_sessions // 2
                        )

                    if target_sessions < self._max_sessions:
                        old_sessions = self._max_sessions
                        self._max_sessions = target_sessions
                        self._scale_down_events += 1
                        self._logger.warning(
                            f"Adaptive SSHSessionPool ({self._uri_safe}): channel limit reached at "
                            f"concurrency={channel_idx}; scaling down max_sessions_per_conn "
                            f"{old_sessions} -> {target_sessions}"
                        )
                        self._condition.notify_all()
                        return True
                    if channel_idx > self._max_sessions:
                        return True

        return False

    @staticmethod
    def _is_slot_connected(conn: Connection) -> bool:
        """Единообразно проверить, установлено ли соединение слота."""
        is_connected = getattr(conn, "is_connected", None)
        if isinstance(is_connected, bool):
            return is_connected
        transport = getattr(conn, "transport", None) or getattr(conn, "_transport", None)
        t_conn = getattr(transport, "is_connected", True)
        return bool(t_conn)

    async def _ensure_slot_initialized(self, slot: _PooledConnectionSlot) -> None:
        """Атомарно выполнить начальный connect() для свежесозданного слота до его шаринга."""
        if not slot.connecting:
            return
        try:
            connect_fn = getattr(slot.conn, "connect", None)
            if not self._is_slot_connected(slot.conn) and callable(connect_fn):
                res = connect_fn()
                if asyncio.iscoroutine(res):
                    await res
        except BaseException:
            async with self._condition:
                slot.connecting = False
                slot.draining = True
                self._condition.notify_all()
            raise
        else:
            async with self._condition:
                slot.connecting = False
                self._condition.notify_all()

    async def _handle_unhealthy_slot(self, slot: _PooledConnectionSlot) -> bool:
        """Обработать нездоровый слот: дренировать при ``in_flight > 1`` или закрыть для реконнекта."""
        should_drain = False
        async with self._condition:
            if slot.in_flight > 1:
                slot.draining = True
                should_drain = True
                self._condition.notify_all()
            else:
                slot.connecting = True
        if should_drain:
            self._logger.debug(
                f"Unhealthy connection detected in SSHSessionPool for {self._uri_safe}; draining slot"
            )
            return True
        self._logger.debug(
            f"Unhealthy connection detected in SSHSessionPool for {self._uri_safe}; reconnecting"
        )
        try:
            await self._close_conns_safely([slot.conn], logger=self._logger)
        finally:
            async with self._condition:
                slot.connecting = False
                self._condition.notify_all()
        return False

    async def _run_on_slot(
        self,
        slot: _PooledConnectionSlot,
        command: str,
        *,
        is_creator: bool = False,
        **kwargs: Any,
    ) -> tuple[Result | None, bool]:
        """Выполнить команду в выделенном слоте."""
        ho_epoch: int | None = None
        if self._circuit_breaker is not None:
            ho_epoch = self._circuit_breaker.check_or_raise_with_epoch(
                host=self._uri_safe, command=command
            )
        recorded = False
        if self._rate_limiter is not None:
            try:
                await self._rate_limiter.acquire()
            except BaseException:
                if self._circuit_breaker is not None and ho_epoch is not None:
                    self._circuit_breaker.release_half_open(ho_epoch)
                raise

        slot.opening_or_running += 1
        channel_idx = slot.opening_or_running
        try:
            if is_creator and slot.connecting:
                await self._ensure_slot_initialized(slot)
            if (
                self._health_check
                and self._is_slot_connected(slot.conn)
                and not await self._is_conn_alive_safe(slot.conn)
                and await self._handle_unhealthy_slot(slot)
            ):
                return None, True
            res = await slot.conn.run(command, **kwargs)
        except AuthenticationError:
            raise
        except (ConnectionError, TimeoutError, OSError) as exc:
            recovered = await self._try_adaptive_recovery(slot, exc, channel_idx)
            if recovered:
                return None, True
            if self._circuit_breaker is not None and is_transient_connection_error(
                exc, include_os_error=True
            ):
                self._circuit_breaker.record_failure(epoch=ho_epoch)
                recorded = True
            raise
        else:
            slot.ever_succeeded = True
            if self._circuit_breaker is not None:
                self._circuit_breaker.record_success(epoch=ho_epoch)
                recorded = True
            return res, False
        finally:
            if not recorded and self._circuit_breaker is not None and ho_epoch is not None:
                self._circuit_breaker.release_half_open(ho_epoch)
            if slot.connecting:
                async with self._condition:
                    slot.connecting = False
                    self._condition.notify_all()
            slot.opening_or_running = max(0, slot.opening_or_running - 1)

    async def check_health(self, timeout: float | None = None) -> int:
        """Проверить живость всех соединений пула и удалить оборванные."""
        async with self._condition:
            candidates = [s for s in self._slots if not s.closed and not s.connecting]

        async def _probe_one(slot: _PooledConnectionSlot) -> bool:
            return bool(await slot.conn.is_alive(timeout=timeout))

        probe_results = await asyncio.gather(
            *(_probe_one(slot) for slot in candidates),
            return_exceptions=True,
        )
        dead_slot_ids = {
            id(slot)
            for slot, ok in zip(candidates, probe_results, strict=True)
            if isinstance(ok, BaseException) or not ok
        }

        dead_conns: list[Connection] = []
        if dead_slot_ids:
            async with self._condition:
                for slot in list(self._slots):
                    if id(slot) in dead_slot_ids and not slot.closed:
                        slot.draining = True
                        if slot.in_flight == 0:
                            slot.closed = True
                            self._slots.remove(slot)
                            dead_conns.append(slot.conn)
                self._condition.notify_all()

        await self._close_conns_safely(dead_conns, logger=self._logger)
        return self.active_connections

    async def _shielded_release_slot(self, slot: _PooledConnectionSlot) -> None:
        """Гарантированно освободить слот, удерживая strong reference на задачу при двойной отмене."""
        task = asyncio.create_task(self._release_slot(slot))
        self._pending_releases.add(task)
        task.add_done_callback(self._pending_releases.discard)
        await asyncio.shield(task)

    async def _execute(self, command: str, **kwargs: Any) -> Result:
        """Выполнить команду через доступный слот с поддержкой адаптивного повтора."""
        max_adaptive_attempts = max(8, self._max_connections + 2)
        for _ in range(max_adaptive_attempts):
            slot, is_creator = await self._acquire_slot()
            try:
                res, retry_adaptively = await self._run_on_slot(
                    slot, command, is_creator=is_creator, **kwargs
                )
                if not retry_adaptively and res is not None:
                    return res
            finally:
                await self._shielded_release_slot(slot)

        slot, is_creator = await self._acquire_slot()
        try:
            res, _ = await self._run_on_slot(
                slot, command, is_creator=is_creator, **kwargs
            )
            if res is None:
                raise ConnectionError(
                    f"SSHSessionPool exhausted adaptive recovery attempts for {self._uri_safe}",
                    command=command,
                    host=self._uri_safe,
                )
            return res
        finally:
            await self._shielded_release_slot(slot)

    async def run(self, command: str, **kwargs: Any) -> Result:
        """Выполнить одну команду через пул."""
        return await self._execute(command, **kwargs)

    async def map(
        self,
        commands: Sequence[str],
        timeout: float | None = None,
        raise_on_error: bool = False,
    ) -> list[Result]:
        """Выполнить несколько команд параллельно."""
        async with asyncio.TaskGroup() as tg:
            tasks = [
                tg.create_task(
                    self._execute(
                        cmd,
                        timeout=timeout,
                        raise_on_error=raise_on_error,
                    )
                )
                for cmd in commands
            ]
        return [t.result() for t in tasks]

    async def close(self) -> None:
        """Закрыть все соединения в пуле."""
        pending = list(self._pending_releases)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        async with self._condition:
            slots_to_close = [s for s in self._slots if not s.closed]
            for s in slots_to_close:
                s.draining = True
                s.closed = True
            self._slots.clear()
            self._condition.notify_all()

        await self._close_conns_safely([s.conn for s in slots_to_close], logger=self._logger)

    async def __aenter__(self) -> Self:
        """Войти в контекстный менеджер пула."""
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Закрыть все соединения при выходе из контекста."""
        await self.close()
