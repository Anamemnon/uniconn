# src/uniconn/core/resilience.py
"""Примитивы отказоустойчивости: CircuitBreaker и RateLimiter (Token Bucket)."""

from __future__ import annotations

import asyncio
import builtins
import threading
import time
import weakref
from collections.abc import Callable
from enum import StrEnum
from typing import Any, Generic, TypeVar

from ..exceptions import AuthenticationError, CircuitOpenError, ConnectionError, TimeoutError

T = TypeVar("T")


class LoopBoundResource(Generic[T]):
    """Потокобезопасный ленивый контейнер asyncio-примитивов с привязкой к текущему event loop."""

    __slots__ = ("__weakref__", "_by_loop", "_factory", "_last_loop_ref", "_thread_lock", "_unbound")

    def __init__(self, factory: Callable[[], T]) -> None:
        self._factory = factory
        self._by_loop: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, T] = (
            weakref.WeakKeyDictionary()
        )
        self._thread_lock = threading.Lock()
        self._last_loop_ref: weakref.ref[asyncio.AbstractEventLoop] | None = None
        self._unbound: T | None = None

    @property
    def by_loop(self) -> weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, T]:
        """Словарь ресурсов по активным event loop."""
        return self._by_loop

    def get_with_loop(self) -> tuple[T, asyncio.AbstractEventLoop | None]:
        """Атомарно вернуть пару ``(примитив, активный_loop)`` для текущего контекста."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            with self._thread_lock:
                if self._unbound is None:
                    self._unbound = self._factory()
                return self._unbound, None

        with self._thread_lock:
            resource = self._by_loop.get(loop)
            if resource is None:
                resource = self._factory()
                self._by_loop[loop] = resource
            self._last_loop_ref = weakref.ref(loop)
            return resource, loop

    def get(self) -> T:
        """Вернуть примитив для текущего ``asyncio.get_running_loop()`` (или unbound-заглушку вне цикла)."""
        resource, _loop = self.get_with_loop()
        return resource


class CircuitState(StrEnum):
    """Состояния автоматического выключателя (Circuit Breaker)."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Автоматический выключатель (Circuit Breaker) для защиты от каскадных сбоев.

    Переходит из состояния ``CLOSED`` в ``OPEN`` после ``failure_threshold``
    последовательных сетевых сбоев или таймаутов. По истечении ``recovery_timeout``
    переходит в ``HALF_OPEN`` и пропускает до ``half_open_max_calls`` пробных
    запросов: при успехе возвращается в ``CLOSED``, при сбое — снова размыкается в ``OPEN``.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_calls: int = 1,
    ) -> None:
        """Инициализировать CircuitBreaker."""
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout <= 0:
            raise ValueError("recovery_timeout must be > 0")
        if half_open_max_calls < 1:
            raise ValueError("half_open_max_calls must be >= 1")

        self._failure_threshold = failure_threshold
        self._recovery_timeout = float(recovery_timeout)
        self._half_open_max_calls = half_open_max_calls

        self._state: CircuitState = CircuitState.CLOSED
        self._failure_count: int = 0
        self._opened_at: float | None = None
        self._half_open_calls: int = 0
        self._half_open_epoch: int = 0
        self._lock = threading.RLock()

    @property
    def failure_threshold(self) -> int:
        """Порог последовательных ошибок для размыкания цепи."""
        return self._failure_threshold

    @property
    def recovery_timeout(self) -> float:
        """Время ожидания в секундах перед переходом из OPEN в HALF_OPEN."""
        return self._recovery_timeout

    @property
    def failure_count(self) -> int:
        """Текущее число последовательных ошибок."""
        with self._lock:
            return self._failure_count

    @property
    def state(self) -> CircuitState:
        """Текущее состояние цепи (с учётом автоматического истечения recovery_timeout)."""
        with self._lock:
            if self._state == CircuitState.OPEN and self._opened_at is not None:
                elapsed = time.monotonic() - self._opened_at
                if elapsed >= self._recovery_timeout:
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_calls = 0
                    self._half_open_epoch += 1
            return self._state

    @property
    def remaining_seconds(self) -> float:
        """Оставшееся время в секундах до перехода из OPEN в HALF_OPEN (0.0 если не OPEN)."""
        with self._lock:
            if self._state != CircuitState.OPEN or self._opened_at is None:
                return 0.0
            rem = self._recovery_timeout - (time.monotonic() - self._opened_at)
            return max(0.0, round(rem, 3))

    def allow_request(self) -> bool:
        """Проверить, разрешён ли очередной запрос в текущем состоянии цепи."""
        allowed, _epoch = self._try_acquire()
        return allowed

    def _try_acquire(self) -> tuple[bool, int | None]:
        """Атомарно проверить разрешение на вызов и вернуть ``(allowed, half_open_epoch)``."""
        with self._lock:
            current = self.state
            if current == CircuitState.CLOSED:
                return True, None
            if current == CircuitState.HALF_OPEN:
                if self._half_open_calls < self._half_open_max_calls:
                    self._half_open_calls += 1
                    return True, self._half_open_epoch
                return False, None
            return False, None

    def release_half_open(self, epoch: int | None = None) -> None:
        """Освободить зарезервированный слот пробного вызова в ``HALF_OPEN`` (при отмене/не-transient ошибке)."""
        with self._lock:
            if self._state != CircuitState.HALF_OPEN:
                return
            if epoch is not None and epoch != self._half_open_epoch:
                return
            self._half_open_calls = max(0, self._half_open_calls - 1)

    def check_or_raise_with_epoch(
        self,
        *,
        host: str | None = None,
        command: str | None = None,
    ) -> int | None:
        """Проверить разрешение на вызов, вернуть epoch пробного вызова в ``HALF_OPEN`` или выбросить ошибку."""
        with self._lock:
            allowed, epoch = self._try_acquire()
            if not allowed:
                rem = self.remaining_seconds
                target = host or "target"
                raise CircuitOpenError(
                    f"Circuit breaker is {self._state.value.upper()} for {target} "
                    f"(failures={self._failure_count}/{self._failure_threshold}, "
                    f"retry in {rem:.2f}s)",
                    host=host,
                    remaining_seconds=rem,
                    command=command,
                )
            return epoch

    def check_or_raise(
        self,
        *,
        host: str | None = None,
        command: str | None = None,
    ) -> None:
        """Проверить разрешение на вызов или выбросить ``CircuitOpenError``."""
        self.check_or_raise_with_epoch(host=host, command=command)

    def record_success(self, *, epoch: int | None = None) -> None:
        """Зафиксировать успешное выполнение и замкнуть цепь (CLOSED)."""
        with self._lock:
            if epoch is not None and (
                self._state != CircuitState.HALF_OPEN or epoch != self._half_open_epoch
            ):
                return
            if self._state == CircuitState.HALF_OPEN:
                self._half_open_epoch += 1
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = None
            self._half_open_calls = 0

    def record_failure(self, *, epoch: int | None = None) -> None:
        """Зафиксировать сбой и при достижении порога разомкнуть цепь (OPEN)."""
        with self._lock:
            if epoch is not None and (
                self._state != CircuitState.HALF_OPEN or epoch != self._half_open_epoch
            ):
                return
            self._failure_count += 1
            if (
                self._state == CircuitState.HALF_OPEN
                or self._failure_count >= self._failure_threshold
            ):
                if self._state == CircuitState.HALF_OPEN:
                    self._half_open_epoch += 1
                self._state = CircuitState.OPEN
                self._opened_at = time.monotonic()
                self._half_open_calls = 0

    def reset(self) -> None:
        """Принудительно сбросить CircuitBreaker в начальное состояние CLOSED."""
        self.record_success()

    def to_dict(self) -> dict[str, Any]:
        """Сериализовать состояние CircuitBreaker в словарь."""
        with self._lock:
            return {
                "state": self.state.value,
                "failure_count": self._failure_count,
                "failure_threshold": self._failure_threshold,
                "recovery_timeout": self._recovery_timeout,
                "remaining_seconds": self.remaining_seconds,
            }


class RateLimiter:
    """Асинхронный ограничитель частоты запросов (Token Bucket).

    Позволяет ограничить скорость запуска команд до ``rate`` операций в секунду
    с пиковой ёмкостью корзины ``burst`` токенов.
    """

    def __init__(self, rate: float, burst: int = 1) -> None:
        """Инициализировать RateLimiter."""
        if rate <= 0:
            raise ValueError("rate must be > 0")
        if burst < 1:
            raise ValueError("burst must be >= 1")

        self._rate = float(rate)
        self._burst = int(burst)
        self._tokens = float(burst)
        self._updated_at = time.monotonic()
        self._async_lock: asyncio.Lock | None = None
        self._async_lock_loop_ref: weakref.ref[asyncio.AbstractEventLoop] | None = None
        self._lock_holder: LoopBoundResource[asyncio.Lock] = LoopBoundResource(asyncio.Lock)
        self._loop_locks = self._lock_holder.by_loop
        self._thread_lock = threading.Lock()
        self._total_acquired = 0
        self._total_wait_seconds = 0.0

    @property
    def _async_lock_loop(self) -> asyncio.AbstractEventLoop | None:
        return self._async_lock_loop_ref() if self._async_lock_loop_ref is not None else None

    def _get_lock(self) -> asyncio.Lock:
        """Получить asyncio.Lock, привязанный к текущему активному циклу событий."""
        asyncio.get_running_loop()
        lock, loop = self._lock_holder.get_with_loop()
        with self._thread_lock:
            self._async_lock = lock
            self._async_lock_loop_ref = weakref.ref(loop) if loop is not None else None
        return lock

    @property
    def rate(self) -> float:
        """Разрешённое число операций в секунду."""
        return self._rate

    @property
    def burst(self) -> int:
        """Максимальная ёмкость корзины токенов."""
        return self._burst

    @property
    def total_acquired(self) -> int:
        """Общее число выданных разрешений."""
        with self._thread_lock:
            return self._total_acquired

    @property
    def total_wait_seconds(self) -> float:
        """Суммарное время ожидания троттлинга в секундах."""
        with self._thread_lock:
            return round(self._total_wait_seconds, 6)

    def _refill_locked(self) -> None:
        now = time.monotonic()
        elapsed = max(0.0, now - self._updated_at)
        self._updated_at = now
        self._tokens = min(float(self._burst), self._tokens + elapsed * self._rate)

    async def acquire(self) -> float:
        """Получить токен на выполнение операции, при необходимости дождавшись пополнения.

        Returns:
            Время ожидания в секундах (0.0, если токен был доступен сразу).

        """
        async with self._get_lock():
            total_waited = 0.0
            while True:
                with self._thread_lock:
                    self._refill_locked()
                    if self._tokens >= 1.0:
                        self._tokens = max(0.0, self._tokens - 1.0)
                        self._total_acquired += 1
                        self._total_wait_seconds += total_waited
                        return round(total_waited, 6)
                    deficit = 1.0 - self._tokens
                    wait_time = deficit / self._rate
                await asyncio.sleep(wait_time)
                total_waited += wait_time

    def reset(self) -> None:
        """Сбросить корзину токенов и статистику ожидания."""
        with self._thread_lock:
            self._tokens = float(self._burst)
            self._updated_at = time.monotonic()
            self._total_acquired = 0
            self._total_wait_seconds = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Сериализовать параметры и метрики RateLimiter в словарь."""
        with self._thread_lock:
            return {
                "rate": self._rate,
                "burst": self._burst,
                "total_acquired": self._total_acquired,
                "total_wait_seconds": round(self._total_wait_seconds, 6),
            }


def is_transient_connection_error(
    exc: BaseException,
    *,
    include_os_error: bool = False,
) -> bool:
    """Определить временную сетевую/транспортную ошибку (исключая ``AuthenticationError`` и ``CircuitOpenError``)."""
    if isinstance(exc, (CircuitOpenError, AuthenticationError)):
        return False
    if isinstance(exc, (ConnectionError, TimeoutError, builtins.TimeoutError)):
        return True
    return include_os_error and isinstance(exc, OSError)


__all__ = [
    "CircuitBreaker",
    "CircuitState",
    "LoopBoundResource",
    "RateLimiter",
]
