# tests/unit/core/test_resilience.py
"""Unit-тесты примитивов отказоустойчивости: CircuitBreaker, RateLimiter и AuthError resilience."""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, patch

import pytest

from uniconn import (
    CircuitBreaker,
    CircuitBreakerMiddleware,
    CircuitOpenError,
    CircuitState,
    Connection,
    ConnectionError,
    ConnectionPool,
    RateLimiter,
    RateLimitMiddleware,
    Result,
    SSHSessionPool,
    TimeoutError,
)


class TestCircuitBreakerAndRateLimiter:
    """Тесты базовых примитивов отказоустойчивости CircuitBreaker и RateLimiter."""

    @pytest.mark.asyncio
    async def test_circuit_breaker_state_machine_lifecycle(self) -> None:
        """Проверить переходы CLOSED -> OPEN -> HALF_OPEN -> CLOSED иHALF_OPEN -> OPEN."""
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.05, half_open_max_calls=1)
        assert cb.state == CircuitState.CLOSED
        assert cb.allow_request() is True

        cb.record_failure()
        assert cb.state == CircuitState.CLOSED
        cb.record_failure()
        assert cb.state == CircuitState.OPEN
        assert cb.allow_request() is False

        with pytest.raises(CircuitOpenError) as exc_info:
            cb.check_or_raise(host="node-01", command="uptime")
        assert exc_info.value.host == "node-01"
        assert exc_info.value.command == "uptime"
        assert exc_info.value.remaining_seconds > 0

        # Ждём истечения recovery_timeout -> переход в HALF_OPEN
        async def _wait_for_half_open() -> None:
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                if cb.state == CircuitState.HALF_OPEN:
                    return
                await asyncio.sleep(0.01)
            assert cb.state == CircuitState.HALF_OPEN

        await _wait_for_half_open()
        assert cb.state == CircuitState.HALF_OPEN
        cb.check_or_raise(host="node-01", command="probe-1")

        # Вторая параллельная пробная команда в HALF_OPEN отклоняется при half_open_max_calls=1
        with pytest.raises(CircuitOpenError):
            cb.check_or_raise(host="node-01", command="probe-2")

        # Ошибка в HALF_OPEN мгновенно возвращает прерыватель в OPEN
        cb.record_failure()
        assert cb.state == CircuitState.OPEN

        # После повторного таймаута успешный вызов закрывает прерыватель в CLOSED
        await _wait_for_half_open()
        assert cb.state == CircuitState.HALF_OPEN
        cb.check_or_raise(host="node-01", command="probe-ok")
        cb.record_success()
        assert cb.state == CircuitState.CLOSED
        assert cb.failure_count == 0
        snap = cb.to_dict()
        assert snap["state"] == "closed"

    def test_circuit_breaker_validation_and_reset(self) -> None:
        """Проверить валидацию параметров конструктора CircuitBreaker и метод reset()."""
        with pytest.raises(ValueError):
            CircuitBreaker(failure_threshold=0)
        with pytest.raises(ValueError):
            CircuitBreaker(recovery_timeout=0.0)
        with pytest.raises(ValueError):
            CircuitBreaker(half_open_max_calls=0)

        cb = CircuitBreaker(failure_threshold=1, recovery_timeout=60.0)
        cb.record_failure()
        assert cb.state == CircuitState.OPEN
        cb.reset()
        assert cb.state == CircuitState.CLOSED

    def test_circuit_breaker_thread_safety_half_open_admissions(self) -> None:
        """В состоянии HALF_OPEN ровно half_open_max_calls параллельных запросов разрешаются."""
        import concurrent.futures

        cb = CircuitBreaker(failure_threshold=1, recovery_timeout=0.04, half_open_max_calls=2)
        cb.record_failure()
        assert cb.state == CircuitState.OPEN

        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and cb.state != CircuitState.HALF_OPEN:
            time.sleep(0.01)
        assert cb.state == CircuitState.HALF_OPEN

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(cb.allow_request) for _ in range(50)]
            results = [f.result() for f in futures]

        assert results.count(True) == 2
        assert results.count(False) == 48

    def test_circuit_breaker_thread_safety_concurrent_failures(self) -> None:
        """Параллельные вызовы record_failure() атомарно увеличивают failure_count без race condition."""
        import concurrent.futures

        cb = CircuitBreaker(failure_threshold=100, recovery_timeout=60.0)
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(cb.record_failure) for _ in range(50)]
            concurrent.futures.wait(futures)

        assert cb.failure_count == 50

    @pytest.mark.asyncio
    async def test_rate_limiter_token_bucket_throttling(self) -> None:
        """Проверить взрывную ёмкость (burst) и троттлинг RateLimiter."""
        with pytest.raises(ValueError):
            RateLimiter(rate=0)
        with pytest.raises(ValueError):
            RateLimiter(rate=10, burst=0)

        limiter = RateLimiter(rate=50.0, burst=2)
        w1 = await limiter.acquire()
        w2 = await limiter.acquire()
        w3 = await limiter.acquire()
        assert w1 == 0.0
        assert w2 == 0.0
        assert w3 >= 0.01

        limiter.reset()
        snap = limiter.to_dict()
        assert snap["rate"] == 50.0
        assert snap["burst"] == 2.0

    def test_rate_limiter_lazy_lock_across_multiple_event_loops(self) -> None:
        """Проверить ленивую перепривязку RateLimiter._get_lock() при смене event loop и в SyncConnection."""
        from uniconn import SyncConnection

        limiter = RateLimiter(rate=100.0, burst=1)
        assert limiter._async_lock is None
        assert limiter._async_lock_loop is None

        async def _contend() -> tuple[
            list[float],
            asyncio.AbstractEventLoop,
            asyncio.AbstractEventLoop | None,
            asyncio.Lock | None,
        ]:
            waits = list(await asyncio.gather(limiter.acquire(), limiter.acquire()))
            return waits, asyncio.get_running_loop(), limiter._async_lock_loop, limiter._async_lock

        # Первый event loop (с конкуренцией за лок)
        waits_1, running_1, loop_1, lock_1 = asyncio.run(_contend())
        assert len(waits_1) == 2
        assert lock_1 is not None
        assert loop_1 is running_1

        # Второй независимый event loop — лок должен пересоздаться без RuntimeError
        waits_2, running_2, loop_2, lock_2 = asyncio.run(_contend())
        assert len(waits_2) == 2
        assert lock_2 is not None
        assert lock_2 is not lock_1
        assert loop_2 is running_2
        assert loop_2 is not loop_1

        # Использование того же экземпляра RateLimiter в SyncConnection (фоновый поток EventLoopPortal)
        with SyncConnection.from_uri("local://", rate_limit=limiter, retry_attempts=1) as sync_conn:
            res = sync_conn.run("echo ok")
            assert res.ok
        assert limiter.total_acquired == 5

    def test_rate_limiter_concurrent_threads_and_loops(self) -> None:
        """Конкурентный доступ из нескольких потоков и event loop не теряет токены и счётчик."""
        import concurrent.futures

        limiter = RateLimiter(rate=50.0, burst=2)

        def _worker() -> float:
            return asyncio.run(limiter.acquire())

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(_worker) for _ in range(6)]
            waits = [f.result(timeout=5.0) for f in futures]

        assert len(waits) == 6
        assert limiter.total_acquired == 6
        assert all(w >= 0.0 for w in waits)
        snap = limiter.to_dict()
        assert snap["total_acquired"] == 6
        assert snap["total_wait_seconds"] == limiter.total_wait_seconds

    def test_rate_limiter_thread_safe_lock_creation_and_reset(self) -> None:
        """RateLimiter._get_lock() и reset() потокобезопасны при конкурентном доступе из разных потоков."""
        from concurrent.futures import ThreadPoolExecutor

        limiter = RateLimiter(rate=100.0, burst=10)
        assert hasattr(limiter, "_thread_lock")

        def _worker(idx: int) -> None:
            loop = asyncio.new_event_loop()
            try:
                async def _exercise() -> None:
                    lock1 = limiter._get_lock()
                    lock2 = limiter._get_lock()
                    assert lock1 is lock2
                    if idx % 3 == 0:
                        limiter.reset()

                loop.run_until_complete(_exercise())
            finally:
                loop.close()

        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(_worker, i) for i in range(24)]
            for fut in futures:
                fut.result()


class TestPipelineAndPoolResilience:
    """Тесты интеграции CircuitBreaker и RateLimiter в CommandPipeline и пулы."""

    @pytest.mark.asyncio
    async def test_connection_pipeline_includes_resilience_middlewares(self) -> None:
        """Проверить наличие CircuitBreakerMiddleware и RateLimitMiddleware в конвейере."""
        conn = Connection.from_uri(
            "local://?rate_limit=100&circuit_breaker_threshold=2",
            retry_attempts=1,
        )
        assert conn.rate_limiter is not None
        assert conn.rate_limiter.rate == 100.0
        assert conn.circuit_breaker is not None
        assert conn.circuit_breaker.failure_threshold == 2
        mw_types = [type(m) for m in conn.pipeline.middlewares]
        assert CircuitBreakerMiddleware in mw_types
        assert RateLimitMiddleware in mw_types

        # Ненулевой код возврата команды НЕ должен размыкать CircuitBreaker
        res = await conn.run("exit 42", raise_on_error=False)
        assert res.exit_code == 42
        assert conn.circuit_breaker.failure_count == 0
        await conn.close()

    @pytest.mark.asyncio
    async def test_connection_circuit_breaker_trips_on_transport_errors(self) -> None:
        """Проверить размыкание CircuitBreaker при сетевых ошибках транспорта."""
        conn = Connection.from_uri(
            "local://",
            retry_attempts=1,
            circuit_breaker=CircuitBreaker(failure_threshold=2, recovery_timeout=30.0),
        )
        assert conn.circuit_breaker is not None

        conn._transport.run = AsyncMock(side_effect=ConnectionError("Network down"))
        with pytest.raises(ConnectionError):
            await conn.run("echo 1")
        assert conn.circuit_breaker.failure_count == 1
        assert conn.circuit_breaker.state == CircuitState.CLOSED

        with pytest.raises(ConnectionError):
            await conn.run("echo 2")
        assert conn.circuit_breaker.state == CircuitState.OPEN

        # Третий вызов мгновенно падает с CircuitOpenError без обращения к транспорту
        conn._transport.run.reset_mock()
        with pytest.raises(CircuitOpenError):
            await conn.run("echo 3")
        conn._transport.run.assert_not_called()
        await conn.close()

    @pytest.mark.asyncio
    async def test_connection_pool_per_host_circuit_breaker_isolation(self) -> None:
        """Проверить, что разомкнутый CircuitBreaker одного хоста не блокирует здоровые хосты пула."""
        good_conn = Connection.from_uri("local://?host=good-node", retry_attempts=1)
        bad_conn = Connection.from_uri("local://?host=bad-node", retry_attempts=1)
        bad_conn._transport.run = AsyncMock(side_effect=TimeoutError("Timed out"))

        pool = ConnectionPool(
            [good_conn, bad_conn],
            circuit_breaker=True,
            failure_threshold=1,
            recovery_timeout=60.0,
            rate_limit=200.0,
        )
        assert pool.rate_limiter is not None
        assert len(pool.circuit_breakers) == 2

        res1 = await pool.map_safe("echo ok")
        assert isinstance(res1["good-node"], object)
        assert isinstance(res1["bad-node"], TimeoutError)
        assert pool.circuit_breakers["bad-node"].state == CircuitState.OPEN
        assert pool.circuit_breakers["good-node"].state == CircuitState.CLOSED

        # При втором вызове bad-node мгновенно возвращает CircuitOpenError, а good-node работает
        res2 = await pool.map_safe("echo ok")
        assert isinstance(res2["bad-node"], CircuitOpenError)
        assert getattr(res2["good-node"], "text", "") == "ok"
        await pool.close()

    @pytest.mark.asyncio
    async def test_ssh_session_pool_resilience(self) -> None:
        """Проверить работу RateLimiter и CircuitBreaker в SSHSessionPool."""
        mock_conn = AsyncMock()
        mock_conn.run = AsyncMock(side_effect=ConnectionError("SSH channel error"))
        mock_conn.close = AsyncMock()

        with patch("uniconn.pool.session_pool.Connection.from_uri", return_value=mock_conn):
            pool = SSHSessionPool(
                "ssh://admin@bastion",
                rate_limit=100.0,
                circuit_breaker=True,
                failure_threshold=1,
                recovery_timeout=60.0,
            )
            assert pool.rate_limiter is not None
            assert pool.circuit_breaker is not None

            with pytest.raises(ConnectionError):
                await pool.run("uptime")
            assert pool.circuit_breaker.state == CircuitState.OPEN

            with pytest.raises(CircuitOpenError):
                await pool.run("uptime")
            await pool.close()


class TestAuthErrorResilience:
    """AuthenticationError не ретраится и не размыкает CircuitBreaker."""

    @pytest.mark.asyncio
    async def test_auth_error_skips_retries_and_circuit_breaker_in_run_and_stream(
        self, no_retry_wait: list[dict[str, object]]
    ) -> None:
        from uniconn.exceptions import AuthenticationError

        cb = CircuitBreaker(failure_threshold=1, recovery_timeout=60.0)
        conn = Connection.from_uri(
            "local://",
            retry_attempts=3,
            circuit_breaker=cb,
        )
        conn._transport.run = AsyncMock(side_effect=AuthenticationError("bad credentials"))  # type: ignore[method-assign]

        with pytest.raises(AuthenticationError):
            await conn.run("uptime")

        assert conn._transport.run.await_count == 1
        assert cb.failure_count == 0
        assert cb.state == CircuitState.CLOSED

        async def _auth_failing_stream(*_args: object, **_kwargs: object):
            raise AuthenticationError("stream bad credentials")
            yield ""

        conn._transport.stream = _auth_failing_stream  # type: ignore[method-assign]
        with pytest.raises(AuthenticationError):
            async for _chunk in conn.stream("uptime"):
                pass

        assert cb.failure_count == 0
        assert cb.state == CircuitState.CLOSED

        # Настоящая транзиентная ошибка по-прежнему размыкает CircuitBreaker
        conn._transport.run = AsyncMock(side_effect=ConnectionError("socket reset"))  # type: ignore[method-assign]
        with pytest.raises(ConnectionError):
            await conn.run("uptime")
        assert cb.state == CircuitState.OPEN
        await conn.close()

    @pytest.mark.asyncio
    async def test_connection_pool_auth_error_does_not_open_circuit_breaker(self) -> None:
        from uniconn.exceptions import AuthenticationError

        bad_auth_conn = Connection.from_uri("local://?host=auth-node", retry_attempts=1)
        bad_auth_conn._transport.run = AsyncMock(  # type: ignore[method-assign]
            side_effect=AuthenticationError("invalid key")
        )
        pool = ConnectionPool(
            [bad_auth_conn],
            circuit_breaker=True,
            failure_threshold=1,
            recovery_timeout=60.0,
        )

        res1 = await pool.map_safe("uptime")
        res2 = await pool.map_safe("uptime")
        assert isinstance(res1["auth-node"], AuthenticationError)
        assert isinstance(res2["auth-node"], AuthenticationError)
        assert pool.circuit_breakers["auth-node"].failure_count == 0
        assert pool.circuit_breakers["auth-node"].state == CircuitState.CLOSED
        await pool.close()


@pytest.mark.asyncio
async def test_rate_limiter_uses_weakref_for_event_loop() -> None:
    """RateLimiter хранит слабую ссылку на event loop для корректного GC."""
    import asyncio

    rl = RateLimiter(rate=100.0, burst=5)
    await rl.acquire()
    assert rl._async_lock_loop is asyncio.get_running_loop()
    assert rl._async_lock_loop_ref is not None


@pytest.mark.asyncio
async def test_circuit_breaker_half_open_release_and_epoch_guard() -> None:
    """Cancellation in HALF_OPEN releases the slot and stale epochs cannot close/open the breaker."""
    import asyncio

    from uniconn import CommandRequest, Connection
    from uniconn.core._middlewares import CircuitBreakerMiddleware, RetryMiddleware

    cb = CircuitBreaker(failure_threshold=1, recovery_timeout=0.05, half_open_max_calls=1)
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    await asyncio.sleep(0.1)
    assert cb.state == CircuitState.HALF_OPEN

    epoch1 = cb.check_or_raise_with_epoch(host="h1")
    assert epoch1 is not None
    assert cb.allow_request() is False
    cb.release_half_open(epoch1)
    epoch2 = cb.check_or_raise_with_epoch(host="h1")
    assert epoch2 == epoch1
    # Stale epoch ignored even after state transitions to CLOSED or OPEN
    cb.record_success(epoch=epoch2)
    assert cb.state == CircuitState.CLOSED
    cb.record_failure(epoch=epoch2)
    assert cb.state == CircuitState.CLOSED
    assert cb.failure_count == 0
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    cb.record_success(epoch=epoch2)
    assert cb.state == CircuitState.OPEN

    conn = Connection.local()
    conn.circuit_breaker = CircuitBreaker(failure_threshold=1, recovery_timeout=0.05, half_open_max_calls=1)
    conn.circuit_breaker.record_failure()
    await asyncio.sleep(0.1)
    mw = CircuitBreakerMiddleware(conn)

    async def _cancel(_req: CommandRequest) -> Result:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await mw(CommandRequest(raw_command="x", command="x", exec_command="x"), _cancel)
    assert conn.circuit_breaker.state == CircuitState.HALF_OPEN
    assert conn.circuit_breaker.allow_request() is True

    calls = 0

    async def _fail_once(_req: CommandRequest) -> Result:
        nonlocal calls
        calls += 1
        raise TimeoutError("transient")

    conn2 = Connection.local(retry_attempts=4)
    retry_mw = RetryMiddleware(conn2)
    with pytest.raises(TimeoutError):
        await retry_mw(
            CommandRequest(raw_command="x", command="x", exec_command="x", idempotent=False),
            _fail_once,
        )
    assert calls == 1


@pytest.mark.asyncio
async def test_pool_use_conn_and_stream_do_not_leak_half_open_slot() -> None:
    """ConnectionPool._use_conn does not self-deadlock on HALF_OPEN and stream releases probe on early break."""
    import asyncio

    from uniconn._logging import SecretMaskingFilter, mask_uri_secrets
    from uniconn._utils import short_host_name
    from uniconn.core._regex_safety import validate_safe_regex

    # 1. ConnectionPool._use_conn in HALF_OPEN must let the first command succeed and close CB
    c = Connection.from_uri("local://?host=ho-pool", retry_attempts=1)
    c._transport.run = AsyncMock(return_value=Result(exit_code=0, stdout="ok", stderr="", duration=0.0, command="ok"))  # type: ignore[method-assign]
    pool = ConnectionPool([c], circuit_breaker=True, failure_threshold=1, recovery_timeout=0.05)
    cb = pool.circuit_breakers["ho-pool"]
    cb.record_failure()
    await asyncio.sleep(0.08)
    assert cb.state == CircuitState.HALF_OPEN
    res = await pool.map("echo ok")
    assert res[0].ok is True
    assert cb.state == CircuitState.CLOSED
    await pool.close()

    # 2. CommandPipeline stream early break releases HALF_OPEN slot
    sc = Connection.local()
    sc.circuit_breaker = CircuitBreaker(failure_threshold=1, recovery_timeout=0.05, half_open_max_calls=1)
    sc.circuit_breaker.record_failure()
    await asyncio.sleep(0.08)

    async def _two_lines(*_a: object, **_kw: object):
        yield "line1\n"
        yield "line2\n"

    import contextlib

    sc._transport.stream = _two_lines  # type: ignore[method-assign]
    async with contextlib.aclosing(sc.stream("echo hi")) as stream:
        async for line in stream:
            assert line == "line1\n"
            break
    assert sc.circuit_breaker.state == CircuitState.HALF_OPEN
    assert sc.circuit_breaker.allow_request() is True
    await sc.close()

    # 3. _force_dry_run propagates via clone/with_overrides and dry_run pool
    dry_pool = ConnectionPool(["local://?host=dp"], dry_run=True)
    dry_conn = Connection.local(dry_run=True)
    dry_conn._force_dry_run = True
    cloned = dry_conn.with_overrides(dry_run=False)
    assert cloned._force_dry_run is True
    assert cloned._effective_dry_run(False) is True
    built = dry_pool._build_conn("local://?host=dp")
    assert built._force_dry_run is True
    await dry_pool.close()

    # 4. mask_uri_secrets / SecretMaskingFilter / short_host_name handle '@' in query/path and PVE user@realm
    assert mask_uri_secrets("ssh://admin:pass@example.com/path?email=a@b.com") == (
        "ssh://admin:***REDACTED***@example.com/path?email=a@b.com"
    )
    assert mask_uri_secrets("https://example.com:8443/@user/profile") == "https://example.com:8443/@user/profile"
    assert SecretMaskingFilter._mask_string("pve://root@pam:secret@10.0.0.1:8006/api") == (
        "pve://***:***@10.0.0.1:8006/api"
    )
    assert short_host_name("https://example.com:8443/@user/profile") == "example.com"

    # 5. validate_safe_regex handles negative-only inline flag group (?-i:...)
    import re

    with pytest.raises(ValueError):
        validate_safe_regex("((?-i:a|a))+")
    validate_safe_regex("(?-i:a|A)+", flags=re.IGNORECASE)


