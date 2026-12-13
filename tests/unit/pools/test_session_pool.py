# tests/unit/pools/test_session_pool.py
"""Тесты для SSHSessionPool."""

from __future__ import annotations

import asyncio
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn.pool.session_pool import SSHSessionPool
from uniconn.result import Result


def make_mock_connection(sleep_time: float = 0.0):
    """Создаёт мок Connection с поддержкой задержки."""
    result = Result(
        exit_code=0,
        stdout="ok",
        stderr="",
        duration=1.0,
        command="test",
        timestamp=datetime.now(),
        host="testhost",
    )

    conn = AsyncMock()

    async def _run(*args, **kwargs):
        if sleep_time:
            await asyncio.sleep(sleep_time)
        return result

    conn.run = _run
    conn.close = AsyncMock()
    conn.__aenter__ = AsyncMock(return_value=conn)
    conn.__aexit__ = AsyncMock(return_value=None)

    return conn


@pytest.fixture
def patch_connection_factory(mocker):
    """Фикстура для патчинга Connection.from_uri с фабрикой моков."""
    created = []

    def _create(sleep_time: float = 0.0):
        def side_effect(uri, *args, **kwargs):
            conn = make_mock_connection(sleep_time)
            created.append(conn)
            return conn

        patcher = patch(
            "uniconn.pool.session_pool.Connection.from_uri",
            side_effect=side_effect,
        )
        return patcher, created

    return _create


@pytest.mark.asyncio
async def test_session_pool_map_basic(patch_connection_factory):
    """Базовый тест map с несколькими командами."""
    patcher, created = patch_connection_factory(sleep_time=0.0)

    with patcher:
        pool = SSHSessionPool("ssh://user@host", max_sessions_per_conn=6)
        results = await pool.map(["cmd1", "cmd2", "cmd3"])

    assert len(results) == 3
    for res in results:
        assert res.exit_code == 0
        assert res.stdout == "ok"

    # Все команды уместились в одно соединение
    assert len(created) == 1


@pytest.mark.asyncio
async def test_session_pool_creates_additional_connection(patch_connection_factory):
    """При превышении max_sessions_per_conn создаётся новое соединение."""
    # sleep_time > 0, чтобы семафоры реально блокировались на время выполнения
    patcher, created = patch_connection_factory(sleep_time=0.05)

    with patcher:
        pool = SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=2,
            max_connections=10,
        )
        results = await pool.map(["cmd1", "cmd2", "cmd3", "cmd4"])

    assert len(results) == 4
    # 4 команды с max_sessions=2 и задержкой → минимум 2 соединения
    assert len(created) >= 2


@pytest.mark.asyncio
async def test_session_pool_respects_max_connections(patch_connection_factory):
    """Не создаёт больше соединений, чем max_connections."""
    patcher, created = patch_connection_factory(sleep_time=0.05)

    with patcher:
        pool = SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=1,
            max_connections=2,
        )
        results = await pool.map(["cmd1", "cmd2", "cmd3", "cmd4"])

    assert len(results) == 4
    # max_connections=2 ограничивает число соединений
    assert len(created) == 2


@pytest.mark.asyncio
async def test_session_pool_run_single_command(patch_connection_factory):
    """Тест метода run для одиночной команды."""
    patcher, created = patch_connection_factory(sleep_time=0.0)

    with patcher:
        pool = SSHSessionPool("ssh://user@host")
        result = await pool.run("whoami")

    assert result.exit_code == 0
    assert result.stdout == "ok"
    assert len(created) == 1


@pytest.mark.asyncio
async def test_session_pool_close_all_connections(patch_connection_factory):
    """close() закрывает все соединения."""
    # sleep_time > 0, чтобы гарантировать создание нескольких соединений
    patcher, created = patch_connection_factory(sleep_time=0.05)

    with patcher:
        pool = SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=1,
            max_connections=3,
        )
        await pool.map(["cmd1", "cmd2", "cmd3"])
        assert len(created) == 3

        await pool.close()

    for conn in created:
        conn.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_session_pool_context_manager(patch_connection_factory):
    """Тест async context manager."""
    patcher, created = patch_connection_factory(sleep_time=0.0)

    with patcher:
        async with SSHSessionPool("ssh://user@host") as pool:
            result = await pool.run("uptime")
            assert result.exit_code == 0

    # При выходе из контекста все соединения закрыты
    for conn in created:
        conn.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_session_pool_passes_timeout_and_raise_on_error():
    """Проверка проброса timeout и raise_on_error в Connection.run."""
    calls = []

    async def tracking_run(command, **kwargs):
        calls.append((command, kwargs))
        return Result(
            exit_code=0,
            stdout="ok",
            stderr="",
            duration=1.0,
            command=command,
            timestamp=datetime.now(),
            host="testhost",
        )

    def side_effect(uri, *args, **kwargs):
        conn = make_mock_connection(sleep_time=0.0)
        conn.run = tracking_run
        return conn

    with patch(
        "uniconn.pool.session_pool.Connection.from_uri",
        side_effect=side_effect,
    ):
        pool = SSHSessionPool("ssh://user@host")
        await pool.map(
            ["cmd1", "cmd2"],
            timeout=30.0,
            raise_on_error=True,
        )

    assert len(calls) == 2
    for _, kwargs in calls:
        assert kwargs.get("timeout") == 30.0
        assert kwargs.get("raise_on_error") is True


@pytest.mark.asyncio
async def test_session_pool_empty_commands():
    """Тест map с пустым списком команд."""
    pool = SSHSessionPool("ssh://user@host")
    results = await pool.map([])
    assert results == []


@pytest.mark.asyncio
async def test_session_pool_adaptive_channel_limit_scale_down():
    """При превышении серверного MaxSessions пул автоматически снижает max_sessions_per_conn и повторяет команды."""
    server_max_sessions = 2

    def make_limited_conn(*_args, **_kwargs):
        conn = make_mock_connection(sleep_time=0.02)
        active_on_conn = 0

        async def _limited_run(command, **_kw):
            nonlocal active_on_conn
            active_on_conn += 1
            try:
                if active_on_conn > server_max_sessions:
                    from uniconn.exceptions import ConnectionError as UniconnConnError

                    raise UniconnConnError(
                        "Channel open failed: Administratively prohibited (MaxSessions=2)"
                    )
                await asyncio.sleep(0.02)
                return Result(
                    exit_code=0,
                    stdout=f"ok:{command}",
                    stderr="",
                    duration=0.02,
                    command=command,
                    timestamp=datetime.now(),
                    host="testhost",
                )
            finally:
                active_on_conn -= 1

        conn.run = _limited_run
        conn.is_alive = AsyncMock(return_value=True)
        return conn

    with patch(
        "uniconn.pool.session_pool.Connection.from_uri",
        side_effect=make_limited_conn,
    ):
        async with SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=6,
            max_connections=2,
            adaptive=True,
        ) as pool:
            assert pool.max_sessions_per_conn == 6
            results = await pool.map([f"cmd-{i}" for i in range(6)])
            assert len(results) == 6
            assert all(r.ok for r in results)
            # Лимит автоматически снизился до серверного потолка 2 и зафиксировался
            assert pool.max_sessions_per_conn == 2
            assert pool.scale_down_events >= 1


@pytest.mark.asyncio
async def test_session_pool_adaptive_max_connections_scale_down():
    """При отказе открытия новых TCP-соединений (MaxStartups) пул фиксирует рабочий max_connections."""
    created_conns = []
    server_max_conns = 2

    def make_conn_with_startup_limit(*_args, **_kwargs):
        idx = len(created_conns) + 1
        conn = make_mock_connection(sleep_time=0.02)
        if idx > server_max_conns:
            from uniconn.exceptions import ConnectionError as UniconnConnError

            conn.run = AsyncMock(
                side_effect=UniconnConnError("Connection reset by peer (MaxStartups)")
            )
        created_conns.append(conn)
        return conn

    with patch(
        "uniconn.pool.session_pool.Connection.from_uri",
        side_effect=make_conn_with_startup_limit,
    ):
        async with SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=1,
            max_connections=4,
            adaptive=True,
        ) as pool:
            results = await pool.map(["c1", "c2", "c3", "c4"])
            assert len(results) == 4
            assert all(r.ok for r in results)
            assert pool.max_connections == 2
            assert pool.active_connections == 2
            assert pool.scale_down_events >= 1
            # Отклонённые 3-е и 4-е соединения должны быть закрыты при дренаже
            for rejected in created_conns[2:]:
                rejected.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_session_pool_adaptive_disabled_propagates_error():
    """При adaptive=False ошибка превышения каналов пробрасывается без авто-снижения."""
    def make_failing_second_channel(*_args, **_kwargs):
        conn = make_mock_connection(sleep_time=0.02)
        active = 0

        async def _run(command, **_kw):
            nonlocal active
            active += 1
            try:
                if active > 1:
                    from uniconn.exceptions import ConnectionError as UniconnConnError

                    raise UniconnConnError("Channel open failed")
                await asyncio.sleep(0.02)
                return Result(
                    exit_code=0,
                    stdout="ok",
                    stderr="",
                    duration=0.02,
                    command=command,
                    timestamp=datetime.now(),
                    host="testhost",
                )
            finally:
                active -= 1

        conn.run = _run
        return conn

    with patch(
        "uniconn.pool.session_pool.Connection.from_uri",
        side_effect=make_failing_second_channel,
    ):
        pool = SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=4,
            max_connections=1,
            adaptive=False,
        )
        with pytest.raises(ExceptionGroup):
            await pool.map(["c1", "c2"])
        assert pool.max_sessions_per_conn == 4
        assert pool.scale_down_events == 0
        await pool.close()


@pytest.mark.asyncio
async def test_session_pool_resize_graceful_drain():
    """resize() мягко дренирует лишние активные соединения после завершения текущих команд."""
    gate = asyncio.Event()
    started = asyncio.Event()
    in_flight_counter = 0
    created: list[AsyncMock] = []

    def make_gated_conn(*_args, **_kwargs):
        conn = make_mock_connection(sleep_time=0.0)

        async def _gated_run(command, **_kw):
            nonlocal in_flight_counter
            in_flight_counter += 1
            if in_flight_counter >= 3:
                started.set()
            await gate.wait()
            return Result(
                exit_code=0,
                stdout=command,
                stderr="",
                duration=0.01,
                command=command,
                timestamp=datetime.now(),
                host="testhost",
            )

        conn.run = _gated_run
        created.append(conn)
        return conn

    with patch(
        "uniconn.pool.session_pool.Connection.from_uri",
        side_effect=make_gated_conn,
    ):
        pool = SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=1,
            max_connections=3,
        )
        task = asyncio.create_task(pool.map(["cmd1", "cmd2", "cmd3"]))
        await asyncio.wait_for(started.wait(), timeout=2.0)
        assert len(created) == 3
        assert pool.in_flight_sessions == 3

        # Уменьшаем max_connections с 3 до 1 во время выполнения команд
        snap = await pool.resize(max_sessions_per_conn=2, max_connections=1)
        assert snap["max_sessions_per_conn"] == 2
        assert snap["max_connections"] == 1
        assert snap["active_connections"] == 1
        assert snap["draining_connections"] == 2
        # Пока команды выполняются, ни одно соединение ещё не закрыто
        for c in created:
            c.close.assert_not_awaited()

        # Отпускаем барьер — команды завершаются, а 2 лишних соединения автоматически закрываются
        gate.set()
        results = await task
        assert len(results) == 3
        assert pool.active_connections == 1
        assert pool.draining_connections == 0
        closed_count = sum(1 for c in created if c.close.await_count == 1)
        assert closed_count == 2

        await pool.close()


def test_session_pool_validation_and_stats():
    """Проверка валидации параметров SSHSessionPool и метода stats()."""
    with pytest.raises(ValueError):
        SSHSessionPool("ssh://user@host", max_sessions_per_conn=0)
    with pytest.raises(ValueError):
        SSHSessionPool("ssh://user@host", max_connections=0)
    with pytest.raises(ValueError):
        SSHSessionPool("ssh://user@host", min_sessions_per_conn=0)

    pool = SSHSessionPool("ssh://user@host", max_sessions_per_conn=4, max_connections=2)
    st = pool.stats()
    assert st["max_sessions_per_conn"] == 4
    assert st["max_connections"] == 2
    assert st["adaptive"] is True
    assert st["scale_down_events"] == 0


@pytest.mark.asyncio
async def test_session_pool_health_check_drains_without_killing_active_slot() -> None:
    """При health_check=True мёртвый слот с in_flight > 0 дренируется, не обрывая активную команду."""
    cmd1_started = asyncio.Event()
    release_cmd1 = asyncio.Event()
    created: list[AsyncMock] = []

    def make_conn(*_args, **_kwargs):
        idx = len(created) + 1
        conn = make_mock_connection(sleep_time=0.0)
        if idx == 1:
            conn.is_alive = AsyncMock(side_effect=lambda: not cmd1_started.is_set())

            async def _gated_run(command, **_kw):
                cmd1_started.set()
                await release_cmd1.wait()
                return Result(
                    exit_code=0,
                    stdout=f"c1:{command}",
                    stderr="",
                    duration=0.01,
                    command=command,
                    timestamp=datetime.now(),
                    host="testhost",
                )

            conn.run = _gated_run
        else:
            conn.is_alive = AsyncMock(return_value=True)
        created.append(conn)
        return conn

    with patch("uniconn.pool.session_pool.Connection.from_uri", side_effect=make_conn):
        pool = SSHSessionPool(
            "ssh://user@host",
            max_sessions_per_conn=4,
            max_connections=2,
            health_check=True,
        )
        t1 = asyncio.create_task(pool.run("long_cmd"))
        await asyncio.wait_for(cmd1_started.wait(), timeout=1.0)

        # Пока cmd1 выполняется на слоте 1, cmd2 видит is_alive() == False,
        # переводит слот 1 в draining (без close!) и уходит на новый слот 2
        res2 = await pool.run("quick_cmd")
        assert res2.stdout == "ok"
        assert len(created) == 2
        created[0].close.assert_not_awaited()
        assert pool.draining_connections == 1

        # После завершения cmd1 слот 1 штатно закрывается через _release_slot
        release_cmd1.set()
        res1 = await t1
        assert res1.stdout == "c1:long_cmd"
        created[0].close.assert_awaited_once()
        assert pool.draining_connections == 0
        await pool.close()


@pytest.mark.asyncio
async def test_session_pool_acquire_slot_balances_by_min_in_flight() -> None:
    """_acquire_slot() выбирает открытый слот с минимальным in_flight."""
    from uniconn.pool.session_pool import _PooledConnectionSlot

    pool = SSHSessionPool("ssh://user@host", max_sessions_per_conn=4, max_connections=2)
    c1 = make_mock_connection()
    c2 = make_mock_connection()
    s1 = _PooledConnectionSlot(conn=c1, in_flight=2)
    s2 = _PooledConnectionSlot(conn=c2, in_flight=0)
    pool._slots = [s1, s2]

    chosen, is_creator = await pool._acquire_slot()
    assert is_creator is False
    assert chosen is s2
    assert s2.in_flight == 1
    await pool._release_slot(chosen)
    s1.in_flight = 0
    await pool.close()


@pytest.mark.asyncio
async def test_session_pool_mass_close_isolates_close_failures() -> None:
    """Ошибка close() на одном слоте не мешает закрытию остальных в close(), resize() и check_health()."""
    from uniconn.pool.session_pool import _PooledConnectionSlot

    # 1. close() закрывает все слоты, даже если первый падает с OSError
    pool1 = SSHSessionPool("ssh://user@host", max_connections=3)
    c1, c2, c3 = make_mock_connection(), make_mock_connection(), make_mock_connection()
    c1.close = AsyncMock(side_effect=OSError("close boom"))
    pool1._slots = [
        _PooledConnectionSlot(conn=c1),
        _PooledConnectionSlot(conn=c2),
        _PooledConnectionSlot(conn=c3),
    ]
    await pool1.close()
    c1.close.assert_awaited_once()
    c2.close.assert_awaited_once()
    c3.close.assert_awaited_once()

    # 2. resize() закрывает оба лишних idle-слота даже при ошибке на первом
    pool2 = SSHSessionPool("ssh://user@host", max_connections=3)
    r1, r2, r3 = make_mock_connection(), make_mock_connection(), make_mock_connection()
    r1.close = AsyncMock(side_effect=RuntimeError("resize close fail"))
    pool2._slots = [
        _PooledConnectionSlot(conn=r1),
        _PooledConnectionSlot(conn=r2),
        _PooledConnectionSlot(conn=r3, in_flight=1),
    ]
    await pool2.resize(max_connections=1)
    r1.close.assert_awaited_once()
    r2.close.assert_awaited_once()
    r3.close.assert_not_awaited()
    pool2._slots[-1].in_flight = 0
    await pool2.close()

    # 3. check_health() закрывает все мёртвые слоты даже при ошибке на одном из них
    pool3 = SSHSessionPool("ssh://user@host", max_connections=2)
    h1, h2 = make_mock_connection(), make_mock_connection()
    h1.is_alive = AsyncMock(return_value=False)
    h2.is_alive = AsyncMock(return_value=False)
    h1.close = AsyncMock(side_effect=OSError("health close fail"))
    pool3._slots = [_PooledConnectionSlot(conn=h1), _PooledConnectionSlot(conn=h2)]
    remaining = await pool3.check_health()
    assert remaining == 0
    h1.close.assert_awaited_once()
    h2.close.assert_awaited_once()

    # 4. Синхронное исключение из conn.close() не вызывает RuntimeWarning и не пропускает закрытие остальных
    pool4 = SSHSessionPool("ssh://user@host", max_connections=2)
    s1, s2 = make_mock_connection(), make_mock_connection()
    s1.close = MagicMock(side_effect=RuntimeError("sync close failure"))  # type: ignore[method-assign]
    pool4._slots = [_PooledConnectionSlot(conn=s1), _PooledConnectionSlot(conn=s2)]
    await pool4.close()
    s1.close.assert_called_once()
    s2.close.assert_awaited_once()


def test_session_pool_reusable_across_multiple_asyncio_run_loops() -> None:
    """SSHSessionPool с ожиданием на _condition переиспользуется между разными asyncio.run()."""

    def _build_conn(*_args: object, **_kwargs: object):
        return make_mock_connection()

    pool = SSHSessionPool("ssh://user@host", max_sessions_per_conn=1, max_connections=1)

    async def _run_contended() -> None:
        woke_up = False

        async def _hold_then_release() -> None:
            nonlocal woke_up
            await asyncio.sleep(0.02)
            async with pool._condition:
                woke_up = True
                pool._condition.notify_all()

        async with pool._condition:
            waiter_task = asyncio.create_task(_hold_then_release())
            await pool._condition.wait()
            await waiter_task

        assert woke_up is True
        res = await pool.run("uptime")
        assert res.ok
        await pool.close()

    with patch("uniconn.pool.session_pool.Connection.from_uri", side_effect=_build_conn):
        asyncio.run(_run_contended())
        asyncio.run(_run_contended())


@pytest.mark.asyncio
async def test_auth_error_does_not_trip_cb_or_scale_down() -> None:
    """AuthenticationError в SSHSessionPool не ретраится, не режет лимит и не открывает CB."""
    from uniconn.core.resilience import CircuitState
    from uniconn.exceptions import AuthenticationError
    from uniconn.pool.session_pool import _PooledConnectionSlot

    pool = SSHSessionPool(
        "ssh://user@host",
        max_sessions_per_conn=4,
        max_connections=4,
        retry_attempts=3,
        circuit_breaker=True,
        failure_threshold=1,
        recovery_timeout=60.0,
    )
    auth_conn = make_mock_connection()
    auth_conn.run = AsyncMock(side_effect=AuthenticationError("permission denied"))
    slot = _PooledConnectionSlot(conn=auth_conn, ever_succeeded=True)
    pool._slots = [slot]

    with pytest.raises(AuthenticationError):
        await pool.run("uptime")

    assert auth_conn.run.await_count == 1
    assert pool._max_sessions == 4
    assert pool._scale_down_events == 0
    assert pool._circuit_breaker is not None
    assert pool._circuit_breaker.failure_count == 0
    assert pool._circuit_breaker.state == CircuitState.CLOSED

    await pool.close()


@pytest.mark.asyncio
async def test_session_pool_check_health_does_not_block_acquire_and_execute_exhaustion() -> None:
    """check_health() не удерживает условие пула во время I/O, а исчерпание retry бросает ConnectionError."""
    import asyncio

    from uniconn.exceptions import ConnectionError as UniconnConnectionError

    spool = SSHSessionPool("local://localhost", max_connections=2, max_sessions_per_conn=2)
    slow_probe_started = asyncio.Event()
    release_probe = asyncio.Event()

    async def slow_is_alive(timeout: float | None = None) -> bool:
        slow_probe_started.set()
        await release_probe.wait()
        return True

    slot, _ = await spool._acquire_slot()
    slot.conn.is_alive = slow_is_alive  # type: ignore[method-assign]
    await spool._release_slot(slot)

    health_task = asyncio.create_task(spool.check_health(timeout=1.0))
    await slow_probe_started.wait()

    acquired = await asyncio.wait_for(spool._acquire_slot(), timeout=0.5)
    await spool._release_slot(acquired[0])

    release_probe.set()
    assert await health_task >= 1
    await spool.close()

    spool2 = SSHSessionPool("local://localhost", max_connections=1)
    spool2._run_on_slot = AsyncMock(return_value=(None, True))  # type: ignore[method-assign]
    with pytest.raises(UniconnConnectionError, match="exhausted adaptive recovery"):
        await spool2.run("uname -a")
    await spool2.close()


class TestSSHSessionPoolHealthCheck:
    """Тесты проверки живости соединений в SSHSessionPool."""

    @pytest.mark.asyncio
    async def test_check_health_evicts_dead_connections(self):
        """check_health() закрывает и удаляет мёртвые соединения из пула."""
        pool = SSHSessionPool("ssh://user@host")

        alive_conn = AsyncMock()
        alive_conn.is_alive = AsyncMock(return_value=True)
        alive_conn.close = AsyncMock()

        dead_conn = AsyncMock()
        dead_conn.is_alive = AsyncMock(return_value=False)
        dead_conn.close = AsyncMock()

        pool._connections = [alive_conn, dead_conn]
        pool._semaphores = [asyncio.Semaphore(2), asyncio.Semaphore(2)]

        remaining = await pool.check_health(timeout=2.0)
        assert remaining == 1
        assert pool._connections == [alive_conn]
        dead_conn.close.assert_awaited_once()
        alive_conn.close.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_health_check_flag_closes_dead_connection_before_run(self):
        """При health_check=True мёртвое соединение закрывается перед выполнением run()."""
        conn = AsyncMock()
        conn._transport = MagicMock(is_connected=True)
        conn.is_alive = AsyncMock(return_value=False)
        conn.close = AsyncMock()
        conn.run = AsyncMock(
            return_value=Result(
                exit_code=0,
                stdout="reconnected",
                stderr="",
                duration=0.1,
                command="uptime",
                host="host",
            )
        )

        with patch("uniconn.pool.session_pool.Connection.from_uri", return_value=conn):
            pool = SSHSessionPool("ssh://user@host", health_check=True)
            res = await pool.run("uptime")

        assert res.text == "reconnected"
        conn.is_alive.assert_awaited_once()
        conn.close.assert_awaited_once()
        conn.run.assert_awaited_once()


class TestSSHSessionPoolAtomicSlotInit:
    """Проверка отсутствия double-connect гонок и корректного пробуждения ожидающих корутин."""

    @pytest.mark.asyncio
    async def test_concurrent_callers_connect_single_slot_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from uniconn import Connection, ConnectionConfig

        connect_calls = 0
        run_calls = 0
        connect_started = asyncio.Event()
        allow_connect_finish = asyncio.Event()

        def fake_from_uri(uri: str, **kwargs: object) -> MagicMock:
            conn = MagicMock(spec=Connection)
            conn.config = ConnectionConfig(transport="ssh", host="10.0.0.1")
            conn.is_connected = False

            async def fake_connect() -> None:
                nonlocal connect_calls
                connect_calls += 1
                connect_started.set()
                await allow_connect_finish.wait()
                conn.is_connected = True

            async def fake_run(cmd: str, **kw: object) -> Result:
                nonlocal run_calls
                assert conn.is_connected is True
                run_calls += 1
                await asyncio.sleep(0.01)
                return Result(
                    exit_code=0, stdout=f"ok:{cmd}", stderr="", duration=0.01, command=cmd
                )

            async def fake_close() -> None:
                conn.is_connected = False

            conn.connect = AsyncMock(side_effect=fake_connect)
            conn.run = AsyncMock(side_effect=fake_run)
            conn.close = AsyncMock(side_effect=fake_close)
            conn.is_alive = AsyncMock(return_value=True)
            return conn

        monkeypatch.setattr("uniconn.pool.session_pool.Connection.from_uri", fake_from_uri)

        spool = SSHSessionPool("ssh://10.0.0.1", max_connections=3, max_sessions_per_conn=6)
        tasks = [asyncio.create_task(spool.run(f"cmd-{i}")) for i in range(5)]

        await asyncio.wait_for(connect_started.wait(), timeout=1.0)
        await asyncio.sleep(0.03)
        assert connect_calls == 1
        assert len(spool._slots) == 1

        allow_connect_finish.set()
        results = await asyncio.wait_for(asyncio.gather(*tasks), timeout=2.0)

        assert len(results) == 5
        assert all(r.ok for r in results)
        assert connect_calls == 1
        assert run_calls == 5
        assert len(spool._slots) == 1
        await spool.close()

    @pytest.mark.asyncio
    async def test_connect_failure_wakes_waiters_without_hang(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from uniconn import Connection, ConnectionConfig
        from uniconn.exceptions import ConnectionError

        attempt = 0

        def fake_from_uri(uri: str, **kwargs: object) -> MagicMock:
            nonlocal attempt
            attempt += 1
            my_attempt = attempt
            conn = MagicMock(spec=Connection)
            conn.config = ConnectionConfig(transport="ssh", host="10.0.0.2")
            conn.is_connected = False

            async def fake_connect() -> None:
                await asyncio.sleep(0.02)
                if my_attempt == 1:
                    raise ConnectionError("handshake failed once", host="10.0.0.2")
                conn.is_connected = True

            async def fake_run(cmd: str, **kw: object) -> Result:
                return Result(
                    exit_code=0, stdout=f"ok:{cmd}", stderr="", duration=0.01, command=cmd
                )

            async def fake_close() -> None:
                conn.is_connected = False

            conn.connect = AsyncMock(side_effect=fake_connect)
            conn.run = AsyncMock(side_effect=fake_run)
            conn.close = AsyncMock(side_effect=fake_close)
            conn.is_alive = AsyncMock(return_value=True)
            return conn

        monkeypatch.setattr("uniconn.pool.session_pool.Connection.from_uri", fake_from_uri)

        spool = SSHSessionPool("ssh://10.0.0.2", max_connections=2, max_sessions_per_conn=4)
        t1 = asyncio.create_task(spool.run("first"))
        t2 = asyncio.create_task(spool.run("second"))

        outcomes = await asyncio.wait_for(
            asyncio.gather(t1, t2, return_exceptions=True),
            timeout=2.0,
        )
        errors = [o for o in outcomes if isinstance(o, Exception)]
        successes = [o for o in outcomes if isinstance(o, Result)]
        assert len(errors) == 1
        assert len(successes) == 1
        assert successes[0].stdout == "ok:second"
        await spool.close()

    @pytest.mark.asyncio
    async def test_check_health_skips_in_progress_connecting_slot(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """check_health() не должен помечать слот как мёртвый/draining, пока идёт его handshake."""
        from uniconn import Connection, ConnectionConfig

        connect_started = asyncio.Event()
        allow_connect_finish = asyncio.Event()

        def fake_from_uri(uri: str, **kwargs: object) -> MagicMock:
            conn = MagicMock(spec=Connection)
            conn.config = ConnectionConfig(transport="ssh", host="10.0.0.3")
            conn.is_connected = False

            async def fake_connect() -> None:
                connect_started.set()
                await allow_connect_finish.wait()
                conn.is_connected = True

            async def fake_run(cmd: str, **kw: object) -> Result:
                return Result(
                    exit_code=0, stdout=f"ok:{cmd}", stderr="", duration=0.01, command=cmd
                )

            async def fake_close() -> None:
                conn.is_connected = False

            conn.connect = AsyncMock(side_effect=fake_connect)
            conn.run = AsyncMock(side_effect=fake_run)
            conn.close = AsyncMock(side_effect=fake_close)
            conn.is_alive = AsyncMock(return_value=False)
            return conn

        monkeypatch.setattr("uniconn.pool.session_pool.Connection.from_uri", fake_from_uri)

        spool = SSHSessionPool("ssh://10.0.0.3", max_connections=2, max_sessions_per_conn=4)
        run_task = asyncio.create_task(spool.run("hello"))
        await asyncio.wait_for(connect_started.wait(), timeout=1.0)

        live_count = await spool.check_health()
        assert live_count == 1
        assert len(spool._slots) == 1
        assert spool._slots[0].draining is False
        assert spool._slots[0].closed is False
        spool._slots[0].conn.is_alive.assert_not_awaited()

        allow_connect_finish.set()
        res = await asyncio.wait_for(run_task, timeout=2.0)
        assert res.ok is True
        await spool.close()

    @pytest.mark.asyncio
    async def test_ssh_transport_channel_open_error_triggers_adaptive_scale_down_without_disconnect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Реальный asyncssh.ChannelOpenError оборачивается в ConnectionError и снижает лимит без обрыва TCP."""
        import asyncssh

        from uniconn import Connection, ConnectionConfig
        from uniconn.transports._ssh import SSHTransport

        disconnect_calls = 0

        class _FakeProc:
            def __init__(self, cmd: str, counter: dict[str, int]) -> None:
                self._cmd = cmd
                self._counter = counter
                self.returncode = 0
                self.stdout = MagicMock()
                self.stderr = MagicMock()

                async def _read_out() -> str:
                    await asyncio.sleep(0.06)
                    return f"ok:{cmd}\n"

                async def _read_err() -> str:
                    return ""

                self.stdout.read = AsyncMock(side_effect=_read_out)
                self.stderr.read = AsyncMock(side_effect=_read_err)
                self.wait = AsyncMock(return_value=None)

            async def __aenter__(self) -> _FakeProc:
                if self._counter["active"] >= 2:
                    raise asyncssh.ChannelOpenError(1, "open failed")
                self._counter["active"] += 1
                return self

            async def __aexit__(self, *args: object) -> None:
                self._counter["active"] = max(0, self._counter["active"] - 1)

        def _make_ssh_conn(uri: str, **kwargs: object) -> Connection:
            cfg = ConnectionConfig(transport="ssh", host="10.0.0.9")
            transport = SSHTransport(cfg)
            counter = {"active": 0}
            fake_raw = MagicMock()
            fake_raw.create_process = MagicMock(
                side_effect=lambda cmd, **kw: _FakeProc(cmd, counter)
            )
            fake_raw.is_closed = MagicMock(return_value=False)

            async def fake_connect() -> None:
                transport._conn = fake_raw
                transport._connected = True

            async def fake_disconnect() -> None:
                nonlocal disconnect_calls
                disconnect_calls += 1
                transport._connected = False
                transport._conn = None

            transport.connect = AsyncMock(side_effect=fake_connect)
            transport.disconnect = AsyncMock(side_effect=fake_disconnect)
            transport.is_alive = AsyncMock(return_value=True)
            return Connection(transport=transport, config=cfg, retry_attempts=3)

        monkeypatch.setattr("uniconn.pool.session_pool.Connection.from_uri", _make_ssh_conn)

        async with SSHSessionPool(
            "ssh://10.0.0.9:2222",
            max_connections=4,
            max_sessions_per_conn=6,
        ) as spool:
            results = await asyncio.wait_for(
                asyncio.gather(*(spool.run(f"worker-{i}") for i in range(6))),
                timeout=3.0,
            )
            assert len(results) == 6
            assert all(r.ok for r in results)
            assert spool.max_sessions_per_conn <= 2
            assert disconnect_calls == 0



