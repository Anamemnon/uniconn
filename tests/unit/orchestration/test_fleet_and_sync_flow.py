# tests/unit/orchestration/test_fleet_and_sync_flow.py
"""Unit-тесты флотского исполнения (Barrier / Independent), SyncFlow и фильтрации hosts/tags."""

from __future__ import annotations

import asyncio

import pytest

from uniconn import (
    BatchAbortedError,
    Connection,
    ConnectionPool,
    SyncConnection,
)
from uniconn.orchestration import Flow, FlowContext, task


async def test_fleet_barrier_mode_synchronizes_layers_across_hosts() -> None:
    """В режиме mode='barrier' ни один хост не начинает Слой 2, пока все хосты не завершат Слой 1."""
    events: list[tuple[str, str]] = []

    @task
    async def step_1(conn: Connection) -> str:
        if "slow" in (conn.config.host or ""):
            await asyncio.sleep(0.04)
        events.append(("step_1", conn.config.host or ""))
        return "s1"

    @task(depends_on=[step_1])
    async def step_2(conn: Connection) -> str:
        events.append(("step_2", conn.config.host or ""))
        return "s2"

    flow = Flow("barrier_test", tasks=[step_2], mode="barrier")
    conns = [
        Connection.from_uri("local://").with_overrides(host="fast-01"),
        Connection.from_uri("local://").with_overrides(host="slow-02"),
    ]
    async with ConnectionPool(conns) as pool:
        report = await pool.run_flow(flow)

    assert report.ok is True
    assert report.mode == "barrier"
    # Первые два события должны быть step_1 на обоих хостах, и только потом step_2
    assert [e[0] for e in events] == ["step_1", "step_1", "step_2", "step_2"]


async def test_fleet_independent_mode_allows_fast_host_to_finish_ahead() -> None:
    """В режиме mode='independent' быстрый хост проходит весь граф, не дожидаясь медленного."""
    events: list[tuple[str, str]] = []

    @task
    async def step_1(conn: Connection) -> str:
        if conn.config.host == "slow-02":
            await asyncio.sleep(0.06)
        events.append(("step_1", conn.config.host or ""))
        return "s1"

    @task(depends_on=[step_1])
    async def step_2(conn: Connection) -> str:
        events.append(("step_2", conn.config.host or ""))
        return "s2"

    flow = Flow("independent_test", tasks=[step_2], mode="independent")
    conns = [
        Connection.from_uri("local://").with_overrides(host="fast-01"),
        Connection.from_uri("local://").with_overrides(host="slow-02"),
    ]
    async with ConnectionPool(conns) as pool:
        report = await pool.run_flow(flow)

    assert report.ok is True
    assert report.mode == "independent"
    # fast-01 завершает и step_1, и step_2 раньше, чем slow-02 завершит step_1
    fast_step2_idx = events.index(("step_2", "fast-01"))
    slow_step1_idx = events.index(("step_1", "slow-02"))
    assert fast_step2_idx < slow_step1_idx


async def test_fleet_barrier_batch_size_and_max_fail_ratio_raises_batch_aborted() -> None:
    """При превышении max_fail_ratio в батче выбрасывается BatchAbortedError с частичными результатами."""
    visited_hosts: list[str] = []

    @task
    async def deploy_step(conn: Connection) -> str:
        h = conn.config.host or ""
        visited_hosts.append(h)
        if h == "node-02":
            raise RuntimeError("deploy crashed on node-02")
        return "ok"

    flow = Flow(
        "rollout_abort",
        tasks=[deploy_step],
        mode="barrier",
        batch_size=2,
        max_fail_ratio=0.0,
    )
    conns = [
        Connection.from_uri("local://").with_overrides(host="node-01"),
        Connection.from_uri("local://").with_overrides(host="node-02"),
        Connection.from_uri("local://").with_overrides(host="node-03"),
        Connection.from_uri("local://").with_overrides(host="node-04"),
    ]
    async with ConnectionPool(conns) as pool:
        with pytest.raises(BatchAbortedError) as exc_info:
            await pool.run_flow(flow)

    err = exc_info.value
    assert err.batch_index == 0
    assert err.fail_ratio == 0.5
    assert "node-02" in err.failed_hosts
    # Второй батч (node-03, node-04) не должен был запускаться!
    assert "node-03" not in visited_hosts
    assert "node-04" not in visited_hosts
    # Стек батчей уведомлений на активных соединениях пула обязан быть чистым после прерывания
    for c in conns:
        assert c.state._current_batch() is None


async def test_host_and_tag_filtering_in_fleet_flow() -> None:
    """Селектор hosts у @task и фильтр tags в run_flow пропускают нерелевантные шаги и включают post-задачи."""

    @task(tags=["common"])
    async def base_setup(conn: Connection) -> str:
        return "base"

    @task
    async def verify_migration(conn: Connection) -> str:
        return "verified"

    @task(depends_on=[base_setup], post=[verify_migration], hosts=["db-01"], tags=["db"])
    async def migrate_db(conn: Connection) -> str:
        return "migrated"

    @task(depends_on=[base_setup], tags=["monitoring"])
    async def install_agent(conn: Connection) -> str:
        return "agent"

    flow = Flow("filtered_flow", tasks=[migrate_db, install_agent])
    conns = [
        Connection.from_uri("local://").with_overrides(host="db-01"),
        Connection.from_uri("local://").with_overrides(host="web-01"),
    ]
    async with ConnectionPool(conns) as pool:
        # Запускаем только тег "db" (он транзитивно подтянет base_setup и post-задачу verify_migration)
        report = await pool.run_flow(flow, tags=["db"])

    assert report.ok is True
    db_res = {r.task_name: r for r in report.for_host("db-01")}
    web_res = {r.task_name: r for r in report.for_host("web-01")}

    assert db_res["base_setup"].status == "success"
    assert db_res["migrate_db"].status == "success"
    assert db_res["verify_migration"].status == "success"
    assert db_res["install_agent"].status == "skipped"
    assert db_res["install_agent"].skip_reason == "tag_filtered"

    assert web_res["base_setup"].status == "success"
    assert web_res["migrate_db"].status == "skipped"
    assert web_res["migrate_db"].skip_reason == "host_filtered"


def test_sync_flow_and_sync_connection_parity_without_deadlock() -> None:
    """SyncFlow, sync_conn.run_flow и sync_pool.run_flow работают с sync (в т.ч. без аннотаций) и async задачами."""

    @task
    def untyped_sync_task(conn, ctx: FlowContext) -> str:
        # Вызов нескольких синхронных команд подряд без аннотации SyncConnection
        r1 = conn.run("echo part1")
        r2 = conn.run("echo part2")
        combined = f"{r1.text}_{r2.text}"
        ctx.host_set(conn, "greeting", combined)
        return combined

    @task(depends_on=[untyped_sync_task])
    async def async_task(conn: Connection, ctx: FlowContext) -> str:
        prev = ctx.host_get(conn, "greeting")
        res = await conn.run(f"echo {prev}_world")
        return res.text

    flow = Flow("hybrid_sync_async", tasks=[async_task])
    sync_flow = flow.to_sync()

    with SyncConnection.local() as sync_conn:
        report1 = sync_conn.run_flow(flow)
        assert report1.ok is True
        by_name = {r.task_name: r for r in report1.for_host("localhost")}
        assert by_name["untyped_sync_task"].return_value == "part1_part2"
        assert by_name["async_task"].return_value == "part1_part2_world"

        report2 = sync_flow.run(sync_conn)
        assert report2.ok is True

    conns = [
        Connection.from_uri("local://").with_overrides(host="s1"),
        Connection.from_uri("local://").with_overrides(host="s2"),
    ]
    with ConnectionPool(conns).to_sync() as sync_pool:
        pool_report = sync_pool.run_flow(sync_flow)
        assert pool_report.ok is True
        assert set(pool_report.results.keys()) == {"s1", "s2"}


async def test_fleet_barrier_layer_failure_ratio_ignores_prior_layer_ignored_errors() -> None:
    """В режиме barrier с ignore_errors=True ошибка в Слое 0 не должна считаться падением в Слое 1."""

    @task(ignore_errors=True)
    async def layer_0_optional(conn: Connection) -> str:
        if conn.config.host == "node-01":
            raise RuntimeError("non-fatal error in layer 0")
        return "ok"

    @task(depends_on=[layer_0_optional])
    async def layer_1_healthy(conn: Connection) -> str:
        _ = conn
        return "layer_1_ok"

    flow = Flow(
        "barrier_ignored_layer0",
        tasks=[layer_1_healthy],
        mode="barrier",
        batch_size=2,
        max_fail_ratio=0.5,
    )
    conns = [
        Connection.from_uri("local://").with_overrides(host="node-01"),
        Connection.from_uri("local://").with_overrides(host="node-02"),
    ]
    async with ConnectionPool(conns) as pool:
        report = await pool.run_flow(flow)

    assert len(report.for_host("node-01")) == 2
    assert report.for_host("node-01")[1].status == "success"


class TestBarrierFleetConnectionWindowing:
    """Проверка bounded LRU connection_window и сохранности отложенных notifications в run_barrier_fleet."""

    @pytest.mark.asyncio
    async def test_barrier_fleet_enforces_connection_window_and_preserves_notifications(
        self,
    ) -> None:
        from unittest.mock import AsyncMock, MagicMock

        from uniconn import ConnectionConfig, EnsureResult, Result

        host_count = 12
        window_size = 3
        open_conns: set[str] = set()
        peak_open = 0
        reopened_hosts: dict[str, int] = {}
        flushed_commands: dict[str, list[str]] = {}
        layer_trace: dict[str, list[str]] = {}

        def _make_fake_conn(host_name: str) -> Connection:
            transport = MagicMock()
            transport.name = "mock"
            transport.is_connected = False

            async def fake_connect() -> None:
                nonlocal peak_open
                transport.is_connected = True
                open_conns.add(host_name)
                reopened_hosts[host_name] = reopened_hosts.get(host_name, 0) + 1
                if len(open_conns) > peak_open:
                    peak_open = len(open_conns)

            async def fake_disconnect() -> None:
                transport.is_connected = False
                open_conns.discard(host_name)

            async def fake_run(cmd: str, timeout: float | None = None, **kw: object) -> Result:
                await asyncio.sleep(0.005)
                if "systemctl reload nginx" in cmd or "nginx" in cmd:
                    flushed_commands.setdefault(host_name, []).append(cmd)
                return Result(
                    exit_code=0,
                    stdout=f"{host_name}:{cmd}",
                    stderr="",
                    duration=0.005,
                    command=cmd,
                    host=host_name,
                )

            transport.connect = AsyncMock(side_effect=fake_connect)
            transport.disconnect = AsyncMock(side_effect=fake_disconnect)
            transport.run = AsyncMock(side_effect=fake_run)

            cfg = ConnectionConfig(transport="local", host=host_name)
            return Connection(transport=transport, config=cfg)

        hosts = {f"node-{i:02d}": _make_fake_conn(f"node-{i:02d}") for i in range(host_count)}

        @task
        async def step1_configure(conn: Connection) -> str:
            h = conn.config.host or ""
            layer_trace.setdefault(h, []).append("layer1")
            await conn.run("echo configure")
            batch = conn.state._current_batch()
            assert batch is not None
            batch.enqueue(
                f"reload:nginx:{h}",
                "reload_nginx",
                lambda c: c.run("systemctl reload nginx"),
                conn,
                EnsureResult(
                    target="/etc/nginx/nginx.conf",
                    state="present",
                    changed=True,
                    ok=True,
                    details="updated",
                ),
            )
            return f"cfg:{h}"

        @task(depends_on=[step1_configure])
        async def step2_verify(conn: Connection) -> str:
            h = conn.config.host or ""
            layer_trace.setdefault(h, []).append("layer2")
            await conn.run("echo verify")
            return f"ver:{h}"

        @task(depends_on=[step2_verify])
        async def step3_finalize(conn: Connection) -> str:
            h = conn.config.host or ""
            layer_trace.setdefault(h, []).append("layer3")
            await conn.run("echo finalize")
            return f"fin:{h}"

        flow = Flow("windowed-rollout", tasks=[step3_finalize], mode="barrier")
        pool = ConnectionPool(list(hosts.values()), max_concurrent=6)

        report = await pool.run_flow(
            flow,
            connection_window=window_size,
        )

        assert peak_open <= window_size
        assert peak_open >= 1
        assert len(open_conns) == 0

        assert report.ok is True
        assert len(report.results) == host_count
        for h in hosts:
            assert layer_trace[h] == ["layer1", "layer2", "layer3"]

        assert any(cnt > 1 for cnt in reopened_hosts.values())

        for h in hosts:
            assert h in flushed_commands
            assert any("systemctl reload nginx" in cmd for cmd in flushed_commands[h])

    @pytest.mark.asyncio
    async def test_connection_pool_run_flow_forwards_connection_window(self) -> None:
        pool = ConnectionPool(
            ["local://a", "local://b", "local://c", "local://d"], max_concurrent=4
        )

        @task
        async def ping_host(conn: Connection) -> str:
            return conn.config.host or "local"

        flow = Flow("pool-window-test", tasks=[ping_host], mode="barrier")

        report = await pool.run_flow(
            flow,
            connection_window=2,
        )
        assert report.ok is True
        assert len(report.results) == 4

    def test_flow_connection_window_validation_and_coercion_preservation(self) -> None:
        """Flow.connection_window валидируется, сохраняется в coerce_to_flow и доступен в SyncFlow."""
        from uniconn.orchestration import SyncFlow
        from uniconn.orchestration.scheduler import coerce_to_flow

        @task
        async def noop(conn: Connection) -> str:
            return "ok"

        with pytest.raises(ValueError, match="connection_window"):
            Flow("bad-window", tasks=[noop], connection_window=0)

        flow = Flow("good-window", tasks=[noop], mode="independent", connection_window=4)
        assert flow.connection_window == 4

        coerced = coerce_to_flow(flow, mode="barrier")
        assert coerced.mode == "barrier"
        assert coerced.connection_window == 4

        sync_flow = SyncFlow(coerced)
        assert sync_flow.connection_window == 4

    @pytest.mark.asyncio
    async def test_barrier_window_cancellation_releases_opening_slot_without_deadlock(self) -> None:
        """Отмена корутины (CancelledError) во время open/evict освобождает _opening и будит остальных."""
        from unittest.mock import AsyncMock, MagicMock

        from uniconn import ConnectionConfig
        from uniconn.orchestration._barrier_window import _BarrierConnectionWindow

        connect_started = asyncio.Event()
        block_forever = asyncio.Event()

        def _make_conn(host_name: str, *, hang_connect: bool = False) -> Connection:
            transport = MagicMock()
            transport.name = "mock"
            transport.is_connected = False

            async def fake_connect() -> None:
                if hang_connect:
                    connect_started.set()
                    await block_forever.wait()
                transport.is_connected = True

            async def fake_disconnect() -> None:
                transport.is_connected = False

            transport.connect = AsyncMock(side_effect=fake_connect)
            transport.disconnect = AsyncMock(side_effect=fake_disconnect)
            return Connection(transport=transport, config=ConnectionConfig(transport="local", host=host_name))

        c0 = _make_conn("h0", hang_connect=True)
        c1 = _make_conn("h1", hang_connect=False)
        pool = ConnectionPool([c0, c1], max_concurrent=2)
        window = _BarrierConnectionWindow(pool, max_open=1, batch_notifications=False)

        t_cancel = asyncio.create_task(window.acquire(0, c0, "h0"))
        await asyncio.wait_for(connect_started.wait(), timeout=1.0)

        t_waiter = asyncio.create_task(window.acquire(1, c1, "h1"))
        await asyncio.sleep(0.02)

        t_cancel.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_cancel

        acquired_entry = await asyncio.wait_for(t_waiter, timeout=1.0)
        assert acquired_entry.conn is c1
        assert 0 not in window._opening
        await window.release(acquired_entry)
        await window.close_all()


def test_coerce_to_flow_rejects_invalid_mode() -> None:
    """coerce_to_flow() отклоняет неизвестный режим вместо молчаливого fallback на barrier."""
    from uniconn.orchestration.scheduler import coerce_to_flow

    @task(name="noop")
    async def noop(conn: Connection) -> str:
        return "ok"

    with pytest.raises(ValueError, match="Unsupported flow mode"):
        coerce_to_flow([noop], mode="invalid_mode")


