# tests/unit/pools/test_pool.py
"""Тесты для ConnectionPool"""

import asyncio
import hashlib
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn import Connection, SyncConnectionPool
from uniconn.exceptions import ConnectionError
from uniconn.pool.connection_pool import ConnectionPool
from uniconn.result import Result


def make_mock_connection():
    """Создаёт мок Connection с правильным aenter/aexit"""
    result = Result(
        exit_code=0,
        stdout="ok",
        stderr="",
        duration=1.0,
        command="test",
        timestamp=datetime.now(),
        host="testhost"
    )

    conn = AsyncMock()
    conn.run = AsyncMock(return_value=result)
    conn.close = AsyncMock()

    # Настраиваем контекстный менеджер
    conn.__aenter__ = AsyncMock(return_value=conn)
    conn.__aexit__ = AsyncMock(return_value=None)

    return conn


def make_failing_connection(error_msg="Connection refused"):
    """Создаёт мок Connection, который падает при run"""
    conn = AsyncMock()
    conn.run = AsyncMock(
        side_effect=ConnectionError(error_msg, host="host")
    )
    conn.close = AsyncMock()
    conn.__aenter__ = AsyncMock(return_value=conn)
    conn.__aexit__ = AsyncMock(return_value=None)
    return conn


@pytest.fixture
def patch_connection(mocker):
    """Патчит Connection.from_uri"""
    mock_conn = make_mock_connection()

    with patch(
        "uniconn.pool.connection_pool.Connection.from_uri",
        return_value=mock_conn
    ) as mock_from_uri:
        yield mock_from_uri, mock_conn


@pytest.fixture
def patch_connection_factory():
    """Фабрика для патчинга Connection.from_uri"""
    def _patch(return_value=None):
        mock_conn = return_value or make_mock_connection()
        return patch(
            "uniconn.pool.connection_pool.Connection.from_uri",
            return_value=mock_conn
        )
    return _patch


@pytest.mark.asyncio
async def test_pool_map_basic(patch_connection):
    """Тест map с успешным выполнением на всех хостах"""
    mock_from_uri, _mock_conn = patch_connection

    uris = ["ssh://host1", "ssh://host2", "ssh://host3"]
    pool = ConnectionPool(uris, max_concurrent=3)

    results = await pool.map("uptime")

    assert len(results) == 3
    for result in results:
        assert result.exit_code == 0
        assert result.stdout == "ok"

    # Connection.from_uri вызвался для каждого хоста
    assert mock_from_uri.call_count == 3


@pytest.mark.asyncio
async def test_pool_map_with_timeout(patch_connection):
    """Тест map с таймаутом"""
    _mock_from_uri, mock_conn = patch_connection

    pool = ConnectionPool(["ssh://host1"])
    await pool.map("sleep 100", timeout=5.0)

    mock_conn.run.assert_called_once()
    call_kwargs = mock_conn.run.call_args[1]
    assert call_kwargs["timeout"] == 5.0


@pytest.mark.asyncio
async def test_pool_map_with_raise_on_error(patch_connection):
    """Тест map с raise_on_error=True"""
    _mock_from_uri, mock_conn = patch_connection

    pool = ConnectionPool(["ssh://host1"])
    await pool.map("false_cmd", raise_on_error=True)

    call_kwargs = mock_conn.run.call_args[1]
    assert call_kwargs["raise_on_error"] is True


@pytest.mark.asyncio
async def test_pool_map_with_retry_attempts(patch_connection):
    """Тест что retry_attempts передаётся в Connection"""
    mock_from_uri, _ = patch_connection

    pool = ConnectionPool(["ssh://host1"], retry_attempts=5)
    await pool.map("uptime")

    mock_from_uri.assert_called_once()
    call_kwargs = mock_from_uri.call_args[1]
    assert call_kwargs["retry_attempts"] == 5


@pytest.mark.asyncio
async def test_pool_map_safe_success(patch_connection):
    """Тест map_safe с успешным выполнением"""
    _mock_from_uri, _mock_conn = patch_connection

    pool = ConnectionPool(["ssh://host1", "ssh://host2"])
    results = await pool.map_safe("uptime")

    assert isinstance(results, dict)
    assert "ssh://host1" in results
    assert "ssh://host2" in results
    assert isinstance(results["ssh://host1"], Result)


@pytest.mark.asyncio
async def test_pool_map_safe_with_error():
    """Тест map_safe с ошибкой на одном хосте"""
    call_count = 0

    def side_effect(uri, *args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 2:  # Второй хост — ошибка
            return make_failing_connection()
        return make_mock_connection()

    with patch(
        "uniconn.pool.connection_pool.Connection.from_uri",
        side_effect=side_effect
    ):
        pool = ConnectionPool(["ssh://host1", "ssh://host2"])
        results = await pool.map_safe("uptime")

        assert isinstance(results["ssh://host1"], Result)
        assert isinstance(results["ssh://host2"], Exception)


@pytest.mark.asyncio
async def test_pool_map_callback(patch_connection):
    """Тест map_with_callback"""
    _mock_from_uri, _mock_conn = patch_connection

    callbacks_received = []

    def my_callback(uri: str, result: Result):
        callbacks_received.append((uri, result))

    pool = ConnectionPool(["ssh://host1", "ssh://host2"])
    await pool.map_with_callback("uptime", my_callback)

    assert len(callbacks_received) == 2
    assert callbacks_received[0][0] == "ssh://host1"
    assert isinstance(callbacks_received[0][1], Result)


@pytest.mark.asyncio
async def test_pool_max_concurrent(patch_connection):
    """Тест ограничения параллелизма"""
    _mock_from_uri, mock_conn = patch_connection

    concurrent_count = 0
    max_concurrent_seen = 0

    async def track_concurrency(*args, **kwargs):
        nonlocal concurrent_count, max_concurrent_seen
        concurrent_count += 1
        max_concurrent_seen = max(max_concurrent_seen, concurrent_count)
        await asyncio.sleep(0.05)
        concurrent_count -= 1
        return Result(
            exit_code=0, stdout="ok", stderr="",
            duration=1.0, command="test", timestamp=datetime.now(),
            host="testhost"
        )

    mock_conn.run = track_concurrency

    pool = ConnectionPool(
        [f"ssh://host{i}" for i in range(10)],
        max_concurrent=3
    )
    await pool.map("uptime")

    assert max_concurrent_seen <= 3


@pytest.mark.asyncio
async def test_pool_empty_uris():
    """Тест с пустым списком хостов"""
    pool = ConnectionPool([])
    results = await pool.map("uptime")
    assert results == []


@pytest.mark.asyncio
async def test_pool_logger(patch_connection):
    """Тест что логер используется"""
    mock_from_uri, _ = patch_connection
    import logging
    test_logger = logging.getLogger("test_pool")

    pool = ConnectionPool(["ssh://host1"], logger=test_logger)
    await pool.map("uptime")

    # Проверяем что Connection.from_uri вызвался с правильным логером
    call_kwargs = mock_from_uri.call_args[1]
    assert call_kwargs["logger"] is test_logger


@pytest.mark.asyncio
async def test_pool_expect_and_sync_pool_expect() -> None:
    """Групповой метод pool.expect() и sync_pool.expect() параллельно выполняют интерактивный диалог."""
    from uniconn.core.connection import Connection

    c1 = Connection.from_uri("local://").with_overrides(host="node-1")
    c2 = Connection.from_uri("local://").with_overrides(host="node-2")

    async def fake_expect(command, patterns=None, **kwargs):
        return Result(
            exit_code=0,
            stdout=f"expected:{command}",
            stderr="",
            duration=0.01,
            command=str(command),
            timestamp=datetime.now(),
        )

    c1.expect = AsyncMock(side_effect=fake_expect)  # type: ignore[method-assign]
    c2.expect = AsyncMock(side_effect=fake_expect)  # type: ignore[method-assign]

    pool = ConnectionPool([c1, c2])
    res_map = await pool.expect("passwd", patterns={"New password:": "secret\n"})
    assert set(res_map.keys()) == {"node-1", "node-2"}
    assert res_map["node-1"].stdout == "expected:passwd"

    def _check_sync_expect() -> None:
        with pool.to_sync() as sync_pool:
            sync_map = sync_pool.expect("confirm", patterns={"Continue?": "y\n"})
            assert set(sync_map.keys()) == {"node-1", "node-2"}
            assert sync_map["node-2"].stdout == "expected:confirm"

    await asyncio.to_thread(_check_sync_expect)


def test_pool_from_file_propagates_dry_run_and_auto_diagnostics(tmp_path) -> None:
    """ConnectionPool.from_file и SyncConnectionPool.from_file пробрасывают dry_run и auto_diagnostics."""
    from uniconn.sync.pool import SyncConnectionPool

    inv_file = tmp_path / "hosts.yaml"
    inv_file.write_text(
        "hosts:\n  web1:\n    uri: local://\n  web2:\n    uri: local://\n",
        encoding="utf-8",
    )

    pool = ConnectionPool.from_file(
        inv_file,
        dry_run=True,
        auto_diagnostics=True,
    )
    assert pool.dry_run is True
    assert pool.auto_diagnostics is True
    assert len(pool.targets) == 2
    for target in pool.targets:
        assert getattr(target, "dry_run", False) is True
        assert getattr(target, "auto_diagnostics", False) is True

    sub_pool = pool.select(["web1"])
    assert sub_pool.dry_run is True
    assert sub_pool.auto_diagnostics is True

    sync_pool = SyncConnectionPool.from_file(
        inv_file,
        dry_run=True,
        auto_diagnostics=True,
    )
    assert sync_pool.dry_run is True
    assert sync_pool.auto_diagnostics is True
    assert len(sync_pool.targets) == 2
    for target in sync_pool.targets:
        assert getattr(target, "dry_run", False) is True
        assert getattr(target, "auto_diagnostics", False) is True


@pytest.mark.asyncio
async def test_pool_map_safe_and_callback_propagate_retry_and_dry_run(patch_connection) -> None:
    """map_safe и map_with_callback передают retry_attempts и logger в Connection.from_uri и применяют dry_run."""
    import logging

    mock_from_uri, mock_conn = patch_connection
    custom_logger = logging.getLogger("pool_safe_cb")

    pool = ConnectionPool(
        ["ssh://host1"],
        retry_attempts=7,
        logger=custom_logger,
        dry_run=True,
        auto_diagnostics=True,
    )
    await pool.map_safe("uptime")
    assert mock_from_uri.call_args.kwargs["retry_attempts"] == 7
    assert mock_from_uri.call_args.kwargs["logger"] is custom_logger
    assert mock_conn._dry_run is True
    assert mock_conn.auto_diagnostics is True

    mock_from_uri.reset_mock()
    seen: list[str] = []
    await pool.map_with_callback("uptime", lambda h, _r: seen.append(h))
    assert seen == ["ssh://host1"]
    assert mock_from_uri.call_args.kwargs["retry_attempts"] == 7
    assert mock_from_uri.call_args.kwargs["logger"] is custom_logger


@pytest.mark.asyncio
async def test_pool_disambiguates_same_host_different_ports_and_supports_run() -> None:
    """ConnectionPool.run() и SyncConnectionPool.run() не перезаписывают одинаковые host на разных портах."""
    from uniconn.core.connection import Connection

    c1 = Connection.from_uri("ssh://localhost:2201")
    c2 = Connection.from_uri("ssh://localhost:2202")
    c1._transport._connected = True
    c2._transport._connected = True

    c1.run = AsyncMock(  # type: ignore[method-assign]
        return_value=Result(exit_code=0, stdout="from-2201", stderr="", duration=0.01, command="id", host="localhost")
    )
    c2.run = AsyncMock(  # type: ignore[method-assign]
        return_value=Result(exit_code=0, stdout="from-2202", stderr="", duration=0.01, command="id", host="localhost")
    )

    pool = ConnectionPool([c1, c2])
    out = await pool.run("id")
    assert len(out) == 2
    assert out["ssh://localhost:2201"].stdout == "from-2201"
    assert out["ssh://localhost:2202"].stdout == "from-2202"

    def _check_sync_run() -> None:
        sync_pool = pool.to_sync()
        try:
            sync_out = sync_pool.run("id")
            assert len(sync_out) == 2
            assert sync_out["ssh://localhost:2201"].stdout == "from-2201"
            assert sync_out["ssh://localhost:2202"].stdout == "from-2202"
        finally:
            sync_pool.close()

    await asyncio.to_thread(_check_sync_run)


@pytest.mark.asyncio
async def test_pool_map_safe_propagates_timeout_and_cancellation() -> None:
    """map_safe() пропускает TimeoutError/CancelledError наружу, подавляя только Exception."""
    from uniconn.core.connection import Connection

    fast_conn = Connection.from_uri("local://")
    fast_conn._transport._connected = True
    fast_conn.run = AsyncMock(  # type: ignore[method-assign]
        return_value=Result(exit_code=0, stdout="ok", stderr="", duration=0.01, command="uptime", host="h1")
    )

    started = asyncio.Event()
    slow_conn = Connection.from_uri("local://")
    slow_conn._transport._connected = True

    async def _slow_run(*_args: object, **_kwargs: object) -> Result:
        started.set()
        await asyncio.sleep(5.0)
        return Result(exit_code=0, stdout="late", stderr="", duration=5.0, command="uptime", host="h2")

    slow_conn.run = _slow_run  # type: ignore[method-assign]

    pool = ConnectionPool([fast_conn, slow_conn])

    # 1. asyncio.wait_for должен завершиться TimeoutError, а не вернуть неполный словарь
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(pool.map_safe("uptime"), timeout=0.05)

    # 2. Прямая отмена задачи map_safe должна выбрасывать CancelledError
    started.clear()
    task = asyncio.create_task(pool.map_safe("uptime"))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # 3. Обычный Exception в обвязке задачи вне внутреннего try по-прежнему подавляется except* Exception
    bad_pool = ConnectionPool([fast_conn, slow_conn])
    orig_key_fn = bad_pool._key_for_index

    def _flaky_key(idx: int, target: object) -> str:
        if idx == 1:
            raise RuntimeError("unexpected key error")
        return orig_key_fn(idx, target)  # type: ignore[arg-type]

    bad_pool._key_for_index = _flaky_key  # type: ignore[method-assign]
    safe_out = await bad_pool.map_safe("uptime")
    assert len(safe_out) == 1


@pytest.mark.asyncio
async def test_pool_stream_disambiguates_duplicate_targets() -> None:
    """PoolStreamMultiplexer маркирует строки разными ключами для одинаковых URI."""
    from uniconn.core.connection import Connection

    c1 = Connection.from_uri("local://")
    c2 = Connection.from_uri("local://")
    c1._transport._connected = True
    c2._transport._connected = True

    async def _stream_one(_cmd: object, **_kw: object):
        yield "from-c1"

    async def _stream_two(_cmd: object, **_kw: object):
        yield "from-c2"

    c1.stream = _stream_one  # type: ignore[method-assign]
    c2.stream = _stream_two  # type: ignore[method-assign]

    pool = ConnectionPool([c1, c2])
    items = [item async for item in pool.stream("echo hi")]
    assert sorted(items) == [("local://localhost#1", "from-c1"), ("local://localhost#2", "from-c2")]


def test_pool_semaphore_reusable_across_multiple_asyncio_run_loops() -> None:
    """ConnectionPool и его select() переиспользуются между разными asyncio.run() без ошибки цикла."""
    from uniconn.core.connection import Connection

    c1 = Connection.from_uri("local://")
    c2 = Connection.from_uri("local://")
    c1._transport._connected = True
    c2._transport._connected = True
    c1.run = AsyncMock(  # type: ignore[method-assign]
        return_value=Result(exit_code=0, stdout="1", stderr="", duration=0.01, command="id", host="h1")
    )
    c2.run = AsyncMock(  # type: ignore[method-assign]
        return_value=Result(exit_code=0, stdout="2", stderr="", duration=0.01, command="id", host="h2")
    )

    pool = ConnectionPool([c1, c2], max_concurrent=1)
    # Синхронное чтение свойства вне активного loop не должно падать
    assert pool.semaphore is not None

    async def _run_pass(target_pool: ConnectionPool) -> dict[str, Result]:
        return await target_pool.run("id")

    res1 = asyncio.run(_run_pass(pool))
    sub = pool.select(["local://localhost#1"])
    res2 = asyncio.run(_run_pass(pool))
    res_sub = asyncio.run(_run_pass(sub))

    assert sorted(res1.keys()) == ["local://localhost#1", "local://localhost#2"]
    assert sorted(res2.keys()) == ["local://localhost#1", "local://localhost#2"]
    assert list(res_sub.keys()) == ["local://localhost#1"]

    from uniconn.cli.renderers import resolve_pool_target_labels

    dup_uri_pool = ConnectionPool(["local://", "local://"])
    assert resolve_pool_target_labels(dup_uri_pool) == ["local://#1", "local://#2"]


@pytest.mark.asyncio
async def test_pool_close_concurrent_bounded_and_timeout_resilient() -> None:
    """ConnectionPool.close() закрывает соединения параллельно с семафором и таймаутом."""
    from uniconn.config.models import ConnectionConfig
    from uniconn.core.connection import Connection

    active = 0
    max_active = 0
    closed_ids: list[int] = []
    hang_release = asyncio.Event()

    conns = []
    for idx in range(6):
        c = Connection.from_config(ConnectionConfig(transport="local", host="localhost", timeout=0.05))

        async def _enter_impl(conn_obj: Connection = c) -> Connection:
            return conn_obj

        async def _exit_impl(_exc_t: object, _exc_v: object, _exc_tb: object, cid: int = idx) -> None:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                if cid == 4:
                    raise RuntimeError("close error on host 4")
                if cid == 5:
                    await hang_release.wait()
                else:
                    await asyncio.sleep(0.05)
                    closed_ids.append(cid)
            finally:
                active -= 1

        c.__aenter__ = AsyncMock(side_effect=_enter_impl)  # type: ignore[method-assign]
        c.__aexit__ = AsyncMock(side_effect=_exit_impl)  # type: ignore[method-assign]
        conns.append(c)

    pool = ConnectionPool(conns, max_concurrent=2)
    await pool.connect()
    try:
        # Не должен зависнуть на cid == 5 и не должен уронить close() из-за RuntimeError на cid == 4
        await asyncio.wait_for(pool.close(), timeout=3.0)
    finally:
        hang_release.set()

    assert max_active == 2
    assert sorted(closed_ids) == [0, 1, 2, 3]


@pytest.mark.asyncio
async def test_persistent_connection_pool_and_apply(tmp_path: Path):
    """async with ConnectionPool(...) удерживает соединения открытыми и поддерживает apply()."""
    inv_file = tmp_path / "pool_inv.yaml"
    inv_file.write_text(
        """
defaults:
  transport: local
hosts:
  node-1:
    host: localhost
  node-2:
    host: localhost
""",
        encoding="utf-8",
    )

    pool = ConnectionPool.from_file(inv_file)
    async with pool:
        assert pool._is_entered is True
        assert len(pool._active_conns) == 2

        results = await pool.map(["echo", "pool_alive"])
        assert [r.text for r in results] == ["pool_alive", "pool_alive"]

        custom = await pool.apply(lambda c: c.run(["echo", "from_apply"]))
        assert [r.text for r in custom] == ["from_apply", "from_apply"]

    assert pool._is_entered is False
    assert len(pool._active_conns) == 0


@pytest.mark.asyncio
async def test_pool_upload_and_download():
    """ConnectionPool.files.upload() и files.download() параллельно передают файлы на все хосты."""
    from uniconn import Connection, ConnectionConfig

    c1 = MagicMock(spec=Connection)
    c1.config = ConnectionConfig(transport="ssh", host="host1")
    c1.files = MagicMock()
    c1.files.upload = AsyncMock()
    c1.files.download = AsyncMock()
    c1.__aenter__ = AsyncMock(return_value=c1)
    c1.__aexit__ = AsyncMock(return_value=None)

    c2 = MagicMock(spec=Connection)
    c2.config = ConnectionConfig(transport="ssh", host="host2")
    c2.files = MagicMock()
    c2.files.upload = AsyncMock()
    c2.files.download = AsyncMock()
    c2.__aenter__ = AsyncMock(return_value=c2)
    c2.__aexit__ = AsyncMock(return_value=None)

    async with ConnectionPool([c1, c2]) as pool:
        await pool.files.upload("/local/app.tar.gz", "/remote/app.tar.gz")
        c1.files.upload.assert_awaited_once_with(
            "/local/app.tar.gz",
            "/remote/app.tar.gz",
            recurse=False,
        )
        c2.files.upload.assert_awaited_once_with(
            "/local/app.tar.gz",
            "/remote/app.tar.gz",
            recurse=False,
        )

        saved = await pool.files.download("/var/log/syslog", "/tmp/logs/{host}.log")
        assert saved == {
            "host1": "/tmp/logs/host1.log",
            "host2": "/tmp/logs/host2.log",
        }


class TestConnectionPoolStreamAndSyncPool:
    """Тесты мульти-стриминга pool.stream() и SyncConnectionPool."""

    @pytest.mark.asyncio
    async def test_pool_stream_multiplexes_all_hosts(self) -> None:
        c1 = Connection.from_uri("local://").with_overrides(host="node-alpha")
        c2 = Connection.from_uri("local://").with_overrides(host="node-beta")
        pool = ConnectionPool([c1, c2], max_concurrent=2)

        received: list[tuple[str, str]] = []
        async with pool:
            async for host, line in pool.stream("printf 'first\\nsecond\\n'"):
                received.append((host, line.strip()))

        hosts_seen = {h for h, _ in received}
        assert hosts_seen == {"node-alpha", "node-beta"}
        assert len(received) == 4

    @pytest.mark.asyncio
    async def test_pool_stream_early_break_cancels_cleanly(self) -> None:
        c1 = Connection.from_uri("local://").with_overrides(host="node-1")
        c2 = Connection.from_uri("local://").with_overrides(host="node-2")
        pool = ConnectionPool([c1, c2])

        collected: list[tuple[str, str]] = []
        async for host, line in pool.stream("python3 -c 'import time; print(\"tick\", flush=True); time.sleep(5)'"):
            collected.append((host, line.strip()))
            if len(collected) >= 1:
                break

        assert len(collected) == 1
        assert collected[0][1] == "tick"

    def test_sync_connection_pool_full_workflow(self, tmp_path: Path) -> None:
        c1 = Connection.from_uri("local://").with_overrides(host="sync-node-1")
        c2 = Connection.from_uri("local://").with_overrides(host="sync-node-2")
        pool = ConnectionPool([c1, c2], max_concurrent=2)

        target_file = tmp_path / "sync_pool_line.conf"
        with pool.to_sync() as sync_pool:
            assert isinstance(sync_pool, SyncConnectionPool)
            results = sync_pool.map("echo hello-sync-pool")
            assert len(results) == 2
            assert all(r.text == "hello-sync-pool" for r in results)

            safe_map = sync_pool.map_safe("echo safe-ok")
            assert len(safe_map) == 2

            facts_map = sync_pool.gather_facts()
            assert set(facts_map.keys()) == {"sync-node-1", "sync-node-2"}
            assert facts_map["sync-node-1"].cpu_count >= 1

            ens_map = sync_pool.state.ensure_line(target_file, "ENABLE_METRICS=1")
            assert len(ens_map) == 2
            assert target_file.read_text(encoding="utf-8") == "ENABLE_METRICS=1\n"

            streamed = list(sync_pool.stream("printf 's1\\ns2\\n'"))
            assert len(streamed) == 4


@pytest.mark.asyncio
async def test_connection_pool_and_sync_pool_files_and_state_methods(tmp_path: Path) -> None:
    """ConnectionPool и SyncConnectionPool пробрасывают checksum через .files и ensure_* через .state."""
    sample = tmp_path / "pool_check.txt"
    sample.write_text("pool-data\n", encoding="utf-8", newline="\n")
    expected_sha = hashlib.sha256(b"pool-data\n").hexdigest()

    async with ConnectionPool(["local://localhost"]) as pool:
        hashes = await pool.files.checksum(sample, "sha256")
        assert hashes["local://localhost"] == expected_sha

        for name in (
            "ensure_user",
            "ensure_authorized_key",
            "ensure_systemd_unit",
            "ensure_sysctl",
        ):
            assert hasattr(pool.state, name)

    def _check_sync_files() -> None:
        sync_pool = ConnectionPool(["local://localhost"]).to_sync()
        try:
            sync_hashes = sync_pool.files.checksum(sample, "sha256")
            assert sync_hashes["local://localhost"] == expected_sha
            for name in (
                "ensure_user",
                "ensure_authorized_key",
                "ensure_systemd_unit",
                "ensure_sysctl",
            ):
                assert hasattr(sync_pool.state, name)
        finally:
            sync_pool.close()

    await asyncio.to_thread(_check_sync_files)


def test_session_pool_and_connection_pool_sanitize_uris_and_disambiguate_keys() -> None:
    """SSHSessionPool.stats() и ключи ConnectionPool не содержат секретов и различают дублирующиеся local://."""
    from uniconn.pool.session_pool import SSHSessionPool

    spool = SSHSessionPool("ssh://deploy:UltraSecretPw@10.20.30.40:2222?passphrase=KeySecret")
    stats = spool.stats()
    assert "UltraSecretPw" not in stats["uri"]
    assert "KeySecret" not in stats["uri"]

    cpool = ConnectionPool(
        [
            "local://",
            "local://",
            "ssh://ops:RawPass123@10.0.0.1?token=RawTok999",
        ],
        circuit_breaker=True,
    )
    assert cpool._target_keys[0] == "local://#1"
    assert cpool._target_keys[1] == "local://#2"
    assert cpool._target_keys[2] == "ssh://ops@10.0.0.1"
    for key in cpool.circuit_breakers:
        assert "RawPass123" not in key
        assert "RawTok999" not in key


@pytest.mark.asyncio
async def test_connection_pool_closes_opened_connections_on_partial_failure() -> None:
    """При частичном сбое connect() ConnectionPool корректно закрывает уже открытые соединения."""
    ok_conn = MagicMock()
    ok_conn.__aenter__ = AsyncMock(return_value=ok_conn)
    ok_conn.__aexit__ = AsyncMock(return_value=None)
    bad_conn = MagicMock()
    bad_conn.__aenter__ = AsyncMock(side_effect=RuntimeError("boom"))
    bad_conn.__aexit__ = AsyncMock(return_value=None)

    pool = ConnectionPool(["local://?id=1", "local://?id=2"])
    pool._build_conn = MagicMock(side_effect=[ok_conn, bad_conn])  # type: ignore[method-assign]
    with pytest.raises(ExceptionGroup):
        await pool.connect()
    ok_conn.__aexit__.assert_awaited_once()
    assert pool._active_conns == {}


def test_connection_pool_select_preserves_duplicate_uri_keys() -> None:
    """ConnectionPool.select сохраняет уникальные суффиксы дублирующихся URI."""
    pool = ConnectionPool(["local://", "local://"])
    assert pool._target_keys == ["local://#1", "local://#2"]
    sub = pool.select(predicate=lambda key, _conn: key.endswith("#2"))
    assert sub._target_keys == ["local://#2"]


def test_connection_pool_validation_and_select_no_throwaway_conn() -> None:
    """ConnectionPool validates numeric bounds and select(hosts=...) does not construct connections."""
    from uniconn.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError, match="max_concurrent"):
        ConnectionPool(["local://"], max_concurrent=0)
    with pytest.raises(ConfigurationError, match="max_concurrent"):
        ConnectionPool(["local://"], max_concurrent=float("nan"))  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match="batch_size"):
        ConnectionPool(["local://"], batch_size=True)
    with pytest.raises(ConfigurationError, match="batch_size"):
        ConnectionPool(["local://"], batch_size=1.5)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match="max_fail_ratio"):
        ConnectionPool(["local://"], max_fail_ratio=1.5)
    with pytest.raises(ConfigurationError, match="max_fail_ratio"):
        ConnectionPool(["local://"], max_fail_ratio=float("nan"))

    pool = ConnectionPool(["ssh://web-1:22", "ssh://web-2:22"])
    pool._build_conn = MagicMock(side_effect=AssertionError("should not build throwaway conn"))  # type: ignore[method-assign]
    sub = pool.select(hosts=["web-1"])
    assert sub._target_keys == ["ssh://web-1:22"]
    pool._build_conn.assert_not_called()


@pytest.mark.asyncio
async def test_pool_stream_mux_cancels_cleanly_when_queue_full() -> None:
    """PoolStreamMultiplexer.stream() does not deadlock when consumer breaks early on a full bounded queue."""
    from uniconn.core.connection import Connection

    c = Connection.local()
    c._transport._connected = True

    async def _endless_stream(*_args: object, **_kwargs: object):
        for i in range(100):
            yield f"line-{i}"

    c.stream = _endless_stream  # type: ignore[method-assign]
    pool = ConnectionPool([c])
    got: list[tuple[str, str]] = []
    async with pool:
        async for item in pool.stream("tail -f /dev/null", maxsize=1):
            got.append(item)
            break
    assert len(got) == 1


@pytest.mark.asyncio
async def test_pool_map_safe_captures_semaphore_error() -> None:
    """map_safe перехватывает ошибки внутри acquire семафора и сохраняет их в results[key]."""
    pool = ConnectionPool(["local://node-1"])

    class _BrokenSem:
        async def __aenter__(self) -> None:
            raise RuntimeError("sem failure")

        async def __aexit__(self, *_args: object) -> None:
            return None

    pool._semaphore = _BrokenSem()  # type: ignore[assignment]
    res = await pool.map_safe("echo ok")
    assert isinstance(res["local://node-1"], RuntimeError)
    assert "sem failure" in str(res["local://node-1"])




