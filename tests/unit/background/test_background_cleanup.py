# tests/unit/background/test_background_cleanup.py
"""Тесты BackgroundCleanupManager — sentinel, cleanup-скрипт (tmux, screen, nohup), хуки, остановка сессий."""

import signal
from unittest.mock import AsyncMock, MagicMock

import pytest

from tests.helpers import make_result
from uniconn.background._cleanup import BackgroundCleanupManager


def make_session(session_id: str = "s1") -> MagicMock:
    """Мок BackgroundSession с AsyncMock kill."""
    session = MagicMock()
    session.session_id = session_id
    session.kill = AsyncMock()
    return session


class TestPaths:
    """Тесты путей sentinel и cleanup-скрипта."""

    def test_sentinel_and_script_paths(self):
        """Пути формируются по pool_id: /tmp/uniconn_{pool_id}.active и .sh."""
        manager = BackgroundCleanupManager("pool1")
        assert manager.sentinel_path == "/tmp/uniconn_pool1.active"
        assert manager.cleanup_script_path == "/tmp/uniconn_cleanup_pool1.sh"


class TestGenerateCleanupScript:
    """Тесты generate_cleanup_script."""

    def test_script_content(self):
        """Скрипт поддерживает tmux, screen и PID-файлы nohup (включая pkill -P), удаляет артефакты и себя."""
        script = BackgroundCleanupManager("pool1").generate_cleanup_script(
            session_ids=["uniconn_pool1_0", "custom_job"]
        )
        assert "POOL_ID=pool1" in script
        assert "ART_DIR=/tmp" in script
        assert "tmux kill-session" in script
        assert "screen -ls" in script
        assert 'pkill -KILL -P "$pid"' in script
        assert "kill -KILL" in script
        assert "/tmp/uniconn_custom_job.pid" in script
        assert 'rm -f "$ART_DIR"/uniconn_${POOL_ID}_*.log' in script
        assert 'rm -f "$ART_DIR"/uniconn_${POOL_ID}.active' in script
        assert 'rm -f "$0"' in script


class TestInstallServerSide:
    """Тесты install_server_side."""

    async def test_runs_sentinel_script_chmod(self):
        """install_server_side: private runtime_dir (0700), sentinel printf, script printf, chmod 0700."""
        conn = MagicMock()
        conn.run = AsyncMock(
            side_effect=lambda command, **kwargs: make_result(
                "/tmp/uniconn_pool1_xyz\n" if str(command).startswith("umask 077;") else "",
                command=command,
            )
        )
        manager = BackgroundCleanupManager("pool1")
        manager.register_session(make_session("s1"))
        try:
            await manager.install_server_side(conn)
        finally:
            manager.uninstall()

        calls = [c.args[0] for c in conn.run.call_args_list]
        assert len(calls) == 4
        assert "umask 077;" in calls[0]
        assert "umask 077 &&" in calls[1]
        assert "printf '%s'" in calls[1]
        assert manager.sentinel_path in calls[1]
        assert '"pool1"' in calls[1] and '"s1"' in calls[1]
        assert "umask 077 &&" in calls[2]
        assert "printf '%s'" in calls[2]
        assert manager.cleanup_script_path in calls[2]
        assert calls[3] == f"chmod 0700 {manager.cleanup_script_path}"


class TestCleanupAll:
    """Тесты cleanup_all."""

    async def test_stops_all_sessions(self):
        """cleanup_all останавливает все зарегистрированные сессии."""
        manager = BackgroundCleanupManager("pool1")
        sessions = [make_session("s1"), make_session("s2")]
        manager._sessions = {s.session_id: s for s in sessions}

        await manager.cleanup_all(graceful=True)
        for s in sessions:
            s.kill.assert_awaited_once_with(graceful=True)

    async def test_one_failure_does_not_stop_others(self, caplog):
        """Ошибка kill одной сессии логируется warning и не роняет остальные."""
        manager = BackgroundCleanupManager("pool1")
        bad = make_session("bad")
        bad.kill = AsyncMock(side_effect=Exception("ssh down"))
        good = make_session("good")
        manager._sessions = {"bad": bad, "good": good}

        await manager.cleanup_all()
        good.kill.assert_awaited_once()
        assert "Ошибка остановки сессии bad" in caplog.text


class TestHooks:
    """Тесты установки и снятия хуков очистки."""

    def test_register_installs_uninstall_restores(self):
        """register_session ставит atexit/signal хуки, uninstall их снимает."""
        manager = BackgroundCleanupManager("pool1")
        prev_int = signal.getsignal(signal.SIGINT)
        try:
            manager.register_session(make_session())
            assert manager._installed is True
            assert signal.getsignal(signal.SIGINT) == manager._on_signal
        finally:
            manager.uninstall()
        assert manager._installed is False
        assert signal.getsignal(signal.SIGINT) == prev_int

    def test_on_signal_first_graceful_second_force(self):
        """_on_signal: первый сигнал → force=False, второй → force=True."""
        manager = BackgroundCleanupManager("pool1")
        manager.cleanup_local = MagicMock()

        manager._on_signal(signal.SIGINT, None)
        manager._on_signal(signal.SIGINT, None)

        calls = manager.cleanup_local.call_args_list
        assert calls[0].kwargs["force"] is False
        assert calls[1].kwargs["force"] is True


class TestCleanupStale:
    """Тесты TTL-очистки осиротевших фоновых сессий (cleanup_stale)."""

    async def test_cleanup_stale_removes_only_expired_pools(self):
        """cleanup_stale очищает только пулы старше max_age_seconds и не трогает свежие и собственный."""
        import json
        import time

        now = time.time()
        own_json = json.dumps({"pool_id": "pool_own", "sessions": ["s1"], "created_at": now - 9999})
        old_json = json.dumps({"pool_id": "pool_old", "sessions": ["s2"], "created_at": now - 7200})
        fresh_json = json.dumps({"pool_id": "pool_fresh", "sessions": ["s3"], "created_at": now - 30})

        listing_stdout = (
            f"/tmp/uniconn_pool_own.active\t{own_json}\n"
            f"/tmp/uniconn_pool_old.active\t{old_json}\n"
            f"/tmp/uniconn_pool_fresh.active\t{fresh_json}\n"
        )

        executed_cmds: list[str] = []

        async def _mock_run(command: str, **kwargs):
            executed_cmds.append(command)
            if "for f in" in command and "*.active" in command:
                return make_result(listing_stdout, command=command)
            return make_result("", command=command)

        conn = MagicMock()
        conn.run = AsyncMock(side_effect=_mock_run)

        manager = BackgroundCleanupManager("pool_own", stale_ttl_seconds=3600.0)
        assert manager.stale_ttl_seconds == 3600.0
        cleaned = await manager.cleanup_stale(conn)

        assert cleaned == ["pool_old"]
        assert len(executed_cmds) == 2
        assert "/tmp/uniconn_cleanup_pool_old.sh" in executed_cmds[1]
        assert "pool_fresh" not in executed_cmds[1]
        assert "pool_own" not in executed_cmds[1]


class TestBackgroundRuntimeDirAndSignalSafety:
    """Тесты строгого runtime_dir без /tmp-fallback и безопасного _on_signal."""

    async def test_ensure_posix_runtime_and_session_artifact_dir_reject_empty_stdout(self):
        from uniconn.background._session import BackgroundSession
        from uniconn.exceptions import BackgroundBackendError

        conn = MagicMock()
        conn.run = AsyncMock(side_effect=lambda command, **kwargs: make_result("", command=command))

        mgr = BackgroundCleanupManager("pool_empty")
        with pytest.raises(RuntimeError, match="empty path returned"):
            await mgr.ensure_posix_runtime_dir(conn)

        session = BackgroundSession(conn, "job_empty", "/tmp/job.log", backend="nohup")
        with pytest.raises(BackgroundBackendError, match="empty path returned"):
            await session._ensure_posix_artifact_dir()

    async def test_on_signal_live_loop_avoids_logging_and_waits_for_cleanup_before_chain(self):
        import asyncio
        from unittest.mock import patch

        manager = BackgroundCleanupManager("pool_sig")
        fake_logger = MagicMock()
        manager._logger = fake_logger

        cleanup_finished = False

        async def _slow_kill(**kwargs):
            nonlocal cleanup_finished
            await asyncio.sleep(0.02)
            cleanup_finished = True

        session = make_session("s1")
        session.kill = AsyncMock(side_effect=_slow_kill)
        manager._sessions = {"s1": session}

        chain_saw_cleanup = False
        chained = asyncio.Event()

        def _prev_handler(signum, frame):
            nonlocal chain_saw_cleanup
            chain_saw_cleanup = cleanup_finished
            chained.set()

        manager._previous_handlers = {signal.SIGINT: _prev_handler}

        with patch("signal.raise_signal") as raise_mock:
            manager._on_signal(signal.SIGINT, None)
            # Ни logging внутри _on_signal, ни немедленный SIG_DFL до завершения очистки не вызываются
            fake_logger.info.assert_not_called()
            fake_logger.warning.assert_not_called()
            raise_mock.assert_not_called()
            assert chain_saw_cleanup is False
            await asyncio.wait_for(chained.wait(), timeout=2.0)

        assert cleanup_finished is True
        assert chain_saw_cleanup is True

    def test_cleanup_local_skips_closed_loop_sessions_in_atexit(self):
        import asyncio

        loop = asyncio.new_event_loop()
        loop.close()
        session = make_session("s_closed")
        session._connection = MagicMock()
        session._connection.transport = MagicMock()
        session._connection.transport._loop = loop

        manager = BackgroundCleanupManager("pool_closed")
        manager._sessions = {"s_closed": session}
        manager.cleanup_local()
        session.kill.assert_not_called()


@pytest.mark.asyncio
async def test_background_session_uses_private_0700_dir_and_symlink_checks() -> None:
    """BackgroundSession и BackgroundCleanupManager используют 0700-директорию, umask 077 и проверки [ ! -L ]."""
    from uniconn.background._session import BackgroundSession

    conn = MagicMock()

    async def _fake_run(cmd: str, **kwargs: object):
        if "kill -0" in cmd or "tmux has-session" in cmd or "screen -ls" in cmd:
            return make_result("", command=cmd, exit_code=1)
        if cmd.startswith("umask 077;"):
            return make_result("/tmp/uniconn_secpool_xyz\n", command=cmd)
        return make_result("", command=cmd)

    conn.run = AsyncMock(side_effect=_fake_run)
    mgr = BackgroundCleanupManager("secpool")
    rt_dir = await mgr.ensure_posix_runtime_dir(conn)
    assert rt_dir == "/tmp/uniconn_secpool_xyz"
    first_cmd = conn.run.await_args_list[0].args[0]
    assert "umask 077;" in first_cmd
    assert "[ ! -L" in first_cmd
    assert "chmod 0700" in first_cmd

    session = BackgroundSession(conn, "job1", "/tmp/job1.log", backend="nohup")
    await session.create("sleep 1")
    write_cmd = next(c.args[0] for c in conn.run.call_args_list if "printf '%s'" in c.args[0])
    assert "[ ! -L" in write_cmd
    assert "chmod 0700" in write_cmd


@pytest.mark.asyncio
async def test_cleanup_manager_quotes_pool_id_and_rejects_traversal_in_stale_sentinel() -> None:
    """BackgroundCleanupManager экранирует pool_id и отбрасывает traversal-значения в .active файлах."""
    from uniconn.config.models import ConnectionConfig

    mgr = BackgroundCleanupManager(pool_id='p$(id)"')
    script = mgr.generate_cleanup_script([])
    assert "POOL_ID='p$(id)\"'" in script

    fake_conn = MagicMock()
    fake_conn.transport_name = "local"
    fake_conn.config = ConnectionConfig(transport="local", host="localhost")
    fake_conn.run = AsyncMock(
        return_value=make_result(
            '/tmp/uniconn_x.active\t{"pool_id": "../evil", "created_at": 1}\n',
            command="scan",
        )
    )
    cleaned = await mgr.cleanup_stale(fake_conn, max_age_seconds=1.0)
    assert cleaned == []
    assert fake_conn.run.await_count == 1


@pytest.mark.asyncio
async def test_cleanup_script_validates_pid_and_uses_literal_matching_and_handles_non_dict_sentinel() -> None:
    """Cleanup-скрипт не использует regex по pool_id, проверяет числовой PID и безопасно разбирает не-dict JSON."""
    import time

    from uniconn.config.models import ConnectionConfig

    mgr = BackgroundCleanupManager(pool_id="prod.1")
    script = mgr.generate_cleanup_script(session_ids=["uniconn_prod.1_0", "custom.job"])
    assert 'grep -F -- ".uniconn_${POOL_ID}_"' in script
    assert 'grep "^uniconn_${POOL_ID}_"' not in script
    assert "case \"$pid\" in\n            ''|*[!0-9]*|0*) continue ;;" in script
    assert "custom.job" in script
    assert "''|*[!0-9]*|0*) ;; *)" in script

    # _on_signal без активного event loop не вызывает logger.warning
    fake_logger = MagicMock()
    sig_mgr = BackgroundCleanupManager(pool_id="sig_noloop", logger=fake_logger)
    closed_session = make_session("s1")
    import asyncio

    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    closed_session._connection = MagicMock()
    closed_session._connection.transport = MagicMock()
    closed_session._connection.transport._loop = closed_loop
    sig_mgr._sessions = {"s1": closed_session}
    sig_mgr._on_signal(signal.SIGINT, None)
    fake_logger.warning.assert_not_called()

    # Не-dict JSON (список) и битый JSON в .active файле не роняют cleanup_stale
    old_ts = time.time() - 7200
    fake_conn = MagicMock()
    fake_conn.transport_name = "local"
    fake_conn.config = ConnectionConfig(transport="local", host="localhost")
    fake_conn.run = AsyncMock(
        return_value=make_result(
            f"/tmp/uniconn_list.active\t[1, 2, 3]\n"
            f"/tmp/uniconn_bad.active\t{{broken\n"
            f'/tmp/uniconn_ok.active\t{{"pool_id": "ok", "created_at": {old_ts}}}\n',
            command="scan",
        )
    )
    cleaned = await mgr.cleanup_stale(fake_conn, max_age_seconds=60.0)
    assert cleaned == ["ok"]



