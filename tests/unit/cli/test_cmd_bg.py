# tests/unit/cli/test_cmd_bg.py
"""Тесты CLI команд bg-* (bg-run, bg-logs, bg-status, bg-kill)."""

from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.helpers import make_result
from uniconn import cli
from uniconn.cli import CliRunner


@pytest.fixture
def cli_app():
    """Собрать cyclopts.App из cli.create_cli_app()."""
    return cli.create_cli_app()


@pytest.fixture
def runner():
    """CliRunner для вызова команд."""
    return CliRunner()


def make_pool_mock():
    """Создать мок BackgroundPool с async context manager и счётчиком start."""
    pool = MagicMock()
    pool.__aenter__.return_value = pool
    pool.__aexit__.return_value = False

    counter = {"n": 0}

    async def fake_start(command, name=None):
        idx = counter["n"]
        counter["n"] += 1
        session = MagicMock()
        session.session_id = f"uniconn_test_{idx}"
        session.backend_name = "tmux"
        return session

    pool.start = AsyncMock(side_effect=fake_start)
    pool.disconnect = AsyncMock()
    return pool


def make_connection_mock(run_side_effect=None, run_return=None):
    """Создать мок класса Connection: from_uri -> async CM -> conn.run."""
    conn = MagicMock()
    if run_side_effect is not None:
        conn.run = AsyncMock(side_effect=run_side_effect)
    else:
        conn.run = AsyncMock(return_value=run_return or make_result())

    conn_cm = MagicMock()
    conn_cm.__aenter__ = AsyncMock(return_value=conn)
    conn_cm.__aexit__ = AsyncMock(return_value=False)

    conn_cls = MagicMock()
    conn_cls.from_uri.return_value = conn_cm
    return conn_cls, conn


SCREEN_LS_OUTPUT = (
    "There are screens on:\n"
    "\t12345.uniconn_abc123_0\t(Detached)\n"
    "\t12346.uniconn_abc123_1\t(Detached)\n"
    "\t9999.user_session\t(Attached)\n"
    "2 Sockets in /run/screen/S-user.\n"
)


class TestBgRun:
    """Тесты команды bg-run."""

    def test_adhoc_creates_n_sessions(self, cli_app, runner):
        """Ad-hoc запуск создаёт N сессий по --instances."""
        pool = make_pool_mock()
        pool_cls = MagicMock(return_value=pool)

        with patch("uniconn.background.BackgroundPool", pool_cls, create=True):
            result = runner.invoke(
                cli_app,
                [
                    "bg-run",
                    "ssh://host",
                    "--backend",
                    "tmux",
                    "--instances",
                    "4",
                    "-c",
                    "stress-ng --cpu 4",
                ],
            )

        assert result.exit_code == 0, result.output
        pool_cls.assert_called_once()
        assert pool_cls.call_args.args[0] == "ssh://host"
        assert pool_cls.call_args.kwargs["backend"] == "tmux"
        assert pool.start.await_count == 4
        pool.start.assert_awaited_with("stress-ng --cpu 4")

    def test_from_config_reads_file(self, cli_app, runner, tmp_path):
        """Запуск из конфигурационного файла."""
        config_file = tmp_path / "pool.yaml"
        config_file.write_text(
            'uri: "ssh://admin@web-server"\nmax_sessions: 8\n', encoding="utf-8"
        )

        pool = make_pool_mock()
        pool_cls = MagicMock()
        pool_cls.from_file.return_value = pool

        with patch("uniconn.background.BackgroundPool", pool_cls, create=True):
            result = runner.invoke(
                cli_app,
                [
                    "bg-run",
                    "--config",
                    str(config_file),
                    "-c",
                    "tail -f /var/log/syslog",
                ],
            )

        assert result.exit_code == 0, result.output
        pool_cls.from_file.assert_called_once()
        assert pool_cls.from_file.call_args.args[0] == str(config_file)
        pool.start.assert_awaited_once_with("tail -f /var/log/syslog")

    def test_logs_streams_events(self, cli_app, runner):
        """--logs выводит события poll_logs в консоль."""
        from uniconn.background import LogEvent

        async def fake_poll_logs(interval=2.0):
            yield LogEvent(
                session_id="uniconn_test_0",
                line="stress: dispatching hogs\n",
                timestamp=datetime.now(),
            )

        pool = make_pool_mock()
        pool.poll_logs = MagicMock(side_effect=lambda: fake_poll_logs())
        pool_cls = MagicMock(return_value=pool)

        with patch("uniconn.background.BackgroundPool", pool_cls, create=True):
            result = runner.invoke(
                cli_app,
                ["bg-run", "ssh://host", "-c", "stress-ng --cpu 4", "--logs"],
            )

        assert result.exit_code == 0, result.output
        assert "stress: dispatching hogs" in result.output
        pool.poll_logs.assert_called_once()

    def test_requires_command(self, cli_app, runner):
        """Без --command команда завершается с ошибкой."""
        result = runner.invoke(cli_app, ["bg-run", "ssh://host"])
        assert result.exit_code != 0

    def test_requires_uri_or_config(self, cli_app, runner):
        """Без URI и --config команда завершается с ошибкой."""
        result = runner.invoke(cli_app, ["bg-run", "-c", "uptime"])
        assert result.exit_code != 0


class TestBgLogs:
    """Тесты команды bg-logs."""

    def test_oneshot_reads_log(self, cli_app, runner):
        """Без --follow лог сначала находится в runtime_dir, затем читается через cat."""
        conn_cls, conn = make_connection_mock(
            run_side_effect=[
                make_result(stdout="/tmp/uniconn_p1/uniconn_abc123_0.log\n"),
                make_result(stdout="line1\nline2\n"),
            ]
        )

        with patch("uniconn.cli.Connection", conn_cls):
            result = runner.invoke(
                cli_app,
                ["bg-logs", "ssh://host", "--session-id", "uniconn_abc123_0"],
            )

        assert result.exit_code == 0, result.output
        assert "line1" in result.output
        assert conn.run.await_count == 2
        assert "uniconn_abc123_0.log" in conn.run.await_args_list[0].args[0]
        assert conn.run.await_args_list[1].args[0] == "cat /tmp/uniconn_p1/uniconn_abc123_0.log"

    def test_follow_stops_when_session_dead(self, cli_app, runner):
        """--follow читает порции и останавливается после завершения сессии."""
        conn_cls, conn = make_connection_mock(
            run_side_effect=[
                make_result(stdout="/tmp/uniconn_p1/uniconn_abc123_0.log\n"),  # probe log path
                make_result(stdout="chunk1\n"),  # tail: новые данные
                make_result(stdout="screen\n"),  # auto-probe -> screen
                make_result(exit_code=1),        # screen -ls: сессии нет
            ]
        )

        with patch("uniconn.cli.Connection", conn_cls):
            result = runner.invoke(
                cli_app,
                ["bg-logs", "ssh://host", "-s", "uniconn_abc123_0", "--follow"],
            )

        assert result.exit_code == 0, result.output
        assert "chunk1" in result.output
        assert conn.run.await_count == 4


class TestBgStatus:
    """Тесты команды bg-status."""

    def test_lists_pool_sessions(self, cli_app, runner):
        """Выводит только сессии с префиксом uniconn_{pool-id}."""
        conn_cls, _conn = make_connection_mock(
            run_side_effect=[
                make_result(stdout="screen\n"),      # resolve_backend('auto')
                make_result(stdout=SCREEN_LS_OUTPUT),  # screen -ls
            ]
        )

        with patch("uniconn.cli.Connection", conn_cls):
            result = runner.invoke(
                cli_app,
                ["bg-status", "ssh://host", "--pool-id", "abc123"],
            )

        assert result.exit_code == 0, result.output
        assert "uniconn_abc123_0" in result.output
        assert "uniconn_abc123_1" in result.output
        assert "user_session" not in result.output


class TestBgKill:
    """Тесты команды bg-kill."""

    def test_kill_session_force(self, cli_app, runner):
        """--force убивает сессию через выбранный бэкенд."""
        conn_cls, conn = make_connection_mock(
            run_side_effect=[
                make_result(stdout="screen\n"),  # resolve_backend('auto')
                make_result(),                   # screen -S ... -X kill
            ]
        )

        with patch("uniconn.cli.Connection", conn_cls):
            result = runner.invoke(
                cli_app,
                ["bg-kill", "ssh://host", "-s", "uniconn_abc123_0", "--force"],
            )

        assert result.exit_code == 0, result.output
        assert conn.run.await_args_list[-1].args[0] == "screen -S uniconn_abc123_0 -X kill"

    def test_kill_pool_all(self, cli_app, runner):
        """--pool-id --all убивает все сессии пула."""
        conn_cls, conn = make_connection_mock(
            run_side_effect=[
                make_result(stdout="screen\n"),      # resolve_backend('auto')
                make_result(stdout=SCREEN_LS_OUTPUT),  # screen -ls
                make_result(),                       # kill первой сессии
                make_result(),                       # kill второй сессии
            ]
        )

        with patch("uniconn.cli.Connection", conn_cls):
            result = runner.invoke(
                cli_app,
                ["bg-kill", "ssh://host", "--pool-id", "abc123", "--all", "--force"],
            )

        assert result.exit_code == 0, result.output
        kill_calls = [c.args[0] for c in conn.run.await_args_list[2:]]
        assert "screen -S uniconn_abc123_0 -X kill" in kill_calls
        assert "screen -S uniconn_abc123_1 -X kill" in kill_calls

    def test_requires_target(self, cli_app, runner):
        """Без --session-id и --pool-id --all команда завершается с ошибкой."""
        result = runner.invoke(cli_app, ["bg-kill", "ssh://host"])
        assert result.exit_code != 0

    def test_rejects_invalid_session_id(self, cli_app, runner):
        """bg-logs, bg-status и bg-kill отклоняют невалидные session_id, pool_id и backend, но принимают windows_job."""
        from uniconn.cli.cmd_diag import _build_diag_config
        from uniconn.exceptions import ConfigurationError

        res_logs = runner.invoke(cli_app, ["bg-logs", "ssh://host", "-s", "../etc/passwd"])
        assert res_logs.exit_code != 0
        res_kill = runner.invoke(cli_app, ["bg-kill", "ssh://host", "-s", "bad;id"])
        assert res_kill.exit_code != 0
        res_pool = runner.invoke(cli_app, ["bg-status", "ssh://host", "--pool-id", "../bad"])
        assert res_pool.exit_code != 0
        res_backend = runner.invoke(cli_app, ["bg-status", "ssh://host", "--backend", "invalid"])
        assert res_backend.exit_code != 0

        res_bad_fmt = runner.invoke(cli_app, ["diag", "local://", "--archive-format", "tar.zst", "-f", "json"])
        assert res_bad_fmt.exit_code != 0
        diag_base: dict[str, object] = {
            "config_file": None,
            "facts_file": None,
            "commands": None,
            "static_files": None,
            "streams": None,
            "mode": "auto",
            "watch_rules": None,
            "out_dir": "./diag",
            "archive_path": None,
            "sha256": False,
            "forward_to": None,
            "forward_remote_dir": None,
            "checkpoint_interval": None,
            "name_template": None,
            "no_pre_facts": False,
            "no_post_facts": False,
        }
        assert _build_diag_config(**diag_base, archive_format="tar").archive_format == "tar"
        assert _build_diag_config(**diag_base, archive_format="tgz").archive_format == "tgz"
        import pytest

        with pytest.raises(ConfigurationError, match="archive-format"):
            _build_diag_config(**diag_base, archive_format="tar.zst")

        from unittest.mock import AsyncMock

        from uniconn.background._backends import WindowsJobBackend

        conn_cls, win_conn = make_connection_mock(run_side_effect=[make_result(stdout="")])
        win_conn.transport_name = "winrm"
        with (
            patch("uniconn.cli.Connection", conn_cls),
            patch("uniconn.cli.cmd_bg.resolve_backend", new=AsyncMock(return_value=WindowsJobBackend())),
        ):
            res_win = runner.invoke(cli_app, ["bg-status", "winrm://host", "--backend", "windows_job"])
        assert "Invalid --backend" not in res_win.stderr
        assert res_win.exit_code == 0, res_win.stderr


def test_cli_flow_requires_name_when_multiple_flows(tmp_path) -> None:
    """resolve_flow_spec и flow list дедуплицируют алиасы/SyncFlow и игнорируют _private Flow."""
    import pytest

    from uniconn.cli.cmd_flow import resolve_flow_spec
    from uniconn.exceptions import ConfigurationError

    alias_file = tmp_path / "alias_flow.py"
    alias_file.write_text(
        "from uniconn.orchestration import Flow, task\n"
        "@task\n"
        "async def t1(ctx): return 1\n"
        "_internal = Flow(name='internal', tasks=[t1])\n"
        "f1 = Flow(name='solo', tasks=[t1])\n"
        "f_alias = f1\n"
        "f_sync = f1.to_sync()\n",
        encoding="utf-8",
    )
    assert resolve_flow_spec(str(alias_file)).name == "solo"

    flow_file = tmp_path / "multi_flows.py"
    flow_file.write_text(
        "from uniconn.orchestration import Flow, task\n"
        "@task\n"
        "async def t1(ctx): return 1\n"
        "f1 = Flow(name='alpha', tasks=[t1])\n"
        "f2 = Flow(name='beta', tasks=[t1])\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="Multiple Flow objects"):
        resolve_flow_spec(str(flow_file))
    resolved = resolve_flow_spec(f"{flow_file}:beta")
    assert resolved.name == "beta"
