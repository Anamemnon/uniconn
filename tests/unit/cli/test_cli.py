# tests/unit/cli/test_cli.py
"""Тесты для CLI интерфейса"""

from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest


@pytest.fixture
def mock_connection(mocker):
    """Фикстура для мока Connection в CLI"""
    from uniconn.result import Result

    conn = mocker.AsyncMock()
    conn.run = mocker.AsyncMock(
        return_value=Result(
            exit_code=0,
            stdout="Linux server 5.15.0 x86_64",
            stderr="",
            duration=0.5,
            command="uptime",
            timestamp=datetime.now(),
            host="server"
        )
    )
    conn.close = mocker.AsyncMock()
    conn._transport = mocker.AsyncMock()
    conn._transport.connect = mocker.AsyncMock()
    conn._transport.disconnect = mocker.AsyncMock()
    return conn


class TestCLIImports:
    """Тесты импортов CLI"""

    def test_cli_module_imports(self):
        """CLI модуль импортируется"""
        from uniconn import cli
        assert hasattr(cli, "main")

    def test_cli_deps_check(self):
        """check_cli_deps существует"""
        from uniconn.cli import check_cli_deps
        assert callable(check_cli_deps)


class TestCLIVersion:
    """Тесты команды version"""

    def test_version_exists(self):
        """__version__ определён"""
        from uniconn import __version__
        assert isinstance(__version__, str)
        assert len(__version__) > 0


class TestCLITransports:
    """Тесты команды transports"""

    def test_transport_loader_list(self):
        """TransportLoader.list_available возвращает список"""
        from uniconn.plugins._loader import TransportLoader
        # Должен вернуть список (может быть пустым без установленных extras)
        available = TransportLoader.list_available()
        assert isinstance(available, (list, set))


class TestCLIRun:
    """Тесты команды run"""

    @pytest.mark.asyncio
    async def test_run_command_success(self, mocker):
        """Успешное выполнение команды"""
        from uniconn.result import Result

        result_data = Result(
            exit_code=0,
            stdout="Linux server 5.15.0 x86_64",
            stderr="",
            duration=0.5,
            command="uptime",
            timestamp=datetime.now(),
            host="server"
        )

        mocker.patch(
            "uniconn.plugins._loader.TransportLoader.get",
            return_value=lambda config: mocker.AsyncMock(
                name="mock",
                is_connected=True,
                run=mocker.AsyncMock(return_value=result_data),
                connect=mocker.AsyncMock(),
                disconnect=mocker.AsyncMock(),
            )
        )

        from uniconn import Connection

        async with Connection.from_uri("ssh://user@host") as conn:
            result = await conn.run("uptime")

        assert result.exit_code == 0
        assert result.stdout == "Linux server 5.15.0 x86_64"


class TestCLIRunMulti:
    """Тесты команды run-multi"""

    @pytest.mark.asyncio
    async def test_run_multi_multiple_hosts(self, mocker):
        """Запуск на нескольких хостах"""
        from uniconn.result import Result

        def make_mock_conn(uri, *args, **kwargs):
            conn = mocker.AsyncMock()
            conn.run = mocker.AsyncMock(
                return_value=Result(
                    exit_code=0,
                    stdout=f"Result from {uri}",
                    stderr="",
                    duration=0.5,
                    command="test",
                    timestamp=datetime.now(),
                    host=uri
                )
            )
            conn.close = mocker.AsyncMock()
            conn._transport = mocker.AsyncMock()
            conn._transport.connect = mocker.AsyncMock()
            conn._transport.disconnect = mocker.AsyncMock()
            return conn

        mocker.patch(
            "uniconn.plugins._loader.TransportLoader.get",
            return_value=lambda config: mocker.AsyncMock(
                name="mock",
                is_connected=True,
                run=mocker.AsyncMock(
                    return_value=Result(
                        exit_code=0, stdout="ok", stderr="",
                        duration=0.5, command="test",
                        timestamp=datetime.now(), host="host"
                    )
                ),
                connect=mocker.AsyncMock(),
                disconnect=mocker.AsyncMock(),
            )
        )

        from uniconn.pool.connection_pool import ConnectionPool

        pool = ConnectionPool(["ssh://host1", "ssh://host2"])
        results = await pool.map("uptime")

        assert len(results) == 2


class TestCLIOutputFormats:
    """Тесты форматов вывода"""

    def test_json_format_structure(self):
        """JSON формат имеет правильную структуру"""
        import json

        from uniconn.result import Result

        result = Result(
            exit_code=0, stdout="ok", stderr="",
            duration=1.0, command="test",
            timestamp=datetime.now(), host="host"
        )

        output = {
            "host": "ssh://host",
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "duration": result.duration,
        }

        # Проверяем сериализуемость
        json_str = json.dumps(output)
        parsed = json.loads(json_str)
        assert parsed["exit_code"] == 0
        assert parsed["stdout"] == "ok"


class TestCLIBMC:
    """Тесты BMC команды"""

    @pytest.mark.asyncio
    async def test_bmc_power_status(self, mocker):
        """BMC статус питания"""
        from uniconn.result import Result

        mocker.patch(
            "uniconn.plugins._loader.TransportLoader.get",
            return_value=lambda config: mocker.AsyncMock(
                name="mock",
                is_connected=True,
                run=mocker.AsyncMock(
                    return_value=Result(
                        exit_code=0,
                        stdout="Power State: On",
                        stderr="",
                        duration=1.0,
                        command="power status",
                        timestamp=datetime.now(),
                        host="bmc"
                    )
                ),
                connect=mocker.AsyncMock(),
                disconnect=mocker.AsyncMock(),
            )
        )

        from uniconn import Connection

        async with Connection.from_uri("ipmi://admin:pass@bmc") as conn:
            result = await conn.run("power status")

        assert result.exit_code == 0
        assert "Power State" in result.stdout


class TestCLIShell:
    """Тесты интерактивной команды shell через ShellSession."""

    def test_cli_shell_uses_shell_session_execute(self):
        """Команда `uniconn shell` открывает ShellSession и вызывает execute()."""
        from unittest.mock import MagicMock

        from uniconn import cli
        from uniconn.cli import CliRunner
        from uniconn.result import Result

        app = cli.create_cli_app()

        session = MagicMock()
        session.execute = AsyncMock(
            side_effect=[
                Result(exit_code=0, stdout="", stderr="", duration=0.05, command="cd /tmp"),
                Result(exit_code=0, stdout="/tmp", stderr="", duration=0.05, command="pwd"),
            ]
        )
        session_cm = MagicMock()
        session_cm.__aenter__ = AsyncMock(return_value=session)
        session_cm.__aexit__ = AsyncMock(return_value=False)

        conn = MagicMock()
        conn.open_shell = AsyncMock(return_value=session_cm)
        conn_cm = MagicMock()
        conn_cm.__aenter__ = AsyncMock(return_value=conn)
        conn_cm.__aexit__ = AsyncMock(return_value=False)

        conn_cls = MagicMock()
        conn_cls.from_uri.return_value = conn_cm

        runner = CliRunner()
        with patch("uniconn.cli.Connection", conn_cls):
            res = runner.invoke(
                app,
                ["shell", "ssh://user@host"],
                input="cd /tmp\npwd\nexit\n",
            )

        assert res.exit_code == 0, res.output
        conn.open_shell.assert_awaited_once()
        assert session.execute.await_count == 2
        assert session.execute.await_args_list[0].args[0] == "cd /tmp"
        assert session.execute.await_args_list[1].args[0] == "pwd"
        assert "/tmp" in res.output

    def test_cli_global_log_options_and_version(self):
        """Глобальные флаги --log-level и --log-format работают через meta-приложение Cyclopts."""
        from uniconn import cli
        from uniconn.cli import CliRunner

        app = cli.create_cli_app()
        runner = CliRunner()
        res = runner.invoke(
            app,
            ["--log-level", "DEBUG", "--log-format", "json", "version"],
        )
        assert res.exit_code == 0, res.output
        assert "uniconn" in res.output


class TestCLISerialPorts:
    """Тесты команды serial-ports."""

    def test_cli_serial_ports_empty(self):
        """Команда serial-ports при отсутствии портов сообщает о ненахождении."""
        from uniconn import cli
        from uniconn.cli import CliRunner

        app = cli.create_cli_app()
        runner = CliRunner()
        with patch("uniconn.transports._serial.list_serial_ports", return_value=[]):
            res = runner.invoke(app, ["serial-ports"])
            assert res.exit_code == 0
            assert "No serial ports detected" in res.output

    def test_cli_serial_ports_table(self):
        """Команда serial-ports выводит таблицу с информацией о портах."""
        from uniconn import cli
        from uniconn.cli import CliRunner
        from uniconn.transports._serial import SerialPortInfo

        mock_ports = [
            SerialPortInfo(
                device="COM3",
                description="CP2102 USB to UART",
                vid=0x10C4,
                pid=0xEA60,
                manufacturer="Silicon Labs",
                serial_number="0001",
            )
        ]

        app = cli.create_cli_app()
        runner = CliRunner()
        with patch("uniconn.transports._serial.list_serial_ports", return_value=mock_ports):
            res = runner.invoke(app, ["serial-ports"])
            assert res.exit_code == 0
            assert "COM3" in res.output
            assert "10C4:EA60" in res.output
            assert "Silicon Labs" in res.output

    def test_cli_serial_ports_json(self):
        """Команда serial-ports --format json выводит валидный JSON."""
        import json

        from uniconn import cli
        from uniconn.cli import CliRunner
        from uniconn.transports._serial import SerialPortInfo

        mock_ports = [
            SerialPortInfo(
                device="/dev/ttyUSB0",
                description="FTDI USB Serial",
                vid=0x0403,
                pid=0x6001,
                manufacturer="FTDI",
                serial_number="FT12345",
            )
        ]

        app = cli.create_cli_app()
        runner = CliRunner()
        with patch("uniconn.transports._serial.list_serial_ports", return_value=mock_ports):
            res = runner.invoke(app, ["serial-ports", "--format", "json"])
            assert res.exit_code == 0
            parsed = json.loads(res.output)
            assert isinstance(parsed, list)
            assert len(parsed) == 1
            assert parsed[0]["device"] == "/dev/ttyUSB0"
            assert parsed[0]["vid"] == 0x0403
            assert parsed[0]["pid"] == 0x6001


def test_cli_sync_passes_archive_option(tmp_path: Path) -> None:
    """Команда `uniconn sync --archive` пробрасывает параметр archive в pool.files.sync_dir."""
    from unittest.mock import MagicMock

    from uniconn import cli
    from uniconn.cli import CliRunner
    from uniconn.result import SyncResult

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "a.txt").write_text("hi", encoding="utf-8")

    fake_pool = MagicMock()
    fake_pool.files = MagicMock()
    fake_pool.files.sync_dir = AsyncMock(
        return_value={"node1": SyncResult(uploaded=["a.txt"], bytes_transferred=2)}
    )

    app = cli.create_cli_app()
    runner = CliRunner()
    with patch("uniconn.cli.cmd_files.build_cli_pool", return_value=fake_pool):
        res = runner.invoke(
            app,
            ["sync", str(src_dir), "/var/www", "ssh://node1", "--archive", "tar.gz", "--format", "json"],
        )
    assert res.exit_code == 0, res.output
    fake_pool.files.sync_dir.assert_awaited_once()
    assert fake_pool.files.sync_dir.await_args.kwargs["archive"] == "tar.gz"

    # Недопустимое значение --archive не подменяется тихо на auto
    real_pool = MagicMock()
    real_pool.files = MagicMock()
    real_pool.files.sync_dir = AsyncMock(side_effect=ValueError("Unsupported archive mode: 'rar'"))
    with patch("uniconn.cli.cmd_files.build_cli_pool", return_value=real_pool):
        bad_res = runner.invoke(
            app,
            ["sync", str(src_dir), "/var/www", "ssh://node1", "--archive", "rar"],
        )
    assert bad_res.exit_code != 0
    assert real_pool.files.sync_dir.await_args.kwargs["archive"] == "rar"


def test_cli_shell_masks_uri_password_and_escapes_markup() -> None:
    """uniconn shell не печатает plaintext-пароль из URI в stdout и экранирует Rich markup."""
    from unittest.mock import MagicMock

    from uniconn import cli
    from uniconn.cli import CliRunner

    fake_session = AsyncMock()
    fake_session.__aenter__ = AsyncMock(return_value=fake_session)
    fake_session.__aexit__ = AsyncMock(return_value=None)

    fake_conn = MagicMock()
    fake_conn.__aenter__ = AsyncMock(return_value=fake_conn)
    fake_conn.__aexit__ = AsyncMock(return_value=None)
    fake_conn.open_shell = AsyncMock(return_value=fake_session)

    app = cli.create_cli_app()
    runner = CliRunner()
    with (
        patch("uniconn.cli.Connection.from_uri", return_value=fake_conn),
        patch("rich.console.Console.input", return_value="exit"),
    ):
        res = runner.invoke(app, ["shell", "ssh://admin:SUPER_SECRET_PW@[::1]:2222"])
    assert res.exit_code == 0, res.output
    assert "SUPER_SECRET_PW" not in res.output
    assert "***REDACTED***" in res.output

