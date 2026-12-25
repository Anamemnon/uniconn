# tests/unit/core/test_connection_methods.py
"""Тесты методов Connection: copy, from_dict, from_file, with_overrides"""

import json
import tempfile
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr

from uniconn.core.connection import Connection
from uniconn.result import Result


@pytest.fixture
def mock_transport_class(mocker):
    """Фикстура мок транспорта"""
    transport = mocker.AsyncMock()
    transport.name = "ssh"
    transport.is_connected = True
    transport.run = mocker.AsyncMock(
        return_value=Result(
            exit_code=0,
            stdout="ok",
            stderr="",
            duration=1.0,
            command="test",
            timestamp=datetime.now(),
            host="testhost",
        )
    )
    transport.connect = mocker.AsyncMock()
    transport.disconnect = mocker.AsyncMock()
    transport.stream = mocker.AsyncMock()
    transport.stream.return_value.__aiter__.return_value = iter(["line1"])

    transport_cls = MagicMock(return_value=transport)
    with patch(
        "uniconn.plugins._loader.TransportLoader.get",
        return_value=transport_cls,
    ):
        yield transport_cls, transport


class TestFromDict:
    """Тесты from_dict"""

    def test_from_dict_basic(self, mock_transport_class):
        """Создание из словаря"""
        _, _transport = mock_transport_class

        conn = Connection.from_dict({
            "transport": "ssh",
            "host": "example.com",
            "username": "admin",
            "timeout": 60,
        })

        assert conn.config.transport == "ssh"
        assert conn.config.host == "example.com"
        assert conn.config.username == "admin"
        assert conn.config.timeout == 60

    def test_from_dict_with_password(self, mock_transport_class):
        """Создание с паролем"""
        _, _transport = mock_transport_class

        conn = Connection.from_dict({
            "transport": "ssh",
            "host": "example.com",
            "username": "admin",
            "password": SecretStr("secret123"),
        })

        assert conn.config.password.get_secret_value() == "secret123"

    def test_from_dict_with_retry(self, mock_transport_class):
        """Создание с кастомным retry_attempts"""
        _, _transport = mock_transport_class

        conn = Connection.from_dict(
            {"transport": "ssh", "host": "example.com"},
            retry_attempts=5,
        )

        assert conn._retry_attempts == 5

    def test_from_dict_with_logger(self, mock_transport_class):
        """Создание с кастомным логером"""
        import logging
        _, _transport = mock_transport_class

        my_logger = logging.getLogger("my_test")
        conn = Connection.from_dict(
            {"transport": "ssh", "host": "example.com"},
            logger=my_logger,
        )

        assert conn._logger is my_logger


class TestFromFile:
    """Тесты from_file"""

    def test_from_json_file(self, mock_transport_class):
        """Загрузка из JSON файла"""
        _, _transport = mock_transport_class

        data = [
            {"transport": "ssh", "host": "node1"},
            {"transport": "ssh", "host": "node2", "username": "admin"},
        ]

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump(data, f)
            f.flush()
            conns = Connection.from_file(f.name)

        assert len(conns) == 2
        assert conns[0].config.host == "node1"
        assert conns[1].config.host == "node2"

    def test_from_yaml_file(self, mock_transport_class):
        """Загрузка из YAML файла"""
        _, _transport = mock_transport_class

        pytest.importorskip("yaml")

        content = """
- transport: ssh
  host: node1
- transport: ssh
  host: node2
  username: admin
"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", delete=False, encoding="utf-8"
        ) as f:
            f.write(content)
            f.flush()
            conns = Connection.from_file(f.name)

        assert len(conns) == 2
        assert conns[0].config.host == "node1"

    def test_from_yml_file(self, mock_transport_class):
        """Загрузка из .yml файла"""
        _, _transport = mock_transport_class

        pytest.importorskip("yaml")

        content = "- transport: ssh\n  host: server1\n"
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yml", delete=False, encoding="utf-8"
        ) as f:
            f.write(content)
            f.flush()
            conns = Connection.from_file(f.name)

        assert len(conns) == 1
        assert conns[0].config.host == "server1"

    def test_from_single_object_json(self, mock_transport_class):
        """Загрузка одиночного объекта из JSON"""
        _, _transport = mock_transport_class

        data = {"transport": "ssh", "host": "single"}

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump(data, f)
            f.flush()
            conns = Connection.from_file(f.name)

        assert len(conns) == 1
        assert conns[0].config.host == "single"

    def test_from_unsupported_format(self, mock_transport_class):
        """Неподдерживаемый формат файла"""
        _, _ = mock_transport_class

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".xml", delete=False
        ) as f:
            f.write("<data/>")
            f.flush()

            with pytest.raises(ValueError, match="Unsupported file format"):
                Connection.from_file(f.name)


class TestCopy:
    """Тесты copy"""

    def test_copy_basic(self, mock_transport_class):
        """Базовое копирование"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@original-host")
        copied = original.copy()

        assert copied.config.host == "original-host"
        assert copied.config.transport == original.config.transport
        assert copied._retry_attempts == original._retry_attempts

    def test_copy_change_host(self, mock_transport_class):
        """Копирование с изменением хоста"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@prod-server")
        dev = original.copy(host="dev-server")

        assert dev.config.host == "dev-server"
        assert dev.config.username == "admin"

    def test_copy_change_username(self, mock_transport_class):
        """Копирование с изменением username"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@server")
        copied = original.copy(username="root")

        assert copied.config.username == "root"
        assert copied.config.host == "server"

    def test_copy_change_timeout(self, mock_transport_class):
        """Копирование с изменением таймаута"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@server")
        copied = original.copy(timeout=120)

        assert copied.config.timeout == 120
        assert original.config.timeout == 30  # оригинал не изменён

    def test_copy_with_password_string(self, mock_transport_class):
        """Копирование с паролем как строка"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@server")
        copied = original.copy(password="newpass")

        assert copied.config.password.get_secret_value() == "newpass"

    def test_copy_with_secretstr_password(self, mock_transport_class):
        """Копирование с паролем как SecretStr"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@server")
        copied = original.copy(password=SecretStr("secret"))

        assert copied.config.password.get_secret_value() == "secret"

    def test_copy_preserves_original(self, mock_transport_class):
        """Оригинал не изменяется при копировании"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@original")
        _ = original.copy(host="changed", timeout=100)

        assert original.config.host == "original"
        assert original.config.timeout == 30

    def test_copy_change_retry_attempts(self, mock_transport_class):
        """Копирование с изменением retry_attempts"""
        _, _ = mock_transport_class

        original = Connection.from_uri(
            "ssh://admin@server", retry_attempts=3
        )
        copied = original.copy(retry_attempts=10)

        assert copied._retry_attempts == 10
        assert original._retry_attempts == 3

    def test_copy_with_options(self, mock_transport_class):
        """Копирование с изменением options"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@server")
        copied = original.copy(options={"compress": True})

        assert copied.config.options == {"compress": True}

    def test_copy_with_port(self, mock_transport_class):
        """Копирование с изменением порта"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@server:22")
        copied = original.copy(port=2222)

        assert copied.config.port == 2222
        assert original.config.port == 22


class TestWithOverrides:
    """Тесты with_overrides"""

    def test_overrides_host(self, mock_transport_class):
        """Переопределение хоста"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@prod")
        overridden = original.with_overrides(host="staging")

        assert overridden.config.host == "staging"

    def test_overrides_multiple(self, mock_transport_class):
        """Переопределение нескольких параметров"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@prod:22")
        overridden = original.with_overrides(
            host="dev",
            timeout=120,
            options={"compress": True},
        )

        assert overridden.config.host == "dev"
        assert overridden.config.timeout == 120
        assert overridden.config.options == {"compress": True}

    def test_overrides_preserves_original(self, mock_transport_class):
        """Оригинал не изменяется"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@prod")
        _ = original.with_overrides(host="other")

        assert original.config.host == "prod"

    def test_overrides_empty(self, mock_transport_class):
        """Переопределение без параметров"""
        _, _ = mock_transport_class

        original = Connection.from_uri("ssh://admin@prod")
        cloned = original.with_overrides()

        assert cloned.config.host == "prod"


@pytest.mark.asyncio
async def test_ping_single_and_pool_async_and_sync() -> None:
    """Проверить измерение задержки ping() на одиночном подключении и пуле."""
    from unittest.mock import AsyncMock

    from uniconn import ConnectionPool, PingResult
    from uniconn.exceptions import ConnectionError as UniconnConnectionError

    async with Connection.from_uri("local://") as conn:
        pr = await conn.ping()
        assert isinstance(pr, PingResult)
        assert pr.alive is True
        assert bool(pr) is True
        assert pr.latency_ms >= 0.0
        assert pr.transport == "local"
        assert pr.to_dict()["alive"] is True

    dead_conn = Connection.from_uri("local://?host=dead-host")
    dead_conn._transport.ping = AsyncMock(side_effect=UniconnConnectionError("Host unreachable"))  # type: ignore[method-assign]
    dead_pr = await dead_conn.ping()
    assert dead_pr.alive is False
    assert bool(dead_pr) is False
    assert "Host unreachable" in (dead_pr.error or "")

    import asyncio

    def _check_sync_ping() -> None:
        with Connection.from_uri("local://").to_sync() as sync_conn:
            assert sync_conn.rate_limiter is None
            assert sync_conn.circuit_breaker is None
            sync_pr = sync_conn.ping()
            assert sync_pr.alive is True

        pool = ConnectionPool(["local://?host=n1", "local://?host=n2"], rate_limit=100.0)
        with pool.to_sync() as sync_pool:
            assert sync_pool.rate_limiter is not None
            ping_map = sync_pool.ping()
            assert len(ping_map) == 2
            assert all(item.alive for item in ping_map.values())

    await asyncio.to_thread(_check_sync_ping)


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_run_script_uploads_executes_and_cleans_up(tmp_path) -> None:
    """Проверить загрузку, исполнение с аргументами/окружением и очистку скрипта."""
    import asyncio
    from pathlib import Path

    from uniconn import ConnectionPool

    script = tmp_path / "test_worker.sh"
    script.write_text(
        '#!/bin/sh\necho "ARG1=$1 ARG2=$2 ENV_VAL=$CUSTOM_VAR SCRIPT_PATH=$0"\n',
        encoding="utf-8",
    )

    async with Connection.from_uri("local://") as conn:
        res = await conn.run_script(
            script,
            args=["hello", "world"],
            env={"CUSTOM_VAR": "uniconn_script"},
        )
        assert res.ok is True
        assert "ARG1=hello ARG2=world ENV_VAL=uniconn_script" in res.text
        remote_script_path = res.text.split("SCRIPT_PATH=")[-1].strip()
        assert not Path(remote_script_path).exists()

    py_script = tmp_path / "calc.py"
    py_script.write_text("import sys; print('SUM=' + str(int(sys.argv[1]) + int(sys.argv[2])))\n")

    def _check_sync_pool_run_script() -> None:
        pool = ConnectionPool(["local://?host=h1", "local://?host=h2"])
        with pool.to_sync() as sync_pool:
            res_map = sync_pool.run_script(py_script, args=["15", "27"], interpreter="python3")
            assert len(res_map) == 2
            assert all(r.text == "SUM=42" for r in res_map.values())

    await asyncio.to_thread(_check_sync_pool_run_script)

    with pytest.raises(FileNotFoundError):
        async with Connection.from_uri("local://") as conn:
            await conn.run_script(tmp_path / "missing_file.sh")


@pytest.mark.asyncio
async def test_from_dict_hooks_and_clone_isolates_options_and_hitl() -> None:
    """from_dict принимает хуки before_run/after_run, а copy() изолирует options и перепривязывает HITL."""
    from uniconn.core.pipeline import HITLApprovalMiddleware
    from uniconn.mcp.models import HITLPolicy

    events: list[str] = []
    conn = Connection.from_dict(
        {"transport": "local", "host": "localhost", "options": {"env": "stage"}},
        before_run=[lambda cmd, host, kw: events.append(f"before:{cmd}")],
        after_run=[lambda res: events.append(f"after:{res.command}:{res._dry_run}")],
    )
    hitl = HITLApprovalMiddleware(conn, policy=HITLPolicy(enabled=False), is_production=True).attach(conn)
    assert hitl._conn is conn

    res = await conn.run("echo hook-test", dry_run=True)
    assert res.ok
    assert events == ["before:echo hook-test", "after:echo hook-test:True"]

    cloned = conn.copy(host="cloned-host")
    cloned.config.options["env"] = "prod"
    assert conn.config.options["env"] == "stage"

    cloned_hitl = [m for m in cloned.pipeline.middlewares if isinstance(m, HITLApprovalMiddleware)]
    assert len(cloned_hitl) == 1
    assert cloned_hitl[0] is not hitl
    assert cloned_hitl[0]._conn is cloned
    await conn.close()
    await cloned.close()
