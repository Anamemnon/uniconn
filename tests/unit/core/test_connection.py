# tests/unit/core/test_connection.py
import sys
from datetime import datetime
from pathlib import Path
from shlex import quote
from typing import Any
from unittest.mock import MagicMock

import pytest

from uniconn import Connection
from uniconn.core.pipeline import format_command
from uniconn.result import Result


@pytest.mark.asyncio
async def test_connection_run(mock_transport, mocker):
    """Тест выполнения команды"""
    # Патчим загрузчик транспортов
    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )

    conn = Connection.from_uri("ssh://user@host")
    result = await conn.run("uptime")

    assert result.exit_code == 0
    assert result.stdout == "ok"
    mock_transport.run.assert_called_once()

@pytest.mark.asyncio
async def test_connection_context_manager(mock_transport, mocker):
    """Тест контекстного менеджера"""
    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )

    async with Connection.from_uri("ssh://user@host") as conn:
        await conn.run("test")

    mock_transport.connect.assert_called_once()
    mock_transport.disconnect.assert_called_once()

@pytest.mark.asyncio
async def test_connection_retry_on_failure(mock_transport, mocker):
    """Тест retry механизма"""
    from uniconn.exceptions import ConnectionError

    call_count = 0

    async def flaky_run(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            raise ConnectionError("Temporary failure")
        return Result(
            exit_code=0, stdout="ok", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )

    mock_transport.run = flaky_run

    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )
    # Убираем экспоненциальную задержку между попытками,
    # чтобы тест не ждал реальные секунды backoff'а
    from tenacity import wait_none
    mocker.patch(
        'uniconn.core.connection.wait_exponential_jitter',
        return_value=wait_none()
    )

    conn = Connection.from_uri("ssh://user@host", retry_attempts=3)
    result = await conn.run("test")

    assert result.exit_code == 0
    assert call_count == 3

def test_sync_connection_wrapper(mocker):
    """Тест синхронной обертки"""
    from uniconn.sync.connection import SyncConnection

    mock_async_conn = mocker.AsyncMock()
    mock_async_conn.run = mocker.AsyncMock(
        return_value=Result(
            exit_code=0, stdout="ok", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )
    )

    sync_conn = SyncConnection(mock_async_conn)
    result = sync_conn.run("test")

    assert result.exit_code == 0
    mock_async_conn.run.assert_called_once()

@pytest.mark.asyncio
async def test_run_commands_success(mock_transport, mocker):
    """Все команды выполняются последовательно и в порядке списка."""
    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )

    async def run_side_effect(command, **kwargs):
        return Result(
            exit_code=0, stdout=f"out:{command}", stderr="",
            duration=1.0, command=command, timestamp=datetime.now()
        )

    mock_transport.run = mocker.AsyncMock(side_effect=run_side_effect)

    conn = Connection.from_uri("ssh://user@host")
    results = await conn.run_commands(["cmd1", "cmd2", "cmd3"])

    assert [r.command for r in results] == ["cmd1", "cmd2", "cmd3"]
    assert [r.stdout for r in results] == ["out:cmd1", "out:cmd2", "out:cmd3"]
    assert mock_transport.run.call_count == 3

@pytest.mark.asyncio
async def test_run_commands_stop_on_error(mock_transport, mocker):
    """При stop_on_error=True выполнение прерывается на первой ошибке."""
    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )

    async def run_side_effect(command, **kwargs):
        exit_code = 1 if command == "bad" else 0
        return Result(
            exit_code=exit_code, stdout="", stderr="",
            duration=1.0, command=command, timestamp=datetime.now()
        )

    mock_transport.run = mocker.AsyncMock(side_effect=run_side_effect)

    conn = Connection.from_uri("ssh://user@host")
    results = await conn.run_commands(["ok1", "bad", "ok2"])

    # "ok2" не должна выполняться
    assert [r.command for r in results] == ["ok1", "bad"]
    assert mock_transport.run.call_count == 2

@pytest.mark.asyncio
async def test_run_commands_continue_on_error(mock_transport, mocker):
    """При stop_on_error=False выполняются все команды."""
    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )

    async def run_side_effect(command, **kwargs):
        exit_code = 1 if command == "bad" else 0
        return Result(
            exit_code=exit_code, stdout="", stderr="",
            duration=1.0, command=command, timestamp=datetime.now()
        )

    mock_transport.run = mocker.AsyncMock(side_effect=run_side_effect)

    conn = Connection.from_uri("ssh://user@host")
    results = await conn.run_commands(["ok1", "bad", "ok2"], stop_on_error=False)

    assert [r.exit_code for r in results] == [0, 1, 0]
    assert mock_transport.run.call_count == 3

@pytest.mark.asyncio
async def test_run_commands_empty_list(mock_transport, mocker):
    """Пустой список команд — пустой результат без вызовов транспорта."""
    mocker.patch(
        'uniconn.plugins._loader.TransportLoader.get',
        return_value=lambda config: mock_transport
    )

    conn = Connection.from_uri("ssh://user@host")
    results = await conn.run_commands([])

    assert results == []
    mock_transport.run.assert_not_called()

def test_sync_run_commands(mocker):
    """Тест синхронной обертки run_commands."""
    from uniconn.sync.connection import SyncConnection

    mock_async_conn = mocker.AsyncMock()
    mock_async_conn.run_commands = mocker.AsyncMock(
        return_value=[
            Result(
                exit_code=0, stdout="ok", stderr="",
                duration=1.0, command="test", timestamp=datetime.now()
            )
        ]
    )

    sync_conn = SyncConnection(mock_async_conn)
    results = sync_conn.run_commands(["test"])

    assert len(results) == 1
    assert results[0].exit_code == 0
    mock_async_conn.run_commands.assert_called_once()


@pytest.mark.asyncio
async def test_connection_local_factory():
    """Тест фабрики Connection.local()."""
    conn = Connection.local(timeout=15.0)
    assert conn.config.transport == "local"
    assert conn.config.host == "localhost"
    assert conn.config.timeout == 15.0

    async with conn as c:
        res = await c.run("echo uniconn_local_test")
        assert res.exit_code == 0
        assert "uniconn_local_test" in res.stdout


def test_sync_connection_local_factory():
    """Тест фабрики SyncConnection.local()."""
    from uniconn import SyncConnection

    conn = SyncConnection.local(timeout=15.0)
    assert conn.config.transport == "local"
    assert conn.config.host == "localhost"
    assert conn.config.timeout == 15.0

    with conn as c:
        res = c.run("echo sync_local_test")
        assert res.exit_code == 0
        assert "sync_local_test" in res.stdout


@pytest.mark.asyncio
async def test_local_exists_mkdir_and_temp_dir():
    """exists(), mkdir() и temp_dir() работают локально и учитывают conn.cd()."""
    async with Connection.from_uri("local://") as conn:
        async with conn.temp_dir(prefix="uniconn_tmp_") as tmp:
            tmp_path = Path(tmp)
            assert tmp_path.is_dir()
            assert await conn.files.exists(tmp) is True

            async with conn.cd(tmp):
                assert await conn.files.exists("nested/sub") is False
                await conn.files.mkdir("nested/sub", mode=0o755)
                assert await conn.files.exists("nested/sub") is True

                await conn.files.write_file("nested/sub/hello.txt", "world")
                assert await conn.files.exists("nested/sub/hello.txt") is True
                assert await conn.files.read_file("nested/sub/hello.txt") == "world"

        # После выхода из async with conn.temp_dir() директория удалена
        assert not tmp_path.exists()
        assert await conn.files.exists(tmp) is False


def test_format_command_and_quote() -> None:
    """Функция format_command безопасно экранирует аргументы через shlex.join / shlex.quote."""
    escaped = quote("hello world; rm -rf /")
    assert escaped == "'hello world; rm -rf /'"
    assert format_command(["echo", "hello world; rm -rf /"]) == "echo 'hello world; rm -rf /'"


@pytest.mark.asyncio
async def test_connection_run_list_command_local() -> None:
    """Connection.run() принимает список аргументов и безопасно экранирует спецсимволы."""
    async with Connection.from_uri("local://") as conn:
        res = await conn.run(
            [sys.executable, "-c", "import sys; print(sys.argv[1])", "arg with spaces & $HOME"]
        )
        assert res.ok
        assert res.stdout.strip() == "arg with spaces & $HOME"


@pytest.mark.asyncio
async def test_connection_run_commands_mixed_str_and_list() -> None:
    """Connection.run_commands() поддерживает смешанный список строк и Sequence[str]."""
    async with Connection.from_uri("local://") as conn:
        results = await conn.run_commands([
            ["echo", "first item"],
            "echo second item",
            ("echo", "third item with spaces"),
        ])
        assert len(results) == 3
        assert results[0].stdout.strip() == "first item"
        assert results[1].stdout.strip() == "second item"
        assert results[2].stdout.strip() == "third item with spaces"


@pytest.mark.asyncio
async def test_connection_stream_list_command() -> None:
    """Connection.stream() принимает команду в виде списка аргументов."""
    async with Connection.from_uri("local://") as conn:
        lines = []
        async for line in conn.stream([sys.executable, "-c", "print('line 1'); print('line 2')"]):
            lines.append(line.strip())
        assert lines == ["line 1", "line 2"]


@pytest.mark.asyncio
async def test_connection_and_sync_run_with_input() -> None:
    """Connection.run() и SyncConnection.run() пробрасывают input в транспорт."""
    async with Connection.from_uri("local://") as conn:
        res = await conn.run(["cat"], input="async stdin payload")
        assert res.ok
        assert res.stdout == "async stdin payload"

    import asyncio

    def _check_sync_input() -> None:
        with Connection.from_uri("local://").to_sync() as sync_conn:
            res_sync = sync_conn.run(["cat"], input="sync stdin payload")
            assert res_sync.ok
            assert res_sync.stdout == "sync stdin payload"

    await asyncio.to_thread(_check_sync_input)


class TestLazyDomainServices:
    """Проверка ленивой инициализации доменных сервисов Connection и поддержки явного присваивания."""

    def test_services_are_lazily_initialized_replaceable_and_deletable(self) -> None:
        conn = Connection.local()

        for cache_key in ("_files_service", "_state_service", "_tunnels_service", "_net_service", "_python_worker_inst"):
            assert cache_key not in conn.__dict__

        files_svc = conn.files
        assert conn.__dict__["_files_service"] is files_svc
        assert conn.files is files_svc

        state_svc = conn.state
        assert conn.__dict__["_state_service"] is state_svc
        assert conn.state is state_svc

        tunnels_svc = conn.tunnels
        assert conn.__dict__["_tunnels_service"] is tunnels_svc

        net_svc = conn.net
        assert conn.__dict__["_net_service"] is net_svc

        custom_files = MagicMock()
        conn.files = custom_files
        assert conn.files is custom_files

        del conn.files
        assert "_files_service" not in conn.__dict__
        assert conn.files is not custom_files

        conn._python_worker = None  # type: ignore[assignment]
        assert conn._python_worker is None


@pytest.mark.asyncio
async def test_connection_domain_services_and_sync_parity(tmp_path: Path) -> None:
    """Проверка доменных сервисов conn.files, conn.state, conn.tunnels и их Sync-аналогов."""
    from uniconn import (
        CommandPipeline,
        FileOperationsService,
        StateManagementService,
        SyncFileOperationsService,
        SyncStateManagementService,
        SyncTunnelService,
        TunnelService,
    )

    conn = Connection.from_uri("local://localhost")
    assert isinstance(conn.files, FileOperationsService)
    assert isinstance(conn.state, StateManagementService)
    assert isinstance(conn.tunnels, TunnelService)
    assert isinstance(conn.pipeline, CommandPipeline)

    sync_conn = conn.to_sync()
    assert isinstance(sync_conn.files, SyncFileOperationsService)
    assert isinstance(sync_conn.state, SyncStateManagementService)
    assert isinstance(sync_conn.tunnels, SyncTunnelService)

    test_file = tmp_path / "service_test.txt"

    import asyncio

    def _check_sync_services() -> None:
        with sync_conn:
            sync_conn.files.write_file(str(test_file), "domain-service-ok")
            assert sync_conn.files.exists(str(test_file))
            content = sync_conn.files.read_file(str(test_file))
            assert content == "domain-service-ok"

            facts = sync_conn.state.gather_facts()
            assert facts.os_family != ""

    await asyncio.to_thread(_check_sync_services)


def test_cached_facts_access_does_not_instantiate_facts_collector() -> None:
    """Доступ к _cached_facts при автодиагностике не создаёт ленивый _facts_collector_inst."""
    from uniconn.core.auto_diagnostics import resolve_diagnostic_strategy

    conn = Connection.local()
    assert conn._cached_facts is None
    conn._cached_facts = None
    _ = resolve_diagnostic_strategy(conn)
    assert "_facts_collector_inst" not in conn.__dict__


class _DummyObserver:
    """Тестовый наблюдатель сквозных операций для проверки цепочки вызовов."""

    def __init__(self, tag: str, log: list[str]) -> None:
        self.tag = tag
        self.log = log

    async def observe_stream(self, conn: object, command: object, raw_gen: Any):
        self.log.append(f"{self.tag}:stream:start")
        async for line in raw_gen:
            yield line
        self.log.append(f"{self.tag}:stream:end")

    async def observe_open_shell(self, conn: object, raw_fn: Any, *args: object, **kwargs: object) -> Any:
        self.log.append(f"{self.tag}:open_shell:before")
        res = await raw_fn(*args, **kwargs)
        self.log.append(f"{self.tag}:open_shell:after")
        return res

    async def observe_upload(
        self,
        conn: object,
        raw_fn: Any,
        local_path: str | Path,
        remote_path: str | Path,
        recurse: bool = False,
        **kwargs: object,
    ) -> None:
        self.log.append(f"{self.tag}:upload:before")
        await raw_fn(local_path, remote_path, recurse=recurse, **kwargs)
        self.log.append(f"{self.tag}:upload:after")

    async def observe_download(
        self,
        conn: object,
        raw_fn: Any,
        remote_path: str | Path,
        local_path: str | Path,
        recurse: bool = False,
        **kwargs: object,
    ) -> None:
        self.log.append(f"{self.tag}:download:before")
        await raw_fn(remote_path, local_path, recurse=recurse, **kwargs)
        self.log.append(f"{self.tag}:download:after")

    async def observe_read_file(
        self,
        conn: object,
        raw_fn: Any,
        remote_path: str | Path,
        encoding: str | None = "utf-8",
    ) -> str | bytes:
        self.log.append(f"{self.tag}:read_file:before")
        res = await raw_fn(remote_path, encoding=encoding)
        self.log.append(f"{self.tag}:read_file:after")
        return res

    async def observe_write_file(
        self,
        conn: object,
        raw_fn: Any,
        remote_path: str | Path,
        content: str | bytes,
        mode: int | None = None,
        encoding: str = "utf-8",
    ) -> None:
        self.log.append(f"{self.tag}:write_file:before")
        await raw_fn(remote_path, content, mode=mode, encoding=encoding)
        self.log.append(f"{self.tag}:write_file:after")

    async def observe_sync_dir(self, conn: object, raw_fn: Any, **kwargs: object) -> Any:
        self.log.append(f"{self.tag}:sync_dir:before")
        res = await raw_fn(**kwargs)
        self.log.append(f"{self.tag}:sync_dir:after")
        return res

    async def observe_shell_execute(
        self,
        conn: object,
        raw_fn: Any,
        command: object,
        timeout: float | None = None,
    ) -> Result:
        self.log.append(f"{self.tag}:shell_execute:before")
        res = await raw_fn(command, timeout=timeout)
        self.log.append(f"{self.tag}:shell_execute:after")
        return res

    async def observe_shell_expect(self, conn: object, raw_fn: Any, **kwargs: object) -> Result:
        self.log.append(f"{self.tag}:shell_expect:before")
        res = await raw_fn(**kwargs)
        self.log.append(f"{self.tag}:shell_expect:after")
        return res


@pytest.mark.asyncio
async def test_multiple_operation_observers_are_chained(tmp_path: Path) -> None:
    """Все зарегистрированные OperationObserver вызываются последовательно по цепочке."""
    events: list[str] = []
    obs1 = _DummyObserver("obs1", events)
    obs2 = _DummyObserver("obs2", events)

    conn = Connection.from_uri("local://")
    conn.add_operation_observer(obs1)
    conn.add_operation_observer(obs2)

    f = tmp_path / "chained.txt"
    await conn.files.write_file(f, "hello")
    content = await conn.files.read_file(f)
    assert content == "hello"

    assert events == [
        "obs1:write_file:before",
        "obs2:write_file:before",
        "obs2:write_file:after",
        "obs1:write_file:after",
        "obs1:read_file:before",
        "obs2:read_file:before",
        "obs2:read_file:after",
        "obs1:read_file:after",
    ]
    await conn.close()


@pytest.mark.asyncio
async def test_connection_copy_preserves_observers_retry_zero_and_middlewares() -> None:
    """Connection.copy() сохраняет retry_attempts=0, OtelTracingHook и пользовательские Middleware."""
    from uniconn import InMemoryTracer, otel_tracing_hook
    from uniconn.core.pipeline import CommandRequest, NextHandler

    tracer = InMemoryTracer()
    hook = otel_tracing_hook(tracer=tracer)
    custom_mw_calls: list[str] = []

    class _CustomMiddleware:
        async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
            custom_mw_calls.append(request.command)
            return await call_next(request)

    conn = Connection.from_uri("local://", retry_attempts=3)
    hook.attach(conn)
    conn.pipeline.add_middleware(_CustomMiddleware())

    cloned = conn.copy(retry_attempts=0)
    assert cloned.retry_attempts == 0
    assert hook in cloned.operation_observers

    res = await cloned.run("echo copy_ok")
    assert res.ok
    assert custom_mw_calls == ["echo copy_ok"]
    assert any(s.name == "uniconn.run" for s in tracer.spans)
    await cloned.close()


@pytest.mark.asyncio
async def test_using_observer_cleanup_and_connection_guards() -> None:
    """using_observer очищает наблюдатель даже при ошибке, а свойство dry_run заменяет удалённое is_dry_run."""
    from uniconn import InMemoryTracer, otel_tracing_hook

    conn = Connection.from_uri("local://")
    tracer = InMemoryTracer()
    obs = otel_tracing_hook(tracer=tracer)
    async with conn.using_observer(obs):
        assert obs in conn.operation_observers
    assert obs not in conn.operation_observers

    with pytest.raises(RuntimeError, match="boom"):
        with conn.using_observer(obs):
            assert obs in conn.operation_observers
            raise RuntimeError("boom")
    assert obs not in conn.operation_observers

    conn.remove_operation_observer(obs)

    sync_conn = conn.to_sync().with_overrides(dry_run=True)
    with sync_conn.using_observer(obs):
        assert obs in sync_conn.operation_observers
    assert obs not in sync_conn.operation_observers

    assert conn.dry_run is False
    assert sync_conn.dry_run is True
    assert not hasattr(conn, "is_dry_run")
    assert not hasattr(sync_conn, "is_dry_run")

    sync_conn.close()
    await conn.close()

