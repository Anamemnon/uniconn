"""Тесты новой модульной архитектуры, доменных сервисов, пайплайна и протоколов возможностей."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any

import pytest

from uniconn import (
    CapabilityNotSupportedError,
    CommandMiddleware,
    CommandPipeline,
    CommandRequest,
    CommandTransport,
    Connection,
    ConnectionConfig,
    EventLoopPortal,
    FileCapableTransport,
    FileOperationsService,
    InventoryLoader,
    OpenSSHConfigParser,
    PosixMarkerProtocol,
    Result,
    ShellCapableTransport,
    StateManagementService,
    SyncContextBridge,
    SyncFileOperationsService,
    SyncStateManagementService,
    SyncTunnelService,
    TemplateEngine,
    TunnelCapableTransport,
    TunnelService,
    require_capability,
    supports_capability,
)
from uniconn.services.provisioning import (
    AptStrategy,
    PackageManagerStrategy,
    ServiceManagerStrategy,
    SystemdStrategy,
)
from uniconn.transports._local import LocalTransport
from uniconn.transports._serial import SerialTransport
from uniconn.transports._ssh import SSHTransport
from uniconn.transports._telnet import TelnetTransport

if TYPE_CHECKING:
    from pathlib import Path


class DummyTransport:
    """Минимальный транспорт только с поддержкой команд (CommandTransport)."""

    name = "dummy"

    def __init__(self) -> None:
        """Инициализировать минимальный транспорт."""
        self._connected = False

    @property
    def is_connected(self) -> bool:
        """Статус подключения."""
        return self._connected

    async def connect(self) -> None:
        """Установить подключение."""
        self._connected = True

    async def disconnect(self) -> None:
        """Закрыть подключение."""
        self._connected = False

    async def run(self, command: str, timeout: float | None = None, **kwargs: Any) -> Result:
        """Выполнить команду."""
        _ = (timeout, kwargs)
        return Result(command=command, stdout="ok\n", stderr="", exit_code=0, duration=0.01)

    async def stream(self, command: str, timeout: float | None = None, **kwargs: Any) -> AsyncIterator[str]:
        """Потоковый вывод."""
        _ = (command, timeout, kwargs)
        yield "ok"

    async def ping(self, timeout: float | None = None) -> bool:
        """Проверка связи."""
        _ = timeout
        return self._connected


class CustomHeaderMiddleware:
    """Тестовый middleware, модифицирующий команду и результат."""

    def __init__(self, tag: str) -> None:
        """Инициализировать middleware с префиксным тегом."""
        self.tag = tag
        self.calls: list[str] = []

    async def __call__(self, request: CommandRequest, call_next: Any) -> Result:
        """Добавить запись о вызове и модифицировать stdout результата."""
        self.calls.append(request.command)
        res = await call_next(request)
        return Result(
            command=res.command,
            stdout=f"[{self.tag}] {res.stdout}",
            stderr=res.stderr,
            exit_code=res.exit_code,
            duration=res.duration,
            host=res.host,
        )


def test_capability_protocols_runtime_check() -> None:
    """Проверка соответствия транспортов протоколам возможностей (ISP)."""
    local = LocalTransport(ConnectionConfig(transport="local"))
    ssh = SSHTransport(ConnectionConfig(transport="ssh", host="example.com"))
    telnet = TelnetTransport(ConnectionConfig(transport="telnet", host="example.com"))
    serial = SerialTransport(ConnectionConfig.from_uri("serial:///dev/ttyUSB0"))
    dummy = DummyTransport()

    assert supports_capability(local, CommandTransport)
    assert supports_capability(local, FileCapableTransport)
    assert supports_capability(local, ShellCapableTransport)
    assert not supports_capability(local, TunnelCapableTransport)

    assert supports_capability(ssh, CommandTransport)
    assert supports_capability(ssh, FileCapableTransport)
    assert supports_capability(ssh, ShellCapableTransport)
    assert supports_capability(ssh, TunnelCapableTransport)

    assert supports_capability(telnet, CommandTransport)
    assert supports_capability(telnet, ShellCapableTransport)
    assert not supports_capability(telnet, FileCapableTransport)
    assert not supports_capability(telnet, TunnelCapableTransport)

    assert supports_capability(serial, CommandTransport)
    assert supports_capability(serial, ShellCapableTransport)
    assert not supports_capability(serial, FileCapableTransport)
    assert not supports_capability(serial, TunnelCapableTransport)

    assert isinstance(dummy, CommandTransport)
    assert not isinstance(dummy, FileCapableTransport)


def test_require_capability_raises_not_supported() -> None:
    """require_capability выбрасывает CapabilityNotSupportedError (подкласс NotImplementedError)."""
    dummy = DummyTransport()
    checked = require_capability(dummy, CommandTransport, "run")
    assert checked is dummy

    with pytest.raises(CapabilityNotSupportedError) as exc_info:
        require_capability(dummy, FileCapableTransport, "upload")
    assert isinstance(exc_info.value, NotImplementedError)
    assert "upload" in str(exc_info.value)


@pytest.mark.asyncio
async def test_custom_command_pipeline_middleware() -> None:
    """Тестирование кастомного middleware в CommandPipeline."""
    mw: CommandMiddleware = CustomHeaderMiddleware("CUSTOM")
    pipeline = CommandPipeline([mw])

    async def terminal(req: CommandRequest) -> Result:
        return Result(command=req.exec_command, stdout="hello", stderr="", exit_code=0, duration=0.01)

    req = CommandRequest(raw_command="echo hello", command="echo hello", exec_command="echo hello")
    res = await pipeline.execute(req, terminal)
    assert res.stdout == "[CUSTOM] hello"
    assert isinstance(mw, CustomHeaderMiddleware)
    assert mw.calls == ["echo hello"]


@pytest.mark.asyncio
async def test_connection_domain_services_and_sync_parity(tmp_path: Path) -> None:
    """Проверка доменных сервисов conn.files, conn.state, conn.tunnels и их Sync-аналогов."""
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
    with sync_conn:
        sync_conn.files.write_file(str(test_file), "domain-service-ok")
        assert sync_conn.files.exists(str(test_file))
        content = sync_conn.files.read_file(str(test_file))
        assert content == "domain-service-ok"

        facts = sync_conn.state.gather_facts()
        assert facts.os_family != ""


def test_event_loop_portal_and_sync_context_bridge() -> None:
    """Проверка универсального портала EventLoopPortal и моста контекстных менеджеров."""
    portal = EventLoopPortal("TestPortal")

    async def sample_coro(x: int) -> int:
        return x * 2

    try:
        assert portal.call(sample_coro(21)) == 42

        state: list[str] = []

        class DummyAsyncCM:
            async def __aenter__(self) -> str:
                state.append("enter")
                return "cm-value"

            async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
                state.append("exit")

        with SyncContextBridge(portal, DummyAsyncCM()) as val:
            assert val == "cm-value"
            assert state == ["enter"]
        assert state == ["enter", "exit"]

        class SuppressingAsyncCM:
            async def __aenter__(self) -> str:
                return "ok"

            async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
                return exc_type is ValueError

        with SyncContextBridge(portal, SuppressingAsyncCM()) as val:
            assert val == "ok"
            raise ValueError("suppressed")

        with pytest.raises(RuntimeError, match="propagated"):
            with SyncContextBridge(portal, SuppressingAsyncCM()):
                raise RuntimeError("propagated")
    finally:
        portal.close()
        assert portal.closed


def test_package_and_service_strategies() -> None:
    """Проверка изолированных стратегий пакетных и сервисных менеджеров."""
    apt = PackageManagerStrategy.for_manager("apt")
    assert isinstance(apt, AptStrategy)
    assert "dpkg-query" in apt.check_installed_cmd("nginx")
    assert "apt-get install" in apt.install_cmd(["nginx"])
    assert "apt-get remove" in apt.remove_cmd(["nginx"])

    systemd = ServiceManagerStrategy.for_system("systemd")
    assert isinstance(systemd, SystemdStrategy)
    assert "is-active" in systemd.status_cmd("nginx")
    assert "systemctl start" in systemd.action_cmd("nginx", "start")
    assert "systemctl stop" in systemd.action_cmd("nginx", "stop")
    assert "systemctl restart" in systemd.action_cmd("nginx", "restart")
    assert "systemctl reload" in systemd.action_cmd("nginx", "reload")


def test_template_engine_and_marker_protocol() -> None:
    """Проверка TemplateEngine и PosixMarkerProtocol."""
    rendered = TemplateEngine.render("host=${host}", {"host": "node1"}, engine="string")
    assert rendered == "host=node1"

    marker = PosixMarkerProtocol()
    wrapped = marker.wrap_command("ls -la")
    assert marker.uuid in wrapped
    sample_buf = f"ls -la\nfile1\n__UNICONN_{marker.uuid}__0\n"
    match = marker.search(sample_buf)
    assert match is not None
    assert int(match.group(1)) == 0
    cleaned = marker.clean_output("ls -la\nfile1\n", "ls -la", wrapped)
    assert cleaned == "file1"


def test_inventory_loader_and_ssh_config_parser(tmp_path: Path) -> None:
    """Проверка изолированных парсеров InventoryLoader и OpenSSHConfigParser."""
    inv_data = {
        "defaults": {"transport": "ssh", "username": "admin", "port": 2222},
        "hosts": {"web1": {"host": "10.0.0.1"}},
    }
    parsed = InventoryLoader.parse_data(inv_data, host="web1")
    assert len(parsed) == 1
    assert parsed[0]["host"] == "10.0.0.1"
    assert parsed[0]["username"] == "admin"
    assert parsed[0]["port"] == 2222

    ssh_cfg = tmp_path / "ssh_config"
    ssh_cfg.write_text("Host prod-*\n  User deploy\n  Port 2200\n  HostName 192.168.1.50\n", encoding="utf-8")
    resolved = OpenSSHConfigParser.parse_file(ssh_cfg, "prod-web")
    assert resolved["hostname"] == "192.168.1.50"
    assert resolved["user"] == "deploy"
    assert resolved["port"] == 2200


def test_secret_resolver_base_dir_prevents_path_traversal(tmp_path: Path) -> None:
    """SecretResolver и InventoryLoader с base_dir блокируют выход за пределы разрешённой директории."""
    from uniconn.config.secrets import SecretResolver
    from uniconn.exceptions import ConfigurationError

    allowed_dir = tmp_path / "secrets"
    allowed_dir.mkdir()
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("top_secret", encoding="utf-8")
    inside_file = allowed_dir / "db_pass.txt"
    inside_file.write_text("inside_secret\n", encoding="utf-8")

    # Без base_dir чтение работает по умолчанию
    assert SecretResolver.resolve_str(f"file://{outside_file}") == "top_secret"
    # Внутри base_dir чтение разрешено
    assert SecretResolver.resolve_str(f"file://{inside_file}", base_dir=allowed_dir) == "inside_secret"

    # Попытка чтения файла вне base_dir вызывает ConfigurationError
    with pytest.raises(ConfigurationError, match="escapes allowed base_dir"):
        SecretResolver.resolve_str(f"file://{outside_file}", base_dir=allowed_dir)

    inv_data = {
        "hosts": {
            "app1": {
                "host": "10.0.0.5",
                "password": f"file://{outside_file}",
            }
        }
    }
    with pytest.raises(ConfigurationError, match="escapes allowed base_dir"):
        InventoryLoader.parse_data(inv_data, base_dir=allowed_dir)


@pytest.mark.asyncio
async def test_external_tool_runner_blocks_unsafe_artifact_glob() -> None:
    """ExternalToolRunner.run_tool отвергает artifact_glob с шелл-метасимволами."""
    from uniconn.services.facts import ExternalToolRunner
    from uniconn.services.facts_models import ExternalToolSpec

    async with Connection.from_uri("local://") as conn:
        runner = ExternalToolRunner(conn)
        bad_spec = ExternalToolSpec(
            name="bad",
            command="echo ok",
            output_mode="artifact",
            artifact_glob="/tmp/*.json; rm -rf /",
        )
        res = await runner.run_tool(bad_spec)
        assert isinstance(res, dict)
        assert res["ok"] is False
        assert "Unsafe characters in artifact_glob" in res["error"]


def test_diagnostic_write_json_atomic_replaces_cleanly(tmp_path: Path) -> None:
    """_write_json_atomic атомарно записывает JSON без оставления временных файлов."""
    from uniconn.background._diagnostic import _write_json_atomic

    target = tmp_path / "manifest.json"
    _write_json_atomic(target, {"status": "ok", "count": 3})
    assert target.exists()
    assert '"status": "ok"' in target.read_text(encoding="utf-8")
    leftover_tmps = list(tmp_path.glob("*.tmp"))
    assert leftover_tmps == []

