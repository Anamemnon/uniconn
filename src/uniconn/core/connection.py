# src/uniconn/core/connection.py
"""Фасад Connection для работы с удалёнными и локальными хостами."""

from __future__ import annotations

import contextlib
import logging
import os
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self

from pydantic import SecretStr
from tenacity import wait_exponential_jitter

from .._logging import log_event
from ..config.inventory import InventoryLoader
from ..config.models import ConnectionConfig
from ..result import Result
from ..transports.base import BaseTransport
from . import factories as _factories
from .bridge import LazyAttr, lazy_service
from .context import CwdContext, EnvContext, ExecutionContext, TempDirContext
from .factories import _resolve_circuit_breaker, _resolve_rate_limiter
from .pipeline import CommandPipeline, CommandRequest, HookCallback, HookEvent, format_command
from .python_worker import RemotePythonWorker, run_python
from .resilience import CircuitBreaker, RateLimiter
from .scripts import ScriptExecutionManager, run_script
from .shell_facade import ObserverContext, OperationObserver, expect_command, open_shell_session, raw_open_shell
from .temp import HostTempManager, create_temp_dir, remove_temp_dir, temp_dir
from .waiters import ping_connection, wait_for_connection, wait_for_path, wait_for_port

if TYPE_CHECKING:
    from ..services.facts import FactCollector
    from ..services.facts_models import FactSpec, HostFacts
    from ..services.files import FileOperationsService
    from ..services.network import NetworkOperationsService
    from ..services.provisioning import StateManagementService
    from ..services.remote_path import RemotePath
    from ..services.tunnels import TunnelService
    from ..sync.connection import SyncConnection

logger = logging.getLogger(__name__)
_CwdContext, _EnvContext, _TempDirContext = CwdContext, EnvContext, TempDirContext
_format_command = format_command
_parse_inventory_data = InventoryLoader.parse_data
_wait_exponential_jitter = wait_exponential_jitter


class Connection:
    """Основной класс-фасад для работы с удалёнными и локальными хостами."""

    def __init__(
        self, transport: BaseTransport, config: ConnectionConfig, retry_attempts: int = 3,
        logger: logging.Logger | None = None, dry_run: bool = False,
        before_run: Sequence[HookCallback] | None = None,
        after_run: Sequence[HookCallback] | None = None,
        on_error: Sequence[HookCallback] | None = None,
        rate_limit: float | RateLimiter | None = None,
        circuit_breaker: CircuitBreaker | bool | None = None,
        auto_diagnostics: bool | None = None,
    ) -> None:
        self._transport = transport
        self._config = config
        self._retry_attempts = retry_attempts
        self._logger = logger or logging.getLogger(__name__)
        self._dry_run = dry_run
        self._force_dry_run = False
        self._rate_limiter = _resolve_rate_limiter(rate_limit, config.options)
        self._circuit_breaker = _resolve_circuit_breaker(circuit_breaker, config.options)
        self._auto_diagnostics = _factories._resolve_auto_diagnostics(auto_diagnostics, config.options)
        self._context = ExecutionContext()
        self._hooks: dict[HookEvent, list[HookCallback]] = {
            "before_run": list(before_run or []),
            "after_run": list(after_run or []),
            "on_error": list(on_error or []),
        }
        self._operation_observers: list[Any] = []
        self._pipeline = CommandPipeline(self)

    files: LazyAttr[FileOperationsService] = lazy_service("_files_service", "files", "FileOperationsService")
    state: LazyAttr[StateManagementService] = lazy_service("_state_service", "provisioning", "StateManagementService")
    tunnels: LazyAttr[TunnelService] = lazy_service("_tunnels_service", "tunnels", "TunnelService")
    net: LazyAttr[NetworkOperationsService] = lazy_service("_net_service", "network", "NetworkOperationsService")
    _facts_collector: LazyAttr[FactCollector] = lazy_service("_facts_collector_inst", "facts", "FactCollector")
    _python_worker: LazyAttr[RemotePythonWorker] = LazyAttr("_python_worker_inst", RemotePythonWorker)

    @property
    def python_worker(self) -> RemotePythonWorker:
        """Менеджер постоянного Python-воркера для выполнения ``run_python`` и быстрых RPC."""
        return self._python_worker

    def path(self, *pathsegments: str | os.PathLike[str]) -> RemotePath:
        """Создать объектно-ориентированный путь ``RemotePath`` (аналог ``pathlib.Path``) на хосте."""
        from ..services.remote_path import RemotePath

        return RemotePath(self, *pathsegments)

    @property
    def transport(self) -> BaseTransport:
        return self._transport

    def swap_transport(self, new_transport: BaseTransport) -> BaseTransport:
        prev, self._transport = self._transport, new_transport
        return prev

    @property
    def context(self) -> ExecutionContext:
        return self._context

    @property
    def _cwd_stack(self) -> list[str]:
        return self._context.cwd_stack

    @property
    def _env_stack(self) -> list[dict[str, str]]:
        return self._context.env_stack

    @property
    def logger(self) -> logging.Logger:
        return self._logger

    @property
    def retry_attempts(self) -> int:
        return self._retry_attempts

    @property
    def dry_run(self) -> bool:
        return self._effective_dry_run(None)

    @property
    def auto_diagnostics(self) -> bool:
        """Включён ли автоматический сбор диагностического контекста при сбоях команд."""
        return self._auto_diagnostics

    @auto_diagnostics.setter
    def auto_diagnostics(self, value: bool) -> None:
        self._auto_diagnostics = bool(value)

    def get_hooks(self, event: HookEvent) -> list[HookCallback]:
        return self._hooks.get(event, [])

    @property
    def operation_observers(self) -> list[OperationObserver]:
        return self._operation_observers

    def add_operation_observer(self, observer: OperationObserver) -> None:
        if observer not in self._operation_observers:
            self._operation_observers.append(observer)

    def remove_operation_observer(self, observer: OperationObserver) -> None:
        with contextlib.suppress(ValueError):
            self._operation_observers.remove(observer)

    def using_observer(self, observer: OperationObserver) -> ObserverContext:
        return ObserverContext(self, observer)

    @property
    def pipeline(self) -> CommandPipeline:
        return self._pipeline

    @property
    def rate_limiter(self) -> RateLimiter | None:
        return self._rate_limiter

    @rate_limiter.setter
    def rate_limiter(self, value: float | RateLimiter | None) -> None:
        if isinstance(value, RateLimiter) or value is None:
            self._rate_limiter = value
        elif isinstance(value, int | float) and not isinstance(value, bool):
            self._rate_limiter = RateLimiter(float(value)) if value > 0 else None

    @property
    def circuit_breaker(self) -> CircuitBreaker | None:
        return self._circuit_breaker

    @circuit_breaker.setter
    def circuit_breaker(self, value: CircuitBreaker | None) -> None:
        self._circuit_breaker = value

    @property
    def _cached_facts(self) -> HostFacts | None:
        collector = self.__dict__.get("_facts_collector_inst")
        return collector.cached if collector is not None else None

    @_cached_facts.setter
    def _cached_facts(self, value: HostFacts | None) -> None:
        if value is not None or "_facts_collector_inst" in self.__dict__:
            self._facts_collector.cached = value

    # ─── Фабрики, клонирование и контекстные менеджеры ─────────────

    from_uri = classmethod(_factories.build_from_uri)
    from_config = classmethod(_factories.build_from_config)
    from_dict = classmethod(_factories.build_from_dict)
    from_file = classmethod(_factories.build_from_file)
    from_inventory = classmethod(_factories.build_from_inventory)
    local = classmethod(_factories.build_local)
    copy = _factories.clone_connection
    with_overrides = _factories.with_overrides_connection

    def cd(self, path: str | os.PathLike[str]) -> CwdContext:
        return self._context.cd(path)

    def env(self, mapping: dict[str, str] | None = None, **env_vars: str) -> EnvContext:
        return self._context.env(mapping, **env_vars)

    @property
    def current_cwd(self) -> str | None:
        return self._context.current_cwd

    @property
    def current_env(self) -> dict[str, str]:
        return self._context.current_env

    def add_hook(self, event: HookEvent, callback: HookCallback) -> Self:
        if event not in self._hooks:
            raise ValueError(
                f"Unknown hook event: {event!r}. Expected 'before_run', 'after_run', or 'on_error'"
            )
        self._hooks[event].append(callback)
        return self

    temp_dir = temp_dir
    _create_temp_dir = create_temp_dir
    _remove_temp_dir = remove_temp_dir
    use_cassette = _factories.open_cassette_context

    # ─── Выполнение команд (через CommandPipeline) ─────────────────

    def _effective_dry_run(self, dry_run: bool | None) -> bool:
        return bool(getattr(self, "_force_dry_run", False)) or (
            self._dry_run if dry_run is None else dry_run
        )

    async def run(
        self, command: str | Sequence[str], timeout: float | None = None,
        raise_on_error: bool = False, input: str | bytes | None = None, sudo: bool = False,
        sudo_user: str | None = None, sudo_password: str | SecretStr | None = None,
        sensitive: bool = False, dry_run: bool | None = None, *,
        parse: Any = None, eager_parse: bool = False, diagnose: bool | None = None,
        approval_id: str | None = None, **kwargs: Any,
    ) -> Result:
        """Выполнить команду на хосте через конвейер ``CommandPipeline``."""
        cmd_str = format_command(command)
        req = CommandRequest(
            raw_command=command, command=cmd_str, exec_command=cmd_str, timeout=timeout,
            raise_on_error=raise_on_error, input_data=input, sudo=sudo, sudo_user=sudo_user,
            sudo_password=sudo_password, sensitive=sensitive,
            dry_run=self._effective_dry_run(dry_run),
            output_format="text", parse=parse, eager_parse=eager_parse,
            diagnose=diagnose, approval_id=approval_id, transport_kwargs=dict(kwargs),
        )
        return await self._pipeline.execute(req)

    async def run_bytes(
        self, command: str | Sequence[str], timeout: float | None = None,
        raise_on_error: bool = False, input: str | bytes | None = None, sudo: bool = False,
        sudo_user: str | None = None, sudo_password: str | SecretStr | None = None,
        sensitive: bool = False, dry_run: bool | None = None, *,
        approval_id: str | None = None, **kwargs: Any,
    ) -> bytes:
        """Выполнить команду через конвейер ``CommandPipeline`` и вернуть сырой байтовый вывод (``bytes``)."""
        effective_dry_run = self._effective_dry_run(dry_run)
        cmd_str = format_command(command)
        req = CommandRequest(
            raw_command=command, command=cmd_str, exec_command=cmd_str, timeout=timeout,
            raise_on_error=raise_on_error, input_data=input, sudo=sudo, sudo_user=sudo_user,
            sudo_password=sudo_password, sensitive=sensitive, dry_run=effective_dry_run,
            output_format="bytes", approval_id=approval_id, transport_kwargs=dict(kwargs),
        )
        return (await self._pipeline.execute(req)).raw_bytes

    async def run_commands(
        self, commands: Sequence[str | Sequence[str]], stop_on_error: bool = True,
        *, parse: Any = None, eager_parse: bool = False, diagnose: bool | None = None,
        **kwargs: Any,
    ) -> list[Result]:
        """Последовательно выполнить список команд на хосте."""
        results: list[Result] = []
        for command in commands:
            result = await self.run(command, parse=parse, eager_parse=eager_parse, diagnose=diagnose, **kwargs)
            results.append(result)
            if stop_on_error and not result.ok:
                log_event(
                    self._logger, logging.WARNING, "command.batch_stopped",
                    f"run_commands: остановка на команде {command!r} (exit_code={result.exit_code})",
                    host=self._config.host, command=format_command(command), exit_code=result.exit_code,
                )
                break
        return results

    async def _raw_stream(
        self, command: str | Sequence[str] | None = None, timeout: float | None = None,
        *, sudo: bool = False, sudo_user: str | None = None,
        sudo_password: str | SecretStr | None = None, sensitive: bool = False,
        dry_run: bool | None = None, approval_id: str | None = None, **kwargs: Any,
    ) -> AsyncIterator[str]:
        gen = self._pipeline.execute_stream(
            command, timeout=timeout, sudo=sudo, sudo_user=sudo_user,
            sudo_password=sudo_password, sensitive=sensitive, dry_run=dry_run,
            approval_id=approval_id, **kwargs,
        )
        try:
            async for line in gen:
                yield line
        finally:
            aclose = getattr(gen, "aclose", None)
            if aclose is not None:
                await aclose()

    async def stream(
        self, command: str | Sequence[str] | None = None, timeout: float | None = None,
        *, sudo: bool = False, sudo_user: str | None = None,
        sudo_password: str | SecretStr | None = None, sensitive: bool = False,
        dry_run: bool | None = None, approval_id: str | None = None, **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Потоковое получение вывода команды через конвейер ``CommandPipeline``."""
        gen = self._raw_stream(
            command, timeout=timeout, sudo=sudo, sudo_user=sudo_user,
            sudo_password=sudo_password, sensitive=sensitive, dry_run=dry_run,
            approval_id=approval_id, **kwargs,
        )
        obs_cmd: Any = "***REDACTED***" if sensitive else (command or "")
        for obs in self._operation_observers:
            gen = obs.observe_stream(self, obs_cmd, gen)
        try:
            async for line in gen:
                yield line
        finally:
            aclose = getattr(gen, "aclose", None)
            if aclose is not None:
                await aclose()

    async def close(self) -> None:
        worker = self.__dict__.get("_python_worker_inst")
        if worker is not None:
            with contextlib.suppress(Exception):
                await worker.close()
        await self._transport.disconnect()

    async def is_alive(self, timeout: float | None = None) -> bool:
        return await self._transport.ping(timeout=timeout)

    # ─── Ожидание, скрипты, Python-воркер, Shell, факты и диагностика ──

    ping = ping_connection
    wait_for_connection = wait_for_connection
    wait_for_port = wait_for_port
    wait_for_path = wait_for_path
    run_script = run_script
    run_python = run_python
    expect = expect_command
    _raw_open_shell = raw_open_shell
    open_shell = open_shell_session
    diagnostic_session = _factories.open_diagnostic_session

    async def gather_facts(
        self,
        refresh: bool = False,
        timeout: float | None = None,
        spec: FactSpec | Mapping[str, Any] | str | Path | None = None,
        artifact_dir: str | Path | None = None,
        ttl: float | None = None,
        phase: Literal["pre", "post", "post_reboot"] | None = None,
        mask_secrets: bool = True,
    ) -> HostFacts:
        return await self._facts_collector.gather(
            refresh=refresh,
            timeout=timeout,
            spec=spec,
            artifact_dir=artifact_dir,
            ttl=ttl,
            phase=phase,
            mask_secrets=mask_secrets,
        )

    async def run_flow(self, flow: Any, **kwargs: Any) -> Any:
        from ..orchestration.scheduler import run_connection_flow

        return await run_connection_flow(self, flow, **kwargs)

    async def __aenter__(self) -> Self:
        await self._transport.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()

    def to_sync(self) -> SyncConnection:
        from ..sync.connection import SyncConnection

        return SyncConnection(self)

    @property
    def config(self) -> ConnectionConfig:
        return self._config

    @property
    def transport_name(self) -> str:
        return self._transport.name


def __getattr__(name: str) -> Any:
    if name == "render_template":
        from ..services.templates import render_template

        globals()["render_template"] = render_template
        return render_template
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "Connection", "HostTempManager", "ObserverContext", "OperationObserver",
    "ScriptExecutionManager", "_resolve_circuit_breaker", "_resolve_rate_limiter",
    "format_command", "wait_exponential_jitter",
]
