# src/uniconn/core/pipeline.py
"""Конвейер выполнения команд (Middleware Pipeline / Chain of Responsibility).

Разделяет сквозную функциональность (контекст cwd/env, sudo-эскалация,
lifecycle-хуки, маскирование секретов, dry-run, логирование и retry)
на изолированные переиспользуемые шаги.
"""

from __future__ import annotations

import contextlib
import dataclasses
import inspect
import time
from collections.abc import AsyncGenerator, AsyncIterator, Sequence
from typing import TYPE_CHECKING, Any

from pydantic import SecretStr

from ..exceptions import CircuitOpenError
from ..result import Result
from ._middlewares import (
    _ACTIVE_DIAGNOSTIC_PROBE as _ACTIVE_DIAGNOSTIC_PROBE,
)
from ._middlewares import (
    _SUDO_PWD_REQUIRED_HINTS as _SUDO_PWD_REQUIRED_HINTS,
)
from ._middlewares import (
    AfterRunHook,
    AutoDiagnosticMiddleware,
    BeforeRunHook,
    CircuitBreakerMiddleware,
    CommandMiddleware,
    CommandRequest,
    ContextMiddleware,
    DryRunMiddleware,
    HITLApprovalMiddleware,
    HookCallback,
    HookEvent,
    HookMiddleware,
    NextHandler,
    ObservabilityMiddleware,
    OnErrorHook,
    RateLimitMiddleware,
    RetryMiddleware,
    SudoMiddleware,
    format_command,
    prepare_sudo_command,
)
from .resilience import CircuitBreaker, RateLimiter, is_transient_connection_error

if TYPE_CHECKING:
    from .connection import Connection


class CommandPipeline:
    """Конвейер выполнения команд с поддержкой цепочки Middleware."""

    def __init__(
        self,
        conn_or_middlewares: Connection | Sequence[CommandMiddleware] | None = None,
        middlewares: Sequence[CommandMiddleware] | None = None,
    ) -> None:
        """Инициализировать конвейер с набором Middleware."""
        if isinstance(conn_or_middlewares, Sequence):
            self._conn: Connection | None = None
            self._middlewares: list[CommandMiddleware] = list(conn_or_middlewares)
        else:
            self._conn = conn_or_middlewares
            if middlewares is not None:
                self._middlewares = list(middlewares)
            elif self._conn is not None:
                hook_mw = HookMiddleware(self._conn)
                self._middlewares = [
                    ContextMiddleware(self._conn),
                    hook_mw,
                    DryRunMiddleware(self._conn),
                    ObservabilityMiddleware(self._conn, hook_mw),
                    AutoDiagnosticMiddleware(self._conn),
                    SudoMiddleware(self._conn),
                    CircuitBreakerMiddleware(self._conn),
                    RateLimitMiddleware(self._conn),
                    RetryMiddleware(self._conn),
                ]
            else:
                self._middlewares = []

    @property
    def middlewares(self) -> list[CommandMiddleware]:
        """Вернуть копию списка зарегистрированных Middleware в конвейере."""
        return list(self._middlewares)

    def add_middleware(self, middleware: CommandMiddleware) -> None:
        """Добавить пользовательский Middleware в конец конвейера."""
        self._middlewares.append(middleware)

    def insert_middleware(self, index: int, middleware: CommandMiddleware) -> None:
        """Вставить Middleware в указанную позицию конвейера."""
        self._middlewares.insert(index, middleware)

    async def _terminal_dispatch(self, request: CommandRequest) -> Result:
        """Финальное звено пайплайна — вызов ``transport.run()`` или ``transport.run_bytes()``."""
        if self._conn is None:
            raise RuntimeError("CommandPipeline is not bound to a Connection")
        if request.output_format == "bytes":
            t0 = time.monotonic()
            raw = await self._conn.transport.run_bytes(
                request.exec_command,
                timeout=request.timeout,
                raise_on_error=request.raise_on_error,
                **request.transport_kwargs,
            )
            return Result(
                exit_code=0,
                stdout=raw.decode("utf-8", errors="replace"),
                stderr="",
                duration=time.monotonic() - t0,
                command=request.command,
                host=self._conn.config.host,
                sensitive=request.sensitive,
                raw_bytes=raw,
            )
        return await self._conn.transport.run(
            request.exec_command,
            timeout=request.timeout,
            **request.transport_kwargs,
        )

    async def execute(
        self,
        request: CommandRequest,
        terminal_handler: NextHandler | None = None,
    ) -> Result:
        """Прогнать ``CommandRequest`` через цепочку Middleware и вернуть ``Result``."""
        handler: NextHandler = terminal_handler or self._terminal_dispatch
        for mw in reversed(self._middlewares):
            prev_handler = handler

            async def _step(
                req: CommandRequest,
                current_mw: CommandMiddleware = mw,
                nxt: NextHandler = prev_handler,
            ) -> Result:
                return await current_mw(req, nxt)

            handler = _step

        result = await handler(request)
        if request.parse is not None and request.parse is not False and isinstance(result, Result):
            if result.parse_spec is None:
                result = dataclasses.replace(
                    result,
                    parse_spec=request.parse,
                    _dry_run=request.dry_run,
                )
            if request.eager_parse and not request.dry_run:
                _ = result.parsed
        return result

    async def _invoke_on_error(self, exc: BaseException, command: str) -> None:
        """Вызвать зарегистрированные хуки ``on_error`` для потокового/пайплайн-сбоя."""
        if self._conn is None:
            return
        for cb in self._conn.get_hooks("on_error"):
            res = cb(exc, command, self._conn.config.host)
            if inspect.isawaitable(res):
                await res

    async def prepare_stream_request(self, request: CommandRequest) -> bool:
        """Прогнать ``CommandRequest`` для ``stream()`` через охранные и контекстные Middleware.

        Возвращает ``True``, если поток должен быть запущен на транспорте,
        или ``False``, если выполнение пропущено в режиме ``dry_run=True``.
        """
        request.metadata["is_stream"] = True
        reached_terminal = False

        async def _stream_gate(req: CommandRequest) -> Result:
            nonlocal reached_terminal
            reached_terminal = True
            return Result(
                exit_code=0,
                stdout="",
                stderr="",
                duration=0.0,
                command=req.command,
                host=self._conn.config.host if self._conn is not None else None,
                sensitive=req.sensitive,
            )

        skip_types = (
            ObservabilityMiddleware,
            AutoDiagnosticMiddleware,
            RetryMiddleware,
        )
        handler: NextHandler = _stream_gate
        cb_checked: tuple[CircuitBreaker, int | None] | None = None
        for mw in reversed(self._middlewares):
            if isinstance(mw, skip_types) or type(mw).__name__ == "TracingMiddleware":
                continue
            prev_handler = handler
            if isinstance(mw, CircuitBreakerMiddleware):

                async def _cb_check_step(
                    req: CommandRequest,
                    current_mw: CircuitBreakerMiddleware = mw,
                    nxt: NextHandler = prev_handler,
                ) -> Result:
                    nonlocal cb_checked
                    cb_inst = current_mw._conn.circuit_breaker
                    if not req.dry_run and isinstance(cb_inst, CircuitBreaker):
                        ep = cb_inst.check_or_raise_with_epoch(
                            host=current_mw._conn.config.host,
                            command="***REDACTED***" if req.sensitive else req.command,
                        )
                        cb_checked = (cb_inst, ep)
                    return await nxt(req)

                handler = _cb_check_step
            else:

                async def _step(
                    req: CommandRequest,
                    current_mw: CommandMiddleware = mw,
                    nxt: NextHandler = prev_handler,
                ) -> Result:
                    return await current_mw(req, nxt)

                handler = _step

        try:
            await handler(request)
        except CircuitOpenError as exc:
            await self._invoke_on_error(exc, "***REDACTED***" if request.sensitive else request.command)
            raise
        except BaseException:
            if cb_checked is not None and cb_checked[1] is not None:
                cb_checked[0].release_half_open(cb_checked[1])
            raise
        proceed = reached_terminal and not request.dry_run
        if cb_checked is not None and cb_checked[1] is not None:
            if proceed:
                request.metadata["_cb_half_open_epoch"] = cb_checked[1]
            else:
                cb_checked[0].release_half_open(cb_checked[1])
        return proceed

    async def _stream_from_transport(
        self,
        stream_cmd: Any,
        *,
        timeout: float | None,
        sensitive: bool,
        cmd_label: str,
        transport_kwargs: dict[str, Any],
        half_open_epoch: int | None = None,
    ) -> AsyncGenerator[str, None]:
        """Открыть поток транспорта, маскируя секреты и корректно фиксируя успех/сбой в CircuitBreaker."""
        if self._conn is None:
            raise RuntimeError("CommandPipeline is not bound to a Connection")
        from .._logging import SecretMaskingFilter

        raw_cb = self._conn.circuit_breaker
        cb = raw_cb if isinstance(raw_cb, CircuitBreaker) else None
        completed_normally = False
        recorded_failure = False
        try:
            if not self._conn.transport.is_connected:
                await self._conn.transport.connect()
            transport_gen = self._conn.transport.stream(
                stream_cmd,
                timeout=timeout,
                **transport_kwargs,
            )
            try:
                async for line in transport_gen:
                    if sensitive:
                        yield "***REDACTED***"
                    else:
                        yield SecretMaskingFilter._mask_string(line)
            finally:
                aclose = getattr(transport_gen, "aclose", None)
                if aclose is not None:
                    await aclose()
            completed_normally = True
        except Exception as exc:
            if cb is not None and is_transient_connection_error(exc):
                cb.record_failure(epoch=half_open_epoch)
                recorded_failure = True
            await self._invoke_on_error(exc, "***REDACTED***" if sensitive else cmd_label)
            raise
        finally:
            if cb is not None:
                if completed_normally:
                    cb.record_success(epoch=half_open_epoch)
                elif not recorded_failure and half_open_epoch is not None:
                    cb.release_half_open(half_open_epoch)

    async def execute_stream(
        self,
        command: str | Sequence[str] | None = None,
        timeout: float | None = None,
        *,
        sudo: bool = False,
        sudo_user: str | None = None,
        sudo_password: str | SecretStr | None = None,
        sensitive: bool = False,
        dry_run: bool | None = None,
        approval_id: str | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Подготовить и запустить потоковое чтение ``stream()`` через ``CommandPipeline``."""
        if self._conn is None:
            raise RuntimeError("CommandPipeline is not bound to a Connection")
        effective_dry = self._conn._effective_dry_run(dry_run)
        if command is None:
            if effective_dry:
                return
            self._conn.context.apply_to_kwargs(kwargs)
            raw_cb = self._conn.circuit_breaker
            ho_epoch: int | None = None
            if isinstance(raw_cb, CircuitBreaker):
                try:
                    ho_epoch = raw_cb.check_or_raise_with_epoch(
                        host=self._conn.config.host,
                        command="<stream>",
                    )
                except CircuitOpenError as exc:
                    await self._invoke_on_error(exc, "<stream>")
                    raise
            raw_rl = self._conn.rate_limiter
            if isinstance(raw_rl, RateLimiter):
                try:
                    await raw_rl.acquire()
                except BaseException:
                    if isinstance(raw_cb, CircuitBreaker) and ho_epoch is not None:
                        raw_cb.release_half_open(ho_epoch)
                    raise
            async with contextlib.aclosing(
                self._stream_from_transport(
                    None,
                    timeout=timeout,
                    sensitive=sensitive,
                    cmd_label="<stream>",
                    transport_kwargs=kwargs,
                    half_open_epoch=ho_epoch,
                )
            ) as inner:
                async for line in inner:
                    yield line
            return

        cmd_str = format_command(command)
        req = CommandRequest(
            raw_command=command,
            command=cmd_str,
            exec_command=cmd_str,
            timeout=timeout,
            sudo=sudo,
            sudo_user=sudo_user,
            sudo_password=sudo_password,
            sensitive=sensitive,
            dry_run=effective_dry,
            approval_id=approval_id,
            transport_kwargs=dict(kwargs),
        )
        should_stream = await self.prepare_stream_request(req)
        if not should_stream:
            return

        stream_cmd: Any = (
            command
            if (not req.sudo and req.exec_command == req.command)
            else req.exec_command
        )
        async with contextlib.aclosing(
            self._stream_from_transport(
                stream_cmd,
                timeout=req.timeout,
                sensitive=req.sensitive,
                cmd_label=req.command,
                transport_kwargs=req.transport_kwargs,
                half_open_epoch=req.metadata.get("_cb_half_open_epoch"),
            )
        ) as inner:
            async for line in inner:
                yield line


def has_connection_policy_gate(conn: Connection) -> bool:
    """Проверить, подключён ли к ``Connection`` хотя бы один policy-gate middleware."""
    pipeline = getattr(conn, "_pipeline", None)
    if pipeline is None:
        return False
    return any(callable(getattr(mw, "check_operation", None)) for mw in pipeline.middlewares)


async def check_connection_policy_gate(
    conn: Connection,
    *,
    action_type: str,
    tool_name: str,
    command: str,
    path: str | None = None,
    sudo: bool = False,
    sensitive: bool = False,
    dry_run: bool = False,
    risk_tier: str | None = None,
    risk_reasons: tuple[str, ...] = (),
    approval_id: str | None = None,
) -> None:
    """Проверить non-pipeline операцию через все подключённые ``PolicyGuardrailMiddleware``."""
    pipeline = getattr(conn, "_pipeline", None)
    if pipeline is None:
        return
    for mw in pipeline.middlewares:
        checker = getattr(mw, "check_operation", None)
        if callable(checker):
            res = checker(
                action_type=action_type,
                tool_name=tool_name,
                command=command,
                path=path,
                sudo=sudo,
                sensitive=sensitive,
                dry_run=dry_run,
                risk_tier=risk_tier,
                risk_reasons=risk_reasons,
                approval_id=approval_id,
            )
            if inspect.isawaitable(res):
                await res


__all__ = [
    "AfterRunHook",
    "AutoDiagnosticMiddleware",
    "BeforeRunHook",
    "CircuitBreakerMiddleware",
    "CommandMiddleware",
    "CommandPipeline",
    "CommandRequest",
    "ContextMiddleware",
    "DryRunMiddleware",
    "HITLApprovalMiddleware",
    "HookCallback",
    "HookEvent",
    "HookMiddleware",
    "NextHandler",
    "ObservabilityMiddleware",
    "OnErrorHook",
    "RateLimitMiddleware",
    "RetryMiddleware",
    "SudoMiddleware",
    "check_connection_policy_gate",
    "format_command",
    "has_connection_policy_gate",
    "prepare_sudo_command",
]
