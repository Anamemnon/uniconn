# src/uniconn/core/_middlewares.py
"""Цепочка Middleware и примитивы контекста запроса для CommandPipeline."""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import dataclasses
import inspect
import logging
import shlex
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol

from pydantic import SecretStr
from tenacity import (
    AsyncRetrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential_jitter,
)

from .._logging import SecretMaskingFilter, log_context, log_event
from .._utils import parse_bool
from ..config.models import collect_config_secrets, scrub_known_secrets
from ..exceptions import AuthenticationError, ConnectionError, ExecutionError, TimeoutError, UniconnError
from ..result import DiagnosticSummary, Result
from .auto_diagnostics import (
    DiagnosticStrategy,
    PassiveDiagnosticStrategy,
    resolve_diagnostic_strategy,
)
from .resilience import CircuitBreaker, RateLimiter, is_transient_connection_error

if TYPE_CHECKING:
    from .connection import Connection

_ACTIVE_DIAGNOSTIC_PROBE: ContextVar[bool] = ContextVar(
    "_active_diagnostic_probe", default=False
)
_DEFAULT_WAIT_EXPONENTIAL_JITTER = wait_exponential_jitter

HookEvent = Literal["before_run", "after_run", "on_error"]
BeforeRunHook = Callable[..., Awaitable[None] | None]
AfterRunHook = Callable[[Result], Awaitable[None] | None]
OnErrorHook = Callable[..., Awaitable[None] | None]
HookCallback = Callable[..., Any]


def format_command(command: str | Sequence[str]) -> str:
    """Преобразовать команду (строку или список аргументов) в shell-строку."""
    if isinstance(command, str):
        return command
    return shlex.join(command)


def prepare_sudo_command(
    cmd_str: str,
    sudo: bool,
    sudo_user: str | None,
    sudo_password: str | SecretStr | None,
    input_data: str | bytes | None,
    *,
    config_options: dict[str, Any] | None = None,
    config_password: SecretStr | None = None,
    nopasswd: bool = False,
) -> tuple[str, str | bytes | None]:
    """Обернуть команду в ``sudo`` и подготовить безопасную передачу пароля через stdin."""
    if not sudo:
        return cmd_str, input_data

    user_flag = f"-u {shlex.quote(sudo_user)} " if sudo_user else ""
    quoted_cmd = shlex.quote(cmd_str)

    if not nopasswd:
        raw_pwd: Any = sudo_password
        if raw_pwd is None and config_options is not None:
            raw_pwd = config_options.get("sudo_password")
        if raw_pwd is None and config_password is not None:
            raw_pwd = config_password

        pwd_str: str | None = None
        if isinstance(raw_pwd, SecretStr):
            pwd_str = raw_pwd.get_secret_value()
        elif raw_pwd is not None:
            pwd_str = str(raw_pwd)

        if pwd_str:
            sudo_cmd = f"sudo -S -k -p '' {user_flag}-- sh -c {quoted_cmd}"
            if input_data is None:
                new_input: str | bytes | None = f"{pwd_str}\n"
            elif isinstance(input_data, bytes):
                new_input = f"{pwd_str}\n".encode() + input_data
            else:
                new_input = f"{pwd_str}\n{input_data}"
            return sudo_cmd, new_input

    sudo_cmd = f"sudo -n {user_flag}-- sh -c {quoted_cmd}"
    return sudo_cmd, input_data


@dataclass(slots=True)
class CommandRequest:
    """Контекст запроса на выполнение команды, проходящий через конвейер Middleware."""

    raw_command: str | Sequence[str]
    command: str
    exec_command: str
    timeout: float | None = None
    raise_on_error: bool = False
    input_data: str | bytes | None = None
    sudo: bool = False
    sudo_user: str | None = None
    sudo_password: str | SecretStr | None = None
    sensitive: bool = False
    dry_run: bool = False
    output_format: Literal["text", "bytes"] = "text"
    parse: Any = None
    eager_parse: bool = False
    diagnose: bool | None = None
    approval_id: str | None = None
    retry_attempts: int | None = None
    idempotent: bool = True
    transport_kwargs: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


NextHandler = Callable[[CommandRequest], Awaitable[Result]]


class CommandMiddleware(Protocol):
    """Протокол промежуточного обработчика (Middleware) в пайплайне выполнения команд."""

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Обработать запрос и передать управление следующему звену."""
        ...


class ContextMiddleware:
    """Применяет активные контексты ``cd()`` и ``env()`` к аргументам транспорта."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать ContextMiddleware."""
        self._conn = conn

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Применить контекст рабочей директории, окружения и ``input`` перед передачей запроса."""
        self._conn.context.apply_to_kwargs(request.transport_kwargs)
        if request.input_data is not None and "input" not in request.transport_kwargs:
            request.transport_kwargs["input"] = request.input_data
        return await call_next(request)


def _enum_or_str_upper(value: Any) -> str:
    """Нормализовать значение Enum или строки в верхний регистр."""
    return str(getattr(value, "value", value)).upper()


class HITLApprovalMiddleware:
    """Промежуточный слой двухфазного согласования Human-in-the-Loop (HITL) для CommandPipeline."""

    def __init__(
        self,
        conn: Connection,
        *,
        policy: Any = None,
        manager: Any = None,
        classifier: Any = None,
        is_production: bool = False,
    ) -> None:
        """Инициализировать HITLApprovalMiddleware."""
        self._conn = conn
        self._policy = policy
        self._manager = manager
        self._classifier = classifier
        self._is_production = is_production

    @property
    def policy(self) -> Any:
        """Активная политика HITLPolicy (или None)."""
        return self._policy if self._policy is not None else getattr(self._conn, "_hitl_policy", None)

    @policy.setter
    def policy(self, value: Any) -> None:
        self._policy = value

    @property
    def classifier(self) -> Any:
        """Активный классификатор рисков (соответствующий RiskClassifierProtocol)."""
        if self._classifier is not None:
            return self._classifier
        conn_cls = getattr(self._conn, "_risk_classifier", None)
        if conn_cls is not None:
            return conn_cls
        from ._hitl_contracts import get_default_risk_classifier

        return get_default_risk_classifier()

    @property
    def manager(self) -> Any:
        """Активный экземпляр ApprovalGateProtocol / ApprovalManager."""
        if self._manager is not None:
            return self._manager
        conn_mgr = getattr(self._conn, "_approval_manager", None)
        if conn_mgr is not None:
            return conn_mgr
        pol = self.policy
        if pol is not None:
            from ._hitl_contracts import create_default_approval_gate

            self._manager = create_default_approval_gate(pol)
            return self._manager
        return None

    def attach(self, conn: Connection | None = None) -> HITLApprovalMiddleware:
        """Встроить HITLApprovalMiddleware в конвейер ``Connection.pipeline`` (после ContextMiddleware)."""
        target = conn or self._conn
        self._conn = target
        if not any(isinstance(m, HITLApprovalMiddleware) for m in target.pipeline.middlewares):
            insert_idx = min(1, len(target.pipeline.middlewares))
            target.pipeline.insert_middleware(insert_idx, self)
        return self

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Проверить классификацию риска команды и двухфазное подтверждение до выполнения."""
        pol = self.policy
        if pol is None or not getattr(pol, "enabled", False) or request.dry_run or _ACTIVE_DIAGNOSTIC_PROBE.get():
            return await call_next(request)

        from ._shell_quoting import parse_bool

        is_prod = self._is_production or parse_bool(
            self._conn.config.options.get("is_production"), default=False
        )
        assessment = self.classifier.classify_command(
            request.command,
            sudo=request.sudo,
            is_production=is_prod,
            policy=pol,
        )
        host = self._conn.config.host or self._conn.transport_name
        if _enum_or_str_upper(assessment.risk_tier) == "FORBIDDEN":
            raise PermissionError(
                f"Command {request.command!r} on host {host!r} is forbidden by HITL policy "
                f"({'; '.join(assessment.reasons)})"
            )
        if not assessment.requires_approval:
            return await call_next(request)

        return await enforce_pipeline_hitl(
            request,
            call_next,
            manager=self.manager,
            host=host,
            cwd=request.transport_kwargs.get("cwd") or self._conn.current_cwd,
            requires_approval=assessment.requires_approval,
            risk_tier=assessment.risk_tier,
            risk_reasons=assessment.reasons,
            policy=pol,
        )


async def enforce_pipeline_hitl(
    request: CommandRequest,
    call_next: NextHandler,
    *,
    manager: Any,
    host: str,
    cwd: str | None,
    requires_approval: bool,
    risk_tier: Any,
    risk_reasons: tuple[str, ...],
    policy: Any = None,
    agent_id: str | None = None,
    tool_name: str = "conn.run",
    reason_suffix: str | None = None,
) -> Result:
    """Единый обработчик HITL-подтверждения для конвейерных middleware (защита от повторного потребления)."""
    if request.metadata.get("hitl_approval_verified"):
        return await call_next(request)

    from ..exceptions import ApprovalExpiredError, ApprovalRejectedError, ApprovalRequiredError

    appr_id = request.approval_id or request.transport_kwargs.pop("approval_id", None)
    hmac_params = {
        "command": request.command,
        "sudo": request.sudo,
        "sudo_user": request.sudo_user or "",
        "cwd": cwd or "",
    }

    if appr_id is not None and manager is not None:
        await manager.verify_and_consume(
            str(appr_id),
            target_host=host,
            tool_name=tool_name,
            command=request.command,
            sudo=request.sudo,
            cwd=cwd,
            parameters=hmac_params,
        )
        request.metadata["hitl_approval_verified"] = True
        request.metadata["hitl_approval_id"] = str(appr_id)
        request.approval_id = None
        return await call_next(request)

    if requires_approval and manager is not None:
        create_kwargs: dict[str, Any] = {
            "target_host": host,
            "tool_name": tool_name,
            "risk_tier": risk_tier,
            "risk_reasons": risk_reasons,
            "command": request.command,
            "sudo": request.sudo,
            "cwd": cwd,
            "parameters": hmac_params,
        }
        if agent_id is not None:
            create_kwargs["agent_id"] = agent_id
        req = await manager.create_request(**create_kwargs)
        eff_pol = policy if policy is not None else getattr(manager, "policy", None)
        if getattr(eff_pol, "wait_for_approval", False):
            decided = await manager.wait_for_decision(
                req.approval_id,
                timeout=getattr(eff_pol, "wait_timeout_seconds", 30.0),
            )
            decided_status = _enum_or_str_upper(decided.status)
            if decided_status == "APPROVED":
                await manager.verify_and_consume(
                    req.approval_id,
                    target_host=host,
                    tool_name=tool_name,
                    command=request.command,
                    sudo=request.sudo,
                    cwd=cwd,
                    parameters=hmac_params,
                )
                request.metadata["hitl_approval_verified"] = True
                request.metadata["hitl_approval_id"] = req.approval_id
                request.approval_id = None
                return await call_next(request)
            if decided_status == "REJECTED":
                raise ApprovalRejectedError(
                    f"Command {request.command!r} on {host!r} was rejected by operator "
                    f"({decided.decided_by or 'operator'}): {decided.decision_reason or 'Rejected'}",
                    approval_id=decided.approval_id,
                    decided_by=decided.decided_by,
                    decision_reason=decided.decision_reason,
                    approval_request=decided,
                    command=request.command,
                    host=host,
                )
            if decided_status == "EXPIRED":
                raise ApprovalExpiredError(
                    f"Approval request {decided.approval_id!r} for {request.command!r} expired",
                    approval_id=decided.approval_id,
                    approval_request=decided,
                    command=request.command,
                    host=host,
                )
        tier_val = getattr(req.risk_tier, "value", req.risk_tier)
        detail = reason_suffix or f"tier={tier_val}"
        raise ApprovalRequiredError(
            f"Command {request.command!r} on {host!r} requires human operator approval "
            f"(approval_id={req.approval_id!r}, {detail})",
            approval_id=req.approval_id,
            approval_request=req,
            command=request.command,
            host=host,
        )

    return await call_next(request)


_SUDO_PWD_REQUIRED_HINTS: tuple[str, ...] = (
    "password is required",
    "a password is required",
    "no tty present",
    "askpass",
)


def _get_sudo_nopasswd_cache(conn: Connection) -> dict[str | None, bool]:
    """Вернуть (или лениво инициализировать) per-user кэш ``NOPASSWD`` на соединении."""
    cache: dict[str | None, bool] | None = getattr(conn, "_sudo_nopasswd_cache", None)
    if cache is None:
        cache = {}
        conn._sudo_nopasswd_cache = cache  # type: ignore[attr-defined]
    return cache


class SudoMiddleware:
    """Оборачивает команду в ``sudo -S/-n`` и инжектирует пароль в ``stdin``."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать SudoMiddleware."""
        self._conn = conn

    def _has_sudo_password(self, request: CommandRequest) -> bool:
        raw_pwd: Any = request.sudo_password
        if raw_pwd is None:
            raw_pwd = self._conn.config.options.get("sudo_password")
        if raw_pwd is None:
            raw_pwd = self._conn.config.password
        if isinstance(raw_pwd, SecretStr):
            return bool(raw_pwd.get_secret_value())
        return bool(raw_pwd)

    def _apply_prepared_sudo(
        self,
        request: CommandRequest,
        *,
        nopasswd: bool,
        fallback_input: tuple[bool, Any] | None = None,
    ) -> None:
        exec_cmd, effective_input = prepare_sudo_command(
            request.command,
            sudo=request.sudo,
            sudo_user=request.sudo_user,
            sudo_password=request.sudo_password,
            input_data=request.input_data,
            config_options=self._conn.config.options,
            config_password=self._conn.config.password,
            nopasswd=nopasswd,
        )
        request.exec_command = exec_cmd
        if effective_input is not None:
            request.transport_kwargs["input"] = effective_input
        elif fallback_input is not None and fallback_input[0]:
            request.transport_kwargs["input"] = fallback_input[1]
        elif nopasswd or fallback_input is not None:
            request.transport_kwargs.pop("input", None)

    def _needs_password_fallback(self, sudo_user: str | None, stderr: str | None) -> bool:
        """Определить по ``stderr``, нужен ли фоллбэк на ``sudo -S``, и обновить кэш."""
        err_lower = (stderr or "").lower()
        cache = _get_sudo_nopasswd_cache(self._conn)
        has_sudo_prefix = any(line.lstrip().startswith("sudo:") for line in err_lower.splitlines())
        if has_sudo_prefix and any(hint in err_lower for hint in _SUDO_PWD_REQUIRED_HINTS):
            cache[sudo_user] = False
            return True
        if not has_sudo_prefix:
            cache[sudo_user] = True
        return False

    async def _probe_bytes_nopasswd(
        self,
        request: CommandRequest,
        call_next: NextHandler,
        orig_input_state: tuple[bool, Any],
    ) -> Result:
        """Выполнить спекулятивный зонд ``sudo -n`` для ``output_format == 'bytes'``."""
        cache = _get_sudo_nopasswd_cache(self._conn)
        orig_raise = request.raise_on_error
        request.raise_on_error = True
        try:
            result = await call_next(request)
        except ExecutionError as exc:
            request.raise_on_error = orig_raise
            if self._needs_password_fallback(request.sudo_user, exc.stderr):
                self._apply_prepared_sudo(request, nopasswd=False, fallback_input=orig_input_state)
                return await call_next(request)
            if orig_raise:
                raise
            raw_out = (exc.stdout or "").encode("utf-8", errors="replace")
            return Result(
                exit_code=exc.exit_code if exc.exit_code is not None else 1,
                stdout=exc.stdout or "",
                stderr=exc.stderr or "",
                duration=0.0,
                command=request.command,
                host=self._conn.config.host,
                sensitive=request.sensitive,
                raw_bytes=raw_out,
            )
        else:
            cache[request.sudo_user] = True
            return result
        finally:
            request.raise_on_error = orig_raise

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """При необходимости обернуть команду в ``sudo``, избегая утечки пароля при NOPASSWD."""
        if not request.sudo:
            if request.input_data is not None and "input" not in request.transport_kwargs:
                request.transport_kwargs["input"] = request.input_data
            return await call_next(request)

        has_pwd = self._has_sudo_password(request)
        cache = _get_sudo_nopasswd_cache(self._conn)
        cached = cache.get(request.sudo_user)
        sudo_nopasswd_opt = request.transport_kwargs.pop("sudo_nopasswd", None)
        if sudo_nopasswd_opt is None:
            sudo_nopasswd_opt = self._conn.config.options.get("sudo_nopasswd")
        force_nopasswd = parse_bool(sudo_nopasswd_opt, default=False)

        if not has_pwd or cached is True or force_nopasswd:
            self._apply_prepared_sudo(request, nopasswd=True)
            return await call_next(request)

        if cached is False or request.dry_run or request.metadata.get("is_stream"):
            self._apply_prepared_sudo(request, nopasswd=False)
            return await call_next(request)

        # Первый вызов sudo с настроенным паролем: пробуем sudo -n без инъекции пароля в stdin,
        # чтобы пароль не попал в stdin целевой команды на хостах с NOPASSWD.
        orig_input_state = ("input" in request.transport_kwargs, request.transport_kwargs.get("input"))
        self._apply_prepared_sudo(request, nopasswd=True)

        if request.output_format == "bytes":
            return await self._probe_bytes_nopasswd(request, call_next, orig_input_state)

        result = await call_next(request)
        exit_code = getattr(result, "exit_code", None)
        if isinstance(exit_code, int) and exit_code != 0:
            if self._needs_password_fallback(request.sudo_user, getattr(result, "stderr", None)):
                self._apply_prepared_sudo(request, nopasswd=False, fallback_input=orig_input_state)
                return await call_next(request)
            return result

        cache[request.sudo_user] = True
        return result


class HookMiddleware:
    """Управляет вызовом пользовательских хуков ``before_run``, ``after_run`` и ``on_error``."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать HookMiddleware."""
        self._conn = conn

    async def invoke(self, event: HookEvent, *args: Any) -> None:
        """Вызвать зарегистрированные хуки для указанного события."""
        for cb in self._conn.get_hooks(event):
            res = cb(*args)
            if inspect.isawaitable(res):
                await res

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Вызвать ``before_run`` до выполнения и ``after_run`` после выполнения."""
        await self.invoke(
            "before_run",
            request.command,
            self._conn.config.host,
            request.transport_kwargs,
        )
        result = await call_next(request)
        if not request.metadata.get("is_stream"):
            await self.invoke("after_run", result)
        return result


class DryRunMiddleware:
    """Короткое замыкание выполнения при активном режиме ``dry_run``."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать DryRunMiddleware."""
        self._conn = conn

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Вернуть синтетический успешный ``Result`` без запуска транспорта при ``dry_run``."""
        if not request.dry_run:
            return await call_next(request)

        log_cmd = "***SENSITIVE***" if request.sensitive else repr(request.command)
        with log_context(
            host=self._conn.config.host,
            transport=self._conn.transport_name,
            uri=self._conn.config.uri_safe,
        ):
            log_event(
                self._conn.logger,
                logging.INFO,
                "command.dry_run",
                f"[DRY-RUN] Skipping command: {log_cmd} on {self._conn.config.uri_safe}",
                command="***REDACTED***" if request.sensitive else request.command,
                dry_run=True,
                sensitive=request.sensitive,
            )
            return Result(
                exit_code=0,
                stdout="",
                stderr="",
                duration=0.0,
                command=request.command,
                host=self._conn.config.host,
                sensitive=request.sensitive,
                parse_spec=request.parse if request.parse is not False else None,
                _dry_run=True,
            )


class ObservabilityMiddleware:
    """Отвечает за структурированное логирование ``start``/``finish``/``error``, ``raise_on_error`` и ``on_error``."""

    def __init__(self, conn: Connection, hook_middleware: HookMiddleware) -> None:
        """Инициализировать ObservabilityMiddleware."""
        self._conn = conn
        self._hooks = hook_middleware

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Залогировать выполнение команды, обработать ошибки и ``raise_on_error``."""
        log_cmd = "***SENSITIVE***" if request.sensitive else repr(request.command)
        with log_context(
            host=self._conn.config.host,
            transport=self._conn.transport_name,
            uri=self._conn.config.uri_safe,
        ):
            try:
                request.timeout = (
                    request.timeout
                    if request.timeout is not None
                    else self._conn.config.timeout
                )
                log_event(
                    self._conn.logger,
                    logging.DEBUG,
                    "command.start",
                    f"Running command: {log_cmd} on {self._conn.config.uri_safe}",
                    command="***REDACTED***" if request.sensitive else request.command,
                    sudo=request.sudo,
                    timeout=request.timeout,
                    sensitive=request.sensitive,
                )

                result = await call_next(request)

                if isinstance(result, Result) and (
                    request.sensitive or result.command != request.command
                ):
                    result = dataclasses.replace(
                        result,
                        command=request.command,
                        sensitive=request.sensitive,
                    )

                if isinstance(result, Result):
                    log_event(
                        self._conn.logger,
                        logging.DEBUG,
                        "command.finish",
                        f"Finished command: {log_cmd} on {self._conn.config.uri_safe} "
                        f"(exit_code={result.exit_code})",
                        command="***REDACTED***" if request.sensitive else request.command,
                        exit_code=result.exit_code,
                        ok=result.ok,
                        duration_ms=round(result.duration * 1000, 3),
                        sensitive=request.sensitive,
                    )

                if request.raise_on_error:
                    result.raise_for_status()

                return result

            except asyncio.CancelledError:
                raise
            except BaseException as exc:
                if request.sensitive and isinstance(exc, UniconnError):
                    exc.command = "***REDACTED***"
                    if isinstance(exc, ExecutionError) or exc.stdout is not None:
                        exc.stdout = "***REDACTED***"
                    if isinstance(exc, ExecutionError) or exc.stderr is not None:
                        exc.stderr = "***REDACTED***"
                    exc.diagnostic = None
                safe_cmd = "***REDACTED***" if request.sensitive else request.command
                safe_err = "***REDACTED***" if request.sensitive else SecretMaskingFilter._mask_string(str(exc))
                if request.sensitive:
                    with contextlib.suppress(TypeError, AttributeError):
                        if getattr(exc, "args", None):
                            exc.args = ("***REDACTED***",)
                        if hasattr(exc, "command") and getattr(exc, "command", None):
                            exc.command = "***REDACTED***"  # type: ignore[attr-defined]
                        exc.__cause__ = None
                        exc.__context__ = None
                        exc.__suppress_context__ = True
                log_event(
                    self._conn.logger,
                    logging.DEBUG,
                    "command.error",
                    f"Command error: {log_cmd} on {self._conn.config.uri_safe} "
                    f"({type(exc).__name__})",
                    command=safe_cmd,
                    error_type=type(exc).__name__,
                    error=safe_err,
                    sensitive=request.sensitive,
                )
                await self._hooks.invoke(
                    "on_error",
                    exc,
                    safe_cmd,
                    self._conn.config.host,
                )
                raise


class AutoDiagnosticMiddleware:
    """Атомарно собирает диагностический контекст (Self-Healing) при сбоях команд."""

    def __init__(
        self,
        conn: Connection,
        *,
        enabled: bool | None = None,
        timeout_budget: float = 2.0,
        max_log_lines: int = 25,
        strategy: DiagnosticStrategy | None = None,
    ) -> None:
        """Инициализировать AutoDiagnosticMiddleware."""
        self._conn = conn
        self._enabled = enabled
        self._timeout_budget = timeout_budget
        self._max_log_lines = max_log_lines
        self._strategy = strategy

    @property
    def enabled(self) -> bool | None:
        """Явный флаг активности middleware (если ``None`` — наследуется от ``conn.auto_diagnostics``)."""
        return self._enabled

    @enabled.setter
    def enabled(self, value: bool | None) -> None:
        self._enabled = value

    @property
    def timeout_budget(self) -> float:
        """Максимальный бюджет времени (в секундах) на сбор диагностики."""
        return self._timeout_budget

    @timeout_budget.setter
    def timeout_budget(self, value: float) -> None:
        self._timeout_budget = max(0.05, float(value))

    @property
    def max_log_lines(self) -> int:
        """Максимальное число строк релевантных логов в отчёте."""
        return self._max_log_lines

    @property
    def _is_probing(self) -> bool:
        """Флаг активного зондирования в текущей асинхронной задаче (защита от рекурсии)."""
        return _ACTIVE_DIAGNOSTIC_PROBE.get()

    def _known_secrets(self, request: CommandRequest) -> list[str]:
        """Собрать известные секретные строки соединения и запроса для гарантированного редактирования."""
        return collect_config_secrets(self._conn.config, extra=(request.sudo_password,))

    def _scrub_summary_secrets(
        self,
        summary: DiagnosticSummary,
        request: CommandRequest,
    ) -> DiagnosticSummary:
        """Удалить возможные вхождения сырых паролей соединения из диагностического отчёта."""
        secrets = self._known_secrets(request)
        if not secrets:
            return summary

        def _scrub(text: str) -> str:
            return scrub_known_secrets(text, secrets)

        return dataclasses.replace(
            summary,
            root_cause_hint=_scrub(summary.root_cause_hint),
            relevant_logs=[_scrub(line) for line in summary.relevant_logs],
            dmesg_tail=[_scrub(line) for line in summary.dmesg_tail],
            suggested_actions=[_scrub(act) for act in summary.suggested_actions],
        )

    async def _collect_diagnostics(
        self,
        request: CommandRequest,
        result: Result,
    ) -> DiagnosticSummary:
        """Собрать диагностический контекст через изолированные зонды с контролем тайм-бюджета."""
        strategy = self._strategy or resolve_diagnostic_strategy(self._conn)
        t0 = time.monotonic()
        deadline = t0 + self._timeout_budget

        async def _run_probe(probe_cmd: str) -> Result:
            remaining = deadline - time.monotonic()
            if remaining <= 0.02:
                raise builtins.TimeoutError("Diagnostic timeout budget exhausted")

            sudo_cache: dict[str | None, bool] | None = getattr(
                self._conn, "_sudo_nopasswd_cache", None
            )
            probe_nopasswd = bool(sudo_cache.get(request.sudo_user)) if sudo_cache else False
            exec_cmd, effective_input = prepare_sudo_command(
                probe_cmd,
                sudo=request.sudo,
                sudo_user=request.sudo_user,
                sudo_password=request.sudo_password,
                input_data=None,
                config_options=self._conn.config.options,
                config_password=self._conn.config.password,
                nopasswd=probe_nopasswd,
            )
            probe_kwargs: dict[str, Any] = {}
            if effective_input is not None:
                probe_kwargs["input"] = effective_input

            try:
                return await asyncio.wait_for(
                    self._conn.transport.run(
                        exec_cmd,
                        timeout=remaining,
                        **probe_kwargs,
                    ),
                    timeout=remaining,
                )
            except builtins.TimeoutError:
                raise
            except Exception as exc:
                log_event(
                    self._conn.logger,
                    logging.DEBUG,
                    "diagnostic.probe_failed",
                    f"Diagnostic probe failed: {exc}",
                    probe_command=probe_cmd,
                    error=str(exc),
                )
                return Result(
                    exit_code=1,
                    stdout="",
                    stderr="",
                    duration=0.0,
                    command=probe_cmd,
                    host=self._conn.config.host,
                )

        try:
            summary = await asyncio.wait_for(
                strategy.collect(
                    request.command,
                    result.stdout,
                    result.stderr,
                    result.exit_code,
                    _run_probe,
                    max_log_lines=self._max_log_lines,
                ),
                timeout=self._timeout_budget,
            )
        except builtins.TimeoutError:
            fallback = await PassiveDiagnosticStrategy().collect(
                request.command,
                result.stdout,
                result.stderr,
                result.exit_code,
                _run_probe,
                max_log_lines=self._max_log_lines,
            )
            summary = dataclasses.replace(
                fallback,
                collection_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
            )
        return self._scrub_summary_secrets(summary, request)

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Запустить сбор диагностики при ``result.exit_code != 0`` и активном ``diagnose``."""
        result = await call_next(request)

        if (
            not isinstance(result, Result)
            or result.ok
            or request.sensitive
            or request.dry_run
            or request.output_format == "bytes"
            or _ACTIVE_DIAGNOSTIC_PROBE.get()
        ):
            return result

        effective_diagnose = (
            request.diagnose
            if request.diagnose is not None
            else (
                self._enabled
                if self._enabled is not None
                else getattr(self._conn, "auto_diagnostics", False)
            )
        )
        if not effective_diagnose:
            return result

        token = _ACTIVE_DIAGNOSTIC_PROBE.set(True)
        try:
            diagnostic = await self._collect_diagnostics(request, result)
            return dataclasses.replace(result, diagnostic=diagnostic)
        except Exception as exc:
            log_event(
                self._conn.logger,
                logging.DEBUG,
                "diagnostic.error",
                f"AutoDiagnosticMiddleware error: {exc}",
                error=str(exc),
            )
            return result
        finally:
            _ACTIVE_DIAGNOSTIC_PROBE.reset(token)


class CircuitBreakerMiddleware:
    """Контролирует состояние ``CircuitBreaker`` до обращения к транспорту и фиксирует сбои."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать CircuitBreakerMiddleware."""
        self._conn = conn

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Проверить состояние цепи и обновить статистику успеха/сбоя."""
        cb = self._conn.circuit_breaker
        if not isinstance(cb, CircuitBreaker):
            return await call_next(request)

        ho_epoch = cb.check_or_raise_with_epoch(
            host=self._conn.config.host,
            command="***REDACTED***" if request.sensitive else request.command,
        )
        recorded = False
        try:
            result = await call_next(request)
        except (
            ConnectionError,
            TimeoutError,
            builtins.TimeoutError,
        ) as exc:
            if is_transient_connection_error(exc):
                cb.record_failure(epoch=ho_epoch)
                recorded = True
            raise
        else:
            cb.record_success(epoch=ho_epoch)
            recorded = True
            return result
        finally:
            if not recorded and ho_epoch is not None:
                cb.release_half_open(ho_epoch)


class RateLimitMiddleware:
    """Ограничивает частоту запуска команд через ``RateLimiter`` (Token Bucket)."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать RateLimitMiddleware."""
        self._conn = conn

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Дождаться токена ``RateLimiter`` перед передачей запроса в транспорт."""
        rl = self._conn.rate_limiter
        if isinstance(rl, RateLimiter):
            await rl.acquire()
        return await call_next(request)


def _is_ssh_channel_limit_error(exc: BaseException) -> bool:
    """Определить отказ открытия отдельного SSH-канала (MaxSessions) без обрыва TCP-соединения."""
    cause = exc.__cause__
    if cause is not None and type(cause).__name__ == "ChannelOpenError":
        return True
    msg = str(exc).lower()
    return (
        "channel open failed" in msg
        or "administratively prohibited" in msg
        or "maxsessions" in msg
    )


def _resolve_retry_wait_fn() -> Any:
    """Выбрать стратегию ожидания с учётом monkeypatch на _middlewares, connection или pipeline."""
    candidates = (
        wait_exponential_jitter,
        getattr(sys.modules.get("uniconn.core.connection"), "wait_exponential_jitter", None),
        getattr(sys.modules.get("uniconn.core.pipeline"), "wait_exponential_jitter", None),
    )
    for candidate in candidates:
        if candidate is not None and candidate is not _DEFAULT_WAIT_EXPONENTIAL_JITTER and callable(candidate):
            return candidate
    return _DEFAULT_WAIT_EXPONENTIAL_JITTER


class RetryMiddleware:
    """Выполняет повторные попытки (Exponential Backoff + Jitter) с переподключением транспорта."""

    def __init__(self, conn: Connection) -> None:
        """Инициализировать RetryMiddleware для указанного подключения."""
        self._conn = conn

    async def _disconnect_safely(self, request: CommandRequest, *, log_failures: bool) -> None:
        """Безопасно закрыть транспорт при сетевом сбое без маскировки исходного исключения."""
        try:
            await self._conn.transport.disconnect()
        except (
            OSError,
            ConnectionError,
            TimeoutError,
            builtins.TimeoutError,
            RuntimeError,
        ) as disc_exc:
            if not log_failures:
                return
            redacted_disc = "***REDACTED***" if request.sensitive else str(disc_exc)
            log_event(
                self._conn.logger,
                logging.DEBUG,
                "command.retry_disconnect_failed",
                f"Disconnect before retry failed: {redacted_disc}",
                error=redacted_disc,
                sensitive=request.sensitive,
            )

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Выполнить запрос с экспоненциальными повторными попытками при сбоях сети."""
        if not request.idempotent:
            max_attempts = 1
        elif (
            isinstance(request.retry_attempts, int)
            and not isinstance(request.retry_attempts, bool)
        ):
            max_attempts = max(1, request.retry_attempts)
        else:
            max_attempts = self._conn.retry_attempts
        if max_attempts <= 1:
            if not self._conn.transport.is_connected:
                await self._conn.transport.connect()
            try:
                return await call_next(request)
            except AuthenticationError:
                raise
            except (ConnectionError, TimeoutError, builtins.TimeoutError) as exc:
                if not _is_ssh_channel_limit_error(exc):
                    await self._disconnect_safely(request, log_failures=False)
                raise

        is_adaptive_pool_conn = bool(
            self._conn.config.options.get("_adaptive_session_pool", False)
        )
        wait_fn = _resolve_retry_wait_fn()

        log_cmd = "***SENSITIVE***" if request.sensitive else repr(request.command)
        result: Result | None = None

        def _should_retry_exc(exc: BaseException) -> bool:
            if not is_transient_connection_error(exc):
                return False
            return not (is_adaptive_pool_conn and _is_ssh_channel_limit_error(exc))

        async for attempt in AsyncRetrying(
            stop=stop_after_attempt(max_attempts),
            wait=wait_fn(initial=1, max=10),
            retry=retry_if_exception(_should_retry_exc),
            reraise=True,
        ):
            with attempt:
                try:
                    if not self._conn.transport.is_connected:
                        await self._conn.transport.connect()
                    result = await call_next(request)
                except AuthenticationError:
                    raise
                except (
                    ConnectionError,
                    TimeoutError,
                    builtins.TimeoutError,
                ) as retry_exc:
                    if is_adaptive_pool_conn and _is_ssh_channel_limit_error(retry_exc):
                        raise
                    attempt_num = attempt.retry_state.attempt_number
                    log_event(
                        self._conn.logger,
                        logging.WARNING,
                        "command.retry",
                        f"Retry attempt {attempt_num}/{max_attempts} "
                        f"for {log_cmd} on {self._conn.config.uri_safe}",
                        command="***REDACTED***" if request.sensitive else request.command,
                        attempt=attempt_num,
                        max_attempts=max_attempts,
                        error_type=type(retry_exc).__name__,
                        error="***REDACTED***" if request.sensitive else str(retry_exc),
                        sensitive=request.sensitive,
                    )
                    otel_span = request.metadata.get("otel_span")
                    if otel_span is not None and hasattr(otel_span, "add_event"):
                        otel_span.add_event(
                            "command.retry",
                            {
                                "retry.attempt": attempt_num,
                                "retry.max_attempts": max_attempts,
                                "exception.type": type(retry_exc).__name__,
                                "exception.message": (
                                    "***REDACTED***" if request.sensitive else str(retry_exc)
                                ),
                            },
                        )
                    if not _is_ssh_channel_limit_error(retry_exc):
                        await self._disconnect_safely(request, log_failures=True)
                    raise

        if result is None:
            raise RuntimeError("RetryMiddleware exhausted attempts without producing a result")
        return result
