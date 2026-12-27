# src/uniconn/core/factories.py
"""Фабричные функции конструирования, клонирования и настройки ``Connection``."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, TypeVar

from pydantic import SecretStr

from ..config.inventory import InventoryLoader
from ..config.models import ConnectionConfig
from ..plugins._loader import TransportLoader
from .pipeline import (
    AutoDiagnosticMiddleware,
    CircuitBreakerMiddleware,
    ContextMiddleware,
    DryRunMiddleware,
    HookCallback,
    HookMiddleware,
    ObservabilityMiddleware,
    RateLimitMiddleware,
    RetryMiddleware,
    SudoMiddleware,
)
from .resilience import CircuitBreaker, RateLimiter

if TYPE_CHECKING:
    from ..background._diagnostic import (
        DiagnosticConfig,
        DiagnosticSession,
        StreamSourceSpec,
    )
    from ..background._log_pipeline import LogWatchRule, MatchCallback, StallCallback
    from ..services.facts_models import FactSpec
    from ..transports.replay import CassetteContext
    from .connection import Connection

ConnT = TypeVar("ConnT", bound="Connection")

_META_KEYS = (
    "retry_attempts",
    "logger",
    "dry_run",
    "name",
    "groups",
    "rate_limit",
    "circuit_breaker",
    "auto_diagnostics",
)

_DEFAULT_MW_TYPES = (
    ContextMiddleware,
    HookMiddleware,
    DryRunMiddleware,
    ObservabilityMiddleware,
    AutoDiagnosticMiddleware,
    SudoMiddleware,
    CircuitBreakerMiddleware,
    RateLimitMiddleware,
    RetryMiddleware,
)


def _resolve_rate_limiter(
    rate_limit: float | RateLimiter | None,
    options: Mapping[str, Any],
) -> RateLimiter | None:
    """Создать или вернуть экземпляр ``RateLimiter`` из параметра или ``config.options``."""
    if isinstance(rate_limit, RateLimiter):
        return rate_limit
    if isinstance(rate_limit, int | float) and not isinstance(rate_limit, bool):
        return RateLimiter(float(rate_limit))
    opt_rate = options.get("rate_limit")
    if isinstance(opt_rate, int | float) and not isinstance(opt_rate, bool) and opt_rate > 0:
        return RateLimiter(float(opt_rate))
    return None


def _resolve_circuit_breaker(
    circuit_breaker: CircuitBreaker | bool | None,
    options: Mapping[str, Any],
) -> CircuitBreaker | None:
    """Создать или вернуть экземпляр ``CircuitBreaker`` из параметра или ``config.options``."""
    if isinstance(circuit_breaker, CircuitBreaker):
        return circuit_breaker
    if circuit_breaker is False:
        return None
    has_opt_cb = (
        options.get("circuit_breaker") is True
        or "circuit_breaker_threshold" in options
    )
    if circuit_breaker is True or (circuit_breaker is None and has_opt_cb):
        threshold = int(options.get("circuit_breaker_threshold", 5))
        recovery = float(options.get("circuit_breaker_recovery_timeout", 30.0))
        return CircuitBreaker(
            failure_threshold=threshold,
            recovery_timeout=recovery,
        )
    return None


def _resolve_auto_diagnostics(
    auto_diagnostics: bool | None,
    options: Mapping[str, Any],
) -> bool:
    """Определить флаг ``auto_diagnostics`` из явного параметра или ``config.options``."""
    if auto_diagnostics is not None:
        return bool(auto_diagnostics)
    opt_val = options.get("auto_diagnostics")
    if isinstance(opt_val, bool):
        return opt_val
    if isinstance(opt_val, str):
        return opt_val.strip().lower() in ("1", "true", "yes", "on")
    return False


def build_from_uri(
    cls: type[ConnT],
    uri: str,
    retry_attempts: int = 3,
    logger: logging.Logger | None = None,
    dry_run: bool = False,
    before_run: Sequence[HookCallback] | None = None,
    after_run: Sequence[HookCallback] | None = None,
    on_error: Sequence[HookCallback] | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    auto_diagnostics: bool | None = None,
    *,
    resolve_secrets: bool = True,
    base_dir: str | Path | None = None,
) -> ConnT:
    """Создать подключение из URI строки."""
    config = ConnectionConfig.from_uri(uri, resolve_secrets=resolve_secrets, base_dir=base_dir)
    transport_class = TransportLoader.get(config.transport)
    transport = transport_class(config)
    return cls(
        transport,
        config,
        retry_attempts,
        logger,
        dry_run=dry_run,
        before_run=before_run,
        after_run=after_run,
        on_error=on_error,
        rate_limit=rate_limit,
        circuit_breaker=circuit_breaker,
        auto_diagnostics=auto_diagnostics,
    )


def build_local(
    cls: type[ConnT],
    timeout: float = 30.0,
    retry_attempts: int = 3,
    logger: logging.Logger | None = None,
    dry_run: bool = False,
    before_run: Sequence[HookCallback] | None = None,
    after_run: Sequence[HookCallback] | None = None,
    on_error: Sequence[HookCallback] | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    auto_diagnostics: bool | None = None,
    **options: Any,
) -> ConnT:
    """Создать подключение к локальному хосту (local://)."""
    merged_opts = dict(options)
    config = ConnectionConfig(
        transport="local",
        host="localhost",
        port=None,
        timeout=timeout,
        options=merged_opts,
    )
    transport_class = TransportLoader.get("local")
    transport = transport_class(config)
    return cls(
        transport,
        config,
        retry_attempts,
        logger,
        dry_run=dry_run,
        before_run=before_run,
        after_run=after_run,
        on_error=on_error,
        rate_limit=rate_limit,
        circuit_breaker=circuit_breaker,
        auto_diagnostics=auto_diagnostics,
    )


def build_from_config(
    cls: type[ConnT],
    config: ConnectionConfig,
    retry_attempts: int = 3,
    logger: logging.Logger | None = None,
    dry_run: bool = False,
    before_run: Sequence[HookCallback] | None = None,
    after_run: Sequence[HookCallback] | None = None,
    on_error: Sequence[HookCallback] | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    auto_diagnostics: bool | None = None,
) -> ConnT:
    """Создать подключение из конфигурации."""
    transport_class = TransportLoader.get(config.transport)
    transport = transport_class(config)
    return cls(
        transport,
        config,
        retry_attempts,
        logger,
        dry_run=dry_run,
        before_run=before_run,
        after_run=after_run,
        on_error=on_error,
        rate_limit=rate_limit,
        circuit_breaker=circuit_breaker,
        auto_diagnostics=auto_diagnostics,
    )


def build_from_dict(
    cls: type[ConnT],
    data: dict[str, Any],
    retry_attempts: int = 3,
    logger: logging.Logger | None = None,
    dry_run: bool = False,
    before_run: Sequence[HookCallback] | None = None,
    after_run: Sequence[HookCallback] | None = None,
    on_error: Sequence[HookCallback] | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    auto_diagnostics: bool | None = None,
    *,
    resolve_secrets: bool = True,
    base_dir: str | Path | None = None,
    _resolve_uri_secrets: bool | None = None,
) -> ConnT:
    """Создать подключение из словаря."""
    from ..config.models import _RESOLVE_SECRETS_VAR, _SECRET_BASE_DIR_VAR

    retry = data.get("retry_attempts", retry_attempts)
    effective_dry_run = bool(data.get("dry_run", dry_run))
    effective_rate_limit = data.get("rate_limit", rate_limit)
    effective_cb = data.get("circuit_breaker", circuit_breaker)
    effective_auto_diag = data.get("auto_diagnostics", auto_diagnostics)
    uri_resolve = resolve_secrets if _resolve_uri_secrets is None else _resolve_uri_secrets
    if "uri" in data:
        conn = cls.from_uri(
            str(data["uri"]),
            retry_attempts=retry,
            logger=logger,
            dry_run=effective_dry_run,
            before_run=before_run,
            after_run=after_run,
            on_error=on_error,
            rate_limit=effective_rate_limit,
            circuit_breaker=effective_cb,
            auto_diagnostics=effective_auto_diag,
            resolve_secrets=uri_resolve,
            base_dir=base_dir,
        )
        overrides = {
            k: v
            for k, v in data.items()
            if k not in ("uri", "transport", *_META_KEYS)
            and (
                k != "host"
                or conn.config.host is None
                or (
                    conn.config.transport == "local"
                    and conn.config.host == "localhost"
                )
            )
        }
        if overrides:
            if isinstance(overrides.get("options"), dict):
                override_opts = overrides["options"]
                if resolve_secrets:
                    from ..config.models import _is_secret_option_key
                    from ..config.secrets import SecretResolver

                    resolved_overrides = {
                        str(k): (
                            SecretResolver.resolve_value(v)
                            if _is_secret_option_key(str(k))
                            else v
                        )
                        for k, v in override_opts.items()
                    }
                else:
                    resolved_overrides = dict(override_opts)
                overrides["options"] = {**conn.config.options, **resolved_overrides}
                # Avoid double-resolving already-resolved URI secret options inside clone_connection
                conn = conn.with_overrides(resolve_secrets=False, **overrides)
            else:
                conn = conn.with_overrides(resolve_secrets=resolve_secrets, **overrides)
        return conn

    token = _RESOLVE_SECRETS_VAR.set(resolve_secrets)
    base_dir_token = _SECRET_BASE_DIR_VAR.set(base_dir) if base_dir is not None else None
    try:
        config = ConnectionConfig(
            **{k: v for k, v in data.items() if k not in _META_KEYS}
        )
    finally:
        if base_dir_token is not None:
            _SECRET_BASE_DIR_VAR.reset(base_dir_token)
        _RESOLVE_SECRETS_VAR.reset(token)
    transport_class = TransportLoader.get(config.transport)
    transport = transport_class(config)
    return cls(
        transport,
        config,
        retry,
        logger,
        dry_run=effective_dry_run,
        before_run=before_run,
        after_run=after_run,
        on_error=on_error,
        rate_limit=effective_rate_limit,
        circuit_breaker=effective_cb,
        auto_diagnostics=effective_auto_diag,
    )


def build_from_file(
    cls: type[ConnT],
    path: str | Path,
    retry_attempts: int = 3,
    logger: logging.Logger | None = None,
    *,
    host: str | None = None,
    group: str | None = None,
    dry_run: bool = False,
    auto_diagnostics: bool | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    before_run: Sequence[HookCallback] | None = None,
    after_run: Sequence[HookCallback] | None = None,
    on_error: Sequence[HookCallback] | None = None,
    base_dir: str | Path | None = None,
) -> list[ConnT]:
    """Создать подключения из JSON/YAML/TOML файла (включая инвентарь с хостами и группами)."""
    entries = InventoryLoader.load_file(path, host=host, group=group, base_dir=base_dir)
    return [
        cls.from_dict(
            data,
            retry_attempts,
            logger,
            dry_run=dry_run,
            before_run=before_run,
            after_run=after_run,
            on_error=on_error,
            rate_limit=rate_limit,
            circuit_breaker=circuit_breaker,
            auto_diagnostics=auto_diagnostics,
            resolve_secrets=False,
            base_dir=base_dir,
            _resolve_uri_secrets=True,
        )
        for data in entries
    ]


def build_from_inventory(
    cls: type[ConnT],
    path: str | Path,
    host: str,
    retry_attempts: int = 3,
    logger: logging.Logger | None = None,
    *,
    dry_run: bool = False,
    auto_diagnostics: bool | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    before_run: Sequence[HookCallback] | None = None,
    after_run: Sequence[HookCallback] | None = None,
    on_error: Sequence[HookCallback] | None = None,
    base_dir: str | Path | None = None,
) -> ConnT:
    """Создать одиночное подключение по имени хоста из инвентарного файла (YAML/JSON)."""
    conns = cls.from_file(
        path,
        retry_attempts=retry_attempts,
        logger=logger,
        host=host,
        dry_run=dry_run,
        auto_diagnostics=auto_diagnostics,
        rate_limit=rate_limit,
        circuit_breaker=circuit_breaker,
        before_run=before_run,
        after_run=after_run,
        on_error=on_error,
        base_dir=base_dir,
    )
    if not conns:
        from ..exceptions import ConfigurationError

        raise ConfigurationError(f"Host {host!r} not found in inventory {path}")
    return conns[0]


def clone_connection(
    conn: ConnT,
    host: str | None = None,
    port: int | None = None,
    username: str | None = None,
    password: str | SecretStr | None = None,
    key_file: str | None = None,
    passphrase: str | SecretStr | None = None,
    ssh_config: str | bool | None = None,
    timeout: float | None = None,
    options: dict[str, Any] | None = None,
    retry_attempts: int | None = None,
    logger: logging.Logger | None = None,
    dry_run: bool | None = None,
    rate_limit: float | RateLimiter | None = None,
    circuit_breaker: CircuitBreaker | bool | None = None,
    auto_diagnostics: bool | None = None,
    *,
    resolve_secrets: bool = True,
) -> ConnT:
    """Создать копию подключения с возможностью изменения параметров."""
    from ..config.models import _RESOLVE_SECRETS_VAR, _is_secret_option_key
    from ..config.secrets import SecretResolver
    from .pipeline import HITLApprovalMiddleware

    cfg = conn.config

    if password is not None:
        resolved_pw = SecretResolver.resolve_value(password) if resolve_secrets else password
        new_password: SecretStr | None = SecretStr(resolved_pw) if isinstance(resolved_pw, str) else resolved_pw
    else:
        new_password = cfg.password

    if passphrase is not None:
        resolved_pp = SecretResolver.resolve_value(passphrase) if resolve_secrets else passphrase
        new_passphrase: SecretStr | None = SecretStr(resolved_pp) if isinstance(resolved_pp, str) else resolved_pp
    else:
        new_passphrase = cfg.passphrase

    import copy

    def _safe_copy_options(src: Mapping[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in src.items():
            if isinstance(v, (dict, list, set)):
                try:
                    out[str(k)] = copy.deepcopy(v)
                except TypeError:
                    out[str(k)] = v.copy()
            else:
                out[str(k)] = v
        return out

    if options is not None:
        raw_opts = _safe_copy_options(options)
        if resolve_secrets:
            new_options: dict[str, Any] = {
                str(k): (SecretResolver.resolve_value(v) if _is_secret_option_key(str(k)) else v)
                for k, v in raw_opts.items()
            }
        else:
            new_options = raw_opts
    else:
        new_options = _safe_copy_options(cfg.options)

    token = _RESOLVE_SECRETS_VAR.set(False)
    try:
        new_config = ConnectionConfig(
            transport=cfg.transport,
            host=host if host is not None else cfg.host,
            port=port if port is not None else cfg.port,
            username=username if username is not None else cfg.username,
            password=new_password,
            key_file=key_file if key_file is not None else cfg.key_file,
            passphrase=new_passphrase,
            ssh_config=ssh_config if ssh_config is not None else cfg.ssh_config,
            timeout=timeout if timeout is not None else cfg.timeout,
            options=new_options,
        )
    finally:
        _RESOLVE_SECRETS_VAR.reset(token)
    transport_class = TransportLoader.get(new_config.transport)
    transport = transport_class(new_config)
    new_conn = type(conn)(
        transport,
        new_config,
        conn.retry_attempts if retry_attempts is None else retry_attempts,
        logger or conn.logger,
        dry_run=conn.dry_run if dry_run is None else dry_run,
        before_run=conn.get_hooks("before_run"),
        after_run=conn.get_hooks("after_run"),
        on_error=conn.get_hooks("on_error"),
        rate_limit=conn.rate_limiter if rate_limit is None else rate_limit,
        circuit_breaker=(
            conn.circuit_breaker if circuit_breaker is None else circuit_breaker
        ),
        auto_diagnostics=(
            conn.auto_diagnostics if auto_diagnostics is None else auto_diagnostics
        ),
    )
    for attr in ("_hitl_policy", "_approval_manager", "_risk_classifier"):
        if hasattr(conn, attr):
            setattr(new_conn, attr, getattr(conn, attr))
    if getattr(conn, "_force_dry_run", False):
        new_conn._force_dry_run = True

    for obs in conn.operation_observers:
        attach_fn = getattr(obs, "_attach_connection", None)
        if callable(attach_fn):
            attach_fn(new_conn)
        else:
            new_conn.add_operation_observer(obs)

    existing_mw_types = tuple(type(m) for m in new_conn.pipeline.middlewares)
    for mw in conn.pipeline.middlewares:
        if isinstance(mw, HITLApprovalMiddleware):
            HITLApprovalMiddleware(
                new_conn,
                policy=mw._policy,
                manager=mw._manager,
                classifier=mw._classifier,
                is_production=mw._is_production,
            ).attach(new_conn)
        elif not isinstance(mw, _DEFAULT_MW_TYPES) and not isinstance(
            mw, existing_mw_types
        ):
            new_conn.pipeline.add_middleware(mw)
    return new_conn


def with_overrides_connection(
    conn: ConnT,
    *,
    resolve_secrets: bool = True,
    **overrides: Any,
) -> ConnT:
    """Создать копию подключения с переопределёнными параметрами."""
    return conn.copy(
        host=overrides.get("host"),
        port=overrides.get("port"),
        username=overrides.get("username"),
        password=overrides.get("password"),
        key_file=overrides.get("key_file"),
        passphrase=overrides.get("passphrase"),
        ssh_config=overrides.get("ssh_config"),
        timeout=overrides.get("timeout"),
        options=overrides.get("options"),
        retry_attempts=overrides.get("retry_attempts"),
        logger=overrides.get("logger"),
        dry_run=overrides.get("dry_run"),
        rate_limit=overrides.get("rate_limit"),
        circuit_breaker=overrides.get("circuit_breaker"),
        auto_diagnostics=overrides.get("auto_diagnostics"),
        resolve_secrets=resolve_secrets,
    )


def open_cassette_context(
    conn: Connection,
    path: str | Path,
    *,
    mode: Any = "once",
    match_on: Sequence[Literal["command", "cwd", "sudo"]] = ("command", "cwd", "sudo"),
    normalize_temp: bool = True,
    allow_playback_repeats: bool = True,
    mask_secrets: bool = True,
) -> CassetteContext:
    """Асинхронный контекстный менеджер записи и воспроизведения кассет взаимодействий."""
    from ..transports.replay import CassetteContext

    return CassetteContext(
        conn,
        path,
        mode=mode,
        match_on=match_on,
        normalize_temp=normalize_temp,
        allow_playback_repeats=allow_playback_repeats,
        mask_secrets=mask_secrets,
    )


def open_diagnostic_session(
    conn: Connection,
    config: DiagnosticConfig | Mapping[str, Any] | str | Path | None = None,
    *,
    spec: FactSpec | Mapping[str, Any] | str | Path | None = None,
    static_logs: FactSpec | Sequence[Any] | Mapping[str, Any] | None = None,
    streams: Sequence[StreamSourceSpec | Mapping[str, Any] | str] | None = None,
    watch_rules: Sequence[LogWatchRule | Mapping[str, Any] | str]
    | Mapping[str, Any]
    | str
    | None = None,
    on_match: MatchCallback | None = None,
    on_stall: StallCallback | None = None,
    enable_timeline: bool | None = None,
    local_dir: str | Path | None = None,
    archive_path: str | Path | None = None,
    archive_format: Literal[
        "tar", "tar.gz", "tgz", "tar.bz2", "tar.xz", "zip", "7z", "none"
    ]
    | None = None,
    forward_to: Connection | str | None = None,
    forward_remote_dir: str | None = None,
    fsync_realtime: bool | None = None,
    gather_pre_facts: bool | None = None,
    gather_post_facts: bool | None = None,
    handle_signals: bool | None = None,
    stop_event: asyncio.Event | None = None,
    finalize_timeout: float | None = None,
) -> DiagnosticSession:
    """Открыть комплексную диагностическую сессию (слепки + фоновые потоки логов + архивация)."""
    from ..background._diagnostic import DiagnosticSession

    return DiagnosticSession(
        conn,
        config=config,
        spec=spec,
        static_logs=static_logs,
        streams=streams,
        watch_rules=watch_rules,
        on_match=on_match,
        on_stall=on_stall,
        enable_timeline=enable_timeline,
        local_dir=local_dir,
        archive_path=archive_path,
        archive_format=archive_format,
        forward_to=forward_to,
        forward_remote_dir=forward_remote_dir,
        fsync_realtime=fsync_realtime,
        gather_pre_facts=gather_pre_facts,
        gather_post_facts=gather_post_facts,
        handle_signals=handle_signals,
        stop_event=stop_event,
        finalize_timeout=finalize_timeout,
    )


build_from_uri.__name__ = "from_uri"
build_from_config.__name__ = "from_config"
build_from_dict.__name__ = "from_dict"
build_from_file.__name__ = "from_file"
build_from_inventory.__name__ = "from_inventory"
clone_connection.__name__ = "copy"
with_overrides_connection.__name__ = "with_overrides"
open_cassette_context.__name__ = "use_cassette"
open_diagnostic_session.__name__ = "diagnostic_session"

__all__ = [
    "_resolve_circuit_breaker",
    "_resolve_rate_limiter",
    "build_from_config",
    "build_from_dict",
    "build_from_file",
    "build_from_inventory",
    "build_from_uri",
    "clone_connection",
    "open_cassette_context",
    "open_diagnostic_session",
    "with_overrides_connection",
]
