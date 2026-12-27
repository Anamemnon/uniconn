# src/uniconn/_logging.py
"""Модуль логирования uniconn с поддержкой structlog, JSONL и маскирования секретов.

Предоставляет:
- ``configure_logging()`` — единая настройка структурированных логов (``json`` для
  Grafana Loki / ClickHouse / InfluxDB или ``console`` для терминала) поверх
  ``structlog`` и стандартного ``logging``;
- ``get_struct_logger()`` — получение типизированного ``structlog``-логгера;
- ``log_context()`` / ``bind_log_context()`` / ``clear_log_context()`` — привязка
  контекстных метаданных (``host``, ``transport``, ``run_id``, ``env`` и др.) через
  ``contextvars`` для асинхронных и синхронных вызовов;
- ``redact_event_dict()`` и ``SecretMaskingFilter`` — автоматическая фильтрация
  паролей, ``SecretStr``, токенов и вывода ``sensitive``-команд;
- ``get_logger()`` и ``setup_file_logging()`` — функции настройки стандартного
  ``logging`` с ротацией файлов и обратной совместимостью.
"""

from __future__ import annotations

import logging
import logging.handlers
import re
import sys
from collections.abc import Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal, TextIO

import structlog
from pydantic import SecretStr

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "sudo_password",
        "passphrase",
        "key_passphrase",
        "secret",
        "token",
        "api_key",
        "private_key",
    }
)
_EXTRA_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "x-auth-token",
        "pveauthcookie",
        "csrfpreventiontoken",
        "api-key",
    }
)
_SENSITIVE_KEY_SUFFIXES: tuple[str, ...] = (
    "_password",
    "-password",
    "_passphrase",
    "-passphrase",
    "_secret",
    "-secret",
    "_token",
    "-token",
    "_api_key",
    "-api-key",
)
_KV_SEP = r'(?:["\']?\s*=\s*|["\']?\s*:\s*)'
_KV_VAL = r'(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S+)'
_HEADER_VAL = _KV_VAL
_INLINE_SECRET_URI_MASK_RE = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9+.-]*://[^/?#:]*:)([a-zA-Z][a-zA-Z0-9+.-]*://[^@]+)(@[^/?#@]+(?:[/?#].*)?)$"
)
_URI_QUERY_SECRET_RE = re.compile(
    r"((?:^|[&;])([a-zA-Z0-9_.-]*?)=)([^&#\s]+)",
)
_URI_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passphrase",
        "sudo_password",
        "enable_password",
        "proxy_password",
        "key_passphrase",
        "token_secret",
        "token",
        "auth_token",
        "api_token",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "secret",
        "api_key",
        "api-key",
        "key",
        "pwd",
        "pass",
        "passwd",
        "auth",
        "jwt",
        "credential",
        "bearer",
    }
)
_URI_AUTH_MODE_VALUES: frozenset[str] = frozenset(
    {"auto", "basic", "session", "token", "kerberos", "ntlm", "credssp", "ssl", "none"}
)
_BARE_TOKEN_PREFIXES: tuple[str, ...] = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "sk-",
    "AKIA",
)


def _is_sensitive_key(key_lower: str) -> bool:
    return (
        key_lower in SENSITIVE_KEYS
        or key_lower in _EXTRA_SENSITIVE_KEY_NAMES
        or key_lower.endswith(_SENSITIVE_KEY_SUFFIXES)
    )


def _redact_uri_kv(segment: str) -> str:
    """Замаскировать секретные ``k=v`` пары в query или fragment части URI."""
    if not segment or "=" not in segment:
        return segment

    def _sub(match: re.Match[str]) -> str:
        prefix, key, val = match.group(1), match.group(2).lower(), match.group(3)
        if key == "auth" and val.lower() in _URI_AUTH_MODE_VALUES:
            return match.group(0)
        if key in _URI_SECRET_KEYS or key.endswith(_SENSITIVE_KEY_SUFFIXES):
            return f"{prefix}***REDACTED***"
        return match.group(0)

    return _URI_QUERY_SECRET_RE.sub(_sub, segment)


def _mask_userinfo(userinfo: str) -> str:
    """Замаскировать пароль или bare-токен в ``userinfo`` части URI."""
    if ":" in userinfo:
        user, _ = userinfo.split(":", 1)
        return f"{user}:***REDACTED***"
    if (
        "=" in userinfo
        or userinfo.startswith(_BARE_TOKEN_PREFIXES)
        or (len(userinfo) >= 32 and " " not in userinfo)
    ):
        return "***REDACTED***"
    return userinfo


def mask_uri_secrets(uri: str) -> str:
    """Замаскировать учётные данные, inline-секреты, query- и fragment-параметры в URI."""
    if not uri:
        return uri
    try:
        inline_match = _INLINE_SECRET_URI_MASK_RE.match(uri)
        if inline_match is not None:
            prefix, _, suffix = inline_match.groups()
            masked_suffix = _mask_uri_tail(suffix)
            return f"{prefix}***REDACTED***{masked_suffix}"

        scheme_sep = uri.find("://")
        if scheme_sep == -1:
            return SecretMaskingFilter._mask_string(uri)

        scheme_prefix = uri[: scheme_sep + 3]
        rest = uri[scheme_sep + 3 :]
        auth_end = len(rest)
        for sep in ("/", "?", "#"):
            pos = rest.find(sep)
            if pos != -1 and pos < auth_end:
                auth_end = pos
        raw_authority = rest[:auth_end]
        tail = rest[auth_end:]
        if "@" in raw_authority:
            at_idx = raw_authority.rfind("@")
            before_at = raw_authority[:at_idx]
            hostinfo = raw_authority[at_idx + 1 :]
            if hostinfo and not any(ch.isspace() for ch in hostinfo):
                masked_head = f"{_mask_userinfo(before_at)}@{hostinfo}"
                return f"{scheme_prefix}{masked_head}{_mask_uri_tail(tail)}"

        # Handle raw '/', '?', '#' or '://' inside user:password before '@host',
        # without misclassifying path '/@user' or query '?email=a@b' on host:port URIs.
        from ._utils import has_non_port_colon

        if has_non_port_colon(raw_authority):
            rest_before_eq = rest.split("=", 1)[0]
            at_idx = rest_before_eq.rfind("@")
            if at_idx != -1:
                before_at = rest[:at_idx]
                after_at = rest[at_idx + 1 :]
                tail_idx = len(after_at)
                for sep in ("/", "?", "#"):
                    pos = after_at.find(sep)
                    if pos != -1 and pos < tail_idx:
                        tail_idx = pos
                hostinfo = after_at[:tail_idx]
                after_tail = after_at[tail_idx:]
                if hostinfo and not any(ch.isspace() for ch in hostinfo):
                    masked_head = f"{_mask_userinfo(before_at)}@{hostinfo}"
                    return f"{scheme_prefix}{masked_head}{_mask_uri_tail(after_tail)}"

        return f"{scheme_prefix}{raw_authority}{_mask_uri_tail(tail)}"
    except (ValueError, TypeError, AttributeError):
        return SecretMaskingFilter._mask_string(uri)


def _mask_uri_tail(tail: str) -> str:
    """Замаскировать query и fragment сегменты хвоста URI."""
    if not tail:
        return tail
    if "#" in tail:
        before_frag, frag = tail.split("#", 1)
        frag_suffix = f"#{_redact_uri_kv(frag)}"
    else:
        before_frag = tail
        frag_suffix = ""

    if "?" in before_frag:
        path_part, query_part = before_frag.split("?", 1)
        return f"{path_part}?{_redact_uri_kv(query_part)}{frag_suffix}"
    return f"{before_frag}{frag_suffix}"


class SecretMaskingFilter(logging.Filter):
    """Фильтр для маскирования чувствительных данных в записях стандартного logging."""

    _MASK_RULES: tuple[tuple[str, str, str], ...] = (
        (
            "pem_key",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
            "***REDACTED_PRIVATE_KEY***",
        ),
        ("auth_bearer", r'Authorization["\']?\s*:\s*["\']?Bearer\s+[^\s"\',}]+', "Authorization: Bearer ***"),
        ("auth_basic", r'Authorization["\']?\s*:\s*["\']?Basic\s+[^\s"\',}]+', "Authorization: Basic ***"),
        ("auth_token", r'Authorization["\']?\s*:\s*["\']?Token\s+[^\s"\',}]+', "Authorization: Token ***"),
        ("auth_digest", r'Authorization["\']?\s*:\s*["\']?Digest\s+[^\r\n;]+', "Authorization: Digest ***"),
        ("bearer", r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", "Bearer ***"),
        ("jwt", r"(?-i:\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]*)", "***REDACTED_JWT***"),
        ("x_auth_token", rf'X-Auth-Token["\']?\s*:\s*{_HEADER_VAL}', "X-Auth-Token: ***"),
        ("pve_auth_cookie", rf'PVEAuthCookie["\']?\s*[=:]\s*{_HEADER_VAL}', "PVEAuthCookie=***"),
        ("csrf_token", rf'CSRFPreventionToken["\']?\s*:\s*{_HEADER_VAL}', "CSRFPreventionToken: ***"),
        ("pve_token", r"PVEAPIToken=\S+", "PVEAPIToken=***"),
        ("aws_secret", rf'["\']?aws_secret_access_key{_KV_SEP}{_KV_VAL}', "aws_secret_access_key=***"),
        ("private_key", rf'["\']?private[_-]?key{_KV_SEP}{_KV_VAL}', "private_key=***"),
        ("api_key", rf'["\']?api[_-]?key{_KV_SEP}{_KV_VAL}', "api_key=***"),
        ("sudo_password", rf'["\']?sudo_password{_KV_SEP}{_KV_VAL}', "sudo_password=***"),
        ("passphrase", rf'["\']?passphrase{_KV_SEP}{_KV_VAL}', "passphrase=***"),
        ("password", rf'["\']?password{_KV_SEP}{_KV_VAL}', "password=***"),
        ("pass_short", rf'(?:(?<=_)|(?<=-)|\b)pass{_KV_SEP}{_KV_VAL}', "pass=***"),
        ("secret", rf'["\']?secret{_KV_SEP}{_KV_VAL}', "secret=***"),
        ("token", rf'["\']?token{_KV_SEP}{_KV_VAL}', "token=***"),
        ("uri", r"://[^:\s/?#]+:[^\s/?#]+@", "://***:***@"),
    )

    PATTERNS: list[tuple[re.Pattern[str], str]] = [
        (re.compile(pattern, re.IGNORECASE), replacement)
        for _, pattern, replacement in _MASK_RULES
    ]

    _MASTER_PATTERN: re.Pattern[str] = re.compile(
        "|".join(f"(?P<{name}>{pattern})" for name, pattern, _ in _MASK_RULES),
        re.IGNORECASE,
    )

    _MASK_REPLACEMENTS: dict[str, str] = {
        name: replacement for name, _, replacement in _MASK_RULES
    }

    def __init__(self, name: str = "") -> None:
        """Инициализировать фильтр маскирования секретов."""
        super().__init__(name)
        self._enabled = True

    def filter(self, record: logging.LogRecord) -> bool:
        """Отфильтровать и замаскировать секреты в ``LogRecord``."""
        if not self._enabled:
            return True

        if isinstance(record.msg, str):
            record.msg = self._mask_string(record.msg)

        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(self._mask_value(arg) for arg in record.args)
            elif isinstance(record.args, dict):
                record.args = {
                    k: self._mask_value(v) for k, v in record.args.items()
                }

        return True

    @classmethod
    def _replace_match(cls, match: re.Match[str]) -> str:
        group_name = match.lastgroup
        if group_name is not None:
            return cls._MASK_REPLACEMENTS[group_name]
        return "***"

    @classmethod
    def _mask_string(cls, value: str) -> str:
        if not value or (
            "=" not in value
            and ":" not in value
            and "@" not in value
            and "-----" not in value
            and "eyJ" not in value
            and "Bearer" not in value
            and "bearer" not in value
            and "BEARER" not in value
        ):
            return value
        return cls._MASTER_PATTERN.sub(cls._replace_match, value)

    def _mask_value(self, value: Any) -> Any:
        if isinstance(value, SecretStr):
            return "***REDACTED***"
        if isinstance(value, str):
            return self._mask_string(value)
        return value


def _sanitize_value(
    key: str,
    value: Any,
    *,
    sensitive_mode: bool = False,
    mask_patterns: bool = True,
) -> Any:
    """Рекурсивно замаскировать секреты в значении поля структурированного лога (Copy-on-Write)."""
    if value is None or isinstance(value, (int, float, bool)):
        return value

    key_lower = key.lower()
    if _is_sensitive_key(key_lower) or isinstance(value, SecretStr):
        return "***REDACTED***"

    if sensitive_mode and key_lower in {"command", "stdout", "stderr", "input"}:
        return "***REDACTED***"

    if isinstance(value, str):
        return SecretMaskingFilter._mask_string(value) if mask_patterns else value

    if isinstance(value, Mapping):
        mutated_dict: dict[str, Any] | None = None
        for k, v in value.items():
            sk = str(k)
            sv = _sanitize_value(
                sk, v, sensitive_mode=sensitive_mode, mask_patterns=mask_patterns
            )
            if mutated_dict is not None:
                mutated_dict[sk] = sv
            elif sv is not v or not isinstance(k, str):
                mutated_dict = {str(orig_k): orig_v for orig_k, orig_v in value.items()}
                mutated_dict[sk] = sv
        return mutated_dict if mutated_dict is not None else value

    if isinstance(value, (list, tuple)):
        mutated_list: list[Any] | None = None
        for idx, item in enumerate(value):
            s_item = _sanitize_value(
                key, item, sensitive_mode=sensitive_mode, mask_patterns=mask_patterns
            )
            if mutated_list is not None:
                mutated_list.append(s_item)
            elif s_item is not item:
                mutated_list = list(value[:idx])
                mutated_list.append(s_item)
        if mutated_list is None:
            return value
        return tuple(mutated_list) if isinstance(value, tuple) else mutated_list

    return value


def sanitize_nested_value(
    value: Any,
    *,
    sensitive_mode: bool = False,
    mask_patterns: bool = True,
) -> Any:
    """Рекурсивно замаскировать секреты по ключам словарей и строковым шаблонам."""
    return _sanitize_value(
        "",
        value,
        sensitive_mode=sensitive_mode,
        mask_patterns=mask_patterns,
    )


def redact_sensitive_event_dict(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Процессор ``structlog`` для скрытия полей sensitive=True и SecretStr без маскирования паттернов."""
    is_sensitive = bool(event_dict.get("sensitive", False))
    for key in list(event_dict.keys()):
        if key.startswith("_"):
            continue
        event_dict[key] = _sanitize_value(
            key,
            event_dict[key],
            sensitive_mode=is_sensitive,
            mask_patterns=False,
        )
    return event_dict


def redact_event_dict(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Процессор ``structlog`` для централизованного маскирования секретов в полях лога.

    Автоматически маскирует:
    - значения типа ``pydantic.SecretStr``;
    - ключи из ``SENSITIVE_KEYS`` (``password``, ``sudo_password``, ``token`` и т.д.);
    - поля ``command``, ``stdout``, ``stderr`` при ``sensitive=True``;
    - пароли внутри URI и подстрок вида ``password=...``.
    """
    is_sensitive = bool(event_dict.get("sensitive", False))
    for key in list(event_dict.keys()):
        if key.startswith("_"):
            continue
        event_dict[key] = _sanitize_value(
            key,
            event_dict[key],
            sensitive_mode=is_sensitive,
            mask_patterns=True,
        )
    return event_dict


def _merge_record_extra(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Перенести структурированные поля из ``LogRecord._uniconn_fields`` в ``event_dict``."""
    record = event_dict.get("_record")
    if record is not None:
        extra_fields = getattr(record, "_uniconn_fields", None)
        if isinstance(extra_fields, dict):
            for k, v in extra_fields.items():
                event_dict.setdefault(k, v)
        event_name = getattr(record, "_uniconn_event", None)
        if isinstance(event_name, str) and event_name:
            event_dict["event"] = event_name
    return event_dict


# ─── Контекстные переменные (contextvars) ──────────────────────────


def bind_log_context(**kwargs: Any) -> dict[str, Any]:
    """Привязать структурированные поля к текущему асинхронному контексту (``contextvars``).

    Все последующие записи логов в текущей корутине или потоке автоматически
    получат указанные поля (например, ``host``, ``transport``, ``run_id``, ``env``).
    """
    return dict(structlog.contextvars.bind_contextvars(**kwargs))


def unbind_log_context(*keys: str) -> None:
    """Удалить указанные ключи из контекста логирования текущей задачи."""
    structlog.contextvars.unbind_contextvars(*keys)


def clear_log_context() -> None:
    """Очистить все контекстные переменные логирования в текущей задаче."""
    structlog.contextvars.clear_contextvars()


def get_log_context() -> dict[str, Any]:
    """Получить текущий словарь контекстных переменных логирования."""
    return structlog.contextvars.get_contextvars()


class _LogContextManager:
    """Универсальный (sync + async) контекстный менеджер для привязки полей лога."""

    def __init__(self, **kwargs: Any) -> None:
        self._kwargs = kwargs
        self._tokens: dict[str, Any] = {}

    def __enter__(self) -> _LogContextManager:
        self._tokens = dict(structlog.contextvars.bind_contextvars(**self._kwargs))
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._tokens:
            structlog.contextvars.reset_contextvars(**self._tokens)
            self._tokens = {}

    async def __aenter__(self) -> _LogContextManager:
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.__exit__(exc_type, exc_val, exc_tb)


@contextmanager
def _sync_log_context(**kwargs: Any) -> Iterator[None]:
    with _LogContextManager(**kwargs):
        yield


def log_context(**kwargs: Any) -> _LogContextManager:
    """Контекстный менеджер (``with`` и ``async with``) для временной привязки полей лога.

    Пример:
        >>> with log_context(service="deploy", datacenter="eu-1"):
        ...     await conn.run("uptime")
    """
    return _LogContextManager(**kwargs)


# ─── Форматтеры и настройка structlog / stdlib ─────────────────────

DEFAULT_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
DETAILED_FORMAT = (
    "%(asctime)s - %(name)s - %(levelname)s - %(module)s:%(lineno)d"
    " - %(message)s"
)


def _build_processor_formatter(
    fmt: Literal["console", "json"] = "console",
    mask_secrets: bool = True,
) -> structlog.stdlib.ProcessorFormatter:
    """Создать ``ProcessorFormatter`` для рендеринга записей в JSON или консоль."""
    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _merge_record_extra,
    ]
    if mask_secrets:
        shared_processors.append(redact_event_dict)
    else:
        shared_processors.append(redact_sensitive_event_dict)

    renderer: Any
    if fmt == "json":
        renderer = structlog.processors.JSONRenderer(ensure_ascii=False)
    else:
        renderer = structlog.dev.ConsoleRenderer(colors=False)

    return structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )


def configure_logging(
    level: int | str = logging.INFO,
    fmt: Literal["console", "json"] = "console",
    stream: TextIO | None = None,
    log_file: str | Path | None = None,
    mask_secrets: bool = True,
    logger_name: str = "uniconn",
) -> logging.Logger:
    """Настроить структурированное логирование ``uniconn`` на базе ``structlog``.

    В режиме ``fmt="json"`` каждая запись выводится в виде однострочного JSON-объекта
    с полями ``timestamp`` (ISO-8601 UTC), ``level``, ``logger``, ``event`` и всеми
    метриками выполнения (``host``, ``transport``, ``command``, ``exit_code``,
    ``ok``, ``duration_ms``, ``attempt``, ``run_id``), готовыми к отправке в
    Grafana Loki, ClickHouse, InfluxDB, Vector или ELK.

    Args:
        level: Уровень логирования (``"DEBUG"``, ``"INFO"``, ``"WARNING"``, ``"ERROR"``)
        fmt: Формат вывода — ``"console"`` (key-value) или ``"json"`` (JSONL)
        stream: Поток вывода (по умолчанию ``sys.stderr``)
        log_file: Опциональный путь к файлу для записи структурированных логов
        mask_secrets: Автоматически маскировать пароли и секреты (по умолчанию ``True``)
        logger_name: Имя корневого логгера пакета (по умолчанию ``"uniconn"``)

    Returns:
        Настроенный экземпляр ``logging.Logger``

    """
    resolved_level = (
        getattr(logging, level.upper(), logging.INFO)
        if isinstance(level, str)
        else level
    )

    processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]
    if mask_secrets:
        processors.append(redact_event_dict)
    else:
        processors.append(redact_sensitive_event_dict)
    processors.append(structlog.stdlib.ProcessorFormatter.wrap_for_formatter)

    structlog.configure(
        processors=processors,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )

    formatter = _build_processor_formatter(fmt=fmt, mask_secrets=mask_secrets)
    logger = logging.getLogger(logger_name)
    logger.setLevel(resolved_level)
    logger.handlers.clear()
    logger.propagate = False

    target_stream = stream if stream is not None else sys.stderr
    stream_handler = logging.StreamHandler(target_stream)
    stream_handler.setLevel(resolved_level)
    stream_handler.setFormatter(formatter)
    if mask_secrets:
        stream_handler.addFilter(SecretMaskingFilter())
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(str(log_path), encoding="utf-8")
        file_handler.setLevel(resolved_level)
        file_handler.setFormatter(formatter)
        if mask_secrets:
            file_handler.addFilter(SecretMaskingFilter())
        logger.addHandler(file_handler)

    return logger


def get_struct_logger(
    name: str = "uniconn",
    **initial_values: Any,
) -> structlog.stdlib.BoundLogger:
    """Получить типизированный структурированный логгер ``structlog``.

    Args:
        name: Имя логгера (по умолчанию ``"uniconn"``)
        **initial_values: Начальные поля контекста для привязки к логгеру

    Returns:
        Экземпляр ``structlog.stdlib.BoundLogger``

    """
    return structlog.get_logger(name, **initial_values)


def log_event(
    logger: Any,
    level: int,
    event: str,
    message: str | None = None,
    **fields: Any,
) -> None:
    """Записать структурированное событие в ``structlog`` или стандартный ``logging.Logger``.

    Сохраняет полную совместимость со стандартным ``logging.Logger``:
    - если подключён ``ProcessorFormatter`` (через ``configure_logging()``),
      все ``fields`` и ``contextvars`` сериализуются как поля верхнего уровня в JSON
      или key-value консоль;
    - если используется стандартный текстовый ``Formatter``, выводится читаемое
      сообщение ``message`` (или ``event``), а поля передаются в ``extra``.
    """
    clean_fields: dict[str, Any] = {**get_log_context(), **fields}

    if isinstance(logger, logging.Logger):
        display_msg = message if message is not None else event
        logger.log(
            level,
            display_msg,
            extra={
                "_uniconn_fields": clean_fields,
                "_uniconn_event": event,
            },
        )
        return

    level_name = logging.getLevelName(level).lower()
    log_method = getattr(logger, level_name, None)
    if callable(log_method):
        log_method(event, **clean_fields)


def _create_handler(
    handler: logging.Handler,
    level: int | str,
    fmt: str,
    mask_secrets: bool,
) -> logging.Handler:
    """Настроить handler с форматтером и маскированием."""
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(fmt))
    if mask_secrets:
        handler.addFilter(SecretMaskingFilter())
    return handler


def setup_file_logging(
    log_file: str | Path,
    level: int | str = logging.DEBUG,
    fmt: str = DEFAULT_FORMAT,
    mask_secrets: bool = True,
    rotation: Literal["size", "time"] = "size",
    max_bytes: int = 10 * 1024 * 1024,  # 10 MB
    backup_count: int = 5,
    when: str = "midnight",
    interval: int = 1,
    logger_name: str = "uniconn",
    also_console: bool = False,
    structured: bool = False,
) -> logging.Logger:
    """Настроить логирование в файл с ротацией.

    Поддерживает два режима ротации:
    - **size**: RotatingFileHandler — ротация по размеру файла
    - **time**: TimedRotatingFileHandler — ротация по времени

    При ``structured=True`` записи форматируются в однострочный JSONL через
    ``structlog`` (с полями ``timestamp``, ``level``, ``event``, ``host`` и т.д.).

    Args:
        log_file: Путь к файлу лога
        level: Уровень логирования (DEBUG, INFO, WARNING, ERROR)
        fmt: Формат сообщений (для текстового режима)
        mask_secrets: Маскировать пароли и секреты
        rotation: Тип ротации — ``"size"`` или ``"time"``
        max_bytes: Максимальный размер файла (для ``rotation="size"``)
        backup_count: Количество файлов backups
        when: Единица времени для time-ротации
            (``'S'``, ``'M'``, ``'H'``, ``'D'``, ``'midnight'``,
            ``'W0'``–``'W6'``)
        interval: Интервал ротации в единицах ``when``
        logger_name: Имя логгера
        also_console: Добавить также консольный handler
        structured: Использовать JSONL-формат ``structlog`` вместо текстового шаблона

    Returns:
        Настроенный Logger

    """
    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.DEBUG)

    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    file_handler: logging.Handler
    if rotation == "size":
        file_handler = logging.handlers.RotatingFileHandler(
            str(log_path),
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
    else:
        file_handler = logging.handlers.TimedRotatingFileHandler(
            str(log_path),
            when=when,
            interval=interval,
            backupCount=backup_count,
            encoding="utf-8",
        )

    if structured:
        json_formatter = _build_processor_formatter(
            fmt="json",
            mask_secrets=mask_secrets,
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(json_formatter)
        if mask_secrets:
            file_handler.addFilter(SecretMaskingFilter())
    else:
        _create_handler(file_handler, level, fmt, mask_secrets)

    logger.addHandler(file_handler)

    if also_console:
        console_handler = logging.StreamHandler()
        if structured:
            console_formatter = _build_processor_formatter(
                fmt="console",
                mask_secrets=mask_secrets,
            )
            console_handler.setLevel(logging.INFO)
            console_handler.setFormatter(console_formatter)
            if mask_secrets:
                console_handler.addFilter(SecretMaskingFilter())
        else:
            _create_handler(console_handler, logging.INFO, fmt, mask_secrets)
        logger.addHandler(console_handler)

    return logger


def get_logger(
    name: str = "uniconn",
    level: int | str = logging.INFO,
    mask_secrets: bool = True,
) -> logging.Logger:
    """Получить logger с маскированием секретов.

    Маскирующий фильтр вешается на handlers, а не на logger:
    фильтры логгера применяются только к записям самого логгера
    и НЕ наследуются дочерними (``uniconn.transports._ssh`` и т.п.),
    а фильтры handler'ов срабатывают и на записи, проброшенные
    дочерними логгерами через propagation.

    Args:
        name: Имя логгера
        level: Уровень логирования
        mask_secrets: Маскировать пароли и секреты

    Returns:
        Настроенный Logger

    """
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter(DEFAULT_FORMAT))
        logger.addHandler(handler)

    if mask_secrets:
        for handler in logger.handlers:
            if not any(
                isinstance(f, SecretMaskingFilter) for f in handler.filters
            ):
                handler.addFilter(SecretMaskingFilter())

    return logger
