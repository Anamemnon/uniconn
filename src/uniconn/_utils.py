# src/uniconn/_utils.py
"""Легковесные утилиты без импорта подпакетов ядра: экранирование PowerShell/cmd, валидация env и парсинг bool."""

from __future__ import annotations

import base64
import codecs
import difflib
import importlib
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import asyncio

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_CMD_UNSAFE_RE = re.compile(r'["\u201c\u201d\u201e&|<>^%!\r\n\x00;`$()]')
_TRUE_STRINGS = frozenset({"1", "true", "yes", "on", "y"})
_FALSE_STRINGS = frozenset({"0", "false", "no", "off", "n", ""})
_PS_SINGLE_QUOTES: tuple[str, ...] = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def ps_quote(value: str) -> str:
    """Экранировать строку как безопасный литерал PowerShell в одинарных кавычках.

    Удваивает ASCII-апостроф и все Unicode-варианты одинарных кавычек, которые парсер
    PowerShell интерпретирует как закрывающий делимитер строкового литерала.
    """
    text = str(value)
    if "\x00" in text:
        raise ValueError("NUL byte is not allowed in PowerShell string literal")
    for q in _PS_SINGLE_QUOTES:
        if q in text:
            text = text.replace(q, q + q)
    return "'" + text + "'"


def ps_encoded_command(script: str) -> str:
    """Сформировать инъекционно-безопасную команду ``powershell -NoProfile -NonInteractive -EncodedCommand ...``."""
    if "\x00" in script:
        raise ValueError("NUL byte is not allowed in PowerShell script")
    try:
        raw_utf16 = script.encode("utf-16le")
    except UnicodeEncodeError as exc:
        raise ValueError("Lone Unicode surrogate is not allowed in PowerShell script") from exc
    encoded = base64.b64encode(raw_utf16).decode("ascii")
    return f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}"


def has_cmd_metacharacters(value: str) -> bool:
    """Проверить, содержит ли строка метасимволы ``cmd.exe`` или управляющие символы."""
    return bool(_CMD_UNSAFE_RE.search(value))


def validate_env_key(key: Any) -> str:
    """Проверить корректность имени переменной окружения (защита от инъекции ключей)."""
    key_str = str(key)
    if not _ENV_KEY_RE.fullmatch(key_str):
        raise ValueError(f"Invalid environment variable name: {key_str!r}")
    return key_str


def validate_windows_interpreter(interpreter: str) -> str:
    """Проверить путь/имя интерпретатора Python на Windows на отсутствие shell-инъекции."""
    cleaned = interpreter.strip()
    if not cleaned:
        raise ValueError("Empty python_interpreter is not allowed")
    if any(
        ch in cleaned
        for ch in (
            '"', "\u201c", "\u201d", "\u201e",
            "'", "\u2018", "\u2019", "\u201a", "\u201b",
            "`", "$", ";", "|", "&", "<", ">", "%", "!", "^", "\r", "\n", "\x00",
        )
    ):
        raise ValueError(f"Unsafe characters in python_interpreter: {interpreter!r}")
    return cleaned


def validate_safe_identifier(value: str, *, label: str = "identifier", max_length: int = 128) -> str:
    r"""Проверить безопасный идентификатор (имя сессии, имя файла хоста) без ``..``, ``/`` и ``\\``."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {label}: expected str, got {type(value).__name__}")
    if (
        not value
        or len(value) > max_length
        or ".." in value
        or not _SAFE_IDENTIFIER_RE.fullmatch(value)
    ):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def validate_cli_operand(value: str, *, label: str = "argument") -> str:
    """Проверить позиционный CLI-аргумент (имя пакета/сервиса/домена) на ведущий ``-`` и управляющие символы."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {label}: expected str, got {type(value).__name__}")
    if not value.strip() or value.startswith("-") or any(ch in value for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def has_non_port_colon(authority: str) -> bool:
    """Определить, содержит ли сегмент до ``/?#`` двоеточие ``user:password``, а не ``host:port`` или IPv6."""
    if ":" not in authority:
        return False
    if authority.startswith("[") and "]" in authority:
        after = authority.split("]", 1)[1]
        return not (after == "" or (after.startswith(":") and after[1:].isdigit()))
    if authority.count(":") == 1:
        _, maybe_port = authority.split(":", 1)
        return not maybe_port.isdigit()
    # Multiple colons: bare IPv6 contains only hex digits and ':'
    return not all(ch in "0123456789abcdefABCDEF:" for ch in authority)


def short_host_name(host_key: str) -> str:
    """Извлечь короткое имя хоста из URI или ключа пула с поддержкой IPv6 (``[::1]:port`` и голого IPv6)."""
    without_scheme = host_key.split("://", 1)[-1]
    sep_pos = next((i for i, ch in enumerate(without_scheme) if ch in ("/", "?", "#")), len(without_scheme))
    head = without_scheme[:sep_pos]
    tail = without_scheme[sep_pos:]
    if "@" in head:
        authority = head.rsplit("@", 1)[-1]
    elif has_non_port_colon(head):
        # Raw '/', '?', '#' inside user:pass password before '@host'
        tail_before_eq = tail.split("=", 1)[0]
        last_at_in_tail = tail_before_eq.rfind("@")
        if last_at_in_tail != -1:
            authority = tail_before_eq[last_at_in_tail + 1 :]
            for sep in ("/", "?", "#"):
                authority = authority.split(sep, 1)[0]
        else:
            authority = head
    else:
        authority = head
    if authority.startswith("[") and "]" in authority:
        return authority.split("]", 1)[0] + "]"
    if authority.count(":") > 1:
        return authority
    return authority.split(":", 1)[0]


def parse_bool(value: Any, *, default: bool = False) -> bool:
    """Безопасно преобразовать значение опции (bool, int, str) в ``bool``.

    В отличие от встроенного ``bool("false") == True``, корректно обрабатывает
    строки ``"false"``, ``"0"``, ``"no"``, ``"off"``, ``""`` как ``False``.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in _TRUE_STRINGS:
            return True
        if norm in _FALSE_STRINGS:
            return False
    return bool(value)


def parse_verify_ssl(value: Any, *, default: bool = True) -> bool | str:
    """Нормализовать ``verify_ssl``/``verify``: булевы строки в ``bool``, путь к CA — как ``str``."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return default
        norm = stripped.lower()
        if norm in _TRUE_STRINGS:
            return True
        if norm in _FALSE_STRINGS:
            return False
        return stripped
    return bool(value)


def make_lazy_package_loader(
    package_name: str,
    namespace: dict[str, Any],
    module_groups: dict[str, tuple[str, ...]],
    *,
    submodules: frozenset[str] = frozenset(),
    all_names: list[str] | tuple[str, ...] = (),
) -> tuple[dict[str, str], Any, Any]:
    """Построить стандартные PEP 562 ``(__getattr__, __dir__)`` и индекс ``_LAZY_EXPORTS``."""
    lazy_exports: dict[str, str] = {
        symbol: module_path
        for module_path, symbols in module_groups.items()
        for symbol in symbols
    }

    def _lazy_getattr(name: str) -> Any:
        module_path = lazy_exports.get(name)
        if module_path is not None:
            module = importlib.import_module(module_path, package_name)
            value = getattr(module, name)
            namespace[name] = value
            return value
        if name in submodules:
            module = importlib.import_module(f".{name}", package_name)
            namespace[name] = module
            return module
        raise AttributeError(f"module {package_name!r} has no attribute {name!r}")

    def _lazy_dir() -> list[str]:
        return sorted(set(namespace) | set(all_names) | set(lazy_exports) | set(submodules))

    return lazy_exports, _lazy_getattr, _lazy_dir


def compute_unified_diff(
    before_text: str | None,
    after_text: str,
    *,
    fromfile: str = "before",
    tofile: str = "after",
    lineterm: str = "\n",
    max_lines: int | None = None,
) -> str:
    """Сформировать unified diff между ``before_text`` и ``after_text``."""
    keep_ends = lineterm != ""
    before_lines = before_text.splitlines(keepends=keep_ends) if before_text else []
    after_lines = after_text.splitlines(keepends=keep_ends) if after_text else []
    diff_lines = list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=fromfile,
            tofile=tofile,
            lineterm=lineterm,
        )
    )
    if not diff_lines:
        return ""
    if max_lines is not None and len(diff_lines) > max_lines:
        truncated = diff_lines[:max_lines]
        truncated.append(f"... [diff truncated: {len(diff_lines) - max_lines} more lines]")
        diff_lines = truncated
    if lineterm == "":
        return "\n".join(line.rstrip("\r\n") for line in diff_lines)
    return "".join(diff_lines)


def is_current_task_cancelling() -> bool:
    """Проверить, была ли отменена текущая ``asyncio``-задача."""
    import asyncio

    current = asyncio.current_task()
    return current is not None and current.cancelling() > 0


async def await_task_gracefully(task: asyncio.Task[Any]) -> None:
    """Дождаться завершения фоновой задачи, не глотая внешнюю отмену вызывающего."""
    import asyncio

    try:
        await task
    except asyncio.CancelledError:
        if is_current_task_cancelling():
            raise
    except Exception as exc:
        import logging

        logging.getLogger(__name__).debug("Suppressed error during graceful task teardown: %s", exc)


class IncrementalUTF8Decoder:
    """Инкрементальный UTF-8 декодер, сохраняющий незавершённые многобайтовые последовательности между чанками."""

    def __init__(self, *, errors: str = "replace") -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors=errors)

    def decode(self, chunk: Any, *, final: bool = False) -> str:
        """Декодировать ``bytes``/``bytearray``/``memoryview`` или вернуть ``str`` без искажений."""
        if chunk is None or chunk == b"" or chunk == "":
            return self._decoder.decode(b"", final=final) if final else ""
        if isinstance(chunk, (bytes, bytearray, memoryview)):
            return self._decoder.decode(bytes(chunk), final=final)
        return str(chunk)

    def reset(self) -> None:
        """Сбросить буфер незавершённых байтов."""
        self._decoder.reset()


def bound_stream_line(line: str, max_line_bytes: int | None) -> str:
    """Ограничить длину строки потока в байтах UTF-8 без разрыва многобайтовых символов."""
    if max_line_bytes is None or max_line_bytes <= 0:
        return line
    if len(line) * 4 <= max_line_bytes:
        return line
    raw = line.encode("utf-8", errors="replace")
    if len(raw) <= max_line_bytes:
        return line
    return raw[:max_line_bytes].decode("utf-8", errors="ignore")


__all__ = [
    "IncrementalUTF8Decoder",
    "await_task_gracefully",
    "bound_stream_line",
    "compute_unified_diff",
    "has_cmd_metacharacters",
    "is_current_task_cancelling",
    "make_lazy_package_loader",
    "parse_bool",
    "parse_verify_ssl",
    "ps_encoded_command",
    "ps_quote",
    "short_host_name",
    "validate_cli_operand",
    "validate_env_key",
    "validate_safe_identifier",
    "validate_windows_interpreter",
]
