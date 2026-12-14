# src/uniconn/background/_naming.py
"""Унифицированный кроссплатформенный рендерер и валидатор шаблонов имён логов и архивов."""

from __future__ import annotations

import re
import string
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ..exceptions import ConfigurationError

_SAFE_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
)
_ALLOWED_TEMPLATE_FIELDS = frozenset(
    {
        "pool_id",
        "session_id",
        "name",
        "idx",
        "timestamp",
        "utc_timestamp",
        "local_timestamp",
        "date",
        "time",
        "host",
        "command",
        "phase",
        "label",
        "prefix",
        "suffix",
        "ext",
        "transport",
    }
)
_TIMESTAMP_FIELDS = frozenset({"timestamp", "utc_timestamp", "local_timestamp"})
_VALID_STRFTIME_CODES = frozenset("aAwdbBmyYHIpMSfzZjUWcXxGuvV%")
_STRFTIME_TOKEN_RE = re.compile(r"%(%|[A-Za-z])")
_WINDOWS_UNSAFE_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_KNOWN_EXTENSIONS = frozenset(
    {
        ".log",
        ".txt",
        ".json",
        ".jsonl",
        ".out",
        ".err",
        ".yaml",
        ".yml",
        ".toml",
        ".csv",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".zip",
        ".7z",
    }
)


def sanitize_name(value: str) -> str:
    r"""Санитизировать значение для подстановки в шаблон имени файла.

    Все символы вне ``[A-Za-z0-9._-]`` (в т.ч. ``/``, ``\\``, пробелы)
    заменяются на ``_``; значение из одних точек (``""``, ``"."``, ``".."``)
    тоже заменяется — иначе возможен выход за пределы ``local_dir``.
    """
    sanitized = "".join(c if c in _SAFE_NAME_CHARS else "_" for c in value)
    if not sanitized.strip("."):
        return "_"
    return sanitized


def sanitize_filename_segment(
    segment: str,
    *,
    colon_replacement: str = "-",
    replace_spaces: str | None = None,
    max_bytes: int = 240,
) -> str:
    """Привести один сегмент имени файла к безопасному для Windows и POSIX виду."""
    out = segment.replace(":", colon_replacement)
    if replace_spaces is not None:
        out = out.replace(" ", replace_spaces)
    out = _WINDOWS_UNSAFE_RE.sub("_", out)
    out = out.rstrip(". ")
    if not out or out in (".", "..") or not out.strip("."):
        return "_"

    stem = out.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        out = f"_{out}"

    if max_bytes > 0:
        encoded = out.encode("utf-8", errors="replace")
        if len(encoded) > max_bytes:
            ext = ""
            if "." in out:
                base_part, dot_ext = out.rsplit(".", 1)
                candidate_ext = f".{dot_ext}"
                if candidate_ext.lower() in _KNOWN_EXTENSIONS and len(candidate_ext.encode("utf-8")) < max_bytes // 2:
                    ext = candidate_ext
                    out = base_part
            ext_bytes = ext.encode("utf-8")
            budget = max(1, max_bytes - len(ext_bytes))
            trimmed = out.encode("utf-8", errors="replace")[:budget].decode("utf-8", errors="ignore").rstrip(". ")
            out = f"{trimmed or '_'}{ext}"
    return out


def validate_name_template(template: str) -> str:
    """Проверить шаблон имени файла на допустимые поля форматирования и отсутствие обхода пути."""
    if not template or "\x00" in template:
        raise ConfigurationError("LocalFileHandler name_template must be a non-empty valid string")
    if ".." in template.replace("\\", "/").split("/"):
        raise ConfigurationError(f"Path traversal ('..') is not allowed in name_template: {template!r}")
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError as exc:
        raise ConfigurationError(f"Invalid LocalFileHandler name_template {template!r}: {exc}") from exc
    for _literal, field_name, format_spec, conversion in parsed:
        if field_name is None:
            continue
        if not field_name or any(ch in field_name for ch in (".", "[", "]")):
            raise ConfigurationError(
                f"Unsupported attribute/index access in name_template field: {field_name!r}"
            )
        if field_name not in _ALLOWED_TEMPLATE_FIELDS:
            raise ConfigurationError(
                f"Unsupported placeholder {field_name!r} in LocalFileHandler name_template"
            )
        if conversion is not None:
            raise ConfigurationError(
                f"Format conversions are not allowed in name_template: {field_name!r}"
            )
        if format_spec and field_name not in _TIMESTAMP_FIELDS:
            raise ConfigurationError(
                f"Format specifiers are only allowed for 'timestamp' in name_template: {field_name!r}"
            )
    return template


def _expand_strftime_literals(literal_text: str, dt: datetime) -> str:
    """Развернуть ``strftime``-директивы (например, ``%Y-%m-%dT%H:%M:%S``) только в литералах."""
    if "%" not in literal_text:
        return literal_text

    def _replace(match: re.Match[str]) -> str:
        code = match.group(1)
        if code == "%":
            return "%"
        if code in _VALID_STRFTIME_CODES:
            try:
                return dt.strftime(f"%{code}")
            except ValueError:
                return match.group(0)
        return match.group(0)

    return _STRFTIME_TOKEN_RE.sub(_replace, literal_text)


def _has_known_extension(filename: str) -> bool:
    """Проверить, заканчивается ли имя файла на известное расширение лога/архива."""
    lower = filename.lower()
    if any(lower.endswith(ext) for ext in _KNOWN_EXTENSIONS):
        return True
    if "." in filename:
        tail = filename.rsplit(".", 1)[-1]
        if tail.isalnum() and 1 <= len(tail) <= 5:
            return True
    return False


def render_name_template(
    template: str,
    *,
    dt: datetime | None = None,
    timezone_mode: Literal["utc", "local"] = "utc",
    colon_replacement: str = "-",
    replace_spaces: str | None = None,
    default_ext: str = "",
    append_ext_if_missing: bool = False,
    fields: Mapping[str, Any] | None = None,
) -> str:
    """Отрендерить шаблон имени (поддерживает ``strftime`` и ``{...}``) с ОС-санитизацией."""
    validate_name_template(template)
    base_utc = dt.astimezone(UTC) if (dt is not None and dt.tzinfo is not None) else (
        dt.replace(tzinfo=UTC) if dt is not None else datetime.now(UTC)
    )
    base_local = base_utc.astimezone()
    eff_dt = base_utc if timezone_mode == "utc" else base_local

    ctx = dict(fields or {})
    referenced_fields: set[str] = set()
    chunks: list[str] = []
    for literal_text, field_name, format_spec, _conversion in string.Formatter().parse(template):
        if literal_text:
            chunks.append(_expand_strftime_literals(literal_text, eff_dt))
        if field_name is None:
            continue
        referenced_fields.add(field_name)
        if field_name in _TIMESTAMP_FIELDS:
            target_dt = (
                base_utc
                if field_name == "utc_timestamp"
                else (base_local if field_name == "local_timestamp" else eff_dt)
            )
            fmt = format_spec or "%Y%m%d_%H%M%S"
            chunks.append(target_dt.strftime(fmt))
        elif field_name == "date":
            chunks.append(eff_dt.strftime("%Y-%m-%d"))
        elif field_name == "time":
            chunks.append(eff_dt.strftime("%H-%M-%S"))
        elif field_name in ("prefix", "suffix", "ext"):
            chunks.append(str(ctx.get(field_name, "")))
        elif field_name == "idx":
            chunks.append(str(ctx.get("idx", 0)))
        else:
            raw_val = str(ctx.get(field_name, ""))
            chunks.append(sanitize_name(raw_val))

    rendered = "".join(chunks).replace("\\", "/")
    raw_parts = [p for p in rendered.split("/") if p]
    if not raw_parts:
        raw_parts = ["log"]

    clean_parts = [
        sanitize_filename_segment(
            part,
            colon_replacement=colon_replacement,
            replace_spaces=replace_spaces,
        )
        for part in raw_parts
    ]

    prefix_val = str(ctx.get("prefix", "") or "") if "prefix" not in referenced_fields else ""
    suffix_val = str(ctx.get("suffix", "") or "") if "suffix" not in referenced_fields else ""
    if prefix_val or suffix_val:
        last_name = clean_parts[-1]
        if _has_known_extension(last_name) and "." in last_name:
            stem_part, ext_part = last_name.rsplit(".", 1)
            new_last = f"{prefix_val}{stem_part}{suffix_val}.{ext_part}"
        else:
            new_last = f"{prefix_val}{last_name}{suffix_val}"
        clean_parts[-1] = sanitize_filename_segment(
            new_last,
            colon_replacement=colon_replacement,
            replace_spaces=replace_spaces,
        )

    if append_ext_if_missing and default_ext:
        norm_ext = default_ext if default_ext.startswith(".") else f".{default_ext}"
        if not _has_known_extension(clean_parts[-1]):
            clean_parts[-1] = sanitize_filename_segment(
                f"{clean_parts[-1]}{norm_ext}",
                colon_replacement=colon_replacement,
                replace_spaces=replace_spaces,
            )

    return "/".join(clean_parts)


def resolve_unique_path(base_dir: Path, rel_path: str, used: set[Path] | None = None) -> Path:
    """Разрешить путь внутри ``base_dir`` и избежать коллизий с уже занятыми путями."""
    base_resolved = base_dir.resolve()
    candidate = base_dir / rel_path
    candidate_resolved = candidate.resolve()
    if candidate_resolved == base_resolved or not candidate_resolved.is_relative_to(base_resolved):
        raise ConfigurationError(
            f"Resolved log path {candidate!s} escapes local_dir {base_dir!s}"
        )

    if used is None:
        return candidate

    def _is_taken(path_obj: Path) -> bool:
        return path_obj in used or path_obj.exists()

    if not _is_taken(candidate):
        used.add(candidate)
        return candidate

    parent = candidate.parent
    name = candidate.name
    if "." in name:
        stem, suffix = name.rsplit(".", 1)
        dot_suffix = f".{suffix}"
    else:
        stem, dot_suffix = name, ""

    counter = 1
    while True:
        alt = parent / f"{stem}_{counter}{dot_suffix}"
        if not _is_taken(alt):
            used.add(alt)
            return alt
        counter += 1


__all__ = [
    "_ALLOWED_TEMPLATE_FIELDS",
    "_SAFE_NAME_CHARS",
    "render_name_template",
    "resolve_unique_path",
    "sanitize_filename_segment",
    "sanitize_name",
    "validate_name_template",
]
