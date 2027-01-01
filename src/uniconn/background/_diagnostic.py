# src/uniconn/background/_diagnostic.py
"""Оркестратор диагностической сессии (DiagnosticSession) для сбора слепков и потоковых логов."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shlex
import shutil
import threading
import time
import tomllib
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .._logging import mask_uri_secrets
from .._utils import await_task_gracefully
from ..exceptions import ConfigurationError, HardwareFaultDetectedError
from ..services.facts_models import (
    CustomCommandSpec,
    ExternalToolSpec,
    FactsDiffReport,
    FactSpec,
    FileSourceSpec,
    HostFacts,
    diff_facts,
)
from ._backends import is_windows_background_conn
from ._cleanup import BackgroundCleanupManager
from ._log_collector import BackgroundLogCollector
from ._log_handlers import (
    ensure_remote_dir,
    join_remote_path,
    upload_file_to_forwards,
)
from ._log_pipeline import (
    ARCHIVE_EXTENSIONS,
    ArchiveFormat,
    ArchiveHandler,
    DirectStreamCollector,
    ForwardHandler,
    LocalFileHandler,
    LogHandler,
    LogPipeline,
    LogWatchRule,
    MatchCallback,
    PatternTriggerHandler,
    PollCollector,
    StallCallback,
    TimelineHandler,
    _sanitize_name,
    resolve_watch_rules,
)
from ._models import LogMatchEvent, StallEvent
from ._naming import render_name_template, resolve_unique_path
from ._session import BackgroundSession
from ._signals import SignalStopGuard

if TYPE_CHECKING:
    from ..core.connection import Connection

logger = logging.getLogger(__name__)


class StreamSourceSpec(BaseModel):
    """Спецификация фонового потокового или периодически опрашиваемого источника логов."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    name: str
    command: str
    mode: Literal["auto", "stream", "background", "poll"] = "auto"
    restart_on_exit: bool = False
    interval: float | None = None
    timestamp_lines: bool = False
    timeout: float | None = None
    max_silence_seconds: float | None = None
    sudo: bool = False
    sudo_user: str | None = None
    env: dict[str, str] | None = None
    cwd: str | None = None
    merge_stderr: bool = True
    unbuffered: Literal["none", "stdbuf", "pty"] = "none"
    pty: bool = False
    max_line_bytes: int | None = 1024 * 1024
    reconnect_on_disconnect: bool = False
    reconnect_wait_seconds: float = 120.0
    deduplicate_mode: Literal["none", "offset", "journal_cursor"] = "none"
    on_restart_marker: bool = True
    strip_ansi: bool = False
    poll_interval: float = 2.0
    uri: str | None = None
    filename_template: str | None = None
    prefix: str = ""
    suffix: str = ""
    max_bytes: int | None = None
    backup_count: int | None = None

    def __init__(self, **data: Any) -> None:
        try:
            super().__init__(**data)
        except Exception as exc:
            if isinstance(exc, ConfigurationError):
                raise
            raise ConfigurationError(str(exc)) from exc

    @field_validator("max_silence_seconds")
    @classmethod
    def _validate_max_silence(cls, value: float | None) -> float | None:
        if value is not None and value <= 0:
            raise ConfigurationError("StreamSourceSpec.max_silence_seconds must be > 0")
        return value

    @classmethod
    def coerce(cls, item: StreamSourceSpec | Mapping[str, Any] | str) -> Self:
        """Привести строку команды или словарь к ``StreamSourceSpec``."""
        if isinstance(item, cls):
            return item
        if isinstance(item, str):
            safe = _sanitize_name(item.split()[0] if item.split() else "stream")
            return cls(name=safe, command=item)
        if isinstance(item, Mapping):
            return cls(**item)
        raise TypeError(f"Unsupported StreamSourceSpec item: {type(item).__name__}")


def _coerce_streams_list(raw_streams: Any) -> list[StreamSourceSpec]:
    """Нормализовать входной список или словарь потоков в ``list[StreamSourceSpec]``."""
    if raw_streams is None:
        return []
    streams_list: list[StreamSourceSpec] = []
    if isinstance(raw_streams, Mapping):
        for k, v in raw_streams.items():
            if isinstance(v, str):
                streams_list.append(StreamSourceSpec(name=str(k), command=v))
            elif isinstance(v, Mapping):
                spec_dict = dict(v)
                spec_dict.setdefault("name", str(k))
                streams_list.append(StreamSourceSpec(**spec_dict))
            elif isinstance(v, StreamSourceSpec):
                streams_list.append(v)
            else:
                raise ConfigurationError(
                    f"Unsupported stream entry for {k!r}: {type(v).__name__}"
                )
    elif isinstance(raw_streams, str):
        streams_list.append(StreamSourceSpec.coerce(raw_streams))
    elif isinstance(raw_streams, Sequence):
        for s in raw_streams:
            streams_list.append(StreamSourceSpec.coerce(s))
    else:
        raise ConfigurationError(
            f"Unsupported streams collection: {type(raw_streams).__name__}"
        )
    return streams_list


def _coerce_static_entry(
    raw: Any,
    *,
    default_name: str | None = None,
) -> CustomCommandSpec | FileSourceSpec | ExternalToolSpec:
    """Преобразовать один элемент ``static_logs`` (строка, словарь или Spec) в типизированную модель."""
    if isinstance(raw, (CustomCommandSpec, FileSourceSpec, ExternalToolSpec)):
        return raw
    if isinstance(raw, str):
        name = default_name or _sanitize_name(raw.split()[0] if raw.split() else "cmd")
        return CustomCommandSpec(
            name=name,
            command=raw,
            when="pre",
            save_as="file",
            compare_in_diff=False,
            merge_stderr=True,
        )
    if not isinstance(raw, Mapping):
        raise ConfigurationError(f"Unsupported static_logs item type: {type(raw).__name__}")
    d = dict(raw)
    if default_name is not None:
        d.setdefault("name", default_name)
    if "path" in d:
        d.setdefault("name", _sanitize_name(Path(str(d["path"])).name))
        d.setdefault("when", "pre")
        d.setdefault("save_as", "file")
        d.setdefault("compare_in_diff", False)
        return FileSourceSpec(**d)
    if "output_mode" in d or "artifact_glob" in d or "binary" in d:
        cmd_tok = str(d.get("command", "tool")).split()[0]
        d.setdefault("name", _sanitize_name(cmd_tok))
        d.setdefault("when", "pre")
        return ExternalToolSpec(**d)
    if "command" in d:
        cmd_tok = str(d["command"]).split()[0]
        d.setdefault("name", _sanitize_name(cmd_tok))
        d.setdefault("when", "pre")
        d.setdefault("save_as", "file")
        d.setdefault("compare_in_diff", False)
        d.setdefault("merge_stderr", True)
        return CustomCommandSpec(**d)
    raise ConfigurationError("Unsupported static_logs entry: expected 'command' or 'path'")


def _coerce_static_logs(raw: Any) -> FactSpec:
    """Нормализовать пользовательский список/словарь статических логов к ``FactSpec``."""
    if raw is None:
        return FactSpec(include_builtin=False)
    if isinstance(raw, FactSpec):
        return raw if not raw.include_builtin else raw.model_copy(update={"include_builtin": False})

    if isinstance(raw, Mapping):
        spec_keys = {"include_builtin", "max_concurrency", "commands", "files", "tools", "facts"}
        if set(raw.keys()).issubset(spec_keys) and any(
            k in raw for k in ("commands", "files", "tools", "facts")
        ):
            parsed = FactSpec.from_dict(raw)
            cmds = [
                c if c.save_as != "fact" else c.model_copy(update={"save_as": "file", "compare_in_diff": False})
                for c in parsed.commands
            ]
            files = [
                f if f.save_as != "fact" else f.model_copy(update={"save_as": "file", "compare_in_diff": False})
                for f in parsed.files
            ]
            return parsed.model_copy(
                update={"include_builtin": False, "commands": cmds, "files": files}
            )
        entries = [_coerce_static_entry(v, default_name=str(k)) for k, v in raw.items()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        entries = [_coerce_static_entry(item) for item in raw]
    else:
        raise ConfigurationError(f"Unsupported static_logs collection: {type(raw).__name__}")

    return FactSpec(
        include_builtin=False,
        commands=[e for e in entries if isinstance(e, CustomCommandSpec)],
        files=[e for e in entries if isinstance(e, FileSourceSpec)],
        tools=[e for e in entries if isinstance(e, ExternalToolSpec)],
    )


def _apply_session_config_overrides(
    config: DiagnosticConfig | Mapping[str, Any] | str | Path | None,
    *,
    spec: FactSpec | Mapping[str, Any] | str | Path | None = None,
    static_logs: FactSpec | Sequence[Any] | Mapping[str, Any] | None = None,
    streams: Sequence[StreamSourceSpec | Mapping[str, Any] | str] | None = None,
    watch_rules: Sequence[LogWatchRule | Mapping[str, Any] | str]
    | Mapping[str, Any]
    | str
    | None = None,
    enable_timeline: bool | None = None,
    local_dir: str | Path | None = None,
    archive_path: str | Path | None = None,
    archive_format: Literal[
        "tar", "tar.gz", "tgz", "tar.bz2", "tar.xz", "zip", "7z", "none"
    ]
    | None = None,
    forward_to: Any = None,
    forward_remote_dir: str | None = None,
    fsync_realtime: bool | None = None,
    gather_pre_facts: bool | None = None,
    gather_post_facts: bool | None = None,
    handle_signals: bool | None = None,
    finalize_timeout: float | None = None,
) -> DiagnosticConfig:
    """Собрать итоговый ``DiagnosticConfig`` с учётом явных kwargs-переопределений."""
    base_cfg = DiagnosticConfig.coerce(config)
    overrides: dict[str, Any] = {}
    if spec is not None:
        overrides["facts"] = FactSpec.coerce(spec) or FactSpec()
    if static_logs is not None:
        overrides["static_logs"] = _coerce_static_logs(static_logs)
    if streams is not None:
        overrides["streams"] = _coerce_streams_list(streams)
    if watch_rules is not None:
        overrides["watch_rules"] = resolve_watch_rules(watch_rules)
    if isinstance(forward_to, str):
        overrides["forward_uri"] = forward_to
    direct_fields: dict[str, Any] = {
        "local_dir": str(local_dir) if local_dir is not None else None,
        "archive_path": str(archive_path) if archive_path is not None else None,
        "archive_format": archive_format,
        "fsync_realtime": fsync_realtime,
        "forward_remote_dir": forward_remote_dir,
        "gather_pre_facts": gather_pre_facts,
        "gather_post_facts": gather_post_facts,
        "enable_timeline": enable_timeline,
        "handle_signals": handle_signals,
        "finalize_timeout": float(finalize_timeout) if finalize_timeout is not None else None,
    }
    overrides.update({k: v for k, v in direct_fields.items() if v is not None})
    return base_cfg.model_copy(update=overrides) if overrides else base_cfg


def resolve_archive_path_template(
    cfg: DiagnosticConfig,
    base_dir: Path,
    *,
    host: str,
    transport: str,
    default_name: str,
) -> str | None:
    """Вычислить итоговый путь к архиву с учётом шаблона имени и расширения."""
    if cfg.archive_format == "none":
        return None
    ext = ARCHIVE_EXTENSIONS.get(cfg.archive_format, ".tar.gz")
    if not cfg.archive_path:
        return f"{base_dir}{ext}"
    raw_arch = cfg.archive_path
    p_arch = Path(raw_arch)
    anchor = p_arch.anchor
    rel_arch = raw_arch[len(anchor) :]
    rendered = render_name_template(
        rel_arch,
        timezone_mode=cfg.filename_timezone,
        colon_replacement=cfg.colon_replacement,
        replace_spaces=cfg.replace_spaces,
        default_ext=ext,
        append_ext_if_missing=True,
        fields={
            "host": host,
            "transport": transport,
            "name": default_name,
            "ext": ext,
        },
    )
    return str(Path(anchor) / rendered) if anchor else str(Path(rendered))


class DiagnosticConfig(BaseModel):
    """Конфигурация комплексной диагностической сессии ``DiagnosticSession``."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    facts: FactSpec = Field(default_factory=FactSpec)
    static_logs: FactSpec = Field(default_factory=lambda: FactSpec(include_builtin=False))
    streams: list[StreamSourceSpec] = Field(default_factory=list)
    watch_rules: list[LogWatchRule] = Field(default_factory=list)
    local_dir: str = "./diagnostics"
    workspace_template: str = "diag_{host}_{timestamp:%Y%m%d_%H%M%S}"
    stream_name_template: str = "{name}.log"
    static_name_template: str = "{name}{ext}"
    filename_timezone: Literal["utc", "local"] = "utc"
    colon_replacement: str = "-"
    replace_spaces: str | None = None
    preserve_extension_on_rotate: bool = True
    stream_max_bytes: int = 50 * 1024 * 1024
    stream_backup_count: int = 5
    compress_rotated: bool = False
    rotated_archive_format: ArchiveFormat | None = None
    archive_path: str | None = None
    archive_format: ArchiveFormat = "tar.gz"
    archive_compression_level: int | None = None
    archive_interval_seconds: float | None = None
    archive_rolling_keep: int = 3
    write_archive_sha256: bool = False
    cleanup_workspace_after_archive: bool = False
    fsync_realtime: bool = True
    forward_uri: str | None = None
    forward_targets: list[str] = Field(default_factory=list)
    forward_remote_dir: str = "/tmp/uniconn_diagnostics"
    forward_flush_interval: float = 1.0
    forward_async_queue: bool = True
    forward_max_buffer_bytes: int = 2 * 1024 * 1024
    forward_sync_remote: bool = False
    verify_forward_archive: bool = False
    delete_local_after_forward: bool = False
    gather_pre_facts: bool = True
    gather_post_facts: bool = True
    enable_timeline: bool = True
    mask_secrets: bool = True
    measure_clock_skew: bool = False
    max_workspace_bytes: int | None = None
    min_free_disk_bytes: int | None = None
    wait_for_reboot_seconds: float | None = None
    reboot_poll_interval: float = 5.0
    auto_register_cleanup: bool = True
    handle_signals: bool = False
    finalize_timeout: float = 300.0
    ssh_keepalive_interval: float | None = 5.0
    ssh_keepalive_count_max: int = 3

    @field_validator("local_dir", "archive_path", mode="before")
    @classmethod
    def _coerce_path_str(cls, value: Any) -> str | None:
        if value is None:
            return None
        return str(value)

    @field_validator("static_logs", mode="before")
    @classmethod
    def _validate_static_logs(cls, value: Any) -> FactSpec:
        return _coerce_static_logs(value)

    @field_validator("streams", mode="before")
    @classmethod
    def _validate_streams(cls, value: Any) -> list[StreamSourceSpec]:
        return _coerce_streams_list(value)

    @field_validator("watch_rules", mode="before")
    @classmethod
    def _validate_watch_rules(cls, value: Any) -> list[LogWatchRule]:
        return resolve_watch_rules(value)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        """Создать ``DiagnosticConfig`` из словаря."""
        payload = dict(data)
        raw_facts = payload.get("facts")
        if raw_facts is not None:
            payload["facts"] = FactSpec.coerce(raw_facts) or FactSpec()
        else:
            payload["facts"] = FactSpec()
        if "static_logs" in payload and payload["static_logs"] is not None:
            payload["static_logs"] = _coerce_static_logs(payload["static_logs"])
        else:
            payload.pop("static_logs", None)
        for non_null_default in (
            "local_dir",
            "archive_format",
            "fsync_realtime",
            "forward_remote_dir",
            "gather_pre_facts",
            "gather_post_facts",
            "enable_timeline",
            "handle_signals",
            "finalize_timeout",
        ):
            if non_null_default in payload and payload[non_null_default] is None:
                payload.pop(non_null_default)
        return cls(**payload)

    @classmethod
    def from_file(cls, path: str | Path) -> Self:
        """Загрузить ``DiagnosticConfig`` из YAML, JSON или TOML файла."""
        filepath = Path(path)
        content = filepath.read_text(encoding="utf-8")
        suffix = filepath.suffix.lower()
        if suffix in (".yaml", ".yml"):
            import yaml

            loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            data = yaml.load(content, Loader=loader) or {}
        elif suffix == ".json":
            data = json.loads(content)
        elif suffix == ".toml":
            data = tomllib.loads(content)
        else:
            raise ConfigurationError(
                f"Unsupported DiagnosticConfig file format: {filepath.suffix}. "
                "Use .yaml, .yml, .json or .toml"
            )
        if not isinstance(data, Mapping):
            raise ConfigurationError(
                f"DiagnosticConfig file {filepath} must contain a mapping"
            )
        return cls.from_dict(data)

    @classmethod
    def coerce(
        cls, config: DiagnosticConfig | Mapping[str, Any] | str | Path | None
    ) -> DiagnosticConfig:
        """Привести аргумент ``config`` к экземпляру ``DiagnosticConfig``."""
        if config is None:
            return cls()
        if isinstance(config, cls):
            return config
        if isinstance(config, (str, Path)):
            return cls.from_file(config)
        if isinstance(config, Mapping):
            return cls.from_dict(config)
        raise TypeError(f"Unsupported DiagnosticConfig type: {type(config).__name__}")


class DiagnosticResult(BaseModel):
    """Итоговый результат и манифест выполненной диагностической сессии."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    host: str
    status: Literal["running", "completed", "aborted", "crashed"] = "completed"
    started_at: str
    finished_at: str
    duration_seconds: float
    host_survived: bool = True
    workspace_dir: str
    archive_path: str | None = None
    archive_sha256: str | None = None
    checkpoint_archives: list[str] = Field(default_factory=list)
    rotated_archives: list[str] = Field(default_factory=list)
    timeline_file: str | None = None
    pre_facts: HostFacts | None = None
    post_facts: HostFacts | None = None
    facts_diff: FactsDiffReport | None = None
    snapshots: dict[str, HostFacts] = Field(default_factory=dict)
    stream_files: dict[str, str] = Field(default_factory=dict)
    static_artifacts: dict[str, str] = Field(default_factory=dict)
    tool_artifacts: dict[str, str] = Field(default_factory=dict)
    clock_skew_ms: float | None = None
    recovered_after_reboot: bool = False
    stopped_reason: str | None = None
    matches: list[dict[str, Any]] = Field(default_factory=list)
    stalled_streams: list[str] = Field(default_factory=list)
    aborted_by_rule: str | None = None
    errors: list[str] = Field(default_factory=list)

    def to_manifest_dict(self) -> dict[str, Any]:
        """Сериализовать метаданные сессии для записи в ``manifest.json``."""
        return {
            "host": self.host,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "host_survived": self.host_survived,
            "workspace_dir": self.workspace_dir,
            "archive_path": self.archive_path,
            "archive_sha256": self.archive_sha256,
            "checkpoint_archives": list(self.checkpoint_archives),
            "rotated_archives": list(self.rotated_archives),
            "timeline_file": self.timeline_file,
            "has_pre_facts": self.pre_facts is not None,
            "has_post_facts": self.post_facts is not None,
            "has_drift": self.facts_diff.has_drift if self.facts_diff else False,
            "snapshots": list(self.snapshots.keys()),
            "stream_files": dict(self.stream_files),
            "static_artifacts": dict(self.static_artifacts),
            "tool_artifacts": dict(self.tool_artifacts),
            "clock_skew_ms": self.clock_skew_ms,
            "recovered_after_reboot": self.recovered_after_reboot,
            "stopped_reason": self.stopped_reason,
            "matches": list(self.matches),
            "stalled_streams": list(self.stalled_streams),
            "aborted_by_rule": self.aborted_by_rule,
            "errors": list(self.errors),
        }


def _write_json_atomic(path: Path, data: Any, fsync: bool = True) -> None:
    """Атомарно записать JSON-файл через временный файл и ``os.replace`` с опциональным ``os.fsync``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    try:
        with tmp_path.open("w", encoding="utf-8") as f:
            f.write(text)
            if fsync:
                f.flush()
                os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


class DiagnosticSession:
    """Контекстный менеджер комплексной диагностики и отказоустойчивого сбора логов.

    Объединяет разовые слепки ``gather_facts`` (до, во время и после теста)
    с фоновым потоковым сбором ``LogPipeline`` (``LocalFileHandler`` в режиме
    ``realtime`` + ``ForwardHandler`` на резервный сервер + ``PatternTriggerHandler``
    + ``TimelineHandler``) и финальной упаковкой в единый ``.tar.gz`` / ``.zip``
    архив с ``manifest.json`` и ``timeline.jsonl``.
    """

    def __init__(
        self,
        connection: Connection,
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
    ) -> None:
        self._conn = connection
        self._on_match = on_match
        self._on_stall = on_stall
        self._config = _apply_session_config_overrides(
            config,
            spec=spec,
            static_logs=static_logs,
            streams=streams,
            watch_rules=watch_rules,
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
            finalize_timeout=finalize_timeout,
        )
        self._external_forward_conn: Connection | None = (
            forward_to if not isinstance(forward_to, str) else None
        )
        self._owned_forward_conns: list[Connection] = []
        self._owned_stream_conns: list[Connection] = []
        self._owned_oob_conns: dict[str, Connection] = {}
        self._forward_handlers: list[ForwardHandler] = []

        self.pre_facts: HostFacts | None = None
        self.post_facts: HostFacts | None = None
        self.facts_diff: FactsDiffReport | None = None
        self.snapshots: dict[str, HostFacts] = {}
        self.static_artifacts: dict[str, str] = {}
        self.clock_skew_ms: float | None = None
        self.recovered_after_reboot: bool = False
        self.errors: list[str] = []
        self.result: DiagnosticResult | None = None

        self._started_mono: float = 0.0
        self._started_iso: str = ""
        self._workspace_dir: Path = Path(self._config.local_dir)
        self._local_handler: LocalFileHandler | None = None
        self._forward_handler: ForwardHandler | None = None
        self._timeline_handler: TimelineHandler | None = None
        self._trigger_handler: PatternTriggerHandler | None = None
        self._pipeline: LogPipeline | None = None
        self._stream_collectors: list[DirectStreamCollector] = []
        self._background_sessions: list[BackgroundSession] = []
        self._cleanup_manager: BackgroundCleanupManager | None = None
        self._trigger_tasks: set[asyncio.Task[None]] = set()
        self._last_trigger_ts: dict[str, float] = {}
        self._used_trigger_paths: set[Path] = set()
        self._disk_quota_exceeded: bool = False
        self._stop_event: asyncio.Event = (
            stop_event if stop_event is not None else asyncio.Event()
        )
        self._sync_stop_event: threading.Event = threading.Event()
        self._stop_reason: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._signal_guard: SignalStopGuard | None = None
        self._checkpoint_archives: list[Path] = []
        self._checkpoint_task: asyncio.Task[None] | None = None
        self._checkpoint_lock: asyncio.Lock | None = None

    @property
    def workspace_dir(self) -> Path:
        """Рабочая директория текущей диагностической сессии."""
        return self._workspace_dir

    @property
    def matches(self) -> list[LogMatchEvent]:
        """Список зафиксированных совпадений по правилам ``watch_rules``."""
        if self._trigger_handler is None:
            return []
        return self._trigger_handler.matches

    @property
    def stalled_streams(self) -> list[str]:
        """Список имён потоков, в которых сработал детектор зависания ``max_silence_seconds``."""
        return [c.name for c in self._stream_collectors if c.stalled]

    @property
    def stall_events(self) -> list[StallEvent]:
        """Список событий зависания потоков ``StallEvent``."""
        return [
            c.stall_event
            for c in self._stream_collectors
            if c.stall_event is not None
        ]

    @property
    def stop_reason(self) -> str | None:
        """Причина запроса остановки сессии (например, ``'signal:SIGINT'`` или ``'manual'``)."""
        return self._stop_reason

    @property
    def stop_requested(self) -> bool:
        """Был ли выставлен сигнал остановки сессии."""
        return self._stop_event.is_set() or self._sync_stop_event.is_set()

    def request_stop(self, reason: str = "manual") -> None:
        """Запросить мягкую остановку сессии (потокобезопасно, в т.ч. из обработчика сигналов)."""
        if self._stop_reason is None:
            self._stop_reason = reason
        self._sync_stop_event.set()
        loop = self._loop
        if loop is not None and not loop.is_closed():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is loop:
                self._stop_event.set()
            else:
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(self._stop_event.set)
        else:
            self._stop_event.set()

    def _on_watch_abort(self, event: LogMatchEvent) -> None:
        self.request_stop(reason=f"abort_on_match:{event.rule_name}")

    def _on_watch_trigger_capture(self, rule: LogWatchRule, event: LogMatchEvent) -> None:
        """Запланировать фоновый event-triggered захват лога/фактов при срабатывании правила."""
        if not rule.trigger_capture:
            return
        now = time.monotonic()
        last = self._last_trigger_ts.get(rule.name)
        cooldown = float(getattr(rule, "trigger_cooldown_seconds", 0.0) or 0.0)
        if last is not None and cooldown > 0 and (now - last) < cooldown:
            return
        self._last_trigger_ts[rule.name] = now
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        def _spawn() -> None:
            task = loop.create_task(
                self._execute_trigger_capture(rule, event),
                name=f"uniconn-diag-trigger-{_sanitize_name(rule.name)}",
            )
            self._trigger_tasks.add(task)
            task.add_done_callback(self._trigger_tasks.discard)

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            _spawn()
        else:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(_spawn)

    def _check_disk_quota(self, extra_bytes: int = 0) -> bool:
        """Проверить свободное место на диске и квоту ``max_workspace_bytes``."""
        if self._config.min_free_disk_bytes is not None and self._workspace_dir.exists():
            try:
                free = shutil.disk_usage(self._workspace_dir).free
                if free - max(0, int(extra_bytes)) < int(self._config.min_free_disk_bytes):
                    if not self._disk_quota_exceeded:
                        self._disk_quota_exceeded = True
                        msg = (
                            f"disk_quota_exceeded: free={free} < "
                            f"min_free_disk_bytes={self._config.min_free_disk_bytes}"
                        )
                        self.errors.append(msg)
                        logger.warning(msg)
                    return False
            except OSError:
                pass
        if self._config.max_workspace_bytes is not None and self._workspace_dir.exists():
            try:
                used = sum(
                    p.stat().st_size
                    for p in self._workspace_dir.rglob("*")
                    if p.is_file()
                )
                if used + max(0, int(extra_bytes)) > int(self._config.max_workspace_bytes):
                    if not self._disk_quota_exceeded:
                        self._disk_quota_exceeded = True
                        msg = (
                            f"disk_quota_exceeded: workspace_bytes={used} > "
                            f"max_workspace_bytes={self._config.max_workspace_bytes}"
                        )
                        self.errors.append(msg)
                        logger.warning(msg)
                    return False
            except OSError:
                pass
        return True

    async def _probe_clock_skew(self) -> float | None:
        """Измерить разницу часов между контроллером и целевым хостом в миллисекундах."""
        if getattr(self._conn, "dry_run", False) is True:
            return None
        try:
            is_win = is_windows_background_conn(self._conn)
            cmd = (
                "powershell -NoProfile -NonInteractive -Command "
                '"[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0"'
                if is_win
                else "date -u +%s.%N 2>/dev/null || date -u +%s"
            )
            t0 = time.time()
            res = await self._conn.run(cmd, timeout=5.0, raise_on_error=False)
            t1 = time.time()
            if not res.ok or not res.stdout.strip():
                return None
            remote_sec = float(res.stdout.strip().splitlines()[-1].strip())
            local_mid = (t0 + t1) / 2.0
            return round((remote_sec - local_mid) * 1000.0, 2)
        except (ValueError, OSError, Exception) as exc:
            logger.debug("Clock skew probe skipped: %s", exc)
            return None

    async def _get_oob_connection(self, uri: str) -> Connection:
        """Вернуть или открыть Out-of-Band соединение по URI (с кешированием на время сессии)."""
        cached = self._owned_oob_conns.get(uri)
        if cached is not None:
            return cached
        from ..core.connection import Connection as ConnCls

        conn = ConnCls.from_uri(uri)
        await conn.__aenter__()
        self._owned_oob_conns[uri] = conn
        return conn

    def _make_static_writer(self, phase_dir: str, artifact_prefix: str) -> Any:
        """Создать writer для сохранения статических логов в ``static/<phase>/`` и форвардинга."""
        host_str = self._conn.config.host or "localhost"
        used_paths: set[Path] = set()

        async def _write_static(
            *,
            name: str,
            text: str,
            filename: str | None = None,
            meta: dict[str, Any] | None = None,
            kind: str = "command",
            uri: str | None = None,
        ) -> Path | None:
            del kind, uri
            payload_bytes = text.encode("utf-8", errors="replace")
            if not self._check_disk_quota(len(payload_bytes)):
                return None
            rel_tpl = filename or self._config.static_name_template
            rel_name = render_name_template(
                rel_tpl,
                timezone_mode=self._config.filename_timezone,
                colon_replacement=self._config.colon_replacement,
                replace_spaces=self._config.replace_spaces,
                default_ext=".log",
                append_ext_if_missing=False,
                fields={
                    "host": host_str,
                    "transport": self._conn.transport_name,
                    "name": name,
                    "phase": phase_dir,
                    "ext": ".log",
                },
            )
            dest_dir = self._workspace_dir / "static" / phase_dir
            dest_path = resolve_unique_path(dest_dir, rel_name, used_paths)
            used_paths.add(dest_path)

            def _save_local() -> None:
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                dest_path.write_text(text, encoding="utf-8")

            await asyncio.to_thread(_save_local)
            key = f"{artifact_prefix}/{name}"
            self.static_artifacts[key] = str(dest_path)
            if meta is not None:
                meta["saved_path"] = str(dest_path)
            await self._upload_archive_to_forwards(dest_path, subdir=f"static/{phase_dir}")
            return dest_path

        return _write_static

    async def _execute_trigger_capture(self, rule: LogWatchRule, event: LogMatchEvent) -> None:
        """Выполнить триггерный захват команды или ``FactSpec`` после срабатывания правила."""
        if not rule.trigger_capture:
            return
        safe_rule = _sanitize_name(rule.name)
        ts_str = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")[:-3]
        if self._timeline_handler is not None:
            self._timeline_handler.record_event(
                stream=event.session_id,
                kind="marker",
                text=f"trigger_capture:{rule.name}",
            )
        try:
            trig = rule.trigger_capture
            if trig is True:
                await self.snapshot(f"trigger_{safe_rule}_{ts_str}")
            elif isinstance(trig, str):
                res = await self._conn.run(
                    trig,
                    timeout=30.0,
                    raise_on_error=False,
                )
                body = res.stdout
                if res.stderr:
                    sep = "" if (not body or body.endswith("\n")) else "\n"
                    body = f"{body}{sep}{res.stderr}"
                if self._config.mask_secrets and body:
                    from .._logging import SecretMaskingFilter

                    body = SecretMaskingFilter._mask_string(body)
                if not body.endswith("\n") and body:
                    body = f"{body}\n"
                if self._check_disk_quota(len(body.encode("utf-8", errors="replace"))):
                    trig_dir = self._workspace_dir / "static" / "triggers"
                    dest = resolve_unique_path(
                        trig_dir, f"{safe_rule}_{ts_str}.log", self._used_trigger_paths
                    )

                    def _write_trig() -> None:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_text(body, encoding="utf-8")

                    await asyncio.to_thread(_write_trig)
                    self.static_artifacts[f"trigger/{safe_rule}_{ts_str}"] = str(dest)
                    await self._upload_archive_to_forwards(dest, subdir="static/triggers")
            else:
                if isinstance(trig, Mapping):
                    parsed = FactSpec.coerce(trig)
                    trig_spec = (
                        parsed.model_copy(update={"include_builtin": False})
                        if parsed is not None
                        else None
                    )
                elif isinstance(trig, Sequence):
                    trig_spec = FactSpec(
                        include_builtin=False,
                        commands=[
                            CustomCommandSpec(
                                name=f"cmd_{idx}",
                                command=str(cmd_str),
                                save_as="file",
                                compare_in_diff=False,
                                merge_stderr=True,
                            )
                            for idx, cmd_str in enumerate(trig)
                        ],
                    )
                else:
                    trig_spec = None
                if trig_spec is not None:
                    trig_writer = self._make_static_writer(
                        "triggers", f"trigger/{safe_rule}_{ts_str}"
                    )
                    facts = await self._conn._facts_collector.gather(
                        refresh=True,
                        spec=trig_spec,
                        artifact_dir=self._workspace_dir / "tools",
                        mask_secrets=self._config.mask_secrets,
                        static_file_writer=trig_writer,
                    )
                    await self._write_json_and_forward(
                        self._workspace_dir / "snapshots" / f"trigger_{safe_rule}_{ts_str}.json",
                        facts.to_dict(),
                        remote_filename=f"trigger_{safe_rule}_{ts_str}.json",
                    )
        except Exception as exc:
            self.errors.append(f"trigger_capture[{rule.name}]: {exc}")

    async def _collect_phase_sources(
        self,
        phase: Literal["pre", "post", "post_reboot"],
        *,
        gather_builtin: bool,
        allow_main: bool = True,
    ) -> HostFacts | None:
        """Собрать факты и ``static_logs`` для указанной фазы (включая OOB ``uri``)."""
        from ..services.facts import _should_run_when

        facts_spec = self._config.facts
        static_spec = self._config.static_logs
        tools_dir = self._workspace_dir / "tools"
        writer = self._make_static_writer(phase, phase)

        has_static_for_phase = any(
            _should_run_when(x.when, phase)
            for x in (*static_spec.commands, *static_spec.files, *static_spec.tools)
        )
        has_facts_custom_for_phase = any(
            _should_run_when(x.when, phase)
            for x in (*facts_spec.commands, *facts_spec.files, *facts_spec.tools)
        )

        # Определяем, нужно ли обращаться к основному или OOB-соединениям
        all_uris: list[str | None] = []
        for grp in (facts_spec, static_spec):
            for item in (*grp.commands, *grp.files, *grp.tools):
                if _should_run_when(item.when, phase) and item.uri not in all_uris:
                    all_uris.append(item.uri)

        collected: HostFacts | None = None

        def _merge_host_facts(dst: HostFacts, src: HostFacts) -> None:
            dst.custom.update(src.custom)
            dst.tools.update(src.tools)
            dst.command_meta.update(src.command_meta)
            for k in src.excluded_diff_keys:
                if k not in dst.excluded_diff_keys:
                    dst.excluded_diff_keys.append(k)

        if allow_main:
            if gather_builtin or has_facts_custom_for_phase:
                main_cmds = [c for c in facts_spec.commands if c.uri is None]
                main_files = [f for f in facts_spec.files if f.uri is None]
                main_tools = [t for t in facts_spec.tools if t.uri is None]
                main_spec = FactSpec(
                    include_builtin=facts_spec.include_builtin if gather_builtin else False,
                    max_concurrency=facts_spec.max_concurrency,
                    commands=main_cmds,
                    files=main_files,
                    tools=main_tools,
                )
                collected = await self._conn._facts_collector.gather(
                    refresh=True,
                    spec=main_spec,
                    artifact_dir=tools_dir,
                    phase=phase,
                    mask_secrets=self._config.mask_secrets,
                    static_file_writer=writer,
                )

            if has_static_for_phase:
                st_cmds = [c for c in static_spec.commands if c.uri is None]
                st_files = [f for f in static_spec.files if f.uri is None]
                st_tools = [t for t in static_spec.tools if t.uri is None]
                if st_cmds or st_files or st_tools:
                    st_spec = FactSpec(
                        include_builtin=False,
                        max_concurrency=static_spec.max_concurrency,
                        commands=st_cmds,
                        files=st_files,
                        tools=st_tools,
                    )
                    st_facts = await self._conn._facts_collector.gather(
                        refresh=True,
                        spec=st_spec,
                        artifact_dir=tools_dir,
                        phase=phase,
                        mask_secrets=self._config.mask_secrets,
                        static_file_writer=writer,
                    )
                    if collected is None:
                        collected = st_facts
                    else:
                        _merge_host_facts(collected, st_facts)

        for uri in all_uris:
            if uri is None:
                continue
            oob_cmds = [
                c
                for c in (*facts_spec.commands, *static_spec.commands)
                if c.uri == uri and _should_run_when(c.when, phase)
            ]
            oob_files = [
                f
                for f in (*facts_spec.files, *static_spec.files)
                if f.uri == uri and _should_run_when(f.when, phase)
            ]
            oob_tools = [
                t
                for t in (*facts_spec.tools, *static_spec.tools)
                if t.uri == uri and _should_run_when(t.when, phase)
            ]
            if not (oob_cmds or oob_files or oob_tools):
                continue
            try:
                oob_conn = await self._get_oob_connection(uri)
                oob_spec = FactSpec(
                    include_builtin=False,
                    max_concurrency=max(facts_spec.max_concurrency, static_spec.max_concurrency),
                    commands=oob_cmds,
                    files=oob_files,
                    tools=oob_tools,
                )
                oob_facts = await oob_conn._facts_collector.gather(
                    refresh=True,
                    spec=oob_spec,
                    artifact_dir=tools_dir,
                    phase=phase,
                    mask_secrets=self._config.mask_secrets,
                    static_file_writer=writer,
                )
                if collected is None:
                    collected = HostFacts(hostname=self._conn.config.host or "localhost")
                _merge_host_facts(collected, oob_facts)
            except Exception as exc:
                self.errors.append(f"oob[{mask_uri_secrets(uri)}]: {exc}")

        return collected

    async def _wait_for_host_reboot(self) -> bool:
        """Ожидать возвращения хоста в сеть после перезагрузки (ping + проверка живого канала)."""
        budget = self._config.wait_for_reboot_seconds
        if not budget or budget <= 0:
            return False
        poll_dt = max(0.2, float(self._config.reboot_poll_interval))
        deadline = time.monotonic() + float(budget)
        is_local = self._conn.transport_name == "local"

        async def _reconnect() -> None:
            with contextlib.suppress(Exception):
                await self._conn.close()
            try:
                await self._conn.__aenter__()
            except Exception:
                await self._conn.transport.connect()

        async def _probe_alive(probe_timeout: float) -> bool:
            ping_res = await self._conn.ping(timeout=probe_timeout)
            return ping_res.alive and (is_local or await self._conn.is_alive(timeout=probe_timeout))

        attempt = 0
        while time.monotonic() < deadline:
            attempt += 1
            await asyncio.sleep(min(poll_dt, max(0.05, deadline - time.monotonic())))
            step_timeout = min(3.0, max(0.2, deadline - time.monotonic()))
            try:
                if await _probe_alive(step_timeout):
                    return True
                await _reconnect()
                if await _probe_alive(min(3.0, max(0.2, deadline - time.monotonic()))):
                    return True
            except Exception as exc:
                logger.debug(
                    "Reboot poll attempt %d failed for %s: %s",
                    attempt,
                    self._conn.config.host,
                    exc,
                )
        return False

    async def wait_until_stopped(
        self,
        timeout: float | None = None,
        *,
        raise_on_abort: bool = False,
    ) -> bool:
        """Ожидать сигнала отмены/остановки сессии (или срабатывания ``abort_on_match``)."""
        if not self._stop_event.is_set():
            if timeout is None:
                await self._stop_event.wait()
            else:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=timeout)
                except TimeoutError:
                    return False
        if raise_on_abort:
            self.check_abort()
        return True

    def check_abort(self) -> None:
        """Выбросить ``HardwareFaultDetectedError``, если сработало правило с ``abort_on_match=True``."""
        if self._trigger_handler is not None:
            self._trigger_handler.check_abort()

    def _active_forward_conns(self) -> list[Connection]:
        conns: list[Connection] = []
        if self._external_forward_conn is not None:
            conns.append(self._external_forward_conn)
        conns.extend(self._owned_forward_conns)
        return conns

    def _active_forward_conn(self) -> Connection | None:
        conns = self._active_forward_conns()
        return conns[0] if conns else None

    @staticmethod
    def _join_remote_path(base_dir: str, rel_name: str, is_win: bool) -> str:
        return join_remote_path(base_dir, rel_name, is_windows=is_win)

    async def _ensure_remote_dir(self, fwd_conn: Connection, remote_dir: str) -> None:
        await ensure_remote_dir(fwd_conn, remote_dir)

    async def _write_json_and_forward(
        self,
        local_path: Path,
        payload: Any,
        *,
        remote_filename: str | None = None,
    ) -> None:
        """Атомарно записать JSON-файл локально и отправить копию на резервные серверы."""
        await asyncio.to_thread(
            _write_json_atomic,
            local_path,
            payload,
            self._config.fsync_realtime,
        )
        await self._forward_json(remote_filename or local_path.name, payload)

    async def _forward_json(self, filename: str, payload: Any) -> None:
        """Переслать JSON-слепок на все резервные серверы (best-effort)."""
        conns = self._active_forward_conns()
        if not conns:
            return
        text = json.dumps(payload, indent=2, ensure_ascii=False)
        for fwd_conn in conns:
            is_win = is_windows_background_conn(fwd_conn)
            remote_dir = self._config.forward_remote_dir.rstrip("\\/")
            remote_file = join_remote_path(remote_dir, _sanitize_name(filename), is_windows=is_win)
            try:
                await ensure_remote_dir(fwd_conn, remote_dir)
                if is_win:
                    from ._backends import WindowsJobBackend

                    ps_file = WindowsJobBackend._ps_quote(remote_file)
                    ps_val = WindowsJobBackend._ps_quote(text)
                    await fwd_conn.run(
                        WindowsJobBackend._wrap_ps(
                            f"Set-Content -Path {ps_file} -Value {ps_val} -Encoding UTF8 -NoNewline"
                        ),
                        raise_on_error=False,
                        sensitive=True,
                    )
                elif len(text) > 65536:
                    await fwd_conn.run(
                        f"cat > {shlex.quote(remote_file)}",
                        input=text,
                        raise_on_error=False,
                        sensitive=True,
                    )
                else:
                    await fwd_conn.run(
                        f"printf '%s' {shlex.quote(text)} > {shlex.quote(remote_file)}",
                        raise_on_error=False,
                        sensitive=True,
                    )
            except Exception as exc:
                logger.warning(f"Не удалось переслать {filename} на резервный хост: {exc}")

    async def _upload_archive_to_forwards(
        self, local_archive: Path, *, subdir: str = ""
    ) -> int:
        """Загрузить архив (и опциональный ``.sha256``) на резервные серверы."""
        return await upload_file_to_forwards(
            self._active_forward_conns(),
            local_archive,
            self._config.forward_remote_dir,
            subdir=subdir,
            verify=self._config.verify_forward_archive,
            upload_sha256=self._config.write_archive_sha256,
            logger_obj=logger,
        )

    async def _on_rotated_segment_archived(self, archive_path: Path) -> None:
        """Переслать сжатый ротированный сегмент на резервные хосты и удалить локально только после успеха."""
        uploaded = await self._upload_archive_to_forwards(archive_path, subdir="archives/rotated")
        if self._config.delete_local_after_forward and uploaded > 0:
            with contextlib.suppress(OSError):
                archive_path.unlink(missing_ok=True)
                archive_path.with_name(f"{archive_path.name}.sha256").unlink(missing_ok=True)

    def _validate_archive_configs(self) -> ArchiveFormat:
        ArchiveHandler.validate_format(self._config.archive_format)
        rot_fmt_eff: ArchiveFormat = (
            self._config.rotated_archive_format
            or (
                self._config.archive_format
                if self._config.archive_format != "none"
                else "tar.gz"
            )
        )
        if self._config.compress_rotated:
            ArchiveHandler.validate_format(rot_fmt_eff)
        return rot_fmt_eff

    async def _init_workspace_and_forwards(self, now_dt: datetime) -> tuple[Path, Path]:
        """Создать рабочую директорию и открыть соединения форвардинга."""
        host_str = self._conn.config.host or "localhost"
        base_dir = Path(self._config.local_dir)
        ws_rel = render_name_template(
            self._config.workspace_template,
            dt=now_dt,
            timezone_mode=self._config.filename_timezone,
            colon_replacement=self._config.colon_replacement,
            replace_spaces=self._config.replace_spaces,
            fields={
                "host": host_str,
                "transport": self._conn.transport_name,
                "name": "diagnostic",
            },
        )
        self._workspace_dir = base_dir / ws_rel
        streams_dir = self._workspace_dir / "streams"
        tools_dir = self._workspace_dir / "tools"
        streams_dir.mkdir(parents=True, exist_ok=True)
        tools_dir.mkdir(parents=True, exist_ok=True)

        forward_uris: list[str] = []
        if self._external_forward_conn is None and self._config.forward_uri:
            forward_uris.append(self._config.forward_uri)
        for uri in self._config.forward_targets:
            if uri and uri not in forward_uris:
                forward_uris.append(uri)

        if forward_uris:
            from ..core.connection import Connection as ConnCls

            for uri in forward_uris:
                try:
                    fwd = ConnCls.from_uri(uri)
                    await fwd.__aenter__()
                    self._owned_forward_conns.append(fwd)
                except Exception as exc:
                    self.errors.append(f"forward_connect: {exc}")
        return streams_dir, tools_dir

    async def _init_log_pipeline(
        self, streams_dir: Path, rot_fmt_eff: ArchiveFormat
    ) -> None:
        """Собрать обработчики ``LogPipeline`` (локальный, timeline, watch_rules и forward)."""
        host_str = self._conn.config.host or "localhost"
        per_templates: dict[str, str] = {}
        per_limits: dict[str, tuple[int, int]] = {}
        per_meta: dict[str, dict[str, Any]] = {}
        for stream_spec in self._config.streams:
            if stream_spec.filename_template:
                per_templates[stream_spec.name] = stream_spec.filename_template
            if stream_spec.max_bytes is not None or stream_spec.backup_count is not None:
                per_limits[stream_spec.name] = (
                    stream_spec.max_bytes
                    if stream_spec.max_bytes is not None
                    else self._config.stream_max_bytes,
                    stream_spec.backup_count
                    if stream_spec.backup_count is not None
                    else self._config.stream_backup_count,
                )
            per_meta[stream_spec.name] = {
                "name": stream_spec.name,
                "command": stream_spec.command,
                "prefix": stream_spec.prefix,
                "suffix": stream_spec.suffix,
                "transport": self._conn.transport_name,
            }

        handlers: list[LogHandler] = []
        self._local_handler = LocalFileHandler(
            local_dir=streams_dir,
            name_template=self._config.stream_name_template,
            host=host_str,
            strategy="realtime",
            fsync=self._config.fsync_realtime,
            max_bytes=self._config.stream_max_bytes,
            backup_count=self._config.stream_backup_count,
            timezone_mode=self._config.filename_timezone,
            colon_replacement=self._config.colon_replacement,
            replace_spaces=self._config.replace_spaces,
            preserve_extension_on_rotate=self._config.preserve_extension_on_rotate,
            compress_rotated=self._config.compress_rotated,
            rotated_archive_format=rot_fmt_eff,
            rotated_archive_dir=self._workspace_dir / "archives" / "rotated",
            on_rotated_archive=self._on_rotated_segment_archived,
            per_session_templates=per_templates,
            per_session_limits=per_limits,
            per_session_meta=per_meta,
        )
        handlers.append(self._local_handler)

        if self._config.enable_timeline:
            self._timeline_handler = TimelineHandler(
                self._workspace_dir / "timeline.jsonl",
                fsync=self._config.fsync_realtime,
                started_mono=self._started_mono,
            )
            self._timeline_handler.record_event(
                stream="diagnostic",
                kind="marker",
                text="session_start",
                extra={"host": host_str},
            )
            handlers.append(self._timeline_handler)

        if self._config.watch_rules or self._on_match is not None:
            self._trigger_handler = PatternTriggerHandler(
                rules=self._config.watch_rules,
                on_match=self._on_match,
                on_abort=self._on_watch_abort,
                on_trigger_capture=self._on_watch_trigger_capture,
                timeline=self._timeline_handler,
                host=host_str,
            )
            handlers.append(self._trigger_handler)

        for fwd_conn in self._active_forward_conns():
            is_win_fwd = is_windows_background_conn(fwd_conn)
            remote_dir = self._config.forward_remote_dir.rstrip("\\/")
            dir_ready = False
            try:
                await ensure_remote_dir(fwd_conn, remote_dir)
                dir_ready = True
            except Exception as exc:
                logger.warning("Не удалось подготовить каталог форвардинга %s: %s", remote_dir, exc)
            remote_tpl = join_remote_path(remote_dir, "{session_id}.log", is_windows=is_win_fwd)
            fh = ForwardHandler(
                connection=fwd_conn,
                remote_path=remote_tpl,
                flush_interval=self._config.forward_flush_interval,
                async_queue=self._config.forward_async_queue,
                max_buffer_bytes=self._config.forward_max_buffer_bytes,
                finalize_timeout=min(30.0, self._config.finalize_timeout),
                sync_remote=self._config.forward_sync_remote,
                colon_replacement=self._config.colon_replacement,
                ensure_remote_dir=True,
            )
            if dir_ready and remote_dir:
                fh._ensured_dirs.add(remote_dir.replace("/", "\\") if is_win_fwd else remote_dir)
            self._forward_handlers.append(fh)
            if self._forward_handler is None:
                self._forward_handler = fh
            handlers.append(fh)

        self._pipeline = LogPipeline(handlers)

    async def __aenter__(self) -> Self:
        """Начать диагностическую сессию: проверить архиватор, собрать pre_facts и запустить потоки."""
        rot_fmt_eff = self._validate_archive_configs()
        self._started_mono = time.monotonic()
        self._loop = asyncio.get_running_loop()
        self._checkpoint_lock = asyncio.Lock()
        if self._stop_event.is_set():
            self._sync_stop_event.set()
        if self._config.handle_signals:
            self._signal_guard = SignalStopGuard(self.request_stop)
            self._signal_guard.install(self._loop)

        now_dt = datetime.now(UTC)
        self._started_iso = now_dt.isoformat()
        host_str = self._conn.config.host or "localhost"

        streams_dir, _tools_dir = await self._init_workspace_and_forwards(now_dt)
        await self._init_log_pipeline(streams_dir, rot_fmt_eff)

        running_manifest = {
            "host": host_str,
            "status": "running",
            "started_at": self._started_iso,
            "workspace_dir": str(self._workspace_dir),
            "streams": [s.name for s in self._config.streams],
        }
        await self._write_json_and_forward(self._workspace_dir / "manifest.json", running_manifest)

        if self._config.measure_clock_skew:
            self.clock_skew_ms = await self._probe_clock_skew()

        try:
            self.pre_facts = await self._collect_phase_sources(
                "pre",
                gather_builtin=self._config.gather_pre_facts,
            )
            if self.pre_facts is not None:
                await self._write_json_and_forward(
                    self._workspace_dir / "pre_facts.json",
                    self.pre_facts.to_dict(),
                )
        except Exception as exc:
            self.errors.append(f"pre_facts: {exc}")

        for stream_spec in self._config.streams:
            await self._start_stream_source(stream_spec)

        if self._config.archive_interval_seconds and self._config.archive_interval_seconds > 0:
            self._checkpoint_task = asyncio.create_task(
                self._checkpoint_loop(float(self._config.archive_interval_seconds)),
                name="uniconn-diag-checkpoint",
            )

        return self

    async def _create_bg_stream_session(
        self, target_conn: Connection, spec: StreamSourceSpec
    ) -> tuple[BackgroundSession, str, bool]:
        """Создать и зарегистрировать фоновую сессию (POSIX/Windows) для ``background`` или ``poll``."""
        session_token = uuid.uuid4().hex[:8]
        raw_safe_name = re.sub(r"\.{2,}", "_", _sanitize_name(spec.name))[:100].strip("_.-") or "stream"
        bg_name = f"uniconn_diag_{raw_safe_name}_{session_token}"
        is_win_target = is_windows_background_conn(target_conn)
        if is_win_target:
            from ._backends import WindowsJobBackend

            temp_res = await target_conn.run(
                WindowsJobBackend._wrap_ps("Write-Output $env:TEMP"),
                raise_on_error=False,
            )
            win_tmp = (
                temp_res.stdout.strip().splitlines()[-1].strip()
                if temp_res.ok and temp_res.stdout.strip()
                else "C:\\Windows\\Temp"
            )
            win_tmp_clean = win_tmp.rstrip("\\/")
            remote_log = f"{win_tmp_clean}\\{bg_name}.log"
            ps_log = WindowsJobBackend._ps_quote(remote_log)
            await target_conn.run(
                WindowsJobBackend._wrap_ps(
                    f"if (Test-Path {ps_log}) {{ Remove-Item -Path {ps_log} -Force }}"
                ),
                raise_on_error=False,
            )
        else:
            remote_log = f"/tmp/{bg_name}.log"
            await target_conn.run(
                f"rm -f {shlex.quote(remote_log)}", raise_on_error=False
            )
        bg_session = BackgroundSession(
            target_conn, bg_name, remote_log, backend="auto"
        )
        await bg_session.create(spec.command)
        self._background_sessions.append(bg_session)
        if self._config.auto_register_cleanup:
            if self._cleanup_manager is None:
                self._cleanup_manager = BackgroundCleanupManager(
                    pool_id=f"diag_{uuid.uuid4().hex[:8]}",
                    install_signals=not self._config.handle_signals,
                )
            self._cleanup_manager.register_session(bg_session)
        return bg_session, remote_log, is_win_target

    async def _start_stream_source(self, spec: StreamSourceSpec) -> None:
        """Запустить потоковый источник в режиме ``stream``, ``background`` или ``poll``."""
        if self._pipeline is None:
            raise RuntimeError("DiagnosticSession pipeline is not initialized")

        target_conn = self._conn
        if spec.uri:
            from ..core.connection import Connection as ConnCls

            oob_stream_conn = ConnCls.from_uri(spec.uri)
            await oob_stream_conn.__aenter__()
            self._owned_stream_conns.append(oob_stream_conn)
            target_conn = oob_stream_conn

        effective_restart = spec.restart_on_exit or (
            spec.interval is not None and spec.interval > 0
        )
        effective_delay = (
            spec.interval
            if (spec.interval is not None and spec.interval > 0)
            else 1.0
        )

        if spec.mode == "poll":
            try:
                bg_session, _remote_log, _is_win = await self._create_bg_stream_session(
                    target_conn, spec
                )
                log_collector = BackgroundLogCollector(
                    target_conn,
                    sudo=spec.sudo,
                    sudo_user=spec.sudo_user,
                    binary_safe=True,
                    prefer_sftp=not spec.sudo,
                )

                async def _recreate() -> BackgroundSession:
                    new_s, _, _ = await self._create_bg_stream_session(target_conn, spec)
                    return new_s

                poll_col = PollCollector(
                    connection=target_conn,
                    name=spec.name,
                    command=spec.command,
                    pipeline=self._pipeline,
                    bg_session=bg_session,
                    log_collector=log_collector,
                    poll_interval=spec.poll_interval,
                    recreate_session=_recreate,
                    timeout=spec.timeout,
                    restart_on_exit=effective_restart,
                    restart_delay=effective_delay,
                    timestamp_lines=spec.timestamp_lines,
                    max_silence_seconds=spec.max_silence_seconds,
                    on_stall=self._on_stall,
                    timeline=self._timeline_handler,
                    sudo=spec.sudo,
                    sudo_user=spec.sudo_user,
                    max_line_bytes=spec.max_line_bytes,
                    reconnect_on_disconnect=spec.reconnect_on_disconnect,
                    reconnect_wait_seconds=spec.reconnect_wait_seconds,
                    deduplicate_mode=spec.deduplicate_mode,
                    on_restart_marker=spec.on_restart_marker,
                    strip_ansi_lines=spec.strip_ansi,
                )
                poll_col.start()
                self._stream_collectors.append(poll_col)
                return
            except Exception as exc:
                logger.warning(
                    f"Не удалось запустить poll-источник {spec.name!r}, откат на stream: {exc}"
                )

        effective_command = spec.command
        if spec.mode == "background":
            try:
                _bg_session, remote_log, is_win_target = await self._create_bg_stream_session(
                    target_conn, spec
                )
                if is_win_target:
                    from ._backends import WindowsJobBackend

                    ps_log = WindowsJobBackend._ps_quote(remote_log)
                    effective_command = WindowsJobBackend._wrap_ps(
                        f"while (-not (Test-Path {ps_log})) {{ Start-Sleep -Milliseconds 100 }}; "
                        f"Get-Content -Path {ps_log} -Wait"
                    )
                else:
                    effective_command = f"tail -n +1 -f {shlex.quote(remote_log)}"
            except Exception as exc:
                logger.warning(
                    f"Не удалось запустить фоновый источник {spec.name!r}, откат на stream: {exc}"
                )

        collector = DirectStreamCollector(
            connection=target_conn,
            name=spec.name,
            command=effective_command,
            pipeline=self._pipeline,
            timeout=spec.timeout,
            restart_on_exit=effective_restart,
            restart_delay=effective_delay,
            timestamp_lines=spec.timestamp_lines,
            max_silence_seconds=spec.max_silence_seconds,
            on_stall=self._on_stall,
            timeline=self._timeline_handler,
            sudo=spec.sudo,
            sudo_user=spec.sudo_user,
            env=spec.env,
            cwd=spec.cwd,
            merge_stderr=spec.merge_stderr,
            unbuffered=spec.unbuffered,
            pty=spec.pty,
            max_line_bytes=spec.max_line_bytes,
            reconnect_on_disconnect=spec.reconnect_on_disconnect,
            reconnect_wait_seconds=spec.reconnect_wait_seconds,
            deduplicate_mode=spec.deduplicate_mode,
            on_restart_marker=spec.on_restart_marker,
            strip_ansi_lines=spec.strip_ansi,
        )
        collector.start()
        self._stream_collectors.append(collector)

    async def snapshot(self, label: str = "snapshot") -> HostFacts:
        """Сделать промежуточный слепок ``HostFacts`` во время выполнения теста."""
        safe_label = _sanitize_name(label)
        tools_dir = self._workspace_dir / "tools"
        facts = await self._conn._facts_collector.gather(
            refresh=True,
            spec=self._config.facts,
            artifact_dir=tools_dir,
            phase="pre",
            mask_secrets=self._config.mask_secrets,
        )
        self.snapshots[safe_label] = facts
        if self._timeline_handler is not None:
            self._timeline_handler.record_event(
                stream="diagnostic",
                kind="marker",
                text=f"snapshot:{safe_label}",
            )
        await self._write_json_and_forward(
            self._workspace_dir / "snapshots" / f"{safe_label}.json",
            facts.to_dict(),
            remote_filename=f"snapshot_{safe_label}.json",
        )
        return facts

    async def _checkpoint_loop(self, interval: float) -> None:
        """Периодически создавать промежуточные checkpoint-архивы во время работы сессии."""
        try:
            while not self._stop_event.is_set():
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                    break
                except TimeoutError:
                    pass
                if self._stop_event.is_set():
                    break
                try:
                    await self.archive_now()
                except Exception as exc:
                    logger.warning("Ошибка периодической архивации checkpoint: %s", exc)
        except asyncio.CancelledError:
            pass

    def _build_checkpoint_staging(self, stage_dir: Path) -> None:
        """Сформировать согласованный снимок рабочей директории для checkpoint-архива."""
        stage_dir.mkdir(parents=True, exist_ok=True)
        if self._local_handler is not None:
            self._local_handler.snapshot_files(stage_dir / "streams")
        if self._timeline_handler is not None:
            self._timeline_handler.snapshot_to(stage_dir / "timeline.jsonl")
        for json_name in ("pre_facts.json", "manifest.json"):
            src_f = self._workspace_dir / json_name
            if src_f.exists():
                shutil.copy2(src_f, stage_dir / json_name)
        for sub_name in ("snapshots", "static", "tools"):
            src_sub = self._workspace_dir / sub_name
            if src_sub.exists():
                shutil.copytree(src_sub, stage_dir / sub_name, dirs_exist_ok=True)

    async def archive_now(self, label: str | None = None) -> Path | None:
        """Создать промежуточный архив текущего состояния логов прямо в процессе работы."""
        if not self._check_disk_quota():
            return None
        fmt: ArchiveFormat = (
            self._config.archive_format
            if self._config.archive_format != "none"
            else "tar.gz"
        )
        ArchiveHandler.validate_format(fmt)
        ext = ARCHIVE_EXTENSIONS.get(fmt, ".tar.gz")
        ts_now = (
            datetime.now(UTC)
            if self._config.filename_timezone == "utc"
            else datetime.now().astimezone()
        ).strftime("%Y%m%d_%H%M%S_%f")[:-3]
        suffix_part = f"_{_sanitize_name(label)}" if label else ""
        arch_dir = self._workspace_dir / "archives" / "checkpoints"
        dest_arch = arch_dir / f"checkpoint_{ts_now}{suffix_part}{ext}"

        lock = self._checkpoint_lock
        if lock is None:
            lock = asyncio.Lock()
            self._checkpoint_lock = lock

        async with lock:
            import tempfile

            def _pack_sync() -> Path:
                with tempfile.TemporaryDirectory(prefix="uniconn_ckpt_") as tmp_stage:
                    stage = Path(tmp_stage)
                    self._build_checkpoint_staging(stage)
                    return ArchiveHandler.build_archive(
                        stage,
                        dest_arch,
                        fmt=fmt,
                        compression_level=self._config.archive_compression_level,
                        write_sha256=self._config.write_archive_sha256,
                    )

            built = await asyncio.to_thread(_pack_sync)
            self._checkpoint_archives.append(built)

            keep = int(self._config.archive_rolling_keep)
            if keep > 0 and len(self._checkpoint_archives) > keep:
                to_drop = self._checkpoint_archives[:-keep]
                self._checkpoint_archives = self._checkpoint_archives[-keep:]
                for old_p in to_drop:
                    with contextlib.suppress(OSError):
                        old_p.unlink(missing_ok=True)
                        old_p.with_name(f"{old_p.name}.sha256").unlink(missing_ok=True)

        await self._upload_archive_to_forwards(built, subdir="archives/checkpoints")
        return built

    async def emit_custom_log(self, name: str, text: str) -> None:
        """Записать пользовательское сообщение/метку в конвейер логов сессии."""
        if self._pipeline is None:
            return
        line = text if text.endswith("\n") else f"{text}\n"
        await self._pipeline.emit(name, [line])

    async def _close_owned_resources(self) -> None:
        """Гарантированно закрыть все внутренние соединения и снять хуки очистки."""
        if self._cleanup_manager is not None:
            for bg_s in self._background_sessions:
                self._cleanup_manager.unregister_session(bg_s.session_id)
            with contextlib.suppress(Exception):
                self._cleanup_manager.uninstall()
            self._cleanup_manager = None

        for owned_conn in (
            *self._owned_forward_conns,
            *self._owned_stream_conns,
            *self._owned_oob_conns.values(),
        ):
            with contextlib.suppress(Exception):
                await owned_conn.close()
        self._owned_forward_conns.clear()
        self._owned_stream_conns.clear()
        self._owned_oob_conns.clear()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        """Остановить потоки, проверить выживаемость хоста, собрать post_facts и упаковать бандл."""
        if self._signal_guard is not None:
            self._signal_guard.uninstall()
            self._signal_guard = None

        cleanup_task = asyncio.create_task(
            self._finalize_on_exit(exc_type, exc_val),
            name="uniconn-diag-finalize",
        )
        try:
            await asyncio.wait_for(
                asyncio.shield(cleanup_task),
                timeout=max(1.0, float(self._config.finalize_timeout)),
            )
        except TimeoutError:
            cleanup_task.cancel()
            await await_task_gracefully(cleanup_task)
            self.errors.append(
                f"finalize_timeout: exceeded {self._config.finalize_timeout}s"
            )
        except asyncio.CancelledError:
            cleanup_task.cancel()
            await await_task_gracefully(cleanup_task)
            raise
        finally:
            await self._close_owned_resources()

        # Если сработало правило с abort_on_match=True и внутри блока ещё не было выброшено
        # исключение HardwareFaultDetectedError, выбрасываем его после полной упаковки бандла.
        first_abort = (
            self._trigger_handler.first_abort_match
            if self._trigger_handler is not None
            else None
        )
        if first_abort is not None and not isinstance(
            exc_val, HardwareFaultDetectedError
        ):
            try:
                self.check_abort()
            except HardwareFaultDetectedError as fault_err:
                if exc_val is not None:
                    raise fault_err from exc_val
                raise

        return False

    async def _stop_sources_and_triggers(self) -> bool:
        """Остановить чекпоинты, стримы, фоновые процессы, ``PollCollector`` и триггеры."""
        host_survived = True
        if self._checkpoint_task is not None:
            ckpt = self._checkpoint_task
            self._checkpoint_task = None
            if not ckpt.done():
                ckpt.cancel()
                await await_task_gracefully(ckpt)

        direct_collectors = [
            c for c in self._stream_collectors if not isinstance(c, PollCollector)
        ]
        poll_collectors = [
            c for c in self._stream_collectors if isinstance(c, PollCollector)
        ]

        if direct_collectors:
            await asyncio.gather(
                *(collector.stop() for collector in direct_collectors),
                return_exceptions=True,
            )

        async def _kill_bg(bg_session: BackgroundSession) -> bool:
            try:
                await asyncio.wait_for(bg_session.kill(graceful=True, timeout=2.0), timeout=5.0)
                return True
            except Exception:
                return False

        async def _cleanup_bg(bg_session: BackgroundSession) -> bool:
            try:
                await asyncio.wait_for(bg_session.cleanup(), timeout=5.0)
                return True
            except Exception:
                return False

        if self._background_sessions:
            kill_results = await asyncio.gather(
                *(_kill_bg(s) for s in self._background_sessions),
                return_exceptions=False,
            )
            if not all(kill_results):
                host_survived = False

        if poll_collectors:
            await asyncio.gather(
                *(collector.stop() for collector in poll_collectors),
                return_exceptions=True,
            )

        for collector in self._stream_collectors:
            if collector.error:
                self.errors.append(f"stream[{collector.name}]: {collector.error}")

        if self._background_sessions:
            cleanup_results = await asyncio.gather(
                *(_cleanup_bg(s) for s in self._background_sessions),
                return_exceptions=False,
            )
            if not all(cleanup_results):
                host_survived = False

        if self._trigger_tasks:
            pending_triggers = [t for t in list(self._trigger_tasks) if not t.done()]
            if pending_triggers:
                with contextlib.suppress(Exception):
                    await asyncio.wait(
                        pending_triggers,
                        timeout=min(15.0, self._config.finalize_timeout),
                    )

        if self._timeline_handler is not None:
            self._timeline_handler.record_event(
                stream="diagnostic",
                kind="marker",
                text="session_end",
            )

        if self._pipeline is not None:
            await self._pipeline.finalize()

        return host_survived

    async def _collect_post_facts_with_reboot(self) -> bool:
        """Проверить выживаемость хоста, дождаться ребута при необходимости и собрать post-данные."""
        from ..services.facts import _should_run_when

        has_post_static = any(
            _should_run_when(x.when, "post")
            for x in (
                *self._config.static_logs.commands,
                *self._config.static_logs.files,
                *self._config.static_logs.tools,
            )
        )
        has_post_reboot = any(
            _should_run_when(x.when, "post_reboot")
            for x in (
                *self._config.facts.commands,
                *self._config.facts.files,
                *self._config.facts.tools,
                *self._config.static_logs.commands,
                *self._config.static_logs.files,
                *self._config.static_logs.tools,
            )
        )

        if not (self._config.gather_post_facts or has_post_static or has_post_reboot):
            return True

        try:
            ping_res = await self._conn.ping(timeout=3.0)
            if (
                not ping_res.alive
                and self._config.wait_for_reboot_seconds
                and await self._wait_for_host_reboot()
            ):
                self.recovered_after_reboot = True
                ping_res = await self._conn.ping(timeout=3.0)

            if not ping_res.alive:
                self.errors.append(
                    f"post_ping_failed: {ping_res.error or 'Host unreachable'}"
                )
                try:
                    oob_fallback = await self._collect_phase_sources(
                        "post",
                        gather_builtin=False,
                        allow_main=False,
                    )
                    if oob_fallback is not None:
                        self.post_facts = oob_fallback
                except Exception as oob_exc:
                    self.errors.append(f"post_oob: {oob_exc}")
                return False

            if self.recovered_after_reboot and has_post_reboot:
                try:
                    reboot_facts = await self._collect_phase_sources(
                        "post_reboot",
                        gather_builtin=False,
                    )
                    if reboot_facts is not None:
                        await self._write_json_and_forward(
                            self._workspace_dir / "post_reboot_facts.json",
                            reboot_facts.to_dict(),
                        )
                except Exception as rb_exc:
                    self.errors.append(f"post_reboot_facts: {rb_exc}")

            self.post_facts = await self._collect_phase_sources(
                "post",
                gather_builtin=self._config.gather_post_facts,
            )
            if self.post_facts is not None:
                await self._write_json_and_forward(
                    self._workspace_dir / "post_facts.json",
                    self.post_facts.to_dict(),
                )
            return True
        except Exception as exc:
            self.errors.append(f"post_facts: {exc}")
            return False

    async def _finalize_on_exit(self, exc_type: Any, exc_val: Any) -> None:
        """Защищённая от отмены финализация потоков, слепков, манифеста и архива."""
        is_expected_stop_cancel = (
            exc_type is asyncio.CancelledError and self._stop_reason is not None
        )
        if (
            exc_val is not None
            and not isinstance(exc_val, HardwareFaultDetectedError)
            and not is_expected_stop_cancel
        ):
            self.errors.append(
                f"workload_exception: {type(exc_val).__name__}: {exc_val}"
            )

        host_survived = await self._stop_sources_and_triggers()
        if not await self._collect_post_facts_with_reboot():
            host_survived = False

        if self.pre_facts is not None and self.post_facts is not None:
            self.facts_diff = diff_facts(
                {"pre": self.pre_facts, "post": self.post_facts},
                baseline_host="pre",
            )
            await self._write_json_and_forward(
                self._workspace_dir / "facts_diff.json",
                self.facts_diff.to_dict(),
            )

        stream_files: dict[str, str] = {}
        if self._local_handler is not None:
            for sid, p in self._local_handler.written_paths.items():
                stream_files[sid] = str(p)

        tool_artifacts: dict[str, str] = {}
        for facts_obj in (self.pre_facts, self.post_facts):
            if facts_obj is not None:
                for tool_name, tool_val in facts_obj.tools.items():
                    if isinstance(tool_val, Mapping) and "artifact_path" in tool_val:
                        tool_artifacts[tool_name] = str(tool_val["artifact_path"])

        matches_dicts = [m.to_dict() for m in self.matches]
        stalled_list = self.stalled_streams
        first_abort = (
            self._trigger_handler.first_abort_match
            if self._trigger_handler is not None
            else None
        )
        aborted_by_rule = first_abort.rule_name if first_abort is not None else None
        if aborted_by_rule is not None:
            abort_err = f"abort_on_match[{aborted_by_rule}]: {first_abort.matched_line if first_abort else ''}"
            if abort_err not in self.errors:
                self.errors.append(abort_err)

        timeline_file_str: str | None = None
        if self._timeline_handler is not None and self._timeline_handler.path.exists():
            timeline_file_str = str(self._timeline_handler.path)

        finished_iso = datetime.now(UTC).isoformat()
        duration_sec = max(0.0, time.monotonic() - self._started_mono)
        host_str = self._conn.config.host or "localhost"

        resolved_archive = resolve_archive_path_template(
            self._config,
            self._workspace_dir,
            host=host_str,
            transport=self._conn.transport_name,
            default_name="diagnostic",
        )

        final_status: Literal["completed", "aborted", "crashed"] = "completed"
        if not host_survived:
            final_status = "crashed"
        elif aborted_by_rule is not None or self._stop_reason is not None:
            final_status = "aborted"

        rot_archives = (
            [str(p) for p in self._local_handler.rotated_archives]
            if self._local_handler is not None
            else []
        )
        ckpt_archives = [str(p) for p in self._checkpoint_archives]

        self.result = DiagnosticResult(
            host=host_str,
            status=final_status,
            started_at=self._started_iso,
            finished_at=finished_iso,
            duration_seconds=duration_sec,
            host_survived=host_survived,
            workspace_dir=str(self._workspace_dir),
            archive_path=resolved_archive,
            checkpoint_archives=ckpt_archives,
            rotated_archives=rot_archives,
            timeline_file=timeline_file_str,
            pre_facts=self.pre_facts,
            post_facts=self.post_facts,
            facts_diff=self.facts_diff,
            snapshots=dict(self.snapshots),
            stream_files=stream_files,
            static_artifacts=dict(self.static_artifacts),
            tool_artifacts=tool_artifacts,
            clock_skew_ms=self.clock_skew_ms,
            recovered_after_reboot=self.recovered_after_reboot,
            stopped_reason=self._stop_reason,
            matches=matches_dicts,
            stalled_streams=stalled_list,
            aborted_by_rule=aborted_by_rule,
            errors=list(self.errors),
        )

        await self._write_json_and_forward(
            self._workspace_dir / "manifest.json",
            self.result.to_manifest_dict(),
        )

        if resolved_archive is not None and self._config.archive_format != "none":
            arch_path_obj = Path(resolved_archive)
            await asyncio.to_thread(
                ArchiveHandler.build_archive,
                self._workspace_dir,
                arch_path_obj,
                self._config.archive_format,
                exclude_dirs=[self._workspace_dir / "archives" / "checkpoints"],
                compression_level=self._config.archive_compression_level,
                write_sha256=self._config.write_archive_sha256,
            )
            if self._config.write_archive_sha256:
                sha_file = arch_path_obj.with_name(f"{arch_path_obj.name}.sha256")
                if sha_file.exists():
                    self.result.archive_sha256 = sha_file.read_text(encoding="utf-8").split()[0]
                    await self._write_json_and_forward(
                        self._workspace_dir / "manifest.json",
                        self.result.to_manifest_dict(),
                    )
            await self._upload_archive_to_forwards(arch_path_obj)
            if (
                self._config.cleanup_workspace_after_archive
                and arch_path_obj.exists()
                and not arch_path_obj.resolve().is_relative_to(self._workspace_dir.resolve())
            ):
                await asyncio.to_thread(shutil.rmtree, self._workspace_dir, True)


__all__ = [
    "DiagnosticConfig",
    "DiagnosticResult",
    "DiagnosticSession",
    "StreamSourceSpec",
]
