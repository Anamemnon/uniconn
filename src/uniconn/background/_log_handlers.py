# src/uniconn/background/_log_handlers.py
"""Обработчики вывода фоновых логов: файл, пересылка, стрим, timeline и архив."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import importlib.util
import inspect
import json
import logging
import os
import posixpath
import shlex
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from .._utils import await_task_gracefully
from ..exceptions import ConfigurationError, OptionalDependencyError
from ._backends import WindowsJobBackend, is_windows_background_conn
from ._log_rules import (
    LogHandler,
    _iter_clean_lines,
    _sanitize_name,
    _utc_now_iso,
)
from ._models import LogEvent
from ._naming import (
    render_name_template,
    resolve_unique_path,
    sanitize_filename_segment,
    validate_name_template,
)

if TYPE_CHECKING:
    from ..core.connection import Connection

ArchiveFormat = Literal["tar", "tar.gz", "tgz", "tar.bz2", "tar.xz", "zip", "7z", "none"]

ARCHIVE_EXTENSIONS: dict[str, str] = {
    "tar": ".tar",
    "tar.gz": ".tar.gz",
    "tgz": ".tgz",
    "tar.bz2": ".tar.bz2",
    "tar.xz": ".tar.xz",
    "zip": ".zip",
    "7z": ".7z",
}

_handlers_logger = logging.getLogger(__name__)


def join_remote_path(base_dir: str, rel_name: str, *, is_windows: bool) -> str:
    """Объединить базовый путь и относительное имя для POSIX или Windows."""
    if "\x00" in base_dir or "\x00" in rel_name:
        bad = base_dir if "\x00" in base_dir else rel_name
        raise ValueError(f"Null byte is not allowed in remote path: {bad!r}")
    norm_rel = rel_name.replace("\\", "/")
    rel_parts = [p for p in norm_rel.split("/") if p]
    if ".." in rel_parts:
        raise ValueError(f"Path traversal ('..') is not allowed in remote path: {rel_name!r}")
    if is_windows:
        cleaned_base = base_dir.rstrip("\\/")
        cleaned_rel = rel_name.lstrip("\\/").replace("/", "\\")
        return f"{cleaned_base}\\{cleaned_rel}" if cleaned_base else cleaned_rel
    cleaned_base = base_dir.rstrip("/")
    cleaned_rel = rel_name.lstrip("/").replace("\\", "/")
    return posixpath.join(cleaned_base, cleaned_rel)


async def ensure_remote_dir(conn: Connection, remote_dir: str) -> None:
    """Создать директорию на удалённом или Windows-хосте (``mkdir -p`` / ``New-Item``)."""
    if not remote_dir or remote_dir in (".", "/"):
        return
    if is_windows_background_conn(conn):
        ps_d = WindowsJobBackend._ps_quote(remote_dir)
        ps_cmd = f"if (-not (Test-Path {ps_d})) {{ New-Item -ItemType Directory -Path {ps_d} -Force | Out-Null }}"
        await conn.run(WindowsJobBackend._wrap_ps(ps_cmd), raise_on_error=False)
        return
    await conn.run(f"mkdir -p {shlex.quote(remote_dir)}", raise_on_error=False)


async def upload_file_to_forwards(
    conns: Sequence[Connection],
    local_file: Path,
    remote_base_dir: str,
    *,
    subdir: str = "",
    verify: bool = False,
    upload_sha256: bool = False,
    logger_obj: logging.Logger | None = None,
) -> int:
    """Загрузить локальный файл на резервные узлы; вернуть число успешных доставок."""
    if not conns or not local_file.exists():
        return 0
    log = logger_obj or _handlers_logger
    rel_name = f"{subdir}/{local_file.name}" if subdir else local_file.name
    base_clean = remote_base_dir.rstrip("\\/")
    uploaded = 0
    for fwd_conn in conns:
        is_win = is_windows_background_conn(fwd_conn)
        remote_target = join_remote_path(base_clean, rel_name, is_windows=is_win)
        remote_parent = (
            remote_target.rsplit("\\", 1)[0]
            if is_win and "\\" in remote_target
            else posixpath.dirname(remote_target)
        )
        try:
            if remote_parent:
                await ensure_remote_dir(fwd_conn, remote_parent)
            if verify:
                await fwd_conn.files.upload(str(local_file), remote_target, verify=True)
            else:
                await fwd_conn.files.upload(str(local_file), remote_target)
            sha_local = local_file.with_name(f"{local_file.name}.sha256")
            if upload_sha256 and sha_local.exists():
                await fwd_conn.files.upload(str(sha_local), f"{remote_target}.sha256")
            uploaded += 1
        except Exception as exc:
            log.warning(
                "Не удалось загрузить файл %s на резервный хост: %s",
                local_file,
                exc,
            )
    return uploaded


class NullHandler(LogHandler):
    """Обработчик-заглушка: ничего не делает (режим collect=False)."""

    async def handle(self, session_id: str, chunk: list[str]) -> None:
        """Игнорировать порцию лога."""
        return None


class LocalFileHandler(LogHandler):
    """Запись логов в локальный файл с ротацией, сжатием сегментов и стратегиями буферизации."""

    DEFAULT_TEMPLATE = "{session_id}.log"

    @staticmethod
    def _validate_name_template(template: str) -> str:
        """Проверить шаблон имени файла на допустимые поля форматирования и отсутствие обхода пути."""
        return validate_name_template(template)

    def __init__(
        self,
        local_dir: str | Path,
        name_template: str | None = None,
        pool_id: str = "",
        idx: int = 0,
        host: str = "",
        command: str = "",
        strategy: str = "on_complete",
        periodic_interval: float = 5.0,
        fsync: bool = False,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 3,
        logger: logging.Logger | None = None,
        *,
        timezone_mode: Literal["utc", "local"] = "utc",
        colon_replacement: str = "-",
        replace_spaces: str | None = None,
        preserve_extension_on_rotate: bool = False,
        compress_rotated: bool = False,
        rotated_archive_format: ArchiveFormat = "tar.gz",
        rotated_archive_dir: str | Path | None = None,
        on_rotated_archive: Callable[[Path], Any] | None = None,
        per_session_templates: Mapping[str, str] | None = None,
        per_session_limits: Mapping[str, tuple[int, int]] | None = None,
        per_session_meta: Mapping[str, Mapping[str, Any]] | None = None,
    ):
        self._local_dir = Path(local_dir)
        self._name_template = self._validate_name_template(name_template or self.DEFAULT_TEMPLATE)
        self._pool_id = pool_id
        self._idx = idx
        self._host = host
        self._command = command
        self._strategy = strategy
        self._periodic_interval = periodic_interval
        self._fsync = fsync
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._logger = logger or logging.getLogger(__name__)
        self._timezone_mode: Literal["utc", "local"] = timezone_mode
        self._colon_replacement = colon_replacement
        self._replace_spaces = replace_spaces
        self._preserve_extension_on_rotate = preserve_extension_on_rotate
        self._compress_rotated = compress_rotated
        self._rotated_archive_format: ArchiveFormat = rotated_archive_format
        self._rotated_archive_dir = (
            Path(rotated_archive_dir)
            if rotated_archive_dir is not None
            else (self._local_dir.parent / "archives" / "rotated")
        )
        self._on_rotated_archive = on_rotated_archive
        self._per_session_templates = {
            k: validate_name_template(v) for k, v in (per_session_templates or {}).items()
        }
        self._per_session_limits = dict(per_session_limits or {})
        self._per_session_meta = {k: dict(v) for k, v in (per_session_meta or {}).items()}
        self._paths: dict[str, Path] = {}
        self._used_paths: set[Path] = set()
        self._buffers: dict[str, list[str]] = {}
        self._last_flush: dict[str, float] = {}
        self._io_lock = threading.Lock()
        self._total_bytes_written = 0
        self._rotated_archives: list[Path] = []

    def local_path(self, session_id: str) -> Path:
        r"""Путь к локальному файлу лога сессии (резолвится один раз)."""
        if session_id not in self._paths:
            tmpl = self._per_session_templates.get(session_id, self._name_template)
            meta = self._per_session_meta.get(session_id, {})
            fields: dict[str, Any] = {
                "pool_id": self._pool_id,
                "session_id": session_id,
                "name": meta.get("name", session_id),
                "idx": self._idx,
                "host": self._host,
                "command": meta.get("command", self._command),
                "phase": meta.get("phase", "stream"),
                "label": meta.get("label", ""),
                "prefix": meta.get("prefix", ""),
                "suffix": meta.get("suffix", ""),
                "ext": ".log",
                "transport": meta.get("transport", ""),
            }
            rel_path = render_name_template(
                tmpl,
                timezone_mode=self._timezone_mode,
                colon_replacement=self._colon_replacement,
                replace_spaces=self._replace_spaces,
                default_ext=".log",
                append_ext_if_missing=True,
                fields=fields,
            )
            self._paths[session_id] = resolve_unique_path(
                self._local_dir, rel_path, self._used_paths
            )
        return self._paths[session_id]

    @property
    def written_paths(self) -> dict[str, Path]:
        """Словарь всех созданных файлов логов ``{session_id: Path}``."""
        return dict(self._paths)

    @property
    def total_bytes_written(self) -> int:
        """Суммарный объём байт, записанный в локальные потоки."""
        return self._total_bytes_written

    @property
    def rotated_archives(self) -> list[Path]:
        """Список архивов, созданных при сжатии ротированных сегментов."""
        return list(self._rotated_archives)

    def _backup_path(self, path: Path, idx: int) -> Path:
        """Сформировать путь к ротированному бэкапу с сохранением или суффиксом расширения."""
        if self._preserve_extension_on_rotate and path.suffix:
            return path.with_name(f"{path.stem}.{idx}{path.suffix}")
        return path.with_name(f"{path.name}.{idx}")

    def _rotate_if_needed(
        self,
        path: Path,
        incoming_bytes: int,
        *,
        max_bytes: int,
        backup_count: int,
    ) -> Path | None:
        """Выполнить ротацию файла лога при превышении ``max_bytes``; вернуть путь к архиву при сжатии."""
        if max_bytes <= 0 or not path.exists():
            return None
        try:
            current_size = path.stat().st_size
        except OSError:
            return None
        if current_size + incoming_bytes <= max_bytes:
            return None

        if self._compress_rotated and self._rotated_archive_format != "none":
            ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")[:-3]
            ext = ARCHIVE_EXTENSIONS.get(self._rotated_archive_format, ".tar.gz")
            staged = path.with_name(f"{path.stem}_{ts}{path.suffix or '.log'}")
            try:
                path.replace(staged)
            except OSError:
                return None
            arch_name = f"{path.stem}_{ts}{ext}"
            dest_arch = self._rotated_archive_dir / arch_name
            try:
                ArchiveHandler.build_archive_from_file(
                    staged,
                    dest_arch,
                    fmt=self._rotated_archive_format,
                )
                with contextlib.suppress(OSError):
                    staged.unlink(missing_ok=True)
                self._rotated_archives.append(dest_arch)
                return dest_arch
            except Exception as exc:
                self._logger.warning("Не удалось сжать ротированный лог %s: %s", staged, exc)
                return None

        if backup_count <= 0:
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)
            return None

        oldest = self._backup_path(path, backup_count)
        with contextlib.suppress(OSError):
            oldest.unlink(missing_ok=True)

        for idx in range(backup_count - 1, 0, -1):
            src = self._backup_path(path, idx)
            dst = self._backup_path(path, idx + 1)
            if src.exists():
                with contextlib.suppress(OSError):
                    src.replace(dst)

        first_backup = self._backup_path(path, 1)
        with contextlib.suppress(OSError):
            path.replace(first_backup)
        return None

    def _write(self, session_id: str, lines: list[str]) -> list[Path]:
        """Дописать строки в локальный файл (под блокировкой, с ротацией и сжатием)."""
        if not lines:
            return []
        created_archives: list[Path] = []
        max_bytes, backup_count = self._per_session_limits.get(
            session_id, (self._max_bytes, self._backup_count)
        )
        payload = "".join(lines)
        incoming_bytes = len(payload.encode("utf-8", errors="replace"))
        with self._io_lock:
            path = self.local_path(session_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            arch_path = self._rotate_if_needed(
                path,
                incoming_bytes,
                max_bytes=max_bytes,
                backup_count=backup_count,
            )
            if arch_path is not None:
                created_archives.append(arch_path)
            with path.open("a", encoding="utf-8", newline="") as f:
                f.write(payload)
                if self._fsync:
                    f.flush()
                    os.fsync(f.fileno())
            self._total_bytes_written += incoming_bytes
        return created_archives

    def snapshot_files(self, dest_dir: Path) -> list[Path]:
        """Потокобезопасно скопировать активные файлы потоков в ``dest_dir`` для checkpoint-архива."""
        copied: list[Path] = []
        dest_dir.mkdir(parents=True, exist_ok=True)
        with self._io_lock:
            for path in self._paths.values():
                if not path.exists() or not path.is_file():
                    continue
                try:
                    rel = path.relative_to(self._local_dir)
                except ValueError:
                    rel = Path(path.name)
                target = dest_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
                copied.append(target)
        return copied

    async def _notify_archives(self, archives: list[Path]) -> None:
        if not archives or self._on_rotated_archive is None:
            return
        for arch in archives:
            try:
                res = self._on_rotated_archive(arch)
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                self._logger.warning("Ошибка обработчика on_rotated_archive для %s: %s", arch, exc)

    async def handle(self, session_id: str, chunk: list[str]) -> None:
        """Обработать порцию лога согласно стратегии."""
        if self._strategy == "realtime":
            created = await asyncio.to_thread(self._write, session_id, chunk)
            await self._notify_archives(created)
        elif self._strategy == "periodic":
            buffer = self._buffers.setdefault(session_id, [])
            buffer.extend(chunk)
            now = time.monotonic()
            last = self._last_flush.setdefault(session_id, now)
            if now - last >= self._periodic_interval:
                to_write = list(buffer)
                buffer.clear()
                self._last_flush[session_id] = now
                created = await asyncio.to_thread(self._write, session_id, to_write)
                await self._notify_archives(created)
        else:  # on_complete
            self._buffers.setdefault(session_id, []).extend(chunk)

    async def finalize(self, session_id: str) -> Path:
        """Записать накопленный буфер (для periodic/on_complete) и вернуть путь."""
        buffer = self._buffers.pop(session_id, [])
        if buffer:
            created = await asyncio.to_thread(self._write, session_id, buffer)
            await self._notify_archives(created)
        return self.local_path(session_id)

    async def finalize_all(self) -> dict[str, Path]:
        """Сбросить буферы всех активных сессий и вернуть словарь путей."""
        for sid in list(self._buffers.keys()):
            await self.finalize(sid)
        return dict(self._paths)


class ForwardHandler(LogHandler):
    """Пересылка логов на резервный хост (поддерживает POSIX/Windows и неблокирующую очередь)."""

    _POSIX_MAX_QUOTED_BYTES = 32 * 1024
    # 1280 raw -> ~1708 b64 -> ~2173 ps -> ~5850 cmdline chars after UTF-16LE+b64 (cmd.exe limit: 8191)
    _WIN_MAX_B64_CHUNK_BYTES = 1280

    def __init__(
        self,
        connection: Connection,
        remote_path: str,
        flush_interval: float = 0.0,
        logger: logging.Logger | None = None,
        *,
        async_queue: bool = False,
        max_buffer_bytes: int = 2 * 1024 * 1024,
        finalize_timeout: float = 15.0,
        sync_remote: bool = False,
        colon_replacement: str = "-",
        ensure_remote_dir: bool = False,
    ):
        self._connection = connection
        self._remote_path = remote_path
        self._flush_interval = max(0.0, float(flush_interval))
        self._logger = logger or logging.getLogger(__name__)
        self._async_queue = async_queue
        self._max_buffer_bytes = max(1024, int(max_buffer_bytes))
        self._finalize_timeout = max(0.5, float(finalize_timeout))
        self._sync_remote = sync_remote
        self._colon_replacement = colon_replacement
        self._ensure_remote_dir = ensure_remote_dir
        self._buffers: dict[str, list[str]] = {}
        self._last_flush: dict[str, float] = {}
        self._ensured_dirs: set[str] = set()
        self._pending_queue: deque[tuple[str, list[str], int]] = deque()
        self._pending_bytes: int = 0
        self._queue_event: asyncio.Event | None = None
        self._worker_stop = False
        self._worker_task: asyncio.Task[None] | None = None
        self._drop_warned = False

    def resolve_remote_path(self, session_id: str) -> str:
        """Разрешить удалённый путь с учётом шаблона ``{session_id}`` и ``colon_replacement``."""
        if "{session_id}" in self._remote_path:
            safe_sid = _sanitize_name(
                sanitize_filename_segment(session_id, colon_replacement=self._colon_replacement)
            )
            return self._remote_path.format(session_id=safe_sid)
        return self._remote_path

    async def _ensure_remote_parent(self, target_path: str) -> None:
        """Создать родительский каталог на резервном хосте (однократно на каждый каталог)."""
        is_win = is_windows_background_conn(self._connection)
        if is_win:
            norm = target_path.replace("/", "\\")
            parent = norm.rsplit("\\", 1)[0] if "\\" in norm else ""
        else:
            parent = posixpath.dirname(target_path)
        if not parent or parent in (".", "/") or parent in self._ensured_dirs:
            return
        await ensure_remote_dir(self._connection, parent)
        self._ensured_dirs.add(parent)

    def _log_send_failure(self, session_id: str, target_path: str, res: Any) -> bool:
        """Залогировать ненулевой код возврата пересылки; вернуть ``True`` при ошибке."""
        if res is not None and not getattr(res, "ok", True):
            self._logger.warning(
                "Forward логов сессии %s на %s завершился с кодом %s: %s",
                session_id,
                target_path,
                getattr(res, "exit_code", "?"),
                getattr(res, "stderr", "") or getattr(res, "stdout", ""),
            )
            return True
        return False

    async def _send(self, session_id: str, lines: list[str]) -> None:
        """Отправить накопленные строки в файл на удалённом хосте."""
        if not lines:
            return
        text = "".join(lines)
        target_path = self.resolve_remote_path(session_id)
        try:
            if self._ensure_remote_dir:
                await self._ensure_remote_parent(target_path)
            if is_windows_background_conn(self._connection):
                raw_bytes = text.encode("utf-8", errors="replace")
                ps_path = WindowsJobBackend._ps_quote(target_path)
                flush_expr = "$fs.Flush($true)" if self._sync_remote else "$fs.Flush()"
                for offset in range(0, len(raw_bytes), self._WIN_MAX_B64_CHUNK_BYTES):
                    chunk_bytes = raw_bytes[offset : offset + self._WIN_MAX_B64_CHUNK_BYTES]
                    b64 = base64.b64encode(chunk_bytes).decode("ascii")
                    ps_script = (
                        f"$bytes = [Convert]::FromBase64String('{b64}'); "
                        f"$fs = [System.IO.File]::Open({ps_path}, [System.IO.FileMode]::Append, "
                        "[System.IO.FileAccess]::Write, [System.IO.FileShare]::Read); "
                        f"try {{ $fs.Write($bytes, 0, $bytes.Length); {flush_expr} }} "
                        "finally { $fs.Dispose() }"
                    )
                    res = await self._connection.run(WindowsJobBackend._wrap_ps(ps_script), raise_on_error=False)
                    if self._log_send_failure(session_id, target_path, res):
                        break
                return

            sync_suffix = f" && sync {shlex.quote(target_path)} 2>/dev/null || true" if self._sync_remote else ""
            quoted_text = shlex.quote(text)
            if len(quoted_text.encode("utf-8")) > self._POSIX_MAX_QUOTED_BYTES:
                res = await self._connection.run(
                    f"cat >> {shlex.quote(target_path)}{sync_suffix}",
                    input=text,
                    raise_on_error=False,
                )
            else:
                res = await self._connection.run(
                    f"printf '%s' {quoted_text} >> {shlex.quote(target_path)}{sync_suffix}",
                    raise_on_error=False,
                )
            self._log_send_failure(session_id, target_path, res)
        except Exception as exc:
            self._logger.warning(
                f"Forward логов сессии {session_id} на {target_path} не удался: {exc}"
            )

    def _ensure_worker(self) -> None:
        if self._queue_event is None:
            self._queue_event = asyncio.Event()
        if self._worker_task is None or self._worker_task.done():
            self._worker_stop = False
            self._worker_task = asyncio.create_task(
                self._worker_loop(), name="uniconn-forward-worker"
            )

    async def _drain_pending_once(self) -> None:
        """Слить накопленные чанки из очереди, сгруппировав по ``session_id``."""
        if not self._pending_queue:
            return
        grouped: dict[str, list[str]] = {}
        while self._pending_queue:
            sid, chunk, chunk_bytes = self._pending_queue.popleft()
            self._pending_bytes = max(0, self._pending_bytes - chunk_bytes)
            grouped.setdefault(sid, []).extend(chunk)
        for sid, lines in grouped.items():
            await self._send(sid, lines)

    async def _worker_loop(self) -> None:
        """Единый сериализованный воркер фоновой отправки чанков на резервный узел."""
        if self._queue_event is None:
            return
        try:
            while not self._worker_stop or self._pending_queue:
                if not self._pending_queue:
                    self._queue_event.clear()
                    if self._worker_stop:
                        break
                    await self._queue_event.wait()
                    continue
                if self._flush_interval > 0.0 and not self._worker_stop:
                    await asyncio.sleep(min(self._flush_interval, 0.25))
                await self._drain_pending_once()
        except asyncio.CancelledError:
            pass

    async def handle(self, session_id: str, chunk: list[str]) -> None:
        """Дописать порцию лога в файл на удалённом хосте."""
        if not chunk:
            return
        if self._async_queue:
            self._ensure_worker()
            chunk_bytes = sum(len(line.encode("utf-8", errors="replace")) for line in chunk)
            while self._pending_queue and (self._pending_bytes + chunk_bytes) > self._max_buffer_bytes:
                _, _, dropped_bytes = self._pending_queue.popleft()
                self._pending_bytes = max(0, self._pending_bytes - dropped_bytes)
                if not self._drop_warned:
                    self._drop_warned = True
                    self._logger.warning(
                        "Буфер ForwardHandler переполнен (%d байт), старые чанки пересылки сброшены",
                        self._max_buffer_bytes,
                    )
            self._pending_queue.append((session_id, list(chunk), chunk_bytes))
            self._pending_bytes += chunk_bytes
            if self._queue_event is not None:
                self._queue_event.set()
            return

        if self._flush_interval <= 0.0:
            await self._send(session_id, chunk)
            return

        buf = self._buffers.setdefault(session_id, [])
        buf.extend(chunk)
        now = time.monotonic()
        last = self._last_flush.setdefault(session_id, now)
        if now - last >= self._flush_interval:
            to_send = list(buf)
            buf.clear()
            self._last_flush[session_id] = now
            await self._send(session_id, to_send)

    async def finalize(self, session_id: str | None = None) -> None:
        """Сбросить буферизованные чанки на удалённый хост и остановить фоновый воркер."""
        if self._async_queue:
            self._worker_stop = True
            if self._queue_event is not None:
                self._queue_event.set()
            if self._worker_task is not None:
                task = self._worker_task
                try:
                    if not task.done():
                        try:
                            await asyncio.wait_for(
                                asyncio.shield(task), timeout=self._finalize_timeout
                            )
                        except (TimeoutError, Exception):
                            task.cancel()
                            await await_task_gracefully(task)
                finally:
                    self._worker_task = None
            return

        if session_id is not None:
            buf = self._buffers.pop(session_id, [])
            if buf:
                await self._send(session_id, buf)
            return

        for sid in list(self._buffers.keys()):
            buf = self._buffers.pop(sid, [])
            if buf:
                await self._send(sid, buf)


class StreamHandler(LogHandler):
    """Отдача логов в Python-код через очередь событий LogEvent."""

    def __init__(self) -> None:
        self._queue: asyncio.Queue[LogEvent] = asyncio.Queue()

    async def handle(self, session_id: str, chunk: list[str]) -> None:
        """Положить каждую строку порции в очередь как LogEvent."""
        for line in chunk:
            await self._queue.put(LogEvent(session_id=session_id, line=line))

    async def events(self) -> AsyncIterator[LogEvent]:
        """Бесконечный асинхронный итератор событий лога."""
        while True:
            yield await self._queue.get()


class TimelineHandler(LogHandler):
    """Обработчик единой хронологической шкалы событий (``timeline.jsonl``)."""

    def __init__(
        self,
        timeline_path: str | Path,
        *,
        fsync: bool = False,
        started_mono: float | None = None,
    ) -> None:
        self._path = Path(timeline_path)
        self._fsync = fsync
        self._started_mono = started_mono if started_mono is not None else time.monotonic()
        self._seq: int = 0
        self._dir_ensured: bool = False
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        """Путь к файлу ``timeline.jsonl``."""
        return self._path

    @property
    def entries_written(self) -> int:
        """Общее количество записанных событий в хронологический лог."""
        return self._seq

    def _write_records_locked(self, records: list[dict[str, Any]]) -> None:
        if not self._dir_ensured:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._dir_ensured = True
        payload = "".join(json.dumps(rec, ensure_ascii=False) + "\n" for rec in records)
        with self._path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(payload)
            if self._fsync:
                f.flush()
                os.fsync(f.fileno())

    def _append_records(self, records: list[dict[str, Any]]) -> None:
        if not records:
            return
        with self._lock:
            self._write_records_locked(records)

    def record_event(
        self,
        stream: str,
        kind: Literal["line", "match", "stall", "marker"],
        text: str,
        *,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Сформировать и синхронно записать одиночное событие в ``timeline.jsonl``."""
        with self._lock:
            self._seq += 1
            now_mono = time.monotonic()
            elapsed_ms = round(max(0.0, (now_mono - self._started_mono) * 1000.0), 3)
            rec: dict[str, Any] = {
                "seq": self._seq,
                "timestamp_utc": _utc_now_iso(),
                "elapsed_ms": elapsed_ms,
                "stream": stream,
                "kind": kind,
                "text": text.rstrip("\r\n"),
            }
            if extra:
                rec.update(extra)
            self._write_records_locked([rec])
            return rec

    def _append_chunk_sync(
        self,
        session_id: str,
        lines: list[str],
        ts_utc: str,
        elapsed_ms: float,
    ) -> None:
        with self._lock:
            records: list[dict[str, Any]] = []
            for clean_line in lines:
                self._seq += 1
                records.append(
                    {
                        "seq": self._seq,
                        "timestamp_utc": ts_utc,
                        "elapsed_ms": elapsed_ms,
                        "stream": session_id,
                        "kind": "line",
                        "text": clean_line,
                    }
                )
            self._write_records_locked(records)

    async def handle(self, session_id: str, chunk: list[str]) -> None:
        """Записать порцию строк потока как события ``kind='line'``."""
        lines = _iter_clean_lines(chunk)
        if not lines:
            return
        now_mono = time.monotonic()
        elapsed_ms = round(max(0.0, (now_mono - self._started_mono) * 1000.0), 3)
        ts_utc = _utc_now_iso()
        await asyncio.to_thread(self._append_chunk_sync, session_id, lines, ts_utc, elapsed_ms)

    def snapshot_to(self, dest_path: Path) -> Path | None:
        """Потокобезопасно скопировать ``timeline.jsonl`` в ``dest_path`` для промежуточного архива."""
        with self._lock:
            if not self._path.exists():
                return None
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(self._path, dest_path)
            return dest_path

    async def finalize(self) -> Path:
        """Завершить работу с файлом хронологической шкалы и вернуть его путь."""
        return self._path


class ArchiveHandler(LogHandler):
    """Упаковщик собранных логов и артефактов (``tar``, ``tar.gz``, ``tar.bz2``, ``tar.xz``, ``zip``, ``7z``)."""

    _TAR_MODES: dict[str, str] = {
        "tar": "w",
        "tar.gz": "w:gz",
        "tgz": "w:gz",
        "tar.bz2": "w:bz2",
        "tar.xz": "w:xz",
    }

    def __init__(
        self,
        source_dir: str | Path,
        archive_path: str | Path,
        fmt: ArchiveFormat = "tar.gz",
        *,
        exclude_dirs: Sequence[str | Path] = (),
        compression_level: int | None = None,
        write_sha256: bool = False,
    ) -> None:
        self.validate_format(fmt)
        self._source_dir = Path(source_dir)
        self._archive_path = Path(archive_path)
        self._fmt: ArchiveFormat = fmt
        self._exclude_dirs = tuple(Path(p) for p in exclude_dirs)
        self._compression_level = compression_level
        self._write_sha256 = write_sha256

    @classmethod
    def _find_7z_cli(cls) -> str | None:
        for exe in ("7z", "7za"):
            found = shutil.which(exe)
            if found:
                return found
        return None

    @staticmethod
    def _has_py7zr() -> bool:
        if sys.modules.get("py7zr") is not None:
            return True
        try:
            return importlib.util.find_spec("py7zr") is not None
        except (ValueError, ModuleNotFoundError):
            return False

    @classmethod
    def validate_format(cls, fmt: str) -> None:
        """Проверить поддерживаемость формата архива и наличие внешних зависимостей (``7z``)."""
        if fmt == "none":
            return
        if fmt in cls._TAR_MODES or fmt == "zip":
            return
        if fmt == "7z":
            if cls._has_py7zr() or cls._find_7z_cli() is not None:
                return
            raise OptionalDependencyError(
                "Archive format '7z' requires py7zr (pip install uniconn[archive]) "
                "or '7z'/'7za' CLI binary in PATH"
            )
        raise ConfigurationError(
            f"Unsupported archive format {fmt!r}. "
            "Supported: tar, tar.gz, tgz, tar.bz2, tar.xz, zip, 7z, none"
        )

    @staticmethod
    def compute_sha256(file_path: Path) -> str:
        """Вычислить SHA-256 контрольную сумму архива."""
        h = hashlib.sha256()
        with file_path.open("rb") as f:
            while True:
                blk = f.read(65536)
                if not blk:
                    break
                h.update(blk)
        return h.hexdigest()

    @classmethod
    def _collect_items(
        cls,
        src: Path,
        resolved_dest: Path,
        exclude_dirs: Sequence[Path],
    ) -> list[tuple[Path, str]]:
        if not src.exists():
            return []
        resolved_excludes = [p.resolve() for p in exclude_dirs]
        items: list[tuple[Path, str]] = []
        for item in sorted(src.rglob("*")):
            if not item.is_file():
                continue
            r_item = item.resolve()
            if r_item == resolved_dest:
                continue
            if any(r_item == ex or r_item.is_relative_to(ex) for ex in resolved_excludes):
                continue
            items.append((item, item.relative_to(src).as_posix()))
        return items

    @classmethod
    def _write_archive_items(
        cls,
        items: Sequence[tuple[Path, str]],
        dest: Path,
        fmt: ArchiveFormat,
        *,
        compression_level: int | None = None,
        write_sha256: bool = False,
    ) -> Path:
        cls.validate_format(fmt)
        if fmt == "none":
            return dest
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = dest.with_name(f".{dest.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
        try:
            if fmt == "zip":
                zip_kw: dict[str, Any] = {"compression": zipfile.ZIP_DEFLATED}
                if compression_level is not None:
                    zip_kw["compresslevel"] = compression_level
                with zipfile.ZipFile(tmp_dest, "w", **zip_kw) as zf:
                    for item, arcname in items:
                        zf.write(item, arcname=arcname)
            elif fmt in cls._TAR_MODES:
                tar_mode: Any = cls._TAR_MODES[fmt]
                tar_kw: dict[str, Any] = {}
                if compression_level is not None and fmt in ("tar.gz", "tgz", "tar.bz2"):
                    tar_kw["compresslevel"] = compression_level
                with tarfile.open(tmp_dest, tar_mode, **tar_kw) as tf:
                    for item, arcname in items:
                        tf.add(item, arcname=arcname)
            elif fmt == "7z":
                cls._write_7z(items, tmp_dest)
            os.replace(tmp_dest, dest)
        except Exception:
            with contextlib.suppress(OSError):
                tmp_dest.unlink(missing_ok=True)
            raise

        if write_sha256:
            digest = cls.compute_sha256(dest)
            sha_path = dest.with_name(f"{dest.name}.sha256")
            tmp_sha = sha_path.with_name(f".{sha_path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
            try:
                tmp_sha.write_text(f"{digest}  {dest.name}\n", encoding="utf-8")
                os.replace(tmp_sha, sha_path)
            except Exception:
                with contextlib.suppress(OSError):
                    tmp_sha.unlink(missing_ok=True)
                raise
        return dest

    _SEVENZIP_TIMEOUT_SECONDS = 300.0

    @classmethod
    def _write_7z(
        cls,
        items: Sequence[tuple[Path, str]],
        dest: Path,
        *,
        timeout: float = _SEVENZIP_TIMEOUT_SECONDS,
    ) -> None:
        """Создать ``.7z`` архив через ``py7zr`` или системный CLI ``7z``/``7za``."""
        dest_abs = dest.resolve()
        if cls._has_py7zr():
            import py7zr  # type: ignore[import-not-found]

            with py7zr.SevenZipFile(dest_abs, "w") as szf:
                for item, arcname in items:
                    szf.write(item, arcname=arcname)
            return

        cli_bin = cls._find_7z_cli()
        if cli_bin is None:
            raise OptionalDependencyError(
                "Archive format '7z' requires py7zr (pip install uniconn[archive]) "
                "or '7z'/'7za' CLI binary in PATH"
            )
        import tempfile

        with tempfile.TemporaryDirectory(prefix="uniconn_7z_") as stage_dir:
            stage_root = Path(stage_dir)
            for item, arcname in items:
                target = stage_root / arcname
                target.parent.mkdir(parents=True, exist_ok=True)
                if item.is_symlink():
                    shutil.copy2(item, target)
                else:
                    try:
                        os.link(item, target)
                    except OSError:
                        shutil.copy2(item, target)
            try:
                proc = subprocess.run(
                    [cli_bin, "a", "-t7z", "-y", str(dest_abs), "."],
                    cwd=stage_root,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired as exc:
                raise ConfigurationError(
                    f"7z CLI timed out after {timeout}s while creating {dest_abs}"
                ) from exc
            if proc.returncode != 0:
                raise ConfigurationError(
                    f"7z CLI failed with code {proc.returncode}: {proc.stderr or proc.stdout}"
                )

    async def handle(self, session_id: str, chunk: list[str]) -> None:
        """ArchiveHandler работает на этапе финализации директории."""
        return None

    async def finalize(self) -> Path:
        """Упаковать все файлы из ``source_dir`` в итоговый архив."""
        return await asyncio.to_thread(
            self.build_archive,
            self._source_dir,
            self._archive_path,
            self._fmt,
            exclude_dirs=self._exclude_dirs,
            compression_level=self._compression_level,
            write_sha256=self._write_sha256,
        )

    @classmethod
    def build_archive_from_file(
        cls,
        file_path: str | Path,
        archive_path: str | Path,
        fmt: ArchiveFormat = "tar.gz",
        *,
        compression_level: int | None = None,
        write_sha256: bool = False,
    ) -> Path:
        """Упаковать одиночный файл (например, ротированный сегмент лога) в архив."""
        src_file = Path(file_path)
        dest = Path(archive_path)
        return cls._write_archive_items(
            [(src_file, src_file.name)],
            dest,
            fmt,
            compression_level=compression_level,
            write_sha256=write_sha256,
        )

    @classmethod
    def build_archive(
        cls,
        source_dir: str | Path,
        archive_path: str | Path,
        fmt: ArchiveFormat = "tar.gz",
        *,
        exclude_dirs: Sequence[str | Path] = (),
        compression_level: int | None = None,
        write_sha256: bool = False,
    ) -> Path:
        """Создать архив указанного формата из содержимого ``source_dir``."""
        src = Path(source_dir)
        dest = Path(archive_path)
        resolved_dest = dest.resolve()
        items = cls._collect_items(
            src,
            resolved_dest,
            [Path(p) for p in exclude_dirs],
        )
        return cls._write_archive_items(
            items,
            dest,
            fmt,
            compression_level=compression_level,
            write_sha256=write_sha256,
        )


__all__ = [
    "ARCHIVE_EXTENSIONS",
    "ArchiveFormat",
    "ArchiveHandler",
    "ForwardHandler",
    "LocalFileHandler",
    "NullHandler",
    "StreamHandler",
    "TimelineHandler",
    "ensure_remote_dir",
    "join_remote_path",
    "upload_file_to_forwards",
]
