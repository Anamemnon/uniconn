# src/uniconn/background/_fleet_diagnostic.py
"""Оркестратор групповой диагностики (FleetDiagnosticSession) для пула хостов."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import shutil
import threading
import time
from collections.abc import Awaitable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field

from .._logging import mask_uri_secrets
from ..services.facts_models import FactSpec, HostFacts
from ._diagnostic import (
    DiagnosticConfig,
    DiagnosticResult,
    DiagnosticSession,
    StreamSourceSpec,
    _apply_session_config_overrides,
    _write_json_atomic,
    resolve_archive_path_template,
)
from ._log_handlers import upload_file_to_forwards
from ._log_pipeline import (
    ArchiveHandler,
    LogWatchRule,
    MatchCallback,
    StallCallback,
)
from ._naming import render_name_template, sanitize_filename_segment
from ._signals import SignalStopGuard

if TYPE_CHECKING:
    from ..core.connection import Connection
    from ..pool.connection_pool import ConnectionPool
    from ..sync.pool import SyncConnectionPool

logger = logging.getLogger(__name__)


class FleetDiagnosticResult(BaseModel):
    """Итоговый результат и манифест групповой диагностики пула хостов."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    fleet_dir: str
    archive_path: str | None = None
    archive_sha256: str | None = None
    status: Literal["completed", "partial", "aborted", "crashed"] = "completed"
    started_at: str
    finished_at: str
    duration_seconds: float
    all_survived: bool = True
    stopped_reason: str | None = None
    hosts: dict[str, DiagnosticResult] = Field(default_factory=dict)
    connect_errors: dict[str, str] = Field(default_factory=dict)

    def to_manifest_dict(self) -> dict[str, Any]:
        """Сериализовать групповой результат в словарь для ``fleet_manifest.json``."""
        return {
            "fleet_dir": self.fleet_dir,
            "archive_path": self.archive_path,
            "archive_sha256": self.archive_sha256,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "all_survived": self.all_survived,
            "stopped_reason": self.stopped_reason,
            "hosts": {k: v.to_manifest_dict() for k, v in self.hosts.items()},
            "connect_errors": dict(self.connect_errors),
        }


class FleetDiagnosticSession:
    """Асинхронный контекстный менеджер групповой диагностики всех хостов ``ConnectionPool``."""

    def __init__(
        self,
        pool: ConnectionPool,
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
        fail_fast: bool = False,
        max_concurrent_setup: int | None = None,
    ) -> None:
        self._pool = pool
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
        self._on_match = on_match
        self._on_stall = on_stall
        self._external_forward_conn: Connection | None = (
            forward_to if not isinstance(forward_to, str) else None
        )
        self._owned_forward_conns: list[Connection] = []
        self._fail_fast = fail_fast
        self._max_concurrent_setup = max(
            1, int(max_concurrent_setup or getattr(pool, "_max_concurrent", 20) or 20)
        )

        self._stop_event: asyncio.Event = stop_event if stop_event is not None else asyncio.Event()
        self._sync_stop_event: threading.Event = threading.Event()
        self._stop_reason: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._signal_guard: SignalStopGuard | None = None

        self._started_mono: float = 0.0
        self._started_iso: str = ""
        self._fleet_dir: Path = Path(self._config.local_dir)
        self._temp_conns: list[Connection] = []
        self.sessions: dict[str, DiagnosticSession] = {}
        self.results: dict[str, DiagnosticResult] = {}
        self.connect_errors: dict[str, str] = {}
        self.archive_path: Path | None = None
        self.result: FleetDiagnosticResult | None = None

    @property
    def fleet_dir(self) -> Path:
        """Корневая директория текущей групповой диагностики."""
        return self._fleet_dir

    @property
    def stop_reason(self) -> str | None:
        """Причина остановки групповой сессии."""
        return self._stop_reason

    @property
    def stop_requested(self) -> bool:
        """Выставлен ли запрос на остановку групповой сессии."""
        return self._stop_event.is_set() or self._sync_stop_event.is_set()

    def request_stop(self, reason: str = "manual") -> None:
        """Остановить все хостовые диагностические сессии."""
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
        for sess in self.sessions.values():
            sess.request_stop(reason=reason)

    async def wait_until_stopped(
        self,
        timeout: float | None = None,
    ) -> bool:
        """Ожидать сигнала остановки групповой сессии."""
        if not self._stop_event.is_set():
            if timeout is None:
                await self._stop_event.wait()
            else:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=timeout)
                except TimeoutError:
                    return False
        return True

    async def snapshot(self, label: str = "snapshot") -> dict[str, HostFacts]:
        """Снять одновременный снимок ``HostFacts`` со всех активных хостов."""
        out: dict[str, HostFacts] = {}

        async def _snap_one(key: str, sess: DiagnosticSession) -> None:
            out[key] = await sess.snapshot(label=label)

        await asyncio.gather(*(_snap_one(k, s) for k, s in self.sessions.items()))
        return out

    async def archive_now(self, label: str | None = None) -> dict[str, Path | None]:
        """Создать промежуточный checkpoint-архив на каждом хосте пула."""
        out: dict[str, Path | None] = {}

        async def _arch_one(key: str, sess: DiagnosticSession) -> None:
            out[key] = await sess.archive_now(label=label)

        await asyncio.gather(*(_arch_one(k, s) for k, s in self.sessions.items()))
        return out

    def _safe_host_folder(self, key: str, idx: int, used: set[str]) -> str:
        seg = sanitize_filename_segment(
            key,
            colon_replacement=self._config.colon_replacement,
            replace_spaces=self._config.replace_spaces,
        )
        if not seg or seg in used:
            seg = f"{seg}_{idx}"
        used.add(seg)
        return seg

    async def _upload_fleet_archive(self, arch_path: Path) -> None:
        fwd_conns: list[Connection] = []
        if self._external_forward_conn is not None:
            fwd_conns.append(self._external_forward_conn)
        elif self._config.forward_uri or self._config.forward_targets:
            from ..core.connection import Connection as ConnCls

            uris: list[str] = []
            if self._config.forward_uri:
                uris.append(self._config.forward_uri)
            for u in self._config.forward_targets:
                if u and u not in uris:
                    uris.append(u)
            for uri in uris:
                try:
                    fc = ConnCls.from_uri(uri)
                    await fc.__aenter__()
                    self._owned_forward_conns.append(fc)
                    fwd_conns.append(fc)
                except Exception as exc:
                    logger.warning(
                        "Не удалось подключиться к forward URI %s: %s",
                        mask_uri_secrets(uri),
                        exc,
                    )

        if fwd_conns:
            await upload_file_to_forwards(
                fwd_conns,
                arch_path,
                self._config.forward_remote_dir,
                verify=self._config.verify_forward_archive,
                upload_sha256=self._config.write_archive_sha256,
                logger_obj=logger,
            )

    async def __aenter__(self) -> Self:
        """Открыть диагностические сессии по всем хостам пула с ограниченной конкурентностью."""
        ArchiveHandler.validate_format(self._config.archive_format)
        self._started_mono = time.monotonic()
        now_dt = datetime.now(UTC)
        self._started_iso = now_dt.isoformat()
        self._loop = asyncio.get_running_loop()

        if self._stop_event.is_set():
            self._sync_stop_event.set()
        if self._config.handle_signals:
            self._signal_guard = SignalStopGuard(self.request_stop)
            self._signal_guard.install(self._loop)

        ws_rel = render_name_template(
            self._config.workspace_template,
            dt=now_dt,
            timezone_mode=self._config.filename_timezone,
            colon_replacement=self._config.colon_replacement,
            replace_spaces=self._config.replace_spaces,
            fields={
                "host": "fleet",
                "transport": "pool",
                "name": "fleet_diagnostic",
            },
        )
        self._fleet_dir = Path(self._config.local_dir) / ws_rel
        self._fleet_dir.mkdir(parents=True, exist_ok=True)

        sem = asyncio.Semaphore(self._max_concurrent_setup)
        used_folders: set[str] = set()
        folder_map: list[tuple[int, Any, str, str]] = []
        for idx, target in enumerate(self._pool._uris):
            key = self._pool._key_for_index(idx, target)
            folder = self._safe_host_folder(key, idx, used_folders)
            folder_map.append((idx, target, key, folder))

        async def _enter_one(idx: int, target: Any, key: str, folder: str) -> None:
            async with sem:
                conn: Connection | None = None
                opened_temp = False
                try:
                    if self._pool._is_entered and idx in self._pool._active_conns:
                        conn = self._pool._active_conns[idx]
                    elif idx in getattr(self._pool, "_cassette_conns", {}):
                        conn = self._pool._cassette_conns[idx]
                    else:
                        conn = self._pool._build_conn(target, key=key)
                        await conn.__aenter__()
                        self._temp_conns.append(conn)
                        opened_temp = True

                    base_fwd_dir = self._config.forward_remote_dir.rstrip("\\/")
                    host_fwd_dir = f"{base_fwd_dir}/{folder}" if base_fwd_dir else folder
                    host_cfg = self._config.model_copy(
                        update={
                            "local_dir": str(self._fleet_dir),
                            "workspace_template": folder,
                            "archive_format": "none",
                            "archive_path": None,
                            "forward_remote_dir": host_fwd_dir,
                            "handle_signals": False,
                        }
                    )
                    sess = DiagnosticSession(
                        conn,
                        config=host_cfg,
                        on_match=self._on_match,
                        on_stall=self._on_stall,
                        forward_to=self._external_forward_conn,
                        stop_event=self._stop_event,
                    )
                    await sess.__aenter__()
                    self.sessions[key] = sess
                except Exception as exc:
                    if opened_temp and conn is not None:
                        with contextlib.suppress(ValueError):
                            self._temp_conns.remove(conn)
                        with contextlib.suppress(Exception):
                            await conn.close()
                    if self._fail_fast:
                        raise
                    self.connect_errors[key] = f"{type(exc).__name__}: {exc}"

        try:
            await asyncio.gather(*(_enter_one(*item) for item in folder_map))
        except Exception:
            await self.__aexit__(RuntimeError, RuntimeError("fail_fast"), None)
            raise

        return self

    async def _close_owned_resources(self) -> None:
        if self._signal_guard is not None:
            self._signal_guard.uninstall()
            self._signal_guard = None
        for temp_conn in self._temp_conns:
            with contextlib.suppress(Exception):
                await temp_conn.close()
        self._temp_conns.clear()
        for fc in self._owned_forward_conns:
            with contextlib.suppress(Exception):
                await fc.close()
        self._owned_forward_conns.clear()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        """Завершить все хостовые сессии, собрать ``fleet_manifest.json`` и единый архив."""
        try:
            sem = asyncio.Semaphore(self._max_concurrent_setup)

            async def _exit_one(key: str, sess: DiagnosticSession) -> None:
                async with sem:
                    try:
                        await sess.__aexit__(exc_type, exc_val, exc_tb)
                        if sess.result is not None:
                            self.results[key] = sess.result
                    except Exception as exc:
                        self.connect_errors[key] = f"{type(exc).__name__}: {exc}"

            await asyncio.gather(*(_exit_one(k, s) for k, s in self.sessions.items()))

            finished_iso = datetime.now(UTC).isoformat()
            duration_sec = max(0.0, time.monotonic() - self._started_mono)
            all_survived = (not self.connect_errors) and all(
                r.host_survived for r in self.results.values()
            )
            status: Literal["completed", "partial", "aborted", "crashed"] = "completed"
            if not all_survived:
                status = "partial" if self.results else "crashed"
            elif self._stop_reason is not None:
                status = "aborted"

            resolved_archive = resolve_archive_path_template(
                self._config,
                self._fleet_dir,
                host="fleet",
                transport="pool",
                default_name="fleet",
            )

            self.result = FleetDiagnosticResult(
                fleet_dir=str(self._fleet_dir),
                archive_path=resolved_archive,
                status=status,
                started_at=self._started_iso,
                finished_at=finished_iso,
                duration_seconds=duration_sec,
                all_survived=all_survived,
                stopped_reason=self._stop_reason,
                hosts=dict(self.results),
                connect_errors=dict(self.connect_errors),
            )

            manifest_path = self._fleet_dir / "fleet_manifest.json"
            await asyncio.to_thread(
                _write_json_atomic,
                manifest_path,
                self.result.to_manifest_dict(),
                self._config.fsync_realtime,
            )

            if resolved_archive is not None and self._config.archive_format != "none":
                arch_obj = Path(resolved_archive)
                exclude_dirs = [
                    sess.workspace_dir / "archives" / "checkpoints"
                    for sess in self.sessions.values()
                ]
                built = await asyncio.to_thread(
                    ArchiveHandler.build_archive,
                    self._fleet_dir,
                    arch_obj,
                    self._config.archive_format,
                    exclude_dirs=exclude_dirs,
                    compression_level=self._config.archive_compression_level,
                    write_sha256=self._config.write_archive_sha256,
                )
                self.archive_path = built
                if self._config.write_archive_sha256:
                    sha_file = built.with_name(f"{built.name}.sha256")
                    if sha_file.exists():
                        self.result.archive_sha256 = sha_file.read_text(encoding="utf-8").split()[0]
                        await asyncio.to_thread(
                            _write_json_atomic,
                            manifest_path,
                            self.result.to_manifest_dict(),
                            self._config.fsync_realtime,
                        )
                await self._upload_fleet_archive(built)
                if (
                    self._config.cleanup_workspace_after_archive
                    and built.exists()
                    and not built.resolve().is_relative_to(self._fleet_dir.resolve())
                ):
                    await asyncio.to_thread(shutil.rmtree, self._fleet_dir, True)
        finally:
            await self._close_owned_resources()
        return False


class SyncFleetDiagnosticSession:
    """Синхронный контекстный менеджер-обёртка над ``FleetDiagnosticSession``."""

    def __init__(self, async_session: FleetDiagnosticSession, sync_pool: SyncConnectionPool) -> None:
        self._async_session = async_session
        self._sync_pool = sync_pool

    @property
    def fleet_dir(self) -> Path:
        return self._async_session.fleet_dir

    @property
    def sessions(self) -> dict[str, DiagnosticSession]:
        return self._async_session.sessions

    @property
    def results(self) -> dict[str, DiagnosticResult]:
        return self._async_session.results

    @property
    def connect_errors(self) -> dict[str, str]:
        return self._async_session.connect_errors

    @property
    def archive_path(self) -> Path | None:
        return self._async_session.archive_path

    @property
    def result(self) -> FleetDiagnosticResult | None:
        return self._async_session.result

    @property
    def stop_reason(self) -> str | None:
        return self._async_session.stop_reason

    @property
    def stop_requested(self) -> bool:
        return self._async_session.stop_requested

    def request_stop(self, reason: str = "manual") -> None:
        self._async_session.request_stop(reason=reason)

    def wait_until_stopped(self, timeout: float | None = None) -> bool:
        """Синхронное ожидание сигнала остановки без лимита портала 30s."""
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        ev = self._async_session._sync_stop_event
        while not ev.is_set():
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                step = min(rem, 0.2)
            else:
                step = 0.2
            if ev.wait(timeout=step):
                break
        return True

    def _run_coro(self, coro: Awaitable[Any], *, timeout: float | None = None) -> Any:
        return self._sync_pool._portal.call(coro, timeout=timeout)

    def snapshot(self, label: str = "snapshot") -> dict[str, HostFacts]:
        return self._run_coro(self._async_session.snapshot(label=label))

    def archive_now(self, label: str | None = None) -> dict[str, Path | None]:
        return self._run_coro(self._async_session.archive_now(label=label))

    def __enter__(self) -> Self:
        enter_t = max(float(self._async_session._config.finalize_timeout), 60.0)
        self._run_coro(self._async_session.__aenter__(), timeout=enter_t)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        exit_t = max(float(self._async_session._config.finalize_timeout) + 30.0, 90.0)
        return bool(
            self._run_coro(self._async_session.__aexit__(exc_type, exc_val, exc_tb), timeout=exit_t)
        )


__all__ = [
    "FleetDiagnosticResult",
    "FleetDiagnosticSession",
    "SyncFleetDiagnosticSession",
]
