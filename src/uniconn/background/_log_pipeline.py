# src/uniconn/background/_log_pipeline.py
"""Конвейер обработки фоновых логов (LogPipeline) и сборщик потоков (DirectStreamCollector)."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import re
import shlex
import time
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from .._utils import await_task_gracefully, bound_stream_line, is_current_task_cancelling
from ..exceptions import ConfigurationError
from ..parsing.base import strip_ansi
from ._backends import is_windows_background_conn
from ._log_handlers import (
    ARCHIVE_EXTENSIONS,
    ArchiveFormat,
    ArchiveHandler,
    ForwardHandler,
    LocalFileHandler,
    NullHandler,
    StreamHandler,
    TimelineHandler,
)
from ._log_rules import (
    _ALLOWED_TEMPLATE_FIELDS,
    _SAFE_NAME_CHARS,
    BUILTIN_WATCH_RULES,
    HARDWARE_ERROR_RULES,
    KERNEL_PANIC_RULES,
    TELECOM_BS_RULES,
    LogHandler,
    LogWatchRule,
    MatchCallback,
    PatternTriggerHandler,
    StallCallback,
    _iter_clean_lines,
    _sanitize_name,
    _utc_now_iso,
    resolve_watch_rules,
)
from ._models import StallEvent

if TYPE_CHECKING:
    from ..core.connection import Connection

logger = logging.getLogger(__name__)


_JOURNAL_CURSOR_RE = re.compile(r"^--\s*cursor:\s*(.+)$")
_DEFAULT_MAX_LINE_BYTES = 1024 * 1024


class DirectStreamCollector:
    """Фоновый сборщик потоковых логов через ``conn.stream()`` без требования GNU screen.

    Позволяет захватывать ``dmesg -w``, ``journalctl -f`` или вывод Serial/SOL
    в реальном времени и передавать каждую строку в ``LogPipeline.emit()``.
    Устойчив к внезапному обрыву связи при зависании или перезагрузке хоста,
    а также поддерживает детектор зависания потока ``max_silence_seconds`` (Watchdog),
    переподключение после ребута и защиту от блочной буферизации stdout.
    """

    def __init__(
        self,
        connection: Connection,
        name: str,
        command: str,
        pipeline: LogPipeline,
        timeout: float | None = None,
        restart_on_exit: bool = False,
        restart_delay: float = 1.0,
        timestamp_lines: bool = False,
        max_silence_seconds: float | None = None,
        on_stall: StallCallback | None = None,
        timeline: TimelineHandler | None = None,
        logger: logging.Logger | None = None,
        *,
        sudo: bool = False,
        sudo_user: str | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        merge_stderr: bool = True,
        unbuffered: Literal["none", "stdbuf", "pty"] = "none",
        pty: bool = False,
        max_line_bytes: int | None = _DEFAULT_MAX_LINE_BYTES,
        reconnect_on_disconnect: bool = False,
        reconnect_wait_seconds: float = 120.0,
        deduplicate_mode: Literal["none", "offset", "journal_cursor"] = "none",
        on_restart_marker: bool = True,
        strip_ansi_lines: bool = False,
    ) -> None:
        self._connection = connection
        self.name = name
        self.command = command
        self._pipeline = pipeline
        self._timeout = timeout
        self._restart_on_exit = restart_on_exit
        self._restart_delay = restart_delay
        self._timestamp_lines = timestamp_lines
        if max_silence_seconds is not None and max_silence_seconds <= 0:
            raise ConfigurationError("max_silence_seconds must be > 0")
        self._max_silence_seconds = (
            float(max_silence_seconds) if max_silence_seconds is not None else None
        )
        self._on_stall = on_stall
        self._timeline = timeline
        self._logger = logger or logging.getLogger(__name__)
        self._sudo = sudo
        self._sudo_user = sudo_user
        self._env = dict(env) if env else None
        self._cwd = cwd
        self._merge_stderr = merge_stderr
        self._unbuffered = unbuffered
        self._pty = pty or (unbuffered == "pty")
        self._max_line_bytes = max_line_bytes if (max_line_bytes is None or max_line_bytes > 0) else None
        self._reconnect_on_disconnect = reconnect_on_disconnect
        self._reconnect_wait_seconds = max(0.0, float(reconnect_wait_seconds))
        self._deduplicate_mode = deduplicate_mode
        self._on_restart_marker = on_restart_marker
        self._strip_ansi_lines = strip_ansi_lines
        self._last_cursor: str | None = None
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self.lines_collected: int = 0
        self.reconnect_count: int = 0
        self.error: str | None = None
        self.stalled: bool = False
        self.stall_event: StallEvent | None = None

    @property
    def is_running(self) -> bool:
        """Активна ли фоновая задача чтения потока."""
        return self._task is not None and not self._task.done()

    def start(self) -> asyncio.Task[None]:
        """Запустить фоновую задачу чтения потока."""
        if self._task is not None and not self._task.done():
            return self._task
        self._stop_event.clear()
        self._task = asyncio.create_task(
            self._run_loop(), name=f"uniconn-stream-{self.name}"
        )
        return self._task

    async def _wait_restart_delay(self) -> bool:
        """Подождать ``_restart_delay`` секунд или мгновенно прерваться по ``_stop_event``."""
        if self._restart_delay <= 0:
            return self._stop_event.is_set()
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=self._restart_delay)
            return True
        except TimeoutError:
            return self._stop_event.is_set()

    def _format_line(self, line: str) -> str:
        """Очистить ANSI (при необходимости), ограничить длину и добавить UTC таймстамп."""
        processed = strip_ansi(line) if self._strip_ansi_lines else line
        processed = bound_stream_line(processed, self._max_line_bytes)
        normalized = processed if processed.endswith("\n") else f"{processed}\n"
        if not self._timestamp_lines:
            return normalized
        ts = _utc_now_iso()
        return f"[{ts}] {normalized}"

    def _build_effective_command(self) -> str:
        """Подготовить команду с учётом ``journal_cursor`` и ``unbuffered='stdbuf'``."""
        cmd = self.command
        if self._deduplicate_mode == "journal_cursor" and "journalctl" in cmd:
            if self._last_cursor:
                cmd = re.sub(r"\s+(?:-n|--lines)(?:=|\s+)\S+", "", cmd)
                if "--after-cursor" not in cmd:
                    cmd = f"{cmd} --after-cursor={shlex.quote(self._last_cursor)}"
            if "--show-cursor" not in cmd:
                cmd = f"{cmd} --show-cursor"
        if self._unbuffered == "stdbuf" and not is_windows_background_conn(self._connection):
            q_cmd = shlex.quote(cmd)
            cmd = (
                f"if command -v stdbuf >/dev/null 2>&1; then "
                f"stdbuf -oL -eL sh -c {q_cmd}; else {cmd}; fi"
            )
        return cmd

    def _build_stream_kwargs(self) -> dict[str, Any]:
        """Собрать дополнительные параметры для вызова ``conn.stream()``."""
        kwargs: dict[str, Any] = {}
        if self._sudo:
            kwargs["sudo"] = True
            if self._sudo_user is not None:
                kwargs["sudo_user"] = self._sudo_user
        if self._env is not None:
            kwargs["env"] = self._env
        if self._cwd is not None:
            kwargs["cwd"] = self._cwd
        if self._merge_stderr is not True:
            kwargs["merge_stderr"] = self._merge_stderr
        else:
            kwargs["merge_stderr"] = True
        if self._pty:
            kwargs["pty"] = True
        if self._max_line_bytes is not None:
            kwargs["max_line_bytes"] = self._max_line_bytes
        return kwargs

    async def _emit_raw_line(self, line: str) -> bool:
        """Обработать строку потока (с учётом journal_cursor); вернуть True, если строка передана в pipeline."""
        if self._deduplicate_mode == "journal_cursor":
            m = _JOURNAL_CURSOR_RE.match(line.strip())
            if m:
                self._last_cursor = m.group(1).strip()
                return False
        await self._pipeline.emit(self.name, [self._format_line(line)])
        self.lines_collected += 1
        return True

    async def _wait_for_reconnect(self) -> bool:
        """Дождаться восстановления соединения после обрыва (прерываемо по ``_stop_event``)."""
        if self._stop_event.is_set():
            return False
        if self._reconnect_wait_seconds <= 0:
            return not await self._wait_restart_delay()
        wait_fn = getattr(self._connection, "wait_for_connection", None)
        if not callable(wait_fn):
            return not await self._wait_restart_delay()

        if self._on_restart_marker and self._timeline is not None:
            self._timeline.record_event(
                stream=self.name,
                kind="marker",
                text="reconnect_wait",
                extra={"timeout_seconds": self._reconnect_wait_seconds},
            )
        wait_task = asyncio.create_task(
            wait_fn(timeout=self._reconnect_wait_seconds, interval=2.0)  # type: ignore[arg-type]
        )
        stop_task = asyncio.create_task(self._stop_event.wait())
        try:
            done, pending = await asyncio.wait(
                {wait_task, stop_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            if stop_task in done or self._stop_event.is_set():
                return False
            res = wait_task.result()
            alive = getattr(res, "alive", True)
            if alive:
                self.reconnect_count += 1
                if self._on_restart_marker and self._timeline is not None:
                    self._timeline.record_event(
                        stream=self.name,
                        kind="marker",
                        text="reconnected",
                        extra={"reconnect_count": self.reconnect_count},
                    )
            return bool(alive)
        except Exception as exc:
            self._logger.debug("Ошибка ожидания восстановления связи для %r: %s", self.name, exc)
            return False

    async def _handle_stall(self, silence_sec: float) -> None:
        """Зафиксировать зависание потока, записать в timeline и вызвать колбэк ``on_stall``."""
        self.stalled = True
        msg = (
            f"Stream {self.name!r} ({self.command!r}) stalled: "
            f"no output for {silence_sec}s"
        )
        self.error = msg
        event = StallEvent(
            session_id=self.name,
            command=self.command,
            silence_seconds=silence_sec,
            timestamp_utc=_utc_now_iso(),
            monotonic_sec=time.monotonic(),
        )
        self.stall_event = event
        self._logger.warning(msg)

        if self._timeline is not None:
            self._timeline.record_event(
                stream=self.name,
                kind="stall",
                text=msg,
                extra={"silence_seconds": silence_sec, "command": self.command},
            )

        if self._on_stall is not None:
            try:
                res = self._on_stall(event)
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                self._logger.warning(
                    f"Ошибка в пользовательском колбэке on_stall для {self.name!r}: {exc}"
                )

    async def _consume_stream_with_watchdog(
        self, stream_iter: AsyncIterator[str], silence_limit: float
    ) -> None:
        """Читать итератор потока с контролем таймаута молчания ``silence_limit``."""
        ait = stream_iter.__aiter__()
        try:
            while not self._stop_event.is_set():
                try:
                    line = await asyncio.wait_for(
                        ait.__anext__(), timeout=silence_limit
                    )
                except StopAsyncIteration:
                    break
                except TimeoutError:
                    if not self._stop_event.is_set():
                        await self._handle_stall(silence_limit)
                    break
                if self._stop_event.is_set():
                    break
                await self._emit_raw_line(line)
        finally:
            aclose = getattr(ait, "aclose", None)
            if callable(aclose):
                with contextlib.suppress(Exception):
                    close_res = aclose()
                    if inspect.isawaitable(close_res):
                        await close_res

    async def _run_loop(self) -> None:
        """Основной цикл чтения ``conn.stream`` с передачей строк в ``LogPipeline``."""
        if getattr(self._connection, "dry_run", False) is True:
            return
        while not self._stop_event.is_set():
            try:
                effective_cmd = self._build_effective_command()
                stream_kwargs = self._build_stream_kwargs()
                stream_iter = self._connection.stream(
                    effective_cmd, timeout=self._timeout, **stream_kwargs
                )
                if self._max_silence_seconds is not None:
                    await self._consume_stream_with_watchdog(
                        stream_iter, self._max_silence_seconds
                    )
                    if self.stalled:
                        break
                else:
                    async for line in stream_iter:
                        if self._stop_event.is_set():
                            break
                        await self._emit_raw_line(line)

                if self._stop_event.is_set():
                    break
                if not self._restart_on_exit:
                    break
                if self._on_restart_marker and self._timeline is not None:
                    self._timeline.record_event(
                        stream=self.name,
                        kind="marker",
                        text="stream_restart",
                    )
                if await self._wait_restart_delay():
                    break
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.error = str(exc)
                self._logger.warning(
                    f"Поток {self.name!r} ({self.command!r}) прерван: {exc}"
                )
                if self._stop_event.is_set():
                    break
                if self._reconnect_on_disconnect:
                    if await self._wait_for_reconnect():
                        continue
                    break
                if not self._restart_on_exit:
                    break
                if await self._wait_restart_delay():
                    break

    async def stop(self, timeout: float = 1.0) -> None:
        """Корректно остановить фоновую задачу чтения потока."""
        self._stop_event.set()
        if self._task is not None:
            task = self._task
            try:
                if not task.done():
                    try:
                        await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
                    except asyncio.CancelledError:
                        task.cancel()
                        if is_current_task_cancelling():
                            raise
                    except Exception:
                        task.cancel()
                if not task.done():
                    await await_task_gracefully(task)
            finally:
                self._task = None


class PollCollector(DirectStreamCollector):
    """Сборщик логов в режиме периодического опроса ``BackgroundLogCollector`` (``mode='poll'``)."""

    def __init__(
        self,
        connection: Connection,
        name: str,
        command: str,
        pipeline: LogPipeline,
        *,
        bg_session: Any,
        log_collector: Any,
        poll_interval: float = 2.0,
        recreate_session: Callable[[], Any] | None = None,
        timeout: float | None = None,
        restart_on_exit: bool = False,
        restart_delay: float = 1.0,
        timestamp_lines: bool = False,
        max_silence_seconds: float | None = None,
        on_stall: StallCallback | None = None,
        timeline: TimelineHandler | None = None,
        logger: logging.Logger | None = None,
        sudo: bool = False,
        sudo_user: str | None = None,
        max_line_bytes: int | None = _DEFAULT_MAX_LINE_BYTES,
        reconnect_on_disconnect: bool = False,
        reconnect_wait_seconds: float = 120.0,
        deduplicate_mode: Literal["none", "offset", "journal_cursor"] = "none",
        on_restart_marker: bool = True,
        strip_ansi_lines: bool = False,
    ) -> None:
        super().__init__(
            connection=connection,
            name=name,
            command=command,
            pipeline=pipeline,
            timeout=timeout,
            restart_on_exit=restart_on_exit,
            restart_delay=restart_delay,
            timestamp_lines=timestamp_lines,
            max_silence_seconds=max_silence_seconds,
            on_stall=on_stall,
            timeline=timeline,
            logger=logger,
            sudo=sudo,
            sudo_user=sudo_user,
            max_line_bytes=max_line_bytes,
            reconnect_on_disconnect=reconnect_on_disconnect,
            reconnect_wait_seconds=reconnect_wait_seconds,
            deduplicate_mode=deduplicate_mode,
            on_restart_marker=on_restart_marker,
            strip_ansi_lines=strip_ansi_lines,
        )
        self._bg_session = bg_session
        self._log_collector = log_collector
        self._poll_interval = max(0.05, float(poll_interval))
        self._recreate_session = recreate_session
        self._pending_tail: str = ""
        self._drained = False

    async def drain(self, *, final: bool = False) -> None:
        """Вычитать остаток лога фоновой сессии и сбросить неполную строку при ``final=True``."""
        if self._drained:
            return
        try:
            while True:
                chunks, _ = await self._log_collector.read_chunk(self._bg_session)
                if not chunks:
                    break
                await self._consume_chunks(chunks)
        except Exception as exc:
            self._logger.debug("Ошибка финального чтения poll-потока %r: %s", self.name, exc)
        if final:
            self._drained = True
            partial = self._log_collector.flush_partial(self._bg_session.session_id)
            if partial:
                await self._consume_chunks(partial)
            if self._pending_tail:
                tail = self._pending_tail
                self._pending_tail = ""
                await self._emit_raw_line(tail)

    async def _consume_chunks(self, chunks: list[str]) -> bool:
        """Собрать полные строки из чанков, буферизуя незавершённую последнюю строку."""
        if not chunks:
            return False
        text = self._pending_tail + "".join(chunks)
        self._pending_tail = ""
        emitted = False
        lines = text.splitlines(keepends=True)
        for line in lines:
            if line.endswith(("\n", "\r")):
                await self._emit_raw_line(line)
                emitted = True
            else:
                self._pending_tail = line
        return emitted

    async def _run_loop(self) -> None:
        last_data = time.monotonic()
        while not self._stop_event.is_set():
            try:
                chunks, _ = await self._log_collector.read_chunk(self._bg_session)
                if chunks:
                    await self._consume_chunks(chunks)
                    last_data = time.monotonic()
                    continue

                alive = True
                with contextlib.suppress(Exception):
                    alive = await self._bg_session.is_alive()
                if not alive:
                    await self.drain(final=False)
                    if not self._restart_on_exit or self._recreate_session is None or self._stop_event.is_set():
                        break
                    if self._on_restart_marker and self._timeline is not None:
                        self._timeline.record_event(
                            stream=self.name,
                            kind="marker",
                            text="stream_restart",
                        )
                    if await self._wait_restart_delay():
                        break
                    self._log_collector.reset_offset(self._bg_session.session_id)
                    new_sess = self._recreate_session()
                    if inspect.isawaitable(new_sess):
                        new_sess = await new_sess
                    self._bg_session = new_sess
                    last_data = time.monotonic()
                    continue

                if self._max_silence_seconds is not None:
                    silence = time.monotonic() - last_data
                    if silence >= self._max_silence_seconds:
                        await self._handle_stall(silence)
                        break

                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval)
                    break
                except TimeoutError:
                    pass
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.error = str(exc)
                self._logger.warning("Ошибка poll-потока %r: %s", self.name, exc)
                if self._stop_event.is_set():
                    break
                if self._reconnect_on_disconnect:
                    if await self._wait_for_reconnect():
                        continue
                    break
                if not self._restart_on_exit:
                    break
                if await self._wait_restart_delay():
                    break

    async def stop(self, timeout: float = 1.0) -> None:
        """Остановить poll-цикл и гарантированно дочитать оставшиеся байты."""
        await super().stop(timeout=timeout)
        await self.drain(final=True)


class LogPipeline:
    """Pipeline обработки логов: рассылает порции всем обработчикам."""

    def __init__(self, handlers: Sequence[LogHandler]):
        self._handlers = list(handlers)

    @property
    def handlers(self) -> list[LogHandler]:
        """Список зарегистрированных обработчиков конвейера."""
        return list(self._handlers)

    async def emit(self, session_id: str, chunk: list[str]) -> None:
        """Отправить порцию лога всем обработчикам по цепочке."""
        for h in self._handlers:
            await h.handle(session_id, chunk)

    async def finalize(self) -> None:
        """Финализировать все обработчики конвейера (сброс буферов)."""
        for handler in self._handlers:
            if isinstance(handler, LocalFileHandler):
                await handler.finalize_all()
            elif isinstance(handler, (ForwardHandler, ArchiveHandler, TimelineHandler)):
                await handler.finalize()


__all__ = [
    "ARCHIVE_EXTENSIONS",
    "BUILTIN_WATCH_RULES",
    "HARDWARE_ERROR_RULES",
    "KERNEL_PANIC_RULES",
    "TELECOM_BS_RULES",
    "_ALLOWED_TEMPLATE_FIELDS",
    "_SAFE_NAME_CHARS",
    "ArchiveFormat",
    "ArchiveHandler",
    "DirectStreamCollector",
    "ForwardHandler",
    "LocalFileHandler",
    "LogHandler",
    "LogPipeline",
    "LogWatchRule",
    "MatchCallback",
    "NullHandler",
    "PatternTriggerHandler",
    "PollCollector",
    "StallCallback",
    "StreamHandler",
    "TimelineHandler",
    "_iter_clean_lines",
    "_sanitize_name",
    "_utc_now_iso",
    "resolve_watch_rules",
]
