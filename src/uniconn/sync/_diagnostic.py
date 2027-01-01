# src/uniconn/sync/_diagnostic.py
"""Синхронное отражение ``DiagnosticSession`` на базе ``EventLoopPortal``."""

from __future__ import annotations

import math
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from ..background._diagnostic import DiagnosticResult, DiagnosticSession
from ..background._models import LogMatchEvent, StallEvent
from ..core.bridge import EventLoopPortal, SyncProxyMixin, sync_method
from ..services.facts_models import FactsDiffReport, HostFacts

if TYPE_CHECKING:
    from .connection import SyncConnection


class SyncDiagnosticSession(SyncProxyMixin):
    """Синхронное отражение ``DiagnosticSession`` на базе ``EventLoopPortal``."""

    def __init__(
        self,
        async_session: DiagnosticSession,
        sync_conn: SyncConnection,
    ) -> None:
        self._async_session = async_session
        self._async_target = async_session
        self._sync_conn = sync_conn

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_conn._portal

    @property
    def workspace_dir(self) -> Path:
        """Рабочая директория текущей диагностической сессии."""
        return self._async_session.workspace_dir

    @property
    def pre_facts(self) -> HostFacts | None:
        """Слепок системных фактов до начала теста."""
        return self._async_session.pre_facts

    @property
    def post_facts(self) -> HostFacts | None:
        """Слепок системных фактов после завершения теста."""
        return self._async_session.post_facts

    @property
    def facts_diff(self) -> FactsDiffReport | None:
        """Отчёт об изменениях системных фактов (pre vs post)."""
        return self._async_session.facts_diff

    @property
    def result(self) -> DiagnosticResult | None:
        """Итоговый результат и манифест диагностической сессии."""
        return self._async_session.result

    @property
    def errors(self) -> list[str]:
        """Список зафиксированных нефатальных ошибок сессии."""
        return self._async_session.errors

    @property
    def matches(self) -> list[LogMatchEvent]:
        """Список зафиксированных совпадений по правилам ``watch_rules``."""
        return self._async_session.matches

    @property
    def stalled_streams(self) -> list[str]:
        """Список имён потоков, в которых сработал детектор зависания ``max_silence_seconds``."""
        return self._async_session.stalled_streams

    @property
    def stall_events(self) -> list[StallEvent]:
        """Список событий зависания потоков ``StallEvent``."""
        return self._async_session.stall_events

    @property
    def static_artifacts(self) -> dict[str, str]:
        """Словарь сохранённых статических логов по фазам."""
        return self._async_session.static_artifacts

    @property
    def clock_skew_ms(self) -> float | None:
        """Измеренное расхождение системных часов хоста и контроллера (мс)."""
        return self._async_session.clock_skew_ms

    @property
    def recovered_after_reboot(self) -> bool:
        """Вернулся ли хост после перезагрузки к моменту финализации."""
        return self._async_session.recovered_after_reboot

    @property
    def stop_reason(self) -> str | None:
        """Причина запроса остановки сессии."""
        return self._async_session.stop_reason

    @property
    def stop_requested(self) -> bool:
        """Был ли выставлен сигнал остановки сессии."""
        return self._async_session.stop_requested

    def request_stop(self, reason: str = "manual") -> None:
        """Запросить мягкую остановку сессии (потокобезопасно)."""
        self._async_session.request_stop(reason=reason)

    def wait_until_stopped(
        self,
        timeout: float | None = None,
        *,
        raise_on_abort: bool = False,
    ) -> bool:
        """Ожидать сигнала остановки/отмены синхронно без ограничения портала 30s."""
        if timeout is not None:
            if isinstance(timeout, bool):
                raise ValueError("timeout must be a finite number, not bool")
            timeout_val = float(timeout)
            if not math.isfinite(timeout_val):
                raise ValueError(f"timeout must be finite, got {timeout!r}")
            deadline: float | None = time.monotonic() + timeout_val
        else:
            deadline = None
        ev = self._async_session._sync_stop_event
        while not ev.is_set():
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                step = min(remaining, 0.2)
            else:
                step = 0.2
            if ev.wait(timeout=step):
                break
        if raise_on_abort:
            self._async_session.check_abort()
        return True

    def check_abort(self) -> None:
        """Выбросить ``HardwareFaultDetectedError``, если сработало правило с ``abort_on_match=True``."""
        self._async_session.check_abort()

    snapshot = sync_method(DiagnosticSession.snapshot)
    emit_custom_log = sync_method(DiagnosticSession.emit_custom_log)
    archive_now = sync_method(DiagnosticSession.archive_now)

    def __enter__(self) -> Self:
        enter_timeout = max(float(self._async_session._config.finalize_timeout), 60.0)
        self._portal.call(self._async_session.__aenter__(), timeout=enter_timeout)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        exit_timeout = max(float(self._async_session._config.finalize_timeout) + 15.0, 60.0)
        return bool(
            self._portal.call(
                self._async_session.__aexit__(exc_type, exc_val, exc_tb),
                timeout=exit_timeout,
            )
        )


__all__ = ["SyncDiagnosticSession"]
