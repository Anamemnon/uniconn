# src/uniconn/sync/_diagnostic.py
"""Синхронное отражение ``DiagnosticSession`` на базе ``EventLoopPortal``."""

from __future__ import annotations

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

    def check_abort(self) -> None:
        """Выбросить ``HardwareFaultDetectedError``, если сработало правило с ``abort_on_match=True``."""
        self._async_session.check_abort()

    snapshot = sync_method(DiagnosticSession.snapshot)
    emit_custom_log = sync_method(DiagnosticSession.emit_custom_log)

    def __enter__(self) -> Self:
        self._sync_conn._run_coro(self._async_session.__aenter__())
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        return bool(
            self._sync_conn._run_coro(
                self._async_session.__aexit__(exc_type, exc_val, exc_tb)
            )
        )


__all__ = ["SyncDiagnosticSession"]
