# src/uniconn/background/_signals.py
"""Кроссплатформенный перехватчик сигналов отмены (SIGINT / SIGTERM) для DiagnosticSession."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
from collections.abc import Callable
from types import FrameType
from typing import Any

logger = logging.getLogger(__name__)


class SignalStopGuard:
    """Устанавливает перехват SIGINT/SIGTERM на время диагностической сессии.

    При первом сигнале вызывает ``on_stop(reason)`` (мягкая остановка и финализация).
    При повторном сигнале передаёт управление прежнему обработчику ОС.
    Работает на POSIX (через ``loop.add_signal_handler`` или ``signal.signal``)
    и на Windows (через ``signal.signal`` в главном потоке).
    """

    def __init__(self, on_stop: Callable[[str], None]) -> None:
        self._on_stop = on_stop
        self._installed = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._signal_count = 0
        self._loop_signals: list[signal.Signals] = []
        self._previous_handlers: dict[int, Any] = {}

    def install(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Установить обработчики SIGINT/SIGTERM."""
        if self._installed:
            return
        self._loop = loop
        self._signal_count = 0
        sigs: list[signal.Signals] = [signal.SIGINT]
        if hasattr(signal, "SIGTERM"):
            sigs.append(signal.SIGTERM)

        installed_any = False
        if loop is not None:
            for sig in sigs:
                try:
                    loop.add_signal_handler(sig, self._handle_loop_signal, sig)
                    self._loop_signals.append(sig)
                    installed_any = True
                except (NotImplementedError, RuntimeError, ValueError):
                    for registered_sig in self._loop_signals:
                        with contextlib.suppress(RuntimeError, ValueError, NotImplementedError):
                            loop.remove_signal_handler(registered_sig)
                    self._loop_signals.clear()
                    installed_any = False
                    break

        if not installed_any:
            try:
                for sig in sigs:
                    prev = signal.getsignal(sig)
                    signal.signal(sig, self._handle_sync_signal)
                    self._previous_handlers[int(sig)] = prev
                installed_any = True
            except (ValueError, OSError):
                for signum, prev in self._previous_handlers.items():
                    with contextlib.suppress(ValueError, OSError):
                        signal.signal(signum, prev)
                self._previous_handlers.clear()
                logger.debug("Signal handlers unavailable outside main thread")

        self._installed = installed_any

    def _handle_loop_signal(self, sig: signal.Signals) -> None:
        self._signal_count += 1
        if self._signal_count == 1:
            self._on_stop(f"signal:{sig.name}")
            return
        # Повторный сигнал — снимаем наш обработчик и пробрасываем сигнал по умолчанию
        self.uninstall()
        with contextlib.suppress(Exception):
            signal.raise_signal(sig)

    def _handle_sync_signal(self, signum: int, frame: FrameType | None) -> None:
        self._signal_count += 1
        try:
            sig_name = signal.Signals(signum).name
        except ValueError:
            sig_name = str(signum)

        if self._signal_count == 1:
            self._on_stop(f"signal:{sig_name}")
            return

        prev = self._previous_handlers.get(signum)
        self.uninstall()
        if callable(prev):
            prev(signum, frame)
        elif prev == signal.SIG_DFL:
            signal.signal(signum, signal.SIG_DFL)
            signal.raise_signal(signum)

    def uninstall(self) -> None:
        """Снять установленные обработчики и восстановить прежние."""
        if not self._installed:
            return
        if self._loop is not None and self._loop_signals and not self._loop.is_closed():
            for sig in self._loop_signals:
                with contextlib.suppress(RuntimeError, ValueError, NotImplementedError):
                    self._loop.remove_signal_handler(sig)
        self._loop_signals.clear()

        for signum, prev in self._previous_handlers.items():
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signum, prev)
        self._previous_handlers.clear()
        self._loop = None
        self._installed = False


__all__ = ["SignalStopGuard"]
