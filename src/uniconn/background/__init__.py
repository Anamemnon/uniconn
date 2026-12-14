# src/uniconn/background/__init__.py
"""Подсистема фонового выполнения команд и потоковой диагностики.

Позволяет запускать долгоживущие команды на удалённом хосте через сменные
стратегии (``tmux``, GNU ``screen``, POSIX ``nohup``/``disown`` с автовыбором),
собирать их логи порциями (polling + tail) и гарантированно очищать ресурсы.
"""

from ..exceptions import (
    BackgroundBackendError,
    BackgroundError,
    BackgroundPoolFullError,
    BackgroundSessionExistsError,
    HardwareFaultDetectedError,
)
from ._backends import (
    BackgroundBackendStrategy,
    BackgroundBackendType,
    NohupBackend,
    ScreenBackend,
    TmuxBackend,
    WindowsJobBackend,
    get_backend_by_name,
    resolve_backend,
)
from ._cleanup import BackgroundCleanupManager
from ._config import BackgroundPoolConfig, LogConfig, LogRule
from ._diagnostic import (
    DiagnosticConfig,
    DiagnosticResult,
    DiagnosticSession,
    StreamSourceSpec,
)
from ._fleet_diagnostic import (
    FleetDiagnosticResult,
    FleetDiagnosticSession,
    SyncFleetDiagnosticSession,
)
from ._log_collector import BackgroundLogCollector
from ._log_pipeline import (
    ARCHIVE_EXTENSIONS,
    BUILTIN_WATCH_RULES,
    HARDWARE_ERROR_RULES,
    KERNEL_PANIC_RULES,
    TELECOM_BS_RULES,
    ArchiveFormat,
    ArchiveHandler,
    DirectStreamCollector,
    ForwardHandler,
    LocalFileHandler,
    LogHandler,
    LogPipeline,
    LogWatchRule,
    NullHandler,
    PatternTriggerHandler,
    PollCollector,
    StreamHandler,
    TimelineHandler,
    resolve_watch_rules,
)
from ._models import (
    BackgroundResult,
    LogEvent,
    LogMatchEvent,
    StallEvent,
    StatusEvent,
)
from ._pool import BackgroundPool
from ._session import BackgroundSession

__all__ = [
    "ARCHIVE_EXTENSIONS",
    "BUILTIN_WATCH_RULES",
    "HARDWARE_ERROR_RULES",
    "KERNEL_PANIC_RULES",
    "TELECOM_BS_RULES",
    "ArchiveFormat",
    "ArchiveHandler",
    "BackgroundBackendError",
    "BackgroundBackendStrategy",
    "BackgroundBackendType",
    "BackgroundCleanupManager",
    "BackgroundError",
    "BackgroundLogCollector",
    "BackgroundPool",
    "BackgroundPoolConfig",
    "BackgroundPoolFullError",
    "BackgroundResult",
    "BackgroundSession",
    "BackgroundSessionExistsError",
    "DiagnosticConfig",
    "DiagnosticResult",
    "DiagnosticSession",
    "DirectStreamCollector",
    "FleetDiagnosticResult",
    "FleetDiagnosticSession",
    "ForwardHandler",
    "HardwareFaultDetectedError",
    "LocalFileHandler",
    "LogConfig",
    "LogEvent",
    "LogHandler",
    "LogMatchEvent",
    "LogPipeline",
    "LogRule",
    "LogWatchRule",
    "NohupBackend",
    "NullHandler",
    "PatternTriggerHandler",
    "PollCollector",
    "ScreenBackend",
    "StallEvent",
    "StatusEvent",
    "StreamHandler",
    "StreamSourceSpec",
    "SyncFleetDiagnosticSession",
    "TimelineHandler",
    "TmuxBackend",
    "WindowsJobBackend",
    "get_backend_by_name",
    "resolve_backend",
    "resolve_watch_rules",
]
