# src/uniconn/sync/services.py
"""Ленивый PEP 562 фасад синхронных отражений доменных сервисов и диагностической сессии."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .._utils import make_lazy_package_loader

if TYPE_CHECKING:
    from ._diagnostic import SyncDiagnosticSession
    from ._files_service import SyncFileOperationsService, SyncPoolFileOperationsService
    from ._net_service import SyncNetworkOperationsService, SyncPoolNetworkOperationsService
    from ._state_service import SyncPoolStateManagementService, SyncStateManagementService
    from ._tunnels_service import SyncTunnelService

_LAZY_MODULE_GROUPS: dict[str, tuple[str, ...]] = {
    "._diagnostic": ("SyncDiagnosticSession",),
    "._files_service": (
        "SyncFileOperationsService",
        "SyncPoolFileOperationsService",
    ),
    "._net_service": (
        "SyncNetworkOperationsService",
        "SyncPoolNetworkOperationsService",
    ),
    "._state_service": (
        "SyncPoolStateManagementService",
        "SyncStateManagementService",
    ),
    "._tunnels_service": ("SyncTunnelService",),
}

__all__ = [
    "SyncDiagnosticSession",
    "SyncFileOperationsService",
    "SyncNetworkOperationsService",
    "SyncPoolFileOperationsService",
    "SyncPoolNetworkOperationsService",
    "SyncPoolStateManagementService",
    "SyncStateManagementService",
    "SyncTunnelService",
]

_LAZY_EXPORTS, __getattr__, __dir__ = make_lazy_package_loader(
    __name__, globals(), _LAZY_MODULE_GROUPS, all_names=__all__
)
