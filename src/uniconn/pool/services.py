# src/uniconn/pool/services.py
"""Ленивый PEP 562 фасад доменных сервисов пула подключений."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .._utils import make_lazy_package_loader

if TYPE_CHECKING:
    from ._files_service import PoolFileOperationsService
    from ._net_service import PoolNetworkOperationsService
    from ._state_service import (
        PoolApplyPlanContext,
        PoolNotificationBatch,
        PoolPlanContext,
        PoolStateManagementService,
    )

_LAZY_MODULE_GROUPS: dict[str, tuple[str, ...]] = {
    "._files_service": ("PoolFileOperationsService",),
    "._net_service": ("PoolNetworkOperationsService",),
    "._state_service": (
        "PoolApplyPlanContext",
        "PoolNotificationBatch",
        "PoolPlanContext",
        "PoolStateManagementService",
    ),
}

__all__ = [
    "PoolApplyPlanContext",
    "PoolFileOperationsService",
    "PoolNetworkOperationsService",
    "PoolNotificationBatch",
    "PoolPlanContext",
    "PoolStateManagementService",
]

_LAZY_EXPORTS, __getattr__, __dir__ = make_lazy_package_loader(
    __name__, globals(), _LAZY_MODULE_GROUPS, all_names=__all__
)
