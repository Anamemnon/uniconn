# src/uniconn/sync/_state_service.py
"""Синхронные отражения сервисов идемпотентного управления состоянием подключения и пула."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..core.bridge import EventLoopPortal, SyncProxyMixin, sync_context, sync_method
from ..pool._state_service import PoolStateManagementService
from ..services.provisioning import StateManagementService

if TYPE_CHECKING:
    from .connection import SyncConnection
    from .pool import SyncConnectionPool


class SyncStateManagementService(SyncProxyMixin):
    """Синхронное отражение доменного сервиса ``StateManagementService`` (``sync_conn.state``)."""

    def __init__(self, sync_conn: SyncConnection) -> None:
        """Инициализировать синхронный сервис состояния."""
        self._sync_conn = sync_conn

    @property
    def _async_target(self) -> StateManagementService:
        return self._sync_conn._async_conn.state

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_conn._portal

    def share_batches_from(
        self, other: StateManagementService | SyncStateManagementService
    ) -> None:
        """Разделить стек активных ``NotificationBatch`` с другим экземпляром сервиса состояния."""
        target_other = (
            other._async_target
            if isinstance(other, SyncStateManagementService)
            else other
        )
        self._async_target.share_batches_from(target_other)

    def discard_batch(self, batch: Any) -> None:
        """Безопасно удалить контекст ``NotificationBatch`` из стека активных батчей."""
        self._async_target.discard_batch(batch)

    batch_notifications = sync_context(StateManagementService.batch_notifications)
    plan = sync_context(StateManagementService.plan)
    apply_plan = sync_context(StateManagementService.apply_plan)
    gather_facts = sync_method(StateManagementService.gather_facts)
    resolve_pkg_manager = sync_method(StateManagementService.resolve_pkg_manager)
    ensure_package = sync_method(StateManagementService.ensure_package)
    ensure_service = sync_method(StateManagementService.ensure_service)
    ensure_windows_service = sync_method(StateManagementService.ensure_windows_service)
    ensure_registry_key = sync_method(StateManagementService.ensure_registry_key)
    ensure_windows_feature = sync_method(StateManagementService.ensure_windows_feature)
    ensure_line = sync_method(StateManagementService.ensure_line)
    ensure_file = sync_method(StateManagementService.ensure_file)
    ensure_directory = sync_method(StateManagementService.ensure_directory)
    ensure_user = sync_method(StateManagementService.ensure_user)
    ensure_authorized_key = sync_method(StateManagementService.ensure_authorized_key)
    ensure_systemd_unit = sync_method(StateManagementService.ensure_systemd_unit)
    ensure_sysctl = sync_method(StateManagementService.ensure_sysctl)
    ensure_yang = sync_method(StateManagementService.ensure_yang)
    ensure_yang_config = sync_method(StateManagementService.ensure_yang_config)


class SyncPoolStateManagementService(SyncProxyMixin):
    """Синхронное отражение ``PoolStateManagementService`` (``sync_pool.state``)."""

    def __init__(self, sync_pool: SyncConnectionPool) -> None:
        self._sync_pool = sync_pool

    @property
    def _async_target(self) -> PoolStateManagementService:
        return self._sync_pool._async_pool.state

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_pool._portal

    batch_notifications = sync_context(
        PoolStateManagementService.batch_notifications
    )
    plan = sync_context(PoolStateManagementService.plan)
    apply_plan = sync_context(PoolStateManagementService.apply_plan)
    ensure_package = sync_method(PoolStateManagementService.ensure_package)
    ensure_service = sync_method(PoolStateManagementService.ensure_service)
    ensure_windows_service = sync_method(
        PoolStateManagementService.ensure_windows_service
    )
    ensure_registry_key = sync_method(PoolStateManagementService.ensure_registry_key)
    ensure_windows_feature = sync_method(
        PoolStateManagementService.ensure_windows_feature
    )
    ensure_line = sync_method(PoolStateManagementService.ensure_line)
    ensure_file = sync_method(PoolStateManagementService.ensure_file)
    ensure_directory = sync_method(PoolStateManagementService.ensure_directory)
    ensure_user = sync_method(PoolStateManagementService.ensure_user)
    ensure_authorized_key = sync_method(
        PoolStateManagementService.ensure_authorized_key
    )
    ensure_systemd_unit = sync_method(PoolStateManagementService.ensure_systemd_unit)
    ensure_sysctl = sync_method(PoolStateManagementService.ensure_sysctl)
    ensure_yang = sync_method(PoolStateManagementService.ensure_yang)
    ensure_yang_config = sync_method(PoolStateManagementService.ensure_yang_config)


__all__ = [
    "SyncPoolStateManagementService",
    "SyncStateManagementService",
]
