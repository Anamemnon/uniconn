# src/uniconn/sync/_net_service.py
"""Синхронные отражения сервисов структурированных сетевых операций подключения и пула."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.bridge import EventLoopPortal, SyncProxyMixin, sync_context, sync_iter, sync_method
from ..pool._net_service import PoolNetworkOperationsService
from ..services.network import NetworkOperationsService

if TYPE_CHECKING:
    from .connection import SyncConnection
    from .pool import SyncConnectionPool


class SyncNetworkOperationsService(SyncProxyMixin):
    """Синхронное отражение доменного сервиса ``NetworkOperationsService`` (``sync_conn.net``)."""

    def __init__(self, sync_conn: SyncConnection) -> None:
        self._sync_conn = sync_conn

    @property
    def _async_target(self) -> NetworkOperationsService:
        return self._sync_conn._async_conn.net

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_conn._portal

    get = sync_method(NetworkOperationsService.get)
    get_config = sync_method(NetworkOperationsService.get_config)
    edit = sync_method(NetworkOperationsService.edit)
    commit = sync_method(NetworkOperationsService.commit)
    commit_confirm = sync_method(NetworkOperationsService.commit_confirm)
    discard_changes = sync_method(NetworkOperationsService.discard_changes)
    validate = sync_method(NetworkOperationsService.validate)
    lock = sync_method(NetworkOperationsService.lock)
    unlock = sync_method(NetworkOperationsService.unlock)
    capabilities = sync_method(NetworkOperationsService.capabilities)
    rpc = sync_method(NetworkOperationsService.rpc)
    subscribe = sync_iter(NetworkOperationsService.subscribe)
    locked = sync_context(NetworkOperationsService.locked)
    transaction = sync_context(NetworkOperationsService.transaction)


class SyncPoolNetworkOperationsService(SyncProxyMixin):
    """Синхронное отражение ``PoolNetworkOperationsService`` (``sync_pool.net``)."""

    def __init__(self, sync_pool: SyncConnectionPool) -> None:
        self._sync_pool = sync_pool

    @property
    def _async_target(self) -> PoolNetworkOperationsService:
        return self._sync_pool._async_pool.net

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_pool._portal

    get = sync_method(PoolNetworkOperationsService.get)
    get_config = sync_method(PoolNetworkOperationsService.get_config)
    edit = sync_method(PoolNetworkOperationsService.edit)
    commit = sync_method(PoolNetworkOperationsService.commit)
    commit_confirm = sync_method(PoolNetworkOperationsService.commit_confirm)
    discard_changes = sync_method(PoolNetworkOperationsService.discard_changes)
    validate = sync_method(PoolNetworkOperationsService.validate)
    lock = sync_method(PoolNetworkOperationsService.lock)
    unlock = sync_method(PoolNetworkOperationsService.unlock)
    capabilities = sync_method(PoolNetworkOperationsService.capabilities)
    rpc = sync_method(PoolNetworkOperationsService.rpc)


__all__ = [
    "SyncNetworkOperationsService",
    "SyncPoolNetworkOperationsService",
]
