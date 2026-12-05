# src/uniconn/sync/_tunnels_service.py
"""Синхронное отражение доменного сервиса SSH-туннелей (``sync_conn.tunnels``)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.bridge import EventLoopPortal, SyncProxyMixin, sync_context
from ..services.tunnels import TunnelService

if TYPE_CHECKING:
    from .connection import SyncConnection


class SyncTunnelService(SyncProxyMixin):
    """Синхронное отражение доменного сервиса ``TunnelService`` (``sync_conn.tunnels``)."""

    def __init__(self, sync_conn: SyncConnection) -> None:
        self._sync_conn = sync_conn

    @property
    def _async_target(self) -> TunnelService:
        return self._sync_conn._async_conn.tunnels

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_conn._portal

    forward_local_port = sync_context(TunnelService.forward_local_port, cast_fn=int)
    forward_remote_port = sync_context(TunnelService.forward_remote_port, cast_fn=int)


__all__ = ["SyncTunnelService"]
