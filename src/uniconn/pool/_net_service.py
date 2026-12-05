# src/uniconn/pool/_net_service.py
"""Доменный сервис структурированных сетевых операций для ``ConnectionPool`` (``pool.net``)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.bridge import pool_fan_out_dict
from ..services.network import NetworkOperationsService

if TYPE_CHECKING:
    from .connection_pool import ConnectionPool


class PoolNetworkOperationsService:
    """Доменный сервис структурированных сетевых операций для ``ConnectionPool`` (``pool.net``)."""

    def __init__(self, pool: ConnectionPool) -> None:
        """Инициализировать сетевой сервис пула подключений."""
        self._pool = pool

    get = pool_fan_out_dict(NetworkOperationsService.get, conn_attr="net")
    get_config = pool_fan_out_dict(NetworkOperationsService.get_config, conn_attr="net")
    edit = pool_fan_out_dict(NetworkOperationsService.edit, conn_attr="net")
    commit = pool_fan_out_dict(NetworkOperationsService.commit, conn_attr="net")
    commit_confirm = pool_fan_out_dict(
        NetworkOperationsService.commit_confirm, conn_attr="net"
    )
    discard_changes = pool_fan_out_dict(
        NetworkOperationsService.discard_changes, conn_attr="net"
    )
    validate = pool_fan_out_dict(NetworkOperationsService.validate, conn_attr="net")
    lock = pool_fan_out_dict(NetworkOperationsService.lock, conn_attr="net")
    unlock = pool_fan_out_dict(NetworkOperationsService.unlock, conn_attr="net")
    capabilities = pool_fan_out_dict(
        NetworkOperationsService.capabilities, conn_attr="net"
    )
    rpc = pool_fan_out_dict(NetworkOperationsService.rpc, conn_attr="net")


__all__ = ["PoolNetworkOperationsService"]
