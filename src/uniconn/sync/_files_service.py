# src/uniconn/sync/_files_service.py
"""Синхронные отражения файловых сервисов подключения и пула."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from ..core.bridge import EventLoopPortal, SyncProxyMixin, sync_method
from ..pool._files_service import PoolFileOperationsService
from ..services.files import FileOperationsService
from ..services.remote_path import RemotePath, SyncRemotePath

if TYPE_CHECKING:
    from .connection import SyncConnection
    from .pool import SyncConnectionPool


class SyncFileOperationsService(SyncProxyMixin):
    """Синхронное отражение доменного сервиса ``FileOperationsService`` (``sync_conn.files``)."""

    def __init__(self, sync_conn: SyncConnection) -> None:
        self._sync_conn = sync_conn

    @property
    def _async_target(self) -> FileOperationsService:
        return self._sync_conn._async_conn.files

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_conn._portal

    def path(self, *pathsegments: str | os.PathLike[str]) -> SyncRemotePath:
        """Создать синхронный путь ``SyncRemotePath`` (аналог ``pathlib.Path``)."""
        return SyncRemotePath(
            RemotePath(self._sync_conn._async_conn, *pathsegments),
            self._sync_conn,
        )

    upload = sync_method(FileOperationsService.upload)
    download = sync_method(FileOperationsService.download)
    upload_xmodem = sync_method(FileOperationsService.upload_xmodem)
    upload_ymodem = sync_method(FileOperationsService.upload_ymodem)
    download_xmodem = sync_method(FileOperationsService.download_xmodem)
    download_ymodem = sync_method(FileOperationsService.download_ymodem)
    read_file = sync_method(FileOperationsService.read_file)
    write_file = sync_method(FileOperationsService.write_file)
    checksum = sync_method(FileOperationsService.checksum)
    exists = sync_method(FileOperationsService.exists)
    mkdir = sync_method(FileOperationsService.mkdir)
    chmod = sync_method(FileOperationsService.chmod)
    stat = sync_method(FileOperationsService.stat)
    listdir = sync_method(FileOperationsService.listdir)
    remove_file = sync_method(FileOperationsService.remove_file)
    write_template = sync_method(FileOperationsService.write_template)
    sync_dir = sync_method(FileOperationsService.sync_dir)


class SyncPoolFileOperationsService(SyncProxyMixin):
    """Синхронное отражение ``PoolFileOperationsService`` (``sync_pool.files``)."""

    def __init__(self, sync_pool: SyncConnectionPool) -> None:
        self._sync_pool = sync_pool

    @property
    def _async_target(self) -> PoolFileOperationsService:
        return self._sync_pool._async_pool.files

    @property
    def _portal(self) -> EventLoopPortal:
        return self._sync_pool._portal

    upload = sync_method(PoolFileOperationsService.upload)
    download = sync_method(PoolFileOperationsService.download)
    upload_xmodem = sync_method(PoolFileOperationsService.upload_xmodem)
    upload_ymodem = sync_method(PoolFileOperationsService.upload_ymodem)
    download_xmodem = sync_method(PoolFileOperationsService.download_xmodem)
    download_ymodem = sync_method(PoolFileOperationsService.download_ymodem)
    read_file = sync_method(PoolFileOperationsService.read_file)
    write_file = sync_method(PoolFileOperationsService.write_file)
    checksum = sync_method(PoolFileOperationsService.checksum)
    exists = sync_method(PoolFileOperationsService.exists)
    mkdir = sync_method(PoolFileOperationsService.mkdir)
    chmod = sync_method(PoolFileOperationsService.chmod)
    stat = sync_method(PoolFileOperationsService.stat)
    listdir = sync_method(PoolFileOperationsService.listdir)
    remove_file = sync_method(PoolFileOperationsService.remove_file)
    write_template = sync_method(PoolFileOperationsService.write_template)
    sync_dir = sync_method(PoolFileOperationsService.sync_dir)


__all__ = [
    "SyncFileOperationsService",
    "SyncPoolFileOperationsService",
]
