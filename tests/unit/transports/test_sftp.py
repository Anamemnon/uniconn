# tests/unit/transports/test_sftp.py
"""Тесты для передачи файлов (SFTP) через SSH транспорт."""

from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.core.connection import Connection
from uniconn.exceptions import ConnectionError
from uniconn.result import Result


@pytest.fixture
def mock_asyncssh(mocker):
    """Мок asyncssh модуля."""
    asyncssh_mock = MagicMock()

    class MockError(Exception):
        pass

    asyncssh_mock.Error = MockError

    return asyncssh_mock


@pytest.fixture
def ssh_transport_with_mock(mock_asyncssh, mocker):
    """Создаёт SSHTransport с моком asyncssh."""
    with patch.dict("sys.modules", {"asyncssh": mock_asyncssh}):
        with patch(
            "uniconn.transports._ssh.asyncssh", mock_asyncssh
        ):
            from uniconn.transports._ssh import SSHTransport
            yield SSHTransport, mock_asyncssh


class TestSSHTransportUpload:
    """Тесты SSHTransport.upload()"""

    @pytest.mark.asyncio
    async def test_upload_file(self, ssh_transport_with_mock):
        """Загрузка файла."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_sftp = AsyncMock()
        mock_sftp.put = AsyncMock()

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with patch("os.path.isdir", return_value=False):
            await transport.upload("/local/file.txt", "/remote/file.txt")

            mock_sftp.put.assert_called_once_with(
                "/local/file.txt", "/remote/file.txt"
            )

    @pytest.mark.asyncio
    async def test_upload_directory_recurse(self, ssh_transport_with_mock):
        """Рекурсивная загрузка директории."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_sftp = AsyncMock()
        mock_sftp.put = AsyncMock()

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        await transport.upload("/local/dir", "/remote/dir", recurse=True)

        mock_sftp.put.assert_called_once_with(
            "/local/dir", "/remote/dir", recurse=True
        )

    @pytest.mark.asyncio
    async def test_upload_not_connected(self, ssh_transport_with_mock):
        """Ошибка при отсутствии подключения."""
        SSHTransport, _ = ssh_transport_with_mock

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = None
        transport._connected = False
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with pytest.raises(ConnectionError, match="Not connected"):
            await transport.upload("/local/file.txt", "/remote/file.txt")

    @pytest.mark.asyncio
    async def test_upload_sftp_error(self, ssh_transport_with_mock):
        """Ошибка SFTP операции."""
        SSHTransport, asyncssh_mock = ssh_transport_with_mock

        mock_sftp = AsyncMock()
        mock_sftp.put = AsyncMock(
            side_effect=asyncssh_mock.Error("Permission denied")
        )

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with patch("os.path.isdir", return_value=False):
            with pytest.raises(ConnectionError, match="SFTP upload failed"):
                await transport.upload("/local/file.txt", "/remote/file.txt")


class TestSSHTransportDownload:
    """Тесты SSHTransport.download()"""

    @pytest.mark.asyncio
    async def test_download_file(self, ssh_transport_with_mock):
        """Скачивание файла."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_sftp = AsyncMock()
        mock_sftp.get = AsyncMock()

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        await transport.download("/remote/file.txt", "/local/file.txt")

        mock_sftp.get.assert_called_once_with(
            "/remote/file.txt", "/local/file.txt"
        )

    @pytest.mark.asyncio
    async def test_download_directory_recurse(self, ssh_transport_with_mock):
        """Рекурсивное скачивание директории."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_sftp = AsyncMock()
        mock_sftp.get = AsyncMock()

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        await transport.download(
            "/remote/dir", "/local/dir", recurse=True
        )

        mock_sftp.get.assert_called_once_with(
            "/remote/dir", "/local/dir", recurse=True
        )

    @pytest.mark.asyncio
    async def test_download_not_connected(self, ssh_transport_with_mock):
        """Ошибка при отсутствии подключения."""
        SSHTransport, _ = ssh_transport_with_mock

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = None
        transport._connected = False
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with pytest.raises(ConnectionError, match="Not connected"):
            await transport.download("/remote/file.txt", "/local/file.txt")


class TestSSHTransportChmod:
    """Тесты SSHTransport.chmod()"""

    @pytest.mark.asyncio
    async def test_chmod_success(self, ssh_transport_with_mock):
        """Успешная смена прав."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_sftp = AsyncMock()
        mock_sftp.chmod = AsyncMock()

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        await transport.chmod("/var/www/app.py", 0o755)

        mock_sftp.chmod.assert_called_once_with("/var/www/app.py", 0o755)

    @pytest.mark.asyncio
    async def test_chmod_not_connected(self, ssh_transport_with_mock):
        """Ошибка при отсутствии подключения."""
        SSHTransport, _ = ssh_transport_with_mock

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = None
        transport._connected = False
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with pytest.raises(ConnectionError, match="Not connected"):
            await transport.chmod("/var/www/app.py", 0o755)


class TestSSHTransportStat:
    """Тесты SSHTransport.stat()"""

    @pytest.mark.asyncio
    async def test_stat_success(self, ssh_transport_with_mock):
        """Получение информации о файле."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_attrs = MagicMock()
        mock_attrs.size = 1024
        mock_attrs.uid = 1000
        mock_attrs.gid = 1000
        mock_attrs.permissions = 0o100755  # regular file + 755
        mock_attrs.atime = 1700000000
        mock_attrs.mtime = 1700000001

        mock_sftp = AsyncMock()
        mock_sftp.lstat = AsyncMock(return_value=mock_attrs)

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        result = await transport.stat("/var/log/syslog")

        assert result["size"] == 1024
        assert result["uid"] == 1000
        assert result["gid"] == 1000
        assert result["is_file"] is True
        assert result["is_dir"] is False
        assert result["mtime"] == 1700000001

    @pytest.mark.asyncio
    async def test_stat_not_connected(self, ssh_transport_with_mock):
        """Ошибка при отсутствии подключения."""
        SSHTransport, _ = ssh_transport_with_mock

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = None
        transport._connected = False
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with pytest.raises(ConnectionError, match="Not connected"):
            await transport.stat("/var/log/syslog")


class TestSSHTransportListdir:
    """Тесты SSHTransport.listdir()"""

    @pytest.mark.asyncio
    async def test_listdir_success(self, ssh_transport_with_mock):
        """Список файлов в директории."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_entry1 = MagicMock()
        mock_entry1.filename = "file1.txt"
        mock_entry2 = MagicMock()
        mock_entry2.filename = "subdir"

        mock_sftp = AsyncMock()
        mock_sftp.readdir = AsyncMock(
            return_value=[mock_entry1, mock_entry2]
        )

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = mock_conn
        transport._connected = True
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        result = await transport.listdir("/var/log")

        assert result == ["file1.txt", "subdir"]

    @pytest.mark.asyncio
    async def test_listdir_not_connected(self, ssh_transport_with_mock):
        """Ошибка при отсутствии подключения."""
        SSHTransport, _ = ssh_transport_with_mock

        transport = SSHTransport.__new__(SSHTransport)
        transport._conn = None
        transport._connected = False
        transport.config = ConnectionConfig(
            transport="ssh", host="testhost"
        )

        with pytest.raises(ConnectionError, match="Not connected"):
            await transport.listdir("/var/log")


class TestBaseTransportFileOps:
    """Тесты BaseTransport файловых операций."""

    @pytest.mark.asyncio
    async def test_base_upload_not_implemented(self):
        """Базовый транспорт не поддерживает upload."""
        from uniconn.transports.base import BaseTransport

        class MockTransport(BaseTransport):
            @property
            def name(self):
                return "mock"

            async def connect(self):
                pass

            async def disconnect(self):
                pass

            async def run(self, command, timeout=None, **kwargs):
                return Result(
                    exit_code=0, stdout="", stderr="",
                    duration=0, command=command,
                    timestamp=datetime.now(), host="mock"
                )

            async def stream(self, command, timeout=None, **kwargs):
                yield ""

        config = ConnectionConfig(transport="mock", host="mock")
        transport = MockTransport(config)

        with pytest.raises(NotImplementedError, match="Upload not supported"):
            await transport.upload("/local/file.txt", "/remote/file.txt")

    @pytest.mark.asyncio
    async def test_base_chmod_not_implemented(self):
        """Базовый транспорт не поддерживает chmod."""
        from uniconn.transports.base import BaseTransport

        class MockTransport(BaseTransport):
            @property
            def name(self):
                return "mock"

            async def connect(self):
                pass

            async def disconnect(self):
                pass

            async def run(self, command, timeout=None, **kwargs):
                return Result(
                    exit_code=0, stdout="", stderr="",
                    duration=0, command=command,
                    timestamp=datetime.now(), host="mock"
                )

            async def stream(self, command, timeout=None, **kwargs):
                yield ""

        config = ConnectionConfig(transport="mock", host="mock")
        transport = MockTransport(config)

        with pytest.raises(NotImplementedError, match="chmod not supported"):
            await transport.chmod("/remote/file.txt", 0o755)


class TestConnectionFileOps:
    """Тесты Connection.files файловых операций."""

    @pytest.mark.asyncio
    async def test_connection_upload(self, mocker):
        """Connection.files.upload() делегирует транспорту."""
        mock_transport = mocker.AsyncMock()
        mock_transport.upload = AsyncMock()
        mock_transport.name = "ssh"
        mock_transport.is_connected = True

        conn = Connection(
            transport=mock_transport,
            config=ConnectionConfig(transport="ssh", host="testhost"),
        )

        await conn.files.upload("/local/file.txt", "/remote/file.txt")

        mock_transport.upload.assert_called_once_with(
            "/local/file.txt", "/remote/file.txt", recurse=False
        )

    @pytest.mark.asyncio
    async def test_connection_upload_recurse(self, mocker):
        """Connection.files.upload() с recurse=True."""
        mock_transport = mocker.AsyncMock()
        mock_transport.upload = AsyncMock()
        mock_transport.name = "ssh"
        mock_transport.is_connected = True

        conn = Connection(
            transport=mock_transport,
            config=ConnectionConfig(transport="ssh", host="testhost"),
        )

        await conn.files.upload("/local/dir", "/remote/dir", recurse=True)

        mock_transport.upload.assert_called_once_with(
            "/local/dir", "/remote/dir", recurse=True
        )

    @pytest.mark.asyncio
    async def test_connection_download(self, mocker):
        """Connection.files.download() делегирует транспорту."""
        mock_transport = mocker.AsyncMock()
        mock_transport.download = AsyncMock()
        mock_transport.name = "ssh"
        mock_transport.is_connected = True

        conn = Connection(
            transport=mock_transport,
            config=ConnectionConfig(transport="ssh", host="testhost"),
        )

        await conn.files.download("/remote/file.txt", "/local/file.txt")

        mock_transport.download.assert_called_once_with(
            "/remote/file.txt", "/local/file.txt", recurse=False
        )

    @pytest.mark.asyncio
    async def test_connection_chmod(self, mocker):
        """Connection.files.chmod() делегирует транспорту."""
        mock_transport = mocker.AsyncMock()
        mock_transport.chmod = AsyncMock()
        mock_transport.name = "ssh"
        mock_transport.is_connected = True

        conn = Connection(
            transport=mock_transport,
            config=ConnectionConfig(transport="ssh", host="testhost"),
        )

        await conn.files.chmod("/var/www/app.py", 0o755)

        mock_transport.chmod.assert_called_once_with("/var/www/app.py", 0o755)

    @pytest.mark.asyncio
    async def test_connection_stat(self, mocker):
        """Connection.files.stat() делегирует транспорту."""
        mock_transport = mocker.AsyncMock()
        mock_transport.stat = AsyncMock(
            return_value={"size": 1024, "is_file": True}
        )
        mock_transport.name = "ssh"
        mock_transport.is_connected = True

        conn = Connection(
            transport=mock_transport,
            config=ConnectionConfig(transport="ssh", host="testhost"),
        )

        result = await conn.files.stat("/var/log/syslog")

        assert result["size"] == 1024
        mock_transport.stat.assert_called_once_with("/var/log/syslog")

    @pytest.mark.asyncio
    async def test_connection_listdir(self, mocker):
        """Connection.files.listdir() делегирует транспорту."""
        mock_transport = mocker.AsyncMock()
        mock_transport.listdir = AsyncMock(
            return_value=["file1.txt", "subdir"]
        )
        mock_transport.name = "ssh"
        mock_transport.is_connected = True

        conn = Connection(
            transport=mock_transport,
            config=ConnectionConfig(transport="ssh", host="testhost"),
        )

        result = await conn.files.listdir("/var/log")

        assert result == ["file1.txt", "subdir"]
        mock_transport.listdir.assert_called_once_with("/var/log")


class TestSFTPClientAdapterExtended:
    """Расширенные тесты SFTPClientAdapter: read_file, write_file, exists, mkdir, remove_file и progress."""

    @pytest.mark.asyncio
    async def test_sftp_read_write_exists_mkdir_remove_and_progress(
        self, ssh_transport_with_mock
    ):
        """Проверка всех операций SFTPClientAdapter и обработки ошибок asyncssh.Error."""
        SSHTransport, asyncssh_mock = ssh_transport_with_mock

        mock_file = AsyncMock()
        mock_file.read = AsyncMock(return_value=b"binary_payload")
        mock_file.write = AsyncMock()
        mock_file_ctx = AsyncMock()
        mock_file_ctx.__aenter__ = AsyncMock(return_value=mock_file)
        mock_file_ctx.__aexit__ = AsyncMock(return_value=None)

        mock_attrs = MagicMock()
        mock_attrs.size = 14
        mock_attrs.uid = 0
        mock_attrs.gid = 0
        mock_attrs.permissions = 0o100644
        mock_attrs.atime = 100
        mock_attrs.mtime = 200

        mock_sftp = AsyncMock()
        mock_sftp.open = MagicMock(return_value=mock_file_ctx)
        mock_sftp.chmod = AsyncMock()
        mock_sftp.makedirs = AsyncMock()
        mock_sftp.remove = AsyncMock()
        mock_sftp.lstat = AsyncMock(return_value=mock_attrs)

        async def _fake_put(src, dst, **kw):
            if "progress_handler" in kw:
                kw["progress_handler"](src, dst, 50, 100)

        mock_sftp.put = AsyncMock(side_effect=_fake_put)

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport(ConnectionConfig(transport="ssh", host="testhost"))
        transport._conn = mock_conn
        transport._connected = True

        # read_file & write_file
        data = await transport.read_file("/etc/conf")
        assert data == b"binary_payload"
        await transport.write_file("/etc/conf", b"new_data", mode=0o600)
        mock_sftp.chmod.assert_awaited_with("/etc/conf", 0o600)

        # exists (True and False on NoSuchFile; other errors propagate)
        assert await transport.exists("/etc/conf") is True
        mock_sftp.lstat.side_effect = FileNotFoundError("No such file")
        assert await transport.exists("/etc/missing") is False
        mock_sftp.lstat.side_effect = asyncssh_mock.Error("Permission denied")
        with pytest.raises(ConnectionError, match="Permission denied"):
            await transport.exists("/root/secret")

        # mkdir & remove_file
        await transport.mkdir("/var/app/releases", parents=True, exist_ok=True, mode=0o755)
        mock_sftp.makedirs.assert_awaited_once_with("/var/app/releases", exist_ok=True)
        await transport.remove_file("/var/app/old.txt")
        mock_sftp.remove.assert_awaited_once_with("/var/app/old.txt")

        # progress_callback on upload
        progress_events: list[tuple[int, int]] = []
        with patch("os.path.isdir", return_value=False):
            await transport.upload(
                "/local/f",
                "/remote/f",
                progress_callback=lambda c, t: progress_events.append((c, t)),
            )
        assert progress_events == [(50, 100)]

    @pytest.mark.asyncio
    async def test_sftp_stat_uses_lstat_for_symlinks_and_reuses_cached_session(
        self, ssh_transport_with_mock
    ):
        """stat() использует lstat (не разыменовывая симлинки), а SFTPClientAdapter переиспользует сессию до disconnect()."""
        SSHTransport, _ = ssh_transport_with_mock

        symlink_attrs = MagicMock()
        symlink_attrs.size = 12
        symlink_attrs.uid = 0
        symlink_attrs.gid = 0
        symlink_attrs.permissions = 0o120777  # S_IFLNK | 0o777
        symlink_attrs.atime = 10
        symlink_attrs.mtime = 20

        mock_sftp = AsyncMock()
        mock_sftp.lstat = AsyncMock(return_value=symlink_attrs)
        mock_sftp.readdir = AsyncMock(return_value=[])

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.is_closed = MagicMock(return_value=False)
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)
        mock_conn.close = MagicMock()
        mock_conn.wait_closed = AsyncMock()

        transport = SSHTransport(ConnectionConfig(transport="ssh", host="testhost"))
        transport._conn = mock_conn
        transport._connected = True

        st = await transport.stat("/var/www/link_dir")
        assert st["is_symlink"] is True
        assert st["is_dir"] is False
        assert st["is_file"] is False

        await transport.listdir("/var/www")
        await transport.stat("/var/www/link_dir")

        # SFTP сессия открыта ровно 1 раз для 3 операций
        mock_conn.start_sftp_client.assert_called_once()
        mock_context.__aexit__.assert_not_awaited()

        # При disconnect() закэшированная SFTP-сессия корректно закрывается
        await transport.disconnect()
        mock_context.__aexit__.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_sftp_iter_file_chunks_streams_incrementally(self, ssh_transport_with_mock):
        """iter_file_chunks читает удалённый файл чанками заданного размера через sftp.open()."""
        SSHTransport, _ = ssh_transport_with_mock

        mock_file = AsyncMock()
        mock_file.read = AsyncMock(side_effect=[b"chunk1-", b"chunk2-", b"end", b""])
        mock_file_ctx = AsyncMock()
        mock_file_ctx.__aenter__ = AsyncMock(return_value=mock_file)
        mock_file_ctx.__aexit__ = AsyncMock(return_value=None)

        mock_sftp = AsyncMock()
        mock_sftp.open = MagicMock(return_value=mock_file_ctx)

        mock_context = AsyncMock()
        mock_context.__aenter__ = AsyncMock(return_value=mock_sftp)
        mock_context.__aexit__ = AsyncMock(return_value=None)

        mock_conn = AsyncMock()
        mock_conn.is_closed = MagicMock(return_value=False)
        mock_conn.start_sftp_client = MagicMock(return_value=mock_context)

        transport = SSHTransport(ConnectionConfig(transport="ssh", host="testhost"))
        transport._conn = mock_conn
        transport._connected = True

        chunks = [c async for c in transport.iter_file_chunks("/var/log/app.bin", chunk_size=7)]
        assert chunks == [b"chunk1-", b"chunk2-", b"end"]
        assert mock_file.read.await_count == 4
        mock_file.read.assert_awaited_with(7)


@pytest.mark.asyncio
async def test_ssh_exists_and_mkdir_via_sftp():
    """SSHTransport.exists() и mkdir() работают через SFTP."""
    from uniconn.transports._ssh import SSHTransport

    config = ConnectionConfig(transport="ssh", host="sftp.example.com")
    transport = SSHTransport(config)
    transport._connected = True

    sftp = MagicMock()
    attrs = MagicMock()
    attrs.size = 10
    attrs.uid = 0
    attrs.gid = 0
    attrs.permissions = 0o100644
    attrs.atime = 0
    attrs.mtime = 0
    sftp.lstat = AsyncMock(return_value=attrs)
    sftp.makedirs = AsyncMock()
    sftp.chmod = AsyncMock()

    sftp_cm = MagicMock()
    sftp_cm.__aenter__ = AsyncMock(return_value=sftp)
    sftp_cm.__aexit__ = AsyncMock(return_value=None)

    mock_conn = MagicMock()
    mock_conn.start_sftp_client = MagicMock(return_value=sftp_cm)
    transport._conn = mock_conn

    assert await transport.exists("/etc/hosts") is True
    await transport.mkdir("/var/app/releases", parents=True, exist_ok=True, mode=0o750)
    sftp.makedirs.assert_awaited_once_with("/var/app/releases", exist_ok=True)
    sftp.chmod.assert_awaited_once_with("/var/app/releases", 0o750)


@pytest.mark.asyncio
async def test_sftp_mkdir_exist_ok_and_parents_fallback() -> None:
    """SFTPClientAdapter.mkdir корректно обрабатывает exist_ok и parents=True fallback без makedirs."""
    from typing import Any

    from uniconn.exceptions import ConnectionError as UniconnConnectionError
    from uniconn.transports.ssh.sftp import SFTPClientAdapter

    class _FakeSFTPError(Exception):
        pass

    class _FakeAsyncSSH:
        Error = _FakeSFTPError

    class _FakeSFTPClient:
        def __init__(self) -> None:
            self.existing_dirs: set[str] = {"/var", "/var/data"}
            self.created: list[str] = []

        async def __aenter__(self) -> "_FakeSFTPClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

        async def mkdir(self, path: str) -> None:
            if path in self.existing_dirs:
                raise _FakeSFTPError(f"File exists: {path}")
            self.existing_dirs.add(path)
            self.created.append(path)

        async def isdir(self, path: str) -> bool:
            return path in self.existing_dirs

    fake_sftp = _FakeSFTPClient()
    fake_conn = MagicMock()
    fake_conn.start_sftp_client = MagicMock(return_value=fake_sftp)

    fake_transport = MagicMock()
    fake_transport.config = ConnectionConfig(transport="ssh", host="10.0.0.5")
    fake_transport._conn = fake_conn

    adapter = SFTPClientAdapter(fake_transport)

    await adapter.mkdir(_FakeAsyncSSH, "/var/data", parents=False, exist_ok=True)

    with pytest.raises(UniconnConnectionError, match="SFTP mkdir failed"):
        await adapter.mkdir(_FakeAsyncSSH, "/var/data", parents=False, exist_ok=False)

    await adapter.mkdir(_FakeAsyncSSH, "/var/data/app/releases", parents=True, exist_ok=True)
    assert "/var/data/app" in fake_sftp.created
    assert "/var/data/app/releases" in fake_sftp.created


