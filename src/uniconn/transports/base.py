# src/uniconn/transports/base.py
"""Базовые абстракции и Capability-протоколы транспортов (Interface Segregation Principle)."""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import inspect
import os
import shlex
import signal
import subprocess
import sys
import uuid
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, Self, TypedDict, TypeVar, runtime_checkable

from .._utils import IncrementalUTF8Decoder
from ..config.models import ConnectionConfig
from ..exceptions import CapabilityNotSupportedError
from ..result import Result

if TYPE_CHECKING:
    from .network.base import StructuredNetworkTransport as StructuredNetworkTransport

CapT = TypeVar("CapT")


class FileStat(TypedDict, total=False):
    """Типизированный словарь метаданных файла, возвращаемый методом ``stat()``."""

    size: int
    uid: int | None
    gid: int | None
    permissions: str | None
    mode: int | None
    atime: float | None
    mtime: float | None
    is_file: bool
    is_dir: bool
    is_symlink: bool


class ShellStdinProtocol(Protocol):
    """Протокол входного потока (stdin) процесса интерактивной оболочки."""

    def write(self, data: Any) -> Any:
        """Записать данные в поток ввода оболочки."""
        ...

    async def drain(self) -> None:
        """Дождаться сброса буфера записи."""
        ...


class ShellStdoutProtocol(Protocol):
    """Протокол выходного потока (stdout) процесса интерактивной оболочки."""

    async def read(self, n: int = -1) -> Any:
        """Прочитать порцию данных из потока вывода оболочки."""
        ...


@runtime_checkable
class ShellProcessProtocol(Protocol):
    """Структурный протокол процесса интерактивной PTY-оболочки."""

    stdin: ShellStdinProtocol
    stdout: ShellStdoutProtocol

    def change_terminal_size(self, width: int, height: int) -> Any:
        """Изменить размер терминала PTY."""
        ...

    def close(self) -> Any:
        """Закрыть процесс оболочки."""
        ...

    def is_closing(self) -> bool:
        """Проверить, закрывается ли процесс оболочки."""
        ...


@runtime_checkable
class CommandTransport(Protocol):
    """Базовый протокол транспорта, поддерживающего выполнение команд и потоковый вывод."""

    @property
    def name(self) -> str:
        """Название транспорта."""
        ...

    @property
    def is_connected(self) -> bool:
        """Статус подключения."""
        ...

    async def connect(self) -> None:
        """Установить подключение."""
        ...

    async def disconnect(self) -> None:
        """Закрыть подключение."""
        ...

    async def run(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Result:
        """Выполнить команду и вернуть ``Result``."""
        ...

    def stream(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Потоковое чтение вывода команды."""
        ...

    async def ping(self, timeout: float | None = None) -> bool:
        """Проверить доступность транспорта."""
        ...


@runtime_checkable
class FileCapableTransport(Protocol):
    """Протокол транспорта с поддержкой файловых и SFTP-операций."""

    async def upload(self, local_path: str, remote_path: str, **kwargs: Any) -> None:
        """Загрузить файл или директорию на хост."""
        ...

    async def download(self, remote_path: str, local_path: str, **kwargs: Any) -> None:
        """Скачать файл или директорию с хоста."""
        ...

    async def read_file(self, remote_path: str) -> bytes:
        """Прочитать файл в память."""
        ...

    async def write_file(
        self,
        remote_path: str,
        data: bytes,
        mode: int | None = None,
    ) -> None:
        """Записать байты в файл на хосте."""
        ...

    async def chmod(self, remote_path: str, mode: int) -> None:
        """Изменить права доступа к файлу."""
        ...

    async def stat(self, remote_path: str) -> FileStat:
        """Получить метаданные файла."""
        ...

    async def listdir(self, remote_path: str = ".") -> list[str]:
        """Получить список элементов директории."""
        ...

    async def remove_file(self, remote_path: str) -> None:
        """Удалить файл на хосте."""
        ...

    async def exists(self, remote_path: str) -> bool:
        """Проверить существование пути."""
        ...

    async def mkdir(
        self,
        remote_path: str,
        parents: bool = True,
        exist_ok: bool = True,
        mode: int | None = None,
    ) -> None:
        """Создать директорию."""
        ...


@runtime_checkable
class ShellCapableTransport(Protocol):
    """Протокол транспорта с поддержкой интерактивной PTY/shell-сессии."""

    async def open_shell(
        self,
        term_type: str = "xterm",
        term_size: tuple[int, int] = (80, 24),
        **kwargs: Any,
    ) -> Any:
        """Открыть интерактивный процесс оболочки."""
        ...


@runtime_checkable
class TunnelCapableTransport(Protocol):
    """Протокол транспорта с поддержкой сетевого проброса портов (Local/Remote Forwarding)."""

    def forward_local_port(
        self,
        remote_host: str = "127.0.0.1",
        remote_port: int = 80,
        local_host: str = "127.0.0.1",
        local_port: int = 0,
    ) -> AbstractAsyncContextManager[int]:
        """Открыть прямой проброс порта."""
        ...

    def forward_remote_port(
        self,
        remote_host: str = "127.0.0.1",
        remote_port: int = 0,
        local_host: str = "127.0.0.1",
        local_port: int = 80,
    ) -> AbstractAsyncContextManager[int]:
        """Открыть обратный проброс порта."""
        ...


_PROTOCOL_PRIMARY_METHODS: dict[type[Any], str] = {
    FileCapableTransport: "stat",
    ShellCapableTransport: "open_shell",
    TunnelCapableTransport: "forward_local_port",
}


def supports_capability(transport: Any, protocol: type[Any]) -> bool:
    """Проверить, поддерживает ли транспорт указанный протокол возможностей."""
    custom_check = getattr(type(transport), "_supports_capability", None)
    if callable(custom_check):
        return bool(custom_check(transport, protocol))
    if not isinstance(transport, protocol):
        return False
    primary_method = _PROTOCOL_PRIMARY_METHODS.get(protocol)
    if primary_method is not None and isinstance(transport, BaseTransport):
        cls_method = getattr(type(transport), primary_method, None)
        base_method = getattr(BaseTransport, primary_method, None)
        if cls_method is base_method:
            return False
    return True


def require_capability(
    transport: Any,
    protocol: type[CapT],
    capability_name: str,
) -> CapT:
    """Проверить поддержку протокола возможностей транспортом."""
    if not supports_capability(transport, protocol):
        cfg = getattr(transport, "config", None)
        host = getattr(cfg, "host", None)
        name = getattr(transport, "name", type(transport).__name__)
        raise CapabilityNotSupportedError(
            f"{capability_name} not supported for {name} transport",
            host=host,
        )
    return transport


class BaseTransport(ABC):
    """Базовый абстрактный класс для всех транспортов."""

    def __init__(self, config: ConnectionConfig) -> None:
        self.config = config
        self._connected = False

    @property
    @abstractmethod
    def name(self) -> str:
        """Название транспорта (ssh, local, telnet, serial, ipmi)."""

    @abstractmethod
    async def connect(self) -> None:
        """Установить подключение."""

    @abstractmethod
    async def disconnect(self) -> None:
        """Закрыть подключение."""

    @abstractmethod
    async def run(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Result:
        """Выполнить команду и вернуть результат."""

    @abstractmethod
    async def stream(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Потоковое выполнение с yield строк вывода."""
        raise CapabilityNotSupportedError(
            f"stream not supported for {self.name} transport",
            host=self.config.host,
        )
        yield ""  # pragma: no cover

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.disconnect()

    @property
    def is_connected(self) -> bool:
        """Установлено ли соединение."""
        return self._connected

    async def ping(self, timeout: float | None = None) -> bool:
        """Проверить живость подключения."""
        if not self._connected:
            return False
        try:
            result = await self.run("echo ping", timeout=timeout or 5.0)
            return result.ok
        except Exception:
            return False

    async def run_bytes(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> bytes:
        """Выполнить команду и вернуть сырой байтовый вывод (stdout)."""
        raise_on_error = bool(kwargs.pop("raise_on_error", False))
        result = await self.run(command, timeout=timeout, **kwargs)
        if raise_on_error:
            result.raise_for_status()
        return result.stdout.encode("utf-8")

    async def upload(
        self,
        local_path: str,
        remote_path: str,
        **kwargs: Any,
    ) -> None:
        """Загрузить файл на удалённый хост."""
        raise CapabilityNotSupportedError(
            f"Upload not supported for {self.name} transport",
            host=self.config.host,
        )

    async def download(
        self,
        remote_path: str,
        local_path: str,
        **kwargs: Any,
    ) -> None:
        """Скачать файл с удалённого хоста."""
        raise CapabilityNotSupportedError(
            f"Download not supported for {self.name} transport",
            host=self.config.host,
        )

    async def chmod(
        self,
        remote_path: str,
        mode: int,
    ) -> None:
        """Изменить права доступа к файлу."""
        raise CapabilityNotSupportedError(
            f"chmod not supported for {self.name} transport",
            host=self.config.host,
        )

    async def stat(
        self,
        remote_path: str,
    ) -> FileStat:
        """Получить информацию о файле."""
        raise CapabilityNotSupportedError(
            f"stat not supported for {self.name} transport",
            host=self.config.host,
        )

    async def listdir(
        self,
        remote_path: str = ".",
    ) -> list[str]:
        """Список файлов в директории."""
        raise CapabilityNotSupportedError(
            f"listdir not supported for {self.name} transport",
            host=self.config.host,
        )

    async def read_file(self, remote_path: str) -> bytes:
        """Прочитать содержимое файла в память (в виде ``bytes``)."""
        raise CapabilityNotSupportedError(
            f"read_file not supported for {self.name} transport",
            host=self.config.host,
        )

    async def iter_file_chunks(
        self,
        remote_path: str,
        chunk_size: int = 65536,
    ) -> AsyncIterator[bytes]:
        """Потоково читать содержимое файла чанками (fallback поверх ``read_file``)."""
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        data = await self.read_file(remote_path)
        for offset in range(0, len(data), chunk_size):
            yield data[offset : offset + chunk_size]

    async def write_file(
        self,
        remote_path: str,
        data: bytes,
        mode: int | None = None,
    ) -> None:
        """Записать байты из памяти в файл (с опциональной установкой прав ``mode``)."""
        raise CapabilityNotSupportedError(
            f"write_file not supported for {self.name} transport",
            host=self.config.host,
        )

    async def exists(self, remote_path: str) -> bool:
        """Проверить существование файла или директории на хосте."""
        res = await self.run(f"test -e {shlex.quote(remote_path)}")
        return res.ok

    async def mkdir(
        self,
        remote_path: str,
        parents: bool = True,
        exist_ok: bool = True,
        mode: int | None = None,
    ) -> None:
        """Создать директорию на хосте."""
        flags = "-p " if (parents or exist_ok) else ""
        res = await self.run(f"mkdir {flags}{shlex.quote(remote_path)}")
        res.raise_for_status()
        if mode is not None:
            chmod_res = await self.run(
                f"chmod {oct(mode)[2:]} {shlex.quote(remote_path)}"
            )
            chmod_res.raise_for_status()

    async def open_shell(
        self,
        term_type: str = "xterm",
        term_size: tuple[int, int] = (80, 24),
        **kwargs: Any,
    ) -> Any:
        """Открыть интерактивную PTY shell-сессию."""
        raise CapabilityNotSupportedError(
            f"open_shell not supported for {self.name} transport",
            host=self.config.host,
        )

    async def remove_file(self, remote_path: str) -> None:
        """Удалить файл на хосте."""
        raise CapabilityNotSupportedError(
            f"remove_file not supported for {self.name} transport",
            host=self.config.host,
        )

    def forward_local_port(
        self,
        remote_host: str = "127.0.0.1",
        remote_port: int = 80,
        local_host: str = "127.0.0.1",
        local_port: int = 0,
    ) -> AbstractAsyncContextManager[int]:
        """Открыть локальный проброс порта (SSH Local Port Forwarding)."""
        raise CapabilityNotSupportedError(
            f"forward_local_port not supported for {self.name} transport",
            host=self.config.host,
        )

    def forward_remote_port(
        self,
        remote_host: str = "127.0.0.1",
        remote_port: int = 0,
        local_host: str = "127.0.0.1",
        local_port: int = 80,
    ) -> AbstractAsyncContextManager[int]:
        """Открыть удалённый проброс порта (SSH Remote Port Forwarding)."""
        raise CapabilityNotSupportedError(
            f"forward_remote_port not supported for {self.name} transport",
            host=self.config.host,
        )


@contextlib.asynccontextmanager
async def _maybe_aclosing(stream: Any) -> AsyncIterator[None]:
    """Гарантировать вызов ``aclose()`` у асинхронного генератора при выходе или исключении."""
    try:
        yield
    finally:
        aclose = getattr(stream, "aclose", None)
        if callable(aclose):
            res = aclose()
            if inspect.isawaitable(res):
                await res


async def _iter_async_bytes(
    chunks: AsyncIterator[bytes] | Iterable[bytes],
) -> AsyncIterator[bytes]:
    """Унифицировать синхронный или асинхронный поток байтовых чанков в ``AsyncIterator``."""
    if isinstance(chunks, AsyncIterator):
        async with _maybe_aclosing(chunks):
            async for chunk in chunks:
                yield bytes(chunk)
    else:
        for chunk in chunks:
            yield bytes(chunk)


async def _iter_local_file_chunks(
    src: Path,
    chunk_size: int,
) -> AsyncIterator[bytes]:
    """Потоково читать локальный файл чанками в отдельном потоке с гарантированным закрытием."""
    fp = await asyncio.to_thread(src.open, "rb")
    try:
        while True:
            chunk = await asyncio.to_thread(fp.read, chunk_size)
            if not chunk:
                break
            yield chunk
    finally:
        with contextlib.suppress(OSError):
            await asyncio.to_thread(fp.close)


def _prepare_staged_path_sync(dst: Path) -> Path:
    dst.parent.mkdir(parents=True, exist_ok=True)
    return dst.parent / f".{dst.name}.part_{uuid.uuid4().hex[:8]}"


def _open_staged_writer_sync(dst: Path) -> tuple[Path, Any]:
    tmp_dst = _prepare_staged_path_sync(dst)
    return tmp_dst, tmp_dst.open("wb")


def _write_empty_atomic_sync(dst: Path) -> None:
    tmp_dst = _prepare_staged_path_sync(dst)
    try:
        tmp_dst.write_bytes(b"")
        os.replace(tmp_dst, dst)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_dst.unlink(missing_ok=True)
        raise


def _finalize_staged_writer_sync(fp: Any, tmp_dst: Path, dst: Path) -> None:
    fp.close()
    os.replace(tmp_dst, dst)


def _cleanup_staged_writer_sync(fp: Any, tmp_dst: Path | None) -> None:
    if fp is not None:
        with contextlib.suppress(Exception):
            fp.close()
    if tmp_dst is not None:
        with contextlib.suppress(OSError):
            tmp_dst.unlink(missing_ok=True)


async def _save_chunk_stream_to_file(
    dst: Path,
    chunk_stream: AsyncIterator[tuple[bytes, int | None]],
    *,
    progress_callback: Callable[[int, int], None] | None = None,
    empty_total: int = 0,
) -> None:
    """Атомарно записать поток ``(chunk, total_hint)`` во временный файл и заменить ``dst``."""
    transferred = 0
    saw_item = False
    tmp_dst: Path | None = None
    fp: Any = None
    try:
        async with _maybe_aclosing(chunk_stream):
            async for chunk, total_hint in chunk_stream:
                if not saw_item:
                    saw_item = True
                    tmp_dst, fp = await asyncio.to_thread(_open_staged_writer_sync, dst)
                if chunk:
                    await asyncio.to_thread(fp.write, chunk)
                    transferred += len(chunk)
                if callable(progress_callback):
                    progress_callback(
                        transferred,
                        total_hint if total_hint is not None else transferred,
                    )
        if not saw_item:
            await asyncio.to_thread(_write_empty_atomic_sync, dst)
            if callable(progress_callback):
                progress_callback(0, empty_total)
        elif fp is not None and tmp_dst is not None:
            await asyncio.to_thread(_finalize_staged_writer_sync, fp, tmp_dst, dst)
            fp = None
            tmp_dst = None
    finally:
        if fp is not None or tmp_dst is not None:
            await asyncio.to_thread(_cleanup_staged_writer_sync, fp, tmp_dst)


class _AsyncUTF8StdoutAdapter:
    """Адаптер потокового текстового чтения с инкрементальным UTF-8 декодированием."""

    def __init__(self, reader: Any) -> None:
        self._reader = reader
        self._utf8_decoder = IncrementalUTF8Decoder(errors="replace")

    async def read(self, n: int = 4096) -> str:
        chunk = await self._reader.read(n)
        if isinstance(chunk, (bytes, bytearray, memoryview)):
            return self._utf8_decoder.decode(chunk, final=(len(chunk) == 0))
        return chunk or ""


_WIN32_PROCESS_TREE_API: tuple[Any, type[Any]] | None = None


def subprocess_isolation_kwargs() -> dict[str, Any]:
    """Вернуть kwargs изоляции подпроцесса для безопасного завершения дерева процессов."""
    if sys.platform == "win32":
        return {
            "creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP,
        }
    return {"start_new_session": True}


def _get_win32_process_tree_api() -> tuple[Any, type[Any]]:
    """Инициализировать и закэшировать Win32 Toolhelp32 API с явными ``argtypes``/``restype`` (64-bit safe)."""
    if sys.platform != "win32":
        raise RuntimeError("_get_win32_process_tree_api is only supported on Windows")
    global _WIN32_PROCESS_TREE_API
    if _WIN32_PROCESS_TREE_API is not None:
        return _WIN32_PROCESS_TREE_API

    import ctypes
    from ctypes import wintypes

    class _ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    _WIN32_PROCESS_TREE_API = (kernel32, _ProcessEntry32W)
    return _WIN32_PROCESS_TREE_API


def _kill_process_tree_win32(pid: int) -> bool:
    """Завершить дерево процессов на Windows через Win32 Toolhelp32 snapshot (без запуска ``taskkill``)."""
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    th32cs_snapprocess = 0x00000002
    process_terminate = 0x0001
    invalid_handle = wintypes.HANDLE(-1).value
    own_pid = os.getpid()

    kernel32, entry_cls = _get_win32_process_tree_api()
    snap = kernel32.CreateToolhelp32Snapshot(th32cs_snapprocess, 0)
    if not snap or snap == invalid_handle:
        return False

    children_map: dict[int, list[int]] = {}
    try:
        entry = entry_cls()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            children_map.setdefault(int(entry.th32ParentProcessID), []).append(int(entry.th32ProcessID))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)

    # Обход потомков в BFS-порядке, затем завершение снизу вверх (сначала листья, затем корень).
    ordered: list[int] = []
    visited: set[int] = {pid}
    queue: deque[int] = deque([pid])
    while queue:
        cur = queue.popleft()
        ordered.append(cur)
        for child_pid in children_map.get(cur, ()):
            if child_pid not in visited and child_pid != own_pid:
                visited.add(child_pid)
                queue.append(child_pid)

    killed_root = False
    for target_pid in reversed(ordered):
        if target_pid == own_pid:
            continue
        handle = kernel32.OpenProcess(process_terminate, False, target_pid)
        if not handle:
            continue
        try:
            terminated = bool(kernel32.TerminateProcess(handle, 1))
            if target_pid == pid and terminated:
                killed_root = True
        finally:
            kernel32.CloseHandle(handle)
    return killed_root


def _kill_process_tree_posix(pid: int) -> bool:
    """Завершить группу процессов на POSIX, если процесс является лидером своей группы."""
    killpg = getattr(os, "killpg", None)
    getpgid = getattr(os, "getpgid", None)
    getpgrp = getattr(os, "getpgrp", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if killpg is None or getpgid is None or getpgrp is None or sigkill is None:
        return False
    try:
        pgid = getpgid(pid)
        if pgid == pid and pgid != getpgrp():
            killpg(pgid, sigkill)
            return True
    except (ProcessLookupError, PermissionError, OSError):
        return False
    return False


async def terminate_subprocess_on_abort(
    proc: Any,
    *,
    wait_timeout: float = 0.5,
    close_transport: bool = True,
) -> None:
    """Принудительно завершить asyncio-подпроцесс (включая дочернее дерево) при таймауте или отмене."""
    if proc is None:
        return
    try:
        if getattr(proc, "returncode", None) is None:
            pid = getattr(proc, "pid", None)
            tree_killed = False
            if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
                if sys.platform == "win32":
                    tree_killed = _kill_process_tree_win32(pid)
                else:
                    tree_killed = _kill_process_tree_posix(pid)
            if not tree_killed:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
            wait_fn = getattr(proc, "wait", None)
            if callable(wait_fn):
                with contextlib.suppress(
                    builtins.TimeoutError,
                    asyncio.CancelledError,
                    ProcessLookupError,
                    OSError,
                ):
                    wait_res = wait_fn()
                    if inspect.isawaitable(wait_res):
                        await asyncio.wait_for(wait_res, timeout=wait_timeout)
    finally:
        if close_transport:
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                with contextlib.suppress(Exception):
                    transport.close()


__all__ = [
    "BaseTransport",
    "CommandTransport",
    "FileCapableTransport",
    "FileStat",
    "ShellCapableTransport",
    "ShellProcessProtocol",
    "ShellStdinProtocol",
    "ShellStdoutProtocol",
    "StructuredNetworkTransport",
    "TunnelCapableTransport",
    "require_capability",
    "supports_capability",
]


def __getattr__(name: str) -> Any:
    if name == "StructuredNetworkTransport":
        from .network.base import StructuredNetworkTransport

        return StructuredNetworkTransport
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals().keys(), *__all__})
