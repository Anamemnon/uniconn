# src/uniconn/transports/_winrm.py
"""WinRM / WS-Management транспорт (winrm:// и wsman://) на базе pywinrm."""

from __future__ import annotations

import asyncio
import base64
import builtins
import json
import posixpath
import threading
from collections.abc import AsyncIterator, Callable, Iterable
from pathlib import Path
from typing import Any, Literal

from ..config.models import ConnectionConfig
from ..core._shell_quoting import parse_bool, ps_quote
from ..core.resilience import LoopBoundResource
from ..exceptions import (
    AuthenticationError,
    ConfigurationError,
    ConnectionError,
    ExecutionError,
    FileTransferError,
    TimeoutError,
    UniconnError,
)
from ..result import Result
from ._winrm_shell import (
    _WinRMShellMixin,
    build_powershell_encoded_command,
    clean_clixml_stderr,
)
from .base import (
    BaseTransport,
    FileStat,
    _iter_async_bytes,
    _iter_local_file_chunks,
    _save_chunk_stream_to_file,
)

try:
    import winrm  # type: ignore[import-untyped]
    from winrm.exceptions import (  # type: ignore[import-untyped]
        InvalidCredentialsError,
        WinRMError,
        WinRMOperationTimeoutError,
        WinRMTransportError,
    )
    from winrm.protocol import Protocol as WinRMProtocol  # type: ignore[import-untyped]
except ImportError:
    winrm = None
    WinRMProtocol = None
    InvalidCredentialsError = None
    WinRMError = None
    WinRMOperationTimeoutError = None
    WinRMTransportError = None

WINRM_CHUNK_SIZE = 5000  # Keep UTF-16LE Base64 -EncodedCommand safely below 32,767 chars
_ps_quote = ps_quote


def _join_win_or_posix(base: str, rel: str) -> str:
    """Аккуратно склеить базовый и относительный пути на удалённом Windows-хосте."""
    if "\\" in base or (len(base) >= 2 and base[1] == ":"):
        clean_base = base.rstrip("\\/")
        clean_rel = rel.lstrip("\\/").replace("/", "\\")
        return f"{clean_base}\\{clean_rel}" if clean_rel else clean_base
    clean_base = base.rstrip("/")
    clean_rel = rel.lstrip("/")
    return f"{clean_base}/{clean_rel}" if clean_rel else clean_base


class WinRMTransport(_WinRMShellMixin, BaseTransport):
    """Асинхронный транспорт WinRM / PowerShell Remoting (``winrm://`` и ``wsman://``)."""

    def __init__(self, config: ConnectionConfig) -> None:
        """Инициализировать WinRM транспорт из ``ConnectionConfig``."""
        if winrm is None:
            raise ImportError(
                "Для WinRM транспорта требуется библиотека pywinrm: "
                "pip install uniconn[winrm]"
            )
        super().__init__(config)

        opts = config.options
        host = config.host or "localhost"
        raw_auth = str(opts.get("transport") or opts.get("auth") or "ntlm").lower()
        self.auth_transport: str = raw_auth

        domain = opts.get("domain")
        raw_user = config.username
        if domain and raw_user and "\\" not in raw_user and "@" not in raw_user:
            self.username: str | None = f"{domain}\\{raw_user}"
        else:
            self.username = raw_user

        use_ssl = (
            parse_bool(opts.get("ssl"), default=False)
            or str(opts.get("scheme", "")).lower() == "https"
            or raw_auth == "ssl"
            or config.port == 5986
        )
        self.use_ssl: bool = use_ssl
        scheme = "https" if use_ssl else "http"
        port = config.port or (5986 if use_ssl else 5985)
        wsman_path = str(opts.get("path", "/wsman")).lstrip("/")
        self.endpoint: str = f"{scheme}://{host}:{port}/{wsman_path}"

        if "server_cert_validation" in opts:
            raw_cert = opts["server_cert_validation"]
            if isinstance(raw_cert, bool):
                self.server_cert_validation = "validate" if raw_cert else "ignore"
            else:
                self.server_cert_validation = str(raw_cert).lower()
        elif "verify_ssl" in opts:
            self.server_cert_validation = (
                "validate" if parse_bool(opts["verify_ssl"], default=True) else "ignore"
            )
        else:
            self.server_cert_validation = "validate"

        raw_shell = str(opts.get("shell", "ps")).lower()
        self.default_shell: Literal["ps", "cmd"] = (
            "cmd" if raw_shell in ("cmd", "cmd.exe") else "ps"
        )
        self._protocol: Any = None
        self._session: Any = None
        self._protocol_lock_holder: LoopBoundResource[asyncio.Lock] = LoopBoundResource(asyncio.Lock)
        self._sync_io_lock = threading.Lock()
        self._persistent_shell_enabled: bool = parse_bool(
            opts.get("persistent_shell"), default=True
        )
        raw_max_cmds = opts.get("max_commands_per_shell", 500)
        if isinstance(raw_max_cmds, bool) or not isinstance(raw_max_cmds, int | float | str):
            raise ConfigurationError(
                f"Invalid WinRM max_commands_per_shell value: {raw_max_cmds!r}"
            )
        try:
            self._max_commands_per_shell: int = max(1, int(raw_max_cmds))
        except (ValueError, TypeError) as exc:
            raise ConfigurationError(
                f"Invalid WinRM max_commands_per_shell value: {raw_max_cmds!r}"
            ) from exc
        self._persistent_shell_id: str | None = None
        self._persistent_shell_commands: int = 0

    @property
    def _protocol_lock(self) -> asyncio.Lock:
        return self._protocol_lock_holder.get()

    @property
    def name(self) -> str:
        """Название транспорта (``winrm`` или ``wsman``)."""
        if self.config.transport in ("winrm", "wsman"):
            return self.config.transport
        return "winrm"

    def _compute_timeouts(self, timeout: float | None = None) -> tuple[int, int]:
        """Рассчитать ``(operation_timeout_sec, read_timeout_sec)`` для ``pywinrm``."""
        opts = self.config.options
        base_timeout = (
            timeout
            if timeout is not None
            else float(opts.get("operation_timeout_sec") or self.config.timeout or 20.0)
        )
        op_sec = max(1, int(base_timeout))
        explicit_read = opts.get("read_timeout_sec")
        if explicit_read is not None and int(explicit_read) > op_sec:
            read_sec = int(explicit_read)
        else:
            read_sec = op_sec + max(5, int(op_sec * 0.25))
        return op_sec, read_sec

    def _build_protocol(self, timeout: float | None = None) -> Any:
        """Создать экземпляр ``winrm.protocol.Protocol`` с текущими настройками."""
        if winrm is None:
            raise ImportError(
                "Для WinRM транспорта требуется библиотека pywinrm: "
                "pip install uniconn[winrm]"
            )
        proto_cls = getattr(winrm, "Protocol", None) or WinRMProtocol
        if proto_cls is None:
            raise ImportError(
                "Для WinRM транспорта требуется библиотека pywinrm: "
                "pip install uniconn[winrm]"
            )
        op_sec, read_sec = self._compute_timeouts(timeout)
        password_str = (
            self.config.password.get_secret_value()
            if self.config.password is not None
            else None
        )
        opts = self.config.options
        proto_kwargs: dict[str, Any] = {
            "endpoint": self.endpoint,
            "transport": self.auth_transport,
            "username": self.username,
            "password": password_str,
            "server_cert_validation": self.server_cert_validation,
            "operation_timeout_sec": op_sec,
            "read_timeout_sec": read_sec,
        }
        optional_keys = (
            "message_encryption",
            "ca_trust_path",
            "cert_pem",
            "cert_key_pem",
            "kerberos_delegation",
            "kerberos_hostname_override",
            "credssp_disable_tlsv1_2",
        )
        for key in optional_keys:
            if key in opts:
                proto_kwargs[key] = opts[key]

        return proto_cls(**proto_kwargs)

    def _map_exception(
        self,
        exc: BaseException,
        command: str | None = None,
    ) -> UniconnError:
        """Преобразовать исключения ``pywinrm`` и сокетов в иерархию ``UniconnError``."""
        if isinstance(exc, UniconnError):
            return exc

        msg = str(exc)
        msg_lower = msg.lower()
        auth_exc_types = tuple(
            t for t in (InvalidCredentialsError,) if t is not None
        )
        if (
            (auth_exc_types and isinstance(exc, auth_exc_types))
            or "401" in msg_lower
            or "403" in msg_lower
            or "credentials" in msg_lower
            or "unauthorized" in msg_lower
            or "authentication" in msg_lower
        ):
            return AuthenticationError(
                f"WinRM authentication failed on {self.config.host}: {msg}",
                command=command,
                host=self.config.host,
            )

        timeout_exc_types = tuple(
            t for t in (WinRMOperationTimeoutError, builtins.TimeoutError) if t is not None
        )
        if (
            (timeout_exc_types and isinstance(exc, timeout_exc_types))
            or "timed out" in msg_lower
            or "timeout" in msg_lower
        ):
            return TimeoutError(
                f"WinRM operation timed out on {self.config.host}: {msg}",
                command=command,
                host=self.config.host,
            )

        return ConnectionError(
            f"WinRM error on {self.config.host}: {msg}",
            command=command,
            host=self.config.host,
        )

    async def _run_ps_internal(
        self,
        ps_script: str,
        timeout: float | None = None,
    ) -> Result:
        """Внутренний вызов PowerShell-сниппета для файловых операций."""
        return await self.run(ps_script, timeout=timeout, shell="ps")

    async def exists(self, remote_path: str) -> bool:
        """Проверить существование файла или директории на удалённом Windows-хосте."""
        q_path = _ps_quote(remote_path)
        script = f"if (Test-Path -LiteralPath {q_path} -Force) {{ exit 0 }} else {{ exit 1 }}"
        res = await self._run_ps_internal(script)
        return res.ok

    async def stat(self, remote_path: str) -> FileStat:
        """Получить метаданные файла или директории (``FileStat``) через ``Get-Item``."""
        q_path = _ps_quote(remote_path)
        script = (
            f"$item = Get-Item -LiteralPath {q_path} -Force -ErrorAction SilentlyContinue; "
            "if ($null -eq $item) { exit 2 }; "
            "$isDir = [bool]$item.PSIsContainer; "
            "$isLink = [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint); "
            "$size = if ($isDir) { 0 } else { [int64]$item.Length }; "
            "$ro = if (-not $isDir -and $item.IsReadOnly) { $true } else { $false }; "
            "$mtime = [DateTimeOffset]::new($item.LastWriteTimeUtc).ToUnixTimeMilliseconds() / 1000.0; "
            "$atime = [DateTimeOffset]::new($item.LastAccessTimeUtc).ToUnixTimeMilliseconds() / 1000.0; "
            "@{ size=$size; is_dir=$isDir; is_file=(-not $isDir); is_symlink=$isLink; "
            "readonly=$ro; mtime=$mtime; atime=$atime } | ConvertTo-Json -Compress"
        )
        res = await self._run_ps_internal(script)
        if not res.ok or not res.stdout.strip():
            raise FileNotFoundError(f"Remote path does not exist: {remote_path}")

        try:
            info = json.loads(res.stdout.strip())
        except ValueError as exc:
            raise FileTransferError(
                f"Failed to parse stat metadata for {remote_path}: {res.stdout!r}",
                host=self.config.host,
            ) from exc

        is_dir = bool(info.get("is_dir", False))
        is_ro = bool(info.get("readonly", False))
        mode = 0o755 if is_dir else (0o444 if is_ro else 0o644)
        return FileStat(
            size=int(info.get("size", 0)),
            uid=None,
            gid=None,
            permissions=oct(mode)[2:],
            mode=mode,
            atime=float(info.get("atime", 0.0)),
            mtime=float(info.get("mtime", 0.0)),
            is_file=bool(info.get("is_file", not is_dir)),
            is_dir=is_dir,
            is_symlink=bool(info.get("is_symlink", False)),
        )

    async def listdir(self, remote_path: str = ".") -> list[str]:
        """Получить список имён файлов и папок в директории через ``Get-ChildItem``."""
        q_path = _ps_quote(remote_path)
        script = (
            f"if (-not (Test-Path -LiteralPath {q_path} -Force)) {{ exit 2 }}; "
            f"$items = @(Get-ChildItem -LiteralPath {q_path} -Force -Name -ErrorAction Stop); "
            "ConvertTo-Json -InputObject $items -Compress"
        )
        res = await self._run_ps_internal(script)
        if not res.ok:
            raise FileNotFoundError(f"Remote directory does not exist: {remote_path}")

        raw = res.stdout.strip()
        if not raw or raw == "null":
            return []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x) for x in parsed if x is not None]
            if isinstance(parsed, str):
                return [parsed]
        except ValueError:
            pass
        return [line.strip() for line in raw.splitlines() if line.strip()]

    async def mkdir(
        self,
        remote_path: str,
        parents: bool = True,
        exist_ok: bool = True,
        mode: int | None = None,
    ) -> None:
        """Создать директорию на Windows-хосте через ``New-Item -ItemType Directory``."""
        del parents
        q_path = _ps_quote(remote_path)
        if not exist_ok:
            script = (
                f"if (Test-Path -LiteralPath {q_path} -Force) {{ exit 17 }}; "
                f"New-Item -ItemType Directory -Path {q_path} -Force -ErrorAction Stop | Out-Null"
            )
        else:
            script = (
                f"if (-not (Test-Path -LiteralPath {q_path} -Force)) {{ "
                f"New-Item -ItemType Directory -Path {q_path} -Force -ErrorAction Stop | Out-Null }}"
            )
        res = await self._run_ps_internal(script)
        if not res.ok:
            raise ExecutionError(
                res.stderr.strip() or f"Failed to create directory {remote_path}",
                command=res.command,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                host=self.config.host,
            )
        if mode is not None:
            await self.chmod(remote_path, mode)

    async def remove_file(self, remote_path: str) -> None:
        """Удалить файл или директорию на Windows-хосте."""
        q_path = _ps_quote(remote_path)
        script = (
            f"if (Test-Path -LiteralPath {q_path} -Force) {{ "
            f"Remove-Item -LiteralPath {q_path} -Force -Recurse -ErrorAction Stop }}"
        )
        res = await self._run_ps_internal(script)
        if not res.ok:
            raise ExecutionError(
                res.stderr.strip() or f"Failed to remove {remote_path}",
                command=res.command,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                host=self.config.host,
            )

    async def chmod(self, remote_path: str, mode: int) -> None:
        """Установить или снять атрибут ``IsReadOnly`` в зависимости от бита записи владельца ``0o200``."""
        q_path = _ps_quote(remote_path)
        readonly_literal = "$false" if (mode & 0o200) else "$true"
        script = (
            f"$item = Get-Item -LiteralPath {q_path} -Force -ErrorAction Stop; "
            f"if (-not $item.PSIsContainer) {{ $item.IsReadOnly = {readonly_literal} }}"
        )
        res = await self._run_ps_internal(script)
        if not res.ok:
            raise ExecutionError(
                res.stderr.strip() or f"Failed to chmod {remote_path}",
                command=res.command,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                host=self.config.host,
            )

    async def _iter_file_chunks_with_total(
        self,
        remote_path: str,
        chunk_size: int = WINRM_CHUNK_SIZE,
    ) -> AsyncIterator[tuple[bytes, int]]:
        """Потоково читать файл с Windows-хоста чанками Base64, возвращая ``(chunk, total_size)``."""
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        eff_chunk = min(int(chunk_size), WINRM_CHUNK_SIZE)
        q_path = _ps_quote(remote_path)
        offset = 0

        while True:
            script = (
                f"$item = Get-Item -LiteralPath {q_path} -Force -ErrorAction SilentlyContinue; "
                "if ($null -eq $item -or $item.PSIsContainer) { exit 2 }; "
                "$fs = [System.IO.File]::OpenRead($item.FullName); "
                "try { "
                "$len = [int64]$fs.Length; "
                f"if ($len -le 0 -or {offset} -ge $len) {{ Write-Output \"$len|\"; exit 0 }}; "
                f"$null = $fs.Seek({offset}, [System.IO.SeekOrigin]::Begin); "
                f"$buf = New-Object byte[] {eff_chunk}; "
                "$read = $fs.Read($buf, 0, $buf.Length); "
                "if ($read -gt 0) { "
                "$b64 = [Convert]::ToBase64String($buf, 0, $read); "
                'Write-Output "$len|$b64" '
                '} else { Write-Output "$len|" } '
                "} finally { $fs.Dispose() }"
            )
            res = await self._run_ps_internal(script)
            if not res.ok:
                if res.exit_code == 2:
                    raise FileNotFoundError(f"Remote file not found: {remote_path}")
                raise FileTransferError(
                    res.stderr.strip() or f"Failed to read remote file {remote_path}",
                    command=res.command,
                    exit_code=res.exit_code,
                    stdout=res.stdout,
                    stderr=res.stderr,
                    host=self.config.host,
                )

            raw_out = res.stdout.strip()
            total_size = -1
            if "|" in raw_out:
                size_part, b64_part = raw_out.split("|", 1)
                try:
                    total_size = int(size_part.strip())
                except ValueError as exc:
                    raise FileTransferError(
                        f"Unexpected WinRM chunk header for {remote_path}: {size_part!r}",
                        host=self.config.host,
                    ) from exc
                b64_str = "".join(b64_part.split())
            else:
                b64_str = "".join(raw_out.split())

            if not b64_str:
                if offset == 0:
                    yield b"", (0 if total_size < 0 else total_size)
                break

            try:
                chunk = base64.b64decode(b64_str)
            except Exception as exc:
                raise FileTransferError(
                    f"Failed to decode Base64 payload for {remote_path}: {exc}",
                    host=self.config.host,
                ) from exc

            if not chunk:
                if offset == 0:
                    yield b"", (0 if total_size < 0 else total_size)
                break

            offset += len(chunk)
            known_total = total_size if total_size >= 0 else offset
            yield chunk, known_total

            if total_size >= 0 and offset >= total_size:
                break
            if total_size < 0 and len(chunk) < eff_chunk:
                break

    async def iter_file_chunks(
        self,
        remote_path: str,
        chunk_size: int = WINRM_CHUNK_SIZE,
    ) -> AsyncIterator[bytes]:
        """Потоково читать бинарное содержимое файла с Windows-хоста чанками Base64."""
        async for chunk, _ in self._iter_file_chunks_with_total(
            remote_path, chunk_size=chunk_size
        ):
            if chunk:
                yield chunk

    async def read_file(self, remote_path: str) -> bytes:
        """Прочитать бинарное содержимое файла с Windows-хоста (потоковыми чанками Base64)."""
        chunks: list[bytes] = []
        async for chunk in self.iter_file_chunks(remote_path):
            chunks.append(chunk)
        return b"".join(chunks)

    async def _write_chunk_payload(
        self,
        remote_path: str,
        chunk: bytes,
        *,
        idx: int,
        error_context: str = "",
    ) -> None:
        """Отправить один Base64-чанк на Windows-хост (создание при ``idx == 0`` или append)."""
        q_path = _ps_quote(remote_path)
        b64_chunk = base64.b64encode(chunk).decode("ascii")
        resolve_expr = (
            "$p = [System.IO.Path]::GetFullPath("
            f"[System.IO.Path]::Combine((Get-Location).Path, {q_path})); "
        )
        if idx == 0:
            script = (
                resolve_expr
                + "$parent = [System.IO.Path]::GetDirectoryName($p); "
                "if ($parent -and -not [System.IO.Directory]::Exists($parent)) { "
                "[System.IO.Directory]::CreateDirectory($parent) | Out-Null }; "
                f"$bytes = [Convert]::FromBase64String('{b64_chunk}'); "
                "[System.IO.File]::WriteAllBytes($p, $bytes)"
            )
        else:
            script = (
                resolve_expr
                + f"$bytes = [Convert]::FromBase64String('{b64_chunk}'); "
                "$fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write); "
                "try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Close() }"
            )
        res = await self._run_ps_internal(script)
        if not res.ok:
            default_err = error_context or f"Failed to write chunk {idx} to {remote_path}"
            raise FileTransferError(
                res.stderr.strip() or default_err,
                command=res.command,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                host=self.config.host,
            )

    async def _write_stream_chunked(
        self,
        remote_path: str,
        chunk_stream: AsyncIterator[bytes] | Iterable[bytes],
        *,
        total_size: int | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
        error_context: str = "",
    ) -> None:
        """Записать поток байтовых чанков на Windows-хост без полной буферизации в памяти."""
        transferred = 0
        idx = 0
        wrote_any = False

        async for chunk in _iter_async_bytes(chunk_stream):
            if not chunk and wrote_any:
                continue
            await self._write_chunk_payload(
                remote_path, chunk, idx=idx, error_context=error_context
            )
            wrote_any = True
            idx += 1
            transferred += len(chunk)
            if progress_callback is not None:
                progress_callback(
                    transferred, total_size if total_size is not None else transferred
                )

        if not wrote_any:
            await self._write_chunk_payload(
                remote_path, b"", idx=0, error_context=error_context
            )
            if progress_callback is not None:
                progress_callback(0, total_size if total_size is not None else 0)

    async def _write_bytes_chunked(
        self,
        remote_path: str,
        data: bytes,
        *,
        progress_callback: Callable[[int, int], None] | None = None,
        error_context: str = "",
    ) -> None:
        """Записать массив байтов в файл на Windows-хосте порциями Base64 по ``WINRM_CHUNK_SIZE``."""
        payload = bytes(data)
        total = len(payload)
        chunks: Iterable[bytes] = (
            (payload[i : i + WINRM_CHUNK_SIZE] for i in range(0, total, WINRM_CHUNK_SIZE))
            if payload
            else (b"",)
        )
        await self._write_stream_chunked(
            remote_path,
            chunks,
            total_size=total,
            progress_callback=progress_callback,
            error_context=error_context,
        )

    async def write_file(
        self,
        remote_path: str,
        data: bytes,
        mode: int | None = None,
    ) -> None:
        """Записать байты в файл на Windows-хосте чанками Base64."""
        await self._write_bytes_chunked(remote_path, data)
        if mode is not None:
            await self.chmod(remote_path, mode)

    async def _upload_impl(
        self,
        local_path: str,
        remote_path: str,
        *,
        recurse: bool,
        progress_cb: Callable[[int, int], None] | None,
        visited: set[Path],
    ) -> None:
        src = Path(local_path)
        exists = await asyncio.to_thread(src.exists)
        if not exists:
            raise FileNotFoundError(f"Local path not found: {local_path}")

        if await asyncio.to_thread(src.is_dir):
            if not recurse:
                raise FileTransferError(
                    f"Cannot upload directory {local_path} without recurse=True",
                    host=self.config.host,
                )
            resolved = await asyncio.to_thread(src.resolve)
            if resolved in visited:
                return
            visited.add(resolved)
            try:
                await self.mkdir(remote_path, parents=True, exist_ok=True)
                items = await asyncio.to_thread(lambda: sorted(src.iterdir()))
                for item in items:
                    child_remote = _join_win_or_posix(remote_path, item.name)
                    await self._upload_impl(
                        str(item),
                        child_remote,
                        recurse=True,
                        progress_cb=progress_cb,
                        visited=visited,
                    )
            finally:
                visited.discard(resolved)
            return

        total_size = int((await asyncio.to_thread(src.stat)).st_size)
        await self._write_stream_chunked(
            remote_path,
            _iter_local_file_chunks(src, WINRM_CHUNK_SIZE),
            total_size=total_size,
            progress_callback=progress_cb,
            error_context=f"Failed to upload {local_path} -> {remote_path}",
        )

    async def upload(
        self,
        local_path: str,
        remote_path: str,
        **kwargs: Any,
    ) -> None:
        """Потоково загрузить локальный файл или директорию на Windows-хост."""
        recurse = bool(kwargs.get("recurse", False))
        progress_cb: Callable[[int, int], None] | None = kwargs.get("progress_callback")
        await self._upload_impl(
            local_path,
            remote_path,
            recurse=recurse,
            progress_cb=progress_cb,
            visited=set(),
        )

    async def _download_impl(
        self,
        remote_path: str,
        local_path: str,
        *,
        recurse: bool,
        progress_cb: Callable[[int, int], None] | None,
        visited: set[str],
    ) -> None:
        info = await self.stat(remote_path)
        dst = Path(local_path)

        if info.get("is_dir"):
            if not recurse:
                raise FileTransferError(
                    f"Cannot download remote directory {remote_path} without recurse=True",
                    host=self.config.host,
                )
            if info.get("is_symlink"):
                return
            norm_remote = remote_path.replace("\\", "/").rstrip("/").casefold() or "/"
            if norm_remote in visited:
                return
            visited.add(norm_remote)
            try:
                await asyncio.to_thread(dst.mkdir, parents=True, exist_ok=True)
                entries = await self.listdir(remote_path)
                for name in entries:
                    if name in (".", ".."):
                        continue
                    child_remote = _join_win_or_posix(remote_path, name)
                    child_local = dst / posixpath.basename(name.replace("\\", "/"))
                    await self._download_impl(
                        child_remote,
                        str(child_local),
                        recurse=True,
                        progress_cb=progress_cb,
                        visited=visited,
                    )
            finally:
                visited.discard(norm_remote)
            return

        await _save_chunk_stream_to_file(
            dst,
            self._iter_file_chunks_with_total(remote_path),
            progress_callback=progress_cb,
        )

    async def download(
        self,
        remote_path: str,
        local_path: str,
        **kwargs: Any,
    ) -> None:
        """Потоково скачать файл или директорию с Windows-хоста."""
        recurse = bool(kwargs.get("recurse", False))
        progress_cb: Callable[[int, int], None] | None = kwargs.get("progress_callback")
        await self._download_impl(
            remote_path,
            local_path,
            recurse=recurse,
            progress_cb=progress_cb,
            visited=set(),
        )


__all__ = [
    "WINRM_CHUNK_SIZE",
    "WinRMTransport",
    "build_powershell_encoded_command",
    "clean_clixml_stderr",
]
