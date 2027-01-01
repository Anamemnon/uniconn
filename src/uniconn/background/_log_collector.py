# src/uniconn/background/_log_collector.py
from __future__ import annotations

import base64
import logging
import shlex
from typing import Any

from .._utils import IncrementalUTF8Decoder
from ..core.connection import Connection
from ._backends import WindowsJobBackend, is_windows_background_conn
from ._session import BackgroundSession

logger = logging.getLogger(__name__)


class BackgroundLogCollector:
    """Порционное чтение логов фоновых сессий без постоянного SSH-канала.

    Хранит смещение (в байтах) для каждой сессии и при очередном опросе
    читает только новые данные через ``tail -c +{offset + 1}`` (в ``tail -c +N``
    нумерация байтов начинается с 1).
    """

    def __init__(
        self,
        connection: Connection,
        logger: logging.Logger | None = None,
        *,
        sudo: bool = False,
        sudo_user: str | None = None,
        binary_safe: bool = False,
        max_chunk_bytes: int = 1024 * 1024,
        prefer_sftp: bool = False,
    ):
        self._connection = connection
        self._logger = logger or logging.getLogger(__name__)
        self._sudo = sudo
        self._sudo_user = sudo_user
        self._binary_safe = binary_safe
        self._max_chunk_bytes = max(4096, int(max_chunk_bytes))
        self._prefer_sftp = prefer_sftp
        self._offsets: dict[str, int] = {}
        self._decoders: dict[str, IncrementalUTF8Decoder] = {}
        self._stat_flavor: str | None = None

    def get_offset(self, session_id: str) -> int:
        """Текущее смещение в байтах для сессии (0, если ещё не читалась)."""
        return self._offsets.get(session_id, 0)

    def reset_offset(self, session_id: str) -> None:
        """Сбросить смещение и UTF-8 декодер для сессии в 0."""
        self._offsets.pop(session_id, None)
        self._decoders.pop(session_id, None)

    def flush_partial(self, session_id: str) -> list[str]:
        """Сбросить накопленные байты инкрементального UTF-8 декодера в конце опроса."""
        dec = self._decoders.get(session_id)
        if dec is None:
            return []
        tail = dec.decode(b"", final=True)
        dec.reset()
        return tail.splitlines(keepends=True) if tail else []

    async def _run_cmd(self, cmd: str) -> Any:
        if self._sudo:
            kw: dict[str, object] = {"sudo": True}
            if self._sudo_user is not None:
                kw["sudo_user"] = self._sudo_user
            return await self._connection.run(cmd, **kw)  # type: ignore[arg-type]
        return await self._connection.run(cmd)

    def _decode_chunk(self, session_id: str, raw_bytes: bytes) -> str:
        dec = self._decoders.get(session_id)
        if dec is None:
            dec = IncrementalUTF8Decoder()
            self._decoders[session_id] = dec
        return dec.decode(raw_bytes)

    @staticmethod
    def _is_unsupported_stat_flag(stderr: str) -> bool:
        low = (stderr or "").lower()
        return any(
            marker in low
            for marker in (
                "illegal option",
                "invalid option",
                "unrecognized option",
                "usage: stat",
                "stat: not found",
            )
        )

    async def _probe_posix_size(self, quoted_path: str) -> int | None:
        """Узнать размер POSIX-файла с кешируемым fallback (GNU stat -> BSD stat -> wc -c)."""
        flavor = self._stat_flavor
        if flavor in (None, "gnu"):
            res = await self._run_cmd(f"stat -c %s {quoted_path}")
            if res.ok:
                try:
                    self._stat_flavor = "gnu"
                    return int(res.stdout.strip())
                except ValueError:
                    return None
            if flavor == "gnu" or not self._is_unsupported_stat_flag(res.stderr):
                return None

        if flavor in (None, "bsd"):
            res_bsd = await self._run_cmd(f"stat -f %z {quoted_path}")
            if res_bsd.ok:
                try:
                    self._stat_flavor = "bsd"
                    return int(res_bsd.stdout.strip())
                except ValueError:
                    return None

        res_wc = await self._run_cmd(f"wc -c < {quoted_path}")
        if res_wc.ok:
            try:
                self._stat_flavor = "wc"
                return int(res_wc.stdout.strip())
            except ValueError:
                return None
        return None

    def _handle_truncation(self, session_id: str, size: int, offset: int) -> int:
        """Сбросить смещение и декодер при ротации/обрезке удалённого файла."""
        if size < offset:
            self._offsets[session_id] = 0
            self._decoders.pop(session_id, None)
            return 0
        return offset

    def _consume_base64_chunk(
        self, session_id: str, offset: int, raw_b64: str
    ) -> tuple[list[str], int]:
        """Декодировать base64-порцию байтов в строки и обновить байтовое смещение."""
        b64_txt = "".join(raw_b64.split())
        if not b64_txt:
            return [], offset
        try:
            raw_bytes = base64.b64decode(b64_txt, validate=True)
        except ValueError:
            return [], offset
        text = self._decode_chunk(session_id, raw_bytes)
        new_offset = offset + len(raw_bytes)
        self._offsets[session_id] = new_offset
        return text.splitlines(keepends=True), new_offset

    async def _try_read_sftp_chunk(
        self, session_id: str, remote_path: str, offset: int
    ) -> tuple[bytes, int] | None:
        """Попытаться прочитать новую порцию файла по SFTP seek+read (при ``prefer_sftp=True``)."""
        if not self._prefer_sftp or self._sudo:
            return None
        tr = getattr(self._connection, "transport", None)
        sftp_adapter = getattr(tr, "_sftp", None)
        if (
            sftp_adapter is None
            or type(tr).__name__ == "ReplayTransport"
            or (type(tr).__name__ == "SSHTransport" and not getattr(tr, "is_connected", True))
        ):
            return None
        try:
            from ..transports._ssh import asyncssh

            if asyncssh is None:
                return None
            sftp = await sftp_adapter._get_sftp(asyncssh)
            attrs = await sftp.stat(remote_path)
            size = int(getattr(attrs, "size", 0) or 0)
            offset = self._handle_truncation(session_id, size, offset)
            if size == offset:
                return b"", offset
            take = min(size - offset, self._max_chunk_bytes)
            async with sftp.open(remote_path, "rb") as f:
                if offset > 0:
                    await f.seek(offset)
                raw = await f.read(take)
            data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
            return data, offset + len(data)
        except Exception as exc:
            self._logger.debug("SFTP chunk read failed for %s: %s", remote_path, exc)
            return None

    def _is_windows_session(self, session: BackgroundSession) -> bool:
        """Проверить, относится ли сессия к WindowsJobBackend или Windows-хосту."""
        b_name = getattr(session, "backend_name", None)
        if isinstance(b_name, str) and b_name == "windows_job":
            return True
        return is_windows_background_conn(self._connection)

    async def _read_windows_chunk(
        self, session: BackgroundSession, offset: int
    ) -> tuple[list[str], int]:
        """Прочитать новую порцию лога на Windows через PowerShell."""
        ps_path = WindowsJobBackend._ps_quote(session.remote_log_path)
        stat_cmd = (
            f"if (Test-Path -LiteralPath {ps_path}) "
            f"{{ (Get-Item -LiteralPath {ps_path}).Length }} else {{ exit 1 }}"
        )
        stat_result = await self._run_cmd(WindowsJobBackend._wrap_ps(stat_cmd))
        if not stat_result.ok:
            return [], offset
        try:
            size = int(stat_result.stdout.strip())
        except ValueError:
            return [], offset

        offset = self._handle_truncation(session.session_id, size, offset)
        if size == offset:
            return [], offset

        to_read = min(size - offset, self._max_chunk_bytes)
        use_base64 = self._binary_safe or (size - offset) > self._max_chunk_bytes
        if use_base64:
            body_ps = (
                f"$buf = New-Object byte[] {to_read}; "
                f"$r = $fs.Read($buf, 0, {to_read}); "
                "[Convert]::ToBase64String($buf, 0, $r)"
            )
        else:
            body_ps = (
                "$sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8); "
                "[Console]::Out.Write($sr.ReadToEnd())"
            )
        read_cmd = (
            f"$fs = [System.IO.File]::Open({ps_path}, [System.IO.FileMode]::Open, "
            "[System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite); "
            f"try {{ $null = $fs.Seek({offset}, [System.IO.SeekOrigin]::Begin); {body_ps} }} "
            "finally { $fs.Dispose() }"
        )
        tail_result = await self._run_cmd(WindowsJobBackend._wrap_ps(read_cmd))
        if not tail_result.ok:
            return [], offset
        if use_base64:
            return self._consume_base64_chunk(session.session_id, offset, tail_result.stdout)
        data = tail_result.stdout
        new_offset = offset + len(data.encode("utf-8"))
        self._offsets[session.session_id] = new_offset
        return data.splitlines(keepends=True), new_offset

    async def read_chunk(self, session: BackgroundSession) -> tuple[list[str], int]:
        """Прочитать новую порцию лога сессии с последнего смещения.

        Порядок действий:
        1. Узнать текущий размер файла (``stat -c %s {log}`` или ``Get-Item``).
        2. Если ``size <= offset`` (новых данных нет или файл ещё не создан) —
           вернуть ``([], offset)``.
        3. Прочитать новые байты (``tail -c +{offset + 1} {log}`` или ``FileStream``) и
           обновить сохранённое смещение до ``size``.

        Args:
            session: Сессия, лог которой нужно прочитать

        Returns:
            Кортеж ``(строки, новое_смещение)``

        """
        offset = self.get_offset(session.session_id)

        if self._is_windows_session(session):
            return await self._read_windows_chunk(session, offset)

        sftp_res = await self._try_read_sftp_chunk(
            session.session_id, session.remote_log_path, offset
        )
        if sftp_res is not None:
            raw_bytes, new_offset = sftp_res
            if not raw_bytes:
                return [], new_offset
            text = self._decode_chunk(session.session_id, raw_bytes)
            self._offsets[session.session_id] = new_offset
            return text.splitlines(keepends=True), new_offset

        quoted_path = shlex.quote(session.remote_log_path)
        size = await self._probe_posix_size(quoted_path)
        if size is None:
            return [], offset

        offset = self._handle_truncation(session.session_id, size, offset)
        if size == offset:
            return [], offset

        take = min(size - offset, self._max_chunk_bytes)
        if self._binary_safe:
            tail_result = await self._run_cmd(
                f"tail -c +{offset + 1} {quoted_path} | head -c {take} | base64"
            )
            if not tail_result.ok:
                return [], offset
            return self._consume_base64_chunk(session.session_id, offset, tail_result.stdout)

        # tail -c +N: 1-based смещение, поэтому передаём offset + 1
        cmd = (
            f"tail -c +{offset + 1} {quoted_path} | head -c {take}"
            if (size - offset) > self._max_chunk_bytes
            else f"tail -c +{offset + 1} {quoted_path}"
        )
        tail_result = await self._run_cmd(cmd)
        if not tail_result.ok:
            return [], offset

        data = tail_result.stdout
        new_offset = offset + len(data.encode("utf-8"))
        self._offsets[session.session_id] = new_offset
        return data.splitlines(keepends=True), new_offset

    async def read_all(self, session: BackgroundSession) -> str:
        """Прочитать лог-файл сессии целиком (независимо от смещения)."""
        if self._is_windows_session(session):
            ps_path = WindowsJobBackend._ps_quote(session.remote_log_path)
            result = await self._connection.run(
                WindowsJobBackend._wrap_ps(
                    f"if (Test-Path -LiteralPath {ps_path}) "
                    f"{{ Get-Content -LiteralPath {ps_path} -Raw }} else {{ exit 1 }}"
                )
            )
        else:
            result = await self._connection.run(
                f"cat {shlex.quote(session.remote_log_path)}"
            )
        if not result.ok:
            return ""
        return result.stdout
