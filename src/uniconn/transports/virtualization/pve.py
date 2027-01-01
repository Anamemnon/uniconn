# src/uniconn/transports/virtualization/pve.py
"""Транспорт Proxmox VE REST API (pve://) для out-of-band выполнения команд и управления ВМ."""

from __future__ import annotations

import base64
import logging
import math
import shlex
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

from ...config.models import ConnectionConfig
from ...core._shell_quoting import ps_encoded_command, ps_quote
from ...exceptions import ConfigurationError, ConnectionError, ExecutionError, FileTransferError
from ...result import Result
from ..base import _iter_local_file_chunks
from .guest_base import GuestAgentTransportBase, parse_qga_network_interfaces
from .pve_client import PveFileTruncatedError, PveHttpClient, get_pve_niquests_module, niquests

_logger = logging.getLogger(__name__)


class PveTransport(GuestAgentTransportBase):
    """Out-of-band транспорт гипервизора Proxmox VE (``pve://``).

    Обеспечивает:
    - выполнение команд и работу с файлами внутри гостевой ВМ через ``/agent/exec``,
      ``/agent/file-read`` (GET) и ``/agent/file-write`` (POST с ``encode=1``);
    - нативное управление питанием ВМ (``pve power status|start|stop|shutdown|reboot|reset|suspend|resume``);
    - управление снапшотами ВМ (``pve snapshot list|create|rollback|delete``);
    - сбор нативных фактов через QGA RPC и статус ВМ Proxmox.
    """

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        http_client: PveHttpClient | None = None,
    ) -> None:
        super().__init__(config)
        if http_client is None and get_pve_niquests_module() is None:
            raise ImportError(
                "niquests is required for PveTransport. Install with: pip install uniconn[pve] or uniconn[bmc]"
            )

        opts = config.options
        vmid = opts.get("vmid")
        if vmid is None or not str(vmid).strip():
            raise ConfigurationError(
                "Proxmox VE URI must include VMID in path (pve://host:8006/105) or ?vmid=105"
            )
        self.vmid: int | str = vmid
        self.node: str | None = str(opts["node"]) if opts.get("node") else None
        self.realm = str(opts.get("realm", "pam"))
        self.token_id: str | None = str(opts["token_id"]) if "token_id" in opts else None
        raw_secret = opts.get("secret") or opts.get("token_secret")
        if raw_secret is not None and hasattr(raw_secret, "get_secret_value"):
            raw_secret = raw_secret.get_secret_value()
        password_str = config.password.get_secret_value() if config.password else None
        self.token_secret: str | None = str(raw_secret) if raw_secret is not None else (
            password_str if self.token_id else None
        )
        self.password: str | None = None if self.token_id else password_str

        scheme = str(opts.get("scheme", "https")).lower()
        port = config.port or 8006
        host = config.host or "localhost"
        host_url = f"[{host}]" if ":" in host and not host.startswith("[") else host
        self.base_url = f"{scheme}://{host_url}:{port}"

        from ...core._shell_quoting import parse_verify_ssl

        verify_opt = opts.get("verify_ssl", opts.get("verify", True))
        self.verify_ssl: bool | str = parse_verify_ssl(verify_opt, default=True)
        raw_poll = opts.get("poll_interval", 0.2)
        if isinstance(raw_poll, bool):
            raise ConfigurationError(f"PVE poll_interval must be a positive number, got {raw_poll!r}")
        try:
            poll_interval = float(raw_poll)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"PVE poll_interval must be a positive number, got {raw_poll!r}") from exc
        if not math.isfinite(poll_interval) or poll_interval <= 0:
            raise ConfigurationError(f"PVE poll_interval must be finite and positive, got {poll_interval}")
        self.poll_interval = poll_interval
        chunk_size = int(opts.get("chunk_size", 49152))
        if chunk_size <= 0:
            raise ConfigurationError(f"PVE chunk_size must be positive, got {chunk_size}")
        self.chunk_size: int = chunk_size
        self._custom_http_client = http_client
        self.client: PveHttpClient | None = None

    @property
    def name(self) -> str:
        """Название транспорта (``pve``)."""
        return "pve"

    def _build_http_client(self) -> PveHttpClient:
        """Создать экземпляр ``PveHttpClient``."""
        if self._custom_http_client is not None:
            return self._custom_http_client
        return PveHttpClient(
            base_url=self.base_url,
            vmid=self.vmid,
            node=self.node,
            username=self.config.username or "root",
            realm=self.realm,
            password=self.password,
            token_id=self.token_id,
            token_secret=self.token_secret,
            verify=self.verify_ssl,
            default_timeout=self.config.timeout,
            poll_interval=self.poll_interval,
        )

    async def connect(self) -> None:
        """Установить сессию с Proxmox VE API, разрешить имя ноды и определить ОС гостя."""
        if self._connected and self.client is not None:
            return
        self.client = self._build_http_client()
        try:
            await self.client.connect(timeout=self.config.timeout)
            self.node = self.client.node
            self._connected = True

            if self.os_type == "auto":
                try:
                    osinfo = await self.client.agent_get("get-osinfo", timeout=5.0)
                    if isinstance(osinfo, dict):
                        self._apply_osinfo(osinfo)
                except Exception as exc:
                    _logger.debug("PVE get-osinfo probe failed during connect: %s", exc)
        except BaseException:
            await self.disconnect()
            raise

    async def disconnect(self) -> None:
        """Закрыть HTTP-сессию Proxmox VE."""
        self._connected = False
        client = self.client
        self.client = None
        if client is not None:
            await client.close()

    async def ping(self, timeout: float | None = None) -> bool:
        """Проверить доступность QEMU Guest Agent через ``POST /agent/ping``."""
        if not self._connected or self.client is None:
            return False
        return await self.client.agent_ping(
            timeout=timeout if timeout is not None else 5.0
        )

    def _resolve_shell_args(self, command: str) -> list[str]:
        """Сформировать массив аргументов командной оболочки для ``POST /agent/exec``."""
        if self._is_windows:
            return ["cmd.exe", "/d", "/s", "/c", command]
        return ["/bin/sh", "-c", command]

    @staticmethod
    def _parse_snapshot_create_args(tokens: list[str], raw_command: str) -> tuple[str, str, bool]:
        """Разобрать аргументы ``pve snapshot create`` в ``(snap_name, description, vmstate)``."""
        desc = ""
        vmstate = False
        snap_name: str | None = None
        idx = 3
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--vmstate":
                vmstate = True
            elif tok == "--description":
                if idx + 1 >= len(tokens):
                    raise ExecutionError(
                        "Missing value for '--description' in 'pve snapshot create'",
                        command=raw_command,
                    )
                desc = tokens[idx + 1]
                idx += 1
            elif tok.startswith("--description="):
                desc = tok.split("=", 1)[1]
            elif tok.startswith("-"):
                raise ExecutionError(
                    f"Unsupported flag {tok!r} for 'pve snapshot create'",
                    command=raw_command,
                )
            elif snap_name is None:
                snap_name = tok
            else:
                raise ExecutionError(
                    f"Unexpected argument {tok!r} for 'pve snapshot create'",
                    command=raw_command,
                )
            idx += 1
        if not snap_name:
            raise ExecutionError(
                "Snapshot name is required for 'pve snapshot create'",
                command=raw_command,
            )
        return snap_name, desc, vmstate

    async def _handle_hypervisor_command(
        self,
        tokens: list[str],
        raw_command: str,
        timeout: float,
    ) -> Result:
        """Обработать управляющие команды гипервизора ``pve power ...``, ``pve snapshot ...``, ``pve status``."""
        if self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)
        started = time.perf_counter()
        host_label = self.config.host or "pve"
        sub = tokens[1].lower() if len(tokens) > 1 else "status"

        if sub == "status" or (sub == "power" and (len(tokens) < 3 or tokens[2].lower() == "status")):
            st_data = await self.client.vm_status(timeout=timeout)
            return self._json_result(raw_command, st_data, time.perf_counter() - started, host_label)

        if sub == "power" and len(tokens) >= 3:
            action = tokens[2].lower()
            res_data = await self.client.vm_power(action, timeout=timeout)
            return self._json_result(raw_command, res_data, time.perf_counter() - started, host_label)

        if sub == "snapshot":
            snap_action = tokens[2].lower() if len(tokens) >= 3 else "list"
            if snap_action == "list":
                snaps = await self.client.list_snapshots(timeout=timeout)
                return self._json_result(raw_command, snaps, time.perf_counter() - started, host_label)
            if len(tokens) < 4:
                raise ExecutionError(
                    f"Snapshot name is required for 'pve snapshot {snap_action}'",
                    command=raw_command,
                )
            if snap_action == "create":
                snap_name, desc, vmstate = self._parse_snapshot_create_args(tokens, raw_command)
                snap_res = await self.client.create_snapshot(
                    snap_name,
                    description=desc,
                    vmstate=vmstate,
                    timeout=timeout,
                )
            elif snap_action == "rollback":
                snap_res = await self.client.rollback_snapshot(tokens[3], timeout=timeout)
            elif snap_action in ("delete", "remove", "rm"):
                snap_res = await self.client.delete_snapshot(tokens[3], timeout=timeout)
            else:
                raise ExecutionError(f"Unsupported snapshot action: {snap_action!r}", command=raw_command)

            return self._json_result(raw_command, snap_res, time.perf_counter() - started, host_label)

        raise ExecutionError(
            f"Unknown PVE hypervisor command: {raw_command!r}. "
            "Supported: 'pve status', 'pve power <status|start|stop|shutdown|reboot|reset|suspend|resume>', "
            "'pve snapshot <list|create|rollback|delete>'",
            command=raw_command,
        )

    async def run(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Result:
        """Выполнить команду внутри гостевой ВМ через QGA либо команду гипервизора ``pve ...``."""
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)

        eff_timeout = timeout if timeout is not None else self.exec_timeout
        stripped = command.strip()
        if stripped == "pve" or stripped.startswith("pve "):
            try:
                tokens = shlex.split(stripped)
            except ValueError as exc:
                raise ExecutionError(f"Invalid PVE command syntax: {exc}", command=command) from exc
            if tokens and tokens[0] == "pve":
                return await self._handle_hypervisor_command(tokens, command, eff_timeout)

        input_data = self._extract_input_bytes(kwargs)
        cwd: str | None = kwargs.get("cwd")
        env_dict: dict[str, str] | None = kwargs.get("env")
        effective_cmd = self._prepare_guest_command(
            command,
            cwd=cwd,
            env=env_dict,
            inject_env_in_shell=True,
        )
        cmd_args = self._resolve_shell_args(effective_cmd)
        started = time.perf_counter()
        exit_code, stdout, stderr = await self.client.agent_exec(
            cmd_args,
            input_data=input_data,
            timeout=eff_timeout,
            is_windows=self._is_windows,
        )
        duration = time.perf_counter() - started
        return Result(
            command=command,
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            duration=duration,
            host=self.config.host or "pve",
        )

    async def _iter_file_chunks_via_exec(
        self,
        remote_path: str,
        chunk_size: int,
    ) -> AsyncIterator[bytes]:
        """Потоково читать файл чанками через ``agent_exec`` (при ``truncated=1`` или большом размере)."""
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        offset = 0
        while True:
            if self._is_windows:
                ps_script = (
                    f"$p = {ps_quote(remote_path)}; "
                    "$fs = [IO.File]::Open($p, [IO.FileMode]::Open, "
                    "[IO.FileAccess]::Read, [IO.FileShare]::ReadWrite); "
                    "try { "
                    f"$null = $fs.Seek({offset}, [IO.SeekOrigin]::Begin); "
                    f"$buf = New-Object byte[] {chunk_size}; "
                    f"$read = $fs.Read($buf, 0, {chunk_size}); "
                    "if ($read -gt 0) { [Convert]::ToBase64String($buf, 0, $read) } "
                    "} finally { $fs.Dispose() }"
                )
                cmd = ps_encoded_command(ps_script)
            else:
                q_path = shlex.quote(remote_path)
                cmd = f"test -r {q_path} && tail -c +{offset + 1} {q_path} | head -c {chunk_size} | base64"

            res = await self.run(cmd, timeout=self.exec_timeout)
            if not res.ok:
                raise FileTransferError(
                    f"Chunked base64 file read failed for {remote_path!r} at offset {offset}: "
                    f"{res.stderr or res.stdout}",
                    host=self.config.host,
                )
            compact = "".join(res.stdout.split())
            if not compact:
                break
            try:
                chunk = base64.b64decode(compact)
            except Exception as exc:
                raise FileTransferError(
                    f"Invalid base64 output reading {remote_path!r}: {exc}",
                    host=self.config.host,
                ) from exc
            if not chunk:
                break
            yield chunk
            offset += len(chunk)
            if len(chunk) < chunk_size:
                break

    async def iter_file_chunks(
        self,
        remote_path: str,
        chunk_size: int | None = None,
    ) -> AsyncIterator[bytes]:
        """Потоково читать файл из гостевой ВМ чанками (``file-read`` с откатом на чанковый ``exec``)."""
        eff_chunk_size = self.chunk_size if chunk_size is None else chunk_size
        if eff_chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {eff_chunk_size}")
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)

        try:
            data = await self.client.agent_file_read(remote_path, timeout=self.exec_timeout)
        except PveFileTruncatedError:
            async for chunk in self._iter_file_chunks_via_exec(remote_path, eff_chunk_size):
                yield chunk
            return

        for offset in range(0, len(data), eff_chunk_size):
            yield data[offset : offset + eff_chunk_size]

    async def read_file(self, remote_path: str) -> bytes:
        """Прочитать файл из гостевой ВМ через ``GET /agent/file-read`` (с чанковым fallback при ``truncated=1``)."""
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)
        try:
            return await self.client.agent_file_read(remote_path, timeout=self.exec_timeout)
        except PveFileTruncatedError:
            parts = [
                chunk
                async for chunk in self._iter_file_chunks_via_exec(remote_path, self.chunk_size)
            ]
            return b"".join(parts)

    async def _write_file_chunks(
        self,
        remote_path: str,
        chunks: AsyncIterator[bytes],
        *,
        total_size: int | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
        mode: int | None = None,
    ) -> None:
        """Записать поток байтовых чанков: первый через ``agent/file-write``, последующие — ``append``."""
        if self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)

        transferred = 0
        wrote_first = False
        async for chunk in chunks:
            if not wrote_first:
                wrote_first = True
                await self.client.agent_file_write(remote_path, chunk, timeout=self.exec_timeout)
            else:
                if not chunk:
                    continue
                b64_stdin = base64.b64encode(chunk)
                if self._is_windows:
                    ps_script = (
                        f"$p = {ps_quote(remote_path)}; "
                        "$b64 = [Console]::In.ReadToEnd().Trim(); "
                        "if ($b64.Length -gt 0) { "
                        "$bytes = [Convert]::FromBase64String($b64); "
                        "$fs = [IO.File]::Open($p, [IO.FileMode]::Append, "
                        "[IO.FileAccess]::Write, [IO.FileShare]::Read); "
                        "try { $fs.Write($bytes, 0, $bytes.Length) } "
                        "finally { $fs.Dispose() } }"
                    )
                    append_cmd = ps_encoded_command(ps_script)
                else:
                    append_cmd = f"base64 -d >> {shlex.quote(remote_path)}"
                res = await self.run(append_cmd, input_data=b64_stdin, timeout=self.exec_timeout)
                if not res.ok:
                    raise FileTransferError(
                        f"Chunked append failed for {remote_path!r}: {res.stderr or res.stdout}",
                        host=self.config.host,
                    )
            transferred += len(chunk)
            if callable(progress_callback):
                progress_callback(
                    transferred,
                    total_size if total_size is not None else transferred,
                )

        if not wrote_first:
            await self.client.agent_file_write(remote_path, b"", timeout=self.exec_timeout)
            if callable(progress_callback):
                progress_callback(0, total_size if total_size is not None else 0)

        if mode is not None and not self._is_windows:
            await self.chmod(remote_path, mode)

    async def write_file(
        self,
        remote_path: str,
        data: bytes,
        mode: int | None = None,
    ) -> None:
        """Записать файл в гостевую ВМ (через ``/agent/file-write`` или чанками при большом объёме)."""
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)

        if len(data) <= self.chunk_size:
            await self.client.agent_file_write(remote_path, data, timeout=self.exec_timeout)
            if mode is not None and not self._is_windows:
                await self.chmod(remote_path, mode)
            return

        async def _slice_iter() -> AsyncIterator[bytes]:
            for off in range(0, len(data), self.chunk_size):
                yield data[off : off + self.chunk_size]

        await self._write_file_chunks(
            remote_path,
            _slice_iter(),
            total_size=len(data),
            mode=mode,
        )

    async def upload(
        self,
        local_path: str,
        remote_path: str,
        **kwargs: Any,
    ) -> None:
        """Потоково загрузить локальный файл в гостевую ВМ без полной буферизации в памяти."""
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)
        src = Path(local_path)
        if not src.is_file():
            raise FileTransferError(f"Local file not found: {local_path}", host=self.config.host)

        progress_cb: Callable[[int, int], None] | None = kwargs.get("progress_callback")
        mode: int | None = kwargs.get("mode")
        total_size = int(src.stat().st_size)

        await self._write_file_chunks(
            remote_path,
            _iter_local_file_chunks(src, self.chunk_size),
            total_size=total_size,
            progress_callback=progress_cb,
            mode=mode,
        )

    async def download(
        self,
        remote_path: str,
        local_path: str,
        **kwargs: Any,
    ) -> None:
        """Потоково скачать файл из гостевой ВМ на локальный диск без полной буферизации."""
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)
        await self._download_via_chunks(
            remote_path,
            local_path,
            chunk_size=self.chunk_size,
            progress_callback=kwargs.get("progress_callback"),
        )

    async def vm_power(self, action: str, *, wait: bool = True, timeout: float = 60.0) -> dict[str, Any]:
        """Управление питанием ВМ на уровне гипервизора Proxmox VE."""
        if not self._connected or self.client is None:
            raise ConnectionError("PVE transport is not connected", host=self.config.host)
        return await self.client.vm_power(action, wait=wait, timeout=timeout)

    @staticmethod
    def _apply_native_fact_probe(payload: dict[str, Any], endpoint: str, res: Any) -> None:
        """Сохранить результат отдельной QGA-пробы в словарь нативных фактов."""
        if endpoint == "get-osinfo" and isinstance(res, dict):
            payload["osinfo"] = res
        elif endpoint == "get-host-name" and isinstance(res, dict) and res.get("host-name"):
            payload["hostname"] = str(res["host-name"])
        elif endpoint == "network-get-interfaces" and isinstance(res, list):
            payload["interfaces"] = parse_qga_network_interfaces(res)
            payload["raw_interfaces"] = res
        elif endpoint == "get-fsinfo" and isinstance(res, list):
            payload["fsinfo"] = res
        elif endpoint == "get-vcpus" and isinstance(res, list):
            payload["vcpus"] = res

    async def gather_qga_native_facts(self, timeout: float = 5.0) -> dict[str, Any]:
        """Собрать нативные факты через REST-прокси агента Proxmox VE и статус ВМ."""
        if not self._connected or self.client is None:
            return {}
        payload: dict[str, Any] = {"vmid": self.vmid, "node": self.node}
        for endpoint in (
            "get-osinfo",
            "get-host-name",
            "network-get-interfaces",
            "get-fsinfo",
            "get-vcpus",
        ):
            try:
                res = await self.client.agent_get(endpoint, timeout=timeout)
                self._apply_native_fact_probe(payload, endpoint, res)
            except Exception as exc:
                _logger.debug("PVE native fact probe %r failed: %s", endpoint, exc)
        try:
            payload["vm_status"] = await self.client.vm_status(timeout=timeout)
        except Exception as exc:
            _logger.debug("PVE vm_status probe failed: %s", exc)
        return payload


__all__ = ["PveTransport", "niquests"]
