# src/uniconn/core/waiters.py
"""Проверка доступности хоста и поллинг условий (ping, wait_for_connection, wait_for_port, wait_for_path)."""

from __future__ import annotations

import asyncio
import contextlib
import math
import shlex
import time
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from .._logging import get_logger
from .._utils import ps_quote
from ..exceptions import ConfigurationError, UniconnError
from ..exceptions import TimeoutError as UniconnTimeoutError
from ..result import PingResult
from ._regex_safety import validate_safe_regex

_logger = get_logger("uniconn.core.waiters")

if TYPE_CHECKING:
    from .connection import Connection


async def ping_connection(
    conn: Connection,
    timeout: float | None = None,
) -> PingResult:
    """Проверить доступность хоста с измерением задержки (``latency_ms``)."""
    host = conn.config.host or conn.config.uri_safe or "localhost"
    transport = conn.transport_name
    if conn.dry_run:
        return PingResult(
            host=host,
            alive=True,
            latency_ms=0.0,
            transport=transport,
        )

    start = time.monotonic()
    try:
        if not conn.transport.is_connected:
            await conn.transport.connect()
        alive = await conn.transport.ping(timeout=timeout)
        elapsed_ms = (time.monotonic() - start) * 1000.0
        return PingResult(
            host=host,
            alive=alive,
            latency_ms=elapsed_ms,
            transport=transport,
            error=None if alive else "Ping check returned False",
        )
    except Exception as exc:
        elapsed_ms = (time.monotonic() - start) * 1000.0
        return PingResult(
            host=host,
            alive=False,
            latency_ms=elapsed_ms,
            transport=transport,
            error=str(exc),
        )


async def wait_for_connection(
    conn: Connection,
    timeout: float = 120.0,
    interval: float = 2.0,
    delay: float = 0.0,
) -> PingResult:
    """Ожидать восстановления доступности хоста (например, после ``reboot``)."""
    if conn.dry_run:
        return await conn.ping(timeout=timeout)

    start = time.monotonic()
    deadline = start + timeout
    if delay > 0:
        await asyncio.sleep(delay)

    last_res: PingResult | None = None
    while True:
        remaining = deadline - time.monotonic()
        probe_timeout = max(0.5, min(interval * 2.0, max(0.5, remaining)))
        try:
            if not conn.transport.is_connected:
                try:
                    await conn.transport.disconnect()
                except (OSError, UniconnError) as exc:
                    _logger.debug("wait_for_connection disconnect before retry failed: %s", exc)
            last_res = await conn.ping(timeout=probe_timeout)
            if last_res.alive:
                return last_res
        except (OSError, UniconnError, TimeoutError) as exc:
            last_res = PingResult(
                host=conn.config.host or "localhost",
                alive=False,
                latency_ms=0.0,
                transport=conn.transport_name,
                error=str(exc),
            )

        now = time.monotonic()
        if now >= deadline:
            break
        await asyncio.sleep(min(interval, deadline - now))

    err_detail = last_res.error if last_res and last_res.error else "host unreachable"
    raise UniconnTimeoutError(
        f"Timed out in wait_for_connection after {timeout:.2f}s ({err_detail})",
        host=conn.config.host,
    )


async def wait_for_port(
    conn: Connection,
    port: int,
    *,
    host: str | None = None,
    state: Literal["open", "closed"] = "open",
    check_from: Literal["remote", "local"] = "remote",
    timeout: float = 60.0,
    interval: float = 1.0,
    delay: float = 0.0,
) -> float:
    """Ожидать открытия (``open``) или закрытия (``closed``) TCP-порта."""
    if isinstance(interval, bool) or not math.isfinite(interval) or interval <= 0:
        raise ConfigurationError(f"interval must be finite and > 0 (got {interval!r})")
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout < 0:
        raise ConfigurationError(f"timeout must be finite and >= 0 (got {timeout!r})")
    if isinstance(delay, bool) or not math.isfinite(delay) or delay < 0:
        raise ConfigurationError(f"delay must be finite and >= 0 (got {delay!r})")
    if isinstance(port, bool) or not isinstance(port, int):
        raise ConfigurationError(f"port must be an integer in range 1..65535 (got {port!r})")
    port_num = port
    if not 1 <= port_num <= 65535:
        raise ConfigurationError(f"port must be in range 1..65535 (got {port_num!r})")

    if host is not None:
        target_host = host
    elif check_from == "local":
        target_host = conn.config.host or "127.0.0.1"
    else:
        target_host = "127.0.0.1"

    if (
        not target_host.strip()
        or target_host.lstrip().startswith("-")
        or any(ch in target_host for ch in ("\x00", "\n", "\r"))
    ):
        raise ConfigurationError(f"Invalid target host: {target_host!r}")

    if conn.dry_run:
        return 0.0

    start = time.monotonic()
    deadline = start + timeout
    if delay > 0:
        await asyncio.sleep(delay)

    while True:
        is_open = False
        remaining = max(0.05, deadline - time.monotonic())
        if timeout > 0:
            remaining = min(remaining, timeout)
        if check_from == "local":
            probe_timeout = max(0.05, min(2.0, interval, remaining))
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target_host, port_num),
                    timeout=probe_timeout,
                )
                writer.close()
                with contextlib.suppress(OSError, RuntimeError):
                    await writer.wait_closed()
                is_open = True
            except (OSError, TimeoutError):
                is_open = False
        else:
            from ..services.provisioning.windows import is_windows_connection

            if conn.transport_name in ("winrm", "wsman") or is_windows_connection(conn):
                ps_host = ps_quote(target_host)
                probe_cmd = (
                    "$c = [System.Net.Sockets.TcpClient]::new(); "
                    "try { "
                    f"$ar = $c.BeginConnect({ps_host}, {port_num}, $null, $null); "
                    "if ($ar.AsyncWaitHandle.WaitOne(1500, $false) -and $c.Connected) { exit 0 } else { exit 1 } "
                    "} catch { exit 1 } finally { $c.Close() }"
                )
            else:
                q_host = shlex.quote(target_host)
                probe_cmd = (
                    "python3 -c 'import socket,sys; "
                    "socket.create_connection((sys.argv[1],int(sys.argv[2])),1.5).close()' "
                    f"{q_host} {port_num} 2>/dev/null "
                    f"|| nc -z -w 2 {q_host} {port_num} 2>/dev/null "
                    f"|| (echo >/dev/tcp/{q_host}/{port_num}) >/dev/null 2>&1"
                )
            try:
                res = await conn.run(
                    probe_cmd,
                    timeout=remaining,
                    raise_on_error=False,
                    dry_run=False,
                )
                is_open = res.ok
            except (OSError, UniconnError, TimeoutError) as exc:
                _logger.debug("wait_for_port remote probe failed on %s:%d: %s", target_host, port_num, exc)

        if (state == "open" and is_open) or (state == "closed" and not is_open):
            return time.monotonic() - start

        now = time.monotonic()
        if now >= deadline:
            break
        await asyncio.sleep(min(interval, deadline - now))

    raise UniconnTimeoutError(
        f"Timed out in wait_for_port({target_host}:{port_num}, state={state!r}, "
        f"check_from={check_from!r}) after {timeout:.2f}s",
        host=conn.config.host,
    )


async def wait_for_path(
    conn: Connection,
    remote_path: str | Path,
    *,
    state: Literal["present", "absent"] = "present",
    content_regex: str | None = None,
    timeout: float = 60.0,
    interval: float = 1.0,
    delay: float = 0.0,
    sudo: bool = False,
) -> float:
    """Ожидать появления (``present``) или удаления (``absent``) файла/директории/сокета."""
    if conn.dry_run:
        return 0.0

    if not math.isfinite(interval) or interval <= 0:
        raise ConfigurationError(f"interval must be finite and > 0 (got {interval!r})")
    if not math.isfinite(timeout) or timeout < 0:
        raise ConfigurationError(f"timeout must be finite and >= 0 (got {timeout!r})")

    compiled_re = validate_safe_regex(content_regex) if content_regex is not None else None

    start = time.monotonic()
    deadline = start + timeout
    if delay > 0:
        await asyncio.sleep(delay)

    from ..services.provisioning.windows import is_windows_connection

    path_str = str(remote_path)
    q_path = shlex.quote(path_str)
    is_win = conn.transport_name in ("winrm", "wsman") or is_windows_connection(conn)
    ps_path = ps_quote(path_str)

    while True:
        exists = False
        remaining = max(0.2, deadline - time.monotonic())
        try:
            if sudo and not is_win:
                chk = await conn.run(
                    f"test -e {q_path}",
                    sudo=True,
                    timeout=remaining,
                    raise_on_error=False,
                    dry_run=False,
                )
                exists = chk.ok
            else:
                try:
                    exists = await conn.files.exists(path_str)
                except (OSError, UniconnError) as exc:
                    _logger.debug("wait_for_path files.exists fallback for %s: %s", path_str, exc)
                    chk_cmd = (
                        f"if (Test-Path -LiteralPath {ps_path}) {{ exit 0 }} else {{ exit 1 }}"
                        if is_win
                        else f"test -e {q_path}"
                    )
                    chk = await conn.run(
                        chk_cmd,
                        timeout=remaining,
                        raise_on_error=False,
                        dry_run=False,
                    )
                    exists = chk.ok
        except (OSError, UniconnError, TimeoutError) as exc:
            _logger.debug("wait_for_path probe failed for %s: %s", path_str, exc)

        if state == "absent" and not exists:
            return time.monotonic() - start

        if state == "present" and exists:
            if compiled_re is None:
                return time.monotonic() - start
            text_content: str | None = None
            try:
                if sudo and not is_win:
                    cat_res = await conn.run(
                        f"cat {q_path}",
                        sudo=True,
                        timeout=max(0.2, deadline - time.monotonic()),
                        raise_on_error=False,
                        dry_run=False,
                    )
                    if cat_res.ok:
                        text_content = cat_res.stdout
                else:
                    raw = await conn.files.read_file(path_str, encoding="utf-8")
                    text_content = (
                        raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
                    )
            except (OSError, UniconnError, UnicodeDecodeError, TimeoutError) as exc:
                _logger.debug("wait_for_path content read failed for %s: %s", path_str, exc)
            if text_content is not None and compiled_re.search(text_content):
                return time.monotonic() - start

        now = time.monotonic()
        if now >= deadline:
            break
        await asyncio.sleep(min(interval, deadline - now))

    raise UniconnTimeoutError(
        f"Timed out in wait_for_path({path_str!r}, state={state!r}) after {timeout:.2f}s",
        host=conn.config.host,
    )


ping_connection.__name__ = "ping"

__all__ = [
    "ping_connection",
    "wait_for_connection",
    "wait_for_path",
    "wait_for_port",
]
