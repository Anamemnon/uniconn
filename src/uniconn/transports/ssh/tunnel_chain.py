# src/uniconn/transports/ssh/tunnel_chain.py
"""Менеджер цепочки промежуточных SSH jump-хостов и процессов ProxyCommand."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
from typing import Any

from ...config.models import ConnectionConfig
from ...exceptions import ConfigurationError
from .config_parser import (
    OpenSSHConfigParser,
    apply_ssh_agent_and_passphrase_options,
    extract_secret_str,
    resolve_ssh_encoding_errors,
)


class SSHJumpChainManager:
    """Управляет жизненным циклом multi-hop jump-соединений и subprocess-ов ProxyCommand."""

    def __init__(self, config: ConnectionConfig) -> None:
        """Инициализировать менеджер цепочки туннелей."""
        self.config = config
        self.tunnel_conns: list[Any] = []
        self.proxy_procs: list[Any] = []
        self.active_proxy_command: str | None = None

    @staticmethod
    def _parse_proxy_target(
        proxy_host: str,
        default_username: str | None,
    ) -> tuple[str, int, str | None]:
        user: str | None = None
        target = proxy_host.strip()
        if "@" in target:
            user, target = target.split("@", 1)

        port = 22
        host = target
        if target.startswith("["):
            end_bracket = target.find("]")
            if end_bracket == -1:
                raise ConfigurationError(f"Invalid IPv6 proxy host specification: {proxy_host!r}")
            host = target[1:end_bracket]
            rest = target[end_bracket + 1 :]
            if rest.startswith(":"):
                try:
                    port = int(rest[1:])
                except ValueError as exc:
                    raise ConfigurationError(f"Invalid proxy port in {proxy_host!r}") from exc
        elif target.count(":") == 1:
            host_part, port_part = target.split(":", 1)
            if port_part:
                try:
                    port = int(port_part)
                except ValueError as exc:
                    raise ConfigurationError(f"Invalid proxy port in {proxy_host!r}") from exc
                host = host_part

        if not host or not 1 <= port <= 65535:
            raise ConfigurationError(f"Invalid proxy target specification: {proxy_host!r}")
        return host, port, (user or default_username)

    async def start_proxy_command(self, expanded_command: str) -> Any:
        """Запустить дочерний процесс ProxyCommand."""
        proc = await asyncio.create_subprocess_shell(
            expanded_command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        self.proxy_procs.append(proc)
        self.active_proxy_command = expanded_command
        return proc

    async def create_proxy_conn(
        self,
        asyncssh_mod: Any,
        proxy_host: str,
        tunnel: Any = None,
    ) -> Any:
        """Создать подключение к одному jump/proxy хосту."""
        host, port, username = self._parse_proxy_target(proxy_host, self.config.username)
        known_hosts = OpenSSHConfigParser.resolve_known_hosts(
            self.config.options.get("known_hosts", "strict"),
            host=host,
        )

        opts = self.config.options
        proxy_kwargs: dict[str, Any] = {
            "host": host,
            "port": port,
            "username": username,
            "known_hosts": known_hosts,
            "connect_timeout": self.config.timeout,
            **resolve_ssh_encoding_errors(opts),
        }

        if tunnel is not None:
            proxy_kwargs["tunnel"] = tunnel

        raw_proxy_pw = opts.get("proxy_password")
        if raw_proxy_pw is not None:
            proxy_kwargs["password"] = extract_secret_str(raw_proxy_pw)
        elif self.config.password:
            proxy_kwargs["password"] = self.config.password.get_secret_value()

        if self.config.key_file:
            proxy_kwargs["client_keys"] = [self.config.key_file]

        if self.config.passphrase:
            proxy_kwargs["passphrase"] = self.config.passphrase.get_secret_value()

        apply_ssh_agent_and_passphrase_options(self.config, proxy_kwargs)

        return await asyncssh_mod.connect(**proxy_kwargs)

    @staticmethod
    async def _close_single_tunnel(conn: Any, *, timeout: float) -> None:
        with contextlib.suppress(Exception):
            conn.close()
        wait_closed = getattr(conn, "wait_closed", None)
        if callable(wait_closed):
            with contextlib.suppress(Exception, TimeoutError):
                res = wait_closed()
                if inspect.isawaitable(res):
                    await asyncio.wait_for(res, timeout=timeout)

    @staticmethod
    async def _await_proc_wait(proc: Any, *, timeout: float) -> bool:
        wait_fn = getattr(proc, "wait", None)
        if not callable(wait_fn):
            return True
        res = wait_fn()
        if inspect.isawaitable(res):
            await asyncio.wait_for(res, timeout=timeout)
        return True

    @staticmethod
    def _kill_proc_sync(proc: Any) -> None:
        rc = getattr(proc, "returncode", None)
        if isinstance(rc, int):
            return
        kill_fn = getattr(proc, "kill", None)
        if callable(kill_fn):
            with contextlib.suppress(Exception, ProcessLookupError):
                kill_fn()

    @staticmethod
    def _terminate_proc_sync(proc: Any) -> None:
        term_fn = getattr(proc, "terminate", None)
        if callable(term_fn):
            with contextlib.suppress(Exception, ProcessLookupError):
                term_fn()

    @classmethod
    async def _close_single_proxy_proc(cls, proc: Any, *, wait_timeout: float) -> None:
        waited_cleanly = False
        kill_attempted = False
        try:
            cls._terminate_proc_sync(proc)
            try:
                waited_cleanly = await cls._await_proc_wait(proc, timeout=wait_timeout)
            except TimeoutError:
                kill_attempted = True
                cls._kill_proc_sync(proc)
                with contextlib.suppress(Exception, TimeoutError):
                    waited_cleanly = await cls._await_proc_wait(proc, timeout=wait_timeout)
            except Exception as exc:
                import logging

                logging.getLogger(__name__).debug("ProxyCommand process wait failed: %s", exc)
        finally:
            if not waited_cleanly and not kill_attempted:
                cls._kill_proc_sync(proc)

    async def close_all(self, *, close_timeout: float = 2.0) -> None:
        """Закрыть все промежуточные jump-соединения и процессы ProxyCommand в обратном порядке."""
        try:
            while self.tunnel_conns:
                conn = self.tunnel_conns.pop()
                await self._close_single_tunnel(conn, timeout=close_timeout)
            while self.proxy_procs:
                proc = self.proxy_procs.pop()
                await self._close_single_proxy_proc(proc, wait_timeout=close_timeout)
        except BaseException:
            while self.tunnel_conns:
                conn = self.tunnel_conns.pop()
                with contextlib.suppress(Exception):
                    conn.close()
            while self.proxy_procs:
                proc = self.proxy_procs.pop()
                self._terminate_proc_sync(proc)
                self._kill_proc_sync(proc)
            raise
        finally:
            self.active_proxy_command = None
