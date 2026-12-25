# src/uniconn/transports/_ssh.py
"""SSH транспорт на базе asyncssh.

Декомпозирован на специализированные компоненты в пакете ``uniconn.transports.ssh``:
- ``OpenSSHConfigParser`` — разбор ``~/.ssh/config``, ``known_hosts`` и ``ProxyCommand``
- ``SSHJumpChainManager`` — цепочка Jump-хостов и процессов ``ProxyCommand``
- ``SFTPClientAdapter`` — файловые SFTP-операции
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import inspect
import shlex
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from .._utils import bound_stream_line
from ..config.models import ConnectionConfig
from ..exceptions import (
    AuthenticationError,
    ConnectionError,
    ExecutionError,
    TimeoutError,
)
from ..result import Result
from .base import BaseTransport, FileStat
from .ssh.config_parser import (
    OpenSSHConfigParser,
    apply_ssh_agent_and_passphrase_options,
    resolve_ssh_encoding_errors,
)
from .ssh.sftp import SFTPClientAdapter
from .ssh.tunnel_chain import SSHJumpChainManager

try:
    import asyncssh
except ImportError:
    asyncssh = None  # type: ignore[assignment]


class SSHTransport(BaseTransport):
    """SSH транспорт на базе asyncssh."""

    def __init__(self, config: ConnectionConfig) -> None:
        if asyncssh is None:
            raise ImportError(
                "asyncssh not installed. Run: pip install uniconn[ssh]"
            )
        super().__init__(config)
        self._conn: Any = None
        self._jump_manager_inst: SSHJumpChainManager | None = SSHJumpChainManager(config)
        self._sftp_inst: SFTPClientAdapter | None = SFTPClientAdapter(self)
        self._ssh_config_proxy_command: str | None = None
        self._shell_procs: list[Any] = []
        self._known_hosts = self.config.options.get("known_hosts", "strict")

    @property
    def _jump_manager(self) -> SSHJumpChainManager:
        """Ленивый доступ к менеджеру цепочки Jump-хостов (безопасно при ``__new__``)."""
        inst = self.__dict__.get("_jump_manager_inst")
        if inst is None:
            inst = SSHJumpChainManager(self.config)
            self._jump_manager_inst = inst
        return inst

    @property
    def _sftp(self) -> SFTPClientAdapter:
        """Ленивый доступ к SFTP-адаптеру (безопасно при ``__new__``)."""
        inst = self.__dict__.get("_sftp_inst")
        if inst is None:
            inst = SFTPClientAdapter(self)
            self._sftp_inst = inst
        return inst

    @property
    def _tunnel_conns(self) -> list[Any]:
        """Список промежуточных jump-соединений."""
        return self._jump_manager.tunnel_conns

    @_tunnel_conns.setter
    def _tunnel_conns(self, value: list[Any]) -> None:
        self._jump_manager.tunnel_conns = value

    @property
    def _proxy_procs(self) -> list[Any]:
        """Список процессов ProxyCommand."""
        return self._jump_manager.proxy_procs

    @_proxy_procs.setter
    def _proxy_procs(self, value: list[Any]) -> None:
        self._jump_manager.proxy_procs = value

    @property
    def _active_proxy_command(self) -> str | None:
        """Активная расширенная команда ProxyCommand."""
        return self._jump_manager.active_proxy_command

    @_active_proxy_command.setter
    def _active_proxy_command(self, value: str | None) -> None:
        self._jump_manager.active_proxy_command = value

    @property
    def name(self) -> str:
        """Название транспорта."""
        return "ssh"

    @staticmethod
    def expand_proxy_command(
        template: str,
        host: str | None,
        port: int | None,
        username: str | None,
    ) -> str:
        """Подставить токены OpenSSH (``%h``, ``%p``, ``%r``, ``%%``) в строку ProxyCommand."""
        return OpenSSHConfigParser.expand_proxy_command(template, host, port, username)

    def _resolve_known_hosts(self) -> str | tuple[str, ...] | None:
        """Определить политику проверки known_hosts."""
        return OpenSSHConfigParser.resolve_known_hosts(self._known_hosts, host=self.config.host)

    def _resolve_ssh_config(self) -> list[str] | None:
        """Определить список файлов конфигурации OpenSSH (``ssh_config``)."""
        return OpenSSHConfigParser.resolve_ssh_config_files(self.config)

    @staticmethod
    def parse_openssh_config(
        config_path: str | Path,
        host: str | None,
    ) -> dict[str, Any]:
        """Распарсить директивы OpenSSH config для заданного хоста/алиаса."""
        return OpenSSHConfigParser.parse_file(config_path, host)

    def _apply_extra_connect_options(self, connect_kwargs: dict[str, Any]) -> None:
        """Применить расширенные SSH-опции (keepalive, ssh_config, agent, client_cert)."""
        opts = self.config.options
        self._ssh_config_proxy_command = None

        keepalive = opts.get("keepalive_interval", opts.get("keepalive"))
        if keepalive is not None:
            connect_kwargs["keepalive_interval"] = float(keepalive)

        keepalive_max = opts.get("keepalive_count_max")
        if keepalive_max is not None:
            connect_kwargs["keepalive_count_max"] = int(keepalive_max)

        ssh_cfg = self._resolve_ssh_config()
        if ssh_cfg is not None:
            connect_kwargs["config"] = ssh_cfg
            resolved_cfg_keys: set[str] = set()
            for cfg_file in ssh_cfg:
                parsed_cfg = self.parse_openssh_config(cfg_file, self.config.host)
                if not parsed_cfg:
                    continue
                if "hostname" in parsed_cfg and "hostname" not in resolved_cfg_keys:
                    connect_kwargs["host"] = parsed_cfg["hostname"]
                    resolved_cfg_keys.add("hostname")
                if (
                    self.config.username is None
                    and "user" in parsed_cfg
                    and "user" not in resolved_cfg_keys
                ):
                    connect_kwargs["username"] = parsed_cfg["user"]
                    resolved_cfg_keys.add("user")
                if (
                    self.config.key_file is None
                    and "identityfile" in parsed_cfg
                    and "identityfile" not in resolved_cfg_keys
                ):
                    connect_kwargs["client_keys"] = [parsed_cfg["identityfile"]]
                    resolved_cfg_keys.add("identityfile")
                if (
                    self.config.port in (None, 22)
                    and "port" in parsed_cfg
                    and "port" not in resolved_cfg_keys
                ):
                    connect_kwargs["port"] = parsed_cfg["port"]
                    resolved_cfg_keys.add("port")
                if "proxycommand" in parsed_cfg and self._ssh_config_proxy_command is None:
                    self._ssh_config_proxy_command = str(parsed_cfg["proxycommand"])

        client_cert = opts.get("client_cert")
        if client_cert:
            cert_path = Path(str(client_cert)).expanduser()
            if not cert_path.exists():
                raise ConnectionError(
                    f"client_cert file not found: {cert_path}",
                    host=self.config.host,
                )
            connect_kwargs["client_certs"] = [str(cert_path)]

        apply_ssh_agent_and_passphrase_options(self.config, connect_kwargs)

    async def _start_proxy_command(self, expanded_command: str) -> Any:
        """Запустить процесс ProxyCommand."""
        return await self._jump_manager.start_proxy_command(expanded_command)

    async def _create_proxy_conn(
        self,
        proxy_host: str,
        tunnel: Any = None,
    ) -> Any:
        """Создать подключение к jump/proxy хосту."""
        return await self._jump_manager.create_proxy_conn(asyncssh, proxy_host, tunnel=tunnel)

    async def _close_tunnel_conns(self) -> None:
        """Закрыть промежуточные proxy-подключения и процессы ProxyCommand."""
        await self._jump_manager.close_all()

    async def connect(self) -> None:
        """Установить SSH подключение."""
        if asyncssh is None:
            raise ImportError("asyncssh is required for SSHTransport")
        try:
            connect_kwargs: dict[str, Any] = {
                "host": self.config.host,
                "port": self.config.port or 22,
                "known_hosts": self._resolve_known_hosts(),
                "connect_timeout": self.config.timeout,
                **resolve_ssh_encoding_errors(self.config.options),
            }
            if self.config.username is not None:
                connect_kwargs["username"] = self.config.username

            if self.config.password:
                connect_kwargs["password"] = self.config.password.get_secret_value()

            if self.config.key_file:
                connect_kwargs["client_keys"] = [self.config.key_file]

            if self.config.passphrase:
                connect_kwargs["passphrase"] = self.config.passphrase.get_secret_value()

            self._apply_extra_connect_options(connect_kwargs)

            proxy_option = self.config.options.get("proxy")
            if proxy_option:
                proxy_hosts = [
                    h.strip() for h in str(proxy_option).split(",") if h.strip()
                ]
                for proxy_host in proxy_hosts:
                    tunnel = self._tunnel_conns[-1] if self._tunnel_conns else None
                    proxy_conn = await self._create_proxy_conn(proxy_host, tunnel)
                    self._tunnel_conns.append(proxy_conn)

                connect_kwargs["tunnel"] = self._tunnel_conns[-1]

            raw_proxy_cmd = (
                self.config.options.get("proxy_command")
                or self._ssh_config_proxy_command
            )
            if (
                "tunnel" not in connect_kwargs
                and raw_proxy_cmd
                and str(raw_proxy_cmd).lower() != "none"
            ):
                expanded_cmd = self.expand_proxy_command(
                    str(raw_proxy_cmd),
                    host=connect_kwargs.get("host"),
                    port=connect_kwargs.get("port", 22),
                    username=connect_kwargs.get("username"),
                )
                self._active_proxy_command = expanded_cmd
                connect_kwargs["proxy_command"] = expanded_cmd

            self._conn = await asyncssh.connect(**connect_kwargs)
            self._connected = True

        except asyncssh.PermissionDenied as e:
            await self._close_tunnel_conns()
            raise AuthenticationError(
                f"SSH authentication failed: {e}",
                host=self.config.host,
            ) from e
        except asyncssh.DisconnectError as e:
            await self._close_tunnel_conns()
            raise ConnectionError(
                f"SSH connection failed: {e}",
                host=self.config.host,
            ) from e
        except ConnectionError:
            await self._close_tunnel_conns()
            raise
        except Exception as e:
            await self._close_tunnel_conns()
            raise ConnectionError(
                f"SSH connection error: {e}",
                host=self.config.host,
            ) from e
        except BaseException:
            await self._close_tunnel_conns()
            raise

    def _close_shell_procs_sync(self) -> None:
        while self._shell_procs:
            proc = self._shell_procs.pop()
            with contextlib.suppress(Exception):
                proc.terminate()
            with contextlib.suppress(Exception):
                close_fn = getattr(proc, "close", None)
                if callable(close_fn):
                    close_fn()

    async def disconnect(self) -> None:
        """Закрыть SSH подключение, SFTP-сессию, активные shell-процессы и proxy-подключения."""
        try:
            if self.__dict__.get("_sftp_inst") is not None:
                with contextlib.suppress(Exception):
                    await self._sftp.close()
            self._close_shell_procs_sync()
            if self._conn:
                conn = self._conn
                self._conn = None
                with contextlib.suppress(Exception):
                    conn.close()
                    await asyncio.wait_for(conn.wait_closed(), timeout=2.0)
        finally:
            self._close_shell_procs_sync()
            if self._conn is not None:
                with contextlib.suppress(Exception):
                    self._conn.close()
                self._conn = None
            try:
                await self._close_tunnel_conns()
            finally:
                self._connected = False

    async def ping(self, timeout: float | None = None) -> bool:
        """Проверить живость SSH подключения через лёгкую команду ``true``."""
        if not self._connected or not self._conn:
            return False
        try:
            result = await asyncio.wait_for(
                self._conn.run("true"),
                timeout=timeout if timeout is not None else 5.0,
            )
            return result.exit_status == 0
        except Exception:
            return False

    @staticmethod
    def _wrap_cwd(command: str, cwd: str | Path | None) -> str:
        """Обернуть команду в ``cd <cwd> && <command>``, если указан ``cwd``."""
        if cwd is None:
            return command
        return f"cd {shlex.quote(str(cwd))} && {command}"

    def _maybe_wrap_asyncssh_error(
        self,
        exc: Exception,
        *,
        command: str,
        default_prefix: str,
    ) -> ConnectionError | None:
        """Преобразовать исключение ``asyncssh.Error`` в ``ConnectionError`` с сохранением причины."""
        err_cls = getattr(asyncssh, "Error", None) if asyncssh is not None else None
        if not (isinstance(err_cls, type) and issubclass(err_cls, BaseException)):
            return None
        if not isinstance(exc, err_cls):
            return None
        ch_cls = getattr(asyncssh, "ChannelOpenError", None)
        is_channel_err = (
            isinstance(ch_cls, type)
            and issubclass(ch_cls, BaseException)
            and isinstance(exc, ch_cls)
        )
        prefix = "SSH channel open failed" if is_channel_err else default_prefix
        return ConnectionError(
            f"{prefix}: {exc}",
            command=command,
            host=self.config.host,
        )

    async def run(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Result:
        """Выполнить команду через SSH."""
        if not self._connected or not self._conn:
            raise ConnectionError(
                "SSH transport is not connected. Call connect() first",
                host=self.config.host,
            )
        start_time = time.monotonic()

        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        input_data = kwargs.get("input")
        effective_cmd = self._wrap_cwd(command, cwd)

        proc: Any = None
        try:
            async with self._conn.create_process(effective_cmd, env=env) as proc:
                if input_data is not None:
                    proc.stdin.write(self._coerce_text_input(input_data))
                    eof_fn = getattr(proc.stdin, "write_eof", None)
                    if callable(eof_fn):
                        eof_fn()

                stdout, stderr = await asyncio.wait_for(
                    asyncio.gather(proc.stdout.read(), proc.stderr.read()),
                    timeout=timeout,
                )
                await proc.wait()
        except builtins.TimeoutError as exc:
            if proc is not None and hasattr(proc, "terminate"):
                proc.terminate()
            raise TimeoutError(
                f"SSH command timed out after {timeout}s",
                command=command,
                host=self.config.host,
            ) from exc
        except Exception as exc:
            wrapped = self._maybe_wrap_asyncssh_error(
                exc,
                command=command,
                default_prefix="SSH execution connection error",
            )
            if wrapped is not None:
                raise wrapped from exc
            raise

        duration = time.monotonic() - start_time

        exit_code = proc.returncode if proc.returncode is not None else -1
        return Result(
            exit_code=exit_code,
            stdout=stdout if isinstance(stdout, str) else stdout.decode("utf-8", errors="replace"),
            stderr=stderr if isinstance(stderr, str) else stderr.decode("utf-8", errors="replace"),
            duration=duration,
            command=command,
            host=self.config.host,
        )

    async def run_bytes(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> bytes:
        """Выполнить команду через SSH и вернуть сырой байтовый stdout."""
        if not self._connected or not self._conn:
            raise ConnectionError(
                "SSH transport is not connected. Call connect() first",
                host=self.config.host,
            )

        raise_on_error = kwargs.pop("raise_on_error", False)
        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        input_data = kwargs.get("input")
        effective_cmd = self._wrap_cwd(command, cwd)

        proc: Any = None
        try:
            async with self._conn.create_process(
                effective_cmd, env=env, encoding=None
            ) as proc:
                if input_data is not None:
                    bytes_in = (
                        input_data.encode("utf-8")
                        if isinstance(input_data, str)
                        else bytes(input_data)
                    )
                    proc.stdin.write(bytes_in)
                    eof_fn = getattr(proc.stdin, "write_eof", None)
                    if callable(eof_fn):
                        eof_fn()

                stdout, stderr = await asyncio.wait_for(
                    asyncio.gather(proc.stdout.read(), proc.stderr.read()),
                    timeout=timeout,
                )
                await proc.wait()
        except builtins.TimeoutError as exc:
            if proc is not None and hasattr(proc, "terminate"):
                proc.terminate()
            raise TimeoutError(
                f"SSH command timed out after {timeout}s",
                command=command,
                host=self.config.host,
            ) from exc
        except Exception as exc:
            wrapped = self._maybe_wrap_asyncssh_error(
                exc,
                command=command,
                default_prefix="SSH execution connection error",
            )
            if wrapped is not None:
                raise wrapped from exc
            raise

        raw_stdout = (
            stdout.encode("utf-8") if isinstance(stdout, str) else bytes(stdout or b"")
        )
        raw_stderr = (
            stderr.encode("utf-8") if isinstance(stderr, str) else bytes(stderr or b"")
        )
        exit_code = proc.returncode if proc.returncode is not None else -1
        if raise_on_error and exit_code != 0:
            raise ExecutionError(
                f"Command failed with exit code {exit_code}",
                command=command,
                exit_code=exit_code,
                stdout=raw_stdout.decode("utf-8", errors="replace"),
                stderr=raw_stderr.decode("utf-8", errors="replace"),
                host=self.config.host,
            )
        return raw_stdout

    @staticmethod
    def _coerce_text_input(input_data: Any) -> str:
        """Безопасно привести строковый/байтовый stdin к тексту для asyncssh."""
        if isinstance(input_data, bytes):
            return input_data.decode("utf-8", errors="replace")
        return str(input_data)

    async def stream(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Потоковое выполнение команды через SSH."""
        if not self._connected or not self._conn:
            raise ConnectionError(
                "SSH transport is not connected. Call connect() first",
                host=self.config.host,
            )
        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        input_data = kwargs.get("input")
        merge_stderr = bool(kwargs.get("merge_stderr", False))
        pty = bool(kwargs.get("pty", False))
        raw_max_line = kwargs.get("max_line_bytes")
        max_line_bytes = int(raw_max_line) if isinstance(raw_max_line, (int, float)) and raw_max_line > 0 else None

        effective_cmd = self._wrap_cwd(command, cwd)
        proc_kwargs: dict[str, Any] = {"env": env}
        if merge_stderr:
            stderr_stdout = getattr(asyncssh, "STDOUT", None)
            if stderr_stdout is not None:
                proc_kwargs["stderr"] = stderr_stdout
        if pty:
            proc_kwargs["term_type"] = str(kwargs.get("term_type") or "xterm")
            if input_data is not None:
                pty_echo = getattr(asyncssh, "PTY_ECHO", None)
                if pty_echo is not None:
                    proc_kwargs["term_modes"] = {pty_echo: 0}

        deadline = (time.monotonic() + timeout) if timeout is not None else None
        eof_reached = False
        terminated = False

        def _terminate_once(target_proc: Any) -> None:
            nonlocal terminated
            if terminated:
                return
            terminated = True
            terminate_fn = getattr(target_proc, "terminate", None)
            if callable(terminate_fn):
                with contextlib.suppress(Exception):
                    terminate_fn()

        try:
            async with self._conn.create_process(effective_cmd, **proc_kwargs) as proc:
                try:
                    if input_data is not None and getattr(proc, "stdin", None) is not None:
                        proc.stdin.write(self._coerce_text_input(input_data))
                        drain_fn = getattr(proc.stdin, "drain", None)
                        if callable(drain_fn):
                            res_drain = drain_fn()
                            if inspect.isawaitable(res_drain):
                                await res_drain
                        write_eof = getattr(proc.stdin, "write_eof", None)
                        if callable(write_eof):
                            write_eof()
                    if deadline is None:
                        async for line in proc.stdout:
                            yield bound_stream_line(line.rstrip(), max_line_bytes)
                        eof_reached = True
                        return
                    stdout_iter = aiter(proc.stdout)
                    try:
                        while True:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise builtins.TimeoutError
                            try:
                                line = await asyncio.wait_for(
                                    anext(stdout_iter),
                                    timeout=remaining,
                                )
                            except StopAsyncIteration:
                                eof_reached = True
                                break
                            yield bound_stream_line(line.rstrip(), max_line_bytes)
                    except builtins.TimeoutError as exc:
                        aclose_fn = getattr(stdout_iter, "aclose", None)
                        if callable(aclose_fn):
                            with contextlib.suppress(Exception):
                                res_close = aclose_fn()
                                if inspect.isawaitable(res_close):
                                    await res_close
                        _terminate_once(proc)
                        raise TimeoutError(
                            f"SSH stream timed out after {timeout}s",
                            command=command,
                            host=self.config.host,
                        ) from exc
                finally:
                    if not eof_reached and not terminated:
                        _terminate_once(proc)
        except Exception as exc:
            wrapped = self._maybe_wrap_asyncssh_error(
                exc,
                command=command,
                default_prefix="SSH stream connection error",
            )
            if wrapped is not None:
                raise wrapped from exc
            raise

    async def upload(
        self,
        local_path: str,
        remote_path: str,
        recurse: bool = False,
        **kwargs: Any,
    ) -> None:
        """Загрузить файл или директорию на удалённый хост через SFTP."""
        await self._sftp.upload(
            asyncssh, local_path, remote_path, recurse=recurse, **kwargs
        )

    async def download(
        self,
        remote_path: str,
        local_path: str,
        recurse: bool = False,
        **kwargs: Any,
    ) -> None:
        """Скачать файл или директорию с удалённого хоста через SFTP."""
        await self._sftp.download(
            asyncssh, remote_path, local_path, recurse=recurse, **kwargs
        )

    async def chmod(self, remote_path: str, mode: int) -> None:
        """Изменить права доступа к файлу через SFTP chmod."""
        await self._sftp.chmod(asyncssh, remote_path, mode)

    async def stat(self, remote_path: str) -> FileStat:
        """Получить информацию о файле через SFTP stat."""
        return await self._sftp.stat(asyncssh, remote_path)

    async def listdir(self, remote_path: str = ".") -> list[str]:
        """Список файлов и директорий через SFTP readdir."""
        return await self._sftp.listdir(asyncssh, remote_path)

    async def read_file(self, remote_path: str) -> bytes:
        """Прочитать содержимое удалённого файла в память через SFTP."""
        return await self._sftp.read_file(asyncssh, remote_path)

    async def iter_file_chunks(
        self,
        remote_path: str,
        chunk_size: int = 65536,
    ) -> AsyncIterator[bytes]:
        """Потоково читать содержимое удалённого файла чанками через SFTP."""
        async for chunk in self._sftp.iter_file_chunks(
            asyncssh, remote_path, chunk_size=chunk_size
        ):
            yield chunk

    async def read_file_tail(self, remote_path: str, max_bytes: int = 65536) -> bytes:
        """Прочитать последние ``max_bytes`` байт удалённого файла через SFTP."""
        return await self._sftp.read_file_tail(asyncssh, remote_path, max_bytes=max_bytes)

    async def write_file(
        self,
        remote_path: str,
        data: bytes,
        mode: int | None = None,
    ) -> None:
        """Записать байты в удалённый файл через SFTP."""
        await self._sftp.write_file(asyncssh, remote_path, data, mode=mode)

    async def exists(self, remote_path: str) -> bool:
        """Проверить существование файла или директории через SFTP stat."""
        return await self._sftp.exists(asyncssh, remote_path)

    async def mkdir(
        self,
        remote_path: str,
        parents: bool = True,
        exist_ok: bool = True,
        mode: int | None = None,
    ) -> None:
        """Создать директорию на удалённом хосте через SFTP."""
        await self._sftp.mkdir(
            asyncssh,
            remote_path,
            parents=parents,
            exist_ok=exist_ok,
            mode=mode,
        )

    async def remove_file(self, remote_path: str) -> None:
        """Удалить файл на удалённом хосте через SFTP."""
        await self._sftp.remove_file(asyncssh, remote_path)

    async def open_shell(
        self,
        term_type: str = "xterm",
        term_size: tuple[int, int] = (80, 24),
        **kwargs: Any,
    ) -> Any:
        """Открыть интерактивный login shell с PTY на текущем SSH-соединении."""
        if not self._connected or not self._conn:
            raise ConnectionError(
                "SSH transport is not connected. Call connect() first",
                host=self.config.host,
            )

        try:
            res = self._conn.create_process(
                term_type=term_type,
                term_size=term_size,
                encoding="utf-8",
                **kwargs,
            )
            if inspect.isawaitable(res):
                proc = await res
            elif hasattr(res, "__aenter__"):
                proc = await res.__aenter__()
            else:
                proc = res
        except Exception as e:
            raise ConnectionError(
                f"Failed to open SSH shell: {e}",
                host=self.config.host,
            ) from e

        self._shell_procs.append(proc)
        return proc

    @contextlib.asynccontextmanager
    async def _forward_port(
        self,
        method_name: str,
        bind_host: str,
        bind_port: int,
        target_host: str,
        target_port: int,
        label: str,
    ) -> AsyncIterator[int]:
        """Общий асинхронный контекстный менеджер SSH-туннеля (local / remote)."""
        if not self._connected or not self._conn:
            raise ConnectionError(
                "SSH transport is not connected. Call connect() first",
                host=self.config.host,
            )

        try:
            forward_fn = getattr(self._conn, method_name)
            res = forward_fn(bind_host, bind_port, target_host, target_port)
            listener: Any = await res if inspect.isawaitable(res) else res
        except Exception as e:
            raise ConnectionError(
                f"Failed to forward {label} port {bind_host}:{bind_port} -> "
                f"{target_host}:{target_port}: {e}",
                host=self.config.host,
            ) from e

        try:
            get_port = getattr(listener, "get_port", None)
            port_val: Any = get_port() if callable(get_port) else bind_port
            yield int(port_val)
        finally:
            with contextlib.suppress(Exception):
                close_fn = getattr(listener, "close", None)
                if callable(close_fn):
                    close_fn()
                wait_closed = getattr(listener, "wait_closed", None)
                if callable(wait_closed):
                    wres = wait_closed()
                    if inspect.isawaitable(wres):
                        await wres

    @contextlib.asynccontextmanager
    async def forward_local_port(
        self,
        remote_host: str = "127.0.0.1",
        remote_port: int = 80,
        local_host: str = "127.0.0.1",
        local_port: int = 0,
    ) -> AsyncIterator[int]:
        """Открыть локальный SSH-туннель (Local Port Forwarding) через asyncssh."""
        async with self._forward_port(
            "forward_local_port",
            local_host,
            local_port,
            remote_host,
            remote_port,
            "local",
        ) as bound_port:
            yield bound_port

    @contextlib.asynccontextmanager
    async def forward_remote_port(
        self,
        remote_host: str = "127.0.0.1",
        remote_port: int = 0,
        local_host: str = "127.0.0.1",
        local_port: int = 80,
    ) -> AsyncIterator[int]:
        """Открыть обратный SSH-туннель (Remote Port Forwarding) через asyncssh."""
        async with self._forward_port(
            "forward_remote_port",
            remote_host,
            remote_port,
            local_host,
            local_port,
            "remote",
        ) as bound_port:
            yield bound_port
