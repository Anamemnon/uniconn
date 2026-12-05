# src/uniconn/transports/_winrm.py
"""WinRM / WS-Management транспорт (winrm:// и wsman://) на базе pywinrm."""

from __future__ import annotations

import asyncio
import base64
import builtins
import contextlib
import json
import posixpath
import re
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Literal, TypeVar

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

WINRM_CHUNK_SIZE = 131072  # 128 КБ сырых байт на один WS-Man SOAP запрос
_CLIXML_PREFIX = "#< CLIXML"
_HEX_ESCAPE_SEQ_RE = re.compile(r"(?:_x[0-9a-fA-F]{4}_)+")
_HEX_UNIT_RE = re.compile(r"_x([0-9a-fA-F]{4})_")
_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", flags=re.IGNORECASE)
_FORBIDDEN_XML_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", flags=re.IGNORECASE)
_CMD_UNSAFE_CWD_RE = re.compile(r'[\r\n\x00&|^%<>"!]')
_ps_quote = ps_quote
_R = TypeVar("_R")


def _unescape_clixml_text(text: str) -> str:
    """Декодировать escape-последовательности PowerShell CLIXML вида ``_x000D__x000A_``.

    Группирует смежные 16-битные кодовые единицы в буфер UTF-16LE, чтобы суррогатные
    пары (например, эмодзи ``_xD83D__xDE80_``) собирались в валидный символ Unicode
    и не оставляли одиночных суррогатов, ломающих UTF-8 сериализацию.
    """

    def _replace_seq(match: re.Match[str]) -> str:
        raw_units = [int(h, 16) for h in _HEX_UNIT_RE.findall(match.group(0))]
        raw_bytes = b"".join(u.to_bytes(2, "little") for u in raw_bytes_units(raw_units))
        return raw_bytes.decode("utf-16-le", errors="replace")

    def raw_bytes_units(units: list[int]) -> list[int]:
        return units

    return _HEX_ESCAPE_SEQ_RE.sub(_replace_seq, text)


def clean_clixml_stderr(raw_stderr: bytes | str) -> str:
    """Очистить поток ``stderr`` от служебных XML-конвертов PowerShell ``#< CLIXML``.

    Извлекает сообщения из элементов ``<S S="Error">`` и ``<S S="Warning">``,
    отбрасывая шумовые записи прогресс-баров (``<Obj>`` / ``ProgressRecord``).
    Поддерживает множественные блоки ``#< CLIXML`` и XML-декларации в одном потоке.
    """
    text = (
        raw_stderr.decode("utf-8", errors="replace")
        if isinstance(raw_stderr, bytes)
        else str(raw_stderr)
    )
    if _CLIXML_PREFIX not in text:
        return text

    prefix_idx = text.find(_CLIXML_PREFIX)
    leading = text[:prefix_idx].strip()
    xml_part = text[prefix_idx + len(_CLIXML_PREFIX) :]
    # Удаляем повторные заголовки #< CLIXML и декларации <?xml ...?> внутри потока
    xml_part = xml_part.replace(_CLIXML_PREFIX, "")
    xml_part = _XML_DECL_RE.sub("", xml_part).lstrip("\r\n")

    extracted_messages: list[str] = []
    if leading:
        extracted_messages.append(leading)

    try:
        if _FORBIDDEN_XML_RE.search(xml_part):
            raise ET.ParseError("Forbidden XML DOCTYPE/ENTITY declaration in CLIXML stderr")
        wrapped_xml = f"<Root>{xml_part}</Root>"
        root = ET.fromstring(wrapped_xml)
        for elem in root.iter():
            tag_name = elem.tag.rsplit("}", 1)[-1]
            stream_attr = (elem.attrib.get("S") or "").lower()
            if tag_name == "S" and stream_attr in ("error", "warning", "verbose") and elem.text:
                msg_text = _unescape_clixml_text(elem.text)
                if stream_attr == "warning" and not msg_text.upper().startswith("WARNING:"):
                    msg_text = f"WARNING: {msg_text}\n"
                extracted_messages.append(msg_text)
    except ET.ParseError:
        matches = re.findall(
            r'<S\s+S="(?:Error|Warning|error|warning)"[^>]*>(.*?)</S>',
            xml_part,
            flags=re.DOTALL,
        )
        if matches:
            for m in matches:
                extracted_messages.append(_unescape_clixml_text(m))
        else:
            return text

    joined = "".join(extracted_messages).replace("\r\n", "\n")
    return joined.strip()


def build_powershell_encoded_command(
    script: str,
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    input_data: str | bytes | None = None,
) -> tuple[str, list[str]]:
    """Сформировать команду запуска PowerShell с ``-EncodedCommand`` (UTF-16LE Base64).

    Автоматически переключает входную и выходную кодировки консоли в UTF-8,
    отключает рендеринг прогресс-баров в CLIXML и применяет контексты ``cwd`` и ``env``.
    """
    prologue: list[str] = [
        "$OutputEncoding = [Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        "$ProgressPreference = 'SilentlyContinue'",
    ]
    if env:
        for k, v in env.items():
            safe_key = re.sub(r"[^A-Za-z0-9_]", "_", str(k))
            prologue.append(f"$env:{safe_key} = {_ps_quote(str(v))}")
    if cwd:
        prologue.append(f"Set-Location -LiteralPath {_ps_quote(str(cwd))} -ErrorAction Stop")

    if input_data is not None:
        in_str = (
            input_data.decode("utf-8", errors="replace")
            if isinstance(input_data, bytes)
            else str(input_data)
        )
        prologue.append(f"$__uniconn_input = {_ps_quote(in_str)}")
        full_script = "; ".join(prologue) + f"\n$__uniconn_input | & {{\n{script}\n}}"
    else:
        full_script = "; ".join(prologue) + f"\n{script}"

    encoded = base64.b64encode(full_script.encode("utf-16-le")).decode("ascii")
    return "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]


def _join_win_or_posix(base: str, rel: str) -> str:
    """Аккуратно склеить базовый и относительный пути на удалённом Windows-хосте."""
    if "\\" in base or (len(base) >= 2 and base[1] == ":"):
        clean_base = base.rstrip("\\/")
        clean_rel = rel.lstrip("\\/").replace("/", "\\")
        return f"{clean_base}\\{clean_rel}" if clean_rel else clean_base
    clean_base = base.rstrip("/")
    clean_rel = rel.lstrip("/")
    return f"{clean_base}/{clean_rel}" if clean_rel else clean_base


class WinRMTransport(BaseTransport):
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

    async def connect(self) -> None:
        """Инициализировать подключение WinRM."""
        if self._connected:
            return
        try:
            async with self._protocol_lock:
                if self._connected:
                    return
                if self._protocol is None:
                    self._protocol = self._build_protocol()
                try:
                    if parse_bool(self.config.options.get("validate_on_connect"), default=False):
                        if self._persistent_shell_enabled:
                            shell_id = await self._exec_on_protocol_locked(
                                self._protocol,
                                lambda proto: proto.open_shell(),
                                apply_timeouts=False,
                            )
                            self._persistent_shell_id = shell_id
                            self._persistent_shell_commands = 0
                        else:
                            await self._exec_on_protocol_locked(
                                self._protocol,
                                self._validate_shell_sync,
                                apply_timeouts=False,
                            )
                except Exception:
                    self._connected = False
                    raise
                self._connected = True
        except Exception as exc:
            raise self._map_exception(exc) from exc

    @staticmethod
    def _validate_shell_sync(protocol: Any) -> None:
        shell_id = protocol.open_shell()
        protocol.close_shell(shell_id)

    @staticmethod
    def _is_stale_shell_error(exc: BaseException) -> bool:
        """Определить ошибку истечения или отсутствия удалённого WS-Man shell."""
        status = getattr(exc, "code", getattr(exc, "status_code", None))
        if status in (404, "404"):
            return True
        msg = str(exc).lower()
        return any(
            token in msg
            for token in (
                "2150858843",
                "cannot find the shell",
                "shell not found",
                "shell has been closed",
                "maxshellruntime",
            )
        )

    def _invalidate_persistent_shell(self) -> str | None:
        """Сбросить состояние persistent WS-Man shell и вернуть прежний ``shell_id``."""
        shell_id = self._persistent_shell_id
        self._persistent_shell_id = None
        self._persistent_shell_commands = 0
        return shell_id

    @staticmethod
    def _coerce_winrm_bytes(raw: Any) -> bytes:
        if isinstance(raw, bytes):
            return raw
        return str(raw or "").encode("utf-8")

    async def disconnect(self) -> None:
        """Закрыть подключение WinRM (включая persistent WS-Man shell)."""
        async with self._protocol_lock:
            proto = self._protocol
            shell_id = self._invalidate_persistent_shell()
            if proto is not None and shell_id is not None:
                with contextlib.suppress(Exception):
                    await self._exec_on_protocol_locked(
                        proto,
                        lambda p, sid=shell_id: p.close_shell(sid),
                        apply_timeouts=False,
                        wait_timeout=3.0,
                    )
            self._protocol = None
            self._session = None
            self._connected = False

    def _invoke_sync_io(self, fn: Callable[..., _R], *args: Any, **kwargs: Any) -> _R:
        """Выполнить синхронную операцию pywinrm/Session под общей потоковой блокировкой."""
        with self._sync_io_lock:
            return fn(*args, **kwargs)

    async def _call_protocol(
        self,
        fn: Callable[[Any], _R],
        *,
        timeout: float | None = None,
        apply_timeouts: bool = True,
        wait_timeout: float | None = None,
    ) -> _R:
        """Единый потокобезопасный фасад вызовов ``pywinrm.Protocol``."""
        async with self._protocol_lock:
            if not self._connected:
                raise ConnectionError("WinRM transport is not connected", host=self.config.host)
            protocol = self._get_protocol_for_call(timeout=timeout)
            return await self._exec_on_protocol_locked(
                protocol,
                fn,
                timeout=timeout,
                apply_timeouts=apply_timeouts,
                wait_timeout=wait_timeout,
            )

    async def _call_existing_protocol(
        self,
        fn: Callable[[Any], _R],
        *,
        timeout: float | None = None,
        apply_timeouts: bool = True,
        wait_timeout: float | None = None,
        require_connected: bool = False,
    ) -> _R | None:
        """Выполнить RPC на текущем ``self._protocol`` без пересоздания после ``disconnect()``."""
        async with self._protocol_lock:
            if require_connected and not self._connected:
                return None
            protocol = self._protocol
            if protocol is None:
                return None
            return await self._exec_on_protocol_locked(
                protocol,
                fn,
                timeout=timeout,
                apply_timeouts=apply_timeouts,
                wait_timeout=wait_timeout,
            )

    async def _exec_on_protocol_locked(
        self,
        protocol: Any,
        fn: Callable[[Any], _R],
        *,
        timeout: float | None = None,
        apply_timeouts: bool = True,
        wait_timeout: float | None = None,
    ) -> _R:
        prev_op = getattr(protocol, "operation_timeout_sec", None)
        prev_read = getattr(protocol, "read_timeout_sec", None)
        if apply_timeouts and timeout is not None:
            op_sec, read_sec = self._compute_timeouts(timeout)
            with contextlib.suppress(Exception):
                protocol.operation_timeout_sec = op_sec
                protocol.read_timeout_sec = read_sec
        try:
            coro = asyncio.to_thread(self._invoke_sync_io, fn, protocol)
            if wait_timeout is not None:
                return await asyncio.wait_for(coro, timeout=wait_timeout)
            return await coro
        finally:
            if apply_timeouts and timeout is not None:
                with contextlib.suppress(Exception):
                    if prev_op is not None:
                        protocol.operation_timeout_sec = prev_op
                    if prev_read is not None:
                        protocol.read_timeout_sec = prev_read

    def _get_protocol_for_call(self, timeout: float | None = None) -> Any:
        """Вернуть экземпляр ``Protocol`` для выполнения запроса."""
        if self._protocol is None:
            self._protocol = self._build_protocol(timeout=timeout)
        return self._protocol

    def _exec_in_persistent_shell_sync(
        self,
        protocol: Any,
        exec_cmd: str,
        exec_args: list[str],
    ) -> tuple[bytes, bytes, int]:
        """Выполнить команду с переиспользованием и автопересозданием persistent WS-Man shell."""
        if (
            self._persistent_shell_id is not None
            and self._persistent_shell_commands >= self._max_commands_per_shell
        ):
            old_shell_id = self._invalidate_persistent_shell()
            if old_shell_id is not None:
                with contextlib.suppress(Exception):
                    protocol.close_shell(old_shell_id)

        if self._persistent_shell_id is None:
            self._persistent_shell_id = protocol.open_shell()
            self._persistent_shell_commands = 0

        shell_id = self._persistent_shell_id
        command_id: str | None = None
        try:
            try:
                command_id = protocol.run_command(shell_id, exec_cmd, exec_args)
            except Exception as exc:
                if not self._is_stale_shell_error(exc):
                    raise
                self._invalidate_persistent_shell()
                shell_id = protocol.open_shell()
                self._persistent_shell_id = shell_id
                command_id = protocol.run_command(shell_id, exec_cmd, exec_args)

            self._persistent_shell_commands += 1

            try:
                std_out, std_err, status_code = protocol.get_command_output(
                    shell_id, command_id
                )
            except Exception as exc:
                if self._is_stale_shell_error(exc):
                    self._invalidate_persistent_shell()
                raise

            out_bytes = self._coerce_winrm_bytes(std_out)
            err_bytes = self._coerce_winrm_bytes(std_err)
            return out_bytes, err_bytes, int(status_code or 0)
        finally:
            if command_id is not None and shell_id is not None:
                with contextlib.suppress(Exception):
                    protocol.cleanup_command(shell_id, command_id)

    def _exec_sync(
        self,
        protocol: Any,
        exec_cmd: str,
        exec_args: list[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> tuple[bytes, bytes, int]:
        """Синхронный цикл выполнения команды через persistent или one-shot WS-Man оболочку."""
        open_kwargs: dict[str, Any] = {}
        if cwd:
            cwd_str = str(cwd)
            if any(ch in cwd_str for ch in ("\r", "\n", "\x00")):
                raise ConfigurationError(f"Unsafe control character in WinRM working directory: {cwd_str!r}")
            open_kwargs["working_directory"] = cwd_str
        if env:
            open_kwargs["env_vars"] = {
                re.sub(r"[^A-Za-z0-9_]", "_", str(k)): str(v) for k, v in env.items()
            }

        if self._persistent_shell_enabled and not open_kwargs:
            return self._exec_in_persistent_shell_sync(protocol, exec_cmd, exec_args)

        try:
            shell_id = (
                protocol.open_shell(**open_kwargs)
                if open_kwargs
                else protocol.open_shell()
            )
        except TypeError:
            shell_id = protocol.open_shell()

        command_id: str | None = None
        try:
            command_id = protocol.run_command(shell_id, exec_cmd, exec_args)
            std_out, std_err, status_code = protocol.get_command_output(
                shell_id, command_id
            )
            out_bytes = self._coerce_winrm_bytes(std_out)
            err_bytes = self._coerce_winrm_bytes(std_err)
            return out_bytes, err_bytes, int(status_code or 0)
        finally:
            if command_id is not None:
                with contextlib.suppress(Exception):
                    protocol.cleanup_command(shell_id, command_id)
            with contextlib.suppress(Exception):
                protocol.close_shell(shell_id)

    def _prepare_execution(
        self,
        command: str,
        *,
        shell_mode: str,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_data: str | bytes | None = None,
    ) -> tuple[str, list[str], str | None, Mapping[str, str] | None]:
        """Подготовить исполняемый бинарник и аргументы для ``ps`` или ``cmd`` режима."""
        if shell_mode in ("cmd", "cmd.exe"):
            cmd_str = command
            if cwd:
                cwd_str = str(cwd)
                if _CMD_UNSAFE_CWD_RE.search(cwd_str):
                    raise ConfigurationError(
                        f"Unsafe characters in WinRM cmd.exe working directory: {cwd_str!r}"
                    )
                cmd_str = f'cd /d "{cwd_str}" && {cmd_str}'
            return cmd_str, [], cwd, env

        exec_bin, exec_args = build_powershell_encoded_command(
            command,
            cwd=cwd,
            env=env,
            input_data=input_data,
        )
        return exec_bin, exec_args, None, None

    async def run(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Result:
        """Выполнить команду через WinRM (по умолчанию в PowerShell) и вернуть ``Result``."""
        if not self._connected:
            raise ConnectionError("WinRM transport is not connected", host=self.config.host)

        shell_mode = str(kwargs.get("shell") or self.default_shell).lower()
        cwd = kwargs.get("cwd")
        env = kwargs.get("env")
        input_data = kwargs.get("input")

        t0 = time.monotonic()
        try:
            if self._session is not None and cwd is None and env is None and input_data is None:
                resp: Any = None
                async with self._protocol_lock:
                    if not self._connected:
                        raise ConnectionError("WinRM transport is not connected", host=self.config.host)
                    session = self._session
                    if session is not None:
                        sess_fn: Callable[[str], Any] | None = None
                        if shell_mode in ("cmd", "cmd.exe") and hasattr(session, "run_cmd"):
                            sess_fn = session.run_cmd
                        elif hasattr(session, "run_ps"):
                            sess_fn = session.run_ps
                        if sess_fn is not None:
                            coro = asyncio.to_thread(self._invoke_sync_io, sess_fn, command)
                            resp = (
                                await asyncio.wait_for(coro, timeout=timeout + 2.0)
                                if timeout is not None
                                else await coro
                            )

                if resp is not None:
                    out_b = self._coerce_winrm_bytes(resp.std_out)
                    err_b = self._coerce_winrm_bytes(resp.std_err)
                    code = int(getattr(resp, "status_code", 0) or 0)
                    stdout_str = out_b.decode("utf-8", errors="replace")
                    stderr_str = clean_clixml_stderr(err_b)
                    return Result(
                        exit_code=code,
                        stdout=stdout_str,
                        stderr=stderr_str,
                        duration=time.monotonic() - t0,
                        command=command,
                        host=self.config.host,
                        raw_bytes=out_b,
                    )

            exec_cmd, exec_args, proto_cwd, proto_env = self._prepare_execution(
                command,
                shell_mode=shell_mode,
                cwd=cwd,
                env=env,
                input_data=input_data,
            )
            out_bytes, err_bytes, status_code = await self._call_protocol(
                lambda protocol: self._exec_sync(
                    protocol,
                    exec_cmd,
                    exec_args,
                    cwd=proto_cwd,
                    env=proto_env,
                ),
                timeout=timeout,
                wait_timeout=(timeout + 2.0 if timeout is not None else None),
            )

        except Exception as exc:
            raise self._map_exception(exc, command=command) from exc

        stdout_text = out_bytes.decode("utf-8", errors="replace")
        stderr_text = clean_clixml_stderr(err_bytes)
        return Result(
            exit_code=status_code,
            stdout=stdout_text,
            stderr=stderr_text,
            duration=time.monotonic() - t0,
            command=command,
            host=self.config.host,
            raw_bytes=out_bytes,
        )

    async def run_bytes(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> bytes:
        """Выполнить команду и вернуть сырые байты ``stdout``."""
        raise_on_error = bool(kwargs.pop("raise_on_error", False))
        res = await self.run(command, timeout=timeout, **kwargs)
        if raise_on_error:
            res.raise_for_status()
        return res.raw_bytes if res.raw_bytes else res.stdout.encode("utf-8")

    async def stream(
        self,
        command: str,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Построчное потоковое чтение вывода команды через опрос WS-Man буфера."""
        if not self._connected:
            raise ConnectionError("WinRM transport is not connected", host=self.config.host)

        shell_mode = str(kwargs.get("shell") or self.default_shell).lower()
        cwd = kwargs.get("cwd")
        env = kwargs.get("env")
        input_data = kwargs.get("input")

        exec_cmd, exec_args, _, _ = self._prepare_execution(
            command,
            shell_mode=shell_mode,
            cwd=cwd,
            env=env,
            input_data=input_data,
        )
        async with self._protocol_lock:
            if not self._connected:
                raise ConnectionError("WinRM transport is not connected", host=self.config.host)
            protocol = self._get_protocol_for_call(timeout=timeout)
            supports_raw_poll = hasattr(protocol, "_raw_get_command_output")

        if not supports_raw_poll:
            res = await self.run(command, timeout=timeout, **kwargs)
            for line in res.stdout.splitlines(keepends=True):
                yield line
            return

        shell_id: str | None = None
        command_id: str | None = None
        buffer = ""
        try:
            async with self._protocol_lock:
                if not self._connected:
                    return
                protocol = self._get_protocol_for_call(timeout=timeout)
                shell_id = await self._exec_on_protocol_locked(
                    protocol,
                    lambda proto: proto.open_shell(),
                    timeout=timeout,
                )
            command_id = await self._call_existing_protocol(
                lambda proto: proto.run_command(shell_id, exec_cmd, exec_args),
                timeout=timeout,
                require_connected=True,
            )
            if command_id is None:
                return
            command_done = False
            while not command_done:
                poll_res = await self._call_existing_protocol(
                    lambda proto: proto._raw_get_command_output(shell_id, command_id),
                    timeout=timeout,
                    require_connected=True,
                )
                if poll_res is None:
                    break
                raw_out, _raw_err, _rc, command_done = poll_res
                if raw_out:
                    chunk_str = (
                        raw_out.decode("utf-8", errors="replace")
                        if isinstance(raw_out, bytes)
                        else str(raw_out)
                    )
                    buffer += chunk_str
                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        yield line + "\n"
            if buffer:
                yield buffer
        except Exception as exc:
            raise self._map_exception(exc, command=command) from exc
        finally:
            if shell_id is not None and command_id is not None:
                sid = shell_id
                cid = command_id
                with contextlib.suppress(Exception):
                    await self._call_existing_protocol(
                        lambda proto: proto.cleanup_command(sid, cid),
                        apply_timeouts=False,
                    )
            if shell_id is not None:
                sid = shell_id
                with contextlib.suppress(Exception):
                    await self._call_existing_protocol(
                        lambda proto: proto.close_shell(sid),
                        apply_timeouts=False,
                    )

    async def ping(self, timeout: float | None = None) -> bool:
        """Проверить живость WinRM-соединения."""
        if not self._connected:
            return False
        try:
            res = await self.run("Write-Output ping", timeout=timeout or 5.0)
            return res.ok
        except Exception:
            return False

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

    async def upload(
        self,
        local_path: str,
        remote_path: str,
        **kwargs: Any,
    ) -> None:
        """Потоково загрузить локальный файл или директорию на Windows-хост."""
        recurse = bool(kwargs.get("recurse", False))
        progress_cb: Callable[[int, int], None] | None = kwargs.get("progress_callback")

        src = Path(local_path)
        if not src.exists():
            raise FileNotFoundError(f"Local path not found: {local_path}")

        if src.is_dir():
            if not recurse:
                raise FileTransferError(
                    f"Cannot upload directory {local_path} without recurse=True",
                    host=self.config.host,
                )
            await self.mkdir(remote_path, parents=True, exist_ok=True)
            for item in sorted(src.iterdir()):
                child_remote = _join_win_or_posix(remote_path, item.name)
                await self.upload(
                    str(item),
                    child_remote,
                    recurse=True,
                    progress_callback=progress_cb,
                )
            return

        total_size = int(src.stat().st_size)
        await self._write_stream_chunked(
            remote_path,
            _iter_local_file_chunks(src, WINRM_CHUNK_SIZE),
            total_size=total_size,
            progress_callback=progress_cb,
            error_context=f"Failed to upload {local_path} -> {remote_path}",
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

        info = await self.stat(remote_path)
        dst = Path(local_path)

        if info.get("is_dir"):
            if not recurse:
                raise FileTransferError(
                    f"Cannot download remote directory {remote_path} without recurse=True",
                    host=self.config.host,
                )
            dst.mkdir(parents=True, exist_ok=True)
            entries = await self.listdir(remote_path)
            for name in entries:
                if name in (".", ".."):
                    continue
                child_remote = _join_win_or_posix(remote_path, name)
                child_local = dst / posixpath.basename(name.replace("\\", "/"))
                await self.download(
                    child_remote,
                    str(child_local),
                    recurse=True,
                    progress_callback=progress_cb,
                )
            return

        await _save_chunk_stream_to_file(
            dst,
            self._iter_file_chunks_with_total(remote_path),
            progress_callback=progress_cb,
        )


__all__ = [
    "WINRM_CHUNK_SIZE",
    "WinRMTransport",
    "build_powershell_encoded_command",
    "clean_clixml_stderr",
]
