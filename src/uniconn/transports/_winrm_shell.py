# src/uniconn/transports/_winrm_shell.py
"""Жизненный цикл WS-Man оболочек (persistent и one-shot), потоковое чтение и CLIXML/PowerShell-кодирование."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import math
import re
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal, TypeVar

from ..core._shell_quoting import parse_bool, ps_quote
from ..core.resilience import LoopBoundResource
from ..exceptions import ConfigurationError, ConnectionError, ExecutionError, TimeoutError, UniconnError
from ..result import Result
from .network.base import safe_parse_xml

if TYPE_CHECKING:
    from ..config.models import ConnectionConfig

_CLIXML_PREFIX = "#< CLIXML"
_HEX_ESCAPE_SEQ_RE = re.compile(r"(?:_x[0-9a-fA-F]{4}_)+")
_HEX_UNIT_RE = re.compile(r"_x([0-9a-fA-F]{4})_")
_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", flags=re.IGNORECASE)
_CMD_UNSAFE_CWD_RE = re.compile(r'[\r\n\x00&|^%<>"!]')
_R = TypeVar("_R")


def _unescape_clixml_text(text: str) -> str:
    """Декодировать escape-последовательности PowerShell CLIXML вида ``_x000D__x000A_``.

    Группирует смежные 16-битные кодовые единицы в буфер UTF-16LE, чтобы суррогатные
    пары (например, эмодзи ``_xD83D__xDE80_``) собирались в валидный символ Unicode
    и не оставляли одиночных суррогатов, ломающих UTF-8 сериализацию.
    """

    def _replace_seq(match: re.Match[str]) -> str:
        raw_units = [int(h, 16) for h in _HEX_UNIT_RE.findall(match.group(0))]
        raw_bytes = b"".join(u.to_bytes(2, "little") for u in raw_units)
        return raw_bytes.decode("utf-16-le", errors="replace")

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
        wrapped_xml = f"<Root>{xml_part}</Root>"
        root = safe_parse_xml(wrapped_xml)
        for elem in root.iter():
            tag_name = elem.tag.rsplit("}", 1)[-1]
            stream_attr = (elem.attrib.get("S") or "").lower()
            if tag_name == "S" and stream_attr in ("error", "warning", "verbose") and elem.text:
                msg_text = _unescape_clixml_text(elem.text)
                if stream_attr == "warning" and not msg_text.upper().startswith("WARNING:"):
                    msg_text = f"WARNING: {msg_text}\n"
                extracted_messages.append(msg_text)
    except (ET.ParseError, ValueError, ExecutionError):
        matches = re.findall(
            r'<S\s+S=["\'](Error|Warning|Verbose)["\'][^>]*>(.*?)</S>',
            xml_part,
            flags=re.DOTALL | re.IGNORECASE,
        )
        if matches:
            for s_kind, m in matches:
                msg_text = _unescape_clixml_text(m)
                if s_kind.lower() == "warning" and not msg_text.upper().startswith("WARNING:"):
                    msg_text = f"WARNING: {msg_text}\n"
                extracted_messages.append(msg_text)
        else:
            return leading or ""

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
            prologue.append(f"$env:{safe_key} = {ps_quote(str(v))}")
    if cwd:
        prologue.append(f"Set-Location -LiteralPath {ps_quote(str(cwd))} -ErrorAction Stop")

    if input_data is not None:
        in_str = (
            input_data.decode("utf-8", errors="replace")
            if isinstance(input_data, bytes)
            else str(input_data)
        )
        prologue.append(f"$__uniconn_input = {ps_quote(in_str)}")
        full_script = "; ".join(prologue) + f"\n$__uniconn_input | & {{\n{script}\n}}"
    else:
        full_script = "; ".join(prologue) + f"\n{script}"

    encoded = base64.b64encode(full_script.encode("utf-16-le")).decode("ascii")
    return "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]


class _WinRMShellMixin:
    """Миксин управления сессией WinRM, persistent WS-Man оболочками и выполнением команд."""

    if TYPE_CHECKING:
        config: ConnectionConfig
        _connected: bool
        _protocol: Any
        _session: Any
        _protocol_lock_holder: LoopBoundResource[asyncio.Lock]
        _sync_io_lock: threading.Lock
        _persistent_shell_enabled: bool
        _max_commands_per_shell: int
        _persistent_shell_id: str | None
        _persistent_shell_commands: int
        default_shell: Literal["ps", "cmd"]

        def _compute_timeouts(self, timeout: float | None = None) -> tuple[int, int]: ...
        def _build_protocol(self, timeout: float | None = None) -> Any: ...
        def _map_exception(self, exc: BaseException, command: str | None = None) -> UniconnError: ...

    @property
    def _protocol_lock(self) -> asyncio.Lock:
        return self._protocol_lock_holder.get()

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
        def _run_with_scoped_timeouts(proto: Any) -> _R:
            prev_op = getattr(proto, "operation_timeout_sec", None)
            prev_read = getattr(proto, "read_timeout_sec", None)
            if apply_timeouts and timeout is not None:
                op_sec, read_sec = self._compute_timeouts(timeout)
                with contextlib.suppress(Exception):
                    proto.operation_timeout_sec = op_sec
                    proto.read_timeout_sec = read_sec
            try:
                return fn(proto)
            finally:
                # Restore inside _sync_io_lock so cancelled awaiters never mutate live protocol timeouts
                if apply_timeouts and timeout is not None:
                    with contextlib.suppress(Exception):
                        if prev_op is not None:
                            proto.operation_timeout_sec = prev_op
                        if prev_read is not None:
                            proto.read_timeout_sec = prev_read

        coro = asyncio.to_thread(self._invoke_sync_io, _run_with_scoped_timeouts, protocol)
        if wait_timeout is not None:
            return await asyncio.wait_for(coro, timeout=wait_timeout)
        return await coro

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
        merge_stderr = bool(kwargs.get("merge_stderr", False))
        raw_max_line = kwargs.get("max_line_bytes")
        max_line_bytes = (
            int(raw_max_line)
            if isinstance(raw_max_line, (int, float)) and raw_max_line > 0
            else None
        )

        eff_stream_timeout: float | None = None
        if timeout is not None:
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout)
            ):
                raise ConfigurationError(f"Invalid WinRM stream timeout: {timeout!r}")
            if timeout <= 0:
                raise TimeoutError(
                    f"WinRM stream timed out after {timeout}s",
                    command=command,
                    host=self.config.host,
                )
            eff_stream_timeout = float(timeout)
        deadline = (time.monotonic() + eff_stream_timeout) if eff_stream_timeout is not None else None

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
            protocol = self._get_protocol_for_call(timeout=eff_stream_timeout)
            supports_raw_poll = hasattr(protocol, "_raw_get_command_output")

        if not supports_raw_poll:
            res = await self.run(command, timeout=eff_stream_timeout, **kwargs)
            for line in res.stdout.splitlines(keepends=True):
                yield line
            return

        from .._utils import bound_stream_line

        shell_id: str | None = None
        command_id: str | None = None
        buffer = ""
        err_buffer = ""
        try:
            async with self._protocol_lock:
                if not self._connected:
                    return
                protocol = self._get_protocol_for_call(timeout=eff_stream_timeout)
                shell_id = await self._exec_on_protocol_locked(
                    protocol,
                    lambda proto: proto.open_shell(),
                    timeout=eff_stream_timeout,
                )
            command_id = await self._call_existing_protocol(
                lambda proto: proto.run_command(shell_id, exec_cmd, exec_args),
                timeout=eff_stream_timeout,
                require_connected=True,
            )
            if command_id is None:
                return
            command_done = False
            while not command_done:
                if deadline is not None:
                    poll_timeout: float | None = deadline - time.monotonic()
                    if poll_timeout <= 0:
                        raise TimeoutError(
                            f"WinRM stream timed out after {timeout}s",
                            command=command,
                            host=self.config.host,
                        )
                else:
                    poll_timeout = eff_stream_timeout
                poll_res = await self._call_existing_protocol(
                    lambda proto: proto._raw_get_command_output(shell_id, command_id),
                    timeout=poll_timeout,
                    wait_timeout=poll_timeout,
                    require_connected=True,
                )
                if poll_res is None:
                    break
                raw_out, raw_err, _rc, command_done = poll_res
                if raw_out:
                    chunk_str = (
                        raw_out.decode("utf-8", errors="replace")
                        if isinstance(raw_out, bytes)
                        else str(raw_out)
                    )
                    buffer += chunk_str
                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        yield bound_stream_line(line + "\n", max_line_bytes)
                    if max_line_bytes is not None:
                        buf_bytes = len(buffer.encode("utf-8", errors="replace"))
                        if buf_bytes >= max_line_bytes:
                            yield bound_stream_line(buffer, max_line_bytes)
                            buffer = ""
                if merge_stderr and raw_err:
                    err_str = (
                        raw_err.decode("utf-8", errors="replace")
                        if isinstance(raw_err, bytes)
                        else str(raw_err)
                    )
                    err_str = clean_clixml_stderr(err_str)
                    err_buffer += err_str
                    while "\n" in err_buffer:
                        eline, err_buffer = err_buffer.split("\n", 1)
                        yield bound_stream_line(eline + "\n", max_line_bytes)
                    if max_line_bytes is not None:
                        err_bytes = len(err_buffer.encode("utf-8", errors="replace"))
                        if err_bytes >= max_line_bytes:
                            yield bound_stream_line(err_buffer, max_line_bytes)
                            err_buffer = ""
            if buffer:
                yield bound_stream_line(buffer, max_line_bytes)
            if merge_stderr and err_buffer:
                yield bound_stream_line(err_buffer, max_line_bytes)
        except Exception as exc:
            raise self._map_exception(exc, command=command) from exc
        finally:
            if shell_id is not None and command_id is not None:
                sid = shell_id
                cid = command_id
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        asyncio.shield(
                            self._call_existing_protocol(
                                lambda proto: proto.cleanup_command(sid, cid),
                                apply_timeouts=False,
                            )
                        ),
                        timeout=5.0,
                    )
            if shell_id is not None:
                sid = shell_id
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        asyncio.shield(
                            self._call_existing_protocol(
                                lambda proto: proto.close_shell(sid),
                                apply_timeouts=False,
                            )
                        ),
                        timeout=5.0,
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


__all__ = [
    "_WinRMShellMixin",
    "build_powershell_encoded_command",
    "clean_clixml_stderr",
]
