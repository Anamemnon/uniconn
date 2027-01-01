# src/uniconn/transports/_local.py
from __future__ import annotations

import asyncio
import builtins
import collections
import contextlib
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from .._utils import bound_stream_line
from ..exceptions import ConnectionError, ExecutionError, FileTransferError, TimeoutError
from ..result import Result
from .base import (
    BaseTransport,
    FileStat,
    _AsyncUTF8StdoutAdapter,
    _iter_local_file_chunks,
    _maybe_aclosing,
    subprocess_isolation_kwargs,
    terminate_subprocess_on_abort,
)


class _LocalShellStdin:
    """Адаптер текстовой записи поверх байтового StreamWriter для LocalTransport."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self._writer = writer

    def write(self, text: str | bytes) -> None:
        data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
        self._writer.write(data)

    async def drain(self) -> None:
        await self._writer.drain()


class _LocalShellStdout(_AsyncUTF8StdoutAdapter):
    """Адаптер текстового чтения поверх байтового StreamReader для LocalTransport."""


class _LocalShellProcess:
    """Адаптер локального shell-процесса для совместимости с ``ShellSession``."""

    def __init__(
        self,
        proc: asyncio.subprocess.Process,
        term_size: tuple[int, int] = (80, 24),
        shell: str = "",
    ) -> None:
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("Local shell process was created without stdin/stdout pipes")
        self._proc = proc
        self.stdin = _LocalShellStdin(proc.stdin)
        self.stdout = _LocalShellStdout(proc.stdout)
        self.term_size = term_size
        self.shell = shell
        self.terminated = False
        self.closed = False

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode

    def change_terminal_size(self, cols: int, rows: int) -> None:
        self.term_size = (cols, rows)

    def terminate(self) -> None:
        self.terminated = True
        with contextlib.suppress(ProcessLookupError, OSError):
            self._proc.terminate()

    def close(self) -> None:
        self.closed = True
        if self._proc.stdin is not None:
            with contextlib.suppress(Exception):
                self._proc.stdin.close()
        transport = getattr(self._proc, "_transport", None)
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()

    async def wait_closed(self) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._proc.wait(), timeout=1.0)
        self.close()
        with contextlib.suppress(Exception):
            await asyncio.sleep(0)


def _resolve_default_shell(requested: str | None = None) -> str:
    """Определить подходящий системный шелл (cmd.exe/powershell.exe на Windows, /bin/sh на POSIX)."""
    if sys.platform != "win32":
        return requested or "/bin/sh"

    default = (
        os.environ.get("COMSPEC")
        or shutil.which("cmd.exe")
        or shutil.which("powershell.exe")
        or "cmd.exe"
    )
    if not requested or requested == "/bin/sh":
        return default
    if Path(requested).exists() or shutil.which(requested) is not None:
        return requested
    return default


def _safe_which(binary: str) -> str | None:
    try:
        return shutil.which(binary)
    except AttributeError:
        return None


def _py_cmd(script: str, args: Sequence[str] = ()) -> list[str]:
    """Сформировать команду python -S -c без переводов строк для быстрого запуска на Windows."""
    if "\n" in script:
        script = f"exec({script!r})"
    return [sys.executable, "-S", "-c", script, *args]


_PWD_POLYFILL_SCRIPT = r"""import os,sys;sys.stdout.buffer.write((os.getcwd()+"\n").encode("utf-8"))"""

_ECHO_FAST_SCRIPT = r"""import sys;sys.stdout.buffer.write((" ".join(sys.argv[1:])+"\n").encode("utf-8"))"""

_ECHO_POLYFILL_SCRIPT = r"""import sys
args = sys.argv[1:]
newline = True
escapes = False
while args and args[0].startswith("-") and len(args[0]) > 1:
    flag = args[0]
    if all(c in "neE" for c in flag[1:]):
        if "n" in flag:
            newline = False
        if "e" in flag:
            escapes = True
        if "E" in flag:
            escapes = False
        args = args[1:]
    else:
        break
text = " ".join(args)
has_var = "$" in text
if has_var or escapes:
    import re
    if has_var:
        import os
        text = re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
            lambda m: os.environ.get(m.group(1) or m.group(2), m.group(0)),
            text,
        )
    if escapes:
        text = re.sub(
            r'\\([\\abfnrtv\'"]|[0-7]{1,3}|x[0-9a-fA-F]{1,2})',
            lambda m: bytes(m.group(0), 'ascii').decode('unicode_escape', errors='replace'),
            text,
        )
sys.stdout.buffer.write(text.encode("utf-8") + (b"\n" if newline else b""))
"""

_TOUCH_POLYFILL_SCRIPT = r"""import os, sys
args = sys.argv[1:]
no_create = False
files = []
for a in args:
    if a in ("-c", "--no-create"):
        no_create = True
    elif not a.startswith("-"):
        files.append(a)
if not files:
    sys.stderr.write("touch: missing file operand\n")
    sys.exit(1)
for f in files:
    if os.path.exists(f):
        os.utime(f, None)
    elif not no_create:
        parent = os.path.dirname(f)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(f, "ab"):
            pass
"""

_CAT_POLYFILL_SCRIPT = r"""import os, sys
files = sys.argv[1:] or ["-"]
exit_code = 0
w = sys.stdout.buffer.write
for f in files:
    if f == "-":
        while (chunk := sys.stdin.buffer.read(65536)):
            w(chunk)
    elif not os.path.isfile(f):
        sys.stderr.write(f"cat: {f}: No such file or directory\n")
        exit_code = 1
    else:
        try:
            with open(f, "rb") as fp:
                while (chunk := fp.read(65536)):
                    w(chunk)
        except OSError as e:
            sys.stderr.write(f"cat: {f}: {e}\n")
            exit_code = 1
sys.exit(exit_code)
"""

_TAIL_POLYFILL_SCRIPT = r"""import collections, sys
args = sys.argv[1:]
n = 10
files = []
i = 0
while i < len(args):
    a = args[i]
    if a == "-n" and i + 1 < len(args):
        try:
            n = int(args[i + 1])
        except ValueError:
            pass
        i += 2
    elif a.startswith("-n") and len(a) > 2:
        try:
            n = int(a[2:])
        except ValueError:
            pass
        i += 1
    elif a.startswith("-") and a[1:].isdigit():
        n = int(a[1:])
        i += 1
    elif a.startswith("-") and a != "-":
        i += 1
    else:
        files.append(a)
        i += 1
def _tail(stream):
    d = collections.deque(stream, maxlen=max(0, n))
    for line in d:
        sys.stdout.buffer.write(line)
if not files or files == ["-"]:
    _tail(sys.stdin.buffer)
else:
    for f in files:
        if f == "-":
            _tail(sys.stdin.buffer)
        else:
            try:
                with open(f, "rb") as fp:
                    _tail(fp)
            except OSError as e:
                sys.stderr.write(f"tail: cannot open {f}: {e}\n")
                sys.exit(1)
"""

_PRINTF_POLYFILL_SCRIPT = r"""import sys, re
if len(sys.argv) < 2:
    sys.stderr.buffer.write(b"printf: usage: printf format [arguments...]\n")
    sys.exit(1)
fmt = sys.argv[1]
args = list(sys.argv[2:])
def _unescape(s: str) -> str:
    return re.sub(
        r'\\([\\abfnrtv\'"]|[0-7]{1,3}|x[0-9a-fA-F]{1,2})',
        lambda m: bytes(m.group(0), 'ascii').decode('unicode_escape', errors='replace'),
        s,
    )
fmt = _unescape(fmt)
spec_re = re.compile(r'%(?:[-+ #0])?(?:\d+)?(?:\.\d+)?[diuoxXfFeEgGsb%]')
arg_idx = 0
out = []
last_end = 0
for m in spec_re.finditer(fmt):
    out.append(fmt[last_end:m.start()])
    spec = m.group(0)
    last_end = m.end()
    if spec == "%%":
        out.append("%")
    elif spec.endswith("b"):
        val = args[arg_idx] if arg_idx < len(args) else ""
        arg_idx += 1
        out.append(_unescape(str(val)))
    elif spec.endswith(("d", "i", "u", "x", "X", "o")):
        val = args[arg_idx] if arg_idx < len(args) else "0"
        arg_idx += 1
        try:
            ival = int(val, 10)
        except ValueError:
            try:
                stripped = val.lstrip().lstrip("+-").lower()
                ival = int(val, 0) if stripped.startswith(("0x", "0o", "0b")) else int(float(val))
            except (ValueError, OverflowError):
                ival = 0
        conv = spec if spec.endswith(("x", "X", "o")) else (spec[:-1] + "d")
        out.append(conv % ival)
    elif spec.endswith(("f", "F", "e", "E", "g", "G")):
        val = args[arg_idx] if arg_idx < len(args) else "0.0"
        arg_idx += 1
        try:
            fval = float(val)
        except ValueError:
            fval = 0.0
        out.append(spec % fval)
    else:
        val = args[arg_idx] if arg_idx < len(args) else ""
        arg_idx += 1
        out.append(spec % val)
out.append(fmt[last_end:])
sys.stdout.buffer.write("".join(out).encode("utf-8"))
"""


_POLYFILL_CMDS = ("cat", "printf", "tail", "pwd", "touch", "echo", "python3", "true", "false")
_IN_PROCESS_POLYFILL_CMDS = frozenset(("cat", "printf", "tail", "pwd", "touch", "echo", "true", "false"))

_ECHO_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_POSIX_ESCAPE_RE = re.compile(r"""\\([\\abfnrtv'"]|[0-7]{1,3}|x[0-9a-fA-F]{1,2})""")
_PRINTF_SPEC_RE = re.compile(r"%(?:[-+ #0])?(?:\d+)?(?:\.\d+)?[diuoxXfFeEgGsb%]")


def _unescape_posix(text: str) -> str:
    r"""Раскрыть стандартные POSIX escape-последовательности (\\, \n, \t, \xNN, \NNN)."""
    return _POSIX_ESCAPE_RE.sub(
        lambda m: bytes(m.group(0), "ascii").decode("unicode_escape", errors="replace"),
        text,
    )


def _parse_printf_int(raw: str) -> int:
    """Разобрать целочисленный аргумент ``printf`` (десятичный, ``0x``/``0o``/``0b`` или float)."""
    try:
        return int(raw, 10)
    except ValueError:
        try:
            stripped = raw.lstrip().lstrip("+-").lower()
            if stripped.startswith(("0x", "0o", "0b")):
                return int(raw, 0)
            return int(float(raw))
        except (ValueError, OverflowError):
            return 0


def _normalize_stdin_bytes(input_data: Any) -> bytes | None:
    """Привести строковый или байтовый ``input`` к ``bytes | None``."""
    if isinstance(input_data, str):
        return input_data.encode("utf-8")
    if isinstance(input_data, (bytes, bytearray, memoryview)):
        return bytes(input_data)
    return None


def _validate_polyfill_cwd(cwd: str | os.PathLike[str] | None) -> str:
    """Проверить и нормализовать рабочую директорию для in-process полифилла."""
    if cwd is None:
        return os.getcwd()
    resolved = os.fspath(cwd)
    if not os.path.exists(resolved):
        raise FileNotFoundError(f"Working directory does not exist: {resolved}")
    if not os.path.isdir(resolved):
        raise NotADirectoryError(f"Working directory is not a directory: {resolved}")
    return os.path.abspath(resolved)


def _resolve_polyfill_path(path: str, base_dir: str) -> str:
    """Разрешить относительный путь относительно ``cwd`` без изменения глобального ``os.getcwd()``."""
    return path if os.path.isabs(path) else os.path.join(base_dir, path)


def _parse_tail_args(args: Sequence[str]) -> tuple[int, list[str]]:
    """Разобрать аргументы ``tail`` (``-n N``, ``-nN``, ``-N``) и вернуть ``(n, files)``."""
    n = 10
    files: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-n" and i + 1 < len(args):
            with contextlib.suppress(ValueError):
                n = int(args[i + 1])
            i += 2
        elif a.startswith("-n") and len(a) > 2:
            with contextlib.suppress(ValueError):
                n = int(a[2:])
            i += 1
        elif a.startswith("-") and a[1:].isascii() and a[1:].isdigit():
            n = int(a[1:])
            i += 1
        elif a.startswith("-") and a != "-":
            i += 1
        else:
            files.append(a)
            i += 1
    return n, files


def _polyfill_needs_thread(parts: list[str]) -> bool:
    """Проверить, обращается ли полифилл к файловой системе (нужен ``asyncio.to_thread``)."""
    cmd = parts[0].lower()
    args = parts[1:]
    if cmd == "touch":
        return any(not a.startswith("-") for a in args)
    if cmd == "cat":
        return any(a != "-" for a in args)
    if cmd == "tail":
        _, files = _parse_tail_args(args)
        return any(f != "-" for f in files)
    return False


def _polyfill_echo(args: Sequence[str], env: Mapping[str, str] | None) -> tuple[int, bytes, bytes]:
    newline = True
    escapes = False
    idx = 0
    while idx < len(args) and args[idx].startswith("-") and len(args[idx]) > 1:
        flag = args[idx]
        if all(c in "neE" for c in flag[1:]):
            if "n" in flag:
                newline = False
            if "e" in flag:
                escapes = True
            if "E" in flag:
                escapes = False
            idx += 1
        else:
            break
    text = " ".join(args[idx:])
    if "$" in text:
        env_map: Mapping[str, str] = env if env is not None else os.environ
        text = _ECHO_VAR_RE.sub(
            lambda m: env_map.get(m.group(1) or m.group(2), m.group(0)),
            text,
        )
    if escapes:
        text = _unescape_posix(text)
    return 0, text.encode("utf-8") + (b"\n" if newline else b""), b""


def _polyfill_touch(args: Sequence[str], base_dir: str) -> tuple[int, bytes, bytes]:
    no_create = False
    files: list[str] = []
    for a in args:
        if a in ("-c", "--no-create"):
            no_create = True
        elif not a.startswith("-"):
            files.append(a)
    if not files:
        return 1, b"", b"touch: missing file operand\n"
    for f in files:
        target = _resolve_polyfill_path(f, base_dir)
        try:
            if os.path.exists(target):
                os.utime(target, None)
            elif not no_create:
                parent = os.path.dirname(target)
                if parent and not os.path.isdir(parent):
                    os.makedirs(parent, exist_ok=True)
                with open(target, "ab"):
                    pass
        except OSError as exc:
            return 1, b"", f"touch: {f}: {exc}\n".encode("utf-8", errors="replace")
    return 0, b"", b""


def _polyfill_cat(
    args: Sequence[str],
    base_dir: str,
    stdin_bytes: bytes | None,
) -> tuple[int, bytes, bytes]:
    exit_code = 0
    out_buf = bytearray()
    err_buf = bytearray()
    for f in args or ["-"]:
        if f == "-":
            if stdin_bytes:
                out_buf.extend(stdin_bytes)
            continue
        target = _resolve_polyfill_path(f, base_dir)
        if not os.path.isfile(target):
            err_buf.extend(f"cat: {f}: No such file or directory\n".encode("utf-8", errors="replace"))
            exit_code = 1
        else:
            try:
                with open(target, "rb") as fp:
                    while chunk := fp.read(65536):
                        out_buf.extend(chunk)
            except OSError as exc:
                err_buf.extend(f"cat: {f}: {exc}\n".encode("utf-8", errors="replace"))
                exit_code = 1
    return exit_code, bytes(out_buf), bytes(err_buf)


def _polyfill_tail(
    args: Sequence[str],
    base_dir: str,
    stdin_bytes: bytes | None,
) -> tuple[int, bytes, bytes]:
    n, files = _parse_tail_args(args)
    maxlen = max(0, n)
    out_buf = bytearray()
    for f in files or ["-"]:
        if f == "-":
            lines_deque = collections.deque(io.BytesIO(stdin_bytes or b""), maxlen=maxlen)
        else:
            target = _resolve_polyfill_path(f, base_dir)
            try:
                with open(target, "rb") as fp:
                    lines_deque = collections.deque(fp, maxlen=maxlen)
            except OSError as exc:
                return 1, bytes(out_buf), f"tail: cannot open {f}: {exc}\n".encode("utf-8", errors="replace")
        for line in lines_deque:
            out_buf.extend(line)
    return 0, bytes(out_buf), b""


def _polyfill_printf(args: Sequence[str]) -> tuple[int, bytes, bytes]:
    if not args:
        return 1, b"", b"printf: usage: printf format [arguments...]\n"
    fmt = _unescape_posix(args[0])
    fmt_args = args[1:]
    arg_idx = 0
    out_parts: list[str] = []
    last_end = 0
    for m in _PRINTF_SPEC_RE.finditer(fmt):
        out_parts.append(fmt[last_end : m.start()])
        spec = m.group(0)
        last_end = m.end()
        if spec == "%%":
            out_parts.append("%")
        elif spec.endswith("b"):
            val = fmt_args[arg_idx] if arg_idx < len(fmt_args) else ""
            arg_idx += 1
            out_parts.append(_unescape_posix(str(val)))
        elif spec.endswith(("d", "i", "u", "x", "X", "o")):
            val = fmt_args[arg_idx] if arg_idx < len(fmt_args) else "0"
            arg_idx += 1
            ival = _parse_printf_int(val)
            conv = spec if spec.endswith(("x", "X", "o")) else (spec[:-1] + "d")
            out_parts.append(conv % ival)
        elif spec.endswith(("f", "F", "e", "E", "g", "G")):
            val = fmt_args[arg_idx] if arg_idx < len(fmt_args) else "0.0"
            arg_idx += 1
            try:
                fval = float(val)
            except ValueError:
                fval = 0.0
            out_parts.append(spec % fval)
        else:
            val = fmt_args[arg_idx] if arg_idx < len(fmt_args) else ""
            arg_idx += 1
            out_parts.append(spec % val)
    out_parts.append(fmt[last_end:])
    return 0, "".join(out_parts).encode("utf-8"), b""


def _exec_in_process_polyfill_sync(
    parts: list[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    stdin_bytes: bytes | None = None,
    merge_stderr_to_stdout: bool = False,
) -> tuple[int, bytes, bytes]:
    """Выполнить POSIX-полифилл in-process на Windows без создания дочернего ``python.exe``."""
    cmd = parts[0].lower()
    args = parts[1:]
    base_dir = _validate_polyfill_cwd(cwd)

    if cmd == "true":
        exit_code, stdout, stderr = 0, b"", b""
    elif cmd == "false":
        exit_code, stdout, stderr = 1, b"", b""
    elif cmd == "pwd":
        exit_code, stdout, stderr = 0, (base_dir + "\n").encode("utf-8"), b""
    elif cmd == "echo":
        exit_code, stdout, stderr = _polyfill_echo(args, env)
    elif cmd == "touch":
        exit_code, stdout, stderr = _polyfill_touch(args, base_dir)
    elif cmd == "cat":
        exit_code, stdout, stderr = _polyfill_cat(args, base_dir, stdin_bytes)
    elif cmd == "tail":
        exit_code, stdout, stderr = _polyfill_tail(args, base_dir, stdin_bytes)
    elif cmd == "printf":
        exit_code, stdout, stderr = _polyfill_printf(args)
    else:
        raise ValueError(f"Unsupported in-process polyfill command: {cmd!r}")

    if merge_stderr_to_stdout and stderr:
        return exit_code, stdout + stderr, b""
    return exit_code, stdout, stderr


def _is_echo_flag(token: str) -> bool:
    """Проверить, является ли первый аргумент echo набором флагов (-n/-e/-E)."""
    return len(token) > 1 and token[0] == "-" and all(c in "neE" for c in token[1:])


def _apply_windows_polyfills(parts: list[str]) -> list[str] | None:
    """Эмулировать стандартные POSIX-команды на Windows через Python или встроенные утилиты.

    Возвращает список аргументов для безопасного запуска через subprocess (с sys.executable)
    или None, если полифилл не требуется. Исходный список `parts` не модифицируется.
    Все пользовательские аргументы передаются исключительно через sys.argv (без интерполяции).
    """
    if not parts:
        return None

    first = parts[0].lower()

    if first == "python3":
        return [sys.executable, *parts[1:]]

    if first == "pwd":
        return _py_cmd(_PWD_POLYFILL_SCRIPT)

    if first == "echo":
        echo_args = parts[1:]
        if (not echo_args or not _is_echo_flag(echo_args[0])) and not any("$" in a for a in echo_args):
            return _py_cmd(_ECHO_FAST_SCRIPT, echo_args)
        return _py_cmd(_ECHO_POLYFILL_SCRIPT, echo_args)

    if first == "touch":
        return _py_cmd(_TOUCH_POLYFILL_SCRIPT, parts[1:])

    if first == "cat":
        return _py_cmd(_CAT_POLYFILL_SCRIPT, parts[1:])

    if first == "tail":
        return _py_cmd(_TAIL_POLYFILL_SCRIPT, parts[1:])

    if first == "printf":
        return _py_cmd(_PRINTF_POLYFILL_SCRIPT, parts[1:])

    if first == "true":
        return _py_cmd("")

    if first == "false":
        return _py_cmd("raise SystemExit(1)")

    return None

class LocalTransport(BaseTransport):
    """Выполнение команд локально через subprocess."""

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self._shell_procs: list[_LocalShellProcess] = []

    @property
    def name(self) -> str:
        return "local"

    async def connect(self) -> None:
        self._connected = True

    async def disconnect(self) -> None:
        while self._shell_procs:
            proc = self._shell_procs.pop()
            with contextlib.suppress(Exception):
                proc.terminate()
            with contextlib.suppress(Exception):
                await proc.wait_closed()
        self._connected = False

    async def ping(self, timeout: float | None = None) -> bool:
        """Для локального транспорта всегда True (нет сетевого подключения)."""
        return self._connected

    @staticmethod
    def _has_unquoted_single_quote(command: str) -> bool:
        """Проверить наличие одинарной кавычки вне двойных кавычек."""
        in_double = False
        escaped = False
        for ch in command:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                if in_double:
                    escaped = True
                continue
            if ch == '"':
                in_double = not in_double
            elif ch == "'" and not in_double:
                return True
        return False

    @staticmethod
    def _has_unquoted_shell_operator(command: str) -> bool:
        """Проверить наличие неэкранированных shell-операторов (``&``, ``|``, ``;``, ``>``, ``<``)."""
        in_single = False
        in_double = False
        escaped = False
        for ch in command:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and not in_single:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                continue
            if not in_single and not in_double and ch in "&|;><":
                return True
        return False

    @classmethod
    def _tokenize_windows_posix_command(cls, command: str) -> list[str] | None:
        """Токенизировать POSIX-подобную строку команды на Windows без порчи путей."""
        cmd_stripped = command.strip()
        cmd_first = cmd_stripped.split(None, 1)[0].lower() if cmd_stripped else ""
        if not (cls._has_unquoted_single_quote(command) or cmd_first in _POLYFILL_CMDS):
            return None
        if cls._has_unquoted_shell_operator(command):
            return None
        try:
            parts = shlex.split(command, posix=True)
        except ValueError:
            return None
        return parts or None

    @staticmethod
    def _prepare_cmd_for_platform(command: str | Sequence[str]) -> str:
        """Адаптировать экранирование аргументов (POSIX shlex vs Windows CommandLineToArgvW)."""
        if sys.platform != "win32":
            if isinstance(command, (list, tuple)):
                return shlex.join([str(c) for c in command])
            return str(command)

        # Обработка на платформе Windows
        if isinstance(command, (list, tuple)):
            parts = [str(c) for c in command]
            polyfilled = _apply_windows_polyfills(parts)
            final_parts = polyfilled if polyfilled is not None else parts
            return subprocess.list2cmdline(final_parts)

        if not isinstance(command, str):
            return str(command)

        parts = LocalTransport._tokenize_windows_posix_command(command)
        if parts is not None:
            polyfilled = _apply_windows_polyfills(parts)
            final_parts = polyfilled if polyfilled is not None else parts
            return subprocess.list2cmdline(final_parts)

        return command

    def _prepare_subprocess_call(
        self,
        command: str | Sequence[str],
        *,
        merge_stderr_to_stdout: bool = False,
        **kwargs: Any,
    ) -> tuple[list[str] | None, str, dict[str, Any], str, bytes | None]:
        """Подготовить аргументы и параметры для ``asyncio.create_subprocess_{exec,shell}``."""
        raw_cmd_str = (
            command if isinstance(command, str) else " ".join(str(c) for c in command)
        )

        env = kwargs.get("env")
        final_env: dict[str, str] | None = {**os.environ, **env} if env else None

        stdin_bytes = _normalize_stdin_bytes(kwargs.get("input"))

        proc_kwargs: dict[str, Any] = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": (
                asyncio.subprocess.STDOUT
                if merge_stderr_to_stdout
                else asyncio.subprocess.PIPE
            ),
            "env": final_env,
            "cwd": kwargs.get("cwd"),
            **subprocess_isolation_kwargs(),
        }
        if stdin_bytes is not None:
            proc_kwargs["stdin"] = asyncio.subprocess.PIPE

        # Определение способа запуска: exec (без shell) vs shell без повторной токенизации
        exec_parts: list[str] | None = None
        if isinstance(command, (list, tuple)):
            parts = [str(c) for c in command]
            if sys.platform == "win32":
                polyfilled = _apply_windows_polyfills(parts)
                exec_parts = polyfilled if polyfilled is not None else parts
                cmd_to_exec = subprocess.list2cmdline(exec_parts)
            else:
                exec_parts = parts
                cmd_to_exec = shlex.join(parts)
        elif isinstance(command, str) and sys.platform == "win32":
            sh_parts = self._tokenize_windows_posix_command(command)
            if sh_parts is not None:
                polyfilled = _apply_windows_polyfills(sh_parts)
                exec_parts = polyfilled
                final_parts = polyfilled if polyfilled is not None else sh_parts
                cmd_to_exec = subprocess.list2cmdline(final_parts)
            else:
                cmd_to_exec = command
        else:
            cmd_to_exec = str(command)

        return exec_parts, cmd_to_exec, proc_kwargs, raw_cmd_str, stdin_bytes

    @staticmethod
    async def _spawn_process(
        exec_parts: list[str] | None,
        cmd_to_exec: str,
        proc_kwargs: dict[str, Any],
    ) -> asyncio.subprocess.Process:
        """Создать локальный дочерний процесс (exec или shell)."""
        if exec_parts:
            return await asyncio.create_subprocess_exec(
                exec_parts[0],
                *exec_parts[1:],
                **proc_kwargs,
            )
        return await asyncio.create_subprocess_shell(cmd_to_exec, **proc_kwargs)

    @staticmethod
    async def _close_process_transport(proc: asyncio.subprocess.Process) -> None:
        """Закрыть транспорт завершённого процесса во избежание ResourceWarning/RuntimeWarning."""
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()
            with contextlib.suppress(Exception):
                await asyncio.sleep(0)

    @classmethod
    def _resolve_in_process_polyfill(cls, command: str | Sequence[str]) -> list[str] | None:
        """Вернуть токены POSIX-полифилла для быстрого in-process запуска на Windows."""
        if sys.platform != "win32":
            return None
        if isinstance(command, (list, tuple)):
            parts = [str(c) for c in command]
        elif isinstance(command, str):
            parts = cls._tokenize_windows_posix_command(command)
        else:
            return None
        if parts and parts[0].lower() in _IN_PROCESS_POLYFILL_CMDS:
            return parts
        return None

    async def _run_in_process_polyfill(
        self,
        command: str | Sequence[str],
        parts: list[str],
        *,
        timeout: float | None = None,
        merge_stderr_to_stdout: bool = False,
        kwargs: Mapping[str, Any],
    ) -> tuple[int, bytes, bytes, float]:
        """Запустить Windows POSIX-полифилл in-process (с выносом дискового I/O в поток)."""
        start_time = time.monotonic()
        raw_cmd_str = command if isinstance(command, str) else " ".join(str(c) for c in command)
        cwd = kwargs.get("cwd")
        env = kwargs.get("env")
        final_env: dict[str, str] | None = {**os.environ, **env} if env else None
        stdin_bytes = _normalize_stdin_bytes(kwargs.get("input"))

        if _polyfill_needs_thread(parts):
            coro = asyncio.to_thread(
                _exec_in_process_polyfill_sync,
                parts,
                cwd=cwd,
                env=final_env,
                stdin_bytes=stdin_bytes,
                merge_stderr_to_stdout=merge_stderr_to_stdout,
            )
            try:
                exit_code, stdout, stderr = (
                    await asyncio.wait_for(coro, timeout=timeout)
                    if timeout is not None
                    else await coro
                )
            except builtins.TimeoutError as exc:
                raise TimeoutError(
                    f"Local command timed out after {timeout}s",
                    command=raw_cmd_str,
                    host="localhost",
                ) from exc
        else:
            exit_code, stdout, stderr = _exec_in_process_polyfill_sync(
                parts,
                cwd=cwd,
                env=final_env,
                stdin_bytes=stdin_bytes,
                merge_stderr_to_stdout=merge_stderr_to_stdout,
            )
        return exit_code, stdout, stderr, time.monotonic() - start_time

    async def _exec_raw(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> tuple[int, bytes, bytes, float]:
        """Запустить процесс и вернуть сырые байты (exit_code, stdout, stderr, duration)."""
        polyfill_parts = self._resolve_in_process_polyfill(command)
        if polyfill_parts is not None:
            return await self._run_in_process_polyfill(
                command,
                polyfill_parts,
                timeout=timeout,
                merge_stderr_to_stdout=bool(kwargs.get("merge_stderr_to_stdout", False)),
                kwargs=kwargs,
            )

        start_time = time.monotonic()
        exec_parts, cmd_to_exec, proc_kwargs, raw_cmd_str, stdin_bytes = (
            self._prepare_subprocess_call(command, **kwargs)
        )
        proc = await self._spawn_process(exec_parts, cmd_to_exec, proc_kwargs)

        try:
            comm_coro = (
                proc.communicate(stdin_bytes)
                if stdin_bytes is not None
                else proc.communicate()
            )
            stdout, stderr = await asyncio.wait_for(
                comm_coro,
                timeout=timeout,
            )
        except builtins.TimeoutError as exc:
            await terminate_subprocess_on_abort(proc, close_transport=False)
            raise TimeoutError(
                f"Local command timed out after {timeout}s",
                command=raw_cmd_str,
                host="localhost",
            ) from exc
        except BaseException:
            await terminate_subprocess_on_abort(proc, close_transport=False)
            raise
        finally:
            await self._close_process_transport(proc)

        duration = time.monotonic() - start_time
        return (proc.returncode or 0, stdout or b"", stderr or b"", duration)

    async def run(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Result:
        cmd_str = command if isinstance(command, str) else " ".join(str(c) for c in command)
        exit_code, stdout, stderr, duration = await self._exec_raw(
            command, timeout=timeout, **kwargs
        )
        return Result(
            exit_code=exit_code,
            stdout=stdout.decode("utf-8", errors="replace") if stdout else "",
            stderr=stderr.decode("utf-8", errors="replace") if stderr else "",
            duration=duration,
            command=cmd_str,
            host="localhost",
        )

    async def run_bytes(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> bytes:
        """Выполнить команду локально и вернуть сырой байтовый stdout."""
        raise_on_error = kwargs.pop("raise_on_error", False)
        cmd_str = command if isinstance(command, str) else " ".join(str(c) for c in command)
        exit_code, stdout, stderr, _ = await self._exec_raw(
            command, timeout=timeout, **kwargs
        )
        if raise_on_error and exit_code != 0:
            raise ExecutionError(
                f"Command failed with exit code {exit_code}",
                command=cmd_str,
                exit_code=exit_code,
                stdout=stdout.decode("utf-8", errors="replace"),
                stderr=stderr.decode("utf-8", errors="replace"),
            )
        return stdout

    @staticmethod
    def _write_file_sync(remote_path: str, data: bytes, mode: int | None) -> None:
        path = Path(remote_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if mode is not None and sys.platform != "win32":
            os.chmod(path, mode)

    @staticmethod
    def _mkdir_sync(remote_path: str, parents: bool, exist_ok: bool, mode: int | None) -> None:
        path = Path(remote_path)
        path.mkdir(parents=parents, exist_ok=exist_ok)
        if mode is not None and sys.platform != "win32":
            os.chmod(path, mode)

    @staticmethod
    def _stat_sync(remote_path: str) -> FileStat:
        import stat as stat_module

        st = os.stat(remote_path, follow_symlinks=False)
        mode = st.st_mode
        return {
            "size": st.st_size,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "permissions": oct(mode),
            "atime": st.st_atime,
            "mtime": st.st_mtime,
            "is_file": stat_module.S_ISREG(mode),
            "is_dir": stat_module.S_ISDIR(mode),
            "is_symlink": stat_module.S_ISLNK(mode),
        }

    @staticmethod
    def _upload_sync(
        local_path: str,
        remote_path: str,
        need_total: bool,
        *,
        recurse: bool = False,
    ) -> int | None:
        import shutil

        src = Path(local_path)
        dst = Path(remote_path)
        if src.is_dir():
            if not recurse:
                raise FileTransferError(
                    f"Source path {local_path!r} is a directory; pass recurse=True to copy directories",
                    host="localhost",
                )
            shutil.copytree(src, dst, dirs_exist_ok=True, symlinks=True)
            if need_total:
                return int(
                    sum(
                        p.stat().st_size
                        for p in src.rglob("*")
                        if not p.is_symlink() and p.is_file()
                    )
                )
            return None
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return int(src.stat().st_size) if need_total else None

    async def read_file(self, remote_path: str) -> bytes:
        """Прочитать локальный файл в память (bytes) без блокировки event loop."""
        try:
            return await asyncio.to_thread(Path(remote_path).read_bytes)
        except OSError as e:
            raise ConnectionError(
                f"Local read_file failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def iter_file_chunks(
        self,
        remote_path: str,
        chunk_size: int = 65536,
    ) -> AsyncIterator[bytes]:
        """Потоково читать локальный файл чанками без полной буферизации в памяти."""
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        try:
            chunks = _iter_local_file_chunks(Path(remote_path), chunk_size)
            async with _maybe_aclosing(chunks):
                async for chunk in chunks:
                    yield chunk
        except OSError as e:
            raise ConnectionError(
                f"Local read_file failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    @staticmethod
    def _read_file_tail_sync(remote_path: str, max_bytes: int) -> bytes:
        if max_bytes <= 0:
            return b""
        p = Path(remote_path)
        with p.open("rb") as f:
            try:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                offset = max(0, size - max_bytes)
                f.seek(offset, os.SEEK_SET)
                return f.read(max_bytes)
            except OSError:
                data = f.read()
                return data[-max_bytes:]

    async def read_file_tail(self, remote_path: str, max_bytes: int = 65536) -> bytes:
        """Прочитать последние ``max_bytes`` байт локального файла без полной буферизации."""
        try:
            return await asyncio.to_thread(self._read_file_tail_sync, remote_path, max_bytes)
        except OSError as e:
            raise ConnectionError(
                f"Local read_file_tail failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def write_file(
        self,
        remote_path: str,
        data: bytes,
        mode: int | None = None,
    ) -> None:
        """Записать байты в локальный файл и опционально применить chmod."""
        try:
            await asyncio.to_thread(self._write_file_sync, remote_path, data, mode)
        except OSError as e:
            raise ConnectionError(
                f"Local write_file failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def exists(self, remote_path: str) -> bool:
        """Проверить существование локального файла или директории."""
        return await asyncio.to_thread(Path(remote_path).exists)

    async def mkdir(
        self,
        remote_path: str,
        parents: bool = True,
        exist_ok: bool = True,
        mode: int | None = None,
    ) -> None:
        """Создать локальную директорию и опционально применить chmod."""
        try:
            await asyncio.to_thread(
                self._mkdir_sync, remote_path, parents, exist_ok, mode
            )
        except OSError as e:
            raise ConnectionError(
                f"Local mkdir failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def chmod(self, remote_path: str, mode: int) -> None:
        """Изменить права доступа к локальному файлу."""
        try:
            if sys.platform != "win32":
                await asyncio.to_thread(os.chmod, remote_path, mode)
        except OSError as e:
            raise ConnectionError(
                f"Local chmod failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def stat(self, remote_path: str) -> FileStat:
        """Получить метаданные локального файла."""
        try:
            return await asyncio.to_thread(self._stat_sync, remote_path)
        except OSError as e:
            raise ConnectionError(
                f"Local stat failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def listdir(self, remote_path: str = ".") -> list[str]:
        """Список файлов в локальной директории."""
        try:
            return await asyncio.to_thread(os.listdir, remote_path)
        except OSError as e:
            raise ConnectionError(
                f"Local listdir failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def remove_file(self, remote_path: str) -> None:
        """Удалить локальный файл."""
        try:
            await asyncio.to_thread(Path(remote_path).unlink)
        except OSError as e:
            raise ConnectionError(
                f"Local remove_file failed for {remote_path}: {e}",
                host="localhost",
            ) from e

    async def upload(
        self,
        local_path: str,
        remote_path: str,
        recurse: bool = False,
        **kwargs: Any,
    ) -> None:
        """Скопировать локальный файл или директорию."""
        progress_callback = kwargs.pop("progress_callback", None)
        need_total = callable(progress_callback)
        try:
            total = await asyncio.to_thread(
                self._upload_sync,
                local_path,
                remote_path,
                need_total,
                recurse=recurse,
            )
            if callable(progress_callback) and total is not None:
                progress_callback(total, total)
        except OSError as e:
            raise ConnectionError(
                f"Local upload failed from {local_path} to {remote_path}: {e}",
                host="localhost",
            ) from e

    async def download(
        self,
        remote_path: str,
        local_path: str,
        recurse: bool = False,
        **kwargs: Any,
    ) -> None:
        """Скопировать локальный файл или директорию в назначение."""
        await self.upload(remote_path, local_path, recurse=recurse, **kwargs)

    async def open_shell(
        self,
        term_type: str = "xterm",
        term_size: tuple[int, int] = (80, 24),
        **kwargs: Any,
    ) -> _LocalShellProcess:
        """Открыть интерактивную stateful shell-сессию локально."""
        if not self._connected:
            raise ConnectionError(
                "Local transport is not connected. Call connect() first",
                host="localhost",
            )

        shell_bin = _resolve_default_shell(kwargs.pop("shell", None))

        env = {
            **os.environ,
            "TERM": term_type,
            "COLUMNS": str(term_size[0]),
            "LINES": str(term_size[1]),
        }
        shell_args: list[str] = []
        if sys.platform == "win32" and Path(shell_bin).stem.lower() == "cmd":
            shell_args.append("/Q")
        proc = await asyncio.create_subprocess_exec(
            shell_bin,
            *shell_args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
            **subprocess_isolation_kwargs(),
        )
        wrapped = _LocalShellProcess(proc, term_size=term_size, shell=shell_bin)
        self._shell_procs.append(wrapped)
        return wrapped

    async def stream(
        self,
        command: str | Sequence[str],
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        merge_stderr = bool(kwargs.pop("merge_stderr", True))
        raw_max_line = kwargs.pop("max_line_bytes", None)
        max_line_bytes = int(raw_max_line) if isinstance(raw_max_line, (int, float)) and raw_max_line > 0 else None
        polyfill_parts = self._resolve_in_process_polyfill(command)
        if polyfill_parts is not None:
            _, stdout, _, _ = await self._run_in_process_polyfill(
                command,
                polyfill_parts,
                timeout=timeout,
                merge_stderr_to_stdout=merge_stderr,
                kwargs=kwargs,
            )
            for raw_line in io.BytesIO(stdout):
                yield bound_stream_line(raw_line.decode("utf-8", errors="replace").rstrip(), max_line_bytes)
            return
        exec_parts, cmd_to_exec, proc_kwargs, raw_cmd_str, stdin_bytes = (
            self._prepare_subprocess_call(
                command,
                merge_stderr_to_stdout=merge_stderr,
                **kwargs,
            )
        )
        if not merge_stderr:
            proc_kwargs["stderr"] = asyncio.subprocess.DEVNULL
        proc = await self._spawn_process(exec_parts, cmd_to_exec, proc_kwargs)
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        try:
            if stdin_bytes is not None and proc.stdin is not None:
                proc.stdin.write(stdin_bytes)
                with contextlib.suppress(Exception):
                    await proc.stdin.drain()
                proc.stdin.close()
            if proc.stdout is not None:
                while True:
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise builtins.TimeoutError
                        line = await asyncio.wait_for(
                            proc.stdout.readline(),
                            timeout=remaining,
                        )
                    else:
                        line = await proc.stdout.readline()
                    if not line:
                        break
                    yield bound_stream_line(line.decode("utf-8", errors="replace").rstrip(), max_line_bytes)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise builtins.TimeoutError
                await asyncio.wait_for(proc.wait(), timeout=remaining)
            else:
                await proc.wait()
        except builtins.TimeoutError as exc:
            await terminate_subprocess_on_abort(proc, close_transport=False)
            raise TimeoutError(
                f"Local stream timed out after {timeout}s",
                command=raw_cmd_str,
                host="localhost",
            ) from exc
        finally:
            if proc.returncode is None:
                await terminate_subprocess_on_abort(proc, close_transport=False)
            await self._close_process_transport(proc)

