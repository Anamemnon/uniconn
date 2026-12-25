# src/uniconn/core/scripts.py
"""Исполнение локальных скриптов на удалённом или локальном хосте (ScriptExecutionManager)."""

from __future__ import annotations

import asyncio
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import SecretStr

from ..exceptions import PolicyViolationError
from ..result import Result
from ._shell_quoting import ps_quote
from .pipeline import check_connection_policy_gate, has_connection_policy_gate

_MAX_SCRIPT_INSPECT_BYTES = 1024 * 1024  # 1 MiB


def _read_script_for_policy(path: Path) -> str:
    size = path.stat().st_size
    if size > _MAX_SCRIPT_INSPECT_BYTES:
        raise PolicyViolationError(
            f"Script {str(path)!r} ({size} bytes) exceeds maximum static policy inspection limit "
            f"({_MAX_SCRIPT_INSPECT_BYTES} bytes); denied fail-closed",
            decision="DENY",
            violations=[],
            rule_names=["script_size_limit_guard"],
            command=f"script:{path.name} ({size} bytes)",
        )
    with path.open("rb") as fh:
        return fh.read(_MAX_SCRIPT_INSPECT_BYTES).decode("utf-8", errors="replace")

if TYPE_CHECKING:
    from .connection import Connection


async def run_script(
    conn: Connection,
    local_path: str | Path,
    args: Sequence[str] | None = None,
    *,
    interpreter: str | None = None,
    sudo: bool = False,
    sudo_user: str | None = None,
    sudo_password: str | SecretStr | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    raise_on_error: bool = False,
    sensitive: bool = False,
    dry_run: bool | None = None,
) -> Result:
    """Загрузить локальный скрипт во временную директорию, выполнить и гарантированно удалить."""
    script_path = Path(local_path)
    if not script_path.is_file():
        raise FileNotFoundError(f"Local script not found: {local_path}")

    effective_dry_run = conn._effective_dry_run(dry_run)
    is_winrm = conn.transport_name in ("winrm", "wsman")
    if has_connection_policy_gate(conn):
        script_text = await asyncio.to_thread(_read_script_for_policy, script_path)
        await check_connection_policy_gate(
            conn,
            action_type="command_execution",
            tool_name="conn.run_script",
            command=script_text,
            sudo=sudo,
            sensitive=sensitive,
            dry_run=effective_dry_run,
        )
    async with conn.temp_dir(dry_run=effective_dry_run) as remote_dir:
        if conn.transport_name == "local" and not effective_dry_run:
            remote_script = str(Path(remote_dir) / script_path.name)
        elif is_winrm and ("\\" in remote_dir or ":" in remote_dir):
            clean_dir = remote_dir.rstrip("\\/")
            remote_script = f"{clean_dir}\\{script_path.name}"
        else:
            remote_script = f"{remote_dir.rstrip('/')}/{script_path.name}"
        if not effective_dry_run:
            await conn.files.upload(str(script_path), remote_script)
            await conn.files.chmod(remote_script, 0o700)

        if is_winrm:
            arg_tokens = [ps_quote(str(a)) for a in (args or ())]
            if interpreter:
                raw_parts = shlex.split(interpreter, posix=False)
                interp_parts = [
                    ps_quote(
                        p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in ('"', "'") else p
                    )
                    for p in raw_parts
                ]
                exec_target: str | list[str] = " ".join(
                    ["&", *interp_parts, ps_quote(remote_script), *arg_tokens]
                )
            else:
                exec_target = " ".join(["&", ps_quote(remote_script), *arg_tokens])
        else:
            if interpreter:
                cmd_parts: list[str] = [*shlex.split(interpreter, posix=True), remote_script]
            else:
                cmd_parts = [remote_script]

            if args:
                cmd_parts.extend(str(a) for a in args)
            exec_target = cmd_parts

        if env:
            with conn.env(dict(env)):
                return await conn.run(
                    exec_target,
                    timeout=timeout,
                    raise_on_error=raise_on_error,
                    sudo=sudo,
                    sudo_user=sudo_user,
                    sudo_password=sudo_password,
                    sensitive=sensitive,
                    dry_run=effective_dry_run,
                )
        return await conn.run(
            exec_target,
            timeout=timeout,
            raise_on_error=raise_on_error,
            sudo=sudo,
            sudo_user=sudo_user,
            sudo_password=sudo_password,
            sensitive=sensitive,
            dry_run=effective_dry_run,
        )


class ScriptExecutionManager:
    """Менеджер загрузки, подготовки и запуска локальных скриптов во временной директории хоста."""

    run_script = staticmethod(run_script)


__all__ = [
    "ScriptExecutionManager",
    "run_script",
]
