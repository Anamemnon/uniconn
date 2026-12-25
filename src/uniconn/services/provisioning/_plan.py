# src/uniconn/services/provisioning/_plan.py
"""Аккумулятор изменений (ChangePlan) и базовые POSIX/FS-утилиты для идемпотентного провижининга."""

from __future__ import annotations

import difflib
import shlex
import shutil
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ...exceptions import ExecutionError, UniconnError
from ...result import EnsureResult

if TYPE_CHECKING:
    from ...core.connection import Connection


def _parse_mode(mode: int | str | None) -> int | None:
    """Нормализовать права доступа (``int`` вроде ``0o644`` или восьмеричную строку ``'0644'``/``'644'``)."""
    if mode is None:
        return None
    if isinstance(mode, int) and not isinstance(mode, bool):
        return mode & 0o7777
    if isinstance(mode, str):
        cleaned = mode.strip()
        try:
            return int(cleaned, 8) & 0o7777
        except ValueError as exc:
            raise ValueError(f"Invalid octal file mode: {mode!r}") from exc
    raise ValueError(f"Unsupported file mode type: {type(mode).__name__}")


def extract_stat_mode(st: Mapping[str, Any]) -> int:
    """Извлечь числовые права доступа (0o7777) из словаря FileStat."""
    for key in ("mode", "permissions"):
        raw = st.get(key)
        if raw is not None:
            return (int(raw, 0) if isinstance(raw, str) else int(raw)) & 0o7777
    return -1


@dataclass(slots=True)
class ChangePlan:
    """Аккумулятор запланированных действий и unified diff для операций ``ensure_*``.

    Устраняет дублирование списков ``actions``, ``diff_parts``, вычисления ``difflib.unified_diff``
    и формирования ``EnsureResult`` для обычного и ``dry_run`` режимов.
    """

    target: str
    state: str
    is_dry_run: bool
    actions: list[str] = field(default_factory=list)
    diff_parts: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        """Вернуть ``True``, если зарегистрировано хотя бы одно изменение."""
        return bool(self.actions)

    @property
    def full_diff(self) -> str | None:
        """Собрать итоговый unified diff из всех накопленных фрагментов."""
        if not self.diff_parts:
            return None
        return "\n".join(part.rstrip("\n") for part in self.diff_parts if part) + "\n"

    def record(self, action: str, diff_entry: str | None = None) -> None:
        """Зарегистрировать выполненное/запланированное действие и опциональный фрагмент diff."""
        self.actions.append(action)
        if diff_entry:
            self.diff_parts.append(diff_entry)

    def add_text_diff(
        self,
        before: str,
        after: str,
        *,
        fromfile: str,
        tofile: str,
        action: str | None = None,
        fallback_diff: str | None = None,
    ) -> None:
        """Вычислить unified diff между двумя текстами и добавить его в план."""
        computed = "".join(
            difflib.unified_diff(
                before.splitlines(keepends=True),
                after.splitlines(keepends=True),
                fromfile=fromfile,
                tofile=tofile,
            )
        )
        diff_entry = computed or fallback_diff
        if action is not None:
            self.record(action, diff_entry)
        elif diff_entry:
            self.diff_parts.append(diff_entry)

    def to_result(
        self,
        *,
        ok: bool = True,
        unchanged_details: str,
        changed_prefix: str,
        dry_run_prefix: str,
        reboot_required: bool = False,
        backup_path: str | None = None,
    ) -> EnsureResult:
        """Сформировать ``EnsureResult`` на основе накопленных изменений."""
        if not self.changed:
            return EnsureResult(
                target=self.target,
                state=self.state,
                changed=False,
                ok=ok,
                details=unchanged_details,
                dry_run=self.is_dry_run,
                diff=None,
                reboot_required=reboot_required,
                backup_path=None,
            )
        actions_summary = ", ".join(self.actions)
        if self.is_dry_run:
            return EnsureResult(
                target=self.target,
                state=self.state,
                changed=True,
                ok=ok,
                details=f"{dry_run_prefix}: {actions_summary}",
                dry_run=True,
                diff=self.full_diff,
                reboot_required=reboot_required,
                backup_path=None,
            )
        return EnsureResult(
            target=self.target,
            state=self.state,
            changed=True,
            ok=ok,
            details=f"{changed_prefix}: {actions_summary}",
            dry_run=False,
            diff=self.full_diff,
            reboot_required=reboot_required,
            backup_path=backup_path,
        )


def can_inspect_in_dry_run(conn: Connection) -> bool:
    """Проверить, можно ли безопасно выполнить read-only чтение с хоста при dry_run."""
    if not conn.dry_run:
        return True
    return conn.transport.is_connected or conn.transport_name in ("local", "replay")


def _can_use_sudo_shell(conn: Connection, *, sudo: bool) -> bool:
    """Проверить, можно ли выполнять POSIX sudo-команды чтения (``test -f``/``cat --``)."""
    return (
        sudo
        and not (conn.transport_name == "local" and sys.platform == "win32")
        and not bool(getattr(conn, "_force_dry_run", False))
    )


async def probe_file_exists(conn: Connection, path_str: str, *, sudo: bool = False) -> bool:
    """Проверить существование файла с fallback на ``sudo test -f`` (без учёта ``_dry_run``)."""
    file_exists = await conn.files.exists(path_str)
    if not file_exists and _can_use_sudo_shell(conn, sudo=sudo):
        chk = await conn.run(
            f"test -f {shlex.quote(path_str)}",
            sudo=True,
            raise_on_error=False,
            dry_run=False,
        )
        if not getattr(chk, "_dry_run", False):
            file_exists = chk.ok
    return file_exists


async def probe_and_read_file(
    conn: Connection,
    path_str: str,
    *,
    sudo: bool = False,
    encoding: str | None = "utf-8",
) -> tuple[bool, bytes | str | None, Exception | None]:
    """Проверить существование файла и прочитать его содержимое с безопасным ``sudo``-fallback.

    Возвращает ``(file_exists, content, read_error)``. Никогда не трактует синтетический
    ``Result(_dry_run=True)`` как реально существующий пустой файл. При ``encoding=None``
    ``sudo``-fallback использует ``conn.run_bytes()`` без порчи бинарных данных.
    """
    file_exists = await probe_file_exists(conn, path_str, sudo=sudo)
    if not file_exists:
        return False, None, None

    try:
        raw = await conn.files.read_file(path_str, encoding=encoding)
        if encoding is None:
            data: bytes | str = raw if isinstance(raw, bytes) else raw.encode("utf-8")
        else:
            data = raw if isinstance(raw, str) else raw.decode(encoding)
        return True, data, None
    except (OSError, UniconnError, UnicodeDecodeError) as read_exc:
        if not _can_use_sudo_shell(conn, sudo=sudo):
            return True, None, read_exc
        q_path = shlex.quote(path_str)
        if encoding is None:
            try:
                raw_bytes = await conn.run_bytes(
                    f"cat -- {q_path}",
                    sudo=True,
                    raise_on_error=True,
                    dry_run=False,
                )
                return True, raw_bytes, None
            except (OSError, UniconnError) as sudo_exc:
                return True, None, sudo_exc
        cat_res = await conn.run(
            f"cat -- {q_path}",
            sudo=True,
            raise_on_error=False,
            dry_run=False,
        )
        if getattr(cat_res, "_dry_run", False):
            return True, None, read_exc
        if not cat_res.ok:
            err_msg = cat_res.stderr.strip() or str(read_exc)
            return (
                True,
                None,
                ExecutionError(
                    err_msg,
                    command=cat_res.command,
                    exit_code=cat_res.exit_code,
                    stderr=cat_res.stderr,
                ),
            )
        return True, cat_res.stdout, None


async def get_owner_group(
    conn: Connection,
    path_str: str,
    *,
    sudo: bool = False,
    is_link: bool = False,
) -> tuple[str | None, str | None]:
    """Получить текущие имя владельца и группы файла или директории."""
    if conn.transport_name == "local":
        if sys.platform == "win32":
            return None, None
        if not sudo:
            eff_path = Path(conn.context.resolve_path(path_str))
            try:
                import grp
                import pwd

                st = eff_path.lstat() if is_link else eff_path.stat()
                return pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name
            except Exception:
                return None, None

    q_path = shlex.quote(path_str)
    gnu_flag = "" if is_link else "-L "
    bsd_flag = "-L " if not is_link else ""
    ls_flag = "-ld" if is_link else "-ldL"
    cmd = (
        f"stat {gnu_flag}-c '%U:%G' {q_path} 2>/dev/null "
        f"|| stat {bsd_flag}-f '%Su:%Sg' {q_path} 2>/dev/null "
        f"|| ls {ls_flag} {q_path}"
    )
    res = await conn.run(
        cmd,
        sudo=sudo,
        raise_on_error=False,
        dry_run=False,
    )
    if res.ok and res.text:
        first_line = res.text.splitlines()[0].strip()
        if ":" in first_line and " " not in first_line:
            u_str, g_str = first_line.split(":", 1)
            return u_str.strip(), g_str.strip()
        parts = first_line.split()
        if len(parts) >= 4:
            return parts[2].strip(), parts[3].strip()
    return None, None


async def apply_owner_group(
    conn: Connection,
    path_str: str,
    *,
    owner: str | None,
    group: str | None,
    recurse: bool = False,
    is_link: bool = False,
    sudo: bool = False,
) -> None:
    """Применить владельца и/или группу к пути."""
    if owner is None and group is None:
        return
    if conn.transport_name == "local":
        if sys.platform == "win32":
            return
        if not sudo and not recurse and not is_link:
            eff_path = Path(conn.context.resolve_path(path_str))
            shutil.chown(eff_path, user=owner, group=group)  # type: ignore[arg-type]
            return

    flags: list[str] = []
    if is_link:
        flags.append("-h")
    if recurse:
        flags.append("-R")
    flag_str = (" ".join(flags) + " ") if flags else ""
    if owner is not None and group is not None:
        cmd = f"chown {flag_str}{shlex.quote(f'{owner}:{group}')} {shlex.quote(path_str)}"
    elif owner is not None:
        cmd = f"chown {flag_str}{shlex.quote(owner)} {shlex.quote(path_str)}"
    else:
        if group is None:
            raise ValueError("Either owner or group must be specified")
        cmd = f"chgrp {flag_str}{shlex.quote(group)} {shlex.quote(path_str)}"
    await conn.run(cmd, sudo=sudo, raise_on_error=True, dry_run=False)

