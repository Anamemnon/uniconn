# src/uniconn/core/context.py
"""Управление контекстом выполнения команд (стеки рабочей директории, окружения и временных папок)."""

from __future__ import annotations

import contextlib
import contextvars
import ntpath
import os
import posixpath
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .connection import Connection


def _is_remote_abs_path(path_str: str) -> bool:
    r"""Проверить, является ли путь абсолютным (POSIX ``/``, Windows ``C:\`` или UNC ``\\``)."""
    if posixpath.isabs(path_str) or ntpath.isabs(path_str) or path_str.startswith(("/", "\\\\")):
        return True
    return len(path_str) >= 3 and path_str[1] == ":" and path_str[2] in ("/", "\\")


def _join_remote_paths(base: str, rel: str) -> str:
    """Склеить базовый и относительный путь с сохранением стиля разделителей (Windows или POSIX)."""
    if "\\" in base or (len(base) >= 2 and base[1] == ":"):
        clean_base = base.rstrip("\\/")
        clean_rel = rel.lstrip("\\/").replace("/", "\\")
        return f"{clean_base}\\{clean_rel}" if clean_rel else clean_base
    return posixpath.join(base, rel)


class _ContextVarStackManager:
    """Универсальный (sync + async) контекстный менеджер поверх ``contextvars.ContextVar``."""

    def __init__(self, var: contextvars.ContextVar[tuple[Any, ...]]) -> None:
        self._var = var
        self._token_var: contextvars.ContextVar[tuple[contextvars.Token[tuple[Any, ...]], ...]] = (
            contextvars.ContextVar(
                f"uniconn_ctx_tokens_{id(self)}",
                default=(),
            )
        )

    def _next_frame(self, current: tuple[Any, ...]) -> Any:
        raise NotImplementedError

    def __enter__(self) -> None:
        """Добавить фрейм в изолированный стек текущей задачи/потока."""
        current = self._var.get()
        var_tok = self._var.set((*current, self._next_frame(current)))
        self._token_var.set((*self._token_var.get(), var_tok))

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Удалить фрейм текущего контекста из стека."""
        toks = self._token_var.get()
        if toks:
            var_tok = toks[-1]
            self._token_var.set(toks[:-1])
            with contextlib.suppress(ValueError):
                self._var.reset(var_tok)

    async def __aenter__(self) -> None:
        """Асинхронный вход в контекст."""
        self.__enter__()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Асинхронный выход из контекста."""
        self.__exit__(exc_type, exc_val, exc_tb)


class CwdContext(_ContextVarStackManager):
    """Универсальный (sync + async) контекстный менеджер смены рабочей директории."""

    def __init__(
        self,
        cwd_var: contextvars.ContextVar[tuple[str, ...]],
        new_cwd: str,
    ) -> None:
        """Инициализировать контекст рабочей директории."""
        super().__init__(cwd_var)
        self._new_cwd = new_cwd

    def _next_frame(self, current: tuple[Any, ...]) -> str:
        """Вычислить следующую директорию стека с учётом относительных путей."""
        if current and not _is_remote_abs_path(self._new_cwd):
            return _join_remote_paths(str(current[-1]), self._new_cwd)
        return self._new_cwd


class EnvContext(_ContextVarStackManager):
    """Универсальный (sync + async) контекстный менеджер переменных окружения."""

    def __init__(
        self,
        env_var: contextvars.ContextVar[tuple[dict[str, str], ...]],
        env_vars: dict[str, str],
    ) -> None:
        """Инициализировать контекст переменных окружения."""
        super().__init__(env_var)
        self._env_vars = dict(env_vars)

    def _next_frame(self, current: tuple[Any, ...]) -> dict[str, str]:
        """Вернуть копию фрейма переменных окружения для добавления в стек."""
        del current
        return dict(self._env_vars)


class TempDirContext:
    """Асинхронный контекстный менеджер временной директории на хосте."""

    def __init__(
        self,
        conn: Connection,
        prefix: str = "uniconn_",
        suffix: str = "",
        dir: str | os.PathLike[str] | None = None,
        *,
        dry_run: bool | None = None,
    ) -> None:
        """Инициализировать контекстный менеджер временной директории."""
        self._conn = conn
        self._prefix = prefix
        self._suffix = suffix
        self._dir = os.fspath(dir) if dir is not None else None
        self._dry_run = dry_run
        self._path: str | None = None

    async def __aenter__(self) -> str:
        """Создать временную директорию на хосте."""
        self._path = await self._conn._create_temp_dir(
            prefix=self._prefix,
            suffix=self._suffix,
            dir=self._dir,
            dry_run=self._dry_run,
        )
        return self._path

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Удалить временную директорию на хосте."""
        if self._path:
            await self._conn._remove_temp_dir(self._path, dry_run=self._dry_run)
            self._path = None


class ExecutionContext:
    """Инкапсулирует состояние контекстных стеков ``cd()`` и ``env()`` (изолировано по задачам/потокам)."""

    def __init__(self) -> None:
        """Инициализировать изолированные по ``ContextVar`` стеки рабочей директории и окружения."""
        self._cwd_var: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar(
            f"uniconn_cwd_stack_{id(self)}",
            default=(),
        )
        self._env_var: contextvars.ContextVar[tuple[dict[str, str], ...]] = contextvars.ContextVar(
            f"uniconn_env_stack_{id(self)}",
            default=(),
        )

    @property
    def cwd_stack(self) -> list[str]:
        """Текущий стек рабочей директории для активной задачи/потока."""
        return list(self._cwd_var.get())

    @property
    def env_stack(self) -> list[dict[str, str]]:
        """Текущий стек фреймов окружения для активной задачи/потока."""
        return [dict(frame) for frame in self._env_var.get()]

    def cd(self, path: str | os.PathLike[str]) -> CwdContext:
        """Создать контекстный менеджер временной смены директории."""
        return CwdContext(self._cwd_var, os.fspath(path))

    def env(self, mapping: dict[str, str] | None = None, **env_vars: str) -> EnvContext:
        """Создать контекстный менеджер временных переменных окружения."""
        merged: dict[str, str] = {}
        if mapping:
            merged.update({str(k): str(v) for k, v in mapping.items()})
        if env_vars:
            merged.update({str(k): str(v) for k, v in env_vars.items()})
        return EnvContext(self._env_var, merged)

    @property
    def current_cwd(self) -> str | None:
        """Текущая рабочая директория из активного стека."""
        stack = self._cwd_var.get()
        return stack[-1] if stack else None

    @property
    def current_env(self) -> dict[str, str]:
        """Текущий объединённый словарь переменных окружения."""
        merged: dict[str, str] = {}
        for frame in self._env_var.get():
            merged.update(frame)
        return merged

    def resolve_path(self, remote_path: str | os.PathLike[str]) -> str:
        """Разрешить путь с учётом активного ``current_cwd`` (для относительных путей)."""
        path_str = os.fspath(remote_path)
        active_cwd = self.current_cwd
        if active_cwd and not _is_remote_abs_path(path_str):
            return _join_remote_paths(active_cwd, path_str)
        return path_str

    def apply_to_kwargs(self, kwargs: dict[str, Any]) -> None:
        """Применить активные контексты ``cd()`` и ``env()`` к аргументам вызова транспорта."""
        active_cwd = self.current_cwd
        if active_cwd is not None:
            explicit_cwd = kwargs.get("cwd")
            if explicit_cwd is None:
                kwargs["cwd"] = active_cwd
            elif not _is_remote_abs_path(str(explicit_cwd)):
                kwargs["cwd"] = _join_remote_paths(active_cwd, str(explicit_cwd))

        active_env = self.current_env
        if active_env:
            explicit_env = kwargs.get("env")
            if explicit_env:
                kwargs["env"] = {**active_env, **explicit_env}
            else:
                kwargs["env"] = active_env
