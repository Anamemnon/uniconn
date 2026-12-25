# src/uniconn/core/_descriptors.py
"""Типизированные дескрипторы делегирования, Sync-моста и ленивой инициализации сервисов."""

from __future__ import annotations

import contextlib
import functools
import importlib
import inspect
import math
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Coroutine,
    Iterator,
    Mapping,
    Sequence,
)
from contextlib import AbstractAsyncContextManager
from typing import TYPE_CHECKING, Any, ClassVar, Concatenate, Generic, ParamSpec, TypeVar, overload

if TYPE_CHECKING:
    from .bridge import EventLoopPortal, SyncContextBridge

P = ParamSpec("P")
R = TypeVar("R")
T = TypeVar("T")


def _extract_timeout(kwargs: Mapping[str, Any]) -> float | None:
    """Извлечь и преобразовать параметр timeout в float | None."""
    val = kwargs.get("timeout")
    return (
        float(val)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)
        else None
    )


def _extract_buffer_size(kwargs: dict[str, Any], default: int = 1000) -> int:
    """Извлечь и преобразовать параметр buffer_size в int."""
    val = kwargs.pop("buffer_size", default)
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, (float, str)):
        with contextlib.suppress(ValueError, TypeError, OverflowError):
            return int(val)
    return default


def _resolve_attr_path(obj: Any, attr_path: str) -> Any:
    """Разрешить вложенный путь атрибутов (например, ``_async_conn.files``)."""
    cur = obj
    for part in attr_path.split("."):
        cur = getattr(cur, part)
    return cur


class _AsyncDelegateDescriptor(Generic[P, R]):
    """Дескриптор делегирования async-метода доменному сервису (например, ``conn.files``)."""

    def __init__(
        self,
        service_attr: str,
        async_fn: Callable[Concatenate[Any, P], Coroutine[Any, Any, R]],
    ) -> None:
        self._service_attr = service_attr
        self._method_name = async_fn.__name__
        self._async_fn = async_fn
        functools.update_wrapper(self, async_fn)

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _AsyncDelegateDescriptor[P, R]: ...

    @overload
    def __get__(
        self, instance: Any, owner: type | None = None
    ) -> Callable[P, Coroutine[Any, Any, R]]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        service = _resolve_attr_path(instance, self._service_attr)
        return getattr(service, self._method_name)

    def __call__(
        self, instance: Any, /, *args: P.args, **kwargs: P.kwargs
    ) -> Coroutine[Any, Any, R]:
        service = _resolve_attr_path(instance, self._service_attr)
        return getattr(service, self._method_name)(*args, **kwargs)


class _ContextDelegateDescriptor(Generic[P, R]):
    """Дескриптор делегирования фабрики контекстного менеджера доменному сервису."""

    def __init__(
        self,
        service_attr: str,
        cm_fn: Callable[Concatenate[Any, P], AbstractAsyncContextManager[R]],
    ) -> None:
        self._service_attr = service_attr
        self._method_name = cm_fn.__name__
        self._cm_fn = cm_fn
        functools.update_wrapper(self, cm_fn)

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _ContextDelegateDescriptor[P, R]: ...

    @overload
    def __get__(
        self, instance: Any, owner: type | None = None
    ) -> Callable[P, AbstractAsyncContextManager[R]]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        service = _resolve_attr_path(instance, self._service_attr)
        return getattr(service, self._method_name)

    def __call__(
        self, instance: Any, /, *args: P.args, **kwargs: P.kwargs
    ) -> AbstractAsyncContextManager[R]:
        service = _resolve_attr_path(instance, self._service_attr)
        return getattr(service, self._method_name)(*args, **kwargs)


def async_delegate(
    service_attr: str,
    async_fn: Callable[Concatenate[Any, P], Coroutine[Any, Any, R]],
) -> _AsyncDelegateDescriptor[P, R]:
    """Создать типизированный дескриптор делегирования async-метода сервису."""
    return _AsyncDelegateDescriptor(service_attr, async_fn)


def context_delegate(
    service_attr: str,
    cm_fn: Callable[Concatenate[Any, P], AbstractAsyncContextManager[R]],
) -> _ContextDelegateDescriptor[P, R]:
    """Создать типизированный дескриптор делегирования async-контекстного менеджера."""
    return _ContextDelegateDescriptor(service_attr, cm_fn)


class _PoolFanOutDictDescriptor(Generic[P, R]):
    """Дескриптор параллельного fan-out вызова метода соединения по всем хостам пула."""

    def __init__(
        self,
        async_fn: Callable[Concatenate[Any, P], Coroutine[Any, Any, R]],
        *,
        conn_attr: str | None = None,
    ) -> None:
        self._async_fn = async_fn
        self._method_name = async_fn.__name__
        self._conn_attr = conn_attr
        functools.update_wrapper(self, async_fn)

    def __set_name__(self, owner: type[Any], name: str) -> None:
        self._method_name = name
        self.__name__ = name

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _PoolFanOutDictDescriptor[P, R]: ...

    @overload
    def __get__(
        self, instance: Any, owner: type | None = None
    ) -> Callable[P, Coroutine[Any, Any, dict[str, R]]]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        pool = getattr(instance, "_pool", instance)
        conn_attr = self._conn_attr
        method_name = self._method_name

        @functools.wraps(self._async_fn)
        async def _fan_out_call(*args: P.args, **kwargs: P.kwargs) -> dict[str, R]:
            call_kwargs: dict[str, Any] = dict(kwargs)
            batch_size = call_kwargs.pop("batch_size", None)
            max_fail_ratio = call_kwargs.pop("max_fail_ratio", None)

            async def _worker(_key: str, conn: Any) -> R:
                target = (
                    _resolve_attr_path(conn, conn_attr)
                    if conn_attr is not None
                    else conn
                )
                return await getattr(target, method_name)(*args, **call_kwargs)

            return await pool._fan_out_dict(
                _worker,
                batch_size=batch_size,
                max_fail_ratio=max_fail_ratio,
            )

        return _fan_out_call

    def __call__(
        self, instance: Any, /, *args: P.args, **kwargs: P.kwargs
    ) -> Coroutine[Any, Any, dict[str, R]]:
        bound = self.__get__(instance, type(instance))
        return bound(*args, **kwargs)


def pool_fan_out_dict(
    async_fn: Callable[Concatenate[Any, P], Coroutine[Any, Any, R]],
    *,
    conn_attr: str | None = None,
) -> _PoolFanOutDictDescriptor[P, R]:
    """Создать типизированный дескриптор параллельного fan-out вызова по пулу хостов."""
    return _PoolFanOutDictDescriptor(async_fn, conn_attr=conn_attr)


class _SyncMethodDescriptor(Generic[P, R]):
    """Дескриптор, превращающий async-метод в синхронный вызов через ``EventLoopPortal``."""

    def __init__(
        self,
        async_fn: Any,
        *,
        target_attr: str = "_async_target",
        portal_attr: str = "_portal",
        delegate_attr: str | None = None,
    ) -> None:
        self._async_fn = async_fn
        self._method_name: str = getattr(async_fn, "__name__", "")
        self._target_attr = target_attr
        self._portal_attr = portal_attr
        self._delegate_attr = delegate_attr
        functools.update_wrapper(self, async_fn)

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _SyncMethodDescriptor[P, R]: ...

    @overload
    def __get__(
        self, instance: Any, owner: type | None = None
    ) -> Callable[P, R]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        if self._delegate_attr is not None:
            delegate_obj = _resolve_attr_path(instance, self._delegate_attr)
            return getattr(delegate_obj, self._method_name)

        portal: EventLoopPortal = _resolve_attr_path(instance, self._portal_attr)
        target = _resolve_attr_path(instance, self._target_attr)
        bound_async = getattr(target, self._method_name)

        @functools.wraps(self._async_fn)
        def _sync_call(*args: P.args, **kwargs: P.kwargs) -> R:
            timeout = _extract_timeout(kwargs)
            return portal.call(bound_async(*args, **kwargs), timeout=timeout)

        return _sync_call

    def __call__(self, instance: Any, /, *args: P.args, **kwargs: P.kwargs) -> R:
        bound = self.__get__(instance, type(instance))
        return bound(*args, **kwargs)


class _SyncContextDescriptor(Generic[P, R]):
    """Дескриптор, оборачивающий async context manager в ``SyncContextBridge[R]``."""

    def __init__(
        self,
        async_cm_fn: Any,
        *,
        target_attr: str = "_async_target",
        portal_attr: str = "_portal",
        delegate_attr: str | None = None,
        cast_fn: Callable[[Any], R] | None = None,
        reopen_portal: bool = False,
    ) -> None:
        self._async_cm_fn = async_cm_fn
        self._method_name: str = getattr(async_cm_fn, "__name__", "")
        self._target_attr = target_attr
        self._portal_attr = portal_attr
        self._delegate_attr = delegate_attr
        self._cast_fn = cast_fn
        self._reopen_portal = reopen_portal
        functools.update_wrapper(self, async_cm_fn)

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _SyncContextDescriptor[P, R]: ...

    @overload
    def __get__(
        self, instance: Any, owner: type | None = None
    ) -> Callable[P, SyncContextBridge[R]]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        if self._delegate_attr is not None:
            delegate_obj = _resolve_attr_path(instance, self._delegate_attr)
            return getattr(delegate_obj, self._method_name)

        from .bridge import SyncContextBridge

        portal: EventLoopPortal = _resolve_attr_path(instance, self._portal_attr)
        target = _resolve_attr_path(instance, self._target_attr)
        bound_cm_fn = getattr(target, self._method_name)

        @functools.wraps(self._async_cm_fn)
        def _sync_cm(*args: P.args, **kwargs: P.kwargs) -> SyncContextBridge[R]:
            if self._reopen_portal:
                portal.reopen()
            return SyncContextBridge(
                portal,
                bound_cm_fn(*args, **kwargs),
                cast_fn=self._cast_fn,
            )

        return _sync_cm

    def __call__(
        self, instance: Any, /, *args: P.args, **kwargs: P.kwargs
    ) -> SyncContextBridge[R]:
        bound = self.__get__(instance, type(instance))
        return bound(*args, **kwargs)


class _SyncIterDescriptor(Generic[P, R]):
    """Дескриптор, оборачивающий async-генератор в синхронный ``Iterator[R]``."""

    def __init__(
        self,
        async_gen_fn: Any,
        *,
        target_attr: str = "_async_target",
        portal_attr: str = "_portal",
        buffer_size: int = 1000,
    ) -> None:
        self._async_gen_fn = async_gen_fn
        self._method_name: str = getattr(async_gen_fn, "__name__", "")
        self._target_attr = target_attr
        self._portal_attr = portal_attr
        self._buffer_size = buffer_size
        functools.update_wrapper(self, async_gen_fn)

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _SyncIterDescriptor[P, R]: ...

    @overload
    def __get__(
        self, instance: Any, owner: type | None = None
    ) -> Callable[P, Iterator[R]]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        portal: EventLoopPortal = _resolve_attr_path(instance, self._portal_attr)
        target = _resolve_attr_path(instance, self._target_attr)
        bound_gen_fn = getattr(target, self._method_name)

        @functools.wraps(self._async_gen_fn)
        def _sync_iter(*args: P.args, **kwargs: P.kwargs) -> Iterator[R]:
            kw = dict(kwargs)
            buf_size = _extract_buffer_size(kw, self._buffer_size)
            timeout = _extract_timeout(kw)
            return portal.iter_async(
                bound_gen_fn(*args, **kw),  # type: ignore[arg-type]
                buffer_size=buf_size,
                timeout=timeout,
            )

        return _sync_iter

    def __call__(
        self, instance: Any, /, *args: P.args, **kwargs: P.kwargs
    ) -> Iterator[R]:
        bound = self.__get__(instance, type(instance))
        return bound(*args, **kwargs)


@overload
def sync_method(
    async_fn: _PoolFanOutDictDescriptor[P, R],
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
) -> _SyncMethodDescriptor[P, dict[str, R]]: ...


@overload
def sync_method(
    async_fn: _AsyncDelegateDescriptor[P, R],
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
) -> _SyncMethodDescriptor[P, R]: ...


@overload
def sync_method(
    async_fn: Callable[Concatenate[Any, P], Awaitable[R]],
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
) -> _SyncMethodDescriptor[P, R]: ...


def sync_method(
    async_fn: Any,
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
) -> _SyncMethodDescriptor[Any, Any]:
    """Создать типизированный синхронный дескриптор для async-метода."""
    return _SyncMethodDescriptor(
        async_fn,
        target_attr=target_attr,
        portal_attr=portal_attr,
        delegate_attr=delegate_attr,
    )


@overload
def sync_context(
    async_cm_fn: _ContextDelegateDescriptor[P, R],
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
    cast_fn: Callable[[Any], R] | None = None,
    reopen_portal: bool = False,
) -> _SyncContextDescriptor[P, R]: ...


@overload
def sync_context(
    async_cm_fn: Callable[Concatenate[Any, P], AbstractAsyncContextManager[R]],
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
    cast_fn: Callable[[Any], R] | None = None,
    reopen_portal: bool = False,
) -> _SyncContextDescriptor[P, R]: ...


def sync_context(
    async_cm_fn: Any,
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    delegate_attr: str | None = None,
    cast_fn: Callable[[Any], Any] | None = None,
    reopen_portal: bool = False,
) -> _SyncContextDescriptor[Any, Any]:
    """Создать типизированный синхронный дескриптор для async-контекстного менеджера."""
    return _SyncContextDescriptor(
        async_cm_fn,
        target_attr=target_attr,
        portal_attr=portal_attr,
        delegate_attr=delegate_attr,
        cast_fn=cast_fn,
        reopen_portal=reopen_portal,
    )


def sync_iter(
    async_gen_fn: Callable[Concatenate[Any, P], AsyncIterator[R]],
    *,
    target_attr: str = "_async_target",
    portal_attr: str = "_portal",
    buffer_size: int = 1000,
) -> _SyncIterDescriptor[P, R]:
    """Создать типизированный синхронный дескриптор для async-генератора."""
    return _SyncIterDescriptor(
        async_gen_fn,
        target_attr=target_attr,
        portal_attr=portal_attr,
        buffer_size=buffer_size,
    )


class _SyncFactoryDescriptor(Generic[P]):
    """Дескриптор классметода-фабрики ``SyncConnection``, оборачивающий результат ``Connection.from_*``."""

    def __init__(self, async_factory: Callable[P, Any]) -> None:
        self._async_factory = async_factory
        functools.update_wrapper(self, async_factory)

    def __get__(
        self, instance: Any, owner: type[T] | None = None
    ) -> Callable[P, T]:
        cls: type[Any] = owner if owner is not None else type(instance)
        factory = self._async_factory

        @functools.wraps(factory)
        def _bound_factory(*args: P.args, **kwargs: P.kwargs) -> T:
            return cls(factory(*args, **kwargs))

        return _bound_factory

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Any:
        return self._async_factory(*args, **kwargs)


class _SyncListFactoryDescriptor(Generic[P]):
    """Дескриптор списочной фабрики ``SyncConnection.from_file``."""

    def __init__(self, async_list_factory: Callable[P, Sequence[Any]]) -> None:
        self._async_factory = async_list_factory
        functools.update_wrapper(self, async_list_factory)

    def __get__(
        self, instance: Any, owner: type[T] | None = None
    ) -> Callable[P, list[T]]:
        cls: type[Any] = owner if owner is not None else type(instance)
        factory = self._async_factory

        @functools.wraps(factory)
        def _bound_list_factory(*args: P.args, **kwargs: P.kwargs) -> list[T]:
            return [cls(item) for item in factory(*args, **kwargs)]

        return _bound_list_factory

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Sequence[Any]:
        return self._async_factory(*args, **kwargs)


class _SyncCloneDescriptor(Generic[P]):
    """Дескриптор методов клонирования (``copy``, ``with_overrides``) для ``SyncConnection``."""

    def __init__(
        self,
        async_clone_fn: Callable[Concatenate[Any, P], Any],
        *,
        target_attr: str = "_async_target",
    ) -> None:
        self._async_clone_fn = async_clone_fn
        self._method_name: str = getattr(async_clone_fn, "__name__", "")
        self._target_attr = target_attr
        functools.update_wrapper(self, async_clone_fn)

    @overload
    def __get__(
        self, instance: None, owner: type | None = None
    ) -> _SyncCloneDescriptor[P]: ...

    @overload
    def __get__(
        self, instance: T, owner: type[T] | None = None
    ) -> Callable[P, T]: ...

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        if instance is None:
            return self
        target = _resolve_attr_path(instance, self._target_attr)
        bound_clone = getattr(target, self._method_name)
        cls = type(instance)

        @functools.wraps(self._async_clone_fn)
        def _sync_clone(*args: P.args, **kwargs: P.kwargs) -> Any:
            return cls(bound_clone(*args, **kwargs))

        return _sync_clone

    def __call__(self, instance: Any, /, *args: P.args, **kwargs: P.kwargs) -> Any:
        bound = self.__get__(instance, type(instance))
        return bound(*args, **kwargs)


def sync_factory(async_factory: Callable[P, Any]) -> _SyncFactoryDescriptor[P]:
    """Создать типизированный дескриптор классметода-фабрики ``SyncConnection``."""
    return _SyncFactoryDescriptor(async_factory)


def sync_list_factory(
    async_list_factory: Callable[P, Sequence[Any]],
) -> _SyncListFactoryDescriptor[P]:
    """Создать типизированный дескриптор списочной фабрики ``SyncConnection.from_file``."""
    return _SyncListFactoryDescriptor(async_list_factory)


def sync_clone_method(
    async_clone_fn: Callable[Concatenate[Any, P], Any],
    *,
    target_attr: str = "_async_target",
) -> _SyncCloneDescriptor[P]:
    """Создать типизированный дескриптор клонирующего метода ``SyncConnection``."""
    return _SyncCloneDescriptor(async_clone_fn, target_attr=target_attr)


class SyncProxyMixin:
    """Базовый миксин динамического делегирования к целевому async-объекту (``__getattr__``).

    Используется как fallback для любых свойств и методов, не переопределённых явно:
    - корутины автоматически исполняются через ``self._portal.call(...)``;
    - асинхронные генераторы оборачиваются через ``self._portal.iter_async(...)``;
    - обычные свойства и синхронные методы возвращаются напрямую.
    """

    _target_attr_name: ClassVar[str] = "_async_target"
    _portal_attr_name: ClassVar[str] = "_portal"

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        try:
            target = object.__getattribute__(self, self._target_attr_name)
        except AttributeError:
            target = getattr(self, self._target_attr_name, None)
            if target is None:
                raise AttributeError(
                    f"{type(self).__name__!r} object has no attribute {name!r}"
                ) from None

        attr = getattr(target, name)
        if inspect.iscoroutinefunction(attr):
            portal: EventLoopPortal = getattr(self, self._portal_attr_name)

            @functools.wraps(attr)
            def _sync_fallback(*args: Any, **kwargs: Any) -> Any:
                timeout = _extract_timeout(kwargs)
                return portal.call(attr(*args, **kwargs), timeout=timeout)

            return _sync_fallback

        if inspect.isasyncgenfunction(attr):
            portal = getattr(self, self._portal_attr_name)

            @functools.wraps(attr)
            def _sync_gen_fallback(*args: Any, **kwargs: Any) -> Iterator[Any]:
                kw = dict(kwargs)
                buf_size = _extract_buffer_size(kw, 1000)
                timeout = _extract_timeout(kw)
                return portal.iter_async(
                    attr(*args, **kw),
                    buffer_size=buf_size,
                    timeout=timeout,
                )

            return _sync_gen_fallback

        return attr


class LazyAttr(Generic[T]):
    """Ленивый дескриптор с кэшированием в ``__dict__`` и поддержкой явного присваивания (включая ``None``)."""

    def __init__(self, cache_attr: str, factory: Callable[[Any], T]) -> None:
        self._cache_attr = cache_attr
        self._factory = factory

    @overload
    def __get__(self, instance: None, owner: type[Any]) -> LazyAttr[T]: ...

    @overload
    def __get__(self, instance: object, owner: type[Any]) -> T: ...

    def __get__(self, instance: object | None, owner: type[Any]) -> Any:
        if instance is None:
            return self
        data = instance.__dict__
        if self._cache_attr not in data:
            data[self._cache_attr] = self._factory(instance)
        return data[self._cache_attr]

    def __set__(self, instance: object, value: Any) -> None:
        instance.__dict__[self._cache_attr] = value

    def __delete__(self, instance: object) -> None:
        instance.__dict__.pop(self._cache_attr, None)


def lazy_module_attr(cache_attr: str, module_path: str, class_name: str) -> LazyAttr[Any]:
    """Создать ``LazyAttr`` для ленивой загрузки класса из указанного модуля."""

    def _factory(owner: Any) -> Any:
        mod = importlib.import_module(module_path)
        return getattr(mod, class_name)(owner)

    return LazyAttr(cache_attr, _factory)


def lazy_service(cache_attr: str, submodule: str, class_name: str) -> LazyAttr[Any]:
    """Создать ``LazyAttr`` для ленивой загрузки доменного сервиса из ``uniconn.services.<submodule>``."""
    return lazy_module_attr(cache_attr, f"uniconn.services.{submodule}", class_name)


__all__ = [
    "LazyAttr",
    "SyncProxyMixin",
    "_AsyncDelegateDescriptor",
    "_ContextDelegateDescriptor",
    "_PoolFanOutDictDescriptor",
    "_SyncCloneDescriptor",
    "_SyncContextDescriptor",
    "_SyncFactoryDescriptor",
    "_SyncIterDescriptor",
    "_SyncListFactoryDescriptor",
    "_SyncMethodDescriptor",
    "_extract_buffer_size",
    "_extract_timeout",
    "_resolve_attr_path",
    "async_delegate",
    "context_delegate",
    "lazy_module_attr",
    "lazy_service",
    "pool_fan_out_dict",
    "sync_clone_method",
    "sync_context",
    "sync_factory",
    "sync_iter",
    "sync_list_factory",
    "sync_method",
]
