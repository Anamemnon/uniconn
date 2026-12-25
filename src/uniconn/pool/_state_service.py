# src/uniconn/pool/_state_service.py
"""Доменный сервис идемпотентного управления состоянием для ``ConnectionPool`` (``pool.state``)."""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any

from ..core.bridge import pool_fan_out_dict
from ..services.provisioning import StateManagementService

if TYPE_CHECKING:
    from ..core.connection import Connection
    from ..services.provisioning._fleet_plan import (
        FleetChangePlan,
        PlanApplier,
        _ServiceApplierBinding,
        _ServicePlanBinding,
    )
    from .connection_pool import ConnectionPool


class PoolNotificationBatch:
    """Групповой контекст отложенного выполнения и дедупликации ``notify`` для ``ConnectionPool``."""

    def __init__(self, pool: ConnectionPool) -> None:
        """Инициализировать батч уведомлений для пула подключений."""
        self._pool = pool
        self._batches: dict[str, Any] = {}
        self._results: dict[str, list[Any]] = {}
        self._entered_pool_here = False

    @property
    def batches(self) -> dict[str, Any]:
        """Словарь ``NotificationBatch`` по ключам хостов пула."""
        return dict(self._batches)

    @property
    def pending_count(self) -> int:
        """Суммарное число уникальных ожидающих обработчиков по всем хостам пула."""
        return sum(b.pending_count for b in self._batches.values())

    @property
    def triggered_count(self) -> int:
        """Суммарное число срабатываний ``notify`` по всем хостам пула (до дедупликации)."""
        return sum(b.triggered_count for b in self._batches.values())

    @property
    def executed_count(self) -> int:
        """Суммарное число выполненных уникальных обработчиков по всем хостам пула."""
        return sum(b.executed_count for b in self._batches.values())

    @property
    def results(self) -> dict[str, list[Any]]:
        """Словарь списков результатов выполнения обработчиков по каждому хосту пула."""
        return {host: list(b.results) for host, b in self._batches.items()}

    @property
    def ok(self) -> bool:
        """Вернуть ``True``, если все выполненные обработчики на всех хостам завершились успешно."""
        return all(b.ok for b in self._batches.values())

    async def flush(self) -> dict[str, list[Any]]:
        """Параллельно выполнить накопленные обработчики на всех хостах пула."""
        flushed: dict[str, list[Any]] = {}

        async def _flush_host(host_key: str, batch: Any) -> None:
            async with self._pool._semaphore:
                flushed[host_key] = await batch.flush()

        async with asyncio.TaskGroup() as tg:
            for key, batch in self._batches.items():
                tg.create_task(_flush_host(key, batch))

        self._results = {host: list(b.results) for host, b in self._batches.items()}
        return flushed

    async def _cleanup_batches(
        self,
        exc_type: Any = None,
        exc_val: Any = None,
        exc_tb: Any = None,
        *,
        clear_batches: bool = False,
    ) -> None:
        try:
            for batch in reversed(list(self._batches.values())):
                with contextlib.suppress(Exception):
                    batch._service._pop_batch(batch)
            if clear_batches:
                self._batches.clear()
        finally:
            if self._entered_pool_here:
                self._entered_pool_here = False
                await self._pool.__aexit__(exc_type, exc_val, exc_tb)

    async def __aenter__(self) -> PoolNotificationBatch:
        """Активировать ``NotificationBatch`` на всех соединениях пула."""
        if not self._pool._is_entered:
            await self._pool.__aenter__()
            self._entered_pool_here = True

        self._batches.clear()
        try:
            for idx, target in enumerate(self._pool._uris):
                key = self._pool._key_for_index(idx, target)
                conn = self._pool._active_conns.get(idx)
                if conn is not None:
                    batch = conn.state.batch_notifications()
                    await batch.__aenter__()
                    self._batches[key] = batch
        except BaseException:
            await self._cleanup_batches(clear_batches=True)
            raise
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Снять батчи со всех соединений пула и параллельно выполнить обработчики при успехе."""
        try:
            if exc_type is None:
                await self.flush()
        finally:
            await self._cleanup_batches(exc_type, exc_val, exc_tb)


class _BasePoolPlanContext:
    """Общий жизненный цикл группового контекста планирования/применения для ``ConnectionPool``."""

    def __init__(self, pool: ConnectionPool) -> None:
        self._pool = pool
        self._bindings: list[tuple[Connection, Any]] = []
        self._entered_pool_here = False

    def _on_host_registered(self, key: str) -> None:
        """Хук регистрации ключа хоста при входе в контекст."""

    def _bind_connection(self, conn: Connection, key: str) -> Any:
        """Привязать хук планирования/применения к соединению хоста."""
        raise NotImplementedError

    def _unbind_connection(self, conn: Connection, binding: Any) -> None:
        """Снять хук планирования/применения с соединения хоста."""
        raise NotImplementedError

    def _enter_result(self) -> Any:
        """Вернуть объект, передаваемый в ``as ...`` блока ``async with``."""
        raise NotImplementedError

    async def _cleanup_bindings(self, exc_type: Any = None, exc_val: Any = None, exc_tb: Any = None) -> None:
        try:
            for conn, binding in reversed(self._bindings):
                with contextlib.suppress(Exception):
                    self._unbind_connection(conn, binding)
            self._bindings.clear()
        finally:
            if self._entered_pool_here:
                self._entered_pool_here = False
                await self._pool.__aexit__(exc_type, exc_val, exc_tb)

    async def __aenter__(self) -> Any:
        if not self._pool._is_entered:
            await self._pool.__aenter__()
            self._entered_pool_here = True

        self._bindings.clear()
        try:
            for idx, target in enumerate(self._pool._uris):
                key = self._pool._key_for_index(idx, target)
                self._on_host_registered(key)
                conn = self._pool._active_conns.get(idx)
                if conn is not None:
                    binding = self._bind_connection(conn, key)
                    self._bindings.append((conn, binding))
        except BaseException:
            await self._cleanup_bindings()
            raise
        return self._enter_result()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self._cleanup_bindings(exc_type, exc_val, exc_tb)


class PoolPlanContext(_BasePoolPlanContext):
    """Групповой read-only контекст сбора ``FleetChangePlan`` по всем хостам ``ConnectionPool``."""

    def __init__(
        self,
        pool: ConnectionPool,
        *,
        flow_name: str | None = None,
    ) -> None:
        from ..services.provisioning._fleet_plan import PlanRecorder

        super().__init__(pool)
        self._recorder = PlanRecorder(flow_name=flow_name)

    @property
    def plan(self) -> FleetChangePlan:
        """Собираемый агрегированный план ``FleetChangePlan``."""
        return self._recorder.plan

    def _on_host_registered(self, key: str) -> None:
        self._recorder.register_host(key)

    def _bind_connection(self, conn: Connection, key: str) -> _ServicePlanBinding:
        from ..services.provisioning._fleet_plan import _ServicePlanBinding

        binding = _ServicePlanBinding(recorder=self._recorder, host_override=key)
        conn.state._push_plan_recorder(binding)
        return binding

    def _unbind_connection(self, conn: Connection, binding: _ServicePlanBinding) -> None:
        conn.state._pop_plan_recorder(binding)

    def _enter_result(self) -> FleetChangePlan:
        return self._recorder.plan

    async def __aenter__(self) -> FleetChangePlan:
        return await super().__aenter__()


class PoolApplyPlanContext(_BasePoolPlanContext):
    """Групповой контекст защищённого применения ``FleetChangePlan`` на ``ConnectionPool``."""

    def __init__(
        self,
        pool: ConnectionPool,
        plan: FleetChangePlan,
        *,
        strict: bool = True,
    ) -> None:
        from ..services.provisioning._fleet_plan import PlanApplier

        super().__init__(pool)
        self._applier = PlanApplier(plan, strict=strict)

    @property
    def applier(self) -> PlanApplier:
        """Активный верификатор плана ``PlanApplier``."""
        return self._applier

    def _bind_connection(self, conn: Connection, key: str) -> _ServiceApplierBinding:
        from ..services.provisioning._fleet_plan import _ServiceApplierBinding

        binding = _ServiceApplierBinding(applier=self._applier, host_override=key)
        conn.state._push_plan_applier(binding)
        return binding

    def _unbind_connection(self, conn: Connection, binding: _ServiceApplierBinding) -> None:
        conn.state._pop_plan_applier(binding)

    def _enter_result(self) -> PlanApplier:
        return self._applier

    async def __aenter__(self) -> PlanApplier:
        return await super().__aenter__()


class PoolStateManagementService:
    """Доменный сервис идемпотентного управления состоянием для ``ConnectionPool`` (``pool.state``)."""

    def __init__(self, pool: ConnectionPool) -> None:
        """Инициализировать сервис управления состоянием пула подключений."""
        self._pool = pool

    def batch_notifications(self) -> PoolNotificationBatch:
        """Создать групповой контекстный менеджер дедупликации ``notify`` по всем хостам пула."""
        return PoolNotificationBatch(self._pool)

    def plan(self, *, flow_name: str | None = None) -> PoolPlanContext:
        """Создать read-only контекстный менеджер сбора ``FleetChangePlan`` по всем хостам пула."""
        return PoolPlanContext(self._pool, flow_name=flow_name)

    def apply_plan(
        self,
        plan: FleetChangePlan,
        *,
        strict: bool = True,
    ) -> PoolApplyPlanContext:
        """Создать групповой контекстный менеджер применения ``FleetChangePlan`` с защитой от дрейфа."""
        return PoolApplyPlanContext(self._pool, plan, strict=strict)

    ensure_package = pool_fan_out_dict(
        StateManagementService.ensure_package, conn_attr="state"
    )
    ensure_service = pool_fan_out_dict(
        StateManagementService.ensure_service, conn_attr="state"
    )
    ensure_windows_service = pool_fan_out_dict(
        StateManagementService.ensure_windows_service, conn_attr="state"
    )
    ensure_registry_key = pool_fan_out_dict(
        StateManagementService.ensure_registry_key, conn_attr="state"
    )
    ensure_windows_feature = pool_fan_out_dict(
        StateManagementService.ensure_windows_feature, conn_attr="state"
    )
    ensure_line = pool_fan_out_dict(
        StateManagementService.ensure_line, conn_attr="state"
    )
    ensure_file = pool_fan_out_dict(
        StateManagementService.ensure_file, conn_attr="state"
    )
    ensure_directory = pool_fan_out_dict(
        StateManagementService.ensure_directory, conn_attr="state"
    )
    ensure_user = pool_fan_out_dict(
        StateManagementService.ensure_user, conn_attr="state"
    )
    ensure_authorized_key = pool_fan_out_dict(
        StateManagementService.ensure_authorized_key, conn_attr="state"
    )
    ensure_systemd_unit = pool_fan_out_dict(
        StateManagementService.ensure_systemd_unit, conn_attr="state"
    )
    ensure_sysctl = pool_fan_out_dict(
        StateManagementService.ensure_sysctl, conn_attr="state"
    )
    ensure_yang = pool_fan_out_dict(
        StateManagementService.ensure_yang, conn_attr="state"
    )
    ensure_yang_config = pool_fan_out_dict(
        StateManagementService.ensure_yang_config, conn_attr="state"
    )


__all__ = [
    "PoolApplyPlanContext",
    "PoolNotificationBatch",
    "PoolPlanContext",
    "PoolStateManagementService",
]
