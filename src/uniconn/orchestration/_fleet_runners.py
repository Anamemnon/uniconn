# src/uniconn/orchestration/_fleet_runners.py
"""Флотские раннеры исполнения DAG сценария Flow в independent- и barrier-режимах."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from ..exceptions import ConfigurationError
from ._barrier_window import _BarrierConnectionWindow, _WindowedHostConn
from ._rollback import (
    build_reverse_rollback_layers,
    make_rollback_connection_error_results,
    rollback_barrier_hosts,
    rollback_host_tasks,
)
from ._step_engine import (
    _check_batch_fail_ratio,
    _flush_host_notifications,
    _resolve_rollout_limits,
    _slice_into_batches,
    _TaskExecutionEngine,
    _will_abort_batch,
    run_single_host_dag,
)
from .models import RollbackResult, TaskResult, extract_task_diagnostic
from .task import Task

if TYPE_CHECKING:
    from ..pool.connection_pool import ConnectionPool
    from .flow import Flow


async def run_independent_fleet(
    flow: Flow,
    pool: ConnectionPool,
    engine: _TaskExecutionEngine,
    *,
    batch_size: int | None = None,
    max_fail_ratio: float | None = None,
) -> tuple[dict[str, list[TaskResult]], dict[str, list[str]]]:
    """Исполнить DAG независимо на каждом хосте пула ``ConnectionPool``."""
    results_by_host: dict[str, list[TaskResult]] = {}
    notified_by_host: dict[str, list[str]] = {}
    has_compensators = any(t.compensate is not None for t in flow.tasks.values())

    eff_batch, eff_ratio, enforce_ratio = _resolve_rollout_limits(
        flow, pool, batch_size, max_fail_ratio
    )
    batches = _slice_into_batches(pool.targets, eff_batch)

    async def _run_host(
        idx: int, target: Any
    ) -> tuple[str, list[TaskResult], list[str], BaseException | None]:
        key = pool.target_key(target)
        async with pool.semaphore:
            try:
                async with pool.use_target_connection(idx, target, with_defaults=True) as conn:
                    res_list, notif = await run_single_host_dag(
                        flow, key, conn, engine
                    )
                    return key, res_list, notif, None
            except Exception as exc:
                return key, [], [], exc

    async def _rollback_batch_member(idx: int, target: Any) -> None:
        key = pool.target_key(target)
        if engine.is_host_rolled_back(key):
            return
        res_list = results_by_host.get(key, [])
        host_map = {r.task_name: r for r in res_list}
        succeeded_order = {
            r.task_name: pos
            for pos, r in enumerate(res_list)
            if r.status == "success"
        }
        reverse_layers = build_reverse_rollback_layers(flow, succeeded_order)
        if not reverse_layers:
            engine.mark_host_rolled_back(key)
            return

        async with pool.semaphore:
            try:
                async with pool.use_target_connection(idx, target, with_defaults=True) as conn:
                    if engine.is_dry_run_for(conn):
                        return
                    eff_conn = engine._prepare_effective_conn(conn)
                    rbs = await rollback_host_tasks(
                        flow, key, eff_conn, engine.ctx, host_map, succeeded_order
                    )
                    engine.record_host_rollbacks(key, rbs)
            except Exception as exc:
                ordered_tasks = [t for layer in reverse_layers for t in layer]
                engine.record_host_rollbacks(
                    key, make_rollback_connection_error_results(ordered_tasks, key, exc)
                )
            finally:
                engine.mark_host_rolled_back(key)

    for batch_idx, batch_items in enumerate(batches):
        outcomes = await asyncio.gather(
            *(_run_host(idx, target) for idx, target in batch_items)
        )
        batch_failures: dict[str, Any] = {}
        for key, res_list, notif, exc in outcomes:
            if exc is not None:
                err_res = TaskResult(
                    task_name="<connect>",
                    host=key,
                    status="failed",
                    exception=exc,
                    error=str(exc),
                    diagnostic=extract_task_diagnostic(None, exc),
                )
                results_by_host[key] = [err_res]
                batch_failures[key] = exc
            else:
                results_by_host[key] = res_list
                if notif:
                    notified_by_host[key] = notif
                if any(not r.ok for r in res_list):
                    batch_failures[key] = [r for r in res_list if not r.ok]

        if enforce_ratio and _will_abort_batch(batch_items, batch_failures, eff_ratio):
            if engine.should_rollback_pool(pool) and has_compensators:
                await asyncio.gather(
                    *(_rollback_batch_member(idx, target) for idx, target in batch_items)
                )
            batch_rollbacks: dict[str, list[RollbackResult]] = {
                host_k: list(host_rbs)
                for _idx, target in batch_items
                if (host_rbs := engine.rollbacks_by_host.get(host_k := pool.target_key(target)))
            }
            _check_batch_fail_ratio(
                flow.name,
                batch_idx,
                batch_items,
                batch_failures,
                eff_ratio,
                results_by_host,
                rollbacks=batch_rollbacks,
            )

    return results_by_host, notified_by_host


async def run_barrier_fleet(
    flow: Flow,
    pool: ConnectionPool,
    engine: _TaskExecutionEngine,
    *,
    batch_size: int | None = None,
    max_fail_ratio: float | None = None,
    connection_window: int | None = None,
) -> tuple[dict[str, list[TaskResult]], dict[str, list[str]]]:
    """Исполнить DAG в барьерном режиме (по топологическим слоям и батчам хостов) с LRU-окном соединений."""
    if connection_window is not None and (
        isinstance(connection_window, bool) or connection_window < 1
    ):
        raise ConfigurationError(f"connection_window must be >= 1, got {connection_window}")

    uris = pool.targets
    results_by_host: dict[str, list[TaskResult]] = {
        pool.target_key(t): [] for t in uris
    }
    host_task_maps: dict[str, dict[str, TaskResult]] = {
        pool.target_key(t): {} for t in uris
    }
    host_completion_orders: dict[str, dict[str, int]] = {
        pool.target_key(t): {} for t in uris
    }
    host_seq: dict[str, int] = {pool.target_key(t): 0 for t in uris}
    host_aborted: dict[str, bool] = {pool.target_key(t): False for t in uris}
    notified_by_host: dict[str, list[str]] = {}

    if not uris:
        return results_by_host, notified_by_host

    has_compensators = any(t.compensate is not None for t in flow.tasks.values())
    eff_batch, eff_ratio, enforce_ratio = _resolve_rollout_limits(
        flow, pool, batch_size, max_fail_ratio
    )
    batches = _slice_into_batches(uris, eff_batch)
    layers = flow.get_layers()

    resolved_window = connection_window if connection_window is not None else flow.connection_window
    if resolved_window is not None:
        if isinstance(resolved_window, bool) or resolved_window < 1:
            raise ConfigurationError(f"connection_window must be >= 1, got {resolved_window}")
        eff_window = resolved_window
    elif eff_batch is not None and eff_batch > 0:
        eff_window = eff_batch
    else:
        pool_limit = getattr(pool, "max_concurrent", None)
        eff_window = int(pool_limit) if isinstance(pool_limit, int) and pool_limit > 0 else len(uris)

    conn_window = _BarrierConnectionWindow(
        pool,
        max_open=eff_window,
        batch_notifications=flow.batch_notifications and engine.plan_recorder is None,
    )
    keep_warm_for_rollback = engine.should_rollback_pool(pool) and has_compensators

    try:
        async def _flush_entry_batch(entry: _WindowedHostConn, key: str) -> None:
            if entry.batch is None:
                return
            nb = entry.batch
            entry.batch = None
            try:
                notif_list = await _flush_host_notifications(
                    nb, key, results_by_host[key]
                )
                if notif_list:
                    notified_by_host[key] = notif_list
            finally:
                entry.conn.state.discard_batch(nb)

        async def _run_layer_on_host(
            idx: int,
            target: Any,
            layer_tasks: list[Task[Any, Any]],
            is_last_layer: bool,
        ) -> tuple[str, list[TaskResult], BaseException | None]:
            key = pool.target_key(target)
            async with pool.semaphore:
                entry: _WindowedHostConn | None = None
                try:
                    entry = await conn_window.acquire(idx, target, key)
                    conn = entry.conn
                    coros = [
                        engine.execute_task_on_host(
                            t_obj,
                            key,
                            conn,
                            host_task_maps[key],
                            host_aborted[key],
                        )
                        for t_obj in layer_tasks
                    ]
                    layer_res = list(await asyncio.gather(*coros))
                    for r in layer_res:
                        host_task_maps[key][r.task_name] = r
                        host_completion_orders[key][r.task_name] = host_seq[key]
                        host_seq[key] += 1
                        results_by_host[key].append(r)
                        if not r.ok and flow.fail_fast:
                            host_aborted[key] = True

                    if is_last_layer and not keep_warm_for_rollback:
                        await _flush_entry_batch(entry, key)

                    return key, layer_res, None
                except Exception as exc:
                    err_res = TaskResult(
                        task_name=(
                            layer_tasks[0].name if layer_tasks else "<connect>"
                        ),
                        host=key,
                        status="failed",
                        exception=exc,
                        error=str(exc),
                        diagnostic=extract_task_diagnostic(None, exc),
                    )
                    results_by_host[key].append(err_res)
                    host_aborted[key] = True
                    return key, [err_res], exc
                finally:
                    if entry is not None:
                        await conn_window.release(
                            entry,
                            close_now=is_last_layer and not keep_warm_for_rollback,
                        )

        async def _flush_deferred_batch_notifications(
            target_entries: Sequence[tuple[int, Any]],
        ) -> None:
            if not (flow.batch_notifications and engine.plan_recorder is None):
                return

            async def _flush_one(idx: int, target: Any) -> None:
                key = pool.target_key(target)
                if engine.is_host_rolled_back(key) or any(
                    not r.ok for r in results_by_host.get(key, ())
                ):
                    return
                async with pool.semaphore:
                    entry: _WindowedHostConn | None = None
                    try:
                        entry = await conn_window.acquire(idx, target, key)
                        await _flush_entry_batch(entry, key)
                    except Exception as exc:
                        results_by_host[key].append(
                            TaskResult(
                                task_name="<notify>",
                                host=key,
                                status="failed",
                                exception=exc,
                                error=f"notify flush connection error: {exc}",
                                notified=True,
                                diagnostic=extract_task_diagnostic(None, exc),
                            )
                        )
                    finally:
                        if entry is not None:
                            await conn_window.release(entry, close_now=False)

            await asyncio.gather(*(_flush_one(i, t) for i, t in target_entries))

        for layer_idx, layer_tasks in enumerate(layers):
            is_last = layer_idx == len(layers) - 1
            for batch_idx, batch_items in enumerate(batches):
                outcomes = await asyncio.gather(
                    *(
                        _run_layer_on_host(idx, target, layer_tasks, is_last)
                        for idx, target in batch_items
                    )
                )
                batch_failures: dict[str, Any] = {}
                for key, layer_res, exc in outcomes:
                    if exc is not None:
                        batch_failures[key] = exc
                    elif any(not r.ok for r in layer_res):
                        batch_failures[key] = [
                            r for r in layer_res if not r.ok
                        ]

                if enforce_ratio and _will_abort_batch(
                    batch_items, batch_failures, eff_ratio
                ):
                    batch_rollbacks: dict[str, list[RollbackResult]] = {}
                    if keep_warm_for_rollback:
                        batch_rollbacks = await rollback_barrier_hosts(
                            flow,
                            pool,
                            conn_window,
                            batch_items,
                            engine,
                            host_task_maps,
                            host_completion_orders,
                            max_layer_idx=layer_idx,
                        )
                    _check_batch_fail_ratio(
                        flow.name,
                        batch_idx,
                        batch_items,
                        batch_failures,
                        eff_ratio,
                        results_by_host,
                        layer_idx=layer_idx,
                        rollbacks=batch_rollbacks,
                    )
                elif (
                    not enforce_ratio
                    and batch_failures
                    and keep_warm_for_rollback
                    and flow.fail_fast
                ):
                    for k in host_aborted:
                        host_aborted[k] = True

                # В режиме с Saga-откатом сбрасываем уведомления последнего слоя только если
                # батч (или весь флот при not enforce_ratio) не содержит сбоев за все слои.
                if is_last and keep_warm_for_rollback:
                    has_any_fleet_failure = any(
                        not r.ok
                        for items in results_by_host.values()
                        for r in items
                    )
                    if enforce_ratio or not has_any_fleet_failure:
                        await _flush_deferred_batch_notifications(batch_items)

        if keep_warm_for_rollback:
            failed_keys = {
                k
                for k, items in results_by_host.items()
                if any(not r.ok for r in items)
            }
            if failed_keys:
                if not enforce_ratio:
                    targets_to_rollback = list(enumerate(uris))
                else:
                    targets_to_rollback = [
                        (idx, t)
                        for idx, t in enumerate(uris)
                        if pool.target_key(t) in failed_keys
                    ]
                await rollback_barrier_hosts(
                    flow,
                    pool,
                    conn_window,
                    targets_to_rollback,
                    engine,
                    host_task_maps,
                    host_completion_orders,
                    max_layer_idx=len(layers) - 1,
                )
    finally:
        await conn_window.close_all()

    return results_by_host, notified_by_host


__all__ = [
    "run_barrier_fleet",
    "run_independent_fleet",
]
