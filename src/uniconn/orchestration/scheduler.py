# src/uniconn/orchestration/scheduler.py
"""Планировщики исполнения DAG-сценариев для одиночного хоста и пула ConnectionPool."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING, Any

from ..services.provisioning._fleet_plan import (
    FleetChangePlan,
    PlanApplier,
    PlanRecorder,
)
from ._fleet_runners import run_barrier_fleet, run_independent_fleet
from ._step_engine import (
    _check_batch_fail_ratio,
    _flush_host_notifications,
    _resolve_rollout_limits,
    _slice_into_batches,
    _TaskExecutionEngine,
    _will_abort_batch,
    compute_active_tasks_by_tags,
    run_single_host_dag,
)
from .context import FlowContext
from .models import FlowReport
from .task import Task

if TYPE_CHECKING:
    from ..core.connection import Connection
    from ..pool.connection_pool import ConnectionPool
    from .flow import Flow

_ = (
    _check_batch_fail_ratio,
    _flush_host_notifications,
    _resolve_rollout_limits,
    _slice_into_batches,
    _will_abort_batch,
)


async def execute_flow(
    flow: Flow,
    target: Connection | ConnectionPool,
    *,
    context: FlowContext | None = None,
    vars: dict[str, Any] | None = None,
    tags: Sequence[str] | None = None,
    dry_run: bool | None = None,
    batch_size: int | None = None,
    max_fail_ratio: float | None = None,
    connection_window: int | None = None,
    completed_tasks_by_host: (
        Mapping[str, AbstractSet[str] | Sequence[str] | Mapping[str, Any]] | None
    ) = None,
    checkpoint_outputs_by_host: Mapping[str, Mapping[str, Any]] | None = None,
    run_id: str | None = None,
    resumed_from: str | None = None,
    expected_plan: FleetChangePlan | None = None,
    strict_plan: bool = True,
    plan_recorder: PlanRecorder | None = None,
    rollback_on_failure: bool | None = None,
) -> FlowReport:
    """Точка входа исполнения сценария ``Flow`` на ``Connection`` или ``ConnectionPool``."""
    from ..pool.connection_pool import ConnectionPool

    flow.validate()
    ctx = context if context is not None else FlowContext(flow.name, initial_vars=vars)
    if context is not None and vars:
        ctx.update(vars)

    active_by_tags = compute_active_tasks_by_tags(flow.tasks, flow.dag, tags)
    plan_applier = (
        PlanApplier(expected_plan, strict=strict_plan)
        if expected_plan is not None and plan_recorder is None
        else None
    )
    eff_rollback = (
        flow.rollback_on_failure
        if rollback_on_failure is None
        else bool(rollback_on_failure)
    )
    engine = _TaskExecutionEngine(
        flow,
        ctx,
        active_by_tags,
        dry_run,
        completed_tasks_by_host=completed_tasks_by_host,
        checkpoint_outputs_by_host=checkpoint_outputs_by_host,
        plan_recorder=plan_recorder,
        plan_applier=plan_applier,
        rollback_on_failure=eff_rollback,
    )
    start_ts = time.perf_counter()

    if isinstance(target, ConnectionPool):
        if flow.mode == "independent":
            results_map, notified_map = await run_independent_fleet(
                flow,
                target,
                engine,
                batch_size=batch_size,
                max_fail_ratio=max_fail_ratio,
            )
            mode_label = "independent"
        else:
            results_map, notified_map = await run_barrier_fleet(
                flow,
                target,
                engine,
                batch_size=batch_size,
                max_fail_ratio=max_fail_ratio,
                connection_window=connection_window,
            )
            mode_label = "barrier"
    else:
        host_key = target.config.host or target.config.uri_safe or "localhost"
        res_list, notif_list = await run_single_host_dag(
            flow, host_key, target, engine
        )
        results_map = {host_key: res_list}
        notified_map = {host_key: notif_list} if notif_list else {}
        mode_label = "single"

    duration = time.perf_counter() - start_ts
    overall_ok = all(
        r.ok for host_items in results_map.values() for r in host_items
    )
    return FlowReport(
        flow_name=flow.name,
        ok=overall_ok,
        duration=duration,
        results=results_map,
        mode=mode_label,  # type: ignore[arg-type]
        notified_handlers=notified_map,
        run_id=run_id,
        can_resume=(not overall_ok) if run_id is not None else False,
        resumed_from=resumed_from,
        rollbacks={
            host: list(items)
            for host, items in engine.rollbacks_by_host.items()
            if items
        },
    )


def coerce_to_flow(
    flow: Any,
    *,
    mode: str | None = None,
) -> Flow:
    """Нормализовать аргумент ``flow`` (``Flow``, ``SyncFlow``, ``Task`` или список задач) в ``Flow``."""
    from .flow import Flow, SyncFlow

    if mode is not None and mode not in ("barrier", "independent"):
        raise ValueError(f"Unsupported flow mode {mode!r}; expected 'barrier' or 'independent'")
    eff_mode: Any = mode if mode is not None else "barrier"
    if isinstance(flow, SyncFlow):
        flow_obj = flow._async_flow
    elif isinstance(flow, Flow):
        flow_obj = flow
    elif isinstance(flow, Task) or callable(flow):
        flow_obj = Flow(
            name=getattr(flow, "name", "inline_flow"),
            tasks=[flow],
            mode=eff_mode,
        )
    elif isinstance(flow, Sequence) and not isinstance(flow, (str, bytes)):
        flow_obj = Flow(
            name="inline_flow",
            tasks=list(flow),
            mode=eff_mode,
        )
    else:
        raise TypeError(
            f"Expected Flow, Task, or sequence of tasks, got {type(flow).__name__}"
        )

    if mode in ("barrier", "independent") and flow_obj.mode != mode:
        return Flow(
            name=flow_obj.name,
            tasks=list(flow_obj.tasks.values()),
            mode=eff_mode,
            fail_fast=flow_obj.fail_fast,
            max_fail_ratio=flow_obj.max_fail_ratio,
            batch_size=flow_obj.batch_size,
            connection_window=flow_obj.connection_window,
            batch_notifications=flow_obj.batch_notifications,
            rollback_on_failure=flow_obj.rollback_on_failure,
            description=flow_obj.description,
            params_model=flow_obj.params_model,
            risk_tier=flow_obj.risk_tier,
            expose_as_tool=flow_obj.expose_as_tool,
        )
    return flow_obj


async def plan_flow(
    flow: Flow,
    target: Connection | ConnectionPool,
    *,
    context: FlowContext | None = None,
    vars: dict[str, Any] | None = None,
    tags: Sequence[str] | None = None,
    batch_size: int | None = None,
    max_fail_ratio: float | None = None,
    connection_window: int | None = None,
) -> FleetChangePlan:
    """Выполнить read-only планирование сценария ``Flow`` и собрать агрегированный ``FleetChangePlan``."""
    from ..pool.connection_pool import ConnectionPool

    flow.validate()
    recorder = PlanRecorder(flow_name=flow.name)
    if isinstance(target, ConnectionPool):
        for item in target.targets:
            recorder.register_host(target.target_key(item))
    else:
        host_key = target.config.host or target.config.uri_safe or "localhost"
        recorder.register_host(host_key)

    eff_ratio = 1.0 if max_fail_ratio is None else max_fail_ratio
    report = await execute_flow(
        flow,
        target,
        context=context,
        vars=vars,
        tags=tags,
        dry_run=True,
        batch_size=batch_size,
        max_fail_ratio=eff_ratio,
        connection_window=connection_window,
        plan_recorder=recorder,
        rollback_on_failure=False,
    )
    for host, items in report.results.items():
        recorder.register_host(host)
        for item in items:
            if not item.ok:
                err_msg = item.error or (
                    str(item.exception) if item.exception is not None else "failed"
                )
                recorder.record_host_error(host, f"{item.task_name}: {err_msg}")
    return recorder.plan


async def run_connection_flow(
    conn: Connection,
    flow: Any,
    *,
    context: FlowContext | None = None,
    vars: dict[str, Any] | None = None,
    tags: Sequence[str] | None = None,
    dry_run: bool | None = None,
    expected_plan: FleetChangePlan | None = None,
    strict_plan: bool = True,
    rollback_on_failure: bool | None = None,
) -> FlowReport:
    """Выполнить сценарий ``Flow`` (или ``@task`` / список задач) на одиночном ``Connection``."""
    flow_obj = coerce_to_flow(flow)
    return await flow_obj.run(
        conn,
        context=context,
        vars=vars,
        tags=tags,
        dry_run=dry_run,
        expected_plan=expected_plan,
        strict_plan=strict_plan,
        rollback_on_failure=rollback_on_failure,
    )


async def run_pool_flow(
    pool: ConnectionPool,
    flow: Any,
    *,
    context: FlowContext | None = None,
    vars: dict[str, Any] | None = None,
    tags: Sequence[str] | None = None,
    dry_run: bool | None = None,
    mode: str | None = None,
    batch_size: int | None = None,
    max_fail_ratio: float | None = None,
    connection_window: int | None = None,
    expected_plan: FleetChangePlan | None = None,
    strict_plan: bool = True,
    rollback_on_failure: bool | None = None,
) -> FlowReport:
    """Выполнить сценарий ``Flow`` (или ``@task`` / список задач) на пуле ``ConnectionPool``."""
    flow_obj = coerce_to_flow(flow, mode=mode)
    return await flow_obj.run(
        pool,
        context=context,
        vars=vars,
        tags=tags,
        dry_run=dry_run,
        batch_size=batch_size,
        max_fail_ratio=max_fail_ratio,
        connection_window=connection_window,
        expected_plan=expected_plan,
        strict_plan=strict_plan,
        rollback_on_failure=rollback_on_failure,
    )


__all__ = [
    "coerce_to_flow",
    "compute_active_tasks_by_tags",
    "execute_flow",
    "plan_flow",
    "run_barrier_fleet",
    "run_connection_flow",
    "run_independent_fleet",
    "run_pool_flow",
    "run_single_host_dag",
]
