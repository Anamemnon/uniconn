# src/uniconn/orchestration/_step_engine.py
"""Исполнитель отдельных задач и одиночного DAG сценария Flow."""

from __future__ import annotations

import asyncio
import builtins
import time
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from graphlib import TopologicalSorter
from typing import TYPE_CHECKING, Any

from ..exceptions import (
    ApprovalRequiredError,
    AuthenticationError,
    BatchAbortedError,
    ConfigurationError,
    PolicyViolationError,
    StateDriftError,
)
from ..exceptions import TimeoutError as UniconnTimeoutError
from ..services.provisioning._fleet_plan import (
    CURRENT_PLAN_HOST,
    CURRENT_PLAN_TASK,
    PlanApplier,
    PlanRecorder,
    _ServiceApplierBinding,
    _ServicePlanBinding,
)
from ..services.provisioning._notify import NotificationBatch
from ._rollback import (
    invoke_on_failure_handler,
    rollback_host_tasks,
)
from .context import CURRENT_FLOW_HOST, FlowContext, normalize_host_id
from .models import (
    RollbackResult,
    SkipReason,
    TaskResult,
    extract_task_diagnostic,
    extract_task_outcome_metadata,
)
from .task import Task, invoke_flow_callable

if TYPE_CHECKING:
    from ..core.connection import Connection
    from ..pool.connection_pool import ConnectionPool
    from .flow import Flow


def compute_active_tasks_by_tags(
    tasks: dict[str, Task[Any, Any]],
    dag: dict[str, set[str]],
    tags: Sequence[str] | None,
) -> set[str] | None:
    """Вычислить множество активных задач (включая их транзитивные зависимости, post-шаги и always_run)."""
    if not tags:
        return None
    tag_set = set(tags)
    seed_tasks: list[str] = []
    for name, t_obj in tasks.items():
        if bool(set(t_obj.tags) & tag_set) or t_obj.always_run:
            seed_tasks.append(name)
            for post_t in t_obj.post:
                if post_t.name in tasks:
                    seed_tasks.append(post_t.name)

    active: set[str] = set()
    stack: list[str] = list(seed_tasks)
    while stack:
        cur = stack.pop()
        if cur in active:
            continue
        active.add(cur)
        for dep in dag.get(cur, ()):
            if dep not in active:
                stack.append(dep)
    return active


def _resolve_rollout_limits(
    flow: Flow,
    pool: ConnectionPool,
    batch_size: int | None,
    max_fail_ratio: float | None,
) -> tuple[int | None, float, bool]:
    """Определить эффективные ``(eff_batch, eff_ratio, enforce_ratio)`` для флотского запуска."""
    eff_batch = flow.batch_size if batch_size is None else batch_size
    if eff_batch is None:
        eff_batch = pool.batch_size
    eff_ratio = flow.max_fail_ratio if max_fail_ratio is None else max_fail_ratio
    if eff_ratio == 0.0 and pool.max_fail_ratio > 0.0:
        eff_ratio = pool.max_fail_ratio

    enforce_ratio = (
        eff_batch is not None
        or max_fail_ratio is not None
        or flow.max_fail_ratio > 0.0
        or pool.batch_size is not None
    )
    return eff_batch, eff_ratio, enforce_ratio


def _slice_into_batches(
    uris: Sequence[Any], eff_batch: int | None
) -> list[list[tuple[int, Any]]]:
    """Разбить список элементов пула ``(idx, target)`` на волны размера ``eff_batch``."""
    if not uris:
        return []
    chunk_size = eff_batch if (eff_batch is not None and eff_batch > 0) else len(uris)
    items = list(enumerate(uris))
    return [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]


def _will_abort_batch(
    batch_items: Sequence[Any],
    batch_failures: Mapping[str, Any],
    eff_ratio: float,
) -> bool:
    """Проверить, превышает ли доля ошибок в батче порог ``eff_ratio``."""
    if not batch_items or not batch_failures:
        return False
    return (len(batch_failures) / len(batch_items)) > eff_ratio


def _check_batch_fail_ratio(
    flow_name: str,
    batch_idx: int,
    batch_items: Sequence[Any],
    batch_failures: dict[str, Any],
    eff_ratio: float,
    completed_results: dict[str, list[TaskResult]],
    *,
    layer_idx: int | None = None,
    rollbacks: Mapping[str, Sequence[RollbackResult]] | None = None,
) -> None:
    """Выбросить ``BatchAbortedError``, если доля ошибок в батче превысила ``eff_ratio``."""
    if not _will_abort_batch(batch_items, batch_failures, eff_ratio):
        return
    fail_ratio = len(batch_failures) / len(batch_items)
    layer_prefix = f"barrier layer {layer_idx} " if layer_idx is not None else ""
    rb_payload: dict[str, list[object]] = {
        host: list(items) for host, items in (rollbacks or {}).items() if items
    }
    raise BatchAbortedError(
        f"Flow {flow_name!r} {layer_prefix}batch {batch_idx} aborted: "
        f"fail_ratio={fail_ratio:.2f} exceeded max_fail_ratio={eff_ratio:.2f} "
        f"({len(batch_failures)}/{len(batch_items)} failed)",
        batch_index=batch_idx,
        fail_ratio=fail_ratio,
        max_fail_ratio=eff_ratio,
        completed_results=dict(completed_results),
        failed_hosts=batch_failures,
        rollbacks=rb_payload,
    )


async def _flush_host_notifications(
    batch_obj: NotificationBatch,
    host_key: str,
    host_results: list[TaskResult],
) -> list[str]:
    """Сбросить накопленные уведомления ``NotificationBatch`` и зафиксировать ошибки обработчиков."""
    if any(not r.ok for r in host_results):
        return []

    notified_keys = list(batch_obj.notified_keys)
    start_ts = time.perf_counter()
    try:
        outcomes = await batch_obj.flush()
    except Exception as exc:
        host_results.append(
            TaskResult(
                task_name="<notify>",
                host=host_key,
                status="failed",
                exception=exc,
                error=f"notify handler raised {type(exc).__name__}: {exc}",
                duration=time.perf_counter() - start_ts,
                notified=True,
                diagnostic=extract_task_diagnostic(None, exc),
            )
        )
        return notified_keys

    for outcome in outcomes:
        is_failed, changed, diff, err_detail, _ = extract_task_outcome_metadata(outcome)
        if is_failed:
            host_results.append(
                TaskResult(
                    task_name="<notify>",
                    host=host_key,
                    status="failed",
                    return_value=outcome,
                    error=err_detail or "notify handler returned ok=False",
                    duration=time.perf_counter() - start_ts,
                    changed=changed,
                    diff=diff,
                    notified=True,
                    diagnostic=extract_task_diagnostic(outcome, None),
                )
            )
    return notified_keys


class _TaskExecutionEngine:
    """Внутренний движок исполнения одиночного узла Task с ретраями, таймаутом и фильтрами."""

    def __init__(
        self,
        flow: Flow,
        ctx: FlowContext,
        active_by_tags: set[str] | None,
        dry_run_override: bool | None,
        completed_tasks_by_host: (
            Mapping[str, AbstractSet[str] | Sequence[str] | Mapping[str, Any]] | None
        ) = None,
        checkpoint_outputs_by_host: Mapping[str, Mapping[str, Any]] | None = None,
        plan_recorder: PlanRecorder | None = None,
        plan_applier: PlanApplier | None = None,
        rollback_on_failure: bool = True,
    ) -> None:
        self.flow = flow
        self.ctx = ctx
        self.active_by_tags = active_by_tags
        self.dry_run_override = dry_run_override
        self.plan_recorder = plan_recorder
        self.plan_applier = plan_applier
        self.rollback_on_failure = (
            bool(rollback_on_failure)
            and plan_recorder is None
            and dry_run_override is not True
        )
        self.rollbacks_by_host: dict[str, list[RollbackResult]] = {}
        self._rolled_back_hosts: set[str] = set()
        self.completed_by_host: dict[str, set[str]] = {}
        self.checkpoint_outputs_by_host: dict[str, dict[str, Any]] = {}
        for h, tasks in (completed_tasks_by_host or {}).items():
            h_str = str(h)
            if isinstance(tasks, Mapping):
                self.completed_by_host[h_str] = {str(k) for k in tasks}
                self.checkpoint_outputs_by_host[h_str] = {
                    str(k): v for k, v in tasks.items()
                }
            else:
                self.completed_by_host[h_str] = {str(t) for t in tasks}
        for h, outputs in (checkpoint_outputs_by_host or {}).items():
            h_str = str(h)
            if isinstance(outputs, Mapping):
                self.checkpoint_outputs_by_host.setdefault(h_str, {}).update(
                    {str(k): v for k, v in outputs.items()}
                )
        self._task_semaphores: dict[str, asyncio.Semaphore] = {
            name: asyncio.Semaphore(t.options.concurrency)
            for name, t in flow.tasks.items()
            if t.options.concurrency is not None and t.options.concurrency > 0
        }

    def is_dry_run_for(self, conn: Connection) -> bool:
        """Проверить, выполняется ли сценарий в режиме ``dry_run`` или ``flow.plan()`` для соединения."""
        if self.plan_recorder is not None:
            return True
        if self.dry_run_override is not None:
            return bool(self.dry_run_override)
        return bool(conn.dry_run)

    def should_rollback_pool(self, pool: ConnectionPool) -> bool:
        """Проверить, разрешён ли Saga-откат для флотского запуска пула (не ``dry_run``/``plan``)."""
        if not self.rollback_on_failure:
            return False
        return not (self.dry_run_override is None and pool.dry_run)

    def is_host_rolled_back(self, host_key: str) -> bool:
        """Проверить, был ли уже выполнен Saga-откат для указанного хоста."""
        return host_key in self._rolled_back_hosts

    def mark_host_rolled_back(self, host_key: str) -> None:
        """Отметить хост как уже прошедший фазу Saga-отката (защита от двойного отката)."""
        self._rolled_back_hosts.add(host_key)

    def record_host_rollbacks(
        self, host_key: str, rollbacks: Sequence[RollbackResult]
    ) -> None:
        """Зафиксировать результаты компенсирующих транзакций хоста."""
        if rollbacks:
            self.rollbacks_by_host.setdefault(host_key, []).extend(rollbacks)

    def _host_lookup_candidates(
        self,
        host_key: str,
        conn: Connection,
    ) -> tuple[str, ...]:
        primary, short = normalize_host_id(conn)
        key_short = host_key.split("://", 1)[-1].rsplit("@", 1)[-1].split(":", 1)[0]
        return (host_key, primary, short, key_short)

    def _is_completed_in_checkpoint(
        self,
        task_name: str,
        host_key: str,
        conn: Connection,
    ) -> bool:
        """Проверить, была ли задача уже успешно выполнена на этом хосте в чекпоинте."""
        if not self.completed_by_host:
            return False
        for cand in self._host_lookup_candidates(host_key, conn):
            if cand and task_name in self.completed_by_host.get(cand, ()):
                return True
        return False

    def _get_checkpoint_output(
        self,
        task_name: str,
        host_key: str,
        conn: Connection,
    ) -> Any:
        """Вернуть сохранённое возвращаемое значение задачи из чекпоинта (если имеется)."""
        if not self.checkpoint_outputs_by_host:
            return None
        for cand in self._host_lookup_candidates(host_key, conn):
            if cand and cand in self.checkpoint_outputs_by_host:
                host_map = self.checkpoint_outputs_by_host[cand]
                if task_name in host_map:
                    return host_map[task_name]
        return None

    def check_skip_reason(
        self,
        task_obj: Task[Any, Any],
        host_key: str,
        conn: Connection,
        host_results: dict[str, TaskResult],
        host_aborted: bool,
    ) -> SkipReason | None:
        """Проверить статические и графовые условия пропуска задачи до её вызова."""
        name = task_obj.name
        if self._is_completed_in_checkpoint(name, host_key, conn):
            return "checkpoint_completed"

        if self.active_by_tags is not None and name not in self.active_by_tags:
            return "tag_filtered"

        if not task_obj.matches_host(host_key, conn):
            return "host_filtered"

        if not task_obj.always_run:
            for parent_name in self.flow.dag.get(name, ()):
                parent_res = host_results.get(parent_name)
                if parent_res is None:
                    continue
                if not parent_res.ok or parent_res.skip_reason in (
                    "upstream_failed",
                    "aborted",
                ):
                    return "upstream_failed"
            if host_aborted:
                return "aborted"

        return None

    def _prepare_effective_conn(self, conn: Connection) -> Connection:
        """Вернуть соединение с учётом переопределения ``dry_run`` и общих стеков ``notify``/планирования."""
        if self.dry_run_override is None or conn.dry_run == self.dry_run_override:
            return conn
        eff_conn = conn.with_overrides(dry_run=self.dry_run_override)
        eff_conn.state.share_batches_from(conn.state)
        eff_conn.state._share_plan_hooks_from(conn.state)
        return eff_conn

    async def _evaluate_when(
        self,
        task_obj: Task[Any, Any],
        host_key: str,
        eff_conn: Connection,
    ) -> TaskResult | None:
        """Вычислить условие ``when`` и вернуть ``TaskResult`` при пропуске или ошибке предиката."""
        when_fn = task_obj.options.when
        if when_fn is None:
            return None
        try:
            should_run = bool(
                await invoke_flow_callable(when_fn, eff_conn, self.ctx)
            )
        except Exception as exc:
            return TaskResult(
                task_name=task_obj.name,
                host=host_key,
                status="failed",
                exception=exc,
                error=f"when predicate failed: {exc}",
                attempts=1,
                ignored_error=task_obj.options.ignore_errors,
            )
        if not should_run:
            return TaskResult(
                task_name=task_obj.name,
                host=host_key,
                status="skipped",
                skip_reason="when_false",
                attempts=0,
            )
        return None

    async def _invoke_once(
        self,
        task_obj: Task[Any, Any],
        host_key: str,
        eff_conn: Connection,
    ) -> Any:
        """Выполнить одну попытку вызова функции задачи с учётом семафора и таймаута."""
        opts = task_obj.options
        sem = self._task_semaphores.get(task_obj.name)

        async def _call() -> Any:
            if opts.timeout is not None:
                try:
                    async with asyncio.timeout(opts.timeout):
                        return await invoke_flow_callable(
                            task_obj.fn, eff_conn, self.ctx
                        )
                except builtins.TimeoutError as t_err:
                    raise UniconnTimeoutError(
                        f"Task {task_obj.name!r} timed out after {opts.timeout}s",
                        command=task_obj.name,
                        host=host_key,
                    ) from t_err
            return await invoke_flow_callable(task_obj.fn, eff_conn, self.ctx)

        if sem is not None:
            async with sem:
                return await _call()
        return await _call()

    async def execute_task_on_host(
        self,
        task_obj: Task[Any, Any],
        host_key: str,
        conn: Connection,
        host_results: dict[str, TaskResult],
        host_aborted: bool,
    ) -> TaskResult:
        """Выполнить задачу на конкретном хосте с учётом фильтров, ``when``, ``retries`` и ``timeout``."""
        name = task_obj.name
        opts = task_obj.options
        self.ctx.register_host_alias(host_key, conn)

        skip_reason = self.check_skip_reason(
            task_obj, host_key, conn, host_results, host_aborted
        )
        if skip_reason is not None:
            restored_val = (
                self._get_checkpoint_output(name, host_key, conn)
                if skip_reason == "checkpoint_completed"
                else None
            )
            res = TaskResult(
                task_name=name,
                host=host_key,
                status="skipped",
                return_value=restored_val,
                skip_reason=skip_reason,
                attempts=0,
            )
            self.ctx.record_task_result(host_key, res)
            return res

        eff_conn = self._prepare_effective_conn(conn)
        rec_binding: _ServicePlanBinding | None = None
        app_binding: _ServiceApplierBinding | None = None
        if self.plan_recorder is not None:
            rec_binding = _ServicePlanBinding(
                recorder=self.plan_recorder, host_override=host_key
            )
            eff_conn.state._push_plan_recorder(rec_binding)
        if self.plan_applier is not None:
            app_binding = _ServiceApplierBinding(
                applier=self.plan_applier, host_override=host_key
            )
            eff_conn.state._push_plan_applier(app_binding)

        host_token = CURRENT_PLAN_HOST.set(host_key)
        task_token = CURRENT_PLAN_TASK.set(name)
        flow_host_token = CURRENT_FLOW_HOST.set(host_key)
        final_res: TaskResult | None = None
        try:
            when_outcome = await self._evaluate_when(task_obj, host_key, eff_conn)
            if when_outcome is not None:
                self.ctx.record_task_result(host_key, when_outcome)
                final_res = when_outcome
                return when_outcome

            max_attempts = 1 + max(0, opts.retries)
            start_ts = time.perf_counter()
            last_val: Any = None
            last_exc: BaseException | None = None
            last_err: str | None = None
            changed = False
            diff: str | None = None
            notified = False
            attempts_used = 0

            for attempt in range(1, max_attempts + 1):
                attempts_used = attempt
                last_exc = None
                last_val = None
                try:
                    last_val = await self._invoke_once(task_obj, host_key, eff_conn)
                    is_failed, changed, diff, last_err, notified = (
                        extract_task_outcome_metadata(last_val)
                    )
                    if not is_failed:
                        res = TaskResult(
                            task_name=name,
                            host=host_key,
                            status="success",
                            return_value=last_val,
                            duration=time.perf_counter() - start_ts,
                            attempts=attempt,
                            diff=diff,
                            changed=changed,
                            notified=notified,
                            diagnostic=extract_task_diagnostic(last_val, None),
                        )
                        self.ctx.record_task_result(host_key, res)
                        final_res = res
                        return res
                except (
                    StateDriftError,
                    ConfigurationError,
                    AuthenticationError,
                    PolicyViolationError,
                    ApprovalRequiredError,
                ) as exc:
                    last_exc = exc
                    last_err = str(exc) or type(exc).__name__
                    break
                except Exception as exc:
                    last_exc = exc
                    last_err = str(exc) or type(exc).__name__

                if attempt < max_attempts:
                    delay = opts.retry_delay * (opts.retry_backoff ** (attempt - 1))
                    if delay > 0:
                        await asyncio.sleep(delay)

            res = TaskResult(
                task_name=name,
                host=host_key,
                status="failed",
                return_value=last_val,
                exception=last_exc,
                error=last_err,
                duration=time.perf_counter() - start_ts,
                attempts=attempts_used or max_attempts,
                diff=diff,
                changed=changed,
                notified=notified,
                ignored_error=opts.ignore_errors,
                diagnostic=extract_task_diagnostic(last_val, last_exc),
            )
            self.ctx.record_task_result(host_key, res)
            final_res = res
            return res
        finally:
            CURRENT_FLOW_HOST.reset(flow_host_token)
            CURRENT_PLAN_TASK.reset(task_token)
            CURRENT_PLAN_HOST.reset(host_token)
            if rec_binding is not None:
                eff_conn.state._pop_plan_recorder(rec_binding)
            if app_binding is not None:
                eff_conn.state._pop_plan_applier(app_binding)
            if (
                final_res is not None
                and final_res.status == "failed"
                and task_obj.on_failure is not None
                and not self.is_dry_run_for(conn)
            ):
                await invoke_on_failure_handler(
                    task_obj, host_key, eff_conn, self.ctx, final_res
                )


async def run_single_host_dag(
    flow: Flow,
    host_key: str,
    conn: Connection,
    engine: _TaskExecutionEngine,
) -> tuple[list[TaskResult], list[str]]:
    """Динамически исполнить весь DAG задач на одном соединении ``Connection`` (с Saga-откатом при сбое)."""
    sorter: TopologicalSorter[str] = TopologicalSorter(flow.dag)
    sorter.prepare()

    host_results: dict[str, TaskResult] = {}
    completion_order: dict[str, int] = {}
    completion_seq = 0
    ordered_results: list[TaskResult] = []
    notified_keys: list[str] = []
    host_aborted = False

    batch_obj: NotificationBatch | None = None
    if flow.batch_notifications and engine.plan_recorder is None:
        batch_obj = conn.state.batch_notifications()
        await batch_obj.__aenter__()

    running: dict[asyncio.Task[TaskResult], str] = {}
    try:
        while sorter.is_active():
            for ready_name in sorter.get_ready():
                t_obj = flow.tasks[ready_name]
                coro = engine.execute_task_on_host(
                    t_obj, host_key, conn, host_results, host_aborted
                )
                running[asyncio.create_task(coro)] = ready_name

            if not running:
                break

            done, _ = await asyncio.wait(
                running.keys(), return_when=asyncio.FIRST_COMPLETED
            )
            for finished in done:
                t_name = running.pop(finished)
                res = finished.result()
                host_results[t_name] = res
                completion_order[t_name] = completion_seq
                completion_seq += 1
                ordered_results.append(res)
                if not res.ok and flow.fail_fast:
                    host_aborted = True
                sorter.done(t_name)

        if batch_obj is not None:
            try:
                notified_keys = await _flush_host_notifications(
                    batch_obj, host_key, ordered_results
                )
            finally:
                # Снимаем NotificationBatch до фазы Saga-отката, чтобы notify внутри compensate
                # не поглощались отменённым батчем основного сценария.
                conn.state.discard_batch(batch_obj)
                batch_obj = None

        if (
            engine.rollback_on_failure
            and not engine.is_dry_run_for(conn)
            and any(not r.ok for r in ordered_results)
        ):
            eff_conn = engine._prepare_effective_conn(conn)
            rbs = await rollback_host_tasks(
                flow,
                host_key,
                eff_conn,
                engine.ctx,
                host_results,
                completion_order,
            )
            engine.record_host_rollbacks(host_key, rbs)
            engine.mark_host_rolled_back(host_key)
    finally:
        if running:
            for pending_task in running:
                pending_task.cancel()
            await asyncio.gather(*running.keys(), return_exceptions=True)
        if batch_obj is not None:
            conn.state.discard_batch(batch_obj)

    return ordered_results, notified_keys


__all__ = [
    "_TaskExecutionEngine",
    "_check_batch_fail_ratio",
    "_flush_host_notifications",
    "_resolve_rollout_limits",
    "_slice_into_batches",
    "_will_abort_batch",
    "compute_active_tasks_by_tags",
    "run_single_host_dag",
]
