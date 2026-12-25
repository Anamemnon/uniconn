# src/uniconn/security/approval.py
"""Независимый от транспорта MCP менеджер двухфазных согласований (ApprovalManager) и контракты HITL."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import logging
import os
import secrets
import time
import weakref
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

from .._logging import SecretMaskingFilter
from ..core._hitl_contracts import register_default_hitl_provider
from ..core.resilience import LoopBoundResource
from ..exceptions import (
    ApprovalAlreadyConsumedError,
    ApprovalRequiredError,
    ApprovalTamperingError,
    ConcurrencyConflictError,
)
from ._approval_store import (
    HITL_STATE_NAMESPACE,
    ApprovalChannel,
    ApprovalStoreProtocol,
    InMemoryApprovalStore,
    InMemoryStateStore,
    StateRecord,
    StateStore,
    _normalize_parameters_for_hmac,
    _normalize_tenant_id,
    compute_approval_hmac,
    derive_webhook_secret,
    raise_for_terminal_approval_status,
    register_builtin_channel_builders,
    resolve_approval_store,
    resolve_default_approval_channels,
    sync_meta_secret,
    write_approval_audit_entry,
)
from .models import ApprovalRequest, ApprovalStatus, HITLPolicy
from .risk import ActionRiskTier

_LOGGER = logging.getLogger("uniconn.security.approval")


class ApprovalManager:
    """Асинхронный менеджер двухфазных согласований (HITL) с HMAC и атомарным CAS поверх ``StateStore``."""

    def __init__(
        self,
        policy: HITLPolicy | None = None,
        *,
        secret: str | None = None,
        store: StateStore | None = None,
        store_path: str | Path | None = None,
        channels: Sequence[ApprovalChannel] | None = None,
        retention_seconds: float = 86400.0,
    ) -> None:
        """Инициализировать менеджер заявок (по умолчанию in-memory ``InMemoryStateStore``)."""
        self.policy = policy or HITLPolicy(enabled=True)
        self._retention_seconds = max(1.0, float(retention_seconds))
        self._secret_lock_holder: LoopBoundResource[asyncio.Lock] = LoopBoundResource(asyncio.Lock)
        self._events: dict[str, asyncio.Event] = {}
        self._event_loops: dict[str, weakref.ref[asyncio.AbstractEventLoop]] = {}

        if store is not None:
            self._store: StateStore = store
            self._owns_store = False
            db_attr = getattr(store, "db_path", None)
            self.store_path: Path | None = db_attr if isinstance(db_attr, Path) else None
        else:
            resolved_store = (
                store_path
                or self.policy.store_path
                or os.environ.get("UNICONN_STATE_DB")
                or os.environ.get("UNICONN_APPROVAL_STORE")
            )
            self._store, self.store_path = resolve_approval_store(resolved_store)
            self._owns_store = True

        env_secret = os.environ.get("UNICONN_HITL_SECRET")
        get_meta_sync = getattr(self._store, "get_or_create_meta_sync", None)
        # Внутренний HMAC-ключ заявок изолирован от webhook_secret (защита от утечки ключа)
        if secret or env_secret:
            self._secret: str = str(secret or env_secret)
            self._secret_synced = True
        elif callable(get_meta_sync):
            meta = get_meta_sync(
                "hitl_hmac_secret",
                {"secret": secrets.token_hex(32)},
            )
            meta_secret = meta.get("secret") if isinstance(meta, Mapping) else None
            self._secret = str(meta_secret or secrets.token_hex(32))
            self._secret_synced = True
        else:
            self._secret = secrets.token_hex(32)
            self._secret_synced = False

        if channels is not None:
            self._channels: list[ApprovalChannel] = list(channels)
        else:
            self._channels = self._build_default_channels()

    @property
    def _secret_lock(self) -> asyncio.Lock:
        return self._secret_lock_holder.get()

    @property
    def store(self) -> StateStore:
        """Активный бэкенд ``StateStore`` менеджера согласований."""
        return self._store

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def close(self) -> None:
        """Освободить ресурсы собственного ``StateStore`` (если создан менеджером)."""
        if self._owns_store:
            await self._store.close()

    async def _ensure_secret_synced(self) -> str:
        """Синхронизировать внутренний HMAC-секрет через ``StateStore`` для общих/кластерных бэкендов."""
        if self._secret_synced:
            return self._secret
        async with self._secret_lock:
            if self._secret_synced:
                return self._secret
            candidate = self._secret or secrets.token_hex(32)
            self._secret = await sync_meta_secret(self._store, "hitl_hmac_secret", candidate)
            self._secret_synced = True
            return self._secret

    def _build_default_channels(self) -> list[ApprovalChannel]:
        return resolve_default_approval_channels(self.policy, self._secret)

    def compute_hmac(
        self,
        *,
        approval_id: str,
        target_host: str,
        tool_name: str,
        command: str | None = None,
        sudo: bool = False,
        cwd: str | None = None,
        parameters: Mapping[str, Any] | None = None,
        diff: str | None = None,
        diff_sha256: str | None = None,
        tenant_id: str | None = None,
    ) -> str:
        """Вычислить HMAC-SHA256 подпись канонического дайджеста исходных (немаскированных) параметров."""
        return compute_approval_hmac(
            self._secret,
            approval_id=approval_id,
            target_host=target_host,
            tool_name=tool_name,
            command=command,
            sudo=sudo,
            cwd=cwd,
            parameters=parameters,
            diff=diff,
            diff_sha256=diff_sha256,
            tenant_id=tenant_id,
        )

    def verify_request_hmac(
        self,
        request: ApprovalRequest,
        *,
        target_host: str,
        tool_name: str,
        command: str | None = None,
        sudo: bool = False,
        cwd: str | None = None,
        parameters: Mapping[str, Any] | None = None,
        diff: str | None = None,
        tenant_id: str | None = None,
    ) -> bool:
        """Проверить неизменность исходных параметров операции относительно подписанной заявки."""
        eff_tenant = tenant_id if tenant_id is not None else request.tenant_id
        expected = self.compute_hmac(
            approval_id=request.approval_id,
            target_host=target_host,
            tool_name=tool_name,
            command=command,
            sudo=sudo,
            cwd=cwd,
            parameters=parameters,
            diff=diff if diff is not None else request.diff,
            diff_sha256=None if diff is not None else request.diff_sha256,
            tenant_id=eff_tenant,
        )
        return hmac.compare_digest(request.hmac_signature, expected)

    def _write_audit_entry(self, event: str, request: ApprovalRequest, **extra: Any) -> None:
        write_approval_audit_entry(self.policy.audit_log_path, event, request, **extra)

    _normalize_tenant_id = staticmethod(_normalize_tenant_id)

    def _get_or_create_event(self, approval_id: str, *, reset: bool = False) -> asyncio.Event:
        """Получить или пересоздать ``asyncio.Event`` для текущего цикла событий."""
        try:
            loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        existing = self._events.get(approval_id)
        was_set = False
        if existing is not None and not reset:
            if loop is None:
                return existing
            loop_ref = self._event_loops.get(approval_id)
            if loop_ref is not None and loop_ref() is loop:
                return existing
            was_set = existing.is_set()

        fresh = asyncio.Event()
        if was_set:
            fresh.set()
        self._events[approval_id] = fresh
        if loop is not None:
            self._event_loops[approval_id] = weakref.ref(loop)
        else:
            self._event_loops.pop(approval_id, None)
        return fresh

    def _signal_local_event(self, approval_id: str) -> None:
        if approval_id in self._events:
            self._get_or_create_event(approval_id).set()

    def _cleanup_local_events(self, max_events: int = 1024) -> None:
        if len(self._events) <= max_events:
            return
        done_keys = [k for k, ev in self._events.items() if ev.is_set()]
        for k in done_keys[: max(0, len(self._events) - max_events // 2)]:
            self._events.pop(k, None)
            self._event_loops.pop(k, None)

    @staticmethod
    def _raise_for_terminal_status(
        req: ApprovalRequest,
        appr_key: str,
        *,
        command: str | None = None,
        host: str | None = None,
        cause: Exception | None = None,
    ) -> None:
        """Выбросить доменное исключение, если заявка в терминальном статусе CONSUMED/REJECTED/EXPIRED."""
        raise_for_terminal_approval_status(req, appr_key, command=command, host=host, cause=cause)

    async def _try_mark_expired(
        self,
        req: ApprovalRequest,
        state_rec: StateRecord,
    ) -> tuple[ApprovalRequest, StateRecord]:
        """Перевести просроченную PENDING-заявку в EXPIRED через CAS (идемпотентно)."""
        if req.status != ApprovalStatus.PENDING or not req.is_expired():
            return req, state_rec
        expired_req = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
        try:
            updated = await self._store.put(
                HITL_STATE_NAMESPACE,
                expired_req.approval_id,
                expired_req.model_dump(mode="json"),
                tenant_id=expired_req.tenant_id,
                status=ApprovalStatus.EXPIRED.value,
                ttl_seconds=self._retention_seconds,
                expected_version=state_rec.version,
            )
            self._write_audit_entry("approval.expired", expired_req)
            self._signal_local_event(expired_req.approval_id)
            return expired_req, updated
        except ConcurrencyConflictError:
            latest = await self._store.get(HITL_STATE_NAMESPACE, req.approval_id)
            if latest is not None:
                latest_req = ApprovalRequest.model_validate(latest.value)
                if latest_req.status != ApprovalStatus.PENDING:
                    self._signal_local_event(req.approval_id)
                return latest_req, latest
            return expired_req, state_rec

    async def create_request(
        self,
        *,
        target_host: str,
        tool_name: str,
        risk_tier: ActionRiskTier,
        risk_reasons: Sequence[str] = (),
        command: str | None = None,
        sudo: bool = False,
        cwd: str | None = None,
        parameters: Mapping[str, Any] | None = None,
        diff: str | None = None,
        agent_id: str | None = None,
        tenant_id: str | None = None,
        timeout_seconds: float | None = None,
        deduplicate: bool = True,
    ) -> ApprovalRequest:
        """Создать новую заявку на согласование (или вернуть идентичную активную PENDING-заявку)."""
        await self._ensure_secret_synced()
        await self._store.prune_expired(HITL_STATE_NAMESPACE)
        self._cleanup_local_events()

        norm_tenant = self._normalize_tenant_id(tenant_id)
        norm_host = target_host.strip()
        norm_tool = tool_name.strip()
        norm_cwd = (cwd or "").strip() or None
        norm_params = _normalize_parameters_for_hmac(parameters)
        masked_cmd = SecretMaskingFilter._mask_string(command.strip()) if command is not None else None
        masked_diff = SecretMaskingFilter._mask_string(diff) if diff is not None else None
        diff_sha256 = hashlib.sha256((diff or "").encode("utf-8")).hexdigest()

        if deduplicate:
            pending_recs = await self._store.list(
                HITL_STATE_NAMESPACE,
                tenant_id=norm_tenant,
                strict_tenant=True,
                status=ApprovalStatus.PENDING.value,
            )
            for rec in pending_recs:
                existing = ApprovalRequest.model_validate(rec.value)
                if existing.is_expired():
                    await self._try_mark_expired(existing, rec)
                    continue
                if (
                    existing.tenant_id == norm_tenant
                    and existing.target_host == norm_host
                    and existing.tool_name == norm_tool
                    and existing.sudo == bool(sudo)
                    and existing.cwd == norm_cwd
                ):
                    expected_existing = self.compute_hmac(
                        approval_id=existing.approval_id,
                        target_host=norm_host,
                        tool_name=norm_tool,
                        command=command,
                        sudo=sudo,
                        cwd=norm_cwd,
                        parameters=parameters,
                        diff=diff,
                        diff_sha256=diff_sha256,
                        tenant_id=norm_tenant,
                    )
                    if hmac.compare_digest(existing.hmac_signature, expected_existing):
                        return existing

        approval_id = f"appr_{secrets.token_hex(6)}"
        now = datetime.now(UTC)
        ttl = float(timeout_seconds if timeout_seconds is not None else self.policy.timeout_seconds)
        effective_ttl = max(0.1, ttl)
        expires_at = now + timedelta(seconds=effective_ttl)

        sig = self.compute_hmac(
            approval_id=approval_id,
            target_host=norm_host,
            tool_name=norm_tool,
            command=command,
            sudo=sudo,
            cwd=norm_cwd,
            parameters=parameters,
            diff=diff,
            diff_sha256=diff_sha256,
            tenant_id=norm_tenant,
        )

        req = ApprovalRequest(
            approval_id=approval_id,
            created_at=now,
            expires_at=expires_at,
            agent_id=agent_id,
            tenant_id=norm_tenant,
            target_host=norm_host,
            tool_name=norm_tool,
            command=masked_cmd,
            sudo=bool(sudo),
            cwd=norm_cwd,
            parameters=norm_params,
            risk_tier=risk_tier,
            risk_reasons=list(risk_reasons),
            diff=masked_diff,
            diff_sha256=diff_sha256,
            status=ApprovalStatus.PENDING,
            hmac_signature=sig,
        )
        await self._store.put(
            HITL_STATE_NAMESPACE,
            approval_id,
            req.model_dump(mode="json"),
            tenant_id=norm_tenant,
            status=ApprovalStatus.PENDING.value,
            ttl_seconds=effective_ttl + self._retention_seconds,
            expected_version=0,
        )
        self._get_or_create_event(approval_id, reset=True)
        self._write_audit_entry("approval.requested", req)

        # Оповещаем подключённые каналы (например, stderr или webhook)
        for channel in self._channels:
            try:
                chan_resp = await channel.notify(req)
                if isinstance(chan_resp, dict):
                    resp_id = chan_resp.get("approval_id")
                    if resp_id is not None and str(resp_id) != req.approval_id:
                        _LOGGER.warning(
                            "Ignored HITL channel %s decision for mismatched approval_id %r (expected %r)",
                            type(channel).__name__,
                            resp_id,
                            req.approval_id,
                        )
                        continue
                    decision = str(chan_resp.get("decision") or "").upper()
                    by_user = str(chan_resp.get("decided_by") or "channel_operator")
                    reason = chan_resp.get("reason")
                    if decision == "APPROVED":
                        await self.approve(
                            req.approval_id,
                            decided_by=by_user,
                            reason=str(reason) if reason else None,
                        )
                    elif decision == "REJECTED":
                        await self.reject(
                            req.approval_id,
                            decided_by=by_user,
                            reason=str(reason) if reason else None,
                        )
            except Exception as exc:
                _LOGGER.debug(
                    "HITL channel %s notification failed for %s: %s",
                    type(channel).__name__,
                    approval_id,
                    exc,
                )

        return await self.get_request(req.approval_id, tenant_id=norm_tenant)

    async def get_request(
        self,
        approval_id: str,
        *,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
    ) -> ApprovalRequest:
        """Получить заявку по ID с проверкой ``tenant_id`` и актуализацией таймаута."""
        await self._ensure_secret_synced()
        appr_key = approval_id.strip()
        norm_tenant = self._normalize_tenant_id(tenant_id)
        rec = await self._store.get(
            HITL_STATE_NAMESPACE,
            appr_key,
            tenant_id=norm_tenant,
            strict_tenant=strict_tenant,
        )
        if rec is None or rec.is_expired():
            raise KeyError(f"Approval request {approval_id!r} not found")
        req = ApprovalRequest.model_validate(rec.value)
        if req.status == ApprovalStatus.PENDING and req.is_expired():
            req, _ = await self._try_mark_expired(req, rec)
        elif req.status != ApprovalStatus.PENDING:
            self._signal_local_event(appr_key)
        return req

    async def list_requests(
        self,
        *,
        status: ApprovalStatus | str | None = None,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
    ) -> list[ApprovalRequest]:
        """Вернуть список всех заявок (опционально отфильтрованный по статусу и ``tenant_id``)."""
        await self._ensure_secret_synced()
        await self._store.prune_expired(HITL_STATE_NAMESPACE)
        norm_tenant = self._normalize_tenant_id(tenant_id)
        target_status = ApprovalStatus(str(status).upper()) if status is not None else None

        # Актуализируем истёкшие PENDING-заявки, если фильтр может их затронуть
        if target_status in (None, ApprovalStatus.PENDING, ApprovalStatus.EXPIRED):
            pending_recs = await self._store.list(
                HITL_STATE_NAMESPACE,
                tenant_id=norm_tenant,
                strict_tenant=strict_tenant,
                status=ApprovalStatus.PENDING.value,
            )
            for rec in pending_recs:
                parsed = ApprovalRequest.model_validate(rec.value)
                if parsed.is_expired():
                    await self._try_mark_expired(parsed, rec)

        recs = await self._store.list(
            HITL_STATE_NAMESPACE,
            tenant_id=norm_tenant,
            strict_tenant=strict_tenant,
            status=target_status.value if target_status is not None else None,
        )
        items = [ApprovalRequest.model_validate(rec.value) for rec in recs]
        return sorted(items, key=lambda r: r.created_at, reverse=True)

    async def approve(
        self,
        approval_id: str,
        *,
        decided_by: str = "operator",
        reason: str | None = None,
    ) -> ApprovalRequest:
        """Одобрить заявку оператором (PENDING -> APPROVED) через атомарный CAS."""
        await self._ensure_secret_synced()
        appr_key = approval_id.strip()
        rec = await self._store.get(HITL_STATE_NAMESPACE, appr_key)
        if rec is None or rec.is_expired():
            raise KeyError(f"Approval request {approval_id!r} not found")
        req = ApprovalRequest.model_validate(rec.value)

        if req.status == ApprovalStatus.CONSUMED:
            self._raise_for_terminal_status(req, appr_key)
        if req.status == ApprovalStatus.EXPIRED or req.is_expired():
            req, _ = await self._try_mark_expired(req, rec)
            if req.status != ApprovalStatus.EXPIRED:
                req = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._raise_for_terminal_status(req, appr_key)
        self._raise_for_terminal_status(req, appr_key)

        approved_req = req.model_copy(
            update={
                "status": ApprovalStatus.APPROVED,
                "decided_by": decided_by.strip() or "operator",
                "decided_at": datetime.now(UTC),
                "decision_reason": reason,
            }
        )
        try:
            await self._store.put(
                HITL_STATE_NAMESPACE,
                appr_key,
                approved_req.model_dump(mode="json"),
                tenant_id=approved_req.tenant_id,
                status=ApprovalStatus.APPROVED.value,
                ttl_seconds=approved_req.remaining_seconds() + self._retention_seconds,
                expected_version=rec.version,
            )
        except ConcurrencyConflictError as exc:
            latest_rec = await self._store.get(HITL_STATE_NAMESPACE, appr_key)
            if latest_rec is None:
                raise KeyError(f"Approval request {approval_id!r} not found") from exc
            latest = ApprovalRequest.model_validate(latest_rec.value)
            if latest.status not in (ApprovalStatus.CONSUMED, ApprovalStatus.REJECTED) and latest.is_expired():
                latest = latest.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._raise_for_terminal_status(latest, appr_key, cause=exc)
            self._signal_local_event(appr_key)
            return latest

        self._write_audit_entry("approval.approved", approved_req)
        self._signal_local_event(appr_key)
        return approved_req

    async def reject(
        self,
        approval_id: str,
        *,
        decided_by: str = "operator",
        reason: str | None = None,
    ) -> ApprovalRequest:
        """Отклонить заявку оператором (PENDING/APPROVED -> REJECTED) через атомарный CAS."""
        await self._ensure_secret_synced()
        appr_key = approval_id.strip()
        actor = decided_by.strip() or "operator"

        for _attempt in range(3):
            rec = await self._store.get(HITL_STATE_NAMESPACE, appr_key)
            if rec is None or rec.is_expired():
                raise KeyError(f"Approval request {approval_id!r} not found")
            req = ApprovalRequest.model_validate(rec.value)

            if req.status == ApprovalStatus.CONSUMED:
                self._raise_for_terminal_status(req, appr_key)
            if req.status == ApprovalStatus.REJECTED:
                self._signal_local_event(appr_key)
                return req

            rejected_req = req.model_copy(
                update={
                    "status": ApprovalStatus.REJECTED,
                    "decided_by": actor,
                    "decided_at": datetime.now(UTC),
                    "decision_reason": reason,
                }
            )
            try:
                await self._store.put(
                    HITL_STATE_NAMESPACE,
                    appr_key,
                    rejected_req.model_dump(mode="json"),
                    tenant_id=rejected_req.tenant_id,
                    status=ApprovalStatus.REJECTED.value,
                    ttl_seconds=self._retention_seconds,
                    expected_version=rec.version,
                )
            except ConcurrencyConflictError as exc:
                latest_rec = await self._store.get(HITL_STATE_NAMESPACE, appr_key)
                if latest_rec is None:
                    raise KeyError(f"Approval request {approval_id!r} not found") from exc
                latest = ApprovalRequest.model_validate(latest_rec.value)
                if latest.status == ApprovalStatus.CONSUMED:
                    self._raise_for_terminal_status(latest, appr_key, cause=exc)
                if latest.status == ApprovalStatus.REJECTED:
                    self._signal_local_event(appr_key)
                    return latest
                # Если параллельно выполнился approve() (PENDING -> APPROVED), повторяем CAS для REJECTED
                continue

            self._write_audit_entry("approval.rejected", rejected_req)
            self._signal_local_event(appr_key)
            return rejected_req

        raise ConcurrencyConflictError(
            f"Failed to reject approval {appr_key!r} due to repeated concurrent updates",
            namespace=HITL_STATE_NAMESPACE,
            key=appr_key,
        )

    async def wait_for_decision(
        self,
        approval_id: str,
        *,
        timeout: float | None = None,
        poll_interval: float = 0.1,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
    ) -> ApprovalRequest:
        """Ожидать решения оператора (в памяти или через межпроцессный ``StateStore``)."""
        appr_key = approval_id.strip()
        req = await self.get_request(appr_key, tenant_id=tenant_id, strict_tenant=strict_tenant)
        if req.status != ApprovalStatus.PENDING:
            return req

        max_wait = (
            min(float(timeout), req.remaining_seconds())
            if timeout is not None
            else req.remaining_seconds()
        )
        deadline = time.monotonic() + max(0.01, max_wait)
        ev = self._get_or_create_event(appr_key)

        while time.monotonic() < deadline:
            req = await self.get_request(appr_key, tenant_id=tenant_id, strict_tenant=strict_tenant)
            if req.status != ApprovalStatus.PENDING:
                return req
            step = min(poll_interval, max(0.01, deadline - time.monotonic()))
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(ev.wait(), timeout=step)
            if ev.is_set():
                return await self.get_request(appr_key, tenant_id=tenant_id, strict_tenant=strict_tenant)

        return await self.get_request(appr_key, tenant_id=tenant_id, strict_tenant=strict_tenant)

    async def verify_and_consume(
        self,
        approval_id: str,
        *,
        target_host: str,
        tool_name: str,
        command: str | None = None,
        sudo: bool = False,
        cwd: str | None = None,
        parameters: Mapping[str, Any] | None = None,
        diff: str | None = None,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
    ) -> ApprovalRequest:
        """Проверить статус, ``tenant_id`` и HMAC-подпись одобренной заявки и атомарно погасить токен (CAS)."""
        await self._ensure_secret_synced()
        appr_key = approval_id.strip()
        norm_tenant = self._normalize_tenant_id(tenant_id)
        rec = await self._store.get(
            HITL_STATE_NAMESPACE,
            appr_key,
            tenant_id=norm_tenant,
            strict_tenant=strict_tenant,
        )
        if rec is None or rec.is_expired():
            raise KeyError(f"Approval request {approval_id!r} not found")
        req = ApprovalRequest.model_validate(rec.value)

        if req.status == ApprovalStatus.CONSUMED:
            self._write_audit_entry("approval.replay_blocked", req)
            self._raise_for_terminal_status(req, appr_key, command=command, host=target_host)

        if req.status == ApprovalStatus.EXPIRED or req.is_expired():
            req, _ = await self._try_mark_expired(req, rec)
            if req.status != ApprovalStatus.EXPIRED:
                req = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._raise_for_terminal_status(req, appr_key, command=command, host=target_host)

        if req.status == ApprovalStatus.REJECTED:
            self._raise_for_terminal_status(req, appr_key, command=command, host=target_host)

        if req.status == ApprovalStatus.PENDING:
            raise ApprovalRequiredError(
                f"Approval request {appr_key!r} is still PENDING operator confirmation",
                approval_id=appr_key,
                approval_request=req,
                command=command,
                host=target_host,
            )

        if not self.verify_request_hmac(
            req,
            target_host=target_host,
            tool_name=tool_name,
            command=command,
            sudo=sudo,
            cwd=cwd,
            parameters=parameters,
            diff=diff,
            tenant_id=norm_tenant if norm_tenant is not None else req.tenant_id,
        ):
            masked_cmd = SecretMaskingFilter._mask_string(command) if command is not None else None
            self._write_audit_entry(
                "approval.tampering_detected",
                req,
                attempted_host=target_host,
                attempted_tool=tool_name,
                attempted_command=masked_cmd,
                attempted_sudo=sudo,
            )
            raise ApprovalTamperingError(
                f"HMAC signature mismatch for approval {appr_key!r}: "
                "target host, command, sudo flag, or parameters do not match the approved request",
                approval_id=appr_key,
                approval_request=req,
                command=command,
                host=target_host,
            )

        consumed_req = req.model_copy(
            update={
                "status": ApprovalStatus.CONSUMED,
                "consumed_at": datetime.now(UTC),
            }
        )
        try:
            await self._store.put(
                HITL_STATE_NAMESPACE,
                appr_key,
                consumed_req.model_dump(mode="json"),
                tenant_id=consumed_req.tenant_id,
                status=ApprovalStatus.CONSUMED.value,
                ttl_seconds=self._retention_seconds,
                expected_version=rec.version,
            )
        except ConcurrencyConflictError as exc:
            latest_rec = await self._store.get(HITL_STATE_NAMESPACE, appr_key)
            if latest_rec is None:
                raise KeyError(f"Approval request {approval_id!r} not found") from exc
            latest = ApprovalRequest.model_validate(latest_rec.value)
            if latest.status in (ApprovalStatus.REJECTED, ApprovalStatus.EXPIRED):
                self._raise_for_terminal_status(
                    latest,
                    appr_key,
                    command=command,
                    host=target_host,
                    cause=exc,
                )
            self._write_audit_entry("approval.replay_blocked", latest)
            raise ApprovalAlreadyConsumedError(
                f"Single-use approval token {appr_key!r} has already been consumed",
                approval_id=appr_key,
                approval_request=latest,
                command=command,
                host=target_host,
            ) from exc

        self._write_audit_entry("approval.consumed", consumed_req)
        return consumed_req


def _coerce_hitl_policy(policy: Any) -> HITLPolicy:
    """Нормализовать произвольный объект политики (в т.ч. duck-typed) в ``HITLPolicy``."""
    if isinstance(policy, HITLPolicy):
        return policy
    if policy is not None:
        with contextlib.suppress(Exception):
            return HITLPolicy.model_validate(policy, from_attributes=True)
    return HITLPolicy(enabled=bool(getattr(policy, "enabled", True)))


def _create_default_gate(policy: Any) -> ApprovalManager:
    return ApprovalManager(policy=_coerce_hitl_policy(policy))


register_default_hitl_provider(gate_factory=_create_default_gate)

__all__ = [
    "HITL_STATE_NAMESPACE",
    "ApprovalChannel",
    "ApprovalManager",
    "ApprovalRequest",
    "ApprovalStatus",
    "ApprovalStoreProtocol",
    "HITLPolicy",
    "InMemoryApprovalStore",
    "InMemoryStateStore",
    "StateRecord",
    "StateStore",
    "derive_webhook_secret",
    "register_builtin_channel_builders",
]
