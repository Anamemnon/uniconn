# src/uniconn/security/_approval_store.py
"""Базовый контракт хранилища HITL-заявок, zero-disk in-memory store и канонизация HMAC-параметров."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import math
import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, Self, runtime_checkable

if TYPE_CHECKING:
    from .models import ApprovalRequest, HITLPolicy

from .._logging import SecretMaskingFilter, sanitize_nested_value
from ..core.resilience import LoopBoundResource
from ..exceptions import (
    ApprovalAlreadyConsumedError,
    ApprovalExpiredError,
    ApprovalRejectedError,
    ConcurrencyConflictError,
    ConfigurationError,
)

HITL_STATE_NAMESPACE: str = "hitl_approvals"
_META_STATE_NAMESPACE: str = "_uniconn_meta"


def _normalize_tenant_id(tenant_id: str | None) -> str | None:
    """Нормализовать идентификатор арендатора (пустые строки приводятся к ``None``)."""
    return tenant_id.strip() if isinstance(tenant_id, str) and tenant_id.strip() else None


def _tenant_matches(
    record_tenant: str | None,
    query_tenant: str | None,
    *,
    strict_tenant: bool,
) -> bool:
    """Проверить соответствие арендатора записи с учётом режима ``strict_tenant``."""
    if strict_tenant or query_tenant is not None:
        return record_tenant == query_tenant
    return True


def _clone_json_dict(value: Mapping[str, Any]) -> dict[str, Any]:
    """Сделать глубокую JSON-совместимую копию словаря для защиты от мутаций извне."""
    raw = json.dumps(dict(value), ensure_ascii=False)
    loaded = json.loads(raw)
    if not isinstance(loaded, dict):
        raise ValueError("StateStore record value must serialize to a JSON object")
    return loaded


def _normalize_status(status: str | None) -> str | None:
    """Нормализовать строковый статус (пустые строки приводятся к ``None``)."""
    return status.strip() if isinstance(status, str) and status.strip() else None


def _compute_expires_at(now: float, ttl_seconds: float | None) -> float | None:
    """Проверить конечность ``ttl_seconds`` и вычислить ``expires_at``."""
    if ttl_seconds is None:
        return None
    ttl_val = float(ttl_seconds)
    if not math.isfinite(ttl_val):
        raise ValueError("ttl_seconds must be a finite number")
    return now + max(0.0, ttl_val)


def _validate_namespace_and_key(namespace: str, key: str) -> tuple[str, str]:
    ns = namespace.strip()
    k = key.strip()
    if not ns:
        raise ValueError("StateStore namespace must not be empty")
    if not k:
        raise ValueError("StateStore key must not be empty")
    return ns, k


def _clone_record(rec: StateRecord) -> StateRecord:
    """Создать копию ``StateRecord`` с глубокой копией ``value``."""
    return StateRecord(
        namespace=rec.namespace,
        key=rec.key,
        value=_clone_json_dict(rec.value),
        tenant_id=rec.tenant_id,
        status=rec.status,
        version=rec.version,
        created_at=rec.created_at,
        updated_at=rec.updated_at,
        expires_at=rec.expires_at,
    )


@dataclass(frozen=True, slots=True)
class StateRecord:
    """Иммутабельная запись состояния с версией CAS, метаданными арендатора и TTL."""

    namespace: str
    key: str
    value: dict[str, Any]
    tenant_id: str | None = None
    status: str | None = None
    version: int = 1
    created_at: float = 0.0
    updated_at: float = 0.0
    expires_at: float | None = None

    def is_expired(self, now: float | None = None) -> bool:
        """Проверить, истёк ли срок жизни записи ``expires_at``."""
        if self.expires_at is None:
            return False
        ref = time.time() if now is None else float(now)
        return ref >= self.expires_at


@runtime_checkable
class StateStore(Protocol):
    """Минимальный асинхронный контракт хранилища состояния с CAS, TTL и изоляцией тенантов."""

    async def get(
        self,
        namespace: str,
        key: str,
        *,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
    ) -> StateRecord | None:
        """Получить запись по ``(namespace, key)`` с проверкой ``tenant_id`` (или ``None``)."""
        ...

    async def put(
        self,
        namespace: str,
        key: str,
        value: Mapping[str, Any],
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        ttl_seconds: float | None = None,
        expected_version: int | None = None,
    ) -> StateRecord:
        """Атомарно сохранить запись."""
        ...

    async def list(
        self,
        namespace: str,
        *,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
        status: str | None = None,
        include_expired: bool = False,
    ) -> list[StateRecord]:
        """Вернуть список записей namespace (отсортированных по ``created_at DESC``)."""
        ...

    async def delete(self, namespace: str, key: str) -> bool:
        """Удалить запись по ``(namespace, key)``; вернуть ``True``, если запись существовала."""
        ...

    async def prune_expired(self, namespace: str, *, now: float | None = None) -> int:
        """Удалить просроченные записи ``expires_at <= now`` и вернуть количество удалённых строк."""
        ...

    async def close(self) -> None:
        """Освободить ресурсы подключения хранилища."""
        ...


ApprovalStoreProtocol = StateStore


class InMemoryStateStore:
    """Zero-disk асинхронное хранилище в памяти (режим по умолчанию для SDK и тестов)."""

    def __init__(self, *, max_entries: int = 10_000) -> None:
        """Инициализировать пустое in-memory хранилище с лимитом ``max_entries``."""
        self._lock_holder: LoopBoundResource[asyncio.Lock] = LoopBoundResource(asyncio.Lock)
        self._entries: dict[tuple[str, str], StateRecord] = {}
        self.max_entries = max(1, int(max_entries))

    def _evict_if_needed_locked(self, now: float) -> None:
        expired_keys = [
            key
            for key, rec in self._entries.items()
            if key[0] != _META_STATE_NAMESPACE and rec.expires_at is not None and rec.expires_at <= now
        ]
        for key in expired_keys:
            self._entries.pop(key, None)
        if len(self._entries) < self.max_entries:
            return
        terminal_statuses = {"CONSUMED", "REJECTED", "EXPIRED", "completed"}
        for key in [
            k
            for k, rec in self._entries.items()
            if k[0] != _META_STATE_NAMESPACE and rec.status in terminal_statuses
        ]:
            self._entries.pop(key, None)
            if len(self._entries) < self.max_entries:
                return
        for key in [k for k in self._entries if k[0] != _META_STATE_NAMESPACE]:
            self._entries.pop(key, None)
            if len(self._entries) < self.max_entries:
                return

    @property
    def _lock(self) -> asyncio.Lock:
        return self._lock_holder.get()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def get(
        self,
        namespace: str,
        key: str,
        *,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
    ) -> StateRecord | None:
        """Получить запись из памяти с проверкой ``tenant_id``."""
        ns, k = _validate_namespace_and_key(namespace, key)
        norm_tenant = _normalize_tenant_id(tenant_id)
        async with self._lock:
            rec = self._entries.get((ns, k))
            if rec is None:
                return None
            if not _tenant_matches(rec.tenant_id, norm_tenant, strict_tenant=strict_tenant):
                return None
            return _clone_record(rec)

    async def put(
        self,
        namespace: str,
        key: str,
        value: Mapping[str, Any],
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        ttl_seconds: float | None = None,
        expected_version: int | None = None,
    ) -> StateRecord:
        """Атомарно записать или обновить запись с проверкой ``expected_version``."""
        ns, k = _validate_namespace_and_key(namespace, key)
        if expected_version is not None and expected_version < 0:
            raise ValueError("expected_version must be >= 0 or None")
        norm_tenant = _normalize_tenant_id(tenant_id)
        norm_status = _normalize_status(status)
        cloned_val = _clone_json_dict(value)
        now = time.time()
        expires_at = _compute_expires_at(now, ttl_seconds)

        async with self._lock:
            existing = self._entries.get((ns, k))
            if expected_version == 0:
                if existing is not None:
                    raise ConcurrencyConflictError(
                        f"State entry ({ns!r}, {k!r}) already exists (version={existing.version})",
                        namespace=ns,
                        key=k,
                        expected_version=0,
                        actual_version=existing.version,
                    )
                new_version = 1
                created_at = now
            elif expected_version is not None:
                if existing is None or existing.version != expected_version:
                    actual_v = existing.version if existing is not None else None
                    raise ConcurrencyConflictError(
                        f"CAS version mismatch for ({ns!r}, {k!r}): "
                        f"expected={expected_version}, actual={actual_v}",
                        namespace=ns,
                        key=k,
                        expected_version=expected_version,
                        actual_version=actual_v,
                    )
                new_version = existing.version + 1
                created_at = existing.created_at
            else:
                new_version = (existing.version + 1) if existing is not None else 1
                created_at = existing.created_at if existing is not None else now

            stored = StateRecord(
                namespace=ns,
                key=k,
                value=cloned_val,
                tenant_id=norm_tenant,
                status=norm_status,
                version=new_version,
                created_at=created_at,
                updated_at=now,
                expires_at=expires_at,
            )
            if existing is None:
                self._evict_if_needed_locked(now)
            self._entries[(ns, k)] = stored
            return _clone_record(stored)

    async def list(
        self,
        namespace: str,
        *,
        tenant_id: str | None = None,
        strict_tenant: bool = False,
        status: str | None = None,
        include_expired: bool = False,
    ) -> list[StateRecord]:
        """Вернуть список записей namespace с фильтрацией по арендатору, статусу и TTL."""
        ns = namespace.strip()
        if not ns:
            raise ValueError("StateStore namespace must not be empty")
        norm_tenant = _normalize_tenant_id(tenant_id)
        norm_status = _normalize_status(status)
        now = time.time()

        async with self._lock:
            matched: list[StateRecord] = []
            for (rec_ns, _), rec in self._entries.items():
                if rec_ns != ns:
                    continue
                if not include_expired and rec.is_expired(now):
                    continue
                if not _tenant_matches(rec.tenant_id, norm_tenant, strict_tenant=strict_tenant):
                    continue
                if norm_status is not None and rec.status != norm_status:
                    continue
                matched.append(_clone_record(rec))
        matched.sort(key=lambda r: (r.created_at, r.key), reverse=True)
        return matched

    async def delete(self, namespace: str, key: str) -> bool:
        """Удалить запись из памяти."""
        ns, k = _validate_namespace_and_key(namespace, key)
        async with self._lock:
            return self._entries.pop((ns, k), None) is not None

    async def prune_expired(self, namespace: str, *, now: float | None = None) -> int:
        """Удалить просроченные записи ``namespace`` из памяти."""
        ns = namespace.strip()
        if not ns:
            raise ValueError("StateStore namespace must not be empty")
        ref = time.time() if now is None else float(now)
        async with self._lock:
            to_delete = [
                pair
                for pair, rec in self._entries.items()
                if pair[0] == ns and rec.is_expired(ref)
            ]
            for pair in to_delete:
                self._entries.pop(pair, None)
            return len(to_delete)

    async def close(self) -> None:
        """No-op закрытие in-memory хранилища."""
        return None


InMemoryApprovalStore = InMemoryStateStore

_external_store_resolver: Callable[[str | Path | None], tuple[StateStore, Path | None]] | None = None


def register_approval_store_resolver(
    resolver: Callable[[str | Path | None], tuple[StateStore, Path | None]],
) -> None:
    """Зарегистрировать резолвер персистентного или плагинного хранилища HITL (например, SQLite)."""
    global _external_store_resolver
    _external_store_resolver = resolver


def resolve_approval_store(store_path: str | Path | None = None) -> tuple[StateStore, Path | None]:
    """Разрешить бэкенд хранения HITL-заявок с fail-closed проверкой при запросе ``store_path``."""
    raw = str(store_path).strip() if store_path is not None else ""
    if _external_store_resolver is not None:
        return _external_store_resolver(store_path)
    if not raw or raw in (":memory:", "file://:memory:", "file:///:memory:", "sqlite://:memory:", "sqlite:///:memory:"):
        return InMemoryStateStore(), None
    raise ConfigurationError(
        f"Persistent or custom HITL store_path {raw!r} requires a registered store resolver "
        "(pass store= explicitly or import uniconn.mcp.storage before creating ApprovalManager)"
    )


async def sync_meta_secret(
    store: StateStore,
    meta_key: str,
    candidate: str,
) -> str:
    """Атомарно прочитать или зарегистрировать общий системный секрет в ``_uniconn_meta`` через CAS."""
    existing = await store.get(_META_STATE_NAMESPACE, meta_key)
    if existing is not None and isinstance(existing.value.get("secret"), str) and existing.value["secret"]:
        return str(existing.value["secret"])
    try:
        await store.put(
            _META_STATE_NAMESPACE,
            meta_key,
            {"secret": candidate},
            expected_version=0,
        )
        return candidate
    except ConcurrencyConflictError:
        winner = await store.get(_META_STATE_NAMESPACE, meta_key)
        if winner is not None and isinstance(winner.value.get("secret"), str) and winner.value["secret"]:
            return str(winner.value["secret"])
        return candidate


def _normalize_parameters_for_hmac(parameters: Mapping[str, Any] | None) -> dict[str, Any]:
    """Нормализовать словарь параметров для безопасного хранения (секреты маскируются, content хешируется)."""
    if not parameters:
        return {}
    excluded = {"approval_id", "wait_for_approval"}
    cleaned: dict[str, Any] = {}
    for k, v in sorted(parameters.items()):
        if k in excluded:
            continue
        if k == "content" and isinstance(v, str):
            cleaned["content_sha256"] = hashlib.sha256(v.encode("utf-8")).hexdigest()
        else:
            cleaned[str(k)] = sanitize_nested_value({str(k): v})[str(k)]
    return cleaned


def _canonicalize_value_unmasked(value: Any) -> Any:
    """Рекурсивно канонизировать значение без маскировки (строки заменяются на криптографический SHA-256)."""
    if isinstance(value, str):
        return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
    if isinstance(value, Mapping):
        return {str(k): _canonicalize_value_unmasked(v) for k, v in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_canonicalize_value_unmasked(v) for v in value]
    return value


def _canonicalize_parameters_for_hmac(parameters: Mapping[str, Any] | None) -> dict[str, Any]:
    """Построить канонический словарь параметров для HMAC по исходным (немаскированным) значениям."""
    if not parameters:
        return {}
    excluded = {"approval_id", "wait_for_approval"}
    canonical: dict[str, Any] = {}
    for k, v in sorted(parameters.items()):
        if k in excluded:
            continue
        if k == "content" and isinstance(v, str):
            canonical["content_sha256"] = hashlib.sha256(v.encode("utf-8")).hexdigest()
        else:
            canonical[str(k)] = _canonicalize_value_unmasked(v)
    return canonical


def compute_approval_hmac(
    secret: str,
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
    """Вычислить HMAC-SHA256 подпись канонического дайджеста параметров заявки HITL."""
    raw_cmd = (command or "").strip()
    cmd_digest = hashlib.sha256(raw_cmd.encode("utf-8")).hexdigest()
    effective_diff_sha256 = (
        diff_sha256
        if diff_sha256 is not None
        else hashlib.sha256((diff or "").encode("utf-8")).hexdigest()
    )
    canonical_dict: dict[str, Any] = {
        "approval_id": approval_id,
        "target_host": target_host.strip(),
        "tool_name": tool_name.strip(),
        "command_sha256": cmd_digest,
        "sudo": bool(sudo),
        "cwd": (cwd or "").strip(),
        "parameters": _canonicalize_parameters_for_hmac(parameters),
        "diff_sha256": effective_diff_sha256,
    }
    if tenant_id is not None and tenant_id.strip():
        canonical_dict["tenant_id"] = tenant_id.strip()
    canonical_json = json.dumps(
        canonical_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.new(
        secret.encode("utf-8"),
        canonical_json.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def write_approval_audit_entry(
    audit_path_str: str | None,
    event: str,
    request: Any,
    **extra: Any,
) -> None:
    """Записать замаскированную запись аудита события HITL в JSONL-файл."""
    if not audit_path_str:
        return
    audit_path = Path(audit_path_str).expanduser()
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    entry: dict[str, Any] = {
        "timestamp": datetime.now(UTC).isoformat(),
        "event": event,
        "approval_id": request.approval_id,
        "status": str(getattr(request.status, "value", request.status)),
        "agent_id": request.agent_id,
        "tenant_id": request.tenant_id,
        "target_host": request.target_host,
        "tool_name": request.tool_name,
        "command": SecretMaskingFilter._mask_string(request.command) if request.command else None,
        "sudo": request.sudo,
        "risk_tier": str(getattr(request.risk_tier, "value", request.risk_tier)),
        "decided_by": request.decided_by,
        "decision_reason": SecretMaskingFilter._mask_string(request.decision_reason)
        if request.decision_reason
        else None,
        **extra,
    }
    with contextlib.suppress(OSError):
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | nofollow, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def raise_for_terminal_approval_status(
    req: Any,
    appr_key: str,
    *,
    command: str | None = None,
    host: str | None = None,
    cause: Exception | None = None,
) -> None:
    """Выбросить доменное исключение, если заявка в терминальном статусе CONSUMED/REJECTED/EXPIRED."""
    status_val = str(getattr(req.status, "value", req.status)).upper()
    if status_val == "CONSUMED":
        raise ApprovalAlreadyConsumedError(
            f"Single-use approval token {appr_key!r} has already been consumed",
            approval_id=appr_key,
            approval_request=req,
            command=command,
            host=host,
        ) from cause
    if status_val == "REJECTED":
        raise ApprovalRejectedError(
            f"Action rejected by operator ({req.decided_by or 'operator'}): "
            f"{req.decision_reason or 'No reason provided'}",
            approval_id=appr_key,
            decided_by=req.decided_by,
            decision_reason=req.decision_reason,
            approval_request=req,
            command=command,
            host=host,
        ) from cause
    if status_val == "EXPIRED":
        raise ApprovalExpiredError(
            f"Approval request {appr_key!r} expired at {req.expires_at.isoformat()}",
            approval_id=appr_key,
            approval_request=req,
            command=command,
            host=host,
        ) from cause


_BuiltinChannelBuilder = Callable[["HITLPolicy", str], Any]
_BUILTIN_CHANNEL_BUILDERS: dict[str, _BuiltinChannelBuilder] = {}


def derive_webhook_secret(policy: Any, master_secret: str) -> str:
    """Получить или детерминированно породить секрет подписи исходящего Webhook."""
    return (
        getattr(policy, "webhook_secret", None)
        or os.environ.get("UNICONN_WEBHOOK_SECRET")
        or hmac.new(
            master_secret.encode("utf-8"),
            b"uniconn:webhook-signing:v1",
            hashlib.sha256,
        ).hexdigest()
    )


def register_builtin_channel_builders(
    *,
    terminal: _BuiltinChannelBuilder | None = None,
    webhook: _BuiltinChannelBuilder | None = None,
) -> None:
    """Зарегистрировать конструкторы встроенных каналов уведомлений HITL."""
    if terminal is not None:
        _BUILTIN_CHANNEL_BUILDERS["terminal"] = terminal
    if webhook is not None:
        _BUILTIN_CHANNEL_BUILDERS["webhook"] = webhook


@runtime_checkable
class ApprovalChannel(Protocol):
    """Протокол канала уведомления оператора о новой заявке HITL."""

    async def notify(self, request: ApprovalRequest) -> dict[str, Any] | None:
        """Отправить уведомление оператору и опционально вернуть синхронное решение."""
        ...


def _instantiate_plugin_channel(
    loaded: Any,
    policy: Any,
    name: str,
    *,
    master_secret: str | None = None,
) -> ApprovalChannel:
    """Создать и проверить по контракту ``ApprovalChannel`` экземпляр плагина канала HITL."""
    from ..plugins._loader import PluginLoader, _callable_accepts_kwarg

    if isinstance(loaded, ApprovalChannel) and not isinstance(loaded, type):
        channel: Any = loaded
    elif name == "webhook" and (isinstance(loaded, type) or callable(loaded)) and master_secret is not None:
        channel = loaded(policy.webhook_url, secret=derive_webhook_secret(policy, master_secret))
    elif isinstance(loaded, type) or callable(loaded):
        channel = loaded(policy=policy) if _callable_accepts_kwarg(loaded, "policy") else loaded()
    else:
        channel = loaded

    PluginLoader.validate_contract(
        channel,
        ApprovalChannel,
        group="uniconn.hitl_channels",
        name=name,
    )
    return channel


def _append_plugin_channels(
    names: Sequence[str],
    target: list[ApprovalChannel],
    policy: Any,
) -> None:
    from ..plugins._loader import PluginLoader

    available_channels = set(PluginLoader.list_available("uniconn.hitl_channels"))
    for name in names:
        if name not in available_channels:
            continue
        loaded = PluginLoader.load("uniconn.hitl_channels", name)
        target.append(_instantiate_plugin_channel(loaded, policy, name))


def resolve_default_approval_channels(policy: Any, master_secret: str) -> list[ApprovalChannel]:
    """Собрать каналы уведомления HITL-заявок по политике ``HITLPolicy``."""
    built: list[ApprovalChannel] = []
    chan_names = [c.strip().lower() for c in policy.channels if c.strip()]
    chan_set = set(chan_names)

    for builtin_name in ("terminal", "webhook"):
        if builtin_name not in chan_set:
            continue
        if builtin_name == "webhook" and not policy.webhook_url:
            continue
        from ..plugins._loader import PluginLoader

        loaded = PluginLoader.load("uniconn.hitl_channels", builtin_name)
        if builtin_name in _BUILTIN_CHANNEL_BUILDERS and getattr(loaded, "__module__", "").startswith(
            "uniconn.mcp."
        ):
            built.append(_BUILTIN_CHANNEL_BUILDERS[builtin_name](policy, master_secret))
        else:
            built.append(
                _instantiate_plugin_channel(
                    loaded,
                    policy,
                    builtin_name,
                    master_secret=master_secret,
                )
            )

    builtin_handled = {"terminal", "webhook", "cli"}
    custom_names = list(dict.fromkeys(name for name in chan_names if name not in builtin_handled))
    if custom_names:
        _append_plugin_channels(custom_names, built, policy)
    return built


__all__ = [
    "HITL_STATE_NAMESPACE",
    "ApprovalChannel",
    "ApprovalStoreProtocol",
    "InMemoryApprovalStore",
    "InMemoryStateStore",
    "StateRecord",
    "StateStore",
    "_canonicalize_parameters_for_hmac",
    "_canonicalize_value_unmasked",
    "_normalize_parameters_for_hmac",
    "_normalize_tenant_id",
    "compute_approval_hmac",
    "derive_webhook_secret",
    "raise_for_terminal_approval_status",
    "register_approval_store_resolver",
    "register_builtin_channel_builders",
    "resolve_approval_store",
    "resolve_default_approval_channels",
    "sync_meta_secret",
    "write_approval_audit_entry",
]
