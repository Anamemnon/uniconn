# src/uniconn/mcp/sessions.py
"""Менеджер привязанных к тенанту и идентичности сессий MCP Streamable HTTP и SSE-брокер."""

from __future__ import annotations

import asyncio
import contextlib
import heapq
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from .auth import CallerIdentity


class MCPSessionError(Exception):
    """Базовое исключение управления сессиями MCP Streamable HTTP."""

    def __init__(self, message: str, *, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


class MCPSessionNotFoundError(MCPSessionError):
    """Сессия ``Mcp-Session-Id`` не найдена или истекла по TTL (HTTP 404)."""

    def __init__(self, message: str = "MCP session not found or expired") -> None:
        super().__init__(message, status_code=404)


class MCPSessionForbiddenError(MCPSessionError):
    """Попытка использовать чужой ``Mcp-Session-Id`` другого тенанта/субъекта (HTTP 403)."""

    def __init__(self, message: str = "MCP session belongs to another principal") -> None:
        super().__init__(message, status_code=403)


class MCPSessionLimitError(MCPSessionError):
    """Превышен лимит активных сессий на тенанта (HTTP 429)."""

    def __init__(self, message: str = "Maximum active MCP sessions per tenant exceeded") -> None:
        super().__init__(message, status_code=429)


@dataclass(slots=True)
class MCPSession:
    """Состояние сетевой MCP-сессии, жёстко привязанной к ``(tenant_id, agent_id, role)``."""

    session_id: str
    tenant_id: str | None
    agent_id: str
    role: str
    auth_method: str
    protocol_version: str
    cert_thumbprint_sha256: str | None = None
    token_expires_at: float | None = None
    created_at: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    event_counter: int = 0
    sse_queues: list[asyncio.Queue[tuple[str, str, str] | None]] = field(default_factory=list)

    def is_token_expired(self, *, now_epoch: float | None = None) -> bool:
        """Проверить, истёк ли срок действия связанного JWT (если задан)."""
        if self.token_expires_at is None:
            return False
        ref_epoch = time.time() if now_epoch is None else now_epoch
        return ref_epoch >= self.token_expires_at

    def matches_identity(self, identity: CallerIdentity) -> bool:
        """Проверить совпадение владельца сессии с криптографической идентичностью вызывающего."""
        if (
            self.tenant_id != identity.tenant_id
            or self.agent_id != identity.agent_id
            or self.role != identity.role
            or self.auth_method != identity.auth_method
        ):
            return False
        if self.cert_thumbprint_sha256 is not None:
            if not identity.cert_thumbprint_sha256:
                return False
            return hmac.compare_digest(self.cert_thumbprint_sha256, identity.cert_thumbprint_sha256)
        return True

    def next_event_id(self) -> str:
        """Сгенерировать монотонный идентификатор SSE-события в рамках сессии."""
        self.event_counter += 1
        return f"{self.session_id[:12]}-{self.event_counter}"


class MCPSessionManager:
    """Хранилище активных MCP-сессий с idle-TTL, квотами на тенант и SSE-подписками."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 1800.0,
        max_session_lifetime_seconds: float = 86_400.0,
        max_sessions_per_tenant: int = 100,
        max_total_sessions: int = 10_000,
        max_sse_per_session: int = 16,
        max_sse_per_tenant: int = 64,
        max_sse_total: int = 1024,
    ) -> None:
        """Инициализировать менеджер сессий с idle-TTL, квотой на тенант и глобальным лимитом."""
        self.ttl_seconds = max(1.0, float(ttl_seconds))
        self.max_session_lifetime_seconds = max(1.0, float(max_session_lifetime_seconds))
        self.max_sessions_per_tenant = max(1, int(max_sessions_per_tenant))
        self.max_total_sessions = max(1, int(max_total_sessions))
        self.max_sse_per_session = max(1, int(max_sse_per_session))
        self.max_sse_per_tenant = max(1, int(max_sse_per_tenant))
        self.max_sse_total = max(1, int(max_sse_total))
        self._sessions: dict[str, MCPSession] = {}
        self._seq: int = 0
        self._idle_heap: list[tuple[float, int, str]] = []
        self._jwt_heap: list[tuple[float, int, str]] = []

    def _evict_session(self, session_id: str) -> MCPSession | None:
        sess = self._sessions.pop(session_id, None)
        if sess is not None:
            self._close_queues(sess)
        return sess

    def _idle_deadline(self, sess: MCPSession) -> float:
        return min(
            sess.last_seen + self.ttl_seconds,
            sess.created_at + self.max_session_lifetime_seconds,
        )

    def _schedule_deadlines(
        self,
        sess: MCPSession,
        *,
        schedule_idle: bool = True,
        schedule_jwt: bool = True,
    ) -> None:
        if schedule_idle:
            self._seq += 1
            heapq.heappush(
                self._idle_heap,
                (self._idle_deadline(sess), self._seq, sess.session_id),
            )
        if schedule_jwt and sess.token_expires_at is not None:
            self._seq += 1
            heapq.heappush(
                self._jwt_heap,
                (sess.token_expires_at, self._seq, sess.session_id),
            )

    def _rebuild_heap(self, entries: list[tuple[float, int, str]]) -> list[tuple[float, int, str]]:
        self._seq += len(entries) + 1
        heapq.heapify(entries)
        return entries

    def _compact_heaps(self) -> None:
        threshold = 2 * max(32, len(self._sessions))
        if len(self._idle_heap) > threshold:
            idle_entries = [
                (self._idle_deadline(sess), idx, sid)
                for idx, (sid, sess) in enumerate(self._sessions.items(), start=self._seq + 1)
            ]
            self._idle_heap = self._rebuild_heap(idle_entries)
        if len(self._jwt_heap) > threshold:
            jwt_entries = [
                (sess.token_expires_at, idx, sid)
                for idx, (sid, sess) in enumerate(self._sessions.items(), start=self._seq + 1)
                if sess.token_expires_at is not None
            ]
            self._jwt_heap = self._rebuild_heap(jwt_entries)

    def _is_idle_expired(self, sess: MCPSession, ref_mono: float) -> bool:
        return (sess.last_seen + self.ttl_seconds) <= ref_mono or (
            sess.created_at + self.max_session_lifetime_seconds
        ) <= ref_mono

    def _is_session_expired(
        self,
        sess: MCPSession,
        *,
        now_mono: float | None = None,
        now_epoch: float | None = None,
    ) -> bool:
        ref_mono = time.monotonic() if now_mono is None else now_mono
        ref_epoch = time.time() if now_epoch is None else now_epoch
        return self._is_idle_expired(sess, ref_mono) or sess.is_token_expired(
            now_epoch=ref_epoch
        )

    def prune_expired(
        self,
        *,
        now: float | None = None,
        now_epoch: float | None = None,
    ) -> int:
        """Удалить просроченные по idle-TTL или JWT ``token_expires_at`` сессии за счёт min-heap."""
        ref = time.monotonic() if now is None else now
        ref_epoch = time.time() if now_epoch is None else now_epoch
        removed = 0

        while self._idle_heap and self._idle_heap[0][0] <= ref:
            _, _, sid = heapq.heappop(self._idle_heap)
            sess = self._sessions.get(sid)
            if sess is not None and self._is_idle_expired(sess, ref):
                self._evict_session(sid)
                removed += 1

        while self._jwt_heap and self._jwt_heap[0][0] <= ref_epoch:
            _, _, sid = heapq.heappop(self._jwt_heap)
            sess = self._sessions.get(sid)
            if sess is not None and sess.is_token_expired(now_epoch=ref_epoch):
                self._evict_session(sid)
                removed += 1

        self._compact_heaps()
        return removed

    @staticmethod
    def _extract_token_expires_at(identity: CallerIdentity) -> float | None:
        if not identity.enforce_token_expiry:
            return None
        if identity.token_expires_at is not None:
            return float(identity.token_expires_at)
        raw_exp = identity.claims.get("exp") if identity.claims else None
        if isinstance(raw_exp, int | float) and not isinstance(raw_exp, bool):
            return float(raw_exp)
        return None

    def create_session(
        self,
        identity: CallerIdentity,
        *,
        protocol_version: str,
    ) -> MCPSession:
        """Создать криптографически стойкую 256-битную сессию, привязанную к ``identity``."""
        self.prune_expired()
        if len(self._sessions) >= self.max_total_sessions:
            raise MCPSessionLimitError(
                f"Global active MCP session limit ({self.max_total_sessions}) reached"
            )
        tenant_count = sum(
            1 for sess in self._sessions.values() if sess.tenant_id == identity.tenant_id
        )
        if tenant_count >= self.max_sessions_per_tenant:
            raise MCPSessionLimitError(
                f"Active session limit ({self.max_sessions_per_tenant}) reached for tenant"
            )
        session_id = secrets.token_urlsafe(32)
        now = time.monotonic()
        sess = MCPSession(
            session_id=session_id,
            tenant_id=identity.tenant_id,
            agent_id=identity.agent_id,
            role=identity.role,
            auth_method=identity.auth_method,
            protocol_version=protocol_version,
            cert_thumbprint_sha256=identity.cert_thumbprint_sha256,
            token_expires_at=self._extract_token_expires_at(identity),
            created_at=now,
            last_seen=now,
        )
        self._sessions[session_id] = sess
        self._schedule_deadlines(sess)
        return sess

    def validate_session(
        self,
        session_id: str,
        identity: CallerIdentity,
    ) -> MCPSession:
        """Проверить существование и принадлежность ``Mcp-Session-Id`` к ``identity``."""
        now_mono = time.monotonic()
        now_epoch = time.time()
        self.prune_expired(now=now_mono, now_epoch=now_epoch)
        sid_clean = session_id.strip()
        sess = self._sessions.get(sid_clean)
        if sess is None:
            raise MCPSessionNotFoundError()
        if self._is_session_expired(sess, now_mono=now_mono, now_epoch=now_epoch):
            self._evict_session(sid_clean)
            raise MCPSessionNotFoundError()
        if not sess.matches_identity(identity):
            raise MCPSessionForbiddenError()
        fresh_exp = self._extract_token_expires_at(identity)
        jwt_updated = fresh_exp is not None and (
            sess.token_expires_at is None or fresh_exp > sess.token_expires_at
        )
        if jwt_updated and fresh_exp is not None:
            sess.token_expires_at = fresh_exp
        sess.last_seen = now_mono
        self._schedule_deadlines(sess, schedule_jwt=jwt_updated)
        return sess

    def close_session(
        self,
        session_id: str,
        identity: CallerIdentity,
    ) -> None:
        """Проверить владение сессией, закрыть её SSE-потоки и удалить из реестра."""
        sess = self.validate_session(session_id, identity)
        self._evict_session(sess.session_id)

    def subscribe_sse(
        self,
        session: MCPSession,
        *,
        max_queue_size: int = 256,
    ) -> asyncio.Queue[tuple[str, str, str] | None]:
        """Подписать клиентский ``GET /mcp`` поток на SSE-уведомления сессии с проверкой квот."""
        if len(session.sse_queues) >= self.max_sse_per_session:
            raise MCPSessionLimitError(f"SSE stream limit ({self.max_sse_per_session}) reached for session")
        tenant_sse = sum(
            len(s.sse_queues) for s in self._sessions.values() if s.tenant_id == session.tenant_id
        )
        if tenant_sse >= self.max_sse_per_tenant:
            raise MCPSessionLimitError(f"SSE stream limit ({self.max_sse_per_tenant}) reached for tenant")
        total_sse = sum(len(s.sse_queues) for s in self._sessions.values())
        if total_sse >= self.max_sse_total:
            raise MCPSessionLimitError(f"Global SSE stream limit ({self.max_sse_total}) reached")
        queue: asyncio.Queue[tuple[str, str, str] | None] = asyncio.Queue(maxsize=max_queue_size)
        session.sse_queues.append(queue)
        return queue

    def unsubscribe_sse(
        self,
        session: MCPSession,
        queue: asyncio.Queue[tuple[str, str, str] | None],
    ) -> None:
        """Отписать SSE-очередь при закрытии соединения клиентом."""
        if queue in session.sse_queues:
            session.sse_queues.remove(queue)

    def publish_event(
        self,
        session_id: str,
        payload: dict[str, Any],
        *,
        event_type: str = "message",
        now_epoch: float | None = None,
    ) -> int:
        """Опубликовать JSON-RPC событие всем активным SSE-подписчикам указанной сессии."""
        sess = self._sessions.get(session_id)
        if sess is None:
            return 0
        if self._is_session_expired(sess, now_epoch=now_epoch):
            self._evict_session(session_id)
            return 0
        event_id = sess.next_event_id()
        serialized = json.dumps(payload, ensure_ascii=False)
        delivered = 0
        for q in list(sess.sse_queues):
            if q.full():
                continue
            q.put_nowait((event_id, event_type, serialized))
            delivered += 1
        return delivered

    def active_count(self, *, tenant_id: str | None = None) -> int:
        """Вернуть число активных сессий (опционально в рамках одного ``tenant_id``)."""
        self.prune_expired()
        if tenant_id is None:
            return len(self._sessions)
        return sum(1 for sess in self._sessions.values() if sess.tenant_id == tenant_id)

    def touch_session(
        self,
        session_id: str,
        *,
        now_epoch: float | None = None,
        update_idle: bool = True,
    ) -> bool:
        """Продлить ``last_seen`` активной сессии, если она ещё жива и JWT не истёк."""
        sess = self._sessions.get(session_id)
        if sess is None:
            return False
        now_mono = time.monotonic()
        if self._is_session_expired(sess, now_mono=now_mono, now_epoch=now_epoch):
            self._evict_session(session_id)
            return False
        if update_idle:
            sess.last_seen = now_mono
            self._schedule_deadlines(sess, schedule_jwt=False)
        return True

    @staticmethod
    def _close_queues(session: MCPSession) -> None:
        for q in list(session.sse_queues):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(None)
        session.sse_queues.clear()


__all__ = [
    "MCPSession",
    "MCPSessionError",
    "MCPSessionForbiddenError",
    "MCPSessionLimitError",
    "MCPSessionManager",
    "MCPSessionNotFoundError",
]
