# src/uniconn/mcp/hitl.py
"""MCP-адаптер каналов доставки HITL (Terminal/Webhook) и реэкспорт ApprovalManager."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from .._logging import SecretMaskingFilter
from ..exceptions import ConfigurationError
from ..security.approval import (
    ApprovalChannel,
    ApprovalManager,
    derive_webhook_secret,
    register_builtin_channel_builders,
)
from ..security.models import ApprovalRequest, ApprovalStatus, HITLPolicy
from ..security.risk import (
    _DESTRUCTIVE_PATTERNS,
    _FORBIDDEN_FILE_PREFIXES,
    _FORBIDDEN_PATTERNS,
    _MUTATING_PATTERNS,
    _PROTECTED_PATH_PREFIXES,
    _SAFE_COMMANDS,
    ActionRiskClassifier,
    ActionRiskTier,
    RiskAssessment,
    _extract_first_subcommand,
    _split_shell_segments,
    build_unified_diff,
)
from ..security.url_validation import open_ssrf_safe_url, validate_outbound_url
from .storage import (
    DEFAULT_STATE_DB_PATH,
    HITL_STATE_NAMESPACE,
    SQLiteStateStore,
    StateRecord,
    StateStore,
    resolve_state_store,
    sync_meta_secret,
)

DEFAULT_APPROVAL_STORE_PATH = DEFAULT_STATE_DB_PATH
_LOGGER = logging.getLogger("uniconn.mcp.hitl")

_ = (
    ApprovalStatus,
    HITL_STATE_NAMESPACE,
    RiskAssessment,
    SQLiteStateStore,
    StateRecord,
    StateStore,
    _DESTRUCTIVE_PATTERNS,
    _FORBIDDEN_FILE_PREFIXES,
    _FORBIDDEN_PATTERNS,
    _MUTATING_PATTERNS,
    _PROTECTED_PATH_PREFIXES,
    _SAFE_COMMANDS,
    _extract_first_subcommand,
    _split_shell_segments,
    resolve_state_store,
    sync_meta_secret,
)

# ─── Каналы доставки запросов оператору ──────────────────────────────────────


class TerminalApprovalChannel:
    """Безопасный для JSON-RPC stdio терминальный канал (рендеринг строго в sys.stderr)."""

    def __init__(
        self,
        *,
        stream: Any = None,
        interactive_tty: bool = False,
    ) -> None:
        """Инициализировать терминальный канал (по умолчанию поток sys.stderr)."""
        self._stream = stream
        self._interactive_tty = interactive_tty

    async def notify(self, request: ApprovalRequest) -> dict[str, Any] | None:
        """Вывести Rich-панель заявки в stderr (никогда в stdout) и опционально опросить /dev/tty."""
        target_stream = self._stream if self._stream is not None else sys.stderr
        try:
            from rich.console import Console
            from rich.panel import Panel

            console = Console(file=target_stream, force_terminal=False)
            lines = [
                f"[bold]Request ID[/bold] : {request.approval_id}",
                f"[bold]Target Host[/bold]: {request.target_host}",
                f"[bold]Tool[/bold]       : {request.tool_name}",
                f"[bold]Risk Tier[/bold]  : {request.risk_tier.value}",
            ]
            if request.command:
                lines.append(f"[bold]Command[/bold]    : {SecretMaskingFilter._mask_string(request.command)}")
            if request.sudo:
                lines.append("[bold]Privileges[/bold] : sudo=True")
            if request.risk_reasons:
                lines.append(f"[bold]Reasons[/bold]    : {'; '.join(request.risk_reasons)}")
            if request.diff:
                lines.append(f"\n[bold]Diff[/bold]:\n{request.diff}")
            lines.append(f"\n[bold]Approve via CLI[/bold]: uniconn approval approve {request.approval_id}")
            lines.append(f"[bold]Reject via CLI[/bold] : uniconn approval reject {request.approval_id}")

            panel = Panel(
                "\n".join(lines),
                title=f"[uniconn-mcp] ACTION REQUIRES APPROVAL (Tier: {request.risk_tier.value})",
                border_style="red" if request.risk_tier == ActionRiskTier.TIER_2_DESTRUCTIVE else "yellow",
            )
            console.print(panel)
        except Exception:
            summary = (
                f"[uniconn-mcp] ACTION REQUIRES APPROVAL ({request.risk_tier.value}) "
                f"id={request.approval_id} host={request.target_host} "
                f"cmd={SecretMaskingFilter._mask_string(request.command or request.tool_name)}\n"
            )
            with contextlib.suppress(Exception):
                target_stream.write(summary)
                target_stream.flush()

        if self._interactive_tty:
            return await asyncio.to_thread(self._prompt_controlling_tty, request)
        return None

    @staticmethod
    def _prompt_controlling_tty(request: ApprovalRequest) -> dict[str, Any] | None:
        """Прочитать ответ [y/N] напрямую из управляющего терминала (/dev/tty), не трогая sys.stdin."""
        tty_path = "CONIN$" if os.name == "nt" else "/dev/tty"
        try:
            with open(tty_path, encoding="utf-8") as tty_in:
                sys.stderr.write(f"Approve {request.approval_id}? [y/N]: ")
                sys.stderr.flush()
                answer = tty_in.readline().strip().lower()
                if answer in ("y", "yes", "approve"):
                    return {
                        "decision": "APPROVED",
                        "decided_by": os.environ.get("USER") or os.environ.get("USERNAME") or "tty_operator",
                        "reason": "Approved interactively via controlling TTY",
                    }
                if answer in ("n", "no", "reject"):
                    return {
                        "decision": "REJECTED",
                        "decided_by": os.environ.get("USER") or os.environ.get("USERNAME") or "tty_operator",
                        "reason": "Rejected interactively via controlling TTY",
                    }
        except OSError:
            return None
        return None


_WEBHOOK_MAX_SKEW_SECONDS = 60.0


def _compute_webhook_signature(
    secret: str,
    body: bytes,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> str:
    """Вычислить заголовок подписи HMAC-SHA256 в формате ``sha256=<hex>``."""
    if (timestamp is None) != (nonce is None):
        raise ValueError("Both timestamp and nonce must be provided together (or both omitted)")
    signed_payload = (
        f"{timestamp}.{nonce}.".encode() + body
        if timestamp is not None and nonce is not None
        else body
    )
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _verify_webhook_signature(
    secret: str,
    body: bytes,
    signature_header: str | None,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> bool:
    """Проверить подпись ``X-Uniconn-Response-Signature`` за константное время."""
    if not secret or not signature_header:
        return False
    expected = _compute_webhook_signature(secret, body, timestamp=timestamp, nonce=nonce)
    return hmac.compare_digest(expected, signature_header.strip())


def _validate_webhook_timestamp(ts_raw: Any, *, max_skew: float = _WEBHOOK_MAX_SKEW_SECONDS) -> str | None:
    """Проверить, что timestamp ответа вебхука находится внутри допустимого окна ``max_skew``."""
    if ts_raw is None:
        return None
    try:
        ts_val = int(str(ts_raw).strip())
    except (TypeError, ValueError):
        return None
    if abs(time.time() - ts_val) > max_skew:
        return None
    return str(ts_val)


def _verify_signed_decision_dict(
    data: dict[str, Any],
    *,
    raw_body: bytes,
    secret: str,
    signature_header: str | None,
    timestamp_header: str | None,
    expected_approval_id: str | None,
    expected_nonce: str | None,
    require_signed_response: bool,
    url: str,
) -> dict[str, Any] | None:
    """Проверить подпись, timestamp, nonce и ``approval_id`` синхронного ответа вебхука."""
    if "decision" not in data:
        return data
    if expected_approval_id is not None and data.get("approval_id") != expected_approval_id:
        _LOGGER.warning(
            "Rejected synchronous webhook decision with missing/mismatched approval_id from %r",
            url,
        )
        return None
    if expected_nonce is not None and data.get("nonce") != expected_nonce:
        _LOGGER.warning(
            "Rejected synchronous webhook decision with missing/mismatched nonce from %r",
            url,
        )
        return None
    if not require_signed_response:
        return data

    validated_ts = _validate_webhook_timestamp(timestamp_header)
    if validated_ts is None:
        _LOGGER.warning(
            "Rejected synchronous webhook decision with missing/stale timestamp from %r",
            url,
        )
        return None
    if not _verify_webhook_signature(
        secret,
        raw_body,
        signature_header,
        timestamp=validated_ts,
        nonce=expected_nonce,
    ):
        _LOGGER.warning(
            "Rejected synchronous webhook decision with missing/invalid HMAC from %r",
            url,
        )
        return None
    return data


class WebhookApprovalChannel:
    """Канал отправки запросов согласования во внешний Webhook (Slack/Telegram/Custom API) с HMAC-SHA256."""

    def __init__(
        self,
        url: str,
        *,
        secret: str | None = None,
        timeout: float = 5.0,
        allow_private_network: bool = False,
        require_signed_response: bool = True,
        sender: Callable[[str, bytes, dict[str, str], float], dict[str, Any] | None] | None = None,
    ) -> None:
        """Инициализировать Webhook-канал с URL, защитой от SSRF и опциональным секретом подписи."""
        self.allow_private_network = bool(allow_private_network)
        self.require_signed_response = bool(require_signed_response)
        self.url = validate_outbound_url(
            url,
            allow_private_network=self.allow_private_network,
            resolve_dns=False,
        )
        self.secret = secret or ""
        self.timeout = timeout
        self._sender = sender

    def sign_payload(
        self,
        body: bytes,
        *,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> str:
        """Вычислить заголовок подписи X-Uniconn-Signature (sha256=<hex>)."""
        return _compute_webhook_signature(self.secret, body, timestamp=timestamp, nonce=nonce)

    def verify_response_signature(
        self,
        body: bytes,
        signature_header: str | None,
        *,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> bool:
        """Проверить HMAC-SHA256 подпись синхронного ответа вебхука (X-Uniconn-Response-Signature)."""
        return _verify_webhook_signature(
            self.secret,
            body,
            signature_header,
            timestamp=timestamp,
            nonce=nonce,
        )

    async def notify(self, request: ApprovalRequest) -> dict[str, Any] | None:
        """Отправить подписанный JSON-запрос на корпоративный вебхук с защитой от replay."""
        req_ts = str(int(time.time()))
        req_nonce = secrets.token_hex(16)
        payload = {
            "event": "approval_requested",
            "nonce": req_nonce,
            "approval": request.to_public_dict(),
        }
        raw_body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-Uniconn-Event": "approval_requested",
            "X-Uniconn-Timestamp": req_ts,
            "X-Uniconn-Nonce": req_nonce,
            "X-Uniconn-Signature": self.sign_payload(raw_body, timestamp=req_ts, nonce=req_nonce),
        }
        if self._sender is not None:
            sender_resp = await asyncio.to_thread(self._sender, self.url, raw_body, headers, self.timeout)
            if not isinstance(sender_resp, dict):
                return None
            if "decision" not in sender_resp:
                return sender_resp
            raw_sig = sender_resp["_signature"] if "_signature" in sender_resp else sender_resp.get("signature")
            raw_ts = sender_resp["_timestamp"] if "_timestamp" in sender_resp else sender_resp.get("timestamp")
            signed_body_obj = {
                k: v
                for k, v in sender_resp.items()
                if k not in ("_signature", "signature", "_timestamp", "timestamp")
            }
            signed_body = json.dumps(signed_body_obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
            return _verify_signed_decision_dict(
                signed_body_obj,
                raw_body=signed_body,
                secret=self.secret,
                signature_header=str(raw_sig) if raw_sig is not None else None,
                timestamp_header=str(raw_ts) if raw_ts is not None else None,
                expected_approval_id=request.approval_id,
                expected_nonce=req_nonce,
                require_signed_response=self.require_signed_response,
                url=self.url,
            )
        return await asyncio.to_thread(
            self._default_send,
            self.url,
            raw_body,
            headers,
            self.timeout,
            allow_private_network=self.allow_private_network,
            secret=self.secret,
            require_signed_response=self.require_signed_response,
            expected_approval_id=request.approval_id,
            expected_nonce=req_nonce,
        )

    @staticmethod
    def _default_send(
        url: str,
        body: bytes,
        headers: dict[str, str],
        timeout: float,
        *,
        allow_private_network: bool = False,
        secret: str = "",
        require_signed_response: bool = True,
        expected_approval_id: str | None = None,
        expected_nonce: str | None = None,
    ) -> dict[str, Any] | None:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        eff_nonce = expected_nonce if expected_nonce is not None else headers.get("X-Uniconn-Nonce")
        try:
            with open_ssrf_safe_url(
                req,
                timeout=timeout,
                allow_private_network=allow_private_network,
                allow_redirects=False,
            ) as resp:
                resp_bytes = resp.read(16384)
                if resp_bytes:
                    data = json.loads(resp_bytes.decode("utf-8", errors="replace"))
                    if isinstance(data, dict):
                        sig_hdr = resp.headers.get("X-Uniconn-Response-Signature") if resp.headers else None
                        ts_hdr = resp.headers.get("X-Uniconn-Timestamp") if resp.headers else None
                        return _verify_signed_decision_dict(
                            data,
                            raw_body=resp_bytes,
                            secret=secret,
                            signature_header=sig_hdr,
                            timestamp_header=ts_hdr,
                            expected_approval_id=expected_approval_id,
                            expected_nonce=eff_nonce,
                            require_signed_response=require_signed_response,
                            url=url,
                        )
        except ConfigurationError as exc:
            _LOGGER.warning("Blocked webhook delivery to unsafe URL %r: %s", url, exc)
        except (OSError, urllib.error.URLError, ValueError) as exc:
            _LOGGER.debug("Webhook approval delivery failed for %r: %s", url, exc)
        return None


def _build_terminal_channel(policy: HITLPolicy, _secret: str) -> TerminalApprovalChannel:
    return TerminalApprovalChannel(interactive_tty=False)


def _build_webhook_channel(policy: HITLPolicy, secret: str) -> WebhookApprovalChannel:
    if not policy.webhook_url:
        raise ConfigurationError("webhook_url must be configured for webhook HITL channel")
    return WebhookApprovalChannel(
        policy.webhook_url,
        secret=derive_webhook_secret(policy, secret),
    )


register_builtin_channel_builders(
    terminal=_build_terminal_channel,
    webhook=_build_webhook_channel,
)

__all__ = [
    "DEFAULT_APPROVAL_STORE_PATH",
    "ActionRiskClassifier",
    "ActionRiskTier",
    "ApprovalChannel",
    "ApprovalManager",
    "ApprovalRequest",
    "ApprovalStatus",
    "HITLPolicy",
    "RiskAssessment",
    "TerminalApprovalChannel",
    "WebhookApprovalChannel",
    "build_unified_diff",
]
