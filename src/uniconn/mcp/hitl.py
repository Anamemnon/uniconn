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
import sys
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


def _compute_webhook_signature(secret: str, body: bytes) -> str:
    """Вычислить заголовок подписи HMAC-SHA256 в формате ``sha256=<hex>``."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _verify_webhook_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """Проверить подпись ``X-Uniconn-Response-Signature`` за константное время."""
    if not secret or not signature_header:
        return False
    expected = _compute_webhook_signature(secret, body)
    return hmac.compare_digest(expected, signature_header.strip())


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

    def sign_payload(self, body: bytes) -> str:
        """Вычислить заголовок подписи X-Uniconn-Signature (sha256=<hex>)."""
        return _compute_webhook_signature(self.secret, body)

    def verify_response_signature(self, body: bytes, signature_header: str | None) -> bool:
        """Проверить HMAC-SHA256 подпись синхронного ответа вебхука (X-Uniconn-Response-Signature)."""
        return _verify_webhook_signature(self.secret, body, signature_header)

    async def notify(self, request: ApprovalRequest) -> dict[str, Any] | None:
        """Отправить подписанный JSON-запрос на корпоративный вебхук."""
        payload = {
            "event": "approval_requested",
            "approval": request.to_public_dict(),
        }
        raw_body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-Uniconn-Event": "approval_requested",
            "X-Uniconn-Signature": self.sign_payload(raw_body),
        }
        if self._sender is not None:
            return await asyncio.to_thread(self._sender, self.url, raw_body, headers, self.timeout)
        return await asyncio.to_thread(
            self._default_send,
            self.url,
            raw_body,
            headers,
            self.timeout,
            allow_private_network=self.allow_private_network,
            secret=self.secret,
            require_signed_response=self.require_signed_response,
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
    ) -> dict[str, Any] | None:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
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
                        if "decision" in data and require_signed_response:
                            sig_hdr = resp.headers.get("X-Uniconn-Response-Signature") if resp.headers else None
                            if not _verify_webhook_signature(secret, resp_bytes, sig_hdr):
                                _LOGGER.warning(
                                    "Rejected synchronous webhook decision with missing/invalid HMAC from %r",
                                    url,
                                )
                                return None
                        return data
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
