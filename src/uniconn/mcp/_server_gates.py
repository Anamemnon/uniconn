# src/uniconn/mcp/_server_gates.py
"""Шлюзы Policy-as-Code, HITL и вспомогательные функции сериализации для MCPServer."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from .._logging import sanitize_nested_value
from ..exceptions import ApprovalRejectedError, PolicyViolationError
from ..result import _serialize_parsed_value
from ..security.ast_parser import CommandASTParser, ParsedCommandAST, has_privilege_escalation
from ..security.models import (
    ApprovalRequest,
    ApprovalStatus,
    AuthContext,
    PolicyDecision,
    PolicyEvaluationResult,
    build_auth_context,
)
from ..security.risk import ActionRiskTier
from .auth import CallerIdentity, get_current_caller
from .models import (
    MCPHostEntry,
    MCPSecurityPolicy,
)

if TYPE_CHECKING:
    from ..security.approval import ApprovalManager
    from ..security.engine import PolicyEngine
    from .registry import MCPHostRegistry


_UCP2_TOKEN_RE = re.compile(r"^ucp2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def _sanitize_json_value(val: Any) -> Any:
    """Преобразовать значение в JSON-совместимый тип и замаскировать секреты (key-aware)."""
    serialized = _serialize_parsed_value(val)
    if isinstance(serialized, dict) and isinstance(serialized.get("checkpoint_token"), str):
        tok = serialized["checkpoint_token"]
        cleaned = sanitize_nested_value(serialized)
        if _UCP2_TOKEN_RE.fullmatch(tok):
            cleaned["checkpoint_token"] = tok
        return cleaned
    return sanitize_nested_value(serialized)


def _build_pending_approval_payload(
    req: ApprovalRequest,
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Сформировать ответ со статусом PENDING_APPROVAL для двухфазного протокола MCP."""
    payload: dict[str, Any] = {
        "status": "PENDING_APPROVAL",
        "ok": False,
        "requires_approval": True,
        "approval_id": req.approval_id,
        "target_host": req.target_host,
        "tool_name": req.tool_name,
        "risk_tier": req.risk_tier.value,
        "risk_reasons": list(req.risk_reasons),
        "diff": req.diff,
        "expires_at": req.expires_at.isoformat(),
        "approval": req.to_public_dict(),
        "next_step": (
            f"Action requires human operator approval (id={req.approval_id}). "
            f"Operator can run 'uniconn approval approve {req.approval_id}'. "
            f"Then call 'uniconn_wait_approval' or re-invoke {req.tool_name!r} with approval_id={req.approval_id!r}."
        ),
    }
    if extra:
        payload.update(extra)
    return payload


def _parse_tags_list(raw_tags: Any) -> list[str] | None:
    """Нормализовать аргумент ``tags`` (строка через запятую или последовательность) в список строк."""
    if isinstance(raw_tags, str) and raw_tags.strip():
        return [t.strip() for t in raw_tags.split(",") if t.strip()]
    if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, str):
        return [str(t).strip() for t in raw_tags if str(t).strip()]
    return None


class MCPServerGatesMixin:
    """Миксин проверки Policy-as-Code и HITL-согласования для ``MCPServer``."""

    if TYPE_CHECKING:
        registry: MCPHostRegistry
        approval_manager: ApprovalManager
        policy_engine: PolicyEngine

        @property
        def policy(self) -> MCPSecurityPolicy: ...

        def _active_registry(self) -> MCPHostRegistry: ...

        def _active_policy_engine(self) -> PolicyEngine: ...

    @staticmethod
    def _resolve_effective_sudo(explicit_sudo: bool, parsed_ast: ParsedCommandAST) -> bool:
        """Определить эффективный флаг sudo с учётом обёрток в разобранном AST."""
        return bool(explicit_sudo or has_privilege_escalation(parsed_ast))

    def _enforce_sudo_policy(self, effective_sudo: bool) -> None:
        """Заблокировать выполнение с повышенными привилегиями при ``allow_sudo=False``."""
        hitl_override_ok = self.policy.hitl.enabled and self.policy.hitl.allow_operator_override
        if effective_sudo and not self.policy.allow_sudo and not hitl_override_ok:
            raise PermissionError(
                "Privileged execution (sudo=True) is disabled by MCP security policy "
                "(start server with --allow-sudo to enable)."
            )

    def _active_caller(self) -> CallerIdentity | None:
        """Вернуть активную криптографическую ``CallerIdentity`` (или ``None`` в stdio-режиме)."""
        return get_current_caller()

    def _is_verified_caller(self) -> bool:
        """Вернуть ``True``, если запрос выполняется от верифицированного сетевого субъекта."""
        caller = self._active_caller()
        return bool(caller is not None and caller.verified)

    def _active_tenant_id(self) -> str | None:
        """Вернуть активный ``tenant_id`` из верифицированного сетевого контекста."""
        caller = self._active_caller()
        if caller is not None and caller.verified:
            return caller.tenant_id
        return None

    def _resolve_hitl_actor(self, arg_agent_id: Any = None) -> tuple[str | None, str | None]:
        """Вернуть ``(eff_agent_id, eff_tenant_id)`` для HITL с антиспуфингом в сетевом режиме."""
        caller = self._active_caller()
        if caller is not None and caller.verified:
            return caller.agent_id, caller.tenant_id
        agent_str = str(arg_agent_id).strip() if arg_agent_id is not None and str(arg_agent_id).strip() else None
        return agent_str, None

    def _resolve_effective_subject(
        self,
        *,
        arg_agent_id: Any = None,
        arg_role: Any = None,
        allow_role_override: bool = False,
    ) -> tuple[str, str, str | None, str, tuple[str, ...], str | None]:
        """Определить субъекта авторизации: в сетевом режиме аргументы role/agent_id строго игнорируются."""
        caller = self._active_caller()
        if caller is not None and caller.verified:
            return (
                caller.agent_id,
                caller.role,
                caller.tenant_id,
                caller.auth_method,
                caller.scopes,
                caller.session_id,
            )
        guardrails = self.policy.guardrails
        eff_agent_id = (
            str(arg_agent_id).strip()
            if isinstance(arg_agent_id, str) and str(arg_agent_id).strip()
            else guardrails.default_agent_id
        )
        eff_role = (
            str(arg_role).strip()
            if allow_role_override and isinstance(arg_role, str) and str(arg_role).strip()
            else guardrails.default_role
        )
        return (eff_agent_id, eff_role, None, "stdio", (), None)

    def _resolve_flow_targets_and_tags(
        self,
        arguments: dict[str, Any],
        *,
        default_targets: Any = None,
        default_group: str | None = None,
        default_tags: list[str] | None = None,
    ) -> tuple[list[MCPHostEntry], str | None, list[str] | None]:
        """Разрешить целевые хосты, группу и теги из аргументов MCP-инструмента Flow."""
        raw_targets = arguments.get("targets") or arguments.get("target") or default_targets
        if isinstance(raw_targets, str) and "," in raw_targets:
            raw_targets = [t.strip() for t in raw_targets.split(",") if t.strip()]
        raw_group = arguments.get("group") if "group" in arguments else default_group
        group_str = str(raw_group).strip() if raw_group else None
        entries = self._active_registry().resolve_targets(raw_targets, group=group_str)
        raw_tags = arguments.get("tags") if "tags" in arguments else default_tags
        tags_list = _parse_tags_list(raw_tags)
        return entries, group_str, tags_list

    async def _evaluate_policy_gate(
        self,
        *,
        entry: MCPHostEntry | None = None,
        entries: Sequence[MCPHostEntry] = (),
        target_host: str | None = None,
        tool_name: str,
        action_type: str | None = None,
        risk_tier: ActionRiskTier,
        risk_reasons: Sequence[str],
        command: str | None = None,
        ast: ParsedCommandAST | None = None,
        sudo: bool = False,
        cwd: str | None = None,
        path: str | None = None,
        flow_name: str | None = None,
        flow_tasks: Sequence[str] = (),
        agent_id: str | None = None,
        role: str | None = None,
        allow_role_override: bool = False,
        enforce_deny: bool = True,
    ) -> tuple[AuthContext, PolicyEvaluationResult]:
        """Построить ``AuthContext`` и вычислить решение активного ``PolicyEngine``."""
        guardrails = self.policy.guardrails
        primary_entry = entry or (entries[0] if entries else None)
        if entries and len(entries) > 1:
            host_name = ",".join(e.name for e in entries)
            groups: list[str] = []
            for item in entries:
                for g in item.groups:
                    if g not in groups:
                        groups.append(g)
            is_prod = any(e.is_production(self.policy.hitl.prod_groups) for e in entries)
            transport = entries[0].transport
            host_addr = entries[0].host
            env_name = "prod" if is_prod else "default"
        elif primary_entry is not None:
            host_name = primary_entry.name
            groups = list(primary_entry.groups)
            is_prod = primary_entry.is_production(self.policy.hitl.prod_groups)
            transport = primary_entry.transport
            host_addr = primary_entry.host
            raw_env = str(
                primary_entry.raw_config.get("env")
                or primary_entry.raw_config.get("environment")
                or ""
            ).strip()
            env_name = raw_env or ("prod" if is_prod else "default")
        else:
            host_name = target_host.strip() if isinstance(target_host, str) and target_host.strip() else "local"
            groups = []
            is_prod = any(tok in host_name.lower() for tok in ("prod", "prd"))
            transport = "local"
            host_addr = None
            env_name = "prod" if is_prod else "default"

        parsed_ast = ast
        is_flow_action = bool(flow_name) or action_type == "flow_execution"
        if parsed_ast is None and command and not is_flow_action:
            parsed_ast = CommandASTParser.parse(
                command,
                max_depth=guardrails.max_ast_depth,
                max_pipeline_length=guardrails.max_pipeline_length,
            )

        eff_agent_id, eff_role, eff_tenant_id, eff_auth_method, eff_scopes, eff_session_id = (
            self._resolve_effective_subject(
                arg_agent_id=agent_id,
                arg_role=role,
                allow_role_override=allow_role_override,
            )
        )
        auth_ctx = build_auth_context(
            agent_id=eff_agent_id,
            role=eff_role,
            session_id=eff_session_id,
            tenant_id=eff_tenant_id,
            auth_method=eff_auth_method,
            scopes=eff_scopes,
            host_name=host_name,
            host_address=host_addr,
            transport=transport,
            groups=groups,
            environment=env_name,
            is_production=is_prod,
            tool_name=tool_name,
            action_type=action_type,
            command=command,
            ast=parsed_ast,
            sudo=sudo,
            cwd=cwd,
            path=path,
            flow_name=flow_name,
            flow_tasks=flow_tasks,
            risk_tier=risk_tier.value,
            risk_reasons=risk_reasons,
            maintenance_windows=guardrails.maintenance_windows,
            maintenance_window_override=guardrails.maintenance_window_active,
        )
        if not guardrails.enabled:
            eval_res = PolicyEvaluationResult(
                decision=PolicyDecision.ALLOW,
                reasons=(),
                violations=(),
                engine_name="disabled",
            )
            return auth_ctx, eval_res

        eval_res = await self._active_policy_engine().evaluate(auth_ctx)
        if enforce_deny and eval_res.decision == PolicyDecision.DENY:
            reasons_str = "; ".join(eval_res.reasons) or "Blocked by Policy-as-Code guardrail"
            raise PolicyViolationError(
                f"Policy violation on host {host_name!r} ({tool_name}): {reasons_str}",
                command=command,
                host=host_name,
                violations=[v.to_dict() for v in eval_res.violations],
                rule_names=eval_res.rule_names,
                remediation_hint=eval_res.remediation_hint,
            )
        return auth_ctx, eval_res

    async def _enforce_read_inspection_policy(
        self,
        entries: Sequence[MCPHostEntry],
        *,
        tool_name: str,
        arguments: Mapping[str, Any],
        action_type: str = "read",
        risk_tier: ActionRiskTier = ActionRiskTier.TIER_0_SAFE,
        risk_reasons: Sequence[str] | None = None,
        path: str | None = None,
        parameters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Проверить политики для read/inspection-операций по каждому хосту (и HITL при необходимости)."""
        raw_agent_id = arguments.get("agent_id")
        raw_role = arguments.get("role")
        agent_id = str(raw_agent_id) if raw_agent_id else None
        role = str(raw_role) if raw_role else None
        base_reasons = (
            tuple(risk_reasons)
            if risk_reasons is not None
            else (f"Read-only host inspection ({tool_name})",)
        )

        approval_entry: MCPHostEntry | None = None
        approval_reasons: list[str] = []
        for entry in entries:
            _, policy_eval = await self._evaluate_policy_gate(
                entry=entry,
                tool_name=tool_name,
                action_type=action_type,
                risk_tier=risk_tier,
                risk_reasons=base_reasons,
                path=path,
                agent_id=agent_id,
                role=role,
                enforce_deny=True,
            )
            if policy_eval.decision == PolicyDecision.REQUIRE_APPROVAL:
                if approval_entry is None:
                    approval_entry = entry
                approval_reasons = self._merge_reasons(approval_reasons, policy_eval.reasons)

        if approval_entry is not None:
            approval_id = arguments.get("approval_id")
            wait_for_appr = bool(
                arguments.get("wait_for_approval", self.policy.hitl.wait_for_approval)
            )
            target_label = (
                entries[0].name if len(entries) == 1 else ",".join(e.name for e in entries)
            )
            merged_reasons = self._merge_reasons(base_reasons, approval_reasons)
            _, pending_payload = await self._resolve_hitl_gate(
                entry=approval_entry,
                target_host=target_label,
                tool_name=tool_name,
                risk_tier=risk_tier,
                risk_reasons=tuple(merged_reasons),
                requires_approval=True,
                approval_id=str(approval_id) if approval_id is not None else None,
                wait_for_approval=wait_for_appr,
                parameters=dict(parameters or {}),
                agent_id=agent_id,
            )
            if pending_payload is not None:
                return pending_payload
        return None

    async def _resolve_hitl_gate(
        self,
        *,
        entry: MCPHostEntry | None = None,
        target_host: str | None = None,
        tool_name: str,
        allowed_tool_names: Sequence[str] = (),
        risk_tier: ActionRiskTier,
        risk_reasons: tuple[str, ...],
        requires_approval: bool,
        approval_id: str | None,
        wait_for_approval: bool,
        command: str | None = None,
        sudo: bool = False,
        cwd: str | None = None,
        parameters: dict[str, Any] | None = None,
        diff: str | None = None,
        agent_id: str | None = None,
        pending_extra: dict[str, Any] | None = None,
    ) -> tuple[ApprovalRequest | None, dict[str, Any] | None]:
        """Выполнить проверку HITL-шлюза: вернуть (consumed_request, pending_payload)."""
        host_label = target_host or (entry.name if entry is not None else "fleet")
        eff_agent_id, eff_tenant_id = self._resolve_hitl_actor(agent_id)
        strict_tenant = self._is_verified_caller()
        if approval_id is not None and str(approval_id).strip():
            appr_key = str(approval_id).strip()
            effective_tool = tool_name
            if allowed_tool_names:
                with contextlib.suppress(KeyError):
                    existing_req = await self.approval_manager.get_request(
                        appr_key,
                        tenant_id=eff_tenant_id,
                        strict_tenant=strict_tenant,
                    )
                    if existing_req.tool_name in allowed_tool_names:
                        effective_tool = existing_req.tool_name
            consumed = await self.approval_manager.verify_and_consume(
                appr_key,
                target_host=host_label,
                tool_name=effective_tool,
                command=command,
                sudo=sudo,
                cwd=cwd,
                parameters=parameters,
                diff=diff,
                tenant_id=eff_tenant_id,
                strict_tenant=strict_tenant,
            )
            return consumed, None

        if not requires_approval:
            return None, None

        req = await self.approval_manager.create_request(
            target_host=host_label,
            tool_name=tool_name,
            risk_tier=risk_tier,
            risk_reasons=risk_reasons,
            command=command,
            sudo=sudo,
            cwd=cwd,
            parameters=parameters,
            diff=diff,
            agent_id=eff_agent_id,
            tenant_id=eff_tenant_id,
        )
        if req.status == ApprovalStatus.APPROVED:
            consumed = await self.approval_manager.verify_and_consume(
                req.approval_id,
                target_host=host_label,
                tool_name=tool_name,
                command=command,
                sudo=sudo,
                cwd=cwd,
                parameters=parameters,
                diff=diff,
                tenant_id=eff_tenant_id,
                strict_tenant=strict_tenant,
            )
            return consumed, None
        if req.status == ApprovalStatus.REJECTED:
            raise ApprovalRejectedError(
                f"Action rejected by operator ({req.decided_by or 'operator'}): "
                f"{req.decision_reason or 'Rejected'}",
                approval_id=req.approval_id,
                decided_by=req.decided_by,
                decision_reason=req.decision_reason,
                approval_request=req,
                command=command,
                host=host_label,
            )

        if wait_for_approval:
            decided = await self.approval_manager.wait_for_decision(
                req.approval_id,
                timeout=self.policy.hitl.wait_timeout_seconds,
                tenant_id=eff_tenant_id,
                strict_tenant=strict_tenant,
            )
            if decided.status == ApprovalStatus.APPROVED:
                consumed = await self.approval_manager.verify_and_consume(
                    decided.approval_id,
                    target_host=host_label,
                    tool_name=tool_name,
                    command=command,
                    sudo=sudo,
                    cwd=cwd,
                    parameters=parameters,
                    diff=diff,
                    tenant_id=eff_tenant_id,
                    strict_tenant=strict_tenant,
                )
                return consumed, None
            if decided.status == ApprovalStatus.REJECTED:
                raise ApprovalRejectedError(
                    f"Action rejected by operator ({decided.decided_by or 'operator'}): "
                    f"{decided.decision_reason or 'Rejected'}",
                    approval_id=decided.approval_id,
                    decided_by=decided.decided_by,
                    decision_reason=decided.decision_reason,
                    approval_request=decided,
                    command=command,
                    host=host_label,
                )
            return None, _build_pending_approval_payload(decided, extra=pending_extra)

        return None, _build_pending_approval_payload(req, extra=pending_extra)

    @staticmethod
    def _merge_reasons(primary: Sequence[str], secondary: Sequence[str]) -> list[str]:
        """Объединить списки причин без дубликатов с сохранением порядка."""
        merged = list(primary)
        for reason in secondary:
            if reason not in merged:
                merged.append(reason)
        return merged

    @staticmethod
    def _serialize_approval(req: ApprovalRequest) -> dict[str, Any]:
        """Сериализовать использованный approval-токен для ответа MCP-инструмента."""
        return {
            "approval_id": req.approval_id,
            "status": req.status.value,
            "approved_by": req.decided_by,
            "approved_at": req.decided_at.isoformat() if req.decided_at else None,
            "decision_reason": req.decision_reason,
        }

    @staticmethod
    def _assert_not_forbidden(assessment: Any, subject: str) -> None:
        """Выбросить PermissionError, если классификатор присвоил TIER_3_FORBIDDEN."""
        if assessment.risk_tier == ActionRiskTier.TIER_3_FORBIDDEN:
            raise PermissionError(
                f"{subject} is forbidden by security policy: {'; '.join(assessment.reasons)}"
            )

    @staticmethod
    def _build_policy_eval_response(
        assessment: Any,
        policy_eval: PolicyEvaluationResult,
        auth_ctx: Any,
        **extra: Any,
    ) -> dict[str, Any]:
        """Сформировать унифицированный ответ dry-run оценки политики безопасности."""
        is_forbidden = assessment.risk_tier == ActionRiskTier.TIER_3_FORBIDDEN
        payload: dict[str, Any] = {
            "decision": PolicyDecision.DENY.value if is_forbidden else policy_eval.decision.value,
            "allowed": False if is_forbidden else policy_eval.allowed,
            "requires_approval": (
                False
                if is_forbidden
                else (policy_eval.requires_approval or assessment.requires_approval)
            ),
            "risk_assessment": assessment.to_dict(),
            "policy": policy_eval.to_dict(),
            "auth_context": auth_ctx.to_dict(),
        }
        payload.update(extra)
        return payload
