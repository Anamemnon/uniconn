# src/uniconn/security/engine.py
"""Движки политик безопасности (EmbeddedPolicyEngine, OPAPolicyEngine) и PolicyGuardrailMiddleware."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from ..exceptions import (
    ConfigurationError,
    PolicyViolationError,
)
from ._policy_opa import OPAPolicyEngine, OPASenderCallable
from ._policy_rules import (
    BUILTIN_POLICY_PRESETS,
    DeclarativePolicyRule,
    PolicyRule,
    PolicyRuleCallable,
    PolicyRuleResult,
    _PolicyTTLCache,
    classify_python_execution,
    load_declarative_rules,
    rule_least_privilege_system_paths,
    rule_no_forbidden_risk_tier,
    rule_no_obfuscation,
    rule_opaque_complexity_guard,
    rule_prod_maintenance_window_guard,
    rule_python_execution_guard,
    rule_readonly_role_guard,
    rule_strict_prod_deny_junior,
)
from .ast_parser import CommandASTParser, ParsedCommandAST
from .models import (
    AuthContext,
    PolicyDecision,
    PolicyEvaluationResult,
    PolicyGuardrailConfig,
    PolicyViolation,
    build_auth_context,
)

if TYPE_CHECKING:
    from ..core.connection import Connection
    from ..core.pipeline import CommandRequest, NextHandler
    from ..result import Result


class PolicyEngineProtocol(Protocol):
    """Протокол движка оценки политик безопасности (Embedded или OPA)."""

    async def evaluate(self, context: AuthContext) -> PolicyEvaluationResult:
        """Асинхронно оценить контекст авторизации и вернуть решение политики."""
        ...

    def evaluate_sync(self, context: AuthContext) -> PolicyEvaluationResult:
        """Синхронно оценить контекст авторизации."""
        ...


PolicyEngine = PolicyEngineProtocol


_DANGEROUS_ENV_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PATH",
        "BASH_ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "IFS",
        "ENV",
        "PROMPT_COMMAND",
        "PERL5OPT",
        "PERL5LIB",
        "PYTHONINSPECT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "RUBYOPT",
        "RUBYLIB",
        "NODE_OPTIONS",
    }
)


_PYTHON_ALLOW_CONDITION_KEYS: frozenset[str] = frozenset(
    {
        "action_type",
        "action.type",
        "tool_name",
        "tool_names",
        "action.tool_name",
        "callable_name",
        "callable_names",
        "action.callable_name",
        "python_source_regex",
        "action.python_source_regex",
    }
)


class EmbeddedPolicyEngine:
    """Встроенный высокопроизводительный движок Policy-as-Code на чистом Python (< 0.1 мс)."""

    def __init__(
        self,
        *,
        preset: str = "default",
        rules: Sequence[PolicyRuleCallable] = (),
        declarative_rules: Sequence[DeclarativePolicyRule] = (),
        rules_path: str | Path | None = None,
        policy_file: str | Path | None = None,
        cache_ttl_seconds: float = 5.0,
    ) -> None:
        """Инициализировать встроенный движок политик с пресетом и пользовательскими правилами."""
        preset_key = (preset or "default").strip().lower()
        if preset_key not in BUILTIN_POLICY_PRESETS:
            valid = ", ".join(sorted(BUILTIN_POLICY_PRESETS))
            raise ConfigurationError(f"Unknown policy preset {preset!r}. Available presets: {valid}")
        self.preset = preset_key
        preset_rules = BUILTIN_POLICY_PRESETS[preset_key]
        self._builtin_rule_count: int = len(preset_rules)
        self._callable_rules: list[PolicyRuleCallable] = [
            *preset_rules,
            *rules,
        ]
        self._declarative_rules: list[DeclarativePolicyRule] = list(declarative_rules)
        eff_path = rules_path or policy_file
        if eff_path:
            self._declarative_rules.extend(load_declarative_rules(eff_path))
        self._cache = _PolicyTTLCache(ttl_seconds=cache_ttl_seconds)

    def add_rule(self, rule: PolicyRuleCallable | DeclarativePolicyRule) -> None:
        """Добавить пользовательское правило в движок и очистить кэш."""
        if isinstance(rule, DeclarativePolicyRule):
            self._declarative_rules.append(rule)
        else:
            self._callable_rules.append(rule)
        self._cache.clear()

    def evaluate_sync(self, context: AuthContext) -> PolicyEvaluationResult:
        """Синхронно оценить ``AuthContext`` против всех активных правил."""
        ckey = f"embedded:{self.preset}:{context.cache_key()}"
        cached = self._cache.get(ckey)
        if cached is not None:
            return cached

        t0 = time.perf_counter()
        violations: list[PolicyViolation] = []
        reasons: list[str] = []
        final_decision = PolicyDecision.ALLOW

        builtin_results: list[PolicyRuleResult] = []
        for fn in self._callable_rules[: self._builtin_rule_count]:
            if res := fn(context):
                builtin_results.append(res)

        custom_results: list[PolicyRuleResult] = []
        python_explicitly_allowed = False
        is_python_exec = context.action.type == "python_execution"

        for fn in self._callable_rules[self._builtin_rule_count :]:
            if res := fn(context):
                custom_results.append(res)
                if is_python_exec and res.decision == PolicyDecision.ALLOW:
                    python_explicitly_allowed = True

        for dec_rule in self._declarative_rules:
            if res := dec_rule.evaluate(context):
                custom_results.append(res)
                if (
                    is_python_exec
                    and res.decision == PolicyDecision.ALLOW
                    and bool(dec_rule.when and (dec_rule.when.keys() & _PYTHON_ALLOW_CONDITION_KEYS))
                ):
                    python_explicitly_allowed = True

        if python_explicitly_allowed:
            builtin_results = [
                r for r in builtin_results if r.rule_id != "python_execution_guard"
            ]

        all_results = [*builtin_results, *custom_results]

        explicit_allow = False
        for r in all_results:
            if r.decision == PolicyDecision.DENY:
                final_decision = PolicyDecision.DENY
                violations.append(
                    PolicyViolation(
                        rule_id=r.rule_id,
                        rule_name=r.rule_name,
                        message=r.message,
                        severity="ERROR",
                        remediation_hint=r.remediation_hint,
                    )
                )
                if r.message not in reasons:
                    reasons.append(r.message)
            elif r.decision == PolicyDecision.REQUIRE_APPROVAL:
                if final_decision != PolicyDecision.DENY:
                    final_decision = PolicyDecision.REQUIRE_APPROVAL
                violations.append(
                    PolicyViolation(
                        rule_id=r.rule_id,
                        rule_name=r.rule_name,
                        message=r.message,
                        severity="WARNING",
                        remediation_hint=r.remediation_hint,
                    )
                )
                if r.message not in reasons:
                    reasons.append(r.message)
            elif r.decision == PolicyDecision.ALLOW:
                explicit_allow = True
                if r.message and r.message not in reasons:
                    reasons.append(r.message)

        if not reasons:
            if explicit_allow:
                reasons.append("Allowed by explicit policy rule")
            else:
                reasons.append(f"Allowed by embedded policy preset ({self.preset!r})")

        dur_ms = (time.perf_counter() - t0) * 1000.0
        result = PolicyEvaluationResult(
            decision=final_decision,
            allowed=(final_decision == PolicyDecision.ALLOW),
            requires_approval=(final_decision == PolicyDecision.REQUIRE_APPROVAL),
            reasons=tuple(reasons),
            violations=tuple(violations),
            risk_tier=context.action.risk_tier,
            ast=context.action.ast,
            evaluation_duration_ms=round(dur_ms, 4),
            engine_name="embedded",
            cached=False,
        )
        self._cache.put(ckey, result)
        return result

    async def evaluate(self, context: AuthContext) -> PolicyEvaluationResult:
        """Асинхронно оценить ``AuthContext``."""
        return self.evaluate_sync(context)


def create_policy_engine(config: PolicyGuardrailConfig | None = None) -> EmbeddedPolicyEngine | OPAPolicyEngine:
    """Создать экземпляр движка политик по объекту ``PolicyGuardrailConfig``."""
    cfg = config or PolicyGuardrailConfig()
    engine_kind = cfg.engine.strip().lower()
    embedded = EmbeddedPolicyEngine(
        preset=cfg.preset,
        rules_path=cfg.rules_path or cfg.policy_file,
        cache_ttl_seconds=cfg.cache_ttl_seconds,
    )
    if engine_kind == "opa":
        if not (cfg.opa_url and cfg.opa_url.strip()):
            raise ConfigurationError("PolicyGuardrailConfig.engine='opa' requires a non-empty 'opa_url'")
        return OPAPolicyEngine(
            opa_url=cfg.opa_url,
            timeout_seconds=cfg.opa_timeout_seconds,
            fail_closed=cfg.fail_closed,
            allow_safe_on_failure=cfg.allow_safe_on_opa_failure,
            allow_private_network=cfg.opa_allow_private_network,
            cache_ttl_seconds=cfg.cache_ttl_seconds,
            fallback_embedded=embedded,
        )
    if engine_kind and engine_kind != "embedded":
        raise ConfigurationError(f"Unsupported policy engine: {cfg.engine!r}")
    return embedded


class PolicyGuardrailMiddleware:
    """Промежуточный слой Policy-as-Code и AST-верификации в конвейере ``CommandPipeline``."""

    def __init__(
        self,
        conn_or_engine: Connection | PolicyEngineProtocol | None = None,
        *,
        config: PolicyGuardrailConfig | None = None,
        engine: PolicyEngineProtocol | None = None,
        approval_manager: Any = None,
        agent_id: str | None = None,
        role: str | None = None,
        host: str | None = None,
        environment: str | None = None,
        is_production: bool | None = None,
        is_maintenance_window: bool | None = None,
        maintenance_window_override: bool | None = None,
    ) -> None:
        """Инициализировать PolicyGuardrailMiddleware (принимает Connection или PolicyEngine)."""
        if conn_or_engine is not None and hasattr(conn_or_engine, "evaluate"):
            self._conn: Connection | None = None
            resolved_engine: PolicyEngineProtocol | None = conn_or_engine  # type: ignore[assignment]
        else:
            self._conn = conn_or_engine  # type: ignore[assignment]
            resolved_engine = engine

        self._config = config or PolicyGuardrailConfig()
        self._engine: PolicyEngineProtocol = resolved_engine or create_policy_engine(self._config)
        self._approval_manager = approval_manager
        self.agent_id = agent_id
        self.role = role or self._config.default_role
        self.host = host
        self.environment = environment
        self.is_production = is_production
        self.is_maintenance_window = (
            is_maintenance_window
            if is_maintenance_window is not None
            else maintenance_window_override
        )

    @property
    def config(self) -> PolicyGuardrailConfig:
        """Активная конфигурация PolicyGuardrailConfig."""
        return self._config

    @property
    def engine(self) -> PolicyEngineProtocol:
        """Активный движок оценки политик."""
        return self._engine

    @property
    def approval_manager(self) -> Any:
        """Экземпляр ApprovalManager для обработки решений REQUIRE_APPROVAL."""
        if self._approval_manager is not None:
            return self._approval_manager
        conn_mgr = getattr(self._conn, "_approval_manager", None) if self._conn is not None else None
        if conn_mgr is not None:
            return conn_mgr
        from .approval import ApprovalManager
        from .models import HITLPolicy

        hitl_pol = (
            getattr(self._conn, "_hitl_policy", None)
            if self._conn is not None
            else None
        ) or HITLPolicy(enabled=True)
        self._approval_manager = ApprovalManager(policy=hitl_pol)
        return self._approval_manager

    def attach(self, conn: Connection | None = None) -> PolicyGuardrailMiddleware:
        """Встроить PolicyGuardrailMiddleware в ``Connection.pipeline`` (после ContextMiddleware)."""
        target = conn or self._conn
        if target is None:
            raise ValueError("Cannot attach PolicyGuardrailMiddleware without a target Connection")
        self._conn = target
        if not any(isinstance(m, PolicyGuardrailMiddleware) for m in target.pipeline.middlewares):
            insert_idx = min(1, len(target.pipeline.middlewares))
            target.pipeline.insert_middleware(insert_idx, self)
        return self

    async def __call__(self, request: CommandRequest, call_next: NextHandler) -> Result:
        """Разобрать AST команды, проверить политику безопасности и при необходимости вызвать HITL."""
        from ..core.pipeline import _ACTIVE_DIAGNOSTIC_PROBE

        if (
            not self._config.enabled
            or (request.dry_run and not self._config.evaluate_dry_run)
            or _ACTIVE_DIAGNOSTIC_PROBE.get()
        ):
            return await call_next(request)

        from .risk import ActionRiskClassifier, ActionRiskTier

        opts: Mapping[str, Any] = self._conn.config.options if self._conn is not None else {}
        host = (
            self.host
            or getattr(request, "host", None)
            or (self._conn.config.host if self._conn is not None else None)
            or (self._conn.transport_name if self._conn is not None else None)
            or "localhost"
        )
        transport_name = self._conn.transport_name if self._conn is not None else "local"
        from ..core._shell_quoting import parse_bool

        opt_is_prod = parse_bool(opts.get("is_production"), default=False)
        eff_env = (
            self.environment
            or opts.get("environment")
            or opts.get("env")
            or ("production" if (self.is_production or opt_is_prod) else None)
        )
        is_prod = (
            bool(self.is_production)
            or str(eff_env or "").lower() in ("prod", "production", "prd", "critical")
            or opt_is_prod
        )

        action_type = str(request.metadata.get("action_type") or "command_execution")
        py_source_raw = request.metadata.get("python_source")
        py_source = str(py_source_raw) if py_source_raw is not None else None
        py_name_raw = request.metadata.get("callable_name")
        py_name = str(py_name_raw) if py_name_raw is not None else None

        if action_type == "python_execution":
            ast = ParsedCommandAST(
                raw_command=request.command,
                executables=("run_python",),
                parser_backend="python-ast",
            )
            risk_tier_val, risk_reasons = classify_python_execution(
                py_source,
                py_name,
                is_production=is_prod,
            )
            risk_tier_enum = ActionRiskTier(risk_tier_val)
            eff_tool_name = "conn.run_python"
        elif action_type == "command_execution":
            ast = CommandASTParser.parse(
                request.command,
                sudo=request.sudo,
                max_depth=self._config.max_ast_depth,
                max_pipeline_length=self._config.max_pipeline_length,
            )
            assessment = ActionRiskClassifier.classify_command(
                request.command,
                sudo=request.sudo,
                is_production=is_prod,
                _preparsed_ast=ast,
            )
            risk_tier_enum = assessment.risk_tier
            meta_tier_raw = request.metadata.get("risk_tier")
            if meta_tier_raw:
                try:
                    meta_tier = ActionRiskTier(str(meta_tier_raw))
                    _tier_order = {
                        ActionRiskTier.TIER_0_SAFE: 0,
                        ActionRiskTier.TIER_1_MUTATING: 1,
                        ActionRiskTier.TIER_2_DESTRUCTIVE: 2,
                        ActionRiskTier.TIER_3_FORBIDDEN: 3,
                    }
                    if _tier_order.get(meta_tier, 0) > _tier_order.get(risk_tier_enum, 0):
                        risk_tier_enum = meta_tier
                except ValueError:
                    pass
            risk_tier_val = risk_tier_enum.value
            extra_reasons = tuple(request.metadata.get("risk_reasons") or ())
            risk_reasons = tuple(dict.fromkeys([*assessment.reasons, *extra_reasons]))
            eff_tool_name = str(request.metadata.get("tool_name") or "conn.run")
        else:
            target_path = request.metadata.get("target_path")
            eff_tool_name = str(request.metadata.get("tool_name") or action_type)
            ast = ParsedCommandAST(
                raw_command=request.command,
                executables=(eff_tool_name,),
                target_paths=((str(target_path),) if target_path else ()),
                parser_backend="uniconn-gate",
            )
            risk_tier_val = str(request.metadata.get("risk_tier") or ActionRiskTier.TIER_1_MUTATING.value)
            risk_tier_enum = ActionRiskTier(risk_tier_val)
            risk_reasons = tuple(request.metadata.get("risk_reasons") or ())

        req_role = str(request.metadata.get("role") or opts.get("role") or self.role)
        req_agent = str(request.metadata.get("agent_id") or opts.get("agent_id") or self.agent_id or "uniconn-agent")
        raw_groups = opts.get("groups") or ()
        groups = tuple(raw_groups) if isinstance(raw_groups, list | tuple) else ()
        raw_tags = opts.get("tags")
        tags = dict(raw_tags) if isinstance(raw_tags, Mapping) else {}

        req_env: dict[str, Any] = {}
        conn_env = getattr(self._conn, "current_env", None) if self._conn is not None else None
        if isinstance(conn_env, Mapping):
            req_env.update(conn_env)
        raw_req_env = request.transport_kwargs.get("env")
        if isinstance(raw_req_env, Mapping):
            req_env.update(raw_req_env)
        conn_dangerous = {
            str(k).upper()
            for k, v in (conn_env.items() if isinstance(conn_env, Mapping) else ())
            if v is not None and str(k).upper() in _DANGEROUS_ENV_VARS
        }
        dangerous_env = sorted(
            str(k)
            for k, v in req_env.items()
            if (v is not None or str(k).upper() in conn_dangerous)
            and str(k).upper() in _DANGEROUS_ENV_VARS
        )
        if dangerous_env:
            shown_cmd = "***REDACTED***" if request.sensitive else request.command
            joined_env = ", ".join(dangerous_env)
            raise PolicyViolationError(
                f"Command {shown_cmd!r} on host {host!r} denied by security policy: "
                f"dangerous environment variable(s) not permitted: {joined_env}",
                decision=PolicyDecision.DENY.value,
                violations=[
                    PolicyViolation(
                        rule_id="dangerous_env_guard",
                        rule_name="Dangerous Environment Variable Guard",
                        message=f"Setting dangerous environment variable(s) ({joined_env}) is forbidden",
                        remediation_hint=(
                            "Remove execution-altering environment variables "
                            "(LD_PRELOAD, LD_LIBRARY_PATH, PATH, BASH_ENV, IFS, etc.) from the request."
                        ),
                    )
                ],
                rule_names=["Dangerous Environment Variable Guard"],
                remediation_hint=(
                    "Remove execution-altering environment variables "
                    "(LD_PRELOAD, LD_LIBRARY_PATH, PATH, BASH_ENV, IFS, etc.) from the request."
                ),
                command=shown_cmd,
                host=host,
            )

        auth_ctx = build_auth_context(
            command=request.command,
            ast=ast,
            action_type=action_type,
            tool_name=eff_tool_name,
            sudo=request.sudo,
            dry_run=request.dry_run,
            risk_tier=risk_tier_val,
            risk_reasons=risk_reasons,
            python_source=py_source,
            callable_name=py_name,
            host=host,
            transport=transport_name,
            environment="production" if is_prod and not eff_env else (str(eff_env) if eff_env else None),
            is_production=is_prod,
            groups=groups,
            tags=tags,
            agent_id=req_agent,
            role=req_role,
            cwd=request.transport_kwargs.get("cwd") or (self._conn.current_cwd if self._conn is not None else None),
            is_maintenance_window=self.is_maintenance_window,
            maintenance_windows=self._config.maintenance_windows,
        )

        eval_res = await self._engine.evaluate(auth_ctx)
        request.metadata["policy_evaluation"] = eval_res

        if eval_res.decision == PolicyDecision.DENY:
            shown_cmd = "***REDACTED***" if request.sensitive else request.command
            raise PolicyViolationError(
                f"Command {shown_cmd!r} on host {host!r} denied by security policy: "
                f"{'; '.join(eval_res.reasons)}",
                decision=eval_res.decision.value,
                violations=list(eval_res.violations),
                rule_names=list(eval_res.rule_names),
                remediation_hint=eval_res.remediation_hint,
                command=shown_cmd,
                host=host,
            )

        if eval_res.decision != PolicyDecision.REQUIRE_APPROVAL:
            return await call_next(request)

        from ..core._middlewares import enforce_pipeline_hitl

        cwd = request.transport_kwargs.get("cwd") or (
            self._conn.current_cwd if self._conn is not None else None
        )
        combined_reasons = tuple(dict.fromkeys([*risk_reasons, *eval_res.reasons]))
        return await enforce_pipeline_hitl(
            request,
            call_next,
            manager=self.approval_manager,
            host=host,
            cwd=cwd,
            requires_approval=True,
            risk_tier=risk_tier_enum,
            risk_reasons=combined_reasons,
            agent_id=req_agent,
            tool_name=eff_tool_name,
            reason_suffix=f"reasons={'; '.join(eval_res.reasons)}",
        )

    async def check_operation(
        self,
        *,
        action_type: str,
        tool_name: str,
        command: str,
        path: str | None = None,
        sudo: bool = False,
        sensitive: bool = False,
        dry_run: bool = False,
        risk_tier: str | None = None,
        risk_reasons: tuple[str, ...] = (),
        approval_id: str | None = None,
    ) -> None:
        """Оценить non-pipeline операцию (``open_shell``, ``expect``, ``files``, ``net``, ``run_script``)."""
        from ..core.pipeline import CommandRequest
        from ..result import Result

        synth_req = CommandRequest(
            raw_command=command,
            command=command,
            exec_command=command,
            sudo=sudo,
            sensitive=sensitive,
            dry_run=dry_run,
            approval_id=approval_id,
            metadata={
                "action_type": action_type,
                "tool_name": tool_name,
                "target_path": path,
                "risk_tier": risk_tier,
                "risk_reasons": risk_reasons,
            },
        )

        async def _noop_next(req: CommandRequest) -> Result:
            return Result(exit_code=0, stdout="", stderr="", duration=0.0, command=req.command)

        await self(synth_req, _noop_next)


__all__ = [
    "BUILTIN_POLICY_PRESETS",
    "DeclarativePolicyRule",
    "EmbeddedPolicyEngine",
    "OPAPolicyEngine",
    "OPASenderCallable",
    "PolicyEngine",
    "PolicyEngineProtocol",
    "PolicyGuardrailMiddleware",
    "PolicyRule",
    "PolicyRuleCallable",
    "PolicyRuleResult",
    "classify_python_execution",
    "create_policy_engine",
    "load_declarative_rules",
    "rule_least_privilege_system_paths",
    "rule_no_forbidden_risk_tier",
    "rule_no_obfuscation",
    "rule_opaque_complexity_guard",
    "rule_prod_maintenance_window_guard",
    "rule_python_execution_guard",
    "rule_readonly_role_guard",
    "rule_strict_prod_deny_junior",
]
