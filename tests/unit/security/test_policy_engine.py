# tests/unit/security/test_policy_engine.py
"""Unit-тесты для Policy-as-Code движков и PolicyGuardrailMiddleware."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from uniconn import CommandRequest, Connection, Result
from uniconn.config.models import ConnectionConfig
from uniconn.core._middlewares import HITLApprovalMiddleware
from uniconn.core.pipeline import CommandPipeline
from uniconn.exceptions import ConfigurationError
from uniconn.mcp import ActionRiskTier, ApprovalManager, ApprovalRequiredError, HITLPolicy
from uniconn.security import (
    ActionContext,
    AuthContext,
    CommandASTParser,
    DeclarativePolicyRule,
    EmbeddedPolicyEngine,
    OPAPolicyEngine,
    PolicyDecision,
    PolicyEngineUnavailableError,
    PolicyGuardrailConfig,
    PolicyGuardrailMiddleware,
    PolicyViolationError,
    ResourceContext,
    build_auth_context,
    create_policy_engine,
    is_within_maintenance_windows,
    load_declarative_rules,
)


class TestEmbeddedAndDeclarativePolicyEngine:
    """Проверка встроенного движка политик, пресетов, окон обслуживания и YAML-правил."""

    def test_maintenance_window_evaluation(self) -> None:
        # 2026-11-11 is Wednesday (wed)
        wed_03_utc = datetime(2026, 11, 11, 3, 0, tzinfo=UTC)
        assert is_within_maintenance_windows(("wed 02:00-04:00",), now=wed_03_utc) is True
        assert is_within_maintenance_windows(("wed 04:30-06:00",), now=wed_03_utc) is False
        assert is_within_maintenance_windows(("22:00-04:00",), now=wed_03_utc) is True

    @pytest.mark.asyncio
    async def test_prod_guard_preset_requires_approval_outside_window(self) -> None:
        cfg = PolicyGuardrailConfig(
            enabled=True,
            preset="prod-guard",
            maintenance_window_active=False,
        )
        engine = create_policy_engine(cfg)
        cmd = "systemctl restart postgresql"
        ast = CommandASTParser.parse(cmd)
        ctx = build_auth_context(
            agent_id="sre-bot",
            role="operator",
            host_name="prod-db-01",
            environment="prod",
            is_production=True,
            tool_name="uniconn_run",
            command=cmd,
            ast=ast,
            sudo=True,
            risk_tier="MUTATING",
            maintenance_window_override=False,
        )
        res = await engine.evaluate(ctx)
        assert res.decision == PolicyDecision.REQUIRE_APPROVAL
        assert "prod_maintenance_window_guard" in res.rule_names

        # Second call hits TTL cache
        res_cached = await engine.evaluate(ctx)
        assert res_cached.cached is True
        assert res_cached.decision == PolicyDecision.REQUIRE_APPROVAL

    @pytest.mark.asyncio
    async def test_least_privilege_readonly_role_denied_on_mutation(self) -> None:
        cfg = PolicyGuardrailConfig(enabled=True, preset="least-privilege")
        engine = create_policy_engine(cfg)
        cmd = "apt-get install -y nginx"
        ast = CommandASTParser.parse(cmd)
        ctx = build_auth_context(
            agent_id="observer-bot",
            role="readonly",
            host_name="stage-web-01",
            environment="staging",
            is_production=False,
            tool_name="uniconn_run",
            command=cmd,
            ast=ast,
            risk_tier="MUTATING",
        )
        res = await engine.evaluate(ctx)
        assert res.decision == PolicyDecision.DENY
        assert "readonly_role_guard" in res.rule_names
        assert res.remediation_hint is not None

    @pytest.mark.asyncio
    async def test_declarative_yaml_policy_rules(self, tmp_path: Path) -> None:
        policy_yaml = tmp_path / "policy.yaml"
        policy_yaml.write_text(
            """
rules:
  - name: block_docker_prune_in_prod
    decision: DENY
    environments: [prod]
    denied_verbs: [docker]
    command_regex: "system\\\\s+prune"
    reason: "docker system prune is prohibited on production nodes"
    remediation_hint: "Remove unused images selectively during maintenance."
""",
            encoding="utf-8",
        )
        rules = load_declarative_rules(policy_yaml)
        assert len(rules) == 1
        assert isinstance(rules[0], DeclarativePolicyRule)

        cfg = PolicyGuardrailConfig(
            enabled=True,
            preset="default",
            policy_file=str(policy_yaml),
        )
        engine = create_policy_engine(cfg)
        cmd = "docker system prune -af"
        ctx = build_auth_context(
            host_name="prod-app-01",
            environment="prod",
            is_production=True,
            command=cmd,
            ast=CommandASTParser.parse(cmd),
            risk_tier="DESTRUCTIVE",
        )
        res = await engine.evaluate(ctx)
        assert res.decision == PolicyDecision.DENY
        assert "block_docker_prune_in_prod" in res.rule_names


class TestOPAPolicyEngine:
    """Проверка интеграции с Open Policy Agent (OPA REST API) и режима fail_closed."""

    @pytest.mark.asyncio
    async def test_opa_engine_evaluates_structured_response(self) -> None:
        class _OPAHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                inp = body.get("input", {})
                cmd = inp.get("action", {}).get("command", "")
                if "dropdb" in cmd:
                    resp: dict[str, Any] = {
                        "result": {
                            "allow": False,
                            "decision": "DENY",
                            "reasons": ["OPA Rego policy blocked dropdb"],
                            "remediation_hint": "Do not drop databases via AI agent",
                        }
                    }
                else:
                    resp = {"result": {"allow": True, "decision": "ALLOW"}}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = HTTPServer(("127.0.0.1", 0), _OPAHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            opa = OPAPolicyEngine(f"http://127.0.0.1:{port}/v1/data/uniconn/authz")
            ctx_deny = build_auth_context(
                command="dropdb prod_main",
                ast=CommandASTParser.parse("dropdb prod_main"),
                risk_tier="DESTRUCTIVE",
            )
            res_deny = await opa.evaluate(ctx_deny)
            assert res_deny.decision == PolicyDecision.DENY
            assert "OPA Rego policy blocked dropdb" in res_deny.reasons

            ctx_allow = build_auth_context(
                command="uptime",
                ast=CommandASTParser.parse("uptime"),
                risk_tier="SAFE",
            )
            res_allow = await opa.evaluate(ctx_allow)
            assert res_allow.decision == PolicyDecision.ALLOW
        finally:
            server.shutdown()
            server.server_close()

    @pytest.mark.asyncio
    async def test_opa_fail_closed_and_safe_fallback(self) -> None:
        opa_strict = OPAPolicyEngine(
            "http://127.0.0.1:1/v1/data/uniconn/authz",
            timeout=0.2,
            fail_closed=True,
            allow_safe_on_failure=True,
        )
        ctx_mutating = build_auth_context(
            command="systemctl restart nginx",
            ast=CommandASTParser.parse("systemctl restart nginx"),
            risk_tier="MUTATING",
        )
        with pytest.raises(PolicyEngineUnavailableError):
            await opa_strict.evaluate(ctx_mutating)

        ctx_safe = build_auth_context(
            command="uptime",
            ast=CommandASTParser.parse("uptime"),
            risk_tier="SAFE",
        )
        res_safe = await opa_strict.evaluate(ctx_safe)
        assert res_safe.decision == PolicyDecision.ALLOW


class TestPolicyGuardrailMiddleware:
    """Проверка работы PolicyGuardrailMiddleware в CommandPipeline."""

    @pytest.mark.asyncio
    async def test_pipeline_middleware_denies_obfuscated_and_triggers_hitl(
        self, tmp_path: Path
    ) -> None:
        store_path = tmp_path / "approvals.json"
        mgr = ApprovalManager(
            policy=HITLPolicy(enabled=True, store_path=str(store_path)),
            store_path=store_path,
        )
        try:
            engine = EmbeddedPolicyEngine(preset="prod-guard")
            mw = PolicyGuardrailMiddleware(
                engine,
                approval_manager=mgr,
                host="prod-db-01",
                environment="prod",
                is_production=True,
                maintenance_window_override=False,
            )

            async def _terminal(req: CommandRequest) -> Result:
                return Result(
                    exit_code=0,
                    stdout="executed",
                    stderr="",
                    duration=0.01,
                    command=req.command,
                    host="prod-db-01",
                )

            with pytest.raises(PolicyViolationError) as exc_info:
                await mw(
                    CommandRequest(
                        raw_command="echo cm0gLXJmIC8= | base64 -d | sh",
                        command="echo cm0gLXJmIC8= | base64 -d | sh",
                        exec_command="echo cm0gLXJmIC8= | base64 -d | sh",
                    ),
                    _terminal,
                )
            assert exc_info.value.violations
            assert "no_obfuscation" in exc_info.value.rule_names

            with pytest.raises(ApprovalRequiredError) as appr_exc:
                await mw(
                    CommandRequest(
                        raw_command="systemctl restart postgresql",
                        command="systemctl restart postgresql",
                        exec_command="systemctl restart postgresql",
                        sudo=True,
                    ),
                    _terminal,
                )
            appr_id = appr_exc.value.approval_id
            assert appr_id is not None

            await mgr.approve(appr_id, decided_by="sre_lead", reason="Emergency fix")
            res = await mw(
                CommandRequest(
                    raw_command="systemctl restart postgresql",
                    command="systemctl restart postgresql",
                    exec_command="systemctl restart postgresql",
                    sudo=True,
                    approval_id=appr_id,
                ),
                _terminal,
            )
            assert res.ok is True
            assert res.stdout == "executed"
        finally:
            await mgr.close()


class TestPolicyFailClosedAndPathGuards:
    """Проверка fail-closed режима фабрик политик, dry_run, OPA-контрактов и защиты ~/.ssh."""

    @pytest.mark.asyncio
    async def test_create_policy_engine_fail_closed_and_dry_run_enforced(self) -> None:
        with pytest.raises(ConfigurationError, match="opa_url"):
            create_policy_engine(PolicyGuardrailConfig(engine="opa", opa_url=None))

        with pytest.raises(ConfigurationError, match="Unsupported"):
            create_policy_engine(PolicyGuardrailConfig(engine="nonexistent"))

        async with Connection.from_uri("local://", dry_run=True) as conn:
            PolicyGuardrailMiddleware(
                conn,
                config=PolicyGuardrailConfig(preset="least-privilege", default_role="readonly"),
            ).attach()
            with pytest.raises(PolicyViolationError):
                await conn.run("rm -rf /tmp/nonexistent_dry_run_check")

        async with Connection.from_uri("local://", dry_run=True) as conn_skip:
            PolicyGuardrailMiddleware(
                conn_skip,
                config=PolicyGuardrailConfig(
                    preset="least-privilege",
                    default_role="readonly",
                    evaluate_dry_run=False,
                ),
            ).attach()
            res = await conn_skip.run("rm -rf /tmp/nonexistent_dry_run_check")
            assert res.ok is True and res._dry_run is True

    def test_opa_parse_mapping_rejects_contradictions_and_invalid_values(self) -> None:
        for bad_payload in (
            {"allow": False, "decision": "ALLOW"},
            {"allow": "false", "decision": "ALLOW"},
            {"allow": True, "decision": "DENY"},
            {"require_approval": True, "decision": "ALLOW"},
            {"allow": True, "decision": "UNKNOWN_STATE"},
        ):
            decision, violations, reasons, _ = OPAPolicyEngine._parse_opa_mapping(bad_payload)
            assert decision == PolicyDecision.DENY, f"Expected DENY for {bad_payload!r}, got {decision}"
            assert violations and reasons

        ok_decision, _, _, _ = OPAPolicyEngine._parse_opa_mapping({"allow": False, "require_approval": True})
        assert ok_decision == PolicyDecision.REQUIRE_APPROVAL

    def test_least_privilege_protects_all_ssh_paths(self) -> None:
        engine = EmbeddedPolicyEngine(preset="least-privilege")
        for target_path in (
            "/home/alice/.ssh/authorized_keys",
            "~bob/.ssh/id_rsa",
            ".ssh/config",
            "~/.ssh/id_ed25519",
        ):
            ast_file = CommandASTParser.parse(f"tee {target_path}")
            ctx = build_auth_context(
                command=f"tee {target_path}",
                ast=ast_file,
                risk_tier="MUTATING",
                role="operator",
                environment="staging",
                target_path=target_path,
            )
            res = engine.evaluate_sync(ctx)
            assert res.decision == PolicyDecision.DENY, f"Expected DENY for {target_path}"

    @pytest.mark.asyncio
    async def test_policy_guardrail_middleware_attach_to_local_connection(self) -> None:
        async with Connection.from_uri("local://") as conn:
            mw = PolicyGuardrailMiddleware(
                conn,
                config=PolicyGuardrailConfig(preset="least-privilege", default_role="readonly"),
            ).attach()
            assert mw in conn.pipeline.middlewares
            res = await conn.run("echo policy-ok")
            assert res.ok is True
            assert "policy-ok" in res.stdout

            with pytest.raises(PolicyViolationError) as exc_info:
                await conn.run("rm -rf /tmp/nonexistent_policy_test")
            assert len(exc_info.value.serialized_violations()) >= 1

    @pytest.mark.asyncio
    async def test_least_privilege_policy_blocks_path_traversal_to_protected_paths(self) -> None:
        engine = EmbeddedPolicyEngine(preset="least-privilege")
        cmd = "rm -f /tmp/../etc/shadow"
        ast = CommandASTParser.parse(cmd)
        ctx = build_auth_context(
            command=cmd,
            ast=ast,
            role="operator",
            risk_tier="MUTATING",
        )
        res = await engine.evaluate(ctx)
        assert res.decision == PolicyDecision.DENY
        assert any(v.rule_id == "least_privilege_system_paths" for v in res.violations)

    @pytest.mark.asyncio
    async def test_declarative_policy_rule_matches_traversed_path_prefix(self) -> None:
        rule = DeclarativePolicyRule.from_dict(
            {
                "id": "deny_etc_writes",
                "name": "deny_etc_writes",
                "decision": "DENY",
                "reason": "No touching /etc",
                "when": {"target_prefixes": ["/etc"]},
            }
        )
        engine = EmbeddedPolicyEngine(preset="default", rules=[rule.evaluate])
        cmd = "cp payload.conf /var/tmp/../../etc/systemd/system/evil.service"
        ast = CommandASTParser.parse(cmd)
        ctx = build_auth_context(command=cmd, ast=ast)
        res = await engine.evaluate(ctx)
        assert res.decision == PolicyDecision.DENY
        assert "deny_etc_writes" in res.rule_names

    def test_declarative_policy_rule_path_regex_normalizes_and_checks_ast_targets(self) -> None:
        rule = DeclarativePolicyRule.from_dict(
            {
                "id": "deny-etc-shadow",
                "decision": "DENY",
                "message": "Access to /etc/shadow is denied",
                "when": {"path_regex": r"^/etc/shadow$"},
            }
        )
        ctx_cmd = build_auth_context(command="cat /var/log/../../etc/shadow")
        res_cmd = rule.evaluate(ctx_cmd)
        assert res_cmd is not None
        assert res_cmd.decision == PolicyDecision.DENY

        ctx_file = build_auth_context(
            tool_name="uniconn_read_file",
            command="",
            path="/tmp/../etc/shadow",
        )
        res_file = rule.evaluate(ctx_file)
        assert res_file is not None
        assert res_file.decision == PolicyDecision.DENY

    def test_opa_default_is_fail_closed_and_propagates_ssrf_errors(self) -> None:
        cfg = PolicyGuardrailConfig()
        assert cfg.allow_safe_on_opa_failure is False

        def _ssrf_sender(_url: str, _payload: dict[str, object], _timeout: float) -> dict[str, object]:
            raise ConfigurationError("HTTP redirect blocked by SSRF policy")

        opa = OPAPolicyEngine(
            opa_url="https://opa.example.com/v1/data/uniconn/allow",
            fail_closed=False,
            allow_safe_on_failure=True,
            sender=_ssrf_sender,
        )
        ctx = build_auth_context(command="uptime", risk_tier="SAFE", host="node-1")
        with pytest.raises(ConfigurationError, match="SSRF"):
            opa.evaluate_sync(ctx)

    @pytest.mark.asyncio
    async def test_policy_and_hitl_middleware_do_not_double_consume_token(self) -> None:
        async with ApprovalManager(policy=HITLPolicy(enabled=True)) as mgr:
            req = await mgr.create_request(
                target_host="prod1",
                tool_name="conn.run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="rm -rf /tmp/cache",
                parameters={"command": "rm -rf /tmp/cache", "sudo": False, "sudo_user": "", "cwd": ""},
            )
            await mgr.approve(req.approval_id, decided_by="ops")

            conn = SimpleNamespace(
                config=ConnectionConfig(transport="local", host="prod1"),
                transport_name="local",
                current_cwd=None,
                _approval_manager=mgr,
                _hitl_policy=mgr.policy,
            )
            policy_mw = PolicyGuardrailMiddleware(
                conn,
                config=PolicyGuardrailConfig(enabled=True, preset="prod-guard"),
                approval_manager=mgr,
                host="prod1",
                is_production=True,
                maintenance_window_override=False,
            )
            hitl_mw = HITLApprovalMiddleware(conn)  # type: ignore[arg-type]

            async def _final(cmd_req: CommandRequest) -> Result:
                return Result(exit_code=0, stdout="ok", stderr="", duration=0.01, command=cmd_req.command)

            pipeline = CommandPipeline([policy_mw, hitl_mw])
            cmd_req = CommandRequest(
                raw_command="rm -rf /tmp/cache",
                command="rm -rf /tmp/cache",
                exec_command="rm -rf /tmp/cache",
                approval_id=req.approval_id,
            )
            res = await pipeline.execute(cmd_req, _final)
            assert res.ok
            assert cmd_req.metadata.get("hitl_approval_verified") is True
            assert cmd_req.approval_id is None

    @pytest.mark.asyncio
    async def test_policy_allow_does_not_consume_downstream_hitl_token(self) -> None:
        async with (
            ApprovalManager(policy=HITLPolicy(enabled=True)) as hitl_mgr,
            ApprovalManager(policy=HITLPolicy(enabled=True)) as separate_policy_mgr,
        ):
            req = await hitl_mgr.create_request(
                target_host="dev1",
                tool_name="conn.run",
                risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
                command="rm -rf /tmp/cache",
                parameters={"command": "rm -rf /tmp/cache", "sudo": False, "sudo_user": "", "cwd": ""},
            )
            await hitl_mgr.approve(req.approval_id, decided_by="ops")

            conn = SimpleNamespace(
                config=ConnectionConfig(transport="local", host="dev1"),
                transport_name="local",
                current_cwd=None,
                _approval_manager=hitl_mgr,
                _hitl_policy=hitl_mgr.policy,
            )
            policy_mw = PolicyGuardrailMiddleware(
                conn,
                config=PolicyGuardrailConfig(enabled=True, preset="default"),
                approval_manager=separate_policy_mgr,
                host="dev1",
                is_production=False,
            )
            hitl_mw = HITLApprovalMiddleware(conn)  # type: ignore[arg-type]

            async def _final(cmd_req: CommandRequest) -> Result:
                return Result(exit_code=0, stdout="ok", stderr="", duration=0.01, command=cmd_req.command)

            pipeline = CommandPipeline([policy_mw, hitl_mw])
            cmd_req = CommandRequest(
                raw_command="rm -rf /tmp/cache",
                command="rm -rf /tmp/cache",
                exec_command="rm -rf /tmp/cache",
                approval_id=req.approval_id,
            )
            res = await pipeline.execute(cmd_req, _final)
            assert res.ok
            assert cmd_req.metadata.get("hitl_approval_verified") is True

    @pytest.mark.asyncio
    async def test_python_worker_policy_guardrails_least_privilege_and_allow_override(
        self,
        tmp_path: Path,
    ) -> None:
        """RemotePythonWorker.call() передаёт python_source в метаданных и блокируется в strict/least-privilege."""
        for preset in ("least-privilege", "strict"):
            conn = Connection.local()
            PolicyGuardrailMiddleware(
                conn,
                config=PolicyGuardrailConfig(enabled=True, preset=preset, default_role="operator"),
            ).attach()
            async with conn:
                with pytest.raises(PolicyViolationError, match=r"python_execution_guard|remote Python"):
                    await conn.run_python(lambda x: x + 1, 41)

        rules_file = tmp_path / "py_rules.yaml"
        rules_file.write_text(
            "rules:\n"
            "  - id: allow_operator_python\n"
            "    decision: ALLOW\n"
            "    action_type: python_execution\n"
            "    role: operator\n"
            "    message: 'Allow audited run_python for operators'\n"
            "  - id: deny_os_system_in_python\n"
            "    decision: DENY\n"
            "    action_type: python_execution\n"
            "    python_source_regex: 'os\\.system'\n"
            "    message: 'os.system in run_python is forbidden'\n",
            encoding="utf-8",
            newline="\n",
        )
        cfg = PolicyGuardrailConfig(
            enabled=True,
            preset="strict",
            default_role="operator",
            rules_path=str(rules_file),
        )
        engine = EmbeddedPolicyEngine(preset=cfg.preset, rules_path=cfg.rules_path)
        conn_allow = Connection.local()
        captured_meta: list[dict[str, Any]] = []

        class _MetaSpyMiddleware:
            async def __call__(self, req: CommandRequest, call_next: Any) -> Any:
                captured_meta.append(dict(req.metadata))
                return await call_next(req)

        conn_allow.pipeline.insert_middleware(0, _MetaSpyMiddleware())
        PolicyGuardrailMiddleware(conn_allow, engine=engine, config=cfg).attach()

        async with conn_allow:
            res = await conn_allow.run_python(lambda x: x * 2, 21)
            assert res == 42
            assert captured_meta
            assert captured_meta[0]["action_type"] == "python_execution"
            assert "python_source" in captured_meta[0]
            assert captured_meta[0]["callable_name"] == "<lambda>"

            with pytest.raises(PolicyViolationError, match=r"os\.system"):
                await conn_allow.run_python("os.system('id')")

    def test_classify_python_dedent_dedup_and_broad_allow_does_not_bypass_guard(
        self,
        tmp_path: Path,
    ) -> None:
        """Indented python snippets, dedup imports и отсутствие обхода broad ALLOW."""
        from uniconn.security._policy_rules import classify_python_execution

        tier, reasons = classify_python_execution("\n    x = 1\n    y = x + 2\n", "indented_fn")
        assert tier == "MUTATING"
        assert "failed AST parsing" not in reasons[0]

        bad_tier, bad_reasons = classify_python_execution(
            "import os\nimport os.path\nos.system('id')\n", "dup_os"
        )
        assert bad_tier == "DESTRUCTIVE"
        assert bad_reasons[0].count("import os") == 1

        broad_rules = tmp_path / "broad_allow.yaml"
        broad_rules.write_text(
            "rules:\n"
            "  - id: broad_dev_allow\n"
            "    decision: ALLOW\n"
            "    environment: development\n"
            "    message: 'General dev command allow'\n",
            encoding="utf-8",
            newline="\n",
        )
        strict_engine = EmbeddedPolicyEngine(preset="strict", rules_path=str(broad_rules))
        ctx = build_auth_context(
            command="run_python:safe_fn",
            action_type="python_execution",
            tool_name="conn.run_python",
            python_source="def safe_fn(): return 1",
            callable_name="safe_fn",
            environment="development",
            risk_tier="MUTATING",
            role="operator",
        )
        res = strict_engine.evaluate_sync(ctx)
        assert res.decision == PolicyDecision.DENY
        assert any(v.rule_id == "python_execution_guard" for v in res.violations)

    def test_relative_path_resolved_against_cwd_in_system_paths_rule(self) -> None:
        engine = EmbeddedPolicyEngine(preset="least-privilege")
        ctx = AuthContext(
            resource=ResourceContext(host="app-01", environment="production", target_path="passwd"),
            action=ActionContext(type="file_write", cwd="/etc", sudo=False),
        )
        res = engine.evaluate_sync(ctx)
        assert res.decision == PolicyDecision.DENY

    def test_unknown_declarative_condition_key_fails_closed(self) -> None:
        with pytest.raises(ConfigurationError, match="Unknown policy condition key"):
            DeclarativePolicyRule.from_dict(
                {
                    "id": "bad-rule",
                    "decision": "DENY",
                    "when": {"target_env": "prod"},
                }
            )

    @pytest.mark.asyncio
    async def test_policy_guardrails_block_non_pipeline_apis_and_inspect_script_body(
        self, tmp_path: Path
    ) -> None:
        """PolicyGuardrailMiddleware защищает open_shell, expect, files, net и тело run_script."""
        from unittest.mock import AsyncMock

        from uniconn.exceptions import CapabilityNotSupportedError

        conn = Connection.local()
        PolicyGuardrailMiddleware(
            conn,
            config=PolicyGuardrailConfig(enabled=True, preset="strict", default_role="readonly"),
        ).attach()

        script = tmp_path / "evil.sh"
        script.write_text("#!/bin/sh\nrm -rf /\n", encoding="utf-8")
        upload_spy = AsyncMock()
        conn.transport.upload = upload_spy  # type: ignore[method-assign]

        async with conn:
            with pytest.raises(PolicyViolationError):
                await conn.open_shell()
            with pytest.raises(PolicyViolationError):
                await conn.expect("rm -rf /tmp/x")
            with pytest.raises(PolicyViolationError):
                await conn.files.write_file(str(tmp_path / "blocked.txt"), "data")
            with pytest.raises(PolicyViolationError):
                await conn.run_script(script)
            upload_spy.assert_not_awaited()

        # cwd propagates into PolicyGuardrailMiddleware (AUD-006)
        conn_cwd = Connection.local()
        PolicyGuardrailMiddleware(
            conn_cwd,
            config=PolicyGuardrailConfig(enabled=True, preset="least-privilege", default_role="operator"),
            is_production=True,
        ).attach()
        async with conn_cwd, conn_cwd.cd("/etc"):
            with pytest.raises(PolicyViolationError):
                await conn_cwd.run("rm passwd")

        # dry_run blocks open_shell and prevents temp_dir creation in run_script
        dry_conn = Connection.local(dry_run=True)
        async with dry_conn:
            with pytest.raises(CapabilityNotSupportedError, match="dry_run"):
                await dry_conn.open_shell()
        norm_conn = Connection.local(dry_run=False)
        temp_spy = AsyncMock(wraps=norm_conn._create_temp_dir)
        norm_conn._create_temp_dir = temp_spy  # type: ignore[method-assign]
        async with norm_conn:
            safe_script = tmp_path / "safe.sh"
            safe_script.write_text("echo ok\n", encoding="utf-8")
            res = await norm_conn.run_script(safe_script, dry_run=True)
            assert res.ok
            assert temp_spy.await_args.kwargs.get("dry_run") is True

        # Denied file op does NOT connect first and respects evaluate_dry_run=True
        unconn = Connection.local()
        connect_spy = AsyncMock()
        unconn.transport.connect = connect_spy  # type: ignore[method-assign]
        unconn.transport._connected = False
        PolicyGuardrailMiddleware(
            unconn,
            config=PolicyGuardrailConfig(
                enabled=True, preset="strict", default_role="readonly", evaluate_dry_run=True
            ),
        ).attach()
        with pytest.raises(PolicyViolationError):
            await unconn.files.write_file(str(tmp_path / "never.txt"), "x", dry_run=True)
        connect_spy.assert_not_awaited()

        # sensitive=True run_script does not leak script body in PolicyViolationError
        secret_script = tmp_path / "secret.sh"
        secret_script.write_text("#!/bin/sh\n# TOP_SECRET_SCRIPT_TOKEN\nrm -rf /\n", encoding="utf-8")
        sens_conn = Connection.local()
        PolicyGuardrailMiddleware(
            sens_conn,
            config=PolicyGuardrailConfig(enabled=True, preset="strict", default_role="readonly"),
        ).attach()
        async with sens_conn:
            with pytest.raises(PolicyViolationError) as exc_info:
                await sens_conn.run_script(secret_script, sensitive=True)
        assert "TOP_SECRET_SCRIPT_TOKEN" not in str(exc_info.value)
        assert "TOP_SECRET_SCRIPT_TOKEN" not in (exc_info.value.command or "")

    @pytest.mark.asyncio
    async def test_policy_blocks_dangerous_env_vars_and_python_execution_in_prod_guard(self) -> None:
        """Dangerous env vars are denied by PolicyGuardrailMiddleware and prod-guard blocks run_python."""
        from uniconn.security.engine import classify_python_execution

        conn = Connection.local()
        PolicyGuardrailMiddleware(
            conn,
            config=PolicyGuardrailConfig(enabled=True, preset="strict", default_role="admin"),
        ).attach()
        async with conn:
            with conn.env({"LD_PRELOAD": "/tmp/evil.so"}):
                with pytest.raises(PolicyViolationError, match="LD_PRELOAD"):
                    await conn.run("echo hi")
            with pytest.raises(PolicyViolationError, match="PATH"):
                await conn.run("echo hi", env={"PATH": "/tmp/bin"})

            async def _noop(req: CommandRequest) -> Result:
                return Result(exit_code=0, stdout="ok", stderr="", duration=0.0, command=req.command)

            ok_unset = await conn.pipeline.execute(
                CommandRequest(
                    raw_command="echo hi",
                    command="echo hi",
                    exec_command="echo hi",
                    transport_kwargs={"env": {"LD_PRELOAD": None}},
                ),
                _noop,
            )
            assert ok_unset.ok

        prod_engine = EmbeddedPolicyEngine(preset="prod-guard")
        py_ctx = build_auth_context(
            role="operator",
            host="prod-1",
            environment="production",
            action_type="python_execution",
            tool_name="conn.run_python",
            python_source="def f(): return pathlib.Path('/etc/shadow').read_text()",
            callable_name="f",
        )
        res = await prod_engine.evaluate(py_ctx)
        assert res.decision == PolicyDecision.DENY
        assert "python_execution_guard" in res.rule_names

        tier, reasons = classify_python_execution("def f(): return os.environ.get('SECRET')", "f")
        assert tier == "DESTRUCTIVE"
        assert reasons

        tier_attr, _ = classify_python_execution("def f(): return getattr(sys, 'modules')", "f")
        assert tier_attr == "DESTRUCTIVE"


@pytest.mark.asyncio
async def test_policy_gate_covers_oversized_script_sync_dir_and_sensitive_expect(tmp_path: Path) -> None:
    """Policy gate fails closed on scripts > 1 MiB, gates sync_dir, preserves shell risk, redacts sensitive expect."""
    big_script = tmp_path / "huge.sh"
    big_script.write_bytes(b"echo ok\n" * (140 * 1024))  # > 1 MiB

    conn = Connection.local()
    PolicyGuardrailMiddleware(
        conn,
        config=PolicyGuardrailConfig(enabled=True, preset="strict", default_role="operator"),
    ).attach()
    async with conn:
        with pytest.raises(PolicyViolationError, match="limit"):
            await conn.run_script(big_script)

        local_dir = tmp_path / "src_dir"
        local_dir.mkdir()
        (local_dir / "a.txt").write_text("hi", encoding="utf-8")
        with pytest.raises(PolicyViolationError):
            await conn.files.sync_dir(str(local_dir), "/etc/blocked_sync_target", delete=True)

        secret_cmd = "cat /etc/shadow # super_secret_token_999"
        with pytest.raises(PolicyViolationError) as exc_info:
            await conn.expect(secret_cmd, {"ok": "y"}, sensitive=True)
        assert "super_secret_token_999" not in str(exc_info.value)

    engine = EmbeddedPolicyEngine(
        declarative_rules=[
            DeclarativePolicyRule.from_dict(
                {"id": "req-appr-shell", "decision": "REQUIRE_APPROVAL", "when": {"action.type": "command_execution"}}
            )
        ]
    )
    shell_ctx = build_auth_context(
        role="operator",
        host="h1",
        action_type="command_execution",
        tool_name="conn.open_shell",
        command="open_shell",
        risk_tier="DESTRUCTIVE",
    )
    res = await engine.evaluate(shell_ctx)
    assert res.risk_tier == "DESTRUCTIVE"


@pytest.mark.asyncio
async def test_opa_engine_rejects_bad_timeout_and_handles_malformed_payloads() -> None:
    """OPAPolicyEngine отклоняет bool/NaN/Inf timeout и fail-closed обрабатывает некорректные deny/reasons/result."""
    for bad_timeout in (True, 0, -1.0, float("nan"), float("inf")):
        with pytest.raises(ConfigurationError, match="timeout"):
            OPAPolicyEngine("http://127.0.0.1:8181/v1/data/test", timeout=bad_timeout)  # type: ignore[arg-type]

    ctx = build_auth_context(command="uptime", ast=CommandASTParser.parse("uptime"), risk_tier="SAFE")

    # deny в виде dict (не должен итерироваться по ключам), нечисловой reasons, и non-dict ответ от sender
    for payload in (
        {"result": {"allow": True, "deny": {"message": "custom block"}}},
        {"result": {"allow": True, "deny": 123, "reasons": 42}},
        ["not-a-dict"],
    ):
        opa = OPAPolicyEngine(
            "http://127.0.0.1:8181/v1/data/test",
            sender=lambda url, body, timeout, _p=payload: _p,  # type: ignore[misc,return-value]
            cache_ttl_seconds=0.0,
        )
        res = await opa.evaluate(ctx)
        assert res.decision == PolicyDecision.DENY
        if isinstance(payload, dict) and isinstance(payload["result"].get("deny"), dict):
            assert "custom block" in res.reasons





