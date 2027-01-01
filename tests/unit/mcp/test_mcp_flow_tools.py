# tests/unit/mcp/test_mcp_flow_tools.py
"""Unit-тесты динамического экспорта сценариев Flow-as-Tool для MCP."""

from __future__ import annotations

import json
import sys
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

import pytest
from pydantic import BaseModel, Field

from uniconn import Connection, Result
from uniconn.exceptions import PolicyViolationError
from uniconn.mcp import (
    ActionRiskTier,
    FlowCheckpointStore,
    FlowRiskEvaluator,
    FlowSchemaGenerator,
    HITLPolicy,
    MCPFlowRegistry,
    MCPHostEntry,
    MCPHostRegistry,
    MCPSecurityPolicy,
    MCPServer,
    normalize_flow_tool_name,
)
from uniconn.mcp.flows import _RESERVED_MCP_FLOW_ARGS
from uniconn.orchestration import Flow, FlowContext, task
from uniconn.security import DeclarativePolicyRule, EmbeddedPolicyEngine


@pytest.fixture
async def mcp_server_factory() -> AsyncIterator[Callable[..., MCPServer]]:
    """Создаёт MCPServer и гарантированно закрывает его хранилища по окончании теста."""
    servers: list[MCPServer] = []

    def _create(**kwargs: Any) -> MCPServer:
        server = MCPServer(**kwargs)
        servers.append(server)
        return server

    yield _create
    for server in reversed(servers):
        await server.close()

# ---------------------------------------------------------------------------
# 1. Тесты генерации JSON Schema для Flow-as-Tool
# ---------------------------------------------------------------------------


def test_flow_schema_generator_introspects_tasks_and_docstrings() -> None:
    """FlowSchemaGenerator должен извлекать типы, дефолты, Literal и описания из docstring."""

    @task(name="preflight", tags=["safe"])
    async def preflight(conn: Connection, check_disk: bool = True) -> None:
        """Run preflight checks.

        Args:
            check_disk: Verify free disk space before rollout.
        """

    @task(name="rollout", depends_on=[preflight], tags=["deploy"])
    async def rollout(
        conn: Connection,
        ctx: FlowContext,
        version: str,
        strategy: Literal["blue-green", "canary", "rolling"] = "rolling",
        batch_wait: float = 1.5,
        notes: str | None = None,
    ) -> None:
        """Roll out new release across target nodes.

        :param version: Semantic release version tag (e.g. v1.4.2).
        :param strategy: Deployment rollout strategy.
        """

    flow = Flow(
        name="Zero-Downtime Deploy",
        tasks=[rollout],
        description="Zero-downtime application deployment.",
    )

    assert normalize_flow_tool_name(flow.name) == "flow_zero_downtime_deploy"
    tool_def = FlowSchemaGenerator.generate_tool_definition(flow)
    assert tool_def.name == "flow_zero_downtime_deploy"
    assert "Zero-downtime application deployment." in tool_def.description
    assert "Wave 1: [preflight] -> Wave 2: [rollout]" in tool_def.description

    schema = tool_def.input_schema
    props = schema["properties"]
    assert props["version"]["type"] == "string"
    assert "Semantic release version tag" in props["version"]["description"]
    assert props["strategy"] == {
        "type": "string",
        "enum": ["blue-green", "canary", "rolling"],
        "description": "Deployment rollout strategy.",
        "default": "rolling",
    }
    assert props["check_disk"]["type"] == "boolean"
    assert props["check_disk"]["default"] is True
    assert "Verify free disk space" in props["check_disk"]["description"]
    assert props["batch_wait"]["type"] == "number"
    assert props["batch_wait"]["default"] == 1.5
    assert schema["required"] == ["version"]


def test_flow_schema_generator_with_pydantic_and_dataclass_models() -> None:
    """FlowSchemaGenerator должен поддерживать Pydantic BaseModel и dataclass в params_model."""

    class DeployParams(BaseModel):
        image_tag: str = Field(description="Container image tag")
        workers: int = Field(default=4, description="Gunicorn worker count")

    @task(name="apply_container")
    async def apply_container(conn: Connection, image_tag: str, workers: int = 4) -> str:
        return f"{image_tag}:{workers}"

    flow_pydantic = Flow(
        name="container_deploy",
        tasks=[apply_container],
        params_model=DeployParams,
    )
    props, req = FlowSchemaGenerator.extract_user_parameters(flow_pydantic)
    assert "image_tag" in props
    assert props["workers"]["default"] == 4
    assert req == ["image_tag"]

    validated = FlowSchemaGenerator.extract_and_validate_vars(
        flow_pydantic,
        {"image_tag": "v3.1.0", "workers": "6"},
    )
    assert validated == {"image_tag": "v3.1.0", "workers": 6}

    @dataclass
    class BackupParams:
        retention_days: int = 14
        bucket: str = "s3://backups"

    @task(name="run_backup")
    async def run_backup(conn: Connection, retention_days: int, bucket: str) -> str:
        return f"{bucket}:{retention_days}"

    flow_dc = Flow(
        name="db_backup",
        tasks=[run_backup],
        params_model=BackupParams,
    )
    dc_props, dc_req = FlowSchemaGenerator.extract_user_parameters(flow_dc)
    assert dc_req == []
    assert dc_props["retention_days"]["default"] == 14
    assert dc_props["bucket"]["default"] == "s3://backups"


# ---------------------------------------------------------------------------
# 2. Тесты оценки риска FlowRiskEvaluator и ASCII DAG-плана
# ---------------------------------------------------------------------------


def test_flow_risk_evaluator_and_plan_preview() -> None:
    """FlowRiskEvaluator должен учитывать теги задач, prod_groups и режим dry_run."""

    @task(name="check_status", tags=["safe", "readonly"])
    async def check_status(conn: Connection) -> None:
        pass

    @task(name="restart_db", depends_on=[check_status], tags=["restart", "mutating"])
    async def restart_db(conn: Connection, graceful: bool = True) -> None:
        pass

    flow = Flow(name="db_maintenance", tasks=[restart_db])
    staging_entry = MCPHostEntry(
        name="stg-db-01",
        uri="local://",
        masked_uri="local://",
        transport="local",
        host="stg-db-01",
        groups=("staging",),
    )
    prod_entry = MCPHostEntry(
        name="prod-db-01",
        uri="local://",
        masked_uri="local://",
        transport="local",
        host="prod-db-01",
        groups=("prod",),
    )
    policy = HITLPolicy(enabled=True)

    # 1. Полный запуск на staging -> TIER_1_MUTATING
    assess_stg, plan_stg = FlowRiskEvaluator.evaluate(
        flow,
        entries=[staging_entry],
        vars={"graceful": True},
        policy=policy,
    )
    assert assess_stg.risk_tier == ActionRiskTier.TIER_1_MUTATING
    assert assess_stg.requires_approval is True
    assert "Wave 1 (parallel=1):" in plan_stg
    assert "Wave 2 (parallel=1):" in plan_stg
    assert "restart_db <- [check_status]" in plan_stg

    # 2. Запуск на prod -> эскалация до TIER_2_DESTRUCTIVE
    assess_prod, _ = FlowRiskEvaluator.evaluate(
        flow,
        entries=[prod_entry],
        vars={"graceful": True},
        policy=policy,
    )
    assert assess_prod.risk_tier == ActionRiskTier.TIER_2_DESTRUCTIVE
    assert assess_prod.requires_approval is True
    assert any("production" in r.lower() for r in assess_prod.reasons)

    # 3. Фильтрация только по тегу safe -> TIER_0_SAFE (без подтверждения)
    assess_safe_tag, _ = FlowRiskEvaluator.evaluate(
        flow,
        entries=[prod_entry],
        tags=["safe"],
        policy=policy,
    )
    assert assess_safe_tag.risk_tier == ActionRiskTier.TIER_0_SAFE
    assert assess_safe_tag.requires_approval is False

    # 4. Запуск с dry_run=True -> всегда TIER_0_SAFE
    assess_dry, _ = FlowRiskEvaluator.evaluate(
        flow,
        entries=[prod_entry],
        dry_run=True,
        policy=policy,
    )
    assert assess_dry.risk_tier == ActionRiskTier.TIER_0_SAFE
    assert assess_dry.requires_approval is False


# ---------------------------------------------------------------------------
# 3. Тесты экспорта в MCPServer, двухфазного HITL 4.2, диагностики 4.1 и резюма
# ---------------------------------------------------------------------------


async def test_mcp_server_flow_as_tool_two_phase_hitl_and_execution(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """MCPServer должен экспортировать flow_<name>, требовать HITL с планом DAG в diff и исполнять Flow после approve."""
    execution_log: list[str] = []

    @task(name="verify_config", tags=["preflight", "safe"])
    async def verify_config(conn: Connection, app_version: str) -> str:
        execution_log.append(f"verify:{app_version}")
        return f"verified {app_version}"

    @task(name="apply_release", depends_on=[verify_config], tags=["deploy", "mutating"])
    async def apply_release(
        conn: Connection,
        ctx: FlowContext,
        app_version: str,
        workers: int = 2,
    ) -> Result:
        execution_log.append(f"apply:{app_version}:{workers}")
        return await conn.run(f"echo deploying {app_version} with {workers} workers")

    deploy_flow = Flow(
        name="release_app",
        tasks=[apply_release],
        description="Deploy application release with preflight verification.",
    )

    store_file = tmp_path / "approvals.json"
    policy = MCPSecurityPolicy(
        hitl=HITLPolicy(enabled=True, store_path=str(store_file)),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(registry=registry, flows=[deploy_flow])

    # Проверяем tools/list
    tools_resp = await server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert isinstance(tools_resp, dict)
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert "flow_release_app" in tool_names
    assert "uniconn_list_flows" in tool_names
    assert "uniconn_inspect_flow" in tool_names
    assert "uniconn_run_flow" in tool_names
    assert "uniconn_resume_flow" in tool_names

    # Проверяем uniconn_inspect_flow
    inspect_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "uniconn_inspect_flow",
                "arguments": {
                    "flow_name": "release_app",
                    "vars": {"app_version": "1.5.0"},
                },
            },
        }
    )
    assert isinstance(inspect_resp, dict)
    inspect_data = json.loads(inspect_resp["result"]["content"][0]["text"])
    assert inspect_data["flow_name"] == "release_app"
    assert inspect_data["tool_name"] == "flow_release_app"
    assert "Wave 1" in inspect_data["plan_preview"]
    assert "apply_release <- [verify_config]" in inspect_data["plan_preview"]

    # Фаза 1: вызов динамического тула flow_release_app -> должен вернуть PENDING_APPROVAL с DAG-планом
    call_phase1 = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "flow_release_app",
                "arguments": {
                    "targets": ["local"],
                    "app_version": "1.5.0",
                    "workers": 4,
                },
            },
        }
    )
    assert isinstance(call_phase1, dict)
    p1_data = json.loads(call_phase1["result"]["content"][0]["text"])
    assert p1_data["status"] == "PENDING_APPROVAL"
    assert p1_data["requires_approval"] is True
    assert p1_data["flow_name"] == "release_app"
    assert "Wave 1" in p1_data["diff"]
    assert "app_version='1.5.0'" in p1_data["diff"]
    approval_id = p1_data["approval_id"]
    assert execution_log == []

    # Одобряем заявку оператором
    await server.approval_manager.approve(
        approval_id,
        decided_by="sre_lead",
        reason="Rollout window approved",
    )

    # Попытка подмены параметра app_version при повторном вызове должна быть заблокирована HMAC
    tampered_call = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "flow_release_app",
                "arguments": {
                    "targets": ["local"],
                    "app_version": "9.9.9-hacked",
                    "workers": 4,
                    "approval_id": approval_id,
                },
            },
        }
    )
    assert isinstance(tampered_call, dict)
    assert tampered_call["result"]["isError"] is True
    tampered_err = json.loads(tampered_call["result"]["content"][0]["text"])
    assert tampered_err["error"] == "ApprovalTamperingError"
    assert execution_log == []

    # Фаза 2: повторный вызов с неизменёнными параметрами и approval_id -> успешное выполнение
    call_phase2 = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "flow_release_app",
                "arguments": {
                    "targets": ["local"],
                    "app_version": "1.5.0",
                    "workers": 4,
                    "approval_id": approval_id,
                },
            },
        }
    )
    assert isinstance(call_phase2, dict)
    assert call_phase2["result"]["isError"] is False
    p2_data = json.loads(call_phase2["result"]["content"][0]["text"])
    assert p2_data["ok"] is True
    assert p2_data["status"] == "COMPLETED"
    assert p2_data["summary"]["succeeded_count"] == 2
    assert p2_data["approval"]["approved_by"] == "sre_lead"
    assert execution_log == ["verify:1.5.0", "apply:1.5.0:4"]


async def test_mcp_flow_failure_attaches_diagnostic_and_resumes_from_checkpoint(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """При сбое задачи внутри Flow возвращается DiagnosticSummary (4.1) и run_id, по которому возможен резюм."""
    step_counts = {"step1": 0, "step2": 0, "step3": 0}
    should_fail_step2 = True

    @task(name="step1_prepare", tags=["safe"])
    async def step1_prepare(conn: Connection, env_name: str = "staging") -> Result:
        step_counts["step1"] += 1
        return await conn.run(f"echo preparing {env_name}")

    @task(name="step2_migrate", depends_on=[step1_prepare], tags=["safe"])
    async def step2_migrate(conn: Connection) -> Result:
        step_counts["step2"] += 1
        if should_fail_step2:
            return await conn.run(
                [
                    sys.executable,
                    "-c",
                    'import sys; sys.stderr.write("permission denied: /etc/shadow\\n"); sys.exit(13)',
                ],
                raise_on_error=False,
            )
        return await conn.run("echo migration_ok")

    @task(name="step3_finalize", depends_on=[step2_migrate], tags=["safe"])
    async def step3_finalize(conn: Connection) -> Result:
        step_counts["step3"] += 1
        return await conn.run("echo finalized")

    migration_flow = Flow(
        name="db_migration",
        tasks=[step3_finalize],
        risk_tier="safe",
    )

    cp_store = FlowCheckpointStore(store_path=tmp_path / "checkpoints.db")
    registry = MCPHostRegistry.from_sources(include_local=True)
    server = mcp_server_factory(
        registry=registry,
        flows=[migration_flow],
        checkpoint_store=cp_store,
    )

    # Запуск 1: падает на step2_migrate
    resp1 = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "flow_db_migration",
                "arguments": {"targets": ["local"], "env_name": "staging"},
            },
        }
    )
    assert isinstance(resp1, dict)
    data1 = json.loads(resp1["result"]["content"][0]["text"])
    assert data1["ok"] is False
    assert data1["status"] == "FAILED"
    assert data1["can_resume"] is True
    run_id = data1["run_id"]
    assert run_id.startswith("run_")
    assert step_counts == {"step1": 1, "step2": 1, "step3": 0}

    # Проверяем, что в failed_tasks прикреплён DiagnosticSummary
    assert len(data1["failed_tasks"]) == 1
    failed_item = data1["failed_tasks"][0]
    assert failed_item["task_name"] == "step2_migrate"
    assert "diagnostic" in failed_item
    assert failed_item["diagnostic"]["exit_code"] == 13
    assert "permission denied" in failed_item["diagnostic"]["stderr_tail"].lower()

    # Проверяем ресурс uniconn://flows — должен содержать resumable_checkpoints
    res_read = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": {"uri": "uniconn://flows"},
        }
    )
    assert isinstance(res_read, dict)
    flows_res_payload = json.loads(res_read["result"]["contents"][0]["text"])
    assert any(
        cp["run_id"] == run_id for cp in flows_res_payload["resumable_checkpoints"]
    )

    # Устраняем проблему и запускаем uniconn_resume_flow(run_id=...)
    should_fail_step2 = False
    resp2 = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "uniconn_resume_flow",
                "arguments": {"run_id": run_id},
            },
        }
    )
    assert isinstance(resp2, dict)
    data2 = json.loads(resp2["result"]["content"][0]["text"])
    assert data2["ok"] is True
    assert data2["status"] == "COMPLETED"
    assert data2["resumed_from"] == run_id
    # step1_prepare НЕ должен был выполняться повторно (пропущен по чекпоинту)!
    assert step_counts == {"step1": 1, "step2": 2, "step3": 1}
    host_results = data2["results"]["local"]
    step1_res = next(r for r in host_results if r["task_name"] == "step1_prepare")
    assert step1_res["status"] == "skipped"
    assert step1_res["skip_reason"] == "checkpoint_completed"


async def test_mcp_flow_registry_loads_from_python_file(
    tmp_path: Path,
) -> None:
    """MCPFlowRegistry должен загружать сценарии Flow из .py файла и спецификации file.py:attr."""
    flow_file = tmp_path / "custom_flows.py"
    flow_file.write_text(
        "from uniconn.orchestration import Flow, task\n\n"
        "@task(name='ping_step', tags=['safe'])\n"
        "async def ping_step(conn, label: str = 'ok'):\n"
        "    return await conn.run(f'echo {label}')\n\n"
        "health_flow = Flow(name='fleet_health', tasks=[ping_step], description='Check fleet health')\n",
        encoding="utf-8",
    )

    flow_reg = MCPFlowRegistry.from_sources(specs=[str(flow_file)])
    flows = flow_reg.list_flows()
    assert len(flows) == 1
    assert flows[0].name == "fleet_health"

    # Загрузка через явную спецификацию file.py:attr
    flow_reg_attr = MCPFlowRegistry.from_sources(specs=[f"{flow_file}:health_flow"])
    flows_attr = flow_reg_attr.list_flows()
    assert len(flows_attr) == 1
    assert flows_attr[0].name == "fleet_health"


async def test_annotated_types_tag_filtered_validation_and_checkpoint_outputs(
    tmp_path: Path,
) -> None:
    """Проверка typing.Annotated, валидации по активным тегам, expose_as_tool=False и восстановления return_value."""

    @task(name="preflight_step", tags=["preflight", "safe"])
    async def preflight_step(
        conn: Connection,
        workers: Annotated[int, "Worker pool concurrency"] = 4,
    ) -> dict[str, Any]:
        return {"artifact_id": f"art-{workers}", "workers": workers}

    @task(name="deploy_step", depends_on=[preflight_step], tags=["deploy"])
    async def deploy_step(
        conn: Connection,
        ctx: FlowContext,
        version: Annotated[str, Field(description="Target release version")],
    ) -> str:
        upstream = ctx.get_result("preflight_step")
        art_id = upstream["artifact_id"] if isinstance(upstream, dict) else "missing"
        return f"deployed:{version}:{art_id}"

    flow = Flow(name="annotated_pipeline", tasks=[deploy_step], risk_tier="safe")

    # 1. typing.Annotated распаковывается в корректные JSON Schema типы и описания
    props, req = FlowSchemaGenerator.extract_user_parameters(flow)
    assert props["workers"]["type"] == "integer"
    assert props["workers"]["description"] == "Worker pool concurrency"
    assert props["workers"]["default"] == 4
    assert props["version"]["type"] == "string"
    assert props["version"]["description"] == "Target release version"
    assert req == ["version"]

    # 2. При фильтрации tags=['preflight'] параметр 'version' из отфильтрованной задачи deploy_step не требуется
    vars_preflight = FlowSchemaGenerator.extract_and_validate_vars(
        flow,
        {"tags": ["preflight"]},
    )
    assert vars_preflight == {"workers": 4}

    # Без фильтра тегов отсутствие 'version' вызывает ValueError
    with pytest.raises(ValueError, match="version"):
        FlowSchemaGenerator.extract_and_validate_vars(flow, {})

    # 3. При возобновлении с чекпоинта (checkpoint_outputs_by_host) ctx.get_result() возвращает сохранённый результат
    async with Connection.from_uri("local://") as conn:
        resumed_report = await flow.run(
            conn,
            vars={"version": "v2.0.0"},
            completed_tasks_by_host={"localhost": ["preflight_step"]},
            checkpoint_outputs_by_host={
                "localhost": {"preflight_step": {"artifact_id": "art-from-cp", "workers": 8}}
            },
            run_id="run_test_cp",
            resumed_from="run_prev_cp",
        )
    assert resumed_report.ok is True
    host_res = resumed_report.results["localhost"]
    deploy_res = next(r for r in host_res if r.task_name == "deploy_step")
    assert deploy_res.return_value == "deployed:v2.0.0:art-from-cp"

    # 4. expose_as_tool=False скрывает сценарий из MCPFlowRegistry
    hidden_flow = Flow(
        name="internal_only",
        tasks=[preflight_step],
        expose_as_tool=False,
    )
    reg = MCPFlowRegistry(flows=[flow, hidden_flow])
    assert [f.name for f in reg.list_flows()] == ["annotated_pipeline"]
    with pytest.raises(KeyError):
        reg.get_flow("internal_only")
    with pytest.raises(KeyError):
        reg.get_flow("flow_internal_only")


# ---------------------------------------------------------------------------
# 5. Интеграция FleetChangePlan в MCP (live_plan и HITL propose_action + plan_hash)
# ---------------------------------------------------------------------------


async def test_mcp_inspect_flow_live_plan_and_propose_action_with_plan_hash_binding(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """uniconn_inspect_flow(live_plan=True) и uniconn_propose_action прикладывают реальный diff и plan_hash."""
    cfg_file = tmp_path / "service.conf"
    cfg_file.write_text("WORKERS=2\n", encoding="utf-8", newline="\n")

    @task(name="update_cfg", tags=["deploy", "mutating"])
    async def update_cfg(conn: Connection, workers: int = 4) -> Any:
        return await conn.state.ensure_file(
            str(cfg_file),
            content=f"WORKERS={workers}\n",
        )

    deploy_flow = Flow(
        name="service_tune",
        tasks=[update_cfg],
        risk_tier="medium",
    )

    policy = MCPSecurityPolicy(
        allow_write=True,
        hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "approvals_plan.json")),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(
        registry=registry,
        flows=[deploy_flow],
    )

    # 1. Статический uniconn_inspect_flow (live_plan=False по умолчанию) не трогает хост
    resp_static = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "uniconn_inspect_flow",
                "arguments": {"flow_name": "service_tune", "targets": ["local"]},
            },
        }
    )
    assert isinstance(resp_static, dict)
    data_static = json.loads(resp_static["result"]["content"][0]["text"])
    assert "fleet_plan" not in data_static

    # 2. Живой uniconn_inspect_flow(live_plan=True) возвращает реальный FleetChangePlan + unified diff
    resp_live = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "uniconn_inspect_flow",
                "arguments": {
                    "flow_name": "service_tune",
                    "targets": ["local"],
                    "vars": {"workers": 8},
                    "live_plan": True,
                },
            },
        }
    )
    assert isinstance(resp_live, dict)
    data_live = json.loads(resp_live["result"]["content"][0]["text"])
    live_plan = data_live["fleet_plan"]
    assert live_plan["ok"] is True
    assert live_plan["has_drift"] is True
    assert live_plan["changed_count"] == 1
    assert len(live_plan["plan_hash"]) == 64
    assert data_live["plan_hash"] == live_plan["plan_hash"]
    assert "-WORKERS=2" in live_plan["diff"]
    assert "+WORKERS=8" in live_plan["diff"]
    # Файл не изменился!
    assert cfg_file.read_text(encoding="utf-8") == "WORKERS=2\n"

    # 3. uniconn_propose_action для Flow автоматически собирает live_plan, diff и привязывает plan_hash в HMAC
    resp_prop = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "uniconn_propose_action",
                "arguments": {
                    "tool_name": "uniconn_run_flow",
                    "flow_name": "service_tune",
                    "targets": ["local"],
                    "vars": {"workers": 8},
                },
            },
        }
    )
    assert isinstance(resp_prop, dict)
    prop_data = json.loads(resp_prop["result"]["content"][0]["text"])
    approval = prop_data["approval"]
    assert approval["status"] == "PENDING"
    approval_id = approval["approval_id"]
    plan_hash = prop_data["plan_hash"]
    assert plan_hash == live_plan["plan_hash"]
    assert "+WORKERS=8" in approval["diff"]
    assert prop_data["fleet_plan"]["has_drift"] is True

    # Одобряем запрос
    assert server.approval_manager is not None
    await server.approval_manager.approve(approval_id, decided_by="sre-lead")

    # 4. Попытка запуска с подменённым plan_hash отклоняется (HMAC mismatch)
    resp_tampered = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run_flow",
                "arguments": {
                    "flow_name": "service_tune",
                    "targets": ["local"],
                    "vars": {"workers": 8},
                    "approval_id": approval_id,
                    "plan_hash": "0" * 64,
                },
            },
        }
    )
    assert isinstance(resp_tampered, dict)
    assert resp_tampered["result"].get("isError") is True
    assert "tamper" in resp_tampered["result"]["content"][0]["text"].lower() or (
        "mismatch" in resp_tampered["result"]["content"][0]["text"].lower()
    )
    assert cfg_file.read_text(encoding="utf-8") == "WORKERS=2\n"

    # 5. Запуск с подлинным plan_hash проходит проверку HMAC и применяет изменения
    resp_exec = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run_flow",
                "arguments": {
                    "flow_name": "service_tune",
                    "targets": ["local"],
                    "vars": {"workers": 8},
                    "approval_id": approval_id,
                    "plan_hash": plan_hash,
                },
            },
        }
    )
    assert isinstance(resp_exec, dict)
    exec_data = json.loads(resp_exec["result"]["content"][0]["text"])
    assert exec_data["ok"] is True
    assert cfg_file.read_text(encoding="utf-8") == "WORKERS=8\n"


async def test_mcp_propose_action_graceful_fallback_when_live_plan_fails(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """При ошибке live-плана в uniconn_propose_action (напр. сбой задачи) создаётся approval со static preview."""

    @task(name="failing_step", tags=["deploy"])
    async def failing_step(conn: Connection) -> None:
        raise RuntimeError("remote host timeout")

    flaky_flow = Flow(name="flaky_deploy", tasks=[failing_step], risk_tier="high")
    policy = MCPSecurityPolicy(
        allow_write=True,
        hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "approvals_fallback.json")),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(
        registry=registry,
        flows=[flaky_flow],
    )

    resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "uniconn_propose_action",
                "arguments": {
                    "tool_name": "uniconn_run_flow",
                    "flow_name": "flaky_deploy",
                    "targets": ["local"],
                },
            },
        }
    )
    assert isinstance(resp, dict)
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["approval"]["status"] == "PENDING"
    assert "plan_preview" in payload
    assert payload["fleet_plan"]["ok"] is False
    assert "remote host timeout" in str(payload["fleet_plan"]["host_errors"])


async def test_mcp_run_flow_enforces_cached_plan_drift_protection(
    tmp_path: Path, mcp_server_factory: Callable[..., MCPServer]
) -> None:
    """uniconn_run_flow с одобренным plan_hash ловит внешний дрейф до мутации хоста."""
    cfg_file = tmp_path / "drift_guard.conf"
    cfg_file.write_text("WORKERS=2\n", encoding="utf-8", newline="\n")

    @task(name="write_workers", tags=["deploy", "mutating"])
    async def write_workers(conn: Connection, workers: int = 4) -> Any:
        return await conn.state.ensure_file(str(cfg_file), content=f"WORKERS={workers}\n")

    deploy_flow = Flow(name="drift_guarded_flow", tasks=[write_workers], risk_tier="medium")
    policy = MCPSecurityPolicy(
        allow_write=True,
        hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "approvals_drift.json")),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(registry=registry, flows=[deploy_flow])

    # 1. Предлагаем действие (создаётся и кэшируется live FleetChangePlan)
    resp_prop = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "uniconn_propose_action",
                "arguments": {
                    "tool_name": "uniconn_run_flow",
                    "flow_name": "drift_guarded_flow",
                    "targets": ["local"],
                    "vars": {"workers": 8},
                },
            },
        }
    )
    assert isinstance(resp_prop, dict)
    prop_data = json.loads(resp_prop["result"]["content"][0]["text"])
    approval_id = prop_data["approval"]["approval_id"]
    plan_hash = prop_data["plan_hash"]
    assert server.approval_manager is not None
    await server.approval_manager.approve(approval_id, decided_by="sre-lead")

    # 2. Внешний дрейф на хосте между propose_action и run_flow
    cfg_file.write_text("WORKERS=HOTFIX\n", encoding="utf-8", newline="\n")

    # 3. Запуск одобренного Flow должен остановить мутацию с StateDriftError
    resp_exec = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run_flow",
                "arguments": {
                    "flow_name": "drift_guarded_flow",
                    "targets": ["local"],
                    "vars": {"workers": 8},
                    "approval_id": approval_id,
                    "plan_hash": plan_hash,
                },
            },
        }
    )
    assert isinstance(resp_exec, dict)
    exec_data = json.loads(resp_exec["result"]["content"][0]["text"])
    assert exec_data["ok"] is False
    assert cfg_file.read_text(encoding="utf-8") == "WORKERS=HOTFIX\n"
    assert "drift" in json.dumps(exec_data).lower()


def test_role_is_reserved_mcp_flow_argument() -> None:
    """role зарезервирован в MCP flow arguments и не может быть перезаписан клиентом."""
    assert "role" in _RESERVED_MCP_FLOW_ARGS


@pytest.mark.asyncio
async def test_shell_command_starting_with_flow_is_not_bypassed() -> None:
    """Команда с префиксом 'flow:' по-прежнему проходит полный AST-разбор в _evaluate_policy_gate."""
    entry = MCPHostEntry(name="local", uri="local://", masked_uri="local://", transport="local", host="localhost")
    registry = MCPHostRegistry(entries=(entry,))
    server = MCPServer(registry=registry)
    try:
        auth_ctx, _ = await server._evaluate_policy_gate(
            entry=entry,
            tool_name="uniconn_run",
            action_type="command_execution",
            risk_tier=ActionRiskTier.TIER_2_DESTRUCTIVE,
            risk_reasons=("test",),
            command="flow:echo; rm -rf /",
            sudo=False,
            enforce_deny=False,
        )
        assert "rm" in (auth_ctx.action.ast.get("executables") or ())
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_dry_run_flow_still_enforces_policy_deny() -> None:
    """dry_run=True при запуске Flow в MCPServer всё равно соблюдает DENY-политики."""
    entry = MCPHostEntry(
        name="prod-01",
        uri="local://",
        masked_uri="local://",
        transport="local",
        host="localhost",
        groups=("prod",),
    )
    registry = MCPHostRegistry(entries=(entry,))
    deny_rule = DeclarativePolicyRule.from_dict(
        {
            "id": "deny-prod-flow",
            "decision": "DENY",
            "when": {"resource.environment": "prod"},
        }
    )
    engine = EmbeddedPolicyEngine(declarative_rules=[deny_rule])
    server = MCPServer(registry=registry, policy_engine=engine)
    try:
        @task
        async def step1(conn: Any) -> str:
            _ = conn
            return "ok"

        flow = Flow(name="deploy_prod", tasks=[step1])

        with pytest.raises(PolicyViolationError):
            await server._execute_flow_by_object(
                flow,
                tool_name="flow_deploy_prod",
                arguments={"target": "prod-01", "dry_run": True},
            )
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_mixed_safe_and_untagged_flow_requires_approval(tmp_path: Path) -> None:
    """Flow mixing a read-only tagged task with an untagged task still requires HITL approval."""
    from uniconn.mcp._flow_checkpoints import FlowRiskEvaluator
    from uniconn.security.models import HITLPolicy

    @task(tags=["read_only"])
    async def inspect(conn: Any) -> str:
        _ = conn
        return "ok"

    @task
    async def mutate(conn: Any) -> str:
        _ = conn
        return "ok"

    entry = MCPHostEntry(
        name="prod-01",
        uri="local://",
        masked_uri="local://",
        transport="local",
        host="localhost",
        groups=("prod",),
    )
    flow = Flow(name="mixed_flow", tasks=[inspect, mutate])
    assessment, _ = FlowRiskEvaluator.evaluate(
        flow,
        entries=[entry],
        vars={},
        tags=None,
        mode="barrier",
        dry_run=False,
        policy=HITLPolicy(enabled=True, store_path=str(tmp_path / "approvals.json")),
    )
    assert assessment.requires_approval is True


@pytest.mark.asyncio
async def test_evicted_plan_hash_preserves_valid_approval(
    tmp_path: Path,
    mcp_server_factory: Any,
) -> None:
    """When a valid approved plan_hash is missing from cache, ValueError is raised without consuming approval_id."""
    from uniconn.security.models import ApprovalStatus

    cfg_file = tmp_path / "evict.cfg"
    cfg_file.write_text("WORKERS=2\n", encoding="utf-8")

    @task
    async def tune(conn: Any, workers: int = 2) -> str:
        res = await conn.state.ensure_file(str(cfg_file), content=f"WORKERS={workers}\n")
        return res.status

    flow = Flow(name="evict_tune", tasks=[tune], risk_tier="medium")
    policy = MCPSecurityPolicy(
        allow_write=True,
        hitl=HITLPolicy(enabled=True, store_path=str(tmp_path / "approvals_evict.json")),
    )
    registry = MCPHostRegistry.from_sources(include_local=True, policy=policy)
    server = mcp_server_factory(
        registry=registry,
        flows=[flow],
    )
    prop_resp = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "uniconn_propose_action",
                "arguments": {
                    "tool_name": "uniconn_run_flow",
                    "flow_name": "evict_tune",
                    "targets": ["local"],
                    "vars": {"workers": 6},
                },
            },
        }
    )
    assert isinstance(prop_resp, dict)
    prop_data = json.loads(prop_resp["result"]["content"][0]["text"])
    approval_id = prop_data["approval"]["approval_id"]
    plan_hash = prop_data["plan_hash"]
    assert server.approval_manager is not None
    await server.approval_manager.approve(approval_id, decided_by="sre")

    # Simulate cache eviction
    server._fleet_plan_cache.clear()

    resp_evicted = await server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "uniconn_run_flow",
                "arguments": {
                    "flow_name": "evict_tune",
                    "targets": ["local"],
                    "vars": {"workers": 6},
                    "approval_id": approval_id,
                    "plan_hash": plan_hash,
                },
            },
        }
    )
    assert isinstance(resp_evicted, dict)
    assert resp_evicted["result"].get("isError") is True
    assert "missing or expired" in resp_evicted["result"]["content"][0]["text"].lower()

    req = await server.approval_manager.get_request(approval_id)
    assert req.status == ApprovalStatus.APPROVED


def test_flow_schema_enum_literal_optional_and_dataclass_instance() -> None:
    """FlowSchemaGenerator корректно маппит IntEnum, смешанный Literal, forward-ref без false-optional и dataclass-экземпляр."""
    import dataclasses
    import enum
    from typing import Literal

    from uniconn.mcp._flow_schema import _is_optional_annotation, _python_type_to_json_schema

    class Priority(enum.IntEnum):
        LOW = 1
        HIGH = 2

    class Mode(enum.StrEnum):
        FAST = "fast"
        SAFE = "safe"

    assert _python_type_to_json_schema(Priority) == {"enum": [1, 2], "type": "integer"}
    assert _python_type_to_json_schema(Mode) == {"enum": ["fast", "safe"], "type": "string"}
    assert _python_type_to_json_schema(Literal["a", 1]) == {"enum": ["a", 1]}
    assert _is_optional_annotation("NoneStrategy") is False
    assert _is_optional_annotation("str | None") is True

    @dataclasses.dataclass
    class _Params:
        env: str
        retries: int = 1

    @task(name="noop")
    async def noop(conn: Connection) -> str:
        return "ok"

    flow = Flow(name="dc_inst_flow", tasks=[noop], params_model=_Params(env="prod"))
    merged = FlowSchemaGenerator.extract_and_validate_vars(flow, {"env": "staging"})
    assert merged["env"] == "staging"
    assert merged["retries"] == 1


def test_mcp_flow_registry_clears_stale_tool_name_on_reregister() -> None:
    """Повторная регистрация Flow с expose_as_tool=False удаляет старое имя из _flows_by_tool."""
    from uniconn.mcp.flows import MCPFlowRegistry

    @task(name="t1")
    async def t1(conn: Connection) -> str:
        return "ok"

    reg = MCPFlowRegistry()
    f1 = Flow(name="my_flow", tasks=[t1], expose_as_tool=True)
    reg.register(f1, tool_name="custom_flow_tool")
    assert "custom_flow_tool" in reg._flows_by_tool

    f2 = Flow(name="my_flow", tasks=[t1], expose_as_tool=False)
    reg.register(f2)
    assert "custom_flow_tool" not in reg._flows_by_tool
    assert reg.list_flows() == []




