# tests/unit/architecture/test_extended_benchmarks.py
"""Smoke-тесты расширенного набора бенчмарков benchmarks/extended_bench.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks.extended_bench import (
    bench_ast_parser,
    bench_cold_import,
    bench_connection_pool_fanout,
    bench_directory_synchronizer_scale,
    bench_log_pipeline_throughput,
    bench_mcp_server_latency,
    bench_python_worker_vs_fork,
    bench_ssh_session_pool_multiplexing,
    render_extended_table,
)
from benchmarks.overhead_bench import main as overhead_main


def test_cold_import_and_ast_benchmarks(tmp_path: Path) -> None:
    """Холодный импорт и CommandASTParser бенчмарки возвращают валидные метрики."""
    ci_res = bench_cold_import(iterations=1, sla_ms=5000.0)
    assert ci_res.name == "ColdImport"
    assert ci_res.wall_ms > 0.0
    assert ci_res.passed_sla is True

    ast_res = bench_ast_parser(iterations=10)
    by_name = {r.name: r for r in ast_res}
    assert "AST(builtin,typical)" in by_name
    assert "backend=builtin" in by_name["AST(builtin,typical)"].detail
    assert "AST(builtin,heavy120)" in by_name
    assert "nodes=120" in by_name["AST(builtin,heavy120)"].detail
    if "AST(tree-sitter,typical)" in by_name:
        assert "backend=tree-sitter-bash" in by_name["AST(tree-sitter,typical)"].detail
        assert "nodes=120" in by_name["AST(tree-sitter,heavy120)"].detail
    table = render_extended_table([ci_res, *ast_res])
    assert "ColdImport" in table

    out_json = tmp_path / "cold.json"
    rc = overhead_main(["--cold-import", "--threshold-cold-import-ms", "5000", "--json", str(out_json), "--quiet"])
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["all_passed"] is True
    assert payload["results"][0]["name"] == "ColdImport"


@pytest.mark.asyncio
async def test_extended_async_benchmarks_smoke() -> None:
    """Все асинхронные расширенные бенчмарки отрабатывают на малых размерах без ошибок и RuntimeWarning."""
    sync_res = await bench_directory_synchronizer_scale(file_count=20, iterations=1, with_excluded_noise=True)
    assert sync_res.wall_ms > 0.0
    assert sync_res.throughput is not None and sync_res.throughput > 0.0

    pool_res = await bench_connection_pool_fanout(host_counts=(5, 10), max_concurrent=5)
    assert [r.name for r in pool_res] == ["PoolFanOut(5)", "PoolFanOut(10)"]
    assert all(r.peak_mem_mb is not None for r in pool_res)

    worker_res = await bench_python_worker_vs_fork(calls=3)
    assert len(worker_res) == 2
    assert all(r.wall_ms > 0.0 for r in worker_res)

    log_res = await bench_log_pipeline_throughput(total_lines=200, chunk_size=50)
    assert log_res.throughput is not None and log_res.throughput > 0.0
    assert log_res.peak_mem_mb is not None

    mcp_res = await bench_mcp_server_latency(iterations=5, batch_size=3)
    assert [r.name for r in mcp_res] == ["MCP(single)", "MCP(batch=3)"]

    ssh_res = await bench_ssh_session_pool_multiplexing(commands=3)
    assert len(ssh_res) >= 1
