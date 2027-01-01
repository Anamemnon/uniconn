# benchmarks/extended_bench.py
"""Расширенный набор бенчмарков uniconn (раздел 3.4 плана).

Покрывает 8 сценариев для измерения ДО дальнейших оптимизаций:
1. Cold import (`import uniconn`) в чистом процессе Python (SLA < 50 мс).
2. `DirectorySynchronizer` на 1 000–5 000 файлах (включая шум `.git`, `node_modules`, `*.pyc`).
3. `ConnectionPool` fan-out на 10 / 100 / 500 mock-хостах (wall time + пиковая память `tracemalloc`).
4. `RemotePythonWorker` (холодный старт + 100 RPC) против `conn.run("python -c ...")`.
5. `CommandASTParser` (`builtin` vs `tree_sitter` при наличии) на типичных и длинных командах.
6. `LogPipeline` (`LocalFileHandler` + `PatternTriggerHandler`): throughput и рост памяти на 10k строк.
7. `MCPServer` JSON-RPC latency (одиночный `tools/call` и batch).
8. `SSHSessionPool` multiplexing throughput против подключения на каждую команду (`MockSSHServer`).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import platform
import shlex
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from uniconn import Connection, ConnectionConfig, ConnectionPool, Result, __version__
from uniconn.background._log_handlers import LocalFileHandler
from uniconn.background._log_pipeline import LogPipeline, LogWatchRule, PatternTriggerHandler
from uniconn.mcp.registry import MCPHostRegistry
from uniconn.mcp.server import MCPServer
from uniconn.security.ast_parser import (
    ASTBackendOption,
    CommandASTParser,
    is_treesitter_available,
)
from uniconn.services.files import DirectorySynchronizer

COLD_IMPORT_SLA_MS = 50.0


@dataclass(slots=True)
class ExtendedBenchResult:
    """Результат одного расширенного бенчмарка."""

    name: str
    detail: str
    wall_ms: float
    p95_ms: float | None = None
    throughput: float | None = None
    throughput_unit: str = "ops/s"
    peak_mem_mb: float | None = None
    sla_ms: float | None = None
    passed_sla: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Преобразовать результат в сериализуемый словарь."""
        return asdict(self)


def _p95_ms(latencies_ns: list[int]) -> float:
    if not latencies_ns:
        return 0.0
    ordered = sorted(latencies_ns)
    idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx] / 1_000_000.0, 3)


@contextmanager
def _track_memory_mb() -> Iterator[dict[str, float]]:
    """Безопасно измерить пик и прирост памяти через ``tracemalloc`` (не сбивая внешний трекер)."""
    stats: dict[str, float] = {"peak_mb": 0.0, "net_mb": 0.0}
    was_tracing = tracemalloc.is_tracing()
    if was_tracing:
        tracemalloc.reset_peak()
        before_bytes, _ = tracemalloc.get_traced_memory()
    else:
        tracemalloc.start()
        before_bytes = 0
    try:
        yield stats
    finally:
        after_bytes, peak_bytes = tracemalloc.get_traced_memory()
        if not was_tracing:
            tracemalloc.stop()
        stats["peak_mb"] = round(peak_bytes / (1024 * 1024), 3)
        stats["net_mb"] = round(max(0, after_bytes - before_bytes) / (1024 * 1024), 3)


def bench_cold_import(
    iterations: int = 5,
    *,
    sla_ms: float = COLD_IMPORT_SLA_MS,
) -> ExtendedBenchResult:
    """Измерить время холодного `import uniconn` в чистых подпроцессах Python."""
    probe = "import time; t0 = time.perf_counter_ns(); import uniconn; print(time.perf_counter_ns() - t0)"
    samples_ns: list[int] = []
    for _ in range(max(1, iterations)):
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        samples_ns.append(int(proc.stdout.strip().splitlines()[-1]))
    avg_ms = (sum(samples_ns) / len(samples_ns)) / 1_000_000.0
    p95_val = _p95_ms(samples_ns)
    return ExtendedBenchResult(
        name="ColdImport",
        detail=f"{len(samples_ns)} fresh subprocesses",
        wall_ms=round(avg_ms, 2),
        p95_ms=p95_val,
        sla_ms=sla_ms,
        passed_sla=p95_val <= sla_ms,
    )


def _populate_sync_tree(root: Path, file_count: int, *, with_excluded_noise: bool) -> None:
    """Создать дерево из ``file_count`` файлов (и опционально исключённых каталогов/файлов)."""
    dirs_count = max(1, min(50, file_count // 20))
    for i in range(file_count):
        sub = root / f"pkg_{i % dirs_count}"
        sub.mkdir(exist_ok=True)
        (sub / f"mod_{i}.py").write_text(f"VAL = {i}\n", encoding="utf-8")
    if with_excluded_noise:
        for noise_dir in (".git", "node_modules"):
            d = root / noise_dir
            d.mkdir(exist_ok=True)
            for j in range(100):
                (d / f"junk_{j}.dat").write_text("x\n", encoding="utf-8")
        for j in range(50):
            (root / f"cache_{j}.pyc").write_bytes(b"\x00\x01")


async def bench_directory_synchronizer_scale(
    file_count: int = 1000,
    *,
    iterations: int = 3,
    with_excluded_noise: bool = True,
) -> ExtendedBenchResult:
    """Измерить `DirectorySynchronizer` (dry_run) на большом дереве файлов."""
    excludes = ["*.pyc", ".git", "node_modules"] if with_excluded_noise else []
    with tempfile.TemporaryDirectory(prefix="uniconn_ext_sync_") as src_dir:
        _populate_sync_tree(Path(src_dir), file_count, with_excluded_noise=with_excluded_noise)
        conn = Connection.from_uri("local://localhost")
        try:
            synchronizer = DirectorySynchronizer(conn)
            await synchronizer.sync(
                local_dir=src_dir,
                remote_dir="/tmp/uniconn_ext_dst",
                dry_run=True,
                exclude=excludes,
            )
            samples_ns: list[int] = []
            for _ in range(max(1, iterations)):
                t0 = time.perf_counter_ns()
                await synchronizer.sync(
                    local_dir=src_dir,
                    remote_dir="/tmp/uniconn_ext_dst",
                    dry_run=True,
                    exclude=excludes,
                )
                samples_ns.append(time.perf_counter_ns() - t0)
        finally:
            await conn.close()
    avg_ms = (sum(samples_ns) / len(samples_ns)) / 1_000_000.0
    label = "noise" if with_excluded_noise else "clean"
    files_per_sec = (file_count / (avg_ms / 1000.0)) if avg_ms > 0 else 0.0
    return ExtendedBenchResult(
        name=f"DirSync({file_count},{label})",
        detail=f"{len(samples_ns)} iters, excludes={bool(excludes)}",
        wall_ms=round(avg_ms, 2),
        p95_ms=_p95_ms(samples_ns),
        throughput=round(files_per_sec, 1),
        throughput_unit="files/s",
    )


class _FastMockTransport:
    """Минимальный async-транспорт в памяти для замера чистого overhead `ConnectionPool`."""

    name = "mock"

    def __init__(self, config: ConnectionConfig) -> None:
        self.config = config
        self._connected = False

    @property
    def is_connected(self) -> bool:
        return self._connected

    async def connect(self) -> None:
        self._connected = True

    async def disconnect(self) -> None:
        self._connected = False

    async def run(self, command: str, timeout: float | None = None, **kwargs: Any) -> Result:
        _ = (timeout, kwargs)
        return Result(exit_code=0, stdout="ok\n", stderr="", duration=0.0, command=command, host=self.config.host)


async def bench_connection_pool_fanout(
    host_counts: tuple[int, ...] = (10, 100, 500),
    *,
    max_concurrent: int = 50,
) -> list[ExtendedBenchResult]:
    """Измерить wall time и пиковую память `ConnectionPool` fan-out на 10/100/500 mock-хостах."""
    results: list[ExtendedBenchResult] = []
    for count in host_counts:
        conns = [
            Connection(
                _FastMockTransport(ConnectionConfig(transport="local", host=f"host-{i}")),  # type: ignore[arg-type]
                ConnectionConfig(transport="local", host=f"host-{i}"),
            )
            for i in range(count)
        ]
        pool = ConnectionPool(conns, max_concurrent=min(max_concurrent, count))
        with _track_memory_mb() as mem:
            t0 = time.perf_counter_ns()
            try:
                out = await pool.run("echo ok")
            finally:
                elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        await pool.close()
        if len(out) != count:
            raise RuntimeError(f"Expected {count} pool results, got {len(out)}")
        hosts_per_s = (count / (elapsed_ms / 1000.0)) if elapsed_ms > 0 else 0.0
        results.append(
            ExtendedBenchResult(
                name=f"PoolFanOut({count})",
                detail=f"max_concurrent={min(max_concurrent, count)}, net={mem['net_mb']:.3f}MB",
                wall_ms=round(elapsed_ms, 2),
                throughput=round(hosts_per_s, 1),
                throughput_unit="hosts/s",
                peak_mem_mb=mem["peak_mb"],
            )
        )
    return results


async def bench_python_worker_vs_fork(calls: int = 100) -> list[ExtendedBenchResult]:
    """Сравнить `RemotePythonWorker` (холодный старт + N RPC) с N× `python -c` на `local://`."""
    conn = Connection.from_uri("local://localhost")

    def _add(x: int) -> int:
        return x + 1

    try:
        t0 = time.perf_counter_ns()
        for i in range(calls):
            val = await conn.run_python(_add, i)
            if val != i + 1:
                raise RuntimeError(f"Unexpected RPC result: {val!r}")
        worker_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        exe = f'"{sys.executable}"' if sys.platform == "win32" else shlex.quote(sys.executable)
        fork_cmd = f'{exe} -c "print(1+1)"'
        t1 = time.perf_counter_ns()
        for _ in range(calls):
            fork_res = await conn.run(fork_cmd)
            if not fork_res.ok:
                raise RuntimeError(f"Fork benchmark command failed: {fork_res.stderr}")
        fork_ms = (time.perf_counter_ns() - t1) / 1_000_000.0
    finally:
        await conn.close()

    speedup = (fork_ms / worker_ms) if worker_ms > 0 else 0.0
    return [
        ExtendedBenchResult(
            name=f"PythonWorker({calls})",
            detail=f"cold start + {calls} RPC ({speedup:.1f}x vs fork)",
            wall_ms=round(worker_ms, 2),
            throughput=round(calls / (worker_ms / 1000.0), 1) if worker_ms > 0 else 0.0,
            throughput_unit="rpc/s",
        ),
        ExtendedBenchResult(
            name=f"PythonFork({calls})",
            detail=f"{calls}x python -c subprocess",
            wall_ms=round(fork_ms, 2),
            throughput=round(calls / (fork_ms / 1000.0), 1) if fork_ms > 0 else 0.0,
            throughput_unit="cmd/s",
        ),
    ]


def bench_ast_parser(iterations: int = 200) -> list[ExtendedBenchResult]:
    """Измерить `CommandASTParser` (`builtin` и `tree-sitter` при наличии) на типичных и длинных командах."""
    typical_cmd = "sudo env LANG=C find /var/log -name '*.log' -mtime +7 | grep error | head -n 20"
    heavy_cmd = " && ".join(f"echo step_{i} --flag=val_{i}" for i in range(120))
    backends: list[ASTBackendOption] = ["builtin"]
    if is_treesitter_available():
        backends.append("tree-sitter")

    results: list[ExtendedBenchResult] = []
    for backend in backends:
        for label, cmd, iters, max_pipes in (
            ("typical", typical_cmd, iterations, None),
            ("heavy120", heavy_cmd, max(5, iterations // 10), 200),
        ):
            sample_ast = CommandASTParser.parse(cmd, backend=backend, max_pipeline_length=max_pipes)
            samples_ns: list[int] = []
            for _ in range(iters):
                t0 = time.perf_counter_ns()
                CommandASTParser.parse(cmd, backend=backend, max_pipeline_length=max_pipes)
                samples_ns.append(time.perf_counter_ns() - t0)
            total_ms = sum(samples_ns) / 1_000_000.0
            avg_ms = total_ms / iters
            ops_s = (iters / (total_ms / 1000.0)) if total_ms > 0 else 0.0
            results.append(
                ExtendedBenchResult(
                    name=f"AST({backend},{label})",
                    detail=f"backend={sample_ast.parser_backend}, nodes={len(sample_ast.commands)}, {len(cmd)} chars",
                    wall_ms=round(avg_ms, 3),
                    p95_ms=_p95_ms(samples_ns),
                    throughput=round(ops_s, 1),
                    throughput_unit="ops/s",
                )
            )
    return results


async def bench_log_pipeline_throughput(
    total_lines: int = 10_000,
    chunk_size: int = 200,
) -> ExtendedBenchResult:
    """Измерить throughput и пиковую память `LogPipeline` на потоке 10k строк."""
    with tempfile.TemporaryDirectory(prefix="uniconn_ext_log_") as tmp_dir:
        handler = LocalFileHandler(tmp_dir, strategy="on_complete")
        rules = [
            LogWatchRule(name="err", pattern="ERROR", severity="warning"),
            LogWatchRule(name="oom", pattern="OutOfMemory", severity="critical"),
        ]
        trigger = PatternTriggerHandler(rules=rules, host="bench-01")
        pipeline = LogPipeline([handler, trigger])

        chunks: list[list[str]] = []
        remaining = total_lines
        idx = 0
        while remaining > 0:
            size = min(chunk_size, remaining)
            chunks.append(
                [
                    f"2027-01-01T00:00:00Z INFO worker={idx + k} msg=ok\n"
                    if (idx + k) % 250 != 0
                    else f"2027-01-01T00:00:00Z ERROR worker={idx + k} code=500\n"
                    for k in range(size)
                ]
            )
            idx += size
            remaining -= size

        with _track_memory_mb() as mem:
            t0 = time.perf_counter_ns()
            try:
                for ch in chunks:
                    await pipeline.emit("sess_0", ch)
                await pipeline.finalize()
            finally:
                elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    lines_per_s = (total_lines / (elapsed_ms / 1000.0)) if elapsed_ms > 0 else 0.0
    return ExtendedBenchResult(
        name=f"LogPipeline({total_lines})",
        detail=f"chunk={chunk_size}, matches={len(trigger.matches)}, net={mem['net_mb']:.3f}MB",
        wall_ms=round(elapsed_ms, 2),
        throughput=round(lines_per_s, 1),
        throughput_unit="lines/s",
        peak_mem_mb=mem["peak_mb"],
    )


async def bench_mcp_server_latency(iterations: int = 100, batch_size: int = 10) -> list[ExtendedBenchResult]:
    """Измерить задержку `MCPServer.handle_message()` для одиночного запроса и JSON-RPC batch."""
    registry = MCPHostRegistry.from_sources(include_local=True)
    server = MCPServer(registry=registry)
    single_msg: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "uniconn_list_hosts", "arguments": {}},
    }
    batch_msg: list[dict[str, Any]] = [
        {
            "jsonrpc": "2.0",
            "id": i + 1,
            "method": "tools/call",
            "params": {"name": "uniconn_list_hosts", "arguments": {}},
        }
        for i in range(batch_size)
    ]
    try:
        warmup_resp = await server.handle_message(single_msg)
        if not isinstance(warmup_resp, dict) or "error" in warmup_resp:
            raise RuntimeError(f"MCP benchmark warmup failed: {warmup_resp!r}")
        single_ns: list[int] = []
        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            resp = await server.handle_message(single_msg)
            single_ns.append(time.perf_counter_ns() - t0)
            if not isinstance(resp, dict) or "error" in resp:
                raise RuntimeError(f"MCP benchmark call failed: {resp!r}")

        batch_iters = max(5, iterations // 5)
        batch_ns: list[int] = []
        for _ in range(batch_iters):
            t0 = time.perf_counter_ns()
            bresp = await server.handle_message(batch_msg)
            batch_ns.append(time.perf_counter_ns() - t0)
            if not isinstance(bresp, list) or len(bresp) != batch_size:
                raise RuntimeError(f"MCP batch benchmark failed: {bresp!r}")
    finally:
        await server.close()

    single_avg_ms = (sum(single_ns) / len(single_ns)) / 1_000_000.0
    batch_avg_ms = (sum(batch_ns) / len(batch_ns)) / 1_000_000.0
    return [
        ExtendedBenchResult(
            name="MCP(single)",
            detail=f"{iterations} calls",
            wall_ms=round(single_avg_ms, 3),
            p95_ms=_p95_ms(single_ns),
            throughput=round(1000.0 / single_avg_ms, 1) if single_avg_ms > 0 else 0.0,
            throughput_unit="req/s",
        ),
        ExtendedBenchResult(
            name=f"MCP(batch={batch_size})",
            detail=f"{len(batch_ns)} batches",
            wall_ms=round(batch_avg_ms, 3),
            p95_ms=_p95_ms(batch_ns),
            throughput=round((batch_size * 1000.0) / batch_avg_ms, 1) if batch_avg_ms > 0 else 0.0,
            throughput_unit="req/s",
        ),
    ]


async def bench_ssh_session_pool_multiplexing(commands: int = 40) -> list[ExtendedBenchResult]:
    """Сравнить throughput `SSHSessionPool` с новым SSH-подключением на каждую команду."""
    try:
        import asyncssh  # noqa: F401
    except ImportError:
        return [
            ExtendedBenchResult(
                name="SSHSessionPool",
                detail="skipped (asyncssh not installed)",
                wall_ms=0.0,
            )
        ]

    from uniconn.mock import MockServerConfig, MockSSHServer
    from uniconn.pool.session_pool import SSHSessionPool
    from uniconn.transports.replay.models import Cassette, RecordedExecInteraction

    cassette = Cassette(
        transport="ssh",
        host="127.0.0.1",
        interactions=[RecordedExecInteraction(command="echo ok", stdout="ok\n", exit_code=0)],
    )
    server = MockSSHServer(MockServerConfig(cassette=cassette, host="127.0.0.1", port=0))
    async with server:
        uri = f"ssh://ops:pass@127.0.0.1:{server.port}?known_hosts=no"

        # 1. Мультиплексирование через SSHSessionPool
        t0 = time.perf_counter_ns()
        async with SSHSessionPool(uri, max_sessions_per_conn=6, max_connections=1, retry_attempts=1) as pool:
            for _ in range(commands):
                pooled_res = await pool.run("echo ok")
                if not pooled_res.ok:
                    raise RuntimeError(f"SSHSessionPool benchmark command failed: {pooled_res.stderr}")
        pooled_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        # 2. Новое SSH-подключение на каждую команду
        t1 = time.perf_counter_ns()
        for _ in range(commands):
            async with Connection.from_uri(uri, retry_attempts=1) as conn:
                fresh_res = await conn.run("echo ok")
                if not fresh_res.ok:
                    raise RuntimeError(f"SSH fresh benchmark command failed: {fresh_res.stderr}")
        fresh_ms = (time.perf_counter_ns() - t1) / 1_000_000.0

    speedup = (fresh_ms / pooled_ms) if pooled_ms > 0 else 0.0
    return [
        ExtendedBenchResult(
            name=f"SSHSessionPool({commands})",
            detail=f"multiplexed ({speedup:.1f}x vs fresh)",
            wall_ms=round(pooled_ms, 2),
            throughput=round(commands / (pooled_ms / 1000.0), 1) if pooled_ms > 0 else 0.0,
            throughput_unit="cmd/s",
        ),
        ExtendedBenchResult(
            name=f"SSHFreshConnect({commands})",
            detail=f"{commands} connect+run+close",
            wall_ms=round(fresh_ms, 2),
            throughput=round(commands / (fresh_ms / 1000.0), 1) if fresh_ms > 0 else 0.0,
            throughput_unit="cmd/s",
        ),
    ]


def export_extended_json(results: list[ExtendedBenchResult], path: str | Path) -> None:
    """Экспортировать результаты расширенных бенчмарков в каноническом JSON-формате."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "timestamp": time.time(),
        "results": [r.to_dict() for r in results],
        "all_passed": all(r.passed_sla for r in results),
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def run_extended_benchmarks(
    *,
    scale_files: int = 1000,
    host_counts: tuple[int, ...] = (10, 100, 500),
    rpc_calls: int = 100,
    log_lines: int = 10_000,
    ssh_commands: int = 40,
    include_cold_import: bool = True,
    cold_import_sla_ms: float = COLD_IMPORT_SLA_MS,
) -> list[ExtendedBenchResult]:
    """Запустить весь расширенный набор бенчмарков раздела 3.4."""
    out: list[ExtendedBenchResult] = []
    if include_cold_import:
        out.append(bench_cold_import(sla_ms=cold_import_sla_ms))
    out.extend(bench_ast_parser())

    async def _run_async() -> list[ExtendedBenchResult]:
        items: list[ExtendedBenchResult] = []
        items.append(await bench_directory_synchronizer_scale(scale_files, with_excluded_noise=False))
        items.append(await bench_directory_synchronizer_scale(scale_files, with_excluded_noise=True))
        items.extend(await bench_connection_pool_fanout(host_counts))
        items.extend(await bench_python_worker_vs_fork(rpc_calls))
        items.append(await bench_log_pipeline_throughput(log_lines))
        items.extend(await bench_mcp_server_latency())
        items.extend(await bench_ssh_session_pool_multiplexing(ssh_commands))
        return items

    out.extend(asyncio.run(_run_async()))
    return out


def render_extended_table(results: list[ExtendedBenchResult]) -> str:
    """Сформировать читаемую ASCII-таблицу расширенных замеров."""
    sep = "=" * 124
    divider = "-" * 124
    header = (
        f"{'Benchmark':<26} {'Wall (ms)':>10} {'P95 (ms)':>10} {'Throughput':>16} "
        f"{'Peak MB':>9} {'SLA (ms)':>9} {'Status':>7}  {'Detail'}"
    )
    lines = [
        sep,
        f"uniconn Extended Benchmarks (v{__version__}) - Python {platform.python_version()}",
        sep,
        header,
        divider,
    ]
    for r in results:
        p95_s = f"{r.p95_ms:.2f}" if r.p95_ms is not None else "-"
        tp_s = f"{r.throughput:.1f} {r.throughput_unit}" if r.throughput is not None else "-"
        mem_s = f"{r.peak_mem_mb:.3f}" if r.peak_mem_mb is not None else "-"
        sla_s = f"{r.sla_ms:.1f}" if r.sla_ms is not None else "-"
        status_s = "PASS" if r.passed_sla else "FAIL"
        lines.append(
            f"{r.name:<26} {r.wall_ms:>10.2f} {p95_s:>10} {tp_s:>16} "
            f"{mem_s:>9} {sla_s:>9} {status_s:>7}  {r.detail}"
        )
    lines.append(sep)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI для расширенных бенчмарков."""
    parser = argparse.ArgumentParser(description="Extended performance benchmarks for uniconn (section 3.4)")
    parser.add_argument("--scale-files", type=int, default=1000, help="File count for DirSync scale bench")
    parser.add_argument("--rpc-calls", type=int, default=100, help="RPC calls for RemotePythonWorker vs fork")
    parser.add_argument("--log-lines", type=int, default=10_000, help="Line count for LogPipeline bench")
    parser.add_argument("--ssh-commands", type=int, default=40, help="Command count for SSHSessionPool bench")
    parser.add_argument(
        "--threshold-cold-import-ms",
        type=float,
        default=COLD_IMPORT_SLA_MS,
        help=f"Override P95 SLA threshold for cold `import uniconn` in ms (default: {COLD_IMPORT_SLA_MS})",
    )
    parser.add_argument("--json", metavar="PATH", type=str, default=None, help="Export results to JSON")
    parser.add_argument("--check-thresholds", action="store_true", help="Exit 1 if any SLA fails")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress ASCII table output")
    args = parser.parse_args(argv)

    results = run_extended_benchmarks(
        scale_files=max(1, args.scale_files),
        rpc_calls=max(1, args.rpc_calls),
        log_lines=max(1, args.log_lines),
        ssh_commands=max(1, args.ssh_commands),
        cold_import_sla_ms=args.threshold_cold_import_ms,
    )
    if not args.quiet:
        print(render_extended_table(results))
    if args.json:
        export_extended_json(results, args.json)
    if args.check_thresholds and any(not r.passed_sla for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
