# tests/unit/pools/test_fleet_diagnostic.py
"""Тесты групповой диагностики (ConnectionPool.diagnostic_session / SyncConnectionPool.diagnostic_session)."""

from __future__ import annotations

import json
import tarfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

from tests.helpers import make_result
from uniconn import Connection, ConnectionPool, PingResult
from uniconn.background import DiagnosticConfig
from uniconn.config.models import ConnectionConfig


async def test_pool_diagnostic_session_multi_host_and_partial_failure(tmp_path: Path) -> None:
    """``ConnectionPool.diagnostic_session()`` изолирует хосты, собирает единый архив и терпит сбой одного узла."""
    good1 = Connection.from_config(ConnectionConfig(host="node-1", transport="local"))
    good1.run = AsyncMock(return_value=make_result("fru ok\n"))  # type: ignore[method-assign]
    good1.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="node-1", alive=True, latency_ms=1.0, transport="local")
    )

    good2 = Connection.from_config(ConnectionConfig(host="node-2", transport="local"))
    good2.run = AsyncMock(return_value=make_result("dmi ok\n"))  # type: ignore[method-assign]
    good2.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="node-2", alive=True, latency_ms=1.5, transport="local")
    )

    broken = MagicMock(spec=Connection)
    broken.config = good1.config.model_copy(update={"host": "node-dead"})
    broken.transport = MagicMock(is_connected=False)
    broken.__aenter__ = AsyncMock(side_effect=OSError("unreachable"))
    broken.close = AsyncMock()

    pool = ConnectionPool([good1, good2, broken], max_concurrent=4)
    pool._target_keys = ["node-1", "node-2", "node-dead"]

    arch = tmp_path / "fleet.tar.gz"
    cfg = DiagnosticConfig(
        local_dir=tmp_path / "fleet_ws",
        archive_path=str(arch),
        archive_format="tar.gz",
        write_archive_sha256=True,
        fsync_realtime=False,
        gather_pre_facts=False,
        gather_post_facts=True,
        static_logs={"fru": "ipmitool fru"},
    )

    async with pool.diagnostic_session(config=cfg) as fleet:
        assert "node-1" in fleet.sessions
        assert "node-2" in fleet.sessions
        assert "node-dead" in fleet.connect_errors
        await fleet.snapshot("mid")

    assert arch.exists()
    assert fleet.result is not None
    assert fleet.result.status == "partial"
    assert fleet.result.all_survived is False
    assert fleet.result.archive_sha256 is not None
    assert "node-1" in fleet.results and "node-2" in fleet.results

    manifest_file = fleet.fleet_dir / "fleet_manifest.json"
    assert manifest_file.exists()
    data = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert "node-dead" in data["connect_errors"]
    assert "node-1" in data["hosts"]

    with tarfile.open(arch, "r:gz") as tf:
        names = tf.getnames()
    assert any("fleet_manifest.json" in n for n in names)
    assert any("node-1/static/pre/fru.log" in n for n in names)
    assert any("node-2/static/pre/fru.log" in n for n in names)


def test_sync_pool_diagnostic_session_and_request_stop(tmp_path: Path) -> None:
    """``SyncConnectionPool.diagnostic_session()`` поддерживает синхронный жизненный цикл и ``wait_until_stopped``."""
    c1 = Connection.from_config(ConnectionConfig(host="sync-1", transport="local"))
    c1.run = AsyncMock(return_value=make_result("sync out\n"))  # type: ignore[method-assign]
    c1.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="sync-1", alive=True, latency_ms=1.0, transport="local")
    )

    sync_pool = ConnectionPool([c1]).to_sync()
    cfg = DiagnosticConfig(
        local_dir=tmp_path / "sync_fleet",
        archive_format="zip",
        fsync_realtime=False,
        gather_pre_facts=False,
        gather_post_facts=False,
        static_logs={"ver": "uname -a"},
    )
    with sync_pool.diagnostic_session(config=cfg) as fleet:
        snap = fleet.snapshot("before_stop")
        assert len(snap) == 1
        fleet.request_stop("done")
        assert fleet.wait_until_stopped(timeout=1.0) is True
        assert fleet.stop_reason == "done"

    assert fleet.result is not None
    assert fleet.archive_path is not None and fleet.archive_path.exists()
    assert fleet.result.status == "aborted"
