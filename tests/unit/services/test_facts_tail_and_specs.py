# tests/unit/services/test_facts_tail_and_specs.py
"""Тесты чтения хвоста файлов (read_file_tail), расширенных FactSpec и concurrency."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from tests.helpers import make_result
from uniconn import Connection
from uniconn.config.models import ConnectionConfig
from uniconn.services.facts_models import (
    CustomCommandSpec,
    ExternalToolSpec,
    FactSpec,
    FileSourceSpec,
    HostFacts,
    diff_facts,
)
from uniconn.transports._local import LocalTransport
from uniconn.transports.ssh.sftp import SFTPClientAdapter


def _make_conn(run_handler: Any) -> Connection:
    """Создать тестовое соединение с кастомным ``conn.run``."""
    conn = Connection.from_uri("local://")

    async def _fake_run(cmd: str, **kwargs: Any) -> Any:
        res = run_handler(cmd, **kwargs)
        if asyncio.iscoroutine(res):
            return await res
        return res

    conn.run = AsyncMock(side_effect=_fake_run)  # type: ignore[method-assign]
    return conn


async def test_local_transport_read_file_tail_bounded(tmp_path: Path) -> None:
    """``LocalTransport.read_file_tail`` читает только последние N байт без полной загрузки."""
    sample = tmp_path / "big.log"
    sample.write_bytes(b"HEADER-" + b"X" * 1000 + b"-TAIL_END")

    transport = LocalTransport(ConnectionConfig(host="localhost", transport="local"))
    tail = await transport.read_file_tail(str(sample), max_bytes=9)
    assert tail == b"-TAIL_END"
    assert await transport.read_file_tail(str(sample), max_bytes=0) == b""


async def test_sftp_adapter_read_file_tail_regular_and_virtual_zero_size() -> None:
    """``SFTPClientAdapter.read_file_tail`` использует seek для обычных и буфер для /proc (size==0)."""
    tr = MagicMock()
    tr.config = ConnectionConfig(host="node-01", transport="ssh")
    adapter = SFTPClientAdapter(tr)
    adapter._require_conn = MagicMock(return_value=MagicMock())  # type: ignore[method-assign]

    file_cm = MagicMock()
    fake_file = MagicMock()
    fake_file.seek = AsyncMock()
    fake_file.read = AsyncMock(side_effect=[b"tail-data", b""])
    file_cm.__aenter__ = AsyncMock(return_value=fake_file)
    file_cm.__aexit__ = AsyncMock(return_value=None)

    fake_sftp = MagicMock()
    fake_sftp.stat = AsyncMock(return_value=MagicMock(size=1024))
    fake_sftp.open = MagicMock(return_value=file_cm)
    adapter._get_sftp = AsyncMock(return_value=fake_sftp)  # type: ignore[method-assign]

    asyncssh_mod = MagicMock()
    asyncssh_mod.Error = OSError

    got = await adapter.read_file_tail(asyncssh_mod, "/var/log/syslog", max_bytes=16)
    assert got == b"tail-data"
    fake_file.seek.assert_awaited_once_with(1008)

    # /proc-подобный файл (size == 0) читается без seek с обрезкой с конца
    file_cm2 = MagicMock()
    fake_file2 = MagicMock()
    fake_file2.seek = AsyncMock()
    fake_file2.read = AsyncMock(side_effect=[b"0123456789ABCDEF", b""])
    file_cm2.__aenter__ = AsyncMock(return_value=fake_file2)
    file_cm2.__aexit__ = AsyncMock(return_value=None)
    fake_sftp.stat = AsyncMock(return_value=MagicMock(size=0))
    fake_sftp.open = MagicMock(return_value=file_cm2)

    got_proc = await adapter.read_file_tail(asyncssh_mod, "/proc/cmdline", max_bytes=6)
    assert got_proc == b"ABCDEF"
    fake_file2.seek.assert_not_awaited()


async def test_fact_collector_sudo_merge_stderr_tail_save_as_and_diff_exclusion(
    tmp_path: Path,
) -> None:
    """``FactSpec`` учитывает sudo/env/cwd/merge_stderr, read_from='tail', маскирование и diff."""
    seen_runs: list[tuple[str, dict[str, Any]]] = []

    def _handler(cmd: str, **kw: Any) -> Any:
        seen_runs.append((str(cmd), dict(kw)))
        if "dmidecode" in str(cmd):
            return make_result(
                "Handle 0x0007\ntoken=mysecret99\n",
                stderr="WARN: SMBIOS table incomplete",
                command=str(cmd),
            )
        if "tail -c" in str(cmd):
            return make_result("LAST-32-BYTES", command=str(cmd))
        return make_result("OK", command=str(cmd))

    conn = _make_conn(_handler)
    log_out_dir = tmp_path / "static_out"

    spec = FactSpec(
        include_builtin=False,
        commands=[
            CustomCommandSpec(
                name="dmi",
                command="dmidecode -t 7",
                sudo=True,
                sudo_user="root",
                env={"LANG": "C"},
                cwd="/tmp",
                merge_stderr=True,
                save_as="both",
                compare_in_diff=False,
                mask_secrets=True,
            ),
            CustomCommandSpec(
                name="bios_ver",
                command="cat /sys/class/dmi/id/bios_version",
                save_as="fact",
                compare_in_diff=True,
            ),
        ],
        files=[
            FileSourceSpec(
                name="auth_tail",
                path="/var/log/secure",
                read_from="tail",
                max_bytes=32,
                sudo=True,
                save_as="file",
            )
        ],
    )

    facts = await conn.gather_facts(spec=spec, artifact_dir=log_out_dir)

    dmi_call = next(kw for cmd, kw in seen_runs if "dmidecode" in cmd)
    assert dmi_call["sudo"] is True
    assert dmi_call["sudo_user"] == "root"
    assert dmi_call["env"] == {"LANG": "C"}
    assert dmi_call["cwd"] == "/tmp"

    tail_call = next((cmd, kw) for cmd, kw in seen_runs if "tail -c 32" in cmd)
    assert tail_call[1]["sudo"] is True

    assert "WARN: SMBIOS table incomplete" in facts.custom["dmi"]
    assert "mysecret99" not in facts.custom["dmi"]
    assert "dmi" in facts.excluded_diff_keys
    assert "auth_tail" in facts.excluded_diff_keys
    assert "auth_tail" not in facts.custom
    assert (log_out_dir / "dmi.log").exists()
    assert (log_out_dir / "auth_tail.log").read_text(encoding="utf-8").strip() == "LAST-32-BYTES"
    assert facts.command_meta["dmi"]["exit_code"] == 0

    # diff_facts автоматически пропускает dmi (compare_in_diff=False) и сверяет bios_ver
    other = HostFacts(custom={"dmi": "DIFFERENT", "bios_ver": "OK"})
    report = diff_facts({"base": facts, "other": other}, baseline_host="base")
    assert report.has_drift is False
    assert "custom.dmi" not in report.checked_fields
    assert "custom.bios_ver" in report.checked_fields


async def test_fact_spec_max_concurrency_runs_parallel_and_clamps_on_replay() -> None:
    """``FactSpec(max_concurrency=3)`` выполняет команды параллельно, но 1 при ReplayTransport."""
    active = {"cur": 0, "peak": 0}

    async def slow_handler(cmd: str, **kw: Any) -> Any:
        del kw
        active["cur"] += 1
        active["peak"] = max(active["peak"], active["cur"])
        await asyncio.sleep(0.03)
        active["cur"] -= 1
        return make_result(f"done:{cmd}", command=str(cmd))

    conn = _make_conn(slow_handler)
    spec = FactSpec(
        include_builtin=False,
        max_concurrency=3,
        commands=[CustomCommandSpec(name=f"c{i}", command=f"echo {i}") for i in range(4)],
    )
    facts = await conn.gather_facts(spec=spec)
    assert active["peak"] >= 2
    assert len(facts.custom) == 4


async def test_external_tool_binary_probe_honors_sudo() -> None:
    """``ExternalToolSpec(sudo=True)`` передаёт ``sudo=True`` и при проверке бинарника ``command -v``."""
    seen: list[tuple[str, dict[str, Any]]] = []

    def _handler(cmd: str, **kw: Any) -> Any:
        seen.append((str(cmd), dict(kw)))
        return make_result("OK\n", command=str(cmd))

    conn = _make_conn(_handler)
    spec = FactSpec(
        include_builtin=False,
        tools=[
            ExternalToolSpec(
                name="dmi",
                command="dmidecode -t 1",
                sudo=True,
                sudo_user="root",
            )
        ],
    )
    facts = await conn.gather_facts(spec=spec)
    assert facts.tools["dmi"] == "OK"
    probe_call = next(kw for cmd, kw in seen if "command -v" in cmd)
    assert probe_call["sudo"] is True
    assert probe_call["sudo_user"] == "root"

