# tests/unit/background/test_diagnostic_session.py
"""Тесты расширенного gather_facts (FactSpec, ExternalToolRunner), LogPipeline и DiagnosticSession."""

from __future__ import annotations

import asyncio
import json
import tarfile
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from uniconn import (
    Connection,
    CustomCommandSpec,
    ExternalToolSpec,
    FactSpec,
    FileSourceSpec,
    PingResult,
    Result,
    diff_facts,
)
from uniconn.background import (
    ArchiveHandler,
    DiagnosticConfig,
    DirectStreamCollector,
    ForwardHandler,
    LocalFileHandler,
    LogPipeline,
    StreamSourceSpec,
)

SAMPLE_FACTS_STDOUT = """===UNICONN_SECTION:UNAME===
Linux 6.8.0-generic x86_64 node-01
===UNICONN_SECTION:HOSTNAME===
node-01
===UNICONN_SECTION:OS_RELEASE===
ID=ubuntu
PRETTY_NAME="Ubuntu 24.04 LTS"
===UNICONN_SECTION:UPTIME===
1234.56 4000.00
===UNICONN_SECTION:CPU===
8
===UNICONN_SECTION:MEMINFO===
MemTotal:       16384000 kB
MemAvailable:   12288000 kB
===UNICONN_SECTION:DISKS===
Filesystem     Type  1024-blocks    Used Available Capacity Mounted on
/dev/sda1      ext4     50000000 10000000  40000000      20% /
===UNICONN_SECTION:NET_JSON===
[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:01","operstate":"UP","mtu":1500,"addr_info":[{"family":"inet","local":"10.0.0.10"}]}]
===UNICONN_SECTION:NET_TEXT===
===UNICONN_SECTION:END===
"""


def _ok_res(stdout: str = "", command: str = "cmd", exit_code: int = 0) -> Result:
    return Result(
        exit_code=exit_code,
        stdout=stdout,
        stderr="" if exit_code == 0 else "error",
        duration=0.01,
        command=command,
        host="node-01",
    )


class TestFactSpecAndExternalTools:
    """Тесты декларативной спецификации FactSpec и ExternalToolRunner."""

    def test_fact_spec_from_dict_shorthand_and_files(self, tmp_path: Path) -> None:
        """FactSpec поддерживает краткую запись словарей и загрузку из YAML/JSON/TOML."""
        raw = {
            "include_builtin": True,
            "commands": {
                "kernel_cmdline": "cat /proc/cmdline",
                "cpu_json": {"command": "lscpu -J", "parse_json": True},
            },
            "files": {
                "hostname_file": "/etc/hostname",
            },
            "tools": {
                "lshw": {"command": "lshw -json", "output_mode": "json"},
            },
        }
        spec = FactSpec.from_dict(raw)
        assert spec.include_builtin is True
        assert len(spec.commands) == 2
        assert spec.commands[1].parse_json is True
        assert len(spec.files) == 1
        assert spec.files[0].path == "/etc/hostname"
        assert len(spec.tools) == 1
        assert spec.tools[0].output_mode == "json"
        assert spec.tools[0].resolved_binary() == "lshw"

        json_file = tmp_path / "spec.json"
        json_file.write_text(json.dumps(raw), encoding="utf-8")
        loaded_json = FactSpec.from_file(json_file)
        assert len(loaded_json.commands) == 2

        yaml_file = tmp_path / "spec.yaml"
        yaml_file.write_text(
            "include_builtin: false\ncommands:\n  uptime_raw: uptime\n",
            encoding="utf-8",
        )
        loaded_yaml = FactSpec.from_file(yaml_file)
        assert loaded_yaml.include_builtin is False
        assert loaded_yaml.commands[0].name == "uptime_raw"

        toml_file = tmp_path / "spec.toml"
        toml_file.write_text(
            'include_builtin = true\n[commands]\nwhoami = "id -un"\n',
            encoding="utf-8",
        )
        loaded_toml = FactSpec.from_file(toml_file)
        assert loaded_toml.commands[0].name == "whoami"

    async def test_gather_facts_with_spec_and_external_tools(
        self, tmp_path: Path
    ) -> None:
        """conn.gather_facts(spec=...) собирает команды, файлы и внешние утилиты (json/artifact/missing)."""
        conn = Connection.from_uri("local://")

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
            if "===UNICONN_SECTION:UNAME===" in cmd_str:
                return _ok_res(SAMPLE_FACTS_STDOUT, cmd_str)
            if cmd_str == "echo '{\"temp\": 42}'":
                return _ok_res('{"temp": 42}\n', cmd_str)
            if "head -c" in cmd_str and "/proc/cmdline" in cmd_str:
                return _ok_res("BOOT_IMAGE=/vmlinuz quiet\n", cmd_str)
            if "command -v lshw" in cmd_str:
                return _ok_res("", cmd_str, exit_code=0)
            if cmd_str == "lshw -json":
                return _ok_res('[{"id": "core", "product": "ServerBoard"}]', cmd_str)
            if "command -v missing_tool" in cmd_str:
                return _ok_res("", cmd_str, exit_code=1)
            if "command -v sosreport" in cmd_str:
                return _ok_res("", cmd_str, exit_code=0)
            if "sosreport --batch" in cmd_str:
                return _ok_res(
                    "Your sosreport has been generated:\n  /tmp/sosreport-node01.tar.xz\n",
                    cmd_str,
                )
            return _ok_res("", cmd_str)

        async def fake_download(remote_path: str, local_path: str, **kwargs: Any) -> None:
            Path(local_path).write_bytes(b"fake-sosreport-archive")

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        conn.files.read_file = AsyncMock(side_effect=OSError("force shell fallback"))  # type: ignore[method-assign]
        conn.files.download = AsyncMock(side_effect=fake_download)  # type: ignore[method-assign]
        conn.files.remove_file = AsyncMock()  # type: ignore[method-assign]

        spec = FactSpec(
            commands=[
                CustomCommandSpec(
                    name="sensor", command="echo '{\"temp\": 42}'", parse_json=True
                )
            ],
            files=[FileSourceSpec(name="cmdline", path="/proc/cmdline")],
            tools=[
                ExternalToolSpec(
                    name="lshw", command="lshw -json", output_mode="json"
                ),
                ExternalToolSpec(
                    name="missing", command="missing_tool --all", output_mode="stdout"
                ),
                ExternalToolSpec(
                    name="sos",
                    command="sosreport --batch",
                    output_mode="artifact",
                    local_dir=str(tmp_path),
                ),
            ],
        )

        facts = await conn.gather_facts(spec=spec)
        assert facts.hostname == "node-01"
        assert facts.custom["sensor"] == {"temp": 42}
        assert facts.custom["cmdline"] == "BOOT_IMAGE=/vmlinuz quiet"
        assert facts.tools["lshw"] == [{"id": "core", "product": "ServerBoard"}]
        assert facts.tools["missing"]["ok"] is False
        assert "not found" in facts.tools["missing"]["error"]
        assert facts.tools["sos"]["ok"] is True
        assert Path(facts.tools["sos"]["artifact_path"]).exists()
        conn.files.remove_file.assert_awaited_once_with("/tmp/sosreport-node01.tar.xz")

    def test_diff_facts_detects_custom_fields_drift(self) -> None:
        """diff_facts автоматически проверяет расхождения по ключам custom.*."""
        from uniconn import HostFacts

        f1 = HostFacts(
            hostname="n1",
            os_family="Debian",
            custom={"bios_version": "1.2.0", "bmc_fw": "3.0"},
        )
        f2 = HostFacts(
            hostname="n2",
            os_family="Debian",
            custom={"bios_version": "1.1.0", "bmc_fw": "3.0"},
        )
        report = diff_facts({"n1": f1, "n2": f2}, baseline_host="n1")
        assert report.has_drift is True
        assert "custom.bios_version" in report.drifted_hosts["n2"]
        assert report.drifted_hosts["n2"]["custom.bios_version"] == {
            "expected": "1.2.0",
            "actual": "1.1.0",
        }


class TestLogPipelineAndArchiving:
    """Тесты fsync в LocalFileHandler, буферизации ForwardHandler, ArchiveHandler и DirectStreamCollector."""

    async def test_local_file_handler_fsync_and_archive_handler(
        self, tmp_path: Path
    ) -> None:
        """LocalFileHandler с fsync=True пишет файлы, а ArchiveHandler упаковывает их в .tar.gz и .zip."""
        logs_dir = tmp_path / "logs"
        handler = LocalFileHandler(logs_dir, strategy="realtime", fsync=True)
        await handler.handle("dmesg", ["[0.001] Booting Linux\n", "[0.002] ACPI init\n"])
        assert "dmesg" in handler.written_paths

        tar_dest = tmp_path / "bundle.tar.gz"
        ArchiveHandler.build_archive(logs_dir, tar_dest, fmt="tar.gz")
        assert tar_dest.exists()
        with tarfile.open(tar_dest, "r:gz") as tf:
            assert "dmesg.log" in tf.getnames()

        zip_dest = tmp_path / "bundle.zip"
        ArchiveHandler.build_archive(logs_dir, zip_dest, fmt="zip")
        assert zip_dest.exists()
        with zipfile.ZipFile(zip_dest, "r") as zf:
            assert "dmesg.log" in zf.namelist()

    async def test_forward_handler_session_template_and_buffering(self) -> None:
        """ForwardHandler подставляет {session_id} и буферизует чанки при flush_interval > 0."""
        conn = Connection.from_uri("local://")
        conn.run = AsyncMock(return_value=_ok_res())  # type: ignore[method-assign]

        fwd = ForwardHandler(
            conn,
            remote_path="/var/backup/{session_id}.log",
            flush_interval=3600.0,
        )
        await fwd.handle("kernel/dmesg", ["line1\n"])
        await fwd.handle("kernel/dmesg", ["line2\n"])
        assert conn.run.await_count == 0

        await fwd.finalize()
        assert conn.run.await_count == 1
        called_cmd = conn.run.call_args[0][0]
        assert "/var/backup/kernel_dmesg.log" in called_cmd
        assert "line1\nline2\n" in called_cmd

    async def test_direct_stream_collector_survives_disconnect(
        self, tmp_path: Path
    ) -> None:
        """DirectStreamCollector записывает чанки в реальном времени и переживает обрыв потока."""
        conn = Connection.from_uri("local://")

        async def crashing_stream(
            command: str, timeout: float | None = None, **kwargs: Any
        ) -> AsyncIterator[str]:
            yield "normal log line 1\n"
            yield "normal log line 2\n"
            raise RuntimeError("SSH connection reset by peer (Kernel Panic)")

        conn.stream = crashing_stream  # type: ignore[method-assign]

        local_handler = LocalFileHandler(tmp_path, strategy="realtime", fsync=True)
        pipeline = LogPipeline([local_handler])
        collector = DirectStreamCollector(
            connection=conn,
            name="dmesg",
            command="dmesg -w",
            pipeline=pipeline,
        )
        task = collector.start()
        await task
        await collector.stop()

        assert collector.lines_collected == 2
        assert collector.error is not None
        assert "Kernel Panic" in collector.error
        saved = (tmp_path / "dmesg.log").read_text(encoding="utf-8")
        assert saved == "normal log line 1\nnormal log line 2\n"


class TestDiagnosticSessionLifecycle:
    """Тесты фасада conn.diagnostic_session (нормальный цикл, сбой хоста и SyncDiagnosticSession)."""

    async def test_diagnostic_session_normal_and_forwarding(
        self, tmp_path: Path
    ) -> None:
        """conn.diagnostic_session собирает pre/post факты, потоки, пересылает на backup и создаёт .tar.gz."""
        conn = Connection.from_uri("local://")
        backup_conn = Connection.from_uri("local://")

        call_counter = {"facts": 0}

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
            if "===UNICONN_SECTION:UNAME===" in cmd_str:
                call_counter["facts"] += 1
                return _ok_res(SAMPLE_FACTS_STDOUT, cmd_str)
            if cmd_str == "cat /sys/power/state":
                val = "mem" if call_counter["facts"] <= 1 else "freeze"
                return _ok_res(f"{val}\n", cmd_str)
            return _ok_res("", cmd_str)

        async def fake_stream(
            command: str, timeout: float | None = None, **kwargs: Any
        ) -> AsyncIterator[str]:
            yield "[stream] event 1\n"
            yield "[stream] event 2\n"
            await asyncio.sleep(0.01)

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        conn.stream = fake_stream  # type: ignore[method-assign]
        conn.ping = AsyncMock(  # type: ignore[method-assign]
            return_value=PingResult(
                host="node-01", alive=True, latency_ms=1.2, transport="local"
            )
        )

        backup_conn.run = AsyncMock(return_value=_ok_res())  # type: ignore[method-assign]
        backup_conn.files.upload = AsyncMock()  # type: ignore[method-assign]

        archive_target = tmp_path / "out" / "diag_{host}.tar.gz"
        config = DiagnosticConfig(
            facts=FactSpec(
                commands=[
                    CustomCommandSpec(
                        name="power_state", command="cat /sys/power/state"
                    )
                ]
            ),
            streams=[StreamSourceSpec(name="dmesg", command="dmesg -w")],
            local_dir=str(tmp_path / "work"),
            archive_path=str(archive_target),
            archive_format="tar.gz",
            fsync_realtime=False,
            forward_remote_dir="/var/diag_backup",
        )

        async with conn.diagnostic_session(
            config=config, forward_to=backup_conn
        ) as diag:
            collector = diag._stream_collectors[0]
            for _ in range(100):
                if collector.lines_collected >= 1 or not collector.is_running:
                    break
                await asyncio.sleep(0.02)
            await diag.emit_custom_log("test_runner", "stress step 1 completed")
            snap = await diag.snapshot("mid_test")
            assert snap.hostname == "node-01"

        assert diag.result is not None
        assert diag.result.host_survived is True
        assert diag.pre_facts is not None
        assert diag.post_facts is not None
        assert diag.facts_diff is not None
        assert diag.facts_diff.has_drift is True
        assert "custom.power_state" in diag.facts_diff.drifted_hosts["post"]

        built_archive = Path(diag.result.archive_path or "")
        assert built_archive.exists()
        with tarfile.open(built_archive, "r:gz") as tf:
            names = set(tf.getnames())
            assert "manifest.json" in names
            assert "pre_facts.json" in names
            assert "post_facts.json" in names
            assert "facts_diff.json" in names
            assert "snapshots/mid_test.json" in names
            assert "streams/dmesg.log" in names
            assert "streams/test_runner.log" in names

        backup_conn.files.upload.assert_awaited_once()

    async def test_diagnostic_session_survives_host_crash(
        self, tmp_path: Path
    ) -> None:
        """При зависании хоста во время теста (ping=False на выходе) логи и архив сохраняются."""
        conn = Connection.from_uri("local://")

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
            if "===UNICONN_SECTION:UNAME===" in cmd_str:
                return _ok_res(SAMPLE_FACTS_STDOUT, cmd_str)
            return _ok_res("", cmd_str)

        async def panic_stream(
            command: str, timeout: float | None = None, **kwargs: Any
        ) -> AsyncIterator[str]:
            yield "[  100.123] BUG: soft lockup - CPU#0 stuck for 22s!\n"
            yield "[  100.125] Kernel panic - not syncing: Fatal exception\n"
            raise ConnectionError("SSH transport closed abruptly")

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        conn.stream = panic_stream  # type: ignore[method-assign]
        conn.ping = AsyncMock(  # type: ignore[method-assign]
            return_value=PingResult(
                host="node-01",
                alive=False,
                latency_ms=3000.0,
                transport="local",
                error="Connection timed out",
            )
        )

        async with conn.diagnostic_session(
            streams=["dmesg -w"],
            local_dir=tmp_path / "crash_work",
            archive_path=tmp_path / "crash_bundle.tar.gz",
            fsync_realtime=False,
        ) as diag:
            collector = diag._stream_collectors[0]
            for _ in range(150):
                if collector.lines_collected >= 2 or not collector.is_running:
                    break
                await asyncio.sleep(0.02)

        assert diag.result is not None
        assert diag.result.host_survived is False
        assert diag.pre_facts is not None
        assert diag.post_facts is None
        assert any("post_ping_failed" in err for err in diag.result.errors)

        archive_file = tmp_path / "crash_bundle.tar.gz"
        assert archive_file.exists()
        with tarfile.open(archive_file, "r:gz") as tf:
            manifest_member = tf.extractfile("manifest.json")
            assert manifest_member is not None
            manifest = json.loads(manifest_member.read().decode("utf-8"))
            assert manifest["host_survived"] is False
            assert manifest["has_pre_facts"] is True
            assert manifest["has_post_facts"] is False

            dmesg_member = tf.extractfile("streams/dmesg.log")
            assert dmesg_member is not None
            dmesg_text = dmesg_member.read().decode("utf-8")
            assert "Kernel panic - not syncing" in dmesg_text

    def test_sync_diagnostic_session_and_sync_gather_facts(
        self, tmp_path: Path
    ) -> None:
        """Синхронная обёртка SyncConnection.diagnostic_session и gather_facts(spec=...) работают."""
        async_conn = Connection.from_uri("local://")

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
            if "===UNICONN_SECTION:UNAME===" in cmd_str:
                return _ok_res(SAMPLE_FACTS_STDOUT, cmd_str)
            if cmd_str == "echo sync_ok":
                return _ok_res("sync_ok\n", cmd_str)
            return _ok_res("", cmd_str)

        async_conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        async_conn.ping = AsyncMock(  # type: ignore[method-assign]
            return_value=PingResult(
                host="node-01", alive=True, latency_ms=0.5, transport="local"
            )
        )

        sync_conn = async_conn.to_sync()
        try:
            facts = sync_conn.gather_facts(
                spec={"commands": {"check": "echo sync_ok"}}
            )
            assert facts.custom["check"] == "sync_ok"

            with sync_conn.diagnostic_session(
                spec={"commands": {"check": "echo sync_ok"}},
                local_dir=tmp_path / "sync_work",
                archive_path=tmp_path / "sync_bundle.tar.gz",
            ) as s_diag:
                s_diag.emit_custom_log("sync_log", "step 1")
                snap = s_diag.snapshot("mid")
                assert snap.custom["check"] == "sync_ok"

            assert s_diag.result is not None
            assert s_diag.result.host_survived is True
            assert (tmp_path / "sync_bundle.tar.gz").exists()
        finally:
            sync_conn.close()

    async def test_stream_source_spec_periodic_interval_and_timestamp_lines(
        self, tmp_path: Path
    ) -> None:
        """StreamSourceSpec с interval > 0 и timestamp_lines=True периодически опрашивает команду и ставит метки UTC."""
        import re

        conn = Connection.from_uri("local://")
        poll_count = {"n": 0}

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
            if "===UNICONN_SECTION:UNAME===" in cmd_str:
                return _ok_res(SAMPLE_FACTS_STDOUT, cmd_str)
            return _ok_res("", cmd_str)

        async def fake_poll_stream(
            command: str, timeout: float | None = None, **kwargs: Any
        ) -> AsyncIterator[str]:
            poll_count["n"] += 1
            yield f"SMART poll #{poll_count['n']}: temp=48C\n"

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        conn.stream = fake_poll_stream  # type: ignore[method-assign]
        conn.ping = AsyncMock(  # type: ignore[method-assign]
            return_value=PingResult(
                host="node-01", alive=True, latency_ms=0.5, transport="local"
            )
        )

        profile_dict = {
            "local_dir": str(tmp_path / "interval_work"),
            "archive_path": str(tmp_path / "interval_bundle.tar.gz"),
            "fsync_realtime": False,
            "streams": [
                {
                    "name": "nvme_smart_poll",
                    "command": "nvme smart-log /dev/nvme0n1",
                    "interval": 0.03,
                    "timestamp_lines": True,
                }
            ],
        }

        async with conn.diagnostic_session(config=profile_dict) as diag:
            collector = diag._stream_collectors[0]
            for _ in range(100):
                if collector.lines_collected >= 2:
                    break
                await asyncio.sleep(0.01)

        assert poll_count["n"] >= 2
        with tarfile.open(tmp_path / "interval_bundle.tar.gz", "r:gz") as tf:
            log_member = tf.extractfile("streams/nvme_smart_poll.log")
            assert log_member is not None
            lines = log_member.read().decode("utf-8").splitlines()
            assert len(lines) >= 2
            ts_pattern = re.compile(
                r"^\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\] SMART poll #\d+: temp=48C$"
            )
            for line in lines:
                assert ts_pattern.match(line), f"Line missing ISO-8601 timestamp: {line!r}"

    async def test_diagnostic_session_watch_rules_timeline_and_abort_on_exit(
        self, tmp_path: Path
    ) -> None:
        """DiagnosticSession с watch_rules записывает timeline.jsonl, упаковывает архив и выбрасывает HardwareFaultDetectedError."""
        import pytest

        from uniconn.background import HardwareFaultDetectedError, LogMatchEvent, StallEvent

        conn = Connection.from_uri("local://")

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
            if "===UNICONN_SECTION:UNAME===" in cmd_str:
                return _ok_res(SAMPLE_FACTS_STDOUT, cmd_str)
            return _ok_res("", cmd_str)

        async def faulty_stream(
            command: str, timeout: float | None = None, **kwargs: Any
        ) -> AsyncIterator[str]:
            if "ttyS0" in command:
                yield "U-Boot 2024.04\n"
                await asyncio.sleep(5.0)
                return
            yield "[ 10.001] eCPRI link 0 up\n"
            yield "[ 10.002] PA temp=62C\n"
            yield "[ 10.003] PLL unlocked on BBU clock domain 0\n"
            await asyncio.sleep(5.0)

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        conn.stream = faulty_stream  # type: ignore[method-assign]
        conn.ping = AsyncMock(  # type: ignore[method-assign]
            return_value=PingResult(
                host="node-01", alive=True, latency_ms=0.5, transport="local"
            )
        )

        matches_seen: list[LogMatchEvent] = []
        stalls_seen: list[StallEvent] = []
        archive_path = tmp_path / "fault_bundle.tar.gz"

        with pytest.raises(HardwareFaultDetectedError) as exc_info:
            async with conn.diagnostic_session(
                streams=[
                    {"name": "bbu_dmesg", "command": "dmesg -w"},
                    {
                        "name": "uart_mon",
                        "command": "cat /dev/ttyS0",
                        "max_silence_seconds": 0.04,
                    },
                ],
                watch_rules=["telecom_bs"],
                on_match=lambda m: matches_seen.append(m),
                on_stall=lambda s: stalls_seen.append(s),
                local_dir=tmp_path / "fault_work",
                archive_path=archive_path,
                fsync_realtime=False,
            ) as diag:
                for _ in range(100):
                    if len(diag.matches) >= 1 and len(diag.stalled_streams) >= 1:
                        break
                    await asyncio.sleep(0.02)

        assert exc_info.value.match is not None
        assert exc_info.value.match.rule_name == "pll_unlock"
        assert len(matches_seen) == 1
        assert len(stalls_seen) == 1
        assert diag.result is not None
        assert diag.result.aborted_by_rule == "pll_unlock"
        assert diag.result.stalled_streams == ["uart_mon"]
        assert diag.result.timeline_file is not None
        assert archive_path.exists()

        with tarfile.open(archive_path, "r:gz") as tf:
            names = set(tf.getnames())
            assert "timeline.jsonl" in names
            assert "manifest.json" in names
            manifest_f = tf.extractfile("manifest.json")
            timeline_f = tf.extractfile("timeline.jsonl")
            assert manifest_f is not None and timeline_f is not None
            manifest = json.loads(manifest_f.read().decode("utf-8"))
            assert manifest["aborted_by_rule"] == "pll_unlock"
            assert manifest["stalled_streams"] == ["uart_mon"]
            assert len(manifest["matches"]) == 1
            assert manifest["matches"][0]["context_before"] == [
                "[ 10.001] eCPRI link 0 up",
                "[ 10.002] PA temp=62C",
            ]
            timeline_entries = [
                json.loads(line)
                for line in timeline_f.read().decode("utf-8").splitlines()
            ]
            kinds = {e["kind"] for e in timeline_entries}
            assert {"line", "match", "stall"}.issubset(kinds)

    async def test_diagnostic_session_check_abort_inside_workload(
        self, tmp_path: Path
    ) -> None:
        """Вызов diag.check_abort() внутри блока сессии немедленно выбрасывает HardwareFaultDetectedError и сохраняет архив."""
        import pytest

        from uniconn.background import HardwareFaultDetectedError

        conn = Connection.from_uri("local://")

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            return _ok_res(SAMPLE_FACTS_STDOUT, str(cmd))

        async def edac_stream(
            command: str, timeout: float | None = None, **kwargs: Any
        ) -> AsyncIterator[str]:
            yield "EDAC MC0: 1 UE memory read error on CPU_SrcID#0\n"

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        conn.stream = edac_stream  # type: ignore[method-assign]
        conn.ping = AsyncMock(  # type: ignore[method-assign]
            return_value=PingResult(
                host="node-01", alive=True, latency_ms=0.5, transport="local"
            )
        )

        archive_path = tmp_path / "early_abort.tar.gz"
        workload_aborted_early = False

        with pytest.raises(HardwareFaultDetectedError):
            async with conn.diagnostic_session(
                streams=["dmesg -w"],
                watch_rules=["hardware_errors"],
                local_dir=tmp_path / "early_work",
                archive_path=archive_path,
                fsync_realtime=False,
            ) as diag:
                for _ in range(100):
                    if diag.matches:
                        break
                    await asyncio.sleep(0.01)
                diag.check_abort()
                workload_aborted_early = True

        assert workload_aborted_early is False
        assert archive_path.exists()
        assert diag.result is not None
        assert diag.result.aborted_by_rule == "edac_uncorrected"
        assert not any(
            err.startswith("workload_exception:") for err in diag.result.errors
        )

        sct_yaml = (
            Path(__file__).resolve().parents[3]
            / "examples"
            / "telecom_bs_sct_diagnostics.yaml"
        )
        sct_cfg = DiagnosticConfig.from_file(sct_yaml)
        assert len(sct_cfg.watch_rules) >= 15
        assert any(s.max_silence_seconds == 15.0 for s in sct_cfg.streams)


def test_diagnostic_write_json_atomic_replaces_cleanly(tmp_path: Path) -> None:
    """_write_json_atomic атомарно записывает JSON без оставления временных файлов."""
    from uniconn.background._diagnostic import _write_json_atomic

    target = tmp_path / "manifest.json"
    _write_json_atomic(target, {"status": "ok", "count": 3})
    assert target.exists()
    assert '"status": "ok"' in target.read_text(encoding="utf-8")
    leftover_tmps = list(tmp_path.glob("*.tmp"))
    assert leftover_tmps == []


@pytest.mark.asyncio
async def test_diagnostic_bg_stream_session_sanitizes_dots_and_long_names(tmp_path: Path) -> None:
    """_create_bg_stream_session collapses '..' and truncates long stream names for BackgroundSession."""
    from unittest.mock import patch

    from uniconn.background._diagnostic import DiagnosticSession, StreamSourceSpec
    from uniconn.background._session import BackgroundSession

    conn = Connection.from_uri("local://")
    conn.run = AsyncMock(return_value=_ok_res("", "noop"))  # type: ignore[method-assign]
    diag = DiagnosticSession(conn, local_dir=tmp_path / "diag_long")
    spec = StreamSourceSpec(name="evil..name." + ("a" * 140), command="echo hi", mode="background")

    with patch.object(BackgroundSession, "create", new=AsyncMock()):
        bg_sess, _remote_log, _is_win = await diag._create_bg_stream_session(conn, spec)
    assert ".." not in bg_sess.session_id
    assert len(bg_sess.session_id) <= 128


@pytest.mark.asyncio
async def test_signal_guard_rollback_log_collector_windows_chunk_and_sync_wait_timeout() -> None:
    """Проверки rollback SignalStopGuard, validate=True/-LiteralPath/max_chunk в LogCollector и timeout в sync."""
    import base64
    import signal
    from unittest.mock import MagicMock, patch

    from uniconn.background._log_collector import BackgroundLogCollector
    from uniconn.background._signals import SignalStopGuard
    from uniconn.sync._diagnostic import SyncDiagnosticSession

    # 1. SignalStopGuard откатывает уже установленный SIGINT при ошибке установки SIGTERM
    guard = SignalStopGuard(lambda _r: None)
    fake_loop = MagicMock()
    fake_loop.add_signal_handler.side_effect = [None, NotImplementedError("no SIGTERM")]
    with patch("signal.signal", side_effect=[None, ValueError("not main"), None]) as mock_sig:
        guard.install(loop=fake_loop)
    assert guard._installed is False
    assert guard._loop_signals == []
    assert guard._previous_handlers == {}
    fake_loop.remove_signal_handler.assert_called_once_with(signal.SIGINT)
    assert mock_sig.call_count == 3
    assert mock_sig.call_args_list[2].args[0] == int(signal.SIGINT)

    # 2. BackgroundLogCollector: -LiteralPath, validate=True base64 и чанкинг > max_chunk_bytes на Windows
    conn = MagicMock()
    payload = b"hello-win-chunk"
    seen_ps: list[str] = []

    async def _win_run(cmd: str, **kwargs: object):
        _ = kwargs
        encoded = cmd.split("-EncodedCommand ", 1)[1].strip()
        ps = base64.b64decode(encoded).decode("utf-16le")
        seen_ps.append(ps)
        if "Get-Item -LiteralPath" in ps:
            return _ok_res("10000\n", cmd)
        return _ok_res(base64.b64encode(payload).decode("ascii"), cmd)

    conn.run = AsyncMock(side_effect=_win_run)
    conn.transport_name = "winrm"
    collector = BackgroundLogCollector(conn, binary_safe=False, max_chunk_bytes=4096)
    sess = MagicMock()
    sess.session_id = "s_win"
    sess.backend_name = "windows_job"
    sess.remote_log_path = "C:\\logs\\[app].log"

    lines, new_off = await collector.read_chunk(sess)
    assert lines == ["hello-win-chunk"]
    assert new_off == len(payload)
    assert any("ToBase64String" in p for p in seen_ps)
    assert collector._consume_base64_chunk("s_bad", 0, "!!!not-base64!!!") == ([], 0)

    # 3. SyncDiagnosticSession.wait_until_stopped отвергает bool/NaN/Inf
    sds = SyncDiagnosticSession.__new__(SyncDiagnosticSession)
    for bad_t in (True, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="timeout"):
            sds.wait_until_stopped(timeout=bad_t)  # type: ignore[arg-type]


