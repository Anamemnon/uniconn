# tests/unit/background/test_diagnostic_advanced.py
"""Расширенные тесты подсистемы диагностики: шаблоны, 7z/zip, сигналы, static_logs, OOB, poll, ребут."""

from __future__ import annotations

import asyncio
import base64
import json
import shutil
import signal
import sys
import tarfile
import zipfile
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.helpers import make_result
from uniconn import Connection, PingResult, Result
from uniconn._utils import bound_stream_line
from uniconn.background import (
    ARCHIVE_EXTENSIONS,
    ArchiveHandler,
    BackgroundCleanupManager,
    BackgroundLogCollector,
    DiagnosticConfig,
    ForwardHandler,
    LocalFileHandler,
    LogPipeline,
    LogWatchRule,
    PollCollector,
    StreamSourceSpec,
)
from uniconn.background._naming import (
    render_name_template,
    resolve_unique_path,
    sanitize_filename_segment,
)
from uniconn.background._signals import SignalStopGuard
from uniconn.config.models import ConnectionConfig
from uniconn.exceptions import ConfigurationError, OptionalDependencyError


def _make_conn(run_handler: Any) -> Connection:
    """Создать локальное тестовое подключение с перехваченным ``conn.run``."""
    conn = Connection.from_uri("local://")

    async def _fake_run(cmd: str, **kwargs: Any) -> Any:
        res = run_handler(cmd, **kwargs)
        if asyncio.iscoroutine(res):
            return await res
        return res

    conn.run = AsyncMock(side_effect=_fake_run)  # type: ignore[method-assign]
    return conn


def test_bound_stream_line_truncates_cleanly() -> None:
    """``bound_stream_line`` ограничивает слишком длинную строку в байтах UTF-8."""
    raw = "A" * 120 + "\n"
    out = bound_stream_line(raw, 40)
    assert out != raw
    assert len(out.encode("utf-8")) <= 40
    assert out == "A" * 40
    assert bound_stream_line("short\n", 100) == "short\n"
    assert bound_stream_line("short\n", None) == "short\n"


async def test_pipeline_execute_stream_keeps_timeout_none() -> None:
    """``CommandPipeline.execute_stream(timeout=None)`` не подменяет timeout на 30 секунд."""
    seen_timeouts: list[Any] = []

    async def fake_raw_stream(command: str, timeout: float | None = None, **kwargs: Any) -> AsyncIterator[str]:
        del command, kwargs
        seen_timeouts.append(timeout)
        yield "line-1\n"

    conn = Connection.from_uri("local://")
    conn._raw_stream = fake_raw_stream  # type: ignore[method-assign]
    lines = [line async for line in conn.stream("echo hi", timeout=None)]
    assert lines == ["line-1\n"]
    assert seen_timeouts == [None]


def test_naming_engine_strftime_spaces_and_windows_safety(tmp_path: Path) -> None:
    """Проверка strftime, замены ':', сохранения пробелов, префиксов/суффиксов и резервных имён."""
    dt = datetime(2026, 12, 14, 23, 17, 26, tzinfo=UTC)

    iso_rendered = render_name_template(
        "%Y-%m-%dT%H:%M:%S",
        dt=dt,
        timezone_mode="utc",
        colon_replacement="-",
    )
    assert iso_rendered == "2026-12-14T23-17-26"

    dmidecode_rendered = render_name_template(
        "%Y-%m-%d %H:%M:%S_dmidecode_t7",
        dt=dt,
        timezone_mode="utc",
        colon_replacement="-",
        replace_spaces=None,
    )
    assert dmidecode_rendered == "2026-12-14 23-17-26_dmidecode_t7"

    underscore_spaces = render_name_template(
        "%Y-%m-%d %H:%M:%S_{name}{ext}",
        dt=dt,
        timezone_mode="utc",
        colon_replacement="_",
        replace_spaces="_",
        fields={"name": "fru", "ext": ".log", "prefix": "srv_", "suffix": "_ok"},
    )
    assert underscore_spaces == "srv_2026-12-14_23_17_26_fru_ok.log"

    assert sanitize_filename_segment("CON.txt") == "_CON.txt"
    assert sanitize_filename_segment("nul") == "_nul"
    with pytest.raises(ConfigurationError):
        render_name_template("../{name}", fields={"name": "x"})
    with pytest.raises(ConfigurationError):
        resolve_unique_path(tmp_path, "../escape.log")

    used: set[Path] = set()
    p1 = resolve_unique_path(tmp_path, "dmesg.log", used)
    p2 = resolve_unique_path(tmp_path, "dmesg.log", used)
    p3 = resolve_unique_path(tmp_path, "dmesg.log", used)
    assert [p1.name, p2.name, p3.name] == ["dmesg.log", "dmesg_1.log", "dmesg_2.log"]


async def test_local_file_handler_compressed_rotation_and_snapshot(tmp_path: Path) -> None:
    """``LocalFileHandler`` сжимает ротируемые сегменты в ``archives/rotated/`` и делает срез."""
    logs_dir = tmp_path / "streams"
    archived: list[Path] = []

    handler = LocalFileHandler(
        local_dir=logs_dir,
        name_template="{session_id}.log",
        strategy="realtime",
        fsync=False,
        max_bytes=50,
        backup_count=2,
        compress_rotated=True,
        rotated_archive_format="zip",
        on_rotated_archive=lambda p: archived.append(p),
    )
    await handler.handle("dmesg", ["A" * 40 + "\n"])
    await handler.handle("dmesg", ["B" * 40 + "\n"])
    await handler.finalize_all()

    assert len(archived) == 1
    assert archived[0].parent == tmp_path / "archives" / "rotated"
    assert archived[0].exists()
    with zipfile.ZipFile(archived[0], "r") as zf:
        assert len(zf.namelist()) == 1

    snap_dir = tmp_path / "snapshot_out"
    copied = handler.snapshot_files(snap_dir)
    assert len(copied) == 1
    assert (snap_dir / "dmesg.log").exists()


def test_archive_handler_formats_sha256_and_7z_missing_error(tmp_path: Path) -> None:
    """``ArchiveHandler`` поддерживает tar/bz2/xz/zip/none + SHA-256 и корректно проверяет 7z."""
    src_dir = tmp_path / "ws"
    (src_dir / "streams").mkdir(parents=True)
    (src_dir / "streams" / "app.log").write_text("hello archive\n", encoding="utf-8")
    (src_dir / "archives" / "checkpoints").mkdir(parents=True)
    (src_dir / "archives" / "checkpoints" / "old.tar.gz").write_bytes(b"ckpt")

    for fmt in ("tar", "tar.gz", "tgz", "tar.bz2", "tar.xz", "zip"):
        ext = ARCHIVE_EXTENSIONS[fmt]
        out = tmp_path / f"bundle_{fmt.replace('.', '_')}{ext}"
        built = ArchiveHandler.build_archive(
            src_dir,
            out,
            fmt=fmt,  # type: ignore[arg-type]
            exclude_dirs=[src_dir / "archives" / "checkpoints"],
            write_sha256=True,
        )
        assert built.exists()
        sha_file = built.with_name(f"{built.name}.sha256")
        assert sha_file.exists()
        assert len(sha_file.read_text(encoding="utf-8").split()[0]) == 64

    with zipfile.ZipFile(tmp_path / "bundle_zip.zip", "r") as zf:
        names = zf.namelist()
        assert any("app.log" in n for n in names)
        assert not any("old.tar.gz" in n for n in names)

    with (
        patch.dict(sys.modules, {"py7zr": None}),
        patch.object(shutil, "which", return_value=None),
    ):
        with pytest.raises(OptionalDependencyError) as exc_info:
            ArchiveHandler.validate_format("7z")
        assert "py7zr" in str(exc_info.value)
        assert "uniconn[archive]" in str(exc_info.value)


async def test_archive_handler_7z_with_mock_py7zr(tmp_path: Path) -> None:
    """При установленном ``py7zr`` ``ArchiveHandler.build_archive(..., fmt='7z')`` создаёт 7z-архив."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "dmesg.log").write_text("kernel ok\n", encoding="utf-8")
    dest = tmp_path / "out.7z"

    written: list[tuple[str, str]] = []

    class FakeSevenZipFile:
        def __init__(self, path: Path, mode: str = "w", **kwargs: Any) -> None:
            del kwargs
            self.path = Path(path)
            self.mode = mode

        def __enter__(self) -> FakeSevenZipFile:
            return self

        def __exit__(self, *args: Any) -> None:
            self.path.write_bytes(b"7z_MAGIC")

        def write(self, filepath: Path, arcname: str = "") -> None:
            written.append((str(filepath), arcname))

    fake_mod = MagicMock()
    fake_mod.SevenZipFile = FakeSevenZipFile

    with patch.dict(sys.modules, {"py7zr": fake_mod}):
        built = ArchiveHandler.build_archive(src_dir, dest, fmt="7z", write_sha256=True)

    assert built == dest
    assert dest.read_bytes() == b"7z_MAGIC"
    assert dest.with_name("out.7z.sha256").exists()
    assert any(arc.endswith("dmesg.log") for _, arc in written)


async def test_forward_handler_async_queue_bounded_drop_and_windows(tmp_path: Path) -> None:
    """``ForwardHandler`` с ``async_queue=True`` ограничивает буфер и поддерживает Windows."""
    del tmp_path
    sent_cmds: list[str] = []

    async def fake_run(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        sent_cmds.append(cmd)
        return make_result("", command=cmd)

    conn = Connection.from_config(ConnectionConfig(host="win-bak", transport="winrm"))

    async def _fake_win_run(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        sent_cmds.append(cmd)
        return make_result("", command=cmd)

    conn.run = AsyncMock(side_effect=_fake_win_run)  # type: ignore[method-assign]

    fh = ForwardHandler(
        conn,
        "C:\\Backups\\{session_id}.log",
        flush_interval=0.01,
        async_queue=True,
        max_buffer_bytes=1024,
        ensure_remote_dir=True,
    )
    await fh.handle("kernel", ["first\n"])
    # Сверх лимита в неактивном окне - не блокирует цикл событий и не роняет сессию
    await fh.handle("kernel", ["X" * 2048 + "\n"])
    await fh.finalize()
    assert any("EncodedCommand" in c for c in sent_cmds)


async def test_signal_stop_guard_and_aborted_cancel_still_archives(tmp_path: Path) -> None:
    """``SignalStopGuard`` и отмена по ``request_stop()`` корректно завершают сессию с архивом."""
    conn = Connection.from_uri("local://")
    conn.run = AsyncMock(return_value=make_result(""))  # type: ignore[method-assign]
    conn.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="srv-1", alive=True, latency_ms=1.0, transport="local")
    )

    stream_started = asyncio.Event()

    async def slow_stream(cmd: str, **kwargs: Any) -> AsyncIterator[str]:
        del cmd, kwargs
        yield "boot line\n"
        stream_started.set()
        await asyncio.sleep(30.0)

    conn.stream = slow_stream  # type: ignore[method-assign]

    stopped_reasons: list[str] = []
    stopped_evt = asyncio.Event()

    def _on_stop(reason: str) -> None:
        stopped_reasons.append(reason)
        stopped_evt.set()

    guard = SignalStopGuard(_on_stop)
    loop = asyncio.get_running_loop()
    guard.install(loop)
    try:
        guard._handle_loop_signal(signal.SIGINT)
        await asyncio.wait_for(stopped_evt.wait(), timeout=1.0)
        assert stopped_reasons == ["signal:SIGINT"]
    finally:
        guard.uninstall()

    arch_path = tmp_path / "sig_abort.tar.gz"
    with pytest.raises(asyncio.CancelledError):
        async with conn.diagnostic_session(
            streams=["dmesg -w"],
            local_dir=tmp_path / "ws",
            archive_path=arch_path,
            fsync_realtime=False,
        ) as diag:
            await asyncio.wait_for(stream_started.wait(), timeout=1.0)
            diag.request_stop("signal:SIGINT")
            assert await diag.wait_until_stopped(timeout=1.0) is True
            raise asyncio.CancelledError

    assert arch_path.exists()
    assert diag.result is not None
    assert diag.result.status == "aborted"
    assert diag.result.stopped_reason == "signal:SIGINT"
    assert (diag.workspace_dir / "manifest.json").exists()
    manifest = json.loads((diag.workspace_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "aborted"


async def test_static_logs_rolling_checkpoints_oob_clock_quota_and_triggers(tmp_path: Path) -> None:
    """Комплексная проверка static_logs, checkpoint, OOB uri, clock_skew, disk quota и trigger_capture."""
    target = Connection.from_uri("local://")
    backup = Connection.from_uri("local://")
    backup.run = AsyncMock(return_value=make_result(""))  # type: ignore[method-assign]
    backup.files.upload = AsyncMock(return_value=None)  # type: ignore[method-assign]

    oob_mock = _make_conn(
        lambda cmd, **kw: make_result("BMC SEL OK: Temp Normal\n", command=str(cmd))
    )

    async def target_run(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        c = str(cmd)
        if "date -u" in c:
            return make_result(f"{1734200000.5}\n", command=c)
        if "dmidecode" in c:
            return make_result("SMBIOS 3.4 present\nPassword=secret123\n", command=c)
        if "lspci" in c:
            return make_result("00:01.0 PCI bridge: Intel\n", command=c)
        return make_result("", command=c)

    target.run = AsyncMock(side_effect=target_run)  # type: ignore[method-assign]
    target.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="node-a", alive=True, latency_ms=0.8, transport="local")
    )

    stream_started = asyncio.Event()
    stream_release = asyncio.Event()

    async def ansi_stream(command: str, timeout: float | None = None, **kwargs: Any) -> AsyncIterator[str]:
        del command, timeout, kwargs
        yield "\x1b[31mCRITICAL FAULT on PCIe slot 2\x1b[0m\n"
        stream_started.set()
        await stream_release.wait()

    target.stream = ansi_stream  # type: ignore[method-assign]

    arch_out = tmp_path / "final_bundle.tar.gz"
    cfg = DiagnosticConfig(
        local_dir=tmp_path / "diag_ws",
        archive_path=str(arch_out),
        archive_format="tar.gz",
        archive_rolling_keep=1,
        fsync_realtime=False,
        gather_pre_facts=False,
        gather_post_facts=True,
        measure_clock_skew=True,
        static_logs={
            "dmidecode_t7": {"command": "dmidecode -t 7", "when": "pre", "sudo": False},
            "sel_post": {"command": "sel list", "when": "post", "uri": "ipmi://admin:pass@bmc-01"},
        },
        streams=[
            StreamSourceSpec(name="uart", command="cat /dev/ttyS0", strip_ansi=True),
        ],
        watch_rules=[
            LogWatchRule(
                name="pcie_fault",
                pattern=r"CRITICAL FAULT",
                trigger_capture="lspci -vv",
                trigger_cooldown_seconds=60.0,
            )
        ],
    )

    with patch.object(Connection, "from_uri", return_value=oob_mock):
        async with target.diagnostic_session(config=cfg, forward_to=backup) as diag:
            await asyncio.wait_for(stream_started.wait(), timeout=2.0)
            for _ in range(100):
                if any(k.startswith("trigger/pcie_fault") for k in diag.static_artifacts):
                    break
                await asyncio.sleep(0.01)
            ckpt1 = await diag.archive_now("mid1")
            ckpt2 = await diag.archive_now("mid2")
            assert ckpt1 is not None and ckpt2 is not None
            stream_release.set()

    assert arch_out.exists()
    assert diag.result is not None
    assert diag.clock_skew_ms is not None
    assert "pre/dmidecode_t7" in diag.static_artifacts
    assert "post/sel_post" in diag.static_artifacts
    assert any(k.startswith("trigger/pcie_fault") for k in diag.static_artifacts)

    dmi_text = Path(diag.static_artifacts["pre/dmidecode_t7"]).read_text(encoding="utf-8")
    assert "secret123" not in dmi_text
    assert "password=***" in dmi_text.lower()

    # archive_rolling_keep=1 удалил первый checkpoint
    assert not ckpt1.exists()
    assert ckpt2.exists()

    # Финальный архив НЕ содержит checkpoints/, но содержит static/pre/dmidecode_t7.log
    with tarfile.open(arch_out, "r:gz") as tf:
        members = tf.getnames()
    assert any("static/pre/dmidecode_t7.log" in m for m in members)
    assert not any("checkpoints/" in m for m in members)


async def test_reboot_recovery_and_disk_quota_guard(tmp_path: Path) -> None:
    """Ожидание возвращения хоста после ребута собирает ``post_reboot``; квота диска ограничивает рост."""
    conn = Connection.from_uri("local://")
    ping_calls = {"n": 0}

    async def fake_ping(timeout: float = 5.0) -> PingResult:
        del timeout
        ping_calls["n"] += 1
        # На первом пинге после нагрузки хост ещё в ребуте, затем возвращается
        alive = ping_calls["n"] >= 3
        return PingResult(host="rb-node", alive=alive, latency_ms=1.0, transport="local")

    async def fake_run(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        return make_result(f"ok:{cmd}\n", command=str(cmd))

    conn.ping = AsyncMock(side_effect=fake_ping)  # type: ignore[method-assign]
    conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
    conn.close = AsyncMock()  # type: ignore[method-assign]
    conn.transport.connect = AsyncMock()  # type: ignore[method-assign]

    cfg = DiagnosticConfig(
        local_dir=tmp_path / "rb_ws",
        archive_format="none",
        fsync_realtime=False,
        gather_pre_facts=False,
        gather_post_facts=True,
        wait_for_reboot_seconds=2.0,
        reboot_poll_interval=0.05,
        static_logs={
            "after_boot": {"command": "dmesg | head", "when": "post_reboot"},
        },
    )

    async with conn.diagnostic_session(config=cfg) as diag:
        pass

    assert diag.recovered_after_reboot is True
    assert diag.result is not None
    assert diag.result.recovered_after_reboot is True
    assert "post_reboot/after_boot" in diag.static_artifacts
    assert (diag.workspace_dir / "post_reboot_facts.json").exists()

    # Проверка disk quota guard (max_workspace_bytes=1)
    q_conn = Connection.from_uri("local://")
    q_conn.run = AsyncMock(return_value=make_result("0123456789\n"))  # type: ignore[method-assign]
    q_conn.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="q-node", alive=True, latency_ms=1.0, transport="local")
    )
    q_cfg = DiagnosticConfig(
        local_dir=tmp_path / "q_ws",
        archive_format="none",
        fsync_realtime=False,
        gather_pre_facts=False,
        gather_post_facts=False,
        max_workspace_bytes=1,
    )
    async with q_conn.diagnostic_session(config=q_cfg) as q_diag:
        res_ckpt = await q_diag.archive_now("over_quota")
        assert res_ckpt is None
    assert any("disk_quota_exceeded" in e for e in q_diag.errors)


async def test_background_log_collector_bsd_fallback_and_binary_safe_utf8() -> None:
    """``BackgroundLogCollector`` кеширует fallback BSD stat и декодирует разорванный UTF-8 через base64."""
    full_bytes = "Привет, лог!\n".encode()
    part1 = base64.b64encode(full_bytes[:5]).decode("ascii")
    part2 = base64.b64encode(full_bytes[5:]).decode("ascii")

    calls: list[str] = []
    poll_step = {"n": 0}

    def _handler(cmd: str, **kw: Any) -> Any:
        calls.append(cmd)
        assert kw.get("sudo") is True
        if cmd.startswith("stat -c"):
            return make_result("", stderr="stat: illegal option -- c", exit_code=1, command=cmd)
        if cmd.startswith("stat -f"):
            return make_result(str(len(full_bytes)), exit_code=0, command=cmd)
        if "| base64" in cmd:
            poll_step["n"] += 1
            return make_result(part1 if poll_step["n"] == 1 else part2, exit_code=0, command=cmd)
        return make_result("", exit_code=0, command=cmd)

    conn = _make_conn(_handler)
    sess = MagicMock()
    sess.session_id = "s_bin"
    sess.remote_log_path = "/tmp/s_bin.log"
    sess.backend_name = "nohup"

    collector = BackgroundLogCollector(conn, sudo=True, binary_safe=True)
    l1, off1 = await collector.read_chunk(sess)
    l2, off2 = await collector.read_chunk(sess)
    tail = collector.flush_partial("s_bin")

    assert off1 + (off2 - off1) == len(full_bytes)
    combined = "".join([*l1, *l2, *tail])
    assert combined == "Привет, лог!\n"
    # Второе обращение уже использует кешированный BSD stat без повторного stat -c
    assert sum(1 for c in calls if c.startswith("stat -c")) == 1
    assert sum(1 for c in calls if c.startswith("stat -f")) == 2


async def test_poll_collector_and_mode_poll_session(tmp_path: Path) -> None:
    """``StreamSourceSpec(mode='poll')`` собирает лог через ``PollCollector`` и дочитывает остаток."""
    conn = Connection.from_uri("local://")
    conn.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="poll-host", alive=True, latency_ms=1.0, transport="local")
    )

    chunks_queue = [
        (["line 1\n", "partial "], 14),
        (["end\n"], 18),
    ]
    alive_flags = {"alive": True}

    fake_bg = MagicMock()
    fake_bg.session_id = "uniconn_diag_app_1234"
    fake_bg.remote_log_path = "/tmp/uniconn_diag_app_1234.log"
    fake_bg.backend_name = "nohup"
    fake_bg.is_alive = AsyncMock(side_effect=lambda: alive_flags["alive"])
    fake_bg.kill = AsyncMock(side_effect=lambda **kw: alive_flags.update({"alive": False}))
    fake_bg.cleanup = AsyncMock()

    async def fake_read_chunk(_sess: Any) -> tuple[list[str], int]:
        if chunks_queue:
            return chunks_queue.pop(0)
        return [], 18

    pipeline = LogPipeline(
        [LocalFileHandler(local_dir=tmp_path / "streams", strategy="realtime", fsync=False)]
    )
    fake_lc = MagicMock()
    fake_lc.read_chunk = AsyncMock(side_effect=fake_read_chunk)
    fake_lc.flush_partial = MagicMock(return_value=[])

    pc = PollCollector(
        connection=conn,
        name="app",
        command="tail -f app.log",
        pipeline=pipeline,
        bg_session=fake_bg,
        log_collector=fake_lc,
        poll_interval=0.05,
    )
    pc.start()
    await asyncio.sleep(0.15)
    await pc.stop()
    await pipeline.finalize()

    content = (tmp_path / "streams" / "app.log").read_text(encoding="utf-8")
    assert content == "line 1\npartial end\n"

    # Проверка интеграции mode='poll' в DiagnosticSession + BackgroundCleanupManager
    conn2 = _make_conn(lambda cmd, **kw: make_result("", command=str(cmd)))
    conn2.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="poll2", alive=True, latency_ms=1.0, transport="local")
    )
    bg_mock = MagicMock()
    bg_mock.session_id = "uniconn_diag_p_0001"
    bg_mock.remote_log_path = "/tmp/uniconn_diag_p_0001.log"
    bg_mock.backend_name = "nohup"
    bg_mock.create = AsyncMock()
    bg_mock.is_alive = AsyncMock(return_value=False)
    bg_mock.kill = AsyncMock()
    bg_mock.cleanup = AsyncMock()

    with (
        patch("uniconn.background._diagnostic.BackgroundSession", return_value=bg_mock),
        patch.object(BackgroundCleanupManager, "register_session") as reg_spy,
    ):
        async with conn2.diagnostic_session(
            streams=[StreamSourceSpec(name="p", command="echo ok", mode="poll", poll_interval=0.05)],
            local_dir=tmp_path / "poll_ws",
            archive_format="none",
            gather_pre_facts=False,
            gather_post_facts=False,
            fsync_realtime=False,
        ) as p_diag:
            await asyncio.sleep(0.08)
        assert reg_spy.called
    assert p_diag.result is not None
    bg_mock.kill.assert_awaited_once()
    bg_mock.cleanup.assert_awaited_once()


async def test_7z_cli_passes_explicit_t7z_and_cleanup_guards(tmp_path: Path) -> None:
    """7z CLI использует ``-t7z``, ``delete_local_after_forward`` не удаляет при сбое и timeout закрывает ресурсы."""
    import subprocess

    src_dir = tmp_path / "src7z"
    src_dir.mkdir()
    (src_dir / "sys.log").write_text("line\n", encoding="utf-8")
    dest_7z = tmp_path / "bundle.7z"

    seen_cmd: list[str] = []

    def fake_subproc(cmd_args: list[str], **kw: Any) -> Any:
        del kw
        seen_cmd.extend(cmd_args)
        Path(cmd_args[-2]).write_bytes(b"7z_CLI")
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch.dict(sys.modules, {"py7zr": None}),
        patch.object(ArchiveHandler, "_find_7z_cli", return_value="7z"),
        patch.object(subprocess, "run", side_effect=fake_subproc),
    ):
        ArchiveHandler.build_archive(src_dir, dest_7z, fmt="7z")
    assert "-t7z" in seen_cmd
    assert dest_7z.read_bytes() == b"7z_CLI"

    # delete_local_after_forward не удаляет локальный сегмент, если загрузка упала
    target = Connection.from_uri("local://")
    target.run = AsyncMock(return_value=make_result(""))  # type: ignore[method-assign]
    target.ping = AsyncMock(  # type: ignore[method-assign]
        return_value=PingResult(host="t1", alive=True, latency_ms=1.0, transport="local")
    )
    broken_fwd = Connection.from_uri("local://")
    broken_fwd.run = AsyncMock(return_value=make_result(""))  # type: ignore[method-assign]
    broken_fwd.files.upload = AsyncMock(side_effect=OSError("network down"))  # type: ignore[method-assign]
    broken_fwd.close = AsyncMock()  # type: ignore[method-assign]

    local_seg = tmp_path / "seg.tar.gz"
    local_seg.write_bytes(b"segdata")

    cfg = DiagnosticConfig(
        local_dir=tmp_path / "guard_ws",
        archive_format="none",
        fsync_realtime=False,
        gather_pre_facts=False,
        gather_post_facts=False,
        delete_local_after_forward=True,
        finalize_timeout=1.0,
    )
    async with target.diagnostic_session(config=cfg, forward_to=broken_fwd) as g_diag:
        await g_diag._on_rotated_segment_archived(local_seg)
        assert local_seg.exists()  # Сохраняется при ошибке доставки

    # Имитация таймаута _finalize_on_exit: внутренние forward-соединения всё равно закрываются
    owned_fwd = Connection.from_uri("local://")
    owned_fwd.__aenter__ = AsyncMock(return_value=owned_fwd)  # type: ignore[method-assign]
    owned_fwd.close = AsyncMock()  # type: ignore[method-assign]
    owned_fwd.run = AsyncMock(return_value=make_result(""))  # type: ignore[method-assign]

    async def hanging_finalize(_exc_type: Any, _exc_val: Any) -> None:
        await asyncio.sleep(5.0)

    t_conn = Connection.from_uri("local://")
    t_conn.run = AsyncMock(return_value=make_result(""))  # type: ignore[method-assign]
    with patch.object(Connection, "from_uri", return_value=owned_fwd):
        async with t_conn.diagnostic_session(
            config=cfg.model_copy(update={"forward_uri": "ssh://bak", "finalize_timeout": 0.2}),
        ) as to_diag:
            to_diag._finalize_on_exit = hanging_finalize  # type: ignore[method-assign]
    owned_fwd.close.assert_awaited_once()
    assert any("finalize_timeout" in e for e in to_diag.errors)


async def test_sftp_collector_truncation_reset() -> None:
    """``BackgroundLogCollector`` при усечении SFTP-файла до 0 сбрасывает offset и декодер."""
    conn = _make_conn(lambda cmd, **kw: make_result("", command=str(cmd)))
    fake_sftp = MagicMock()
    fake_sftp.stat = AsyncMock(return_value=MagicMock(size=0))
    fake_sftp_adapter = MagicMock()
    fake_sftp_adapter._get_sftp = AsyncMock(return_value=fake_sftp)
    conn.transport._sftp = fake_sftp_adapter  # type: ignore[attr-defined]

    sess = MagicMock()
    sess.session_id = "sftp_rot"
    sess.remote_log_path = "/var/log/rot.log"
    sess.backend_name = "nohup"

    collector = BackgroundLogCollector(conn, prefer_sftp=True)
    collector._offsets["sftp_rot"] = 120
    collector._decode_chunk("sftp_rot", b"\xd0")  # неполный UTF-8 символ в буфере

    with patch.dict(sys.modules, {"asyncssh": MagicMock()}):
        lines, new_off = await collector.read_chunk(sess)

    assert lines == []
    assert new_off == 0
    assert collector.get_offset("sftp_rot") == 0
    assert "sftp_rot" not in collector._decoders


def test_join_remote_path_rejects_traversal_and_null() -> None:
    """``join_remote_path`` отклоняет ``..`` и null-байты на POSIX и Windows."""
    from uniconn.background._log_handlers import join_remote_path

    assert join_remote_path("/var/log", "app/out.log", is_windows=False) == "/var/log/app/out.log"
    assert join_remote_path("C:\\Logs\\", "app/out.log", is_windows=True) == "C:\\Logs\\app\\out.log"

    for bad in ("../etc/passwd", "a/../../b", "..\\..\\win.ini", "ok\x00bad.log"):
        with pytest.raises(ValueError):
            join_remote_path("/var/log", bad, is_windows=False)
        with pytest.raises(ValueError):
            join_remote_path("C:\\Logs", bad, is_windows=True)

    with pytest.raises(ValueError, match="bad_base"):
        join_remote_path("/var/bad_base\x00dir", "ok.log", is_windows=False)


def test_archive_handler_7z_relative_path_timeout_and_hardlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``ArchiveHandler._write_7z`` резолвит относительный путь, передаёт timeout и пробует hardlink."""
    import os
    import subprocess

    from uniconn.exceptions import ConfigurationError

    monkeypatch.chdir(tmp_path)
    src_dir = tmp_path / "src7z_rel"
    src_dir.mkdir()
    (src_dir / "sys.log").write_text("line\n", encoding="utf-8")
    rel_dest = Path("nested/bundle.7z")

    captured: dict[str, Any] = {}

    def fake_subproc(cmd_args: list[str], **kw: Any) -> Any:
        captured["cmd"] = cmd_args
        captured["cwd"] = kw.get("cwd")
        captured["timeout"] = kw.get("timeout")
        # Проверяем, что 7z получает абсолютный путь, а не относительный (который улетел бы в stage_root)
        out_arg = Path(cmd_args[-2])
        assert out_arg.is_absolute()
        assert out_arg.parent == (tmp_path / "nested").resolve()
        out_arg.write_bytes(b"7z_REL")
        return MagicMock(returncode=0, stdout="", stderr="")

    link_calls: list[tuple[Path, Path]] = []
    real_link = os.link

    def spy_link(src: Any, dst: Any) -> None:
        link_calls.append((Path(src), Path(dst)))
        real_link(src, dst)

    with (
        patch.dict(sys.modules, {"py7zr": None}),
        patch.object(ArchiveHandler, "_find_7z_cli", return_value="7z"),
        patch.object(subprocess, "run", side_effect=fake_subproc),
        patch.object(os, "link", side_effect=spy_link),
    ):
        built = ArchiveHandler.build_archive(src_dir, rel_dest, fmt="7z", write_sha256=True)

    assert built == rel_dest
    assert (tmp_path / rel_dest).read_bytes() == b"7z_REL"
    assert (tmp_path / "nested" / "bundle.7z.sha256").exists()
    assert captured["timeout"] == ArchiveHandler._SEVENZIP_TIMEOUT_SECONDS
    assert len(link_calls) == 1

    # Symlink-файлы не хардлинкаются напрямую, а копируются (dereference) через shutil.copy2
    real_is_symlink = Path.is_symlink
    sym_link_calls: list[Any] = []
    sym_copy_calls: list[Any] = []
    with (
        patch.dict(sys.modules, {"py7zr": None}),
        patch.object(ArchiveHandler, "_find_7z_cli", return_value="7z"),
        patch.object(subprocess, "run", side_effect=fake_subproc),
        patch.object(Path, "is_symlink", lambda self: self.name == "sys.log" or real_is_symlink(self)),
        patch.object(os, "link", side_effect=lambda s, d: sym_link_calls.append((s, d))),
        patch.object(shutil, "copy2", side_effect=lambda s, d: sym_copy_calls.append((s, d))),
    ):
        ArchiveHandler._write_7z([(src_dir / "sys.log", "sys.log")], tmp_path / "nested" / "sym.7z")
    assert sym_link_calls == []
    assert len(sym_copy_calls) == 1

    # TimeoutExpired конвертируется в ConfigurationError
    with (
        patch.dict(sys.modules, {"py7zr": None}),
        patch.object(ArchiveHandler, "_find_7z_cli", return_value="7z"),
        patch.object(
            subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd="7z", timeout=1.0),
        ),
    ):
        with pytest.raises(ConfigurationError, match="timed out"):
            ArchiveHandler._write_7z([(src_dir / "sys.log", "sys.log")], tmp_path / "to.7z", timeout=1.0)


async def test_forward_handler_windows_chunking_and_posix_quoted_limit(caplog: Any) -> None:
    """``ForwardHandler._send`` режет большие чанки на Windows и считает байты после shlex.quote на POSIX."""
    # Windows: 5200 байт UTF-8 с длинным путём уходят чанками по 1280 байт и строго < 8191 симв. (лимит cmd.exe)
    win_cmds: list[str] = []
    win_conn = Connection.from_config(ConnectionConfig(host="win-bak", transport="winrm"))

    async def fake_win_run(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        win_cmds.append(cmd)
        return make_result("", command=cmd)

    win_conn.run = AsyncMock(side_effect=fake_win_run)  # type: ignore[method-assign]
    long_win_path = "C:\\" + "a" * 100 + "\\" + "b" * 100 + "\\{session_id}.log"
    fh_win = ForwardHandler(win_conn, long_win_path)
    await fh_win._send("s1", ["Ж" * 2600])  # ~5200 UTF-8 байт -> 5 чанков по 1280 байт
    assert len(win_cmds) == 5
    assert all("EncodedCommand" in c for c in win_cmds)
    assert all(len(c) < 8191 for c in win_cmds)

    # Windows: ненулевой exit_code логирует warning и прерывает отправку следующих чанков
    win_fail_cmds: list[str] = []

    async def fake_win_fail(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        win_fail_cmds.append(cmd)
        return Result(exit_code=1, stdout="", stderr="access denied", duration=0.0, command=cmd)

    win_conn.run = AsyncMock(side_effect=fake_win_fail)  # type: ignore[method-assign]
    with caplog.at_level("WARNING"):
        await fh_win._send("s1", ["A" * 5000])
    assert len(win_fail_cmds) == 1
    assert any("кодом 1" in rec.message for rec in caplog.records)

    # POSIX: 12000 одинарных кавычек (< 65536 символов, но > 32 KiB после shlex.quote) -> cat >> ... с input=
    posix_calls: list[tuple[str, dict[str, Any]]] = []
    posix_conn = Connection.from_uri("ssh://bak.example.com")

    async def fake_posix_run(cmd: str, **kwargs: Any) -> Any:
        posix_calls.append((cmd, kwargs))
        return make_result("", command=cmd)

    posix_conn.run = AsyncMock(side_effect=fake_posix_run)  # type: ignore[method-assign]
    fh_posix = ForwardHandler(posix_conn, "/var/log/{session_id}.log")
    payload = "'" * 12000
    await fh_posix._send("s1", [payload])
    assert len(posix_calls) == 1
    assert posix_calls[0][0].startswith("cat >> ")
    assert posix_calls[0][1].get("input") == payload

    # POSIX: ненулевой exit_code логирует warning
    async def fake_posix_fail(cmd: str, **kwargs: Any) -> Any:
        del kwargs
        return Result(exit_code=2, stdout="", stderr="disk full", duration=0.0, command=cmd)

    posix_conn.run = AsyncMock(side_effect=fake_posix_fail)  # type: ignore[method-assign]
    caplog.clear()
    with caplog.at_level("WARNING"):
        await fh_posix._send("s1", ["short\n"])
    assert any("кодом 2" in rec.message for rec in caplog.records)


async def test_wait_for_host_reboot_single_reconnect_per_poll_and_logs_debug(
    tmp_path: Path, caplog: Any
) -> None:
    """``_wait_for_host_reboot`` делает не более одной попытки reconnect за итерацию и логирует ошибки."""
    conn = Connection.from_uri("ssh://reboot-node")
    connect_calls = 0

    async def fail_ping(**kw: Any) -> Any:
        del kw
        raise OSError("host down")

    async def count_aenter() -> Any:
        nonlocal connect_calls
        connect_calls += 1
        return conn

    conn.ping = AsyncMock(side_effect=fail_ping)  # type: ignore[method-assign]
    conn.is_alive = AsyncMock(return_value=False)  # type: ignore[method-assign]
    conn.close = AsyncMock()  # type: ignore[method-assign]
    conn.__aenter__ = AsyncMock(side_effect=count_aenter)  # type: ignore[method-assign]

    cfg = DiagnosticConfig(
        local_dir=tmp_path / "diag_reboot",
        gather_pre_facts=False,
        gather_post_facts=False,
        wait_for_reboot_seconds=0.12,
        reboot_poll_interval=0.2,
    )
    async with conn.diagnostic_session(config=cfg) as diag:
        with caplog.at_level("DEBUG"):
            ok = await diag._wait_for_host_reboot()
    assert ok is False
    # За одну итерацию при падении ping() не должно запускаться второе дублирующее _reconnect()
    assert connect_calls == 0
    assert any("Reboot poll attempt 1 failed" in r.message for r in caplog.records)

