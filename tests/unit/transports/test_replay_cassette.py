# tests/unit/transports/test_replay_cassette.py
"""Unit-тесты для ReplayTransport, CassetteTransportProxy и контекстного менеджера use_cassette."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from uniconn import (
    Cassette,
    CassetteError,
    CassetteMissError,
    Connection,
    ConnectionConfig,
    RecordedExecInteraction,
    RecordedFsInteraction,
    RecordedShellInteraction,
    RecordedStreamInteraction,
    RecordMode,
    ReplayTransport,
    ShellDialogStep,
    normalize_temp_paths,
)
from uniconn.plugins._loader import TransportLoader
from uniconn.transports._local import LocalTransport


class TestNormalizeTempPaths:
    """Проверка нормализации временных путей /tmp/uniconn_XXXXXX."""

    def test_normalize_temp_paths_replaces_random_suffix(self) -> None:
        """Случайные суффиксы временных папок заменяются на /tmp/uniconn_<TEMP>."""
        raw = "/bin/bash /tmp/uniconn_9a8f1b2c/check.sh --arg /tmp/uniconn_xyz123/out.txt"
        assert (
            normalize_temp_paths(raw)
            == "/bin/bash /tmp/uniconn_<TEMP>/check.sh --arg /tmp/uniconn_<TEMP>/out.txt"
        )


class TestCassetteRecordAndReplayModes:
    """Тесты режимов записи и воспроизведения (once, new_episodes, none, all)."""

    @pytest.mark.asyncio
    async def test_record_mode_once_records_then_replays_without_real_transport(
        self,
        tmp_path: Path,
    ) -> None:
        """В режиме once первый прогон записывает YAML-кассету, а второй читает без вызова транспорта."""
        cassette_file = tmp_path / "session.yaml"
        conn = Connection.from_uri("local://")

        async with conn.use_cassette(cassette_file, mode="once") as cassette:
            res = await conn.run("echo hello cassette")
            assert res.ok
            assert res.text == "hello cassette"
            assert len(cassette.interactions) == 1

        assert cassette_file.is_file()

        # Подменяем метод реального транспорта на падающий мок — во втором прогоне он не должен вызываться
        conn._transport.run = AsyncMock(side_effect=AssertionError("Real transport called!"))
        async with conn.use_cassette(cassette_file, mode="once"):
            replayed = await conn.run("echo hello cassette")
            assert replayed.ok
            assert replayed.text == "hello cassette"

    @pytest.mark.asyncio
    async def test_record_mode_none_raises_cassette_miss_error(
        self,
        tmp_path: Path,
    ) -> None:
        """В режиме none отсутствие команды в кассете вызывает CassetteMissError со списком кандидатов."""
        cassette_file = tmp_path / "strict.yaml"
        Cassette(
            transport="ssh",
            host="node-01",
            interactions=[
                RecordedExecInteraction(command="uptime", stdout="up 10 days\n"),
            ],
        ).save(cassette_file)

        conn = Connection.from_uri("local://")
        async with conn.use_cassette(cassette_file, mode=RecordMode.NONE):
            ok_res = await conn.run("uptime")
            assert ok_res.text == "up 10 days"

            with pytest.raises(CassetteMissError) as exc_info:
                await conn.run("whoami")
            assert exc_info.value.kind == "exec"
            assert "uptime" in exc_info.value.candidates

    @pytest.mark.asyncio
    async def test_record_mode_new_episodes_appends_only_missing_commands(
        self,
        tmp_path: Path,
    ) -> None:
        """Режим new_episodes воспроизводит известные эпизоды и дописывает новые."""
        cassette_file = tmp_path / "episodes.json"
        Cassette(
            transport="local",
            host="localhost",
            interactions=[
                RecordedExecInteraction(command="echo step1", stdout="cached_step1\n"),
            ],
        ).save(cassette_file)

        conn = Connection.from_uri("local://")
        async with conn.use_cassette(cassette_file, mode="new_episodes"):
            r1 = await conn.run("echo step1")
            r2 = await conn.run("echo step2")
            assert r1.text == "cached_step1"
            assert r2.text == "step2"

        loaded = Cassette.load(cassette_file)
        assert len(loaded.interactions) == 2

    @pytest.mark.asyncio
    async def test_stateful_fifo_cursor_for_idempotent_service_checks(
        self,
        tmp_path: Path,
    ) -> None:
        """Последовательные вызовы одной команды возвращают эпизоды по очереди FIFO."""
        cassette_file = tmp_path / "service_fifo.yaml"
        Cassette(
            transport="ssh",
            host="prod-01",
            interactions=[
                RecordedExecInteraction(
                    command="systemctl is-active nginx",
                    exit_code=3,
                    stdout="inactive\n",
                ),
                RecordedExecInteraction(
                    command="systemctl start nginx",
                    exit_code=0,
                    stdout="",
                ),
                RecordedExecInteraction(
                    command="systemctl is-active nginx",
                    exit_code=0,
                    stdout="active\n",
                ),
            ],
        ).save(cassette_file)

        conn = Connection.from_uri(f"replay://prod-01?cassette={cassette_file}")
        r_before = await conn.run("systemctl is-active nginx")
        r_start = await conn.run("systemctl start nginx")
        r_after = await conn.run("systemctl is-active nginx")

        assert r_before.exit_code == 3
        assert r_before.text == "inactive"
        assert r_start.ok
        assert r_after.exit_code == 0
        assert r_after.text == "active"

    @pytest.mark.asyncio
    async def test_secret_masking_and_sudo_password_redaction_in_cassette(
        self,
        tmp_path: Path,
    ) -> None:
        """Пароли sudo и токены маскируются перед сохранением кассеты на диск."""
        cassette_file = tmp_path / "secrets.yaml"
        cfg = ConnectionConfig(
            transport="local",
            host="localhost",
            password="MySuperSecretPassword123",
        )
        conn = Connection(LocalTransport(cfg), cfg)

        async with conn.use_cassette(cassette_file, mode="all"):
            await conn.run("echo 'token=ghp_1234567890abcdef and MySuperSecretPassword123'")

        raw_yaml = cassette_file.read_text(encoding="utf-8")
        assert "MySuperSecretPassword123" not in raw_yaml
        assert "ghp_1234567890abcdef" not in raw_yaml
        assert "***REDACTED***" in raw_yaml

    @pytest.mark.asyncio
    async def test_fs_stream_and_shell_interactions_in_replay_transport(
        self,
        tmp_path: Path,
    ) -> None:
        """Кассета поддерживает read_file, write_file, exists, stream, open_shell и expect."""
        cassette_file = tmp_path / "full_capabilities.yaml"
        Cassette(
            transport="ssh",
            host="bmc-01",
            capabilities=["exec", "stream", "file", "shell"],
            interactions=[
                RecordedFsInteraction(
                    operation="exists",
                    path="/etc/app.conf",
                    result_bool=True,
                ),
                RecordedFsInteraction(
                    operation="read_file",
                    path="/etc/app.conf",
                    content_utf8="port=8080\n",
                ),
                RecordedFsInteraction(
                    operation="write_file",
                    path="/etc/app.conf",
                    mode=0o644,
                ),
                RecordedStreamInteraction(
                    command="journalctl -f -n 2",
                    lines=["line-1", "line-2"],
                ),
                RecordedShellInteraction(
                    term_type="xterm",
                    term_size=(80, 24),
                    steps=[
                        ShellDialogStep(
                            expect_input="cd /var/log",
                            response_output="",
                            exit_code=0,
                        ),
                        ShellDialogStep(
                            expect_input="pwd",
                            response_output="/var/log",
                            exit_code=0,
                        ),
                    ],
                ),
            ],
        ).save(cassette_file)

        conn = Connection.from_uri(f"replay://bmc-01?cassette={cassette_file}")
        assert TransportLoader.get("replay") is ReplayTransport

        assert await conn.files.exists("/etc/app.conf") is True
        assert await conn.files.read_file("/etc/app.conf") == "port=8080\n"
        await conn.files.write_file("/etc/app.conf", "port=9090\n", mode=0o644)

        streamed = [line async for line in conn.stream("journalctl -f -n 2")]
        assert streamed == ["line-1", "line-2"]

        async with await conn.open_shell() as shell:
            await shell.execute("cd /var/log")
            pwd_res = await shell.execute("pwd")
            assert pwd_res.text == "/var/log"

    def test_sync_connection_use_cassette_parity(self, tmp_path: Path) -> None:
        """SyncConnection.use_cassette() корректно записывает и воспроизводит кассеты."""
        cassette_file = tmp_path / "sync_cassette.yaml"
        conn = Connection.from_uri("local://")
        with conn.to_sync() as sync_conn:
            with sync_conn.use_cassette(cassette_file, mode="once"):
                res = sync_conn.run("echo sync_ok")
                assert res.text == "sync_ok"

            with pytest.raises(CassetteError):
                with sync_conn.use_cassette(tmp_path / "missing.yaml", mode="none"):
                    sync_conn.run("echo fail")

    @pytest.mark.asyncio
    async def test_cassette_unordered_diff_and_out_of_order_shell_steps(
        self, tmp_path: Path
    ) -> None:
        """Cassette.diff(unordered=True) и ReplayShellProcess корректно обрабатывают перестановку шагов."""
        c1 = Cassette(
            transport="ssh",
            host="node-1",
            interactions=[
                RecordedExecInteraction(command="uptime", stdout="up 1 day\n"),
                RecordedExecInteraction(command="whoami", stdout="root\n"),
            ],
        )
        c2 = Cassette(
            transport="ssh",
            host="node-1",
            interactions=[
                RecordedExecInteraction(command="whoami", stdout="root\n"),
                RecordedExecInteraction(command="uptime", stdout="up 1 day\n"),
            ],
        )
        assert c1.diff(c2, unordered=False).has_changes is True
        unordered_report = c1.diff(c2, unordered=True)
        assert unordered_report.is_identical is True
        assert unordered_report.identical_count == 2

        cassette_file = tmp_path / "shell_unordered.yaml"
        Cassette(
            transport="ssh",
            host="node-1",
            capabilities=["exec", "stream", "file", "shell"],
            interactions=[
                RecordedShellInteraction(
                    term_type="xterm",
                    term_size=(80, 24),
                    steps=[
                        ShellDialogStep(expect_input="echo first", response_output="1", exit_code=0),
                        ShellDialogStep(expect_input="echo second", response_output="2", exit_code=0),
                    ],
                )
            ],
        ).save(cassette_file)

        conn = Connection.from_uri(f"replay://node-1?cassette={cassette_file}")
        async with await conn.open_shell() as shell:
            r2 = await shell.execute("echo second")
            r1 = await shell.execute("echo first")
            assert r2.text == "2"
            assert r1.text == "1"

    @pytest.mark.asyncio
    async def test_replay_unified_diff_and_unsupported_capabilities(self) -> None:
        """Replay-diff совпадает с compute_unified_diff, а кассетный прокси отклоняет неподдержанные возможности."""
        from uniconn._utils import compute_unified_diff
        from uniconn.config.models import ConnectionConfig
        from uniconn.exceptions import CapabilityNotSupportedError
        from uniconn.transports.base import TunnelCapableTransport, supports_capability
        from uniconn.transports.replay.models import Cassette, RecordMode, _compute_unified_diff
        from uniconn.transports.replay.proxy import CassetteTransportProxy

        assert _compute_unified_diff("x=1\n", "x=2\n", fromfile="a", tofile="b") == compute_unified_diff(
            "x=1\n", "x=2\n", fromfile="a", tofile="b"
        )
        proxy = CassetteTransportProxy(
            ConnectionConfig(transport="winrm", host="node-1"),
            Cassette(transport="winrm", host="node-1", capabilities=["exec"]),
            wrapped=None,
            mode=RecordMode.NONE,
            cassette_exists=True,
        )
        assert supports_capability(proxy, TunnelCapableTransport) is False
        with pytest.raises(CapabilityNotSupportedError):
            async with proxy.forward_local_port("127.0.0.1", 80):
                pass




@pytest.mark.asyncio
async def test_cassette_proxy_supports_capability_and_tunnels(tmp_path: Path) -> None:
    """CassetteTransportProxy отражает протоколы FileCapable/TunnelCapable для wrapped- и standalone-режимов."""
    from uniconn import Connection
    from uniconn.config.models import ConnectionConfig
    from uniconn.transports.base import (
        FileCapableTransport,
        TunnelCapableTransport,
        supports_capability,
    )
    from uniconn.transports.replay.models import Cassette, RecordMode
    from uniconn.transports.replay.proxy import CassetteTransportProxy

    cfg = ConnectionConfig(transport="local", host="localhost")
    cassette = Cassette(transport="local", target="local://")
    proxy_standalone = CassetteTransportProxy(
        cfg,
        cassette,
        wrapped=None,
        mode=RecordMode.NONE,
        cassette_exists=True,
    )
    assert supports_capability(proxy_standalone, FileCapableTransport) is True
    assert supports_capability(proxy_standalone, TunnelCapableTransport) is False

    async with Connection.from_uri("local://") as conn:
        cassette_file = tmp_path / "cap_test.json"
        async with conn.use_cassette(cassette_file, mode="all"):
            assert supports_capability(conn._transport, TunnelCapableTransport) is False



@pytest.mark.asyncio
async def test_gather_facts_over_replay_cassette_with_otel_spans(
    tmp_path: Path,
) -> None:
    """Сбор фактов gather_facts() поверх ReplayTransport создаёт иерархию OpenTelemetry span'ов."""
    from uniconn import (
        Cassette,
        Connection,
        InMemoryTracer,
        RecordedExecInteraction,
        RecordedFsInteraction,
        otel_tracing_hook,
    )
    from uniconn.services.facts_models import FACT_COLLECTION_SCRIPT

    cassette_path = tmp_path / "ubuntu_node.yaml"
    Cassette(
        transport="ssh",
        host="edge-node-01",
        capabilities=["exec", "stream", "file", "shell"],
        interactions=[
            RecordedExecInteraction(
                command=FACT_COLLECTION_SCRIPT,
                stdout=(
                    "===UNICONN_SECTION:UNAME===\n"
                    "Linux edge-node-01 6.8.0-generic x86_64\n"
                    "===UNICONN_SECTION:HOSTNAME===\n"
                    "edge-node-01\n"
                    "===UNICONN_SECTION:OS_RELEASE===\n"
                    'PRETTY_NAME="Ubuntu 24.04 LTS"\n'
                    "===UNICONN_SECTION:UPTIME===\n"
                    "3600.50 7000.00\n"
                    "===UNICONN_SECTION:CPU===\n"
                    "8\n"
                    "===UNICONN_SECTION:MEMINFO===\n"
                    "MemTotal:       16384000 kB\nMemAvailable:   12000000 kB\n"
                    "===UNICONN_SECTION:DISKS===\n"
                    "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n"
                    "/dev/sda1 ext4 100000 20000 80000 20% /\n"
                    "===UNICONN_SECTION:NET_JSON===\n"
                    '[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"local":"10.0.0.10"}]}]\n'
                    "===UNICONN_SECTION:NET_TEXT===\n"
                    "===UNICONN_SECTION:END===\n"
                ),
            ),
            RecordedExecInteraction(
                command="head -c 65536 /etc/hostname 2>/dev/null || true",
                stdout="edge-node-01\n",
            ),
            RecordedFsInteraction(
                operation="read_file",
                path="/etc/hostname",
                content_utf8="edge-node-01\n",
            ),
        ],
    ).save(cassette_path)

    tracer = InMemoryTracer(service_name="edge-inspector")
    conn = Connection.from_uri(f"replay://edge-node-01?cassette={cassette_path}")
    otel_tracing_hook(tracer=tracer, service_name="edge-inspector").attach(conn)

    with tracer.start_as_current_span("inspect_edge_node"):
        facts = await conn.gather_facts(
            spec={"files": {"etc_hostname": "/etc/hostname"}},
        )
        raw_hostname = await conn.files.read_file("/etc/hostname")

    assert facts.hostname == "edge-node-01"
    assert facts.distro == "Ubuntu 24.04 LTS"
    assert facts.cpu_count == 8
    assert facts.custom["etc_hostname"] == "edge-node-01"
    assert raw_hostname.strip() == "edge-node-01"

    span_names = [s.name for s in tracer.spans]
    assert "inspect_edge_node" in span_names
    assert "uniconn.run" in span_names
    assert "uniconn.read_file" in span_names
    for child in tracer.spans:
        if child.name in ("uniconn.run", "uniconn.read_file"):
            assert child.parent_name == "inspect_edge_node"


def test_cassette_sanitize_redacts_nested_py_rpc_and_errors() -> None:
    """Cassette.sanitize redacts secrets inside py_rpc args/kwargs/result, result_stat, and error_message."""
    from uniconn.transports.replay.models import (
        Cassette,
        RecordedExecInteraction,
        RecordedFsInteraction,
        RecordedPyRpcInteraction,
    )

    cassette = Cassette(
        transport="ssh",
        interactions=[
            RecordedExecInteraction(
                command="curl -H 'Authorization: Bearer secretTok12345'",
                stdout="ok",
                error_message="failed with token=ghp_abc123456789",
            ),
            RecordedFsInteraction(
                operation="stat",
                path="/etc/app",
                result_stat={"api_token": "plain_secret_val", "size": 12},
                error_message="denied password=my_secret_pw",
            ),
            RecordedPyRpcInteraction(
                op="call",
                func_name="login",
                args=["token=ghp_nested_arg_999"],
                kwargs={"password": "kw_secret_value"},
                result={"client_secret": "res_secret_value"},
                error_message="rpc error secret=err_secret_value",
            ),
        ],
    )
    cassette.sanitize(redact_tokens=True)
    dumped = cassette.model_dump_json()
    for leaked in (
        "secretTok12345",
        "ghp_abc123456789",
        "plain_secret_val",
        "my_secret_pw",
        "ghp_nested_arg_999",
        "kw_secret_value",
        "res_secret_value",
        "err_secret_value",
    ):
        assert leaked not in dumped


def test_scrub_known_secrets_short_boundary_and_py_rpc_match() -> None:
    """scrub_known_secrets respects word boundaries for short secrets and _match_py_rpc normalizes secrets."""
    from uniconn.config.models import ConnectionConfig, scrub_known_secrets
    from uniconn.transports.replay._proxy_matching import _CassetteMatchingMixin
    from uniconn.transports.replay.models import Cassette, RecordedPyRpcInteraction, RecordMode

    assert scrub_known_secrets("available and a token", ["a"]) == "available and ***REDACTED*** token"
    assert scrub_known_secrets("prefix_longsecret_suffix", ["longsecret"]) == "prefix_***REDACTED***_suffix"

    class _DummyMatcher(_CassetteMatchingMixin):
        def __init__(self, cassette: Cassette) -> None:
            self.config = ConnectionConfig(transport="ssh", host="host", username="user", password="live-password")
            self._cassette = cassette
            self._mode = RecordMode.NONE
            self._cassette_exists = True
            self._match_on = set()
            self._normalize_temp = False
            self._allow_playback_repeats = False
            self._mask_secrets = True
            self._consumed_indices = set()

    cassette = Cassette(
        transport="ssh",
        interactions=[
            RecordedPyRpcInteraction(
                op="call",
                func_name="login",
                args=["token=***"],
                kwargs={"password": "***REDACTED***"},
                result="ok",
            )
        ],
    )
    matched = _DummyMatcher(cassette)._match_py_rpc(
        "call",
        "login",
        "",
        ["token=ghp_live_secret_123"],
        {"password": "live-password"},
    )
    assert matched is not None
    assert matched.result == "ok"


@pytest.mark.asyncio
async def test_cassette_proxy_disconnect_resets_connected_and_stream_redacts_sensitive(
    tmp_path: Path,
) -> None:
    """disconnect() сбрасывает is_connected при сбое, а stream(sensitive=True) маскирует команду и строки."""
    from uniconn.transports.replay.proxy import CassetteTransportProxy

    class _BoomStreamTransport(LocalTransport):
        async def disconnect(self) -> None:
            raise OSError("close failed")

        async def stream(self, command: str, timeout: float | None = None, **kwargs):
            _ = (command, timeout, kwargs)
            yield "secret-line-1\n"

    cfg = ConnectionConfig(transport="local", host="localhost")
    real = _BoomStreamTransport(cfg)
    real._connected = True
    cassette = Cassette(transport="local", host="localhost")
    proxy = CassetteTransportProxy(cfg, cassette, wrapped=real, mode=RecordMode.ALL)
    await proxy.connect()

    lines = [ln async for ln in proxy.stream("cat /etc/secret", sensitive=True)]
    assert lines == ["secret-line-1\n"]
    rec = cassette.interactions[0]
    assert isinstance(rec, RecordedStreamInteraction)
    assert rec.command == "***REDACTED***"
    assert rec.lines == ["***REDACTED***"]

    with pytest.raises(OSError, match="close failed"):
        await proxy.disconnect()
    assert proxy.is_connected is False

    # ReplayTransport трактует "0" и "no" как False для опций нормализации и повторов
    cfile = tmp_path / "opts.yaml"
    Cassette(transport="replay", host="h").save(cfile)
    rt = ReplayTransport(
        ConnectionConfig(
            transport="replay",
            host="h",
            options={"cassette": str(cfile), "normalize_temp": "0", "allow_playback_repeats": "no"},
        )
    )
    assert rt._normalize_temp is False
    assert rt._allow_playback_repeats is False



