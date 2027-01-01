# tests/unit/transports/test_qga_and_pve.py
"""Комплексные unit-тесты для транспортов виртуализации QgaTransport (qga://, qemu-ga://) и PveTransport (pve://)."""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import threading
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn import (
    CapabilityNotSupportedError,
    CommandTransport,
    ConfigurationError,
    Connection,
    ConnectionConfig,
    FileCapableTransport,
    PveTransport,
    QgaProtocolClient,
    QgaTransport,
    ShellCapableTransport,
    SshUnixSocketChannel,
    SyncConnection,
    TimeoutError,
    URIParser,
    VirshCommandChannel,
    supports_capability,
)
from uniconn.mock import MockPveServer, MockQgaServer
from uniconn.transports import NamedPipeQgaChannel, TcpQgaChannel
from uniconn.transports.virtualization.guest_base import GuestAgentTransportBase
from uniconn.transports.virtualization.qga_protocol import (
    is_windows_pipe_path,
    normalize_windows_pipe_path,
)


class TestVirtualizationURIParsing:
    """Тесты парсинга, сборки и маскирования URI для qga://, qemu-ga:// и pve://."""

    def test_qga_local_socket_uri(self) -> None:
        uri = "qga:///var/lib/libvirt/qemu/channel/target/domain-1-vm1/org.qemu.guest_agent.0"
        cfg = URIParser.parse(uri)
        assert cfg.transport == "qga"
        assert cfg.options["socket"] == "/var/lib/libvirt/qemu/channel/target/domain-1-vm1/org.qemu.guest_agent.0"
        assert cfg.options["backend"] == "socket"
        assert cfg.uri_safe == uri
        assert URIParser.build("qga", host=cfg.host, options=cfg.options) == uri

    def test_qemu_ga_remote_ssh_socket_uri(self) -> None:
        uri = "qemu-ga://root@kvm-host-01/vm-prod-01?socket=/var/run/qemu/vm-prod-01.sock"
        cfg = URIParser.parse(uri)
        assert cfg.transport == "qemu-ga"
        assert cfg.host == "kvm-host-01"
        assert cfg.port == 22
        assert cfg.username == "root"
        assert cfg.options["vm"] == "vm-prod-01"
        assert cfg.options["domain"] == "vm-prod-01"
        assert cfg.options["socket"] == "/var/run/qemu/vm-prod-01.sock"
        assert cfg.uri_safe == "qemu-ga://root@kvm-host-01:22/vm-prod-01"

    def test_qga_virsh_backend_uri(self) -> None:
        uri = "qga://root@kvm-host-01:2222/vm-prod-01?backend=virsh"
        cfg = URIParser.parse(uri)
        assert cfg.transport == "qga"
        assert cfg.host == "kvm-host-01"
        assert cfg.port == 2222
        assert cfg.options["vm"] == "vm-prod-01"
        assert cfg.options["backend"] == "virsh"

    def test_pve_token_uri_with_env_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PVE_TOKEN_SECRET", "super-secret-token-val")
        uri = "pve://root@pam@pve-host:8006/105?node=pve-node1&token_id=uniconn&secret=env://PVE_TOKEN_SECRET&verify_ssl=false"
        cfg = URIParser.parse(uri)
        assert cfg.transport == "pve"
        assert cfg.host == "pve-host"
        assert cfg.port == 8006
        assert cfg.username == "root@pam"
        assert cfg.options["vmid"] == 105
        assert cfg.options["node"] == "pve-node1"
        assert cfg.options["token_id"] == "uniconn"
        assert cfg.options["secret"] == "super-secret-token-val"
        assert cfg.options["verify_ssl"] is False
        assert "super-secret-token-val" not in cfg.uri_safe
        assert cfg.uri_safe == "pve://root@pam@pve-host:8006/105"

    def test_pve_password_uri_with_inline_env_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PVE_PASS", "my-pam-password")
        uri = "pve://root@pam:env://PVE_PASS@pve-host:8006/105?node=pve-node1&verify_ssl=true"
        cfg = URIParser.parse(uri)
        assert cfg.transport == "pve"
        assert cfg.host == "pve-host"
        assert cfg.port == 8006
        assert cfg.username == "root@pam"
        assert cfg.password is not None
        assert cfg.password.get_secret_value() == "my-pam-password"
        assert cfg.options["vmid"] == 105
        assert cfg.options["node"] == "pve-node1"
        assert cfg.options["verify_ssl"] is True
        assert "my-pam-password" not in cfg.uri_safe

    def test_pve_bang_token_syntax_in_username(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PVE_SECRET", "tok-secret-999")
        uri = "pve://root@pam!automation:env://PVE_SECRET@pve-cluster.local:8006/204"
        cfg = URIParser.parse(uri)
        assert cfg.username == "root@pam"
        assert cfg.options["token_id"] == "automation"
        assert cfg.options["secret"] == "tok-secret-999"
        assert cfg.options["vmid"] == 204
        rebuilt = URIParser.build("pve", host=cfg.host, port=cfg.port, username=cfg.username, options={"vmid": 204, "node": "pve1"})
        assert rebuilt == "pve://root@pam@pve-cluster.local:8006/204?node=pve1"


class TestQgaTransportAndMockServer:
    """Тесты QgaTransport поверх MockQgaServer (in-memory и UNIX domain socket)."""

    async def test_qga_in_memory_exec_ping_and_capabilities(self) -> None:
        mock_qga = MockQgaServer(
            hostname="vm-web-01",
            command_handlers={
                "ip link set dev eth0 up": (0, "eth0 link up\n", ""),
            },
            polls_before_exit=2,
        )
        cfg = ConnectionConfig.from_uri("qga:///tmp/mock.sock")
        transport = QgaTransport(cfg, channel=mock_qga)
        conn = Connection(transport, cfg)

        async with conn:
            assert supports_capability(conn.transport, CommandTransport) is True
            assert supports_capability(conn.transport, FileCapableTransport) is True
            assert supports_capability(conn.transport, ShellCapableTransport) is False

            ping = await conn.ping()
            assert ping.alive is True

            res = await conn.run("ip link set dev eth0 up")
            assert res.ok
            assert res.stdout.strip() == "eth0 link up"

            chunks = [line async for line in conn.stream("echo line1\necho line2")]
            assert "".join(chunks).strip().startswith("line1")

            with pytest.raises(CapabilityNotSupportedError):
                await conn.open_shell()

    @pytest.mark.skipif(sys.platform == "win32", reason="UNIX domain sockets test requires POSIX")
    async def test_qga_real_unix_domain_socket_handshake_and_files(self, tmp_path: Path) -> None:
        large_payload = b"0123456789abcdef" * 4096  # 64 KB (> 48 KB single chunk)

        async with MockQgaServer(
            files={"/etc/hostname": b"isolated-vm\n"},
        ) as server:
            conn = Connection.from_uri(f"qga://{server.socket_path}")
            async with conn:
                content = await conn.files.read_file("/etc/hostname", encoding="utf-8")
                assert content == "isolated-vm\n"

                # Запись большого бинарного файла чанками по 48 КБ и чтение обратно
                await conn.files.write_file("/var/tmp/blob.bin", large_payload, mode=0o600)
                read_back = await conn.files.read_file("/var/tmp/blob.bin", encoding=None)
                assert read_back == large_payload
                assert server.file_modes["/var/tmp/blob.bin"] == 0o600

                # Проверка stat, exists, listdir, remove_file
                st = await conn.files.stat("/var/tmp/blob.bin")
                assert st.st_size == len(large_payload)
                assert await conn.files.exists("/var/tmp/blob.bin") is True
                entries = await conn.files.listdir("/var/tmp")
                assert "blob.bin" in entries

                # Upload / Download
                local_src = tmp_path / "upload_src.txt"
                local_src.write_text("hello via qga upload\n", encoding="utf-8")
                await conn.files.upload(str(local_src), "/var/tmp/uploaded.txt")
                local_dst = tmp_path / "downloaded.txt"
                await conn.files.download("/var/tmp/uploaded.txt", str(local_dst))
                assert local_dst.read_text(encoding="utf-8") == "hello via qga upload\n"

                await conn.files.remove_file("/var/tmp/blob.bin")
                assert await conn.files.exists("/var/tmp/blob.bin") is False

    async def test_qga_hybrid_gather_facts_and_state_ensure_file(self) -> None:
        mock_qga = MockQgaServer(
            hostname="netbroken-vm",
            files={"/etc/netplan/01-netcfg.yaml": b"old_config\n"},
        )
        cfg = ConnectionConfig.from_uri("qga:///tmp/netbroken.sock")
        conn = Connection(QgaTransport(cfg, channel=mock_qga), cfg)

        async with conn:
            ensure_res = await conn.state.ensure_file(
                "/etc/netplan/01-netcfg.yaml",
                content="network:\n  version: 2\n",
                mode=0o600,
                sudo=False,
            )
            assert ensure_res.changed is True
            assert mock_qga.files["/etc/netplan/01-netcfg.yaml"] == b"network:\n  version: 2\n"

            # Повторный вызов идемпотентен
            ensure_res2 = await conn.state.ensure_file(
                "/etc/netplan/01-netcfg.yaml",
                content="network:\n  version: 2\n",
                mode=0o600,
                sudo=False,
            )
            assert ensure_res2.changed is False

            # Сбор гибридных фактов (включая нативные интерфейсы guest-network-get-interfaces)
            facts = await conn.gather_facts(refresh=True)
            assert facts.hostname == "netbroken-vm"
            assert facts.os_family == "Debian"
            assert "qga" in facts.custom
            by_if = {iface.name: iface for iface in facts.interfaces}
            assert "eth0" in by_if
            assert by_if["eth0"].mac == "52:54:00:12:34:56"
            assert "10.20.30.40" in by_if["eth0"].ipv4
            assert "fe80::5054:ff:fe12:3456" in by_if["eth0"].ipv6

    async def test_qga_exec_timeout_kills_guest_pid(self) -> None:
        mock_qga = MockQgaServer(polls_before_exit=9999)
        client = QgaProtocolClient(mock_qga, poll_interval=0.01, max_poll_interval=0.02)
        await client.connect()
        with pytest.raises(TimeoutError, match="timed out"):
            await client.exec_command("/bin/sh", ["-c", "sleep 100"], timeout=0.05)
        # Проверить, что процесс был принудительно убит в гостевой ОС
        assert mock_qga._processes[1000]["exited"] is True
        assert mock_qga._processes[1000]["exitcode"] == 137

    async def test_qga_virsh_channel_and_ssh_socket_channel(self) -> None:
        # 1. Тест VirshCommandChannel через локальный subprocess exec mock (без shell)
        virsh_ch = VirshCommandChannel(domain="vm-prod-01")
        with patch("asyncio.create_subprocess_exec") as mock_subproc:
            proc_mock = MagicMock()
            proc_mock.returncode = 0
            proc_mock.communicate = AsyncMock(return_value=(b'{"return":{}}\n', b""))
            mock_subproc.return_value = proc_mock

            await virsh_ch.open(timeout=5.0)
            assert virsh_ch.is_open is True
            args = mock_subproc.call_args.args
            assert args[:5] == ("virsh", "-c", "qemu:///system", "qemu-agent-command", "vm-prod-01")
            await virsh_ch.close()

        bad_virsh = VirshCommandChannel(domain="--destroy")
        with pytest.raises(ValueError, match="domain"):
            await bad_virsh.open()
        bad_virsh._open = True
        with pytest.raises(ValueError, match="domain"):
            await bad_virsh.execute("guest-ping")

        # 2. Тест SshUnixSocketChannel с автоопределением сокета
        ssh_ch = SshUnixSocketChannel(host="kvm-01", username="root", vm_name="105")
        reader = asyncio.StreamReader()
        reader.feed_data(b"\xff" + b'{"return":12345}\n')
        writer = MagicMock()
        writer.write = MagicMock()
        writer.drain = AsyncMock()
        writer.close = MagicMock()
        writer.wait_closed = AsyncMock()

        ssh_conn_mock = MagicMock()
        ssh_conn_mock.run = AsyncMock(return_value=MagicMock(stdout="/run/qemu-server/105.qga\n"))
        ssh_conn_mock.open_unix_connection = AsyncMock(return_value=(reader, writer))
        ssh_conn_mock.close = MagicMock()
        ssh_conn_mock.wait_closed = AsyncMock()

        with (
            patch("asyncssh.connect", AsyncMock(return_value=ssh_conn_mock)),
            patch("random.randint", return_value=12345),
        ):
            await ssh_ch.open(timeout=5.0)
            assert ssh_ch.socket_path == "/run/qemu-server/105.qga"
            await ssh_ch.close()


class TestPveTransportAndMockServer:
    """Тесты PveTransport поверх MockPveServer (Token auth, Ticket+CSRF auth, QGA, Power, Snapshots)."""

    def _make_pve_connection(
        self,
        uri: str,
        mock_server: MockPveServer,
    ) -> Connection:
        cfg = ConnectionConfig.from_uri(uri)
        transport = PveTransport(cfg)
        http_client = transport._build_http_client()
        http_client.create_async_session = lambda: mock_server  # type: ignore[method-assign]
        transport._custom_http_client = http_client
        return Connection(transport, cfg)

    async def test_pve_token_auth_auto_node_discovery_and_exec(self) -> None:
        mock_pve = MockPveServer(node="pve-node2", vmid=105)
        uri = "pve://root@pam!uniconn:token-secret-123@pve.local:8006/105?verify_ssl=false"
        conn = self._make_pve_connection(uri, mock_pve)

        async with conn:
            # Нода должна автоматически определиться через /api2/json/cluster/resources
            assert isinstance(conn.transport, PveTransport)
            assert conn.transport.node == "pve-node2"

            ping = await conn.ping()
            assert ping.alive is True

            res = await conn.run("echo hello_from_pve_qga")
            assert res.ok
            assert res.stdout.strip() == "hello_from_pve_qga"

    async def test_pve_ticket_csrf_auth_files_and_facts(self) -> None:
        mock_pve = MockPveServer(node="pve-node1", vmid=105)
        mock_pve.qga.files["/etc/resolv.conf"] = b"nameserver 1.1.1.1\n"
        uri = "pve://root@pam:secret-pass@pve.local:8006/105?node=pve-node1&verify_ssl=false"
        conn = self._make_pve_connection(uri, mock_pve)

        async with conn:
            # 1. Чтение файла через GET /agent/file-read
            dns = await conn.files.read_file("/etc/resolv.conf", encoding="utf-8")
            assert dns == "nameserver 1.1.1.1\n"
            assert any(
                m == "GET" and "/agent/file-read" in p
                for m, p, _ in mock_pve.requests_log
            )

            # 2. Запись бинарного файла через POST /agent/file-write с encode=1
            await conn.files.write_file("/etc/custom.bin", b"\x00\x01\xfe\xff", mode=0o600)
            assert mock_pve.qga.files["/etc/custom.bin"] == b"\x00\x01\xfe\xff"
            assert any(
                m == "POST" and "/agent/file-write" in p and (b or {}).get("encode") == 1
                for m, p, b in mock_pve.requests_log
            )

            # 3. Гибридный сбор фактов
            facts = await conn.gather_facts(refresh=True)
            assert facts.hostname == "pve-vm-105"
            assert "pve" in facts.custom
            assert facts.custom["pve"]["vm_status"]["status"] == "running"
            assert any(i.name == "eth0" and "10.20.30.40" in i.ipv4 for i in facts.interfaces)

    async def test_pve_hypervisor_power_and_snapshot_commands(self) -> None:
        mock_pve = MockPveServer(node="pve-node1", vmid=105)
        uri = "pve://root@pam!uniconn:token-secret-123@pve.local:8006/105?node=pve-node1"
        conn = self._make_pve_connection(uri, mock_pve)

        async with conn:
            # Проверка статуса питания ВМ
            st_res = await conn.run("pve power status")
            assert st_res.json()["status"] == "running"

            # Остановка и запуск ВМ с ожиданием UPID
            stop_res = await conn.run("pve power stop")
            assert stop_res.json()["action"] == "stop"
            assert mock_pve.vm_state == "stopped"

            start_res = await conn.run("pve power start")
            assert start_res.json()["action"] == "start"
            assert mock_pve.vm_state == "running"

            # Создание, список, откат и удаление снапшотов
            create_snap = await conn.run(
                "pve snapshot create before_upgrade --description 'Pre-upgrade snapshot' --vmstate"
            )
            assert create_snap.json()["snapshot"] == "before_upgrade"

            list_snap = await conn.run("pve snapshot list")
            snap_names = [s["name"] for s in json.loads(list_snap.stdout)]
            assert "before_upgrade" in snap_names

            rb_snap = await conn.run("pve snapshot rollback before_upgrade")
            assert rb_snap.json()["action"] == "rolled_back"

            del_snap = await conn.run("pve snapshot delete before_upgrade")
            assert del_snap.json()["action"] == "deleted"

    def test_pve_sync_connection_and_cassette_replay(self, tmp_path: Path) -> None:
        mock_qga = MockQgaServer(hostname="sync-qga-vm")
        cfg = ConnectionConfig.from_uri("qga:///tmp/sync_qga.sock")
        async_conn = Connection(QgaTransport(cfg, channel=mock_qga), cfg)
        sync_conn: SyncConnection = async_conn.to_sync()
        cassette_file = tmp_path / "qga_session.yaml"

        with sync_conn:
            with sync_conn.use_cassette(cassette_file, mode="all"):
                res = sync_conn.run("echo sync_parity_ok")
                assert res.ok
                assert res.text == "sync_parity_ok"

        assert cassette_file.exists()
        # Воспроизведение из записанной кассеты без реального QGA-канала
        replay_conn = SyncConnection.from_uri(f"replay://qga?cassette={cassette_file}")
        with replay_conn:
            rep_res = replay_conn.run("echo sync_parity_ok")
            assert rep_res.text == "sync_parity_ok"

    def test_pve_missing_vmid_or_niquests_raises(self) -> None:
        cfg_no_vmid = ConnectionConfig.from_uri("pve://root@pam:pass@pve.local:8006")
        with pytest.raises(ConfigurationError, match="VMID"):
            PveTransport(cfg_no_vmid)

        with patch("uniconn.transports.virtualization.pve.niquests", None), patch(
            "uniconn.transports.virtualization.pve_client.niquests", None
        ):
            cfg = ConnectionConfig.from_uri("pve://root@pam:pass@pve.local:8006/105")
            with pytest.raises(ImportError, match=r"uniconn\[pve\].*uniconn\[bmc\]"):
                PveTransport(cfg)

    async def test_qga_and_pve_cd_env_stdin_and_sudo_pipeline(self) -> None:
        from uniconn.exceptions import FileTransferError
        from uniconn.mcp.registry import mask_uri_secrets

        # 1. QGA: проверка cd(), env(), input и sudo_password через пайплайн Connection
        mock_qga = MockQgaServer(hostname="ctx-vm")
        cfg = ConnectionConfig.from_uri("qga:///tmp/ctx.sock")
        conn = Connection(QgaTransport(cfg, channel=mock_qga), cfg)

        async with conn:
            async with conn.cd("/srv/app"), conn.env(APP_ENV="staging"):
                await conn.run("pwd")
                assert "cd /srv/app && pwd" in mock_qga.executed_commands[-1]
                assert mock_qga.last_env == ["APP_ENV=staging"]

            cat_res = await conn.run("cat", input="hello_stdin_stream\n")
            assert cat_res.stdout == "hello_stdin_stream\n"

            await conn.run("id", sudo=True, sudo_password="my_sudo_pass")
            assert mock_qga.last_input_data is None  # NOPASSWD: пароль не утекает в stdin
            mock_qga.command_handlers["sudo -n"] = (1, "", "sudo: a password is required\n")
            conn._sudo_nopasswd_cache.clear()
            await conn.run("id", sudo=True, sudo_password="my_sudo_pass")
            assert mock_qga.last_input_data == b"my_sudo_pass\n"

        # 2. PVE: проверка cd(), env(), input и fallback чтения при truncated=1
        mock_pve = MockPveServer(node="pve-node1", vmid=105)
        mock_pve.qga.files["/var/log/large.log"] = b"full_untruncated_payload_12345\n"
        mock_pve.force_truncate_reads = True  # type: ignore[attr-defined]
        pve_conn = self._make_pve_connection(
            "pve://root@pam!uniconn:token-secret-123@pve.local:8006/105?node=pve-node1",
            mock_pve,
        )
        async with pve_conn:
            async with pve_conn.cd("/opt/service"), pve_conn.env(SERVICE_MODE="ha"):
                await pve_conn.run(" ./run.sh")
                last_cmd = mock_pve.qga.executed_commands[-1]
                assert "export SERVICE_MODE=ha;" in last_cmd
                assert "cd /opt/service &&" in last_cmd

            pve_cat = await pve_conn.run("cat", input="pve_stdin_ok")
            assert pve_cat.stdout == "pve_stdin_ok"

            # При truncated=1 PveTransport автоматически дочитывает файл через base64 exec fallback
            data = await pve_conn.files.read_file("/var/log/large.log", encoding="utf-8")
            assert data == "full_untruncated_payload_12345\n"

        # 3. Защита от бесконечного цикла / порчи файла при count=0 в guest-file-write
        zero_write_qga = MockQgaServer()
        zero_write_qga._rpc_file_write = lambda args: {"count": 0, "eof": False}  # type: ignore[method-assign]
        client = QgaProtocolClient(zero_write_qga)
        await client.connect()
        with pytest.raises(FileTransferError, match="0 bytes written"):
            await client.write_file("/tmp/broken.bin", b"data")

        # 4. Маскирование секретов в MCP mask_uri_secrets для pve:// с inline env:// и token_secret
        masked1 = mask_uri_secrets(
            "pve://root@pam:env://PVE_PASS@pve.local:8006/105?token_secret=abc12345&node=pve1"
        )
        assert "PVE_PASS" not in masked1
        assert "abc12345" not in masked1
        assert "***REDACTED***" in masked1

    async def test_qga_windows_guest_auto_detection_and_file_ops(self) -> None:
        win_qga = MockQgaServer(
            hostname="win-srv-2022",
            osinfo={
                "id": "mswindows",
                "name": "Microsoft Windows",
                "pretty-name": "Windows Server 2022 Datacenter",
                "version-id": "2022",
                "kernel-release": "20348",
                "machine": "x86_64",
            },
            files={r"C:\Temp\app.conf": b"port=8080\r\n"},
        )
        cfg = ConnectionConfig.from_uri("qga:///tmp/win_qga.sock")
        conn = Connection(QgaTransport(cfg, channel=win_qga), cfg)

        async with conn:
            assert isinstance(conn.transport, QgaTransport)
            assert conn.transport._is_windows is True

            assert await conn.files.exists(r"C:\Temp\app.conf") is True
            st = await conn.files.stat(r"C:\Temp\app.conf")
            assert st.st_size == 11
            entries = await conn.files.listdir(r"C:\Temp")
            assert "app.conf" in entries

            await conn.files.mkdir(r"C:\Temp\SubDir")
            await conn.files.remove_file(r"C:\Temp\app.conf")
            assert await conn.files.exists(r"C:\Temp\app.conf") is False

            facts = await conn.gather_facts(refresh=True)
            assert facts.os_family == "Windows"
            assert facts.hostname == "win-srv-2022"
            assert "qga" in facts.custom

    async def test_qga_streaming_upload_download_and_iter_file_chunks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from uniconn.exceptions import FileTransferError

        mock_qga = MockQgaServer(hostname="stream-vm")
        cfg = ConnectionConfig.from_uri("qga:///tmp/stream_qga.sock")
        transport = QgaTransport(cfg, channel=mock_qga)
        conn = Connection(transport, cfg)

        payload = b"qga-chunk-data!" * 6000  # ~90 KB (> 32 KB single QGA chunk)
        src_file = tmp_path / "qga_src.bin"
        src_file.write_bytes(payload)
        dst_file = tmp_path / "qga_dst.bin"

        def _forbid_read_bytes(self: Path) -> bytes:
            raise AssertionError("QgaTransport.upload() must stream chunks without Path.read_bytes()")

        monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

        up_events: list[tuple[int, int]] = []
        down_events: list[tuple[int, int]] = []

        async with conn:
            await conn.files.upload(
                src_file,
                "/var/tmp/qga_stream.bin",
                progress_callback=lambda done, total: up_events.append((done, total)),
            )
            assert len(up_events) >= 3
            assert up_events[-1] == (len(payload), len(payload))
            assert mock_qga.files["/var/tmp/qga_stream.bin"] == payload
            assert mock_qga._open_files == {}

            chunks = [c async for c in transport.iter_file_chunks("/var/tmp/qga_stream.bin")]
            assert len(chunks) >= 3
            assert b"".join(chunks) == payload
            assert mock_qga._open_files == {}

            await conn.files.download(
                "/var/tmp/qga_stream.bin",
                dst_file,
                progress_callback=lambda done, total: down_events.append((done, total)),
            )
            assert len(down_events) >= 3
            assert down_events[-1] == (len(payload), len(payload))
            with dst_file.open("rb") as fp:
                assert fp.read() == payload

            # Пустой файл
            empty_src = tmp_path / "qga_empty.bin"
            empty_src.write_bytes(b"")
            empty_dst = tmp_path / "qga_empty_dl.bin"
            await conn.files.upload(empty_src, "/var/tmp/qga_empty.bin")
            assert [c async for c in transport.iter_file_chunks("/var/tmp/qga_empty.bin")] == []
            await conn.files.download("/var/tmp/qga_empty.bin", empty_dst)
            assert empty_dst.exists() and empty_dst.stat().st_size == 0

            # Ошибка чтения отсутствующего файла не создаёт пустой локальный файл и не течёт handle
            missing_dst = tmp_path / "qga_missing.bin"
            with pytest.raises(FileTransferError):
                await conn.files.download("/var/tmp/nonexistent.bin", missing_dst)
            assert not missing_dst.exists()
            assert mock_qga._open_files == {}

    async def test_pve_streaming_upload_download_and_iter_file_chunks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from uniconn.exceptions import FileTransferError

        mock_pve = MockPveServer(node="pve-node1", vmid=105)
        mock_pve.max_file_read_bytes = 32768  # Эмулирует truncated=1 для файлов > 32 КБ
        uri = "pve://root@pam!uniconn:token-secret-123@pve.local:8006/105?node=pve-node1&chunk_size=32768"
        cfg = ConnectionConfig.from_uri(uri)
        transport = PveTransport(cfg)
        http_client = transport._build_http_client()
        http_client.create_async_session = lambda: mock_pve  # type: ignore[method-assign]
        transport._custom_http_client = http_client
        conn = Connection(transport, cfg)

        # Бинарный многочанковый payload (~96 KB > 32 KB chunk_size, содержит не-UTF-8 байты)
        payload = (bytes(range(256)) * 380)  # 97 280 bytes
        src_file = tmp_path / "pve_src.bin"
        src_file.write_bytes(payload)
        dst_file = tmp_path / "pve_dst.bin"

        def _forbid_read_bytes(self: Path) -> bytes:
            raise AssertionError("PveTransport.upload() must stream chunks without Path.read_bytes()")

        monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

        up_events: list[tuple[int, int]] = []
        down_events: list[tuple[int, int]] = []

        async with conn:
            await conn.files.upload(
                src_file,
                "/var/tmp/pve_stream.bin",
                progress_callback=lambda done, total: up_events.append((done, total)),
            )
            assert len(up_events) >= 3
            assert up_events[-1] == (len(payload), len(payload))
            assert mock_pve.qga.files["/var/tmp/pve_stream.bin"] == payload

            chunks = [
                c
                async for c in transport.iter_file_chunks(
                    "/var/tmp/pve_stream.bin", chunk_size=32768
                )
            ]
            assert len(chunks) >= 3
            assert b"".join(chunks) == payload

            await conn.files.download(
                "/var/tmp/pve_stream.bin",
                dst_file,
                progress_callback=lambda done, total: down_events.append((done, total)),
            )
            assert len(down_events) >= 3
            assert down_events[-1] == (len(payload), len(payload))
            with dst_file.open("rb") as fp:
                assert fp.read() == payload

            # Пустой файл: корректно загружается и скачивается без ошибок
            empty_src = tmp_path / "pve_empty.bin"
            empty_src.write_bytes(b"")
            empty_dst = tmp_path / "pve_empty_dl.bin"
            await conn.files.upload(empty_src, "/var/tmp/pve_empty.bin")
            assert [c async for c in transport.iter_file_chunks("/var/tmp/pve_empty.bin")] == []
            await conn.files.download("/var/tmp/pve_empty.bin", empty_dst)
            assert empty_dst.exists() and empty_dst.stat().st_size == 0

            # Ошибка скачивания несуществующего файла не оставляет пустой файл на диске
            missing_dst = tmp_path / "pve_missing.bin"
            with pytest.raises(FileTransferError):
                await conn.files.download("/var/tmp/no_such_pve_file.bin", missing_dst)
            assert not missing_dst.exists()

    async def test_pve_truncated_filename_not_misclassified_and_default_chunk_size(self) -> None:
        """Имя файла со словом 'truncated' не вызывает exec fallback, а iter_file_chunks уважает ?chunk_size."""
        from uniconn.exceptions import FileTransferError
        from uniconn.mock.pve_server import MockPveResponse

        mock_pve = MockPveServer(node="pve-node1", vmid=105)
        payload = b"X" * 40000
        mock_pve.qga.files["/var/log/my_file.bin"] = payload

        uri = "pve://root@pam!uniconn:token-secret-123@pve.local:8006/105?node=pve-node1&chunk_size=16384"
        conn = self._make_pve_connection(uri, mock_pve)
        assert isinstance(conn.transport, PveTransport)

        async with conn:
            # Отсутствующий файл со словом truncated в имени должен сразу падать, без запуска agent_exec
            with pytest.raises(FileTransferError, match="failed"):
                await conn.files.read_file("/var/log/truncated_missing.log")
            assert not any("truncated_missing.log" in cmd for cmd in mock_pve.qga.executed_commands)

            # iter_file_chunks() без аргумента chunk_size обязан использовать self.chunk_size (16384)
            chunks = [c async for c in conn.transport.iter_file_chunks("/var/log/my_file.bin")]
            assert [len(c) for c in chunks] == [16384, 16384, 7232]

            # JSON null в exitcode не вызывает TypeError
            orig_req = mock_pve._request

            async def _null_exit_req(method: str, path: str, **kw: Any) -> Any:
                if "/agent/exec-status" in path:
                    return MockPveResponse(
                        200,
                        {"data": {"exited": 1, "exitcode": None, "signal": 15, "out-data": "", "err-data": ""}},
                    )
                return await orig_req(method, path, **kw)

            mock_pve._request = _null_exit_req  # type: ignore[method-assign]
            sig_res = await conn.run("echo test")
            assert sig_res.exit_code == 143

    async def test_pve_ipv6_poll_interval_and_snapshot_flag_validation(self) -> None:
        """PveTransport экранирует IPv6, валидирует poll_interval и строго парсит флаги snapshot create."""
        from uniconn.exceptions import ExecutionError

        cfg_v6 = ConnectionConfig(
            transport="pve",
            host="2001:db8::1",
            port=8006,
            options={"vmid": 105},
        )
        with patch("uniconn.transports.virtualization.pve.get_pve_niquests_module", return_value=MagicMock()):
            tr_v6 = PveTransport(cfg_v6)
        assert tr_v6.base_url == "https://[2001:db8::1]:8006"

        for bad_poll in (0, -0.5, float("nan"), float("inf"), True, "abc"):
            cfg_bad = ConnectionConfig(
                transport="pve",
                host="pve.local",
                port=8006,
                options={"vmid": 105, "poll_interval": bad_poll},
            )
            with (
                patch("uniconn.transports.virtualization.pve.get_pve_niquests_module", return_value=MagicMock()),
                pytest.raises(ConfigurationError, match="poll_interval"),
            ):
                PveTransport(cfg_bad)

        mock_pve = MockPveServer(node="pve-node1", vmid=105)
        conn = self._make_pve_connection(
            "pve://root@pam!uniconn:token-secret-123@pve.local:8006/105?node=pve-node1",
            mock_pve,
        )
        async with conn:
            # Флаг --vmstate перед именем и --description=... парсятся корректно
            res = await conn.run("pve snapshot create --vmstate --description=my-desc snap_ok")
            assert res.json()["snapshot"] == "snap_ok"

            with pytest.raises(ExecutionError, match="Invalid PVE command syntax"):
                await conn.run('pve snapshot create "unclosed')

            with pytest.raises(ExecutionError, match="Missing value for '--description'"):
                await conn.run("pve snapshot create snap_bad --description")

            with pytest.raises(ExecutionError, match="Unsupported flag"):
                await conn.run("pve snapshot create --bogus snap_bad")


def test_guest_base_windows_env_injection_switches_to_encoded_command() -> None:
    """GuestAgentTransportBase на Windows переключается на PowerShell EncodedCommand при спецсимволах в cwd/env."""

    class _DummyGuest(GuestAgentTransportBase):
        @property
        def name(self) -> str:
            return "dummy"

        async def connect(self) -> None:
            self._connected = True

        async def disconnect(self) -> None:
            self._connected = False

        async def run(self, command: str, **kwargs):
            raise NotImplementedError

        async def _guest_exec_raw(self, *args, **kwargs):
            raise NotImplementedError

    cfg = ConnectionConfig(transport="qga", host="win-vm", options={"os_type": "windows"})
    tr = _DummyGuest(cfg)
    prepared = tr._prepare_guest_command(
        "whoami",
        cwd="C:\\work&calc",
        env={"SAFE_KEY": "val&calc"},
        inject_env_in_shell=True,
    )
    assert "-EncodedCommand" in prepared
    assert prepared.startswith("powershell -NoProfile -NonInteractive -EncodedCommand ")


class _MiniQgaResponder:
    """Минимальный обработчик QGA JSON-RPC для локального TCP-сервера и фейкового Named Pipe."""

    def __init__(self) -> None:
        self.files: dict[str, bytearray] = {}
        self.handles: dict[int, tuple[str, str, int]] = {}
        self._next_handle = 10
        self._next_pid = 1000
        self._execs: dict[int, dict[str, Any]] = {}

    def handle_raw_line(self, raw_line: bytes) -> bytes:
        has_sentinel = b"\xff" in raw_line
        if has_sentinel:
            raw_line = raw_line.split(b"\xff")[-1]
        req = json.loads(raw_line.decode("utf-8"))
        cmd = req.get("execute")
        args = req.get("arguments") or {}

        if cmd == "guest-sync-delimited":
            resp = {"return": args["id"]}
            return b"stale-garbage\xff" + json.dumps(resp).encode("utf-8") + b"\n"
        if cmd == "guest-ping":
            return json.dumps({"return": {}}).encode("utf-8") + b"\n"
        if cmd == "guest-get-osinfo":
            return json.dumps(
                {"return": {"id": "ubuntu", "name": "Ubuntu", "pretty-name": "Ubuntu 24.04"}}
            ).encode("utf-8") + b"\n"
        if cmd == "guest-get-host-name":
            return json.dumps({"return": {"host-name": "qemu-vm-01"}}).encode("utf-8") + b"\n"
        if cmd == "guest-network-get-interfaces":
            return json.dumps({"return": []}).encode("utf-8") + b"\n"
        if cmd == "guest-get-fsinfo":
            return json.dumps({"return": []}).encode("utf-8") + b"\n"
        if cmd == "guest-get-vcpus":
            return json.dumps({"return": [{"logical-id": 0, "online": True}]}).encode("utf-8") + b"\n"
        if cmd == "guest-exec":
            pid = self._next_pid
            self._next_pid += 1
            cmd_args = args.get("arg") or []
            shell_cmd = cmd_args[-1] if cmd_args else ""
            if "fail" in shell_cmd:
                self._execs[pid] = {
                    "exited": True,
                    "exitcode": 7,
                    "out-data": base64.b64encode(b"").decode("ascii"),
                    "err-data": base64.b64encode(b"boom\n").decode("ascii"),
                }
            else:
                out = f"ran:{shell_cmd}\n".encode()
                self._execs[pid] = {
                    "exited": True,
                    "exitcode": 0,
                    "out-data": base64.b64encode(out).decode("ascii"),
                    "err-data": "",
                }
            return json.dumps({"return": {"pid": pid}}).encode("utf-8") + b"\n"
        if cmd == "guest-exec-status":
            pid = int(args["pid"])
            return json.dumps({"return": self._execs[pid]}).encode("utf-8") + b"\n"
        if cmd == "guest-file-open":
            path = str(args["path"])
            mode = str(args.get("mode", "r"))
            if "w" in mode:
                self.files[path] = bytearray()
            elif path not in self.files:
                return json.dumps({"error": {"class": "GenericError", "desc": "not found"}}).encode("utf-8") + b"\n"
            h = self._next_handle
            self._next_handle += 1
            self.handles[h] = (path, mode, 0)
            return json.dumps({"return": h}).encode("utf-8") + b"\n"
        if cmd == "guest-file-write":
            h = int(args["handle"])
            path, mode, pos = self.handles[h]
            raw = base64.b64decode(args.get("buf-b64", ""))
            self.files[path].extend(raw)
            self.handles[h] = (path, mode, pos + len(raw))
            return json.dumps({"return": {"count": len(raw), "eof": False}}).encode("utf-8") + b"\n"
        if cmd == "guest-file-read":
            h = int(args["handle"])
            path, mode, pos = self.handles[h]
            count = int(args.get("count", 4096))
            data = bytes(self.files[path][pos : pos + count])
            new_pos = pos + len(data)
            self.handles[h] = (path, mode, new_pos)
            eof = new_pos >= len(self.files[path])
            return json.dumps(
                {
                    "return": {
                        "count": len(data),
                        "buf-b64": base64.b64encode(data).decode("ascii"),
                        "eof": eof,
                    }
                }
            ).encode("utf-8") + b"\n"
        if cmd in ("guest-file-flush", "guest-file-close"):
            if cmd == "guest-file-close":
                self.handles.pop(int(args["handle"]), None)
            return json.dumps({"return": {}}).encode("utf-8") + b"\n"
        return json.dumps({"error": {"desc": f"Unknown command: {cmd}"}}).encode("utf-8") + b"\n"


class _FakeNamedPipeHandle:
    """Синхронный бинарный дескриптор, имитирующий Windows Named Pipe поверх ``_MiniQgaResponder``."""

    def __init__(self, responder: _MiniQgaResponder) -> None:
        self._responder = responder
        self._rx = bytearray()
        self._tx = bytearray()
        self.closed = False

    def write(self, data: bytes) -> int:
        if self.closed:
            raise OSError("Pipe closed")
        self._tx.extend(data)
        while b"\n" in self._tx:
            idx = self._tx.find(b"\n")
            line = bytes(self._tx[: idx + 1])
            del self._tx[: idx + 1]
            self._rx.extend(self._responder.handle_raw_line(line))
        return len(data)

    def flush(self) -> None:
        return None

    def read(self, size: int = 4096) -> bytes:
        if self.closed or not self._rx:
            return b""
        chunk = bytes(self._rx[:size])
        del self._rx[:size]
        return chunk

    def close(self) -> None:
        self.closed = True


class TestQgaTcpAndNamedPipe:
    """Тесты TcpQgaChannel, NamedPipeQgaChannel и URIParser для локального QEMU / Windows."""

    @pytest.mark.asyncio
    async def test_tcp_qga_channel_end_to_end_over_real_local_server(self) -> None:
        """Реальный локальный TCP QGA-сервер: автодетект localhost:port, sync, run, read/write, facts."""
        responder = _MiniQgaResponder()

        async def _client_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    line = await reader.readline()
                    if not line:
                        break
                    writer.write(responder.handle_raw_line(line))
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(_client_handler, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])

        try:
            async with Connection.from_uri(f"qga://127.0.0.1:{port}") as conn:
                transport = conn.transport
                assert isinstance(transport, QgaTransport)
                assert transport.backend == "tcp"
                assert isinstance(transport.client.channel, TcpQgaChannel)  # type: ignore[union-attr]

                ping_res = await conn.ping()
                assert ping_res.alive is True
                assert bool(ping_res) is True
                res_ok = await conn.run("uname -a")
                assert res_ok.ok
                assert res_ok.text == "ran:uname -a"

                res_fail = await conn.run("fail_cmd")
                assert res_fail.exit_code == 7
                assert "boom" in res_fail.stderr

                await conn.files.write_file("/etc/demo.conf", b"hello-tcp-qga")
                content = await conn.files.read_file("/etc/demo.conf")
                assert content == "hello-tcp-qga"

                facts = await transport.gather_qga_native_facts()
                assert facts["hostname"] == "qemu-vm-01"
                assert facts["osinfo"]["id"] == "ubuntu"
        finally:
            server.close()
            await server.wait_closed()

    @pytest.mark.asyncio
    async def test_named_pipe_qga_channel_end_to_end_and_platform_guard(self) -> None:
        """NamedPipeQgaChannel: нормализация путей, отказ на non-Windows и полный протокол с opener."""
        assert is_windows_pipe_path(r"\\.\pipe\qga-vm1") is True
        assert is_windows_pipe_path("//./pipe/qga-vm1") is True
        assert is_windows_pipe_path("/var/run/qga.sock") is False

        assert normalize_windows_pipe_path("qga-vm1") == r"\\.\pipe\qga-vm1"
        assert normalize_windows_pipe_path("//./pipe/qga-vm1") == r"\\.\pipe\qga-vm1"
        assert normalize_windows_pipe_path(r"\\.\pipe\qga-vm1") == r"\\.\pipe\qga-vm1"

        with patch("uniconn.transports.virtualization.qga_protocol.sys.platform", "linux"):
            ch = NamedPipeQgaChannel(r"\\.\pipe\qga-vm1")
            with pytest.raises(ConnectionError, match="only supported on Windows"):
                await ch.open(timeout=1.0)

        responder = _MiniQgaResponder()
        opened_paths: list[str] = []

        def _fake_opener(path: str) -> _FakeNamedPipeHandle:
            opened_paths.append(path)
            return _FakeNamedPipeHandle(responder)

        cfg = ConnectionConfig(
            transport="qga",
            host=r"\\.\pipe\qga-vm1",
            options={"backend": "pipe", "pipe": r"\\.\pipe\qga-vm1", "_pipe_opener": _fake_opener},
        )
        transport = QgaTransport(cfg)
        await transport.connect()
        try:
            assert transport.backend == "pipe"
            assert isinstance(transport.client.channel, NamedPipeQgaChannel)  # type: ignore[union-attr]
            assert opened_paths == [r"\\.\pipe\qga-vm1"]
            assert await transport.ping() is True

            res = await transport.run("echo pipe-ok")
            assert res.ok
            assert res.text == "ran:echo pipe-ok"

            await transport.write_file("/tmp/pipe.txt", b"pipe-payload")
            assert await transport.read_file("/tmp/pipe.txt") == b"pipe-payload"
        finally:
            await transport.disconnect()

    def test_uri_parser_qga_tcp_and_pipe_roundtrip(self) -> None:
        """Разбор и обратная сборка URI для qga tcp и Windows named pipe."""
        cfg_tcp_auto = URIParser.parse("qga://127.0.0.1:4444")
        assert cfg_tcp_auto.host == "127.0.0.1"
        assert cfg_tcp_auto.port == 4444
        assert cfg_tcp_auto.options["backend"] == "tcp"

        cfg_tcp_remote = URIParser.parse("qemu-ga://qemu-lab.local:4455?backend=tcp")
        assert cfg_tcp_remote.transport == "qemu-ga"
        assert cfg_tcp_remote.host == "qemu-lab.local"
        assert cfg_tcp_remote.port == 4455
        assert cfg_tcp_remote.options["backend"] == "tcp"
        rebuilt_tcp = URIParser.from_config(cfg_tcp_remote)
        reparsed_tcp = URIParser.parse(rebuilt_tcp)
        assert reparsed_tcp.host == "qemu-lab.local"
        assert reparsed_tcp.port == 4455
        assert reparsed_tcp.options["backend"] == "tcp"

        cfg_pipe = URIParser.parse(r"qga://?backend=pipe&pipe=\\.\pipe\qga-win11")
        assert cfg_pipe.options["backend"] == "pipe"
        assert cfg_pipe.options["pipe"] == r"\\.\pipe\qga-win11"
        rebuilt_pipe = URIParser.from_config(cfg_pipe)
        reparsed_pipe = URIParser.parse(rebuilt_pipe)
        assert reparsed_pipe.options["backend"] == "pipe"
        assert reparsed_pipe.options["pipe"] == r"\\.\pipe\qga-win11"

        cfg_pipe_auto = URIParser.parse(r"qga://?socket=\\.\pipe\qga-auto")
        assert cfg_pipe_auto.options["backend"] == "pipe"
        assert cfg_pipe_auto.options["pipe"] == r"\\.\pipe\qga-auto"

        cfg_ipv6 = URIParser.parse("qga://[::1]:4444")
        assert cfg_ipv6.host == "::1"
        assert cfg_ipv6.port == 4444
        assert cfg_ipv6.options["backend"] == "tcp"
        rebuilt_ipv6 = URIParser.from_config(cfg_ipv6)
        assert "[::1]:4444" in rebuilt_ipv6
        reparsed_ipv6 = URIParser.parse(rebuilt_ipv6)
        assert reparsed_ipv6.host == "::1"
        assert reparsed_ipv6.port == 4444
        assert reparsed_ipv6.options["backend"] == "tcp"

    def test_qga_invalid_backend_raises_configuration_error(self) -> None:
        """Неподдерживаемый backend в QgaTransport явно отвергается с ConfigurationError."""
        cfg = ConnectionConfig(
            transport="qga",
            host="127.0.0.1",
            port=4444,
            options={"backend": "grpc"},
        )
        with pytest.raises(ConfigurationError, match="Unsupported QGA backend"):
            QgaTransport(cfg)

    @pytest.mark.asyncio
    async def test_named_pipe_qga_open_timeout_closes_orphaned_handle(self) -> None:
        """Если opener вернул дескриптор уже после таймаута open(), дескриптор закрывается без утечки."""
        opened_handles: list[_FakeNamedPipeHandle] = []
        release_open = threading.Event()
        closed_evt = threading.Event()

        class _TrackedPipeHandle(_FakeNamedPipeHandle):
            def close(self) -> None:
                super().close()
                closed_evt.set()

        def _slow_opener(path: str) -> _TrackedPipeHandle:
            _ = path
            release_open.wait(timeout=2.0)
            handle = _TrackedPipeHandle(_MiniQgaResponder())
            opened_handles.append(handle)
            return handle

        ch = NamedPipeQgaChannel(r"\\.\pipe\qga-slow", opener=_slow_opener)
        with pytest.raises(TimeoutError, match="Timed out opening QGA named pipe"):
            await ch.open(timeout=0.05)

        release_open.set()
        assert await asyncio.to_thread(closed_evt.wait, 1.0) is True
        assert len(opened_handles) == 1
        assert opened_handles[0].closed is True
        assert ch.is_open is False


