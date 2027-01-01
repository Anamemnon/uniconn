# tests/unit/services/test_facts_and_provisioning.py
"""Unit-тесты для FactCollector, HostFacts, diff_facts и идемпотентных сервисных провиженеров."""

from __future__ import annotations

import ctypes
import shutil
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from uniconn import (
    Connection,
    DiskInfo,
    EnsureResult,
    FactCollector,
    FactSpec,
    FileSourceSpec,
    HostFacts,
    NetworkInterface,
    Result,
)
from uniconn.services.facts_models import parse_facts_output

SAMPLE_UBUNTU_FACTS_RAW = """\
===UNICONN_SECTION:UNAME===
Linux 6.8.0-45-generic x86_64 web-prod-01
===UNICONN_SECTION:HOSTNAME===
web-prod-01.eu.internal
===UNICONN_SECTION:OS_RELEASE===
NAME="Ubuntu"
VERSION="24.04.1 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 24.04.1 LTS"
===UNICONN_SECTION:UPTIME===
123456.78 987654.32
===UNICONN_SECTION:CPU===
8
===UNICONN_SECTION:MEMINFO===
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:   12288000 kB
Buffers:          512000 kB
Cached:          4096000 kB
===UNICONN_SECTION:DISKS===
Filesystem     Type     1024-blocks     Used Available Capacity Mounted on
/dev/sda1      ext4       104857600 41943040  62914560      40% /
tmpfs          tmpfs        8192000        0   8192000       0% /dev/shm
/dev/sdb1      xfs        209715200 52428800 157286400      25% /data
===UNICONN_SECTION:NET_JSON===
[
  {
    "ifname": "lo",
    "link_type": "loopback",
    "operstate": "UNKNOWN",
    "mtu": 65536,
    "addr_info": [
      {"family": "inet", "local": "127.0.0.1"},
      {"family": "inet6", "local": "::1"}
    ]
  },
  {
    "ifname": "eth0",
    "address": "52:54:00:12:34:56",
    "operstate": "UP",
    "mtu": 1500,
    "addr_info": [
      {"family": "inet", "local": "10.10.0.15"},
      {"family": "inet6", "local": "fe80::5054:ff:fe12:3456"}
    ]
  }
]
===UNICONN_SECTION:NET_TEXT===
===UNICONN_SECTION:END===
"""

SAMPLE_ALPINE_FACTS_RAW = """\
===UNICONN_SECTION:UNAME===
Linux 6.6.30-0-virt aarch64 edge-alpine
===UNICONN_SECTION:HOSTNAME===
edge-alpine
===UNICONN_SECTION:OS_RELEASE===
NAME="Alpine Linux"
ID=alpine
PRETTY_NAME="Alpine Linux v3.20"
===UNICONN_SECTION:UPTIME===
3600.5 7000.0
===UNICONN_SECTION:CPU===
4
===UNICONN_SECTION:MEMINFO===
              total        used        free      shared  buff/cache   available
Mem:     4294967296  1073741824  2147483648           0  1073741824  3221225472
===UNICONN_SECTION:DISKS===
Filesystem           1K-blocks      Used Available Use% Mounted on
/dev/vda1             20971520   5242880  15728640  25% /
===UNICONN_SECTION:NET_JSON===
===UNICONN_SECTION:NET_TEXT===
1: lo:    inet 127.0.0.1/8 scope host lo
2: eth0:  inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0
2: eth0:  inet6 fd00::50/64 scope global
===UNICONN_SECTION:END===
"""


class TestHostFactsParsingAndCollection:
    """Тесты парсинга и сбора HostFacts."""

    def test_parse_ubuntu_facts_full(self) -> None:
        facts = parse_facts_output(SAMPLE_UBUNTU_FACTS_RAW)
        assert isinstance(facts, HostFacts)
        assert facts.os_family == "Debian"
        assert facts.distro == "Ubuntu 24.04.1 LTS"
        assert facts.kernel == "6.8.0-45-generic"
        assert facts.arch == "x86_64"
        assert facts.hostname == "web-prod-01.eu.internal"
        assert facts.uptime_seconds == pytest.approx(123456.78)
        assert facts.cpu_count == 8
        assert facts.memory_total_bytes == 16384000 * 1024
        assert facts.memory_available_bytes == 12288000 * 1024

        # tmpfs отфильтрован, остались / и /data
        assert len(facts.disks) == 2
        assert isinstance(facts.disks[0], DiskInfo)
        assert facts.disks[0].device == "/dev/sda1"
        assert facts.disks[0].mountpoint == "/"
        assert facts.disks[0].fstype == "ext4"
        assert facts.disks[0].use_percent == 40.0

        assert len(facts.interfaces) == 2
        assert isinstance(facts.interfaces[1], NetworkInterface)
        assert facts.interfaces[1].name == "eth0"
        assert facts.interfaces[1].mac == "52:54:00:12:34:56"
        assert facts.interfaces[1].ipv4 == ["10.10.0.15"]
        assert facts.interfaces[1].state == "UP"
        assert facts.interfaces[1].mtu == 1500
        assert facts.to_dict()["hostname"] == "web-prod-01.eu.internal"

    def test_parse_alpine_facts_fallbacks(self) -> None:
        facts = parse_facts_output(SAMPLE_ALPINE_FACTS_RAW)
        assert facts.os_family == "Alpine"
        assert facts.distro == "Alpine Linux v3.20"
        assert facts.arch == "aarch64"
        assert facts.cpu_count == 4
        assert facts.memory_total_bytes == 4294967296
        assert facts.memory_available_bytes == 3221225472
        assert len(facts.disks) == 1
        assert facts.disks[0].mountpoint == "/"
        assert len(facts.interfaces) == 2
        eth0 = next(i for i in facts.interfaces if i.name == "eth0")
        assert eth0.ipv4 == ["192.168.1.50"]
        assert eth0.ipv6 == ["fd00::50"]

    def test_windows_local_facts_multi_disk(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Сбор локальных фактов на Windows обнаруживает все доступные диски и типы ФС."""
        from uniconn.services.facts import _collect_windows_local_facts

        fake_k32 = MagicMock()
        fake_k32.GetLogicalDrives.return_value = (1 << 2) | (1 << 3) | (1 << 6)
        fake_k32.GetDriveTypeW.return_value = 3

        def _fake_get_volume_info(
            root: str, n1: object, s1: int, n2: object, s2: object, n3: object, fs_buf: object, s4: int
        ) -> int:
            if fs_buf is not None:
                fs_buf.value = "NTFS"
            return 1

        fake_k32.GetVolumeInformationW.side_effect = _fake_get_volume_info
        fake_k32.GlobalMemoryStatusEx.return_value = 0
        fake_k32.GetTickCount64.return_value = 120_000

        class FakeWindll:
            kernel32 = fake_k32

        monkeypatch.setattr(ctypes, "windll", FakeWindll(), raising=False)

        usages = {
            "C:\\": (2_000_000_000_000, 500_000_000_000, 1_500_000_000_000),
            "D:\\": (1_000_000_000_000, 200_000_000_000, 800_000_000_000),
            "G:\\": (4_000_000_000_000, 1_000_000_000_000, 3_000_000_000_000),
        }
        monkeypatch.setattr(shutil, "disk_usage", lambda path: usages.get(path, (100, 10, 90)))

        facts = _collect_windows_local_facts("win-host")
        assert facts.os_family == "Windows"
        assert len(facts.disks) == 3
        assert [d.mountpoint for d in facts.disks] == ["C:\\", "D:\\", "G:\\"]
        assert all(d.fstype == "NTFS" for d in facts.disks)
        g_disk = next(d for d in facts.disks if d.device == "G:")
        assert g_disk.total_bytes == 4_000_000_000_000
        assert g_disk.use_percent == 25.0

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
    def test_windows_local_facts_real_environment(self) -> None:
        """Реальный опрос дисков Windows на физической машине."""
        from uniconn.services.facts import _collect_windows_local_facts

        facts = _collect_windows_local_facts("localhost")
        assert facts.os_family == "Windows"
        assert len(facts.disks) >= 1
        for disk in facts.disks:
            assert disk.mountpoint.endswith(":\\")
            assert disk.device.endswith(":")
            assert disk.total_bytes > 0
            assert disk.available_bytes <= disk.total_bytes
            assert 0.0 <= disk.use_percent <= 100.0
            assert disk.fstype != ""

    @pytest.mark.asyncio
    async def test_connection_gather_facts_local_and_cache(self) -> None:
        async with Connection.from_uri("local://") as conn:
            facts1 = await conn.gather_facts()
            assert isinstance(facts1, HostFacts)
            assert facts1.cpu_count >= 1
            assert facts1.memory_total_bytes > 0
            assert facts1.kernel != "Unknown"

            # Повторный вызов возвращает закэшированный объект без нового запроса
            facts2 = await conn.gather_facts(refresh=False)
            assert facts2 is facts1

            # С refresh=True пересобирает факты
            facts3 = await conn.gather_facts(refresh=True)
            assert facts3.hostname == facts1.hostname

    @pytest.mark.asyncio
    async def test_connection_gather_facts_dry_run(self) -> None:
        async with Connection.from_uri("local://?host=dry-node", dry_run=True) as conn:
            facts = await conn.gather_facts()
            assert facts.os_family == "Unknown"

    @pytest.mark.asyncio
    async def test_fact_collector_spec_files_native_read(self, tmp_path: Path) -> None:
        """FactCollector считывает файлы из spec.files нативно через conn.read_file без shell head."""
        sample_file = tmp_path / "app_version.txt"
        sample_file.write_text("v2.5.1-custom\n", encoding="utf-8")

        json_file = tmp_path / "metadata.json"
        json_file.write_text('{"env": "production", "tier": 1}\n', encoding="utf-8")

        async with Connection.from_uri("local://") as conn:
            spec = FactSpec(
                files=[
                    FileSourceSpec(name="version", path=str(sample_file), max_bytes=6),
                    FileSourceSpec(name="meta", path=str(json_file), parse_json=True),
                ]
            )
            collector = FactCollector(conn)
            facts = HostFacts(hostname="test-host")
            await collector._collect_spec_sources(facts, spec, default_timeout=5.0)

            assert facts.custom["version"] == "v2.5.1"
            assert facts.custom["meta"] == {"env": "production", "tier": 1}

    def test_parse_macos_darwin_facts_fallbacks(self) -> None:
        """Парсер фактов корректно разбирает вывод macOS sw_vers и sysctl."""
        raw_macos = (
            "===UNICONN_SECTION:UNAME===\n"
            "Darwin 23.5.0 arm64 macbook-pro\n"
            "===UNICONN_SECTION:HOSTNAME===\n"
            "macbook-pro.local\n"
            "===UNICONN_SECTION:OS_RELEASE===\n"
            "ProductName:\tmacOS\n"
            "ProductVersion:\t14.5\n"
            "BuildVersion:\t23F79\n"
            "===UNICONN_SECTION:UPTIME===\n"
            "{ sec = 1700000000, usec = 0 } Tue Nov 14 22:13:20 2023\n"
            "===UNICONN_SECTION:CPU===\n"
            "12\n"
            "===UNICONN_SECTION:MEMINFO===\n"
            "34359738368\n"
            "===UNICONN_SECTION:DISKS===\n"
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
            "/dev/disk3s1s1 482797652 120000000 362797652 25% /\n"
            "===UNICONN_SECTION:NET_JSON===\n"
            "===UNICONN_SECTION:NET_TEXT===\n"
            "===UNICONN_SECTION:END===\n"
        )
        facts = parse_facts_output(raw_macos)
        assert facts.os_family == "Darwin"
        assert facts.distro == "macOS 14.5"
        assert facts.kernel == "23.5.0"
        assert facts.arch == "arm64"
        assert facts.hostname == "macbook-pro.local"
        assert facts.cpu_count == 12
        assert facts.memory_total_bytes == 34359738368
        assert facts.uptime_seconds > 0.0
        assert len(facts.disks) == 1
        assert facts.disks[0].mountpoint == "/"

    @pytest.mark.asyncio
    async def test_remote_windows_ssh_powershell_fallback_and_ttl(self) -> None:
        """FactCollector переключается на PowerShell при сбое POSIX-скрипта и соблюдает TTL кэша."""
        import time as time_mod

        win_json = (
            '{"hostname":"WIN-SRV-01","distro":"Microsoft Windows Server 2022 Standard",'
            '"kernel":"10.0.20348","arch":"64-bit","cpu_count":16,'
            '"mem_total":68719476736,"mem_avail":34359738368,"uptime":7200.5,'
            '"disks":[{"device":"C:","total":500000000000,"free":250000000000,"fstype":"NTFS"}]}'
        )
        conn = Connection.from_uri("ssh://Administrator@10.0.0.77")
        conn.run = AsyncMock(  # type: ignore[method-assign]
            side_effect=[
                # 1. POSIX FACT_COLLECTION_SCRIPT возвращает ошибку/пусто на Windows
                Result(exit_code=1, stdout="", stderr="not recognized", duration=0.02, command="uname"),
                # 2. WINDOWS_FACT_POWERSHELL_SCRIPT возвращает JSON
                Result(exit_code=0, stdout=win_json, stderr="", duration=0.1, command="powershell"),
                # 3. Повторный сбор после истечения TTL
                Result(exit_code=1, stdout="", stderr="", duration=0.02, command="uname"),
                Result(exit_code=0, stdout=win_json, stderr="", duration=0.1, command="powershell"),
            ]
        )

        facts1 = await conn.gather_facts(ttl=60.0)
        assert facts1.os_family == "Windows"
        assert facts1.distro == "Microsoft Windows Server 2022 Standard"
        assert facts1.arch == "x86_64"
        assert facts1.cpu_count == 16
        assert len(facts1.disks) == 1
        assert facts1.disks[0].mountpoint == "C:\\"
        assert conn.run.await_count == 2

        # В пределах TTL возвращается кэш без сетевых вызовов
        facts_cached = await conn.gather_facts(ttl=60.0)
        assert facts_cached is facts1
        assert conn.run.await_count == 2

        # Сдвигаем _cached_at в прошлое -> TTL истёк -> выполняется повторный опрос
        conn._facts_collector._cached_at = time_mod.monotonic() - 120.0
        facts_refreshed = await conn.gather_facts(ttl=60.0)
        assert facts_refreshed.hostname == "WIN-SRV-01"
        assert conn.run.await_count == 4


class TestIdempotentEnsureMethods:
    """Тесты идемпотентных проверок ensure_line, ensure_package, ensure_service."""

    @pytest.mark.asyncio
    async def test_ensure_line_lifecycle(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "app.conf"
        async with Connection.from_uri("local://") as conn:
            # 1. Создание файла с нуля
            res1 = await conn.state.ensure_line(cfg_file, "listen_port = 8080")
            assert isinstance(res1, EnsureResult)
            assert res1.ok is True
            assert res1.changed is True
            assert cfg_file.read_text(encoding="utf-8") == "listen_port = 8080\n"

            # 2. Повторный вызов — идемпотентно (changed=False)
            res2 = await conn.state.ensure_line(cfg_file, "listen_port = 8080")
            assert res2.changed is False

            # 3. Замена по регулярному выражению с созданием .bak
            res3 = await conn.state.ensure_line(
                cfg_file,
                "listen_port = 9090",
                regex=r"^listen_port\s*=",
                backup=True,
            )
            assert res3.changed is True
            assert cfg_file.read_text(encoding="utf-8") == "listen_port = 9090\n"
            assert (tmp_path / "app.conf.bak").read_text(encoding="utf-8") == "listen_port = 8080\n"

            # 4. Удаление строки (state="absent")
            res4 = await conn.state.ensure_line(cfg_file, "listen_port = 9090", state="absent")
            assert res4.changed is True
            assert cfg_file.read_text(encoding="utf-8") == ""

            # 5. Повторное удаление — changed=False
            res5 = await conn.state.ensure_line(cfg_file, "listen_port = 9090", state="absent")
            assert res5.changed is False
            assert res5.to_dict()["state"] == "absent"

    @pytest.mark.asyncio
    async def test_ensure_package_mocked_managers(self) -> None:
        async with Connection.from_uri("local://") as conn:
            run_mock = AsyncMock(
                side_effect=[
                    # 1-й вызов: проверка dpkg-query -> пакет отсутствует (exit_code=1)
                    Result(exit_code=1, stdout="", stderr="", duration=0.01, command="dpkg-query"),
                    # 2-й вызов: apt-get install -> успех (exit_code=0)
                    Result(exit_code=0, stdout="installed", stderr="", duration=0.1, command="apt-get"),
                    # 3-й вызов: повторная проверка -> уже установлен (exit_code=0)
                    Result(exit_code=0, stdout="install ok installed", stderr="", duration=0.01, command="dpkg-query"),
                ]
            )
            conn.run = run_mock  # type: ignore[method-assign]

            res_install = await conn.state.ensure_package("htop", state="present", manager="apt", update_cache=True)
            assert res_install.ok is True
            assert res_install.changed is True
            assert "apt" in res_install.details

            res_noop = await conn.state.ensure_package("htop", state="present", manager="apt")
            assert res_noop.ok is True
            assert res_noop.changed is False

    @pytest.mark.asyncio
    async def test_ensure_service_mocked(self) -> None:
        async with Connection.from_uri("local://") as conn:
            run_mock = AsyncMock(
                side_effect=[
                    # 1. is-active -> 3 (не активен)
                    Result(exit_code=3, stdout="", stderr="", duration=0.01, command="systemctl is-active"),
                    # 2. is-enabled -> 1 (не включён)
                    Result(exit_code=1, stdout="", stderr="", duration=0.01, command="systemctl is-enabled"),
                    # 3. start && enable -> 0
                    Result(exit_code=0, stdout="", stderr="", duration=0.05, command="systemctl start"),
                ]
            )
            conn.run = run_mock  # type: ignore[method-assign]

            res = await conn.state.ensure_service("nginx", state="started", enabled=True, manager="systemd")
            assert res.ok is True
            assert res.changed is True
            assert "start" in res.details
            assert "enable" in res.details



class TestProvisioningPackageDecomposition:
    """Тесты модульной декомпозиции пакета uniconn.services.provisioning и паттернов проектирования."""

    def test_submodule_exports_and_backward_compatibility(self) -> None:
        import re

        from uniconn.services import provisioning
        from uniconn.services.provisioning import (
            ChangePlan,
            PackageManagerStrategy,
            ServiceManagerStrategy,
            StateManagementService,
            UserAttributeSpec,
            build_useradd_command,
            facade,
            files,
            packages,
            resolve_service_transition,
            service_managers,
            system,
            transform_authorized_keys,
            transform_lines_absent,
            transform_lines_present,
        )

        # Проверка доступности классов через корневой пакет и подмодули
        assert provisioning.PackageManagerStrategy is packages.PackageManagerStrategy is PackageManagerStrategy
        assert provisioning.ServiceManagerStrategy is service_managers.ServiceManagerStrategy is ServiceManagerStrategy
        assert provisioning.StateManagementService is facade.StateManagementService is StateManagementService
        assert provisioning.ensure_file is files.ensure_file
        assert provisioning.ensure_user is system.ensure_user

        # Паттерн 1: ChangePlan
        plan = ChangePlan(target="/etc/demo.conf", state="present", is_dry_run=False)
        assert plan.changed is False
        noop_res = plan.to_result(
            unchanged_details="Noop",
            changed_prefix="Updated",
            dry_run_prefix="[DRY-RUN] Would update",
        )
        assert noop_res.changed is False
        assert noop_res.diff is None

        plan.add_text_diff(
            "a=1\n",
            "a=2\n",
            fromfile="a:/etc/demo.conf",
            tofile="b:/etc/demo.conf",
            action="updated content",
        )
        plan.record("mode 0o600 -> 0o644")
        assert plan.changed is True
        assert plan.full_diff is not None and "-a=1" in plan.full_diff and "+a=2" in plan.full_diff
        changed_res = plan.to_result(
            unchanged_details="Noop",
            changed_prefix="File /etc/demo.conf",
            dry_run_prefix="[DRY-RUN]",
        )
        assert changed_res.changed is True
        assert "updated content, mode 0o600 -> 0o644" in changed_res.details

        # Паттерн 3: Таблица переходов состояний сервиса
        assert resolve_service_transition("started", is_active=True) is None
        assert resolve_service_transition("started", is_active=False) == "start"
        assert resolve_service_transition("stopped", is_active=True) == "stop"
        assert resolve_service_transition("stopped", is_active=False) is None
        assert resolve_service_transition("restarted", is_active=True) == "restart"
        assert resolve_service_transition("reloaded", is_active=False) == "reload"

        # Паттерн 4: Декларативная сборка useradd через UserAttributeSpec
        spec = UserAttributeSpec(name="shell", cli_flag="-s", quote_value=True)
        assert spec.format_cli_arg("/bin/zsh") == "/bin/zsh"
        cmd = build_useradd_command(
            "ops",
            uid=2001,
            group="admin",
            groups=["docker", "sudo"],
            shell="/bin/bash",
            home="/home/ops",
            create_home=True,
            system=True,
        )
        assert cmd == "useradd -r -m -u 2001 -g admin -G docker,sudo -s /bin/bash -d /home/ops ops"

        # Паттерн 5: Чистые функции трансформации строк и authorized_keys
        lines_out, changed, _ = transform_lines_present(
            ["port=80", "port=8080", "host=localhost"],
            "port=9000",
            re.compile(r"^port="),
            path_str="/etc/app.ini",
            file_exists=True,
        )
        assert changed is True
        assert lines_out == ["port=9000", "host=localhost"]

        lines_abs, changed_abs, _ = transform_lines_absent(
            lines_out,
            "port=9000",
            None,
            path_str="/etc/app.ini",
        )
        assert changed_abs is True
        assert lines_abs == ["host=localhost"]

        keys = transform_authorized_keys(
            ["ssh-ed25519 AAA1", "ssh-ed25519 AAA2"],
            ["ssh-ed25519 AAA2", "ssh-ed25519 AAA3"],
            state="present",
            exclusive=False,
        )
        assert keys == ["ssh-ed25519 AAA1", "ssh-ed25519 AAA2", "ssh-ed25519 AAA3"]

    @pytest.mark.asyncio
    async def test_provisioning_and_file_ops_honor_dry_run_false_override(self, tmp_path: Path) -> None:
        """Явный dry_run=False перекрывает conn.dry_run=True в ensure_package, ensure_service и conn.files."""
        async with Connection.from_uri("local://", dry_run=True) as conn:
            f = tmp_path / "override.txt"
            d = tmp_path / "override_dir"
            await conn.files.mkdir(d, dry_run=False)
            assert d.is_dir()
            await conn.files.write_file(f, "hello\n", dry_run=False)
            assert f.read_text(encoding="utf-8") == "hello\n"
            await conn.files.write_template(f, "k=$v", {"v": "ok"}, dry_run=False)
            assert f.read_text(encoding="utf-8") == "k=ok"
            await conn.files.remove_file(f, dry_run=False)
            assert not f.exists()

            pkg_mock = AsyncMock(
                side_effect=[
                    Result(exit_code=1, stdout="", stderr="", duration=0.01, command="dpkg-query"),
                    Result(exit_code=0, stdout="installed", stderr="", duration=0.01, command="apt-get"),
                ]
            )
            conn.run = pkg_mock  # type: ignore[method-assign]
            res_pkg = await conn.state.ensure_package("htop", manager="apt", dry_run=False)
            assert res_pkg.ok is True
            assert res_pkg.changed is True
            assert res_pkg.dry_run is False
            assert pkg_mock.await_args_list[-1].kwargs["dry_run"] is False

            svc_mock = AsyncMock(
                side_effect=[
                    Result(exit_code=3, stdout="", stderr="", duration=0.01, command="systemctl is-active"),
                    Result(exit_code=0, stdout="", stderr="", duration=0.01, command="systemctl start"),
                ]
            )
            conn.run = svc_mock  # type: ignore[method-assign]
            res_svc = await conn.state.ensure_service("nginx", state="started", manager="systemd", dry_run=False)
            assert res_svc.ok is True
            assert res_svc.changed is True
            assert res_svc.dry_run is False
            assert svc_mock.await_args_list[-1].kwargs["dry_run"] is False

    @pytest.mark.asyncio
    async def test_ensure_file_sudo_remote_delegates_to_safe_atomic_staging(self, tmp_path: Path) -> None:
        """ensure_file(..., sudo=True, backup=False) использует безопасный _stage_and_sudo_move (umask 077, chown 0:0)."""

        conn = Connection.from_uri("ssh://ops@app-node", dry_run=True)
        conn._transport._connected = True
        conn._create_temp_dir = AsyncMock(return_value="/tmp/u_stage")  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]
        conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        ran: list[tuple[str, bool]] = []

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            cmd_str = str(cmd)
            ran.append((cmd_str, bool(kwargs.get("sudo", False))))
            if cmd_str.startswith("test -f "):
                return Result(exit_code=1, stdout="", stderr="", duration=0.01, command=cmd_str)
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd_str)

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        res = await conn.state.ensure_file(
            "/etc/app/service.conf",
            content="port=9090\n",
            mode=0o640,
            sudo=True,
            backup=False,
            dry_run=False,
        )
        assert res.ok is True
        assert res.changed is True
        assert res.dry_run is False
        assert any(
            sudo and "umask 077" in cmd and "chown 0:0" in cmd and "mv -f" in cmd
            for cmd, sudo in ran
        )

    @pytest.mark.asyncio
    async def test_write_file_sudo_dry_run_false_creates_real_temp_dir(self) -> None:
        """write_file(..., sudo=True, dry_run=False) на dry_run=True создаёт реальный staging temp_dir."""

        conn = Connection.from_uri("ssh://ops@app-node", dry_run=True)
        conn._transport._connected = True
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        ran: list[Any] = []

        async def fake_run(cmd: Any, **kwargs: Any) -> Result:
            ran.append((cmd, kwargs.get("dry_run")))
            if isinstance(cmd, list) and cmd[:2] == ["mktemp", "-d"]:
                return Result(exit_code=0, stdout="/tmp/uniconn_real123\n", stderr="", duration=0.01, command="mktemp")
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=str(cmd))

        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
        await conn.files.write_file("/etc/app/x.conf", "v=1\n", mode=0o600, sudo=True, dry_run=False)

        assert any(
            isinstance(cmd, list) and cmd[:2] == ["mktemp", "-d"] and dr is False
            for cmd, dr in ran
        )
        assert conn._transport.write_file.await_args is not None
        staged_path = conn._transport.write_file.await_args.args[0]
        assert staged_path.startswith("/tmp/uniconn_real123/")
        assert any(isinstance(cmd, list) and cmd == ["rm", "-rf", "/tmp/uniconn_real123"] and dr is False for cmd, dr in ran)


def test_diff_facts_detects_configuration_drift() -> None:
    """Проверить сравнение HostFacts между хостами и формирование FactsDiffReport."""
    from uniconn import ConnectionPool, FactsDiffReport, HostFacts, diff_facts

    facts_map = {
        "web-01": HostFacts(
            os_family="Debian",
            distro="Ubuntu 24.04",
            kernel="6.8.0",
            arch="x86_64",
            cpu_count=4,
            memory_total_bytes=8192 * 1024 * 1024,
        ),
        "web-02": HostFacts(
            os_family="Debian",
            distro="Ubuntu 24.04",
            kernel="6.8.0",
            arch="x86_64",
            cpu_count=4,
            memory_total_bytes=8192 * 1024 * 1024,
        ),
        "web-03": HostFacts(
            os_family="Debian",
            distro="Ubuntu 22.04",
            kernel="5.15.0",
            arch="x86_64",
            cpu_count=2,
            memory_total_bytes=4096 * 1024 * 1024,
        ),
    }
    report = diff_facts(facts_map, baseline_host="web-01")
    assert isinstance(report, FactsDiffReport)
    assert report.has_drift is True
    assert report.baseline_host == "web-01"
    assert report.in_sync_hosts == ["web-01", "web-02"]
    assert "web-03" in report.drifted_hosts
    assert report.drifted_hosts["web-03"]["cpu_count"] == {"expected": 4, "actual": 2}
    assert report.drifted_hosts["web-03"]["memory_total_mb"] == {"expected": 8192, "actual": 4096}
    assert report.to_dict()["has_drift"] is True

    from uniconn.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError, match="not found in facts_map"):
        diff_facts(facts_map, baseline_host="unknown-host")

    pool = ConnectionPool(["local://?host=n1", "local://?host=n2"])
    with pool.to_sync() as sync_pool:
        live_report = sync_pool.diff_facts()
        assert live_report.has_drift is False
        assert len(live_report.in_sync_hosts) == 2


def test_package_and_service_strategies() -> None:
    """Проверка изолированных стратегий пакетных и сервисных менеджеров."""
    from uniconn.services.provisioning import (
        AptStrategy,
        PackageManagerStrategy,
        ServiceManagerStrategy,
        SystemdStrategy,
    )

    apt = PackageManagerStrategy.for_manager("apt")
    assert isinstance(apt, AptStrategy)
    assert "dpkg-query" in apt.check_installed_cmd("nginx")
    assert "apt-get install" in apt.install_cmd(["nginx"])
    assert "apt-get remove" in apt.remove_cmd(["nginx"])

    systemd = ServiceManagerStrategy.for_system("systemd")
    assert isinstance(systemd, SystemdStrategy)
    assert "is-active" in systemd.status_cmd("nginx")
    assert "systemctl start" in systemd.action_cmd("nginx", "start")
    assert "systemctl stop" in systemd.action_cmd("nginx", "stop")
    assert "systemctl restart" in systemd.action_cmd("nginx", "restart")
    assert "systemctl reload" in systemd.action_cmd("nginx", "reload")


@pytest.mark.asyncio
async def test_external_tool_runner_blocks_unsafe_artifact_glob() -> None:
    """ExternalToolRunner.run_tool отвергает artifact_glob с шелл-метасимволами."""
    from uniconn.services.facts import ExternalToolRunner
    from uniconn.services.facts_models import ExternalToolSpec

    async with Connection.from_uri("local://") as conn:
        runner = ExternalToolRunner(conn)
        bad_spec = ExternalToolSpec(
            name="bad",
            command="echo ok",
            output_mode="artifact",
            artifact_glob="/tmp/*.json; rm -rf /",
        )
        res = await runner.run_tool(bad_spec)
        assert isinstance(res, dict)
        assert res["ok"] is False
        assert "Unsafe characters in artifact_glob" in res["error"]

        for extra_bad in ("/tmp/a\x00b.tar.gz", "-exec rm -rf /"):
            res_extra = await runner.run_tool(
                ExternalToolSpec(
                    name="bad2",
                    command="echo ok",
                    output_mode="artifact",
                    artifact_glob=extra_bad,
                )
            )
            assert res_extra["ok"] is False
            assert "Unsafe characters in artifact_glob" in res_extra["error"]


@pytest.mark.asyncio
async def test_external_tool_runner_forwards_sudo_to_glob_and_matches_windows_path(
    tmp_path: Path,
) -> None:
    """ExternalToolRunner прокидывает sudo/sudo_user в glob_cmd с `--` и матчит Windows-пути."""
    from uniconn.services.facts import _ARTIFACT_PATH_RE, ExternalToolRunner
    from uniconn.services.facts_models import ExternalToolSpec

    m = _ARTIFACT_PATH_RE.search("Saved report to C:\\Temp\\diag_01.tar.gz")
    assert m is not None and m.group(1) == "C:\\Temp\\diag_01.tar.gz"
    m_list = _ARTIFACT_PATH_RE.search("[/tmp/a.log,/tmp/b.log]")
    assert m_list is not None and m_list.group(1) == "/tmp/a.log"
    m_amp = _ARTIFACT_PATH_RE.search("path=/tmp/a.txt&x=/tmp/b.txt")
    assert m_amp is not None and m_amp.group(1) == "/tmp/a.txt"
    assert _ARTIFACT_PATH_RE.search("Downloaded from http://host/file.json") is None

    conn = Connection.from_uri("ssh://ops@host")
    recorded: list[tuple[str, dict[str, Any]]] = []

    async def fake_run(cmd: str, **kwargs: Any) -> Result:
        recorded.append((cmd, kwargs))
        if cmd.startswith("ls -1td -- "):
            return Result(exit_code=0, stdout="/root/sos.tar.xz\n", stderr="", duration=0.0, command=cmd)
        return Result(exit_code=0, stdout="", stderr="", duration=0.0, command=cmd)

    conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]
    conn.files.download = AsyncMock()  # type: ignore[method-assign]

    runner = ExternalToolRunner(conn)
    spec = ExternalToolSpec(
        name="sos",
        command="sosreport --batch",
        output_mode="artifact",
        artifact_glob="/root/sos*.tar.xz",
        sudo=True,
        sudo_user="root",
        local_dir=str(tmp_path),
    )
    out = await runner.run_tool(spec)
    assert out["ok"] is True
    glob_calls = [(c, kw) for c, kw in recorded if c.startswith("ls -1td -- ")]
    assert len(glob_calls) == 1
    assert glob_calls[0][1].get("sudo") is True
    assert glob_calls[0][1].get("sudo_user") == "root"


@pytest.mark.asyncio
async def test_state_gather_facts_ttl_and_bsd_stat_owner_group() -> None:
    """state.gather_facts прокидывает ttl, а get_owner_group использует BSD stat -f '%Su:%Sg'."""
    from uniconn.services.provisioning._plan import get_owner_group

    conn = Connection.from_uri("ssh://bsd-host")
    conn.gather_facts = AsyncMock(return_value=MagicMock())  # type: ignore[method-assign]
    await conn.state.gather_facts(refresh=True, ttl=42.5)
    conn.gather_facts.assert_awaited_once_with(
        refresh=True,
        timeout=None,
        spec=None,
        ttl=42.5,
    )

    conn.run = AsyncMock(  # type: ignore[method-assign]
        return_value=Result(
            exit_code=0,
            stdout="root:wheel\n",
            stderr="",
            duration=0.01,
            command="stat",
            host="bsd-host",
        )
    )
    owner, group = await get_owner_group(conn, "/etc/hosts")
    assert (owner, group) == ("root", "wheel")
    called_cmd = conn.run.call_args[0][0]
    assert "-f '%Su:%Sg'" in called_cmd


def test_sysv_and_universal_service_enable_do_not_hardcode_systemctl() -> None:
    """SysVStrategy и UniversalServiceStrategy формируют команды автозагрузки без жёсткой привязки к systemctl."""
    from uniconn.services.provisioning.service_managers import SysVStrategy, UniversalServiceStrategy

    sysv = SysVStrategy()
    assert "systemctl" not in sysv.is_enabled_cmd("nginx")
    assert "systemctl" not in sysv.set_enabled_cmd("nginx", True)
    assert "update-rc.d" in sysv.set_enabled_cmd("nginx", True)

    uni = UniversalServiceStrategy()
    assert "rc-update" in uni.is_enabled_cmd("nginx")
    assert "update-rc.d" in uni.set_enabled_cmd("nginx", False)


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_gather_facts_custom_only_does_not_pollute_builtin_cache(tmp_path: Path) -> None:
    """Вызов gather_facts с include_builtin=False не затирает кэш встроенных системных фактов."""
    marker_file = tmp_path / "release.txt"
    marker_file.write_text("custom-1.0\n", encoding="utf-8")

    async with Connection.from_uri("local://") as conn:
        partial = await conn.gather_facts(
            spec=FactSpec(
                include_builtin=False,
                files=[FileSourceSpec(name="rel", path=str(marker_file))],
            )
        )
        assert partial.kernel == "Unknown"
        assert str(partial.custom["rel"]).strip() == "custom-1.0"
        assert conn._cached_facts is None

        full = await conn.gather_facts()
        assert full.kernel != "Unknown"
        assert conn._cached_facts is full




