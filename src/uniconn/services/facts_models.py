# src/uniconn/services/facts_models.py
"""Модели и парсеры системных фактов (HostFacts, FactSpec, FactsDiffReport)."""

from __future__ import annotations

import json
import re
import shlex
import time
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field

from ..exceptions import ConfigurationError


class CustomCommandSpec(BaseModel):
    """Спецификация пользовательской команды для сбора фактов и статических логов."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    name: str
    command: str
    parse_json: bool = False
    timeout: float | None = None
    sudo: bool = False
    sudo_user: str | None = None
    env: dict[str, str] | None = None
    cwd: str | None = None
    merge_stderr: bool = False
    when: Literal["pre", "post", "both", "post_reboot"] = "pre"
    save_as: Literal["fact", "file", "both"] = "fact"
    filename: str | None = None
    uri: str | None = None
    compare_in_diff: bool = True
    mask_secrets: bool = True


class FileSourceSpec(BaseModel):
    """Спецификация системного, лог- или конфигурационного файла для сбора фактов."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    name: str
    path: str
    max_bytes: int | None = 65536
    read_from: Literal["head", "tail", "full"] = "head"
    parse_json: bool = False
    sudo: bool = False
    sudo_user: str | None = None
    timeout: float | None = None
    when: Literal["pre", "post", "both", "post_reboot"] = "pre"
    save_as: Literal["fact", "file", "both"] = "fact"
    filename: str | None = None
    uri: str | None = None
    compare_in_diff: bool = True
    mask_secrets: bool = True


class ExternalToolSpec(BaseModel):
    """Спецификация внешней диагностической утилиты (lshw, smartctl, sosreport и др.)."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    name: str
    command: str
    binary: str | None = None
    output_mode: Literal["stdout", "json", "artifact"] = "stdout"
    artifact_glob: str | None = None
    local_dir: str | None = None
    cleanup_remote: bool = True
    timeout: float | None = 120.0
    sudo: bool = False
    sudo_user: str | None = None
    env: dict[str, str] | None = None
    cwd: str | None = None
    when: Literal["pre", "post", "both", "post_reboot"] = "pre"
    uri: str | None = None
    mask_secrets: bool = True

    def resolved_binary(self) -> str:
        """Определить имя исполняемого файла для проверки наличия на хосте."""
        if self.binary:
            return self.binary
        parts = shlex.split(self.command)
        if not parts:
            return ""
        for token in parts:
            if token in ("sudo", "env") or "=" in token or token.startswith("-"):
                continue
            return token
        return parts[0]


class FactSpec(BaseModel):
    """Декларативная спецификация источников данных для ``gather_facts``."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    include_builtin: bool = True
    max_concurrency: int = 1
    commands: list[CustomCommandSpec] = Field(default_factory=list)
    files: list[FileSourceSpec] = Field(default_factory=list)
    tools: list[ExternalToolSpec] = Field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        """Создать ``FactSpec`` из словаря (поддерживает краткую и полную запись)."""
        payload: dict[str, Any] = dict(data.get("facts", data))
        raw_cmds = payload.get("commands", [])
        cmds: list[CustomCommandSpec | dict[str, Any]] = []
        if isinstance(raw_cmds, Mapping):
            for k, v in raw_cmds.items():
                if isinstance(v, str):
                    cmds.append(CustomCommandSpec(name=str(k), command=v))
                elif isinstance(v, Mapping):
                    cmds.append({"name": str(k), **v})
        elif isinstance(raw_cmds, Sequence):
            cmds.extend(raw_cmds)

        raw_files = payload.get("files", [])
        files: list[FileSourceSpec | dict[str, Any]] = []
        if isinstance(raw_files, Mapping):
            for k, v in raw_files.items():
                if isinstance(v, str):
                    files.append(FileSourceSpec(name=str(k), path=v))
                elif isinstance(v, Mapping):
                    files.append({"name": str(k), **v})
        elif isinstance(raw_files, Sequence):
            files.extend(raw_files)

        raw_tools = payload.get("tools", [])
        tools: list[ExternalToolSpec | dict[str, Any]] = []
        if isinstance(raw_tools, Mapping):
            for k, v in raw_tools.items():
                if isinstance(v, str):
                    tools.append(ExternalToolSpec(name=str(k), command=v))
                elif isinstance(v, Mapping):
                    tools.append({"name": str(k), **v})
        elif isinstance(raw_tools, Sequence):
            tools.extend(raw_tools)

        return cls(
            include_builtin=bool(payload.get("include_builtin", True)),
            max_concurrency=max(1, int(payload.get("max_concurrency", 1))),
            commands=[
                c if isinstance(c, CustomCommandSpec) else CustomCommandSpec(**c)
                for c in cmds
            ],
            files=[
                f if isinstance(f, FileSourceSpec) else FileSourceSpec(**f)
                for f in files
            ],
            tools=[
                t if isinstance(t, ExternalToolSpec) else ExternalToolSpec(**t)
                for t in tools
            ],
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Self:
        """Загрузить ``FactSpec`` из YAML, JSON или TOML файла."""
        filepath = Path(path)
        content = filepath.read_text(encoding="utf-8")
        suffix = filepath.suffix.lower()
        if suffix in (".yaml", ".yml"):
            import yaml

            loader_cls = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            data = yaml.load(content, Loader=loader_cls) or {}
        elif suffix == ".json":
            data = json.loads(content)
        elif suffix == ".toml":
            data = tomllib.loads(content)
        else:
            raise ConfigurationError(
                f"Unsupported FactSpec file format: {filepath.suffix}. "
                "Use .yaml, .yml, .json or .toml"
            )
        if not isinstance(data, Mapping):
            raise ConfigurationError(f"FactSpec file {filepath} must contain a mapping")
        return cls.from_dict(data)

    @classmethod
    def coerce(
        cls, spec: FactSpec | Mapping[str, Any] | str | Path | None
    ) -> FactSpec | None:
        """Привести входной аргумент ``spec`` к экземпляру ``FactSpec``."""
        if spec is None:
            return None
        if isinstance(spec, cls):
            return spec
        if isinstance(spec, (str, Path)):
            return cls.from_file(spec)
        if isinstance(spec, Mapping):
            return cls.from_dict(spec)
        raise TypeError(f"Unsupported spec type: {type(spec).__name__}")


class DiskInfo(BaseModel):
    """Информация о примонтированном дисковом разделе."""

    device: str
    mountpoint: str
    fstype: str = ""
    total_bytes: int = 0
    used_bytes: int = 0
    available_bytes: int = 0
    use_percent: float = 0.0


class NetworkInterface(BaseModel):
    """Информация о сетевом интерфейсе хоста."""

    name: str
    mac: str = ""
    ipv4: list[str] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    state: str = "UNKNOWN"
    mtu: int = 0


class HostFacts(BaseModel):
    """Типизированная модель системных фактов хоста."""

    os_family: str = "Unknown"
    distro: str = "Unknown"
    kernel: str = "Unknown"
    arch: str = "Unknown"
    hostname: str = "localhost"
    uptime_seconds: float = 0.0
    cpu_count: int = 1
    memory_total_bytes: int = 0
    memory_available_bytes: int = 0
    disks: list[DiskInfo] = Field(default_factory=list)
    interfaces: list[NetworkInterface] = Field(default_factory=list)
    custom: dict[str, Any] = Field(default_factory=dict)
    tools: dict[str, Any] = Field(default_factory=dict)
    command_meta: dict[str, dict[str, Any]] = Field(default_factory=dict)
    excluded_diff_keys: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Сериализует системные факты в словарь JSON-совместимых типов."""
        return self.model_dump()


FACT_COLLECTION_SCRIPT = (
    "export LC_ALL=C LANG=C 2>/dev/null || true; "
    'echo "===UNICONN_SECTION:UNAME==="; '
    'uname -srmn 2>/dev/null || uname -a 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:HOSTNAME==="; '
    'hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:OS_RELEASE==="; '
    'cat /etc/os-release 2>/dev/null || sw_vers 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:UPTIME==="; '
    'cat /proc/uptime 2>/dev/null || sysctl -n kern.boottime 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:CPU==="; '
    'nproc 2>/dev/null || grep -c "^processor" /proc/cpuinfo 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1; '
    'echo "===UNICONN_SECTION:MEMINFO==="; '
    'cat /proc/meminfo 2>/dev/null || free -b 2>/dev/null || sysctl -n hw.memsize 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:DISKS==="; '
    'df -PTk 2>/dev/null || df -Pk 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:NET_JSON==="; '
    'ip -j addr 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:NET_TEXT==="; '
    'ip -o addr 2>/dev/null || ifconfig -a 2>/dev/null || true; '
    'echo "===UNICONN_SECTION:END==="'
)

WINDOWS_FACT_POWERSHELL_SCRIPT = (
    'powershell -NoProfile -NonInteractive -Command "'
    "$os = Get-CimInstance Win32_OperatingSystem; "
    "$cs = Get-CimInstance Win32_ComputerSystem; "
    "$disks = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | "
    "ForEach-Object { @{ device=$_.DeviceID; total=[int64]$_.Size; free=[int64]$_.FreeSpace; fstype=$_.FileSystem } }; "
    "$nics = Get-CimInstance Win32_NetworkAdapterConfiguration "
    "-Filter 'IPEnabled=True' -ErrorAction SilentlyContinue | "
    "ForEach-Object { "
    "$ips = @($_.IPAddress); "
    "$v4 = @($ips | Where-Object { $_ -match '^\\d+\\.' }); "
    "$v6 = @($ips | Where-Object { $_ -match ':' }); "
    "@{ name=$_.Description; mac=$_.MACAddress; ipv4=$v4; ipv6=$v6; state='UP'; mtu=1500 } }; "
    "$uptime = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalSeconds, 1); "
    "@{ "
    "hostname=$env:COMPUTERNAME; "
    "distro=$os.Caption; "
    "kernel=$os.Version; "
    "arch=$os.OSArchitecture; "
    "cpu_count=[int]$cs.NumberOfLogicalProcessors; "
    "mem_total=[int64]$cs.TotalPhysicalMemory; "
    "mem_avail=[int64]($os.FreePhysicalMemory * 1024); "
    "uptime=$uptime; "
    "disks=@($disks); "
    "interfaces=@($nics) "
    '} | ConvertTo-Json -Compress"'
)

_SECTION_RE = re.compile(r"^===UNICONN_SECTION:([A-Z_]+)===$", re.MULTILINE)
_BOOTTIME_SEC_RE = re.compile(r"sec\s*=\s*(\d+)")

_DEBIAN_DISTROS = {"debian", "ubuntu", "linuxmint", "pop", "kali", "raspbian"}
_REDHAT_DISTROS = {"rhel", "centos", "fedora", "rocky", "almalinux", "ol", "amzn"}
_ALPINE_DISTROS = {"alpine"}
_ARCH_DISTROS = {"arch", "manjaro", "endeavouros"}
_SUSE_DISTROS = {"sles", "opensuse", "opensuse-leap", "opensuse-tumbleweed"}
_PSEUDO_FS = {
    "tmpfs",
    "devtmpfs",
    "squashfs",
    "overlay",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "mqueue",
    "shm",
}


def _split_sections(raw_stdout: str) -> dict[str, str]:
    """Разбивает вывод батч-скрипта по маркерам секций."""
    sections: dict[str, str] = {}
    matches = list(_SECTION_RE.finditer(raw_stdout))
    for idx, match in enumerate(matches):
        name = match.group(1)
        if name == "END":
            break
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_stdout)
        sections[name] = raw_stdout[start:end].strip()
    return sections


def _parse_os_release(text: str) -> dict[str, str]:
    """Парсит содержимое /etc/os-release или вывод macOS sw_vers."""
    result: dict[str, str] = {}
    sw_vers: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            val = val.strip().strip('"').strip("'")
            result[key.strip()] = val
        elif ":" in line:
            key, val = line.split(":", 1)
            sw_vers[key.strip()] = val.strip()

    if sw_vers and "PRETTY_NAME" not in result and "NAME" not in result:
        prod_name = sw_vers.get("ProductName", "macOS")
        prod_ver = sw_vers.get("ProductVersion", "")
        result["NAME"] = prod_name
        if prod_ver:
            result["VERSION_ID"] = prod_ver
        result["PRETTY_NAME"] = f"{prod_name} {prod_ver}".strip()
        result.setdefault("ID", "macos")
    return result


def _detect_os_family(os_rel: dict[str, str], kernel_sys: str) -> str:
    """Определяет семейство ОС по /etc/os-release и имени ядра."""
    id_val = os_rel.get("ID", "").lower()
    like_tokens = set(os_rel.get("ID_LIKE", "").lower().split())
    all_ids = {id_val} | like_tokens

    if all_ids & _DEBIAN_DISTROS:
        return "Debian"
    if all_ids & _REDHAT_DISTROS:
        return "RedHat"
    if all_ids & _ALPINE_DISTROS:
        return "Alpine"
    if all_ids & _ARCH_DISTROS:
        return "Arch"
    if all_ids & _SUSE_DISTROS:
        return "Suse"
    if "darwin" in kernel_sys.lower():
        return "Darwin"
    if "freebsd" in kernel_sys.lower() or "openbsd" in kernel_sys.lower():
        return "BSD"
    if "linux" in kernel_sys.lower():
        return "Linux"
    return kernel_sys or "Unknown"


def _parse_uptime(text: str) -> float:
    """Извлекает uptime в секундах из /proc/uptime или macOS sysctl kern.boottime."""
    raw = text.strip()
    if not raw:
        return 0.0
    m = _BOOTTIME_SEC_RE.search(raw)
    if m:
        try:
            boot_sec = float(m.group(1))
            return max(0.0, round(time.time() - boot_sec, 1))
        except ValueError:
            return 0.0
    tokens = raw.split()
    if tokens:
        try:
            return float(tokens[0])
        except ValueError:
            return 0.0
    return 0.0


def _parse_meminfo(text: str) -> tuple[int, int]:
    """Извлекает (memory_total_bytes, memory_available_bytes) из /proc/meminfo, free -b или sysctl hw.memsize."""
    mem_kb: dict[str, int] = {}
    for line in text.splitlines():
        if ":" in line:
            key, rest = line.split(":", 1)
            parts = rest.strip().split()
            if parts and parts[0].isdigit():
                mem_kb[key.strip()] = int(parts[0])
    if "MemTotal" in mem_kb:
        total = mem_kb["MemTotal"] * 1024
        if "MemAvailable" in mem_kb:
            avail = mem_kb["MemAvailable"] * 1024
        else:
            free_kb = (
                mem_kb.get("MemFree", 0)
                + mem_kb.get("Buffers", 0)
                + mem_kb.get("Cached", 0)
            )
            avail = free_kb * 1024
        return total, avail

    for line in text.splitlines():
        if line.lower().startswith("mem:"):
            parts = line.split()
            if len(parts) >= 4 and parts[1].isdigit():
                total = int(parts[1])
                avail = (
                    int(parts[6])
                    if len(parts) >= 7 and parts[6].isdigit()
                    else int(parts[3])
                )
                return total, avail

    for line in text.splitlines():
        clean = line.strip()
        if clean.isdigit() and int(clean) > 0:
            total = int(clean)
            return total, total
    return 0, 0


def _parse_disks(text: str) -> list[DiskInfo]:
    """Парсит вывод df -PTk или df -Pk в список DiskInfo."""
    disks: list[DiskInfo] = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) <= 1:
        return disks

    header = lines[0].lower()
    has_type_col = "type" in header

    for line in lines[1:]:
        parts = line.split()
        if has_type_col and len(parts) >= 7:
            device, fstype = parts[0], parts[1]
            blocks_str, used_str, avail_str, pct_str, mountpoint = (
                parts[2],
                parts[3],
                parts[4],
                parts[5],
                parts[6],
            )
        elif len(parts) >= 6:
            device, fstype = parts[0], ""
            blocks_str, used_str, avail_str, pct_str, mountpoint = (
                parts[1],
                parts[2],
                parts[3],
                parts[4],
                parts[5],
            )
        else:
            continue

        if fstype.lower() in _PSEUDO_FS or device in _PSEUDO_FS:
            continue
        if not blocks_str.isdigit():
            continue

        total_bytes = int(blocks_str) * 1024
        used_bytes = int(used_str) * 1024 if used_str.isdigit() else 0
        avail_bytes = int(avail_str) * 1024 if avail_str.isdigit() else 0
        pct_clean = pct_str.rstrip("%")
        try:
            use_percent = float(pct_clean)
        except ValueError:
            use_percent = (
                round((used_bytes / total_bytes) * 100.0, 1) if total_bytes > 0 else 0.0
            )

        disks.append(
            DiskInfo(
                device=device,
                mountpoint=mountpoint,
                fstype=fstype,
                total_bytes=total_bytes,
                used_bytes=used_bytes,
                available_bytes=avail_bytes,
                use_percent=use_percent,
            )
        )
    return disks


def _parse_interfaces(net_json: str, net_text: str) -> list[NetworkInterface]:
    """Парсит информацию о сетевых интерфейсах из `ip -j addr` или текстового `ip -o addr`."""
    if net_json:
        try:
            raw_list = json.loads(net_json)
            if isinstance(raw_list, list):
                interfaces: list[NetworkInterface] = []
                for item in raw_list:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("ifname", ""))
                    if not name:
                        continue
                    mac = (
                        str(item.get("address", ""))
                        if item.get("link_type") != "loopback"
                        else "00:00:00:00:00:00"
                    )
                    state = str(item.get("operstate", "UNKNOWN"))
                    mtu = (
                        int(item.get("mtu", 0))
                        if str(item.get("mtu", "")).isdigit()
                        else 0
                    )
                    ipv4: list[str] = []
                    ipv6: list[str] = []
                    for addr_info in item.get("addr_info", []):
                        if not isinstance(addr_info, dict):
                            continue
                        family = addr_info.get("family")
                        local_ip = addr_info.get("local")
                        if not local_ip:
                            continue
                        if family == "inet":
                            ipv4.append(str(local_ip))
                        elif family == "inet6":
                            ipv6.append(str(local_ip))
                    interfaces.append(
                        NetworkInterface(
                            name=name,
                            mac=mac,
                            ipv4=ipv4,
                            ipv6=ipv6,
                            state=state,
                            mtu=mtu,
                        )
                    )
                if interfaces:
                    return interfaces
        except (ValueError, TypeError):
            pass

    by_name: dict[str, NetworkInterface] = {}
    for line in net_text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].rstrip(":").isdigit():
            ifname = parts[1].rstrip(":")
            family = parts[2]
            addr_cidr = parts[3]
            ip_only = addr_cidr.split("/")[0]
            iface = by_name.setdefault(ifname, NetworkInterface(name=ifname))
            if family == "inet" and ip_only not in iface.ipv4:
                iface.ipv4.append(ip_only)
            elif family == "inet6" and ip_only not in iface.ipv6:
                iface.ipv6.append(ip_only)
    return list(by_name.values())


def parse_facts_output(raw_stdout: str, default_host: str | None = None) -> HostFacts:
    """Преобразует сырой stdout батч-скрипта `FACT_COLLECTION_SCRIPT` в `HostFacts`."""
    sections = _split_sections(raw_stdout)

    uname_line = (
        sections.get("UNAME", "").splitlines()[0].strip()
        if sections.get("UNAME")
        else ""
    )
    uname_parts = uname_line.split()
    os_rel = _parse_os_release(sections.get("OS_RELEASE", ""))
    kernel_sys = uname_parts[0] if len(uname_parts) >= 1 else ("Linux" if os_rel else "")
    kernel_rel = uname_parts[1] if len(uname_parts) >= 2 else "Unknown"
    arch = uname_parts[2] if len(uname_parts) >= 3 else "Unknown"
    uname_host = uname_parts[3] if len(uname_parts) >= 4 else ""

    hostname_sec = (
        sections.get("HOSTNAME", "").splitlines()[0].strip()
        if sections.get("HOSTNAME")
        else ""
    )
    hostname = hostname_sec or uname_host or default_host or "localhost"

    distro = (
        os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or kernel_sys or "Unknown"
    )
    os_family = _detect_os_family(os_rel, kernel_sys)
    uptime_seconds = _parse_uptime(sections.get("UPTIME", ""))

    cpu_count = 1
    cpu_lines = [
        ln.strip() for ln in sections.get("CPU", "").splitlines() if ln.strip()
    ]
    if cpu_lines:
        try:
            cpu_count = max(1, int(cpu_lines[0]))
        except ValueError:
            cpu_count = 1

    mem_total, mem_avail = _parse_meminfo(sections.get("MEMINFO", ""))
    disks = _parse_disks(sections.get("DISKS", ""))
    interfaces = _parse_interfaces(
        sections.get("NET_JSON", ""), sections.get("NET_TEXT", "")
    )

    return HostFacts(
        os_family=os_family,
        distro=distro,
        kernel=kernel_rel,
        arch=arch,
        hostname=hostname,
        uptime_seconds=uptime_seconds,
        cpu_count=cpu_count,
        memory_total_bytes=mem_total,
        memory_available_bytes=mem_avail,
        disks=disks,
        interfaces=interfaces,
    )


def parse_windows_facts_output(
    raw_stdout: str, default_host: str | None = None
) -> HostFacts:
    """Преобразует JSON-вывод `WINDOWS_FACT_POWERSHELL_SCRIPT` в `HostFacts`."""
    payload: dict[str, Any] = {}
    clean = raw_stdout.strip()
    if clean:
        try:
            loaded = json.loads(clean)
            if isinstance(loaded, dict):
                payload = loaded
        except ValueError:
            pass

    if not payload:
        return HostFacts(hostname=default_host or "localhost")

    hostname = str(payload.get("hostname") or default_host or "localhost").strip()
    distro = str(payload.get("distro") or "Windows").strip()
    kernel = str(payload.get("kernel") or "Windows").strip()
    raw_arch = str(payload.get("arch") or "x86_64").strip()
    if "64" in raw_arch and "arm" not in raw_arch.lower():
        arch = "x86_64"
    elif "arm" in raw_arch.lower():
        arch = "aarch64"
    else:
        arch = raw_arch or "x86_64"

    try:
        cpu_count = max(1, int(payload.get("cpu_count") or 1))
    except (ValueError, TypeError):
        cpu_count = 1

    try:
        mem_total = max(0, int(payload.get("mem_total") or 0))
    except (ValueError, TypeError):
        mem_total = 0

    try:
        mem_avail = max(0, int(payload.get("mem_avail") or 0))
    except (ValueError, TypeError):
        mem_avail = 0

    try:
        uptime_seconds = max(0.0, float(payload.get("uptime") or 0.0))
    except (ValueError, TypeError):
        uptime_seconds = 0.0

    raw_disks = payload.get("disks") or []
    if isinstance(raw_disks, dict):
        raw_disks = [raw_disks]

    disks: list[DiskInfo] = []
    if isinstance(raw_disks, list):
        for item in raw_disks:
            if not isinstance(item, dict):
                continue
            dev = str(item.get("device") or "C:").strip()
            mount = f"{dev}\\" if not dev.endswith("\\") else dev
            fstype = str(item.get("fstype") or "NTFS").strip()
            try:
                total_b = max(0, int(item.get("total") or 0))
                free_b = max(0, int(item.get("free") or 0))
            except (ValueError, TypeError):
                continue
            used_b = max(0, total_b - free_b)
            pct = round((used_b / total_b) * 100.0, 1) if total_b > 0 else 0.0
            disks.append(
                DiskInfo(
                    device=dev.rstrip("\\"),
                    mountpoint=mount,
                    fstype=fstype,
                    total_bytes=total_b,
                    used_bytes=used_b,
                    available_bytes=free_b,
                    use_percent=pct,
                )
            )

    raw_ifaces = payload.get("interfaces") or []
    if isinstance(raw_ifaces, dict):
        raw_ifaces = [raw_ifaces]

    interfaces: list[NetworkInterface] = []
    if isinstance(raw_ifaces, list):
        for item in raw_ifaces:
            if not isinstance(item, dict):
                continue
            if_name = str(item.get("name") or "").strip()
            if not if_name:
                continue
            mac_addr = str(item.get("mac") or "").strip()
            raw_v4 = item.get("ipv4") or []
            if isinstance(raw_v4, str):
                raw_v4 = [raw_v4]
            raw_v6 = item.get("ipv6") or []
            if isinstance(raw_v6, str):
                raw_v6 = [raw_v6]
            try:
                mtu_val = max(0, int(item.get("mtu") or 1500))
            except (ValueError, TypeError):
                mtu_val = 1500
            interfaces.append(
                NetworkInterface(
                    name=if_name,
                    mac=mac_addr,
                    ipv4=[str(x) for x in raw_v4 if x],
                    ipv6=[str(x) for x in raw_v6 if x],
                    state=str(item.get("state") or "UP").upper(),
                    mtu=mtu_val,
                )
            )

    return HostFacts(
        os_family="Windows",
        distro=distro,
        kernel=kernel,
        arch=arch,
        hostname=hostname,
        uptime_seconds=uptime_seconds,
        cpu_count=cpu_count,
        memory_total_bytes=mem_total,
        memory_available_bytes=mem_avail,
        disks=disks,
        interfaces=interfaces,
    )


def parse_redfish_facts(
    raw_stdout: str, default_host: str | None = None
) -> HostFacts:
    """Преобразует JSON-вывод команды ``inventory`` транспорта ``redfish`` в ``HostFacts``."""
    inv: dict[str, Any] = {}
    if raw_stdout.strip():
        try:
            loaded = json.loads(raw_stdout)
            if isinstance(loaded, dict):
                inv = loaded
        except ValueError:
            pass

    manufacturer = str(inv.get("manufacturer") or "").strip()
    model = str(inv.get("model") or "Redfish Server").strip()
    has_vendor = bool(manufacturer and manufacturer != "Unknown")
    distro = f"{manufacturer} {model}".strip() if has_vendor else (model or "Redfish BMC")

    bios_ver = str(inv.get("bios_version") or "").strip()
    bmc_ver = str(inv.get("bmc_firmware_version") or "").strip()
    kernel = bmc_ver or bios_ver or "Unknown"

    proc_sum = inv.get("processor_summary")
    if not isinstance(proc_sum, dict):
        proc_sum = {}
    arch = str(proc_sum.get("arch") or "x86_64")
    try:
        cpu_count = max(1, int(proc_sum.get("count") or 1))
    except (ValueError, TypeError):
        cpu_count = 1

    mem_sum = inv.get("memory_summary")
    if not isinstance(mem_sum, dict):
        mem_sum = {}
    try:
        mem_gib = float(mem_sum.get("total_system_memory_gib") or 0.0)
    except (ValueError, TypeError):
        mem_gib = 0.0
    mem_bytes = int(mem_gib * (1024**3))

    hostname = str(inv.get("hostname") or default_host or "localhost")

    interfaces: list[NetworkInterface] = []
    for raw_if in inv.get("interfaces") or []:
        if isinstance(raw_if, dict) and raw_if.get("name"):
            interfaces.append(
                NetworkInterface(
                    name=str(raw_if["name"]),
                    mac=str(raw_if.get("mac") or ""),
                    ipv4=[str(x) for x in (raw_if.get("ipv4") or [])],
                    ipv6=[str(x) for x in (raw_if.get("ipv6") or [])],
                    state=str(raw_if.get("state") or "UNKNOWN"),
                    mtu=int(raw_if.get("mtu") or 1500),
                )
            )

    disks: list[DiskInfo] = []
    raw_disks = inv.get("disks")
    if not isinstance(raw_disks, list):
        storage_block = inv.get("storage")
        raw_disks = (
            storage_block.get("drives")
            if isinstance(storage_block, dict)
            else []
        )
    for idx, raw_d in enumerate(raw_disks or []):
        if not isinstance(raw_d, dict):
            continue
        dev_name = str(raw_d.get("id") or raw_d.get("name") or f"drive{idx}")
        try:
            cap_bytes = max(0, int(raw_d.get("capacity_bytes") or 0))
        except (ValueError, TypeError):
            cap_bytes = 0
        proto = str(raw_d.get("protocol") or "").strip()
        mtype = str(raw_d.get("media_type") or "").strip()
        fs_label = " ".join(p for p in (proto, mtype) if p and p != "Unknown") or "physical"
        model_label = str(raw_d.get("model") or "").strip()
        disks.append(
            DiskInfo(
                device=dev_name,
                mountpoint=model_label,
                fstype=fs_label,
                total_bytes=cap_bytes,
                used_bytes=0,
                available_bytes=cap_bytes,
                use_percent=0.0,
            )
        )

    return HostFacts(
        os_family="BMC",
        distro=distro,
        kernel=kernel,
        arch=arch,
        hostname=hostname,
        uptime_seconds=0.0,
        cpu_count=cpu_count,
        memory_total_bytes=mem_bytes,
        memory_available_bytes=mem_bytes,
        disks=disks,
        interfaces=interfaces,
        custom={"redfish": inv} if inv else {},
    )


DEFAULT_DIFF_FIELDS: tuple[str, ...] = (
    "os_family",
    "distro",
    "kernel",
    "arch",
    "cpu_count",
    "memory_total_mb",
)


@dataclass(frozen=True, slots=True)
class FactsDiffReport:
    """Отчёт о расхождениях системных характеристик (drift detection) между хостами."""

    baseline_host: str
    in_sync_hosts: list[str] = field(default_factory=list)
    drifted_hosts: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    checked_fields: list[str] = field(default_factory=list)

    @property
    def has_drift(self) -> bool:
        """True, если хотя бы на одном хосте обнаружены расхождения с эталоном."""
        return bool(self.drifted_hosts)

    def to_dict(self) -> dict[str, Any]:
        """Преобразовать отчёт о расхождениях в сериализуемый словарь."""
        return {
            "baseline_host": self.baseline_host,
            "has_drift": self.has_drift,
            "in_sync_hosts": list(self.in_sync_hosts),
            "drifted_hosts": dict(self.drifted_hosts),
            "checked_fields": list(self.checked_fields),
        }


def _extract_fact_field(facts: HostFacts, field_name: str) -> Any:
    """Извлечь значение поля из ``HostFacts`` для сравнения (включая вычисляемые поля)."""
    if field_name == "memory_total_mb":
        return round(facts.memory_total_bytes / (1024 * 1024))
    if field_name.startswith("custom."):
        path = field_name[7:]
        if "." in path:
            top, sub = path.split(".", 1)
            nested = facts.custom.get(top)
            if isinstance(nested, Mapping):
                return nested.get(sub)
        return facts.custom.get(path)
    if field_name.startswith("tools."):
        return facts.tools.get(field_name[6:])
    return getattr(facts, field_name, None)


def diff_facts(
    facts_map: Mapping[str, HostFacts],
    *,
    baseline_host: str | None = None,
    fields: Sequence[str] | None = None,
) -> FactsDiffReport:
    """Сравнить ``HostFacts`` группы хостов относительно эталонного (``baseline_host``)."""
    if fields is not None:
        checked = list(fields)
    else:
        checked = list(DEFAULT_DIFF_FIELDS)
        excluded_custom: set[str] = set()
        for hf in facts_map.values():
            excluded_custom.update(hf.excluded_diff_keys)
        for hf in facts_map.values():
            for custom_key in hf.custom:
                if custom_key in excluded_custom:
                    continue
                prefixed = f"custom.{custom_key}"
                if prefixed not in checked:
                    checked.append(prefixed)

    if not facts_map:
        return FactsDiffReport(baseline_host="", checked_fields=checked)

    if baseline_host is None:
        base_key = next(iter(facts_map.keys()))
    else:
        if baseline_host not in facts_map:
            raise ConfigurationError(
                f"Baseline host {baseline_host!r} not found in facts_map"
            )
        base_key = baseline_host

    base_facts = facts_map[base_key]
    in_sync: list[str] = []
    drifted: dict[str, dict[str, dict[str, Any]]] = {}

    for host, host_facts in facts_map.items():
        if host == base_key:
            in_sync.append(host)
            continue
        host_diffs: dict[str, dict[str, Any]] = {}
        for fld in checked:
            expected_val = _extract_fact_field(base_facts, fld)
            actual_val = _extract_fact_field(host_facts, fld)
            if actual_val != expected_val:
                host_diffs[fld] = {
                    "expected": expected_val,
                    "actual": actual_val,
                }
        if host_diffs:
            drifted[host] = host_diffs
        else:
            in_sync.append(host)

    return FactsDiffReport(
        baseline_host=base_key,
        in_sync_hosts=in_sync,
        drifted_hosts=drifted,
        checked_fields=checked,
    )


__all__ = [
    "DEFAULT_DIFF_FIELDS",
    "FACT_COLLECTION_SCRIPT",
    "WINDOWS_FACT_POWERSHELL_SCRIPT",
    "CustomCommandSpec",
    "DiskInfo",
    "ExternalToolSpec",
    "FactSpec",
    "FactsDiffReport",
    "FileSourceSpec",
    "HostFacts",
    "NetworkInterface",
    "diff_facts",
    "parse_facts_output",
    "parse_redfish_facts",
    "parse_windows_facts_output",
]
