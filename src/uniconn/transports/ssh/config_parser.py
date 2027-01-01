# src/uniconn/transports/ssh/config_parser.py
"""Парсер конфигурационных файлов OpenSSH (~/.ssh/config) и резолвер known_hosts."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ..._utils import parse_bool
from ...config.models import ConnectionConfig
from ...exceptions import ConfigurationError, ConnectionError

_UNSAFE_PROXY_TOKEN_RE = re.compile(r"[\s;|&$`<>()\"'\\\x00-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"\s")


class OpenSSHConfigParser:
    """Сервис разбора директив OpenSSH и подстановки токенов ``ProxyCommand``."""

    @staticmethod
    def expand_proxy_command(
        template: str,
        host: str | None,
        port: int | None,
        username: str | None,
    ) -> str:
        """Подставить токены OpenSSH (``%h``, ``%p``, ``%r``, ``%%``) в строку ProxyCommand."""
        if host is not None and _UNSAFE_PROXY_TOKEN_RE.search(str(host)):
            raise ConfigurationError(f"Unsafe host value for ProxyCommand expansion: {host!r}")
        if username is not None and _UNSAFE_PROXY_TOKEN_RE.search(str(username)):
            raise ConfigurationError(f"Unsafe username value for ProxyCommand expansion: {username!r}")
        if port is None:
            port_val = 22
        elif isinstance(port, (bool, float)):
            raise ConfigurationError(f"Invalid port value for ProxyCommand expansion: {port!r}")
        else:
            try:
                port_val = int(port)
            except (TypeError, ValueError) as exc:
                raise ConfigurationError(
                    f"Invalid port value for ProxyCommand expansion: {port!r}"
                ) from exc
        if not 1 <= port_val <= 65535:
            raise ConfigurationError(f"Invalid port value for ProxyCommand expansion: {port_val!r}")

        sentinel = "\x00PERCENT\x00"
        expanded = template.replace("%%", sentinel)
        expanded = expanded.replace("%h", str(host or ""))
        expanded = expanded.replace("%p", str(port_val))
        expanded = expanded.replace("%r", str(username or ""))
        return expanded.replace(sentinel, "%")

    @staticmethod
    def resolve_known_hosts(
        known_hosts_option: Any,
        host: str | None = None,
    ) -> str | tuple[str, ...] | None:
        """Определить политику проверки known_hosts."""
        mode = str(known_hosts_option).lower()

        if mode in ("no", "false", "none", "ignore", ""):
            return None

        if mode in ("strict", "default"):
            known_hosts_path = Path.home() / ".ssh" / "known_hosts"
            if known_hosts_path.exists():
                return str(known_hosts_path)
            return ()

        path = Path(str(known_hosts_option)).expanduser()
        if path.exists():
            return str(path)

        raise ConnectionError(
            f"known_hosts file not found: {path}",
            host=host,
        )

    @staticmethod
    def resolve_ssh_config_files(config: ConnectionConfig) -> list[str] | None:
        """Определить список файлов конфигурации OpenSSH (``ssh_config``)."""
        opt = (
            config.ssh_config
            if config.ssh_config is not None
            else config.options.get("ssh_config")
        )
        if opt is False or (
            opt is not None and str(opt).lower() in ("false", "no", "none", "0", "")
        ):
            return None

        if opt is None:
            default_cfg = Path.home() / ".ssh" / "config"
            return [str(default_cfg)] if default_cfg.exists() else None

        if opt is True or str(opt).lower() in ("true", "yes", "1", "default"):
            default_cfg = Path.home() / ".ssh" / "config"
            return [str(default_cfg)] if default_cfg.exists() else []

        raw_items = (
            list(opt)
            if isinstance(opt, Sequence) and not isinstance(opt, (str, bytes))
            else [opt]
        )
        resolved_files: list[str] = []
        for raw_item in raw_items:
            cfg_path = Path(str(raw_item)).expanduser()
            if not cfg_path.exists():
                raise ConnectionError(
                    f"ssh_config file not found: {cfg_path}",
                    host=config.host,
                )
            resolved_files.append(str(cfg_path))
        return resolved_files

    @staticmethod
    def parse_file(
        config_path: str | Path,
        host: str | None,
    ) -> dict[str, Any]:
        """Распарсить директивы OpenSSH config для заданного хоста/алиаса (first-match-wins)."""
        if not host:
            return {}
        path = Path(config_path).expanduser()
        if not path.is_file():
            return {}

        matched_directives: dict[str, Any] = {}
        current_matches = False

        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return {}

        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            ws_match = _WHITESPACE_RE.search(line)
            eq_idx = line.find("=")
            if eq_idx != -1 and (ws_match is None or eq_idx < ws_match.start()):
                key, val = line.split("=", 1)
            else:
                parts = line.split(None, 1)
                if len(parts) < 2:
                    continue
                key, val = parts[0], parts[1]

            key_lower = key.strip().lower()
            val = val.strip().strip('"')

            if key_lower == "host":
                patterns = val.split()
                pos_match = False
                neg_match = False
                for pat in patterns:
                    if pat.startswith("!"):
                        if fnmatch.fnmatchcase(host, pat[1:]):
                            neg_match = True
                    elif fnmatch.fnmatchcase(host, pat):
                        pos_match = True
                current_matches = pos_match and not neg_match
                continue

            if key_lower == "match":
                # Условные блоки Match не поддерживаются парсером напрямую — сбрасываем контекст Host,
                # чтобы директивы внутри Match не просачивались в предыдущий Host-блок.
                current_matches = False
                continue

            if not current_matches:
                continue

            if key_lower == "hostname" and "hostname" not in matched_directives:
                matched_directives["hostname"] = val
            elif key_lower == "user" and "user" not in matched_directives:
                matched_directives["user"] = val
            elif key_lower == "port" and "port" not in matched_directives:
                val_stripped = val.strip()
                if val_stripped.isascii() and val_stripped.isdigit():
                    port_num = int(val_stripped)
                    if 1 <= port_num <= 65535:
                        matched_directives["port"] = port_num
            elif key_lower == "identityfile" and "identityfile" not in matched_directives:
                matched_directives["identityfile"] = str(Path(val).expanduser())
            elif key_lower == "proxyjump" and "proxyjump" not in matched_directives:
                matched_directives["proxyjump"] = val
            elif key_lower == "proxycommand" and "proxycommand" not in matched_directives:
                matched_directives["proxycommand"] = val

        return matched_directives


def extract_secret_str(value: Any) -> str:
    """Извлечь открытое значение из ``SecretStr`` или строкового поля."""
    if hasattr(value, "get_secret_value"):
        return str(value.get_secret_value())
    return str(value)


def resolve_ssh_encoding_errors(options: Mapping[str, Any]) -> dict[str, str]:
    """Вернуть безопасные параметры декодирования каналов ``asyncssh`` (utf-8 / replace)."""
    return {
        "encoding": str(options.get("encoding", "utf-8")),
        "errors": str(options.get("errors", "replace")),
    }


def apply_ssh_agent_and_passphrase_options(
    config: ConnectionConfig,
    connect_kwargs: dict[str, Any],
) -> None:
    """Применить общие опции SSH-агента и passphrase к ``connect_kwargs``."""
    opts = config.options
    if "agent_path" in opts and opts["agent_path"] is not None:
        connect_kwargs["agent_path"] = str(opts["agent_path"])
    elif "use_agent" in opts and not parse_bool(opts["use_agent"], default=True):
        connect_kwargs["agent_path"] = None

    if "passphrase" not in connect_kwargs and "passphrase" in opts and opts["passphrase"] is not None:
        connect_kwargs["passphrase"] = extract_secret_str(opts["passphrase"])

