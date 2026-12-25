# src/uniconn/mcp/registry.py
"""Реестр хостов и фабрика защищённых подключений для MCP-сервера uniconn."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .._logging import mask_uri_secrets
from ..config.inventory import InventoryLoader
from ..config.inventory_providers import (
    CachedInventoryProvider,
    InventoryProvider,
    provider_resolves_secrets,
    resolve_inventory_provider,
    validate_inventory_entries,
)
from ..config.secrets import SecretResolver
from ..config.uri import URIParser
from ..core.connection import Connection
from ..exceptions import ConfigurationError
from ..hooks import (
    DEFAULT_BLOCKED_PATTERNS,
    allowlist_hook,
    audit_log_hook,
    blocklist_hook,
)
from .models import MCPHostEntry, MCPSecurityPolicy

_FORBIDDEN_DYNAMIC_URI_OPTIONS: frozenset[str] = frozenset(
    {
        "proxy_command",
        "runtime",
        "allow_custom_runtime",
        "kubectl_bin",
        "allow_custom_bin",
        "ssh_config",
        "kubeconfig",
        "python_interpreter",
        "key_file",
        "known_hosts",
        "ca_trust_path",
        "ca_file",
        "cert",
        "cert_file",
        "cert_pem",
        "cert_key_pem",
        "cassette",
        "socket",
        "socks_proxy",
        "use_agent",
        "agent_path",
        "pipe",
        "libvirt_uri",
        "backend",
        "client_cert",
        "client_key",
        "client_keys",
        "ca_cert",
        "proxy",
        "agent_forwarding",
        "forward_agent",
        "stream_url",
    }
)
_DYNAMIC_URI_BOOL_VALUES: frozenset[str] = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
ALLOWED_DYNAMIC_URI_TRANSPORTS: frozenset[str] = frozenset(
    {
        "ssh",
        "winrm",
        "wsman",
        "telnet",
        "netconf",
        "restconf",
        "gnmi",
        "ipmi",
        "redfish",
        "pve",
    }
)
_FORBIDDEN_DYNAMIC_URI_TRANSPORTS: frozenset[str] = frozenset(
    {"local", "replay", "serial", "uart", "qga", "qemu-ga"}
)
_SCHEME_REF_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*)://")


def _contains_secret_reference(value: str) -> bool:
    """Проверить строку (включая до 3 уровней percent-encoding) на любые известные схемы ``SecretResolver``."""
    schemes = {s.lower() for s in SecretResolver.list_schemes()}
    cur = value
    for _ in range(4):
        for match in _SCHEME_REF_RE.finditer(cur):
            if match.group(1).lower() in schemes:
                return True
        decoded = unquote(cur)
        if decoded == cur:
            break
        cur = decoded
    return False


def _make_local_entry() -> MCPHostEntry:
    """Создать стандартную запись ``local`` для ``MCPHostRegistry``."""
    return MCPHostEntry(
        name="local",
        uri="local://",
        masked_uri="local://",
        transport="local",
        host="localhost",
        groups=("local",),
        raw_config={"uri": "local://", "name": "local"},
    )


class MCPHostRegistry:
    """Реестр целевых хостов и групп с автоматическим применением политик безопасности."""

    def __init__(
        self,
        policy: MCPSecurityPolicy | None = None,
        *,
        entries: Sequence[MCPHostEntry] = (),
        provider: InventoryProvider | None = None,
        provider_host: str | None = None,
        provider_group: str | None = None,
        provider_base_dir: str | Path | None = None,
        include_local: bool = False,
        default_to_local: bool = False,
    ) -> None:
        """Инициализировать реестр хостов с заданной политикой безопасности и опциональным провайдером."""
        self.policy = policy or MCPSecurityPolicy()
        self._entries: dict[str, MCPHostEntry] = {entry.name: entry for entry in entries}
        self._provider: InventoryProvider | None = provider
        self._provider_host: str | None = provider_host
        self._provider_group: str | None = provider_group
        self._provider_base_dir: str | Path | None = provider_base_dir
        self._provider_include_local: bool = include_local
        self._provider_default_to_local: bool = default_to_local

    @property
    def provider(self) -> InventoryProvider | None:
        """Привязанный асинхронный ``InventoryProvider`` (если реестр создан через ``from_provider``)."""
        return self._provider

    @classmethod
    def from_sources(
        cls,
        *,
        inventory: str | Path | None = None,
        uris: Sequence[str] = (),
        group: str | None = None,
        host: str | None = None,
        include_local: bool = False,
        default_to_local: bool = True,
        policy: MCPSecurityPolicy | None = None,
    ) -> MCPHostRegistry:
        """Собрать реестр хостов из файла инвентаря, списка URI и/или локального хоста."""
        entries: list[MCPHostEntry] = []
        seen_names: set[str] = set()

        if inventory is not None:
            inv_path = Path(inventory).resolve()
            raw_entries = InventoryLoader.load_file(
                inv_path,
                host=host,
                group=group,
                base_dir=inv_path.parent,
            )
            for idx, item in enumerate(raw_entries, start=1):
                entry = cls._build_entry_from_dict(item, fallback_index=idx)
                entries.append(entry)
                seen_names.add(entry.name)

        for idx, raw_uri in enumerate(uris, start=1):
            uri_str = raw_uri.strip()
            if not uri_str:
                continue
            cfg = URIParser.parse(uri_str, resolve_secrets=False)
            candidate_name = cfg.host or f"{cfg.transport}-{idx}"
            if candidate_name in seen_names:
                candidate_name = f"{candidate_name}-{idx}"
            seen_names.add(candidate_name)
            entries.append(
                MCPHostEntry(
                    name=candidate_name,
                    uri=uri_str,
                    masked_uri=mask_uri_secrets(uri_str),
                    transport=cfg.transport,
                    host=cfg.host,
                    groups=(),
                    raw_config={"uri": uri_str, "name": candidate_name},
                )
            )

        if (include_local or (not entries and default_to_local)) and "local" not in seen_names:
            entries.append(_make_local_entry())

        return cls(policy=policy, entries=entries)

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        host: str | None = None,
        group: str | None = None,
        policy: MCPSecurityPolicy | None = None,
    ) -> MCPHostRegistry:
        """Собрать реестр хостов из словаря или списка инвентаря в памяти."""
        raw_entries = InventoryLoader.parse_data(data, host=host, group=group)
        entries = [
            cls._build_entry_from_dict(item, fallback_index=idx)
            for idx, item in enumerate(raw_entries, start=1)
        ]
        return cls(policy=policy, entries=entries)

    @classmethod
    def _build_entries_from_raw(
        cls,
        raw_entries: Any,
        *,
        host: str | None = None,
        group: str | None = None,
        base_dir: str | Path | None = None,
        include_local: bool = False,
        default_to_local: bool = True,
        resolve_secrets: bool = True,
    ) -> list[MCPHostEntry]:
        """Нормализовать записи провайдера и собрать список ``MCPHostEntry``."""
        normalized = InventoryLoader.parse_data(
            raw_entries,
            host=host,
            group=group,
            base_dir=base_dir,
            resolve_secrets=resolve_secrets,
        )
        entries: list[MCPHostEntry] = []
        seen_names: set[str] = set()
        for idx, item in enumerate(normalized, start=1):
            entry = cls._build_entry_from_dict(item, fallback_index=idx)
            entries.append(entry)
            seen_names.add(entry.name)
        if (include_local or (not entries and default_to_local)) and "local" not in seen_names:
            entries.append(_make_local_entry())
        return entries

    @classmethod
    async def from_provider(
        cls,
        source: InventoryProvider | str | Path,
        *,
        host: str | None = None,
        group: str | None = None,
        base_dir: str | Path | None = None,
        provider_options: Mapping[str, Any] | None = None,
        include_local: bool = False,
        default_to_local: bool = True,
        policy: MCPSecurityPolicy | None = None,
    ) -> MCPHostRegistry:
        """Асинхронно собрать реестр хостов из ``InventoryProvider`` (включая ``CachedInventoryProvider``)."""
        provider = resolve_inventory_provider(
            source,
            base_dir=base_dir,
            provider_options=provider_options,
        )
        raw_entries = validate_inventory_entries(await provider.load())
        entries = cls._build_entries_from_raw(
            raw_entries,
            host=host,
            group=group,
            base_dir=base_dir,
            include_local=include_local,
            default_to_local=default_to_local,
            resolve_secrets=not provider_resolves_secrets(provider),
        )
        return cls(
            policy=policy,
            entries=entries,
            provider=provider,
            provider_host=host,
            provider_group=group,
            provider_base_dir=base_dir,
            include_local=include_local,
            default_to_local=default_to_local,
        )

    async def refresh(self, *, force: bool = False) -> int:
        """Асинхронно обновить хосты из привязанного ``InventoryProvider`` с атомарной заменой снимка.

        При ошибке загрузки из провайдера прежний снимок хостов остаётся нетронутым.
        Возвращает количество записей в обновлённом реестре.
        """
        if self._provider is None:
            return len(self._entries)

        lock_holder = getattr(self, "_refresh_lock_holder", None)
        if lock_holder is None:
            import asyncio as _asyncio

            from ..core.resilience import LoopBoundResource

            lock_holder = LoopBoundResource(_asyncio.Lock)
            self._refresh_lock_holder = lock_holder
        async with lock_holder.get():
            if force and isinstance(self._provider, CachedInventoryProvider):
                loaded = await self._provider.load(force_refresh=True)
            else:
                loaded = await self._provider.load()
            raw_entries = validate_inventory_entries(loaded)

            new_entries = self._build_entries_from_raw(
                raw_entries,
                host=self._provider_host,
                group=self._provider_group,
                base_dir=self._provider_base_dir,
                include_local=self._provider_include_local,
                default_to_local=self._provider_default_to_local,
                resolve_secrets=not provider_resolves_secrets(self._provider),
            )
            self._entries = {entry.name: entry for entry in new_entries}
        return len(self._entries)

    @staticmethod
    def _build_entry_from_dict(data: dict[str, Any], *, fallback_index: int) -> MCPHostEntry:
        """Преобразовать нормализованную запись ``InventoryLoader`` в ``MCPHostEntry``."""
        raw_copy = dict(data)
        raw_groups = raw_copy.get("groups") or ()
        if isinstance(raw_groups, str):
            groups = (raw_groups,)
        elif isinstance(raw_groups, Sequence):
            groups = tuple(str(g) for g in raw_groups)
        else:
            groups = ()

        raw_tenant = raw_copy.get("tenant") or raw_copy.get("tenant_id")
        tenant_val = (
            str(raw_tenant).strip()
            if raw_tenant is not None and str(raw_tenant).strip()
            else None
        )

        uri_val = raw_copy.get("uri")
        if isinstance(uri_val, str) and uri_val.strip():
            cfg = URIParser.parse(uri_val, resolve_secrets=False)
            name = str(raw_copy.get("name") or cfg.host or f"{cfg.transport}-{fallback_index}")
            return MCPHostEntry(
                name=name,
                uri=uri_val,
                masked_uri=mask_uri_secrets(uri_val),
                transport=cfg.transport,
                host=cfg.host or name,
                groups=groups,
                tenant=tenant_val,
                raw_config=raw_copy,
            )

        transport = str(raw_copy.get("transport") or "ssh")
        host_val = raw_copy.get("host")
        name = str(raw_copy.get("name") or host_val or f"{transport}-{fallback_index}")
        user_val = raw_copy.get("username")
        pass_val = raw_copy.get("password")
        port_val = raw_copy.get("port")
        auth_prefix = ""
        if user_val:
            auth_prefix = f"{user_val}:secret@" if pass_val else f"{user_val}@"
        port_suffix = f":{port_val}" if port_val is not None else ""
        synthetic_uri = f"{transport}://{auth_prefix}{host_val or name}{port_suffix}"
        return MCPHostEntry(
            name=name,
            uri=synthetic_uri,
            masked_uri=mask_uri_secrets(synthetic_uri),
            transport=transport,
            host=str(host_val) if host_val is not None else name,
            groups=groups,
            tenant=tenant_val,
            raw_config=raw_copy,
        )

    def for_tenant(
        self,
        tenant_id: str,
        *,
        allow_shared_hosts: bool = False,
        allow_dynamic_uri: bool = False,
    ) -> MCPHostRegistry:
        """Вернуть изолированную fail-closed проекцию реестра для заданного ``tenant_id``."""
        norm_tenant = tenant_id.strip()
        scoped_entries = [
            entry
            for entry in self._entries.values()
            if entry.tenant == norm_tenant or (allow_shared_hosts and entry.tenant is None)
        ]
        scoped_policy = self.policy.model_copy(
            update={"allow_dynamic_uri": bool(self.policy.allow_dynamic_uri and allow_dynamic_uri)}
        )
        return MCPHostRegistry(
            policy=scoped_policy,
            entries=scoped_entries,
            provider_base_dir=self._provider_base_dir,
        )

    def list_entries(self, *, group: str | None = None) -> list[MCPHostEntry]:
        """Вернуть список зарегистрированных хостов (опционально отфильтрованный по группе)."""
        all_entries = list(self._entries.values())
        if group is None:
            return all_entries
        return [e for e in all_entries if group in e.groups]

    def list_groups(self) -> dict[str, list[str]]:
        """Вернуть карту групп и входящих в них имён хостов."""
        groups_map: dict[str, list[str]] = {}
        for entry in self._entries.values():
            for grp in entry.groups:
                groups_map.setdefault(grp, []).append(entry.name)
        return groups_map

    def get_entry(self, target: str) -> MCPHostEntry:
        """Найти запись хоста по имени, адресу хоста или динамическому URI."""
        key = target.strip()
        if not key:
            raise ConfigurationError("Target host name or URI must not be empty")

        if key in self._entries:
            return self._entries[key]

        for entry in self._entries.values():
            if entry.host == key or entry.uri == key or entry.masked_uri == key:
                return entry

        if "://" in key:
            if not self.policy.allow_dynamic_uri:
                raise PermissionError(
                    f"Target URI {mask_uri_secrets(key)!r} is not registered in MCP host registry "
                    "and dynamic URIs are disabled (use --allow-dynamic-uri to permit)."
                )
            if _contains_secret_reference(key):
                raise PermissionError(
                    "Dynamic MCP URIs cannot reference controller secrets via env:// or file://"
                )
            cfg = URIParser.parse(key, resolve_secrets=False)
            secret_candidates: list[str] = []
            if cfg.password is not None:
                secret_candidates.append(cfg.password.get_secret_value())
            if cfg.passphrase is not None:
                secret_candidates.append(cfg.passphrase.get_secret_value())
            for opt_val in cfg.options.values():
                if isinstance(opt_val, str):
                    secret_candidates.append(opt_val)
            if any(_contains_secret_reference(val) for val in secret_candidates):
                raise PermissionError(
                    "Dynamic MCP URIs cannot reference controller secrets via env:// or file://"
                )
            if (
                cfg.transport in _FORBIDDEN_DYNAMIC_URI_TRANSPORTS
                or cfg.transport not in ALLOWED_DYNAMIC_URI_TRANSPORTS
            ):
                raise PermissionError(
                    f"Dynamic MCP URI transport {cfg.transport!r} is forbidden by security policy"
                )
            bad_opts: list[str] = []
            for raw_k, raw_v in cfg.options.items():
                key_norm = str(raw_k).strip().lower()
                if (
                    key_norm in _FORBIDDEN_DYNAMIC_URI_OPTIONS
                    or key_norm.startswith("_")
                    or (
                        key_norm in ("verify_ssl", "verify_tls", "verify")
                        and not isinstance(raw_v, bool)
                        and str(raw_v).strip().lower() not in _DYNAMIC_URI_BOOL_VALUES
                    )
                ):
                    bad_opts.append(str(raw_k))
            bad_opts.sort()
            if cfg.ssh_config is not None and "ssh_config" not in bad_opts:
                bad_opts.append("ssh_config")
            if cfg.key_file is not None and "key_file" not in bad_opts:
                bad_opts.append("key_file")
            if bad_opts:
                raise PermissionError(
                    f"Dynamic MCP URI contains forbidden controller-side options: {', '.join(bad_opts)}"
                )
            if cfg.host:
                from ..security.url_validation import validate_dynamic_target_host

                try:
                    validate_dynamic_target_host(cfg.host)
                except ConfigurationError as exc:
                    raise PermissionError(f"Dynamic MCP URI target host blocked by SSRF guard: {exc}") from exc
            return MCPHostEntry(
                name=cfg.host or cfg.transport,
                uri=key,
                masked_uri=mask_uri_secrets(key),
                transport=cfg.transport,
                host=cfg.host,
                groups=(),
                raw_config={"uri": key, "_dynamic_uri": True},
            )

        available = ", ".join(sorted(self._entries.keys())) or "none"
        raise KeyError(f"Host {key!r} not found in MCP registry (available: {available})")

    def resolve_targets(
        self,
        targets: Sequence[str] | str | None = None,
        *,
        group: str | None = None,
    ) -> list[MCPHostEntry]:
        """Разрешить список имён хостов и/или имя группы в список ``MCPHostEntry``."""
        if group is not None:
            matched = self.list_entries(group=group)
            if not matched:
                raise KeyError(f"Group {group!r} not found or empty in MCP registry")
            if targets is None:
                return matched
            allowed_names = {e.name for e in matched}
            target_list = [targets] if isinstance(targets, str) else list(targets)
            resolved = [self.get_entry(t) for t in target_list if str(t).strip()]
            filtered = [e for e in resolved if e.name in allowed_names]
            if not filtered:
                raise KeyError(
                    f"None of the requested targets belong to group {group!r}"
                )
            return filtered

        if targets is None:
            all_entries = self.list_entries()
            if not all_entries:
                raise ConfigurationError("No hosts registered in MCP registry")
            return all_entries

        target_list = [targets] if isinstance(targets, str) else list(targets)
        resolved = [self.get_entry(t) for t in target_list if str(t).strip()]
        if not resolved:
            raise ConfigurationError("No valid targets specified")
        return resolved

    def create_connection(
        self,
        target: str | MCPHostEntry,
        *,
        dry_run: bool | None = None,
        auto_diagnostics: bool | None = None,
    ) -> Connection:
        """Создать ``Connection`` для целевого хоста с подключёнными хуками безопасности."""
        entry = target if isinstance(target, MCPHostEntry) else self.get_entry(target)
        raw = dict(entry.raw_config)
        eff_dry_run = (
            self.policy.dry_run
            if dry_run is None
            else (self.policy.dry_run or bool(dry_run))
        )
        raw["dry_run"] = eff_dry_run
        if auto_diagnostics is not None:
            raw["auto_diagnostics"] = bool(auto_diagnostics)
        if entry.transport == "local" and entry.name:
            raw["host"] = entry.name
        is_dynamic = bool(raw.pop("_dynamic_uri", False))
        if is_dynamic and isinstance(raw.get("uri"), str):
            cfg = URIParser.parse(str(raw["uri"]), resolve_secrets=False)
            if cfg.transport in ("ssh", "netconf"):
                cfg = cfg.model_copy(
                    update={
                        "ssh_config": False,
                        "options": {
                            **cfg.options,
                            "use_agent": False,
                            "ssh_config": False,
                        },
                    }
                )
            conn = Connection.from_config(
                cfg,
                dry_run=eff_dry_run,
                auto_diagnostics=auto_diagnostics,
            )
        else:
            conn = Connection.from_dict(
                raw,
                dry_run=eff_dry_run,
                resolve_secrets=False,
                base_dir=self._provider_base_dir,
                _resolve_uri_secrets=True,
            )
        if eff_dry_run:
            conn._force_dry_run = True  # type: ignore[attr-defined]
        self._attach_security_hooks(conn)
        return conn

    def create_pool(
        self,
        entries: Sequence[str | MCPHostEntry],
        *,
        max_concurrent: int = 10,
        dry_run: bool | None = None,
        auto_diagnostics: bool | None = None,
    ) -> Any:
        """Создать ``ConnectionPool`` для списка хостов с применёнными политиками безопасности."""
        from ..pool.connection_pool import ConnectionPool

        resolved = [
            e if isinstance(e, MCPHostEntry) else self.get_entry(e)
            for e in entries
        ]
        conns = [
            self.create_connection(
                entry,
                dry_run=dry_run,
                auto_diagnostics=auto_diagnostics,
            )
            for entry in resolved
        ]
        return ConnectionPool(conns, max_concurrent=max_concurrent)

    def _attach_security_hooks(self, conn: Connection) -> None:
        """Навесить на ``Connection`` guardrails согласно ``MCPSecurityPolicy``."""
        patterns = list(DEFAULT_BLOCKED_PATTERNS)
        if self.policy.blocklist:
            patterns.extend(self.policy.blocklist)
        conn.add_hook("before_run", blocklist_hook(patterns))

        if self.policy.allowlist:
            conn.add_hook("before_run", allowlist_hook(self.policy.allowlist))

        if self.policy.audit_log_path:
            conn.add_hook(
                "after_run",
                audit_log_hook(
                    self.policy.audit_log_path,
                    include_output=True,
                    mask_secrets=True,
                ),
            )


__all__ = [
    "ALLOWED_DYNAMIC_URI_TRANSPORTS",
    "MCPHostRegistry",
    "mask_uri_secrets",
]
