# src/uniconn/cli/_mcp_config.py
"""Сборка конфигураций, реестров и экземпляра MCPServer для CLI-команд ``uniconn mcp``."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Literal, cast

from .._logging import mask_uri_secrets
from ..mcp import (
    DEFAULT_STATE_DB_PATH,
    HITLPolicy,
    InMemoryStateStore,
    MCPAuthConfig,
    MCPHostRegistry,
    MCPHttpConfig,
    MCPSecurityPolicy,
    MCPServer,
    MTLSConfig,
    OAuth2OIDCConfig,
)
from ..security import PolicyGuardrailConfig


def _split_csv(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _parse_tenant_inventories(raw: str | None) -> dict[str, str]:
    """Разобрать строку ``tenant=path,tenant2=path2`` в словарь путей к инвентарям."""
    if not raw or not raw.strip():
        return {}
    result: dict[str, str] = {}
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        if "=" not in token:
            raise ValueError(
                f"Invalid --tenant-inventory item {token!r}; expected 'tenant_id=/path/to/inventory.yaml'"
            )
        tenant_id, inv_path = token.split("=", 1)
        tenant_id = tenant_id.strip()
        inv_path = inv_path.strip()
        if not tenant_id or not inv_path:
            raise ValueError(f"Invalid --tenant-inventory item {token!r}; tenant_id and path must be non-empty")
        result[tenant_id] = inv_path
    return result


def _build_network_auth_and_http_configs(
    *,
    bind: str,
    port: int,
    mcp_path: str,
    allowed_origins: str | None,
    allowed_hosts: str | None,
    stateless: bool,
    session_ttl: float,
    max_sessions_per_tenant: int,
    auth_mode: str,
    oidc_issuer: str | None,
    oidc_jwks_url: str | None,
    oidc_audience: str | None,
    role_claim: str,
    tenant_claim: str,
    agent_id_claim: str,
    required_scopes: str | None,
    resource_url: str | None,
    oidc_allow_private_network: bool,
    tls_cert: str | None,
    tls_key: str | None,
    tls_client_ca: str | None,
    mtls_role_source: str,
    mtls_tenant_source: str,
    trusted_proxy_cidrs: str | None,
    require_tenant: bool,
    agent_role: str | None = None,
) -> tuple[MCPAuthConfig, MCPHttpConfig]:
    """Собрать fail-closed конфигурации ``MCPAuthConfig`` и ``MCPHttpConfig`` из флагов CLI."""
    mode_norm = auth_mode.strip().lower()
    if mode_norm not in ("oauth2", "mtls", "either", "both"):
        raise ValueError(f"Unsupported --auth-mode {auth_mode!r}; expected one of: oauth2, mtls, either, both")

    oauth2_cfg: OAuth2OIDCConfig | None = None
    if mode_norm in ("oauth2", "both") or oidc_issuer or oidc_jwks_url:
        aud_items = _split_csv(oidc_audience)
        eff_audience: str | tuple[str, ...] | None = (
            aud_items[0] if len(aud_items) == 1 else (aud_items if aud_items else None)
        )
        oauth2_cfg = OAuth2OIDCConfig(
            issuer=oidc_issuer,
            jwks_url=oidc_jwks_url,
            audience=eff_audience,
            role_claim=role_claim,
            tenant_claim=tenant_claim,
            agent_id_claim=agent_id_claim,
            required_scopes=_split_csv(required_scopes),
            resource_url=resource_url,
            allow_private_network=oidc_allow_private_network,
        )

    mtls_cfg: MTLSConfig | None = None
    proxy_cidrs = _split_csv(trusted_proxy_cidrs)
    if mode_norm in ("mtls", "both") or tls_client_ca or proxy_cidrs:
        valid_role_sources = ("ou", "san_uri", "cn", "static_map", "spiffe_sa")
        valid_tenant_sources = ("o", "ou", "spiffe_ns", "san_dns", "cn", "static_map")
        r_src = mtls_role_source.strip().lower()
        t_src = mtls_tenant_source.strip().lower()
        if r_src not in valid_role_sources:
            raise ValueError(
                f"Unsupported --mtls-role-source {mtls_role_source!r}; expected one of: {', '.join(valid_role_sources)}"
            )
        if t_src not in valid_tenant_sources:
            raise ValueError(
                f"Unsupported --mtls-tenant-source {mtls_tenant_source!r}; "
                f"expected one of: {', '.join(valid_tenant_sources)}"
            )
        mtls_cfg = MTLSConfig(
            ca_cert_path=tls_client_ca,
            role_source=cast(Literal["ou", "san_uri", "cn", "static_map", "spiffe_sa"], r_src),
            tenant_source=cast(Literal["o", "ou", "spiffe_ns", "san_dns", "cn", "static_map"], t_src),
            trusted_proxy_cidrs=proxy_cidrs,
        )

    auth_cfg = MCPAuthConfig(
        mode=cast(Literal["oauth2", "mtls", "either", "both"], mode_norm),
        oauth2=oauth2_cfg,
        mtls=mtls_cfg,
        require_tenant=require_tenant,
        default_role=agent_role,
    )
    http_cfg = MCPHttpConfig(
        host=bind,
        port=port,
        mcp_path=mcp_path,
        allowed_origins=_split_csv(allowed_origins),
        allowed_hosts=_split_csv(allowed_hosts),
        session_ttl_seconds=session_ttl,
        max_sessions_per_tenant=max_sessions_per_tenant,
        tls_cert_path=tls_cert,
        tls_key_path=tls_key,
        tls_client_ca_path=tls_client_ca if (tls_cert and tls_key) else None,
        stateless_mode=stateless,
    )
    return auth_cfg, http_cfg


def build_mcp_client_config(
    *,
    inventory: str | None = None,
    uris: tuple[str, ...] = (),
    group: str | None = None,
    host: str | None = None,
    local: bool = False,
    allow_write: bool = False,
    allow_sudo: bool = False,
    allow_dynamic_uri: bool = False,
    dry_run: bool = False,
    allowlist: str | None = None,
    blocklist: str | None = None,
    audit_log: str | None = None,
    max_read_bytes: int = 65536,
    hitl: bool = False,
    hitl_store: str | None = None,
    hitl_timeout: float = 300.0,
    hitl_wait: bool = False,
    hitl_webhook_url: str | None = None,
    flows: tuple[str, ...] = (),
    policy_engine: str = "embedded",
    policy_preset: str = "default",
    policy_file: str | None = None,
    opa_url: str | None = None,
    agent_role: str = "operator",
    transport: str = "stdio",
    bind: str = "127.0.0.1",
    port: int = 8080,
    mcp_path: str = "/mcp",
    auth_mode: str = "oauth2",
    resource_url: str | None = None,
    tls_cert: str | None = None,
) -> dict[str, Any]:
    """Сформировать готовый JSON-конфиг ``mcpServers`` для Claude Desktop / Cursor."""
    if transport.strip().lower() == "http":
        scheme = "https" if tls_cert else "http"
        norm_path = mcp_path if mcp_path.startswith("/") else f"/{mcp_path}"
        url = resource_url or f"{scheme}://{bind}:{port}{norm_path}"
        entry: dict[str, Any] = {
            "type": "streamable-http",
            "url": url,
        }
        if auth_mode.strip().lower() in ("oauth2", "either", "both"):
            entry["headers"] = {"Authorization": "Bearer ${UNICONN_MCP_TOKEN}"}
        return {"mcpServers": {"uniconn": entry}}

    args: list[str] = ["--from", "uniconn[cli]", "uniconn", "mcp"]
    if inventory:
        args.extend(["--inventory", str(Path(inventory).resolve())])
    if uris:
        from .._logging import _mask_uri_tail
        from ..config.secrets import SecretResolver

        secret_schemes = tuple(f":{s.lower()}://" for s in SecretResolver.list_schemes())
        masked_uris: list[str] = []
        redacted_any = False
        for u in uris:
            # Preserve env:// / file:// userinfo refs, but still redact query/fragment secrets
            mu = _mask_uri_tail(u) if any(marker in u.lower() for marker in secret_schemes) else mask_uri_secrets(u)
            if mu != u:
                redacted_any = True
            masked_uris.append(mu)
        if redacted_any:
            print(
                "Warning: secrets in --uri were redacted from generated MCP config; "
                "use env:// or file:// secret references instead.",
                file=sys.stderr,
            )
        args.extend(["--uri", ",".join(masked_uris)])
    if group:
        args.extend(["--group", group])
    if host:
        args.extend(["--host", host])
    if local:
        args.append("--local")
    if allow_write:
        args.append("--allow-write")
    if allow_sudo:
        args.append("--allow-sudo")
    if allow_dynamic_uri:
        args.append("--allow-dynamic-uri")
    if dry_run:
        args.append("--dry-run")
    if allowlist:
        args.extend(["--allowlist", allowlist])
    if blocklist:
        args.extend(["--blocklist", blocklist])
    if audit_log:
        args.extend(["--audit-log", audit_log])
    if max_read_bytes != 65536:
        args.extend(["--max-read-bytes", str(max_read_bytes)])
    if hitl:
        args.append("--hitl")
    if hitl_store:
        norm_hitl_store = hitl_store.strip()
        resolved_hitl_store = (
            ":memory:" if norm_hitl_store == ":memory:" else str(Path(norm_hitl_store).resolve())
        )
        args.extend(["--hitl-store", resolved_hitl_store])
    if hitl_timeout != 300.0:
        args.extend(["--hitl-timeout", str(hitl_timeout)])
    if hitl_wait:
        args.append("--hitl-wait")
    if hitl_webhook_url:
        masked_webhook = mask_uri_secrets(hitl_webhook_url)
        if masked_webhook != hitl_webhook_url:
            print(
                "Warning: secrets in --hitl-webhook-url were redacted from generated MCP config; "
                "configure webhook credentials via environment variables.",
                file=sys.stderr,
            )
        args.extend(["--hitl-webhook-url", masked_webhook])
    if flows:
        args.extend(["--flows", ",".join(flows)])
    if policy_engine != "embedded":
        args.extend(["--policy-engine", policy_engine])
    if policy_preset != "default":
        args.extend(["--policy-preset", policy_preset])
    if policy_file:
        args.extend(["--policy-file", str(Path(policy_file).resolve())])
    if opa_url:
        masked_opa = mask_uri_secrets(opa_url)
        if masked_opa != opa_url:
            print(
                "Warning: secrets in --opa-url were redacted from generated MCP config; "
                "configure OPA credentials via environment variables.",
                file=sys.stderr,
            )
        args.extend(["--opa-url", masked_opa])
    if agent_role != "operator":
        args.extend(["--agent-role", agent_role])

    return {
        "mcpServers": {
            "uniconn": {
                "command": "uvx",
                "args": args,
            }
        }
    }


def _resolve_cli_store_path(store: str | None) -> Path:
    if store and store.strip():
        return Path(store.strip()).expanduser()
    env_state = os.environ.get("UNICONN_STATE_DB") or os.environ.get("UNICONN_APPROVAL_STORE")
    if env_state and env_state.strip():
        return Path(env_state.strip()).expanduser()
    return DEFAULT_STATE_DB_PATH


def _build_mcp_server_from_args(
    *,
    inventory: str | None,
    parsed_uris: tuple[str, ...],
    group: str | None,
    host: str | None,
    local: bool,
    allow_write: bool,
    allow_sudo: bool,
    allow_dynamic_uri: bool,
    dry_run: bool,
    allowlist: str | None,
    blocklist: str | None,
    audit_log: str | None,
    max_read_bytes: int,
    hitl: bool,
    hitl_store: str | None,
    hitl_timeout: float,
    hitl_wait: bool,
    hitl_webhook_url: str | None,
    parsed_flows: tuple[str, ...],
    policy_engine: str,
    policy_preset: str,
    policy_file: str | None,
    opa_url: str | None,
    agent_role: str,
    tenant_inventories: dict[str, str] | None = None,
    allow_shared_hosts: bool = False,
    auth_config: MCPAuthConfig | None = None,
    http_config: MCPHttpConfig | None = None,
    stateless: bool = False,
    checkpoint_secret: str | None = None,
) -> MCPServer:
    allow_tuple = _split_csv(allowlist)
    block_tuple = _split_csv(blocklist) if blocklist else None
    raw_store = hitl_store.strip() if isinstance(hitl_store, str) and hitl_store.strip() else None
    force_in_memory = False
    if raw_store == ":memory:":
        effective_store: str | None = None
        force_in_memory = True
    elif stateless and raw_store is None:
        effective_store = None
        force_in_memory = True
    elif hitl or raw_store is not None:
        effective_store = str(_resolve_cli_store_path(raw_store))
    else:
        effective_store = None
    channels: list[str] = ["cli"]
    if hitl_webhook_url:
        channels.append("webhook")
    hitl_policy = HITLPolicy(
        enabled=hitl,
        timeout_seconds=hitl_timeout,
        wait_for_approval=hitl_wait,
        channels=tuple(channels),
        store_path=effective_store,
        webhook_url=hitl_webhook_url,
        audit_log_path=audit_log,
    )
    eff_engine = "opa" if (policy_engine == "opa" or opa_url) else "embedded"
    guardrails_cfg = PolicyGuardrailConfig(
        enabled=True,
        engine="opa" if eff_engine == "opa" else "embedded",
        preset=policy_preset,
        policy_file=policy_file,
        opa_url=opa_url,
        default_role=agent_role,
    )
    policy = MCPSecurityPolicy(
        allow_write=allow_write,
        allow_sudo=allow_sudo,
        allow_dynamic_uri=allow_dynamic_uri,
        dry_run=dry_run,
        allowlist=allow_tuple,
        blocklist=block_tuple,
        audit_log_path=audit_log,
        max_read_bytes=max_read_bytes,
        hitl=hitl_policy,
        guardrails=guardrails_cfg,
    )
    has_tenant_regs = bool(tenant_inventories)
    registry = MCPHostRegistry.from_sources(
        inventory=inventory,
        uris=parsed_uris,
        group=group,
        host=host,
        include_local=local,
        default_to_local=not has_tenant_regs and not auth_config,
        policy=policy,
    )
    tenant_regs: dict[str, MCPHostRegistry] = {}
    if tenant_inventories:
        for tid, inv_path in tenant_inventories.items():
            tenant_regs[tid] = MCPHostRegistry.from_sources(
                inventory=inv_path,
                include_local=False,
                default_to_local=False,
                policy=policy,
            )
    return MCPServer(
        registry=registry,
        tenant_registries=tenant_regs or None,
        allow_shared_hosts=allow_shared_hosts,
        auth_config=auth_config,
        http_config=http_config,
        state_store=InMemoryStateStore() if force_in_memory else None,
        flow_specs=parsed_flows,
        checkpoint_secret=checkpoint_secret,
    )
