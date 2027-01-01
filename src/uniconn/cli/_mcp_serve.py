# src/uniconn/cli/_mcp_serve.py
"""CLI-команда запуска MCP-сервера (``uniconn mcp`` в stdio и HTTP/SSE режимах)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
from pathlib import Path
from typing import Annotated, Any

from ..mcp import MCPAuthConfig, MCPHttpConfig
from ._mcp_config import (
    _build_mcp_server_from_args,
    _build_network_auth_and_http_configs,
    _parse_tenant_inventories,
    _split_csv,
    build_mcp_client_config,
)
from .renderers import CLIOutputRenderer, Parameter


def _register_mcp_serve_command(app: Any, console: Any, renderer: CLIOutputRenderer) -> None:
    """Зарегистрировать CLI-команду ``mcp`` в Cyclopts-приложении."""
    del console

    @app.command(name="mcp")
    def mcp_command(
        inventory: Annotated[
            str | None,
            Parameter(
                name=["--inventory", "-i"],
                help="Path to inventory file (YAML/TOML/JSON)",
            ),
        ] = None,
        uri: Annotated[
            str | None,
            Parameter(
                name=["--uri", "-u"],
                help="Comma-separated target connection URI(s)",
            ),
        ] = None,
        group: Annotated[
            str | None,
            Parameter(
                name=["--group", "-g"],
                help="Filter inventory hosts by group name",
            ),
        ] = None,
        host: Annotated[
            str | None,
            Parameter(
                name=["--host", "-H"],
                help="Filter inventory by specific host alias",
            ),
        ] = None,
        local: Annotated[
            bool,
            Parameter(
                name=["--local"],
                negative="",
                help="Register local:// transport host in the MCP registry",
            ),
        ] = False,
        allow_write: Annotated[
            bool,
            Parameter(
                name=["--allow-write"],
                negative="",
                help="Enable file write operations (uniconn_write_file)",
            ),
        ] = False,
        allow_sudo: Annotated[
            bool,
            Parameter(
                name=["--allow-sudo"],
                negative="",
                help="Allow privileged command execution (sudo=True)",
            ),
        ] = False,
        allow_dynamic_uri: Annotated[
            bool,
            Parameter(
                name=["--allow-dynamic-uri"],
                negative="",
                help="Allow AI agents to connect to arbitrary URIs not in the registry",
            ),
        ] = False,
        dry_run: Annotated[
            bool,
            Parameter(
                name=["--dry-run"],
                negative="",
                help="Enforce dry-run mode on all executed commands and file writes",
            ),
        ] = False,
        allowlist: Annotated[
            str | None,
            Parameter(
                name=["--allowlist"],
                help="Comma-separated list of permitted command prefixes",
            ),
        ] = None,
        blocklist: Annotated[
            str | None,
            Parameter(
                name=["--blocklist"],
                help="Comma-separated list of additional blocked regex patterns",
            ),
        ] = None,
        audit_log: Annotated[
            str | None,
            Parameter(
                name=["--audit-log"],
                help="Path to JSONL audit log file (with automatic secret masking)",
            ),
        ] = None,
        max_read_bytes: Annotated[
            int,
            Parameter(
                name=["--max-read-bytes"],
                help="Maximum bytes returned by uniconn_read_file (default: 65536)",
            ),
        ] = 65536,
        hitl: Annotated[
            bool,
            Parameter(
                name=["--hitl"],
                negative="",
                help="Enable Human-in-the-Loop (HITL) two-phase approvals for destructive actions",
            ),
        ] = False,
        hitl_store: Annotated[
            str | None,
            Parameter(
                name=["--hitl-store", "--state-db"],
                help="Path to SQLite WAL state DB for HITL approvals and Flow checkpoints (or ':memory:')",
            ),
        ] = None,
        checkpoint_secret: Annotated[
            str | None,
            Parameter(
                name=["--checkpoint-secret"],
                help="Shared HMAC secret for stateless signed Flow checkpoint tokens (or UNICONN_CHECKPOINT_SECRET)",
            ),
        ] = None,
        hitl_timeout: Annotated[
            float,
            Parameter(
                name=["--hitl-timeout"],
                help="Expiration timeout in seconds for pending HITL approvals (default: 300.0)",
            ),
        ] = 300.0,
        hitl_wait: Annotated[
            bool,
            Parameter(
                name=["--hitl-wait"],
                negative="",
                help="Wait synchronously for operator decision before returning PENDING_APPROVAL",
            ),
        ] = False,
        hitl_webhook_url: Annotated[
            str | None,
            Parameter(
                name=["--hitl-webhook-url"],
                help="Webhook URL to notify on pending HITL approval requests",
            ),
        ] = None,
        flows: Annotated[
            str | None,
            Parameter(
                name=["--flows", "-F"],
                help="Comma-separated Python files, directories, or module[:attr] specs to export as MCP Flow tools",
            ),
        ] = None,
        policy_engine: Annotated[
            str,
            Parameter(
                name=["--policy-engine"],
                help="Policy-as-Code backend engine: 'embedded' or 'opa' (default: embedded)",
            ),
        ] = "embedded",
        policy_preset: Annotated[
            str,
            Parameter(
                name=["--policy-preset"],
                help="Built-in Policy-as-Code preset: default, prod-guard, least-privilege, strict",
            ),
        ] = "default",
        policy_file: Annotated[
            str | None,
            Parameter(
                name=["--policy-file"],
                help="Optional YAML/JSON declarative policy rules file",
            ),
        ] = None,
        opa_url: Annotated[
            str | None,
            Parameter(
                name=["--opa-url"],
                help="Open Policy Agent (OPA) REST endpoint URL (enables OPA evaluation)",
            ),
        ] = None,
        agent_role: Annotated[
            str,
            Parameter(
                name=["--agent-role"],
                help="Default RBAC/ABAC role for AI agent calls (default: operator)",
            ),
        ] = "operator",
        transport: Annotated[
            str,
            Parameter(
                name=["--transport", "-t"],
                help="MCP transport mode: 'stdio' (default) or 'http' (Streamable HTTP / SSE)",
            ),
        ] = "stdio",
        bind: Annotated[
            str,
            Parameter(
                name=["--bind"],
                help="Bind host for --transport http (default: 127.0.0.1)",
            ),
        ] = "127.0.0.1",
        port: Annotated[
            int,
            Parameter(
                name=["--port", "-p"],
                help="Bind port for --transport http (default: 8080)",
            ),
        ] = 8080,
        mcp_path: Annotated[
            str,
            Parameter(
                name=["--mcp-path"],
                help="HTTP endpoint path for Streamable HTTP MCP (default: /mcp)",
            ),
        ] = "/mcp",
        allowed_origins: Annotated[
            str | None,
            Parameter(
                name=["--allowed-origins"],
                help="Comma-separated allowed Origin headers for anti-DNS-rebinding",
            ),
        ] = None,
        allowed_hosts: Annotated[
            str | None,
            Parameter(
                name=["--allowed-hosts"],
                help="Comma-separated allowed Host headers for anti-DNS-rebinding",
            ),
        ] = None,
        stateless: Annotated[
            bool,
            Parameter(
                name=["--stateless"],
                negative="",
                help="Run in 100% stateless mode (no Mcp-Session-Id and pure InMemoryStateStore unless --state-db set)",
            ),
        ] = False,
        session_ttl: Annotated[
            float,
            Parameter(
                name=["--session-ttl"],
                help="Idle TTL in seconds for HTTP MCP sessions (default: 1800.0)",
            ),
        ] = 1800.0,
        max_sessions_per_tenant: Annotated[
            int,
            Parameter(
                name=["--max-sessions-per-tenant"],
                help="Maximum concurrent HTTP MCP sessions per tenant (default: 100)",
            ),
        ] = 100,
        auth_mode: Annotated[
            str,
            Parameter(
                name=["--auth-mode"],
                help="Network auth mode for --transport http: oauth2, mtls, either, both (default: oauth2)",
            ),
        ] = "oauth2",
        oidc_issuer: Annotated[
            str | None,
            Parameter(
                name=["--oidc-issuer"],
                help="OAuth 2.1 / OIDC issuer URL for discovery and iss claim verification",
            ),
        ] = None,
        oidc_jwks_url: Annotated[
            str | None,
            Parameter(
                name=["--oidc-jwks-url"],
                help="Explicit JWKS URL for JWT signature verification",
            ),
        ] = None,
        oidc_audience: Annotated[
            str | None,
            Parameter(
                name=["--oidc-audience"],
                help="Expected JWT audience (comma-separated for multiple allowed audiences)",
            ),
        ] = None,
        role_claim: Annotated[
            str,
            Parameter(
                name=["--role-claim"],
                help="JWT claim path for RBAC role extraction (default: role)",
            ),
        ] = "role",
        tenant_claim: Annotated[
            str,
            Parameter(
                name=["--tenant-claim"],
                help="JWT claim path for tenant_id extraction (default: tenant_id)",
            ),
        ] = "tenant_id",
        agent_id_claim: Annotated[
            str,
            Parameter(
                name=["--agent-id-claim"],
                help="JWT claim path for agent_id extraction (default: sub)",
            ),
        ] = "sub",
        required_scopes: Annotated[
            str | None,
            Parameter(
                name=["--required-scopes"],
                help="Comma-separated OAuth 2.1 scopes required on every MCP request",
            ),
        ] = None,
        resource_url: Annotated[
            str | None,
            Parameter(
                name=["--resource-url"],
                help="Canonical MCP Resource URL advertised in RFC 9728 Protected Resource Metadata",
            ),
        ] = None,
        oidc_allow_private_network: Annotated[
            bool,
            Parameter(
                name=["--oidc-allow-private-network"],
                negative="",
                help="Allow OIDC discovery / JWKS fetches to private/loopback networks",
            ),
        ] = False,
        tls_cert: Annotated[
            str | None,
            Parameter(
                name=["--tls-cert"],
                help="Path to server TLS certificate PEM file",
            ),
        ] = None,
        tls_key: Annotated[
            str | None,
            Parameter(
                name=["--tls-key"],
                help="Path to server TLS private key PEM file",
            ),
        ] = None,
        tls_client_ca: Annotated[
            str | None,
            Parameter(
                name=["--tls-client-ca"],
                help="Path to CA bundle PEM file for verifying mTLS client certificates",
            ),
        ] = None,
        mtls_role_source: Annotated[
            str,
            Parameter(
                name=["--mtls-role-source"],
                help="X.509 field for RBAC role: ou, san_uri, cn, static_map, spiffe_sa (default: ou)",
            ),
        ] = "ou",
        mtls_tenant_source: Annotated[
            str,
            Parameter(
                name=["--mtls-tenant-source"],
                help="X.509 field for tenant_id: spiffe_ns, o, ou, san_dns, cn, static_map (default: spiffe_ns)",
            ),
        ] = "spiffe_ns",
        trusted_proxy_cidrs: Annotated[
            str | None,
            Parameter(
                name=["--trusted-proxy-cidrs"],
                help=(
                    "Comma-separated CIDRs of trusted TLS-terminating reverse proxies "
                    "passing client cert headers (required for Uvicorn mTLS)"
                ),
            ),
        ] = None,
        tenant_inventory: Annotated[
            str | None,
            Parameter(
                name=["--tenant-inventory"],
                help="Comma-separated tenant=path pairs for isolated per-tenant registries",
            ),
        ] = None,
        allow_shared_hosts: Annotated[
            bool,
            Parameter(
                name=["--allow-shared-hosts"],
                negative="",
                help="Allow tenants to access untagged hosts in a shared inventory (default: false)",
            ),
        ] = False,
        require_tenant: Annotated[
            bool,
            Parameter(
                name=["--require-tenant"],
                help="Require non-empty tenant_id on authenticated network MCP calls (default: true)",
            ),
        ] = True,
        print_config: Annotated[
            bool,
            Parameter(
                name=["--print-config"],
                negative="",
                help="Print mcpServers JSON configuration for Claude Desktop / Cursor and exit",
            ),
        ] = False,
    ) -> None:
        """Start the official uniconn Model Context Protocol (MCP) server (stdio or Streamable HTTP/SSE)."""
        parsed_uris = _split_csv(uri)
        parsed_flows = _split_csv(flows)
        transport_norm = transport.strip().lower()
        if transport_norm not in ("stdio", "http"):
            sys.stderr.write(f"ERROR: Unsupported --transport {transport!r}; expected 'stdio' or 'http'\n")
            sys.exit(1)

        if print_config:
            cfg_snippet = build_mcp_client_config(
                inventory=inventory,
                uris=parsed_uris,
                group=group,
                host=host,
                local=local,
                allow_write=allow_write,
                allow_sudo=allow_sudo,
                allow_dynamic_uri=allow_dynamic_uri,
                dry_run=dry_run,
                allowlist=allowlist,
                blocklist=blocklist,
                audit_log=audit_log,
                max_read_bytes=max_read_bytes,
                hitl=hitl,
                hitl_store=hitl_store,
                hitl_timeout=hitl_timeout,
                hitl_wait=hitl_wait,
                hitl_webhook_url=hitl_webhook_url,
                flows=parsed_flows,
                policy_engine=policy_engine,
                policy_preset=policy_preset,
                policy_file=policy_file,
                opa_url=opa_url,
                agent_role=agent_role,
                transport=transport_norm,
                bind=bind,
                port=port,
                mcp_path=mcp_path,
                auth_mode=auth_mode,
                resource_url=resource_url,
                tls_cert=tls_cert,
            )
            sys.stdout.write(json.dumps(cfg_snippet, ensure_ascii=False, indent=2) + "\n")
            sys.stdout.flush()
            return

        if inventory is not None and not Path(inventory).is_file():
            sys.stderr.write(f"ERROR: Inventory file not found: {inventory}\n")
            sys.exit(1)

        try:
            parsed_tenant_invs = _parse_tenant_inventories(tenant_inventory)
            for tid, inv_path in parsed_tenant_invs.items():
                if not Path(inv_path).is_file():
                    raise FileNotFoundError(f"Tenant {tid!r} inventory file not found: {inv_path}")

            auth_cfg: MCPAuthConfig | None = None
            http_cfg: MCPHttpConfig | None = None
            if transport_norm == "http":
                auth_cfg, http_cfg = _build_network_auth_and_http_configs(
                    bind=bind,
                    port=port,
                    mcp_path=mcp_path,
                    allowed_origins=allowed_origins,
                    allowed_hosts=allowed_hosts,
                    stateless=stateless,
                    session_ttl=session_ttl,
                    max_sessions_per_tenant=max_sessions_per_tenant,
                    auth_mode=auth_mode,
                    oidc_issuer=oidc_issuer,
                    oidc_jwks_url=oidc_jwks_url,
                    oidc_audience=oidc_audience,
                    role_claim=role_claim,
                    tenant_claim=tenant_claim,
                    agent_id_claim=agent_id_claim,
                    required_scopes=required_scopes,
                    resource_url=resource_url,
                    oidc_allow_private_network=oidc_allow_private_network,
                    tls_cert=tls_cert,
                    tls_key=tls_key,
                    tls_client_ca=tls_client_ca,
                    mtls_role_source=mtls_role_source,
                    mtls_tenant_source=mtls_tenant_source,
                    trusted_proxy_cidrs=trusted_proxy_cidrs,
                    require_tenant=require_tenant,
                    agent_role=None,
                )

            server = _build_mcp_server_from_args(
                inventory=inventory,
                parsed_uris=parsed_uris,
                group=group,
                host=host,
                local=local,
                allow_write=allow_write,
                allow_sudo=allow_sudo,
                allow_dynamic_uri=allow_dynamic_uri,
                dry_run=dry_run,
                allowlist=allowlist,
                blocklist=blocklist,
                audit_log=audit_log,
                max_read_bytes=max_read_bytes,
                hitl=hitl,
                hitl_store=hitl_store,
                hitl_timeout=hitl_timeout,
                hitl_wait=hitl_wait,
                hitl_webhook_url=hitl_webhook_url,
                parsed_flows=parsed_flows,
                policy_engine=policy_engine,
                policy_preset=policy_preset,
                policy_file=policy_file,
                opa_url=opa_url,
                agent_role=agent_role,
                tenant_inventories=parsed_tenant_invs,
                allow_shared_hosts=allow_shared_hosts,
                auth_config=auth_cfg,
                http_config=http_cfg,
                stateless=stateless,
                checkpoint_secret=checkpoint_secret,
            )
        except Exception as exc:
            renderer.print_error_and_exit(exc, title="MCP Server Configuration Error")
            return

        async def _serve_and_close() -> None:
            try:
                if transport_norm == "http":
                    await server.serve_http(auth_config=auth_cfg, http_config=http_cfg)
                else:
                    await server.serve_stdio()
            finally:
                await server.close()

        try:
            with contextlib.suppress(KeyboardInterrupt):
                asyncio.run(_serve_and_close())
        except SystemExit:
            raise
        except Exception as exc:
            renderer.print_error_and_exit(exc, title="MCP Server Error")
