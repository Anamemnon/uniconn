# tests/unit/mcp/test_mcp_http_transport.py
"""Unit-тесты сетевого MCP Streamable HTTP / SSE шлюза (POST/GET/DELETE /mcp, RFC 9728, сессии, DNS-rebinding)."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from uniconn.mcp import (
    MCPAuthConfig,
    MCPHostRegistry,
    MCPHttpConfig,
    MCPSecurityPolicy,
    MCPServer,
    OAuth2OIDCConfig,
)


def _generate_rsa_pair() -> tuple[Any, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_key, pub_pem


def _sign_token(
    private_key: Any,
    *,
    sub: str = "agent-http",
    role: str = "operator",
    tenant_id: str = "acme",
    scope: str = "mcp:read mcp:exec",
    aud: str = "https://mcp.example.com/mcp",
    iss: str = "https://idp.example.com",
    exp_delta_seconds: int = 300,
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": sub,
        "role": role,
        "tenant_id": tenant_id,
        "scope": scope,
        "aud": aud,
        "iss": iss,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=exp_delta_seconds)).timestamp()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


def _build_test_server_and_app(
    *,
    pub_pem: str,
    http_config: MCPHttpConfig | None = None,
    required_scopes: tuple[str, ...] = (),
) -> tuple[MCPServer, Any]:
    policy = MCPSecurityPolicy(allow_write=False, allow_sudo=False)
    reg = MCPHostRegistry.from_dict(
        {
            "hosts": {
                "acme-web-01": {"transport": "local", "tenant": "acme", "groups": ["web"]},
                "globex-db-01": {"transport": "local", "tenant": "globex", "groups": ["db"]},
            }
        },
        policy=policy,
    )
    auth_cfg = MCPAuthConfig(
        mode="oauth2",
        oauth2=OAuth2OIDCConfig(
            issuer="https://idp.example.com",
            audience="https://mcp.example.com/mcp",
            static_public_key_pem=pub_pem,
            required_scopes=required_scopes,
            resource_url="https://mcp.example.com/mcp",
            scopes_supported=("mcp:read", "mcp:exec"),
        ),
        require_tenant=True,
    )
    server = MCPServer(
        registry=reg,
        auth_config=auth_cfg,
        http_config=http_config or MCPHttpConfig(allowed_hosts=("testserver",)),
    )
    app = server.build_http_app()
    return server, app


@pytest.mark.asyncio
async def test_streamable_http_full_lifecycle_json_sse_notifications_and_delete() -> None:
    """Полный цикл Streamable HTTP: initialize -> Mcp-Session-Id -> JSON/SSE POST -> 202 notify -> DELETE 204."""
    priv, pub_pem = _generate_rsa_pair()
    token = _sign_token(priv)
    _, app = _build_test_server_and_app(pub_pem=pub_pem)
    headers = {"Authorization": f"Bearer {token}"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. RFC 9728 Protected Resource Metadata (public endpoint)
        meta_resp = await client.get("/.well-known/oauth-protected-resource")
        assert meta_resp.status_code == 200
        meta = meta_resp.json()
        assert meta["resource"] == "https://mcp.example.com/mcp"
        assert meta["authorization_servers"] == ["https://idp.example.com"]
        assert meta["bearer_methods_supported"] == ["header"]
        assert meta["scopes_supported"] == ["mcp:read", "mcp:exec"]

        # 2. Calling POST without session before initialize fails with 400
        no_sid = await client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 0, "method": "ping"},
        )
        assert no_sid.status_code == 400

        # 3. initialize returns Mcp-Session-Id & MCP-Protocol-Version
        init_resp = await client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            },
        )
        assert init_resp.status_code == 200
        sid = init_resp.headers.get("Mcp-Session-Id")
        assert sid and len(sid) >= 16
        assert init_resp.headers.get("MCP-Protocol-Version") == "2025-03-26"
        assert init_resp.json()["result"]["protocolVersion"] == "2025-03-26"

        # 4. JSON-RPC notification returns 202 Accepted with empty body
        notif_resp = await client.post(
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert notif_resp.status_code == 202
        assert notif_resp.content == b""

        # 5. JSON-RPC tools/call with JSON response
        call_resp = await client.post(
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "uniconn_list_hosts", "arguments": {}},
            },
        )
        assert call_resp.status_code == 200
        tool_data = json.loads(call_resp.json()["result"]["content"][0]["text"])
        assert [h["name"] for h in tool_data["hosts"]] == ["acme-web-01"]

        # 6. JSON-RPC POST with Accept: text/event-stream returns SSE frame
        sse_post = await client.post(
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid, "Accept": "text/event-stream"},
            json={"jsonrpc": "2.0", "id": 3, "method": "ping"},
        )
        assert sse_post.status_code == 200
        assert "text/event-stream" in sse_post.headers["content-type"]
        body_text = sse_post.text
        assert "event: message" in body_text
        data_lines = [line[6:] for line in body_text.splitlines() if line.startswith("data: ")]
        assert len(data_lines) == 1
        assert json.loads(data_lines[0]) == {"jsonrpc": "2.0", "id": 3, "result": {}}

        # 7. JSON-RPC batch request
        batch_resp = await client.post(
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid},
            json=[
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/ping"},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
            ],
        )
        assert batch_resp.status_code == 200
        batch_data = batch_resp.json()
        assert isinstance(batch_data, list)
        assert len(batch_data) == 2
        assert {item["id"] for item in batch_data} == {10, 11}

        # 8. DELETE closes session (204), subsequent POST returns 404
        del_resp = await client.delete("/mcp", headers={**headers, "Mcp-Session-Id": sid})
        assert del_resp.status_code == 204
        after_del = await client.post(
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 12, "method": "ping"},
        )
        assert after_del.status_code == 404


@pytest.mark.asyncio
async def test_streamable_http_get_sse_push_and_keepalive() -> None:
    """GET /mcp открывает SSE-поток, доставляет push-уведомления и закрывается при DELETE сессии."""
    priv, pub_pem = _generate_rsa_pair()
    token = _sign_token(priv)
    _, app = _build_test_server_and_app(
        pub_pem=pub_pem,
        http_config=MCPHttpConfig(sse_keepalive_seconds=0.2, allowed_hosts=("testserver",)),
    )
    headers = {"Authorization": f"Bearer {token}"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        init_resp = await client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        sid = init_resp.headers["Mcp-Session-Id"]

        # Reject GET without Accept: text/event-stream
        bad_accept = await client.get(
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid, "Accept": "application/json"},
        )
        assert bad_accept.status_code == 406

        # Push an event and close session after a short delay while SSE stream is open
        async def _push_and_close() -> None:
            await asyncio.sleep(0.05)
            delivered = app.state.session_manager.publish_event(
                sid,
                {"jsonrpc": "2.0", "method": "notifications/message", "params": {"info": "hello"}},
            )
            assert delivered == 1
            await asyncio.sleep(0.05)
            await client.delete("/mcp", headers={**headers, "Mcp-Session-Id": sid})

        pusher = asyncio.create_task(_push_and_close())
        chunks: list[str] = []
        async with client.stream(
            "GET",
            "/mcp",
            headers={**headers, "Mcp-Session-Id": sid, "Accept": "text/event-stream"},
        ) as stream_resp:
            assert stream_resp.status_code == 200
            async for line in stream_resp.aiter_lines():
                chunks.append(line)
        await pusher

        joined = "\n".join(chunks)
        assert ": connected" in joined
        assert "notifications/message" in joined


@pytest.mark.asyncio
async def test_streamable_http_dns_rebinding_size_limit_stateless_and_quotas() -> None:
    """Проверка защиты от DNS-rebinding (Origin/Host), лимита тела 413, квот 429 и stateless-режима."""
    priv, pub_pem = _generate_rsa_pair()
    token = _sign_token(priv)
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Anti-DNS-rebinding Origin & Host, payload size limit 413, session quota 429, idle TTL 404
    _, app = _build_test_server_and_app(
        pub_pem=pub_pem,
        http_config=MCPHttpConfig(
            host="127.0.0.1",
            allowed_hosts=("testserver",),
            allowed_origins=("https://trusted.corp.internal",),
            max_request_bytes=1024,
            max_sessions_per_tenant=1,
            session_ttl_seconds=60.0,
        ),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        # Evil Origin -> 403
        bad_origin = await client.post(
            "/mcp",
            headers={**headers, "Origin": "https://evil.attacker.tld"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert bad_origin.status_code == 403

        # Evil Host on loopback bind -> 403
        bad_host = await client.post(
            "/mcp",
            headers={**headers, "Host": "evil.rebind.tld:8080"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert bad_host.status_code == 403

        # Oversized body -> 413
        big_resp = await client.post(
            "/mcp",
            headers={**headers, "Origin": "https://trusted.corp.internal"},
            content=("x" * 2048).encode("utf-8"),
        )
        assert big_resp.status_code == 413

        # Invalid JSON -> 400 with JSON-RPC -32700
        bad_json = await client.post(
            "/mcp",
            headers={**headers, "Origin": "https://trusted.corp.internal"},
            content=b"{not-valid-json",
        )
        assert bad_json.status_code == 400
        assert bad_json.json()["error"]["code"] == -32700

        # Valid initialize #1 succeeds
        ok_init = await client.post(
            "/mcp",
            headers={**headers, "Origin": "https://trusted.corp.internal"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert ok_init.status_code == 200
        sid = ok_init.headers["Mcp-Session-Id"]

        # Quota exceeded (max_sessions_per_tenant=1) -> 429
        quota_resp = await client.post(
            "/mcp",
            headers={**headers, "Origin": "https://trusted.corp.internal"},
            json={"jsonrpc": "2.0", "id": 2, "method": "initialize"},
        )
        assert quota_resp.status_code == 429

        # Expire session via idle TTL -> 404
        app.state.session_manager._sessions[sid].last_seen = time.monotonic() - 120.0
        expired_resp = await client.post(
            "/mcp",
            headers={**headers, "Origin": "https://trusted.corp.internal", "Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 3, "method": "ping"},
        )
        assert expired_resp.status_code == 404

    # 2. Stateless mode works without Mcp-Session-Id; GET/DELETE return 405
    _, stateless_app = _build_test_server_and_app(
        pub_pem=pub_pem,
        http_config=MCPHttpConfig(stateless_mode=True, allowed_hosts=("testserver",)),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=stateless_app),
        base_url="http://testserver",
    ) as client:
        ping_resp = await client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert ping_resp.status_code == 200
        assert "Mcp-Session-Id" not in ping_resp.headers
        assert (await client.get("/mcp", headers={**headers, "Accept": "text/event-stream"})).status_code == 405
        assert (await client.delete("/mcp", headers=headers)).status_code == 405


@pytest.mark.asyncio
async def test_session_cert_thumbprint_binding_global_cap_full_queue_close_and_proto_negotiation() -> None:
    """Проверка привязки сессии к cert_thumbprint, глобальной квоты, закрытия полной SSE-очереди и protocolVersion."""
    from uniconn.mcp.auth import CallerIdentity
    from uniconn.mcp.sessions import (
        MCPSessionForbiddenError,
        MCPSessionLimitError,
        MCPSessionManager,
    )

    mgr = MCPSessionManager(ttl_seconds=60.0, max_sessions_per_tenant=5, max_total_sessions=2)
    id_cert1 = CallerIdentity(
        agent_id="bot-1",
        role="operator",
        tenant_id="acme",
        auth_method="mtls",
        cert_thumbprint_sha256="thumbprint-aaa",
        verified=True,
    )
    id_cert2 = id_cert1.model_copy(update={"cert_thumbprint_sha256": "thumbprint-bbb"})

    sess1 = mgr.create_session(id_cert1, protocol_version="2025-03-26")
    assert mgr.validate_session(sess1.session_id, id_cert1).session_id == sess1.session_id
    with pytest.raises(MCPSessionForbiddenError):
        mgr.validate_session(sess1.session_id, id_cert2)

    # Full SSE queue still receives None close sentinel on close_session()
    full_q = mgr.subscribe_sse(sess1, max_queue_size=1)
    assert mgr.publish_event(sess1.session_id, {"jsonrpc": "2.0", "method": "notifications/test"}) == 1
    assert full_q.full()
    mgr.close_session(sess1.session_id, id_cert1)
    assert full_q.get_nowait() is None

    # Global max_total_sessions cap across tenants
    id_t1 = CallerIdentity(agent_id="a", role="operator", tenant_id="t1", auth_method="oauth2", verified=True)
    id_t2 = CallerIdentity(agent_id="b", role="operator", tenant_id="t2", auth_method="oauth2", verified=True)
    id_t3 = CallerIdentity(agent_id="c", role="operator", tenant_id="t3", auth_method="oauth2", verified=True)
    mgr.create_session(id_t1, protocol_version="2025-03-26")
    mgr.create_session(id_t2, protocol_version="2025-03-26")
    with pytest.raises(MCPSessionLimitError, match="Global"):
        mgr.create_session(id_t3, protocol_version="2025-03-26")

    # Unsupported client protocolVersion negotiates to latest supported version ("2025-03-26")
    priv, pub_pem = _generate_rsa_pair()
    token = _sign_token(priv)
    _, app = _build_test_server_and_app(
        pub_pem=pub_pem,
        http_config=MCPHttpConfig(sse_keepalive_seconds=0.15, allowed_hosts=("testserver",)),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        init_resp = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "1999-01-01"},
            },
        )
        assert init_resp.status_code == 200
        assert init_resp.json()["result"]["protocolVersion"] == "2025-03-26"
        assert init_resp.headers["MCP-Protocol-Version"] == "2025-03-26"
        sid = init_resp.headers["Mcp-Session-Id"]

        # Active GET /mcp SSE keepalive refreshes session.last_seen
        sess_obj = app.state.session_manager._sessions[sid]
        sess_obj.last_seen = time.monotonic() - 10.0
        old_last_seen = sess_obj.last_seen
        refreshed_last_seen: float = old_last_seen

        async def _close_after_keepalive() -> None:
            nonlocal refreshed_last_seen
            await asyncio.sleep(0.28)
            refreshed_last_seen = sess_obj.last_seen
            await client.delete(
                "/mcp",
                headers={"Authorization": f"Bearer {token}", "Mcp-Session-Id": sid},
            )

        closer = asyncio.create_task(_close_after_keepalive())
        lines: list[str] = []
        async with client.stream(
            "GET",
            "/mcp",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "text/event-stream",
                "Mcp-Session-Id": sid,
            },
        ) as sse_resp:
            async for line in sse_resp.aiter_lines():
                lines.append(line)
        await closer
        assert ": keepalive" in lines
        assert refreshed_last_seen > old_last_seen


@pytest.mark.asyncio
async def test_mtls_fail_closed_without_trusted_proxy_and_chunked_body_limit() -> None:
    """mTLS в serve_mcp_http без trusted_proxy_cidrs падает fail-closed, без сертификата 401, chunked > max -> 413."""
    from uniconn.exceptions import ConfigurationError
    from uniconn.mcp import MTLSConfig, serve_mcp_http

    # 1. serve_mcp_http() fail-closed when mode is 'mtls'/'both' without trusted_proxy_cidrs
    reg = MCPHostRegistry.from_dict({"hosts": {"h1": {"transport": "local", "tenant": "acme"}}})
    mtls_cfg = MTLSConfig(ca_cert_pem="placeholder")
    srv_mtls = MCPServer(registry=reg, auth_config=MCPAuthConfig(mode="mtls", mtls=mtls_cfg))
    with pytest.raises(ConfigurationError, match="trusted_proxy_cidrs"):
        await serve_mcp_http(
            srv_mtls,
            auth_config=MCPAuthConfig(mode="mtls", mtls=mtls_cfg),
            http_config=MCPHttpConfig(),
        )

    # 2. HTTP app in mTLS mode rejects request without certificate with 401
    mtls_app = srv_mtls.build_http_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mtls_app),
        base_url="http://127.0.0.1",
    ) as client:
        unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert unauth.status_code == 401

    # 3. Chunked request body without Content-Length exceeding max_request_bytes -> 413
    priv, pub_pem = _generate_rsa_pair()
    token = _sign_token(priv)
    _, app = _build_test_server_and_app(
        pub_pem=pub_pem,
        http_config=MCPHttpConfig(
            max_request_bytes=1024,
            stateless_mode=True,
            allowed_hosts=("testserver",),
        ),
    )

    async def _chunked_body() -> Any:
        for _ in range(5):
            yield b"a" * 300

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        resp = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {token}"},
            content=_chunked_body(),
        )
        assert resp.status_code == 413
        assert resp.json()["error"] == "payload_too_large"


@pytest.mark.asyncio
async def test_loopback_rejects_testserver_and_test_hosts_by_default() -> None:
    """_LOOPBACK_HOSTS не разрешает Host: testserver / test без явного allowed_hosts."""
    priv, pub_pem = _generate_rsa_pair()
    token = _sign_token(priv)
    reg = MCPHostRegistry.from_dict(
        {"hosts": {"acme-web-01": {"transport": "local", "tenant": "acme"}}}
    )
    auth_cfg = MCPAuthConfig(
        mode="oauth2",
        oauth2=OAuth2OIDCConfig(
            issuer="https://idp.example.com",
            audience="https://mcp.example.com/mcp",
            static_public_key_pem=pub_pem,
        ),
    )
    # Явный дефолтный MCPHttpConfig() без allowed_hosts
    server = MCPServer(registry=reg, auth_config=auth_cfg, http_config=MCPHttpConfig(stateless_mode=True))
    app = server.build_http_app()

    for bad_host in ("testserver", "test", "testserver:8080"):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=f"http://{bad_host}",
        ) as client:
            resp = await client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {token}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert resp.status_code == 403
            assert resp.json()["error"] == "forbidden_origin"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1:8080",
    ) as client:
        ok = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {token}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert ok.status_code == 200


@pytest.mark.asyncio
async def test_sse_stream_closes_when_jwt_expires_and_updates_on_refresh() -> None:
    """SSE-поток закрывается при истечении token_expires_at, а новый JWT в POST продлевает его."""
    priv, pub_pem = _generate_rsa_pair()
    reg = MCPHostRegistry.from_dict(
        {"hosts": {"acme-web-01": {"transport": "local", "tenant": "acme"}}}
    )
    auth_cfg = MCPAuthConfig(
        mode="oauth2",
        oauth2=OAuth2OIDCConfig(
            issuer="https://idp.example.com",
            audience="https://mcp.example.com/mcp",
            static_public_key_pem=pub_pem,
            leeway_seconds=0.0,
        ),
        require_tenant=True,
    )
    server = MCPServer(
        registry=reg,
        auth_config=auth_cfg,
        http_config=MCPHttpConfig(
            sse_keepalive_seconds=0.15,
            allowed_hosts=("testserver",),
        ),
    )
    app = server.build_http_app()

    # 1. Истечение реального JWT во время активного SSE-стрима закрывает поток автоматически
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        # Sign right before the request with >=2s headroom so loaded CI runners don't hit 401 before initialize
        short_tok = _sign_token(priv, exp_delta_seconds=3)
        init_resp = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {short_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert init_resp.status_code == 200
        sid = init_resp.headers["Mcp-Session-Id"]
        sess = app.state.session_manager._sessions[sid]
        assert sess.token_expires_at is not None

        sse_lines: list[str] = []
        async with client.stream(
            "GET",
            "/mcp",
            headers={
                "Authorization": f"Bearer {short_tok}",
                "Accept": "text/event-stream",
                "Mcp-Session-Id": sid,
            },
        ) as sse_resp:
            assert sse_resp.status_code == 200
            async for line in sse_resp.aiter_lines():
                sse_lines.append(line)
        assert ": connected" in sse_lines
        assert sid not in app.state.session_manager._sessions

        # 2. Обновлённый JWT через POST /mcp обновляет session.token_expires_at
        fresh_tok = _sign_token(priv, exp_delta_seconds=10)
        init2 = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {fresh_tok}"},
            json={"jsonrpc": "2.0", "id": 2, "method": "initialize"},
        )
        assert init2.status_code == 200
        sid2 = init2.headers["Mcp-Session-Id"]
        old_exp = app.state.session_manager._sessions[sid2].token_expires_at
        assert old_exp is not None
        longer_tok = _sign_token(priv, exp_delta_seconds=600)
        refresh_resp = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {longer_tok}", "Mcp-Session-Id": sid2},
            json={"jsonrpc": "2.0", "id": 3, "method": "ping"},
        )
        assert refresh_resp.status_code == 200
        new_exp = app.state.session_manager._sessions[sid2].token_expires_at
        assert new_exp is not None and new_exp > old_exp + 100.0

        # 3. publish_event отказывает в доставке и закрывает сессию при истёкшем JWT
        delivered = app.state.session_manager.publish_event(
            sid2,
            {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
            now_epoch=new_exp + 10.0,
        )
        assert delivered == 0
        assert sid2 not in app.state.session_manager._sessions

    # 4. При verify_exp=False старый claim 'exp' не закрывает сессию преждевременно
    noexp_srv = MCPServer(
        registry=reg,
        auth_config=MCPAuthConfig(
            mode="oauth2",
            oauth2=OAuth2OIDCConfig(
                issuer="https://idp.example.com",
                audience="https://mcp.example.com/mcp",
                static_public_key_pem=pub_pem,
                verify_exp=False,
            ),
            require_tenant=True,
        ),
        http_config=MCPHttpConfig(allowed_hosts=("testserver",)),
    )
    noexp_app = noexp_srv.build_http_app()
    expired_tok = _sign_token(priv, exp_delta_seconds=-3600)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=noexp_app),
        base_url="http://testserver",
    ) as client:
        init_noexp = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {expired_tok}"},
            json={"jsonrpc": "2.0", "id": 10, "method": "initialize"},
        )
        assert init_noexp.status_code == 200
        sid_noexp = init_noexp.headers["Mcp-Session-Id"]
        assert noexp_app.state.session_manager._sessions[sid_noexp].token_expires_at is None
        ping_noexp = await client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {expired_tok}", "Mcp-Session-Id": sid_noexp},
            json={"jsonrpc": "2.0", "id": 11, "method": "ping"},
        )
        assert ping_noexp.status_code == 200


def test_session_manager_min_heap_pruning_and_expiry_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Min-heap очистка idle/JWT-сессий, защита продлённых сессий, компактификация и ручная мутация."""
    from uniconn.mcp.auth import CallerIdentity
    from uniconn.mcp.sessions import MCPSessionManager, MCPSessionNotFoundError

    mono_now = 1000.0
    epoch_now = 1_700_000_000.0
    monkeypatch.setattr("uniconn.mcp.sessions.time.monotonic", lambda: mono_now)
    monkeypatch.setattr("uniconn.mcp.sessions.time.time", lambda: epoch_now)

    mgr = MCPSessionManager(ttl_seconds=60.0, max_sessions_per_tenant=5000, max_total_sessions=5000)

    def _ident(idx: int, *, exp: float | None = None) -> CallerIdentity:
        return CallerIdentity(
            agent_id=f"agent-{idx}",
            role="operator",
            tenant_id=f"tenant-{idx % 20}",
            auth_method="oauth2",
            token_expires_at=exp,
        )

    short_jwt_id = _ident(0, exp=epoch_now + 10.0)
    short_jwt_sess = mgr.create_session(short_jwt_id, protocol_version="2025-11-25")

    touched_id = _ident(1)
    touched_sess = mgr.create_session(touched_id, protocol_version="2025-11-25")

    direct_mut_id = _ident(2)
    direct_mut_sess = mgr.create_session(direct_mut_id, protocol_version="2025-11-25")

    bulk = [
        mgr.create_session(_ident(i), protocol_version="2025-11-25")
        for i in range(3, 500)
    ]
    assert len(mgr._sessions) == 500

    # Продлеваем часть сессий многократно, чтобы _idle_heap вырос выше threshold для компактификации
    mono_now = 1050.0
    epoch_now = 1_700_000_015.0
    assert mgr.touch_session(touched_sess.session_id) is True
    assert mgr.touch_session(direct_mut_sess.session_id) is True
    for _ in range(1100):
        assert mgr.touch_session(touched_sess.session_id) is True

    # 1. Истёкший JWT удаляется через _jwt_heap, и _compact_heaps сжимает раздутый _idle_heap
    assert mgr.prune_expired() == 1
    assert short_jwt_sess.session_id not in mgr._sessions
    assert len(mgr._idle_heap) <= len(mgr._sessions)

    # 2. После 1065.0 протухшие idle-сессии (497 bulk) удаляются, а продлённые остаются живы
    mono_now = 1065.0
    assert mgr.prune_expired() == len(bulk)
    assert touched_sess.session_id in mgr._sessions
    assert mgr.validate_session(touched_sess.session_id, touched_id) is touched_sess

    # 3. Прямая мутация sess.last_seen в обход touch_session() ловится O(1)-проверкой в validate_session()
    direct_mut_sess.last_seen = 999.0
    with pytest.raises(MCPSessionNotFoundError):
        mgr.validate_session(direct_mut_sess.session_id, direct_mut_id)
    assert direct_mut_sess.session_id not in mgr._sessions

    # 4. touch_session() и неизменённый JWT в validate_session() не раздувают _jwt_heap дубликатами
    jwt_id = _ident(9999, exp=epoch_now + 50.0)
    jwt_sess = mgr.create_session(jwt_id, protocol_version="2025-11-25")
    jwt_heap_before = len(mgr._jwt_heap)
    for _ in range(10):
        assert mgr.touch_session(jwt_sess.session_id) is True
        assert mgr.validate_session(jwt_sess.session_id, jwt_id) is jwt_sess
    assert len(mgr._jwt_heap) == jwt_heap_before

    # Обновлённый JWT с большим exp добавляет новый дедлайн и защищает сессию после старого exp
    extended_id = _ident(9999, exp=epoch_now + 500.0)
    assert mgr.validate_session(jwt_sess.session_id, extended_id) is jwt_sess
    assert len(mgr._jwt_heap) == jwt_heap_before + 1
    epoch_now += 100.0
    assert mgr.prune_expired() == 0
    assert jwt_sess.session_id in mgr._sessions

    # 5. Float64 ULP на границе (a + ttl) - a < ttl не должен терять сессию из _idle_heap
    ulp_mgr = MCPSessionManager(ttl_seconds=1.1)
    mono_now = 1_000_000.2
    ulp_sess = ulp_mgr.create_session(_ident(10000), protocol_version="2025-11-25")
    mono_now = ulp_sess.last_seen + 1.1
    assert (mono_now - ulp_sess.last_seen) < 1.1
    assert ulp_mgr.prune_expired() == 1
    assert ulp_sess.session_id not in ulp_mgr._sessions


@pytest.mark.asyncio
async def test_session_sse_quotas_keepalive_idle_and_batch_size_limit() -> None:
    """SSE limits, keepalive update_idle=False, auth_method binding, and JSON-RPC batch cap are enforced."""
    from uniconn.mcp.auth import CallerIdentity
    from uniconn.mcp.sessions import MCPSessionLimitError, MCPSessionManager

    def _id(method: str = "oauth2") -> CallerIdentity:
        return CallerIdentity(
            agent_id="a1",
            role="operator",
            tenant_id="t1",
            auth_method=method,
            verified=True,
        )

    mgr = MCPSessionManager(ttl_seconds=60.0, max_sse_per_session=1, max_sse_per_tenant=2)
    sess = mgr.create_session(_id("oauth2"), protocol_version="2025-03-26")
    assert sess.matches_identity(_id("oauth2")) is True
    assert sess.matches_identity(_id("mtls")) is False

    old_seen = sess.last_seen - 10.0
    sess.last_seen = old_seen
    assert mgr.touch_session(sess.session_id, update_idle=False) is True
    assert sess.last_seen == old_seen

    mgr.subscribe_sse(sess)
    with pytest.raises(MCPSessionLimitError, match="session"):
        mgr.subscribe_sse(sess)

    server = MCPServer(registry=MCPHostRegistry.from_sources(include_local=True))
    try:
        big_batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(40)]
        resp = await server.handle_message(big_batch)
        assert isinstance(resp, dict)
        assert "max_batch_size" in resp["error"]["message"]
    finally:
        await server.close()






