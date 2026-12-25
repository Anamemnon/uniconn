# tests/unit/transports/test_network_protocols.py
"""Модульные тесты структурированных сетевых протоколов: NETCONF, RESTCONF, gNMI."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from uniconn import (
    AuthenticationError,
    CapabilityNotSupportedError,
    Connection,
    ConnectionPool,
    ExecutionError,
    GnmiWireCodec,
    NetconfFrameCodec,
    NetconfVendorAdapter,
    NetResult,
    TelemetrySample,
    URIParser,
    format_gnmi_path,
    parse_gnmi_path,
    safe_parse_xml,
)
from uniconn.mock import (
    MockGnmiServer,
    MockNetconfServer,
    MockRestconfServer,
    SyncMockGnmiServer,
    SyncMockNetconfServer,
    SyncMockRestconfServer,
)

# ─── 1. Парсинг URI и секретов ──────────────────────────────────────


def test_uri_parser_structured_network_schemes(monkeypatch: pytest.MonkeyPatch) -> None:
    """URIParser корректно разбирает netconf://, restconf:// и gnmi:// со всеми параметрами."""
    monkeypatch.setenv("NET_PASS", "s3cr3t")

    nc_cfg = URIParser.parse(
        "netconf://admin:env://NET_PASS@10.0.0.1?vendor=junos&version=1.0&verify_host_key=false"
    )
    assert nc_cfg.transport == "netconf"
    assert nc_cfg.host == "10.0.0.1"
    assert nc_cfg.port == 830
    assert nc_cfg.username == "admin"
    assert nc_cfg.password is not None
    assert nc_cfg.password.get_secret_value() == "s3cr3t"
    assert nc_cfg.options["vendor"] == "junos"
    assert nc_cfg.options["version"] == "1.0"
    assert nc_cfg.options["verify_host_key"] is False

    rc_cfg = URIParser.parse(
        "restconf://admin:pass@router.local/restconf?verify_tls=false&format=json"
    )
    assert rc_cfg.transport == "restconf"
    assert rc_cfg.port == 443
    assert rc_cfg.options["root"] == "/restconf"
    assert rc_cfg.options["verify_tls"] is False
    assert rc_cfg.options["format"] == "json"

    rc_http = URIParser.parse("restconf://admin:pass@127.0.0.1?scheme=http")
    assert rc_http.port == 80

    gnmi_cfg = URIParser.parse(
        "gnmi://admin:pass@10.0.0.2?insecure=true&encoding=json_ietf&origin=openconfig"
    )
    assert gnmi_cfg.transport == "gnmi"
    assert gnmi_cfg.port == 9339
    assert gnmi_cfg.options["insecure"] is True
    assert gnmi_cfg.options["encoding"] == "json_ietf"
    assert gnmi_cfg.options["origin"] == "openconfig"


# ─── 2. Кадрирование NETCONF (RFC 4742 / RFC 6242) и XXE ─


async def test_netconf_frame_codec_v10_and_v11() -> None:
    """NetconfFrameCodec кодирует и декодирует фреймы 1.0 (]]>]]>) и 1.1 (chunked)."""
    encoded_hello = NetconfFrameCodec.encode_hello(
        capabilities=[
            "urn:ietf:params:netconf:base:1.0",
            "urn:ietf:params:netconf:base:1.1",
            "urn:ietf:params:xml:ns:yang:ietf-interfaces?module=ietf-interfaces&revision=2018-02-20",
        ],
        session_id=42,
    )
    assert encoded_hello.endswith(b"]]>]]>")
    caps, sid = NetconfFrameCodec.decode_hello(encoded_hello[:-6])
    assert sid == "42"
    assert "urn:ietf:params:netconf:base:1.1" in caps
    assert any("revision=2018-02-20" in c for c in caps)

    negotiated = NetconfFrameCodec.negotiate_version(
        ["urn:ietf:params:netconf:base:1.0", "urn:ietf:params:netconf:base:1.1"],
        caps,
        requested_version="auto",
    )
    assert negotiated == "1.1"

    rpc_xml = '<rpc message-id="101"><get/></rpc>'
    encoded_11 = NetconfFrameCodec.encode_frame(rpc_xml, version="1.1")
    assert encoded_11.startswith(b"\n#")
    assert encoded_11.endswith(b"\n##\n")

    # Проверка потокового чтения фрагментированного чанка 1.1
    chunks = [encoded_11[i : i + 5] for i in range(0, len(encoded_11), 5)]

    class _ChunkedReader:
        def __init__(self, parts: list[bytes]) -> None:
            self._parts = list(parts)

        async def read(self, _n: int = 65536) -> bytes:
            if not self._parts:
                return b""
            return self._parts.pop(0)

    buf = bytearray()
    raw_frame = await NetconfFrameCodec.read_frame(
        _ChunkedReader(chunks),
        buf,
        version="1.1",
    )
    assert raw_frame.decode("utf-8") == rpc_xml


def test_xxe_protection_rejects_doctype_and_entity() -> None:
    """safe_parse_xml блокирует XML-пейлоады с DOCTYPE и ENTITY (защита от XXE)."""
    malicious = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<rpc>&xxe;</rpc>"
    )
    with pytest.raises(ExecutionError, match="DOCTYPE and ENTITY"):
        safe_parse_xml(malicious)


def test_netconf_vendor_adapter_profiles() -> None:
    """NetconfVendorAdapter определяет семейство сетевой ОС и строит фильтры XPath/Subtree."""
    detected = NetconfVendorAdapter.detect_vendor(
        ["http://xml.juniper.net/netconf/junos/1.0"]
    )
    assert detected == "junos"
    xpath_xml = NetconfVendorAdapter.build_filter_xml(
        "/interfaces/interface[name='ge-0/0/0']",
        filter_type="xpath",
        supports_xpath=True,
    )
    assert 'type="xpath"' in xpath_xml
    subtree_xml = NetconfVendorAdapter.build_filter_xml(
        "/interfaces/interface[name=eth0]",
        filter_type="subtree",
        supports_xpath=False,
    )
    assert 'type="subtree"' in subtree_xml
    assert "<interfaces><interface><name>eth0</name></interface></interfaces>" in subtree_xml


# ─── 3. Тестирование NETCONF + MockNetconfServer ───────────────────


async def test_netconf_crud_locks_confirmed_commit_and_notifications() -> None:
    """Полный цикл работы NetconfTransport и conn.net против MockNetconfServer."""
    async with (
        MockNetconfServer(
            notifications=[{"link-up": {"interface": "GigabitEthernet0/0/0", "status": "up"}}]
        ) as server,
        Connection.from_uri(f"{server.uri}?known_hosts=no") as conn,
    ):
        caps_res = await conn.net.capabilities()
        assert caps_res.ok
        assert any(
            "urn:ietf:params:netconf:base:1.1" in c
            for c in caps_res.data["capabilities"]
        )

        # Чтение конфигурации и состояния
        res_get = await conn.net.get("/system")
        assert res_get.ok
        assert res_get.protocol == "netconf"
        assert res_get.data["system"]["hostname"] == "mock-edge-rtr-01"

        # Транзакционное изменение через candidate datastore
        async with conn.net.transaction(datastore="candidate"):
            edit_res = await conn.net.edit(
                {"system": {"hostname": "core-sw-01"}},
                datastore="candidate",
            )
            assert edit_res.ok
            val_res = await conn.net.validate(source="candidate")
            assert val_res.ok

        # После выхода из transaction изменения закоммичены в running
        after_commit = await conn.net.get_config("running", "/system")
        assert after_commit.data["system"]["hostname"] == "core-sw-01"

        # Проверка отката transaction при исключении
        with pytest.raises(RuntimeError, match="abort change"):
            async with conn.net.transaction(datastore="candidate"):
                await conn.net.edit(
                    {"system": {"hostname": "bad-hostname"}},
                    datastore="candidate",
                )
                raise RuntimeError("abort change")

        still_valid = await conn.net.get_config("running", "/system")
        assert still_valid.data["system"]["hostname"] == "core-sw-01"

        # Проверка confirmed-commit с автоматическим откатом по таймеру
        await conn.net.edit(
            {"system": {"hostname": "temp-hostname"}},
            datastore="candidate",
        )
        cc_res = await conn.net.commit(confirmed=True, confirm_timeout=1)
        assert cc_res.ok
        during_cc = await conn.net.get_config("running", "/system")
        assert during_cc.data["system"]["hostname"] == "temp-hostname"

        # Ждём истечения confirm_timeout (1s)
        await asyncio.sleep(1.15)
        rolled_back = await conn.net.get_config("running", "/system")
        assert rolled_back.data["system"]["hostname"] == "core-sw-01"

        # Проверка блокировки (lock contention между двумя сессиями)
        async with Connection.from_uri(f"{server.uri}?known_hosts=no") as conn2:
            async with conn.net.locked("candidate"):
                lock_denied = await conn2.net.lock("candidate")
                assert not lock_denied.ok
                assert any(
                    err.get("error-tag") == "lock-denied" for err in lock_denied.errors
                )

            # После выхода из locked() второй клиент может взять блокировку
            lock_ok = await conn2.net.lock("candidate")
            assert lock_ok.ok
            await conn2.net.unlock("candidate")

        # Подписка на NETCONF notifications
        samples: list[TelemetrySample] = []
        async for sample in conn.net.subscribe(["NETCONF"], once=True):
            samples.append(sample)
        assert len(samples) == 1
        assert samples[0].protocol == "netconf"
        assert (
            samples[0].values["event"]["link-up"]["interface"]
            == "GigabitEthernet0/0/0"
        )

        # Эмуляция conn.run() для совместимости с CommandPipeline
        cli_res = await conn.run("get /system")
        assert cli_res.ok
        assert "core-sw-01" in cli_res.stdout


def test_sync_netconf_connection_and_mock_server() -> None:
    """Синхронные обёртки SyncMockNetconfServer и SyncConnection.net работают прозрачно."""
    with (
        SyncMockNetconfServer() as server,
        Connection.from_uri(f"{server.uri}?known_hosts=no").to_sync() as conn,
    ):
        res = conn.net.get("/system")
        assert res.ok
        assert res.data["system"]["hostname"] == "mock-edge-rtr-01"

        with conn.net.locked("running"):
            conn.net.edit({"system": {"hostname": "sync-router"}}, datastore="running")

        updated = conn.net.get_config("running", "/system")
        assert updated.data["system"]["hostname"] == "sync-router"


# ─── 4. Тестирование RESTCONF + MockRestconfServer ─────────────────


async def test_restconf_discovery_crud_yang_patch_and_xml() -> None:
    """RestconfTransport поддерживает /.well-known/host-meta, JSON/XML и RFC 8072 YANG-Patch."""
    async with MockRestconfServer() as server:
        # Авто-дискавери root=auto через /.well-known/host-meta
        uri_auto = f"restconf://admin:secret@{server.host}:{server.port}?scheme=http&root=auto"
        async with Connection.from_uri(uri_auto) as conn:
            caps = await conn.net.capabilities()
            assert caps.ok
            assert "ietf-yang-library:modules-state" in caps.data

            # GET JSON
            res = await conn.net.get("/system")
            assert res.ok
            assert res.data["hostname"] == "mock-edge-rtr-01"

            # EDIT merge
            edit_res = await conn.net.edit(
                {"hostname": "restconf-edge-01"},
                path="/system",
                operation="merge",
            )
            assert edit_res.ok

            # RFC 8072 YANG-Patch (пакет правок)
            patch_res = await conn.net.edit(
                {
                    "ietf-yang-patch:yang-patch": {
                        "patch-id": "patch-1",
                        "edit": [
                            {
                                "edit-id": "edit-1",
                                "operation": "merge",
                                "target": "/system",
                                "value": {"domain-name": "corp.local"},
                            }
                        ],
                    }
                },
                operation="merge",
            )
            assert patch_res.ok

            verify_res = await conn.net.get("/system")
            assert verify_res.data["hostname"] == "restconf-edge-01"
            assert verify_res.data["domain-name"] == "corp.local"

            # Вызов RPC /operations/reboot
            rpc_res = await conn.net.rpc({"input": {"delay": 5}}, path="reboot")
            assert rpc_res.ok
            assert rpc_res.data["ietf-restconf:output"]["result"] == "ok"

        # Проверка XML-формата RESTCONF
        uri_xml = f"{server.uri}&format=xml"
        async with Connection.from_uri(uri_xml) as conn_xml:
            xml_res = await conn_xml.net.get("/system")
            assert xml_res.ok
            assert xml_res.data["hostname"] == "restconf-edge-01"

        # Проверка ошибки аутентификации 401
        bad_uri = f"restconf://admin:wrong@{server.host}:{server.port}/restconf?scheme=http"
        async with Connection.from_uri(bad_uri) as bad_conn:
            with pytest.raises(AuthenticationError):
                await bad_conn.net.get("/system")


def test_sync_restconf_server() -> None:
    """SyncMockRestconfServer работает с SyncConnection.net."""
    with (
        SyncMockRestconfServer() as server,
        Connection.from_uri(server.uri).to_sync() as conn,
    ):
        res = conn.net.get("/interfaces")
        assert res.ok
        assert "interface" in res.data


# ─── 5. Тестирование gNMI + MockGnmiServer + GnmiWireCodec ─────────


def test_gnmi_path_and_wire_codec_roundtrip() -> None:
    """Парсер путей gNMI и встроенный Protobuf-кодек GnmiWireCodec сериализуют сообщения без потерь."""
    path_str = "/interfaces/interface[name=eth0/0][subindex=1]/state/counters"
    parsed = parse_gnmi_path(path_str, origin="openconfig")
    assert parsed.origin == "openconfig"
    assert len(parsed.elem) == 4
    assert parsed.elem[1].name == "interface"
    assert parsed.elem[1].key == {"name": "eth0/0", "subindex": "1"}
    assert format_gnmi_path(parsed) == f"openconfig:{path_str}"

    get_bytes = GnmiWireCodec.encode_get_request([path_str], data_type="config")
    decoded_get = GnmiWireCodec.decode_get_request(get_bytes)
    assert decoded_get["data_type"] == "config"
    assert decoded_get["paths"] == [path_str]


async def test_gnmi_capabilities_get_set_and_streaming_subscribe() -> None:
    """GnmiTransport выполняет Capabilities, Get, Set и потоковую телеметрию Subscribe."""
    async with MockGnmiServer() as server, Connection.from_uri(server.uri) as conn:
        caps = await conn.net.capabilities()
        assert caps.ok
        assert caps.data["gnmi_version"] == "0.10.0"
        assert any(
            m["name"] == "openconfig-interfaces"
            for m in caps.data["supported_models"]
        )

        # Get
        res = await conn.net.get("/system")
        assert res.ok
        assert res.protocol == "gnmi"
        assert res.data["config"]["hostname"] == "spine-switch-01"

        # Set (update / replace / delete)
        edit_res = await conn.net.edit(
            {"config": {"hostname": "gnmi-spine-01", "banner": "welcome"}},
            path="/system",
            operation="merge",
        )
        assert edit_res.ok

        verify = await conn.net.get("/system")
        assert verify.data["config"]["hostname"] == "gnmi-spine-01"

        # Потоковая телеметрия Subscribe (SAMPLE)
        samples: list[TelemetrySample] = []
        async for sample in conn.net.subscribe(
            ["/interfaces/interface[name=Ethernet1/1]/state/counters"],
            mode="sample",
            sample_interval=0.01,
        ):
            samples.append(sample)
            if len(samples) >= 2:
                break

        assert len(samples) >= 2
        assert samples[0].protocol == "gnmi"
        assert samples[0].sync_response is True
        assert samples[0].values["in-octets"] == 1048576
        assert samples[1].values["in-octets"] == 1048576 + 1024


def test_sync_gnmi_server_and_subscribe() -> None:
    """SyncMockGnmiServer и SyncConnection.net.subscribe работают синхронно."""
    with (
        SyncMockGnmiServer() as server,
        Connection.from_uri(server.uri).to_sync() as conn,
    ):
        res = conn.net.get("/system")
        assert res.ok
        for sample in conn.net.subscribe(["/system"], once=True):
            assert sample.protocol == "gnmi"
            break


# ─── 6. Идемпотентный провижининг YANG (ensure_yang) и HostFacts ───


async def test_ensure_yang_idempotency_dry_run_and_gather_facts() -> None:
    """conn.state.ensure_yang обеспечивает идемпотентность, dry_run diff и сбор фактов."""
    async with MockRestconfServer() as server:
        async with Connection.from_uri(server.uri) as conn:
            # 1. Dry-run: вычисляет diff, но не меняет состояние на устройстве
            async with Connection.from_uri(server.uri, dry_run=True) as dry_conn:
                dry_res = await dry_conn.state.ensure_yang(
                    "/system",
                    {"hostname": "intended-router"},
                )
                assert dry_res.ok
                assert dry_res.changed is True
                assert "intended-router" in dry_res.diff

            unchanged = await conn.net.get("/system")
            assert unchanged.data["hostname"] == "mock-edge-rtr-01"

            # 2. Первое реальное применение -> changed=True
            res1 = await conn.state.ensure_yang(
                "/system",
                {"hostname": "intended-router"},
            )
            assert res1.ok
            assert res1.changed is True
            assert "intended-router" in res1.diff

            # 3. Повторное применение того же дерева -> changed=False (идемпотентно)
            res2 = await conn.state.ensure_yang(
                "/system",
                {"hostname": "intended-router"},
            )
            assert res2.ok
            assert res2.changed is False
            assert not res2.diff

            # 4. Сбор фактов gather_facts() через структурированное дерево YANG
            facts = await conn.gather_facts(refresh=True)
            assert facts.os_family == "NetworkOS"
            assert facts.hostname == "intended-router"
            assert len(facts.interfaces) >= 1
            assert facts.interfaces[0].name == "GigabitEthernet0/0/0"


# ─── 7. Групповые операции пула (ConnectionPool.net) и Кассеты ─────


async def test_connection_pool_net_and_cassette_replay(tmp_path: Path) -> None:
    """ConnectionPool.net выполняет групповые сетевые операции, а use_cassette записывает и воспроизводит их."""
    async with MockRestconfServer() as srv1, MockRestconfServer() as srv2:
        async with ConnectionPool([srv1.uri, srv2.uri], batch_size=1) as pool:
            get_map = await pool.net.get("/system")
            assert len(get_map) == 2
            assert all(isinstance(v, NetResult) and v.ok for v in get_map.values())

            ensure_map = await pool.state.ensure_yang(
                "/system",
                {"hostname": "fleet-node"},
            )
            assert all(r.ok and r.changed for r in ensure_map.values())

        # Запись кассеты VCR для сетевых операций
        cassette_file = tmp_path / "net_ops.yaml"
        async with (
            Connection.from_uri(srv1.uri) as conn,
            conn.use_cassette(cassette_file, mode="all"),
        ):
            rec_res = await conn.net.get("/system")
            assert rec_res.ok
            assert rec_res.data["hostname"] == "fleet-node"

    # Серверы остановлены! Проверяем оффлайн-воспроизведение из кассеты (mode="none")
    offline_conn = Connection.from_uri(
        "restconf://admin:secret@127.0.0.1:65530/restconf?scheme=http"
    )
    async with offline_conn.use_cassette(cassette_file, mode="none"):
        replay_res = await offline_conn.net.get("/system")
        assert replay_res.ok
        assert replay_res.data["hostname"] == "fleet-node"


# ─── 8. Регрессионные тесты по итогам Code Review ──────────────────


def test_net_result_binary_raw_roundtrip_and_restconf_uri_build() -> None:
    """NetResult сохраняет бинарный Protobuf raw без потерь, а URIParser.build восстанавливает root."""
    binary_payload = b"\x00\x00\x00\x00\x05\x08\x96\x01\xff\xfe\xfd"
    original = NetResult(
        ok=True,
        data={"gnmi": True},
        text='{"gnmi": true}',
        raw=binary_payload,
        operation="get",
        datastore="running",
        protocol="gnmi",
        host="10.0.0.1",
    )
    restored = NetResult.from_dict(original.to_dict())
    assert restored.raw == binary_payload
    assert restored.data == {"gnmi": True}
    assert restored.protocol == "gnmi"

    # Проверка URIParser.build для restconf:// с кастомным root
    cfg = URIParser.parse("restconf://admin:secret@10.0.0.1:8443/restconf/v2?verify_tls=false")
    assert cfg.options["root"] == "/restconf/v2"
    built_uri = URIParser.build(
        cfg.transport,
        host=cfg.host,
        port=cfg.port,
        username=cfg.username,
        options=cfg.options,
    )
    assert "/restconf/v2" in built_uri
    reparsed = URIParser.parse(built_uri)
    assert reparsed.options["root"] == "/restconf/v2"
    assert reparsed.options["verify_tls"] is False


async def test_netconf_subtree_fallback_and_ensure_yang_state_absent() -> None:
    """NETCONF корректно переключается на subtree-фильтр без :xpath:1.0 и удаляет вложенные узлы."""
    caps_no_xpath = [
        "urn:ietf:params:netconf:base:1.0",
        "urn:ietf:params:netconf:base:1.1",
        "urn:ietf:params:netconf:capability:candidate:1.0",
    ]
    async with (
        MockNetconfServer(capabilities=caps_no_xpath) as server,
        Connection.from_uri(f"{server.uri}?known_hosts=no") as conn,
    ):
        # Автоматический выбор subtree-фильтр с предикатом ключа
        lo_res = await conn.net.get("/interfaces/interface[name=Loopback0]")
        assert lo_res.ok
        assert lo_res.data["interfaces"]["interface"]["ipv4"]["address"]["ip"] == "10.255.255.1"

        # Идемпотентное удаление вложенного узла через ensure_yang(state="absent")
        del_res = await conn.state.ensure_yang(
            "/system/platform",
            state="absent",
            datastore="running",
        )
        assert del_res.ok
        assert del_res.changed is True

        # Повторное удаление того же узла -> changed=False
        del_again = await conn.state.ensure_yang(
            "/system/platform",
            state="absent",
            datastore="running",
        )
        assert del_again.ok
        assert del_again.changed is False


async def test_restconf_yang_patch_list_and_gnmi_multipath_edit() -> None:
    """RESTCONF поддерживает список правок YANG-Patch, а gNMI — мульти-путевой словарь и ошибки Get."""
    async with MockRestconfServer() as rc_srv, Connection.from_uri(rc_srv.uri) as rc_conn:
        patch_res = await rc_conn.net.edit(
            [
                {
                    "edit-id": "e1",
                    "operation": "merge",
                    "target": "/hostname",
                    "value": "patched-rtr",
                },
                {
                    "edit-id": "e2",
                    "operation": "merge",
                    "target": "/domain-name",
                    "value": "corp.local",
                },
            ],
            path="/system",
            operation="patch",
        )
        assert patch_res.ok
        sys_res = await rc_conn.net.get("/system")
        assert sys_res.data["hostname"] == "patched-rtr"
        assert sys_res.data["domain-name"] == "corp.local"

    async with MockGnmiServer() as gnmi_srv, Connection.from_uri(gnmi_srv.uri) as gnmi_conn:
        multi_res = await gnmi_conn.net.edit(
            {
                "/system/config": {"hostname": "multi-gnmi-rtr"},
                "/bgp/global": {"as": 65100},
            },
            operation="merge",
        )
        assert multi_res.ok
        bgp_res = await gnmi_conn.net.get_config(path="/bgp/global")
        assert bgp_res.ok
        assert bgp_res.data["as"] == 65100

        # Запрос несуществующего пути в get_config возвращает NetResult(ok=False) вместо необработанного исключения
        missing_res = await gnmi_conn.net.get_config(path="/non-existent-subtree")
        assert missing_res.ok is False
        assert missing_res.errors


# ─── 9. Тесты Шага 3B: HTTP/2 gRPC gNMI, RESTCONF capabilities & SSE ────


async def test_gnmi_http2_grpc_wire_auth_and_multiplexing() -> None:
    """GnmiTransport использует стандартный HTTP/2 gRPC, мапит grpc-status=16 и мультиплексирует RPC."""
    async with MockGnmiServer() as server:
        # 1. Неверные учётные данные -> Trailers-Only grpc-status=16 -> AuthenticationError
        bad_uri = f"gnmi://admin:wrong@{server.host}:{server.port}?tls=false"
        async with Connection.from_uri(bad_uri) as bad_conn:
            with pytest.raises(AuthenticationError):
                await bad_conn.net.capabilities()

        # 2. Мультиплексирование Get/Set внутри активного потока Subscribe по одному HTTP/2 соединению
        async with Connection.from_uri(server.uri) as conn:
            caps = await conn.net.capabilities()
            assert caps.ok
            h2_client = conn.transport._client  # type: ignore[attr-defined]
            assert h2_client is not None and h2_client.is_connected

            samples: list[TelemetrySample] = []
            concurrent_get_ok = False
            concurrent_set_ok = False
            async for sample in conn.net.subscribe(
                ["/interfaces/interface[name=Ethernet1/1]/state/counters"],
                mode="sample",
                sample_interval=0.02,
            ):
                samples.append(sample)
                if len(samples) == 1:
                    get_res = await conn.net.get("/system")
                    edit_res = await conn.net.edit(
                        {"config": {"hostname": "mux-updated"}},
                        path="/system",
                        operation="merge",
                    )
                    concurrent_get_ok = get_res.ok
                    concurrent_set_ok = edit_res.ok and (conn.transport._client is h2_client)  # type: ignore[attr-defined]
                if len(samples) >= 2:
                    break

            assert len(samples) >= 2
            assert concurrent_get_ok is True
            assert concurrent_set_ok is True

            after = await conn.net.get("/system")
            assert after.data["config"]["hostname"] == "mux-updated"

        # Проверяем реальные HTTP/2 gRPC пути и content-type на стороне сервера
        assert any(not e["authenticated"] for e in server.history)
        valid_entries = [e for e in server.history if e["authenticated"] and e["path"].startswith("/gnmi.gNMI/")]
        paths_seen = {e["path"] for e in valid_entries}
        assert "/gnmi.gNMI/Capabilities" in paths_seen
        assert "/gnmi.gNMI/Subscribe" in paths_seen
        assert "/gnmi.gNMI/Get" in paths_seen
        assert "/gnmi.gNMI/Set" in paths_seen
        assert all(e["content_type"] == "application/grpc" for e in valid_entries)
        stream_ids = [e["stream_id"] for e in valid_entries]
        assert len(set(stream_ids)) == len(stream_ids)
        assert all(sid % 2 == 1 for sid in stream_ids)


async def test_restconf_transaction_capability_checks() -> None:
    """RestconfTransport проверяет /restconf/operations и честно бросает CapabilityNotSupportedError."""
    # 1. Обычный RFC 8040 сервер без ietf-netconf:* -> CapabilityNotSupportedError на всех 6 методах
    async with MockRestconfServer(support_netconf_ops=False) as plain_srv:
        async with Connection.from_uri(plain_srv.uri) as conn:
            for call in (
                lambda: conn.net.commit(),
                lambda: conn.net.commit_confirm(),
                lambda: conn.net.discard_changes(),
                lambda: conn.net.validate(source="candidate"),
                lambda: conn.net.lock("candidate"),
                lambda: conn.net.unlock("candidate"),
            ):
                with pytest.raises(CapabilityNotSupportedError):
                    await call()

    # 2. Сервер с поддержкой ietf-netconf:* -> полноценная транзакция candidate -> validate -> commit + откат
    async with MockRestconfServer(support_netconf_ops=True) as netconf_srv:
        async with Connection.from_uri(netconf_srv.uri) as conn:
            async with conn.net.transaction(datastore="candidate"):
                edit_res = await conn.net.edit(
                    {"hostname": "tx-committed-rc"},
                    path="/system",
                    datastore="candidate",
                    operation="merge",
                )
                assert edit_res.ok

            running = await conn.net.get("/system")
            assert running.data["hostname"] == "tx-committed-rc"

            # Исключение внутри transaction откатывает candidate без изменения running
            with pytest.raises(RuntimeError, match="tx abort"):
                async with conn.net.transaction(datastore="candidate"):
                    await conn.net.edit(
                        {"hostname": "should-be-rolled-back"},
                        path="/system",
                        datastore="candidate",
                        operation="merge",
                    )
                    raise RuntimeError("tx abort")

            still_committed = await conn.net.get("/system")
            assert still_committed.data["hostname"] == "tx-committed-rc"


async def test_restconf_subscribe_sse_and_polling_fallback(caplog: pytest.LogCaptureFixture) -> None:
    """RestconfTransport.net_subscribe использует RFC 8040 SSE и откатывается на polling с меткой в metadata."""
    # 1. Реальный SSE поток text/event-stream
    async with MockRestconfServer(sse_enabled=True) as sse_srv:
        async with Connection.from_uri(sse_srv.uri) as conn:
            sse_samples: list[TelemetrySample] = []
            async for sample in conn.net.subscribe(["/system"], mode="on_change"):
                sse_samples.append(sample)

            assert len(sse_samples) == 2
            assert sse_samples[0].protocol == "restconf"
            assert sse_samples[0].metadata["transport_mode"] == "sse"
            assert sse_samples[0].metadata["sse_id"] == "1"
            assert sse_samples[1].metadata["sse_id"] == "2"
            assert "system" in sse_samples[0].values

            # Round-trip сериализация metadata в TelemetrySample
            roundtrip = TelemetrySample.from_dict(sse_samples[0].to_dict())
            assert roundtrip.metadata["transport_mode"] == "sse"
            assert roundtrip.metadata["sse_id"] == "1"

    # 2. SSE отключён -> явное предупреждение в логе и fallback на GET polling
    async with MockRestconfServer(sse_enabled=False) as no_sse_srv:
        async with Connection.from_uri(no_sse_srv.uri) as conn:
            caplog.clear()
            poll_samples: list[TelemetrySample] = []
            async for sample in conn.net.subscribe(["/system"], once=True):
                poll_samples.append(sample)

            assert len(poll_samples) == 1
            assert poll_samples[0].protocol == "restconf"
            assert poll_samples[0].metadata["transport_mode"] == "polling"
            assert "fallback_reason" in poll_samples[0].metadata
            assert poll_samples[0].values["hostname"] == "mock-edge-rtr-01"
            assert any("falling back" in rec.message.lower() for rec in caplog.records)


async def test_gnmi_http2_flow_control_large_payload_and_frame_buffer() -> None:
    """_GrpcFrameBuffer и HTTP/2 flow-control корректно обрабатывают пакеты > 64 КБ."""
    from uniconn.exceptions import ExecutionError
    from uniconn.transports.network._h2_grpc import _GrpcFrameBuffer
    from uniconn.transports.network.gnmi_proto import pack_grpc_frame

    buf = _GrpcFrameBuffer()
    buf.feed(pack_grpc_frame(b"one") + pack_grpc_frame(b"two") + pack_grpc_frame(b"three")[:3])
    assert buf.pop_frame() == b"one"
    assert buf.pop_frame() == b"two"
    assert buf.pop_frame() is None
    assert buf.trailing_bytes == 3
    buf.feed(pack_grpc_frame(b"three")[3:])
    assert buf.pop_frame() == b"three"
    assert buf.trailing_bytes == 0

    # Проверка неверного флага сжатия в gRPC заголовке
    with pytest.raises(ExecutionError, match="compression"):
        buf.feed(b"\x02\x00\x00\x00\x01a")

    # Реальная передача > 80 КБ по HTTP/2 gRPC с flow-control WindowUpdated
    large_blob = "X" * 85_000
    async with MockGnmiServer() as server:
        async with Connection.from_uri(server.uri) as conn:
            set_res = await conn.net.edit(
                {"banner": large_blob},
                path="/system/config",
                operation="merge",
            )
            assert set_res.ok
            get_res = await conn.net.get("/system/config/banner")
            assert get_res.ok
            assert get_res.data == large_blob


async def test_restconf_xml_transactions_and_sse_edge_cases() -> None:
    """RESTCONF XML capabilities/commit, инкрементальный SSE CRLF парсер и _http_handler SSE."""
    from uniconn.transports.network.restconf import _SseEventParser

    # 1. Инкрементальный парсер SSE с разрывом \r\n на границе чанков
    parser = _SseEventParser()
    assert parser.feed(": keep-alive comment\r") == []
    assert parser.feed("\nid: 42\r\nevent: update\r") == []
    assert parser.feed("\ndata: line1\r\ndata: line2\r") == []
    evs = parser.feed("\n\r\n")
    assert evs == [{"event": "update", "data": "line1\nline2", "id": "42"}]
    assert parser.finish() == []

    # 2. RESTCONF в формате XML с проверкой capabilities и транзакцией
    async with MockRestconfServer(support_netconf_ops=True) as netconf_srv:
        xml_uri = f"{netconf_srv.uri}&format=xml"
        async with Connection.from_uri(xml_uri) as conn:
            async with conn.net.transaction(datastore="candidate"):
                edit_res = await conn.net.edit(
                    {"hostname": "xml-tx-host"},
                    path="/system",
                    datastore="candidate",
                    operation="merge",
                )
                assert edit_res.ok
            check_res = await conn.net.get("/system")
            assert check_res.ok
            assert check_res.data["hostname"] == "xml-tx-host"

    # 3. SSE через _http_handler и корректное завершение при once=True на потоке из 2 событий
    async with MockRestconfServer(sse_enabled=True) as sse_srv:
        handler_conn = Connection.from_dict(
            {
                "transport": "restconf",
                "host": "127.0.0.1",
                "port": 8443,
                "options": {
                    "_http_handler": sse_srv.handle_request,
                    "allow_any_auth": True,
                },
            }
        )
        # Разрешаем анонимный/handler тест с заголовком auth от сервера
        sse_srv.allow_any_auth = True
        async with handler_conn:
            samples: list[TelemetrySample] = []
            async for s in handler_conn.net.subscribe(["/system"], once=True):
                samples.append(s)
            assert len(samples) == 1
            assert samples[0].metadata["transport_mode"] == "sse"
            assert samples[0].metadata["sse_id"] == "1"


async def test_gnmi_large_payload_early_rejection_and_restconf_polling_timeout() -> None:
    """Ранний отказ gRPC при >64КБ upload сохраняет AuthenticationError, а RESTCONF polling уважает timeout."""
    # 1. Большой payload gNMI Set с неверными учётными данными -> AuthenticationError, а не StreamClosedError
    large_banner = "Y" * 90_000
    async with MockGnmiServer() as server:
        bad_uri = f"gnmi://admin:wrong@{server.host}:{server.port}?tls=false"
        async with Connection.from_uri(bad_uri) as bad_conn:
            with pytest.raises(AuthenticationError):
                await bad_conn.net.edit(
                    {"banner": large_banner},
                    path="/system/config",
                    operation="merge",
                )

    # 2. RESTCONF polling fallback (once=False) корректно завершается по общему timeout
    async with MockRestconfServer(sse_enabled=False) as no_sse_srv:
        async with Connection.from_uri(no_sse_srv.uri) as conn:
            poll_samples: list[TelemetrySample] = []
            async for sample in conn.net.subscribe(
                ["/system"],
                sample_interval=0.02,
                once=False,
                timeout=0.15,
            ):
                poll_samples.append(sample)

            assert len(poll_samples) >= 1
            assert all(s.metadata["transport_mode"] == "polling" for s in poll_samples)


async def test_restconf_polling_timeout_mid_request_vs_first_poll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Таймаут последующего polling GET по дедлайну завершает подписку штатно, а первого — пробрасывается."""
    from uniconn.exceptions import TimeoutError as UniconnTimeoutError
    from uniconn.transports.network.restconf import RestconfTransport

    async with MockRestconfServer(sse_enabled=False) as no_sse_srv:
        async with Connection.from_uri(no_sse_srv.uri) as conn:
            transport = conn.transport
            assert isinstance(transport, RestconfTransport)

            # 1. Первый poll успешен, второй падает по UniconnTimeoutError на малом остатке дедлайна -> штатный выход
            calls = 0

            async def _get_then_timeout(path: str = "", **kwargs: Any) -> NetResult:
                nonlocal calls
                calls += 1
                if calls == 1:
                    return NetResult(ok=True, protocol="restconf", data={"hostname": "r1"})
                raise UniconnTimeoutError(f"RESTCONF GET {path} timed out after {kwargs.get('timeout')}s")

            monkeypatch.setattr(transport, "net_get", _get_then_timeout)
            samples: list[TelemetrySample] = []
            async for sample in conn.net.subscribe(
                ["/system"],
                sample_interval=0.01,
                once=False,
                timeout=0.2,
            ):
                samples.append(sample)

            assert calls == 2
            assert len(samples) == 1
            assert samples[0].values == {"hostname": "r1"}
            assert samples[0].metadata["transport_mode"] == "polling"

            # 2. Если самый первый poll сразу падает по UniconnTimeoutError -> исключение не проглатывается
            async def _always_timeout(path: str = "", **kwargs: Any) -> NetResult:
                raise UniconnTimeoutError(f"RESTCONF GET {path} timed out after {kwargs.get('timeout')}s")

            monkeypatch.setattr(transport, "net_get", _always_timeout)
            with pytest.raises(UniconnTimeoutError):
                async for _ in conn.net.subscribe(
                    ["/system"],
                    sample_interval=0.01,
                    once=False,
                    timeout=0.2,
                ):
                    pass


async def test_h2_grpc_client_and_server_serialize_concurrent_drains() -> None:
    """AsyncGrpcHttp2Client и _GrpcServerSession не вызывают writer.drain() конкурентно."""
    from uniconn.transports.network._h2_grpc import (
        AsyncGrpcHttp2Client,
        GrpcServerStream,
        _flush_h2_locked,
        _send_h2_data_chunks,
        serve_grpc_http2_client,
    )
    from uniconn.transports.network.gnmi import GnmiTransport

    # 1. Клиент: параллельные get + большой edit + subscribe с искусственным backpressure на drain()
    async with MockGnmiServer() as server:
        async with Connection.from_uri(server.uri) as conn:
            transport = conn.transport
            assert isinstance(transport, GnmiTransport)
            client = await transport._ensure_client()
            assert client._writer is not None

            orig_drain = client._writer.drain
            in_flight_drains = 0
            max_in_flight_drains = 0

            async def tracked_drain() -> None:
                nonlocal in_flight_drains, max_in_flight_drains
                in_flight_drains += 1
                max_in_flight_drains = max(max_in_flight_drains, in_flight_drains)
                assert in_flight_drains == 1, f"Concurrent writer.drain() detected: {in_flight_drains}"
                try:
                    await asyncio.sleep(0.005)
                    await orig_drain()
                finally:
                    in_flight_drains -= 1

            client._writer.drain = tracked_drain  # type: ignore[method-assign]

            async def _sub_once() -> int:
                count = 0
                async for _ in conn.net.subscribe(["/interfaces"], sample_interval=0.02, once=True, timeout=2.0):
                    count += 1
                return count

            res_get, res_edit, sub_cnt = await asyncio.gather(
                conn.net.get("/system/config"),
                conn.net.edit({"banner": "Z" * 40_000}, path="/system/config", operation="merge"),
                _sub_once(),
            )
            assert res_get.ok is True
            assert res_edit.ok is True
            assert sub_cnt >= 1
            assert max_in_flight_drains == 1

    # 2. Серверная сессия: два одновременных потока отправляют многофреймовые ответы под медленным drain()
    server_in_flight = 0
    server_max_in_flight = 0

    async def multi_frame_handler(stream: GrpcServerStream) -> None:
        _ = await stream.read_frame(timeout=2.0)
        await stream.send_frame(b"S" * 4096)
        await stream.finish(grpc_status=0)

    async def tracked_server_cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        orig_srv_drain = writer.drain

        async def srv_drain() -> None:
            nonlocal server_in_flight, server_max_in_flight
            server_in_flight += 1
            server_max_in_flight = max(server_max_in_flight, server_in_flight)
            assert server_in_flight == 1, f"Concurrent server drain() detected: {server_in_flight}"
            try:
                await asyncio.sleep(0.005)
                await orig_srv_drain()
            finally:
                server_in_flight -= 1

        writer.drain = srv_drain  # type: ignore[method-assign]
        await serve_grpc_http2_client(reader, writer, multi_frame_handler)

    tcp_srv = await asyncio.start_server(tracked_server_cb, "127.0.0.1", 0)
    srv_port = int(tcp_srv.sockets[0].getsockname()[1])
    h2_client = AsyncGrpcHttp2Client(host="127.0.0.1", port=srv_port, timeout=5.0)
    try:
        await h2_client.connect()
        assert h2_client._h2 is not None
        h2_client._h2.max_outbound_frame_size = 512
        r1, r2 = await asyncio.gather(
            h2_client.unary_call("/gnmi.gNMI/Get", b"req1", timeout=5.0),
            h2_client.unary_call("/gnmi.gNMI/Get", b"req2", timeout=5.0),
        )
        assert r1 == b"S" * 4096
        assert r2 == b"S" * 4096
        assert server_max_in_flight == 1
    finally:
        await h2_client.close()
        tcp_srv.close()
        await tcp_srv.wait_closed()

    # 3. Нулевое окно flow-control не вызывает deadlock между _send_h2_data_chunks и _flush_h2_locked
    window_event = asyncio.Event()
    write_lock = asyncio.Lock()
    window_open = False

    class FakeH2:
        max_outbound_frame_size = 1024

        def local_flow_control_window(self, _sid: int) -> int:
            return 1024 if window_open else 0

        def send_data(self, _sid: int, _chunk: bytes, *, end_stream: bool = False) -> None:
            _ = end_stream

        def data_to_send(self) -> bytes:
            return b"frame"

    class FakeWriter:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            await asyncio.sleep(0)

    fake_h2 = FakeH2()
    fake_writer = FakeWriter()

    async def _unblock_window() -> None:
        nonlocal window_open
        await asyncio.sleep(0.02)
        await _flush_h2_locked(fake_h2, fake_writer, write_lock, lambda: False)  # type: ignore[arg-type]
        window_open = True
        window_event.set()

    unblock_task = asyncio.create_task(_unblock_window())
    await asyncio.wait_for(
        _send_h2_data_chunks(
            h2_conn=fake_h2,
            writer=fake_writer,  # type: ignore[arg-type]
            write_lock=write_lock,
            is_closed=lambda: False,
            stream_id=1,
            data=b"hello",
            end_stream=True,
            wait_window=window_event.wait,
            on_closed=lambda: None,
        ),
        timeout=1.0,
    )
    await unblock_task


async def test_h2_grpc_concurrent_connect_and_cancelled_close_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Конкурентный connect() открывает ровно одно соединение, а отмена close() закрывает writer."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.transports.network._h2_grpc import AsyncGrpcHttp2Client

    open_calls = 0

    class FakeReader:
        async def read(self, _n: int) -> bytes:
            await asyncio.sleep(5)
            return b""

    async def fake_open_connection(_host: str, _port: int, **_kw: Any) -> tuple[Any, Any]:
        nonlocal open_calls
        open_calls += 1
        await asyncio.sleep(0.02)
        writer = MagicMock()
        writer.write = MagicMock()
        writer.drain = AsyncMock()
        writer.close = MagicMock()
        writer.wait_closed = AsyncMock()
        return FakeReader(), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    client = AsyncGrpcHttp2Client(host="127.0.0.1", port=9339, timeout=2.0)
    await asyncio.gather(client.connect(), client.connect(), client.connect())
    assert open_calls == 1
    writer_ref = client._writer
    assert writer_ref is not None

    # 1a. Отмена close() при удержанном _write_lock гарантированно доходит до закрытия writer без зависания
    await client._write_lock.acquire()
    close_task = asyncio.create_task(client.close())
    for _ in range(50):
        if client._recv_task is None:
            break
        await asyncio.sleep(0)
    await asyncio.sleep(0)
    close_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(close_task, timeout=2.0)
    client._write_lock.release()

    writer_ref.close.assert_called_once()
    assert client._writer is None
    assert client._h2 is None

    # 1b. Отмена close() прямо во время ожидания отмены _recv_task не глотается и не вызывает deadlock (Win Py3.11)
    reader_cancelling = asyncio.Event()

    class SlowCancelReader:
        async def read(self, _n: int) -> bytes:
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                reader_cancelling.set()
                await asyncio.sleep(0.5)
                raise
            return b""

    writer_ref2_holder: list[Any] = []

    async def slow_cancel_open(_host: str, _port: int, **_kw: Any) -> tuple[Any, Any]:
        w = MagicMock()
        w.write = MagicMock()
        w.drain = AsyncMock()
        w.close = MagicMock()
        w.wait_closed = AsyncMock()
        writer_ref2_holder.append(w)
        return SlowCancelReader(), w

    monkeypatch.setattr(asyncio, "open_connection", slow_cancel_open)
    client2 = AsyncGrpcHttp2Client(host="127.0.0.1", port=9339, timeout=2.0)
    await client2.connect()
    await client2._write_lock.acquire()
    close_task2 = asyncio.create_task(client2.close())
    await asyncio.wait_for(reader_cancelling.wait(), timeout=2.0)
    close_task2.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(close_task2, timeout=2.0)
    client2._write_lock.release()
    writer_ref2_holder[0].close.assert_called_once()
    assert client2._writer is None
    assert client2._h2 is None

    # 2. Если _flush_pending() падает во время connect(), открытый writer закрывается (без утечки сокета)
    bad_writer_holder: list[Any] = []

    async def failing_drain_open(_host: str, _port: int, **_kw: Any) -> tuple[Any, Any]:
        w = MagicMock()
        w.write = MagicMock()
        w.drain = AsyncMock(side_effect=BrokenPipeError("handshake failed"))
        w.close = MagicMock()
        w.wait_closed = AsyncMock()
        bad_writer_holder.append(w)
        return FakeReader(), w

    monkeypatch.setattr(asyncio, "open_connection", failing_drain_open)
    bad_client = AsyncGrpcHttp2Client(host="127.0.0.1", port=9339, timeout=2.0)
    with pytest.raises(BrokenPipeError):
        await bad_client.connect()
    assert len(bad_writer_holder) == 1
    bad_writer_holder[0].close.assert_called_once()
    assert bad_client._writer is None
    assert bad_client._h2 is None


@pytest.mark.asyncio
async def test_restconf_netconf_pve_virsh_cancellation_and_no_recursion() -> None:
    """Отмена connect/execute очищает ресурсы Restconf/Netconf/Pve/Virsh, а discover_root без рекурсии."""
    from unittest.mock import AsyncMock, MagicMock, patch

    from uniconn.config.models import ConnectionConfig
    from uniconn.transports.network.netconf import NetconfTransport
    from uniconn.transports.network.restconf import RestconfClient
    from uniconn.transports.virtualization.pve_client import PveHttpClient
    from uniconn.transports.virtualization.qga_protocol import VirshCommandChannel

    # 1. RestconfClient discover_root=True без RecursionError и с очисткой при CancelledError
    xrd_xml = (
        '<XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0">'
        '<Link rel="restconf" href="/restconf"/></XRD>'
    )
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.text = xrd_xml
    ok_resp.content = xrd_xml.encode("utf-8")
    ok_resp.headers = {"Content-Type": "application/xrd+xml"}

    ok_session = MagicMock()
    ok_session.request = AsyncMock(return_value=ok_resp)
    ok_session.close = AsyncMock()
    rc_ok = RestconfClient("https://router.local:8443", discover_root=True, verify_ssl=False)
    rc_ok._build_session = MagicMock(return_value=ok_session)  # type: ignore[method-assign]
    await rc_ok.connect()
    assert rc_ok.is_connected is True
    assert rc_ok.root == "/restconf"
    await rc_ok.close()

    rc_started = asyncio.Event()

    async def _hanging_request(*_args: object, **_kwargs: object) -> object:
        rc_started.set()
        await asyncio.sleep(5.0)
        return ok_resp

    cancel_session = MagicMock()
    cancel_session.request = AsyncMock(side_effect=_hanging_request)
    cancel_session.close = AsyncMock()
    rc_cancel = RestconfClient("https://router.local:8443", discover_root=True, verify_ssl=False)
    rc_cancel._build_session = MagicMock(return_value=cancel_session)  # type: ignore[method-assign]
    rc_task = asyncio.create_task(rc_cancel.connect())
    await rc_started.wait()
    rc_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await rc_task
    assert rc_cancel.is_connected is False
    assert rc_cancel.session is None
    cancel_session.close.assert_awaited_once()

    # 2. NetconfTransport.connect CancelledError закрывает process и ssh_conn
    nc_started = asyncio.Event()

    async def _hanging_stdout_read(_n: int = 65536) -> bytes:
        nc_started.set()
        await asyncio.sleep(5.0)
        return b""

    nc_proc = MagicMock()
    nc_proc.stdin = MagicMock()
    nc_proc.stdin.write = MagicMock()
    nc_proc.stdin.drain = AsyncMock()
    nc_proc.stdout = MagicMock()
    nc_proc.stdout.read = AsyncMock(side_effect=_hanging_stdout_read)
    nc_proc.close = MagicMock()
    nc_proc.wait_closed = AsyncMock()

    nc_ssh = MagicMock()
    nc_ssh.create_process = AsyncMock(return_value=nc_proc)
    nc_ssh.close = MagicMock()
    nc_ssh.wait_closed = AsyncMock()

    nc = NetconfTransport(
        ConnectionConfig(
            transport="netconf",
            host="10.0.0.2",
            port=830,
            username="netops",
            options={"verify_host_key": False},
        )
    )
    with patch("asyncssh.connect", AsyncMock(return_value=nc_ssh)):
        nc_task = asyncio.create_task(nc.connect())
        await nc_started.wait()
        nc_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await nc_task
    assert nc.is_connected is False
    assert nc._process is None
    assert nc._ssh_conn is None
    nc_proc.close.assert_called_once()
    nc_ssh.close.assert_called_once()

    # 3. PveHttpClient.connect CancelledError закрывает AsyncSession
    pve_started = asyncio.Event()

    async def _hanging_post(*_args: object, **_kwargs: object) -> object:
        pve_started.set()
        await asyncio.sleep(5.0)
        return MagicMock()

    pve_session = MagicMock()
    pve_session.post = AsyncMock(side_effect=_hanging_post)
    pve_session.close = AsyncMock()
    pve = PveHttpClient(
        base_url="https://pve.local:8006",
        vmid=100,
        node="pve",
        username="root",
        password="secret",
        verify=False,
    )
    pve.create_async_session = MagicMock(return_value=pve_session)  # type: ignore[method-assign]
    pve_task = asyncio.create_task(pve.connect())
    await pve_started.wait()
    pve_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pve_task
    assert pve.session is None
    assert pve.ticket is None
    pve_session.close.assert_awaited_once()

    # 4. VirshCommandChannel.execute CancelledError убивает subprocess
    virsh_started = asyncio.Event()

    async def _hanging_communicate(_input: bytes | None = None) -> tuple[bytes, bytes]:
        virsh_started.set()
        await asyncio.sleep(5.0)
        return b"", b""

    virsh_proc = MagicMock()
    virsh_proc.returncode = None
    virsh_proc.communicate = AsyncMock(side_effect=_hanging_communicate)
    virsh_proc.kill = MagicMock()
    virsh_proc.wait = AsyncMock(return_value=-9)
    virsh_proc._transport = MagicMock()
    virsh_proc._transport.close = MagicMock()

    ch = VirshCommandChannel(domain="vm-test")
    ch._open = True
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=virsh_proc)):
        virsh_task = asyncio.create_task(ch.execute("guest-ping", timeout=5.0))
        await virsh_started.wait()
        virsh_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await virsh_task
    virsh_proc.kill.assert_called_once()
    virsh_proc.wait.assert_awaited()
    virsh_proc._transport.close.assert_called_once()

    # 5. VirshCommandChannel.execute при успешном завершении также закрывает _transport (без Pipe-утечки)
    virsh_ok_proc = MagicMock()
    virsh_ok_proc.returncode = 0
    virsh_ok_proc.communicate = AsyncMock(return_value=(b'{"return":{}}', b""))
    virsh_ok_proc._transport = MagicMock()
    virsh_ok_proc._transport.close = MagicMock()
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=virsh_ok_proc)):
        ok_res = await ch.execute("guest-ping", timeout=5.0)
    assert ok_res == {}
    virsh_ok_proc._transport.close.assert_called_once()

    # 6. QgaTransport.connect CancelledError во время get_osinfo вызывает disconnect() и сбрасывает _connected
    from uniconn.transports.virtualization.qga import QgaTransport
    from uniconn.transports.virtualization.qga_protocol import QgaProtocolClient

    fake_ch = MagicMock()
    fake_ch.is_open = False
    fake_ch.open = AsyncMock()
    fake_ch.close = AsyncMock()
    fake_ch.execute = AsyncMock(return_value={})
    qga_tr = QgaTransport(ConnectionConfig(transport="qga", host="127.0.0.1"), channel=fake_ch)
    osinfo_started = asyncio.Event()

    async def _hanging_osinfo(_self: object, *, timeout: float = 5.0) -> dict[str, Any]:
        _ = timeout
        osinfo_started.set()
        await asyncio.sleep(5.0)
        return {}

    with (
        patch.object(QgaProtocolClient, "connect", AsyncMock()),
        patch.object(QgaProtocolClient, "disconnect", AsyncMock()) as mock_qga_disc,
        patch.object(QgaProtocolClient, "get_osinfo", _hanging_osinfo),
    ):
        qga_task = asyncio.create_task(qga_tr.connect())
        await osinfo_started.wait()
        qga_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await qga_task
    assert qga_tr.is_connected is False
    assert qga_tr.client is None
    mock_qga_disc.assert_awaited_once()


@pytest.mark.asyncio
async def test_restconf_client_closes_session_when_root_discovery_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """При сбое root discovery внутри RestconfClient.connect() HTTP-сессия корректно закрывается."""
    from unittest.mock import AsyncMock, MagicMock

    from uniconn.exceptions import ConnectionError as UniconnConnectionError
    from uniconn.transports.network.restconf import RestconfClient

    fake_session = MagicMock()
    fake_session.close = AsyncMock()
    client = RestconfClient(base_url="https://10.0.0.1", discover_root=True)
    monkeypatch.setattr(client, "_build_session", lambda **_kw: fake_session)

    async def _boom() -> str:
        raise UniconnConnectionError("discovery failed", host="10.0.0.1")

    monkeypatch.setattr(client, "_discover_restconf_root", _boom)

    with pytest.raises(UniconnConnectionError, match="discovery failed"):
        await client.connect()

    assert client.is_connected is False
    assert client.session is None
    fake_session.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_transports_enforce_strict_tls_and_known_hosts_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Сетевые, BMC и QGA транспорты включают строгую проверку сертификатов и ключей хоста по умолчанию."""
    from unittest.mock import AsyncMock, MagicMock, patch

    from uniconn.config.models import ConnectionConfig
    from uniconn.transports.bmc.redfish import RedfishTransport
    from uniconn.transports.network.gnmi import GnmiTransport
    from uniconn.transports.network.netconf import NetconfTransport
    from uniconn.transports.network.restconf import RestconfTransport
    from uniconn.transports.virtualization.qga import QgaTransport

    monkeypatch.setattr(Path, "home", lambda: Path("/nonexistent_home_for_strict_test"))

    rc = RestconfTransport(ConnectionConfig(transport="restconf", host="router.local", username="admin"))
    assert rc._client.verify_ssl is True

    rf = RedfishTransport(ConnectionConfig(transport="redfish", host="bmc.local", username="root"))
    assert rf._verify is True

    gnmi = GnmiTransport(ConnectionConfig(transport="gnmi", host="spine.local", options={"tls": True}))
    assert gnmi._insecure is False
    ssl_ctx = gnmi._build_ssl_context()
    assert ssl_ctx is not None and ssl_ctx.verify_mode.name == "CERT_REQUIRED"

    qga = QgaTransport(ConnectionConfig(transport="qga", host="10.0.0.50", username="root", port=22))
    chan = qga._build_channel()
    assert chan.known_hosts == ()

    fake_ssh_conn = MagicMock()
    fake_ssh_conn.close = MagicMock()
    fake_ssh_conn.wait_closed = AsyncMock()
    fake_proc = MagicMock()
    fake_proc.stdin = MagicMock()
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(
        return_value=b'<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><session-id>1</session-id></hello>]]>]]>'
    )
    fake_ssh_conn.create_process = AsyncMock(return_value=fake_proc)

    with patch("uniconn.transports.network.netconf.asyncssh.connect", new_callable=AsyncMock) as mock_connect:
        mock_connect.return_value = fake_ssh_conn
        nc = NetconfTransport(ConnectionConfig(transport="netconf", host="10.0.0.99", username="admin"))
        await nc.connect()
        try:
            assert mock_connect.await_args is not None
            assert mock_connect.await_args.kwargs["known_hosts"] == ()
        finally:
            await nc.disconnect()


def test_uri_and_transports_handle_string_false_ssl_flags() -> None:
    """Строковые 'false'/'no'/'0' для verify_ssl/ssl/tls корректно распознаются транспортами."""
    from uniconn.config.models import ConnectionConfig
    from uniconn.transports._winrm import WinRMTransport
    from uniconn.transports.network.gnmi import GnmiTransport
    from uniconn.transports.network.restconf import RestconfTransport
    from uniconn.transports.virtualization.pve import PveTransport

    winrm_cfg = URIParser.parse("winrm://user:pass@10.0.0.5?ssl=false&verify_ssl=false")
    assert winrm_cfg.port == 5985
    tr = WinRMTransport(winrm_cfg)
    assert tr.use_ssl is False
    assert tr.server_cert_validation == "ignore"

    gnmi_cfg = ConnectionConfig(
        transport="gnmi",
        host="10.0.0.10",
        options={"insecure": "false", "verify_tls": "true", "tls": "False"},
    )
    gnmi_tr = GnmiTransport(gnmi_cfg)
    assert gnmi_tr._insecure is False
    assert gnmi_tr._build_ssl_context() is None

    pve_tr = PveTransport(
        ConnectionConfig(transport="pve", host="10.0.0.20", options={"vmid": 100, "verify_ssl": "false"})
    )
    assert pve_tr.verify_ssl is False

    restconf_tr = RestconfTransport(
        ConnectionConfig(transport="restconf", host="10.0.0.30", options={"insecure": "false"})
    )
    assert restconf_tr._client.verify_ssl is True


@pytest.mark.asyncio
async def test_netconf_read_frame_enforces_max_frame_bytes() -> None:
    """NetconfFrameCodec.read_frame отклоняет кадры, превышающие max_frame_bytes."""
    from unittest.mock import AsyncMock, MagicMock

    reader = MagicMock()
    reader.read = AsyncMock(return_value=b"A" * 4096)
    with pytest.raises(ExecutionError, match="maximum allowed size"):
        await NetconfFrameCodec.read_frame(
            reader,
            bytearray(b"\n#50000\n"),
            version="1.1",
            max_frame_bytes=2048,
        )


def test_netconf_filter_xml_escapes_and_validates_tags() -> None:
    """NetconfVendorAdapter.build_filter_xml экранирует спецсимволы XML и отклоняет невалидные теги."""
    xpath = NetconfVendorAdapter.build_filter_xml("/a/b[@x='<1>&\"2\"']", filter_type="xpath")
    assert "&lt;1&gt;&amp;&quot;2&quot;" in xpath
    subtree = NetconfVendorAdapter.build_filter_xml("/interfaces/interface[name=eth0<bad>]", filter_type="subtree")
    assert "<name>eth0&lt;bad&gt;</name>" in subtree
    with pytest.raises(ValueError, match="Invalid XML element name"):
        NetconfVendorAdapter.build_filter_xml("/interfaces/bad<tag>", filter_type="subtree")


def test_gnmi_transport_defaults_to_tls_true() -> None:
    """GnmiTransport использует tls=True по умолчанию."""
    from uniconn.config.models import ConnectionConfig
    from uniconn.transports.network.gnmi import GnmiTransport

    cfg = ConnectionConfig(transport="gnmi", host="10.0.0.1", port=9339)
    tr = GnmiTransport(cfg)
    assert tr._tls_mode is True


def test_gnmi_proto_matches_official_wire_field_numbers() -> None:
    """Golden wire-byte тесты соответствия gnmi_proto.py номерам полей openconfig/gnmi gnmi.proto."""
    from uniconn.transports.network.gnmi_proto import (
        GnmiWireCodec,
        iter_proto_fields,
        pack_grpc_frame,
    )

    # TypedValue: json_val=10 (tag 0x52), json_ietf_val=11 (tag 0x5a)
    tv_json = GnmiWireCodec.encode_typed_value({"k": 1}, encoding="json")
    assert tv_json[0] == (10 << 3) | 2
    tv_ietf = GnmiWireCodec.encode_typed_value({"k": 1}, encoding="json_ietf")
    assert tv_ietf[0] == (11 << 3) | 2

    # Plain string under json_ietf encodes as valid JSON string leaf (incl. "NaN")
    tv_str = GnmiWireCodec.encode_typed_value("spine-01", encoding="json_ietf")
    assert tv_str[0] == (11 << 3) | 2
    assert GnmiWireCodec.decode_typed_value(tv_str) == "spine-01"
    raw_str_field = next(val for fnum, _, val in iter_proto_fields(tv_str) if fnum == 11)
    assert raw_str_field == b'"spine-01"'
    tv_nan = GnmiWireCodec.encode_typed_value("NaN", encoding="json_ietf")
    assert next(val for fnum, _, val in iter_proto_fields(tv_nan) if fnum == 11) == b'"NaN"'

    # SetResponse: timestamp=4 (NOT field 3 deprecated Error message)
    set_resp = GnmiWireCodec.encode_set_response([("/system/config/hostname", "update")], timestamp=123456)
    set_fields = {fnum: val for fnum, _, val in iter_proto_fields(set_resp)}
    assert 4 in set_fields and set_fields[4] == 123456
    assert 3 not in set_fields
    assert GnmiWireCodec.decode_set_response(set_resp)["timestamp"] == 123456

    # SubscriptionList: encoding=8 (NOT field 6 bool allow_aggregation)
    sub_req = GnmiWireCodec.encode_subscribe_request(["/interfaces/interface"], encoding="json_ietf")
    sub_list_bytes = next(val for fnum, _, val in iter_proto_fields(sub_req) if fnum == 1)
    sub_list_fields = {fnum: val for fnum, _, val in iter_proto_fields(sub_list_bytes)}
    assert sub_list_fields[8] == 4  # JSON_IETF
    assert 6 not in sub_list_fields
    assert GnmiWireCodec.decode_subscribe_request(sub_req)["encoding"] == "json_ietf"

    # Frame size & compression checks
    from uniconn.transports.network._h2_grpc import _GrpcFrameBuffer

    fb = _GrpcFrameBuffer(max_message_bytes=16)
    with pytest.raises(ExecutionError, match="exceeds maximum"):
        fb.feed(pack_grpc_frame(b"x" * 32))
    assert fb.trailing_bytes == 0  # poisoned buffer cleared on error
    fb_comp = _GrpcFrameBuffer(max_message_bytes=16)
    with pytest.raises(ExecutionError, match="Compressed"):
        fb_comp.feed(pack_grpc_frame(b"abc", compressed=True))
    assert fb_comp.trailing_bytes == 0


@pytest.mark.asyncio
async def test_gnmi_read_grpc_frame_rejects_compressed_and_oversized() -> None:
    """read_grpc_frame отклоняет сжатые и превышающие лимит gRPC-кадры."""
    from uniconn.transports.network.gnmi_proto import pack_grpc_frame, read_grpc_frame

    reader_comp = asyncio.StreamReader()
    reader_comp.feed_data(pack_grpc_frame(b"abc", compressed=True))
    reader_comp.feed_eof()
    with pytest.raises(ExecutionError, match="Compressed"):
        await read_grpc_frame(reader_comp)

    reader_big = asyncio.StreamReader()
    reader_big.feed_data(pack_grpc_frame(b"x" * 64))
    reader_big.feed_eof()
    with pytest.raises(ExecutionError, match="exceeds maximum"):
        await read_grpc_frame(reader_big, max_message_bytes=16)


def test_gnmi_encode_typed_value_rejects_nan_and_infinity() -> None:
    """GnmiWireCodec.encode_typed_value rejects non-finite floats and NaN JSON bytes."""
    from uniconn.transports.network.gnmi_proto import GnmiWireCodec

    for bad_val in (float("nan"), float("inf"), float("-inf"), b"NaN", b'{"x": Infinity}'):
        with pytest.raises((ValueError, TypeError)):
            GnmiWireCodec.encode_typed_value(bad_val, encoding="json_ietf")


@pytest.mark.asyncio
async def test_stage5_restconf_netconf_gnmi_security_and_capabilities() -> None:
    """RESTCONF blocks cross-origin SSE & unsupported candidate; NETCONF blocks bad tags; gNMI rejects locks."""
    from unittest.mock import AsyncMock

    from uniconn.config.models import ConnectionConfig
    from uniconn.exceptions import CapabilityNotSupportedError
    from uniconn.transports.network.gnmi import GnmiTransport
    from uniconn.transports.network.netconf import NetconfTransport
    from uniconn.transports.network.restconf import RestconfTransport

    rc = RestconfTransport(ConnectionConfig(transport="restconf", host="rtr1", port=443))
    with pytest.raises(ExecutionError, match="cross-origin"):
        rc._validate_same_origin_sse_url("https://evil.example/stream")
    with pytest.raises(ExecutionError, match="unsafe"):
        rc._validate_same_origin_sse_url("//evil.example/stream")
    assert rc._validate_same_origin_sse_url("/restconf/streams/NETCONF") == "/restconf/streams/NETCONF"
    assert rc._validate_same_origin_sse_url("https://rtr1/restconf/streams/NETCONF") == (
        "https://rtr1/restconf/streams/NETCONF"
    )
    for bad_sse in (
        "https://user@rtr1:443/stream",
        r"\\evil.example/stream",
        r"/\evil.example/stream",
        "https://rtr1:443/stream\r\nX-Injected: 1",
    ):
        with pytest.raises(ExecutionError):
            rc._validate_same_origin_sse_url(bad_sse)

    from uniconn.transports.network.base import data_to_xml

    escaped_xml = data_to_xml("x</config><evil/>")
    assert "</config><evil/>" not in escaped_xml
    assert "&lt;/config&gt;" in escaped_xml

    rc._supports_operation = AsyncMock(return_value=False)  # type: ignore[method-assign]
    with pytest.raises(CapabilityNotSupportedError):
        await rc.net_get("/system", datastore="candidate")

    nc = NetconfTransport(ConnectionConfig(transport="netconf", host="rtr1", port=830))
    with pytest.raises(ValueError, match="Invalid NETCONF"):
        await nc.net_get_config('running"/><evil')

    gn = GnmiTransport(ConnectionConfig(transport="gnmi", host="rtr1", port=57400))
    with pytest.raises(CapabilityNotSupportedError):
        await gn.net_lock()
    with pytest.raises(CapabilityNotSupportedError):
        await gn.net_unlock()
    with pytest.raises(CapabilityNotSupportedError):
        await gn.net_discard_changes()
    with pytest.raises(CapabilityNotSupportedError):
        await gn.net_commit_confirm()


