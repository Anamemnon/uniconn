# src/uniconn/mcp/_auth_mtls.py
"""Валидация клиентских X.509 mTLS-сертификатов (прямой TLS, SPIFFE, Trusted Proxy)."""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from ._auth_models import (
    CallerIdentity,
    MCPAuthError,
    MTLSConfig,
    _require_jwt_crypto,
    _resolve_role_value,
)

_SPIFFE_RE = re.compile(r"^spiffe://([^/]+)(/.*)?$", re.IGNORECASE)
_SPIFFE_NS_SA_RE = re.compile(r"^/ns/([^/]+)/sa/([^/]+)(?:/.*)?$")
_XFCC_PAIR_RE = re.compile(r'([A-Za-z0-9_]+)=(?:"((?:[^"\\]|\\.)*)"|([^;,]+))')


def _compute_cert_thumbprint_s256(cert: Any, hashes_mod: Any) -> str:
    """Вычислить RFC 8705 base64url SHA-256 thumbprint сертификата (``x5t#S256``)."""
    digest = cert.fingerprint(hashes_mod.SHA256())
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _parse_spiffe_uri(uri: str) -> tuple[str | None, str | None, str | None]:
    """Разобрать SPIFFE URI ``spiffe://<domain>/ns/<ns>/sa/<sa>`` в ``(domain, ns, sa)``."""
    m = _SPIFFE_RE.match(uri.strip())
    if not m:
        return None, None, None
    domain = m.group(1)
    path = m.group(2) or ""
    ns_m = _SPIFFE_NS_SA_RE.match(path)
    if ns_m:
        return domain, ns_m.group(1), ns_m.group(2)
    return domain, None, None


def _extract_pem_blocks_from_header(raw_value: str) -> list[str]:
    """Извлечь один или несколько PEM-блоков X.509 из сырого/URL-кодированного прокси-заголовка."""
    candidate = unquote(raw_value.strip())
    begin_marker = "-----BEGIN CERTIFICATE-----"
    end_marker = "-----END CERTIFICATE-----"
    blocks: list[str] = []
    pos = 0
    while True:
        start = candidate.find(begin_marker, pos)
        if start == -1:
            break
        end_idx = candidate.find(end_marker, start + len(begin_marker))
        if end_idx == -1:
            break
        end = end_idx + len(end_marker)
        pem_block = candidate[start:end]
        if "\n" not in pem_block:
            body = (
                pem_block.replace(begin_marker, "")
                .replace(end_marker, "")
                .strip()
            )
            body = re.sub(r"\s+", "\n", body)
            pem_block = f"{begin_marker}\n{body}\n{end_marker}\n"
        elif not pem_block.endswith("\n"):
            pem_block += "\n"
        blocks.append(pem_block)
        pos = end
    return blocks


def _split_xfcc_elements(header_val: str) -> list[str]:
    """Разбить заголовок ``X-Forwarded-Client-Cert`` на элементы по запятой вне двойных кавычек."""
    elements: list[str] = []
    in_quotes = False
    escaped = False
    start = 0
    for idx, ch in enumerate(header_val):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if ch == "," and not in_quotes:
            elem = header_val[start:idx].strip()
            if elem:
                elements.append(elem)
            start = idx + 1
    tail = header_val[start:].strip()
    if tail:
        elements.append(tail)
    return elements


def _parse_xfcc_elements(header_val: str) -> list[dict[str, str]]:
    """Разобрать все элементы заголовка Envoy ``X-Forwarded-Client-Cert``."""
    parsed_list: list[dict[str, str]] = []
    for elem in _split_xfcc_elements(header_val):
        parsed: dict[str, str] = {}
        for match in _XFCC_PAIR_RE.finditer(elem):
            key = match.group(1).strip()
            val = match.group(2) if match.group(2) is not None else (match.group(3) or "")
            parsed[key] = val.replace('\\"', '"').strip()
        if parsed:
            parsed_list.append(parsed)
    return parsed_list


def _parse_xfcc_header(header_val: str) -> dict[str, str]:
    """Разобрать первый элемент заголовка Envoy ``X-Forwarded-Client-Cert``."""
    elements = _parse_xfcc_elements(header_val)
    return elements[0] if elements else {}


class MTLSClientCertValidator:
    """Валидатор клиентских сертификатов X.509 (прямой TLS и доверенные прокси)."""

    def __init__(
        self,
        config: MTLSConfig,
        *,
        default_role: str | None = None,
        default_tenant: str | None = None,
        require_tenant: bool = True,
    ) -> None:
        """Инициализировать валидатор mTLS-сертификатов и загрузить доверенные CA."""
        self.config = config
        self._default_role = default_role
        self._default_tenant = default_tenant
        self._require_tenant = require_tenant
        self._trusted_networks = tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in config.trusted_proxy_cidrs
        )
        self._ca_certs: list[Any] = []
        self._ca_loaded = False

    def _ensure_ca_loaded(self, x509_mod: Any) -> list[Any]:
        if self._ca_loaded:
            return self._ca_certs
        pem_bytes: bytes | None = None
        if self.config.ca_cert_pem:
            pem_bytes = self.config.ca_cert_pem.encode("utf-8")
        elif self.config.ca_cert_path:
            pem_bytes = Path(self.config.ca_cert_path).expanduser().read_bytes()
        if pem_bytes:
            self._ca_certs = list(x509_mod.load_pem_x509_certificates(pem_bytes))
        self._ca_loaded = True
        return self._ca_certs

    async def preload_ca_async(self) -> None:
        """Асинхронно предзагрузить файл CA в ``asyncio.to_thread`` без блокировки event loop."""
        if self._ca_loaded or not self.config.ca_cert_path or self.config.ca_cert_pem:
            return
        import asyncio

        _, x509_mod, _ = _require_jwt_crypto()
        await asyncio.to_thread(self._ensure_ca_loaded, x509_mod)

    def _is_trusted_proxy(self, client_ip: str | None) -> bool:
        if not self._trusted_networks or not client_ip:
            return False
        try:
            ip_obj = ipaddress.ip_address(client_ip.strip())
        except ValueError:
            return False
        candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        return any(cand in net for cand in candidates for net in self._trusted_networks)

    @staticmethod
    def _cert_validity_window(cert: Any) -> tuple[datetime, datetime]:
        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=UTC)
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=UTC)
        return not_before, not_after

    @staticmethod
    def _validate_leaf_extensions(cert: Any, x509_mod: Any) -> None:
        """Проверить X.509 расширения клиентского (leaf) сертификата по RFC 5280."""
        from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

        with contextlib.suppress(x509_mod.ExtensionNotFound):
            bc_ext = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            if bc_ext.ca:
                raise MCPAuthError(
                    "CA certificate cannot be used as client leaf mTLS certificate",
                    status_code=401,
                )

        with contextlib.suppress(x509_mod.ExtensionNotFound):
            ku_ext = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
            if not ku_ext.digital_signature:
                raise MCPAuthError(
                    "Client X.509 certificate KeyUsage does not permit digitalSignature",
                    status_code=401,
                )

        try:
            eku_ext = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        except x509_mod.ExtensionNotFound as exc:
            raise MCPAuthError(
                "Client X.509 certificate missing required ExtendedKeyUsage (clientAuth)",
                status_code=401,
            ) from exc

        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku_ext:
            raise MCPAuthError(
                "Client X.509 certificate ExtendedKeyUsage does not permit clientAuth",
                status_code=401,
            )

    @classmethod
    def _is_valid_ca_cert(
        cls,
        ca: Any,
        *,
        depth: int,
        now: datetime,
        x509_mod: Any,
    ) -> bool:
        """Fail-closed проверка сертификата CA/Intermediate (срок, BasicConstraints ca=True, KeyUsage)."""
        from cryptography.x509.oid import ExtensionOID

        ca_nb, ca_na = cls._cert_validity_window(ca)
        if now < ca_nb or now > ca_na:
            return False

        try:
            bc_ext = ca.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        except x509_mod.ExtensionNotFound:
            return False
        if not bc_ext.ca:
            return False
        if bc_ext.path_length is not None and depth > bc_ext.path_length:
            return False

        try:
            ku_ext = ca.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        except x509_mod.ExtensionNotFound:
            return False
        return bool(ku_ext.key_cert_sign)

    @classmethod
    def _verify_chain_to_roots(
        cls,
        leaf: Any,
        intermediates: Sequence[Any],
        ca_certs: Sequence[Any],
        *,
        now: datetime,
        x509_mod: Any,
        hashes_mod: Any,
    ) -> bool:
        """Проверить полную цепочку X.509 ``Leaf -> Intermediate(s) -> Trusted Root CA``."""
        try:
            from cryptography.x509.verification import PolicyBuilder, Store

            verifier = (
                PolicyBuilder()
                .store(Store(list(ca_certs)))
                .time(now)
                .max_chain_depth(8)
                .build_client_verifier()
            )
            verifier.verify(leaf, list(intermediates))
            return True
        except ImportError:
            pass
        except Exception:
            return False

        root_fps = {ca.fingerprint(hashes_mod.SHA256()) for ca in ca_certs}
        unique_intermediates: list[Any] = []
        seen_inter_fps: set[bytes] = set()
        for inter in intermediates:
            fp = inter.fingerprint(hashes_mod.SHA256())
            if fp not in root_fps and fp not in seen_inter_fps:
                seen_inter_fps.add(fp)
                unique_intermediates.append(inter)

        max_chain_depth = 8

        def _walk(current: Any, intermediate_depth: int, visited: frozenset[bytes]) -> bool:
            if intermediate_depth > max_chain_depth:
                return False

            for ca in ca_certs:
                if not cls._is_valid_ca_cert(
                    ca, depth=intermediate_depth, now=now, x509_mod=x509_mod
                ):
                    continue
                try:
                    current.verify_directly_issued_by(ca)
                    return True
                except Exception:
                    continue

            for inter in unique_intermediates:
                inter_fp = inter.fingerprint(hashes_mod.SHA256())
                if inter_fp in visited:
                    continue
                if not cls._is_valid_ca_cert(
                    inter, depth=intermediate_depth, now=now, x509_mod=x509_mod
                ):
                    continue
                try:
                    current.verify_directly_issued_by(inter)
                except Exception:
                    continue
                if _walk(inter, intermediate_depth + 1, visited | {inter_fp}):
                    return True

            return False

        leaf_fp = leaf.fingerprint(hashes_mod.SHA256())
        return _walk(leaf, 0, frozenset({leaf_fp}))

    def _verify_cert_chain_and_validity(
        self,
        cert: Any,
        intermediates: Sequence[Any],
        x509_mod: Any,
        hashes_mod: Any,
        *,
        from_proxy: bool,
    ) -> None:
        now = datetime.now(UTC)
        not_before, not_after = self._cert_validity_window(cert)
        if now < not_before or now > not_after:
            raise MCPAuthError("Client X.509 certificate is expired or not yet valid", status_code=401)

        self._validate_leaf_extensions(cert, x509_mod)

        ca_certs = self._ensure_ca_loaded(x509_mod)
        must_verify_ca = bool(ca_certs) or (
            self.config.verify_proxy_cert_chain if from_proxy else self.config.verify_direct_cert_chain
        )
        if from_proxy and not self.config.verify_proxy_cert_chain:
            must_verify_ca = False
        if not from_proxy and not self.config.verify_direct_cert_chain:
            must_verify_ca = False

        if not must_verify_ca:
            return

        if not ca_certs:
            raise MCPAuthError(
                "mTLS certificate verification requires a configured CA "
                "(ca_cert_path or ca_cert_pem) when chain verification is enabled",
                status_code=401,
            )

        if not self._verify_chain_to_roots(
            cert,
            intermediates,
            ca_certs,
            now=now,
            x509_mod=x509_mod,
            hashes_mod=hashes_mod,
        ):
            raise MCPAuthError(
                "Client X.509 certificate failed CA chain verification",
                status_code=401,
            )

    @staticmethod
    def _load_certs_from_raw(raw_item: Any, x509_mod: Any) -> list[Any]:
        if isinstance(raw_item, bytes) and raw_item:
            if b"-----BEGIN CERTIFICATE-----" in raw_item:
                return list(x509_mod.load_pem_x509_certificates(raw_item))
            return [x509_mod.load_der_x509_certificate(raw_item)]
        if isinstance(raw_item, str) and raw_item.strip():
            blocks = _extract_pem_blocks_from_header(raw_item)
            if blocks:
                return list(x509_mod.load_pem_x509_certificates("".join(blocks).encode("utf-8")))
            return list(x509_mod.load_pem_x509_certificates(raw_item.encode("utf-8")))
        return []

    def _extract_cert_from_scope(
        self,
        scope: Mapping[str, Any],
        headers: Mapping[str, str],
        x509_mod: Any,
    ) -> tuple[Any, list[Any], bool]:
        """Извлечь клиентский X.509 сертификат, список intermediate CA и ``from_proxy``."""
        # 1. Прямое извлечение из ASGI TLS extension / peer DER/PEM
        extensions = scope.get("extensions")
        if isinstance(extensions, Mapping):
            tls_ext = extensions.get("tls")
            if isinstance(tls_ext, Mapping):
                chain = tls_ext.get("client_cert_chain")
                if isinstance(chain, Sequence) and not isinstance(chain, str | bytes) and chain:
                    parsed_chain: list[Any] = []
                    for item in chain:
                        parsed_chain.extend(self._load_certs_from_raw(item, x509_mod))
                    if parsed_chain:
                        return parsed_chain[0], parsed_chain[1:], False

        raw_der = scope.get("client_cert_der")
        if isinstance(raw_der, bytes) and raw_der:
            parsed = self._load_certs_from_raw(raw_der, x509_mod)
            if parsed:
                return parsed[0], parsed[1:], False

        raw_pem = scope.get("client_cert_pem")
        if isinstance(raw_pem, str) and raw_pem.strip():
            parsed = self._load_certs_from_raw(raw_pem, x509_mod)
            if parsed:
                return parsed[0], parsed[1:], False

        # 2. Извлечение из заголовков только если запрос пришёл от доверенного прокси
        client_tuple = scope.get("client")
        client_ip = str(client_tuple[0]) if isinstance(client_tuple, tuple | list) and client_tuple else None
        if not self._is_trusted_proxy(client_ip):
            return None, [], False

        lower_headers = {k.lower(): v for k, v in headers.items()}
        cert_hdr_names = {h.lower() for h in self.config.client_cert_pem_headers}
        raw_asgi_hdrs = scope.get("headers")
        if isinstance(raw_asgi_hdrs, (list, tuple)):
            seen_raw: dict[str, set[str]] = {}
            for rk, rv in raw_asgi_hdrs:
                rk_s = bytes(rk).decode("latin-1").lower()
                if rk_s in cert_hdr_names:
                    rv_s = bytes(rv).decode("latin-1").strip()
                    if rv_s:
                        seen_raw.setdefault(rk_s, set()).add(rv_s)
            for rk_s, vals in seen_raw.items():
                if len(vals) > 1:
                    raise ValueError(f"Conflicting duplicate client certificate header: {rk_s}")
        present_cert_headers: list[tuple[str, str]] = []
        for hdr_name in self.config.client_cert_pem_headers:
            hdr_val = lower_headers.get(hdr_name.lower())
            if hdr_val and hdr_val.strip():
                present_cert_headers.append((hdr_name.lower(), hdr_val))
        if len(present_cert_headers) > 1:
            unique_vals = {val.strip() for _, val in present_cert_headers}
            if len(unique_vals) > 1:
                raise ValueError(
                    "Conflicting client certificate proxy headers present: "
                    + ", ".join(name for name, _ in present_cert_headers)
                )
        for hdr_name, hdr_val in present_cert_headers:
            pem_blocks: list[str] = []
            if hdr_name == "x-forwarded-client-cert":
                xfcc = _parse_xfcc_header(hdr_val)
                leaf_blocks = _extract_pem_blocks_from_header(xfcc.get("Cert", ""))
                if leaf_blocks:
                    pem_blocks.extend(leaf_blocks)
                    chain_raw = xfcc.get("Chain", "")
                    if chain_raw:
                        pem_blocks.extend(_extract_pem_blocks_from_header(chain_raw))
            else:
                pem_blocks = _extract_pem_blocks_from_header(hdr_val)
            if pem_blocks:
                parsed = list(
                    x509_mod.load_pem_x509_certificates("".join(pem_blocks).encode("utf-8"))
                )
                if parsed:
                    return parsed[0], parsed[1:], True
        return None, [], True

    def validate_scope(
        self,
        scope: Mapping[str, Any],
        headers: Mapping[str, str],
        *,
        allow_missing_role: bool = False,
        allow_missing_tenant: bool = False,
    ) -> CallerIdentity:
        """Проверить клиентский X.509 сертификат из TLS/доверенного прокси и вернуть ``CallerIdentity``."""
        _, x509_mod, hashes_mod = _require_jwt_crypto()
        try:
            cert, intermediates, from_proxy = self._extract_cert_from_scope(scope, headers, x509_mod)
        except Exception as exc:
            raise MCPAuthError(f"Invalid client X.509 certificate payload: {exc}", status_code=401) from exc

        if cert is None:
            raise MCPAuthError("Client mTLS certificate is required", status_code=401)

        self._verify_cert_chain_and_validity(
            cert,
            intermediates,
            x509_mod,
            hashes_mod,
            from_proxy=from_proxy,
        )

        from cryptography.x509.oid import ExtensionOID, NameOID

        def _get_name_attr(oid: Any) -> str | None:
            attrs = cert.subject.get_attributes_for_oid(oid)
            if attrs:
                val = str(attrs[0].value).strip()
                return val or None
            return None

        cn = _get_name_attr(NameOID.COMMON_NAME)
        ou = _get_name_attr(NameOID.ORGANIZATIONAL_UNIT_NAME)
        org = _get_name_attr(NameOID.ORGANIZATION_NAME)

        san_uris: list[str] = []
        san_dns: list[str] = []
        san_emails: list[str] = []
        with contextlib.suppress(Exception):
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            san_uris = [str(u) for u in san_ext.get_values_for_type(x509_mod.UniformResourceIdentifier)]
            san_dns = [str(d) for d in san_ext.get_values_for_type(x509_mod.DNSName)]
            san_emails = [str(e) for e in san_ext.get_values_for_type(x509_mod.RFC822Name)]

        spiffe_uri = next((u for u in san_uris if u.lower().startswith("spiffe://")), None)
        spiffe_domain, spiffe_ns, spiffe_sa = (
            _parse_spiffe_uri(spiffe_uri) if spiffe_uri else (None, None, None)
        )
        if spiffe_uri and self.config.allowed_spiffe_trust_domains:
            allowed_domains = {d.strip().lower() for d in self.config.allowed_spiffe_trust_domains if d.strip()}
            if not spiffe_domain or spiffe_domain.lower() not in allowed_domains:
                raise MCPAuthError(
                    f"SPIFFE trust domain {spiffe_domain!r} is not permitted",
                    status_code=403,
                    error_code="invalid_spiffe_domain",
                )

        agent_candidates = {
            "cn": cn,
            "san_uri": san_uris[0] if san_uris else None,
            "san_email": san_emails[0] if san_emails else None,
            "spiffe_sa": spiffe_sa,
        }
        agent_id = agent_candidates.get(self.config.agent_id_source)
        if not agent_id:
            raise MCPAuthError(
                f"Client X.509 certificate missing required subject identifier for "
                f"agent_id_source={self.config.agent_id_source!r}",
                status_code=401,
            )

        role_candidates = {
            "ou": ou,
            "san_uri": spiffe_uri or (san_uris[0] if san_uris else None),
            "cn": cn,
            "spiffe_sa": spiffe_sa,
            "static_map": cn or spiffe_uri or ou,
        }
        raw_role = role_candidates.get(self.config.role_source)
        role = _resolve_role_value(
            raw_role,
            role_mapping=self.config.role_mapping,
            role_priority=(),
            default_role=self._default_role,
        )
        if not role:
            if allow_missing_role:
                role = ""
            else:
                raise MCPAuthError(
                    f"Client X.509 certificate does not map to an authorized role (source={self.config.role_source})",
                    status_code=403,
                    error_code="insufficient_role",
                )

        tenant_candidates = {
            "o": org,
            "ou": ou,
            "spiffe_ns": spiffe_ns,
            "san_dns": san_dns[0] if san_dns else None,
            "cn": cn,
            "static_map": org or spiffe_ns or cn,
        }
        raw_tenant = tenant_candidates.get(self.config.tenant_source)
        if raw_tenant and self.config.tenant_mapping:
            tenant_id = self.config.tenant_mapping.get(raw_tenant)
        else:
            tenant_id = raw_tenant
        if not tenant_id:
            tenant_id = self._default_tenant
        if self._require_tenant and not tenant_id and not allow_missing_tenant:
            raise MCPAuthError(
                f"Client X.509 certificate missing tenant mapping (source={self.config.tenant_source})",
                status_code=403,
                error_code="missing_tenant",
            )

        thumbprint = _compute_cert_thumbprint_s256(cert, hashes_mod)
        return CallerIdentity(
            agent_id=agent_id,
            role=role,
            tenant_id=tenant_id,
            auth_method="mtls",
            scopes=(),
            cert_thumbprint_sha256=thumbprint,
            verified=True,
        )
