# tests/unit/security/test_ssrf_and_regex_validation.py
"""Unit-тесты защиты от SSRF (валидация outbound URL и DNS-пиннинг) и ReDoS-устойчивости регулярных выражений."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from uniconn import ConfigurationError, blocklist_hook
from uniconn.mcp import WebhookApprovalChannel
from uniconn.security import (
    DeclarativePolicyRule,
    OPAPolicyEngine,
    validate_outbound_url,
    validate_safe_regex,
)
from uniconn.security.url_validation import resolve_and_validate_outbound_url


class TestSSRFUrlValidation:
    """Тесты единого SSRF-валидатора и DNS-пининга для Webhook, OPA и outbound HTTP."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://127.0.0.1:8080/hook",
            "http://localhost:8181/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://10.0.0.12/hook",
            "http://192.168.1.50/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://0.0.0.0:8080/hook",
            "file:///etc/passwd",
            "ftp://example.com/file",
        ],
    )
    def test_webhook_blocks_unsafe_urls_by_default(self, bad_url: str) -> None:
        with pytest.raises(ConfigurationError):
            WebhookApprovalChannel(bad_url)

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://2130706433/admin",
            "http://0x7f000001/admin",
            "http://0177.0.0.1/admin",
            "http://127.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://100.64.0.1/internal",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[2002:7f00:0001::1]/admin",
        ],
    )
    def test_ssrf_blocks_nonstandard_ipv4_and_cloud_metadata(self, bad_url: str) -> None:
        with pytest.raises(ConfigurationError):
            validate_outbound_url(bad_url, allow_private_network=False, resolve_dns=False)

    def test_ssrf_blocks_cloud_metadata_even_when_private_network_allowed(self) -> None:
        with pytest.raises(ConfigurationError, match="metadata"):
            validate_outbound_url("http://169.254.169.254/latest/meta-data/", allow_private_network=True)

    def test_webhook_allows_public_and_opt_in_private_but_never_metadata(self) -> None:
        ch_public = WebhookApprovalChannel("https://hooks.example.com/uniconn")
        assert ch_public.url == "https://hooks.example.com/uniconn"

        ch_priv = WebhookApprovalChannel("http://127.0.0.1:9000/hook", allow_private_network=True)
        assert ch_priv.url == "http://127.0.0.1:9000/hook"

        with pytest.raises(ConfigurationError):
            WebhookApprovalChannel("http://169.254.169.254/latest/meta-data/", allow_private_network=True)

    def test_opa_url_policy_ssrf_guard(self) -> None:
        opa_local = OPAPolicyEngine("http://127.0.0.1:8181/v1/data/uniconn/authz")
        assert "127.0.0.1" in opa_local.opa_url

        with pytest.raises(ConfigurationError):
            OPAPolicyEngine("http://169.254.169.254/latest/meta-data/")

        with pytest.raises(ConfigurationError):
            OPAPolicyEngine("http://10.10.10.5:8181/v1/data", allow_private_network=False)

    def test_dns_rebinding_protection(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fake_getaddrinfo(
            host: str, port: object, type: int = 0
        ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
            del host, port, type
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
        assert validate_outbound_url("https://rebind.attacker.example/hook", resolve_dns=False)
        with pytest.raises(ConfigurationError, match="loopback/private"):
            validate_outbound_url("https://rebind.attacker.example/hook", resolve_dns=True)

    def test_resolve_and_validate_pins_public_ip_and_blocks_private(self) -> None:
        fake_public = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=fake_public):
            url, hostname, pinned_ip = resolve_and_validate_outbound_url(
                "https://example.com/hook", allow_private_network=False
            )
            assert url == "https://example.com/hook"
            assert hostname == "example.com"
            assert pinned_ip == "93.184.216.34"

        fake_private = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with (
            patch("socket.getaddrinfo", return_value=fake_private),
            pytest.raises(ConfigurationError),
        ):
            resolve_and_validate_outbound_url("https://rebind.example.com/hook", allow_private_network=False)

        fake_public_v6 = [(10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0))]
        with patch("socket.getaddrinfo", return_value=fake_public_v6):
            _, hostname_v6, pinned_v6 = resolve_and_validate_outbound_url(
                "https://[2606:2800:220:1:248:1893:25c8:1946]/hook", allow_private_network=False
            )
            assert hostname_v6 == "2606:2800:220:1:248:1893:25c8:1946"
            assert pinned_v6 == "2606:2800:220:1:248:1893:25c8:1946"

        with pytest.raises(ConfigurationError):
            resolve_and_validate_outbound_url("https://[::1]/hook", allow_private_network=False)


class TestRegexSafetyAndReDoS:
    """Тесты защиты от синтаксически некорректных regex и ReDoS в политиках и хуках."""

    @pytest.mark.parametrize(
        "bad_pattern",
        [
            "",
            "[unclosed",
            "(a+)+",
            "(a*)*",
            "([a-zA-Z]+)+$",
            "(.*a){2,}",
            "x" * 600,
            r"(a|a)+$",
            r"(.*)(.*)(.*)(.*)x",
            r"\\.*\\.*\\.*x",
            r"\w+\w+\w+x",
            r"(a+)\1+",
            r"(a+)+$",
        ],
    )
    def test_validate_safe_regex_rejects_invalid_and_redos(self, bad_pattern: str) -> None:
        with pytest.raises(ConfigurationError):
            validate_safe_regex(bad_pattern)

    def test_regex_safety_accepts_literal_closing_bracket_and_char_class_dots(self) -> None:
        compiled = validate_safe_regex(r"[]a-z]+")
        assert compiled.search("]abc") is not None
        cc_dots = validate_safe_regex(r"[.*][.*][.*]")
        assert cc_dots.search("...") is not None

    def test_declarative_rule_and_blocklist_hook_enforce_regex_safety(self) -> None:
        with pytest.raises(ConfigurationError):
            DeclarativePolicyRule.from_dict(
                {"id": "bad", "decision": "DENY", "command_regex": "(a+)+"}
            )

        with pytest.raises(ConfigurationError):
            DeclarativePolicyRule.from_dict(
                {"id": "syntax", "decision": "DENY", "path_regex": "[unclosed"}
            )

        with pytest.raises(ConfigurationError):
            blocklist_hook(["([0-9]+)+"])

    @pytest.mark.parametrize(
        ("bad_pattern", "flags"),
        [
            (r"([a-z]|[a-f])+$", 0),
            (r"(\d|[0-9])+$", 0),
            (r"([abc]|a)+$", 0),
            (r"([a-z]|[^0-9])+$", 0),
            (r"([a-z]|[A-Z])+$", 2),  # re.IGNORECASE
            (r"(?i:[a-z]|[A-Z])+$", 0),  # inline flag preserved
            (r"([а-я]|[а-д])+$", 0),  # Cyrillic lowercase
        ],
    )
    def test_validate_safe_regex_rejects_overlapping_char_classes(
        self, bad_pattern: str, flags: int
    ) -> None:
        with pytest.raises(ConfigurationError, match="Overlapping alternation"):
            validate_safe_regex(bad_pattern, flags=flags)

    @pytest.mark.parametrize("safe_pattern", [r"([0-9]|[a-z])+$", r"(\d|\s)+$", r"(foo|bar)+$"])
    def test_validate_safe_regex_accepts_disjoint_alternations(self, safe_pattern: str) -> None:
        assert validate_safe_regex(safe_pattern) is not None

    @pytest.mark.parametrize(
        "nat64_url",
        [
            "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
            "http://[64:ff9b:1::169.254.169.254]/latest/meta-data/",
        ],
    )
    def test_validate_outbound_url_blocks_nat64_metadata(self, nat64_url: str) -> None:
        with pytest.raises(ConfigurationError, match="blocked"):
            validate_outbound_url(nat64_url, allow_private_network=True, allow_metadata=False)

    def test_redos_patterns_rejected_across_runtime_callers(self) -> None:
        from uniconn.background._config import LogRule
        from uniconn.background._log_rules import LogWatchRule
        from uniconn.shell.expect_engine import ExpectStateMachine
        from uniconn.transports.replay.models import Cassette

        redos = r"(a+)+$"
        with pytest.raises(ConfigurationError):
            ExpectStateMachine(patterns={redos: "resp"})
        with pytest.raises(ConfigurationError):
            ExpectStateMachine(final_prompt=redos)
        with pytest.raises(ConfigurationError):
            LogWatchRule(name="bad", pattern=redos)
        with pytest.raises(ConfigurationError):
            LogRule(pattern=redos).matches("aaa")
        with pytest.raises(ConfigurationError):
            Cassette(transport="local").sanitize(custom_patterns={redos: "x"})

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://[64:ff9b:1:a9fe:00a9:fe00::]/latest/meta-data/",  # RFC 6052 /48
            "http://[64:ff9b:1:00a9:00fe:a9fe::]/latest/meta-data/",  # RFC 6052 /56
            "http://[64:ff9b:1:0:00a9:fea9:fe00:0]/latest/meta-data/",  # RFC 6052 /64
            "http://[::ffff:0:169.254.169.254]/latest/meta-data/",  # RFC 2765
            "http://[::127.0.0.1]/admin",  # IPv4-compatible IPv6
            "http://0.1.2.3/admin",  # 0.0.0.0/8
            "http://metadata/latest/meta-data/",
            "http://instance-data/latest/meta-data/",
        ],
    )
    def test_validate_outbound_url_blocks_rfc6052_and_zero_net(self, bad_url: str) -> None:
        with pytest.raises(ConfigurationError, match=r"blocked|restricted"):
            validate_outbound_url(bad_url, allow_private_network=False, allow_metadata=False)

    @pytest.mark.parametrize(
        "bad_pattern",
        [
            r"(?i)(a|A)+$",
            r"(?i:ab|Ab)+$",
            r"([α-ω]|[α-ε])+$",
        ],
    )
    def test_validate_safe_regex_handles_inline_flags_and_greek(self, bad_pattern: str) -> None:
        with pytest.raises(ConfigurationError, match="Overlapping alternation"):
            validate_safe_regex(bad_pattern)

    def test_validate_safe_regex_rejects_locale_flag_safely(self) -> None:
        with pytest.raises(ConfigurationError, match="Invalid regular expression"):
            validate_safe_regex(r"(?L:[a-z]|[a-f])+$")



