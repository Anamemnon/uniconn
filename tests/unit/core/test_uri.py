# tests/unit/core/test_uri.py
"""Тесты для URIParser"""

from pathlib import Path

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.config.uri import URIParser
from uniconn.exceptions import ConfigurationError, UniconnError


class TestNetworkURIParsing:
    """Тесты парсинга сетевых URI"""

    def test_basic_ssh_uri(self):
        """Парсинг базового SSH URI"""
        config = URIParser.parse("ssh://user:pass@host:22")
        assert config.transport == "ssh"
        assert config.host == "host"
        assert config.port == 22
        assert config.username == "user"
        assert config.password.get_secret_value() == "pass"

    def test_ssh_uri_without_port(self):
        """SSH URI без порта — должен подставить 22"""
        config = URIParser.parse("ssh://user@host")
        assert config.port == 22

    def test_ssh_uri_with_custom_port(self):
        """SSH URI с кастомным портом"""
        config = URIParser.parse("ssh://admin@server.example.com:2222")
        assert config.host == "server.example.com"
        assert config.port == 2222
        assert config.username == "admin"

    def test_telnet_uri(self):
        """Парсинг Telnet URI"""
        config = URIParser.parse("telnet://user:secret@router:23")
        assert config.transport == "telnet"
        assert config.host == "router"
        assert config.port == 23
        assert config.username == "user"
        assert config.password.get_secret_value() == "secret"

    def test_telnet_uri_default_port(self):
        """Telnet URI без порта — должен подставить 23"""
        config = URIParser.parse("telnet://host")
        assert config.port == 23

    def test_ipmi_uri(self):
        """Парсинг IPMI URI"""
        config = URIParser.parse("ipmi://admin:password@bmc.local:623")
        assert config.transport == "ipmi"
        assert config.host == "bmc.local"
        assert config.port == 623
        assert config.username == "admin"

    def test_ipmi_uri_default_port(self):
        """IPMI URI без порта — должен подставить 623"""
        config = URIParser.parse("ipmi://user@bmc")
        assert config.port == 623


class TestSerialURIParsing:
    """Тесты парсинга Serial URI"""

    def test_serial_uri_linux(self):
        """Serial URI для Linux"""
        config = URIParser.parse("serial:///dev/ttyUSB0?baudrate=9600")
        assert config.transport == "serial"
        # Ведущий / сохраняется — это часть пути устройства
        assert config.options["device"] == "/dev/ttyUSB0"
        assert config.options["baudrate"] == 9600

    def test_serial_uri_windows(self):
        """Serial URI для Windows"""
        config = URIParser.parse("serial://COM3?baudrate=115200")
        assert config.transport == "serial"
        assert config.options["device"] == "COM3"
        assert config.options["baudrate"] == 115200

    def test_serial_uri_with_full_options(self):
        """Serial URI с полным набором опций"""
        config = URIParser.parse(
            "serial:///dev/ttyUSB0?baudrate=9600&parity=N&stopbits=1"
        )
        assert config.options["baudrate"] == 9600
        assert config.options["parity"] == "N"
        assert config.options["stopbits"] == 1

    def test_serial_uri_no_options(self):
        """Serial URI без опций"""
        config = URIParser.parse("serial:///dev/ttyS0")
        assert config.transport == "serial"
        # device извлекается из path
        assert config.options["device"] == "/dev/ttyS0"


class TestLocalURIParsing:
    """Тесты парсинга Local URI"""

    def test_local_uri_basic(self):
        """Базовый Local URI"""
        config = URIParser.parse("local://")
        assert config.transport == "local"
        assert config.host == "localhost"

    def test_local_uri_with_options(self):
        """Local URI с опциями"""
        config = URIParser.parse("local://?timeout=60")
        assert config.options["timeout"] == 60


class TestURIOptions:
    """Тесты обработки опций"""

    def test_int_option(self):
        """Целочисленные опции"""
        config = URIParser.parse("ssh://host?timeout=30")
        assert config.options["timeout"] == 30
        assert isinstance(config.options["timeout"], int)

    def test_float_option(self):
        """Опции с плавающей точкой"""
        config = URIParser.parse("ssh://host?threshold=3.14")
        assert config.options["threshold"] == 3.14
        assert isinstance(config.options["threshold"], float)

    def test_bool_option_true(self):
        """Булевы опции — True"""
        for value in ("true", "True", "TRUE", "yes"):
            config = URIParser.parse(f"ssh://host?flag={value}")
            assert config.options["flag"] is True, f"Failed for {value}"

    def test_bool_option_false(self):
        """Булевы опции — False"""
        for value in ("false", "False", "FALSE", "no"):
            config = URIParser.parse(f"ssh://host?flag={value}")
            assert config.options["flag"] is False, f"Failed for {value}"

    def test_string_option(self):
        """Строковые опции"""
        config = URIParser.parse("ssh://host?encoding=utf-8")
        assert config.options["encoding"] == "utf-8"

    def test_multiple_options(self):
        """Несколько опций"""
        config = URIParser.parse(
            "ssh://host?timeout=60&compress=true&encoding=utf-8"
        )
        assert config.options["timeout"] == 60
        assert config.options["compress"] is True
        assert config.options["encoding"] == "utf-8"


class TestURIBuilder:
    """Тесты сборки URI"""

    def test_build_ssh_uri(self):
        """Сборка SSH URI"""
        uri = URIParser.build(
            "ssh", host="example.com", port=22,
            username="admin", password="secret"
        )
        assert uri == "ssh://admin:secret@example.com:22"

    def test_build_ssh_uri_no_auth(self):
        """Сборка SSH URI без аутентификации"""
        uri = URIParser.build("ssh", host="example.com", port=22)
        assert uri == "ssh://example.com:22"

    def test_build_local_uri(self):
        """Сборка Local URI"""
        uri = URIParser.build("local")
        assert uri == "local://"

    def test_build_local_uri_with_options(self):
        """Сборка Local URI с опциями"""
        uri = URIParser.build("local", options={"timeout": 60})
        assert uri == "local://?timeout=60"

    def test_build_serial_uri(self):
        """Сборка Serial URI"""
        uri = URIParser.build(
            "serial", host="/dev/ttyUSB0",
            options={"baudrate": 9600}
        )
        assert uri == "serial:///dev/ttyUSB0?baudrate=9600"

    def test_build_uri_with_options(self):
        """Сборка URI с опциями"""
        uri = URIParser.build(
            "ssh", host="host", username="user",
            options={"timeout": "30", "compress": "true"}
        )
        assert "?timeout=30&compress=true" in uri


class TestURIErrorHandling:
    """Тесты обработки ошибок"""

    def test_invalid_uri_no_scheme(self):
        """URI без схемы"""
        with pytest.raises(ValueError, match="схему"):
            URIParser.parse("user@host")

    def test_invalid_uri_empty(self):
        """Пустая строка"""
        with pytest.raises(ValueError):
            URIParser.parse("")


class TestPercentEncoding:
    """Тесты percent-decoding креденшелов и экранирования в build()"""

    def test_parse_decodes_username_and_password(self):
        """Percent-encoded логин/пароль декодируются при парсинге"""
        config = URIParser.parse("ssh://user%40corp:p%40ss%3Aw%2Frd@host")
        assert config.username == "user@corp"
        assert config.password.get_secret_value() == "p@ss:w/rd"

    def test_build_quotes_credentials(self):
        """build() экранирует спецсимволы в логине/пароле"""
        uri = URIParser.build(
            "ssh", host="host", username="user@corp", password="p@ss:w/rd"
        )
        assert uri == "ssh://user%40corp:p%40ss%3Aw%2Frd@host"

    def test_round_trip_special_chars(self):
        """parse → build → parse сохраняет креденшелы со спецсимволами"""
        config1 = URIParser.parse("ssh://user%40corp:p%40ss%3Aw%2Frd@host:2222")
        uri = URIParser.build(
            config1.transport,
            host=config1.host,
            port=config1.port,
            username=config1.username,
            password=config1.password.get_secret_value(),
        )
        config2 = URIParser.parse(uri)
        assert config2.username == config1.username
        assert (
            config2.password.get_secret_value()
            == config1.password.get_secret_value()
        )
        assert config2.host == config1.host
        assert config2.port == config1.port


class TestRepeatedQueryParams:
    """Тесты повторяющихся query-параметров"""

    def test_repeated_param_last_wins(self):
        """?opt=1&opt=2 — побеждает последнее значение, без исключения"""
        config = URIParser.parse("ssh://host?opt=1&opt=2")
        assert config.options["opt"] == 2

    def test_repeated_param_mixed_types(self):
        """Повторяющийся параметр с разными значениями"""
        config = URIParser.parse("ssh://host?timeout=10&timeout=60")
        assert config.options["timeout"] == 60


class TestUriSafeProperties:
    """Тесты безопасного представления URI в ConnectionConfig.uri_safe."""

    def test_uri_safe_includes_username_and_omits_none_port(self):
        """uri_safe сохраняет username даже без пароля и не выводит :None."""
        from uniconn.config.models import ConnectionConfig

        cfg_alice = ConnectionConfig(transport="ssh", host="host1", username="alice")
        cfg_bob = ConnectionConfig(transport="ssh", host="host1", username="bob")
        cfg_pwd = ConnectionConfig(
            transport="ssh",
            host="host1",
            port=2222,
            username="alice",
            password="secret",
        )
        assert cfg_alice.uri_safe == "ssh://alice@host1"
        assert cfg_bob.uri_safe == "ssh://bob@host1"
        assert cfg_alice.uri_safe != cfg_bob.uri_safe
        assert cfg_pwd.uri_safe == "ssh://alice@host1:2222"
        assert "secret" not in cfg_pwd.uri_safe


class TestUriIpv6AndSecretOptionsHardening:
    """Тесты malformed IPv6 URI, сохранения строк секретов и IPv6 round-trip в URIParser."""

    def test_malformed_ipv6_raises_configuration_error_not_raw_value_error(self) -> None:
        from uniconn.exceptions import ConfigurationError

        with pytest.raises(ConfigurationError, match="Некорректный URI"):
            URIParser.parse("ssh://[invalid-ipv6")

    def test_secret_query_options_preserve_exact_string_values(self) -> None:
        cfg = URIParser.parse("ssh://deploy@host1?sudo_password=0000&token=1234&enable_password=true&timeout=15")
        assert cfg.options["sudo_password"] == "0000"
        assert cfg.options["token"] == "1234"
        assert cfg.options["enable_password"] == "true"
        assert cfg.options["timeout"] == 15

    def test_build_brackets_ipv6_hosts_for_ssh_and_pve(self) -> None:
        ssh_uri = URIParser.build("ssh", host="::1", port=2222, username="ops")
        assert ssh_uri == "ssh://ops@[::1]:2222"
        reparsed_ssh = URIParser.parse(ssh_uri)
        assert reparsed_ssh.host == "::1"
        assert reparsed_ssh.port == 2222

        pve_uri = URIParser.build("pve", host="2001:db8::1", port=8006, username="root@pam")
        assert pve_uri == "pve://root@pam@[2001:db8::1]:8006"
        reparsed_pve = URIParser.parse(pve_uri)
        assert reparsed_pve.host == "2001:db8::1"
        assert reparsed_pve.port == 8006


def test_uri_parser_round_trip_preserves_key_file_and_ssh_config() -> None:
    """URIParser.build и URIParser.from_config сохраняют key_file и ssh_config."""
    parsed = URIParser.parse(
        "ssh://deploy@10.0.0.5:2222?key_file=/home/deploy/.ssh/id_ed25519&ssh_config=true"
    )
    assert parsed.key_file == "/home/deploy/.ssh/id_ed25519"
    assert parsed.ssh_config is True

    rebuilt = URIParser.from_config(parsed)
    reparsed = URIParser.parse(rebuilt)
    assert reparsed.host == "10.0.0.5"
    assert reparsed.port == 2222
    assert reparsed.username == "deploy"
    assert reparsed.key_file == "/home/deploy/.ssh/id_ed25519"
    assert reparsed.ssh_config is True


def test_secret_resolver_base_dir_prevents_path_traversal(tmp_path) -> None:
    """SecretResolver и InventoryLoader с base_dir блокируют выход за пределы разрешённой директории."""
    from uniconn.config.inventory import InventoryLoader
    from uniconn.config.secrets import SecretResolver
    from uniconn.exceptions import ConfigurationError

    allowed_dir = tmp_path / "secrets"
    allowed_dir.mkdir()
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("top_secret", encoding="utf-8")
    inside_file = allowed_dir / "db_pass.txt"
    inside_file.write_text("inside_secret\n", encoding="utf-8")

    assert SecretResolver.resolve_str(f"file://{outside_file}") == "top_secret"
    assert SecretResolver.resolve_str(f"file://{inside_file}", base_dir=allowed_dir) == "inside_secret"

    with pytest.raises(ConfigurationError, match="escapes allowed base_dir"):
        SecretResolver.resolve_str(f"file://{outside_file}", base_dir=allowed_dir)

    inv_data = {
        "hosts": {
            "app1": {
                "host": "10.0.0.5",
                "password": f"file://{outside_file}",
            }
        }
    }
    with pytest.raises(ConfigurationError, match="escapes allowed base_dir"):
        InventoryLoader.parse_data(inv_data, base_dir=allowed_dir)


def test_secret_resolver_only_resolves_secret_fields(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SecretResolver подставляет секреты только в поля секретов, не затрагивая обычные опции."""
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("top-secret-value\n", encoding="utf-8")
    monkeypatch.setenv("UNICONN_TEST_SECRET", "env-secret-value")

    cfg = ConnectionConfig(
        transport="ssh",
        host="10.0.0.1",
        password="env://UNICONN_TEST_SECRET",  # type: ignore[arg-type]
        options={
            "sudo_password": f"file://{secret_file}",
            "non_secret_note": f"file://{secret_file}",
        },
    )
    assert cfg.password is not None
    assert cfg.password.get_secret_value() == "env-secret-value"
    assert cfg.options["sudo_password"] == "top-secret-value"
    assert cfg.options["non_secret_note"] == f"file://{secret_file}"


def test_uri_parser_resolve_secrets_false_skips_resolution(tmp_path: Path) -> None:
    """URIParser.parse(..., resolve_secrets=False) сохраняет raw ссылки file:// без чтения диска."""
    secret_file = tmp_path / "pw.txt"
    secret_file.write_text("leaked", encoding="utf-8")
    cfg = URIParser.parse(f"ssh://user@host?sudo_password=file://{secret_file}", resolve_secrets=False)
    assert cfg.options["sudo_password"] == f"file://{secret_file}"


@pytest.mark.fuzz
def test_fuzz_uri_parser_only_raises_expected_errors() -> None:
    """URIParser.parse либо возвращает валидный ConnectionConfig, либо бросает ConfigurationError/ValueError."""
    from hypothesis import given, settings
    from hypothesis import strategies as st

    @settings(max_examples=80, deadline=None)
    @given(raw=st.text(min_size=0, max_size=150))
    def _run_case(raw: str) -> None:
        try:
            cfg = URIParser.parse(raw)
            assert isinstance(cfg.transport, str)
        except (UniconnError, ConfigurationError, ValueError):
            pass

    _run_case()


def test_uri_empty_password_invalid_port_inventory_errors_and_copy_deepcopy(tmp_path: Path) -> None:
    """URI keeps empty password, raises ConfigurationError on bad port/inventory, deep-copies options."""
    from uniconn import Connection
    from uniconn.config.inventory import InventoryLoader

    cfg = URIParser.parse("ssh://user:@host:22?password=fallback")
    assert cfg.password is not None
    assert cfg.password.get_secret_value() == ""

    with pytest.raises(ConfigurationError, match="port"):
        URIParser.parse("ssh://user@host:notaport")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Invalid JSON"):
        InventoryLoader.load_file(bad_json)

    conn = Connection.from_uri("ssh://user@host?keepalive=30")
    conn.config.options["nested"] = {"k": 1}
    cloned = conn.copy()
    cloned.config.options["nested"]["k"] = 99
    assert conn.config.options["nested"]["k"] == 1

    merged = Connection.from_dict({"uri": "ssh://user@host?keepalive=30", "options": {"extra": "yes"}})
    assert merged.config.options["keepalive"] == 30
    assert merged.config.options["extra"] == "yes"


