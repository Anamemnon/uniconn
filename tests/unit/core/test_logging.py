# tests/unit/core/test_logging.py
"""Тесты для модуля логирования."""

import logging
import logging.handlers
import tempfile
from pathlib import Path

import pytest

from uniconn._logging import (
    DETAILED_FORMAT,
    SecretMaskingFilter,
    get_logger,
    setup_file_logging,
)


class TestSecretMaskingFilter:
    """Тесты фильтра маскирования секретов."""

    def test_mask_password_in_message(self):
        """Пароль в сообщении маскируется."""
        filter_ = SecretMaskingFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="Connecting with password=mysecret123 to host",
            args=(), exc_info=None,
        )
        filter_.filter(record)
        assert "password=***" in record.msg
        assert "mysecret123" not in record.msg

    def test_mask_password_in_args_tuple(self):
        """Пароль в args (tuple) маскируется."""
        filter_ = SecretMaskingFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="Auth: %s",
            args=("password=secret",), exc_info=None,
        )
        filter_.filter(record)
        assert "password=***" in record.args[0]
        assert "secret" not in record.args[0]

    def test_mask_password_in_args_dict(self):
        """Пароль в args (dict) маскируется."""
        filter_ = SecretMaskingFilter()
        record = logging.makeLogRecord({
            "name": "test",
            "level": logging.INFO,
            "msg": "Auth: %(cred)s",
            "args": {"cred": "pass=s3cr3t"},
        })
        filter_.filter(record)
        assert "pass=***" in record.args["cred"]

    def test_mask_credentials_in_url(self):
        """Учётные данные в URL маскируются."""
        filter_ = SecretMaskingFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="Connecting to ssh://admin:P@ssw0rd@host:22",
            args=(), exc_info=None,
        )
        filter_.filter(record)
        assert "://***:***@" in record.msg
        assert "P@ssw0rd" not in record.msg

    def test_mask_token(self):
        """Токен маскируется."""
        filter_ = SecretMaskingFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="Using token=abc123xyz",
            args=(), exc_info=None,
        )
        filter_.filter(record)
        assert "token=***" in record.msg

    def test_mask_secret(self):
        """Секрет маскируется."""
        filter_ = SecretMaskingFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="My secret=hidden value",
            args=(), exc_info=None,
        )
        filter_.filter(record)
        assert "secret=***" in record.msg

    def test_filter_disabled(self):
        """Фильтр не маскирует если отключён."""
        filter_ = SecretMaskingFilter()
        filter_._enabled = False
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="password=visible",
            args=(), exc_info=None,
        )
        filter_.filter(record)
        assert "password=visible" in record.msg

    def test_non_string_message(self):
        """Не строковые сообщения не ломают фильтр."""
        filter_ = SecretMaskingFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg=12345,
            args=(), exc_info=None,
        )
        filter_.filter(record)
        assert record.msg == 12345


class TestGetLogger:
    """Тесты get_logger."""

    def test_get_logger_basic(self):
        """Базовое создание логгера."""
        logger = get_logger("test_basic", level=logging.DEBUG)
        assert logger.level == logging.DEBUG
        assert len(logger.handlers) > 0

    def test_get_logger_secret_masking(self):
        """Фильтр SecretMaskingFilter висит на handlers логгера."""
        logger = get_logger("test_mask", mask_secrets=True)
        assert logger.handlers
        assert any(
            isinstance(f, SecretMaskingFilter)
            for f in logger.handlers[0].filters
        )

    def test_get_logger_child_masking(self):
        """Маскирование работает и для дочерних логгеров (через propagation).

        Регрессия: фильтр на logger не наследуется дочерними логгерами,
        поэтому фильтр должен висеть на handlers.
        """
        import io

        # Свой handler до вызова get_logger: фильтр должен быть добавлен на него
        parent = logging.getLogger("test_parent_mask")
        parent.handlers.clear()
        stream = io.StringIO()
        parent.addHandler(logging.StreamHandler(stream))

        get_logger("test_parent_mask", mask_secrets=True)
        child = logging.getLogger("test_parent_mask.child")
        child.info("password=supersecret123")

        assert "supersecret123" not in stream.getvalue()
        assert "password=***" in stream.getvalue()
        parent.handlers.clear()

    def test_get_logger_no_masking(self):
        """Логгер без маскирования."""
        logger = get_logger("test_no_mask", mask_secrets=False)
        for handler in logger.handlers:
            assert not any(
                isinstance(f, SecretMaskingFilter) for f in handler.filters
            )

    def test_get_logger_reuse(self):
        """Повторный вызов возвращает тот же логгер."""
        logger1 = get_logger("test_reuse")
        logger2 = get_logger("test_reuse")
        assert logger1 is logger2


def _close_logger_handlers(logger: logging.Logger):
    """Закрыть все handlers логгера (для Windows)."""
    for handler in logger.handlers:
        handler.flush()
        handler.close()
    logger.handlers.clear()


class TestSetupFileLogging:
    """Тесты setup_file_logging."""

    def test_size_rotation_creates_file(self):
        """Size rotation создаёт файл."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_size.log"
            logger = setup_file_logging(
                log_path,
                rotation="size",
                max_bytes=1024,
                backup_count=2,
                logger_name="test_size_rotation",
            )
            logger.info("Test message")
            _close_logger_handlers(logger)

            assert log_path.exists()
            assert "Test message" in log_path.read_text()

    def test_time_rotation_creates_file(self):
        """Time rotation создаёт файл."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_time.log"
            logger = setup_file_logging(
                log_path,
                rotation="time",
                when="midnight",
                backup_count=3,
                logger_name="test_time_rotation",
            )
            logger.info("Time rotation test")
            _close_logger_handlers(logger)

            assert log_path.exists()
            assert "Time rotation test" in log_path.read_text()

    def test_secret_masking_in_file(self):
        """Секреты маскируются в файле."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_mask.log"
            logger = setup_file_logging(
                log_path,
                mask_secrets=True,
                logger_name="test_file_mask",
            )
            logger.info("password=supersecret")
            _close_logger_handlers(logger)

            content = log_path.read_text()
            assert "password=***" in content
            assert "supersecret" not in content

    def test_no_masking_in_file(self):
        """Без маскирования секреты видны."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_nomask.log"
            logger = setup_file_logging(
                log_path,
                mask_secrets=False,
                logger_name="test_file_nomask",
            )
            logger.info("password=visible")
            _close_logger_handlers(logger)

            content = log_path.read_text()
            assert "password=visible" in content

    def test_creates_parent_directory(self):
        """Создаёт родительские директории."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "sub" / "dir" / "test.log"
            logger = setup_file_logging(
                log_path,
                logger_name="test_mkdir",
            )
            logger.info("Directory test")
            _close_logger_handlers(logger)

            assert log_path.exists()
            assert log_path.parent.exists()

    def test_also_console(self):
        """also_console добавляет консольный handler."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_console.log"
            logger = setup_file_logging(
                log_path,
                also_console=True,
                logger_name="test_also_console",
            )
            # Должно быть 2 handler: файл + консоль
            assert len(logger.handlers) == 2
            _close_logger_handlers(logger)

    def test_detailed_format(self):
        """Detailed формат включает module и line number."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_detailed.log"
            logger = setup_file_logging(
                log_path,
                fmt=DETAILED_FORMAT,
                logger_name="test_detailed_fmt",
            )
            logger.info("Detailed test")
            _close_logger_handlers(logger)

            content = log_path.read_text()
            # Должен содержать номер строки
            assert ":" in content

    def test_custom_level(self):
        """Кастомный уровень логирования."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test_level.log"
            logger = setup_file_logging(
                log_path,
                level=logging.WARNING,
                logger_name="test_custom_level",
            )
            logger.debug("Debug message")
            logger.warning("Warning message")
            _close_logger_handlers(logger)

            content = log_path.read_text()
            assert "Debug message" not in content
            assert "Warning message" in content

    def test_structured_file_logging_jsonl(self):
        """setup_file_logging(structured=True) пишет валидный JSONL."""
        import json

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "structured.jsonl"
            logger = setup_file_logging(
                log_path,
                level=logging.INFO,
                logger_name="test_struct_file",
                structured=True,
            )
            logger.info("Server connected")
            _close_logger_handlers(logger)

            lines = [
                line for line in log_path.read_text().splitlines() if line.strip()
            ]
            assert len(lines) == 1
            data = json.loads(lines[0])
            assert data["event"] == "Server connected"
            assert data["level"] == "info"
            assert "timestamp" in data


class TestStructuredLogging:
    """Тесты структурированного логирования на базе structlog."""

    def teardown_method(self):
        """Очищать контекст после каждого теста."""
        from uniconn import clear_log_context

        clear_log_context()

    def test_configure_logging_json_and_contextvars(self):
        """configure_logging(fmt='json') выводит JSON с полями contextvars."""
        import io
        import json

        from uniconn import (
            bind_log_context,
            configure_logging,
            get_log_context,
            get_struct_logger,
            log_context,
            unbind_log_context,
        )

        buf = io.StringIO()
        configure_logging(
            level="DEBUG",
            fmt="json",
            stream=buf,
            logger_name="uniconn_test_json",
        )
        bind_log_context(datacenter="eu-central-1", service="inventory")
        assert get_log_context()["datacenter"] == "eu-central-1"

        slog = get_struct_logger("uniconn_test_json")
        with log_context(host="node-01", transport="ssh"):
            slog.info("host.checked", latency_ms=12.4, ok=True)

        # После выхода из log_context поле host удалено, а datacenter остался
        assert "host" not in get_log_context()
        unbind_log_context("datacenter")
        assert "datacenter" not in get_log_context()

        raw_lines = [line for line in buf.getvalue().splitlines() if line.strip()]
        assert len(raw_lines) == 1
        entry = json.loads(raw_lines[0])
        assert entry["event"] == "host.checked"
        assert entry["datacenter"] == "eu-central-1"
        assert entry["service"] == "inventory"
        assert entry["host"] == "node-01"
        assert entry["transport"] == "ssh"
        assert entry["latency_ms"] == 12.4
        assert entry["ok"] is True
        assert entry["level"] == "info"
        assert "timestamp" in entry

    def test_redact_secrets_in_structlog(self):
        """Пароли, SecretStr и sensitive-поля маскируются в JSON-логах."""
        import io
        import json

        from pydantic import SecretStr

        from uniconn import configure_logging, get_struct_logger

        buf = io.StringIO()
        configure_logging(
            level="DEBUG",
            fmt="json",
            stream=buf,
            logger_name="uniconn_test_redact",
        )
        slog = get_struct_logger("uniconn_test_redact")
        slog.info(
            "auth.attempt",
            password="plain_password_123",
            sudo_password=SecretStr("sudo_secret_456"),
            uri="ssh://admin:url_secret_789@10.0.0.1:22",
            command="echo secret_token",
            stdout="secret_token",
            sensitive=True,
        )

        output = buf.getvalue().strip()
        assert "plain_password_123" not in output
        assert "sudo_secret_456" not in output
        assert "url_secret_789" not in output
        assert "secret_token" not in output

        entry = json.loads(output)
        assert entry["password"] == "***REDACTED***"
        assert entry["sudo_password"] == "***REDACTED***"
        assert entry["command"] == "***REDACTED***"
        assert entry["stdout"] == "***REDACTED***"
        assert "://***:***@" in entry["uri"]

    @pytest.mark.asyncio
    async def test_connection_run_emits_structured_json_events(self):
        """Connection.run() генерирует структурированные события command.start и command.finish."""
        import io
        import json

        from uniconn import Connection, configure_logging, log_context

        buf = io.StringIO()
        logger = configure_logging(
            level="DEBUG",
            fmt="json",
            stream=buf,
            logger_name="uniconn_conn_json",
        )

        async with Connection.from_uri("local://", logger=logger) as conn:
            async with log_context(cluster="prod-clickhouse"):
                res = await conn.run(["echo", "hello_structlog"])
                assert res.ok

        records = [
            json.loads(line)
            for line in buf.getvalue().splitlines()
            if line.strip()
        ]
        events = {r["event"]: r for r in records}
        assert "command.start" in events
        assert "command.finish" in events

        finish = events["command.finish"]
        assert finish["transport"] == "local"
        assert finish["cluster"] == "prod-clickhouse"
        assert finish["command"] == "echo hello_structlog"
        assert finish["exit_code"] == 0
        assert finish["ok"] is True
        assert isinstance(finish["duration_ms"], float)

    @pytest.mark.asyncio
    async def test_structured_log_hook_for_telemetry(self):
        """structured_log_hook формирует событие command.executed с метриками для БД/Grafana."""
        import io
        import json

        from uniconn import Connection, configure_logging, structured_log_hook

        buf = io.StringIO()
        logger = configure_logging(
            level="INFO",
            fmt="json",
            stream=buf,
            logger_name="uniconn_telemetry_test",
        )

        async with Connection.from_uri("local://") as conn:
            conn.add_hook(
                "after_run",
                structured_log_hook(
                    logger=logger,
                    include_output=True,
                    tags={"env": "staging", "db_sink": "clickhouse"},
                ),
            )
            await conn.run("echo metrics_payload")

        lines = [line for line in buf.getvalue().splitlines() if line.strip()]
        assert len(lines) == 1
        payload = json.loads(lines[0])
        assert payload["event"] == "command.executed"
        assert payload["env"] == "staging"
        assert payload["db_sink"] == "clickhouse"
        assert payload["exit_code"] == 0
        assert payload["ok"] is True
        assert "duration_ms" in payload
        assert payload["stdout_bytes"] > 0
        assert "metrics_payload" in payload["stdout"]

    def test_log_event_respects_mask_secrets_flag(self):
        """log_event() маскирует секреты при mask_secrets=True и сохраняет при mask_secrets=False."""
        import io
        import json

        from uniconn import configure_logging
        from uniconn._logging import log_event

        # 1. mask_secrets = False
        buf_nomask = io.StringIO()
        logger_nomask = configure_logging(
            level="INFO",
            fmt="json",
            stream=buf_nomask,
            mask_secrets=False,
            logger_name="test_nomask_event",
        )
        log_event(
            logger_nomask,
            logging.INFO,
            "cmd.run",
            command="echo password=plainPass123 and token=openToken456",
        )
        nomask_line = buf_nomask.getvalue().strip()
        nomask_data = json.loads(nomask_line)
        assert "password=plainPass123" in nomask_data["command"]
        assert "token=openToken456" in nomask_data["command"]

        # 2. mask_secrets = True
        buf_mask = io.StringIO()
        logger_mask = configure_logging(
            level="INFO",
            fmt="json",
            stream=buf_mask,
            mask_secrets=True,
            logger_name="test_mask_event",
        )
        log_event(
            logger_mask,
            logging.INFO,
            "cmd.run",
            command="echo password=plainPass123 and token=openToken456",
        )
        mask_line = buf_mask.getvalue().strip()
        mask_data = json.loads(mask_line)
        assert "password=***" in mask_data["command"]
        assert "token=***" in mask_data["command"]
        assert "plainPass123" not in mask_data["command"]
        assert "openToken456" not in mask_data["command"]

    @pytest.mark.asyncio
    async def test_sensitive_mode_redacted_when_mask_secrets_false(self):
        """sensitive=True скрывает команду в structlog JSON даже при mask_secrets=False."""
        import io
        import json

        from uniconn import Connection, configure_logging

        buf = io.StringIO()
        logger = configure_logging(
            level="DEBUG",
            fmt="json",
            stream=buf,
            mask_secrets=False,
            logger_name="test_sensitive_nomask",
        )

        async with Connection.from_uri("local://", logger=logger) as conn:
            await conn.run("echo sensitive_super_secret_payload", sensitive=True)

        lines = [line for line in buf.getvalue().splitlines() if line.strip()]
        assert len(lines) >= 2
        for line in lines:
            entry = json.loads(line)
            assert "sensitive_super_secret_payload" not in entry.get("command", "")
            if "command" in entry:
                assert entry["command"] == "***REDACTED***"


def test_secret_masking_filter_masks_passphrase_and_sudo_password() -> None:
    """SecretMaskingFilter маскирует passphrase=... и sudo_password=... в логах."""
    flt = SecretMaskingFilter()
    record = logging.LogRecord(
        name="uniconn",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Auth with passphrase=my_key_pass and sudo_password:root_pass",
        args=(),
        exc_info=None,
    )
    flt.filter(record)
    assert "my_key_pass" not in record.msg
    assert "root_pass" not in record.msg
    assert "passphrase=***" in record.msg
    assert "sudo_password=***" in record.msg


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9.payload.sig"),
        ("authorization: bearer lower_secret_jwt_456", "lower_secret_jwt_456"),
        ("PVEAPIToken=root@pam!ci=12345678-1234-1234-1234-1234567890ab", "12345678-1234-1234-1234-1234567890ab"),
        ("api_key: supersecretapikey999", "supersecretapikey999"),
        ("password: MyColonPassword42", "MyColonPassword42"),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEAsecret",
        ),
        (
            "-----begin private key-----\nlowercase_pem_secret_body\n-----end private key-----",
            "lowercase_pem_secret_body",
        ),
    ],
)
def test_secret_masking_filter_redacts_extended_formats(raw: str, secret: str) -> None:
    """SecretMaskingFilter скрывает Bearer JWT, PVEAPIToken, api_key, двоеточия и PEM-ключи."""
    masked = SecretMaskingFilter._mask_string(raw)
    assert secret not in masked
    assert "***" in masked


@pytest.mark.asyncio
async def test_retry_middleware_redacts_sensitive_error_in_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RetryMiddleware маскирует error при request.sensitive=True в логах ретраев."""
    from unittest.mock import AsyncMock, patch

    from uniconn import Connection
    from uniconn.exceptions import ConnectionError as UniconnConnectionError

    conn = Connection.local(retry_attempts=2)
    conn.transport.run = AsyncMock(  # type: ignore[method-assign]
        side_effect=UniconnConnectionError("SUPER_SECRET_RETRY_TOKEN_999")
    )
    conn.transport.disconnect = AsyncMock(  # type: ignore[method-assign]
        side_effect=OSError("DISCONNECT_SECRET_TOKEN_888")
    )
    conn.transport._connected = True

    with (
        patch("uniconn.core._middlewares.wait_exponential_jitter", return_value=lambda _rs: 0.0),
        caplog.at_level(logging.DEBUG, logger="uniconn"),
        pytest.raises(UniconnConnectionError),
    ):
        await conn.run("echo secret_cmd", sensitive=True)

    joined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "SUPER_SECRET_RETRY_TOKEN_999" not in joined_logs
    assert "DISCONNECT_SECRET_TOKEN_888" not in joined_logs
    retry_fields = [
        getattr(rec, "_uniconn_fields", {})
        for rec in caplog.records
        if getattr(rec, "_uniconn_event", None) in ("command.retry", "command.retry_disconnect_failed")
    ]
    assert len(retry_fields) >= 2
    assert all(f.get("error") == "***REDACTED***" for f in retry_fields)


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ('{"password": "my_secret_value"}', "my_secret_value"),
        ('password="my secret value"', "my secret value"),
        ("'api_key': 'two words secret'", "two words secret"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization: Token tok_abc_123456", "tok_abc_123456"),
        ('Authorization: Digest username="u", response="deadbeef1234"', "deadbeef1234"),
        ("X-Auth-Token: redfish_session_xyz", "redfish_session_xyz"),
        ("PVEAuthCookie=PVE:root@pam:6789ABCDEF", "6789ABCDEF"),
        ("CSRFPreventionToken: csrf_secret_value_99", "csrf_secret_value_99"),
        (
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZ2VudCJ9.c2lnbmF0dXJlX3ZhbHVl",
            "c2lnbmF0dXJlX3ZhbHVl",
        ),
        ("-----BEGIN OPENSSH PRIVATE KEY-----\ntruncated_secret_body", "truncated_secret_body"),
    ],
)
def test_secret_masking_filter_handles_json_quoted_headers_and_truncated_pem(
    raw: str, secret: str
) -> None:
    """SecretMaskingFilter маскирует JSON-строки, значения с пробелами, заголовки, JWT и усечённые PEM."""
    masked = SecretMaskingFilter._mask_string(raw)
    assert secret not in masked
    assert "***" in masked


def test_secret_masking_filter_preserves_bypass_and_handles_large_unclosed_pem() -> None:
    """pass_short не искажает bypass=true, а большой незакрытый PEM маскируется линейно."""
    import time

    assert SecretMaskingFilter._mask_string("bypass=true mode=fast") == "bypass=true mode=fast"

    huge = ("-----BEGIN PRIVATE KEY-----\n" + "A" * 1000 + "\n") * 80
    t0 = time.monotonic()
    masked = SecretMaskingFilter._mask_string(huge)
    assert time.monotonic() - t0 < 1.0
    assert "A" * 100 not in masked
    assert "***REDACTED_PRIVATE_KEY***" in masked


def test_mask_uri_secrets_and_sanitize_nested_value() -> None:
    """mask_uri_secrets скрывает # в пароле, fragment, bare-токены и сохраняет auth=auto."""
    from uniconn._logging import mask_uri_secrets, sanitize_nested_value

    assert "secret" not in mask_uri_secrets("ssh://user:my#secret@host:22/path?pwd=abc#access_token=xyz")
    assert "abc" not in mask_uri_secrets("ssh://user:my#secret@host:22/path?pwd=abc#access_token=xyz")
    assert "xyz" not in mask_uri_secrets("ssh://user:my#secret@host:22/path?pwd=abc#access_token=xyz")

    redfish_masked = mask_uri_secrets("redfish://admin:hunter2@bmc:443?auth=auto&verify_ssl=false")
    assert "hunter2" not in redfish_masked
    assert "auth=auto" in redfish_masked

    gh_masked = mask_uri_secrets("https://ghp_1234567890abcdef@github.com/org/repo")
    assert "ghp_1234567890abcdef" not in gh_masked
    assert "***REDACTED***" in gh_masked

    normal_user = mask_uri_secrets("ssh://deploy@app-01:22")
    assert normal_user == "ssh://deploy@app-01:22"

    nested = {
        "vars": {"db_password": "top-secret-password", "api_token": "tok-123"},
        "headers": {"X-Auth-Token": "hdr-secret", "Authorization": "Basic dXNlcjpwYXNz"},
        "client-secret": "hyphen-secret",
        "nested_list": ['{"password": "in json"}', "ok"],
        "auth_enabled": True,
    }
    cleaned = sanitize_nested_value(nested)
    assert cleaned["vars"]["db_password"] == "***REDACTED***"
    assert cleaned["vars"]["api_token"] == "***REDACTED***"
    assert cleaned["headers"]["X-Auth-Token"] == "***REDACTED***"
    assert cleaned["headers"]["Authorization"] == "***REDACTED***"
    assert cleaned["client-secret"] == "***REDACTED***"
    assert "in json" not in cleaned["nested_list"][0]
    assert cleaned["auth_enabled"] is True

    # Дефисные ключи в URI query и alg:none JWT (case-sensitive)
    assert "abc123" not in mask_uri_secrets("ssh://host:22?api-key=abc123&client-secret=def456")
    assert "def456" not in mask_uri_secrets("ssh://host:22?api-key=abc123&client-secret=def456")
    alg_none_jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0."
    assert "eyJub25l" not in SecretMaskingFilter._mask_string(alg_none_jwt)
    assert SecretMaskingFilter._mask_string("eyjlowercase12.eyjlowercase12.sig") == "eyjlowercase12.eyjlowercase12.sig"


def test_masking_edge_cases_and_short_host_name() -> None:
    """Маскируются URI-пароли с '/', '?', '@', db_pass=, JSON Authorization и MappingProxyType."""
    from types import MappingProxyType

    from uniconn._logging import mask_uri_secrets, sanitize_nested_value
    from uniconn._utils import short_host_name

    for uri, leaked in (
        ("ssh://user:my/pass@host:22/x", "my/pass"),
        ("ssh://user:my?pass@host:22", "my?pass"),
        ("ssh://user:env://FOO@bar@host:22", "FOO@bar"),
    ):
        assert leaked not in mask_uri_secrets(uri)
        assert short_host_name(uri) == "host"

    assert short_host_name("ssh://user:p/w@host:22?email=a@b") == "host"
    assert short_host_name("ssh://host?a=b@c") == "host"

    masked_kv = SecretMaskingFilter._mask_string("db_pass=supersecret bypass=true")
    assert "supersecret" not in masked_kv
    assert "bypass=true" in masked_kv

    masked_json = SecretMaskingFilter._mask_string('{"Authorization": "Basic dXNlcjpwYXNz"}')
    assert "dXNlcjpwYXNz" not in masked_json

    cleaned_ro = sanitize_nested_value(MappingProxyType({"password": "ro-secret", "ok": 1}))
    assert cleaned_ro["password"] == "***REDACTED***"
    assert cleaned_ro["ok"] == 1


