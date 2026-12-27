# Changelog

All notable changes to `uniconn` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] — 0.26.0

### Security
- Hardened secret masking, PowerShell quoting (`ps_quote`), ReDoS validation (`validate_safe_regex`), XML DTD/ENTITY rejection (`safe_parse_xml`), SSRF checks with DNS pinning, and HITL HMAC key isolation.
- Hardened MCP server authentication, webhook replay protection, Flow checkpoint handling, and SQLite state store lifecycle.
- Hardened `sudo` file operations (`ensure_line`, `ensure_file`, `ensure_authorized_key`), package/service CLI operand validation, and `MockRestconfServer` Bearer auth (no longer accepts `password` as Bearer token) plus `Content-Length` bounds.
- Replaced global import-time `asyncssh.sftp._request_ranges` monkey-patch with refcounted `mock_sftp_request_ranges_patch()` context manager.
- Added XML escaping in `MockNetconfServer._error_reply()`, `validate_safe_identifier()` checks in `bg-logs` / `bg-kill`, and `--password-env` in `mock-server`.
- Defaulted `main.py serve_docs()` bind address to `127.0.0.1` with a warning on non-loopback addresses.
- Enabled targeted `ruff` security rules (`S102, S301, S307, S314, S324, S501, S506, S602, S608`).

### Fixed
- Fixed `ensure_line(sudo=True)` forwarding `sudo` to backup creation and remote writes, binary-safe `sudo` fallback via `conn.run_bytes()`, and `_dry_run` handling via shared `probe_and_read_file()`.
- Fixed `NativeJsonEngine._extract_embedded_json()` pre-filtering prose braces and capping only failed decode attempts.
- Fixed `DiagnosticSession._create_bg_stream_session()` collapsing `..` and truncating long stream names to satisfy `validate_safe_identifier()`.
- Fixed `SyncMockRestconfServer.handle_request` delegation, `MockTelnetServer` auth check when credentials are supplied with `allow_any_auth=True`, `MockNetconfServer` connection tracking and confirmed-commit timer cancellation, and `MockSSHServer` binary channel writes.
- Fixed `pytest_plugin.py` lazy mock imports, `replay://` URI path quoting, `classmethod` preservation, and Windows-safe parametrize ID sanitization.
- Fixed `RemotePath.__hash__` consistency with `PurePosixPath` equality and IPv6 bracketing in `ConnectionConfig.uri_safe`.
- Fixed `cli/cmd_flow.py` unique temporary module names with cleanup, explicit `:flow_name` error on multiple `Flow` definitions, and strict enum/octal validation across CLI commands.
- Fixed Win32 Toolhelp32 loader platform guard for Linux `pyright` and `.to_sync()` calls inside `posix_only` async tests.
- Added `slots=True` to remaining dataclasses (`MockServerConfig`, `MockPveResponse`, `SerialPortInfo`, `_CliProfile`, `_TelnetCliOptions`) and bounded history buffers in mock servers.

### Documentation & CI
- Updated `SECURITY.md` supported versions, removed stale `K8s, Docker` references from `metadata.json`, updated test counts in `AGENTS.md`, and added Russian Sphinx mirrors for `cli_and_mcp.rst`, `migration.rst`, and `api.rst`.
- Hardened `.github/workflows/ci.yml` with `uv lock --check`, clean-wheel smoke test, `pip-audit`, `UNICONN_DOCS_OFFLINE=1`, `slow-tests` + coverage job, `test_ssh.py` in integration, and fail-on-unreachable when `CI=true`.

## [0.25.0]

- Full feature catalog and architecture overview available in `FEATURES.md` and Sphinx documentation (`docs/`).
