# Changelog

All notable changes to `uniconn` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.26.0] - 2027-01-01

### Security
- Hardened secret masking, PowerShell quoting (`ps_quote`), ReDoS validation (`validate_safe_regex`), XML DTD/ENTITY rejection (`safe_parse_xml`), SSRF checks with DNS pinning, and HITL HMAC key isolation.
- Hardened MCP server authentication, webhook replay protection, Flow checkpoint handling, and SQLite state store lifecycle.
- Hardened `sudo` file operations (`ensure_line`, `ensure_file`, `ensure_authorized_key`), package/service CLI operand validation, and `MockRestconfServer` Bearer auth (no longer accepts `password` as Bearer token) plus `Content-Length` bounds.
- Replaced global import-time `asyncssh.sftp._request_ranges` monkey-patch with refcounted `mock_sftp_request_ranges_patch()` context manager.
- Added XML escaping in `MockNetconfServer._error_reply()`, `validate_safe_identifier()` checks in `bg-logs` / `bg-kill`, and `--password-env` in `mock-server`.
- Defaulted `main.py serve_docs()` bind address to `127.0.0.1` with a warning on non-loopback addresses.
- Enabled targeted `ruff` security rules (`S102, S301, S307, S314, S324, S501, S506, S602, S608`).
- Hardened `ActionRiskClassifier` and `_match_forbidden_read_path()`: case-insensitive exact/prefix forbidden path matching (fixing `/ETC/SHADOW`), unified `classify_file_write()` check, `ip netns exec`/`-b`/`-batch`/`--batch`, `sysctl -p`/`--system`/`--load`, `git -c`/`--exec-path`/`--output`/`--ext-diff`, `passwd`/`chpasswd` (`passwd -S` remains `SAFE` unless combined with mutating flags), PowerShell `Remove-Item -Recurse` `ntpath.normpath()` normalization, and redirect target quote stripping.
- Rejected `..` path traversal and NUL bytes in `join_remote_path()` and hardened `ExternalToolRunner` `artifact_glob` against NUL and leading `-` flags (plus POSIX `--` and `sudo`/`sudo_user` forwarding to `glob_cmd`).

### Performance
- Rewrote `DirectorySynchronizer._scan_local_tree()` from `os.walk` + `pathlib.Path.stat()` to iterative `os.scandir()`, pruning excludes before `is_symlink()`/`stat()` (~10x faster on Windows NTFS: 7.12 ms -> 0.71 ms avg for 60 files).
- Lazy-loaded `asyncio`, `platform`, `difflib`, and `inspect` in `RemotePythonWorker` bootstrap script with word-boundary regex detection (`_LAZY_MOD_PATTERNS`), cutting clean bootstrap imports from 84.6 ms to 28.3 ms (3.0x faster).
- Used hardlinks (`os.link`) with `shutil.copy2` fallback for non-symlink files in `ArchiveHandler._write_7z()` staging.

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
- Fixed `ArchiveHandler._write_7z()` relative `dest` resolution (resolve before `cwd=stage_root`), added 300s timeout, dereferenced symlinks on staging, and wrote `.sha256` atomically.
- Fixed `ForwardHandler._send()` Windows chunking (1280 B raw UTF-8 -> <8191 `cmd.exe` limit), POSIX quoted UTF-8 byte-length threshold (32 KiB), and non-zero exit-code warning logging.
- Fixed `RemotePythonWorker` `iterdir_only` stat race and added RPC nesting/cycle guards (`_MAX_RPC_DEPTH = 64`, `"<circular>"`).
- Fixed `DiagnosticSession._wait_for_host_reboot()` duplicate reconnect per poll with deadline-bounded step timeouts and debug logging.
- Eliminated all 13 broad silent `except ...: pass` sites across `shell/session.py` (preserving `_needs_resync` while alive and resetting UTF-8 decoder), `pool/connection_pool.py` (`map_safe` semaphore guard), `transports/bmc/_ipmi.py` (SDR debug logs and `timeout=0.0`), `transports/_serial*.py`, `transports/ssh/tunnel_chain.py`, `telemetry.py`, `_utils.py`, and mock servers.
- Fixed `builtin_engine.py` earliest separator detection in `parse_kv()` and multi-space column alignment in `parse_table()`.
- Fixed `PveTransport` IPv6 bracketing in `base_url`, `poll_interval` validation (rejecting `bool`/`NaN`/`Inf`/non-numeric), `shlex.split` error wrapping, `snapshot create` flag parsing, and native fact probe debug logging.
- Fixed `FlowSchemaGenerator` JSON Schema inference for `IntEnum`/mixed `Literal`, word-boundary forward-ref `Optional` detection, dataclass instance handling, `Flow`/`Task`/barrier numeric option validation (rejecting `bool`/non-finite values), and IPv6-safe `Task.matches_host()`.

### Documentation & CI
- Updated `SECURITY.md` supported versions, removed stale `K8s, Docker` references from `metadata.json`, updated test counts in `AGENTS.md`, and added Russian Sphinx mirrors for `cli_and_mcp.rst`, `migration.rst`, and `api.rst`.
- Hardened `.github/workflows/ci.yml` with `uv lock --check`, clean-wheel smoke test, `pip-audit`, `UNICONN_DOCS_OFFLINE=1`, `slow-tests` + coverage job, `test_ssh.py` in integration, and fail-on-unreachable when `CI=true`.

## [0.25.0]

- Full feature catalog and architecture overview available in `FEATURES.md` and Sphinx documentation (`docs/`).
