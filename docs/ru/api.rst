Справочник API (API Reference)
===============================

**Язык:** :doc:`English </api>` | **[ Русский ]**

Полный автоматически генерируемый справочник классов, методов, доменных сервисов и исключений ``uniconn`` (полные сигнатуры и autodoc поддерживаются в едином источнике :doc:`/api`, чтобы избежать дублирования Sphinx-якорей).

Основные точки входа
--------------------

- **Соединения**: ``uniconn.Connection``, ``uniconn.SyncConnection`` (фабрики ``from_uri``, ``from_config``, ``from_dict``, ``from_file``, ``from_inventory``, ``local``; методы ``run``, ``run_bytes``, ``run_commands``, ``run_script``, ``run_python``, ``stream``, ``expect``, ``open_shell``, ``gather_facts``, ``diagnostic_session``, ``use_cassette``, ``run_flow``).
- **Доменные сервисы**: ``conn.files`` (``FileOperationsService``), ``conn.path()`` (``RemotePath``), ``conn.state`` (``StateManagementService``), ``conn.net`` (``NetworkOperationsService``), ``conn.tunnels`` (``TunnelService``).
- **Пулы и оркестрация**: ``ConnectionPool``, ``SyncConnectionPool``, ``SSHSessionPool``, ``uniconn.orchestration.Flow`` / ``SyncFlow`` / ``@task``, ``uniconn.background.BackgroundPool``.
- **Интерактивные сессии**: ``ShellSession``, ``SyncShellSession``.
- **Конфигурация и отказоустойчивость**: ``ConnectionConfig``, ``SecretResolver``, ``CircuitBreaker``, ``RateLimiter``, ``Result``, ``DiagnosticSummary``, ``PingResult``, ``SyncResult``, ``EnsureResult``, ``HostFacts``, ``FactsDiffReport``, ``Cassette``.
- **MCP и безопасность**: ``uniconn.mcp.MCPServer``, ``MCPHostRegistry``, ``MCPSecurityPolicy``, ``ApprovalManager``, ``uniconn.security.CommandASTParser``, ``EmbeddedPolicyEngine``, ``OPAPolicyEngine``.
- **Хуки, телеметрия и логирование**: ``audit_log_hook``, ``structured_log_hook``, ``allowlist_hook``, ``blocklist_hook``, ``MetricsCollector``, ``otel_tracing_hook``, ``SecretMaskingFilter``.
- **Исключения**: ``UniconnError`` и доменные подклассы (``ConfigurationError``, ``ConnectionError``, ``ExecutionError``, ``AuthenticationError``, ``TimeoutError``, ``FileTransferError``, ``ParsingError``, ``CircuitOpenError``, ``BatchAbortedError``, ``CassetteError``, ``ApprovalRequiredError``, ``PolicyViolationError`` и др.).

Перейти к полному autodoc-справочнику: :doc:`API Reference (EN) </api>`.
