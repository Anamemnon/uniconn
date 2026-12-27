# AGENTS.md — Архитектура и руководство для разработки uniconn

## Обзор проекта

`uniconn` — универсальная async-first Python-библиотека (Python 3.11+) для выполнения команд, инспекции хостов, идемпотентного управления состоянием и синхронизации файлов через единый фасад `Connection`. Управление зависимостями осуществляется через `uv`.

Для быстрого ознакомления с сигнатурами публичного API и URI-схемами используйте файл `llms.txt` в корне репозитория.

## Структура модулей (`src/uniconn/`)

- `__init__.py` — публичная витрина пакета (`v0.25.0`): быстрый импорт базового ядра (`Connection`, `SyncConnection`, `ConnectionPool`, `SyncConnectionPool`, `Result`, базовые исключения) и ленивая загрузка второстепенных модулей по стандарту PEP 562 (`__getattr__` + `__dir__`) с сохранением полной статической типизации `if TYPE_CHECKING:`. Изолированные подсистемы (`mcp`, `mock`, `orchestration`, `security`, `background`, стратегии/планер `services/provisioning`) импортируются только из своих канонических подпакетов.
- `core/connection.py` — `Connection` и `OperationObserver`: тонкий фасад ядра, предоставляющий фабрики (`from_uri`, `from_config`, `from_dict`, `from_file`, `from_inventory`, `local`), доменные сервисы (`conn.files`, `conn.state`, `conn.tunnels`, `conn.net`), конвейер выполнения (`conn.pipeline`) и методы выполнения/ожидания/инспекции (`run`, `run_bytes`, `run_commands`, `run_script`, `run_python`, `run_flow`, `ping`, `wait_for_connection`, `wait_for_port`, `wait_for_path`, `stream`, `expect`, `open_shell`, `gather_facts`, `diagnostic_session`, `use_cassette` и др.).
- `core/` — ядро выполнения:
  - `pipeline.py` — `CommandRequest`, `CommandPipeline`, типизированные хуки (`BeforeRunHook`, `AfterRunHook`, `OnErrorHook`) и цепочка `CommandMiddleware` (`ContextMiddleware`, `HITLApprovalMiddleware`, `HookMiddleware`, `DryRunMiddleware`, `ObservabilityMiddleware`, `AutoDiagnosticMiddleware`, `SudoMiddleware`, `CircuitBreakerMiddleware`, `RateLimitMiddleware`, `RetryMiddleware`).
  - `auto_diagnostics.py` — `AutoDiagnosticMiddleware`, `ErrorClassifier`, стратегии автодиагностики сбоев (`LinuxDiagnosticStrategy`, `WindowsDiagnosticStrategy`, `PassiveDiagnosticStrategy`).
  - `python_worker.py` — `RemotePythonWorker` и `CallableSerializer` (постоянный zero-fork RPC-воркер для `conn.run_python()`).
  - `resilience.py` — `CircuitBreaker`, `CircuitState` (`CLOSED` / `OPEN` / `HALF_OPEN`) и `RateLimiter` (async Token Bucket).
  - `context.py` — `ExecutionContext` и контекстные менеджеры `CwdContext`, `EnvContext`, `TempDirContext`.
  - `temp.py` — `HostTempManager` (создание и очистка временных директорий хоста `temp_dir`, `create_temp_dir`, `remove_temp_dir`).
  - `scripts.py` — `ScriptExecutionManager` (загрузка и исполнение локальных скриптов `run_script`).
  - `shell_facade.py` — `OperationObserver`, `ObserverContext` и фасад интерактивных сессий (`open_shell_session`, `raw_open_shell`, `expect_command`).
  - `waiters.py` — примитивы ожидания и проверки доступности (`ping_connection`, `wait_for_connection`, `wait_for_port`, `wait_for_path`).
  - `factories.py` — фабричные конструкторы и клонирование соединений (`build_from_uri`, `build_from_config`, `build_from_dict`, `build_from_file`, `build_from_inventory`, `clone_connection`, `with_overrides_connection`).
  - `bridge.py`, `_descriptors.py` — `EventLoopPortal` (единый синглтон фонового event loop для синхронных вызовов), `SyncContextBridge`, `SyncProxyMixin` и типизированные `ParamSpec`-дескрипторы (`async_delegate`, `context_delegate`, `pool_fan_out_dict`, `sync_method`, `sync_context`, `sync_iter`, `sync_factory`, `sync_list_factory`, `sync_clone_method`).
  - `_hitl_contracts.py` — абстрактные Protocol-контракты (`RiskClassifierProtocol`, `ApprovalGateProtocol`, `HITLPolicyProtocol`) и реестр провайдеров для инверсии зависимостей `core/ <- security/ <- mcp/`.
- `services/` — выделенные доменные сервисы:
  - `files.py` и `remote_path.py` — `FileOperationsService`, `RemotePath` / `SyncRemotePath` (`conn.path()`), `DirectorySynchronizer` (`conn.files`: файловые операции, атомарная запись `atomic=True`, контроль хешей `checksum()` / `verify=True`, SFTP, XMODEM/YMODEM/ZMODEM и дельта-синхронизация `sync_dir`).
  - `network.py` — `NetworkOperationsService` (`conn.net`: структурированные операции `get`, `edit_config`, `validate`, `commit`, `discard`, `rpc`, `subscribe`, `transaction` поверх NETCONF/RESTCONF/gNMI).
  - `templates.py` — `TemplateEngine` и `render_template` (`string.Template` и `jinja2`).
  - `facts.py` и `facts_models.py` — `FactCollector`, `HostFacts`, `FactsDiffReport` и `diff_facts()` (сбор фактов и поиск расхождений между хостами).
  - `provisioning/` (`packages.py`, `service_managers.py`, `files.py`, `system.py`, `windows.py`, `yang.py`, `_notify.py`, `facade.py`, `_plan.py`, `__init__.py`) — модульный пакет идемпотентного управления состоянием (`conn.state`): фасад `StateManagementService`, отложенные обработчики `NotificationBatch` (`notify=`), аккумулятор изменений `ChangePlan`, стратегии пакетных менеджеров (`Apt`, `Apk`, `DnfYum`, `Pacman`, `Zypper`, `Winget`, `Choco`, `Scoop`), стратегии сервисов (`Systemd`, `OpenRC`, `SysV`), файловые обработчики (`ensure_file`, `ensure_directory`, `ensure_line`), системные примитивы (`ensure_user`, `ensure_authorized_key`, `ensure_systemd_unit`, `ensure_sysctl`), Windows-примитивы (`ensure_windows_service`, `ensure_registry_key`, `ensure_windows_feature`) и YANG (`ensure_yang`).
  - `tunnels.py` — `TunnelService` (`conn.tunnels`: `forward_local_port`, `forward_remote_port`).
- `config/` — `models.py` (`ConnectionConfig`), `secrets.py` (`SecretResolver` для `env://` и `file://` с `?default=`), `uri.py` (`URIParser`) и `inventory.py` (`InventoryLoader` — парсинг YAML/TOML/JSON инвентарей).
- `transports/` — протоколы возможностей ISP (`BaseTransport`, `CommandTransport`, `FileCapableTransport`, `FileStat`, `ShellCapableTransport`, `ShellProcessProtocol`, `TunnelCapableTransport`, `StructuredNetworkTransport`, `require_capability` в `base.py`), пакеты `transports/replay/`, `transports/ssh/`, `transports/network/` (`NetconfTransport`, `RestconfTransport`, `GnmiTransport`), `transports/virtualization/` (`QgaTransport`, `PveTransport`), `transports/serial_protocols/` (XMODEM/YMODEM/ZMODEM), `transports/bmc/` (`IPMITransport`, `RedfishTransport`) и реализации `_ssh.py`, `_winrm.py` (+ `_winrm_shell.py`), `_telnet.py`, `_serial.py`, `_local.py`.
- `shell/` — `ShellSession` (`shell/session.py`), `PosixMarkerProtocol` (`shell/marker_protocol.py`), `ExpectStateMachine` (`shell/expect_engine.py`).
- `sync/` — `connection.py` (`SyncConnection`), `shell.py` (`SyncShellSession`), `pool.py` (`SyncConnectionPool` с `.files`, `.state`, `.net`, `.expect` и поддержкой sync/async функций в `apply()`) и `services.py` на базе `EventLoopPortal`, `SyncProxyMixin` и однострочных `ParamSpec`-дескрипторов.
- `pool/` — `connection_pool.py` (`ConnectionPool` с `.files`, `.state`, `.net`, `expect`, `_fan_out_list` / `_fan_out_dict`, батчевой раскаткой `batch_size` / `max_fail_ratio`, `select()`, `from_file(..., dry_run, auto_diagnostics)` и `use_cassette`), `services.py` (`PoolFileOperationsService`, `PoolStateManagementService`, `PoolNetworkOperationsService`), `session_pool.py` (`SSHSessionPool` с адаптивным авто-понижением лимитов и `resize()`) и `stream_mux.py` (`PoolStreamMultiplexer`).
- `orchestration/` — декларативная DAG-оркестрация задач (`Flow`, `SyncFlow`, `Task`, `@task`, `FlowContext`, `FlowReport`) с планировщиком (`scheduler.py`, `_step_engine.py`, `_fleet_runners.py`).
- `parsing/` — семантический парсинг вывода команд (`ParsingRegistry`, `BuiltinEngine`, `NativeJsonEngine`, `JCEngine`, `TTPEngine`, `TextFSMEngine`, `parse="auto"`).
- `security/` — глубокий разбор команд (`CommandASTParser`), классификатор рисков (`risk.py`, `_risk_rules.py`: `ActionRiskClassifier`, `ActionRiskTier`, `ActionRiskLevel`), менеджер HITL-согласований (`approval.py`, `_approval_store.py`, `models.py`: `ApprovalManager`, `HITLPolicy`, `ApprovalRequest`) и движок Policy-as-Code (`EmbeddedPolicyEngine`, `OPAPolicyEngine`, `PolicyGuardrailMiddleware`). Строгий однонаправленный DAG зависимостей: `core/ <- security/ <- mcp/`.
- `mock/` — сокетные и протокольные mock-серверы (`MockSSHServer`, `MockSFTPServer`, `MockTelnetServer`, `MockNetconfServer`, `MockRestconfServer`, `MockGnmiServer`, `MockQgaServer`, `MockPveServer`).
- `background/` — `BackgroundPool`, `BackgroundSession`, `BackgroundBackendStrategy` (`TmuxBackend`, `ScreenBackend`, `NohupBackend`, `WindowsJobBackend`), `LogPipeline`, `DiagnosticSession`: управление фоновыми задачами и диагностическими сессиями.
- `mcp/` — официальный встроенный сервер Model Context Protocol (`MCPServer`, `MCPHostRegistry`, `MCPSecurityPolicy`, SQLite-хранилище `storage.py`, HITL-адаптер каналов `hitl.py`, `MCPFlowRegistry`, `mask_uri_secrets`) поверх JSON-RPC 2.0 (`stdio` и Streamable HTTP).
- `cli/` — модульный CLI на базе `cyclopts` и `rich` (`app.py`, `renderers.py`, `cmd_exec.py`, `cmd_files.py`, `cmd_ops.py`, `cmd_bg.py`, `cmd_cassette.py`, `cmd_flow.py`, `cmd_mock.py`, `cmd_mcp.py` + `_mcp_config.py`, `_mcp_serve.py`, `_mcp_approvals.py`, `_mcp_admin.py`).
- `result.py` (`Result`, `PingResult`, `SyncResult`, `EnsureResult`, `NetResult`, `DiagnosticSummary`), `hooks.py`, `telemetry.py`, `pytest_plugin.py`, `_logging.py`, `exceptions.py`, `py.typed`.

## Точка входа и сервер документации (`main.py`)

- `main.py` — точка входа: без аргументов запускает CLI-демонстрацию, с флагом `--serve` (и опциональным `--rebuild`) собирает и раздаёт двуязычную HTML-документацию Sphinx (`docs/_build/html`) на `127.0.0.1:3000`.

## Структура тестов (`tests/`)

Unit-тесты (`tests/unit/`, 1 700+ тестов) сгруппированы строго по 12 доменным пакетам (зеркало `src/uniconn/`):
- `tests/unit/core/` — базовые абстракции (`Connection`, `SyncConnection`, `Result`, `ShellSession`, `ExpectStateMachine`, `PosixMarkerProtocol`, `wait_for_*`, `CircuitBreaker`, `RateLimiter`, `SecretResolver`, URI, конфиги, хуки, плагины, исключения, `structlog`-логирование, OpenTelemetry и `pytest_plugin`).
- `tests/unit/services/` — доменные сервисы (`FileOperationsService`, `checksum`, `atomic=True`, `sync_dir`, `write_template`, `FactCollector`, `diff_facts`, `StateManagementService`, туннели и системные примитивы `ensure_*`).
- `tests/unit/transports/` — тесты транспортов (`SSH`, `Telnet`, `Serial`, `Local`, `IPMI`, `Redfish`, `WinRM`, `QGA`, `PVE`, `NETCONF`, `RESTCONF`, `gNMI`, `Replay`/`Cassette`, `BaseTransport`), SFTP и модемы (`XMODEM`/`YMODEM`/`ZMODEM`).
- `tests/unit/pools/` — `ConnectionPool` (включая батчинг `batch_size`/`max_fail_ratio`, `BatchAbortedError` и `select()`), `SSHSessionPool` и провайдеры инвентаря.
- `tests/unit/background/` — `BackgroundPool`, `BackgroundSession`, стратегии (`tmux`, `screen`, `nohup`, `WindowsJob`), `LogPipeline`, `DiagnosticSession`, `BackgroundPoolConfig`, cleanup.
- `tests/unit/mcp/` — `MCPServer`, `MCPHostRegistry`, `MCPSecurityPolicy`, JSON-RPC 2.0 (`stdio`/batch/Streamable HTTP), MCP Tools & Resources и HITL-каналы.
- `tests/unit/security/` — `CommandASTParser`, `ActionRiskClassifier`, `ApprovalManager`, `EmbeddedPolicyEngine`, `OPAPolicyEngine`, SSRF/ReDoS-валидация и property-based fuzz-тесты (`-m fuzz`).
- `tests/unit/orchestration/` — DAG-оркестрация (`Flow`, `SyncFlow`, `Task`, `@task`, `BarrierFleet`, откат saga).
- `tests/unit/parsing/` — парсеры структурированного вывода (`BuiltinEngine`, `NativeJsonEngine`, `JCEngine`, `TTPEngine`, `TextFSMEngine`, Pydantic-модели).
- `tests/unit/mock/` — сокетные и протокольные mock-серверы (`MockSSHServer`, `MockSFTPServer`, `MockNetconfServer`, `MockRestconfServer`, `MockGnmiServer`, `MockQgaServer`, `MockPveServer`).
- `tests/unit/cli/` — CLI-команды (`cyclopts` + `rich`), `uniconn mcp`, фоновые `bg-*` команды и сервер предпросмотра документации (`main.py`).
- `tests/unit/architecture/` — архитектурные инварианты, чистота публичного API (`__all__`), паритет EN/RU документации и покрытие каталога `examples/`.
- `tests/integration/` — интеграционные тесты с реальными контейнерами и сервисами (Docker Compose).

## Архитектурные инварианты и правила тестирования для ИИ-агентов

Подробный навык тестирования и обеспечения стабильности описан в `.claude/skills/testing-and-stability/SKILL.md` и `.cursor/rules/testing-and-stability.mdc`, а принципы чистого и минималистичного проектирования (`ub-mode`) — в `.claude/skills/ub-mode/SKILL.md` и `.cursor/rules/ub-mode.mdc`.

1. **Прагматичный Async + Sync паритет без дублирования кода**: Пользовательские методы `Connection`, доменных сервисов (`.files`, `.state`, `.tunnels`), `ShellSession` и `ConnectionPool` отражаются в `Sync*`-классах декларативно через однострочные `ParamSpec`-дескрипторы (`sync_method`, `sync_context`, `sync_iter` в `core/bridge.py`) и динамический `SyncProxyMixin` без ручного копирования сигнатур и docstrings. Низкоуровневые async-примитивы (`CommandPipeline`, `OperationObserver`, `BackgroundPool`, `LogPipeline`, `PoolStreamMultiplexer`) остаются строго асинхронными.
2. **Экспорт API**: Все публичные классы и функции должны быть экспортированы в `src/uniconn/__init__.py` (`__all__`) и отражены в `llms.txt`.
3. **Экономия контекста (`FEATURES.md`)**: Файл `FEATURES.md` содержит полный каталог реализованных возможностей и архитектурных решений библиотеки. **Не нужно читать `FEATURES.md` в начале каждой задачи** (чтобы не засорять контекстное окно ИИ-агента) — используйте `llms.txt` для быстрого обзора API, а к `FEATURES.md` обращайтесь только тогда, когда нужно точечно сверить статус реализации конкретной возможности или дополнить список после нового этапа.
4. **Качество кода**: Ограничение длины строки — **120 символов** (`ruff`), типизация — `pyright` в режиме `standard` (0 ошибок).
5. **Обязательный запуск и написание тестов**:
   - После любых изменений кода обязательно запускайте `uv run pytest -m "not integration" -q --tb=short | tail -n 5` (для экономии контекстного окна выводится только итоговая сводка; при наличии упавших тестов используйте `uv run pytest -m "not integration" -q --tb=short --lf | tail -n 30`).
   - Каждая новая фича, метод, хук или исправление бага должны сопровождаться новыми unit-тестами в соответствующей поддиректории `tests/unit/<domain>/` для поддержания покрытия и стабильности проекта.
   - В `pytest` включено правило `error::RuntimeWarning`: не допускайте неожидаемых корутин (`coroutine was never awaited`). При мокировании `StreamWriter` синхронные методы (`write`, `close`) задавайте через `MagicMock()`, а не `AsyncMock()`.

## Команды разработки (uv)

```bash
# Установка всех зависимостей (включая транспорты, CLI и dev-зависимости)
uv sync

# Запуск unit-тестов с кратким выводом для экономии контекста (0 RuntimeWarning)
uv run pytest -m "not integration" -q --tb=short | tail -n 5

# Повторный запуск только упавших тестов с трейсбеком (при отладке)
uv run pytest -m "not integration" -q --tb=short --lf | tail -n 30

# Замер задержек и накладных расходов ядра (CommandPipeline, EventLoopPortal, DirectorySynchronizer)
uv run python -m benchmarks.overhead_bench --check-thresholds

# Линтинг (лимит строки 120 символов) и проверка типов
uv run ruff check src/ benchmarks/ examples/ tests/
uv run pyright

# Быстрый запуск задач разработки через poethepoet
uv run poe check      # Комплексная проверка: lint + typecheck + test-arch
uv run poe lint       # Проверка стиля и качества кода (ruff)
uv run poe typecheck  # Проверка статической типизации (pyright)
uv run poe bench      # Замер накладных расходов ядра (SLA)
uv run poe test       # Запуск всех unit-тестов
```

