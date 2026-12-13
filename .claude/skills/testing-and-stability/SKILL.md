---
name: testing-and-stability
description: Обязательные правила запуска тестов, написания новых unit-тестов для покрытия, предотвращения утечек корутин (RuntimeWarning) и проверки качества кода (ruff 120 chars + pyright) в проекте uniconn. Используйте при любых изменениях кода в src/ или tests/.
---

# Навык: Тестирование и стабильность проекта `uniconn`

Этот навык определяет обязательный рабочий процесс верификации и написания тестов при разработке `uniconn`.

## 1. Золотые правила тестирования

1. **Никаких изменений без запуска тестов**: После любого изменения в `src/uniconn/` или `tests/` агент **обязан** выполнить полный прогон unit-тестов с кратким выводом для экономии контекста:
   ```bash
   uv run pytest -m "not integration" -q --tb=short | tail -n 5
   ```
   При обнаружении ошибок для детального просмотра упавших тестов запускайте:
   ```bash
   uv run pytest -m "not integration" -q --tb=short --lf | tail -n 30
   ```
2. **Каждая новая фича или багфикс требует новых тестов**:
   - Размещайте новые тесты строго по доменным пакетам внутри `tests/unit/` (зеркало `src/uniconn/`). Запрещены версионные, этапные и аудиторные имена файлов, классов и методов (`test_v0*_features.py`, `test_stage*.py`, `test_phase*.py`, `test_audit*.py`, `TestReview*`, `test_aud*`, `TestSec*`):
     - `tests/unit/core/` — `Connection`, `SyncConnection`, `Result`, `ShellSession`, `wait_for_*`, `CircuitBreaker`, `RateLimiter`, `SecretResolver`, URI/конфиги, `structlog`-логирование и хуки.
     - `tests/unit/services/` — `FileOperationsService`, `checksum`, `sync_dir`, `write_template`, `FactCollector`, `StateManagementService`, туннели и примитивы `ensure_*`.
     - `tests/unit/transports/` — `SSH`, `Telnet`, `Serial`, `Local`, `IPMI`, `Redfish`, `WinRM`, `QGA`, `PVE`, `NETCONF`, `RESTCONF`, `gNMI`, `Replay`/`Cassette`, SFTP и модемы.
     - `tests/unit/pools/` — `ConnectionPool` (включая батчинг и `select()`), `SSHSessionPool`, провайдеры инвентаря.
     - `tests/unit/background/` — `BackgroundPool`, `BackgroundSession`, `LogPipeline`, `DiagnosticSession`, cleanup.
     - `tests/unit/mcp/` — `MCPServer`, `MCPHostRegistry`, `MCPSecurityPolicy`, Streamable HTTP и HITL-каналы.
     - `tests/unit/security/` — `CommandASTParser`, `ActionRiskClassifier`, `ApprovalManager`, Policy Engine, SSRF/ReDoS и fuzz-тесты (`-m fuzz`).
     - `tests/unit/orchestration/` — `Flow`, `SyncFlow`, `@task`, `BarrierFleet`, откат saga.
     - `tests/unit/parsing/` — `BuiltinEngine`, `NativeJsonEngine`, `JCEngine`, `TTPEngine`, `TextFSMEngine`, Pydantic-модели.
     - `tests/unit/mock/` — in-memory и сокетные mock-серверы (`SSH`, `SFTP`, `NETCONF`, `RESTCONF`, `gNMI`, `QGA`, `PVE`).
     - `tests/unit/cli/` — команды CLI (`cyclopts` + `rich`), `uniconn mcp`, `bg-*` и `main.py`.
     - `tests/unit/architecture/` — архитектурные инварианты, публичный контракт API и покрытие `examples/`.
   - При добавлении метода/контекстного менеджера в `Connection` необходимо добавить unit-тесты как для асинхронного `Connection`, так и для синхронного `SyncConnection`.
   - Покрывайте не только «счастливый путь» (happy path), но и граничные случаи: ошибки сети/таймауты, `dry_run=True`, `sensitive=True` (проверка отсутствия утечки секретов в `repr`, `to_dict()` и логах).
3. **Нулевая терпимость к `RuntimeWarning` (утечкам корутин)**:
   - В `pyproject.toml` установлено правило `filterwarnings = ["error::RuntimeWarning"]`. Любая неожиданная корутина (`coroutine '...' was never awaited`) приводит к падению тестов.
   - **Правило мокирования потоков (`StreamWriter`, `serial_asyncio`, `telnetlib3`)**:
     Если объект `writer` создаётся через `AsyncMock()`, его **синхронные** методы (`writer.write`, `writer.close`) обязательно нужно явно переопределять через `MagicMock()`:
     ```python
     writer = mocker.AsyncMock()
     writer.write = MagicMock()       # write() — синхронный метод!
     writer.drain = mocker.AsyncMock() # drain() — асинхронный метод!
     writer.close = MagicMock()       # close() — синхронный метод!
     writer.wait_closed = mocker.AsyncMock()
     ```
   - При раннем выходе из синхронных обёрток (например, `SyncConnection._run_coro` при `self._closed == True`) переданная корутина должна явно закрываться через `coro.close()`.

## 2. Чек-лист перед завершением задачи

Перед тем как сообщить пользователю о готовности задачи, выполните последовательно:

```bash
# 1. Прогон всех unit-тестов с выводом последних строк для экономии контекста (0 failed, 0 RuntimeWarning)
uv run pytest -m "not integration" -q --tb=short | tail -n 5

# 2. Проверка стиля и докстрингов (лимит длины строки — 120 символов)
uv run ruff check src/ benchmarks/ examples/ tests/

# 3. Статическая проверка типов (pyright standard mode — 0 errors)
uv run pyright
```
