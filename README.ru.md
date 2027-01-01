# uniconn

**Универсальный Async/Sync движок и CLI для автоматизации инфраструктуры на Python**

[![Version](https://img.shields.io/badge/version-v0.26.1-blue.svg)](FEATURES.md)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Type Checker: Pyright](https://img.shields.io/badge/type%20checking-pyright-brightgreen.svg)](https://github.com/microsoft/pyright)
[![Tests](https://img.shields.io/badge/tests-1%2C600%2B-brightgreen.svg)](tests/)
[![Cold Import](https://img.shields.io/badge/import-~11ms-brightgreen.svg)](benchmarks/overhead_bench.py)
[![Poe Tasks](https://img.shields.io/badge/tasks-poethepoet-blueviolet.svg)](https://github.com/nat-n/poethepoet)

---

### Язык: **[English](README.md)** &nbsp;|&nbsp; **[ Русский ]** &nbsp;

**📚 Документация:** **[Быстрый старт](docs/ru/quickstart.rst)** · **[Транспорты (13)](docs/ru/transports.rst)** · **[Архитектура](docs/ru/architecture.rst)** · **[Кулинарная книга](docs/ru/cookbook.rst)** · **[CLI, MCP и Policy (EN)](docs/cli_and_mcp.rst)** · **[Все разделы ↓](#-полная-двуязычная-документация-docsru-и-docs)**  
**🤖 AI / Агенты:** **[llms.txt](llms.txt)** (компактный справочник API) · **[AGENTS.md](AGENTS.md)** (руководство по архитектуре) · **[FEATURES.md](FEATURES.md)** (каталог возможностей и changelog)

---

`uniconn` устраняет необходимость в разрозненном инфраструктурном коде, предоставляя единый отказоустойчивый фасад `Connection` и встроенный **MCP-сервер (`uniconn mcp`)** для выполнения команд, дельта-синхронизации файлов, идемпотентного управления состоянием, DAG-оркестрации задач и аппаратной диагностики поверх **SSH, WinRM, QEMU Guest Agent (QGA), Proxmox VE, NETCONF/RESTCONF/gNMI, Serial/UART, IPMI, Redfish BMC, Telnet и Local** — со **100% паритетом Async + Sync** и минимумом шаблонного кода.

<p align="center">
  <img src="./docs/assets/terminal_demo.svg" alt="uniconn interactive terminal demo" width="100%" />
</p>

**Содержание:** [Быстрый старт](#-быстрый-старт-за-5-строк) · [Почему uniconn?](#-почему-uniconn) · [Установка](#-установка) · [Транспорты и URI](#-поддерживаемые-транспорты-и-схемы-uri) · [Практические сценарии](#-практические-сценарии-и-боевые-примеры) · [MCP-сервер](#12-официальный-mcp-сервер-для-ai-агентов-uniconn-mcp) · [CLI](#-модульный-cli) · [Локальный запуск и разработка](#-локальный-запуск-и-разработка) · [Документация](#-полная-двуязычная-документация-docsru-и-docs) · [Примеры](#-каталог-готовых-сценариев-examples) · [Сообщество](#-сообщество-и-разработка)

---

## ⚡ Быстрый старт за 5 строк

### 🚀 Асинхронное использование (`Connection`)

Внутри `async def`-функции (Python 3.11+) — выполнение команд, автопарсинг вывода, атомарная запись файлов и запуск системных служб через `sudo`:

```python
from uniconn import Connection

async with Connection.from_uri("ssh://admin:env://SSH_PASS@node-01") as conn:
    disks = (await conn.run("df -h", parse="auto")).parsed
    await conn.files.write_file("/etc/app.conf", "port = 8080\n", atomic=True)
    await conn.state.ensure_service("nginx", state="started", enabled=True, sudo=True)
```

### ⏱️ Синхронное использование (`SyncConnection`)

Без ручного управления `asyncio.run()` для скриптов, утилит и синхронных тестовых сценариев:

```python
from uniconn import SyncConnection

with SyncConnection.from_uri("local://") as conn:
    print(conn.run(["uname", "-s"]).text)
    print("ОС:", conn.gather_facts().os_family)
```

---

## 💡 Почему uniconn?

Современная инфраструктура разнородна: серверы Linux работают рядом с узлами Windows, виртуальные машины KVM/Proxmox управляются через каналы гостевых агентов, сетевое оборудование использует NETCONF/RESTCONF/gNMI, а серверы bare-metal требуют удалённого управления через BMC или перепрошивки загрузчиков по Serial/UART.

Традиционно командам приходится комбинировать зоопарк несовместимых библиотек: `AsyncSSH` или `Paramiko` для SSH, `pywinrm` для Windows, `ncclient` или `Scrapli` для сетевых устройств, `Pyinfra` или тяжеловесный `Ansible` для конфигурации, `pyserial` для плат и `Testinfra` для проверок.

`uniconn` объединяет все эти задачи в **единый легковесный движок с субмиллисекундным оверхедом ядра** и ленивым импортом PEP 562:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                       ПОЛЬЗОВАТЕЛЬСКИЙ КОД / CLI / MCP-СЕРВЕР (AI)                     │
│       Async API: Connection / ConnectionPool / Flow / ShellSession / MCPServer         │
│       Sync API:  SyncConnection / SyncConnectionPool / SyncFlow (через EventLoopPortal)│
└───────────────────────────────────────────┬────────────────────────────────────────────┘
                                            │
                  ┌─────────────────────────▼──────────────────────────┐
                  │               ДОМЕННЫЕ СЕРВИСЫ ЯДРА                │
                  │  • conn.files / conn.path (SFTP, дельта-синхр, хеш)│
                  │  • conn.state (Идемпотентность, unified diff)      │
                  │  • conn.net (NETCONF, RESTCONF, gNMI, YANG diff)   │
                  │  • conn.gather_facts / diff_facts / диагностика    │
                  │  • conn.run_python (Zero-Fork RPC без форков)      │
                  └─────────────────────────┬──────────────────────────┘
                                            │
                  ┌─────────────────────────▼──────────────────────────┐
                  │             КОНВЕЙЕР ОТКАЗОУСТОЙЧИВОСТИ            │
                  │  [Context] ──► [Policy/AST*] ──► [HITL*]           │
                  │  ──► [Hooks] ──► [DryRun] ──► [Observability/OTel] │
                  │  ──► [AutoDiagnostic] ──► [Sudo]                   │
                  │  ──► [CircuitBreaker] ──► [RateLimiter] ──► [Retry]│
                  │  ──► [Транспорт / Кассеты*]                        │
                  └─────────────────────────┬──────────────────────────┘
                                            │
┌───────────────────────────────────────────▼────────────────────────────────────────────┐
│                    ПОДКЛЮЧАЕМЫЕ ТРАНСПОРТЫ (ПРОТОКОЛЫ ISP)                             │
├───────────┬───────────┬───────────┬────────────┬───────────┬────────────┬──────────────┤
│  ssh://   │  winrm:// │  qga://   │ netconf:// │  uart://  │ redfish:// │  replay://   │
│  telnet://│  wsman:// │  pve://   │ restconf://│  serial://│   ipmi://  │  local://    │
│           │           │ qemu-ga://│   gnmi://  │           │            │              │
└───────────┴───────────┴───────────┴────────────┴───────────┴────────────┴──────────────┘
```
*`*` Опциональные middleware и прокси-слои: подключаются при включении Policy-as-Code, HITL или Replay-кассет.*

### 📊 Сравнительная матрица возможностей

| Возможность | `uniconn` | `Ansible` | `Fabric` | `Pyinfra` | `Nornir` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Основная парадигма** | **Python SDK** | YAML Playbooks | SSH / CLI Runner | Python Deploy | Network SDK |
| **Async + Sync паритет** | **✅ Высокоуровневый фасад** | ❌ Process (fork) | ❌ Только Sync | ❌ Sync (`gevent`) | ❌ Sync-раннер (threads) |
| **Транспорты / коннекторы** | **✅ 13 (16 URI-схем)** | ⚠️ Плагины (`network_cli`, WinRM) | ⚠️ SSH (`+ Invoke local`) | ⚠️ SSH / Local / Docker (`+ плагины`) | ⚠️ Плагины (SSH / Telnet / NETCONF / API) |
| **Идемпотентный стейт (`ensure_*`)** | **✅ Встроено** | ✅ YAML-модули | ❌ Нет | ✅ Python ops | ❌ Нет |
| **DAG-оркестрация задач (`@task`)** | **✅ Встроено** | ⚠️ Playbooks / role deps | ❌ Нет | ⚠️ Lock-step | ⚠️ Раннеры |
| **Zero-Fork RPC (`run_python`)** | **✅ ~0.2 мс (warm)** | ⚠️ Плагин Mitogen | ❌ Нет | ❌ Только локально | ❌ Нет |
| **Автопарсинг вывода** | **✅ Built-in + extras** | ⚠️ Фильтры / плагины | ❌ Нет | ❌ Нет | ⚠️ Плагины (NAPALM / TextFSM) |
| **Аппаратные BMC и UART** | **✅ Через extras** | ⚠️ Коллекции (Redfish / IPMI) | ❌ Нет | ❌ Нет | ⚠️ Через плагины (Serial) |
| **Офлайн кассеты (Cassettes)** | **✅ Встроено** | ❌ Нет (`Molecule` для VM/Docker) | ❌ Нет | ❌ Нет | ❌ Нет |
| **MCP-сервер для AI-агентов** | **✅ Встроено** | ⚠️ Отдельно (AAP / DevTools MCP) | ❌ Нет | ❌ Нет | ❌ Нет |
| **Отказоустойчивость (CircuitBreaker)** | **✅ Встроено** | ⚠️ `retries` / `max_fail_percentage` | ❌ Нет | ❌ Нет | ❌ Нет |
| **Холодный старт (`import`)** | **⚡ ~11 мс** | *Не замерялось* | *Не замерялось* | *Не замерялось* | *Не замерялось* |
| **Накладные расходы диспетчеризации** | **⚡ < 0.05 мс** | *N/A (out-of-proc)* | *Не замерялось* | *Не замерялось* | *Не замерялось* |

> 📊 *Показатели `uniconn` получены воспроизводимым бенчмарком (`uv run python -m benchmarks.overhead_bench --check-thresholds` / `--cold-import` / `benchmarks/extended_bench.py` на Windows Python 3.13: холодный импорт P95 **11.25 мс**, `CommandPipeline` avg **8.4 µs**, `EventLoopPortal` avg **29.5 µs**, прогретый `run_python` **0.17 мс/вызов**). Низкоуровневые примитивы `uniconn` (`CommandPipeline`, `OperationObserver`, `BackgroundPool`, `LogPipeline`, `PoolStreamMultiplexer`) остаются строго асинхронными. Цифры для остальных инструментов намеренно не приводятся, так как в репозитории нет кросс-инструментального бенчмарка.*

---

## 📦 Установка

Базовая легковесная установка (SSH/SFTP, Local, QGA, Replay-транспорт, пайплайн отказоустойчивости и структурированные логи — с ленивым стартом ~11 мс):

```bash
# Через uv (рекомендуется):
uv add uniconn

# Через pip:
pip install uniconn
```

### Дополнительные компоненты (Extras)

Установка всех дополнительных транспортов, сетевых и виртуализационных драйверов, BMC-контроллеров, протоколов Serial-модемов, модулей безопасности и CLI одной командой:

```bash
uv add "uniconn[all]"
```

Или точечно:

| Extra | Команда | Назначение |
| :--- | :--- | :--- |
| **CLI** | `uv add "uniconn[cli]"` | Полнофункциональный CLI (`cyclopts`, `rich`) |
| **WinRM** | `uv add "uniconn[winrm]"` | Windows Remote Management (`pywinrm`) |
| **BMC** | `uv add "uniconn[bmc]"` | IPMI (`pyghmi`) и Redfish HTTP/2 (`niquests`) |
| **Proxmox VE** | `uv add "uniconn[pve]"` | API Proxmox VE и гостевой агент QEMU (`niquests`) |
| **NETCONF** | `uv add "uniconn[netconf]"` | Удобный алиас (`asyncssh` уже включён в базовые зависимости ядра) |
| **RESTCONF** | `uv add "uniconn[restconf]"` | HTTP/2-клиент RESTCONF (`niquests`) |
| **gNMI** | `uv add "uniconn[gnmi]"` | gNMI HTTP/2 gRPC телеметрия и конфигурация (`jh2` / `h2`) |
| **Serial** | `uv add "uniconn[serial]"` | Serial/UART консоль (`pyserial-asyncio`; протоколы X/Y/ZMODEM реализованы на чистом Python) |
| **Telnet** | `uv add "uniconn[telnet]"` | Telnet транспорт (`telnetlib3`) |
| **Templates** | `uv add "uniconn[templates]"` | Шаблонизатор Jinja2 для `write_template()` |
| **Parsing** | `uv add "uniconn[parsing]"` | Семантические парсеры (`jc`, `ttp`, `textfsm`, `ntc-templates`) |
| **Telemetry** | `uv add "uniconn[otel]"` | Трассировка OpenTelemetry |
| **Security** | `uv add "uniconn[security]"` | AST-разбор Bash (`tree-sitter`, `tree-sitter-bash`; без extra работает встроенный POSIX/PowerShell fallback) |
| **MCP HTTP** | `uv add "uniconn[mcp-http]"` | Streamable HTTP/SSE MCP-сервер, OAuth 2.1 / OIDC JWKS, mTLS (X.509/SPIFFE, RFC 8705) и Multi-Tenant (`starlette`, `uvicorn`, `pyjwt`, `cryptography`) |
| **Архивы (7z)** | `uv add "uniconn[archive]"` | Поддержка 7z-архивов для `DiagnosticSession` (`py7zr`) |

---

## 🌐 Поддерживаемые транспорты и схемы URI

Каждый транспорт описывается стандартизированным URI с авторазрешением секретов:

| Транспорт | Схема URI | Пример использования |
| :--- | :--- | :--- |
| **SSH** | `ssh://` | `ssh://admin:env://SSH_PASS@node-01:22?key_file=/path/id_ed25519&proxy=bastion&keepalive=30` |
| **NETCONF** | `netconf://` | `netconf://admin:env://NET_PASS@router-01:830?vendor=junos&version=1.1` |
| **RESTCONF** | `restconf://` | `restconf://admin:env://NET_PASS@router-01/restconf?verify_tls=false&format=json` |
| **gNMI** | `gnmi://` | `gnmi://admin:env://NET_PASS@spine-01:9339?encoding=json_ietf&origin=openconfig` |
| **Windows Remote** | `winrm://`, `wsman://` | `winrm://Administrator:env://WIN_PASS@win-server:5986?ssl=true&shell=ps&transport=ntlm` |
| **QEMU Guest Agent** | `qga://`, `qemu-ga://` | `qga://root@kvm-host-01/vm-prod-01?backend=virsh` или `qga:///var/run/qemu/vm1.sock` |
| **Proxmox VE** | `pve://` | `pve://root@pam!uniconn:env://PVE_SECRET@pve-host:8006/105?node=pve1&verify_ssl=false&chunk_size=49152` |
| **Redfish BMC** | `redfish://` | `redfish://admin:env://BMC_PASS@bmc.local?verify_ssl=false&system_id=1&sse_uri=...` |
| **IPMI BMC** | `ipmi://` | `ipmi://admin:env://IPMI_PASS@bmc.local:623?reuse_session=true` (`power status`, `sensors`, `sel list`, `boot device`) |
| **Serial / UART** | `serial://`, `uart://` | `uart:///dev/ttyUSB0:115200?parity=N&stopbits=1` или `uart://COM3?vid=10c4&pid=ea60` |
| **Telnet** | `telnet://` | `telnet://admin:env://TELNET_PASS@switch.local:23?term_type=vt100` |
| **Replay (Кассеты)** | `replay://` | `replay://node-01?cassette=tests/cassettes/node.yaml&mode=none` |
| **Local** | `local://` | `local://?timeout=30&rate_limit=50` (или `Connection.local()`) |

> 🔒 **Динамические ссылки на секреты**: Пароли, токены sudo и пути к ключам поддерживают синтаксис `env://VAR_NAME[?default=fallback]` и `file:///path/to/secret[?default=fallback]`. Отсутствие обязательного секрета вызывает `ConfigurationError` до попытки сетевого подключения.

---

## 🛠️ Практические сценарии и боевые примеры

### 1. Декларативная DAG-оркестрация, Saga-откат и защита от дрейфа (`uniconn.orchestration`)

Построение графов зависимостей задач с предусловиями (`depends_on`), гарантированной очисткой (`post`), предикатами выполнения (`when`), Saga-откатом (`compensate`), барьерной волновой раскаткой (`mode="barrier"`) и проверкой плана `Plan → Diff → Apply` (`FleetChangePlan` / `StateDriftError`):

```python
import shlex
from uniconn import Connection, ConnectionPool
from uniconn.orchestration import Flow, FlowContext, task

@task(name="check_environment", tags=["preflight"])
async def check_environment(conn: Connection, ctx: FlowContext):
    facts = await conn.gather_facts()
    ctx.host_set(conn, "os_family", facts.os_family)
    return await conn.run("uname -a")

@task(name="cleanup_artifacts", always_run=True)
async def cleanup_artifacts(conn: Connection):
    await conn.files.remove_file("/tmp/release.tar.gz")

@task(
    name="deploy_application",
    depends_on=[check_environment],
    post=[cleanup_artifacts],
    when=lambda conn, ctx: ctx.host_get(conn, "os_family") == "Linux",
    retries=2,
    retry_delay=1.0,
    compensate=lambda conn, ctx: (  # Обратный Saga-откат при сбое
        conn.run(f"mv -f {shlex.quote(ctx.outputs['deploy_application'].backup_path)} /etc/app.conf")
        if ctx.outputs.get("deploy_application") and ctx.outputs["deploy_application"].backup_path
        else None
    ),
    on_failure=lambda conn, ctx: conn.run("journalctl -u app -n 50"),
)
async def deploy_application(conn: Connection):
    return await conn.state.ensure_file(
        "/etc/app.conf",
        content="PORT=8080\nWORKERS=4\n",
        mode=0o644,
        backup=True,
        atomic=True,
        notify=("reload_app", lambda c: c.state.ensure_service("app", state="reloaded", sudo=True)),
    )

# Раскатка графа волнами по 2 узла с Saga-откатом и дедупликацией перезапусков
flow = Flow(
    name="production_release",
    tasks=[deploy_application],  # Автоматически подтягивает check_environment и cleanup_artifacts
    mode="barrier",              # Все хосты завершают волну текущей задачи до перехода к следующей
    batch_size=2,                # Волна из двух хостов
    max_fail_ratio=0.0,          # Остановка роллаута при ошибке
    rollback_on_failure=True,    # Откат выполненных задач в обратном топологическом порядке при сбое
    batch_notifications=True,    # Запуск 'reload_app' строго ОДИН РАЗ на хост в конце всего графа
)

async with ConnectionPool.from_file("fleet.yaml", group="prod") as pool:
    # Plan -> Diff -> Apply (выбросит StateDriftError, если состояние изменилось до применения)
    plan = await flow.plan(pool, vars={"release": "v2.5.0"})
    if plan.has_drift:
        print(plan.to_diff())
    report = await pool.run_flow(
        flow, vars={"release": "v2.5.0"}, expected_plan=plan, strict_plan=True
    )
    report.raise_for_status()
```

> 💡 Для разовых операций без `Flow` используйте `async with conn.state.plan() as plan:` и `async with conn.state.apply_plan(plan, strict=True):` напрямую на соединении или пуле.

---

### 2. Удалённый Python RPC без форков (`conn.run_python`)

Выполнение произвольных Python-функций напрямую внутри постоянного фонового Python-воркера через двунаправленный pipe (в стиле Mitogen). Устраняет оверхед шелла SSH, задержки заливки скриптов и потери времени на fork процессов:

```python
import os
from uniconn import Connection

async with Connection.from_uri("ssh://admin@remote-node") as conn:
    # 1. Выполнение анонимной lambda прямо на удалённом хосте (задержка < 2 мс)
    kernel_release = await conn.run_python(lambda: os.uname().release)
    print("Ядро удалённого хоста:", kernel_release)

    # 2. Выполнение параметризованной функции с импортом сторонних библиотек на удалённой стороне
    def inspect_system(threshold_pct: float) -> dict:
        import psutil
        cpu_usage = psutil.cpu_percent(interval=0.1)
        return {
            "cpu_percent": cpu_usage,
            "is_stressed": cpu_usage > threshold_pct,
            "memory_free_gb": psutil.virtual_memory().available / (1024 ** 3),
        }

    stats = await conn.run_python(inspect_system, 85.0, sudo=False, timeout=15.0)
    print("Отчёт по нагрузке:", stats["cpu_percent"], stats["is_stressed"])
```

---

### 3. Аппаратное управление bare-metal серверами (Redfish HTTP/2 и IPMI)

Управление серверными стойками через контроллеры BMC по протоколам DMTF Redfish HTTP/2 (на базе `niquests`) и IPMI:

```python
from uniconn import Connection

# 1. Redfish BMC: чтение сенсоров, здоровья узла и управление питанием
async with Connection.from_uri("redfish://admin:env://BMC_PASS@192.168.1.100?verify_ssl=false") as bmc:
    power_res = await bmc.run("power status")
    print("Питание сервера:", power_res.text)  # "On"

    # Опрос датчиков температур и вентиляторов
    thermal = await bmc.run("sensors")
    print(thermal.text)

    # Холодная перезагрузка bare-metal хоста и поток событий Redfish EventService SSE
    await bmc.run("power cycle")
    async for ev in bmc.stream("events", max_events=5):
        print("Событие BMC:", ev)

# 2. IPMI BMC: низкоуровневые raw-команды netfn и переключение порядка загрузки
async with Connection.from_uri("ipmi://admin:env://IPMI_PASS@192.168.1.100:623") as ipmi:
    # Однократная сетевая загрузка PXE для автоматической установки ОС
    await ipmi.run("boot pxe once")
    await ipmi.run("power reset")
```

---

### 4. Управление Serial/UART и перепрошивка микроконтроллеров (X/Y/ZMODEM)

Прямая работа с COM-портами и адаптерами `/dev/ttyUSB0` для сетевого оборудования, встраиваемых систем и IoT:

```python
from uniconn import Connection

async with Connection.from_uri("uart:///dev/ttyUSB0:115200?parity=N&stopbits=1") as board:
    # 1. Аппаратный сброс платы кратковременным импульсом DTR/RTS
    await board.transport.pulse_dtr_rts(dtr=False, rts=True, duration=0.1)

    # 2. Отправка сигнала BREAK для перехвата загрузки U-Boot / ROMMON
    board.transport.send_break(duration=0.25)

    # 3. Передача файла прошивки в ОЗУ по протоколу YMODEM
    bytes_sent = await board.files.upload_ymodem(
        "build/u-boot-custom.bin",
        trigger_command="loady 0x82000000\r",
        progress_callback=lambda current, total: print(f"Прошивка: {current}/{total} байт"),
    )
    print(f"Прошивка завершена: {bytes_sent} байт передано")

    # 4. Потоковый вывод консоли UART в реальном времени
    async for line in board.stream():
        print("[UART]:", line)
        if "Kernel panic" in line:
            break
```

---

### 5. Сессии Stateful PTY Shell и автоматизация диалогов `expect`

Сохранение состояния сессии (директория `cd`, переменные `export`, размер терминала) и декларативный автомат ответов на интерактивные запросы:

```python
from uniconn import Connection

async with Connection.from_uri("ssh://admin@node-01") as conn:
    # 1. Stateful PTY Shell: директория и окружение сохраняются между вызовами
    async with await conn.open_shell(term_type="xterm-256color", term_size=(120, 40)) as shell:
        await shell.execute("cd /var/log/nginx && export LOG_LEVEL=debug")
        res = await shell.execute("pwd && echo $LOG_LEVEL")
        assert "/var/log/nginx" in res.text
        assert "debug" in res.text

    # 2. Декларативный Expect: интерактивная смена пароля с маскированием в логах
    await conn.expect(
        "passwd deployer",
        patterns={
            r"New password:": "SecureP@ssw0rd!123",
            r"Retype new password:": "SecureP@ssw0rd!123",
        },
        final_prompt=r"password updated successfully",
        sensitive=True,  # Пароли автоматически скрываются в логах, спанах OTel и ошибках
    )
```

---

### 6. Оркестрация кластера и волновой роллаут (`ConnectionPool`)

Выкатка изменений на сотни серверов с ограничением параллелизма, предохранителями `CircuitBreaker` и автоматической остановкой при превышении порога ошибок:

```python
import asyncio
from uniconn import ConnectionPool, BatchAbortedError

async def deploy_fleet():
    hosts = ["ssh://admin@web-01", "ssh://admin@web-02", "ssh://admin@web-03", "ssh://admin@web-04"]

    async with ConnectionPool(hosts, max_concurrent=10, batch_size=2, max_fail_ratio=0.0) as pool:
        # 1. Канареечная проверка на подмножестве хостов (переиспользует открытые сессии)
        canary = pool.select(["web-01"])
        assert all(r.alive for r in (await canary.ping()).values())

        # 2. Волновая раскатка с прерыванием при сбое (выбрасывает BatchAbortedError)
        try:
            await pool.files.sync_dir("./dist", "/var/www/app", delete=True)
            await pool.state.ensure_service("nginx", state="restarted", sudo=True)
        except BatchAbortedError as err:
            print(f"Роллаут остановлен на волне {err.batch_index}: {err}")

        # 3. Поиск дрейфа фактов между узлами кластера
        drift = await pool.diff_facts()
        if drift.has_drift:
            print("Обнаружен дрейф конфигураций:", drift.mismatches)

asyncio.run(deploy_fleet())
```

---

### 7. Объектно-ориентированная файловая система (`conn.path` и `conn.files`)

Работа с удалёнными файлами в стиле `pathlib.Path` без лишних сетевых запросов:

```python
# Навигация по удалённой ФС в стиле Pathlib
log_dir = conn.path("/var/log/nginx")
if await log_dir.exists():
    async for log_file in log_dir.glob("*.log"):
        st = await log_file.stat()  # Метаданные предзагружены во время glob, 0 лишних RTT
        print(log_file.name, st.st_size)

# Высокопроизводительная дельта-синхронизация директорий (альтернатива rsync)
sync_res = await conn.files.sync_dir(
    "./build",
    "/var/www/app",
    delete=True,
    checksum_check=True,
    exclude=["*.pyc", ".git"],
)
```

---

### 8. Детерминированное контрактное тестирование (`use_cassette` и плагин Pytest)

Запись реальных сессий инфраструктуры (команды, SFTP, потоки, PTY-сессии) в YAML-кассеты с автоматическим маскированием секретов и воспроизведение в тестах CI без сетевого доступа:

```python
import pytest
from uniconn import Connection

# В наборе тестов:
@pytest.mark.uniconn_cassette(mode="once")
async def test_server_provisioning():
    # Автоматически оборачивается в ReplayTransport при наличии кассеты
    async with Connection.from_uri("ssh://admin@production-host") as conn:
        res = await conn.run("hostname")
        assert res.ok
        assert res.text == "prod-web-01"
```

---

### 9. Сетевая автоматизация YANG и телеметрия (`conn.net` и `ensure_yang`)

Единый интерфейс управления сетевыми устройствами поверх `netconf://`, `restconf://` и `gnmi://` с транзакциями, идемпотентным diff YANG-состояния и потоковой телеметрией:

```python
from uniconn import Connection

# Транзакция candidate + идемпотентная конфигурация YANG через NETCONF / RESTCONF
async with Connection.from_uri("netconf://admin:env://NET_PASS@router-01:830") as nc:
    await nc.state.ensure_yang("/system", data={"hostname": "core-edge-01"}, validate=True)

# Транзакционное редактирование + стриминг телеметрии через RESTCONF (SSE) или gNMI (HTTP/2 gRPC)
async with Connection.from_uri("gnmi://admin:env://NET_PASS@spine-01:9339") as gnmi:
    async with gnmi.net.transaction(datastore="candidate"):
        await gnmi.net.edit({"config": {"hostname": "spine-01"}}, path="/system", operation="merge")
    async for sample in gnmi.net.subscribe(["/interfaces/interface[name=Ethernet1/1]/state/counters"], mode="sample"):
        print(sample.path, sample.values)
        break
```

---

### 10. Удалённое управление Windows (`winrm://` и Windows State)

Настройка серверов Windows поверх WinRM / WS-Management через идемпотентные примитивы SCM, реестра и ServerManager/DISM:

```python
from uniconn import Connection

uri = "winrm://Administrator:env://WIN_PASS@win-srv-01:5986?ssl=true&transport=ntlm&shell=ps"
async with Connection.from_uri(uri) as win:
    svc = await win.state.ensure_windows_service("W32Time", state="started", startup_type="automatic")
    reg = await win.state.ensure_registry_key(
        path=r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        name="NoAutoUpdate",
        value=1,
        type="DWORD",
    )
    feat = await win.state.ensure_windows_feature("Web-Server", include_management_tools=True)
    print(svc.changed, reg.diff, feat.reboot_required)
```

---

### 11. Автодиагностика сбоев и SSH-туннели (`diagnose=True` и `conn.tunnels`)

Автоматическое обогащение упавших команд структурированной причиной сбоя (`DiagnosticSummary`) и проброс локальных/удалённых TCP-портов через SSH:

```python
from uniconn import Connection

async with Connection.from_uri("ssh://admin@node-01") as conn:
    # 1. Контекст самодиагностики при ненулевом коде возврата
    res = await conn.run("systemctl restart nginx", sudo=True, diagnose=True)
    if not res.ok and res.diagnostic:
        print(res.diagnostic.category, res.diagnostic.root_cause_hint)
        print("Рекомендации:", res.diagnostic.suggested_actions)

    # 2. Локальный SSH-туннель к внутреннему сервису на удалённом хосте
    async with conn.tunnels.forward_local_port(remote_host="127.0.0.1", remote_port=5432) as local_port:
        print(f"PostgreSQL доступен локально на 127.0.0.1:{local_port}")
```

*(Длительную потоковую диагностику и фоновые задачи смотрите в [stress_test_diagnostics.py](examples/stress_test_diagnostics.py) и [screen_monitoring.py](examples/screen_monitoring.py).)*

---

### 12. Официальный MCP-сервер для AI-агентов (`uniconn mcp`)

Безопасно подключайте ваш инфраструктурный инвентарь к ИИ-агентам и IDE (**Claude Desktop, Cursor, Windsurf, Cline**) по протоколу **Model Context Protocol (MCP, JSON-RPC 2.0 поверх `stdio` или Streamable HTTP/SSE через `uniconn[cli,mcp-http]`)** без внешних MCP SDK-зависимостей.

По умолчанию `uniconn mcp` запускается в **безопасном режиме (Safe Mode by Default)**:

- Модификация файлов (`uniconn_write_file`) и привилегированное выполнение (`sudo=True`) отключены по умолчанию.
- Деструктивные команды (`rm -rf /`, `mkfs`, `shutdown` и др.) блокируются на уровне конвейера через `blocklist_hook`, с опциональным Tree-sitter AST Policy-as-Code (`uniconn[cli,security]`) и HITL-подтверждениями.
- Пароли, токены и секреты из `SecretResolver` (`env://`, `file://`) скрываются как в URI (`mask_uri_secrets`), так и в потоках вывода (`SecretMaskingFilter`).
- Мультихостовые операции (`uniconn_ping`, `uniconn_diff_facts`, `uniconn_checksum`) выполняются конкурентно через `asyncio.gather` с изоляцией сбоев отдельных узлов.

```bash
# Запуск MCP-сервера поверх JSON-RPC 2.0 (stdio) в безопасном режиме чтения
uvx --from "uniconn[cli]" uniconn mcp --inventory hosts.yaml

# Запуск с белым списком команд, разрешением записи и JSONL-аудитом
uniconn mcp --inventory hosts.yaml --group web --allow-write --allowlist "df,uptime,systemctl status" --audit-log ./mcp-audit.jsonl

# Генерация готового JSON-блока mcpServers для Claude Desktop / Cursor
uniconn mcp --inventory hosts.yaml --group web --max-read-bytes 131072 --print-config

# Удалённый Streamable HTTP/SSE с OAuth 2.1/OIDC + mTLS + изоляцией тенантов (нужен uniconn[cli,mcp-http])
# Прямой mTLS под Uvicorn требует trusted reverse proxy (--trusted-proxy-cidrs)
uniconn mcp --transport http --bind 0.0.0.0 --port 8443 --mcp-path /mcp \
  --auth-mode both \
  --oidc-issuer https://idp.example.com \
  --oidc-audience https://mcp.example.com/mcp \
  --tls-cert server.crt --tls-key server.key --tls-client-ca ca.pem \
  --trusted-proxy-cidrs 10.0.0.0/8 \
  --tenant-inventory acme=acme.yaml,globex=globex.yaml \
  --state-db ~/.uniconn/state.db \
  --checkpoint-secret "$UNICONN_CHECKPOINT_SECRET"
```

Управление политиками и ожидающими HITL-согласованиями доступно через `uniconn policy parse|eval` и `uniconn approval list|show|approve|reject`.

Пример конфигурации `mcp.json` / `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "uniconn": {
      "command": "uvx",
      "args": [
        "--from",
        "uniconn[cli]",
        "uniconn",
        "mcp",
        "--inventory",
        "/etc/uniconn/hosts.yaml",
        "--audit-log",
        "/var/log/uniconn-mcp-audit.jsonl"
      ]
    }
  }
}
```

#### Доступные инструменты (MCP Tools) и ресурсы (MCP Resources)

| Инструмент / Ресурс | Описание | Политика безопасности |
| :--- | :--- | :--- |
| `uniconn_list_hosts` | Список хостов и групп реестра с замаскированными URI и активной политикой безопасности. | Read-only (секреты скрыты) |
| `uniconn_ping` | Конкурентная проверка доступности и замер RTT по списку хостов. | Read-only (изоляция ошибок узлов) |
| `uniconn_run` | Выполнение команды с семантическим автопарсингом вывода в JSON (`parse="auto"` / `true`). | `blocklist_hook` / `allowlist_hook`; `sudo` требует `--allow-sudo` |
| `uniconn_gather_facts` | Сбор системных фактов (`HostFacts`: ОС, ядро, CPU, RAM, диски, сеть, аптайм). | Read-only |
| `uniconn_diff_facts` | Конкурентный сбор и сравнение фактов между хостами/группой для поиска дрейфа (`has_drift`). | Read-only |
| `uniconn_read_file` | Чтение текстового файла с ограничением размера (`max_bytes`) и маскированием секретов. | Read-only (лимит `--max-read-bytes`) |
| `uniconn_stat_path` | Проверка существования, размера, прав доступа и времени модификации пути. | Read-only |
| `uniconn_checksum` | Конкурентный расчёт хеша (`sha256`, `sha1`, `md5`) файла на одном или нескольких хостах. | Read-only |
| `uniconn_write_file` | Запись содержимого в файл на целевом хосте (по умолчанию атомарно `atomic=True`). | **Требует `--allow-write`** |
| `uniconn_evaluate_policy` | Dry-run AST-декомпозиция команды и проверка Policy-as-Code (`ALLOW`, `REQUIRE_APPROVAL`, `DENY`). | Read-only (без запуска) |
| `uniconn_propose_action` | Оценка уровня риска (`SAFE`/`MUTATING`/`DESTRUCTIVE`/`FORBIDDEN`) и создание запроса HITL-аппрува. | Двухфазный HITL-аппрув |
| `uniconn_check_approval` | Проверка статуса конкретного `approval_id` или просмотр активных запросов HITL. | Read-only |
| `uniconn_wait_approval` | Асинхронное ожидание решения оператора (approve/reject) по `approval_id` с таймаутом. | Read-only (с таймаутом) |
| `uniconn_list_flows` | Список зарегистрированных DAG-флоу, экспортированных в MCP, со схемами и оценкой риска. | Read-only |
| `uniconn_inspect_flow` | Детальный план DAG-флоу в ASCII, топологические волны, JSON Schema параметров и HITL-риск. | Read-only |
| `uniconn_run_flow` | Запуск зарегистрированного DAG-флоу по хостам/группе с HITL-аппрувом и чекпоинтами. | Политика + HITL-аппрув |
| `uniconn_resume_flow` | Возобновление прерванного DAG-флоу по `run_id` или подписанному `checkpoint_token`. | Политика + подпись чекпоинта |
| `uniconn://inventory/hosts` | Статический ресурс с манифестом хостов, групп и параметров безопасности. | Read-only |
| `uniconn://approvals/pending` | Статический ресурс с активными запросами HITL-согласования, ожидающими решения оператора. | Read-only |
| `uniconn://flows` | Статический ресурс с зарегистрированными DAG-флоу и возобновляемыми чекпоинтами. | Read-only |
| `uniconn://security/guardrails` | Статический ресурс с конфигурацией Policy-as-Code, пресетами, окнами обслуживания и AST-настройками. | Read-only |
| `uniconn://hosts/{host}/facts` | Шаблон ресурса (Resource Template) для чтения актуальных `HostFacts` хоста в JSON. | Read-only |

#### Программное использование `MCPServer` в Python

Вы также можете встраивать `MCPServer` напрямую в собственные агентные пайплайны (включая пакетные JSON-RPC 2.0 запросы):

```python
from uniconn.mcp import MCPHostRegistry, MCPSecurityPolicy, MCPServer

policy = MCPSecurityPolicy(allow_write=False, allowlist=("echo", "df", "uptime"))
registry = MCPHostRegistry.from_sources(inventory="hosts.yaml", policy=policy)
server = MCPServer(registry=registry)

response = await server.handle_message({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
        "name": "uniconn_run",
        "arguments": {"target": "web-01", "command": "df -h", "parse": "auto"},
    },
})
```

---

## 📚 Локальный сервер документации (Sphinx)

Соберите и откройте полную двуязычную HTML-документацию Sphinx локально на порту `3000` (или запустите быструю консольную демонстрацию без флагов):

```bash
# Сборка HTML-документации Sphinx (при необходимости) и запуск сервера на http://127.0.0.1:3000
python main.py --serve

# Быстрая локальная CLI-демонстрация
python main.py
```

---

## 📖 Полная двуязычная документация (`docs/ru/` и `docs/`)

Все руководства пользователя, архитектурные схемы, справочники инвентаря и матрицы отладки доступны на русском ([`docs/ru/`](docs/ru/)) и английском ([`docs/`](docs/)) языках:

| Руководство (На русском) | Guide (English) | Описание содержимого |
| :--- | :--- | :--- |
| **[Обзор и шпаргалка (`docs/ru/index.rst`)](docs/ru/index.rst)** | **[Overview & Cheat Sheet](docs/index.rst)** | Таблица «Задача → Решение» за 10 секунд и навигация по инженерным ролям |
| **[Быстрый старт за 5 мин (`docs/ru/quickstart.rst`)](docs/ru/quickstart.rst)** | **[5-Minute Quickstart](docs/quickstart.rst)** | Установка `extras` (`uniconn[all]`, `[winrm]`, `[bmc]`), запуск без внешних серверов, выбор Async / Sync / CLI |
| **[Архитектура ядра и пайплайн (`docs/ru/architecture.rst`)](docs/ru/architecture.rst)** | **[Core Architecture & Pipeline](docs/architecture.rst)** | Конвейер `CommandPipeline`, строгий порядок 11 мидлварей, `EventLoopPortal`, `RemotePythonWorker` и протоколы ISP |
| **[Схемы инвентаря и URI (`docs/ru/inventory_and_uris.rst`)](docs/ru/inventory_and_uris.rst)** | **[Inventory & URI Reference](docs/inventory_and_uris.rst)** | Полный справочник YAML/TOML/JSON инвентарей, правила слияния `defaults`/`groups`, секреты `env://` / `file://` и опции 13 транспортов |
| **[Кулинарная книга (`docs/ru/cookbook.rst`)](docs/ru/cookbook.rst)** | **[Step-by-Step Cookbook](docs/cookbook.rst)** | Рецепты: автопарсинг, Zero-Fork RPC (`run_python`), `RemotePath`, `ensure_*`, `Flow`, NETCONF/YANG, BMC/UART и кассеты |
| **[Отладка и исключения (`docs/ru/troubleshooting.rst`)](docs/ru/troubleshooting.rst)** | **[Debugging & Troubleshooting](docs/troubleshooting.rst)** | Полное дерево `UniconnError`, автодиагностика `diagnose=True`, отладочные логи и матрица «Симптом → Решение» |
| **[Гайд по миграции (EN)](docs/migration.rst)** | **[Migration Guides](docs/migration.rst)** | Таблицы перехода «Было → Стало» с **Ansible**, **Paramiko**, **Fabric** и **Netmiko / Scrapli** |
| **[Обзор 13 транспортов (`docs/ru/transports.rst`)](docs/ru/transports.rst)** | **[Transports Overview](docs/transports.rst)** | Краткая сводка по всем 13 транспортам (16 URI-схем) и динамическим секретам |
| **[CLI, MCP и Безопасность (EN)](docs/cli_and_mcp.rst)** | **[CLI, MCP & Security](docs/cli_and_mcp.rst)** | Команды CLI, MCP-сервер для ИИ-агентов, HITL-подтверждения и AST Policy-as-Code |
| **[API Reference (EN)](docs/api.rst)** | **[API Reference](docs/api.rst)** | Полный справочник классов, методов и исключений библиотеки |
| **[Каталог примеров (`docs/ru/examples.rst`)](docs/ru/examples.rst)** | **[Runnable Examples Hub](docs/examples.rst)** | Sphinx-страницы со всеми самодостаточными скриптами из `examples/` |

---

## 🧪 Каталог готовых сценариев (`examples/`)

Каждый скрипт в [`examples/`](examples/) самодостаточен и автоматически прогоняется в тестовом наборе CI (`uv run python examples/<script>.py`):

| Сценарий | Ключевые возможности API | Готовый скрипт |
| :--- | :--- | :--- |
| **Базовый старт (Async и Sync)** | `Connection.from_uri`, `SyncConnection`, `SecretResolver`, `run`, `stream`, `copy` | [examples/basic_usage.py](examples/basic_usage.py) |
| **Инвентарь и эргономика `Result`** | `from_file`, хелперы `Result`, группы `ConnectionPool` | [examples/ergonomics_and_inventory.py](examples/ergonomics_and_inventory.py) |
| **Файловые операции и дельта-синхронизация** | `conn.files.write_file(atomic=True)`, `checksum`, `sync_dir`, `write_template` | [examples/file_transfer.py](examples/file_transfer.py) |
| **Интерактивный PTY Shell и `expect`** | `conn.open_shell`, `shell.execute`, `conn.expect`, `SyncShellSession` | [examples/interactive_shell.py](examples/interactive_shell.py) |
| **Проверки доступности и ожидания** | `ping`, `is_alive`, `wait_for_connection`, `wait_for_port`, `wait_for_path` | [examples/health_check.py](examples/health_check.py) |
| **Параллелизм и волновой роллаут** | `ConnectionPool.map`, `batch_size`, `max_fail_ratio`, `select`, `pool.stream` | [examples/parallel_execution.py](examples/parallel_execution.py) |
| **Идемпотентный стейт и поиск дрейфа** | `conn.state.ensure_*`, `gather_facts`, `diff_facts`, `diagnostic_session` | [examples/provisioning_and_facts.py](examples/provisioning_and_facts.py) |
| **Отказоустойчивость, пулы и SSH-туннели** | `CircuitBreaker`, `RateLimiter`, `SSHSessionPool`, `conn.tunnels` | [examples/resilience_rollout_and_waiters.py](examples/resilience_rollout_and_waiters.py) |
| **Windows (WinRM и State Provisioning)** | `winrm://`, `wsman://`, `ensure_windows_service`, `ensure_registry_key`, `ensure_windows_feature` | [examples/windows_winrm_management.py](examples/windows_winrm_management.py) |
| **QEMU Guest Agent (`qga://`)** | `MockQgaServer`, `backend=tcp` (`127.0.0.1:port`), Named Pipe, UNIX-сокет, `gather_facts` | [examples/qemu_guest_agent.py](examples/qemu_guest_agent.py) |
| **Сетевая автоматизация YANG и телеметрия** | `netconf://`, `restconf://` (SSE), `gnmi://` (HTTP/2 gRPC `jh2`), `conn.net`, `ensure_yang` | [examples/network_yang_telemetry.py](examples/network_yang_telemetry.py) |
| **Bare-Metal BMC (Redfish и IPMI)** | `redfish://`, `ipmi://`, питание, сенсоры, `VirtualMedia`, `SecureBoot`, `raw`, кассеты | [examples/bmc_management.py](examples/bmc_management.py) |
| **Serial / UART и прошивка по XMODEM** | `serial://`, `uart://`, Windows `io_backend=threaded`, `pulse_dtr_rts`, `send_break`, `upload_xmodem` | [examples/serial_uart_hardware.py](examples/serial_uart_hardware.py) |
| **Мониторинг фоновых процессов** | `BackgroundPool.from_file`, автовыбор `tmux`/`screen`/`nohup`, стриминг логов | [examples/screen_monitoring.py](examples/screen_monitoring.py) · [YAML](examples/screen_pool_config.yaml) |
| **Нагрузочная диагностика NVMe / ОЗУ** | `diagnostic_session`, `fsync_realtime=True`, `facts_diff` до/после, `.tar.gz` | [examples/stress_test_diagnostics.py](examples/stress_test_diagnostics.py) · [YAML](examples/stress_test_diagnostics.yaml) |
| **Реактивный Watchdog логов (SCT / BBU)** | `PatternTriggerHandler`, `LogWatchRule`, детектор тихого зависания потоков | [examples/reactive_log_watchdog_sct.py](examples/reactive_log_watchdog_sct.py) · [YAML](examples/telecom_bs_sct_diagnostics.yaml) |
| **Хуки безопасности и OpenTelemetry** | `allowlist_hook`, `blocklist_hook`, `audit_log_hook`, `otel_tracing_hook`, `dry_run` | [examples/security_and_hooks.py](examples/security_and_hooks.py) |
| **Структурированное логирование и метрики** | `configure_logging(fmt="json")`, `log_context`, `metrics_collector_hook` | [examples/structured_logging_telemetry.py](examples/structured_logging_telemetry.py) |
| **Офлайн контрактное тестирование (кассеты)** | `conn.use_cassette`, `pool.use_cassette`, `cassette.diff`, плагин pytest | [examples/contract_testing_cassettes.py](examples/contract_testing_cassettes.py) |
| **Написание собственного транспорта** | Наследование от `BaseTransport`, реализация `run`/`stream`/`ping`, entry-points | [examples/custom_transport.py](examples/custom_transport.py) |

---

## 🛠️ Модульный CLI

`uniconn` предоставляет эргономичный CLI на базе `cyclopts` и `rich`:

```bash
# Выполнение команд с правами sudo и выводом в JSON
uniconn run "ssh://user@host" "systemctl status nginx" --sudo --format json

# Волновой роллаут по инвентарю
uniconn run-multi --inventory fleet.yaml --group web -c "nginx -t" --batch-size 2 --max-fail-ratio 0.0

# Проверка доступности и задержки (ping)
uniconn ping "ssh://node-01" "winrm://win-01" "redfish://bmc-01"

# Примитивы ожидания (доступность хоста, открытие TCP-порта, regex в файле)
uniconn wait-for connection "ssh://node-01" --timeout 120
uniconn wait-for port 5432 "ssh://node-01" --state open --check-from remote
uniconn wait-for path /var/run/app.pid "ssh://node-01" --regex "READY"

# Проверка контрольных сумм и дельта-синхронизация
uniconn checksum /etc/app.conf "ssh://node-01" "ssh://node-02" --algorithm sha256
uniconn sync ./dist /var/www/app --inventory fleet.yaml --group web --delete --checksum

# Идемпотентные команды с предпросмотром diff
uniconn ensure-user deploy "ssh://node-01" --uid 1050 --groups docker,sudo --sudo
uniconn ensure-unit myapp.service "ssh://node-01" --file ./myapp.service --state started --enabled

# Запись и детерминированное воспроизведение кассет
uniconn record "ssh://user@host" -c ./cassettes/node.yaml --sanitize-ip -- uptime
uniconn replay ./cassettes/node.yaml -- uptime
uniconn cassette diff ./cassettes/v1.yaml ./cassettes/v2.yaml --fail-on-diff

# Потоковая диагностика, watch-правила, форвардинг и архивация
uniconn diag "ssh://root@node-01" --cmd "fru=ipmitool fru" --stream "dmesg=dmesg -w" \
  --mode auto --watch-rule kernel_panic --archive-format tar.gz --sha256 --duration 120

# Декларативная DAG-оркестрация задач (Plan -> Diff -> Apply)
uniconn flow list deploy.py
uniconn flow inspect deploy.py:deploy_flow --format tree
uniconn flow plan deploy.py:deploy_flow -i fleet.yaml -g prod --check-drift --out plan.json --format diff
uniconn flow run deploy.py:deploy_flow -i fleet.yaml -g prod --plan plan.json --strict-plan --mode barrier --batch-size 2

# AST Policy-as-Code и управление HITL-согласованиями
uniconn policy parse "sudo find /var/tmp -exec rm -rf {} \;" --format panel
uniconn policy eval "systemctl restart postgresql" --host prod-db-01 --env prod --role operator --sudo --preset prod-guard
uniconn approval list --status PENDING --state-db ~/.uniconn/state.db
uniconn approval approve appr_123456789abc --by operator --reason "Verified rollout"

# Фоновые сессии (tmux / screen / nohup)
uniconn bg-run "ssh://node-01" -c "stress-ng --cpu 4" --backend auto --instances 1
uniconn bg-status "ssh://node-01" --format table
uniconn bg-logs "ssh://node-01" --session-id SESSION_ID --follow
uniconn bg-kill "ssh://node-01" --session-id SESSION_ID

# Локальный сокетный mock-сервер для офлайн-тестирования
uniconn mock-server ./cassettes/node.yaml --type ssh --host 127.0.0.1 --port 2222 --strict

# Запуск официального MCP-сервера для AI-агентов (JSON-RPC 2.0 stdio)
uniconn mcp --inventory fleet.yaml --allowlist "df,uptime,systemctl status,journalctl"
```

> Дополнительные встроенные команды: `facts`, `tail`, `bmc`, `template`, `exec-script`, `expect`, `serial-ports`, `ensure-authorized-key`, `ensure-sysctl` и `cassette info|sanitize|verify`.

---

## 💻 Локальный запуск и разработка

Попробовать `uniconn` без внешних серверов можно через `local://`, `uniconn mock-server` или любой скрипт из `examples/`. Основные команды разработки основаны на `uv` и `poethepoet`:

```bash
uv sync                 # Установка всех зависимостей и optional extras
uv run poe test         # Запуск unit-тестов
uv run poe check        # Линтинг (ruff) + проверка типов (pyright) + архитектурные тесты
uv run poe bench        # Замер накладных расходов ядра (SLA)
uv run poe docs-check   # Строгая сборка Sphinx-документации (-W)
```

---

## 🤝 Сообщество и разработка

Мы стремимся к созданию открытой, дружелюбной и безопасной экосистемы:

- **[Руководство контрибьютора (CONTRIBUTING.md)](CONTRIBUTING.md)**: Настройка среды (`uv`, `poe`), стандарты кода, архитектурные инварианты и правила Pull Request.
- **[Кодекс поведения (CODE_OF_CONDUCT.md)](CODE_OF_CONDUCT.md)**: Наши обязательства и стандарты на базе Contributor Covenant v2.1.
- **[Политика безопасности (SECURITY.md)](SECURITY.md)**: Регламент ответственного раскрытия уязвимостей и сроки реагирования.

---

## 📄 Лицензия

Библиотека `uniconn` распространяется под лицензией **MIT**. Подробности в файле [LICENSE](LICENSE).
