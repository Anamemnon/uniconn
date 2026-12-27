CLI, MCP-сервер, HITL-подтверждения и Policy Guardrails
=======================================================

**Язык:** :doc:`English </cli_and_mcp>` | **[ Русский ]**

``uniconn`` включает модульный CLI на базе ``cyclopts`` и ``rich``, встроенный сервер Model Context Protocol (MCP) поверх JSON-RPC 2.0 (``stdio`` и Streamable HTTP), криптографические процессы подтверждения человеком (HITL) и движок Policy-as-Code на базе AST-разбора команд.

1. Справочник модульного CLI (``uniconn``)
------------------------------------------

Выполнение команд, ожидания и волновая раскатка
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   # Выполнение команды с sudo и выводом в JSON
   uniconn run "ssh://admin@node-01" "systemctl status nginx" --sudo --format json

   # Волновая раскатка по группе инвентаря с автоостановкой при сбое
   uniconn run-multi --inventory fleet.yaml --group web -c "nginx -t" --batch-size 2 --max-fail-ratio 0.0

   # Конкурентная проверка задержки по разнородным транспортам
   uniconn ping "ssh://node-01" "winrm://win-01" "redfish://bmc-01"

   # Примитивы ожидания (подключение, TCP-порт, файл/regex)
   uniconn wait-for connection "ssh://node-01" --timeout 120
   uniconn wait-for port 5432 "ssh://node-01" --state open --check-from remote
   uniconn wait-for path /var/run/app.pid "ssh://node-01" --regex "READY"

Файлы, целостность и идемпотентный провижининг
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   # Контроль SHA-256 и дельта-синхронизация директорий
   uniconn checksum /etc/app.conf "ssh://node-01" "ssh://node-02" --algorithm sha256
   uniconn sync ./dist /var/www/app --inventory fleet.yaml --group web --delete --checksum --archive auto

   # Идемпотентная настройка с предпросмотром diff (--dry-run)
   uniconn ensure-user deploy "ssh://node-01" --uid 1050 --groups docker,sudo --sudo
   uniconn ensure-authorized-key deploy "ssh-ed25519 AAAA..." "ssh://node-01" --sudo
   uniconn ensure-unit myapp.service "ssh://node-01" --file ./myapp.service --state started --enabled
   uniconn ensure-sysctl net.ipv4.ip_forward 1 "ssh://node-01" --dry-run

Декларативные DAG-потоки (``uniconn flow``)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   # Просмотр и инспекция графа задач (загрузка .py выполняет Python-код локально)
   uniconn flow list deploy_flows.py
   uniconn flow inspect deploy_flows.py:prod_deploy --format tree

   # Запуск в барьерном режиме с передачей переменных
   uniconn flow run deploy_flows.py:prod_deploy "ssh://web-01" "ssh://web-02" \
       --mode barrier --batch-size 2 --var version=1.4.2 --var port=9090

Кассеты контрактного тестирования и Mock-серверы
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   # Запись живой сессии с санитизацией IP и секретов
   uniconn record "ssh://admin@node-01" -c ./cassettes/node.yaml --sanitize-ip -- uptime

   # Офлайн-воспроизведение и сравнение кассет
   uniconn replay ./cassettes/node.yaml -- uptime
   uniconn cassette diff ./cassettes/baseline.yaml ./cassettes/candidate.yaml --fail-on-diff

   # Локальный Mock-сервер с передачей пароля через переменную окружения
   uniconn mock-server ./cassettes/node.yaml --user ops --password-env MOCK_SSH_PASS

Диагностика серверов и потоковый сбор логов (``uniconn diag``)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   uniconn diag "ssh://root@node-01" \
       --cmd "fru=ipmitool fru" \
       --cmd "dmi=dmidecode -t 7" \
       --stream "dmesg=dmesg -w" \
       --forward-to "ssh://ops@backup-01" \
       --archive-format tar.gz --sha256 \
       --name-template "%Y-%m-%d %H-%M-%S_{name}.log"

2. Официальный MCP-сервер для ИИ-агентов (``uniconn mcp``)
----------------------------------------------------------

Подключайте инвентарь к ИИ-агентам и IDE (**Claude Desktop, Cursor, Windsurf, Cline**) по протоколу **Model Context Protocol**.

- Изменение файлов и ``sudo=True`` отключены по умолчанию, пока не указаны ``--allow-write`` / ``--allow-sudo``.
- Деструктивные команды (``rm -rf /``, ``mkfs``, ``shutdown``) блокируются хуками конвейера и AST-анализом.
- Секреты из ``SecretResolver`` автоматически маскируются в URI и выводах команд.
- Потоки ``Flow`` с ``expose_as_tool=True`` автоматически экспортируются как типизированные MCP-инструменты ``flow_<name>``.

.. code-block:: bash

   uniconn mcp --inventory hosts.yaml --policy-preset prod-guard --audit-log ./mcp-audit.jsonl
   uniconn mcp --inventory hosts.yaml --flows deploy_flows.py --hitl --allow-write
   uniconn mcp --inventory hosts.yaml --group web --print-config

3. HITL-подтверждения (``uniconn approval``)
--------------------------------------------

.. code-block:: bash

   uniconn approval list --status PENDING
   uniconn approval show appr_9f8e7d6c5b4a
   uniconn approval approve appr_9f8e7d6c5b4a --by sre_lead --reason "Окно обслуживания"
   uniconn approval reject appr_9f8e7d6c5b4a --by sre_lead --reason "Период заморозки"

4. AST-верификация и Policy-as-Code (``uniconn.security``)
----------------------------------------------------------

``CommandASTParser`` рекурсивно раскрывает обёртки (``sudo``, ``env``, ``nohup``, ``timeout``, ``nice``, ``xargs``, ``find -exec``, ``sh -c``, ``bash -c``, ``python -c``, ``ssh``), обнаруживает обфускацию (``base64 -d | sh``, ``eval``, динамические ``$(...)``) и интегрируется с ``EmbeddedPolicyEngine`` и ``OPAPolicyEngine``.

.. code-block:: bash

   uniconn policy parse "echo cm0gLXJmIC8= | base64 -d | sh"
   uniconn policy eval "systemctl restart postgresql" \
       --host prod-db-01 --env prod --role operator --sudo --preset prod-guard

См. также :doc:`/examples/security_telemetry`.

Программное использование из Python
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: python

   import asyncio

   from uniconn.security import (
       CommandASTParser,
       PolicyGuardrailConfig,
       build_auth_context,
       create_policy_engine,
   )

   async def main() -> None:
       ast = CommandASTParser.parse("sudo find /var/tmp -exec rm -rf {} \\;")
       assert "rm" in ast.verbs

       engine = create_policy_engine(PolicyGuardrailConfig(enabled=True, preset="prod-guard"))
       ctx = build_auth_context(
           agent_id="ops-bot",
           role="operator",
           host_name="prod-db-01",
           environment="prod",
           is_production=True,
           tool_name="uniconn_run",
           command="systemctl restart postgresql",
           ast=CommandASTParser.parse("systemctl restart postgresql"),
           sudo=True,
       )
       result = await engine.evaluate(ctx)
       print(result.decision.value, result.reasons)  # REQUIRE_APPROVAL

   asyncio.run(main())
