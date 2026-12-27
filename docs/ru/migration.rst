Руководства по миграции (Ansible, Paramiko, Fabric, Netmiko)
==============================================================

**Язык:** :doc:`English </migration>` | **[ Русский ]**

Ниже приведены практические таблицы соответствий для переноса кода и сценариев с ``Paramiko``, ``Fabric``, ``Ansible`` и ``Netmiko / Scrapli / ncclient`` на ``uniconn``.

1. Миграция с Paramiko / AsyncSSH
---------------------------------

В ``uniconn`` один контекстный менеджер заменяет ручное управление ``SSHClient``, политиками ключей хоста, каналами ``exec_command`` и отдельным ``SFTPClient`` — со встроенными повторами и атомарными файловыми операциями:

.. list-table::
   :widths: 50 50
   :header-rows: 1

   * - Типичный код ``Paramiko``
     - Эквивалент в ``uniconn`` (Sync или Async)
   * - .. code-block:: python

          import os, paramiko

          client = paramiko.SSHClient()
          client.load_system_host_keys()
          client.connect(
              "10.0.0.10",
              username="admin",
              password=os.environ["SSH_PASS"],
              timeout=10,
          )
          stdin, stdout, stderr = client.exec_command("uptime")
          output = stdout.read().decode().strip()

          sftp = client.open_sftp()
          sftp.put("local.conf", "/etc/app.conf")
          sftp.chmod("/etc/app.conf", 0o600)
          sftp.close()
          client.close()
     - .. code-block:: python

          from uniconn import SyncConnection

          with SyncConnection.from_uri(
              "ssh://admin:env://SSH_PASS@10.0.0.10"
          ) as conn:
              output = conn.run("uptime").text
              conn.files.upload(
                  "local.conf",
                  "/etc/app.conf",
                  verify=True,
              )
              conn.files.chmod("/etc/app.conf", 0o600)

2. Миграция с Fabric
--------------------

.. list-table::
   :widths: 35 65
   :header-rows: 1

   * - Конструкция Fabric
     - Эквивалент в ``uniconn``
   * - ``from fabric import Connection``
     - ``from uniconn import SyncConnection`` (или асинхронный ``Connection``)
   * - ``c.run("uname -a", hide=True)``
     - ``c.run("uname -a")`` (вывод доступен в ``Result.text``)
   * - ``c.sudo("systemctl restart nginx")``
     - ``c.run("systemctl restart nginx", sudo=True)`` или ``c.state.ensure_service("nginx", state="restarted", sudo=True)``
   * - ``with c.cd("/var/www"), c.prefix("export ENV=prod"):``
     - ``with c.cd("/var/www"), c.env(ENV="prod"):``
   * - ``c.put("app.tar.gz", "/tmp/app.tar.gz")``
     - ``c.files.upload("app.tar.gz", "/tmp/app.tar.gz", verify=True)``
   * - ``SerialGroup(*hosts).run("deploy.sh")``
     - ``ConnectionPool(hosts, batch_size=2, max_fail_ratio=0.0).map("deploy.sh")``
   * - ``@task def deploy(c): ...``
     - ``@task def deploy(conn: Connection, ctx: FlowContext): ...`` с зависимостями ``depends_on`` и ``post``-хуками

3. Миграция с Ansible Playbooks
-------------------------------

.. list-table::
   :widths: 32 43 25
   :header-rows: 1

   * - Модуль / концепция Ansible
     - Python API ``uniconn``
     - Эквивалент CLI
   * - ``ansible.builtin.setup``
     - ``await conn.gather_facts()``
     - ``uniconn facts``
   * - ``ansible.builtin.apt`` / ``dnf`` / ``apk``
     - ``await conn.state.ensure_package("nginx", state="present")``
     - —
   * - ``ansible.builtin.service`` / ``systemd``
     - ``await conn.state.ensure_service("nginx", state="started", enabled=True)``
     - ``uniconn ensure-unit``
   * - ``ansible.builtin.copy`` / ``file``
     - ``await conn.state.ensure_file("/etc/app.conf", content=..., mode=0o644, atomic=True)``
     - ``uniconn upload``
   * - ``ansible.builtin.template``
     - ``await conn.files.write_template("/etc/app.conf", "app.j2", context={...})``
     - ``uniconn template``
   * - ``ansible.builtin.lineinfile``
     - ``await conn.state.ensure_line("/etc/ssh/sshd_config", "PermitRootLogin no", regex=r"^PermitRootLogin")``
     - —
   * - ``ansible.builtin.user``
     - ``await conn.state.ensure_user("deploy", uid=1050, groups=["docker"])``
     - ``uniconn ensure-user``
   * - ``ansible.posix.authorized_key``
     - ``await conn.state.ensure_authorized_key("deploy", "ssh-ed25519 AAAA...")``
     - ``uniconn ensure-authorized-key``
   * - ``ansible.posix.sysctl``
     - ``await conn.state.ensure_sysctl("net.ipv4.ip_forward", 1)``
     - ``uniconn ensure-sysctl``
   * - ``ansible.posix.synchronize``
     - ``await conn.files.sync_dir("./dist", "/var/www", delete=True, checksum_check=True)``
     - ``uniconn sync``
   * - ``ansible.builtin.wait_for``
     - ``await conn.wait_for_port(5432)`` / ``await conn.wait_for_path("/tmp/ready")``
     - ``uniconn wait-for port``
   * - ``ansible.windows.win_service`` / ``win_regedit``
     - ``await conn.state.ensure_windows_service(...)`` / ``ensure_registry_key(...)``
     - —
   * - ``handlers:`` + ``notify:``
     - ``ensure_file(..., notify=("reload", fn))`` + ``conn.state.batch_notifications()``
     - ``Flow(batch_notifications=True)``
   * - ``serial: 2`` + ``max_fail_percentage: 0``
     - ``ConnectionPool(..., batch_size=2, max_fail_ratio=0.0)``
     - ``uniconn run-multi --batch-size 2``
   * - ``--check --diff``
     - ``Connection.from_uri(..., dry_run=True)``
     - ``--dry-run``
   * - Mitogen (Zero-Fork Python)
     - ``await conn.run_python(callable, *args)`` (< 2 мс)
     - —

4. Миграция с Netmiko / Scrapli / ncclient
------------------------------------------

.. list-table::
   :widths: 45 55
   :header-rows: 1

   * - Паттерн Netmiko / Scrapli / ncclient
     - Паттерн ``uniconn``
   * - ``net_connect.send_command("show ip int brief", use_textfsm=True)``
     - ``(await conn.run("show ip int brief", parse="textfsm:cisco_ios_show_ip_interface_brief")).parsed``
   * - ``net_connect.send_command_timing(...)``
     - ``await conn.expect("copy running-config startup-config", patterns={r"Destination filename": "\n"})``
   * - ``ncclient.manager.connect(host=..., port=830, device_params={'name': 'junos'})``
     - ``Connection.from_uri("netconf://admin:env://PASS@rtr:830?vendor=junos")``
   * - Ручной ``lock("candidate")`` -> ``edit_config`` -> ``validate`` -> ``commit``
     - ``await conn.state.ensure_yang("/interfaces", data={...}, validate=True)``
   * - Пользовательские gNMI protobuf-заглушки
     - ``Connection.from_uri("gnmi://admin:env://PASS@leaf-01:9339?origin=openconfig")`` с ``conn.net.get()`` / ``conn.net.subscribe()``
