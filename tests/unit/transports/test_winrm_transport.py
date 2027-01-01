# tests/unit/transports/test_winrm_transport.py
"""Комплексные unit-тесты для WinRM / PowerShell Remoting (winrm:// и wsman://)."""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from uniconn import (
    AuthenticationError,
    Connection,
    ConnectionConfig,
    ConnectionError,
    FileTransferError,
    TimeoutError,
    URIParser,
    WinRMTransport,
)
from uniconn.background import (
    BackgroundCleanupManager,
    BackgroundLogCollector,
    BackgroundSession,
    WindowsJobBackend,
    resolve_backend,
)
from uniconn.plugins._loader import TransportLoader
from uniconn.transports._winrm import (
    build_powershell_encoded_command,
    clean_clixml_stderr,
)
from uniconn.transports.base import FileCapableTransport, supports_capability


def _decode_ps_script_from_args(args: list[str] | None) -> str:
    """Декодировать UTF-16LE Base64 скрипт из аргументов powershell -EncodedCommand."""
    assert args is not None
    idx = args.index("-EncodedCommand")
    b64 = args[idx + 1]
    return base64.b64decode(b64).decode("utf-16-le")


class FakeWinRMProtocol:
    """Фейковый pywinrm Protocol для детерминированного тестирования в памяти."""

    def __init__(self, **kwargs: object) -> None:
        self.init_kwargs = kwargs
        self.operation_timeout_sec = kwargs.get("operation_timeout_sec", 20)
        self.read_timeout_sec = kwargs.get("read_timeout_sec", 30)
        self.opened_shells: list[dict[str, object]] = []
        self.closed_shells: list[str] = []
        self.commands: list[tuple[str, str, list[str]]] = []
        self.cleaned_commands: list[tuple[str, str]] = []
        self.fs_files: dict[str, bytes] = {}
        self.fs_dirs: set[str] = {"C:\\", "C:\\Temp", "C:\\App"}
        self.custom_handler = None
        self.fail_open_shell: Exception | None = None

    def open_shell(self, **kwargs: object) -> str:
        if self.fail_open_shell is not None:
            raise self.fail_open_shell
        shell_id = f"shell-{len(self.opened_shells) + 1}"
        self.opened_shells.append({"id": shell_id, **kwargs})
        return shell_id

    def close_shell(self, shell_id: str) -> None:
        self.closed_shells.append(shell_id)

    def run_command(
        self,
        shell_id: str,
        command: str,
        arguments: list[str] | tuple[str, ...] = (),
    ) -> str:
        args_list = list(arguments)
        self.commands.append((shell_id, command, args_list))
        return f"cmd-{len(self.commands)}"

    def cleanup_command(self, shell_id: str, command_id: str) -> None:
        self.cleaned_commands.append((shell_id, command_id))

    def get_command_output(self, shell_id: str, command_id: str) -> tuple[bytes, bytes, int]:
        idx = int(command_id.split("-")[1]) - 1
        _, command, args = self.commands[idx]
        if self.custom_handler is not None:
            return self.custom_handler(command, args)
        if command.lower() == "powershell" and "-EncodedCommand" in args:
            ps_script = _decode_ps_script_from_args(args)
            return self._handle_ps_script(ps_script)
        return f"cmd:{command} {' '.join(args)}".encode(), b"", 0

    def _norm(self, path: str) -> str:
        p = path.replace("/", "\\")
        if len(p) > 3 and p.endswith("\\"):
            p = p.rstrip("\\")
        return p

    def _handle_ps_script(self, script: str) -> tuple[bytes, bytes, int]:
        # Test-Path (exists)
        if "if (Test-Path -LiteralPath " in script and "exit 0 } else { exit 1 }" in script:
            target = script.split("Test-Path -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            exists = norm in self.fs_files or norm in self.fs_dirs
            return b"", b"", (0 if exists else 1)

        # stat
        if "$item = Get-Item -LiteralPath '" in script and "ConvertTo-Json -Compress" in script:
            target = script.split("Get-Item -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            if norm in self.fs_dirs:
                payload = {
                    "size": 0,
                    "is_dir": True,
                    "is_file": False,
                    "is_symlink": False,
                    "mtime": 1700000000.0,
                    "atime": 1700000000.0,
                    "readonly": False,
                }
                return json.dumps(payload).encode("utf-8"), b"", 0
            if norm in self.fs_files:
                payload = {
                    "size": len(self.fs_files[norm]),
                    "is_dir": False,
                    "is_file": True,
                    "is_symlink": False,
                    "mtime": 1700000000.0,
                    "atime": 1700000000.0,
                    "readonly": False,
                }
                return json.dumps(payload).encode("utf-8"), b"", 0
            return b"", b"ItemNotFoundException", 2

        # listdir
        if "Get-ChildItem -LiteralPath '" in script and "ConvertTo-Json -InputObject $items" in script:
            target = script.split("Get-ChildItem -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            if norm not in self.fs_dirs:
                return b"", b"DirectoryNotFoundException", 2
            prefix = norm + "\\"
            names: set[str] = set()
            for fpath in list(self.fs_files) + list(self.fs_dirs):
                if fpath.startswith(prefix):
                    rel = fpath[len(prefix) :]
                    if rel and "\\" not in rel:
                        names.add(rel)
            return json.dumps(sorted(names)).encode("utf-8"), b"", 0

        # mkdir
        if "New-Item -ItemType Directory -Path '" in script:
            target = script.split("New-Item -ItemType Directory -Path '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            parts = norm.split("\\")
            cur = parts[0]
            for part in parts[1:]:
                cur = f"{cur}\\{part}"
                self.fs_dirs.add(cur)
            return b"", b"", 0

        # remove_file
        if "Remove-Item -LiteralPath '" in script:
            target = script.split("Remove-Item -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            self.fs_files.pop(norm, None)
            return b"", b"", 0

        # read_file (legacy ReadAllBytes and streaming OpenRead/Seek/Read)
        if "[System.IO.File]::ReadAllBytes($item.FullName)" in script:
            target = script.split("Get-Item -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            if norm not in self.fs_files:
                return b"", b"FileNotFoundException", 2
            b64 = base64.b64encode(self.fs_files[norm]).decode("ascii")
            return b64.encode("ascii"), b"", 0

        if "[System.IO.File]::OpenRead($item.FullName)" in script:
            target = script.split("Get-Item -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm = self._norm(target)
            if norm not in self.fs_files:
                return b"", b"FileNotFoundException", 2
            data = self.fs_files[norm]
            offset = int(script.split("$fs.Seek(", 1)[1].split(",", 1)[0].strip())
            count = int(script.split("New-Object byte[] ", 1)[1].split(";", 1)[0].strip())
            chunk = data[offset : offset + count]
            b64 = base64.b64encode(chunk).decode("ascii") if chunk else ""
            return f"{len(data)}|{b64}".encode("ascii"), b"", 0

        # write_file / upload chunk
        if "[Convert]::FromBase64String('" in script:
            target = script.split("Combine((Get-Location).Path, '", 1)[1].split("'", 1)[0].replace("''", "'")
            b64 = script.split("FromBase64String('", 1)[1].split("'", 1)[0]
            raw = base64.b64decode(b64)
            norm = self._norm(target)
            if "WriteAllBytes($p, $bytes)" in script or norm not in self.fs_files:
                self.fs_files[norm] = raw
            else:
                self.fs_files[norm] += raw
            return b"", b"", 0

        # atomic Move-Item
        if "Move-Item -LiteralPath '" in script:
            src = script.split("Move-Item -LiteralPath '", 1)[1].split("'", 1)[0].replace("''", "'")
            dst = script.split("-Destination '", 1)[1].split("'", 1)[0].replace("''", "'")
            norm_src = self._norm(src)
            norm_dst = self._norm(dst)
            self.fs_files[norm_dst] = self.fs_files.pop(norm_src, b"")
            return b"", b"", 0

        return f"ps:{script}".encode(), b"", 0


def _make_fake_winrm_module(proto: FakeWinRMProtocol) -> SimpleNamespace:
    return SimpleNamespace(Protocol=MagicMock(return_value=proto))


class TestWinRMUriAndPluginLoader:
    """Тесты парсинга/сборки URI winrm:// и wsman:// и регистрации плагинов."""

    def test_uri_parse_winrm_defaults_and_options(self) -> None:
        cfg = URIParser.parse(
            "winrm://Administrator:Secret123@win-srv.local?transport=ntlm&server_cert_validation=ignore"
        )
        assert cfg.transport == "winrm"
        assert cfg.host == "win-srv.local"
        assert cfg.port == 5985
        assert cfg.username == "Administrator"
        assert cfg.password is not None
        assert cfg.password.get_secret_value() == "Secret123"
        assert cfg.options["transport"] == "ntlm"
        assert cfg.options["server_cert_validation"] == "ignore"

    def test_uri_parse_wsman_ssl_port_5986(self) -> None:
        cfg_ssl = URIParser.parse("wsman://admin:pass@win-srv.local?ssl=true&transport=kerberos")
        assert cfg_ssl.transport == "wsman"
        assert cfg_ssl.port == 5986
        assert cfg_ssl.options["ssl"] is True
        assert cfg_ssl.options["transport"] == "kerberos"

        cfg_https = URIParser.parse("winrm://admin:pass@win-srv.local?scheme=https")
        assert cfg_https.port == 5986

        cfg_transport_ssl = URIParser.parse("winrm://admin:pass@win-srv.local?transport=ssl")
        assert cfg_transport_ssl.port == 5986

    def test_uri_roundtrip_build(self) -> None:
        cfg = URIParser.parse("winrm://admin:pass@10.0.0.50:5986?transport=credssp")
        rebuilt = URIParser.build(
            transport=cfg.transport,
            host=cfg.host,
            port=cfg.port,
            username=cfg.username,
            password="pass",
            options=cfg.options,
        )
        assert rebuilt.startswith("winrm://admin:pass@10.0.0.50:5986")
        assert "transport=credssp" in rebuilt

    def test_transport_loader_registers_winrm_and_wsman(self) -> None:
        assert TransportLoader.get("winrm") is WinRMTransport
        assert TransportLoader.get("wsman") is WinRMTransport
        available = TransportLoader.list_available()
        assert "winrm" in available
        assert "wsman" in available


class TestClixmlAndPowerShellEncoding:
    """Тесты очистки CLIXML stderr и кодирования PowerShell команд."""

    def test_clean_clixml_extracts_error_and_ignores_progress(self) -> None:
        clixml = (
            "#< CLIXML\r\n"
            '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
            '<Obj S="progress" RefId="0"><MS><I64 N="SourceId">1</I64></MS></Obj>'
            '<S S="Error">Get-Item : Cannot find path_x000D__x000A_</S>'
            '<S S="Error">At line:1 char:1_x000A_</S>'
            '<S S="warning">Low disk space</S>'
            "</Objs>"
        )
        cleaned = clean_clixml_stderr(clixml)
        assert "Get-Item : Cannot find path\nAt line:1 char:1" in cleaned
        assert "WARNING: Low disk space" in cleaned
        assert "SourceId" not in cleaned

    def test_clean_clixml_surrogate_pairs_and_multiple_headers(self) -> None:
        # U+1F680 (🚀) in UTF-16LE surrogate pair: D83D DE80
        clixml = (
            "#< CLIXML\n"
            '<?xml version="1.0" encoding="utf-8"?>'
            '<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04">'
            '<S S="Error">Rocket _xD83D__xDE80_ failed!</S>'
            "</Objs>"
            "#< CLIXML\n"
            '<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04">'
            '<S S="Error"> Second error</S>'
            "</Objs>"
        )
        cleaned = clean_clixml_stderr(clixml)
        assert cleaned == "Rocket 🚀 failed! Second error"
        assert cleaned.encode("utf-8")

    def test_build_powershell_encoded_command_includes_cwd_env_and_input(self) -> None:
        exe, args = build_powershell_encoded_command(
            "Write-Output $env:GREETING",
            cwd="C:\\Work\\Project's",
            env={"GREETING": "Hello 'World'"},
            input_data="some input",
        )
        assert exe == "powershell"
        decoded = _decode_ps_script_from_args(args)
        assert "Set-Location -LiteralPath 'C:\\Work\\Project''s' -ErrorAction Stop" in decoded
        assert "$env:GREETING = 'Hello ''World'''" in decoded
        assert "$__uniconn_input = 'some input'" in decoded
        assert "Write-Output $env:GREETING" in decoded


class TestWinRMTransportExecution:
    """Тесты жизненного цикла, выполнения команд (PS и CMD), стриминга и ошибок."""

    async def test_connect_run_ps_and_cmd_and_disconnect(self) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = URIParser.parse(
                "winrm://CORP\\Administrator:Pass@win-host?transport=ntlm&server_cert_validation=ignore"
            )
            transport = WinRMTransport(cfg)
            assert supports_capability(transport, FileCapableTransport)

            await transport.connect()
            assert transport.is_connected
            assert fake_mod.Protocol.call_args.kwargs["endpoint"] == "http://win-host:5985/wsman"
            assert fake_mod.Protocol.call_args.kwargs["transport"] == "ntlm"
            assert fake_mod.Protocol.call_args.kwargs["server_cert_validation"] == "ignore"
            assert fake_mod.Protocol.call_args.kwargs["username"] == "CORP\\Administrator"

            # Default shell is PowerShell
            res_ps = await transport.run("Get-Date", cwd="C:\\App", env={"STAGE": "prod"})
            assert res_ps.ok
            _, cmd_exe, cmd_args = proto.commands[-1]
            assert cmd_exe == "powershell"
            decoded = _decode_ps_script_from_args(cmd_args)
            assert "Set-Location -LiteralPath 'C:\\App' -ErrorAction Stop" in decoded
            assert "$env:STAGE = 'prod'" in decoded
            assert "Get-Date" in decoded

            # Explicit shell="cmd"
            res_cmd = await transport.run("dir /b", shell="cmd", cwd="C:\\App", env={"FOO": "bar"})
            assert res_cmd.ok
            _, cmd_exe2, cmd_args2 = proto.commands[-1]
            assert 'cd /d "C:\\App" && dir /b' in cmd_exe2
            assert cmd_args2 == []
            assert proto.opened_shells[-1]["working_directory"] == "C:\\App"
            assert proto.opened_shells[-1]["env_vars"] == {"FOO": "bar"}

            # Ping check
            assert await transport.ping() is True

            await transport.disconnect()
            assert not transport.is_connected

    async def test_timeout_restores_protocol_timeouts(self) -> None:
        proto = FakeWinRMProtocol(operation_timeout_sec=20, read_timeout_sec=30)
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)
            await transport.connect()
            orig_op = proto.operation_timeout_sec
            orig_read = proto.read_timeout_sec

            await transport.run("Get-Process", timeout=5.0)
            assert proto.operation_timeout_sec == orig_op
            assert proto.read_timeout_sec == orig_read

    async def test_error_mapping_auth_timeout_connection(self) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)
            await transport.connect()

            proto.fail_open_shell = Exception("401 Unauthorized: InvalidCredentialsError")
            with pytest.raises(AuthenticationError):
                await transport.run("whoami")

            proto.fail_open_shell = Exception("Read timed out (read timeout=30)")
            with pytest.raises(TimeoutError):
                await transport.run("whoami")

            proto.fail_open_shell = Exception("Connection refused by remote host")
            with pytest.raises(ConnectionError):
                await transport.run("whoami")

    async def test_stream_yields_lines_incrementally_with_raw_poll(self) -> None:
        proto = FakeWinRMProtocol()
        chunks = [
            (b"line 1\r\nli", b"", 0, False),
            (b"ne 2\r\nline 3", b"", 0, True),
        ]
        proto._raw_get_command_output = MagicMock(side_effect=chunks)  # type: ignore[attr-defined]
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)
            await transport.connect()
            collected = [line async for line in transport.stream("Get-Content -Wait app.log")]
            assert collected == ["line 1\r\n", "line 2\r\n", "line 3"]

    async def test_concurrent_connect_run_and_stream_serialize_protocol_without_deadlock(self) -> None:
        """connect(), run() (вкл. _session) и stream() сериализованы и не вызывают deadlock при вложенном run()."""

        class _ThreadCheckingProtocol(FakeWinRMProtocol):
            def __init__(self) -> None:
                super().__init__()
                self._state_lock = threading.Lock()
                self.active_calls = 0
                self.max_active_calls = 0

            def _enter(self) -> None:
                with self._state_lock:
                    self.active_calls += 1
                    self.max_active_calls = max(self.max_active_calls, self.active_calls)
                time.sleep(0.015)

            def _exit(self) -> None:
                with self._state_lock:
                    self.active_calls -= 1

            def open_shell(self, **kwargs: object) -> str:
                self._enter()
                try:
                    return super().open_shell(**kwargs)
                finally:
                    self._exit()

            def run_command(self, shell_id: str, command: str, arguments: list[str] | tuple[str, ...] = ()) -> str:
                self._enter()
                try:
                    return super().run_command(shell_id, command, arguments)
                finally:
                    self._exit()

            def get_command_output(self, shell_id: str, command_id: str) -> tuple[bytes, bytes, int]:
                self._enter()
                try:
                    return super().get_command_output(shell_id, command_id)
                finally:
                    self._exit()

            def _raw_get_command_output(self, shell_id: str, command_id: str) -> tuple[bytes, bytes, int, bool]:
                self._enter()
                try:
                    step = getattr(self, "_poll_step", 0) + 1
                    self._poll_step = step
                    if step == 1:
                        return b"tick-1\n", b"", 0, False
                    return b"tick-2\n", b"", 0, True
                finally:
                    self._exit()

            def cleanup_command(self, shell_id: str, command_id: str) -> None:
                self._enter()
                try:
                    super().cleanup_command(shell_id, command_id)
                finally:
                    self._exit()

            def close_shell(self, shell_id: str) -> None:
                self._enter()
                try:
                    super().close_shell(shell_id)
                finally:
                    self._exit()

        proto = _ThreadCheckingProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(
                transport="winrm",
                host="win-host",
                username="admin",
                password="pwd",
                options={"validate_on_connect": True},
            )
            transport = WinRMTransport(cfg)

            # 1. Параллельный connect() строит Protocol строго один раз
            await asyncio.gather(transport.connect(), transport.connect())
            assert fake_mod.Protocol.call_count == 1
            assert len(proto.opened_shells) == 1

            # 2. Параллельный stream() и run() не пересекаются на одном Protocol и не конфликтуют в потоках
            stream_lines: list[str] = []

            async def _consume_stream() -> None:
                async for ln in transport.stream("Get-Content -Wait app.log", timeout=7.0):
                    stream_lines.append(ln)
                    # Вызов run() прямо изнутри async for по stream() не должен давать deadlock
                    if "tick-1" in ln:
                        nested = await transport.run("Write-Output nested", timeout=4.0)
                        assert nested.ok

            _, parallel_res = await asyncio.gather(
                _consume_stream(),
                transport.run("Get-Service", timeout=5.0),
            )
            assert parallel_res.ok
            assert stream_lines == ["tick-1\n", "tick-2\n"]
            assert proto.max_active_calls == 1
            assert proto.operation_timeout_sec == 20

            # 3. _session также сериализуется через lock
            sess_active = 0
            sess_max = 0

            def _run_ps(cmd: str) -> SimpleNamespace:
                nonlocal sess_active, sess_max
                sess_active += 1
                sess_max = max(sess_max, sess_active)
                time.sleep(0.015)
                sess_active -= 1
                return SimpleNamespace(std_out=cmd.encode(), std_err=b"", status_code=0)

            transport._session = SimpleNamespace(run_ps=_run_ps)
            s1, s2 = await asyncio.gather(transport.run("s1"), transport.run("s2"))
            assert s1.ok and s2.ok
            assert sess_max == 1
            await transport.disconnect()

    def test_winrm_transport_reusable_across_multiple_asyncio_run_loops(self) -> None:
        """WinRMTransport переиспользуется между двумя последовательными asyncio.run()."""
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)

            async def _cycle() -> None:
                await transport.connect()
                res = await asyncio.gather(transport.run("echo a"), transport.run("echo b"))
                assert all(r.ok for r in res)
                await transport.disconnect()

            asyncio.run(_cycle())
            asyncio.run(_cycle())

    async def test_winrm_call_protocol_checks_connected_under_lock(self) -> None:
        """run() и _call_protocol внутри _protocol_lock блокируют вызов после disconnect() без создания Protocol."""
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)
            await transport.connect()
            calls_before = fake_mod.Protocol.call_count

            await transport._protocol_lock.acquire()
            try:
                task = asyncio.create_task(transport.run("Write-Output after-close"))
                await asyncio.sleep(0)
            finally:
                # Имитируем гонку: disconnect выставил _connected=False и _protocol=None уже после входа в run()
                transport._connected = False
                transport._protocol = None
                transport._protocol_lock.release()

            with pytest.raises(ConnectionError, match="not connected"):
                await task
            assert fake_mod.Protocol.call_count == calls_before
            assert transport._protocol is None

            # То же для ветки _session: disconnect() между проверкой и захватом _protocol_lock
            transport._connected = True
            transport._session = SimpleNamespace(
                run_ps=lambda _cmd: SimpleNamespace(std_out=b"ok", std_err=b"", status_code=0)
            )
            await transport._protocol_lock.acquire()
            try:
                sess_task = asyncio.create_task(transport.run("Write-Output session-after-close"))
                await asyncio.sleep(0)
            finally:
                transport._connected = False
                transport._session = None
                transport._protocol_lock.release()

            with pytest.raises(ConnectionError, match="not connected"):
                await sess_task
            assert fake_mod.Protocol.call_count == calls_before


class TestWinRMFileOperationsAndDomainServices:
    """Тесты FileCapableTransport (conn.files), gather_facts, temp_dir, run_script, wait_for_port и BackgroundSession."""

    async def test_file_capable_transport_and_conn_files(self, tmp_path: Path) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            async with Connection.from_uri("winrm://admin:pass@win-host") as conn:
                # Write & Read (including atomic=True and multi-chunk data)
                large_text = "Привет WinRM! " * 12000  # > 131072 bytes -> multiple chunks
                await conn.files.write_file("C:\\Temp\\big.txt", large_text, atomic=True)
                assert await conn.files.exists("C:\\Temp\\big.txt") is True

                stat_info = await conn.files.stat("C:\\Temp\\big.txt")
                assert stat_info["size"] == len(large_text.encode("utf-8"))
                assert stat_info["is_dir"] is False

                read_back = await conn.files.read_file("C:\\Temp\\big.txt")
                assert read_back == large_text

                # mkdir & listdir
                await conn.files.mkdir("C:\\Temp\\SubDir")
                entries = await conn.files.listdir("C:\\Temp")
                assert "big.txt" in entries
                assert "SubDir" in entries

                # upload & download single file
                local_src = tmp_path / "local.bin"
                local_src.write_bytes(b"\x00\x01\x02\xff" * 100)
                await conn.files.upload(local_src, "C:\\Temp\\uploaded.bin")
                local_dst = tmp_path / "downloaded.bin"
                await conn.files.download("C:\\Temp\\uploaded.bin", local_dst)
                assert local_dst.read_bytes() == local_src.read_bytes()

                # remove_file
                await conn.files.remove_file("C:\\Temp\\uploaded.bin")
                assert await conn.files.exists("C:\\Temp\\uploaded.bin") is False

    async def test_windows_cwd_context_and_path_joining(self) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            conn = Connection.from_uri("winrm://admin:pass@win-host")
            async with conn.cd("C:\\Program Files"), conn.cd("MyApp\\bin"):
                await conn.run("app.exe --version")

            _, _, args = proto.commands[-1]
            decoded = _decode_ps_script_from_args(args)
            assert "Set-Location -LiteralPath 'C:\\Program Files\\MyApp\\bin' -ErrorAction Stop" in decoded

    async def test_gather_facts_on_winrm_includes_cim_and_interfaces(self) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        def _facts_handler(command: str, args: list[str]) -> tuple[bytes, bytes, int]:
            payload = {
                "distro": "Microsoft Windows Server 2022 Datacenter",
                "kernel": "10.0.20348",
                "arch": "64-bit",
                "hostname": "WIN-SRV-01",
                "uptime": 7200.5,
                "cpu_count": 8,
                "mem_total": 17179869184,
                "mem_avail": 8589934592,
                "disks": [
                    {
                        "device": "C:",
                        "total": 100000000000,
                        "free": 60000000000,
                        "fstype": "NTFS",
                    }
                ],
                "interfaces": [
                    {
                        "name": "Intel(R) PRO/1000 MT Network Connection",
                        "mac": "00:15:5D:01:02:03",
                        "ipv4": ["10.0.0.50"],
                        "ipv6": ["fe80::1"],
                        "state": "UP",
                        "mtu": 1500,
                    }
                ],
            }
            return json.dumps(payload).encode("utf-8"), b"", 0

        proto.custom_handler = _facts_handler

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            conn = Connection.from_uri("winrm://admin:pass@win-srv-01")
            facts = await conn.gather_facts()
            assert facts.os_family == "Windows"
            assert facts.distro == "Microsoft Windows Server 2022 Datacenter"
            assert facts.hostname == "WIN-SRV-01"
            assert facts.cpu_count == 8
            assert len(facts.disks) == 1
            assert facts.disks[0].mountpoint == "C:\\"
            assert len(facts.interfaces) == 1
            assert facts.interfaces[0].ipv4 == ["10.0.0.50"]
            assert facts.interfaces[0].mac == "00:15:5D:01:02:03"

    async def test_temp_dir_run_script_and_wait_for_port_on_winrm(self, tmp_path: Path) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)
        executed_scripts: list[str] = []

        def _handler(command: str, args: list[str]) -> tuple[bytes, bytes, int]:
            ps_script = _decode_ps_script_from_args(args)
            executed_scripts.append(ps_script)
            if "New-Item -ItemType Directory" in ps_script and "Get-Random" in ps_script:
                return b"C:\\Users\\Admin\\AppData\\Local\\Temp\\uniconn_12345\r\n", b"", 0
            if "System.Net.Sockets.TcpClient" in ps_script:
                return b"", b"", 0
            return b"script-ok\r\n", b"", 0

        proto.custom_handler = _handler

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            conn = Connection.from_uri("winrm://admin:pass@win-host")

            # wait_for_port (remote PowerShell TcpClient check)
            elapsed = await conn.wait_for_port(3389, check_from="remote", timeout=5.0)
            assert elapsed >= 0.0
            assert any("System.Net.Sockets.TcpClient" in s for s in executed_scripts)

            # run_script on WinRM
            local_ps1 = tmp_path / "deploy.ps1"
            local_ps1.write_text("Write-Output 'Deployed'", encoding="utf-8")
            res = await conn.run_script(local_ps1, args=["--env", "prod"])
            assert res.ok
            assert any("deploy.ps1" in s and "--env" in s for s in executed_scripts)

    async def test_background_session_and_log_collector_on_winrm(self) -> None:
        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)
        alive_state = {"alive": False}

        def _bg_handler(command: str, args: list[str]) -> tuple[bytes, bytes, int]:
            ps_script = _decode_ps_script_from_args(args)
            while "-EncodedCommand " in ps_script:
                b64 = ps_script.split("-EncodedCommand ", 1)[1].strip().split()[0]
                ps_script = base64.b64decode(b64).decode("utf-16-le")
            if "Start-Process -FilePath 'powershell'" in ps_script:
                alive_state["alive"] = True
                return b"", b"", 0
            if "Get-Process -Id $procId" in ps_script and "Write-Output $procId" in ps_script:
                return (b"4567\r\n" if alive_state["alive"] else b""), b"", 0
            if "Get-Process -Id $procId" in ps_script:
                return b"", b"", (0 if alive_state["alive"] else 1)
            if "Stop-Process" in ps_script:
                alive_state["alive"] = False
                return b"", b"", 0
            if "(Get-Item -LiteralPath '/tmp/s1.log').Length" in ps_script:
                return b"12\r\n", b"", 0
            if "System.IO.StreamReader" in ps_script:
                return b"hello winrm\n", b"", 0
            if "Get-Content -Path '/tmp/uniconn_s1.exit'" in ps_script:
                return b"0\r\n", b"", 0
            return b"", b"", 0

        proto.custom_handler = _bg_handler

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            conn = Connection.from_uri("winrm://admin:pass@win-host")
            backend = await resolve_backend(conn, "auto")
            assert isinstance(backend, WindowsJobBackend)

            session = BackgroundSession(conn, "s1", "/tmp/s1.log", backend="auto")
            assert session.script_path == "/tmp/uniconn_s1.ps1"
            await session.create("Start-Sleep -Seconds 5")
            assert await session.is_alive() is True
            assert await session.get_pid() == 4567

            collector = BackgroundLogCollector(conn)
            lines, new_offset = await collector.read_chunk(session)
            assert lines == ["hello winrm\n"]
            assert new_offset == 12

            await session.kill(graceful=False)
            assert await session.is_alive() is False
            assert await session.get_exit_code() == 0
            await session.cleanup()

            cleanup_mgr = BackgroundCleanupManager("pool_win")
            await cleanup_mgr.install_server_side(conn)

    async def test_winrm_streaming_upload_download_and_iter_chunks(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from uniconn.transports._winrm import WINRM_CHUNK_SIZE

        proto = FakeWinRMProtocol()
        fake_mod = _make_fake_winrm_module(proto)

        payload = b"ABCD1234" * ((WINRM_CHUNK_SIZE * 2 + 500) // 8)
        src_file = tmp_path / "large_stream.bin"
        src_file.write_bytes(payload)
        dst_file = tmp_path / "downloaded_stream.bin"

        # Гарантируем, что upload не вызывает read_bytes() целиком
        def _forbid_read_bytes(self: Path) -> bytes:
            raise AssertionError("upload() must stream chunks instead of calling Path.read_bytes()")

        monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

        up_progress: list[tuple[int, int]] = []
        down_progress: list[tuple[int, int]] = []

        with patch("uniconn.transports._winrm.winrm", fake_mod):
            async with Connection.from_uri("winrm://admin:pass@win-host") as conn:
                await conn.files.upload(
                    src_file,
                    "C:\\Temp\\large_stream.bin",
                    progress_callback=lambda done, total: up_progress.append((done, total)),
                )
                assert len(up_progress) == 3
                assert up_progress[-1] == (len(payload), len(payload))
                assert proto.fs_files["C:\\Temp\\large_stream.bin"] == payload

                chunks = [c async for c in conn.transport.iter_file_chunks("C:\\Temp\\large_stream.bin")]
                assert len(chunks) == 3
                assert b"".join(chunks) == payload

                await conn.files.download(
                    "C:\\Temp\\large_stream.bin",
                    dst_file,
                    progress_callback=lambda done, total: down_progress.append((done, total)),
                )
                assert len(down_progress) == 3
                assert down_progress[-1] == (len(payload), len(payload))

                # Пустой файл: корректный цикл upload -> iter -> download
                empty_src = tmp_path / "empty.bin"
                empty_src.write_bytes(b"")
                empty_dst = tmp_path / "empty_dl.bin"
                await conn.files.upload(empty_src, "C:\\Temp\\empty.bin")
                assert [c async for c in conn.transport.iter_file_chunks("C:\\Temp\\empty.bin")] == []
                await conn.files.download("C:\\Temp\\empty.bin", empty_dst)
                assert empty_dst.exists()
                assert empty_dst.stat().st_size == 0

                # Ошибка FileNotFoundError при скачивании не оставляет пустой локальный файл
                missing_dst = tmp_path / "missing_dl.bin"
                with pytest.raises(FileNotFoundError):
                    await conn.files.download("C:\\Temp\\absent.bin", missing_dst)
                assert not missing_dst.exists()

                # Сбой на втором чанке не оставляет временный файл или повреждённый dst
                mid_fail_dst = tmp_path / "mid_fail.bin"
                orig_run_ps = conn.transport._run_ps_internal
                call_num = 0

                async def _fail_second_chunk(script: str, timeout: float | None = None):
                    nonlocal call_num
                    if "OpenRead($item.FullName)" in script:
                        call_num += 1
                        if call_num == 2:
                            from uniconn.exceptions import FileTransferError

                            raise FileTransferError("Mid-stream WinRM failure", host="win-host")
                    return await orig_run_ps(script, timeout=timeout)

                monkeypatch.setattr(conn.transport, "_run_ps_internal", _fail_second_chunk)
                with pytest.raises(FileTransferError, match="Mid-stream WinRM failure"):
                    await conn.files.download("C:\\Temp\\large_stream.bin", mid_fail_dst)
                assert not mid_fail_dst.exists()
                assert list(tmp_path.glob(".mid_fail.bin.part_*")) == []

        with dst_file.open("rb") as fp:
            assert fp.read() == payload


class TestWinRMPersistentShell:
    """Тесты persistent WS-Man shell: ротация по квоте, восстановление и изоляция."""

    async def test_winrm_persistent_shell_reuse_rotation_and_disconnect(self) -> None:
        class _TrackingProtocol(FakeWinRMProtocol):
            def __init__(self) -> None:
                super().__init__()
                self.opened_kwargs: list[dict[str, object]] = []
                self.closed_ids: list[str] = []
                self.run_shell_ids: list[str] = []

            def open_shell(self, **kwargs: object) -> str:
                self.opened_kwargs.append(dict(kwargs))
                return super().open_shell(**kwargs)

            def close_shell(self, shell_id: str) -> None:
                self.closed_ids.append(shell_id)
                super().close_shell(shell_id)

            def run_command(
                self,
                shell_id: str,
                command: str,
                arguments: list[str] | None = None,
            ) -> str:
                self.run_shell_ids.append(shell_id)
                return super().run_command(shell_id, command, arguments)

        # 1. Ленивое открытие + переиспользование между 3 командами + закрытие в disconnect()
        proto = _TrackingProtocol()
        fake_mod = _make_fake_winrm_module(proto)
        with patch("uniconn.transports._winrm.winrm", fake_mod):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)
            await transport.connect()
            assert len(proto.opened_kwargs) == 0

            for idx in range(3):
                res = await transport.run(f"Write-Output cmd_{idx}")
                assert res.ok
            assert len(proto.opened_kwargs) == 1
            assert len(set(proto.run_shell_ids)) == 1
            assert len(proto.closed_ids) == 0

            # cmd + env/cwd открывает одноразовый shell с open_kwargs и не ломает persistent shell
            cwd_res = await transport.run("cd", shell="cmd", cwd="C:\\Work", env={"MY_VAR": "1"})
            assert cwd_res.ok
            assert len(proto.opened_kwargs) == 2
            assert proto.opened_kwargs[-1]["working_directory"] == "C:\\Work"
            assert proto.opened_kwargs[-1]["env_vars"] == {"MY_VAR": "1"}
            assert proto.closed_ids == [proto.run_shell_ids[-1]]

            # Следующая обычная команда по-прежнему переиспользует первый persistent shell
            res_after = await transport.run("Write-Output reuse_after_cwd")
            assert res_after.ok
            assert len(proto.opened_kwargs) == 2
            assert proto.run_shell_ids[-1] == proto.run_shell_ids[0]

            await transport.disconnect()
            assert len(proto.closed_ids) == 2

        # 2. validate_on_connect=True переиспользует shell, открытый при connect()
        proto_val = _TrackingProtocol()
        with patch("uniconn.transports._winrm.winrm", _make_fake_winrm_module(proto_val)):
            cfg_val = ConnectionConfig(
                transport="winrm",
                host="win-host",
                username="admin",
                password="pwd",
                options={"validate_on_connect": True},
            )
            tr_val = WinRMTransport(cfg_val)
            await tr_val.connect()
            assert len(proto_val.opened_kwargs) == 1
            res = await tr_val.run("Write-Output validated")
            assert res.ok
            assert len(proto_val.opened_kwargs) == 1
            await tr_val.disconnect()
            assert len(proto_val.closed_ids) == 1

        # 3. Ротация по max_commands_per_shell=2
        proto_rot = _TrackingProtocol()
        with patch("uniconn.transports._winrm.winrm", _make_fake_winrm_module(proto_rot)):
            cfg_rot = ConnectionConfig(
                transport="winrm",
                host="win-host",
                username="admin",
                password="pwd",
                options={"max_commands_per_shell": 2},
            )
            tr_rot = WinRMTransport(cfg_rot)
            await tr_rot.connect()
            for i in range(3):
                assert (await tr_rot.run(f"Write-Output r_{i}")).ok
            assert len(proto_rot.opened_kwargs) == 2
            assert len(proto_rot.closed_ids) == 1
            assert proto_rot.run_shell_ids[0] == proto_rot.run_shell_ids[1]
            assert proto_rot.run_shell_ids[2] != proto_rot.run_shell_ids[0]
            await tr_rot.disconnect()
            assert len(proto_rot.closed_ids) == 2

        # 4. Отключение через persistent_shell=false открывает и закрывает shell на каждую команду
        proto_off = _TrackingProtocol()
        with patch("uniconn.transports._winrm.winrm", _make_fake_winrm_module(proto_off)):
            cfg_off = ConnectionConfig(
                transport="winrm",
                host="win-host",
                username="admin",
                password="pwd",
                options={"persistent_shell": False},
            )
            tr_off = WinRMTransport(cfg_off)
            await tr_off.connect()
            assert (await tr_off.run("Write-Output one")).ok
            assert (await tr_off.run("Write-Output two")).ok
            assert len(proto_off.opened_kwargs) == 2
            assert len(proto_off.closed_ids) == 2
            await tr_off.disconnect()

    async def test_winrm_persistent_shell_stale_recovery_and_no_output_retry(self) -> None:
        class _StaleShellProtocol(FakeWinRMProtocol):
            def __init__(self) -> None:
                super().__init__()
                self.opened_ids: list[str] = []
                self.fail_first_run_with_stale = True
                self.fail_next_get_output = False
                self.run_calls = 0

            def open_shell(self, **kwargs: object) -> str:
                sid = super().open_shell(**kwargs)
                self.opened_ids.append(sid)
                return sid

            def run_command(
                self,
                shell_id: str,
                command: str,
                arguments: list[str] | None = None,
            ) -> str:
                self.run_calls += 1
                if self.fail_first_run_with_stale and shell_id == self.opened_ids[0] and self.run_calls >= 2:
                    self.fail_first_run_with_stale = False
                    raise RuntimeError("WSMan fault code 2150858843: Cannot find the shell")
                return super().run_command(shell_id, command, arguments)

            def get_command_output(self, shell_id: str, command_id: str) -> tuple[bytes, bytes, int]:
                if self.fail_next_get_output:
                    self.fail_next_get_output = False
                    raise RuntimeError("HTTP response 404: MaxShellRunTime exceeded")
                return super().get_command_output(shell_id, command_id)

        proto = _StaleShellProtocol()
        with patch("uniconn.transports._winrm.winrm", _make_fake_winrm_module(proto)):
            cfg = ConnectionConfig(transport="winrm", host="win-host", username="admin", password="pwd")
            transport = WinRMTransport(cfg)
            await transport.connect()

            # 1-я команда открывает shell-1; на 2-й команде run_command видит протухший shell и пересоздаёт shell-2
            assert (await transport.run("Write-Output first")).ok
            assert (await transport.run("Write-Output second")).ok
            assert len(proto.opened_ids) == 2

            # Ошибка протухания в get_command_output сбрасывает persistent shell БЕЗ слепого повтора команды
            proto.fail_next_get_output = True
            with pytest.raises(ConnectionError, match=r"404|MaxShellRunTime"):
                await transport.run("Write-Output non_idempotent")
            assert len(proto.opened_ids) == 2
            assert transport._persistent_shell_id is None

            # Следующая команда спокойно открывает новый shell-3
            assert (await transport.run("Write-Output third")).ok
            assert len(proto.opened_ids) == 3
            await transport.disconnect()

    async def test_winrm_persistent_shell_counts_failed_output_toward_rotation_and_str_404(self) -> None:
        class _Str404Error(RuntimeError):
            status_code = "404"

        class _PartialFailProtocol(FakeWinRMProtocol):
            def __init__(self) -> None:
                super().__init__()
                self.opened_ids: list[str] = []
                self.closed_ids: list[str] = []
                self.mode = "ok"

            def open_shell(self, **kwargs: object) -> str:
                sid = super().open_shell(**kwargs)
                self.opened_ids.append(sid)
                return sid

            def close_shell(self, shell_id: str) -> None:
                self.closed_ids.append(shell_id)
                super().close_shell(shell_id)

            def run_command(
                self,
                shell_id: str,
                command: str,
                arguments: list[str] | None = None,
            ) -> str:
                if self.mode == "stale_404" and shell_id == self.opened_ids[0]:
                    self.mode = "ok"
                    raise _Str404Error("Not found")
                return super().run_command(shell_id, command, arguments)

            def get_command_output(self, shell_id: str, command_id: str) -> tuple[bytes, bytes, int]:
                if self.mode == "non_stale_output_fail":
                    self.mode = "ok"
                    raise OSError("temporary socket glitch")
                return super().get_command_output(shell_id, command_id)

        proto = _PartialFailProtocol()
        with patch("uniconn.transports._winrm.winrm", _make_fake_winrm_module(proto)):
            cfg = ConnectionConfig(
                transport="winrm",
                host="win-host",
                username="admin",
                password="pwd",
                options={"max_commands_per_shell": 2},
            )
            transport = WinRMTransport(cfg)
            await transport.connect()

            # 1-я успешная команда + 2-я команда со сбоем get_command_output заполняют квоту=2
            assert (await transport.run("Write-Output ok1")).ok
            proto.mode = "non_stale_output_fail"
            with pytest.raises(ConnectionError, match="temporary socket glitch"):
                await transport.run("Write-Output glitch")
            assert len(proto.opened_ids) == 1

            # 3-я команда ротирует persistent shell по квоте (закрывает shell-1, открывает shell-2)
            assert (await transport.run("Write-Output ok2")).ok
            assert len(proto.opened_ids) == 2
            assert proto.closed_ids == [proto.opened_ids[0]]

            # Строковый status_code="404" при run_command распознаётся как stale shell
            proto.opened_ids[0] = proto.opened_ids[1]
            proto.mode = "stale_404"
            assert (await transport.run("Write-Output recovered_404")).ok
            assert len(proto.opened_ids) == 3

            await transport.disconnect()

        # Некорректный max_commands_per_shell вызывает типизированную ConfigurationError
        from uniconn.exceptions import ConfigurationError

        for bad_val in ("invalid", True):
            with pytest.raises(ConfigurationError, match="max_commands_per_shell"):
                WinRMTransport(
                    ConnectionConfig(
                        transport="winrm",
                        host="win-host",
                        options={"max_commands_per_shell": bad_val},
                    )
                )


def test_winrm_rejects_cmd_metacharacters_in_cwd() -> None:
    """WinRMTransport в режиме cmd.exe отклоняет метасимволы команды в cwd."""
    from uniconn.exceptions import ConfigurationError

    cfg = ConnectionConfig(
        transport="winrm",
        host="win-01.internal",
        username="Administrator",
        options={"shell": "cmd"},
    )
    transport = WinRMTransport(cfg)
    assert transport.server_cert_validation == "validate"

    for bad_cwd in (r"C:\Temp & whoami", r"C:\Temp | calc", r"C:\Temp%OS%", "C:\\Temp\ncalc"):
        with pytest.raises(ConfigurationError, match="Unsafe"):
            transport._prepare_execution("dir", shell_mode="cmd", cwd=bad_cwd)


def test_winrm_clixml_blocks_doctype_entity() -> None:
    """clean_clixml_stderr не раскрывает XML-сущности DOCTYPE (защита от XXE)."""
    xxe = '#< CLIXML\n<!DOCTYPE foo [<!ENTITY xxe "pwn">]><Objs><S S="Error">boom</S></Objs>'
    cleaned = clean_clixml_stderr(xxe)
    assert "boom" in cleaned
    assert "pwn" not in cleaned


@pytest.mark.asyncio
async def test_winrm_upload_chunk_stays_under_encoded_command_limit() -> None:
    """For a 128 KiB payload, every WinRM PowerShell -EncodedCommand chunk stays below 32,767 chars."""
    from uniconn.exceptions import ConfigurationError
    from uniconn.result import Result
    from uniconn.transports._winrm import WINRM_CHUNK_SIZE, WinRMTransport
    from uniconn.transports._winrm_shell import build_powershell_encoded_command

    assert WINRM_CHUNK_SIZE <= 6000
    payload = b"A" * (128 * 1024)
    captured_cmds: list[str] = []
    cfg = ConnectionConfig(transport="winrm", host="win-01", username="admin")
    tr = WinRMTransport(cfg)

    async def _fake_run_ps(script: str) -> Result:
        _, args = build_powershell_encoded_command(script)
        encoded = args[-1]
        captured_cmds.append(encoded)
        return Result(exit_code=0, stdout="", stderr="", duration=0.0, command="ps")

    tr._run_ps_internal = _fake_run_ps  # type: ignore[method-assign]
    await tr._write_bytes_chunked(r"C:\Temp\big.bin", payload)
    assert len(captured_cmds) > 1
    assert all(len(c) < 32_767 - 64 for c in captured_cmds)

    # Diamond upload preserves both sibling dirs; download ignores symlink dirs
    with pytest.raises(ConfigurationError):
        async def _check_bad_timeout() -> None:
            tr._connected = True
            async for _ in tr.stream("dir", timeout=float("nan")):
                pass

        await _check_bad_timeout()

    # Empty/malformed YMODEM filesize is None (not 0), literal "0" is 0
    from uniconn.transports.serial_protocols.ymodem import _parse_ymodem_header_opt

    assert _parse_ymodem_header_opt(b"fw.bin\x00" + b"\x00" * 10)[1] is None
    assert _parse_ymodem_header_opt(b"fw.bin\x000\x00" + b"\x00" * 10)[1] == 0
    assert _parse_ymodem_header_opt(b"fw.bin\x00badsize\x00" + b"\x00" * 10)[1] is None

