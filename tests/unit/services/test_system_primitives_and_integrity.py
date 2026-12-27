# tests/unit/services/test_system_primitives_and_integrity.py
"""Unit-тесты файловых операций и системных примитивов (ensure_user, ensure_authorized_key, systemd, sysctl)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from uniconn import Connection, FileTransferError, Result


@pytest.mark.asyncio
async def test_write_file_atomic_local(tmp_path: Path) -> None:
    """write_file(..., atomic=True) на local-транспорте записывает файл атомарно."""
    target = tmp_path / "config.conf"
    target.write_text("old-data\n", encoding="utf-8")

    async with Connection.from_uri("local://localhost") as conn:
        await conn.files.write_file(target, "new-atomic-data\n", atomic=True)

    assert target.read_text(encoding="utf-8") == "new-atomic-data\n"
    # Временных файлов в директории остаться не должно
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".uniconn_tmp_")]
    assert leftovers == []


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_write_file_atomic_local_posix_permissions(tmp_path: Path) -> None:
    """write_file(..., atomic=True) выставляет права на POSIX-файловой системе."""
    target = tmp_path / "config_posix.conf"
    async with Connection.from_uri("local://localhost") as conn:
        await conn.files.write_file(target, "posix-data\n", mode=0o640, atomic=True)
    assert (target.stat().st_mode & 0o777) == 0o640


@pytest.mark.asyncio
async def test_write_file_atomic_remote(mocker: pytest.MonkeyPatch) -> None:
    """write_file(..., atomic=True) на удалённом транспорте использует стейджинг в той же директории и mv -f."""
    conn = Connection.from_uri("ssh://root@10.0.0.5")
    mocker.patch.object(conn.transport, "connect", new=AsyncMock())
    mocker.patch.object(type(conn.transport), "is_connected", new_callable=mocker.PropertyMock, return_value=True)
    write_mock = mocker.patch.object(conn.transport, "write_file", new=AsyncMock())
    run_mock = mocker.patch.object(
        conn,
        "run",
        new=AsyncMock(return_value=Result(exit_code=0, stdout="", stderr="", duration=0.01, command="mv")),
    )

    await conn.files.write_file("/etc/nginx/nginx.conf", "worker_processes auto;\n", mode=0o644, atomic=True)

    assert write_mock.await_count == 1
    staged_path, payload = write_mock.await_args.args[:2]
    assert staged_path.startswith("/etc/nginx/.uniconn_tmp_")
    assert payload == b"worker_processes auto;\n"
    assert write_mock.await_args.kwargs["mode"] == 0o644

    run_mock.assert_awaited_once()
    mv_cmd = run_mock.await_args.args[0]
    assert "mv -f" in mv_cmd
    assert staged_path in mv_cmd
    assert "/etc/nginx/nginx.conf" in mv_cmd


@pytest.mark.asyncio
async def test_write_template_atomic_local(tmp_path: Path) -> None:
    """write_template(..., atomic=True) рендерит шаблон и атомарно записывает результат."""
    target = tmp_path / "app.ini"
    async with Connection.from_uri("local://localhost") as conn:
        rendered = await conn.files.write_template(
            target,
            "port = ${port}\n",
            context={"port": 8080},
            atomic=True,
        )
    assert rendered == "port = 8080\n"
    assert target.read_text(encoding="utf-8") == "port = 8080\n"


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_write_template_atomic_local_posix_permissions(tmp_path: Path) -> None:
    """write_template(..., atomic=True) выставляет права на POSIX-файловой системе."""
    target = tmp_path / "app_posix.ini"
    async with Connection.from_uri("local://localhost") as conn:
        await conn.files.write_template(
            target,
            "port = ${port}\n",
            context={"port": 8080},
            mode=0o600,
            atomic=True,
        )
    assert (target.stat().st_mode & 0o777) == 0o600


@pytest.mark.asyncio
async def test_ensure_file_atomic(tmp_path: Path) -> None:
    """ensure_file(..., atomic=True) идемпотентно обновляет файл через атомарную замену."""
    target = tmp_path / "service.conf"
    async with Connection.from_uri("local://localhost") as conn:
        res1 = await conn.state.ensure_file(target, content="enabled=1\n", atomic=True)
        assert res1.changed is True
        assert target.read_text(encoding="utf-8") == "enabled=1\n"

        res2 = await conn.state.ensure_file(target, content="enabled=1\n", atomic=True)
        assert res2.changed is False


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_ensure_file_atomic_posix_mode(tmp_path: Path) -> None:
    """ensure_file(..., atomic=True) выставляет права на POSIX-файловой системе."""
    target = tmp_path / "service_posix.conf"
    async with Connection.from_uri("local://localhost") as conn:
        res1 = await conn.state.ensure_file(target, content="enabled=1\n", mode=0o644, atomic=True)
        assert res1.changed is True
        assert (target.stat().st_mode & 0o777) == 0o644

        res2 = await conn.state.ensure_file(target, content="enabled=1\n", mode=0o644, atomic=True)
        assert res2.changed is False


@pytest.mark.asyncio
async def test_checksum_local_algorithms(tmp_path: Path) -> None:
    """conn.files.checksum вычисляет sha256, sha1 и md5 на локальном транспорте."""
    payload = b"uniconn-integrity-test-payload\n"
    sample = tmp_path / "payload.bin"
    sample.write_bytes(payload)

    async with Connection.from_uri("local://localhost") as conn:
        assert await conn.files.checksum(sample, "sha256") == hashlib.sha256(payload).hexdigest()
        assert await conn.files.checksum(sample, "sha1") == hashlib.sha1(payload).hexdigest()
        assert await conn.files.checksum(sample, "md5") == hashlib.md5(payload).hexdigest()


@pytest.mark.asyncio
async def test_checksum_remote_command(mocker: pytest.MonkeyPatch) -> None:
    """conn.files.checksum на удалённом транспорте парсит вывод sha256sum."""
    conn = Connection.from_uri("ssh://root@10.0.0.5")
    expected_digest = hashlib.sha256(b"hello").hexdigest()
    mocker.patch.object(
        conn,
        "run",
        new=AsyncMock(
            return_value=Result(
                exit_code=0,
                stdout=f"{expected_digest}  /var/lib/data.bin\n",
                stderr="",
                duration=0.01,
                command="sha256sum /var/lib/data.bin",
            )
        ),
    )

    digest = await conn.files.checksum("/var/lib/data.bin", algorithm="sha256")
    assert digest == expected_digest


@pytest.mark.asyncio
async def test_upload_and_download_verify_success_and_failure(
    tmp_path: Path, mocker: pytest.MonkeyPatch
) -> None:
    """upload(..., verify=True) и download(..., verify=True) проверяют SHA-256 и бросают FileTransferError при порче."""
    src = tmp_path / "src.txt"
    src.write_bytes(b"verified-content-123")
    dst = tmp_path / "dst.txt"
    downloaded = tmp_path / "downloaded.txt"

    async with Connection.from_uri("local://localhost") as conn:
        await conn.files.upload(src, dst, verify=True)
        assert dst.read_bytes() == b"verified-content-123"

        await conn.files.download(dst, downloaded, verify=True)
        assert downloaded.read_bytes() == b"verified-content-123"

        # Симулируем расхождение контрольной суммы при загрузке
        mocker.patch.object(conn.files, "checksum", new=AsyncMock(return_value="0" * 64))
        with pytest.raises(FileTransferError, match="Checksum mismatch"):
            await conn.files.upload(src, dst, verify=True)


# ─── Unit 2: Системные примитивы (ensure_user, ensure_authorized_key, ensure_systemd_unit, ensure_sysctl) ───


@pytest.mark.asyncio
async def test_ensure_user_present_and_idempotent(mocker: pytest.MonkeyPatch) -> None:
    """ensure_user создаёт отсутствующего пользователя через useradd, а при повторном вызове возвращает changed=False."""
    conn = Connection.from_uri("ssh://root@10.0.0.5")

    async def fake_run(cmd: str, **kw: object) -> Result:
        if cmd.startswith("getent passwd deploy"):
            return Result(exit_code=2, stdout="", stderr="", duration=0.01, command=cmd)
        if cmd.startswith("useradd"):
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)
        return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)

    run_mock = mocker.patch.object(conn, "run", side_effect=fake_run)

    # 1. Dry-run для нового пользователя возвращает unified diff
    dry_res = await conn.state.ensure_user(
        "deploy",
        uid=1050,
        group="staff",
        groups=["docker", "wheel"],
        shell="/bin/bash",
        home="/home/deploy",
        sudo=True,
        dry_run=True,
    )
    assert dry_res.changed is True
    assert dry_res.dry_run is True
    assert dry_res.diff is not None
    assert "+user=deploy" in dry_res.diff

    # 2. Создание пользователя
    res1 = await conn.state.ensure_user(
        "deploy",
        uid=1050,
        group="staff",
        groups=["docker", "wheel"],
        shell="/bin/bash",
        home="/home/deploy",
        sudo=True,
    )
    assert res1.changed is True
    assert res1.ok is True
    executed_cmds = [call.args[0] for call in run_mock.await_args_list]
    assert any("useradd" in c and "-u 1050" in c and "deploy" in c for c in executed_cmds)

    # 3. Повторный вызов, когда пользователь уже в целевом состоянии
    async def fake_run_existing(cmd: str, **kw: object) -> Result:
        if cmd.startswith("getent passwd deploy"):
            return Result(
                exit_code=0,
                stdout="deploy:x:1050:100::/home/deploy:/bin/bash\n",
                stderr="",
                duration=0.01,
                command=cmd,
            )
        if cmd.startswith("id -gn deploy"):
            return Result(exit_code=0, stdout="staff\n", stderr="", duration=0.01, command=cmd)
        if cmd.startswith("id -Gn deploy"):
            return Result(exit_code=0, stdout="staff docker wheel\n", stderr="", duration=0.01, command=cmd)
        return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)

    mocker.patch.object(conn, "run", side_effect=fake_run_existing)
    res2 = await conn.state.ensure_user(
        "deploy",
        uid=1050,
        group="staff",
        groups=["docker", "wheel"],
        shell="/bin/bash",
        home="/home/deploy",
        sudo=True,
    )
    assert res2.changed is False
    assert res2.ok is True


@pytest.mark.asyncio
async def test_ensure_authorized_key_local_and_diff(tmp_path: Path, mocker: pytest.MonkeyPatch) -> None:
    """ensure_authorized_key идемпотентно управляет ~/.ssh/authorized_keys и строит unified diff при dry_run."""
    fake_home = tmp_path / "home_alice"
    fake_home.mkdir()
    key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI TestKeyOne alice@laptop"
    key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI TestKeyTwo alice@work"

    async with Connection.from_uri("local://localhost") as conn:
        mocker.patch.object(conn.state, "_resolve_user_home", new=AsyncMock(return_value=str(fake_home)))
        mocker.patch.object(conn.state, "_apply_owner_group", new=AsyncMock())

        # Dry-run
        dry = await conn.state.ensure_authorized_key("alice", key1, dry_run=True)
        assert dry.changed is True
        assert dry.diff is not None
        assert "+ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI TestKeyOne" in dry.diff

        # Добавление первого ключа
        r1 = await conn.state.ensure_authorized_key("alice", key1)
        assert r1.changed is True
        auth_file = fake_home / ".ssh" / "authorized_keys"
        assert auth_file.exists()
        assert key1 in auth_file.read_text(encoding="utf-8")

        # Идемпотентный повтор
        r2 = await conn.state.ensure_authorized_key("alice", key1)
        assert r2.changed is False

        # Exclusive=True заменяет ключи только на key2
        r3 = await conn.state.ensure_authorized_key("alice", key2, exclusive=True)
        assert r3.changed is True
        text_after_exclusive = auth_file.read_text(encoding="utf-8")
        assert key2 in text_after_exclusive
        assert key1 not in text_after_exclusive

        # Удаление ключа (state="absent")
        r4 = await conn.state.ensure_authorized_key("alice", key2, state="absent")
        assert r4.changed is True
        assert key2 not in auth_file.read_text(encoding="utf-8")


@pytest.mark.posix_only
@pytest.mark.asyncio
async def test_ensure_authorized_key_posix_permissions(tmp_path: Path, mocker: pytest.MonkeyPatch) -> None:
    """ensure_authorized_key выставляет права 0o600 на ~/.ssh/authorized_keys в POSIX."""
    fake_home = tmp_path / "home_bob"
    fake_home.mkdir()
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI TestKey bob@laptop"
    async with Connection.from_uri("local://localhost") as conn:
        mocker.patch.object(conn.state, "_resolve_user_home", new=AsyncMock(return_value=str(fake_home)))
        mocker.patch.object(conn.state, "_apply_owner_group", new=AsyncMock())
        await conn.state.ensure_authorized_key("bob", key)
        auth_file = fake_home / ".ssh" / "authorized_keys"
        assert auth_file.exists()
        assert (auth_file.stat().st_mode & 0o777) == 0o600


@pytest.mark.asyncio
async def test_ensure_systemd_unit_daemon_reload_only_on_change(mocker: pytest.MonkeyPatch) -> None:
    """ensure_systemd_unit вызывает systemctl daemon-reload только если unit-файл изменился."""
    conn = Connection.from_uri("ssh://root@10.0.0.5")
    unit_content = "[Unit]\nDescription=Demo\n[Service]\nExecStart=/usr/bin/demo\n"

    # Сценарий 1: unit-файл изменился -> должен вызваться daemon-reload и ensure_service
    mocker.patch.object(
        conn.state,
        "ensure_file",
        new=AsyncMock(
            return_value=conn.state._make_ensure_result(
                target="/etc/systemd/system/demo.service",
                state="present",
                changed=True,
                ok=True,
                details="updated unit",
                dry_run=False,
                diff="--- /dev/null\n+++ b:/etc/systemd/system/demo.service\n",
            )
            if hasattr(conn.state, "_make_ensure_result")
            else __import__("uniconn").EnsureResult(
                target="/etc/systemd/system/demo.service",
                state="present",
                changed=True,
                ok=True,
                details="updated unit",
                dry_run=False,
                diff="--- /dev/null\n+++ b:/etc/systemd/system/demo.service\n",
            )
        ),
    )
    run_mock = mocker.patch.object(
        conn,
        "run",
        new=AsyncMock(return_value=Result(exit_code=0, stdout="", stderr="", duration=0.01, command="systemctl daemon-reload")),
    )
    svc_mock = mocker.patch.object(
        conn.state,
        "ensure_service",
        new=AsyncMock(
            return_value=__import__("uniconn").EnsureResult(
                target="demo.service",
                state="started",
                changed=True,
                ok=True,
                details="Service demo.service started",
                dry_run=False,
            )
        ),
    )

    res1 = await conn.state.ensure_systemd_unit(
        "demo",
        content=unit_content,
        state="started",
        enabled=True,
        sudo=True,
    )
    assert res1.changed is True
    assert res1.ok is True
    assert any("daemon-reload" in c.args[0] for c in run_mock.await_args_list)
    svc_mock.assert_awaited_once()

    # Сценарий 2: unit-файл НЕ изменился -> daemon-reload НЕ вызывается
    run_mock.reset_mock()
    mocker.patch.object(
        conn.state,
        "ensure_file",
        new=AsyncMock(
            return_value=__import__("uniconn").EnsureResult(
                target="/etc/systemd/system/demo.service",
                state="present",
                changed=False,
                ok=True,
                details="already in desired state",
                dry_run=False,
            )
        ),
    )
    mocker.patch.object(
        conn.state,
        "ensure_service",
        new=AsyncMock(
            return_value=__import__("uniconn").EnsureResult(
                target="demo.service",
                state="started",
                changed=False,
                ok=True,
                details="already started",
                dry_run=False,
            )
        ),
    )

    res2 = await conn.state.ensure_systemd_unit(
        "demo.service",
        content=unit_content,
        state="started",
        enabled=True,
        sudo=True,
    )
    assert res2.changed is False
    assert not any("daemon-reload" in c.args[0] for c in run_mock.await_args_list)


@pytest.mark.asyncio
async def test_ensure_sysctl_present_and_absent(tmp_path: Path, mocker: pytest.MonkeyPatch) -> None:
    """ensure_sysctl идемпотентно управляет параметром в файле конфигурации и вызывает sysctl -w при reload=True."""
    sysctl_conf = tmp_path / "99-uniconn.conf"

    async with Connection.from_uri("local://localhost") as conn:
        run_calls: list[str] = []

        async def fake_sysctl_run(cmd: str, **kw: object) -> Result:
            run_calls.append(cmd)
            if cmd.startswith("test -f "):
                return Result(
                    exit_code=0 if sysctl_conf.exists() else 1,
                    stdout="",
                    stderr="",
                    duration=0.01,
                    command=cmd,
                )
            if cmd.startswith("cat -- "):
                if not sysctl_conf.exists():
                    return Result(exit_code=1, stdout="", stderr="not found", duration=0.01, command=cmd)
                return Result(
                    exit_code=0,
                    stdout=sysctl_conf.read_text(encoding="utf-8"),
                    stderr="",
                    duration=0.01,
                    command=cmd,
                )
            if cmd.startswith("sysctl -n net.ipv4.ip_forward"):
                val = "1\n" if sysctl_conf.exists() and "net.ipv4.ip_forward = 1" in sysctl_conf.read_text() else "0\n"
                return Result(exit_code=0, stdout=val, stderr="", duration=0.01, command=cmd)
            return Result(exit_code=0, stdout="net.ipv4.ip_forward = 1\n", stderr="", duration=0.01, command=cmd)

        mocker.patch.object(conn, "run", side_effect=fake_sysctl_run)

        # 1. Dry-run
        dry = await conn.state.ensure_sysctl(
            "net.ipv4.ip_forward",
            1,
            config_file=str(sysctl_conf),
            sudo=False,
            dry_run=True,
        )
        assert dry.changed is True
        assert dry.diff is not None
        assert "+net.ipv4.ip_forward = 1" in dry.diff

        # 2. Применение параметра
        res1 = await conn.state.ensure_sysctl(
            "net.ipv4.ip_forward",
            1,
            config_file=str(sysctl_conf),
            reload=True,
            sudo=False,
        )
        assert res1.changed is True
        assert "net.ipv4.ip_forward = 1" in sysctl_conf.read_text(encoding="utf-8")
        assert any("sysctl -w" in c for c in run_calls)

        # 3. Повторный вызов (идемпотентность)
        run_calls.clear()
        res2 = await conn.state.ensure_sysctl(
            "net.ipv4.ip_forward",
            1,
            config_file=str(sysctl_conf),
            reload=True,
            sudo=False,
        )
        assert res2.changed is False
        assert not any("sysctl -w" in c for c in run_calls)

        # 4. Удаление параметра (state="absent")
        res3 = await conn.state.ensure_sysctl(
            "net.ipv4.ip_forward",
            1,
            state="absent",
            config_file=str(sysctl_conf),
            sudo=False,
        )
        assert res3.changed is True
        assert "net.ipv4.ip_forward" not in sysctl_conf.read_text(encoding="utf-8")


# ─── Unit 3: Паритет SyncConnection, ConnectionPool, SyncConnectionPool и CLI ───


def test_sync_connection_files_and_state_parity(tmp_path: Path, mocker: pytest.MonkeyPatch) -> None:
    """SyncConnection поддерживает atomic, checksum, verify и системные примитивы через .files/.state."""
    from uniconn import SyncConnection

    f_path = tmp_path / "sync_atomic.txt"
    with SyncConnection.from_uri("local://localhost") as sconn:
        sconn.files.write_file(f_path, "sync-payload\n", mode=0o600, atomic=True)
        assert f_path.read_text(encoding="utf-8") == "sync-payload\n"
        assert sconn.files.checksum(f_path, "sha256") == hashlib.sha256(b"sync-payload\n").hexdigest()

        # Проверяем наличие и вызов синхронных методов ensure_* на sconn.state
        for method_name in (
            "ensure_user",
            "ensure_authorized_key",
            "ensure_systemd_unit",
            "ensure_sysctl",
        ):
            assert hasattr(sconn.state, method_name)

        sysctl_conf = tmp_path / "sync-sysctl.conf"
        mocker.patch.object(
            sconn._async_conn,
            "run",
            new=AsyncMock(
                return_value=Result(
                    exit_code=0,
                    stdout="1\n",
                    stderr="",
                    duration=0.01,
                    command="sysctl",
                )
            ),
        )
        res = sconn.state.ensure_sysctl(
            "vm.swappiness",
            10,
            config_file=str(sysctl_conf),
            reload=False,
            sudo=False,
        )
        assert res.changed is True
        assert "vm.swappiness = 10" in sysctl_conf.read_text(encoding="utf-8")


# ─── Unit 3: Обработчики событий изменения (Change Handlers / notify & batch_notifications) ───


@pytest.mark.asyncio
async def test_ensure_file_notify_only_on_real_change_and_skip_in_dry_run(
    tmp_path: Path, mocker: pytest.MonkeyPatch
) -> None:
    """notify вызывается только при changed=True и dry_run=False, пропуская вызов при повторном прогоне и dry_run."""
    conf_file = tmp_path / "nginx.conf"
    async with Connection.from_uri("local://localhost") as conn:
        svc_mock = mocker.patch.object(
            conn.state,
            "ensure_service",
            new=AsyncMock(
                return_value= Result(
                    exit_code=0,
                    stdout="reloaded",
                    stderr="",
                    duration=0.01,
                    command="systemctl reload nginx",
                )
            ),
        )

        # 1. В режиме dry_run=True обработчик НЕ вызывается, но notified=True фиксируется в EnsureResult
        dry_res = await conn.state.ensure_file(
            conf_file,
            content="worker_processes 4;\n",
            dry_run=True,
            notify=lambda: conn.state.ensure_service("nginx", state="reloaded"),
        )
        assert dry_res.changed is True
        assert dry_res.dry_run is True
        assert dry_res.notified is True
        assert dry_res.notify_results == ()
        assert svc_mock.await_count == 0

        # 2. Реальное создание файла (changed=True) -> notify вызывается ровно 1 раз
        res1 = await conn.state.ensure_file(
            conf_file,
            content="worker_processes 4;\n",
            notify=lambda: conn.state.ensure_service("nginx", state="reloaded"),
        )
        assert res1.changed is True
        assert res1.notified is True
        assert len(res1.notify_results) == 1
        assert svc_mock.await_count == 1
        svc_mock.assert_awaited_once_with("nginx", state="reloaded")
        serialized = res1.to_dict()
        assert serialized["notified"] is True
        assert len(serialized["notify_results"]) == 1
        assert serialized["notify_results"][0]["command"] == "systemctl reload nginx"

        # 3. Повторный вызов с тем же содержимым (changed=False) -> notify НЕ вызывается
        res2 = await conn.state.ensure_file(
            conf_file,
            content="worker_processes 4;\n",
            notify=lambda: conn.state.ensure_service("nginx", state="reloaded"),
        )
        assert res2.changed is False
        assert res2.notified is False
        assert res2.notify_results == ()
        assert svc_mock.await_count == 1


@pytest.mark.asyncio
async def test_notify_supported_across_all_ensure_methods(
    tmp_path: Path, mocker: pytest.MonkeyPatch
) -> None:
    """Параметр notify поддерживается во всех 9 методах conn.state.ensure_*."""
    from uniconn import EnsureResult

    conn = Connection.from_uri("ssh://root@10.0.0.5")
    mocker.patch.object(conn.transport, "connect", new=AsyncMock())
    mocker.patch.object(
        type(conn.transport), "is_connected", new_callable=mocker.PropertyMock, return_value=True
    )

    triggered_targets: list[str] = []

    def record_change(result: EnsureResult) -> str:
        triggered_targets.append(result.target)
        return f"ack:{result.target}"

    # Мокируем внутренние функции доменных модулей, чтобы изолированно проверить фасад StateManagementService
    for attr_name, target_label in (
        ("_ensure_package", "nginx"),
        ("_ensure_service", "nginx.service"),
        ("_ensure_line", "/etc/hosts"),
        ("_ensure_file", "/etc/app.conf"),
        ("_ensure_directory", "/var/lib/app"),
        ("_ensure_user", "deploy"),
        ("_ensure_authorized_key", "/home/deploy/.ssh/authorized_keys"),
        ("_ensure_systemd_unit", "app.service"),
        ("_ensure_sysctl", "net.ipv4.ip_forward"),
    ):
        mocker.patch(
            f"uniconn.services.provisioning.facade.{attr_name}",
            new=AsyncMock(
                return_value=EnsureResult(
                    target=target_label,
                    state="present",
                    changed=True,
                    ok=True,
                    details=f"Modified {target_label}",
                )
            ),
        )

    r_pkg = await conn.state.ensure_package("nginx", notify=record_change)
    r_svc = await conn.state.ensure_service("nginx.service", notify=record_change)
    r_line = await conn.state.ensure_line(tmp_path / "hosts", "127.0.0.1 local", notify=record_change)
    r_file = await conn.state.ensure_file(tmp_path / "app.conf", content="x=1", notify=record_change)
    r_dir = await conn.state.ensure_directory(tmp_path / "app_dir", notify=record_change)
    r_usr = await conn.state.ensure_user("deploy", notify=record_change)
    r_key = await conn.state.ensure_authorized_key("deploy", "ssh-ed25519 AAAA", notify=record_change)
    r_unit = await conn.state.ensure_systemd_unit("app.service", content="[Unit]", notify=record_change)
    r_sys = await conn.state.ensure_sysctl("net.ipv4.ip_forward", 1, notify=record_change)

    all_results = [r_pkg, r_svc, r_line, r_file, r_dir, r_usr, r_key, r_unit, r_sys]
    assert all(r.notified is True for r in all_results)
    assert [r.notify_results[0] for r in all_results] == [f"ack:{t}" for t in triggered_targets]
    assert len(triggered_targets) == 9


@pytest.mark.asyncio
async def test_notify_handler_signatures_failure_propagation_and_validation(tmp_path: Path) -> None:
    """notify поддерживает 0/1/2 аргумента, дефолтные параметры, обратный порядок (result, conn) и раннюю валидацию."""
    from uniconn import EnsureResult

    target = tmp_path / "multi.conf"
    untouched = tmp_path / "should_not_be_created.conf"
    calls: list[tuple[str, str]] = []

    def handler_with_default(force: bool = False) -> str:
        calls.append(("default_arg", f"force={force}"))
        return f"default:{force}"

    def handler_reversed_two_args(result: EnsureResult, conn: Connection) -> str:
        calls.append(("reversed_args", f"{Path(result.target).name}@{conn.transport_name}"))
        return "reversed_ok"

    async with Connection.from_uri("local://localhost") as conn:
        # 1. Валидация notify происходит ДО мутации файла на хосте
        with pytest.raises(TypeError, match="Unsupported notify specification"):
            await conn.state.ensure_file(untouched, content="bad\n", notify=12345)  # type: ignore[arg-type]
        assert not untouched.exists()

        with pytest.raises(TypeError, match="requires 3 positional arguments"):
            await conn.state.ensure_file(untouched, content="bad\n", notify=lambda a, b, c: None)  # type: ignore[arg-type]
        assert not untouched.exists()

        with pytest.raises(ValueError, match="Notify handler name cannot be empty"):
            await conn.state.ensure_file(untouched, content="bad\n", notify=("   ", lambda: None))
        assert not untouched.exists()

        # 2. Все варианты сигнатур (0 арг, 1 арг conn, 1 арг result, дефолтный параметр, 2 арг в обоих порядках)
        res = await conn.state.ensure_file(
            target,
            content="v=1\n",
            notify=[
                lambda: calls.append(("zero_arg", "ok")),
                lambda c: calls.append(("conn_arg", c.transport_name)),
                lambda result: calls.append(("res_arg", result.target)),
                handler_with_default,
                lambda c, r: calls.append(("both_args", f"{c.transport_name}:{Path(r.target).name}")),
                handler_reversed_two_args,
                ("named_handler", lambda: "named_done"),
            ],
        )
        assert res.notified is True
        assert res.ok is True
        assert calls == [
            ("zero_arg", "ok"),
            ("conn_arg", "local"),
            ("res_arg", str(target)),
            ("default_arg", "force=False"),
            ("both_args", "local:multi.conf"),
            ("reversed_args", "multi.conf@local"),
        ]
        assert res.notify_results[-1] == "named_done"

        # 3. Если обработчик возвращает EnsureResult или Result с ok=False, итоговый EnsureResult получает ok=False
        res_fail = await conn.state.ensure_file(
            target,
            content="v=2\n",
            notify=lambda: EnsureResult(
                target="nginx",
                state="reloaded",
                changed=False,
                ok=False,
                details="nginx reload syntax error",
            ),
        )
        assert res_fail.changed is True
        assert res_fail.notified is True
        assert res_fail.ok is False
        assert "notify failed: nginx reload syntax error" in res_fail.details


@pytest.mark.asyncio
async def test_batch_notifications_deduplicates_named_and_inline_lambdas(tmp_path: Path) -> None:
    """batch_notifications() дедуплицирует обработчики, различает замыкания и повышает dry_run до реального вызова."""
    f1 = tmp_path / "site_a.conf"
    f2 = tmp_path / "site_b.conf"
    f3 = tmp_path / "site_c.conf"
    f_cascade = tmp_path / "cascade.conf"
    reload_calls: list[str] = []

    async def reload_nginx() -> str:
        reload_calls.append("nginx_reloaded")
        return "reloaded_ok"

    def make_service_notifier(svc_name: str):
        return lambda: reload_calls.append(f"svc:{svc_name}")

    async with Connection.from_uri("local://localhost") as conn:
        async with conn.state.batch_notifications() as batch:
            # 1. Сначала dry_run=True регистрирует отложенный обработчик, затем реальный вызов (dry_run=False)
            # с тем же ключом должен повысить запись так, чтобы на выходе из блока обработчик реально выполнился!
            r_dry = await conn.state.ensure_file(
                f1,
                content="server_name a;\n",
                dry_run=True,
                notify=lambda: reload_nginx(),
            )
            assert r_dry.changed is True
            assert r_dry.dry_run is True
            assert r_dry.notified is True
            assert r_dry.notify_results == ()

            r1 = await conn.state.ensure_file(
                f1,
                content="server_name a;\n",
                notify=lambda: reload_nginx(),
            )
            r2 = await conn.state.ensure_file(
                f2,
                content="server_name b;\n",
                notify=lambda: reload_nginx(),
            )
            # Фабричные lambda с одинаковым значением замыкания дедуплицируются, а с разным — нет
            await conn.state.ensure_file(
                f1,
                content="server_name a2;\n",
                notify=make_service_notifier("redis"),
            )
            await conn.state.ensure_file(
                f2,
                content="server_name b2;\n",
                notify=make_service_notifier("redis"),
            )
            await conn.state.ensure_file(
                f3,
                content="server_name c1;\n",
                notify=make_service_notifier("postgres"),
            )
            # Повторная запись без изменений не увеличивает счётчик триггеров
            r_noop = await conn.state.ensure_file(
                f3,
                content="server_name c1;\n",
                notify=make_service_notifier("postgres"),
            )
            assert r1.notified is True
            assert r2.notified is True
            assert r_noop.notified is False
            assert reload_calls == []
            assert batch.triggered_count == 6
            assert batch.pending_count == 3

        assert reload_calls == ["nginx_reloaded", "svc:redis", "svc:postgres"]
        assert batch.executed_count == 3
        assert batch.ok is True

        # 2. Каскадные уведомления: обработчик внутри flush() сам вызывает ensure_file(..., notify=...)
        cascade_events: list[str] = []
        async with conn.state.batch_notifications() as cascade_batch:
            await conn.state.ensure_file(
                f1,
                content="trigger_cascade\n",
                notify=(
                    "step1",
                    lambda: conn.state.ensure_file(
                        f_cascade,
                        content="generated_by_step1\n",
                        notify=("step2", lambda: cascade_events.append("step2_done")),
                    ),
                ),
            )
        assert f_cascade.read_text(encoding="utf-8") == "generated_by_step1\n"
        assert cascade_events == ["step2_done"]
        assert cascade_batch.executed_count == 2

        # 3. При возникновении необработанного исключения внутри блока отложенные обработчики не вызываются
        with pytest.raises(RuntimeError, match="abort deployment"):
            async with conn.state.batch_notifications() as aborted_batch:
                await conn.state.ensure_file(
                    f3,
                    content="server_name abort;\n",
                    notify=("reload_nginx", reload_nginx),
                )
                assert aborted_batch.pending_count == 1
                raise RuntimeError("abort deployment")

        assert reload_calls == ["nginx_reloaded", "svc:redis", "svc:postgres"]


def test_sync_connection_and_pool_notify_and_batch_notifications(tmp_path: Path) -> None:
    """SyncConnection и ConnectionPool поддерживают notify и batch_notifications без deadlock и RuntimeWarning."""
    from uniconn import ConnectionPool

    cfg_sync = tmp_path / "sync_service.conf"
    cfg_batch_1 = tmp_path / "sync_b1.conf"
    cfg_batch_2 = tmp_path / "sync_b2.conf"
    sync_events: list[str] = []

    with Connection.from_uri("local://localhost").to_sync() as sconn:
        # Вызов синхронного метода sconn.run(...) прямо внутри notify-колбэка (проверка отсутствия deadlock в портале)
        res = sconn.state.ensure_file(
            cfg_sync,
            content="enabled = true\n",
            notify=lambda: sconn.run("echo sync-reloaded"),
        )
        assert res.changed is True
        assert res.notified is True
        assert res.notify_results[0].text == "sync-reloaded"

        # Синхронный контекст batch_notifications()
        with sconn.state.batch_notifications() as batch:
            sconn.state.ensure_file(
                cfg_batch_1,
                content="k1=1\n",
                notify=("sync_reload", lambda: sync_events.append("reloaded")),
            )
            sconn.state.ensure_file(
                cfg_batch_2,
                content="k2=2\n",
                notify=("sync_reload", lambda: sync_events.append("reloaded")),
            )
            assert sync_events == []
        assert sync_events == ["reloaded"]
        assert batch.triggered_count == 2
        assert batch.executed_count == 1

    # Fan-out и групповой batch_notifications() через ConnectionPool / SyncConnectionPool
    pool_file_1 = tmp_path / "pool_notify_1.conf"
    pool_file_2 = tmp_path / "pool_notify_2.conf"
    notified_hosts: list[str] = []
    c1 = Connection.from_uri("local://").with_overrides(host="web-01")
    c2 = Connection.from_uri("local://").with_overrides(host="web-02")
    with ConnectionPool([c1, c2], max_concurrent=1).to_sync() as spool:
        with spool.state.batch_notifications() as pbatch:
            spool.state.ensure_file(
                pool_file_1,
                content="cluster_mode = on\n",
                notify=("reload_cluster", lambda conn: notified_hosts.append(conn.config.host or "unknown")),
            )
            spool.state.ensure_file(
                pool_file_2,
                content="workers = 4\n",
                notify=("reload_cluster", lambda conn: notified_hosts.append(conn.config.host or "unknown")),
            )
            assert notified_hosts == []
        # Хотя изменились 2 файла, благодаря batch_notifications() обработчик вызвался только 1 раз
        assert len(notified_hosts) == 1
        assert pbatch.triggered_count == 2
        assert pbatch.executed_count == 1
        assert pbatch.ok is True


def test_facade_lazy_impl_caching_and_mock_patch_cleanup() -> None:
    """``facade.__getattr__`` и ``_get_impl`` кэшируют функции и корректно работают с ``mock.patch``."""
    from uniconn.services.provisioning import facade, system

    facade.__dict__.pop("_ensure_sysctl", None)
    assert "_ensure_sysctl" in dir(facade)

    # 1. Патчинг до первого обращения к ленивому атрибуту не оставляет мок в globals()
    with patch("uniconn.services.provisioning.facade._ensure_sysctl", new_callable=AsyncMock) as mocked_first:
        assert facade._get_impl("_ensure_sysctl") is mocked_first
    assert facade.__dict__.get("_ensure_sysctl") is not mocked_first

    # 2. После выхода из patch ленивая загрузка возвращает и кэширует реальную функцию в globals()
    resolved = facade._ensure_sysctl
    assert resolved is system.ensure_sysctl
    assert facade.__dict__["_ensure_sysctl"] is system.ensure_sysctl
    assert facade._get_impl("_ensure_sysctl") is system.ensure_sysctl

    # 3. Повторный patch поверх кэшированного атрибута корректно восстанавливает реальную функцию
    with patch("uniconn.services.provisioning.facade._ensure_sysctl", new_callable=AsyncMock) as mocked_second:
        assert facade._get_impl("_ensure_sysctl") is mocked_second
    assert facade._ensure_sysctl is system.ensure_sysctl
    assert facade._get_impl("_ensure_sysctl") is system.ensure_sysctl

    with pytest.raises(AttributeError):
        _ = facade._nonexistent_provisioning_impl


class TestProvisioningSystemValidation:
    """Проверка валидации параметров в ensure_user, ensure_authorized_key, ensure_systemd_unit и ensure_sysctl."""

    @pytest.mark.asyncio
    async def test_ensure_systemd_unit_rejects_path_traversal(self) -> None:
        from uniconn import Connection

        async with Connection.from_uri("local://", dry_run=True) as conn:
            for bad_unit in ("../../etc/cron.d/pwn", "../evil.service", "/etc/passwd", "-bad.service"):
                with pytest.raises(ValueError, match="Invalid systemd unit name"):
                    await conn.state.ensure_systemd_unit(bad_unit, content="[Unit]\n")

    @pytest.mark.asyncio
    async def test_ensure_sysctl_rejects_key_and_value_injection(self) -> None:
        from uniconn import Connection

        async with Connection.from_uri("local://", dry_run=True) as conn:
            for bad_key in ("../etc/passwd", "net.ipv4.ip_forward\nkernel.sysrq", "-e", "a..b"):
                with pytest.raises(ValueError, match="Invalid sysctl parameter name"):
                    await conn.state.ensure_sysctl(bad_key, 1)

            with pytest.raises(ValueError, match="Invalid sysctl parameter value"):
                await conn.state.ensure_sysctl("net.ipv4.ip_forward", "1\nkernel.sysrq = 1")

    @pytest.mark.asyncio
    async def test_ensure_user_validates_username_and_updates_groups_without_primary_group(
        self,
    ) -> None:
        from typing import Any

        from uniconn import Connection, Result

        async with Connection.from_uri("local://", dry_run=True) as conn:
            for bad_user in ("-o", "root;id", "user name", "../etc", ""):
                with pytest.raises(ValueError, match="Invalid system username"):
                    await conn.state.ensure_user(bad_user)

            with pytest.raises(ValueError, match="Invalid system username"):
                await conn.state.ensure_authorized_key("root/../../etc", "ssh-ed25519 AAAAC3Nza...")
            with pytest.raises(ValueError, match="Invalid system username"):
                await conn.state.ensure_user("alice", groups=["docker,sudo"])

        conn_mock = Connection.from_uri("local://")
        recorded_cmds: list[str] = []

        async def _fake_run(cmd: str, **kwargs: Any) -> Result:
            recorded_cmds.append(cmd)
            if cmd.startswith("getent passwd"):
                return Result(
                    exit_code=0,
                    stdout="deploy:x:1001:1001::/home/deploy:/bin/bash\n",
                    stderr="",
                    duration=0.01,
                    command=cmd,
                )
            if cmd.startswith("id -Gn"):
                return Result(
                    exit_code=0,
                    stdout="deploy\n",
                    stderr="",
                    duration=0.01,
                    command=cmd,
                )
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)

        conn_mock.run = _fake_run  # type: ignore[method-assign]
        res = await conn_mock.state.ensure_user("deploy", groups=["docker", "wheel"])
        assert res.ok is True
        assert res.changed is True
        assert any("usermod -G" in c for c in recorded_cmds)


def test_useradd_uid_validation_rejects_non_int_and_bool() -> None:
    """build_useradd_command отклоняет bool и строковые значения в uid."""
    from uniconn.services.provisioning.system import build_useradd_command

    cmd = build_useradd_command(
        "deploy", uid=1001, group=None, groups=None, shell=None, home=None, create_home=True, system=False
    )
    assert "-u 1001" in cmd
    with pytest.raises(ValueError, match="Invalid numeric UID"):
        build_useradd_command(
            "deploy",
            uid="1001; id",  # type: ignore[arg-type]
            group=None,
            groups=None,
            shell=None,
            home=None,
            create_home=True,
            system=False,
        )
    with pytest.raises(ValueError, match="Invalid numeric UID"):
        build_useradd_command(
            "deploy",
            uid=True,
            group=None,
            groups=None,
            shell=None,
            home=None,
            create_home=True,
            system=False,
        )


@pytest.mark.asyncio
async def test_ensure_authorized_key_sudo_never_wipes_keys_on_read_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ensure_authorized_key(sudo=True) falls back to sudo cat and fails safely instead of wiping keys."""
    from uniconn.services.facts_models import FACT_COLLECTION_SCRIPT
    from uniconn.services.provisioning.packages import DnfYumStrategy, ZypperStrategy
    from uniconn.services.provisioning.service_managers import OpenRCStrategy, SysVStrategy

    assert FACT_COLLECTION_SCRIPT.startswith("export LC_ALL=C LANG=C")
    assert "makecache" in DnfYumStrategy("dnf").install_cmd("nginx", update_cache=True)
    assert "refresh" in ZypperStrategy().install_cmd("nginx", update_cache=True)
    with pytest.raises(ValueError):
        DnfYumStrategy("dnf").install_cmd("-evil-flag")
    assert "S[0-9][0-9]" in SysVStrategy().is_enabled_cmd("cron")
    assert 'ENVIRON["UNICONN_SVC"]' in OpenRCStrategy().is_enabled_cmd("cron")

    conn = Connection.local()
    monkeypatch.setattr(type(conn), "transport_name", property(lambda self: "ssh"))
    write_mock = AsyncMock(return_value=None)
    monkeypatch.setattr(conn.files, "exists", AsyncMock(return_value=True))
    monkeypatch.setattr(conn.files, "read_file", AsyncMock(side_effect=PermissionError("denied")))
    monkeypatch.setattr(conn.files, "write_file", write_mock)

    # 1. If sudo cat also fails -> ok=False, write never called
    async def _fail_sudo(cmd: str, **kw: object) -> Result:
        if cmd.startswith("getent "):
            return Result(exit_code=0, stdout="bob:x:1000:1000::/home/bob:/bin/bash\n", stderr="", duration=0.0, command=cmd)
        return Result(exit_code=1, stdout="", stderr="sudo denied", duration=0.0, command=cmd)

    monkeypatch.setattr(conn, "run", _fail_sudo)
    res_fail = await conn.state.ensure_authorized_key("bob", "ssh-ed25519 AAAnew bob", sudo=True)
    assert res_fail.ok is False
    write_mock.assert_not_awaited()

    # 2. If sudo cat succeeds -> existing key is preserved in diff
    async def _ok_sudo(cmd: str, **kw: object) -> Result:
        if cmd.startswith("getent "):
            return Result(exit_code=0, stdout="bob:x:1000:1000::/home/bob:/bin/bash\n", stderr="", duration=0.0, command=cmd)
        if cmd.startswith("cat -- "):
            return Result(exit_code=0, stdout="ssh-ed25519 AAAexisting bob\n", stderr="", duration=0.0, command=cmd)
        return Result(exit_code=0, stdout="", stderr="", duration=0.0, command=cmd)

    monkeypatch.setattr(conn, "run", _ok_sudo)
    res_dry = await conn.state.ensure_authorized_key("bob", "ssh-ed25519 AAAnew bob", sudo=True, dry_run=True)
    assert res_dry.ok is True
    assert res_dry.diff is not None
    assert "AAAexisting" in res_dry.diff
    assert "+ssh-ed25519 AAAnew bob" in res_dry.diff
    assert "-ssh-ed25519 AAAexisting" not in res_dry.diff


@pytest.mark.asyncio
async def test_notification_batch_executes_remaining_handlers_on_failure() -> None:
    """NotificationBatch.flush() continues running subsequent handlers even if an earlier one fails."""
    from uniconn.result import EnsureResult
    from uniconn.services.provisioning._notify import NotificationBatch

    ran: list[str] = []

    async def _boom(_c: object, _r: object) -> str:
        ran.append("boom")
        raise RuntimeError("handler failed")

    async def _ok(_c: object, _r: object) -> str:
        ran.append("ok")
        return "reloaded"

    conn = Connection.local()
    batch = NotificationBatch(conn.state)
    dummy_res = EnsureResult(target="x", state="present", changed=True, ok=True, details="ok")
    batch.enqueue("k1", "boom", _boom, conn, dummy_res)
    batch.enqueue("k2", "ok", _ok, conn, dummy_res)

    with pytest.raises(RuntimeError, match="handler failed"):
        await batch.flush()
    assert ran == ["boom", "ok"]


@pytest.mark.asyncio
async def test_ensure_line_sudo_passes_sudo_to_backup_and_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ensure_line(sudo=True) forwards sudo to both backup creation and file write on remote hosts."""
    conn = Connection.from_uri("local://")
    monkeypatch.setattr(type(conn), "transport_name", property(lambda self: "ssh"))
    monkeypatch.setattr(conn.files, "exists", AsyncMock(return_value=True))
    monkeypatch.setattr(conn.files, "read_file", AsyncMock(return_value="a = 1\n"))
    write_mock = AsyncMock(return_value=None)
    monkeypatch.setattr(conn.files, "write_file", write_mock)
    backup_mock = AsyncMock(return_value="/etc/sysctl.conf.bak")
    monkeypatch.setattr("uniconn.services.provisioning.files._create_file_backup", backup_mock)

    res = await conn.state.ensure_line(
        "/etc/sysctl.conf",
        "b = 2",
        backup=True,
        sudo=True,
    )
    assert res.ok is True
    assert res.changed is True
    assert backup_mock.await_args is not None
    assert backup_mock.await_args.kwargs["sudo"] is True
    assert write_mock.await_args is not None
    assert write_mock.await_args.kwargs["sudo"] is True


@pytest.mark.asyncio
async def test_probe_and_read_file_ignores_dry_run_and_preserves_binary_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """probe_and_read_file ignores synthetic _dry_run results and reads binary sudo fallback losslessly."""
    from uniconn.services.provisioning._plan import can_inspect_in_dry_run, probe_and_read_file

    conn = Connection.from_uri("local://")
    monkeypatch.setattr(type(conn), "transport_name", property(lambda self: "ssh"))
    monkeypatch.setattr(conn.files, "exists", AsyncMock(return_value=False))

    # 1. Synthetic _dry_run=True Result from test -f must not be treated as existing file
    monkeypatch.setattr(
        conn,
        "run",
        AsyncMock(
            return_value=Result(
                exit_code=0,
                stdout="",
                stderr="",
                duration=0.0,
                command="test -f /root/secret",
                _dry_run=True,
            )
        ),
    )
    exists, data, err = await probe_and_read_file(conn, "/root/secret", sudo=True, encoding="utf-8")
    assert exists is False
    assert data is None
    assert err is None

    # 2. _force_dry_run=True blocks sudo shell fallback (never treats synthetic dry-run as real file)
    #    while preserving read-only non-sudo inspection (e.g. MCP live_plan diffs).
    from uniconn.services.provisioning._plan import _can_use_sudo_shell

    conn._transport._connected = True
    conn._force_dry_run = True  # type: ignore[attr-defined]
    assert can_inspect_in_dry_run(conn) is True
    assert _can_use_sudo_shell(conn, sudo=True) is False
    conn._force_dry_run = False  # type: ignore[attr-defined]
    conn._transport._connected = False

    # 3. Binary sudo fallback uses run_bytes without U+FFFD corruption
    raw_secret = b"\xff\xfe\x00\x80binary-data"
    monkeypatch.setattr(conn.files, "exists", AsyncMock(return_value=True))
    monkeypatch.setattr(conn.files, "read_file", AsyncMock(side_effect=PermissionError("denied")))
    monkeypatch.setattr(conn, "run_bytes", AsyncMock(return_value=raw_secret))
    exists_bin, data_bin, err_bin = await probe_and_read_file(
        conn, "/etc/secret.bin", sudo=True, encoding=None
    )
    assert exists_bin is True
    assert data_bin == raw_secret
    assert err_bin is None
