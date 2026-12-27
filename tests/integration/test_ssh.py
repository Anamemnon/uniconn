# tests/integration/test_ssh.py
import socket
import time

import pytest
from testcontainers.core.container import DockerContainer

from uniconn import Connection


def _wait_for_ssh_banner(host: str, port: int, *, timeout: float = 30.0) -> None:
    """Дождаться реального ответа SSH-баннера ``SSH-`` от контейнера."""
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0) as sock:
                sock.settimeout(1.0)
                banner = sock.recv(64)
                if banner.startswith(b"SSH-"):
                    return
        except OSError as exc:
            last_err = exc
        time.sleep(0.25)
    raise TimeoutError(f"SSH banner not received from {host}:{port} within {timeout}s (last_err={last_err})")


@pytest.fixture(scope="module")
def ssh_container():
    """Docker контейнер с SSH сервером"""
    container = (
        DockerContainer("linuxserver/openssh-server:latest")
        .with_env("PASSWORD_ACCESS", "true")
        .with_env("USER_NAME", "testuser")
        .with_env("USER_PASSWORD", "testpass")
        .with_exposed_ports(2222)
    )

    container.start()
    try:
        host = container.get_container_host_ip()
        port = int(container.get_exposed_port(2222))
        _wait_for_ssh_banner(host, port, timeout=30.0)
        yield f"ssh://testuser:testpass@{host}:{port}?known_hosts=none"
    finally:
        container.stop()

@pytest.mark.asyncio
@pytest.mark.integration
async def test_real_ssh_connection(ssh_container):
    """Интеграционный тест с реальным SSH сервером"""
    async with Connection.from_uri(ssh_container) as conn:
        result = await conn.run("echo hello")
        assert "hello" in result.stdout
        assert result.exit_code == 0

@pytest.mark.asyncio
@pytest.mark.integration
async def test_ssh_command_failure(ssh_container):
    """Тест обработки ошибок выполнения"""
    from uniconn.exceptions import ExecutionError

    async with Connection.from_uri(ssh_container) as conn:
        result = await conn.run("exit 1", raise_on_error=False)
        assert result.exit_code == 1

        with pytest.raises(ExecutionError):
            await conn.run("exit 1", raise_on_error=True)


@pytest.mark.asyncio
@pytest.mark.integration
async def test_ssh_interactive_shell(ssh_container):
    """Интеграционный тест stateful PTY shell против реального SSH-сервера."""
    async with Connection.from_uri(ssh_container) as conn:
        async with await conn.open_shell() as shell:
            await shell.execute("cd /tmp")
            pwd_res = await shell.execute("pwd")
            assert pwd_res.ok
            assert "/tmp" in pwd_res.stdout

            await shell.execute("export UNICONN_TEST_VAR=42")
            var_res = await shell.execute("echo $UNICONN_TEST_VAR")
            assert var_res.ok
            assert "42" in var_res.stdout
