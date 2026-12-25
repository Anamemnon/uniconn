# tests/unit/services/test_tunnels.py
"""Unit-тесты для TunnelService (forward_local_port и forward_remote_port)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from uniconn import Connection, ConnectionConfig
from uniconn.transports._ssh import SSHTransport


class TestSSHPortForwarding:
    """Тесты прямого и обратного проброса портов (SSH Local / Remote Port Forwarding)."""

    @pytest.mark.asyncio
    async def test_forward_local_and_remote_port_async_and_sync(self) -> None:
        """forward_local_port и forward_remote_port возвращают bound_port и закрывают listener."""
        cfg = ConnectionConfig(transport="ssh", host="bastion.internal", username="ops")
        transport = SSHTransport(cfg)
        transport._connected = True

        local_listener = MagicMock()
        local_listener.get_port = MagicMock(return_value=54321)
        local_listener.close = MagicMock()
        local_listener.wait_closed = AsyncMock()

        remote_listener = MagicMock()
        remote_listener.get_port = MagicMock(return_value=19090)
        remote_listener.close = MagicMock()
        remote_listener.wait_closed = AsyncMock()

        mock_ssh_conn = MagicMock()
        mock_ssh_conn.forward_local_port = AsyncMock(return_value=local_listener)
        mock_ssh_conn.forward_remote_port = AsyncMock(return_value=remote_listener)
        mock_ssh_conn.close = MagicMock()
        mock_ssh_conn.wait_closed = AsyncMock()
        transport._conn = mock_ssh_conn

        conn = Connection.from_config(cfg)
        conn._transport = transport

        async with conn.tunnels.forward_local_port(
            remote_host="10.0.0.5",
            remote_port=5432,
            local_host="127.0.0.1",
            local_port=0,
        ) as bound_port:
            assert bound_port == 54321
            mock_ssh_conn.forward_local_port.assert_awaited_once_with(
                "127.0.0.1", 0, "10.0.0.5", 5432
            )

        local_listener.close.assert_called_once()
        local_listener.wait_closed.assert_awaited_once()

        async with conn.tunnels.forward_remote_port(
            remote_host="0.0.0.0",
            remote_port=0,
            local_host="127.0.0.1",
            local_port=8000,
        ) as r_port:
            assert r_port == 19090
            mock_ssh_conn.forward_remote_port.assert_awaited_once_with(
                "0.0.0.0", 0, "127.0.0.1", 8000
            )

        remote_listener.close.assert_called_once()
        remote_listener.wait_closed.assert_awaited_once()

        import asyncio

        def _check_sync_tunnel() -> None:
            sync_conn = conn.to_sync()
            try:
                with sync_conn.tunnels.forward_local_port("10.0.0.5", 5432) as sync_port:
                    assert sync_port == 54321
            finally:
                sync_conn.close()

        await asyncio.to_thread(_check_sync_tunnel)

    @pytest.mark.asyncio
    async def test_forward_port_unsupported_transport_raises(self) -> None:
        """Для неподдерживаемых транспортов (local://) выбрасывается NotImplementedError."""
        async with Connection.from_uri("local://") as conn:
            with pytest.raises(NotImplementedError, match="forward_local_port not supported"):
                async with conn.tunnels.forward_local_port("127.0.0.1", 5432):
                    pass
