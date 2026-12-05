# src/uniconn/cli/cmd_mcp.py
"""CLI-команды запуска официального MCP-сервера (uniconn mcp) и управления HITL-заявками (uniconn approval)."""

from __future__ import annotations

from typing import Any

from ._mcp_admin import _exec_policy_eval, _register_policy_subcommands, _render_policy_ast
from ._mcp_approvals import _register_approval_subcommands, _render_approval_detail, _render_approval_list
from ._mcp_config import (
    _build_mcp_server_from_args,
    _build_network_auth_and_http_configs,
    _parse_tenant_inventories,
    _resolve_cli_store_path,
    _split_csv,
    build_mcp_client_config,
)
from ._mcp_serve import _register_mcp_serve_command
from .renderers import CLIOutputRenderer

_ = (
    _build_mcp_server_from_args,
    _build_network_auth_and_http_configs,
    _exec_policy_eval,
    _parse_tenant_inventories,
    _render_approval_detail,
    _render_approval_list,
    _render_policy_ast,
    _resolve_cli_store_path,
    _split_csv,
)


def register_mcp_commands(app: Any, console: Any, renderer: CLIOutputRenderer) -> None:
    """Зарегистрировать команду ``mcp`` и подгруппы ``approval``, ``policy`` в Cyclopts-приложении."""
    _register_mcp_serve_command(app, console, renderer)
    _register_approval_subcommands(app, console, renderer)
    _register_policy_subcommands(app, console, renderer)


__all__ = [
    "build_mcp_client_config",
    "register_mcp_commands",
]
