# src/uniconn/cli/_mcp_approvals.py
"""CLI-подкоманды управления очередью HITL-согласований (``uniconn approval ...``)."""

from __future__ import annotations

import asyncio
import os
from typing import Annotated, Any

from ..mcp import ApprovalManager
from ._mcp_config import _resolve_cli_store_path
from .renderers import CLIOutputRenderer, Panel, Parameter, Table, box, cyclopts, print_json


def _render_approval_list(console: Any, reqs: list[Any], output_format: str) -> None:
    if output_format == "json":
        print_json(console, {"approvals": [r.to_public_dict() for r in reqs], "count": len(reqs)})
        return
    if not reqs:
        console.print("[dim]No approval requests found.[/dim]")
        return

    tbl = Table(
        title="Human-in-the-Loop Approval Requests",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
    )
    tbl.add_column("ID", style="bold white", no_wrap=True)
    tbl.add_column("Status", width=11)
    tbl.add_column("Risk", width=12)
    tbl.add_column("Host", style="cyan", width=16)
    tbl.add_column("Tool / Command", style="white")
    tbl.add_column("TTL / Decided By", width=18)

    for r in reqs:
        detail = str(r.command or r.parameters.get("path") or r.tool_name)
        if len(detail) > 48:
            detail = detail[:45] + "..."
        info_col = (
            f"{r.remaining_seconds():.0f}s left"
            if r.status.value == "PENDING"
            else (r.decided_by or r.status.value)
        )
        tbl.add_row(r.approval_id, r.status.value, r.risk_tier.value, r.target_host, detail, str(info_col))
    console.print(tbl)


def _render_approval_detail(console: Any, req: Any, output_format: str) -> None:
    if output_format == "json":
        print_json(console, req.to_public_dict())
        return
    lines = [
        f"[bold]Approval ID[/bold] : {req.approval_id}",
        f"[bold]Status[/bold]      : {req.status.value}",
        f"[bold]Target Host[/bold] : {req.target_host}",
        f"[bold]Tool[/bold]        : {req.tool_name}",
        f"[bold]Risk Tier[/bold]   : {req.risk_tier.value}",
        f"[bold]Reasons[/bold]     : {'; '.join(req.risk_reasons) or '-'}",
    ]
    if req.command:
        lines.append(f"[bold]Command[/bold]     : {req.command}")
    if req.sudo:
        lines.append("[bold]Sudo[/bold]        : True")
    if req.decided_by:
        lines.append(f"[bold]Decided By[/bold]  : {req.decided_by} ({req.decision_reason or 'no comment'})")
    if req.diff:
        lines.append(f"\n[bold]Diff[/bold]:\n{req.diff}")
    console.print(Panel("\n".join(lines), title=f"Approval Request {req.approval_id}", border_style="cyan"))


def _register_approval_subcommands(app: Any, console: Any, renderer: CLIOutputRenderer) -> None:
    approval_app = cyclopts.App(
        name="approval",
        help="Inspect, approve, and reject Human-in-the-Loop (HITL) requests for AI agents",
    )

    @approval_app.command(name="list")
    def approval_list(
        status: Annotated[
            str | None,
            Parameter(
                name=["--status", "-s"],
                help="Filter by status: PENDING, APPROVED, CONSUMED, REJECTED, EXPIRED",
            ),
        ] = None,
        store: Annotated[
            str | None,
            Parameter(
                name=["--store", "--state-db"],
                help="Path to SQLite WAL state database (default: ~/.uniconn/state.db)",
            ),
        ] = None,
        output_format: Annotated[
            str,
            Parameter(name=["--format", "-f"], help="Output format: table, json"),
        ] = "table",
    ) -> None:
        """List Human-in-the-Loop approval requests."""

        async def _op() -> list[Any]:
            async with ApprovalManager(store_path=_resolve_cli_store_path(store)) as mgr:
                return await mgr.list_requests(status=status)

        try:
            reqs = asyncio.run(_op())
        except Exception as exc:
            renderer.print_error_and_exit(exc, title="Approval List Error")
            return
        _render_approval_list(console, reqs, output_format)

    @approval_app.command(name="show")
    def approval_show(
        approval_id: Annotated[str, Parameter(help="Approval request ID (e.g. appr_...)")],
        store: Annotated[
            str | None,
            Parameter(
                name=["--store", "--state-db"],
                help="Path to SQLite WAL state database (default: ~/.uniconn/state.db)",
            ),
        ] = None,
        output_format: Annotated[
            str,
            Parameter(name=["--format", "-f"], help="Output format: panel, json"),
        ] = "panel",
    ) -> None:
        """Show detailed information and unified diff for a specific approval request."""

        async def _op() -> Any:
            async with ApprovalManager(store_path=_resolve_cli_store_path(store)) as mgr:
                return await mgr.get_request(approval_id)

        try:
            req = asyncio.run(_op())
        except Exception as exc:
            renderer.print_error_and_exit(exc, title="Approval Show Error")
            return
        _render_approval_detail(console, req, output_format)

    @approval_app.command(name="approve")
    def approval_approve(
        approval_id: Annotated[str, Parameter(help="Approval request ID to approve (e.g. appr_...)")],
        by: Annotated[
            str | None,
            Parameter(name=["--by", "-b"], help="Operator username or identifier"),
        ] = None,
        reason: Annotated[
            str | None,
            Parameter(name=["--reason", "--comment", "-r", "-m"], help="Approval comment or justification"),
        ] = None,
        store: Annotated[
            str | None,
            Parameter(
                name=["--store", "--state-db"],
                help="Path to SQLite WAL state database (default: ~/.uniconn/state.db)",
            ),
        ] = None,
        output_format: Annotated[
            str,
            Parameter(name=["--format", "-f"], help="Output format: panel, json"),
        ] = "panel",
    ) -> None:
        """Approve a pending Human-in-the-Loop request."""
        operator = by or os.environ.get("USER") or os.environ.get("USERNAME") or "cli_operator"

        async def _op() -> Any:
            async with ApprovalManager(store_path=_resolve_cli_store_path(store)) as mgr:
                return await mgr.approve(approval_id, decided_by=operator, reason=reason)

        try:
            req = asyncio.run(_op())
        except Exception as exc:
            renderer.print_error_and_exit(exc, title="Approval Error")
            return

        if output_format == "json":
            print_json(console, req.to_public_dict())
            return

        console.print(
            Panel(
                f"[bold green]APPROVED[/bold green] {req.approval_id}\n"
                f"[dim]Host:[/dim] {req.target_host} | [dim]Tool:[/dim] {req.tool_name} | "
                f"[dim]Approved by:[/dim] {req.decided_by}",
                title="HITL Approval",
                border_style="green",
            )
        )

    @approval_app.command(name="reject")
    def approval_reject(
        approval_id: Annotated[str, Parameter(help="Approval request ID to reject (e.g. appr_...)")],
        by: Annotated[
            str | None,
            Parameter(name=["--by", "-b"], help="Operator username or identifier"),
        ] = None,
        reason: Annotated[
            str | None,
            Parameter(name=["--reason", "--comment", "-r", "-m"], help="Rejection reason or explanation"),
        ] = None,
        store: Annotated[
            str | None,
            Parameter(
                name=["--store", "--state-db"],
                help="Path to SQLite WAL state database (default: ~/.uniconn/state.db)",
            ),
        ] = None,
        output_format: Annotated[
            str,
            Parameter(name=["--format", "-f"], help="Output format: panel, json"),
        ] = "panel",
    ) -> None:
        """Reject a pending Human-in-the-Loop request."""
        operator = by or os.environ.get("USER") or os.environ.get("USERNAME") or "cli_operator"

        async def _op() -> Any:
            async with ApprovalManager(store_path=_resolve_cli_store_path(store)) as mgr:
                return await mgr.reject(approval_id, decided_by=operator, reason=reason)

        try:
            req = asyncio.run(_op())
        except Exception as exc:
            renderer.print_error_and_exit(exc, title="Rejection Error")
            return

        if output_format == "json":
            print_json(console, req.to_public_dict())
            return

        console.print(
            Panel(
                f"[bold red]REJECTED[/bold red] {req.approval_id}\n"
                f"[dim]Host:[/dim] {req.target_host} | [dim]Tool:[/dim] {req.tool_name} | "
                f"[dim]Rejected by:[/dim] {req.decided_by} ({req.decision_reason or 'no reason'})",
                title="HITL Rejection",
                border_style="red",
            )
        )

    app.command(approval_app)
