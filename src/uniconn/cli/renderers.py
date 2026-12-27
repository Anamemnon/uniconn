# src/uniconn/cli/renderers.py
"""Унифицированный рендеринг вывода CLI (Rich Panel / Table / JSON / Plain), сборка пула и тестовый раннер."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import sys
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

try:
    import cyclopts
    from cyclopts import Parameter
    from rich import box
    from rich.console import Console
    from rich.markup import escape as rich_escape
    from rich.panel import Panel
    from rich.table import Table

    HAVE_CLI_DEPS = True
except ImportError:
    cyclopts: Any = None
    Parameter: Any = None
    box: Any = None
    Console: Any = None
    rich_escape: Any = None
    Panel: Any = None
    Table: Any = None
    HAVE_CLI_DEPS = False


def check_cli_deps() -> None:
    """Проверить наличие CLI зависимостей (``cyclopts`` и ``rich``)."""
    if not HAVE_CLI_DEPS:
        print(
            "CLI dependencies not installed. Install: pip install uniconn[cli]",
            file=sys.stderr,
        )
        sys.exit(1)


@dataclass(slots=True)
class CliResult:
    """Результат вызова CLI-приложения через ``CliRunner``."""

    exit_code: int
    stdout: str
    stderr: str
    exception: BaseException | None = None

    @property
    def output(self) -> str:
        """Объединённый вывод (stdout + stderr)."""
        return self.stdout + self.stderr


class CliRunner:
    """Тестовый раннер для вызова ``cyclopts.App`` с перехватом потоков ввода-вывода."""

    def invoke(
        self,
        app: Any,
        args: list[str] | tuple[str, ...] | str | None = None,
        *,
        input: str | None = None,
    ) -> CliResult:
        """Выполнить команду CLI-приложения и вернуть ``CliResult``."""
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        old_stdin = sys.stdin
        if input is not None:
            sys.stdin = io.StringIO(input)
        exit_code = 0
        exc_caught: BaseException | None = None
        try:
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                target = app.meta if getattr(app, "_meta", None) is not None else app
                target(args)
        except SystemExit as exc:
            if exc.code is None:
                exit_code = 0
            elif isinstance(exc.code, int):
                exit_code = exc.code
            else:
                exit_code = 1
        except BaseException as exc:
            exit_code = 1
            exc_caught = exc
        finally:
            sys.stdin = old_stdin

        return CliResult(
            exit_code=exit_code,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
            exception=exc_caught,
        )


def print_json(console: Any, data: Any) -> None:
    """Вывести сериализованные данные в формате JSON без переноса строк Rich и без подсветки."""
    console.print(
        json.dumps(data, indent=2, ensure_ascii=False),
        soft_wrap=True,
        highlight=False,
        markup=False,
    )


class CLIOutputRenderer:
    """Отвечает за форматирование результатов команд и ошибок в CLI."""

    def __init__(self, console: Any) -> None:
        """Инициализировать рендерер с экземпляром Rich Console."""
        self.console = console

    def print_json(self, data: Any) -> None:
        """Вывести JSON без переноса строк Rich."""
        print_json(self.console, data)

    def print_error_and_exit(
        self,
        error: BaseException,
        title: str = "Exception",
        *,
        output_format: str | None = None,
    ) -> None:
        """Вывести панель с ошибкой (или JSON при ``output_format='json'``) и завершить процесс с кодом 1."""
        if output_format == "json":
            err_payload = {
                "error": str(error),
                "type": type(error).__name__,
                "title": title,
            }
            print_json(self.console, err_payload)
            sys.exit(1)
        safe_err = rich_escape(str(error)) if rich_escape is not None else str(error)
        safe_title = rich_escape(title) if rich_escape is not None else title
        target_console = self.console
        cur_file = getattr(self.console, "file", None)
        if Console is not None and (cur_file is None or cur_file is sys.stdout):
            target_console = Console(
                stderr=True,
                no_color=bool(getattr(self.console, "no_color", False)),
                color_system=getattr(self.console, "color_system", "auto"),
                width=getattr(self.console, "_width", None),
                force_terminal=getattr(self.console, "_force_terminal", None),
            )
        target_console.print(
            Panel(
                f"[red]ERROR:[/red] {safe_err}",
                title=safe_title,
                border_style="red",
            )
        )
        sys.exit(1)

    def render_parsed_data(self, parsed: Any, title: str = "Parsed Output") -> None:
        """Отрисовать спарсенные данные (список словарей или словарь) в виде Rich Table или JSON."""
        if isinstance(parsed, BaseModel):
            parsed = parsed.model_dump()
        elif dataclasses.is_dataclass(parsed) and not isinstance(parsed, type):
            parsed = dataclasses.asdict(parsed)
        elif isinstance(parsed, list):
            parsed = [
                row.model_dump()
                if isinstance(row, BaseModel)
                else (
                    dataclasses.asdict(row)
                    if dataclasses.is_dataclass(row) and not isinstance(row, type)
                    else row
                )
                for row in parsed
            ]

        if isinstance(parsed, list) and parsed and all(isinstance(row, dict) for row in parsed):
            columns: list[str] = []
            for row in parsed:
                for k in row:
                    if str(k) not in columns:
                        columns.append(str(k))
            table = Table(
                title=title,
                box=box.ROUNDED,
                show_header=True,
                header_style="bold cyan",
            )
            for idx, col in enumerate(columns):
                table.add_column(
                    col,
                    style="green",
                    no_wrap=(idx == 0 or col in ("filesystem", "interface", "unit", "command")),
                )
            for row in parsed:
                table.add_row(*(str(row.get(col, "")) for col in columns))
            self.console.print(table)
            return

        if isinstance(parsed, dict) and parsed:
            table = Table(
                title=title,
                box=box.ROUNDED,
                show_header=True,
                header_style="bold cyan",
            )
            table.add_column("Field", style="cyan", overflow="fold")
            table.add_column("Value", style="green", overflow="fold")
            for k, v in parsed.items():
                val_str = json.dumps(v, ensure_ascii=False) if isinstance(v, dict | list) else str(v)
                table.add_row(str(k), val_str)
            self.console.print(table)
            return

        self.print_json(parsed)

    def render_single_result(self, result: Any, output_format: str = "panel") -> None:
        """Вывести результат одиночной команды в формате ``json``, ``plain``, ``table`` или ``panel``."""
        has_parse = getattr(result, "parse_spec", None) is not None

        if output_format == "json":
            self.print_json(result.to_dict())
            if not result.ok:
                sys.exit(result.exit_code)
            return

        if output_format == "plain":
            if has_parse and result.ok:
                self.print_json(result.parsed)
            else:
                if result.stdout:
                    self.console.print(result.stdout.rstrip())
                if result.stderr:
                    self.console.print(result.stderr.rstrip(), style="red")
            if not result.ok:
                sys.exit(result.exit_code)
            return

        if output_format == "table" and has_parse and result.ok:
            self.render_parsed_data(result.parsed, title=f"Parsed: {result.command}")
            return

        if result.ok:
            self.console.print(
                Panel(
                    f"[green]OK[/green] Command executed successfully\n"
                    f"[dim]Time:[/dim] {result.duration:.2f}s | "
                    f"[dim]Exit code:[/dim] {result.exit_code}",
                    title="Result",
                    border_style="green",
                )
            )
            if has_parse:
                self.render_parsed_data(result.parsed, title=f"Parsed: {result.command}")
            elif result.stdout:
                self.console.print("[bold]stdout:[/bold]")
                self.console.print(result.stdout)
            if result.stderr:
                self.console.print("[bold red]stderr:[/bold red]")
                self.console.print(result.stderr)
        else:
            self.console.print(
                Panel(
                    f"[red]FAILED[/red] Command failed\n"
                    f"[dim]Time:[/dim] {result.duration:.2f}s | "
                    f"[dim]Exit code:[/dim] {result.exit_code}",
                    title="Error",
                    border_style="red",
                )
            )
            if result.stdout:
                self.console.print("[bold]stdout:[/bold]")
                self.console.print(result.stdout)
            if result.stderr:
                self.console.print("[bold red]stderr:[/bold red]")
                self.console.print(result.stderr)
            diag = getattr(result, "diagnostic", None)
            if diag is not None:
                self.render_diagnostic_summary(diag)
            sys.exit(result.exit_code)

    def render_diagnostic_summary(self, diag: Any) -> None:
        """Отрисовать панель автоматической диагностики (Self-Healing) в CLI."""
        cat_val = getattr(diag.category, "value", str(diag.category))
        lines: list[str] = [
            f"[bold yellow]Category:[/bold yellow] [bold red]{cat_val}[/bold red]",
            f"[bold yellow]Root Cause:[/bold yellow] {diag.root_cause_hint}",
        ]
        if diag.port_conflict is not None:
            pc = diag.port_conflict
            lines.append(
                f"[bold yellow]Port Conflict:[/bold yellow] {pc.listen_address}:{pc.port}/{pc.protocol} "
                f"(PID={pc.conflicting_pid}, process={pc.conflicting_process})"
            )
        v = diag.vitals
        vital_parts: list[str] = []
        if v.cpu_load_1m is not None:
            vital_parts.append(f"load_1m={v.cpu_load_1m}")
        if v.memory_available_mb is not None and v.memory_total_mb is not None:
            vital_parts.append(f"mem={v.memory_available_mb}/{v.memory_total_mb}MB")
        if v.disk_root_free_mb is not None:
            vital_parts.append(f"disk_root_free={v.disk_root_free_mb}MB")
        if vital_parts:
            lines.append(f"[dim]Vitals: {', '.join(vital_parts)}[/dim]")
        if diag.suggested_actions:
            lines.append("[bold cyan]Suggested Actions:[/bold cyan]")
            for act in diag.suggested_actions:
                lines.append(f"  • {act}")
        self.console.print(
            Panel(
                "\n".join(lines),
                title="Auto-Diagnostic Summary",
                border_style="yellow",
            )
        )


def build_cli_pool(
    cli_pkg: Any,
    host_uris: list[str],
    inventory: str | None,
    group: str | None,
    max_concurrent: int,
    logger: Any,
    *,
    batch_size: int | None = None,
    max_fail_ratio: float = 0.0,
) -> Any:
    """Создать экземпляр ``ConnectionPool`` из списка URI или файла инвентаря."""
    batch_kwargs: dict[str, Any] = {}
    if batch_size is not None:
        batch_kwargs["batch_size"] = batch_size
    if max_fail_ratio != 0.0:
        batch_kwargs["max_fail_ratio"] = max_fail_ratio
    if inventory:
        return cli_pkg.ConnectionPool.from_file(
            inventory,
            group=group,
            max_concurrent=max_concurrent,
            logger=logger,
            **batch_kwargs,
        )
    return cli_pkg.ConnectionPool(
        host_uris,
        max_concurrent=max_concurrent,
        logger=logger,
        **batch_kwargs,
    )


def resolve_pool_target_labels(pool: Any) -> list[str]:
    """Вернуть уникальные метки хостов пула с сохранением совместимости с mock-пулами."""
    key_for_index = getattr(pool, "_key_for_index", None)
    if callable(key_for_index) and isinstance(getattr(pool, "_target_keys", None), list):
        return [str(key_for_index(idx, target)) for idx, target in enumerate(pool._uris)]
    return [str(pool._target_key(target)) for target in pool._uris]

