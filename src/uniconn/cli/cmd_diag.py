# src/uniconn/cli/cmd_diag.py
"""CLI-команда ``uniconn diag`` для сбора статических и потоковых диагностических логов."""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path
from typing import Annotated, Any, cast, get_args

from .._logging import get_logger
from ..background._diagnostic import (
    DiagnosticConfig,
    StreamSourceSpec,
    _coerce_static_logs,
)
from ..background._log_pipeline import ArchiveFormat, resolve_watch_rules
from ..background._naming import sanitize_name
from ..exceptions import ConfigurationError, HardwareFaultDetectedError
from ..services.facts_models import (
    CustomCommandSpec,
    FactSpec,
    FileSourceSpec,
)
from .renderers import (
    CLIOutputRenderer,
    Panel,
    Parameter,
    Table,
    box,
    build_cli_pool,
    print_json,
)

_IDENT_PREFIX_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.+)$", re.DOTALL)


def _split_named_arg(raw: str) -> tuple[str | None, str]:
    """Разделить ``name=value`` на имя и значение только если слева валидный идентификатор."""
    m = _IDENT_PREFIX_RE.match(raw.strip())
    if m:
        return m.group(1), m.group(2)
    return None, raw.strip()


def _build_diag_config(
    *,
    config_file: str | None,
    facts_file: str | None,
    commands: list[str] | None,
    static_files: list[str] | None,
    streams: list[str] | None,
    mode: str,
    watch_rules: list[str] | None,
    out_dir: str,
    archive_format: str | None,
    archive_path: str | None,
    sha256: bool,
    forward_to: list[str] | None,
    forward_remote_dir: str | None,
    checkpoint_interval: float | None,
    name_template: str | None,
    no_pre_facts: bool,
    no_post_facts: bool,
) -> DiagnosticConfig:
    """Собрать итоговый ``DiagnosticConfig`` из файла и CLI-флагов."""
    base_cfg = (
        DiagnosticConfig.from_file(config_file)
        if config_file
        else DiagnosticConfig()
    )
    updates: dict[str, Any] = {
        "local_dir": out_dir,
        "handle_signals": True,
    }
    if facts_file:
        updates["facts"] = FactSpec.from_file(facts_file)
    if no_pre_facts:
        updates["gather_pre_facts"] = False
    if no_post_facts:
        updates["gather_post_facts"] = False
    if archive_format is not None:
        valid_formats = get_args(ArchiveFormat)
        if archive_format not in valid_formats:
            raise ConfigurationError(
                f"Invalid --archive-format {archive_format!r}; expected one of: {', '.join(valid_formats)}"
            )
        updates["archive_format"] = cast(ArchiveFormat, archive_format)
    if archive_path is not None:
        updates["archive_path"] = archive_path
    if sha256:
        updates["write_archive_sha256"] = True
    if forward_to:
        updates["forward_targets"] = list(forward_to)
    if forward_remote_dir is not None:
        updates["forward_remote_dir"] = forward_remote_dir
    if checkpoint_interval is not None and checkpoint_interval > 0:
        updates["archive_interval_seconds"] = float(checkpoint_interval)
    if name_template is not None:
        updates["stream_name_template"] = name_template

    extra_cmds: list[CustomCommandSpec] = list(base_cfg.static_logs.commands)
    extra_files: list[FileSourceSpec] = list(base_cfg.static_logs.files)
    for raw_c in commands or []:
        name, cmd_str = _split_named_arg(raw_c)
        eff_name = name or sanitize_name(cmd_str.split()[0] if cmd_str.split() else "cmd")
        extra_cmds.append(
            CustomCommandSpec(
                name=eff_name,
                command=cmd_str,
                save_as="file",
                when="pre",
                compare_in_diff=False,
                merge_stderr=True,
            )
        )
    for raw_f in static_files or []:
        name, path_str = _split_named_arg(raw_f)
        eff_name = name or sanitize_name(Path(path_str).name or "file")
        extra_files.append(
            FileSourceSpec(
                name=eff_name,
                path=path_str,
                save_as="file",
                when="pre",
                compare_in_diff=False,
            )
        )
    if extra_cmds or extra_files:
        updates["static_logs"] = _coerce_static_logs(
            base_cfg.static_logs.model_copy(
                update={"commands": extra_cmds, "files": extra_files}
            )
        )

    if mode not in ("auto", "stream", "background", "poll"):
        raise ConfigurationError(
            f"Invalid --mode {mode!r}; expected one of: auto, stream, background, poll"
        )
    eff_mode = mode
    extra_streams: list[StreamSourceSpec] = list(base_cfg.streams)
    for raw_s in streams or []:
        name, cmd_str = _split_named_arg(raw_s)
        eff_name = name or sanitize_name(cmd_str.split()[0] if cmd_str.split() else "stream")
        extra_streams.append(
            StreamSourceSpec(
                name=eff_name,
                command=cmd_str,
                mode=eff_mode,  # type: ignore[arg-type]
            )
        )
    if extra_streams:
        updates["streams"] = extra_streams

    if watch_rules:
        combined_rules = list(base_cfg.watch_rules)
        for wr in watch_rules:
            r_name, r_val = _split_named_arg(wr)
            if r_name is not None:
                combined_rules.extend(resolve_watch_rules({r_name: r_val}))
            else:
                combined_rules.extend(resolve_watch_rules(r_val))
        updates["watch_rules"] = combined_rules

    return base_cfg.model_copy(update=updates)


async def _exec_diag(
    cli_pkg: Any,
    console: Any,
    renderer: CLIOutputRenderer,
    host_uris: list[str],
    inventory: str | None,
    group: str | None,
    cfg: DiagnosticConfig,
    duration: float | None,
    max_concurrent: int,
    output_format: str,
    verbose: bool,
) -> None:
    """Выполнить одиночную или групповую диагностику и отрисовать отчёт."""
    logger = get_logger("uniconn.cli", level="DEBUG" if verbose else "INFO")
    sess_ref: Any = None
    try:
        use_pool = bool(inventory) or len(host_uris) > 1
        if not use_pool:
            uri = host_uris[0] if host_uris else "local://"
            async with cli_pkg.Connection.from_uri(uri, logger=logger) as conn:
                sess_ref = conn.diagnostic_session(config=cfg)
                async with sess_ref as sess:
                    if duration is not None:
                        await sess.wait_until_stopped(timeout=float(duration))
                    elif cfg.streams:
                        await sess.wait_until_stopped()
                res = sess.result
            if output_format == "json":
                print_json(console, res.to_manifest_dict() if res else {})
                if res and not res.host_survived:
                    sys.exit(1)
                return
            if res is not None:
                lines = [
                    f"[bold]Host:[/bold] {res.host}",
                    f"[bold]Status:[/bold] {res.status} (survived={res.host_survived})",
                    f"[bold]Duration:[/bold] {res.duration_seconds:.2f}s",
                    f"[bold]Workspace:[/bold] {res.workspace_dir}",
                ]
                if res.archive_path:
                    lines.append(f"[bold]Archive:[/bold] {res.archive_path}")
                if res.archive_sha256:
                    lines.append(f"[bold]SHA-256:[/bold] {res.archive_sha256}")
                lines.append(
                    f"[bold]Streams:[/bold] {len(res.stream_files)}, "
                    f"[bold]Static:[/bold] {len(res.static_artifacts)}, "
                    f"[bold]Matches:[/bold] {len(res.matches)}"
                )
                if res.errors:
                    lines.append(f"[red]Errors:[/red] {', '.join(res.errors)}")
                console.print(Panel("\n".join(lines), title="Diagnostic Summary", border_style="cyan"))
                if not res.host_survived:
                    sys.exit(1)
            return

        pool = build_cli_pool(cli_pkg, host_uris, inventory, group, max_concurrent, logger)
        async with pool.diagnostic_session(config=cfg) as fleet_sess:
            if duration is not None:
                await fleet_sess.wait_until_stopped(timeout=float(duration))
            elif cfg.streams:
                await fleet_sess.wait_until_stopped()
        fres = fleet_sess.result
        if output_format == "json":
            print_json(console, fres.to_manifest_dict() if fres else {})
            if fres and not fres.all_survived:
                sys.exit(1)
            return

        if fres is not None:
            table = Table(
                title=f"Fleet Diagnostic Summary ({len(fres.hosts)} host(s))",
                box=box.ROUNDED,
                show_header=True,
                header_style="bold cyan",
            )
            table.add_column("Host", style="cyan")
            table.add_column("Status")
            table.add_column("Survived")
            table.add_column("Streams", justify="right")
            table.add_column("Static", justify="right")
            table.add_column("Errors", justify="right")
            for hkey, hres in fres.hosts.items():
                table.add_row(
                    hkey,
                    hres.status,
                    "yes" if hres.host_survived else "[red]no[/red]",
                    str(len(hres.stream_files)),
                    str(len(hres.static_artifacts)),
                    str(len(hres.errors)),
                )
            console.print(table)
            if fres.archive_path:
                console.print(f"Fleet archive: {fres.archive_path}")
            if not fres.all_survived:
                sys.exit(1)
    except HardwareFaultDetectedError as exc:
        if output_format == "json" and sess_ref is not None and sess_ref.result is not None:
            print_json(console, sess_ref.result.to_manifest_dict())
            sys.exit(1)
        renderer.print_error_and_exit(exc, output_format=output_format)
    except Exception as exc:
        renderer.print_error_and_exit(exc, output_format=output_format)


def register_diag_commands(app: Any, console: Any, renderer: CLIOutputRenderer) -> None:
    """Зарегистрировать команду ``uniconn diag`` в CLI-приложении."""
    import uniconn.cli as cli_pkg

    @app.command(name="diag")
    def diag_cmd(
        *uris: Annotated[str, Parameter(help="Target connection URIs (defaults to local://)")],
        inventory: Annotated[
            str | None,
            Parameter(name=["--inventory", "-i"], help="Inventory file (.yaml/.json/.toml)"),
        ] = None,
        group: Annotated[
            str | None,
            Parameter(name=["--group", "-g"], help="Host group name in inventory"),
        ] = None,
        config: Annotated[
            str | None,
            Parameter(name=["--config", "-c"], help="DiagnosticConfig file (.yaml/.json/.toml)"),
        ] = None,
        facts_file: Annotated[
            str | None,
            Parameter(name="--facts-file", help="FactSpec file (.yaml/.json/.toml)"),
        ] = None,
        cmd: Annotated[
            list[str] | None,
            Parameter(name="--cmd", help="Static command to capture (repeatable, 'name=cmd' or 'cmd')"),
        ] = None,
        static_file: Annotated[
            list[str] | None,
            Parameter(name="--static-file", help="Static file to capture (repeatable, 'name=/path' or '/path')"),
        ] = None,
        stream: Annotated[
            list[str] | None,
            Parameter(name="--stream", help="Runtime stream command (repeatable, 'name=cmd' or 'cmd')"),
        ] = None,
        mode: Annotated[
            str,
            Parameter(name="--mode", help="Stream mode: auto, stream, background, poll"),
        ] = "auto",
        watch_rule: Annotated[
            list[str] | None,
            Parameter(name="--watch-rule", help="Watch rule preset or 'name=regex' (repeatable)"),
        ] = None,
        out_dir: Annotated[
            str,
            Parameter(name=["--out-dir", "-o"], help="Local diagnostics workspace directory"),
        ] = "./diagnostics",
        archive_format: Annotated[
            str | None,
            Parameter(
                name="--archive-format",
                help="Archive format: tar, tar.gz, tgz, tar.bz2, tar.xz, zip, 7z, none",
            ),
        ] = None,
        archive_path: Annotated[
            str | None,
            Parameter(name="--archive-path", help="Custom archive path or filename template"),
        ] = None,
        sha256: Annotated[
            bool,
            Parameter(name="--sha256", negative="", help="Write .sha256 checksum alongside archive"),
        ] = False,
        forward_to: Annotated[
            list[str] | None,
            Parameter(name="--forward-to", help="Remote backup URI (repeatable)"),
        ] = None,
        forward_remote_dir: Annotated[
            str | None,
            Parameter(name="--forward-remote-dir", help="Remote directory for forwarded logs"),
        ] = None,
        duration: Annotated[
            float | None,
            Parameter(name=["--duration", "-d"], help="Capture duration in seconds (Ctrl+C stops early)"),
        ] = None,
        checkpoint_interval: Annotated[
            float | None,
            Parameter(name="--checkpoint-interval", help="Periodic checkpoint archive interval in seconds"),
        ] = None,
        name_template: Annotated[
            str | None,
            Parameter(name="--name-template", help="Stream log filename template (supports strftime & {name})"),
        ] = None,
        no_pre_facts: Annotated[
            bool,
            Parameter(name="--no-pre-facts", negative="", help="Skip builtin pre_facts capture"),
        ] = False,
        no_post_facts: Annotated[
            bool,
            Parameter(name="--no-post-facts", negative="", help="Skip builtin post_facts capture"),
        ] = False,
        max_concurrent: Annotated[
            int,
            Parameter(name=["--max-concurrent", "-j"], help="Max concurrent connections"),
        ] = 20,
        output_format: Annotated[
            str,
            Parameter(name=["--format", "-f"], help="Output format: panel, json"),
        ] = "panel",
        verbose: Annotated[
            bool,
            Parameter(name=["--verbose", "-v"], negative="", help="Verbose output"),
        ] = False,
    ) -> None:
        """Collect static server diagnostics, stream runtime logs, forward backups, and build archive."""
        try:
            cfg = _build_diag_config(
                config_file=config,
                facts_file=facts_file,
                commands=cmd,
                static_files=static_file,
                streams=stream,
                mode=mode,
                watch_rules=watch_rule,
                out_dir=out_dir,
                archive_format=archive_format,
                archive_path=archive_path,
                sha256=sha256,
                forward_to=forward_to,
                forward_remote_dir=forward_remote_dir,
                checkpoint_interval=checkpoint_interval,
                name_template=name_template,
                no_pre_facts=no_pre_facts,
                no_post_facts=no_post_facts,
            )
        except Exception as exc:
            renderer.print_error_and_exit(
                exc, title="Diagnostic Config Error", output_format=output_format
            )
            return
        host_uris = list(uris)
        if not host_uris and not inventory:
            host_uris = ["local://"]
        asyncio.run(
            _exec_diag(
                cli_pkg,
                console,
                renderer,
                host_uris,
                inventory,
                group,
                cfg,
                duration,
                max_concurrent,
                output_format,
                verbose,
            )
        )


__all__ = ["register_diag_commands"]
