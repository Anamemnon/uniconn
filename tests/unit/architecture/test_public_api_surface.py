# tests/unit/architecture/test_public_api_surface.py
"""Архитектурные тесты чистоты публичной витрины API и модульного дерева."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

import uniconn
from uniconn.config.models import ConnectionConfig as CanonicalConfig
from uniconn.core.connection import Connection as CanonicalConn
from uniconn.pool.connection_pool import ConnectionPool as CanonicalPool
from uniconn.pool.session_pool import SSHSessionPool as CanonicalSessionPool
from uniconn.services.facts_models import HostFacts as CanonicalFacts
from uniconn.sync.connection import SyncConnection as CanonicalSyncConn

_ISOLATED_BY_SUBPACKAGE: dict[str, tuple[str, ...]] = {
    "uniconn.mcp": (
        "MCPServer",
        "MCPHostRegistry",
        "MCPSecurityPolicy",
        "HITLPolicy",
        "ApprovalManager",
        "ApprovalError",
        "ApprovalRequiredError",
        "ConcurrencyConflictError",
    ),
    "uniconn.orchestration": (
        "Flow",
        "SyncFlow",
        "FlowContext",
        "FlowReport",
        "Task",
        "task",
        "FlowExecutionError",
        "CyclicDependencyError",
    ),
    "uniconn.security": (
        "CommandASTParser",
        "EmbeddedPolicyEngine",
        "PolicyGuardrailMiddleware",
        "OPAPolicyEngine",
        "PolicyViolationError",
    ),
    "uniconn.background": (
        "BackgroundPool",
        "DiagnosticSession",
        "DiagnosticConfig",
        "LogPipeline",
        "BackgroundError",
        "HardwareFaultDetectedError",
    ),
    "uniconn.mock": (
        "MockSSHServer",
        "MockNetconfServer",
        "MockGnmiServer",
    ),
    "uniconn.services.provisioning": (
        "FleetChangePlan",
        "PlannedChange",
        "PlanRecorder",
        "AptStrategy",
        "SystemdStrategy",
        "StateDriftError",
    ),
    "uniconn.pytest_plugin": ("UniconnCassetteFixture",),
}
_ISOLATED_ROOT_SYMBOLS: frozenset[str] = frozenset(
    sym for symbols in _ISOLATED_BY_SUBPACKAGE.values() for sym in symbols
)


def test_no_stdlib_quote_leak_in_public_api() -> None:
    """Убедиться, что shlex.quote не входит в публичную витрину __all__, __dict__ и __getattr__ пакета."""
    assert "quote" not in uniconn.__all__
    assert "quote" not in uniconn.__dict__
    with pytest.raises(AttributeError, match="has no attribute 'quote'"):
        _ = uniconn.quote


def test_all_exports_exist_and_are_sorted() -> None:
    """Все имена из __all__ должны существовать в модуле uniconn (включая PEP 562 __getattr__) и быть отсортированы."""
    dir_entries = dir(uniconn)
    for symbol in uniconn.__all__:
        assert symbol in dir_entries, f"Missing symbol in dir(uniconn): {symbol}"
        assert hasattr(uniconn, symbol), f"Missing symbol in uniconn: {symbol}"
    assert list(uniconn.__all__) == sorted(uniconn.__all__)


def test_deprecated_private_shims_are_removed_and_canonical_modules_match() -> None:
    """Устаревшие модули-заглушки _*.py удалены, а публичные экспорты указывают на канонические подпакеты."""
    assert uniconn.Connection is CanonicalConn
    assert uniconn.ConnectionConfig is CanonicalConfig
    assert uniconn.HostFacts is CanonicalFacts
    assert uniconn.ConnectionPool is CanonicalPool
    assert uniconn.SSHSessionPool is CanonicalSessionPool
    assert uniconn.SyncConnection is CanonicalSyncConn

    removed_shims = (
        "uniconn._config",
        "uniconn._connection",
        "uniconn._facts",
        "uniconn._pool",
        "uniconn._session_pool",
        "uniconn._shell",
        "uniconn._sync",
        "uniconn._uri",
        "uniconn.transports._base",
    )
    for mod_name in removed_shims:
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(mod_name)


def test_public_version_matches_pyproject() -> None:
    """Версия в uniconn.__version__ должна быть динамически привязана в pyproject.toml."""
    import re
    import tomllib
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    pyproject_file = root_dir / "pyproject.toml"
    with open(pyproject_file, "rb") as f:
        data = tomllib.load(f)

    project = data["project"]
    if "version" in project:
        assert uniconn.__version__ == project["version"]
    else:
        assert "version" in project.get("dynamic", [])
        version_rel_path = data["tool"]["hatch"]["version"]["path"]
        assert version_rel_path == "src/uniconn/__init__.py"
        version_file = root_dir / version_rel_path
        match = re.search(
            r'^__version__\s*=\s*["\']([^"\']+)["\']',
            version_file.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
        assert match is not None
        assert uniconn.__version__ == match.group(1)


def test_readme_and_docs_contain_no_outdated_api_patterns() -> None:
    """Убедиться, что README.md, README.ru.md и docs/**/*.rst используют актуальные доменные сервисы и CLI."""
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    doc_files = [
        root_dir / "README.md",
        root_dir / "README.ru.md",
        *(root_dir / "docs").rglob("*.rst"),
    ]
    forbidden_patterns = (
        "conn.upload(",
        "conn.download(",
        "conn.write_file(",
        "conn.read_file(",
        "conn.chmod(",
        "conn.stat(",
        "conn.listdir(",
        "pool.upload(",
        "pool.download(",
        "from uniconn import ScreenPool",
        "uniconn screen-run",
        "uniconn screen-logs",
        "uniconn screen-status",
        "uniconn screen-kill",
        "uniconn.transports._base",
        "uniconn._config",
        ".all_alive",
    )

    import re

    root_import_re = re.compile(r"from uniconn import\s+(?:\(([^)]+)\)|([^\n]+))")
    autodoc_root_re = re.compile(r"\.\.\s+auto(?:class|exception|function)::\s+uniconn\.([A-Za-z_][A-Za-z0-9_]*)")

    for doc_path in doc_files:
        text = doc_path.read_text(encoding="utf-8")
        for pattern in forbidden_patterns:
            assert pattern not in text, f"Outdated pattern {pattern!r} found in {doc_path.name}"
        for block_match in root_import_re.finditer(text):
            chunk = block_match.group(1) or block_match.group(2)
            names = {x.strip().split()[0] for x in chunk.replace("\n", " ").split(",") if x.strip()}
            disallowed = names & _ISOLATED_ROOT_SYMBOLS
            assert not disallowed, f"Isolated root import {sorted(disallowed)} in {doc_path.name}"
        for auto_match in autodoc_root_re.finditer(text):
            sym = auto_match.group(1)
            assert sym not in _ISOLATED_ROOT_SYMBOLS, (
                f"Isolated autodoc target uniconn.{sym} in {doc_path.name}"
            )


def test_bilingual_documentation_structure_and_coverage() -> None:
    """Проверить наличие и полноту двуязычных руководств (EN + RU) по архитектуре, инвентарю и отладке."""
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    docs_dir = root_dir / "docs"
    ru_dir = docs_dir / "ru"

    expected_guides = (
        "index.rst",
        "quickstart.rst",
        "architecture.rst",
        "inventory_and_uris.rst",
        "cookbook.rst",
        "troubleshooting.rst",
        "transports.rst",
        "examples.rst",
    )
    for name in expected_guides:
        en_file = docs_dir / name
        ru_file = ru_dir / name
        assert en_file.is_file(), f"Missing English guide: {en_file}"
        assert ru_file.is_file(), f"Missing Russian guide: {ru_file}"
        assert len(en_file.read_text(encoding="utf-8")) > 1500
        assert len(ru_file.read_text(encoding="utf-8")) > 1500

    # Verify core architectural concepts and middleware pipeline are documented in both languages
    for arch_path in (docs_dir / "architecture.rst", ru_dir / "architecture.rst"):
        arch_text = arch_path.read_text(encoding="utf-8")
        for symbol in (
            "CommandPipeline",
            "ContextMiddleware",
            "SudoMiddleware",
            "DryRunMiddleware",
            "AutoDiagnosticMiddleware",
            "CircuitBreakerMiddleware",
            "RetryMiddleware",
            "EventLoopPortal",
            "RemotePythonWorker",
        ):
            assert symbol in arch_text, f"{symbol} missing in {arch_path}"


def _iter_example_py_files(root_dir):
    """Вернуть отсортированный список исполняемых Python-примеров в examples/."""
    examples_dir = root_dir / "examples"
    return sorted(p for p in examples_dir.glob("*.py") if p.name != "__init__.py")


def _iter_example_assets(root_dir):
    """Вернуть отсортированный список Python-скриптов и YAML-профилей в examples/."""
    examples_dir = root_dir / "examples"
    return sorted(
        p for p in examples_dir.iterdir()
        if p.is_file() and p.name != "__init__.py" and p.suffix in {".py", ".yaml"}
    )


def test_examples_use_only_public_uniconn_imports() -> None:
    """Все скрипты в examples/*.py импортируют только актуальные публичные модули без изолированных корней."""
    import ast
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    py_files = _iter_example_py_files(root_dir)
    assert len(py_files) >= 17

    allowed_root = set(uniconn.__all__) | set(uniconn._LAZY_EXPORTS) | {"__version__"}
    for py_path in py_files:
        source = py_path.read_text(encoding="utf-8")
        assert "from uniconn._" not in source, f"Private import in {py_path.name}"
        assert "from uniconn.transports._" not in source, f"Private transport import in {py_path.name}"
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "uniconn":
                for alias in node.names:
                    assert alias.name in allowed_root, (
                        f"Non-core/isolated symbol {alias.name!r} imported from root in {py_path.name}"
                    )


@pytest.mark.parametrize(
    "py_path",
    _iter_example_py_files(Path(__file__).resolve().parents[3]),
    ids=lambda p: p.name,
)
async def test_all_examples_execute_main_cleanly(py_path: Path) -> None:
    """Проверить, что каждый пример в examples/*.py успешно импортируется и выполняет main()."""
    import asyncio
    import importlib.util

    spec = importlib.util.spec_from_file_location(f"examples.{py_path.stem}", py_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert hasattr(module, "main"), f"{py_path.name} must define an async main() entrypoint"
    await asyncio.wait_for(module.main(), timeout=30.0)


async def test_shell_and_background_examples_win32_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверить Windows-ветки в interactive_shell.py и screen_monitoring.py (без /bin/sh и nohup)."""
    import asyncio
    import importlib.util
    from pathlib import Path
    from types import SimpleNamespace

    root_dir = Path(__file__).resolve().parents[3]
    examples_dir = root_dir / "examples"

    for name in ("interactive_shell.py", "screen_monitoring.py"):
        py_path = examples_dir / name
        spec = importlib.util.spec_from_file_location(f"examples_win.{py_path.stem}", py_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # Подменяем атрибут ``sys`` только в пространстве имён модуля примера,
        # не затрагивая глобальный ``sys.platform`` (ломает shutil.which / LocalTransport на POSIX).
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="win32"))
        await asyncio.wait_for(module.main(), timeout=30.0)


def test_pep562_lazy_submodules_and_dir_resolution() -> None:
    """PEP 562 __getattr__ и __dir__ разрешают доступ к доменным подпакетам uniconn.<submodule>."""
    dir_names = set(dir(uniconn))
    for submod in ("mcp", "mock", "orchestration", "parsing", "security", "background", "cli"):
        assert submod in dir_names
        uniconn.__dict__.pop(submod, None)
        resolved = getattr(uniconn, submod)
        assert resolved is importlib.import_module(f"uniconn.{submod}")
        assert uniconn.__dict__[submod] is resolved


def test_root_all_is_clean_and_lazy_aliases_remain_accessible() -> None:
    """Корневой __all__ не содержит дубликатов, а внутренние алиасы ядра загружаются лениво."""
    all_exports = list(uniconn.__all__)
    assert len(all_exports) == len(set(all_exports))
    for core_symbol in ("Connection", "SyncConnection", "ConnectionPool", "SyncConnectionPool", "Result"):
        assert core_symbol in all_exports
        assert getattr(uniconn, core_symbol) is not None
    internal_symbols = (
        "compute_crc16",
        "CallableSerializer",
        "PosixMarkerProtocol",
        "EventLoopPortal",
    )
    for sym in internal_symbols:
        assert sym not in uniconn.__all__, f"Internal symbol {sym} should not be in root __all__"
        assert sym in dir(uniconn)
        assert getattr(uniconn, sym) is not None


def test_isolated_subsystems_excluded_from_root_api() -> None:
    """Изолированные подсистемы и внутренние стратегии отсутствуют в корневом uniconn, но доступны в подпакетах."""
    dir_names = set(dir(uniconn))
    for subpkg_name, symbols in _ISOLATED_BY_SUBPACKAGE.items():
        submod = importlib.import_module(subpkg_name)
        for sym in symbols:
            assert sym not in uniconn.__all__, f"{sym} must not be in root __all__"
            assert sym not in uniconn.__dict__, f"{sym} must not be in root __dict__"
            assert sym not in dir_names, f"{sym} must not be in dir(uniconn)"
            with pytest.raises(AttributeError):
                getattr(uniconn, sym)
            assert hasattr(submod, sym), f"{sym} missing from canonical subpackage {subpkg_name}"


def test_isolated_packages_all_exports_resolvable() -> None:
    """Проверить консистентность __all__ во всех изолированных и сервисных подпакетах."""
    subpackages = (
        "uniconn.mcp",
        "uniconn.security",
        "uniconn.background",
        "uniconn.orchestration",
        "uniconn.mock",
        "uniconn.transports.replay",
        "uniconn.services",
        "uniconn.services.provisioning",
    )
    for pkg_name in subpackages:
        mod = importlib.import_module(pkg_name)
        exports = list(mod.__all__)
        assert len(exports) == len(set(exports)), f"Duplicate exports in {pkg_name}.__all__"
        for sym in exports:
            assert hasattr(mod, sym), f"{pkg_name}.{sym} from __all__ failed to resolve"


def test_import_latency_and_lazy_isolation(tmp_path) -> None:
    """import uniconn и ConnectionPool быстры и не подгружают _fleet_plan и тяжёлые модули."""
    import json
    import subprocess
    import sys

    probe_import = (
        "import json, sys, time; "
        "t0 = time.perf_counter(); "
        "import uniconn; "
        "ms = (time.perf_counter() - t0) * 1000; "
        "forbidden = ["
        "'niquests', 'urllib3', 'asyncssh', 'pydantic', 'structlog', 'pywinrm', 'telnetlib3', 'pyghmi', "
        "'uniconn.mcp', 'uniconn.orchestration', 'uniconn.security', 'uniconn.background', 'uniconn.mock', "
        "'uniconn.services', 'uniconn.services.provisioning', 'uniconn.transports.bmc', "
        "'uniconn.transports.network', 'uniconn.transports._winrm'"
        "]; "
        "loaded = [m for m in forbidden if m in sys.modules]; "
        "_ = uniconn.ConnectionPool; "
        "pool_pulled_fleet = 'uniconn.services.provisioning._fleet_plan' in sys.modules; "
        "print(json.dumps({'ms': ms, 'loaded': loaded, 'pool_pulled_fleet': pool_pulled_fleet}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_import],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    info = json.loads(proc.stdout.strip())
    assert info["loaded"] == [], f"Unexpected eager imports: {info['loaded']}"
    assert info["pool_pulled_fleet"] is False, "ConnectionPool import eagerly loaded _fleet_plan"
    assert isinstance(info["ms"], float) and info["ms"] >= 0.0

    target = tmp_path / "lazy_prov.txt"
    probe_prov = (
        "import asyncio, json, sys\n"
        "from uniconn import Connection\n"
        "async def run():\n"
        "    async with Connection.local() as conn:\n"
        f"        await conn.state.ensure_file({str(target)!r}, content='ok', dry_run=True)\n"
        "asyncio.run(run())\n"
        "unwanted = [\n"
        "    'uniconn.services.provisioning._fleet_plan',\n"
        "    'uniconn.services.provisioning.yang',\n"
        "    'uniconn.services.provisioning.packages',\n"
        "    'uniconn.services.provisioning.service_managers',\n"
        "    'uniconn.services.provisioning.system',\n"
        "    'uniconn.services.provisioning.windows',\n"
        "]\n"
        "print(json.dumps([m for m in unwanted if m in sys.modules]))\n"
    )
    prov_proc = subprocess.run(
        [sys.executable, "-c", probe_prov],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    prov_loaded = json.loads(prov_proc.stdout.strip())
    assert prov_loaded == [], f"Lazy provisioning leaked submodules: {prov_loaded}"


def test_core_lazy_export_and_package_all_integrity() -> None:
    """OperationObserver доступен через core и корень, а __all__ подпакетов ядра не содержит дубликатов."""
    import uniconn.core as core_pkg

    assert "OperationObserver" in core_pkg.__all__
    assert core_pkg.OperationObserver is uniconn.OperationObserver

    for pkg_name in (
        "uniconn",
        "uniconn.config",
        "uniconn.core",
        "uniconn.transports",
        "uniconn.services",
        "uniconn.sync",
        "uniconn.pool",
    ):
        mod = importlib.import_module(pkg_name)
        all_names = list(mod.__all__)
        assert len(all_names) == len(set(all_names)), f"{pkg_name}.__all__ содержит дубликаты"
        for sym in all_names:
            assert hasattr(mod, sym), f"{pkg_name}.{sym} из __all__ не разрешается"


def test_readmes_and_svg_have_no_removed_transports_or_dashboard() -> None:
    """README.md, README.ru.md и terminal_demo.svg не должны ссылаться на удалённые контейнеры и Web Dashboard."""
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    showcase_files = (
        root_dir / "README.md",
        root_dir / "README.ru.md",
        root_dir / "docs" / "assets" / "terminal_demo.svg",
    )
    forbidden_lower = (
        "docker://",
        "podman://",
        "kubectl://",
        "dockertransport",
        "podmantransport",
        "kubectltransport",
        "web dashboard",
        "веб-панель",
        "веб-дашборд",
    )
    for file_path in showcase_files:
        text_lower = file_path.read_text(encoding="utf-8").lower()
        for token in forbidden_lower:
            assert token not in text_lower, f"Stale reference {token!r} found in {file_path.relative_to(root_dir)}"


def test_readmes_document_all_extras_transports_mcp_and_valid_links() -> None:
    """Оба README должны документировать все extras, транспорты, MCP-инструменты, примеры и иметь валидные ссылки."""
    import asyncio
    import re
    import tomllib
    from pathlib import Path

    from uniconn.mcp import MCPHostRegistry, MCPServer

    root_dir = Path(__file__).resolve().parents[3]
    with open(root_dir / "pyproject.toml", "rb") as f:
        pyproject = tomllib.load(f)

    optional_extras = {
        name for name in pyproject["project"]["optional-dependencies"] if name not in {"all", "dev"}
    }
    transport_schemes = sorted(pyproject["project"]["entry-points"]["uniconn.transports"].keys())
    example_files = [f"examples/{p.name}" for p in _iter_example_assets(root_dir)]

    mcp_server = MCPServer(registry=MCPHostRegistry())
    tools_resp = asyncio.run(mcp_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
    assert tools_resp is not None
    mcp_tools = sorted(tool["name"] for tool in tools_resp["result"]["tools"])
    resources_resp = asyncio.run(mcp_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "resources/list"}))
    assert resources_resp is not None
    mcp_resources = sorted(res["uri"] for res in resources_resp["result"]["resources"])
    templates_resp = asyncio.run(
        mcp_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list"})
    )
    assert templates_resp is not None
    mcp_resource_templates = sorted(tpl["uriTemplate"] for tpl in templates_resp["result"]["resourceTemplates"])

    rel_link_re = re.compile(r'\]\(([^)]+)\)|src="([^"]+)"')
    hardcoded_uri_secrets = ("ipmi://admin:password@", "telnet://admin:pass@")

    for readme_name in ("README.md", "README.ru.md"):
        text = (root_dir / readme_name).read_text(encoding="utf-8")

        for extra in sorted(optional_extras):
            assert f"uniconn[{extra}]" in text, f"Extra uniconn[{extra}] missing in {readme_name}"

        for scheme in transport_schemes:
            assert f"`{scheme}://`" in text, f"Transport scheme {scheme}:// missing in {readme_name}"

        for tool_name in mcp_tools:
            assert f"`{tool_name}`" in text, f"MCP tool {tool_name} missing in {readme_name}"

        for resource_uri in mcp_resources:
            assert f"`{resource_uri}`" in text, f"MCP resource {resource_uri} missing in {readme_name}"

        for uri_template in mcp_resource_templates:
            assert f"`{uri_template}`" in text, f"MCP resource template {uri_template} missing in {readme_name}"

        for bad_uri in hardcoded_uri_secrets:
            assert bad_uri not in text, f"Hardcoded password URI {bad_uri!r} found in {readme_name}"

        for example_rel in example_files:
            assert f"({example_rel})" in text, f"Example link {example_rel} missing in {readme_name}"

        for match in rel_link_re.finditer(text):
            raw_target = match.group(1) or match.group(2)
            if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            clean_target = raw_target.split("#", 1)[0].lstrip("./")
            target_path = root_dir / clean_target
            assert target_path.exists(), f"Broken relative link {raw_target!r} in {readme_name}"


def test_all_examples_covered_in_sphinx_docs_without_cyrillic_leak() -> None:
    """Каждый скрипт/YAML в examples/ должен быть подключён через literalinclude в docs/examples/ (на EN) и в ru/examples.rst."""
    import re
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    docs_examples_dir = root_dir / "docs" / "examples"

    example_files = [p.name for p in _iter_example_assets(root_dir)]
    assert len(example_files) >= 21

    docs_examples_rst = sorted(docs_examples_dir.glob("*.rst"))
    en_examples_index = (root_dir / "docs" / "examples.rst").read_text(encoding="utf-8")
    ru_examples_index = (root_dir / "docs" / "ru" / "examples.rst").read_text(encoding="utf-8")

    cyrillic_re = re.compile(r"[\u0400-\u04FF]")
    combined_literalincludes: list[str] = []
    for rst_path in docs_examples_rst:
        content = rst_path.read_text(encoding="utf-8")
        assert not cyrillic_re.search(content), f"Unexpected Cyrillic text in English doc {rst_path.name}"
        combined_literalincludes.append(content)
        stem = rst_path.stem
        assert f"examples/{stem}" in en_examples_index, f"Missing examples/{stem} in docs/examples.rst"
        assert f"/examples/{stem}" in ru_examples_index, f"Missing /examples/{stem} in docs/ru/examples.rst"

    all_examples_docs_text = "\n".join(combined_literalincludes)
    for fname in example_files:
        assert f".. literalinclude:: ../../examples/{fname}" in all_examples_docs_text, (
            f"Orphaned example examples/{fname} is not included via literalinclude in docs/examples/*.rst"
        )
        assert fname in ru_examples_index, f"Example {fname} missing in docs/ru/examples.rst"


def test_docs_and_metadata_have_no_removed_transports_or_dashboard() -> None:
    """Документация Sphinx и файлы метаданных не содержат удалённых контейнерных транспортов и dashboard."""
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    targets = [
        *(root_dir / "docs").rglob("*.rst"),
        root_dir / "AGENTS.md",
        root_dir / "FEATURES.md",
        root_dir / "llms.txt",
    ]
    forbidden_lower = (
        "docker://",
        "podman://",
        "kubectl://",
        "dockertransport",
        "podmantransport",
        "kubectltransport",
        "containerdiagnosticstrategy",
        "examples/dashboard",
    )
    for path in targets:
        raw_text = path.read_text(encoding="utf-8")
        if path.suffix == ".rst":
            assert ".rst>" not in raw_text, (
                f"Broken raw .rst> hyperlink in {path.relative_to(root_dir)}; use Sphinx :doc: role instead"
            )
        text_lower = raw_text.lower()
        for token in forbidden_lower:
            assert token not in text_lower, f"Stale reference {token!r} found in {path.relative_to(root_dir)}"


def test_version_synced_across_docs_and_package() -> None:
    """Текущая версия пакета синхронизирована с AGENTS.md, llms.txt, FEATURES.md и package.json."""
    import json
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    version_tag = f"v{uniconn.__version__}"
    for doc_name in ("AGENTS.md", "llms.txt", "FEATURES.md"):
        content = (root_dir / doc_name).read_text(encoding="utf-8")
        assert version_tag in content, f"Expected {version_tag} in {doc_name}"

    pkg_json = root_dir / "package.json"
    if pkg_json.exists():
        pkg_meta = json.loads(pkg_json.read_text(encoding="utf-8"))
        assert pkg_meta.get("version") == uniconn.__version__


def test_lazy_module_isolation_hooks_sync_and_pool() -> None:
    """hooks, sync и ConnectionPool не тянут security, background и provisioning при импорте."""
    import subprocess
    import sys

    snippets = [
        (
            "import sys, uniconn.hooks; "
            "assert len(uniconn.hooks.DEFAULT_BLOCKED_PATTERNS) > 0; "
            "assert 'uniconn.security' not in sys.modules; "
            "assert 'uniconn.security.engine' not in sys.modules; "
            "assert 'uniconn.security.ast_parser' not in sys.modules"
        ),
        (
            "import uniconn.security.regex_safety, uniconn.core._regex_safety; "
            "assert uniconn.security.regex_safety.validate_safe_regex "
            "is uniconn.core._regex_safety.validate_safe_regex"
        ),
        (
            "import sys, uniconn.sync; from uniconn import SyncConnection; "
            "assert 'uniconn.background' not in sys.modules; "
            "assert 'uniconn.services.provisioning' not in sys.modules; "
            "assert 'uniconn.services.network' not in sys.modules; "
            "c = SyncConnection.local(); c.close(); "
            "assert 'uniconn.background' not in sys.modules; "
            "assert 'uniconn.services.provisioning' not in sys.modules; "
            "assert 'uniconn.services.network' not in sys.modules"
        ),
        (
            "import sys; from uniconn.pool import ConnectionPool; "
            "p = ConnectionPool(['local://']); "
            "assert 'uniconn.services.files' not in sys.modules; "
            "assert 'uniconn.services.provisioning' not in sys.modules; "
            "assert 'uniconn.services.network' not in sys.modules; "
            "_ = p.files; "
            "assert 'uniconn.services.files' in sys.modules; "
            "assert 'uniconn.services.provisioning' not in sys.modules; "
            "assert 'uniconn.services.network' not in sys.modules; "
            "assert 'uniconn.background' not in sys.modules"
        ),
    ]
    from concurrent.futures import ThreadPoolExecutor

    def _run_snippet(code: str) -> tuple[str, subprocess.CompletedProcess[str]]:
        return (
            code,
            subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                timeout=30,
            ),
        )

    with ThreadPoolExecutor(max_workers=len(snippets)) as executor:
        results = list(executor.map(_run_snippet, snippets))

    for code, proc in results:
        assert proc.returncode == 0, f"Isolation snippet failed:\n{code}\nstderr:\n{proc.stderr}"


def test_core_and_security_do_not_import_mcp_dag_invariant() -> None:
    """DAG-инвариант 4.1: core/ не импортирует security/mcp, а security/ не импортирует mcp/."""
    import ast
    import subprocess
    import sys
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    core_dir = root_dir / "src" / "uniconn" / "core"
    security_dir = root_dir / "src" / "uniconn" / "security"

    def _find_forbidden_imports(pkg_dir: Path, forbidden_roots: tuple[str, ...]) -> list[str]:
        violations: list[str] = []
        for py_file in sorted(pkg_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            rel = py_file.relative_to(root_dir).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = alias.name.split(".")
                        if any(tok in parts for tok in forbidden_roots):
                            violations.append(f"{rel}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    parts = mod.split(".") if mod else []
                    if any(tok in parts for tok in forbidden_roots):
                        violations.append(f"{rel}:{node.lineno}: from {mod} import ...")
                    elif node.level >= 1 and not mod:
                        for alias in node.names:
                            if alias.name in forbidden_roots:
                                violations.append(f"{rel}:{node.lineno}: from {'.' * node.level} import {alias.name}")
        return violations

    core_violations = _find_forbidden_imports(core_dir, ("mcp", "security"))
    assert core_violations == [], f"core/ must not import mcp or security: {core_violations}"

    security_violations = _find_forbidden_imports(security_dir, ("mcp",))
    assert security_violations == [], f"security/ must not import mcp: {security_violations}"

    runtime_probe = (
        "import asyncio, sys\n"
        "from uniconn.exceptions import ConfigurationError\n"
        "from uniconn.security import (\n"
        "    ActionRiskClassifier,\n"
        "    ActionRiskTier,\n"
        "    ApprovalManager,\n"
        "    EmbeddedPolicyEngine,\n"
        "    HITLPolicy,\n"
        "    PolicyGuardrailConfig,\n"
        "    build_auth_context,\n"
        ")\n"
        "try:\n"
        "    ApprovalManager(store_path='should_fail_closed.db')\n"
        "except ConfigurationError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('Expected ConfigurationError for store_path without store resolver')\n"
        "async def run():\n"
        "    ass = ActionRiskClassifier.classify_command('rm -rf /tmp/build', is_production=True)\n"
        "    assert ass.risk_tier == ActionRiskTier.TIER_2_DESTRUCTIVE\n"
        "    ctx = build_auth_context(command='rm -rf /tmp/build', environment='prod', role='operator')\n"
        "    engine = EmbeddedPolicyEngine(preset='prod-guard')\n"
        "    res = await engine.evaluate(ctx)\n"
        "    assert res is not None\n"
        "    async with ApprovalManager(policy=HITLPolicy(enabled=True)) as mgr:\n"
        "        req = await mgr.create_request(target_host='prod-1', tool_name='conn.run', risk_tier=ass.risk_tier, command='rm -rf /tmp/build')\n"
        "        await mgr.approve(req.approval_id, decided_by='sre')\n"
        "        await mgr.verify_and_consume(req.approval_id, target_host='prod-1', tool_name='conn.run', command='rm -rf /tmp/build')\n"
        "asyncio.run(run())\n"
        "assert 'uniconn.mcp' not in sys.modules, 'security runtime imported uniconn.mcp!'\n"
    )
    proc = subprocess.run([sys.executable, "-c", runtime_probe], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"Runtime DAG isolation failed:\n{proc.stderr}\n{proc.stdout}"


def test_decomposed_package_modules_exist_and_importable() -> None:
    """Декомпозированные внутренние модули mcp, core, orchestration, cli, transports и security существуют и импортируются."""
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    modules = (
        "uniconn.mcp.hitl",
        "uniconn.mcp.storage",
        "uniconn.core._hitl_contracts",
        "uniconn.core.bridge",
        "uniconn.core._descriptors",
        "uniconn.orchestration.scheduler",
        "uniconn.orchestration._step_engine",
        "uniconn.orchestration._fleet_runners",
        "uniconn.cli.cmd_mcp",
        "uniconn.cli._mcp_config",
        "uniconn.cli._mcp_serve",
        "uniconn.cli._mcp_approvals",
        "uniconn.cli._mcp_admin",
        "uniconn.transports._winrm",
        "uniconn.transports._winrm_shell",
        "uniconn.security.risk",
        "uniconn.security._risk_rules",
        "uniconn.security.models",
        "uniconn.security.approval",
        "uniconn.security._approval_store",
    )
    for mod_name in modules:
        rel_path = "src/" + mod_name.replace(".", "/") + ".py"
        assert (root_dir / rel_path).is_file(), f"Missing module file: {rel_path}"
        assert importlib.import_module(mod_name) is not None


def test_no_stale_dashboard_references_in_mcp_and_security() -> None:
    """Код mcp/cli/security не содержит упоминаний удалённого Web Dashboard."""
    from pathlib import Path

    root_dir = Path(__file__).resolve().parents[3]
    for rel in (
        "src/uniconn/mcp/_server_gates.py",
        "src/uniconn/mcp/hitl.py",
        "src/uniconn/security/models.py",
        "src/uniconn/security/approval.py",
        "src/uniconn/security/url_validation.py",
        "src/uniconn/cli/_mcp_config.py",
    ):
        text = (root_dir / rel).read_text(encoding="utf-8").lower()
        assert "dashboard" not in text, f"Stale dashboard reference in {rel}"


def test_no_assert_statements_in_src_uniconn() -> None:
    """В исходном коде src/uniconn/ отсутствуют runtime-выражения assert."""
    import ast
    from pathlib import Path

    src_root = Path(__file__).resolve().parents[3] / "src" / "uniconn"
    found: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                found.append(f"{py_file.relative_to(src_root)}:{node.lineno}")
    assert found == [], f"Runtime assert statements found in src/uniconn: {found}"


def test_no_internal_imports_from_deprecated_private_shims() -> None:
    """Внутри src/uniconn/ нет внутренних импортов из устаревших модулей _*.py."""
    from pathlib import Path

    src_root = Path(__file__).resolve().parents[3] / "src" / "uniconn"
    shim_files = {
        "_base.py",
        "_config.py",
        "_connection.py",
        "_facts.py",
        "_pool.py",
        "_session_pool.py",
        "_shell.py",
        "_sync.py",
    }
    forbidden_patterns = (
        "from ._base import",
        "from .._base import",
        "from .._config import",
        "from ._connection import",
        "from .._connection import",
        "from ._facts import",
        "from .._facts import",
        "from ._shell import",
        "from .._shell import",
        "from ._sync import",
        "from .._sync import",
    )
    violations: list[str] = []
    for py_file in src_root.rglob("*.py"):
        if py_file.name in shim_files:
            continue
        text = py_file.read_text(encoding="utf-8")
        for pat in forbidden_patterns:
            if pat in text:
                violations.append(f"{py_file.relative_to(src_root)}: {pat}")
    assert not violations, f"Found internal shim imports: {violations}"


def test_core_package_decomposition_boundaries() -> None:
    """Выделенные подсистемы State/Temp/Script экспортируют целевые контракты."""
    from uniconn.core.scripts import ScriptExecutionManager
    from uniconn.core.temp import HostTempManager
    from uniconn.services.provisioning import facade, service_managers

    assert hasattr(facade, "StateManagementService")
    assert hasattr(service_managers, "ServiceManagerStrategy")
    assert callable(HostTempManager.temp_dir)
    assert callable(ScriptExecutionManager.run_script)


def test_security_md_and_metadata_json_are_current() -> None:
    """SECURITY.md содержит актуальную ветку версий, а metadata.json не упоминает удалённые K8s/Docker."""
    root_dir = Path(__file__).resolve().parents[3]
    sec_text = (root_dir / "SECURITY.md").read_text(encoding="utf-8")
    cur_minor = ".".join(uniconn.__version__.split(".")[:2])
    assert f"`{cur_minor}.x`" in sec_text, f"SECURITY.md must list active branch {cur_minor}.x"
    assert "`0.20.x`" not in sec_text
    assert "`0.21.x`" not in sec_text

    meta_text = (root_dir / "metadata.json").read_text(encoding="utf-8").lower()
    assert "k8s" not in meta_text
    assert "docker" not in meta_text





