# tests/unit/services/test_templates.py
"""Unit-тесты для TemplateEngine, render_template и DirectorySynchronizer/FileOperationsService.write_template."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from uniconn import Connection, ConnectionPool, render_template
from uniconn.exceptions import OptionalDependencyError
from uniconn.services.templates import TemplateEngine


class TestTemplatesAndRendering:
    """Тесты шаблонизатора TemplateEngine, render_template и метода write_template."""

    def test_render_template_string_and_jinja2_fallback(self, tmp_path: Path) -> None:
        """render_template поддерживает string.Template, файлы шаблонов и Jinja2."""
        out_str = render_template(
            "listen = $host:$port",
            context={"host": "127.0.0.1", "port": 9000},
            engine="string",
        )
        assert out_str == "listen = 127.0.0.1:9000"

        tpl_file = tmp_path / "app.conf.tpl"
        tpl_file.write_text("workers = ${workers}\n", encoding="utf-8")
        assert render_template(tpl_file, {"workers": 8}) == "workers = 8\n"

        fake_jinja = MagicMock()
        fake_sandbox = MagicMock()
        fake_env = MagicMock()
        fake_tpl = MagicMock()
        fake_tpl.render.return_value = "server web-01:8080;"
        fake_env.from_string.return_value = fake_tpl
        fake_sandbox.SandboxedEnvironment.return_value = fake_env
        fake_jinja.StrictUndefined = object
        fake_jinja.sandbox = fake_sandbox

        with patch.dict("sys.modules", {"jinja2": fake_jinja, "jinja2.sandbox": fake_sandbox}):
            rendered_j2 = render_template(
                "server {{ host }}:{{ port }};",
                context={"host": "web-01", "port": 8080},
                engine="auto",
            )
            assert rendered_j2 == "server web-01:8080;"
            fake_sandbox.SandboxedEnvironment.assert_called_once()

        import jinja2.exceptions

        assert render_template("host={{ host }}", {"host": "node-1"}, engine="jinja2") == "host=node-1"
        with pytest.raises(jinja2.exceptions.SecurityError):
            render_template("{{ ''.__class__.__mro__[1].__subclasses__() }}", {}, engine="jinja2")

    @pytest.mark.posix_only
    @pytest.mark.asyncio
    async def test_write_template_connection_sync_and_pool(self, tmp_path: Path) -> None:
        """write_template работает в Connection.files, SyncConnection.files и ConnectionPool.files."""
        cfg_file = tmp_path / "nginx.conf"
        async with Connection.from_uri("local://") as conn:
            rendered = await conn.files.write_template(
                cfg_file,
                "user $user;\nworker_processes $workers;\n",
                context={"user": "www-data", "workers": 4},
                mode=0o640,
            )
            assert "worker_processes 4;" in rendered
            assert cfg_file.read_text(encoding="utf-8") == rendered
            if sys.platform != "win32":
                assert (cfg_file.stat().st_mode & 0o777) == 0o640

        sync_target = tmp_path / "sync_service.conf"

        def _check_sync_write_template() -> None:
            with Connection.from_uri("local://").to_sync() as sconn:
                sconn.files.write_template(
                    sync_target,
                    "port=$port\n",
                    context={"port": 7070},
                )
                assert sync_target.read_text(encoding="utf-8") == "port=7070\n"

        await asyncio.to_thread(_check_sync_write_template)

        pool_target = tmp_path / "pool_out.conf"
        pool = ConnectionPool(["local://?node=1", "local://?node=2"])
        pool_res = await pool.files.write_template(
            pool_target,
            "cluster=$cluster\n",
            context={"cluster": "eu-west"},
        )
        assert len(pool_res) == 2
        assert pool_target.read_text(encoding="utf-8") == "cluster=eu-west\n"

    def test_template_auto_engine_raises_without_jinja2(self) -> None:
        """engine='auto' не возвращает сырой Jinja2-шаблон при отсутствии jinja2."""
        with patch.dict("sys.modules", {"jinja2": None}):
            with pytest.raises(OptionalDependencyError, match=r"uniconn\[templates\]"):
                TemplateEngine.render("host={{ host }}", {"host": "n1"}, engine="auto")

    def test_template_engine_string_render(self) -> None:
        """TemplateEngine.render корректно рендерит string-шаблон."""
        rendered = TemplateEngine.render("host=${host}", {"host": "node1"}, engine="string")
        assert rendered == "host=node1"

    def test_template_auto_detects_jinja_comment_syntax(self) -> None:
        """engine='auto' распознаёт Jinja2-комментарии {# ... #}, но не ломает shell ${#VAR} или #}..{#."""
        assert TemplateEngine.render("len=${#ITEMS}\n", {}, engine="auto") == "len=${#ITEMS}\n"
        assert TemplateEngine.render("x #} y {# z", {}, engine="auto") == "x #} y {# z"
        assert TemplateEngine.render("a=${#A} b=${#B} #} c", {}, engine="auto") == "a=${#A} b=${#B} #} c"
        with patch.dict("sys.modules", {"jinja2": None}):
            with pytest.raises(OptionalDependencyError, match=r"uniconn\[templates\]"):
                TemplateEngine.render("{# comment #}\nkey=val\n", {}, engine="auto")

    def test_template_engine_does_not_probe_filesystem_for_str(self, tmp_path: Path) -> None:
        """Строковый аргумент render_template без allow_file_path=True не читает локальный файл."""
        secret = tmp_path / "secret.conf"
        secret.write_text("DB_PASS=supersecret\n", encoding="utf-8")
        assert render_template(str(secret), {}) == str(secret)
        assert render_template(secret, {}) == "DB_PASS=supersecret\n"
        assert TemplateEngine.render_file(secret, {}) == "DB_PASS=supersecret\n"
        assert render_template(str(secret), {}, allow_file_path=True) == "DB_PASS=supersecret\n"
