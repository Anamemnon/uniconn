# tests/unit/transports/test_windows_polyfills.py
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from uniconn.config.models import ConnectionConfig
from uniconn.transports._local import LocalTransport, _apply_windows_polyfills


def _run_cmd(
    cmd: list[str],
    input_data: str | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Вспомогательный запуск команды через subprocess для прямой проверки полифиллов."""
    return subprocess.run(
        cmd,
        input=input_data,
        capture_output=True,
        text=True,
        cwd=cwd,
    )


def test_apply_windows_polyfills_empty():
    """Пустой список аргументов возвращает None."""
    assert _apply_windows_polyfills([]) is None


def test_python3_polyfill_immutability(monkeypatch: pytest.MonkeyPatch):
    """Полифилл python3 возвращает новый список и не мутирует входные parts."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)
    parts = ["python3", "-c", "import sys; sys.stdout.write('ok')"]
    parts_copy = list(parts)

    cmd = _apply_windows_polyfills(parts)
    assert parts == parts_copy  # Входной список не изменился!
    assert cmd is not None
    assert cmd[0] == sys.executable
    assert cmd[1:] == parts[1:]

    proc = _run_cmd(cmd)
    assert proc.returncode == 0
    assert proc.stdout == "ok"


def test_pwd_polyfill(monkeypatch: pytest.MonkeyPatch):
    """Полифилл pwd завершается переводом строки \\n и выводит текущую директорию."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)
    cmd = _apply_windows_polyfills(["pwd"])
    assert cmd is not None

    proc = _run_cmd(cmd)
    assert proc.returncode == 0
    assert proc.stdout.endswith("\n")
    assert Path(proc.stdout.strip()).resolve() == Path.cwd().resolve()


def test_echo_polyfill_basic_and_flags():
    """Полифилл echo поддерживает -n (без \\n), -e (escape-последовательности) и обычный вывод."""
    # Обычный вывод с переводом строки
    cmd1 = _apply_windows_polyfills(["echo", "hello", "world"])
    assert cmd1 is not None
    proc1 = _run_cmd(cmd1)
    assert proc1.returncode == 0
    assert proc1.stdout == "hello world\n"

    # Флаг -n: без перевода строки
    cmd2 = _apply_windows_polyfills(["echo", "-n", "no-newline"])
    assert cmd2 is not None
    proc2 = _run_cmd(cmd2)
    assert proc2.returncode == 0
    assert proc2.stdout == "no-newline"

    # Флаг -e: интерпретация \n и \t
    cmd3 = _apply_windows_polyfills(["echo", "-e", r"line1\nline2\ttab"])
    assert cmd3 is not None
    proc3 = _run_cmd(cmd3)
    assert proc3.returncode == 0
    assert proc3.stdout == "line1\nline2\ttab\n"


def test_echo_polyfill_safety_against_injection(tmp_path: Path):
    """Полифилл echo защищает от инъекций спецсимволов &, |, >, <."""
    dangerous_arg = "foo & dir | echo injected > should_not_exist.txt"
    cmd = _apply_windows_polyfills(["echo", dangerous_arg])
    assert cmd is not None

    proc = _run_cmd(cmd, cwd=tmp_path)
    assert proc.returncode == 0
    assert dangerous_arg in proc.stdout
    assert not (tmp_path / "should_not_exist.txt").exists()


def test_touch_polyfill_no_args_error(monkeypatch: pytest.MonkeyPatch):
    """touch без аргументов возвращает ненулевой код и пишет ошибку в stderr."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)
    cmd = _apply_windows_polyfills(["touch"])
    assert cmd is not None

    proc = _run_cmd(cmd)
    assert proc.returncode == 1
    assert "touch: missing file operand" in proc.stderr


def test_touch_polyfill_creates_file_and_ignores_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """touch создает файлы, не создает артефактов от флагов вроде -a, и уважает -c/--no-create."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)

    # 1. touch -a file.txt
    target1 = tmp_path / "sub" / "file1.txt"
    cmd1 = _apply_windows_polyfills(["touch", "-a", str(target1)])
    assert cmd1 is not None
    proc1 = _run_cmd(cmd1, cwd=tmp_path)
    assert proc1.returncode == 0
    assert target1.exists()
    assert not (tmp_path / "-a").exists()

    # 2. touch -c nonexistent.txt не должен создавать отсутствующий файл
    target2 = tmp_path / "nonexistent.txt"
    cmd2 = _apply_windows_polyfills(["touch", "-c", str(target2)])
    assert cmd2 is not None
    proc2 = _run_cmd(cmd2)
    assert proc2.returncode == 0
    assert not target2.exists()


def test_cat_polyfill_files_and_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """cat читает файлы, потоки stdin через '-' и сообщает об ошибках."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)

    f1 = tmp_path / "f1.txt"
    f2 = tmp_path / "f2.txt"
    f1.write_text("Hello ", encoding="utf-8")
    f2.write_text("World!", encoding="utf-8")

    # Чтение двух файлов
    cmd1 = _apply_windows_polyfills(["cat", str(f1), str(f2)])
    assert cmd1 is not None
    proc1 = _run_cmd(cmd1)
    assert proc1.returncode == 0
    assert proc1.stdout == "Hello World!"

    # Чтение из stdin через '-'
    cmd2 = _apply_windows_polyfills(["cat", "-"])
    assert cmd2 is not None
    proc2 = _run_cmd(cmd2, input_data="piped data")
    assert proc2.returncode == 0
    assert proc2.stdout == "piped data"

    # Несуществующий файл
    cmd3 = _apply_windows_polyfills(["cat", str(tmp_path / "absent.txt")])
    assert cmd3 is not None
    proc3 = _run_cmd(cmd3)
    assert proc3.returncode == 1
    assert "No such file or directory" in proc3.stderr


def test_tail_polyfill_options_and_safety(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """tail корректно парсит -n N, не путает число с файлом, читает stdin и файлы."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)

    sample = tmp_path / "lines.txt"
    sample.write_text("\n".join(f"line_{i}" for i in range(1, 21)) + "\n", encoding="utf-8")

    # 1. tail -n 5 lines.txt (не должен пытаться открыть файл с именем '5')
    cmd1 = _apply_windows_polyfills(["tail", "-n", "5", str(sample)])
    assert cmd1 is not None
    proc1 = _run_cmd(cmd1)
    assert proc1.returncode == 0
    assert proc1.stdout.strip().splitlines() == [f"line_{i}" for i in range(16, 21)]

    # 2. tail -3 lines.txt
    cmd2 = _apply_windows_polyfills(["tail", "-3", str(sample)])
    assert cmd2 is not None
    proc2 = _run_cmd(cmd2)
    assert proc2.returncode == 0
    assert proc2.stdout.strip().splitlines() == ["line_18", "line_19", "line_20"]

    # 3. tail из stdin без аргументов (последние 10 строк)
    cmd3 = _apply_windows_polyfills(["tail"])
    assert cmd3 is not None
    proc3 = _run_cmd(cmd3, input_data="\n".join(f"in_{i}" for i in range(1, 16)) + "\n")
    assert proc3.returncode == 0
    assert proc3.stdout.strip().splitlines() == [f"in_{i}" for i in range(6, 16)]


def test_printf_polyfill_formatting_and_escapes(monkeypatch: pytest.MonkeyPatch):
    """printf поддерживает спецификаторы формата, escape-символы и устойчив к кавычкам."""
    monkeypatch.setattr("uniconn.transports._local._safe_which", lambda binary: None)

    # 1. Без аргументов -> usage error
    cmd0 = _apply_windows_polyfills(["printf"])
    assert cmd0 is not None
    proc0 = _run_cmd(cmd0)
    assert proc0.returncode == 1
    assert "usage: printf format" in proc0.stderr

    # 2. Форматирование %s, %d, %.2f, %%
    cmd1 = _apply_windows_polyfills(["printf", "%s: %d, rate: %.2f%%\n", "Alice", "42", "99.5"])
    assert cmd1 is not None
    proc1 = _run_cmd(cmd1)
    assert proc1.returncode == 0
    assert proc1.stdout == "Alice: 42, rate: 99.50%\n"

    # 3. Escape-символы \n и \t
    cmd2 = _apply_windows_polyfills(["printf", "Row1\nRow2\tCol2\n"])
    assert cmd2 is not None
    proc2 = _run_cmd(cmd2)
    assert proc2.returncode == 0
    assert proc2.stdout == "Row1\nRow2\tCol2\n"

    # 4. Аргументы с одинарными и двойными кавычками (it's "quoted")
    tricky_str = 'it\'s a "tricky" test & arg'
    cmd3 = _apply_windows_polyfills(["printf", "Result: %s\n", tricky_str])
    assert cmd3 is not None
    proc3 = _run_cmd(cmd3)
    assert proc3.returncode == 0
    assert proc3.stdout == f"Result: {tricky_str}\n"


@pytest.mark.asyncio
async def test_local_transport_integration_with_polyfills(tmp_path: Path):
    """Интеграционная проверка вызова команд через LocalTransport.run."""
    cfg = ConnectionConfig(transport="local", host="localhost")
    transport = LocalTransport(cfg)
    await transport.connect()

    try:
        # 1. echo как список с амперсандом
        r1 = await transport.run(["echo", "safe & sound"])
        assert r1.exit_code == 0
        assert r1.stdout.strip() == "safe & sound"

        # 2. touch и cat через transport
        f = tmp_path / "test_run.txt"
        r2 = await transport.run(["touch", str(f)])
        assert r2.exit_code == 0
        assert f.exists()

        f.write_text("line A\nline B\nline C\n", encoding="utf-8")
        r3 = await transport.run(["cat", str(f)])
        assert r3.exit_code == 0
        assert "line B" in r3.stdout

        # 3. tail через transport
        r4 = await transport.run(["tail", "-n", "2", str(f)])
        assert r4.exit_code == 0
        assert r4.stdout.strip().splitlines() == ["line B", "line C"]

        # 4. printf через transport
        r5 = await transport.run(["printf", "Item: %s, Qty: %04d\n", "Widget", "7"])
        assert r5.exit_code == 0
        assert r5.stdout == "Item: Widget, Qty: 0007\n"
    finally:
        await transport.disconnect()


def test_echo_polyfill_env_and_flag_combinations(monkeypatch: pytest.MonkeyPatch):
    """echo корректно раскрывает $VAR/${VAR}, комбинирует флаги -ne/-E и не путает -n в середине строки."""
    monkeypatch.setenv("UNICONN_ECHO_VAR", "alpha")

    cmd_env = _apply_windows_polyfills(["echo", "$UNICONN_ECHO_VAR", "${UNICONN_ECHO_VAR}_2", "$UNSET_XYZ"])
    assert cmd_env is not None
    p_env = _run_cmd(cmd_env)
    assert p_env.returncode == 0
    assert p_env.stdout == "alpha alpha_2 $UNSET_XYZ\n"

    cmd_ne_env = _apply_windows_polyfills(["echo", "-ne", r"$UNICONN_ECHO_VAR\tline"])
    assert cmd_ne_env is not None
    p_ne_env = _run_cmd(cmd_ne_env)
    assert p_ne_env.returncode == 0
    assert p_ne_env.stdout == "alpha\tline"

    cmd_disable_esc = _apply_windows_polyfills(["echo", "-e", "-E", r"a\nb"])
    assert cmd_disable_esc is not None
    p_disable_esc = _run_cmd(cmd_disable_esc)
    assert p_disable_esc.returncode == 0
    assert p_disable_esc.stdout == r"a\nb" + "\n"

    cmd_mid_flag = _apply_windows_polyfills(["echo", "hello", "-n", "world"])
    assert cmd_mid_flag is not None
    p_mid_flag = _run_cmd(cmd_mid_flag)
    assert p_mid_flag.returncode == 0
    assert p_mid_flag.stdout == "hello -n world\n"


def test_touch_existing_file_and_cat_large_file_and_dir(tmp_path: Path):
    """touch не усекает существующий файл, а cat читает >64 KiB и возвращает ошибку на каталог."""
    import os

    existing = tmp_path / "keep.txt"
    existing.write_text("preserve me", encoding="utf-8")
    old_ts = 1_600_000_000
    os.utime(existing, (old_ts, old_ts))

    cmd_touch = _apply_windows_polyfills(["touch", str(existing)])
    assert cmd_touch is not None
    p_touch = _run_cmd(cmd_touch)
    assert p_touch.returncode == 0
    assert existing.read_text(encoding="utf-8") == "preserve me"
    assert existing.stat().st_mtime > old_ts

    big_file = tmp_path / "big.txt"
    payload = "0123456789ABCDEF" * 9000  # 144 KB > 64 KiB chunk size
    big_file.write_text(payload, encoding="utf-8")
    cmd_cat_big = _apply_windows_polyfills(["cat", str(big_file)])
    assert cmd_cat_big is not None
    p_cat_big = _run_cmd(cmd_cat_big)
    assert p_cat_big.returncode == 0
    assert p_cat_big.stdout == payload

    cmd_cat_dir = _apply_windows_polyfills(["cat", str(tmp_path)])
    assert cmd_cat_dir is not None
    p_cat_dir = _run_cmd(cmd_cat_dir)
    assert p_cat_dir.returncode == 1
    assert "No such file or directory" in p_cat_dir.stderr


def test_true_false_and_no_literal_newlines_in_polyfill_cmds():
    """true/false возвращают коды 0/1, а команды полифиллов не содержат буквальных переводов строк."""
    from uniconn.transports._local import _POLYFILL_CMDS

    for name in _POLYFILL_CMDS:
        if name == "python3":
            continue
        cmd = _apply_windows_polyfills([name, "arg"])
        assert cmd is not None
        assert cmd[1] == "-S"
        assert all("\n" not in part and "\r" not in part for part in cmd)

    cmd_true = _apply_windows_polyfills(["true"])
    cmd_false = _apply_windows_polyfills(["false"])
    assert cmd_true is not None and cmd_false is not None
    p_true = _run_cmd(cmd_true)
    p_false = _run_cmd(cmd_false)
    assert p_true.returncode == 0 and p_true.stdout == ""
    assert p_false.returncode == 1 and p_false.stdout == ""


@pytest.mark.asyncio
async def test_in_process_windows_polyfills_skip_subprocess_and_handle_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In-process Windows полифиллы выполняются без subprocess и уважают cwd/env/input/merge_stderr."""
    import asyncio
    import os

    def _forbid_subprocess(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("subprocess must not be spawned for in-process Windows polyfills")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _forbid_subprocess)
    monkeypatch.setattr(asyncio, "create_subprocess_shell", _forbid_subprocess)

    transport = LocalTransport(ConnectionConfig(transport="local", host="localhost"))
    await transport.connect()
    try:
        orig_cwd = Path.cwd()
        assert (await transport.run("true")).exit_code == 0
        assert (await transport.run("false")).exit_code == 1

        # pwd с cwd= не меняет глобальный os.getcwd()
        r_pwd = await transport.run("pwd", cwd=tmp_path)
        assert r_pwd.ok and Path(r_pwd.stdout.strip()).resolve() == tmp_path.resolve()
        assert Path.cwd() == orig_cwd

        # echo раскрывает переменные из переданного env без мутации os.environ
        monkeypatch.delenv("UNICONN_INPROC_VAR", raising=False)
        r_echo = await transport.run(
            ["echo", "-ne", r"$UNICONN_INPROC_VAR:${UNICONN_INPROC_VAR}\t$UNSET_INPROC"],
            env={"UNICONN_INPROC_VAR": "fast"},
        )
        assert r_echo.ok and r_echo.stdout == "fast:fast\t$UNSET_INPROC"
        assert "UNICONN_INPROC_VAR" not in os.environ

        r_echo_e = await transport.run(["echo", "-e", "-E", r"a\nb"])
        assert r_echo_e.ok and r_echo_e.stdout == r"a\nb" + "\n"

        # Экранированный обратный слэш (\\n -> литерал \n, а не перевод строки)
        r_echo_bs = await transport.run(["echo", "-e", r"a\\nb"])
        assert r_echo_bs.ok and r_echo_bs.stdout == r"a\nb" + "\n"

        r_pf_bs = await transport.run(["printf", r"a\\nb\n"])
        assert r_pf_bs.ok and r_pf_bs.stdout == r"a\nb" + "\n"

        # Кавычки вокруг shell-операторов остаются безопасными и идут in-process
        r_echo_quoted_ops = await transport.run('''echo "a & b | c > d" 'e&&f' ''')
        assert r_echo_quoted_ops.ok and r_echo_quoted_ops.stdout == "a & b | c > d e&&f\n"

        # touch относительного пути внутри cwd и ошибки без аргументов / с merge_stderr_to_stdout
        r_touch_err = await transport.run(["touch"], merge_stderr_to_stdout=True)
        assert r_touch_err.exit_code == 1
        assert "touch: missing file operand" in r_touch_err.stdout
        assert r_touch_err.stderr == ""

        r_touch_c = await transport.run(["touch", "-c", "ghost.txt"], cwd=tmp_path)
        assert r_touch_c.ok and not (tmp_path / "ghost.txt").exists()

        r_touch = await transport.run(["touch", "sub/item.txt"], cwd=tmp_path)
        assert r_touch.ok and (tmp_path / "sub" / "item.txt").is_file()
        (tmp_path / "sub" / "item.txt").write_text("l1\nl2\nl3\n", encoding="utf-8", newline="\n")

        # cat со stdin (bytes/bytearray/memoryview), относительным файлом и отсутствующим файлом
        r_cat_stdin = await transport.run("cat", input=b"raw-bytes\n")
        assert r_cat_stdin.ok and r_cat_stdin.stdout == "raw-bytes\n"

        r_cat_ba = await transport.run("cat", input=bytearray(b"ba-bytes\n"))
        assert r_cat_ba.ok and r_cat_ba.stdout == "ba-bytes\n"

        r_cat_mv = await transport.run("cat", input=memoryview(b"mv-bytes\n"))
        assert r_cat_mv.ok and r_cat_mv.stdout == "mv-bytes\n"

        r_cat_mix = await transport.run(["cat", "sub/item.txt", "missing.txt"], cwd=tmp_path)
        assert r_cat_mix.exit_code == 1
        assert r_cat_mix.stdout == "l1\nl2\nl3\n"
        assert "No such file or directory" in r_cat_mix.stderr

        # tail с -n, -N, -n 0, stdin и отсутствующим файлом
        r_tail_2 = await transport.run(["tail", "-n", "2", "sub/item.txt"], cwd=tmp_path)
        assert r_tail_2.ok and r_tail_2.stdout == "l2\nl3\n"

        r_tail_1 = await transport.run(["tail", "-1", "sub/item.txt"], cwd=tmp_path)
        assert r_tail_1.ok and r_tail_1.stdout == "l3\n"

        r_tail_0 = await transport.run(["tail", "-n", "0", "sub/item.txt"], cwd=tmp_path)
        assert r_tail_0.ok and r_tail_0.stdout == ""

        r_tail_err = await transport.run(["tail", "nope.txt"], cwd=tmp_path)
        assert r_tail_err.exit_code == 1 and "tail: cannot open nope.txt" in r_tail_err.stderr

        # printf usage error и форматирование (включая %x/%X/%e/%o и overflow для %d)
        r_pf_err = await transport.run(["printf"])
        assert r_pf_err.exit_code == 1 and "usage: printf" in r_pf_err.stderr

        r_pf = await transport.run(
            ["printf", "%s=%d %.1f%% %b %x %X %o %.1e\n", "x", "3", "2.5", r"a\tb", "255", "255", "8", "100"]
        )
        assert r_pf.ok and r_pf.stdout == "x=3 2.5% a\tb ff FF 10 1.0e+02\n"

        r_pf_inf = await transport.run(["printf", "%d", "inf"])
        assert r_pf_inf.ok and r_pf_inf.stdout == "0"

        # Точность 64-битных целых и шестнадцатеричный ввод в printf
        r_pf_i64 = await transport.run(["printf", "%d %x %d", "9007199254740993", "0xff", "010"])
        assert r_pf_i64.ok and r_pf_i64.stdout == "9007199254740993 ff 10"

        # tail с не-ASCII цифрой не падает с ValueError
        r_tail_unicode = await transport.run(["tail", "-\u00b2"], input="a\nb\n")
        assert r_tail_unicode.ok and r_tail_unicode.stdout == "a\nb\n"

        # stream() использует in-process путь и соблюдает max_line_bytes и merge_stderr
        stream_lines = [
            line
            async for line in transport.stream(
                ["echo", "-e", r"abcdef\nghi"],
                max_line_bytes=4,
            )
        ]
        assert stream_lines[0].startswith("abcd") and stream_lines[1] == "ghi"

        merged_err_lines = [line async for line in transport.stream(["cat", "missing.txt"], cwd=tmp_path)]
        assert merged_err_lines and "No such file or directory" in merged_err_lines[0]

        hidden_err_lines = [
            line async for line in transport.stream(["cat", "missing.txt"], cwd=tmp_path, merge_stderr=False)
        ]
        assert hidden_err_lines == []
    finally:
        await transport.disconnect()


@pytest.mark.asyncio
async def test_in_process_windows_polyfills_invalid_cwd_and_bypass_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Несуществующий cwd даёт FileNotFoundError, а POSIX/python3/shell-операторы обходят fast-path."""
    monkeypatch.setattr(sys, "platform", "linux")
    assert LocalTransport._resolve_in_process_polyfill("echo hi") is None

    monkeypatch.setattr(sys, "platform", "win32")
    assert LocalTransport._resolve_in_process_polyfill(["python3", "-c", "pass"]) is None
    assert LocalTransport._resolve_in_process_polyfill("echo a && echo b") is None
    assert LocalTransport._resolve_in_process_polyfill("echo a&&echo b") is None
    assert LocalTransport._resolve_in_process_polyfill("echo hello>out.txt") is None
    assert LocalTransport._resolve_in_process_polyfill("echo err >&2") is None
    assert LocalTransport._resolve_in_process_polyfill("cat f | head") is None
    assert LocalTransport._resolve_in_process_polyfill("echo a|findstr a") is None
    assert LocalTransport._resolve_in_process_polyfill("echo a;echo b") is None

    transport = LocalTransport(ConnectionConfig(transport="local", host="localhost"))
    await transport.connect()
    try:
        with pytest.raises(FileNotFoundError, match="Working directory does not exist"):
            await transport.run("pwd", cwd=tmp_path / "does_not_exist")
        file_as_cwd = tmp_path / "not_a_dir.txt"
        file_as_cwd.write_text("x", encoding="utf-8")
        with pytest.raises(NotADirectoryError, match="Working directory is not a directory"):
            await transport.run("pwd", cwd=file_as_cwd)
    finally:
        await transport.disconnect()
