# tests/unit/core/test_result.py
"""Тесты для Result dataclass"""

import json
from datetime import datetime

import pytest

from uniconn.exceptions import ExecutionError
from uniconn.result import Result


class TestResult:
    """Тесты Result"""

    def test_result_ok(self):
        """Result с exit_code=0 — ok"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )
        assert result.ok is True

    def test_result_not_ok(self):
        """Result с exit_code!=0 — not ok"""
        result = Result(
            exit_code=1, stdout="", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )
        assert result.ok is False

    def test_result_timestamp_default(self):
        """timestamp по умолчанию — текущее время"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.0, command="test"
        )
        assert isinstance(result.timestamp, datetime)
        # Не старше 1 секунды
        assert (datetime.now() - result.timestamp).total_seconds() < 1

    def test_result_str(self):
        """Строковое представление"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.234, command="uptime", timestamp=datetime.now()
        )
        repr_str = str(result)
        assert "exit_code=0" in repr_str
        assert "1.23s" in repr_str or "1.23" in repr_str

    def test_result_frozen(self):
        """Result неизменяемый"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )
        with pytest.raises((TypeError, AttributeError)):
            result.exit_code = 1  # type: ignore[misc]

    def test_result_host_optional(self):
        """host может быть None"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )
        assert result.host is None

    def test_result_with_host(self):
        """host устанавливается"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.0, command="test",
            timestamp=datetime.now(), host="example.com"
        )
        assert result.host == "example.com"


class TestRaiseForStatus:
    """Тесты raise_for_status"""

    def test_raise_for_status_ok(self):
        """raise_for_status не выбрасывает для ok"""
        result = Result(
            exit_code=0, stdout="", stderr="",
            duration=1.0, command="test", timestamp=datetime.now()
        )
        # Не должно выбрасывать исключение
        result.raise_for_status()

    def test_raise_for_status_error(self):
        """raise_for_status выбрасывает ExecutionError"""
        result = Result(
            exit_code=1, stdout="output", stderr="error output",
            duration=1.0, command="false_cmd", timestamp=datetime.now()
        )
        with pytest.raises(ExecutionError) as exc_info:
            result.raise_for_status()

        exc = exc_info.value
        assert exc.exit_code == 1
        assert exc.command == "false_cmd"
        assert exc.stdout == "output"
        assert exc.stderr == "error output"

    def test_raise_for_status_different_codes(self):
        """raise_for_status для разных кодов ошибки"""
        for code in (1, 2, 127, 255):
            result = Result(
                exit_code=code, stdout="", stderr="",
                duration=1.0, command="test", timestamp=datetime.now()
            )
            with pytest.raises(ExecutionError):
                result.raise_for_status()


def test_result_text_and_lines():
    """Result.text возвращает stdout.strip(), а Result.lines — список строк."""
    res = Result(
        exit_code=0,
        stdout="  alpha\nbeta\ngamma  \n\n",
        stderr="",
        duration=0.1,
        command="echo",
    )
    assert res.text == "alpha\nbeta\ngamma"
    assert res.lines == ["alpha", "beta", "gamma"]

    empty_res = Result(
        exit_code=0,
        stdout="   \n  ",
        stderr="",
        duration=0.05,
        command="true",
    )
    assert empty_res.text == ""
    assert empty_res.lines == []


def test_result_json_and_bool():
    """Result.json() парсит JSON из stdout, а bool(Result) отражает exit_code == 0."""
    res_ok = Result(
        exit_code=0,
        stdout='{"status": "healthy", "nodes": [1, 2, 3]}\n',
        stderr="",
        duration=0.1,
        command="curl",
    )
    assert bool(res_ok) is True
    data = res_ok.json()
    assert data == {"status": "healthy", "nodes": [1, 2, 3]}

    res_fail = Result(
        exit_code=1,
        stdout="not json",
        stderr="err",
        duration=0.1,
        command="false",
    )
    assert bool(res_fail) is False
    with pytest.raises(json.JSONDecodeError):
        res_fail.json()


def test_result_to_dict_and_sensitive_masking() -> None:
    """Result.to_dict() возвращает сериализуемый словарь и маскирует секреты."""
    res = Result(
        exit_code=0,
        stdout="visible",
        stderr="",
        duration=0.123,
        command="echo visible",
        host="node1",
    )
    d = res.to_dict()
    assert d["ok"] is True
    assert d["stdout"] == "visible"
    assert d["command"] == "echo visible"

    sec_res = Result(
        exit_code=0,
        stdout="secret_key",
        stderr="secret_err",
        duration=0.1,
        command="cat /etc/secret",
        host="node1",
        sensitive=True,
    )
    sec_d = sec_res.to_dict()
    assert sec_d["stdout"] == "***REDACTED***"
    assert sec_d["stderr"] == "***REDACTED***"
    assert sec_d["command"] == "***REDACTED***"


def test_diagnostic_summary_from_dict_does_not_iterate_string_fields() -> None:
    """DiagnosticSummary.from_dict() не дробит строковые relevant_logs/dmesg_tail/suggested_actions по символам."""
    from uniconn.result import DiagnosticSummary

    summary = DiagnosticSummary.from_dict(
        {
            "category": "GENERIC_FAILURE",
            "relevant_logs": "single log string",
            "dmesg_tail": "oom string",
            "suggested_actions": "restart",
        }
    )
    assert summary.relevant_logs == []
    assert summary.dmesg_tail == []
    assert summary.suggested_actions == []
