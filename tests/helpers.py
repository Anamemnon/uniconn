# tests/helpers.py
"""Общие вспомогательные фабрики для unit-тестов."""

from __future__ import annotations

from datetime import datetime

from uniconn.result import Result


def make_result(
    stdout: str = "",
    exit_code: int = 0,
    stderr: str = "",
    command: str = "",
    host: str | None = None,
    duration: float = 0.1,
) -> Result:
    """Создать объект Result для unit-тестов."""
    return Result(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration=duration,
        command=command,
        timestamp=datetime.now(),
        host=host,
    )
