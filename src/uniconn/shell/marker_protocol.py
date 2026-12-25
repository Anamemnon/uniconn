# src/uniconn/shell/marker_protocol.py
"""Маркерный POSIX-протокол для определения границ вывода и кода возврата в PTY-потоке."""

from __future__ import annotations

import re
import secrets
import uuid

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _strip_ansi_and_cr(text: str) -> str:
    r"""Удалить ANSI escape-последовательности и одиночные ``\r`` (сохраняя содержимое строки)."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return cleaned.replace("\r", "")


class PosixMarkerProtocol:
    """Форматирует команды с маркером завершения и очищает вывод от терминального эха."""

    def __init__(self, session_uuid: str | None = None) -> None:
        """Инициализировать протокол с уникальным маркером сессии."""
        self.uuid = session_uuid or uuid.uuid4().hex[:12]
        self.pattern = re.compile(rf"(?:\r?\n)?__UNICONN_{re.escape(self.uuid)}__(\d+)(?:\r?\n)")

    def wrap_command(self, cmd_str: str) -> str:
        """Обернуть команду с выводом маркера завершения и кода возврата ``$?``."""
        cmd_body = cmd_str.rstrip("\r\n")
        return f"{cmd_body}\nprintf '\\n__UNICONN_{self.uuid}__%d\\n' $?\n"

    def wrap_command_with_nonce(self, cmd_str: str) -> tuple[str, re.Pattern[str], int]:
        """Обернуть команду с уникальным per-command nonce (защита от спуфинга маркера из вывода)."""
        nonce = secrets.token_hex(4)
        token = f"{self.uuid}{nonce}"
        cmd_body = cmd_str.rstrip("\r\n")
        wrapped = f"{cmd_body}\nprintf '\\n__UNICONN_{token}__%d\\n' $?\n"
        pattern = re.compile(rf"(?:\r?\n)?__UNICONN_{re.escape(token)}__(\d+)(?:\r?\n)")
        overlap = len(f"__UNICONN_{token}__") + 16
        return wrapped, pattern, overlap

    def search(self, buffer: str) -> re.Match[str] | None:
        """Найти маркер завершения в накопленном буфере."""
        return self.pattern.search(buffer)

    @staticmethod
    def clean_output(
        raw_output: str,
        command: str,
        wrapped_cmd: str,
        *,
        strip_ansi: bool = False,
    ) -> str:
        """Очистить вывод от CRLF, возможного эха команды, лишнего перевода строки и (опционально) ANSI."""
        normalized = raw_output.replace("\r\n", "\n")
        if strip_ansi:
            normalized = _strip_ansi_and_cr(normalized)

        lines = normalized.split("\n")
        wrapped_lines = [ln.strip() for ln in wrapped_cmd.strip().split("\n") if ln.strip()]
        cmd_lines = [ln.strip() for ln in command.strip().split("\n") if ln.strip()]
        if (
            wrapped_lines
            and len(lines) >= len(wrapped_lines)
            and all(lines[i].strip() == wrapped_lines[i] for i in range(len(wrapped_lines)))
        ):
            lines = lines[len(wrapped_lines) :]
        elif (
            cmd_lines
            and len(lines) >= len(cmd_lines)
            and all(lines[i].strip() == cmd_lines[i] for i in range(len(cmd_lines)))
        ):
            lines = lines[len(cmd_lines) :]
        elif lines:
            first_line = lines[0].strip()
            cmd_stripped = command.strip()
            if first_line == wrapped_cmd.strip() or (
                bool(cmd_stripped) and first_line.startswith(f"{cmd_stripped}; echo")
            ):
                lines = lines[1:]
        cleaned = "\n".join(lines)

        if cleaned.endswith("\n"):
            cleaned = cleaned[:-1]

        return cleaned
