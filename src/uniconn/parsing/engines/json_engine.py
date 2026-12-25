# src/uniconn/parsing/engines/json_engine.py
"""Встроенный движок парсинга JSON и JSON Lines (Zero-Dependency)."""

from __future__ import annotations

import json
from typing import Any

from ...exceptions import ParsingError


class NativeJsonEngine:
    """Движок разбора JSON и JSON Lines (NDJSON) без сторонних зависимостей."""

    name: str = "json"
    _SUPPORTED_SPECS: frozenset[str] = frozenset({"json", "jsonl", "json_lines", "ndjson"})

    def can_parse(self, spec: str) -> bool:
        """Проверить, относится ли спецификация к формату JSON или JSON Lines."""
        return spec.lower() in self._SUPPORTED_SPECS

    def parse(self, text: str, spec: str = "json", **kwargs: Any) -> Any:
        """Распарсить текст в формате JSON или JSON Lines."""
        norm_spec = spec.lower()
        stripped = text.strip()
        if not stripped:
            if norm_spec in ("jsonl", "json_lines", "ndjson"):
                return []
            raise ParsingError("Cannot parse empty stdout as JSON.")

        if norm_spec in ("jsonl", "json_lines", "ndjson"):
            return self._parse_jsonl(stripped)

        try:
            return json.loads(stripped)
        except json.JSONDecodeError as first_err:
            # Попытка извлечь валидный JSON-блок, если перед ним были диагностические строки логов
            extracted = self._extract_embedded_json(stripped)
            if extracted is not None:
                return extracted
            raise ParsingError(f"Failed to parse output as JSON: {first_err}") from first_err

    @staticmethod
    def _parse_jsonl(stripped: str) -> list[Any]:
        """Распарсить поток JSON Lines (по одному JSON-объекту на строку)."""
        items: list[Any] = []
        for line_no, raw_line in enumerate(stripped.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError as err:
                raise ParsingError(
                    f"Failed to parse JSONL at line {line_no}: {err}"
                ) from err
        return items

    @staticmethod
    def _extract_embedded_json(text: str) -> Any | None:
        """Попытаться найти JSON-объект или массив в выводе с префиксными или суффиксными логами."""
        decoder = json.JSONDecoder()
        best_span = -1
        best_obj: Any | None = None
        failed_attempts = 0
        idx = 0
        limit = len(text)
        while idx < limit and failed_attempts < 512:
            ch = text[idx]
            if ch in ("{", "["):
                # Fast pre-check so prose braces like "{not json}" don't hit raw_decode.
                peek = idx + 1
                while peek < limit and text[peek] in " \t\r\n":
                    peek += 1
                nxt = text[peek] if peek < limit else ""
                valid_start = (
                    (ch == "{" and nxt in ('"', "}"))
                    or (ch == "[" and (nxt.isdigit() or nxt in ('"', "{", "[", "-", "t", "f", "n", "]")))
                )
                if not valid_start:
                    idx += 1
                    continue
                try:
                    obj, end_idx = decoder.raw_decode(text, idx)
                    if not text[end_idx:].strip():
                        return obj
                    span_len = end_idx - idx
                    if span_len > best_span:
                        best_span = span_len
                        best_obj = obj
                    # Skip inside the already-decoded JSON span to avoid O(n^2) re-decoding
                    idx = end_idx
                    continue
                except json.JSONDecodeError:
                    failed_attempts += 1
            idx += 1
        return best_obj


__all__ = ["NativeJsonEngine"]
