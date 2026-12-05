# src/uniconn/security/regex_safety.py
"""Реэкспорт валидатора безопасных регулярных выражений из ``uniconn.core._regex_safety``."""

from __future__ import annotations

from ..core._regex_safety import validate_safe_regex

__all__ = ["validate_safe_regex"]
