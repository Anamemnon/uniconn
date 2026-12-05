# src/uniconn/mcp/risk_classifier.py
"""Обратная совместимость: реэкспорт ``ActionRiskClassifier`` из ``uniconn.security.risk``."""

from __future__ import annotations

from ..security.risk import (
    _DESTRUCTIVE_PATTERNS,
    _FORBIDDEN_FILE_PREFIXES,
    _FORBIDDEN_PATTERNS,
    _MUTATING_PATTERNS,
    _PROTECTED_PATH_PREFIXES,
    _SAFE_COMMANDS,
    ActionRiskClassifier,
    ActionRiskLevel,
    ActionRiskTier,
    RiskAssessment,
    _extract_first_subcommand,
    _split_shell_segments,
    build_unified_diff,
)

__all__ = [
    "_DESTRUCTIVE_PATTERNS",
    "_FORBIDDEN_FILE_PREFIXES",
    "_FORBIDDEN_PATTERNS",
    "_MUTATING_PATTERNS",
    "_PROTECTED_PATH_PREFIXES",
    "_SAFE_COMMANDS",
    "ActionRiskClassifier",
    "ActionRiskLevel",
    "ActionRiskTier",
    "RiskAssessment",
    "_extract_first_subcommand",
    "_split_shell_segments",
    "build_unified_diff",
]
