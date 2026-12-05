# src/uniconn/mcp/models.py
"""Модели данных, политики безопасности и определения инструментов для MCP-сервера uniconn."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..security.models import (
    ApprovalRequest,
    ApprovalStatus,
    HITLPolicy,
    PolicyGuardrailConfig,
)
from ..security.risk import ActionRiskTier, RiskAssessment


class MCPSecurityPolicy(BaseModel):
    """Политика безопасности и guardrails для MCP-сервера ``uniconn mcp``.

    По умолчанию сервер запускается в безопасном режиме (Safe Mode):
    - Запись файлов (``allow_write=False``) и ``sudo`` (``allow_sudo=False``) отключены.
    - Произвольные динамические URI вне реестра (``allow_dynamic_uri=False``) запрещены.
    - Включён базовый ``blocklist_hook`` против деструктивных команд и маскирование секретов.
    """

    model_config = ConfigDict(frozen=True)

    allow_write: bool = False
    allow_sudo: bool = False
    allow_dynamic_uri: bool = False
    dry_run: bool = False
    allowlist: tuple[str, ...] = ()
    blocklist: tuple[str, ...] | None = None
    audit_log_path: str | None = None
    max_read_bytes: int = Field(default=65536, ge=1024, le=10_485_760)
    max_diff_preview_bytes: int = Field(default=65536, ge=1024, le=10_485_760)
    max_concurrent_hosts: int = Field(default=16, ge=1, le=256)
    hitl: HITLPolicy = Field(default_factory=HITLPolicy)
    guardrails: PolicyGuardrailConfig = Field(default_factory=PolicyGuardrailConfig)

    def to_summary_dict(self) -> dict[str, Any]:
        """Вернуть публичную сводку активной политики безопасности."""
        return {
            "allow_write": self.allow_write,
            "allow_sudo": self.allow_sudo,
            "allow_dynamic_uri": self.allow_dynamic_uri,
            "dry_run": self.dry_run,
            "allowlist": list(self.allowlist),
            "custom_blocklist": list(self.blocklist) if self.blocklist is not None else None,
            "audit_log_enabled": self.audit_log_path is not None,
            "max_read_bytes": self.max_read_bytes,
            "max_diff_preview_bytes": self.max_diff_preview_bytes,
            "max_concurrent_hosts": self.max_concurrent_hosts,
            "hitl": self.hitl.to_summary_dict(),
            "guardrails": self.guardrails.to_summary_dict(),
        }


class MCPHostEntry(BaseModel):
    """Запись о зарегистрированном хосте в реестре MCP-сервера."""

    model_config = ConfigDict(frozen=True)

    name: str
    uri: str
    masked_uri: str
    transport: str
    host: str | None = None
    groups: tuple[str, ...] = ()
    tenant: str | None = None
    raw_config: dict[str, Any] = Field(default_factory=dict, repr=False, exclude=True)

    def is_production(self, prod_groups: Sequence[str] = ("prod", "production", "prd", "critical")) -> bool:
        """Проверить, входит ли хост в production-группу или имеет тег окружения prod."""
        prod_set = {g.strip().lower() for g in prod_groups if g.strip()}
        if any(g.strip().lower() in prod_set for g in self.groups):
            return True
        env_val = str(self.raw_config.get("env") or self.raw_config.get("environment") or "").strip().lower()
        return env_val in prod_set

    def to_public_dict(self) -> dict[str, Any]:
        """Сериализовать запись хоста без раскрытия секретов и паролей."""
        data: dict[str, Any] = {
            "name": self.name,
            "uri": self.masked_uri,
            "transport": self.transport,
            "host": self.host,
            "groups": list(self.groups),
        }
        if self.tenant is not None:
            data["tenant"] = self.tenant
        return data


class MCPToolDefinition(BaseModel):
    """Описание MCP-инструмента (Tool) в формате JSON Schema."""

    model_config = ConfigDict(frozen=True)

    name: str
    description: str
    input_schema: dict[str, Any]

    def to_mcp_dict(self) -> dict[str, Any]:
        """Преобразовать определение в формат ответа ``tools/list`` протокола MCP."""
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


class MCPResourceDefinition(BaseModel):
    """Описание статического MCP-ресурса (Resource)."""

    model_config = ConfigDict(frozen=True)

    uri: str
    name: str
    description: str
    mime_type: str = "application/json"

    def to_mcp_dict(self) -> dict[str, Any]:
        """Преобразовать ресурс в формат ответа ``resources/list`` протокола MCP."""
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


class MCPResourceTemplate(BaseModel):
    """Описание параметризованного шаблона MCP-ресурса (Resource Template)."""

    model_config = ConfigDict(frozen=True)

    uri_template: str
    name: str
    description: str
    mime_type: str = "application/json"

    def to_mcp_dict(self) -> dict[str, Any]:
        """Преобразовать шаблон в формат ответа ``resources/templates/list``."""
        return {
            "uriTemplate": self.uri_template,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


__all__ = [
    "ActionRiskTier",
    "ApprovalRequest",
    "ApprovalStatus",
    "HITLPolicy",
    "MCPHostEntry",
    "MCPResourceDefinition",
    "MCPResourceTemplate",
    "MCPSecurityPolicy",
    "MCPToolDefinition",
    "RiskAssessment",
]
