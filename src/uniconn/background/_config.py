# src/uniconn/background/_config.py
import json
import re
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError

from ..core._regex_safety import validate_safe_regex
from ..exceptions import ConfigurationError
from ._backends import BackgroundBackendType


class LogRule(BaseModel):
    """Правило обработки логов для команд, подходящих под regex."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    pattern: str
    local_name: str | None = None
    download: bool = True
    download_strategy: Literal["realtime", "periodic", "on_complete"] = "on_complete"
    forward_to: str | None = None
    delete_remote: bool = False
    collect: bool = True
    _compiled: re.Pattern[str] = PrivateAttr()

    def __init__(self, **data: Any) -> None:
        """Инициализировать правило с конвертацией ошибок валидации regex в ``ConfigurationError``."""
        try:
            super().__init__(**data)
        except ValidationError as exc:
            raise ConfigurationError(str(exc)) from exc

    def model_post_init(self, __context: Any) -> None:
        self._compiled = validate_safe_regex(self.pattern)

    def matches(self, command: str) -> bool:
        """Проверить, подходит ли команда под regex правила."""
        return self._compiled.search(command) is not None


class LogConfig(BaseModel):
    """Конфигурация обработки логов фоновых сессий."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    local_dir: str = "./logs"
    max_bytes: int = 10 * 1024 * 1024
    backup_count: int = 3
    rules: list[LogRule] = Field(default_factory=list)

    def match_rule(self, command: str) -> LogRule | None:
        """Найти первое правило, подходящее под команду (порядок важен)."""
        for rule in self.rules:
            if rule.matches(command):
                return rule
        return None


class BackgroundPoolConfig(BaseModel):
    """Конфигурация пула фоновых сессий BackgroundPool."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    uri: str
    backend: BackgroundBackendType = "auto"
    max_sessions: int = 16
    max_monitors: int = 4
    poll_interval: float = 5.0
    stale_ttl_seconds: float | None = None
    log_config: LogConfig = Field(default_factory=LogConfig)

    @classmethod
    def from_file(cls, path: str | Path) -> Self:
        """Загрузить конфигурацию из JSON или YAML файла.

        Args:
            path: Путь к файлу (.json, .yaml, .yml)

        Returns:
            BackgroundPoolConfig

        """
        filepath = Path(path)
        content = filepath.read_text(encoding="utf-8")

        if filepath.suffix in (".yaml", ".yml"):
            try:
                import yaml

                data = yaml.safe_load(content)
            except ImportError:
                raise ImportError(
                    "PyYAML not installed. Run: pip install pyyaml"
                ) from None
        elif filepath.suffix == ".json":
            data = json.loads(content)
        else:
            raise ValueError(
                f"Unsupported file format: {filepath.suffix}. "
                "Use .json, .yaml or .yml"
            )

        return cls(**data)
