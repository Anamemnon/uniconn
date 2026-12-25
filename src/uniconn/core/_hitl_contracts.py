# src/uniconn/core/_hitl_contracts.py
"""Протоколы контрактов HITL и классификации рисков для ядра (инверсия зависимостей)."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "ApprovalGateProtocol",
    "ApprovalRequestProtocol",
    "HITLPolicyProtocol",
    "RiskAssessmentProtocol",
    "RiskClassifierProtocol",
    "create_default_approval_gate",
    "get_default_risk_classifier",
    "register_default_hitl_provider",
]


@runtime_checkable
class RiskAssessmentProtocol(Protocol):
    """Протокол результата оценки риска действия."""

    @property
    def risk_tier(self) -> Any:
        """Уровень риска (строка или Enum со значением, например ``'FORBIDDEN'``)."""
        ...

    @property
    def reasons(self) -> tuple[str, ...]:
        """Причины выставления уровня риска."""
        ...

    @property
    def requires_approval(self) -> bool:
        """Признак необходимости подтверждения оператором."""
        ...


@runtime_checkable
class RiskClassifierProtocol(Protocol):
    """Протокол классификатора рисков для команд конвейера."""

    def classify_command(
        self,
        command: str,
        *,
        sudo: bool = ...,
        is_production: bool = ...,
        policy: Any = ...,
    ) -> RiskAssessmentProtocol:
        """Оценить уровень риска shell-команды."""
        ...


@runtime_checkable
class HITLPolicyProtocol(Protocol):
    """Протокол политики подтверждений HITL."""

    @property
    def enabled(self) -> bool:
        """Признак активности HITL-политики."""
        ...

    @property
    def wait_for_approval(self) -> bool:
        """Ожидать ли решения оператора синхронно внутри вызова."""
        ...

    @property
    def wait_timeout_seconds(self) -> float:
        """Таймаут ожидания решения оператора в секундах."""
        ...


@runtime_checkable
class ApprovalRequestProtocol(Protocol):
    """Протокол заявки на двухфазное подтверждение выполнения."""

    @property
    def approval_id(self) -> str:
        """Уникальный идентификатор заявки."""
        ...

    @property
    def status(self) -> Any:
        """Статус заявки (строка или Enum со значением)."""
        ...

    @property
    def decided_by(self) -> str | None:
        """Идентификатор оператора, принявшего решение."""
        ...

    @property
    def decision_reason(self) -> str | None:
        """Комментарий решения."""
        ...

    @property
    def risk_tier(self) -> Any:
        """Уровень риска операции."""
        ...


@runtime_checkable
class ApprovalGateProtocol(Protocol):
    """Протокол менеджера/шлюза двухфазных HITL-подтверждений."""

    @property
    def policy(self) -> Any:
        """Активная HITL-политика."""
        ...

    async def create_request(
        self,
        *,
        target_host: str,
        tool_name: str,
        risk_tier: Any,
        risk_reasons: Sequence[str] = ...,
        command: str | None = ...,
        sudo: bool = ...,
        cwd: str | None = ...,
        parameters: Mapping[str, Any] | None = ...,
        agent_id: str | None = ...,
    ) -> ApprovalRequestProtocol:
        """Создать или вернуть активную заявку на подтверждение."""
        ...

    async def wait_for_decision(
        self,
        approval_id: str,
        *,
        timeout: float | None = ...,
    ) -> ApprovalRequestProtocol:
        """Ожидать решения оператора по заявке."""
        ...

    async def verify_and_consume(
        self,
        approval_id: str,
        *,
        target_host: str,
        tool_name: str,
        command: str | None = ...,
        sudo: bool = ...,
        cwd: str | None = ...,
        parameters: Mapping[str, Any] | None = ...,
    ) -> ApprovalRequestProtocol:
        """Проверить и атомарно погасить одноразовую заявку подтверждения."""
        ...


_classifier_factory: Callable[[], Any] | None = None
_gate_factory: Callable[[Any], Any] | None = None


def register_default_hitl_provider(
    *,
    classifier_factory: Callable[[], Any] | None = None,
    gate_factory: Callable[[Any], Any] | None = None,
) -> None:
    """Зарегистрировать стандартные провайдеры классификатора и шлюза HITL."""
    global _classifier_factory, _gate_factory
    if classifier_factory is not None:
        _classifier_factory = classifier_factory
    if gate_factory is not None:
        _gate_factory = gate_factory


def reset_hitl_providers() -> None:
    """Сбросить зарегистрированные HITL-провайдеры (для изоляции тестов)."""
    global _classifier_factory, _gate_factory
    _classifier_factory = None
    _gate_factory = None


def _ensure_default_hitl_registered() -> None:
    """Лениво загрузить слой ``uniconn.security``, если провайдеры ещё не зарегистрированы."""
    if _classifier_factory is not None and _gate_factory is not None:
        return
    import importlib

    for mod_name in ("uniconn.security.risk", "uniconn.security.approval"):
        with contextlib.suppress(ImportError):
            importlib.import_module(mod_name)


def get_default_risk_classifier() -> RiskClassifierProtocol:
    """Вернуть зарегистрированный классификатор рисков или инициализировать стандартный."""
    if _classifier_factory is None:
        _ensure_default_hitl_registered()
    if _classifier_factory is None:
        raise RuntimeError(
            "No RiskClassifierProtocol provider is registered; pass classifier= or install uniconn.security."
        )
    return _classifier_factory()


def create_default_approval_gate(policy: Any) -> ApprovalGateProtocol:
    """Создать шлюз HITL-подтверждений для переданной политики."""
    if _gate_factory is None:
        _ensure_default_hitl_registered()
    if _gate_factory is None:
        raise RuntimeError(
            "No ApprovalGateProtocol provider is registered; pass manager= or install uniconn.security."
        )
    return _gate_factory(policy)
