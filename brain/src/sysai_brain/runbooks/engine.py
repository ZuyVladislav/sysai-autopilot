"""Движок декларативных YAML Runbooks с жёсткой схемной валидацией."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from sysai_brain.protocol.models import CollectorKind

AllowedActionId = Literal[
    "service.restart",
    "fs.clean_dir",
    "net.flush_dns",
    "proc.terminate",
]


class RunbookCollectStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    collector: CollectorKind
    params: dict[str, Any] = Field(default_factory=dict)


class RunbookVerifyStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    collector: CollectorKind
    params: dict[str, Any] = Field(default_factory=dict)
    assertion: str = Field(min_length=1)


class RunbookRemediationTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: AllowedActionId
    when: str = Field(min_length=1)
    verify_steps: list[RunbookVerifyStep] = Field(min_length=1)
    rollback_note: str = Field(min_length=1)


class Runbook(BaseModel):
    """Валидированная структура декларативного Runbook (без произвольного shell)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9-]+$")
    version: str = Field(min_length=1)
    title: str = Field(min_length=1)
    os_targets: list[Literal["linux", "windows"]] = Field(min_length=1)
    symptoms: list[str] = Field(min_length=1)
    read_only_steps: list[RunbookCollectStep] = Field(min_length=1)
    diagnosis_hints: list[str] = Field(default_factory=list)
    allowed_remediations: list[RunbookRemediationTemplate] = Field(default_factory=list)


class RunbookRegistry:
    """Реестр и матчер YAML Runbooks."""

    def __init__(self, runbooks: list[Runbook]) -> None:
        self._by_id: dict[str, Runbook] = {}
        for rb in runbooks:
            if rb.id in self._by_id:
                raise ValueError(f"Дублирующийся id runbook: '{rb.id}'")
            self._by_id[rb.id] = rb

    @classmethod
    def load_dir(cls, directory: Path) -> RunbookRegistry:
        if not directory.is_dir():
            return cls([])
        loaded: list[Runbook] = []
        for path in sorted(directory.glob("*.yaml")):
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            loaded.append(Runbook.model_validate(raw))
        return cls(loaded)

    def list_all(self) -> list[Runbook]:
        return list(self._by_id.values())

    def get(self, runbook_id: str) -> Runbook:
        if runbook_id not in self._by_id:
            raise KeyError(f"Runbook '{runbook_id}' не найден")
        return self._by_id[runbook_id]

    def match_symptom(self, symptom: str, os_target: str | None = None) -> Runbook | None:
        """Подбирает наиболее релевантный runbook по ключевым симптомам."""
        lower = symptom.lower()
        best: tuple[int, Runbook] | None = None

        for rb in self._by_id.values():
            if os_target and os_target.lower() not in rb.os_targets:
                continue
            score = sum(1 for kw in rb.symptoms if kw.lower() in lower)
            if score > 0 and (best is None or score > best[0]):
                best = (score, rb)

        if best is not None:
            return best[1]
        return self._by_id.get("host-health-triage")
