"""Конечный автомат расследования `InvestigationEngine` (`Read-Only First`)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel

from sysai_brain.approval.broker import ApprovalBroker
from sysai_brain.llm.providers import DiagnosisOutput, LLMProvider
from sysai_brain.protocol.client import AgentClient, AgentRpcError
from sysai_brain.protocol.models import (
    AgentInfo,
    CollectorKind,
    DryRunResult,
    EvidenceItem,
    ExecuteResult,
    RemediationPlan,
)
from sysai_brain.runbooks.engine import RunbookRegistry
from sysai_brain.storage.sqlite_store import SQLiteStore, StoredPlan


class InvestigationReport(BaseModel):
    """Результат фазы Read-Only First расследования (до подтверждения человека)."""

    incident_id: str
    host_id: str
    symptom: str
    state: str
    runbook_id: str | None
    agent_info: AgentInfo
    evidence: list[EvidenceItem]
    diagnosis: DiagnosisOutput
    proposed_plan: StoredPlan | None = None
    dry_run: DryRunResult | None = None
    warnings: list[str] = []


class ExecutionVerificationReport(BaseModel):
    """Результат выполнения подтверждённого плана и обязательной Read-Only верификации."""

    plan_id: str
    incident_id: str
    host_id: str
    approver_id: str
    plan_hash: str
    execution_result: ExecuteResult
    verification_evidence: list[EvidenceItem]
    status: str


class InvestigationEngine:
    """Оркестратор SysAI v2: Read-Only First -> Evidence-Grounded Diagnosis -> Gated Execution -> Verify."""

    def __init__(
        self,
        *,
        store: SQLiteStore,
        runbooks: RunbookRegistry,
        llm: LLMProvider,
        approval_broker: ApprovalBroker | None = None,
        approval_ttl_secs: int = 300,
        max_collect_steps: int = 8,
    ) -> None:
        self._store = store
        self._runbooks = runbooks
        self._llm = llm
        self._approval_broker = approval_broker
        self._approval_ttl_secs = approval_ttl_secs
        self._max_collect_steps = max_collect_steps

    async def investigate(
        self,
        *,
        client: AgentClient,
        host_id: str,
        symptom: str,
        runbook_id: str | None = None,
        extra_steps: list[tuple[CollectorKind, dict[str, Any]]] | None = None,
    ) -> InvestigationReport:
        """Выполняет строго Read-Only сбор фактов, диагноз и подготовку плана без мутаций ОС."""
        incident_id = f"inc-{uuid.uuid4().hex[:12]}"
        agent_info = await client.get_info()

        runbook = (
            self._runbooks.get(runbook_id)
            if runbook_id is not None
            else self._runbooks.match_symptom(symptom, os_target=agent_info.os, transport="agent")
        )
        self._store.create_incident(
            incident_id=incident_id,
            host_id=host_id,
            symptom=symptom,
            runbook_id=runbook.id if runbook else None,
        )
        self._store.update_incident(incident_id, state="COLLECT_RO")

        steps: list[tuple[CollectorKind, dict[str, Any]]] = []
        if runbook is not None:
            for step in runbook.read_only_steps:
                steps.append((step.collector, dict(step.params)))
        else:
            steps.append((CollectorKind.SYS_OVERVIEW, {}))

        if extra_steps:
            steps.extend(extra_steps)

        collected: list[EvidenceItem] = []
        warnings: list[str] = []

        for collector, params in steps[: self._max_collect_steps]:
            try:
                item = await client.collect(collector, params)
                self._store.save_evidence(incident_id, item)
                collected.append(item)
            except AgentRpcError as err:
                warnings.append(
                    f"Коллектор {collector.value} вернул ошибку {err.code}: {err.rpc_message}"
                )

        if not collected:
            # Гарантируем хотя бы один базовый read-only снимок для доказательности
            fallback = await client.collect(CollectorKind.SYS_OVERVIEW, {})
            self._store.save_evidence(incident_id, fallback)
            collected.append(fallback)

        self._store.update_incident(incident_id, state="DIAGNOSE")

        raw_diagnosis = await self._llm.diagnose(
            host_id=host_id,
            symptom=symptom,
            evidence=collected,
            runbook=runbook,
            allowed_actions=agent_info.allowed_actions,
        )

        # Жёсткая проверка доказательности (Evidence Grounding Guard):
        # отбрасываем любые выдуманные LLM evidence_id, которых не было в этом инциденте.
        valid_ids = {ev.evidence_id for ev in collected}
        grounded_ids = [eid for eid in raw_diagnosis.cited_evidence_ids if eid in valid_ids]
        if not grounded_ids:
            warnings.append(
                "LLM указал несуществующие evidence_id; принудительная привязка к собранному Evidence и эскалация."
            )
            raw_diagnosis = raw_diagnosis.model_copy(
                update={
                    "cited_evidence_ids": [collected[0].evidence_id],
                    "decision": "escalate_manual",
                    "proposed_action": None,
                }
            )
        elif len(grounded_ids) != len(raw_diagnosis.cited_evidence_ids):
            warnings.append("Часть неподтверждённых evidence_id удалена из диагноза.")
            raw_diagnosis = raw_diagnosis.model_copy(update={"cited_evidence_ids": grounded_ids})

        stored_plan: StoredPlan | None = None
        dry_run_res: DryRunResult | None = None
        final_state = "DIAGNOSED"

        if (
            raw_diagnosis.decision == "propose_remediation"
            and raw_diagnosis.proposed_action is not None
        ):
            plan = RemediationPlan(
                plan_id=f"plan-{uuid.uuid4().hex[:12]}",
                host_id=host_id,
                diagnosis_summary=raw_diagnosis.root_cause,
                cited_evidence_ids=raw_diagnosis.cited_evidence_ids,
                action=raw_diagnosis.proposed_action,
                risk_level=raw_diagnosis.risk_level,
                blast_radius=raw_diagnosis.blast_radius,
                verify_checks=raw_diagnosis.verify_checks,
            )

            # Обязательный read-only dry-run перед предъявлением плана человеку
            dry_run_res = await client.dry_run(host_id, plan.action)
            expires_at = (
                (
                    datetime.now(UTC).replace(microsecond=0)
                    + timedelta(seconds=self._approval_ttl_secs)
                )
                .isoformat()
                .replace("+00:00", "Z")
            )

            if dry_run_res.allowed_by_policy:
                stored_plan = self._store.save_plan(
                    incident_id=incident_id,
                    plan=plan,
                    status="PENDING_APPROVAL",
                    expires_at=expires_at,
                    dry_run=dry_run_res,
                )
                final_state = "AWAIT_APPROVAL"
            else:
                warnings.append(
                    f"Политика узла запрещает предложенное действие: {dry_run_res.reason}"
                )
                stored_plan = self._store.save_plan(
                    incident_id=incident_id,
                    plan=plan,
                    status="POLICY_BLOCKED",
                    expires_at=expires_at,
                    dry_run=dry_run_res,
                )
                final_state = "ESCALATED"
        elif raw_diagnosis.decision == "escalate_manual":
            final_state = "ESCALATED"
        else:
            final_state = "NO_ACTION_NEEDED"

        self._store.update_incident(
            incident_id,
            state=final_state,
            diagnosis=raw_diagnosis.model_dump(mode="json"),
        )

        return InvestigationReport(
            incident_id=incident_id,
            host_id=host_id,
            symptom=symptom,
            state=final_state,
            runbook_id=runbook.id if runbook else None,
            agent_info=agent_info,
            evidence=collected,
            diagnosis=raw_diagnosis,
            proposed_plan=stored_plan,
            dry_run=dry_run_res,
            warnings=warnings,
        )

    async def approve_and_execute(
        self,
        *,
        client: AgentClient,
        plan_id: str,
        approver_id: str,
    ) -> ExecutionVerificationReport:
        """Выпускает Ed25519 ApprovalToken от имени подтвердившего человека, исполняет план и запускает Verify."""
        if self._approval_broker is None:
            raise RuntimeError("ApprovalBroker не настроен в InvestigationEngine")

        stored, token = self._approval_broker.approve_plan(plan_id, approver_id)
        self._store.update_incident(stored.incident_id, state="EXECUTE_GATED")

        try:
            exec_res = await client.execute(stored.plan, token)
        except Exception:
            self._store.update_plan_status(plan_id, status="FAILED")
            self._store.update_incident(stored.incident_id, state="EXECUTION_FAILED")
            raise

        # Обязательная фаза Read-Only Verify после мутации
        self._store.update_incident(stored.incident_id, state="VERIFY")
        verify_evidence: list[EvidenceItem] = []
        verify_ok = True
        for check in stored.plan.verify_checks:
            try:
                ev = await client.collect(check.collector, check.params)
                self._store.save_evidence(stored.incident_id, ev)
                verify_evidence.append(ev)
            except AgentRpcError:
                verify_ok = False

        final_plan_status = "VERIFIED" if (exec_res.executed and verify_ok) else "FAILED"
        self._store.update_plan_status(
            plan_id,
            status=final_plan_status,
            execution_result=exec_res,
            verification_evidence=verify_evidence,
        )
        self._store.update_incident(
            stored.incident_id,
            state="RESOLVED" if (exec_res.executed and verify_ok) else "VERIFICATION_FAILED",
        )

        return ExecutionVerificationReport(
            plan_id=stored.plan_id,
            incident_id=stored.incident_id,
            host_id=stored.host_id,
            approver_id=approver_id,
            plan_hash=stored.plan_hash,
            execution_result=exec_res,
            verification_evidence=verify_evidence,
            status=final_plan_status,
        )

    async def execute_already_approved(
        self,
        *,
        client: AgentClient,
        plan_id: str,
    ) -> ExecutionVerificationReport:
        """Исполняет ТОЛЬКО план, заранее подтверждённый человеком (статус APPROVED + Ed25519 токен).

        Используется внешними шлюзами (например, MCP-сервером), которые не имеют права сами
        выпускать ApprovalToken от имени человека.
        """
        stored = self._store.get_plan(plan_id)
        if (
            stored.status != "APPROVED"
            or stored.approval_token is None
            or stored.approver_id is None
        ):
            raise PermissionError(
                f"План '{plan_id}' не подтверждён человеком (текущий статус: {stored.status}). "
                "Сначала подтвердите план через CLI (`sysai plan approve`) или Telegram HITL."
            )

        self._store.update_incident(stored.incident_id, state="EXECUTE_GATED")
        try:
            exec_res = await client.execute(stored.plan, stored.approval_token)
        except Exception:
            self._store.update_plan_status(plan_id, status="FAILED")
            self._store.update_incident(stored.incident_id, state="EXECUTION_FAILED")
            raise

        self._store.update_incident(stored.incident_id, state="VERIFY")
        verify_evidence: list[EvidenceItem] = []
        for check in stored.plan.verify_checks:
            ev = await client.collect(check.collector, check.params)
            self._store.save_evidence(stored.incident_id, ev)
            verify_evidence.append(ev)

        final_plan_status = "VERIFIED" if exec_res.executed else "FAILED"
        self._store.update_plan_status(
            plan_id,
            status=final_plan_status,
            execution_result=exec_res,
            verification_evidence=verify_evidence,
        )
        self._store.update_incident(
            stored.incident_id,
            state="RESOLVED" if exec_res.executed else "VERIFICATION_FAILED",
        )
        return ExecutionVerificationReport(
            plan_id=stored.plan_id,
            incident_id=stored.incident_id,
            host_id=stored.host_id,
            approver_id=stored.approver_id,
            plan_hash=stored.plan_hash,
            execution_result=exec_res,
            verification_evidence=verify_evidence,
            status=final_plan_status,
        )
