"""SQLite (WAL) хранилище инцидентов, доказательств и планов подтверждений."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from sysai_brain.protocol.models import (
    ApprovalToken,
    DryRunResult,
    EvidenceItem,
    ExecuteResult,
    RemediationPlan,
)


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class StoredPlan(BaseModel):
    plan_id: str
    incident_id: str
    host_id: str
    plan_hash: str
    status: str
    plan: RemediationPlan
    dry_run: DryRunResult | None = None
    approval_token: ApprovalToken | None = None
    execution_result: ExecuteResult | None = None
    verification_evidence: list[EvidenceItem] = []
    approver_id: str | None = None
    created_at: str
    expires_at: str


class SQLiteStore:
    """Потокобезопасное локальное SQLite хранилище состояния `sysai-brain`."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL,
                    symptom TEXT NOT NULL,
                    state TEXT NOT NULL,
                    runbook_id TEXT,
                    diagnosis_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    collector TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS plans (
                    plan_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    plan_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    dry_run_json TEXT,
                    approval_token_json TEXT,
                    execution_result_json TEXT,
                    verification_json TEXT,
                    approver_id TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                );
                """
            )

    def create_incident(
        self,
        incident_id: str,
        host_id: str,
        symptom: str,
        runbook_id: str | None,
    ) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, host_id, symptom, state, runbook_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (incident_id, host_id, symptom, "INTAKE", runbook_id, now, now),
            )

    def update_incident(
        self,
        incident_id: str,
        *,
        state: str,
        diagnosis: dict[str, Any] | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            if diagnosis is not None:
                conn.execute(
                    """
                    UPDATE incidents
                    SET state = ?, diagnosis_json = ?, updated_at = ?
                    WHERE incident_id = ?
                    """,
                    (state, json.dumps(diagnosis, ensure_ascii=False), now, incident_id),
                )
            else:
                conn.execute(
                    "UPDATE incidents SET state = ?, updated_at = ? WHERE incident_id = ?",
                    (state, now, incident_id),
                )

    def save_evidence(self, incident_id: str, item: EvidenceItem) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence (
                    evidence_id, incident_id, host_id, collector, collected_at, summary, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.evidence_id,
                    incident_id,
                    item.host_id,
                    item.collector.value,
                    item.collected_at,
                    item.summary,
                    item.model_dump_json(),
                ),
            )

    def list_evidence(self, incident_id: str) -> list[EvidenceItem]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM evidence WHERE incident_id = ? ORDER BY collected_at ASC",
                (incident_id,),
            ).fetchall()
        return [EvidenceItem.model_validate_json(row["payload_json"]) for row in rows]

    def save_plan(
        self,
        *,
        incident_id: str,
        plan: RemediationPlan,
        status: str,
        expires_at: str,
        dry_run: DryRunResult | None = None,
    ) -> StoredPlan:
        now = utc_now_iso()
        plan_hash = plan.plan_hash()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO plans (
                    plan_id, incident_id, host_id, plan_hash, status,
                    plan_json, dry_run_json, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.plan_id,
                    incident_id,
                    plan.host_id,
                    plan_hash,
                    status,
                    plan.model_dump_json(),
                    dry_run.model_dump_json() if dry_run is not None else None,
                    now,
                    expires_at,
                ),
            )
        return self.get_plan(plan.plan_id)

    def get_plan(self, plan_id: str) -> StoredPlan:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM plans WHERE plan_id = ?",
                (plan_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"План '{plan_id}' не найден")
        return self._row_to_stored_plan(row)

    def list_plans(self, limit: int = 20) -> list[StoredPlan]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM plans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_stored_plan(r) for r in rows]

    def update_plan_status(
        self,
        plan_id: str,
        *,
        status: str,
        approver_id: str | None = None,
        approval_token: ApprovalToken | None = None,
        execution_result: ExecuteResult | None = None,
        verification_evidence: list[EvidenceItem] | None = None,
    ) -> StoredPlan:
        current = self.get_plan(plan_id)
        new_approver = approver_id if approver_id is not None else current.approver_id
        new_token = approval_token if approval_token is not None else current.approval_token
        new_exec = execution_result if execution_result is not None else current.execution_result
        new_ver = (
            verification_evidence
            if verification_evidence is not None
            else current.verification_evidence
        )

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE plans
                SET status = ?,
                    approver_id = ?,
                    approval_token_json = ?,
                    execution_result_json = ?,
                    verification_json = ?
                WHERE plan_id = ?
                """,
                (
                    status,
                    new_approver,
                    new_token.model_dump_json() if new_token is not None else None,
                    new_exec.model_dump_json() if new_exec is not None else None,
                    json.dumps([e.model_dump(mode="json") for e in new_ver], ensure_ascii=False),
                    plan_id,
                ),
            )
        return self.get_plan(plan_id)

    @staticmethod
    def _row_to_stored_plan(row: sqlite3.Row) -> StoredPlan:
        ver_raw = row["verification_json"]
        ver_list = (
            [EvidenceItem.model_validate(item) for item in json.loads(ver_raw)] if ver_raw else []
        )
        return StoredPlan(
            plan_id=row["plan_id"],
            incident_id=row["incident_id"],
            host_id=row["host_id"],
            plan_hash=row["plan_hash"],
            status=row["status"],
            plan=RemediationPlan.model_validate_json(row["plan_json"]),
            dry_run=(
                DryRunResult.model_validate_json(row["dry_run_json"])
                if row["dry_run_json"]
                else None
            ),
            approval_token=(
                ApprovalToken.model_validate_json(row["approval_token_json"])
                if row["approval_token_json"]
                else None
            ),
            execution_result=(
                ExecuteResult.model_validate_json(row["execution_result_json"])
                if row["execution_result_json"]
                else None
            ),
            verification_evidence=ver_list,
            approver_id=row["approver_id"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
        )
