"""Контрактные тесты: проверка соответствия Rust JSON Schema и тестовых векторов `plan_hash`."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from sysai_brain.protocol import (
    PROTOCOL_VERSION,
    ApprovalToken,
    ApprovalTokenPayload,
    CollectorKind,
    EvidenceItem,
    RemediationPlan,
    canonical_json_string,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts" / "v1"


def _load_json(path: Path) -> dict[str, object]:
    with path.open("r", encoding="utf-8") as fh:
        data: dict[str, object] = json.load(fh)
    return data


def test_contract_schema_files_exist() -> None:
    expected = [
        "rpc.schema.json",
        "evidence.schema.json",
        "plan.schema.json",
        "approval_token.schema.json",
        "test_vectors.json",
    ]
    for name in expected:
        assert (CONTRACTS_DIR / name).is_file(), f"Отсутствует файл контракта: {name}"


def test_cross_language_plan_hash_and_signing_vectors() -> None:
    vectors = _load_json(CONTRACTS_DIR / "test_vectors.json")
    assert vectors["protocol_version"] == PROTOCOL_VERSION

    plan = RemediationPlan.model_validate(vectors["remediation_plan"])
    py_canonical_plan = canonical_json_string(plan.model_dump(mode="json"))
    assert py_canonical_plan == vectors["remediation_plan_canonical_json"]
    assert plan.plan_hash() == vectors["remediation_plan_sha256"]

    payload = ApprovalTokenPayload.model_validate(vectors["approval_token_payload"])
    assert (
        payload.signing_bytes().decode("utf-8") == vectors["approval_token_payload_canonical_json"]
    )


def test_pydantic_models_conform_to_rust_json_schemas() -> None:
    vectors = _load_json(CONTRACTS_DIR / "test_vectors.json")

    plan_schema = _load_json(CONTRACTS_DIR / "plan.schema.json")
    plan = RemediationPlan.model_validate(vectors["remediation_plan"])
    jsonschema.validate(instance=plan.model_dump(mode="json"), schema=plan_schema)

    token_schema = _load_json(CONTRACTS_DIR / "approval_token.schema.json")
    token = ApprovalToken(
        payload=ApprovalTokenPayload.model_validate(vectors["approval_token_payload"]),
        key_id="operator-main",
        signature_b64="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    )
    jsonschema.validate(instance=token.model_dump(mode="json"), schema=token_schema)

    evidence_schema = _load_json(CONTRACTS_DIR / "evidence.schema.json")
    evidence = EvidenceItem(
        evidence_id="ev-001",
        host_id="srv-01",
        collector=CollectorKind.SYS_OVERVIEW,
        collected_at="2026-11-26T12:00:00Z",
        redacted=True,
        redaction_count=0,
        summary="CPU 12%, RAM 44% free",
        data={"cpu_pct": 12.0},
    )
    jsonschema.validate(instance=evidence.model_dump(mode="json"), schema=evidence_schema)


def test_arbitrary_shell_action_is_rejected_by_schema() -> None:
    with pytest.raises(ValidationError):
        RemediationPlan.model_validate(
            {
                "plan_id": "plan-evil",
                "host_id": "srv-01",
                "diagnosis_summary": "test",
                "cited_evidence_ids": ["ev-001"],
                "action": {
                    "action_id": "shell.exec",
                    "command": "rm -rf /",
                },
                "risk_level": "high",
                "blast_radius": "all",
                "verify_checks": [],
            }
        )
