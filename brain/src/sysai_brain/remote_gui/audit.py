"""Append-only tamper-evident журнал аудита удалённых GUI-сессий с SHA-256 hash-chain."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from sysai_brain.protocol.models import canonical_json_string, sha256_hex

GENESIS_HASH = "0" * 64

RemoteAuditCategory = Literal[
    "connect",
    "inspect_ro",
    "policy_deny",
    "execute_step",
    "emergency_stop",
    "disconnect",
]
RemoteAuditOutcome = Literal["allow", "deny", "unknown", "error"]


class RemoteAuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq: int
    timestamp: str
    session_id: str
    provider: str
    target_hmac: str
    category: RemoteAuditCategory
    actor: str
    outcome: RemoteAuditOutcome
    summary: str
    frame_sha256: str = ""
    redacted_frame_sha256: str = ""
    action_id: str = ""
    coords_uv: list[float] | None = None
    token_id: str = ""
    details: dict[str, Any] = {}
    prev_hash: str
    entry_hash: str


class RemoteAuditVerificationReport(BaseModel):
    valid: bool
    entries_checked: int
    last_hash: str
    error: str | None = None


def _compute_entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    canonical = canonical_json_string(body)
    return sha256_hex(f"{prev_hash}:{canonical}".encode())


def _utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def verify_remote_audit_file(path: Path) -> RemoteAuditVerificationReport:
    """Проверяет целостность всей цепочки SHA-256 хешей журнала удалённых GUI-сессий."""
    if not path.exists():
        return RemoteAuditVerificationReport(
            valid=True,
            entries_checked=0,
            last_hash=GENESIS_HASH,
        )

    expected_seq = 1
    expected_prev = GENESIS_HASH
    checked = 0

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                entry = RemoteAuditEntry.model_validate_json(line)
            except Exception as exc:
                return RemoteAuditVerificationReport(
                    valid=False,
                    entries_checked=checked,
                    last_hash=expected_prev,
                    error=f"Строка {line_no}: невалидный JSON ({exc})",
                )
            if entry.seq != expected_seq:
                return RemoteAuditVerificationReport(
                    valid=False,
                    entries_checked=checked,
                    last_hash=expected_prev,
                    error=f"Строка {line_no}: ожидался seq={expected_seq}, получен {entry.seq}",
                )
            if entry.prev_hash != expected_prev:
                return RemoteAuditVerificationReport(
                    valid=False,
                    entries_checked=checked,
                    last_hash=expected_prev,
                    error=f"Строка {line_no}: несовпадение prev_hash",
                )
            body = entry.model_dump(mode="json", exclude={"entry_hash"})
            expected_hash = _compute_entry_hash(entry.prev_hash, body)
            if entry.entry_hash != expected_hash:
                return RemoteAuditVerificationReport(
                    valid=False,
                    entries_checked=checked,
                    last_hash=expected_prev,
                    error=f"Строка {line_no}: несовпадение entry_hash (запись изменена)",
                )
            expected_prev = entry.entry_hash
            expected_seq += 1
            checked += 1

    return RemoteAuditVerificationReport(
        valid=True,
        entries_checked=checked,
        last_hash=expected_prev,
    )


class RemoteAuditLog:
    """Потокобезопасный append-only JSONL журнал удалённых GUI-операций."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        report = verify_remote_audit_file(path)
        if not report.valid:
            raise RuntimeError(f"Нарушена целостность существующего журнала аудита: {report.error}")
        self._next_seq = report.entries_checked + 1
        self._last_hash = report.last_hash

    @property
    def path(self) -> Path:
        return self._path

    def append(
        self,
        *,
        session_id: str,
        provider: str,
        target_hmac: str,
        category: RemoteAuditCategory,
        actor: str,
        outcome: RemoteAuditOutcome,
        summary: str,
        frame_sha256: str = "",
        redacted_frame_sha256: str = "",
        action_id: str = "",
        coords_uv: list[float] | None = None,
        token_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> RemoteAuditEntry:
        with self._lock:
            seq = self._next_seq
            prev_hash = self._last_hash
            body: dict[str, Any] = {
                "seq": seq,
                "timestamp": _utc_now(),
                "session_id": session_id,
                "provider": provider,
                "target_hmac": target_hmac,
                "category": category,
                "actor": actor,
                "outcome": outcome,
                "summary": summary,
                "frame_sha256": frame_sha256,
                "redacted_frame_sha256": redacted_frame_sha256,
                "action_id": action_id,
                "coords_uv": coords_uv,
                "token_id": token_id,
                "details": details or {},
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(prev_hash, body)
            entry = RemoteAuditEntry(**body, entry_hash=entry_hash)

            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry.model_dump(mode="json"), ensure_ascii=False) + "\n")
                fh.flush()

            self._next_seq = seq + 1
            self._last_hash = entry_hash
            return entry
