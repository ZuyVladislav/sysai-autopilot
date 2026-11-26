"""Pydantic v2 модели протокола SysAI v1 и детерминированная канонизация JSON."""

from __future__ import annotations

import hashlib
import json
from enum import IntEnum, StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

PROTOCOL_VERSION = "1.0"
JSONRPC_VERSION = "2.0"


class RpcErrorCode(IntEnum):
    """Стандартные и доменные коды ошибок JSON-RPC SysAI v1."""

    INVALID_REQUEST = -32600
    METHOD_NOT_FOUND = -32601
    INVALID_PARAMS = -32602
    INTERNAL_ERROR = -32603

    UNAUTHORIZED = -32001
    POLICY_DENIED = -32010
    APPROVAL_INVALID = -32011
    APPROVAL_EXPIRED = -32012
    APPROVAL_REPLAY = -32013
    COLLECTOR_FAILED = -32020
    EXECUTION_FAILED = -32030


class CapabilityTier(StrEnum):
    """Уровень возможностей операции согласно модели безопасности."""

    TIER0_READ_ONLY = "tier0_read_only"
    TIER1_SENSITIVE_READ_ONLY = "tier1_sensitive_read_only"
    TIER2_WHITELISTED_REMEDIATION = "tier2_whitelisted_remediation"
    TIER3_FORBIDDEN = "tier3_forbidden"


class PolicyMode(StrEnum):
    """Глобальный режим политики на стороне `sysai-agent`."""

    READ_ONLY = "read_only"
    GATED_REMEDIATION = "gated_remediation"


class CollectorKind(StrEnum):
    """Зарегистрированные read-only коллекторы протокола v1."""

    SYS_OVERVIEW = "sys.overview"
    PROC_TOP = "proc.top"
    DISK_USAGE = "disk.usage"
    NET_DIAGNOSTICS = "net.diagnostics"
    SERVICE_STATUS = "service.status"
    LOGS_QUERY = "logs.query"
    SCREEN_CAPTURE = "screen.capture"

    @property
    def tier(self) -> CapabilityTier:
        if self == CollectorKind.SCREEN_CAPTURE:
            return CapabilityTier.TIER1_SENSITIVE_READ_ONLY
        return CapabilityTier.TIER0_READ_ONLY


class RiskLevel(StrEnum):
    """Уровень риска remediation-плана."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class StrictModel(BaseModel):
    """Базовая строгая модель: запрещает неожиданные поля (fail-closed)."""

    model_config = ConfigDict(extra="forbid")


class ServiceRestartAction(StrictModel):
    action_id: Literal["service.restart"] = "service.restart"
    service_name: str = Field(min_length=1)


class FsCleanDirAction(StrictModel):
    action_id: Literal["fs.clean_dir"] = "fs.clean_dir"
    target_dir: str = Field(min_length=1)
    older_than_secs: int = Field(default=0, ge=0)


class NetFlushDnsAction(StrictModel):
    action_id: Literal["net.flush_dns"] = "net.flush_dns"


class ProcTerminateAction(StrictModel):
    action_id: Literal["proc.terminate"] = "proc.terminate"
    pid: int = Field(ge=1)
    expected_start_time: int = Field(ge=0)
    expected_exe_path: str = Field(min_length=1)
    force: bool = False


ActionSpec = Annotated[
    ServiceRestartAction | FsCleanDirAction | NetFlushDnsAction | ProcTerminateAction,
    Field(discriminator="action_id"),
]


class CollectRequest(StrictModel):
    collector: CollectorKind
    params: dict[str, Any] = Field(default_factory=dict)


class EvidenceItem(StrictModel):
    evidence_id: str
    host_id: str
    collector: CollectorKind
    collected_at: str
    redacted: bool
    redaction_count: int = Field(ge=0)
    summary: str
    data: Any


class VerifyCheck(StrictModel):
    collector: CollectorKind
    params: dict[str, Any] = Field(default_factory=dict)
    assertion: str


class RemediationPlan(StrictModel):
    plan_id: str
    host_id: str
    diagnosis_summary: str
    cited_evidence_ids: list[str]
    action: ActionSpec
    risk_level: RiskLevel
    blast_radius: str
    verify_checks: list[VerifyCheck]

    def plan_hash(self) -> str:
        """Вычисляет SHA-256 хеш канонического JSON плана (идентично Rust)."""
        canonical = canonical_json_string(self.model_dump(mode="json"))
        return sha256_hex(canonical.encode("utf-8"))


class ApprovalTokenPayload(StrictModel):
    token_id: str
    host_id: str
    action_id: str
    plan_hash: str
    approver_id: str
    issued_at: str
    expires_at: str

    def signing_bytes(self) -> bytes:
        """Возвращает канонические UTF-8 байты для Ed25519 подписи/верификации."""
        return canonical_json_string(self.model_dump(mode="json")).encode("utf-8")


class ApprovalToken(StrictModel):
    payload: ApprovalTokenPayload
    key_id: str
    signature_b64: str


class DryRunRequest(StrictModel):
    host_id: str
    action: ActionSpec


class DryRunResult(StrictModel):
    allowed_by_policy: bool
    requires_approval: bool
    reason: str
    preview: Any


class ExecuteRequest(StrictModel):
    plan: RemediationPlan
    approval_token: ApprovalToken


class ExecuteResult(StrictModel):
    executed: bool
    action_id: str
    summary: str
    details: Any
    audit_entry_hash: str


class AgentInfo(StrictModel):
    protocol_version: str
    agent_version: str
    host_id: str
    os: str
    arch: str
    policy_mode: PolicyMode
    enabled_collectors: list[CollectorKind]
    allowed_actions: list[str]


class RpcRequest(StrictModel):
    jsonrpc: str = JSONRPC_VERSION
    id: int | str | None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class RpcError(StrictModel):
    code: int
    message: str
    data: Any | None = None


class RpcResponse(StrictModel):
    jsonrpc: str = JSONRPC_VERSION
    id: int | str | None
    result: Any | None = None
    error: RpcError | None = None


def canonical_json_string(data: Any) -> str:
    """Компактная детерминированная сериализация JSON с сортировкой ключей."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(raw: bytes) -> str:
    """Вычисляет SHA-256 хеш в нижнем регистре hex."""
    return hashlib.sha256(raw).hexdigest()
