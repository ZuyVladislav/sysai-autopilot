//! Версионированный контракт SysAI v1 между `sysai-agent` (Rust) и `sysai-brain` (Python).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Текущая версия протокола SysAI.
pub const PROTOCOL_VERSION: &str = "1.0";

/// Версия JSON-RPC.
pub const JSONRPC_VERSION: &str = "2.0";

/// Коды ошибок JSON-RPC протокола SysAI v1.
pub mod error_codes {
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    pub const UNAUTHORIZED: i32 = -32001;
    pub const POLICY_DENIED: i32 = -32010;
    pub const APPROVAL_INVALID: i32 = -32011;
    pub const APPROVAL_EXPIRED: i32 = -32012;
    pub const APPROVAL_REPLAY: i32 = -32013;
    pub const COLLECTOR_FAILED: i32 = -32020;
    pub const EXECUTION_FAILED: i32 = -32030;
}

/// Уровень возможностей операции согласно модели безопасности SysAI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityTier {
    Tier0ReadOnly,
    Tier1SensitiveReadOnly,
    Tier2WhitelistedRemediation,
    Tier3Forbidden,
}

/// Глобальный режим политики на стороне `sysai-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    ReadOnly,
    GatedRemediation,
}

/// Зарегистрированные read-only коллекторы протокола v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum CollectorKind {
    #[serde(rename = "sys.overview")]
    SysOverview,
    #[serde(rename = "proc.top")]
    ProcTop,
    #[serde(rename = "disk.usage")]
    DiskUsage,
    #[serde(rename = "net.diagnostics")]
    NetDiagnostics,
    #[serde(rename = "service.status")]
    ServiceStatus,
    #[serde(rename = "logs.query")]
    LogsQuery,
    #[serde(rename = "screen.capture")]
    ScreenCapture,
}

impl CollectorKind {
    /// Возвращает уровень доступа (Capability Tier) для коллектора.
    pub const fn tier(self) -> CapabilityTier {
        match self {
            Self::ScreenCapture => CapabilityTier::Tier1SensitiveReadOnly,
            Self::SysOverview
            | Self::ProcTop
            | Self::DiskUsage
            | Self::NetDiagnostics
            | Self::ServiceStatus
            | Self::LogsQuery => CapabilityTier::Tier0ReadOnly,
        }
    }

    /// Возвращает канонический строковый идентификатор коллектора.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SysOverview => "sys.overview",
            Self::ProcTop => "proc.top",
            Self::DiskUsage => "disk.usage",
            Self::NetDiagnostics => "net.diagnostics",
            Self::ServiceStatus => "service.status",
            Self::LogsQuery => "logs.query",
            Self::ScreenCapture => "screen.capture",
        }
    }
}

/// Запрос на запуск одного read-only коллектора.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CollectRequest {
    pub collector: CollectorKind,
    #[serde(default = "default_empty_object")]
    pub params: Value,
}

/// Единица собранных доказательств (`Evidence`), прошедшая локальную очистку секретов.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceItem {
    pub evidence_id: String,
    pub host_id: String,
    pub collector: CollectorKind,
    pub collected_at: String,
    pub redacted: bool,
    pub redaction_count: u32,
    pub summary: String,
    pub data: Value,
}

/// Уровень риска предлагаемого remediation-плана.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

/// Строго типизированная спецификация разрешённого remediation-действия (без произвольного shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action_id")]
pub enum ActionSpec {
    #[serde(rename = "service.restart")]
    ServiceRestart { service_name: String },
    #[serde(rename = "fs.clean_dir")]
    FsCleanDir {
        target_dir: String,
        #[serde(default)]
        older_than_secs: u64,
    },
    #[serde(rename = "net.flush_dns")]
    NetFlushDns {},
    #[serde(rename = "proc.terminate")]
    ProcTerminate {
        pid: u32,
        expected_start_time: u64,
        expected_exe_path: String,
        #[serde(default)]
        force: bool,
    },
}

impl ActionSpec {
    /// Возвращает канонический строковый идентификатор действия.
    pub const fn action_id(&self) -> &'static str {
        match self {
            Self::ServiceRestart { .. } => "service.restart",
            Self::FsCleanDir { .. } => "fs.clean_dir",
            Self::NetFlushDns {} => "net.flush_dns",
            Self::ProcTerminate { .. } => "proc.terminate",
        }
    }
}

/// Шаг read-only пост-проверки после выполнения remediation-действия.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyCheck {
    pub collector: CollectorKind,
    #[serde(default = "default_empty_object")]
    pub params: Value,
    pub assertion: String,
}

/// Канонический план ремонта (`RemediationPlan`), предъявляемый оператору на подтверждение.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RemediationPlan {
    pub plan_id: String,
    pub host_id: String,
    pub diagnosis_summary: String,
    pub cited_evidence_ids: Vec<String>,
    pub action: ActionSpec,
    pub risk_level: RiskLevel,
    pub blast_radius: String,
    pub verify_checks: Vec<VerifyCheck>,
}

impl RemediationPlan {
    /// Вычисляет детерминированный SHA-256 хеш канонического JSON представления плана.
    pub fn plan_hash(&self) -> Result<String, ProtocolError> {
        let canonical = canonical_json_string(self)?;
        Ok(sha256_hex(canonical.as_bytes()))
    }
}

/// Подписываемая полезная нагрузка одноразового токена подтверждения (`ApprovalToken`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalTokenPayload {
    pub token_id: String,
    pub host_id: String,
    pub action_id: String,
    pub plan_hash: String,
    pub approver_id: String,
    pub issued_at: String,
    pub expires_at: String,
}

impl ApprovalTokenPayload {
    /// Возвращает канонические UTF-8 байты для подписи и верификации Ed25519.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        Ok(canonical_json_string(self)?.into_bytes())
    }
}

/// Криптографически подписанный токен подтверждения человека (HITL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalToken {
    pub payload: ApprovalTokenPayload,
    pub key_id: String,
    pub signature_b64: String,
}

/// Запрос на dry-run предпроверку действия без изменения состояния ОС.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DryRunRequest {
    pub host_id: String,
    pub action: ActionSpec,
}

/// Результат dry-run предпроверки политики.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DryRunResult {
    pub allowed_by_policy: bool,
    pub requires_approval: bool,
    pub reason: String,
    pub preview: Value,
}

/// Запрос на выполнение подтверждённого плана ремонта.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExecuteRequest {
    pub plan: RemediationPlan,
    pub approval_token: ApprovalToken,
}

/// Результат выполнения remediation-действия в `sysai-agent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExecuteResult {
    pub executed: bool,
    pub action_id: String,
    pub summary: String,
    pub details: Value,
    pub audit_entry_hash: String,
}

/// Метаданные узла и возможностей `sysai-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentInfo {
    pub protocol_version: String,
    pub agent_version: String,
    pub host_id: String,
    pub os: String,
    pub arch: String,
    pub policy_mode: PolicyMode,
    pub enabled_collectors: Vec<CollectorKind>,
    pub allowed_actions: Vec<String>,
}

/// Стандартный запрос JSON-RPC 2.0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default = "default_empty_object")]
    pub params: Value,
}

/// Стандартный объект ошибки JSON-RPC 2.0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Стандартный ответ JSON-RPC 2.0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    /// Формирует успешный JSON-RPC ответ.
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Формирует JSON-RPC ответ с ошибкой.
    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// Ошибки сериализации/канонизации протокола.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("ошибка сериализации JSON: {0}")]
    Serialization(#[from] serde_json::Error),
}

fn default_empty_object() -> Value {
    Value::Object(Map::new())
}

/// Рекурсивно нормализует JSON-значение с лексикографической сортировкой ключей объектов.
pub fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        primitive => primitive,
    }
}

/// Сериализует любое значение в компактный канонический JSON с отсортированными ключами.
pub fn canonical_json_string<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let raw = serde_json::to_value(value)?;
    let normalized = canonicalize_value(raw);
    Ok(serde_json::to_string(&normalized)?)
}

/// Вычисляет SHA-256 хеш в виде строки hex в нижнем регистре.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_is_deterministic_regardless_of_key_order() {
        let a = json!({"z": 1, "a": {"d": true, "b": "текст"}});
        let b = json!({"a": {"b": "текст", "d": true}, "z": 1});

        let ca = canonical_json_string(&a).expect("canonical a");
        let cb = canonical_json_string(&b).expect("canonical b");
        assert_eq!(ca, cb);
        assert_eq!(ca, r#"{"a":{"b":"текст","d":true},"z":1}"#);
    }

    #[test]
    fn remediation_plan_hash_is_stable_vector() {
        let plan = RemediationPlan {
            plan_id: "plan-vector-001".to_owned(),
            host_id: "srv-01".to_owned(),
            diagnosis_summary: "Служба nginx остановлена".to_owned(),
            cited_evidence_ids: vec!["ev-001".to_owned()],
            action: ActionSpec::ServiceRestart {
                service_name: "nginx".to_owned(),
            },
            risk_level: RiskLevel::Low,
            blast_radius: "Кратковременный перезапуск nginx на srv-01".to_owned(),
            verify_checks: vec![VerifyCheck {
                collector: CollectorKind::ServiceStatus,
                params: json!({"service_name": "nginx"}),
                assertion: "status == active".to_owned(),
            }],
        };

        let hash_1 = plan.plan_hash().expect("hash 1");
        let hash_2 = plan.plan_hash().expect("hash 2");
        assert_eq!(hash_1, hash_2);
        assert_eq!(hash_1.len(), 64);
    }

    #[test]
    fn collector_tiers_enforce_sensitive_screen_capture() {
        assert_eq!(
            CollectorKind::SysOverview.tier(),
            CapabilityTier::Tier0ReadOnly
        );
        assert_eq!(
            CollectorKind::ScreenCapture.tier(),
            CapabilityTier::Tier1SensitiveReadOnly
        );
    }
}
