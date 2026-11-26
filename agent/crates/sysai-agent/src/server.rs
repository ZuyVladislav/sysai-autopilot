//! Диспетчер JSON-RPC 2.0 для `sysai-agent` (`stdio` и `http` с Bearer-авторизацией и `Policy-Gate`).

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use sysai_audit::{AuditCategory, AuditLog, AuditOutcome};
use sysai_collectors::{enabled_collectors, run_collector, CollectorError, CollectorRuntimeConfig};
use sysai_executors::{execute_authorized, ExecutorError};
use sysai_policy::{AgentPolicyConfig, PolicyEngine};
use sysai_protocol::{
    error_codes, AgentInfo, CollectRequest, DryRunRequest, ExecuteRequest, ExecuteResult,
    RpcRequest, RpcResponse, JSONRPC_VERSION, PROTOCOL_VERSION,
};

/// Общее состояние сервера `sysai-agent`.
#[derive(Debug)]
pub struct AgentState {
    pub policy_engine: PolicyEngine,
    pub collector_cfg: CollectorRuntimeConfig,
    pub audit: AuditLog,
    pub bearer_token: Option<String>,
}

impl AgentState {
    /// Создаёт состояние агента из загруженной конфигурации `policy.toml`.
    pub fn from_policy(
        policy: AgentPolicyConfig,
        bearer_token: Option<String>,
    ) -> Result<Self, String> {
        let audit = AuditLog::open(&policy.audit.log_path, &policy.host_id)
            .map_err(|e| format!("audit init error: {e}"))?;
        let collector_cfg = CollectorRuntimeConfig {
            host_id: policy.host_id.clone(),
            max_log_lines: policy.collectors.max_log_lines,
            max_output_bytes: policy.collectors.max_output_bytes,
            command_timeout_secs: policy.collectors.command_timeout_secs,
            allow_screen_capture: policy.collectors.allow_screen_capture,
            allowed_log_paths: policy.collectors.allowed_log_paths.clone(),
            allowed_scan_dirs: policy.collectors.allowed_scan_dirs.clone(),
        };
        let policy_engine =
            PolicyEngine::new(policy).map_err(|e| format!("policy init error: {e}"))?;
        Ok(Self {
            policy_engine,
            collector_cfg,
            audit,
            bearer_token,
        })
    }

    /// Возвращает публичные метаданные агента.
    pub fn agent_info(&self) -> AgentInfo {
        let cfg = self.policy_engine.config();
        AgentInfo {
            protocol_version: PROTOCOL_VERSION.to_owned(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            host_id: cfg.host_id.clone(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            policy_mode: cfg.mode,
            enabled_collectors: enabled_collectors(&self.collector_cfg),
            allowed_actions: cfg.advertised_allowed_actions(),
        }
    }

    /// Обрабатывает одиночный JSON-RPC 2.0 запрос и записывает событие в аудит.
    pub fn handle_rpc(&self, req: RpcRequest, actor: &str) -> RpcResponse {
        if req.jsonrpc != JSONRPC_VERSION {
            return RpcResponse::err(
                req.id,
                error_codes::INVALID_REQUEST,
                "поддерживается только jsonrpc 2.0",
                None,
            );
        }

        match req.method.as_str() {
            "agent.info" => {
                let info = self.agent_info();
                let _ = self.audit.append(
                    AuditCategory::Info,
                    "agent.info",
                    actor,
                    AuditOutcome::Allow,
                    "agent metadata requested",
                    json!({"host_id": info.host_id}),
                );
                match serde_json::to_value(info) {
                    Ok(v) => RpcResponse::ok(req.id, v),
                    Err(e) => {
                        RpcResponse::err(req.id, error_codes::INTERNAL_ERROR, e.to_string(), None)
                    }
                }
            }
            "collect.run" => self.handle_collect(req.id, req.params, actor),
            "action.dry_run" => self.handle_dry_run(req.id, req.params, actor),
            "action.execute" => self.handle_execute(req.id, req.params, actor),
            other => RpcResponse::err(
                req.id,
                error_codes::METHOD_NOT_FOUND,
                format!("неизвестный метод '{other}'"),
                None,
            ),
        }
    }

    fn handle_collect(&self, id: Value, params: Value, actor: &str) -> RpcResponse {
        let collect_req: CollectRequest = match serde_json::from_value(params) {
            Ok(parsed) => parsed,
            Err(e) => {
                return RpcResponse::err(
                    id,
                    error_codes::INVALID_PARAMS,
                    format!("некорректные параметры collect.run: {e}"),
                    None,
                );
            }
        };

        let collector_name = collect_req.collector.as_str();
        match run_collector(&self.collector_cfg, &collect_req) {
            Ok(evidence) => {
                let _ = self.audit.append(
                    AuditCategory::Collect,
                    "collect.run",
                    actor,
                    AuditOutcome::Allow,
                    &evidence.summary,
                    json!({
                        "collector": collector_name,
                        "evidence_id": evidence.evidence_id,
                        "redaction_count": evidence.redaction_count,
                    }),
                );
                match serde_json::to_value(evidence) {
                    Ok(val) => RpcResponse::ok(id, val),
                    Err(e) => {
                        RpcResponse::err(id, error_codes::INTERNAL_ERROR, e.to_string(), None)
                    }
                }
            }
            Err(CollectorError::PolicyDenied(msg)) => {
                let _ = self.audit.append(
                    AuditCategory::Collect,
                    "collect.run",
                    actor,
                    AuditOutcome::Deny,
                    &msg,
                    json!({"collector": collector_name}),
                );
                RpcResponse::err(id, error_codes::POLICY_DENIED, msg, None)
            }
            Err(CollectorError::InvalidParams(msg)) => {
                RpcResponse::err(id, error_codes::INVALID_PARAMS, msg, None)
            }
            Err(CollectorError::Execution(msg)) => {
                let _ = self.audit.append(
                    AuditCategory::Collect,
                    "collect.run",
                    actor,
                    AuditOutcome::Error,
                    &msg,
                    json!({"collector": collector_name}),
                );
                RpcResponse::err(id, error_codes::COLLECTOR_FAILED, msg, None)
            }
        }
    }

    fn handle_dry_run(&self, id: Value, params: Value, actor: &str) -> RpcResponse {
        let req: DryRunRequest = match serde_json::from_value(params) {
            Ok(parsed) => parsed,
            Err(e) => {
                return RpcResponse::err(
                    id,
                    error_codes::INVALID_PARAMS,
                    format!("некорректные параметры action.dry_run: {e}"),
                    None,
                );
            }
        };

        let result = self.policy_engine.dry_run(&req.host_id, &req.action);
        let outcome = if result.allowed_by_policy {
            AuditOutcome::Allow
        } else {
            AuditOutcome::Deny
        };
        let _ = self.audit.append(
            AuditCategory::DryRun,
            "action.dry_run",
            actor,
            outcome,
            &result.reason,
            json!({
                "action_id": req.action.action_id(),
                "allowed_by_policy": result.allowed_by_policy,
            }),
        );

        match serde_json::to_value(result) {
            Ok(v) => RpcResponse::ok(id, v),
            Err(e) => RpcResponse::err(id, error_codes::INTERNAL_ERROR, e.to_string(), None),
        }
    }

    fn handle_execute(&self, id: Value, params: Value, actor: &str) -> RpcResponse {
        let req: ExecuteRequest = match serde_json::from_value(params) {
            Ok(parsed) => parsed,
            Err(e) => {
                let _ = self.audit.append(
                    AuditCategory::Execute,
                    "action.execute",
                    actor,
                    AuditOutcome::Deny,
                    "invalid execute payload (missing plan or approval_token)",
                    json!({"error": e.to_string()}),
                );
                return RpcResponse::err(
                    id,
                    error_codes::INVALID_PARAMS,
                    format!("некорректные параметры action.execute: {e}"),
                    None,
                );
            }
        };

        let action_id = req.plan.action.action_id().to_owned();
        let authorized = match self.policy_engine.authorize_execution(&req) {
            Ok(auth) => auth,
            Err(violation) => {
                let msg = violation.to_string();
                let _ = self.audit.append(
                    AuditCategory::Execute,
                    "action.execute",
                    actor,
                    AuditOutcome::Deny,
                    &msg,
                    json!({
                        "action_id": action_id,
                        "plan_id": req.plan.plan_id,
                        "token_id": req.approval_token.payload.token_id,
                        "code": violation.rpc_error_code(),
                    }),
                );
                return RpcResponse::err(id, violation.rpc_error_code(), msg, None);
            }
        };

        match execute_authorized(&authorized, self.policy_engine.config()) {
            Ok(outcome) => {
                let audit_hash = self
                    .audit
                    .append(
                        AuditCategory::Execute,
                        "action.execute",
                        authorized.approver_id(),
                        AuditOutcome::Allow,
                        &outcome.summary,
                        json!({
                            "action_id": outcome.action_id,
                            "plan_id": authorized.plan().plan_id,
                            "plan_hash": authorized.plan_hash(),
                            "token_id": authorized.token_id(),
                            "details": outcome.details,
                        }),
                    )
                    .map(|e| e.entry_hash)
                    .unwrap_or_default();

                let resp = ExecuteResult {
                    executed: true,
                    action_id: outcome.action_id,
                    summary: outcome.summary,
                    details: outcome.details,
                    audit_entry_hash: audit_hash,
                };
                match serde_json::to_value(resp) {
                    Ok(v) => RpcResponse::ok(id, v),
                    Err(e) => {
                        RpcResponse::err(id, error_codes::INTERNAL_ERROR, e.to_string(), None)
                    }
                }
            }
            Err(err) => {
                let msg = err.to_string();
                let code = match err {
                    ExecutorError::PreconditionFailed(_) => error_codes::POLICY_DENIED,
                    ExecutorError::OsError(_) => error_codes::EXECUTION_FAILED,
                };
                let _ = self.audit.append(
                    AuditCategory::Execute,
                    "action.execute",
                    authorized.approver_id(),
                    AuditOutcome::Error,
                    &msg,
                    json!({
                        "action_id": action_id,
                        "plan_id": authorized.plan().plan_id,
                        "token_id": authorized.token_id(),
                    }),
                );
                RpcResponse::err(id, code, msg, None)
            }
        }
    }
}

/// Запускает NDJSON JSON-RPC сервер поверх `stdin`/`stdout`.
pub fn serve_stdio(state: &AgentState) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let raw_line = line_res?;
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<RpcRequest>(line) {
            Ok(req) => state.handle_rpc(req, "stdio:local"),
            Err(e) => RpcResponse::err(
                Value::Null,
                error_codes::INVALID_REQUEST,
                format!("некорректный JSON-RPC запрос: {e}"),
                None,
            ),
        };
        let encoded = serde_json::to_string(&response).expect("serialize rpc response");
        writeln!(stdout, "{encoded}")?;
        stdout.flush()?;
    }
    Ok(())
}

/// Проверяет Bearer-токен в постоянное время (constant-time comparison).
fn verify_bearer(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    if provided.len() != expected_token.len() {
        return false;
    }
    bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Собирает HTTP-роутер `axum` (`/healthz` и `/rpc`).
pub fn build_http_router(state: Arc<AgentState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/rpc", post(rpc_http_handler))
        .with_state(state)
}

async fn healthz_handler() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn rpc_http_handler(
    State(state): State<Arc<AgentState>>,
    headers: HeaderMap,
    Json(req): Json<RpcRequest>,
) -> (StatusCode, Json<RpcResponse>) {
    let Some(ref expected) = state.bearer_token else {
        let resp = RpcResponse::err(
            req.id,
            error_codes::UNAUTHORIZED,
            "HTTP-сервер запущен без настроенного Bearer-токена (fail-closed)",
            None,
        );
        return (StatusCode::UNAUTHORIZED, Json(resp));
    };

    if !verify_bearer(&headers, expected) {
        let _ = state.audit.append(
            AuditCategory::Auth,
            &req.method,
            "http:unauthenticated",
            AuditOutcome::Deny,
            "invalid or missing bearer token",
            json!({}),
        );
        let resp = RpcResponse::err(
            req.id,
            error_codes::UNAUTHORIZED,
            "неверный или отсутствующий Authorization: Bearer токен",
            None,
        );
        return (StatusCode::UNAUTHORIZED, Json(resp));
    }

    let resp = state.handle_rpc(req, "http:bearer");
    (StatusCode::OK, Json(resp))
}

/// Запускает HTTP JSON-RPC сервер на заданном адресе.
pub async fn serve_http(state: Arc<AgentState>, addr: SocketAddr) -> io::Result<()> {
    let app = build_http_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use chrono::{SecondsFormat, Utc};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::fs;
    use sysai_audit::verify_file;
    use sysai_policy::{AuditConfig, RemediationConfig};
    use sysai_protocol::{
        ActionSpec, ApprovalToken, ApprovalTokenPayload, CollectorKind, PolicyMode,
        RemediationPlan, RiskLevel, VerifyCheck,
    };
    use tempfile::tempdir;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rpc_collect_dry_run_execute_and_replay_protection_end_to_end() {
        let dir = tempdir().expect("tempdir");
        let clean_dir = dir.path().join("sandbox-tmp");
        fs::create_dir_all(&clean_dir).expect("mkdir");
        fs::write(clean_dir.join("stale.log"), vec![b'x'; 512]).expect("write stale");

        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert(
            "op-main".to_owned(),
            BASE64.encode(sk.verifying_key().as_bytes()),
        );

        let policy = AgentPolicyConfig {
            host_id: "unit-node".to_owned(),
            mode: PolicyMode::GatedRemediation,
            remediation: RemediationConfig {
                approver_public_keys: keys,
                allowed_clean_dirs: vec![clean_dir.to_string_lossy().into_owned()],
                ..Default::default()
            },
            audit: AuditConfig {
                log_path: dir.path().join("audit.jsonl"),
                replay_db_path: dir.path().join("nonces.jsonl"),
            },
            ..Default::default()
        };

        let state = AgentState::from_policy(policy, Some("test-token".to_owned())).expect("state");

        // 1. Dry-run проходит успешно, файл не удалён
        let action = ActionSpec::FsCleanDir {
            target_dir: clean_dir.to_string_lossy().into_owned(),
            older_than_secs: 0,
        };
        let dry = state.handle_rpc(
            RpcRequest {
                jsonrpc: "2.0".to_owned(),
                id: json!(1),
                method: "action.dry_run".to_owned(),
                params: json!({"host_id": "unit-node", "action": action}),
            },
            "test",
        );
        assert!(dry.error.is_none());
        assert_eq!(dry.result.expect("dry")["allowed_by_policy"], true);
        assert!(clean_dir.join("stale.log").exists());

        // 2. Execute с валидной Ed25519 подписью очищает каталог и пишет аудит
        let plan = RemediationPlan {
            plan_id: "plan-e2e".to_owned(),
            host_id: "unit-node".to_owned(),
            diagnosis_summary: "cache full".to_owned(),
            cited_evidence_ids: vec!["ev-1".to_owned()],
            action: ActionSpec::FsCleanDir {
                target_dir: clean_dir.to_string_lossy().into_owned(),
                older_than_secs: 0,
            },
            risk_level: RiskLevel::Low,
            blast_radius: "sandbox-tmp only".to_owned(),
            verify_checks: vec![VerifyCheck {
                collector: CollectorKind::DiskUsage,
                params: json!({}),
                assertion: "freed".to_owned(),
            }],
        };
        let now = Utc::now();
        let payload = ApprovalTokenPayload {
            token_id: "tok-e2e-1".to_owned(),
            host_id: "unit-node".to_owned(),
            action_id: "fs.clean_dir".to_owned(),
            plan_hash: plan.plan_hash().expect("hash"),
            approver_id: "operator:vlad".to_owned(),
            issued_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at: (now + chrono::Duration::seconds(120))
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        let sig = sk.sign(&payload.signing_bytes().expect("bytes"));
        let exec_params = serde_json::to_value(ExecuteRequest {
            plan,
            approval_token: ApprovalToken {
                payload,
                key_id: "op-main".to_owned(),
                signature_b64: BASE64.encode(sig.to_bytes()),
            },
        })
        .expect("exec params");

        let exec_ok = state.handle_rpc(
            RpcRequest {
                jsonrpc: "2.0".to_owned(),
                id: json!(2),
                method: "action.execute".to_owned(),
                params: exec_params.clone(),
            },
            "test",
        );
        assert!(exec_ok.error.is_none());
        let exec_res = exec_ok.result.expect("exec res");
        assert_eq!(exec_res["executed"], true);
        assert_eq!(exec_res["details"]["deleted_files"], 1);
        assert!(!clean_dir.join("stale.log").exists());

        // 3. Повторный execute тем же токеном блокируется как REPLAY
        let replay = state.handle_rpc(
            RpcRequest {
                jsonrpc: "2.0".to_owned(),
                id: json!(3),
                method: "action.execute".to_owned(),
                params: exec_params,
            },
            "test",
        );
        assert_eq!(
            replay.error.expect("replay err").code,
            error_codes::APPROVAL_REPLAY
        );

        let audit_report = verify_file(state.audit.path()).expect("verify audit");
        assert!(audit_report.valid);
        assert_eq!(audit_report.entries_checked, 3);
    }

    #[test]
    fn bearer_verification_is_strict() {
        let mut headers = HeaderMap::new();
        assert!(!verify_bearer(&headers, "secret-123"));
        headers.insert(
            header::AUTHORIZATION,
            "Bearer secret-123".parse().expect("header"),
        );
        assert!(verify_bearer(&headers, "secret-123"));
    }
}
