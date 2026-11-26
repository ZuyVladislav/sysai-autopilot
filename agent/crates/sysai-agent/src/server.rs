//! Диспетчер JSON-RPC 2.0 для `sysai-agent` (`stdio` и `http` с Bearer-авторизацией).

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
use sysai_policy::AgentPolicyConfig;
use sysai_protocol::{
    error_codes, AgentInfo, CollectRequest, RpcRequest, RpcResponse, JSONRPC_VERSION,
    PROTOCOL_VERSION,
};

/// Общее состояние сервера `sysai-agent`.
#[derive(Debug)]
pub struct AgentState {
    pub policy: AgentPolicyConfig,
    pub collector_cfg: CollectorRuntimeConfig,
    pub audit: AuditLog,
    pub bearer_token: Option<String>,
}

impl AgentState {
    /// Создаёт состояние агента из загруженной конфигурации `policy.toml`.
    pub fn from_policy(
        policy: AgentPolicyConfig,
        bearer_token: Option<String>,
    ) -> Result<Self, sysai_audit::AuditError> {
        let audit = AuditLog::open(&policy.audit.log_path, &policy.host_id)?;
        let collector_cfg = CollectorRuntimeConfig {
            host_id: policy.host_id.clone(),
            max_log_lines: policy.collectors.max_log_lines,
            max_output_bytes: policy.collectors.max_output_bytes,
            command_timeout_secs: policy.collectors.command_timeout_secs,
            allow_screen_capture: policy.collectors.allow_screen_capture,
            allowed_log_paths: policy.collectors.allowed_log_paths.clone(),
            allowed_scan_dirs: policy.collectors.allowed_scan_dirs.clone(),
        };
        Ok(Self {
            policy,
            collector_cfg,
            audit,
            bearer_token,
        })
    }

    /// Возвращает публичные метаданные агента.
    pub fn agent_info(&self) -> AgentInfo {
        AgentInfo {
            protocol_version: PROTOCOL_VERSION.to_owned(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            host_id: self.policy.host_id.clone(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            policy_mode: self.policy.mode,
            enabled_collectors: enabled_collectors(&self.collector_cfg),
            allowed_actions: self.policy.advertised_allowed_actions(),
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
            "action.dry_run" | "action.execute" => {
                let msg = "выполнение и dry-run действий заблокированы в read-only контуре (Policy-Gate PR #3)";
                let _ = self.audit.append(
                    AuditCategory::Execute,
                    &req.method,
                    actor,
                    AuditOutcome::Deny,
                    msg,
                    json!({"mode": self.policy.mode}),
                );
                RpcResponse::err(req.id, error_codes::POLICY_DENIED, msg, None)
            }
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
}

/// Запускает NDJSON JSON-RPC сервер поверх `stdin`/`stdout`.
pub fn serve_stdio(state: &AgentState) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<RpcRequest>(&line) {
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
    use sysai_audit::verify_file;
    use tempfile::tempdir;

    #[test]
    fn rpc_collect_and_denied_execute_are_audited() {
        let dir = tempdir().expect("tempdir");
        let policy = AgentPolicyConfig {
            host_id: "unit-node".to_owned(),
            audit: sysai_policy::AuditConfig {
                log_path: dir.path().join("audit.jsonl"),
                ..Default::default()
            },
            ..Default::default()
        };

        let state = AgentState::from_policy(policy, Some("test-token".to_owned())).expect("state");

        let info_resp = state.handle_rpc(
            RpcRequest {
                jsonrpc: "2.0".to_owned(),
                id: json!(1),
                method: "agent.info".to_owned(),
                params: json!({}),
            },
            "test",
        );
        assert!(info_resp.error.is_none());
        assert_eq!(
            info_resp.result.expect("info")["host_id"].as_str(),
            Some("unit-node")
        );

        let collect_resp = state.handle_rpc(
            RpcRequest {
                jsonrpc: "2.0".to_owned(),
                id: json!(2),
                method: "collect.run".to_owned(),
                params: json!({"collector": "sys.overview"}),
            },
            "test",
        );
        assert!(collect_resp.error.is_none());

        let exec_resp = state.handle_rpc(
            RpcRequest {
                jsonrpc: "2.0".to_owned(),
                id: json!(3),
                method: "action.execute".to_owned(),
                params: json!({}),
            },
            "test",
        );
        assert_eq!(
            exec_resp.error.expect("must deny").code,
            error_codes::POLICY_DENIED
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
            "Bearer wrong-123".parse().expect("header"),
        );
        assert!(!verify_bearer(&headers, "secret-123"));

        headers.insert(
            header::AUTHORIZATION,
            "Bearer secret-123".parse().expect("header"),
        );
        assert!(verify_bearer(&headers, "secret-123"));
    }
}
