//! Жёсткий криптографический `Policy-Gate` на стороне узла (`sysai-policy`).
//!
//! Обеспечивает:
//! - fail-closed режим по умолчанию (`PolicyMode::ReadOnly`),
//! - валидацию параметров и allowlist'ов (службы, каталоги без path-traversal/symlink escape, процессы),
//! - криптографическую проверку Ed25519 подписи `ApprovalToken`,
//! - сверку `plan_hash`, `host_id`, `action_id`, TTL и clock skew,
//! - persistent anti-replay реестр использованных `token_id`,
//! - типобезопасное свидетельство `AuthorizedExecution`, которое нельзя сконструировать вне `PolicyEngine`.

pub mod config;

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use sysai_protocol::{
    error_codes, ActionSpec, DryRunResult, ExecuteRequest, PolicyMode, RemediationPlan,
};
use walkdir::WalkDir;

pub use config::{
    AgentPolicyConfig, AuditConfig, CollectorsConfig, PolicyConfigError, RemediationConfig,
    TransportConfig,
};

static SAFE_SERVICE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_@.-]{1,128}$").expect("valid service regex"));

/// Ошибки `Policy-Gate` с привязкой к кодам JSON-RPC протокола v1.
#[derive(Debug, thiserror::Error)]
pub enum PolicyViolation {
    #[error("запрещено политикой узла: {0}")]
    PolicyDenied(String),
    #[error("недействительный токен подтверждения: {0}")]
    ApprovalInvalid(String),
    #[error("срок действия токена подтверждения истёк: {0}")]
    ApprovalExpired(String),
    #[error("повторное использование токена подтверждения (replay): {0}")]
    ApprovalReplay(String),
    #[error("ошибка хранилища политики: {0}")]
    Storage(String),
}

impl PolicyViolation {
    /// Возвращает код ошибки JSON-RPC протокола SysAI v1.
    pub const fn rpc_error_code(&self) -> i32 {
        match self {
            Self::PolicyDenied(_) => error_codes::POLICY_DENIED,
            Self::ApprovalInvalid(_) => error_codes::APPROVAL_INVALID,
            Self::ApprovalExpired(_) => error_codes::APPROVAL_EXPIRED,
            Self::ApprovalReplay(_) => error_codes::APPROVAL_REPLAY,
            Self::Storage(_) => error_codes::INTERNAL_ERROR,
        }
    }
}

/// Предварительная оценка разрешённого действия (для `action.dry_run`).
#[derive(Debug, Clone)]
pub struct ValidatedAction {
    pub action: ActionSpec,
    pub canonical_clean_dir: Option<PathBuf>,
    pub effective_min_age_secs: u64,
    pub preview: Value,
}

/// Криптографически авторизованное действие (capability-свидетельство).
///
/// Поле приватное — сконструировать `AuthorizedExecution` может только `PolicyEngine::authorize_execution`.
#[derive(Debug, Clone)]
pub struct AuthorizedExecution {
    plan: RemediationPlan,
    validated: ValidatedAction,
    approver_id: String,
    token_id: String,
    plan_hash: String,
}

impl AuthorizedExecution {
    pub fn plan(&self) -> &RemediationPlan {
        &self.plan
    }

    pub fn validated(&self) -> &ValidatedAction {
        &self.validated
    }

    pub fn approver_id(&self) -> &str {
        &self.approver_id
    }

    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    pub fn plan_hash(&self) -> &str {
        &self.plan_hash
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct NonceRecord {
    token_id: String,
    used_at: String,
}

/// Persistent anti-replay реестр использованных `token_id`.
#[derive(Debug)]
struct NonceStore {
    path: PathBuf,
    used: Mutex<HashSet<String>>,
}

impl NonceStore {
    fn open(path: PathBuf) -> Result<Self, PolicyViolation> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| PolicyViolation::Storage(e.to_string()))?;
            }
        }
        let mut used = HashSet::new();
        if path.exists() {
            let file =
                fs::File::open(&path).map_err(|e| PolicyViolation::Storage(e.to_string()))?;
            for line_res in BufReader::new(file).lines() {
                let Ok(line) = line_res else {
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<NonceRecord>(&line) {
                    used.insert(rec.token_id);
                }
            }
        }
        Ok(Self {
            path,
            used: Mutex::new(used),
        })
    }

    fn consume_once(&self, token_id: &str) -> Result<(), PolicyViolation> {
        let mut guard = self
            .used
            .lock()
            .expect("nonce store mutex should not be poisoned");
        if guard.contains(token_id) {
            return Err(PolicyViolation::ApprovalReplay(format!(
                "token_id '{token_id}' уже был использован"
            )));
        }

        let rec = NonceRecord {
            token_id: token_id.to_owned(),
            used_at: Utc::now().to_rfc3339(),
        };
        let line =
            serde_json::to_string(&rec).map_err(|e| PolicyViolation::Storage(e.to_string()))?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| PolicyViolation::Storage(e.to_string()))?;
        writeln!(file, "{line}").map_err(|e| PolicyViolation::Storage(e.to_string()))?;
        file.flush()
            .map_err(|e| PolicyViolation::Storage(e.to_string()))?;

        guard.insert(token_id.to_owned());
        Ok(())
    }
}

/// Центральный движок `Policy-Gate` внутри `sysai-agent`.
#[derive(Debug)]
pub struct PolicyEngine {
    config: AgentPolicyConfig,
    nonces: NonceStore,
}

impl PolicyEngine {
    /// Инициализирует `PolicyEngine` из конфигурации `policy.toml`.
    pub fn new(config: AgentPolicyConfig) -> Result<Self, PolicyViolation> {
        let nonces = NonceStore::open(config.audit.replay_db_path.clone())?;
        Ok(Self { config, nonces })
    }

    pub fn config(&self) -> &AgentPolicyConfig {
        &self.config
    }

    /// Выполняет read-only dry-run проверку действия без изменения ОС.
    pub fn dry_run(&self, host_id: &str, action: &ActionSpec) -> DryRunResult {
        match self.validate_action_policy(host_id, action) {
            Ok(validated) => DryRunResult {
                allowed_by_policy: true,
                requires_approval: true,
                reason: "действие разрешено политикой при наличии подписанного ApprovalToken"
                    .to_owned(),
                preview: validated.preview,
            },
            Err(violation) => DryRunResult {
                allowed_by_policy: false,
                requires_approval: true,
                reason: violation.to_string(),
                preview: json!({}),
            },
        }
    }

    /// Проверяет, что действие допустимо политикой `policy.toml` и не нарушает allowlist/границы.
    pub fn validate_action_policy(
        &self,
        host_id: &str,
        action: &ActionSpec,
    ) -> Result<ValidatedAction, PolicyViolation> {
        if host_id != self.config.host_id {
            return Err(PolicyViolation::PolicyDenied(format!(
                "несовпадение host_id: запрос для '{host_id}', агент обслуживает '{}'",
                self.config.host_id
            )));
        }

        if self.config.mode == PolicyMode::ReadOnly {
            return Err(PolicyViolation::PolicyDenied(format!(
                "действие '{}' запрещено в режиме policy.mode = read_only",
                action.action_id()
            )));
        }

        match action {
            ActionSpec::ServiceRestart { service_name } => {
                self.validate_service_restart(service_name)
            }
            ActionSpec::FsCleanDir {
                target_dir,
                older_than_secs,
            } => self.validate_fs_clean_dir(target_dir, *older_than_secs),
            ActionSpec::NetFlushDns {} => self.validate_net_flush_dns(),
            ActionSpec::ProcTerminate {
                pid,
                expected_start_time,
                expected_exe_path,
                force,
            } => {
                self.validate_proc_terminate(*pid, *expected_start_time, expected_exe_path, *force)
            }
        }
    }

    /// Полная fail-closed авторизация запроса `action.execute` с проверкой Ed25519 и anti-replay.
    pub fn authorize_execution(
        &self,
        req: &ExecuteRequest,
    ) -> Result<AuthorizedExecution, PolicyViolation> {
        self.authorize_execution_at(req, Utc::now())
    }

    /// Версия `authorize_execution` с явным временем (для детерминированных тестов TTL).
    pub fn authorize_execution_at(
        &self,
        req: &ExecuteRequest,
        now: DateTime<Utc>,
    ) -> Result<AuthorizedExecution, PolicyViolation> {
        let validated = self.validate_action_policy(&req.plan.host_id, &req.plan.action)?;
        let computed_plan_hash = self.verify_token_binding(req)?;
        self.verify_token_window_and_signature(&req.approval_token, now)?;
        self.nonces
            .consume_once(&req.approval_token.payload.token_id)?;

        Ok(AuthorizedExecution {
            plan: req.plan.clone(),
            validated,
            approver_id: req.approval_token.payload.approver_id.clone(),
            token_id: req.approval_token.payload.token_id.clone(),
            plan_hash: computed_plan_hash,
        })
    }

    fn verify_token_binding(&self, req: &ExecuteRequest) -> Result<String, PolicyViolation> {
        let payload = &req.approval_token.payload;

        if payload.token_id.trim().is_empty() {
            return Err(PolicyViolation::ApprovalInvalid(
                "пустой token_id".to_owned(),
            ));
        }
        if payload.host_id != self.config.host_id {
            return Err(PolicyViolation::ApprovalInvalid(format!(
                "token.host_id '{}' не совпадает с узлом '{}'",
                payload.host_id, self.config.host_id
            )));
        }
        if payload.action_id != req.plan.action.action_id() {
            return Err(PolicyViolation::ApprovalInvalid(format!(
                "token.action_id '{}' не совпадает с планом '{}'",
                payload.action_id,
                req.plan.action.action_id()
            )));
        }

        let computed_plan_hash = req
            .plan
            .plan_hash()
            .map_err(|e| PolicyViolation::ApprovalInvalid(e.to_string()))?;

        if payload.plan_hash.len() != computed_plan_hash.len()
            || !bool::from(
                payload
                    .plan_hash
                    .as_bytes()
                    .ct_eq(computed_plan_hash.as_bytes()),
            )
        {
            return Err(PolicyViolation::ApprovalInvalid(
                "plan_hash в токене не совпадает с фактическим планом (возможна подмена параметров)"
                    .to_owned(),
            ));
        }

        Ok(computed_plan_hash)
    }

    fn verify_token_window_and_signature(
        &self,
        token: &sysai_protocol::ApprovalToken,
        now: DateTime<Utc>,
    ) -> Result<(), PolicyViolation> {
        let payload = &token.payload;

        let issued_at: DateTime<Utc> = payload.issued_at.parse().map_err(|e| {
            PolicyViolation::ApprovalInvalid(format!("некорректный issued_at: {e}"))
        })?;
        let expires_at: DateTime<Utc> = payload.expires_at.parse().map_err(|e| {
            PolicyViolation::ApprovalInvalid(format!("некорректный expires_at: {e}"))
        })?;

        if expires_at <= issued_at {
            return Err(PolicyViolation::ApprovalInvalid(
                "expires_at должен быть позже issued_at".to_owned(),
            ));
        }

        let max_ttl = chrono::Duration::seconds(
            i64::try_from(self.config.remediation.max_token_ttl_secs).unwrap_or(300),
        );
        if expires_at - issued_at > max_ttl {
            return Err(PolicyViolation::ApprovalInvalid(format!(
                "TTL токена превышает max_token_ttl_secs ({})",
                self.config.remediation.max_token_ttl_secs
            )));
        }

        let skew = chrono::Duration::seconds(
            i64::try_from(self.config.remediation.max_clock_skew_secs).unwrap_or(30),
        );
        if issued_at > now + skew {
            return Err(PolicyViolation::ApprovalInvalid(
                "issued_at находится в будущем сверх допустимого clock skew".to_owned(),
            ));
        }
        if now > expires_at {
            return Err(PolicyViolation::ApprovalExpired(format!(
                "токен истёк в {}",
                payload.expires_at
            )));
        }

        let pub_b64 = self
            .config
            .remediation
            .approver_public_keys
            .get(&token.key_id)
            .ok_or_else(|| {
                PolicyViolation::ApprovalInvalid(format!(
                    "неизвестный key_id '{}' (нет в policy.remediation.approver_public_keys)",
                    token.key_id
                ))
            })?;

        let pub_bytes = BASE64.decode(pub_b64.trim()).map_err(|e| {
            PolicyViolation::ApprovalInvalid(format!("невалидный Base64 ключа: {e}"))
        })?;
        let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
            PolicyViolation::ApprovalInvalid(
                "публичный ключ Ed25519 должен иметь длину 32 байта".to_owned(),
            )
        })?;
        let verifying_key = VerifyingKey::from_bytes(&pub_arr).map_err(|e| {
            PolicyViolation::ApprovalInvalid(format!("невалидный Ed25519 ключ: {e}"))
        })?;

        let sig_bytes = BASE64.decode(token.signature_b64.trim()).map_err(|e| {
            PolicyViolation::ApprovalInvalid(format!("невалидный Base64 подписи: {e}"))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            PolicyViolation::ApprovalInvalid(
                "подпись Ed25519 должна иметь длину 64 байта".to_owned(),
            )
        })?;
        let signature = Signature::from_bytes(&sig_arr);

        let signing_bytes = payload
            .signing_bytes()
            .map_err(|e| PolicyViolation::ApprovalInvalid(e.to_string()))?;

        verifying_key
            .verify(&signing_bytes, &signature)
            .map_err(|_| {
                PolicyViolation::ApprovalInvalid(
                    "криптографическая подпись Ed25519 не прошла проверку".to_owned(),
                )
            })
    }

    fn validate_service_restart(
        &self,
        service_name: &str,
    ) -> Result<ValidatedAction, PolicyViolation> {
        if !SAFE_SERVICE_NAME.is_match(service_name) {
            return Err(PolicyViolation::PolicyDenied(format!(
                "недопустимые символы в имени службы '{service_name}'"
            )));
        }
        let allowed = self
            .config
            .remediation
            .allowed_services
            .iter()
            .any(|s| s == service_name);
        if !allowed {
            return Err(PolicyViolation::PolicyDenied(format!(
                "служба '{service_name}' отсутствует в policy.remediation.allowed_services"
            )));
        }
        Ok(ValidatedAction {
            action: ActionSpec::ServiceRestart {
                service_name: service_name.to_owned(),
            },
            canonical_clean_dir: None,
            effective_min_age_secs: 0,
            preview: json!({
                "action_id": "service.restart",
                "service_name": service_name,
            }),
        })
    }

    fn validate_fs_clean_dir(
        &self,
        target_dir: &str,
        older_than_secs: u64,
    ) -> Result<ValidatedAction, PolicyViolation> {
        if target_dir.contains('\0') {
            return Err(PolicyViolation::PolicyDenied(
                "путь содержит нулевой байт".to_owned(),
            ));
        }

        let raw_path = Path::new(target_dir);
        if raw_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PolicyViolation::PolicyDenied(format!(
                "обнаружен path traversal ('..') в пути '{target_dir}'"
            )));
        }

        let sym_meta = fs::symlink_metadata(raw_path).map_err(|e| {
            PolicyViolation::PolicyDenied(format!("каталог '{target_dir}' недоступен: {e}"))
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(PolicyViolation::PolicyDenied(format!(
                "целевой путь '{target_dir}' является симлинком (symlink escape запрещён)"
            )));
        }
        if !sym_meta.is_dir() {
            return Err(PolicyViolation::PolicyDenied(format!(
                "путь '{target_dir}' не является каталогом"
            )));
        }

        let canonical_target = fs::canonicalize(raw_path).map_err(|e| {
            PolicyViolation::PolicyDenied(format!("ошибка канонизации '{target_dir}': {e}"))
        })?;

        let in_allowlist = self
            .config
            .remediation
            .allowed_clean_dirs
            .iter()
            .any(|dir| {
                fs::canonicalize(dir)
                    .is_ok_and(|allowed_canon| canonical_target.starts_with(&allowed_canon))
            });

        if !in_allowlist {
            return Err(PolicyViolation::PolicyDenied(format!(
                "каталог '{}' вне списка policy.remediation.allowed_clean_dirs",
                canonical_target.display()
            )));
        }

        let effective_min_age = older_than_secs.max(self.config.remediation.min_file_age_secs);
        let max_bytes = self
            .config
            .remediation
            .max_delete_mb
            .saturating_mul(1024 * 1024);

        let (candidate_files, candidate_bytes, symlinks_skipped) =
            scan_clean_dir_candidates(&canonical_target, effective_min_age);

        if candidate_bytes > max_bytes {
            return Err(PolicyViolation::PolicyDenied(format!(
                "объём к удалению ({candidate_bytes} байт) превышает лимит max_delete_mb ({} МБ)",
                self.config.remediation.max_delete_mb
            )));
        }

        Ok(ValidatedAction {
            action: ActionSpec::FsCleanDir {
                target_dir: target_dir.to_owned(),
                older_than_secs,
            },
            canonical_clean_dir: Some(canonical_target.clone()),
            effective_min_age_secs: effective_min_age,
            preview: json!({
                "action_id": "fs.clean_dir",
                "canonical_dir": canonical_target.to_string_lossy(),
                "candidate_files": candidate_files,
                "candidate_bytes": candidate_bytes,
                "symlinks_skipped": symlinks_skipped,
                "effective_min_age_secs": effective_min_age,
            }),
        })
    }

    fn validate_net_flush_dns(&self) -> Result<ValidatedAction, PolicyViolation> {
        if !self.config.remediation.allow_dns_flush {
            return Err(PolicyViolation::PolicyDenied(
                "сброс DNS-кэша отключён политикой allow_dns_flush = false".to_owned(),
            ));
        }
        Ok(ValidatedAction {
            action: ActionSpec::NetFlushDns {},
            canonical_clean_dir: None,
            effective_min_age_secs: 0,
            preview: json!({ "action_id": "net.flush_dns" }),
        })
    }

    fn validate_proc_terminate(
        &self,
        pid: u32,
        expected_start_time: u64,
        expected_exe_path: &str,
        force: bool,
    ) -> Result<ValidatedAction, PolicyViolation> {
        if !self.config.remediation.allow_process_terminate {
            return Err(PolicyViolation::PolicyDenied(
                "завершение процессов отключено политикой allow_process_terminate = false"
                    .to_owned(),
            ));
        }
        if pid <= 4 {
            return Err(PolicyViolation::PolicyDenied(format!(
                "запрещено завершать критический системный PID {pid}"
            )));
        }
        if pid == std::process::id() {
            return Err(PolicyViolation::PolicyDenied(
                "запрещено завершать собственный процесс sysai-agent".to_owned(),
            ));
        }
        if expected_exe_path.trim().is_empty() {
            return Err(PolicyViolation::PolicyDenied(
                "expected_exe_path обязателен для защиты от PID reuse".to_owned(),
            ));
        }

        let exe_basename = Path::new(expected_exe_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let is_protected = self
            .config
            .remediation
            .protected_processes
            .iter()
            .any(|p| p.to_lowercase() == exe_basename);

        if is_protected {
            return Err(PolicyViolation::PolicyDenied(format!(
                "процесс '{exe_basename}' находится в списке protected_processes"
            )));
        }

        Ok(ValidatedAction {
            action: ActionSpec::ProcTerminate {
                pid,
                expected_start_time,
                expected_exe_path: expected_exe_path.to_owned(),
                force,
            },
            canonical_clean_dir: None,
            effective_min_age_secs: 0,
            preview: json!({
                "action_id": "proc.terminate",
                "pid": pid,
                "expected_start_time": expected_start_time,
                "expected_exe_path": expected_exe_path,
                "force": force,
            }),
        })
    }
}

fn scan_clean_dir_candidates(canonical_target: &Path, effective_min_age: u64) -> (u64, u64, u64) {
    let now = SystemTime::now();
    let mut candidate_files = 0u64;
    let mut candidate_bytes = 0u64;
    let mut symlinks_skipped = 0u64;

    for entry in WalkDir::new(canonical_target)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.path() == canonical_target {
            continue;
        }
        if entry.path_is_symlink() {
            symlinks_skipped += 1;
            continue;
        }
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                if effective_min_age > 0 {
                    let age_ok = meta
                        .modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .is_some_and(|d| d >= Duration::from_secs(effective_min_age));
                    if !age_ok {
                        continue;
                    }
                }
                candidate_files += 1;
                candidate_bytes = candidate_bytes.saturating_add(meta.len());
            }
        }
    }

    (candidate_files, candidate_bytes, symlinks_skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::SecondsFormat;
    use ed25519_dalek::{Signer, SigningKey};
    use sysai_protocol::{
        ApprovalToken, ApprovalTokenPayload, CollectorKind, RiskLevel, VerifyCheck,
    };
    use tempfile::tempdir;

    fn test_keypair() -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk_b64 = BASE64.encode(sk.verifying_key().as_bytes());
        (sk, pk_b64)
    }

    fn build_policy(dir: &Path, pk_b64: String, clean_dir: &Path) -> AgentPolicyConfig {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert("op-key-1".to_owned(), pk_b64);

        AgentPolicyConfig {
            host_id: "srv-test-01".to_owned(),
            mode: PolicyMode::GatedRemediation,
            remediation: RemediationConfig {
                approver_public_keys: keys,
                allowed_services: vec!["nginx".to_owned()],
                allowed_clean_dirs: vec![clean_dir.to_string_lossy().into_owned()],
                allow_dns_flush: true,
                allow_process_terminate: true,
                ..Default::default()
            },
            audit: AuditConfig {
                log_path: dir.join("audit.jsonl"),
                replay_db_path: dir.join("nonces.jsonl"),
            },
            ..Default::default()
        }
    }

    fn sample_plan(action: ActionSpec) -> RemediationPlan {
        RemediationPlan {
            plan_id: "plan-sec-01".to_owned(),
            host_id: "srv-test-01".to_owned(),
            diagnosis_summary: "test diagnosis".to_owned(),
            cited_evidence_ids: vec!["ev-1".to_owned()],
            action,
            risk_level: RiskLevel::Low,
            blast_radius: "minimal".to_owned(),
            verify_checks: vec![VerifyCheck {
                collector: CollectorKind::SysOverview,
                params: json!({}),
                assertion: "ok".to_owned(),
            }],
        }
    }

    fn sign_plan(
        sk: &SigningKey,
        plan: &RemediationPlan,
        token_id: &str,
        issued: DateTime<Utc>,
        expires: DateTime<Utc>,
    ) -> ApprovalToken {
        let payload = ApprovalTokenPayload {
            token_id: token_id.to_owned(),
            host_id: plan.host_id.clone(),
            action_id: plan.action.action_id().to_owned(),
            plan_hash: plan.plan_hash().expect("hash"),
            approver_id: "operator:vlad".to_owned(),
            issued_at: issued.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at: expires.to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        let sig = sk.sign(&payload.signing_bytes().expect("signing bytes"));
        ApprovalToken {
            payload,
            key_id: "op-key-1".to_owned(),
            signature_b64: BASE64.encode(sig.to_bytes()),
        }
    }

    #[test]
    fn valid_token_authorizes_once_and_blocks_replay_across_restarts() {
        let dir = tempdir().expect("tempdir");
        let clean_dir = dir.path().join("cache");
        fs::create_dir_all(&clean_dir).expect("mkdir");
        let (sk, pk_b64) = test_keypair();
        let cfg = build_policy(dir.path(), pk_b64, &clean_dir);

        let now = Utc::now();
        let plan = sample_plan(ActionSpec::ServiceRestart {
            service_name: "nginx".to_owned(),
        });
        let token = sign_plan(
            &sk,
            &plan,
            "tok-001",
            now,
            now + chrono::Duration::seconds(120),
        );
        let req = ExecuteRequest {
            plan,
            approval_token: token,
        };

        let engine = PolicyEngine::new(cfg.clone()).expect("engine");
        let auth = engine
            .authorize_execution_at(&req, now + chrono::Duration::seconds(10))
            .expect("first execution must succeed");
        assert_eq!(auth.approver_id(), "operator:vlad");

        // Повторный вызов тем же токеном -> REPLAY
        let err = engine
            .authorize_execution_at(&req, now + chrono::Duration::seconds(11))
            .expect_err("replay must fail");
        assert!(matches!(err, PolicyViolation::ApprovalReplay(_)));

        // Повторный вызов после перезапуска агента -> REPLAY (persistent nonce db)
        let restarted = PolicyEngine::new(cfg).expect("restarted engine");
        let err2 = restarted
            .authorize_execution_at(&req, now + chrono::Duration::seconds(12))
            .expect_err("persistent replay must fail");
        assert!(matches!(err2, PolicyViolation::ApprovalReplay(_)));
    }

    #[test]
    fn tampered_plan_parameters_and_expired_or_forged_tokens_are_rejected() {
        let dir = tempdir().expect("tempdir");
        let clean_dir = dir.path().join("cache");
        fs::create_dir_all(&clean_dir).expect("mkdir");
        let (sk, pk_b64) = test_keypair();
        let cfg = build_policy(dir.path(), pk_b64, &clean_dir);
        let engine = PolicyEngine::new(cfg).expect("engine");

        let now = Utc::now();
        let plan = sample_plan(ActionSpec::ServiceRestart {
            service_name: "nginx".to_owned(),
        });
        let token = sign_plan(
            &sk,
            &plan,
            "tok-tamper",
            now,
            now + chrono::Duration::seconds(60),
        );

        // 1. Подмена поля в плане после подписи
        let mut tampered_plan = plan.clone();
        tampered_plan.blast_radius = "tampered".to_owned();
        let err = engine
            .authorize_execution_at(
                &ExecuteRequest {
                    plan: tampered_plan,
                    approval_token: token.clone(),
                },
                now + chrono::Duration::seconds(5),
            )
            .expect_err("tampered plan must fail");
        assert!(matches!(err, PolicyViolation::ApprovalInvalid(_)));

        // 2. Истёкший токен
        let err_exp = engine
            .authorize_execution_at(
                &ExecuteRequest {
                    plan: plan.clone(),
                    approval_token: token,
                },
                now + chrono::Duration::seconds(120),
            )
            .expect_err("expired token must fail");
        assert!(matches!(err_exp, PolicyViolation::ApprovalExpired(_)));

        // 3. Подпись другим приватным ключом
        let attacker_sk = SigningKey::from_bytes(&[99u8; 32]);
        let forged_tok = sign_plan(
            &attacker_sk,
            &plan,
            "tok-forged",
            now,
            now + chrono::Duration::seconds(60),
        );
        let err_forged = engine
            .authorize_execution_at(
                &ExecuteRequest {
                    plan,
                    approval_token: forged_tok,
                },
                now + chrono::Duration::seconds(5),
            )
            .expect_err("forged signature must fail");
        assert!(matches!(err_forged, PolicyViolation::ApprovalInvalid(_)));
    }

    #[test]
    fn blocks_read_only_mode_path_traversal_disallowed_service_and_protected_proc() {
        let dir = tempdir().expect("tempdir");
        let clean_dir = dir.path().join("cache");
        let outside_dir = dir.path().join("outside");
        fs::create_dir_all(&clean_dir).expect("mkdir cache");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");
        let (sk, pk_b64) = test_keypair();
        let cfg = build_policy(dir.path(), pk_b64.clone(), &clean_dir);
        let engine = PolicyEngine::new(cfg.clone()).expect("engine");

        // Path traversal
        let trav = format!("{}/../outside", clean_dir.display());
        assert!(matches!(
            engine.validate_action_policy(
                "srv-test-01",
                &ActionSpec::FsCleanDir {
                    target_dir: trav,
                    older_than_secs: 0,
                }
            ),
            Err(PolicyViolation::PolicyDenied(_))
        ));

        // Запрещённая служба + shell-инъекция
        assert!(matches!(
            engine.validate_action_policy(
                "srv-test-01",
                &ActionSpec::ServiceRestart {
                    service_name: "nginx; rm -rf /".to_owned(),
                }
            ),
            Err(PolicyViolation::PolicyDenied(_))
        ));
        assert!(matches!(
            engine.validate_action_policy(
                "srv-test-01",
                &ActionSpec::ServiceRestart {
                    service_name: "sshd".to_owned(),
                }
            ),
            Err(PolicyViolation::PolicyDenied(_))
        ));

        // Защищённый процесс и собственный PID
        assert!(matches!(
            engine.validate_action_policy(
                "srv-test-01",
                &ActionSpec::ProcTerminate {
                    pid: 12345,
                    expected_start_time: 100,
                    expected_exe_path: "/usr/sbin/sshd".to_owned(),
                    force: false,
                }
            ),
            Err(PolicyViolation::PolicyDenied(_))
        ));
        assert!(matches!(
            engine.validate_action_policy(
                "srv-test-01",
                &ActionSpec::ProcTerminate {
                    pid: std::process::id(),
                    expected_start_time: 100,
                    expected_exe_path: "/tmp/worker".to_owned(),
                    force: false,
                }
            ),
            Err(PolicyViolation::PolicyDenied(_))
        ));

        // Read-only режим блокирует даже валидный Ed25519 токен
        let mut ro_cfg = cfg;
        ro_cfg.mode = PolicyMode::ReadOnly;
        let ro_engine = PolicyEngine::new(ro_cfg).expect("ro engine");
        let now = Utc::now();
        let plan = sample_plan(ActionSpec::NetFlushDns {});
        let tok = sign_plan(
            &sk,
            &plan,
            "tok-ro",
            now,
            now + chrono::Duration::seconds(60),
        );
        let err = ro_engine
            .authorize_execution_at(
                &ExecuteRequest {
                    plan,
                    approval_token: tok,
                },
                now + chrono::Duration::seconds(5),
            )
            .expect_err("read_only must deny");
        assert!(matches!(err, PolicyViolation::PolicyDenied(_)));
    }
}
