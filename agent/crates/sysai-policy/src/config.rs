//! Загрузка и представление локального файла политики `policy.toml`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sysai_protocol::PolicyMode;

/// Ошибки конфигурации политики.
#[derive(Debug, thiserror::Error)]
pub enum PolicyConfigError {
    #[error("не удалось прочитать файл политики {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("некорректный TOML в файле политики: {0}")]
    Toml(#[from] toml::de::Error),
}

/// Настройки сетевого транспорта агента.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    pub listen_addr: String,
    pub bearer_token_env: String,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:7443".to_owned(),
            bearer_token_env: "SYSAI_AGENT_TOKEN".to_owned(),
        }
    }
}

/// Настройки read-only коллекторов.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CollectorsConfig {
    pub max_log_lines: usize,
    pub max_output_bytes: usize,
    pub command_timeout_secs: u64,
    pub allow_screen_capture: bool,
    pub allowed_log_paths: Vec<String>,
    pub allowed_scan_dirs: Vec<String>,
}

impl Default for CollectorsConfig {
    fn default() -> Self {
        Self {
            max_log_lines: 200,
            max_output_bytes: 262_144,
            command_timeout_secs: 10,
            allow_screen_capture: false,
            allowed_log_paths: Vec::new(),
            allowed_scan_dirs: Vec::new(),
        }
    }
}

/// Настройки remediation-политики и белых списков (полная проверка в PR #3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RemediationConfig {
    pub max_token_ttl_secs: u64,
    pub max_clock_skew_secs: u64,
    pub approver_public_keys: BTreeMap<String, String>,
    pub allowed_services: Vec<String>,
    pub allowed_clean_dirs: Vec<String>,
    pub max_delete_mb: u64,
    pub min_file_age_secs: u64,
    pub allow_dns_flush: bool,
    pub allow_process_terminate: bool,
    pub protected_processes: Vec<String>,
}

impl Default for RemediationConfig {
    fn default() -> Self {
        Self {
            max_token_ttl_secs: 300,
            max_clock_skew_secs: 30,
            approver_public_keys: BTreeMap::new(),
            allowed_services: Vec::new(),
            allowed_clean_dirs: Vec::new(),
            max_delete_mb: 512,
            min_file_age_secs: 0,
            allow_dns_flush: false,
            allow_process_terminate: false,
            protected_processes: vec![
                "systemd".to_owned(),
                "init".to_owned(),
                "sshd".to_owned(),
                "sysai-agent".to_owned(),
                "csrss.exe".to_owned(),
                "lsass.exe".to_owned(),
                "services.exe".to_owned(),
                "wininit.exe".to_owned(),
            ],
        }
    }
}

/// Настройки журнала аудита и реестра nonce.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub log_path: PathBuf,
    pub replay_db_path: PathBuf,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            log_path: PathBuf::from("./sysai-audit.jsonl"),
            replay_db_path: PathBuf::from("./sysai-nonces.jsonl"),
        }
    }
}

/// Полная локальная конфигурация `sysai-agent` (`policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentPolicyConfig {
    pub host_id: String,
    pub mode: PolicyMode,
    pub transport: TransportConfig,
    pub collectors: CollectorsConfig,
    pub remediation: RemediationConfig,
    pub audit: AuditConfig,
}

impl Default for AgentPolicyConfig {
    fn default() -> Self {
        Self {
            host_id: "local-node".to_owned(),
            mode: PolicyMode::ReadOnly,
            transport: TransportConfig::default(),
            collectors: CollectorsConfig::default(),
            remediation: RemediationConfig::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl AgentPolicyConfig {
    /// Загружает политику из TOML-файла.
    pub fn from_file(path: &Path) -> Result<Self, PolicyConfigError> {
        let content = fs::read_to_string(path).map_err(|source| PolicyConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let parsed: Self = toml::from_str(content.trim_start_matches('\u{feff}'))?;
        Ok(parsed)
    }

    /// Возвращает список потенциально разрешённых действий согласно текущему режиму.
    pub fn advertised_allowed_actions(&self) -> Vec<String> {
        if self.mode == PolicyMode::ReadOnly {
            return Vec::new();
        }
        let mut actions = Vec::new();
        if !self.remediation.allowed_services.is_empty() {
            actions.push("service.restart".to_owned());
        }
        if !self.remediation.allowed_clean_dirs.is_empty() {
            actions.push("fs.clean_dir".to_owned());
        }
        if self.remediation.allow_dns_flush {
            actions.push("net.flush_dns".to_owned());
        }
        if self.remediation.allow_process_terminate {
            actions.push("proc.terminate".to_owned());
        }
        actions
    }
}
