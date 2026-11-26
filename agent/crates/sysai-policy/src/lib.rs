//! Движок политики безопасности `sysai-policy` (конфигурация `policy.toml` + fail-closed gate).

pub mod config;

pub use config::{
    AgentPolicyConfig, AuditConfig, CollectorsConfig, PolicyConfigError, RemediationConfig,
    TransportConfig,
};
use sysai_protocol::{ActionSpec, PolicyMode};

/// Базовое решение политики (fail-closed по умолчанию).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

/// Fail-closed проверка режима (полная криптографическая проверка Ed25519 добавляется в PR #3).
pub fn evaluate_default_mode(mode: PolicyMode, action: &ActionSpec) -> PolicyDecision {
    match mode {
        PolicyMode::ReadOnly => PolicyDecision::Deny(format!(
            "действие '{}' запрещено в режиме read_only",
            action.action_id()
        )),
        PolicyMode::GatedRemediation => PolicyDecision::Deny(
            "требуется криптографическая верификация ApprovalToken и allowlist".to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn read_only_mode_always_denies_mutations() {
        let decision = evaluate_default_mode(PolicyMode::ReadOnly, &ActionSpec::NetFlushDns {});
        assert!(matches!(decision, PolicyDecision::Deny(_)));
    }

    #[test]
    fn example_policy_toml_parses_in_safe_read_only_mode() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let example_path = manifest_dir.join("../../../configs/policy.example.toml");
        let cfg = AgentPolicyConfig::from_file(&example_path).expect("parse example policy");
        assert_eq!(cfg.mode, PolicyMode::ReadOnly);
        assert!(!cfg.collectors.allow_screen_capture);
        assert!(cfg.advertised_allowed_actions().is_empty());
    }
}
