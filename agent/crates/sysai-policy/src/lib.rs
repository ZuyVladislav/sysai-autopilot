//! Каркас движка политики `sysai-policy` (полная реализация Policy-Gate и Ed25519 в PR #3).

use sysai_protocol::{ActionSpec, PolicyMode};

/// Базовое решение политики (fail-closed по умолчанию).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

/// Минимальная заготовка fail-closed проверки для каркаса PR #1.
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

    #[test]
    fn read_only_mode_always_denies_mutations() {
        let decision = evaluate_default_mode(PolicyMode::ReadOnly, &ActionSpec::NetFlushDns {});
        assert!(matches!(decision, PolicyDecision::Deny(_)));
    }
}
