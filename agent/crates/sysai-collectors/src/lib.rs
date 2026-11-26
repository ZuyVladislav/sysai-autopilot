//! Каркас read-only системных коллекторов `sysai-collectors` (полная реализация в PR #2).

use sysai_protocol::CollectorKind;

/// Возвращает перечень стандартных Tier 0 read-only коллекторов.
pub fn default_read_only_collectors() -> Vec<CollectorKind> {
    vec![
        CollectorKind::SysOverview,
        CollectorKind::ProcTop,
        CollectorKind::DiskUsage,
        CollectorKind::NetDiagnostics,
        CollectorKind::ServiceStatus,
        CollectorKind::LogsQuery,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysai_protocol::CapabilityTier;

    #[test]
    fn default_collectors_are_strictly_tier0() {
        let list = default_read_only_collectors();
        assert!(!list.is_empty());
        assert!(list
            .iter()
            .all(|c| c.tier() == CapabilityTier::Tier0ReadOnly));
    }
}
