//! Каркас типизированных remediation-исполнителей `sysai-executors` (полная реализация в PR #3).

/// Список поддерживаемых идентификаторов безопасных действий в протоколе v1.
pub const SUPPORTED_ACTIONS: &[&str] = &[
    "service.restart",
    "fs.clean_dir",
    "net.flush_dns",
    "proc.terminate",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_actions_contain_no_arbitrary_shell() {
        assert!(!SUPPORTED_ACTIONS.contains(&"shell.exec"));
        assert_eq!(SUPPORTED_ACTIONS.len(), 4);
    }
}
