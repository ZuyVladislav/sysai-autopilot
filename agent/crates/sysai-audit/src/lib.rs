//! Каркас tamper-evident журнала аудита `sysai-audit` (полная реализация в PR #2/#3).

use sysai_protocol::sha256_hex;

/// Начальный хеш для первой записи в цепочке аудита.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Вычисляет связанный хеш записи журнала аудита.
pub fn compute_chain_hash(prev_hash: &str, canonical_payload: &str) -> String {
    let mut combined = String::with_capacity(prev_hash.len() + 1 + canonical_payload.len());
    combined.push_str(prev_hash);
    combined.push(':');
    combined.push_str(canonical_payload);
    sha256_hex(combined.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_hash_changes_when_payload_differs() {
        let h1 = compute_chain_hash(GENESIS_HASH, r#"{"event":"collect"}"#);
        let h2 = compute_chain_hash(GENESIS_HASH, r#"{"event":"execute"}"#);
        assert_ne!(h1, h2);
        assert_eq!(h1.len(), 64);
    }
}
