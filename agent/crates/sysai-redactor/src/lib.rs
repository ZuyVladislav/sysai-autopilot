//! Локальный детерминированный очиститель секретов и PII на границе узла (`sysai-redactor`).

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

/// Результат локального редактирования текста на узле.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionReport {
    pub text: String,
    pub redaction_count: u32,
}

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

static RULES: LazyLock<Vec<RedactionRule>> = LazyLock::new(|| {
    let defs: &[(&str, &str)] = &[
        // PEM-блоки приватных ключей
        (
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED:PRIVATE_KEY]",
        ),
        // JWT токены (header.payload.signature)
        (
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            "[REDACTED:JWT]",
        ),
        // Заголовки / строки Authorization: Bearer ...
        (
            r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})",
            "${1}[REDACTED:BEARER]",
        ),
        // Учётные данные в URL/DSN: scheme://user:pass@host
        (
            r"\b((?:https?|postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://[^:\s/@]+:)([^@\s/]+)(@)",
            "${1}[REDACTED:URL_SECRET]${3}",
        ),
        // Известные префиксы API-ключей (OpenAI/DeepSeek/GitHub/AWS/Google/Telegram)
        (
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pous]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b",
            "[REDACTED:API_KEY]",
        ),
        (r"\b\d{8,11}:[A-Za-z0-9_-]{30,}\b", "[REDACTED:BOT_TOKEN]"),
        // CLI-аргументы --password/--token/--secret/--api-key
        (
            r#"(?i)(--?(?:password|passwd|pwd|token|secret|api[-_]?key)(?:=|\s+))([^\s"']+)"#,
            "${1}[REDACTED:CLI_SECRET]",
        ),
        // Переменные окружения PASSWORD=... / SECRET=... / TOKEN=... / API_KEY=...
        (
            r#"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY)\s*=\s*)([^\s"';]+)"#,
            "${1}[REDACTED:ENV_SECRET]",
        ),
    ];

    defs.iter()
        .map(|(pat, rep)| RedactionRule {
            regex: Regex::new(pat).expect("valid static redaction regex"),
            replacement: rep,
        })
        .collect()
});

/// Маскирует секреты в произвольной строке и возвращает обновлённый текст + число замен.
pub fn redact_text(input: &str) -> RedactionReport {
    let mut current = input.to_owned();
    let mut total_count = 0u32;

    for rule in RULES.iter() {
        let matches = rule.regex.find_iter(&current).count();
        if matches > 0 {
            total_count = total_count.saturating_add(u32::try_from(matches).unwrap_or(u32::MAX));
            current = rule
                .regex
                .replace_all(&current, rule.replacement)
                .into_owned();
        }
    }

    RedactionReport {
        text: current,
        redaction_count: total_count,
    }
}

/// Рекурсивно очищает все строковые значения внутри JSON-объекта.
pub fn redact_json_value(value: Value) -> (Value, u32) {
    match value {
        Value::String(s) => {
            let rep = redact_text(&s);
            (Value::String(rep.text), rep.redaction_count)
        }
        Value::Array(items) => {
            let mut total = 0u32;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (clean, count) = redact_json_value(item);
                total = total.saturating_add(count);
                out.push(clean);
            }
            (Value::Array(out), total)
        }
        Value::Object(map) => {
            let mut total = 0u32;
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let (clean, count) = redact_json_value(v);
                total = total.saturating_add(count);
                out.insert(k, clean);
            }
            (Value::Object(out), total)
        }
        other => (other, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_bearer_jwt_api_keys_dsn_and_cli_flags() {
        let sample = "\
Authorization: Bearer super_secret_token_999
token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123
DSN=postgres://admin:S3cr3tPass!@db.internal:5432/prod
cmd --password=my_db_pass --api-key sk-abcdefghijklmnop123456
tg=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";

        let rep = redact_text(sample);
        assert!(rep.redaction_count >= 5);
        assert!(!rep.text.contains("super_secret_token_999"));
        assert!(!rep.text.contains("signaturepart123"));
        assert!(!rep.text.contains("S3cr3tPass!"));
        assert!(!rep.text.contains("my_db_pass"));
        assert!(!rep.text.contains("sk-abcdefghijklmnop123456"));
        assert!(!rep.text.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"));
    }

    #[test]
    fn redacts_pem_private_key_blocks() {
        let pem = "log before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\nlog after";
        let rep = redact_text(pem);
        assert_eq!(rep.redaction_count, 1);
        assert!(rep.text.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(!rep.text.contains("MIIEpAIBAAKCAQEA"));
    }

    #[test]
    fn redacts_nested_json_values_without_breaking_benign_text() {
        let payload = json!({
            "msg": "service nginx restarted cleanly",
            "cmdline": ["curl", "-H", "Authorization: Bearer secret_xyz_12345"],
            "nested": { "url": "redis://default:topsecret@127.0.0.1:6379/0" }
        });

        let (cleaned, count) = redact_json_value(payload);
        assert_eq!(count, 2);
        assert_eq!(cleaned["msg"], "service nginx restarted cleanly");
        assert!(!cleaned.to_string().contains("secret_xyz_12345"));
        assert!(!cleaned.to_string().contains("topsecret"));
    }
}
