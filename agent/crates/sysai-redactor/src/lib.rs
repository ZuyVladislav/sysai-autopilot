//! Каркас локального очистителя секретов `sysai-redactor` (полная реализация в PR #2).

/// Результат локального редактирования текста на узле.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionReport {
    pub text: String,
    pub redaction_count: u32,
}

/// Базовая очистка явных Bearer-токенов (расширяется набором правил в PR #2).
pub fn redact_text(input: &str) -> RedactionReport {
    let mut count = 0u32;
    let mut out_lines = Vec::new();
    for line in input.lines() {
        if let Some(pos) = line.find("Bearer ") {
            let prefix = &line[..pos + "Bearer ".len()];
            out_lines.push(format!("{prefix}[REDACTED]"));
            count += 1;
        } else {
            out_lines.push(line.to_owned());
        }
    }
    RedactionReport {
        text: out_lines.join("\n"),
        redaction_count: count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_is_redacted() {
        let rep = redact_text("Authorization: Bearer super_secret_token_123");
        assert_eq!(rep.redaction_count, 1);
        assert!(!rep.text.contains("super_secret_token_123"));
    }
}
