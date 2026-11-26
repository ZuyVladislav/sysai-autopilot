//! Tamper-evident append-only журнал аудита на стороне узла (`sysai-audit`).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sysai_protocol::{canonical_json_string, sha256_hex};

/// Начальный хеш для первой записи в цепочке аудита.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Ошибки записи и верификации журнала аудита.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("ошибка ввода-вывода журнала аудита: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка JSON в журнале аудита (строка {line}): {source}")]
    Json {
        line: usize,
        source: serde_json::Error,
    },
    #[error("ошибка сериализации протокола: {0}")]
    Protocol(#[from] sysai_protocol::ProtocolError),
    #[error("нарушена целостность цепочки аудита на строке {line}: {reason}")]
    IntegrityViolation { line: usize, reason: String },
}

/// Исход проверяемой операции.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allow,
    Deny,
    Error,
}

/// Категория аудируемого события.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Info,
    Collect,
    DryRun,
    Execute,
    Auth,
}

#[derive(Debug, Clone, Serialize)]
struct AuditEntryBody<'a> {
    seq: u64,
    timestamp: &'a str,
    host_id: &'a str,
    category: AuditCategory,
    method: &'a str,
    actor: &'a str,
    outcome: AuditOutcome,
    summary: &'a str,
    details: &'a Value,
    prev_hash: &'a str,
}

/// Запись append-only JSONL журнала аудита с цепочкой хешей SHA-256.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: String,
    pub host_id: String,
    pub category: AuditCategory,
    pub method: String,
    pub actor: String,
    pub outcome: AuditOutcome,
    pub summary: String,
    pub details: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Отчёт о проверке целостности файла журнала аудита.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub valid: bool,
    pub entries_checked: u64,
    pub last_hash: String,
}

/// Вычисляет связанный хеш записи журнала аудита.
pub fn compute_chain_hash(prev_hash: &str, canonical_payload: &str) -> String {
    let mut combined = String::with_capacity(prev_hash.len() + 1 + canonical_payload.len());
    combined.push_str(prev_hash);
    combined.push(':');
    combined.push_str(canonical_payload);
    sha256_hex(combined.as_bytes())
}

#[derive(Debug)]
struct AuditState {
    next_seq: u64,
    last_hash: String,
}

/// Потокобезопасный писатель append-only журнала аудита.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    host_id: String,
    state: Mutex<AuditState>,
}

impl AuditLog {
    /// Открывает существующий журнал (проверяя его хвост) или готовит новый файл.
    pub fn open(path: impl Into<PathBuf>, host_id: impl Into<String>) -> Result<Self, AuditError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let (next_seq, last_hash) = if path.exists() {
            let report = verify_file(&path)?;
            (report.entries_checked + 1, report.last_hash)
        } else {
            (1, GENESIS_HASH.to_owned())
        };

        Ok(Self {
            path,
            host_id: host_id.into(),
            state: Mutex::new(AuditState {
                next_seq,
                last_hash,
            }),
        })
    }

    /// Возвращает путь к файлу журнала.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Атомарно дописывает новую запись в цепочку аудита.
    pub fn append(
        &self,
        category: AuditCategory,
        method: &str,
        actor: &str,
        outcome: AuditOutcome,
        summary: &str,
        details: Value,
    ) -> Result<AuditEntry, AuditError> {
        let mut guard = self
            .state
            .lock()
            .expect("audit log mutex should not be poisoned");

        let seq = guard.next_seq;
        let prev_hash = guard.last_hash.clone();
        let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        let body = AuditEntryBody {
            seq,
            timestamp: &timestamp,
            host_id: &self.host_id,
            category,
            method,
            actor,
            outcome,
            summary,
            details: &details,
            prev_hash: &prev_hash,
        };
        let canonical = canonical_json_string(&body)?;
        let entry_hash = compute_chain_hash(&prev_hash, &canonical);

        let entry = AuditEntry {
            seq,
            timestamp,
            host_id: self.host_id.clone(),
            category,
            method: method.to_owned(),
            actor: actor.to_owned(),
            outcome,
            summary: summary.to_owned(),
            details,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };

        let line = serde_json::to_string(&entry).map_err(|source| AuditError::Json {
            line: usize::try_from(seq).unwrap_or(0),
            source,
        })?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.flush()?;

        guard.next_seq = seq + 1;
        guard.last_hash = entry_hash;

        Ok(entry)
    }
}

/// Проверяет целостность всей цепочки хешей JSONL-файла аудита.
pub fn verify_file(path: &Path) -> Result<AuditVerificationReport, AuditError> {
    if !path.exists() {
        return Ok(AuditVerificationReport {
            valid: true,
            entries_checked: 0,
            last_hash: GENESIS_HASH.to_owned(),
        });
    }

    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);

    let mut expected_seq = 1u64;
    let mut expected_prev_hash = GENESIS_HASH.to_owned();
    let mut count = 0u64;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line).map_err(|source| AuditError::Json {
            line: line_no,
            source,
        })?;

        if entry.seq != expected_seq {
            return Err(AuditError::IntegrityViolation {
                line: line_no,
                reason: format!("ожидался seq={expected_seq}, получен seq={}", entry.seq),
            });
        }
        if entry.prev_hash != expected_prev_hash {
            return Err(AuditError::IntegrityViolation {
                line: line_no,
                reason: "несовпадение prev_hash с предыдущей записью".to_owned(),
            });
        }

        let body = AuditEntryBody {
            seq: entry.seq,
            timestamp: &entry.timestamp,
            host_id: &entry.host_id,
            category: entry.category,
            method: &entry.method,
            actor: &entry.actor,
            outcome: entry.outcome,
            summary: &entry.summary,
            details: &entry.details,
            prev_hash: &entry.prev_hash,
        };
        let canonical = canonical_json_string(&body)?;
        let expected_hash = compute_chain_hash(&entry.prev_hash, &canonical);
        if entry.entry_hash != expected_hash {
            return Err(AuditError::IntegrityViolation {
                line: line_no,
                reason: "несовпадение entry_hash (запись была модифицирована)".to_owned(),
            });
        }

        expected_prev_hash = entry.entry_hash;
        expected_seq += 1;
        count += 1;
    }

    Ok(AuditVerificationReport {
        valid: true,
        entries_checked: count,
        last_hash: expected_prev_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn chain_hash_changes_when_payload_differs() {
        let h1 = compute_chain_hash(GENESIS_HASH, r#"{"event":"collect"}"#);
        let h2 = compute_chain_hash(GENESIS_HASH, r#"{"event":"execute"}"#);
        assert_ne!(h1, h2);
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn audit_log_appends_reopens_and_detects_tampering() {
        let dir = tempdir().expect("tempdir");
        let log_path = dir.path().join("audit.jsonl");

        {
            let log = AuditLog::open(&log_path, "srv-01").expect("open new");
            let e1 = log
                .append(
                    AuditCategory::Collect,
                    "collect.run",
                    "brain",
                    AuditOutcome::Allow,
                    "sys.overview",
                    json!({"collector": "sys.overview"}),
                )
                .expect("append 1");
            assert_eq!(e1.seq, 1);
            assert_eq!(e1.prev_hash, GENESIS_HASH);
        }

        {
            let log = AuditLog::open(&log_path, "srv-01").expect("reopen");
            let e2 = log
                .append(
                    AuditCategory::Execute,
                    "action.execute",
                    "operator:1",
                    AuditOutcome::Deny,
                    "denied in read_only",
                    json!({"action": "net.flush_dns"}),
                )
                .expect("append 2");
            assert_eq!(e2.seq, 2);
        }

        let report = verify_file(&log_path).expect("verify ok");
        assert!(report.valid);
        assert_eq!(report.entries_checked, 2);

        // Имитация подмены содержимого в журнале
        let original = fs::read_to_string(&log_path).expect("read log");
        let tampered = original.replace("denied in read_only", "allowed silently");
        fs::write(&log_path, tampered).expect("write tampered");

        let err = verify_file(&log_path).expect_err("must detect tampering");
        assert!(matches!(err, AuditError::IntegrityViolation { .. }));
    }
}
