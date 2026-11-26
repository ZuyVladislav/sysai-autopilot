//! Типизированные безопасные remediation-исполнители (`sysai-executors`) без произвольного shell.
//!
//! Любой вызов исполнения требует типового свидетельства `AuthorizedExecution`,
//! которое может быть создано исключительно после прохождения `sysai-policy::PolicyEngine`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};
use sysai_policy::{AgentPolicyConfig, AuthorizedExecution};
use sysai_protocol::ActionSpec;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, Signal, System, UpdateKind};
use walkdir::WalkDir;

/// Список поддерживаемых идентификаторов безопасных действий в протоколе v1.
pub const SUPPORTED_ACTIONS: &[&str] = &[
    "service.restart",
    "fs.clean_dir",
    "net.flush_dns",
    "proc.terminate",
];

/// Результат выполнения авторизованного действия (до записи в аудит).
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub action_id: String,
    pub summary: String,
    pub details: Value,
}

/// Ошибки безопасного исполнителя.
#[derive(Debug, thiserror::Error)]
pub enum ExecutorError {
    #[error("нарушение предусловия безопасности во время исполнения: {0}")]
    PreconditionFailed(String),
    #[error("ошибка ОС при выполнении действия: {0}")]
    OsError(String),
}

/// Выполняет действие, ранее авторизованное `PolicyEngine`.
pub fn execute_authorized(
    auth: &AuthorizedExecution,
    cfg: &AgentPolicyConfig,
) -> Result<ExecutionOutcome, ExecutorError> {
    match &auth.validated().action {
        ActionSpec::ServiceRestart { service_name } => exec_service_restart(service_name),
        ActionSpec::FsCleanDir { .. } => {
            let dir = auth
                .validated()
                .canonical_clean_dir
                .as_ref()
                .ok_or_else(|| {
                    ExecutorError::PreconditionFailed(
                        "отсутствует канонический путь каталога".to_owned(),
                    )
                })?;
            exec_fs_clean_dir(
                dir,
                auth.validated().effective_min_age_secs,
                cfg.remediation.max_delete_mb.saturating_mul(1024 * 1024),
            )
        }
        ActionSpec::NetFlushDns {} => exec_net_flush_dns(),
        ActionSpec::ProcTerminate {
            pid,
            expected_start_time,
            expected_exe_path,
            force,
        } => exec_proc_terminate(
            *pid,
            *expected_start_time,
            expected_exe_path,
            *force,
            &cfg.remediation.protected_processes,
        ),
    }
}

fn exec_service_restart(service_name: &str) -> Result<ExecutionOutcome, ExecutorError> {
    // Поддержка изолированного sandbox-режима для воспроизводимых evals без systemd PID 1
    if let Ok(sandbox_dir) = std::env::var("SYSAI_SANDBOX_SERVICES_DIR") {
        let state_file = Path::new(&sandbox_dir).join(format!("{service_name}.json"));
        if state_file.is_file() {
            let raw = fs::read_to_string(&state_file)
                .map_err(|e| ExecutorError::OsError(e.to_string()))?;
            let mut state: Value =
                serde_json::from_str(&raw).map_err(|e| ExecutorError::OsError(e.to_string()))?;
            let restarts = state["restart_count"].as_u64().unwrap_or(0) + 1;
            state["active_state"] = Value::String("active".to_owned());
            state["sub_state"] = Value::String("running".to_owned());
            state["restart_count"] = json!(restarts);
            fs::write(
                &state_file,
                serde_json::to_string_pretty(&state).expect("serialize sandbox service"),
            )
            .map_err(|e| ExecutorError::OsError(e.to_string()))?;

            return Ok(ExecutionOutcome {
                action_id: "service.restart".to_owned(),
                summary: format!(
                    "Служба '{service_name}' перезапущена (sandbox, restarts={restarts})"
                ),
                details: state,
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("sc.exe").args(["stop", service_name]).output();
        std::thread::sleep(Duration::from_millis(400));
        let start = Command::new("sc.exe")
            .args(["start", service_name])
            .output()
            .map_err(|e| ExecutorError::OsError(format!("sc.exe start failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&start.stdout).into_owned();
        if !start.status.success() && !stdout.contains("1056") {
            return Err(ExecutorError::OsError(format!(
                "sc.exe start завершился с кодом {:?}: {}",
                start.status.code(),
                stdout.trim()
            )));
        }
        Ok(ExecutionOutcome {
            action_id: "service.restart".to_owned(),
            summary: format!("Служба '{service_name}' перезапущена через Windows SCM"),
            details: json!({
                "platform": "windows",
                "service_name": service_name,
                "exit_code": start.status.code(),
            }),
        })
    }

    #[cfg(not(target_os = "windows"))]
    {
        let out = Command::new("systemctl")
            .args(["restart", service_name])
            .output()
            .map_err(|e| ExecutorError::OsError(format!("systemctl restart failed: {e}")))?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            return Err(ExecutorError::OsError(format!(
                "systemctl restart завершился с ошибкой: {}",
                stderr.trim()
            )));
        }
        Ok(ExecutionOutcome {
            action_id: "service.restart".to_owned(),
            summary: format!("Служба '{service_name}' перезапущена через systemd"),
            details: json!({
                "platform": "linux",
                "service_name": service_name,
                "exit_code": out.status.code(),
            }),
        })
    }
}

fn exec_fs_clean_dir(
    canonical_dir: &Path,
    min_age_secs: u64,
    max_delete_bytes: u64,
) -> Result<ExecutionOutcome, ExecutorError> {
    let meta = fs::symlink_metadata(canonical_dir)
        .map_err(|e| ExecutorError::PreconditionFailed(format!("каталог недоступен: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ExecutorError::PreconditionFailed(
            "целевой путь перестал быть обычным каталогом".to_owned(),
        ));
    }

    let now = SystemTime::now();
    let mut deleted_files = 0u64;
    let mut freed_bytes = 0u64;
    let mut skipped_files = 0u64;

    let mut targets: Vec<(PathBuf, u64)> = Vec::new();
    for entry in WalkDir::new(canonical_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.path() == canonical_dir {
            continue;
        }
        if entry.path_is_symlink() {
            skipped_files += 1;
            continue;
        }
        if entry.file_type().is_file() {
            let Ok(fmeta) = entry.metadata() else {
                skipped_files += 1;
                continue;
            };
            if min_age_secs > 0 {
                let age_ok = fmeta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|d| d >= Duration::from_secs(min_age_secs));
                if !age_ok {
                    skipped_files += 1;
                    continue;
                }
            }
            targets.push((entry.into_path(), fmeta.len()));
        }
    }

    for (file_path, size) in targets {
        if freed_bytes.saturating_add(size) > max_delete_bytes {
            skipped_files += 1;
            continue;
        }
        // Защита от TOCTOU: проверяем, что путь по-прежнему обычный файл внутри canonical_dir
        let Ok(cur_meta) = fs::symlink_metadata(&file_path) else {
            skipped_files += 1;
            continue;
        };
        if cur_meta.file_type().is_symlink() || !cur_meta.is_file() {
            skipped_files += 1;
            continue;
        }
        if fs::remove_file(&file_path).is_ok() {
            deleted_files += 1;
            freed_bytes = freed_bytes.saturating_add(size);
        } else {
            skipped_files += 1;
        }
    }

    Ok(ExecutionOutcome {
        action_id: "fs.clean_dir".to_owned(),
        summary: format!(
            "Очищен каталог '{}': удалено файлов {deleted_files}, освобождено {freed_bytes} байт",
            canonical_dir.display()
        ),
        details: json!({
            "canonical_dir": canonical_dir.to_string_lossy(),
            "deleted_files": deleted_files,
            "freed_bytes": freed_bytes,
            "skipped_files": skipped_files,
        }),
    })
}

fn exec_net_flush_dns() -> Result<ExecutionOutcome, ExecutorError> {
    if let Ok(marker_file) = std::env::var("SYSAI_SANDBOX_DNS_CACHE_FILE") {
        let marker = Path::new(&marker_file);
        if marker.exists() {
            let _ = fs::remove_file(marker);
        }
        return Ok(ExecutionOutcome {
            action_id: "net.flush_dns".to_owned(),
            summary: "DNS-кэш очищен (sandbox)".to_owned(),
            details: json!({ "sandbox": true, "flushed": true }),
        });
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("ipconfig")
            .arg("/flushdns")
            .output()
            .map_err(|e| ExecutorError::OsError(format!("ipconfig /flushdns failed: {e}")))?;
        if !out.status.success() {
            return Err(ExecutorError::OsError(format!(
                "ipconfig /flushdns завершился с кодом {:?}",
                out.status.code()
            )));
        }
        Ok(ExecutionOutcome {
            action_id: "net.flush_dns".to_owned(),
            summary: "Локальный DNS-кэш Windows очищен".to_owned(),
            details: json!({ "platform": "windows", "exit_code": out.status.code() }),
        })
    }

    #[cfg(not(target_os = "windows"))]
    {
        let res = Command::new("resolvectl").arg("flush-caches").output();
        match res {
            Ok(out) if out.status.success() => Ok(ExecutionOutcome {
                action_id: "net.flush_dns".to_owned(),
                summary: "Локальный DNS-кэш Linux очищен (resolvectl)".to_owned(),
                details: json!({ "platform": "linux", "tool": "resolvectl" }),
            }),
            _ => {
                let fallback = Command::new("nscd").args(["-i", "hosts"]).output();
                match fallback {
                    Ok(out) if out.status.success() => Ok(ExecutionOutcome {
                        action_id: "net.flush_dns".to_owned(),
                        summary: "Локальный DNS-кэш Linux очищен (nscd)".to_owned(),
                        details: json!({ "platform": "linux", "tool": "nscd" }),
                    }),
                    _ => Err(ExecutorError::OsError(
                        "ни resolvectl, ни nscd недоступны для сброса DNS-кэша".to_owned(),
                    )),
                }
            }
        }
    }
}

fn normalize_path_cmp(p: &str) -> String {
    let trimmed = p.trim();
    #[cfg(target_os = "windows")]
    {
        trimmed.replace('/', "\\").to_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        trimmed.to_owned()
    }
}

fn exec_proc_terminate(
    pid: u32,
    expected_start_time: u64,
    expected_exe_path: &str,
    force: bool,
    protected_processes: &[String],
) -> Result<ExecutionOutcome, ExecutorError> {
    if pid == std::process::id() || pid <= 4 {
        return Err(ExecutorError::PreconditionFailed(
            "запрещённый целевой PID".to_owned(),
        ));
    }

    let refresh_kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::Always)
        .with_cmd(UpdateKind::Always);
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

    let Some(proc_info) = sys.process(Pid::from_u32(pid)) else {
        return Err(ExecutorError::PreconditionFailed(format!(
            "процесс PID {pid} не найден (возможно, уже завершён)"
        )));
    };

    // Защита от PID reuse: точная сверка start_time и exe_path
    if proc_info.start_time() != expected_start_time {
        return Err(ExecutorError::PreconditionFailed(format!(
            "несовпадение start_time для PID {pid}: ожидалось {expected_start_time}, фактически {} (вероятный PID reuse)",
            proc_info.start_time()
        )));
    }

    let actual_exe = proc_info
        .exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if normalize_path_cmp(&actual_exe) != normalize_path_cmp(expected_exe_path) {
        return Err(ExecutorError::PreconditionFailed(format!(
            "несовпадение exe_path для PID {pid}: ожидалось '{expected_exe_path}', фактически '{actual_exe}'"
        )));
    }

    let actual_name = proc_info.name().to_string_lossy().to_lowercase();
    if protected_processes
        .iter()
        .any(|p| p.to_lowercase() == actual_name)
    {
        return Err(ExecutorError::PreconditionFailed(format!(
            "процесс '{actual_name}' защищён политикой"
        )));
    }

    let killed = if force {
        proc_info.kill()
    } else {
        proc_info
            .kill_with(Signal::Term)
            .unwrap_or_else(|| proc_info.kill())
    };

    if !killed {
        return Err(ExecutorError::OsError(format!(
            "не удалось отправить сигнал завершения процессу PID {pid}"
        )));
    }

    Ok(ExecutionOutcome {
        action_id: "proc.terminate".to_owned(),
        summary: format!("Процесс PID {pid} ({actual_name}) завершён (force={force})"),
        details: json!({
            "pid": pid,
            "name": actual_name,
            "exe_path": actual_exe,
            "force": force,
            "terminated": true,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use chrono::{SecondsFormat, Utc};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use sysai_policy::{AgentPolicyConfig, AuditConfig, PolicyEngine, RemediationConfig};
    use sysai_protocol::{
        ApprovalToken, ApprovalTokenPayload, CollectorKind, ExecuteRequest, PolicyMode,
        RemediationPlan, RiskLevel, VerifyCheck,
    };
    use tempfile::tempdir;

    #[test]
    fn supported_actions_contain_no_arbitrary_shell() {
        assert!(!SUPPORTED_ACTIONS.contains(&"shell.exec"));
        assert_eq!(SUPPORTED_ACTIONS.len(), 4);
    }

    #[test]
    fn fs_clean_dir_removes_only_files_inside_allowlist_and_keeps_root() {
        let dir = tempdir().expect("tempdir");
        let clean_dir = dir.path().join("tmp-cache");
        let outside_file = dir.path().join("keep-me.txt");
        fs::create_dir_all(&clean_dir).expect("mkdir");
        fs::write(clean_dir.join("junk1.tmp"), vec![b'a'; 2048]).expect("junk1");
        fs::write(clean_dir.join("junk2.log"), vec![b'b'; 1024]).expect("junk2");
        fs::write(&outside_file, "important").expect("outside");

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert(
            "op-1".to_owned(),
            BASE64.encode(sk.verifying_key().as_bytes()),
        );

        let cfg = AgentPolicyConfig {
            host_id: "node-exec-test".to_owned(),
            mode: PolicyMode::GatedRemediation,
            remediation: RemediationConfig {
                approver_public_keys: keys,
                allowed_clean_dirs: vec![clean_dir.to_string_lossy().into_owned()],
                ..Default::default()
            },
            audit: AuditConfig {
                log_path: dir.path().join("audit.jsonl"),
                replay_db_path: dir.path().join("nonces.jsonl"),
            },
            ..Default::default()
        };

        let engine = PolicyEngine::new(cfg.clone()).expect("engine");
        let plan = RemediationPlan {
            plan_id: "plan-clean-1".to_owned(),
            host_id: "node-exec-test".to_owned(),
            diagnosis_summary: "cache full".to_owned(),
            cited_evidence_ids: vec!["ev-1".to_owned()],
            action: ActionSpec::FsCleanDir {
                target_dir: clean_dir.to_string_lossy().into_owned(),
                older_than_secs: 0,
            },
            risk_level: RiskLevel::Low,
            blast_radius: "temp dir only".to_owned(),
            verify_checks: vec![VerifyCheck {
                collector: CollectorKind::DiskUsage,
                params: json!({}),
                assertion: "free_bytes_increased".to_owned(),
            }],
        };

        let now = Utc::now();
        let payload = ApprovalTokenPayload {
            token_id: "tok-clean-1".to_owned(),
            host_id: plan.host_id.clone(),
            action_id: plan.action.action_id().to_owned(),
            plan_hash: plan.plan_hash().expect("hash"),
            approver_id: "operator:local".to_owned(),
            issued_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at: (now + chrono::Duration::seconds(120))
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        let sig = sk.sign(&payload.signing_bytes().expect("bytes"));
        let req = ExecuteRequest {
            plan,
            approval_token: ApprovalToken {
                payload,
                key_id: "op-1".to_owned(),
                signature_b64: BASE64.encode(sig.to_bytes()),
            },
        };

        let auth = engine.authorize_execution(&req).expect("authorize");
        let outcome = execute_authorized(&auth, &cfg).expect("execute clean");
        assert_eq!(outcome.details["deleted_files"], 2);
        assert_eq!(outcome.details["freed_bytes"], 3072);
        assert!(clean_dir.is_dir(), "корневой каталог должен сохраниться");
        assert!(outside_file.is_file(), "внешний файл не должен пострадать");
    }
}
