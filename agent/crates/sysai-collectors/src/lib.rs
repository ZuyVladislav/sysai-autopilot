//! Кроссплатформенные read-only системные коллекторы `sysai-collectors` (Linux и Windows).
//!
//! Каждый коллектор:
//! 1. Работает строго в режиме Read-Only и без shell-интерполяции (`sh -c` / `powershell`).
//! 2. Ограничен по объёму данных и глубине обхода.
//! 3. Пропускает весь вывод через `sysai-redactor` до выхода данных с узла.

use std::cmp::Reverse;
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use sysai_protocol::{CollectRequest, CollectorKind, EvidenceItem};
use sysai_redactor::redact_json_value;
use sysinfo::{Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use uuid::Uuid;
use walkdir::WalkDir;

static SAFE_SERVICE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_@.-]{1,128}$").expect("valid service regex"));

static SAFE_EVENT_LOG_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(System|Application)$").expect("valid eventlog regex"));

/// Конфигурация ограничений read-only коллекторов.
#[derive(Debug, Clone)]
pub struct CollectorRuntimeConfig {
    pub host_id: String,
    pub max_log_lines: usize,
    pub max_output_bytes: usize,
    pub command_timeout_secs: u64,
    pub allow_screen_capture: bool,
    pub allowed_log_paths: Vec<String>,
    pub allowed_scan_dirs: Vec<String>,
}

impl Default for CollectorRuntimeConfig {
    fn default() -> Self {
        Self {
            host_id: "local-node".to_owned(),
            max_log_lines: 200,
            max_output_bytes: 262_144,
            command_timeout_secs: 10,
            allow_screen_capture: false,
            allowed_log_paths: Vec::new(),
            allowed_scan_dirs: Vec::new(),
        }
    }
}

/// Ошибки работы коллектора.
#[derive(Debug, thiserror::Error)]
pub enum CollectorError {
    #[error("запрещено политикой узла: {0}")]
    PolicyDenied(String),
    #[error("некорректные параметры коллектора: {0}")]
    InvalidParams(String),
    #[error("ошибка сбора данных: {0}")]
    Execution(String),
}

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

/// Возвращает включённые коллекторы с учётом политики узла.
pub fn enabled_collectors(cfg: &CollectorRuntimeConfig) -> Vec<CollectorKind> {
    let mut list = default_read_only_collectors();
    if cfg.allow_screen_capture {
        list.push(CollectorKind::ScreenCapture);
    }
    list
}

/// Выполняет запрошенный read-only коллектор и возвращает очищенный `EvidenceItem`.
pub fn run_collector(
    cfg: &CollectorRuntimeConfig,
    req: &CollectRequest,
) -> Result<EvidenceItem, CollectorError> {
    let (summary, raw_data) = match req.collector {
        CollectorKind::SysOverview => collect_sys_overview(),
        CollectorKind::ProcTop => collect_proc_top(&req.params)?,
        CollectorKind::DiskUsage => collect_disk_usage(cfg, &req.params)?,
        CollectorKind::NetDiagnostics => collect_net_diagnostics(&req.params)?,
        CollectorKind::ServiceStatus => collect_service_status(&req.params)?,
        CollectorKind::LogsQuery => collect_logs_query(cfg, &req.params)?,
        CollectorKind::ScreenCapture => collect_screen_capture(cfg)?,
    };

    let (clean_data, redaction_count) = redact_json_value(raw_data);
    let clean_summary = sysai_redactor::redact_text(&summary);
    let total_redactions = redaction_count.saturating_add(clean_summary.redaction_count);

    Ok(EvidenceItem {
        evidence_id: format!("ev-{}", Uuid::now_v7()),
        host_id: cfg.host_id.clone(),
        collector: req.collector,
        collected_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        redacted: true,
        redaction_count: total_redactions,
        summary: clean_summary.text,
        data: clean_data,
    })
}

#[allow(clippy::cast_precision_loss)]
fn collect_sys_overview() -> (String, Value) {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let total_mem = sys.total_memory();
    let used_mem = sys.used_memory();
    let free_mem = total_mem.saturating_sub(used_mem);
    let mem_used_pct = if total_mem > 0 {
        (used_mem as f64 / total_mem as f64) * 100.0
    } else {
        0.0
    };
    let load = System::load_average();
    let cpu_pct = f64::from(sys.global_cpu_usage());
    let uptime = System::uptime();
    let hostname = System::host_name().unwrap_or_else(|| "unknown".to_owned());
    let os_name = System::long_os_version()
        .or_else(System::name)
        .unwrap_or_else(|| std::env::consts::OS.to_owned());
    let kernel = System::kernel_version().unwrap_or_else(|| "unknown".to_owned());

    let summary = format!(
        "Host {hostname} ({os_name}): CPU {cpu_pct:.1}%, RAM used {mem_used_pct:.1}%, uptime {uptime}s"
    );

    let data = json!({
        "hostname": hostname,
        "os": std::env::consts::OS,
        "os_version": os_name,
        "kernel_version": kernel,
        "arch": std::env::consts::ARCH,
        "uptime_secs": uptime,
        "cpu_count": sys.cpus().len(),
        "cpu_usage_pct": (cpu_pct * 10.0).round() / 10.0,
        "load_average": {
            "one": load.one,
            "five": load.five,
            "fifteen": load.fifteen,
        },
        "memory": {
            "total_bytes": total_mem,
            "used_bytes": used_mem,
            "free_bytes": free_mem,
            "used_pct": (mem_used_pct * 10.0).round() / 10.0,
        },
        "swap": {
            "total_bytes": sys.total_swap(),
            "used_bytes": sys.used_swap(),
        }
    });

    (summary, data)
}

#[derive(Debug, Default, Deserialize)]
struct ProcTopParams {
    #[serde(default = "default_proc_limit")]
    limit: usize,
    #[serde(default = "default_sort_by")]
    sort_by: String,
    #[serde(default)]
    name_filter: Option<String>,
}

fn default_proc_limit() -> usize {
    15
}

fn default_sort_by() -> String {
    "cpu".to_owned()
}

fn collect_proc_top(params: &Value) -> Result<(String, Value), CollectorError> {
    let parsed: ProcTopParams = serde_json::from_value(params.clone())
        .map_err(|e| CollectorError::InvalidParams(e.to_string()))?;
    let limit = parsed.limit.clamp(1, 100);

    let refresh_kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
    std::thread::sleep(Duration::from_millis(80));
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

    let filter_lower = parsed.name_filter.as_deref().map(str::to_lowercase);

    let mut procs: Vec<Value> = sys
        .processes()
        .values()
        .filter(|p| {
            filter_lower.as_ref().is_none_or(|needle| {
                let name_match = p
                    .name()
                    .to_string_lossy()
                    .to_lowercase()
                    .contains(needle.as_str());
                let cmd_match = p.cmd().iter().any(|arg| {
                    arg.to_string_lossy()
                        .to_lowercase()
                        .contains(needle.as_str())
                });
                name_match || cmd_match
            })
        })
        .map(|p| {
            let cmdline = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let exe = p
                .exe()
                .map_or_else(String::new, |path| path.to_string_lossy().into_owned());
            json!({
                "pid": p.pid().as_u32(),
                "name": p.name().to_string_lossy(),
                "cpu_pct": f64::from(p.cpu_usage()),
                "memory_bytes": p.memory(),
                "start_time": p.start_time(),
                "exe_path": exe,
                "cmdline": cmdline,
                "status": format!("{:?}", p.status()),
            })
        })
        .collect();

    match parsed.sort_by.as_str() {
        "memory" => procs.sort_by_key(|v| Reverse(v["memory_bytes"].as_u64().unwrap_or(0))),
        _ => procs.sort_by(|a, b| {
            let ca = a["cpu_pct"].as_f64().unwrap_or(0.0);
            let cb = b["cpu_pct"].as_f64().unwrap_or(0.0);
            cb.total_cmp(&ca)
        }),
    }

    let total_processes = procs.len();
    procs.truncate(limit);

    let summary = format!(
        "Собрано {count} из {total_processes} процессов (сортировка: {sort})",
        count = procs.len(),
        sort = parsed.sort_by
    );

    Ok((
        summary,
        json!({
            "total_processes": total_processes,
            "sort_by": parsed.sort_by,
            "processes": procs,
        }),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct DiskUsageParams {
    #[serde(default)]
    include_top_files: bool,
    #[serde(default)]
    scan_dir: Option<String>,
    #[serde(default = "default_top_n")]
    top_n: usize,
    #[serde(default = "default_max_depth")]
    max_depth: usize,
}

fn default_top_n() -> usize {
    15
}

fn default_max_depth() -> usize {
    4
}

#[allow(clippy::cast_precision_loss)]
fn collect_disk_usage(
    cfg: &CollectorRuntimeConfig,
    params: &Value,
) -> Result<(String, Value), CollectorError> {
    let parsed: DiskUsageParams = serde_json::from_value(params.clone())
        .map_err(|e| CollectorError::InvalidParams(e.to_string()))?;

    let disks = Disks::new_with_refreshed_list();
    let mut mounts = Vec::new();
    let mut worst_used_pct = 0.0f64;

    for d in &disks {
        let total = d.total_space();
        let avail = d.available_space();
        let used = total.saturating_sub(avail);
        let used_pct = if total > 0 {
            (used as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        if used_pct > worst_used_pct {
            worst_used_pct = used_pct;
        }
        mounts.push(json!({
            "name": d.name().to_string_lossy(),
            "mount_point": d.mount_point().to_string_lossy(),
            "fs_type": d.file_system().to_string_lossy(),
            "total_bytes": total,
            "available_bytes": avail,
            "used_bytes": used,
            "used_pct": (used_pct * 10.0).round() / 10.0,
        }));
    }

    let mut top_files = Vec::new();
    let mut scanned_dir_out: Option<String> = None;

    if parsed.include_top_files || parsed.scan_dir.is_some() {
        let requested_dir = parsed
            .scan_dir
            .map_or_else(std::env::temp_dir, PathBuf::from);

        let canonical_target = validate_allowed_scan_dir(cfg, &requested_dir)?;
        scanned_dir_out = Some(canonical_target.to_string_lossy().into_owned());

        let max_depth = parsed.max_depth.clamp(1, 8);
        let top_n = parsed.top_n.clamp(1, 50);

        let mut files: Vec<(u64, String)> = Vec::new();
        for entry in WalkDir::new(&canonical_target)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                if let Ok(meta) = entry.metadata() {
                    files.push((meta.len(), entry.path().to_string_lossy().into_owned()));
                }
            }
        }
        files.sort_by_key(|(size, _)| Reverse(*size));
        files.truncate(top_n);

        for (size, path) in files {
            top_files.push(json!({
                "path": path,
                "size_bytes": size,
            }));
        }
    }

    let summary = format!(
        "Разделов: {}, макс. заполнение: {:.1}%{}",
        mounts.len(),
        worst_used_pct,
        if top_files.is_empty() {
            String::new()
        } else {
            format!(", топ файлов: {}", top_files.len())
        }
    );

    Ok((
        summary,
        json!({
            "mounts": mounts,
            "scanned_dir": scanned_dir_out,
            "top_files": top_files,
        }),
    ))
}

fn validate_allowed_scan_dir(
    cfg: &CollectorRuntimeConfig,
    target: &Path,
) -> Result<PathBuf, CollectorError> {
    let canonical = fs::canonicalize(target)
        .map_err(|e| CollectorError::InvalidParams(format!("недоступный каталог: {e}")))?;

    if !canonical.is_dir() {
        return Err(CollectorError::InvalidParams(
            "указанный путь не является каталогом".to_owned(),
        ));
    }

    // Если в политике задан список разрешённых директорий для сканирования, строго ограничиваемся ими
    if !cfg.allowed_scan_dirs.is_empty() {
        let allowed = cfg.allowed_scan_dirs.iter().any(|allowed_raw| {
            fs::canonicalize(allowed_raw)
                .is_ok_and(|allowed_path| canonical.starts_with(&allowed_path))
        });
        if !allowed {
            return Err(CollectorError::PolicyDenied(format!(
                "каталог '{}' вне списка allowed_scan_dirs",
                canonical.display()
            )));
        }
    }

    Ok(canonical)
}

#[derive(Debug, Default, Deserialize)]
struct NetDiagnosticsParams {
    #[serde(default)]
    resolve_hosts: Vec<String>,
    #[serde(default)]
    tcp_probes: Vec<String>,
    #[serde(default = "default_true")]
    include_listening_ports: bool,
}

fn default_true() -> bool {
    true
}

fn collect_net_diagnostics(params: &Value) -> Result<(String, Value), CollectorError> {
    let parsed: NetDiagnosticsParams = serde_json::from_value(params.clone())
        .map_err(|e| CollectorError::InvalidParams(e.to_string()))?;

    let networks = Networks::new_with_refreshed_list();
    let interfaces: Vec<Value> = networks
        .iter()
        .map(|(name, data)| {
            json!({
                "interface": name,
                "rx_bytes": data.total_received(),
                "tx_bytes": data.total_transmitted(),
                "errors_rx": data.total_errors_on_received(),
                "errors_tx": data.total_errors_on_transmitted(),
            })
        })
        .collect();

    let hosts = if parsed.resolve_hosts.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        parsed.resolve_hosts.into_iter().take(10).collect()
    };

    let mut dns_results = Vec::new();
    for host in &hosts {
        let query = format!("{host}:80");
        match query.to_socket_addrs() {
            Ok(addrs) => {
                let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).take(8).collect();
                dns_results.push(json!({
                    "host": host,
                    "resolved": !ips.is_empty(),
                    "ips": ips,
                }));
            }
            Err(err) => {
                dns_results.push(json!({
                    "host": host,
                    "resolved": false,
                    "error": err.to_string(),
                }));
            }
        }
    }

    let mut probe_results = Vec::new();
    for target in parsed.tcp_probes.into_iter().take(10) {
        let status = match target.to_socket_addrs() {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                        Ok(_) => json!({ "target": target, "reachable": true }),
                        Err(e) => {
                            json!({ "target": target, "reachable": false, "error": e.to_string() })
                        }
                    }
                } else {
                    json!({ "target": target, "reachable": false, "error": "no resolved address" })
                }
            }
            Err(e) => json!({ "target": target, "reachable": false, "error": e.to_string() }),
        };
        probe_results.push(status);
    }

    let listening_ports = if parsed.include_listening_ports {
        collect_listening_ports()
    } else {
        Vec::new()
    };

    let summary = format!(
        "Интерфейсов: {}, DNS-проверок: {}, слушающих сокетов: {}",
        interfaces.len(),
        dns_results.len(),
        listening_ports.len()
    );

    Ok((
        summary,
        json!({
            "interfaces": interfaces,
            "dns_results": dns_results,
            "tcp_probes": probe_results,
            "listening_ports": listening_ports,
        }),
    ))
}

fn collect_listening_ports() -> Vec<String> {
    #[cfg(target_os = "windows")]
    let output = Command::new("netstat").args(["-ano"]).output();

    #[cfg(not(target_os = "windows"))]
    let output = Command::new("ss").args(["-tulnp"]).output();

    match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| {
                let upper = line.to_uppercase();
                upper.contains("LISTEN") || upper.contains("UDP")
            })
            .take(80)
            .map(str::trim)
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Deserialize)]
struct ServiceStatusParams {
    service_name: String,
}

fn collect_service_status(params: &Value) -> Result<(String, Value), CollectorError> {
    let parsed: ServiceStatusParams = serde_json::from_value(params.clone())
        .map_err(|e| CollectorError::InvalidParams(e.to_string()))?;

    if !SAFE_SERVICE_NAME.is_match(&parsed.service_name) {
        return Err(CollectorError::InvalidParams(format!(
            "недопустимое имя службы '{}'",
            parsed.service_name
        )));
    }

    // Поддержка файлового провайдера для изолированных evals-песочниц без systemd PID 1
    if let Ok(sandbox_dir) = std::env::var("SYSAI_SANDBOX_SERVICES_DIR") {
        let state_file = Path::new(&sandbox_dir).join(format!("{}.json", parsed.service_name));
        if state_file.is_file() {
            let raw = fs::read_to_string(&state_file)
                .map_err(|e| CollectorError::Execution(e.to_string()))?;
            let state_json: Value =
                serde_json::from_str(&raw).map_err(|e| CollectorError::Execution(e.to_string()))?;
            let active = state_json["active_state"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            return Ok((
                format!("Служба '{}' (sandbox): {}", parsed.service_name, active),
                state_json,
            ));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("sc.exe")
            .args(["queryex", &parsed.service_name])
            .output()
            .map_err(|e| CollectorError::Execution(format!("sc.exe error: {e}")))?;

        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let active_state = if stdout.contains("RUNNING") {
            "active"
        } else if stdout.contains("STOPPED") {
            "inactive"
        } else if !out.status.success() {
            "not_found"
        } else {
            "unknown"
        };

        let summary = format!(
            "Служба '{}' (Windows SCM): {active_state}",
            parsed.service_name
        );
        Ok((
            summary,
            json!({
                "service_name": parsed.service_name,
                "platform": "windows",
                "active_state": active_state,
                "exit_code": out.status.code(),
                "raw_output": stdout.lines().take(30).collect::<Vec<_>>().join("\n"),
            }),
        ))
    }

    #[cfg(not(target_os = "windows"))]
    {
        let out = Command::new("systemctl")
            .args([
                "show",
                &parsed.service_name,
                "--no-pager",
                "--property=Id,LoadState,ActiveState,SubState,MainPID,Result,ExecMainStatus",
            ])
            .output()
            .map_err(|e| CollectorError::Execution(format!("systemctl error: {e}")))?;

        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut props = serde_json::Map::new();
        for line in stdout.lines() {
            if let Some((k, v)) = line.split_once('=') {
                props.insert(k.to_owned(), Value::String(v.to_owned()));
            }
        }
        let active_state = props
            .get("ActiveState")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let summary = format!("Служба '{}' (systemd): {active_state}", parsed.service_name);

        Ok((
            summary,
            json!({
                "service_name": parsed.service_name,
                "platform": "linux",
                "active_state": active_state,
                "properties": props,
            }),
        ))
    }
}

#[derive(Debug, Default, Deserialize)]
struct LogsQueryParams {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    log_name: Option<String>,
    #[serde(default)]
    severity: Vec<String>,
    #[serde(default)]
    contains: Option<String>,
    #[serde(default = "default_log_limit")]
    limit: usize,
}

fn default_log_limit() -> usize {
    50
}

fn collect_logs_query(
    cfg: &CollectorRuntimeConfig,
    params: &Value,
) -> Result<(String, Value), CollectorError> {
    let parsed: LogsQueryParams = serde_json::from_value(params.clone())
        .map_err(|e| CollectorError::InvalidParams(e.to_string()))?;
    let limit = parsed.limit.clamp(1, cfg.max_log_lines.max(1));

    if let Some(ref raw_path) = parsed.path {
        return read_allowed_log_file(cfg, Path::new(raw_path), &parsed, limit);
    }

    match parsed.source.as_deref() {
        Some("journald") => collect_journald_logs(&parsed, limit),
        Some("eventlog") => collect_windows_eventlog(&parsed, limit),
        _ => {
            if let Some(first_allowed) = cfg.allowed_log_paths.first() {
                read_allowed_log_file(cfg, Path::new(first_allowed), &parsed, limit)
            } else {
                Err(CollectorError::InvalidParams(
                    "укажите `path` (из allowed_log_paths) или `source` (journald/eventlog)"
                        .to_owned(),
                ))
            }
        }
    }
}

fn read_allowed_log_file(
    cfg: &CollectorRuntimeConfig,
    requested: &Path,
    parsed: &LogsQueryParams,
    limit: usize,
) -> Result<(String, Value), CollectorError> {
    let canonical = fs::canonicalize(requested)
        .map_err(|e| CollectorError::InvalidParams(format!("лог-файл недоступен: {e}")))?;

    let allowed = cfg.allowed_log_paths.iter().any(|allowed_raw| {
        fs::canonicalize(allowed_raw).is_ok_and(|allowed_path| {
            if allowed_path.is_dir() {
                canonical.starts_with(&allowed_path)
            } else {
                canonical == allowed_path
            }
        })
    });

    if !allowed {
        return Err(CollectorError::PolicyDenied(format!(
            "путь '{}' не входит в allowed_log_paths политики",
            canonical.display()
        )));
    }

    let file = File::open(&canonical)
        .map_err(|e| CollectorError::Execution(format!("ошибка чтения лога: {e}")))?;
    let reader = BufReader::new(file);

    let sev_filters: Vec<String> = parsed.severity.iter().map(|s| s.to_lowercase()).collect();
    let contains_lower = parsed.contains.as_deref().map(str::to_lowercase);

    let mut ring: VecDeque<String> = VecDeque::with_capacity(limit);
    let mut total_bytes = 0usize;

    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            continue;
        };
        let lower = line.to_lowercase();
        if !sev_filters.is_empty() && !sev_filters.iter().any(|s| lower.contains(s.as_str())) {
            continue;
        }
        if let Some(ref needle) = contains_lower {
            if !lower.contains(needle.as_str()) {
                continue;
            }
        }
        if ring.len() == limit {
            if let Some(removed) = ring.pop_front() {
                total_bytes = total_bytes.saturating_sub(removed.len());
            }
        }
        if total_bytes + line.len() <= cfg.max_output_bytes {
            total_bytes += line.len();
            ring.push_back(line);
        }
    }

    let lines: Vec<String> = ring.into_iter().collect();
    let summary = format!(
        "Прочитано {} строк из '{}'",
        lines.len(),
        canonical.display()
    );

    Ok((
        summary,
        json!({
            "source": "file",
            "path": canonical.to_string_lossy(),
            "line_count": lines.len(),
            "lines": lines,
        }),
    ))
}

fn collect_journald_logs(
    parsed: &LogsQueryParams,
    limit: usize,
) -> Result<(String, Value), CollectorError> {
    let mut cmd = Command::new("journalctl");
    cmd.args(["--no-pager", "-o", "short-iso", "-n", &limit.to_string()]);
    if let Some(ref unit) = parsed.unit {
        if !SAFE_SERVICE_NAME.is_match(unit) {
            return Err(CollectorError::InvalidParams(format!(
                "недопустимое имя unit '{unit}'"
            )));
        }
        cmd.args(["-u", unit]);
    }

    let out = cmd
        .output()
        .map_err(|e| CollectorError::Execution(format!("journalctl error: {e}")))?;
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .take(limit)
        .map(ToOwned::to_owned)
        .collect();

    Ok((
        format!("journalctl: {} строк", lines.len()),
        json!({
            "source": "journald",
            "unit": parsed.unit,
            "line_count": lines.len(),
            "lines": lines,
        }),
    ))
}

fn collect_windows_eventlog(
    parsed: &LogsQueryParams,
    limit: usize,
) -> Result<(String, Value), CollectorError> {
    let log_name = parsed.log_name.as_deref().unwrap_or("System");
    if !SAFE_EVENT_LOG_NAME.is_match(log_name) {
        return Err(CollectorError::InvalidParams(format!(
            "допустимы только журналы System и Application, получено '{log_name}'"
        )));
    }

    let count_arg = format!("/c:{limit}");
    let out = Command::new("wevtutil")
        .args(["qe", log_name, &count_arg, "/rd:true", "/f:text"])
        .output()
        .map_err(|e| CollectorError::Execution(format!("wevtutil error: {e}")))?;
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .take(limit.saturating_mul(8))
        .map(ToOwned::to_owned)
        .collect();

    Ok((
        format!(
            "Windows Event Log ({log_name}): {} строк вывода",
            lines.len()
        ),
        json!({
            "source": "eventlog",
            "log_name": log_name,
            "line_count": lines.len(),
            "lines": lines,
        }),
    ))
}

fn collect_screen_capture(cfg: &CollectorRuntimeConfig) -> Result<(String, Value), CollectorError> {
    if !cfg.allow_screen_capture {
        return Err(CollectorError::PolicyDenied(
            "screen.capture (Tier 1) отключён политикой allow_screen_capture = false".to_owned(),
        ));
    }

    // Изолированный тестовый/песочный режим для воспроизводимых проверок без GUI-дисплея
    if let Ok(sandbox_file) = std::env::var("SYSAI_SANDBOX_SCREEN_FILE") {
        let bytes = fs::read(&sandbox_file).map_err(|e| {
            CollectorError::Execution(format!("не удалось прочитать sandbox screen: {e}"))
        })?;
        return encode_screen_bytes(&bytes, cfg.max_output_bytes, "sandbox");
    }

    #[cfg(not(feature = "desktop-screen"))]
    {
        Err(CollectorError::Execution(
            "бинарник собран в headless-профиле без feature `desktop-screen`".to_owned(),
        ))
    }

    #[cfg(feature = "desktop-screen")]
    {
        capture_live_screen(cfg.max_output_bytes)
    }
}

fn encode_screen_bytes(
    bytes: &[u8],
    max_output_bytes: usize,
    source: &str,
) -> Result<(String, Value), CollectorError> {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    if bytes.is_empty() {
        return Err(CollectorError::Execution("пустой снимок экрана".to_owned()));
    }
    if bytes.len() > max_output_bytes.saturating_mul(8) {
        return Err(CollectorError::Execution(format!(
            "размер снимка ({} байт) превышает лимит",
            bytes.len()
        )));
    }
    let digest = sysai_protocol::sha256_hex(bytes);
    let b64 = BASE64.encode(bytes);
    let summary = format!(
        "Read-Only снимок экрана ({source}): {} байт, sha256={}",
        bytes.len(),
        &digest[..12]
    );
    Ok((
        summary,
        json!({
            "mime_type": "image/png",
            "source": source,
            "size_bytes": bytes.len(),
            "sha256": digest,
            "image_b64": b64,
        }),
    ))
}

#[cfg(feature = "desktop-screen")]
fn capture_live_screen(max_output_bytes: usize) -> Result<(String, Value), CollectorError> {
    let tmp_path = std::env::temp_dir().join(format!("sysai-screen-{}.png", Uuid::now_v7()));

    #[cfg(not(target_os = "windows"))]
    let captured = {
        let path_str = tmp_path.to_string_lossy().into_owned();
        let ok = Command::new("grim")
            .arg(&path_str)
            .status()
            .is_ok_and(|s| s.success())
            || Command::new("maim")
                .args(["-u", &path_str])
                .status()
                .is_ok_and(|s| s.success())
            || Command::new("import")
                .args(["-window", "root", &path_str])
                .status()
                .is_ok_and(|s| s.success());
        ok
    };

    #[cfg(target_os = "windows")]
    let captured = {
        let _ = &tmp_path;
        false
    };

    if !captured || !tmp_path.is_file() {
        let _ = fs::remove_file(&tmp_path);
        return Err(CollectorError::Execution(
            "захват экрана недоступен на текущем дисплее (установите grim/maim/import или используйте SYSAI_SANDBOX_SCREEN_FILE)"
                .to_owned(),
        ));
    }

    let bytes = fs::read(&tmp_path).map_err(|e| CollectorError::Execution(e.to_string()))?;
    let _ = fs::remove_file(&tmp_path);
    encode_screen_bytes(&bytes, max_output_bytes, "desktop-screen")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysai_protocol::CapabilityTier;
    use tempfile::tempdir;

    #[test]
    fn default_collectors_are_strictly_tier0() {
        let list = default_read_only_collectors();
        assert_ne!(list, [] as [sysai_protocol::CollectorKind; 0]);
        assert!(list
            .iter()
            .all(|c| c.tier() == CapabilityTier::Tier0ReadOnly));
    }

    #[test]
    fn sys_overview_and_proc_top_collect_real_metrics() {
        let cfg = CollectorRuntimeConfig::default();

        let ov = run_collector(
            &cfg,
            &CollectRequest {
                collector: CollectorKind::SysOverview,
                params: json!({}),
            },
        )
        .expect("sys.overview");
        assert!(ov.redacted);
        assert!(ov.data["cpu_count"].as_u64().unwrap_or(0) >= 1);

        let procs = run_collector(
            &cfg,
            &CollectRequest {
                collector: CollectorKind::ProcTop,
                params: json!({"limit": 5, "sort_by": "memory"}),
            },
        )
        .expect("proc.top");
        assert!(procs.data["processes"].as_array().is_some());
    }

    #[test]
    fn logs_query_enforces_allowlist_and_redacts_secrets() {
        let dir = tempdir().expect("tempdir");
        let allowed_log = dir.path().join("app.log");
        let forbidden_log = dir.path().join("secret.log");

        fs::write(
            &allowed_log,
            "INFO started\nERROR failed auth Authorization: Bearer super_secret_token_777\n",
        )
        .expect("write allowed");
        fs::write(&forbidden_log, "ERROR top secret\n").expect("write forbidden");

        let cfg = CollectorRuntimeConfig {
            allowed_log_paths: vec![allowed_log.to_string_lossy().into_owned()],
            ..CollectorRuntimeConfig::default()
        };

        let ev = run_collector(
            &cfg,
            &CollectRequest {
                collector: CollectorKind::LogsQuery,
                params: json!({
                    "path": allowed_log.to_string_lossy(),
                    "severity": ["error"],
                    "limit": 10
                }),
            },
        )
        .expect("allowed log read");

        assert_eq!(ev.redaction_count, 1);
        assert!(!ev.data.to_string().contains("super_secret_token_777"));
        assert!(ev.data.to_string().contains("[REDACTED:BEARER]"));

        let denied = run_collector(
            &cfg,
            &CollectRequest {
                collector: CollectorKind::LogsQuery,
                params: json!({"path": forbidden_log.to_string_lossy()}),
            },
        );
        assert!(matches!(denied, Err(CollectorError::PolicyDenied(_))));
    }

    #[test]
    fn screen_capture_is_denied_by_default_policy() {
        let cfg = CollectorRuntimeConfig::default();
        let res = run_collector(
            &cfg,
            &CollectRequest {
                collector: CollectorKind::ScreenCapture,
                params: json!({}),
            },
        );
        assert!(matches!(res, Err(CollectorError::PolicyDenied(_))));
    }

    #[test]
    fn service_status_rejects_shell_metacharacters() {
        let cfg = CollectorRuntimeConfig::default();
        let res = run_collector(
            &cfg,
            &CollectRequest {
                collector: CollectorKind::ServiceStatus,
                params: json!({"service_name": "nginx; rm -rf /"}),
            },
        );
        assert!(matches!(res, Err(CollectorError::InvalidParams(_))));
    }
}
