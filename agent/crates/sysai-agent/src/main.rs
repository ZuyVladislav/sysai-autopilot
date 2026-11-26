//! Точка входа единого бинарника `sysai-agent`.

mod server;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use sysai_audit::verify_file;
use sysai_policy::AgentPolicyConfig;

use crate::server::{serve_http, serve_stdio, AgentState};

#[derive(Debug, Parser)]
#[command(
    name = "sysai-agent",
    version,
    about = "SysAI v2 Read-Only First endpoint agent"
)]
struct Cli {
    /// Путь к файлу политики `policy.toml` (если не указан, используется безопасный read-only профиль).
    #[arg(long, global = true)]
    policy: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Вывести метаданные агента и доступные возможности в JSON.
    Info {
        #[arg(long)]
        host_id: Option<String>,
    },
    /// Запустить JSON-RPC 2.0 сервер поверх stdin/stdout (локальный режим / evals).
    ServeStdio,
    /// Запустить HTTP JSON-RPC 2.0 сервер с Bearer-авторизацией.
    ServeHttp {
        /// Переопределить адрес прослушивания (например, 127.0.0.1:7443).
        #[arg(long)]
        listen: Option<SocketAddr>,
    },
    /// Проверка целостности hash-chain журнала аудита.
    AuditVerify {
        #[arg(long)]
        log: PathBuf,
    },
}

fn load_policy(path: Option<&PathBuf>) -> Result<AgentPolicyConfig, String> {
    match path {
        Some(p) => AgentPolicyConfig::from_file(p).map_err(|e| e.to_string()),
        None => Ok(AgentPolicyConfig::default()),
    }
}

fn cmd_info(policy_path: Option<&PathBuf>, host_id: Option<String>) -> Result<(), String> {
    let mut policy = load_policy(policy_path)?;
    if let Some(id) = host_id {
        policy.host_id = id;
    }
    let state = AgentState::from_policy(policy, None).map_err(|e| e.to_string())?;
    let out = serde_json::to_string_pretty(&state.agent_info()).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn cmd_serve_stdio(policy_path: Option<&PathBuf>) -> Result<(), String> {
    let policy = load_policy(policy_path)?;
    let state = AgentState::from_policy(policy, None).map_err(|e| e.to_string())?;
    serve_stdio(&state).map_err(|e| format!("ошибка stdio-сервера: {e}"))
}

fn cmd_serve_http(policy_path: Option<&PathBuf>, listen: Option<SocketAddr>) -> Result<(), String> {
    let policy = load_policy(policy_path)?;
    let addr: SocketAddr = match listen {
        Some(a) => a,
        None => policy
            .transport
            .listen_addr
            .parse()
            .map_err(|e| format!("некорректный listen_addr: {e}"))?,
    };
    let token = std::env::var(&policy.transport.bearer_token_env)
        .ok()
        .filter(|t| !t.trim().is_empty());
    if token.is_none() {
        return Err(format!(
            "ошибка безопасности (fail-closed): задайте непустую переменную окружения {}",
            policy.transport.bearer_token_env
        ));
    }
    let state = Arc::new(AgentState::from_policy(policy, token).map_err(|e| e.to_string())?);
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(serve_http(state, addr))
        .map_err(|e| format!("ошибка HTTP-сервера: {e}"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Info { host_id } => cmd_info(cli.policy.as_ref(), host_id),
        Commands::ServeStdio => cmd_serve_stdio(cli.policy.as_ref()),
        Commands::ServeHttp { listen } => cmd_serve_http(cli.policy.as_ref(), listen),
        Commands::AuditVerify { log } => verify_file(&log)
            .map_err(|e| format!("нарушение целостности аудита: {e}"))
            .and_then(|report| {
                serde_json::to_string_pretty(&report)
                    .map(|s| println!("{s}"))
                    .map_err(|e| e.to_string())
            }),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
