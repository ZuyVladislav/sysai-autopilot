//! Точка входа единого бинарника `sysai-agent` (каркас PR #1; полный сервер в PR #2/#3).

use clap::{Parser, Subcommand};
use sysai_collectors::default_read_only_collectors;
use sysai_protocol::{AgentInfo, PolicyMode, PROTOCOL_VERSION};

#[derive(Debug, Parser)]
#[command(
    name = "sysai-agent",
    version,
    about = "SysAI v2 Read-Only First endpoint agent"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Вывести метаданные агента и доступные возможности в JSON.
    Info {
        #[arg(long, default_value = "local-node")]
        host_id: String,
    },
}

fn build_agent_info(host_id: String) -> AgentInfo {
    AgentInfo {
        protocol_version: PROTOCOL_VERSION.to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        host_id,
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        policy_mode: PolicyMode::ReadOnly,
        enabled_collectors: default_read_only_collectors(),
        allowed_actions: Vec::new(),
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Info { host_id } => {
            let info = build_agent_info(host_id);
            let out = serde_json::to_string_pretty(&info).expect("serialize agent info");
            println!("{out}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_agent_starts_in_read_only_mode() {
        let info = build_agent_info("test-host".to_owned());
        assert_eq!(info.policy_mode, PolicyMode::ReadOnly);
        assert!(info.allowed_actions.is_empty());
        assert_eq!(info.protocol_version, PROTOCOL_VERSION);
    }
}
