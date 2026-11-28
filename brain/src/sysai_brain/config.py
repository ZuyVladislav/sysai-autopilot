"""Конфигурация `sysai-brain` (загрузка `brain.toml`)."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class BrainCoreConfig(BaseModel):
    db_path: Path = Path("./sysai-brain.db")
    runbooks_dir: Path = Path("./runbooks")
    approval_ttl_secs: int = Field(default=300, ge=30, le=3600)
    max_collect_steps: int = Field(default=8, ge=1, le=32)


class LLMConfig(BaseModel):
    provider: Literal["replay_mock", "openai_compat", "gemini"] = "replay_mock"
    model: str = "deepseek-chat"
    base_url: str = "https://api.deepseek.com/v1"
    api_key_env: str = "DEEPSEEK_API_KEY"
    timeout_secs: int = Field(default=30, ge=3, le=180)


class VisionConfig(BaseModel):
    enabled: bool = False
    mode: Literal["ocr_only", "vlm"] = "ocr_only"


class ApprovalConfig(BaseModel):
    key_id: str = "operator-main"
    private_key_path: Path = Path("./secrets/approver.ed25519.key")
    allowed_approvers: list[str] = Field(default_factory=lambda: ["operator:local"])


class TelegramConfig(BaseModel):
    enabled: bool = False
    bot_token_env: str = "TELEGRAM_BOT_TOKEN"
    allowed_user_ids: list[int] = Field(default_factory=list)


class RemoteGuiConfig(BaseModel):
    enabled: bool = False
    default_provider: Literal["rustdesk", "anydesk", "rudesktop"] = "rustdesk"
    session_timeout_secs: int = Field(default=900, ge=60, le=3600)
    audit_log_path: Path = Path("./sysai-remote-audit.jsonl")
    replay_db_path: Path = Path("./sysai-remote-nonces.jsonl")
    allow_uac_handling: bool = True
    allow_safe_reboot: bool = True


class HostConfig(BaseModel):
    host_id: str
    transport: Literal["stdio", "http"] = "stdio"
    agent_bin: str = "sysai-agent"
    policy_path: Path | None = None
    endpoint: str | None = None
    bearer_token_env: str = "SYSAI_AGENT_TOKEN"
    extra_env: dict[str, str] = Field(default_factory=dict)


class BrainConfig(BaseModel):
    brain: BrainCoreConfig = Field(default_factory=BrainCoreConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    vision: VisionConfig = Field(default_factory=VisionConfig)
    approval: ApprovalConfig = Field(default_factory=ApprovalConfig)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    remote_gui: RemoteGuiConfig = Field(default_factory=RemoteGuiConfig)
    hosts: list[HostConfig] = Field(default_factory=list)

    def get_host(self, host_id: str) -> HostConfig:
        for host in self.hosts:
            if host.host_id == host_id:
                return host
        raise KeyError(f"Хост '{host_id}' не найден в конфигурации brain.toml")

    @classmethod
    def from_file(cls, path: Path) -> BrainConfig:
        raw_bytes = path.read_bytes()
        text = raw_bytes.decode("utf-8-sig")
        parsed = tomllib.loads(text)
        return cls.model_validate(parsed)
