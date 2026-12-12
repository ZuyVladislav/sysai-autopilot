"""Фабрика сборки `RemoteSessionOrchestrator` из `BrainConfig` (для `bot serve`, CLI и MCP)."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sysai_brain.approval import load_private_key, public_key_b64
from sysai_brain.config import BrainConfig
from sysai_brain.remote_gui.audit import RemoteAuditLog
from sysai_brain.remote_gui.backend import (
    LocalCliRemoteGuiBackend,
    MockRemoteGuiBackend,
    MockRemoteMachineState,
    RemoteGuiBackend,
)
from sysai_brain.remote_gui.orchestrator import (
    DeterministicRemoteAnalyzer,
    RemoteScreenAnalyzer,
    RemoteSessionOrchestrator,
    build_remote_analyzer,
)
from sysai_brain.remote_gui.policy import RemotePolicyConfig, RemotePolicyGate
from sysai_brain.runbooks import RunbookRegistry


def _resolve_analyzer(cfg: BrainConfig) -> RemoteScreenAnalyzer:
    if (
        cfg.vision.enabled
        and cfg.vision.mode == "vlm"
        and cfg.llm.provider == "openai_compat"
        and os.environ.get(cfg.llm.api_key_env, "").strip()
    ):
        return build_remote_analyzer(
            provider="openai_compat",
            base_url=cfg.llm.base_url,
            api_key_env=cfg.llm.api_key_env,
            model=cfg.llm.model,
        )
    return DeterministicRemoteAnalyzer()


def build_remote_orchestrator(
    cfg: BrainConfig,
    *,
    private_key: Ed25519PrivateKey | None = None,
    backend: RemoteGuiBackend | None = None,
    use_mock: bool = False,
    mock_state: MockRemoteMachineState | None = None,
    read_only_ephemeral_key: bool = False,
) -> RemoteSessionOrchestrator:
    """Собирает полный `RemoteSessionOrchestrator` с Ed25519 Policy-Gate, AuditLog и Runbooks.

    Если `read_only_ephemeral_key=True` (например, для MCP или CLI `--mock` без файла ключа),
    создаётся эфемерный ключ с пустым списком `allowed_approvers`, что физически исключает подпись.
    """
    if private_key is not None:
        priv = private_key
        approvers = list(cfg.approval.allowed_approvers)
    elif read_only_ephemeral_key or not cfg.approval.private_key_path.is_file():
        if not read_only_ephemeral_key:
            raise FileNotFoundError(
                f"Не найден приватный Ed25519 ключ '{cfg.approval.private_key_path}'. "
                "Сгенерируйте его командой `sysai keygen`."
            )
        priv = Ed25519PrivateKey.generate()
        approvers = []
    else:
        priv = load_private_key(cfg.approval.private_key_path)
        approvers = list(cfg.approval.allowed_approvers)

    # Добавляем telegram:<uid> из allowed_user_ids, чтобы HITL-кнопки в Telegram работали из коробки
    if not read_only_ephemeral_key:
        for uid in cfg.telegram.allowed_user_ids:
            tg_actor = f"telegram:{uid}"
            if tg_actor not in approvers:
                approvers.append(tg_actor)

    pub_b64 = public_key_b64(priv)
    gate = RemotePolicyGate(
        RemotePolicyConfig(
            approver_public_keys={cfg.approval.key_id: pub_b64},
            max_token_ttl_secs=cfg.brain.approval_ttl_secs,
            allow_uac_handling=cfg.remote_gui.allow_uac_handling,
            allow_safe_reboot=cfg.remote_gui.allow_safe_reboot,
            replay_db_path=cfg.remote_gui.replay_db_path,
        )
    )
    audit_log = RemoteAuditLog(cfg.remote_gui.audit_log_path)
    runbooks = RunbookRegistry.load_dir(cfg.brain.runbooks_dir)

    resolved_backend: RemoteGuiBackend
    if backend is not None:
        resolved_backend = backend
    elif use_mock:
        resolved_backend = MockRemoteGuiBackend(machine_state=mock_state)
    else:
        resolved_backend = LocalCliRemoteGuiBackend()

    return RemoteSessionOrchestrator(
        backend=resolved_backend,
        policy_gate=gate,
        audit_log=audit_log,
        private_key=priv,
        key_id=cfg.approval.key_id,
        allowed_approvers=approvers,
        analyzer=_resolve_analyzer(cfg),
        runbooks=runbooks,
        approval_ttl_secs=cfg.brain.approval_ttl_secs,
        session_timeout_secs=cfg.remote_gui.session_timeout_secs,
    )
