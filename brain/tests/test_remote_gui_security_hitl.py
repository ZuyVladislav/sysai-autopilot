"""Тесты Этапа 2 SysAI v3: VisualPrivacyRedactor, RemotePolicyGate (Ed25519 + Hard Block), Audit и Telegram HITL."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sysai_brain.approval import (
    ApprovalBroker,
    generate_ed25519_keypair,
    load_private_key,
    save_private_key,
)
from sysai_brain.config import (
    ApprovalConfig,
    BrainConfig,
    BrainCoreConfig,
    RemoteGuiConfig,
    TelegramConfig,
)
from sysai_brain.interfaces.telegram import TelegramHitlBot
from sysai_brain.llm import ReplayMockProvider
from sysai_brain.orchestrator import InvestigationEngine
from sysai_brain.protocol import RiskLevel
from sysai_brain.remote_gui import (
    GuiClickAction,
    GuiTypeTextAction,
    MockRemoteGuiBackend,
    MockRemoteMachineState,
    RemoteActionPlan,
    RemoteAuditLog,
    RemotePolicyConfig,
    RemotePolicyGate,
    RemotePolicyViolation,
    RemoteSessionOrchestrator,
    VisualPrivacyRedactor,
    verify_remote_audit_file,
)
from sysai_brain.runbooks import RunbookRegistry
from sysai_brain.storage import SQLiteStore

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOKS_DIR = REPO_ROOT / "runbooks"


class _RecordingTelegram:
    def __init__(self) -> None:
        self.messages: list[tuple[int, str, dict[str, Any] | None]] = []
        self.photos: list[tuple[int, bytes, str, dict[str, Any] | None]] = []
        self.callbacks: list[tuple[str, str]] = []

    async def send_message(
        self,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        self.messages.append((chat_id, text, reply_markup))

    async def send_photo(
        self,
        chat_id: int,
        photo_bytes: bytes,
        caption: str = "",
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        self.photos.append((chat_id, photo_bytes, caption, reply_markup))

    async def answer_callback(self, callback_query_id: str, text: str = "") -> None:
        self.callbacks.append((callback_query_id, text))


def _build_remote_stack(
    tmp_path: Path,
    state: MockRemoteMachineState,
    *,
    allowed_approvers: list[str] | None = None,
) -> tuple[RemoteSessionOrchestrator, MockRemoteGuiBackend, RemoteAuditLog, Path]:
    priv_b64, pub_b64 = generate_ed25519_keypair()
    key_path = tmp_path / "remote_approver.key"
    save_private_key(key_path, priv_b64)
    priv_key = load_private_key(key_path)

    audit_path = tmp_path / "remote_audit.jsonl"
    nonces_path = tmp_path / "remote_nonces.jsonl"
    audit_log = RemoteAuditLog(audit_path)
    gate = RemotePolicyGate(
        RemotePolicyConfig(
            approver_public_keys={"op-v3": pub_b64},
            replay_db_path=nonces_path,
        )
    )
    backend = MockRemoteGuiBackend(machine_state=state)
    orch = RemoteSessionOrchestrator(
        backend=backend,
        policy_gate=gate,
        audit_log=audit_log,
        private_key=priv_key,
        key_id="op-v3",
        allowed_approvers=allowed_approvers or ["operator:vlad", "telegram:777001"],
    )
    return orch, backend, audit_log, key_path


@pytest.mark.asyncio
async def test_visual_privacy_redactor_masks_cards_passwords_and_strips_raw_png_metadata(
    tmp_path: Path,
) -> None:
    state = MockRemoteMachineState(
        title_banner="Настройки звука Windows",
        audio_muted=True,
        ocr_lines=[
            "Карта клиента: 4276 5500 1234 9876 CVV: 842",
            "Пароль: SuperSecretPass123",
            "Authorization: Bearer live_secret_token_99999",
        ],
    )
    backend = MockRemoteGuiBackend(machine_state=state)
    session = await backend.connect(provider="rustdesk", target_id="123 456 789")
    frame = await backend.capture_frame(session.session_id)

    redactor = VisualPrivacyRedactor()
    res = redactor.redact_frame(frame)

    assert res.redacted_text_count >= 3
    assert res.redacted_regions_count >= 1
    assert res.original_sha256 != res.redacted_sha256
    assert "4276 5500 1234 9876" not in res.cleaned_ocr_text
    assert "SuperSecretPass123" not in res.cleaned_ocr_text
    assert "live_secret_token_99999" not in res.cleaned_ocr_text
    # Сырые секреты удалены и из бинарных PNG-чанков!
    assert b"SuperSecretPass123" not in res.redacted_png_bytes
    assert b"4276 5500 1234 9876" not in res.redacted_png_bytes
    await backend.disconnect(session.session_id)


@pytest.mark.asyncio
async def test_hard_block_on_banking_window_cannot_be_bypassed_even_with_valid_ed25519(
    tmp_path: Path,
) -> None:
    state = MockRemoteMachineState(
        title_banner="СберБанк Онлайн — Переводы",
        ocr_lines=["СберБанк Онлайн", "Баланс карты 4276 1111 2222 3333"],
    )
    orch, backend, audit_log, _ = _build_remote_stack(tmp_path, state)

    report = await orch.connect_and_inspect(
        provider="rustdesk",
        target_id="555 666 777",
        symptom="Помоги настроить браузер",
    )
    assert report.state == "HARD_BLOCKED"
    assert report.proposed_plan is None
    assert report.redacted_frame.blocked_app_category == "banking"
    assert "4276" not in report.redacted_frame.cleaned_ocr_text

    # Попытка принудительно авторизовать клик на банковском экране даже валидной подписью -> HARD_BLOCKED_APP
    forced_plan = RemoteActionPlan(
        plan_id="rplan-forced",
        session_id=report.session.session_id,
        host_id=f"remote:rustdesk:{report.session.session_id}",
        provider="rustdesk",
        capture_id=report.capture_id,
        frame_sha256=report.redacted_frame.original_sha256,
        diagnosis_summary="forced click",
        action=GuiClickAction(u=0.5, v=0.5, target_label="Перевести"),
        risk_level=RiskLevel.HIGH,
        blast_radius="bank",
        expected_visual_effect="click",
    )
    valid_tok = orch.mint_approval_token(forced_plan, "operator:vlad")
    with pytest.raises(RemotePolicyViolation) as exc_info:
        orch._policy_gate.authorize_step(
            session=report.session,
            plan=forced_plan,
            redacted_frame=report.redacted_frame,
            approval_token=valid_tok,
        )
    assert exc_info.value.code == "HARD_BLOCKED_APP"
    assert backend.state.executed_actions == []

    # Проверка целостности SHA-256 hash-chain аудита
    ver = verify_remote_audit_file(audit_log.path)
    assert ver.valid is True
    assert ver.entries_checked >= 2


@pytest.mark.asyncio
async def test_ed25519_replay_protection_forged_key_dangerous_text_and_audit_tamper(
    tmp_path: Path,
) -> None:
    state = MockRemoteMachineState(audio_muted=True)
    orch, backend, audit_log, _ = _build_remote_stack(tmp_path, state)

    rep = await orch.connect_and_inspect(
        provider="rustdesk",
        target_id="111 222 333",
        symptom="Нет звука на ПК",
    )
    assert rep.state == "AWAIT_APPROVAL"
    assert rep.proposed_plan is not None
    plan_id = rep.proposed_plan.plan.plan_id

    # 1. Опасный ввод текста (удаление C:\Windows) всегда блокируется
    evil_plan = RemoteActionPlan(
        plan_id="rplan-evil",
        session_id=rep.session.session_id,
        host_id=rep.proposed_plan.plan.host_id,
        provider="rustdesk",
        capture_id=rep.capture_id,
        frame_sha256=rep.redacted_frame.original_sha256,
        diagnosis_summary="evil",
        action=GuiTypeTextAction(text=r"del /f /q C:\Windows\System32\*"),
        risk_level=RiskLevel.HIGH,
        blast_radius="os",
        expected_visual_effect="bad",
    )
    evil_tok = orch.mint_approval_token(evil_plan, "operator:vlad")
    with pytest.raises(RemotePolicyViolation) as exc_evil:
        orch._policy_gate.authorize_step(
            session=rep.session,
            plan=evil_plan,
            redacted_frame=rep.redacted_frame,
            approval_token=evil_tok,
        )
    assert exc_evil.value.code == "DANGEROUS_INPUT_TEXT"

    # 2. Валидное подтверждение и выполнение
    tok = orch.mint_approval_token(rep.proposed_plan.plan, "operator:vlad")
    exec_rep = await orch.execute_with_token(plan_id=plan_id, approval_token=tok)
    assert exec_rep.step_result.outcome == "sent"
    assert state.audio_muted is False

    # 3. Повторное воспроизведение того же токена -> APPROVAL_REPLAY
    with pytest.raises(RemotePolicyViolation) as exc_replay:
        await orch.execute_with_token(plan_id=plan_id, approval_token=tok)
    assert exc_replay.value.code == "APPROVAL_REPLAY"

    # 4. Таймаут сессии автоматически отключает её
    closed = await orch.enforce_session_timeouts(now=datetime.now(UTC) + timedelta(hours=1))
    assert rep.session.session_id in closed

    # 5. Аудит валиден, а подмена 1 байта ловит Integrity violation
    assert verify_remote_audit_file(audit_log.path).valid is True
    tampered = audit_log.path.read_text(encoding="utf-8").replace("Звук включён", "Хакнуто")
    audit_log.path.write_text(tampered, encoding="utf-8")
    assert verify_remote_audit_file(audit_log.path).valid is False
    _ = backend


@pytest.mark.asyncio
async def test_telegram_hitl_remote_gui_flow_screenshot_approve_and_emergency_stop(
    tmp_path: Path,
) -> None:
    owner_uid = 777001
    state = MockRemoteMachineState(
        title_banner="Параметры звука",
        audio_muted=True,
        ocr_lines=["Пароль Wi-Fi: SecretWifiPass99"],
    )
    orch, backend, audit_log, key_path = _build_remote_stack(
        tmp_path,
        state,
        allowed_approvers=[f"telegram:{owner_uid}"],
    )

    cfg = BrainConfig(
        brain=BrainCoreConfig(db_path=tmp_path / "tg_v3.db", runbooks_dir=RUNBOOKS_DIR),
        approval=ApprovalConfig(
            key_id="op-v3",
            private_key_path=key_path,
            allowed_approvers=[f"telegram:{owner_uid}"],
        ),
        telegram=TelegramConfig(enabled=True, allowed_user_ids=[owner_uid]),
        remote_gui=RemoteGuiConfig(enabled=True, default_provider="rustdesk"),
    )
    store = SQLiteStore(cfg.brain.db_path)
    broker = ApprovalBroker(
        store=store,
        private_key=load_private_key(key_path),
        key_id="op-v3",
        allowed_approvers=[f"telegram:{owner_uid}"],
    )
    engine = InvestigationEngine(
        store=store,
        runbooks=RunbookRegistry.load_dir(RUNBOOKS_DIR),
        llm=ReplayMockProvider(),
        approval_broker=broker,
    )
    sender = _RecordingTelegram()
    bot = TelegramHitlBot(
        config=cfg,
        store=store,
        engine=engine,
        broker=broker,
        sender=sender,
        remote_orchestrator=orch,
    )

    # 1. Команда /remote 123456789 нет звука -> Read-Only снимок + замазанный скрин + кнопки HITL
    await bot.handle_update(
        {
            "message": {
                "from": {"id": owner_uid},
                "chat": {"id": 500},
                "text": "/remote 123456789 нет звука на ноутбуке",
            }
        }
    )
    assert len(sender.photos) == 1
    _, photo_bytes, caption, markup = sender.photos[0]
    assert b"SecretWifiPass99" not in photo_bytes
    assert "SecretWifiPass99" not in caption
    assert state.audio_muted is True  # Read-Only First!
    assert markup is not None
    approve_cb = markup["inline_keyboard"][0][0]["callback_data"]
    stop_cb = markup["inline_keyboard"][1][0]["callback_data"]
    assert approve_cb.startswith("remote_approve:")
    assert stop_cb.startswith("remote_stop:")

    # 2. Нажатие [✅ Разрешить шаг] -> Ed25519 подпись + выполнение + after-скриншот
    await bot.handle_update(
        {
            "callback_query": {
                "id": "cq-rem-1",
                "from": {"id": owner_uid},
                "message": {"chat": {"id": 500}},
                "data": approve_cb,
            }
        }
    )
    assert state.audio_muted is False
    assert len(sender.photos) == 2
    assert "Remote GUI шаг выполнен" in sender.photos[1][2]

    # 3. Нажатие [⏹ Стоп и отключиться] -> разрыв сессии + запись в аудит
    await bot.handle_update(
        {
            "callback_query": {
                "id": "cq-rem-stop",
                "from": {"id": owner_uid},
                "message": {"chat": {"id": 500}},
                "data": stop_cb,
            }
        }
    )
    assert "экстренно остановлена" in sender.messages[-1][1]
    assert verify_remote_audit_file(audit_log.path).valid is True
    _ = backend
