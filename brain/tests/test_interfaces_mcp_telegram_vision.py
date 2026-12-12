"""Тесты MCP-сервера, Telegram HITL-бота и Read-Only Vision/OCR анализатора (PR #5)."""

from __future__ import annotations

import struct
import zlib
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
    HostConfig,
    TelegramConfig,
)
from sysai_brain.interfaces.telegram import TelegramHitlBot
from sysai_brain.llm import ReplayMockProvider
from sysai_brain.mcp_server import SysAIMcpToolset, build_fastmcp_server
from sysai_brain.orchestrator import InvestigationEngine
from sysai_brain.protocol import (
    AgentInfo,
    ApprovalToken,
    CollectorKind,
    DryRunResult,
    EvidenceItem,
    ExecuteResult,
    PolicyMode,
    RemediationPlan,
)
from sysai_brain.protocol.client import AgentClient
from sysai_brain.runbooks import RunbookRegistry
from sysai_brain.storage import SQLiteStore
from sysai_brain.vision import LocalOcrVisionAnalyzer

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOKS_DIR = REPO_ROOT / "runbooks"


class FakeAgentClient(AgentClient):
    """Управляемый локальный double для тестирования MCP и Telegram без внешних процессов."""

    def __init__(self, host_id: str) -> None:
        super().__init__()
        self.host_id = host_id
        self.executed_plans: list[str] = []

    async def call(self, method: str, params: dict[str, Any]) -> Any:
        raise NotImplementedError(f"{method} not called directly in FakeAgentClient")

    async def close(self) -> None:
        return None

    async def get_info(self) -> AgentInfo:
        return AgentInfo(
            protocol_version="1.0",
            agent_version="3.0.0",
            host_id=self.host_id,
            os="linux",
            arch="x86_64",
            policy_mode=PolicyMode.GATED_REMEDIATION,
            enabled_collectors=[CollectorKind.SYS_OVERVIEW, CollectorKind.DISK_USAGE],
            allowed_actions=["fs.clean_dir"],
        )

    async def collect(
        self,
        collector: CollectorKind,
        params: dict[str, Any] | None = None,
    ) -> EvidenceItem:
        if collector == CollectorKind.DISK_USAGE:
            files = (
                [] if self.executed_plans else [{"path": "/tmp/cache/big.tmp", "size_bytes": 99999}]
            )
            return EvidenceItem(
                evidence_id=f"ev-disk-{len(self.executed_plans)}",
                host_id=self.host_id,
                collector=collector,
                collected_at="2026-11-26T12:00:00Z",
                redacted=True,
                redaction_count=0,
                summary="disk usage snapshot",
                data={"scanned_dir": "/tmp/cache", "top_files": files, "mounts": []},
            )
        return EvidenceItem(
            evidence_id="ev-sys-1",
            host_id=self.host_id,
            collector=collector,
            collected_at="2026-11-26T12:00:00Z",
            redacted=True,
            redaction_count=0,
            summary="CPU 15%, RAM 40%",
            data={"cpu_usage_pct": 15.0},
        )

    async def dry_run(self, host_id: str, action: Any) -> DryRunResult:
        return DryRunResult(
            allowed_by_policy=True,
            requires_approval=True,
            reason="ok",
            preview={"candidate_files": 1},
        )

    async def execute(
        self,
        plan: RemediationPlan,
        approval_token: ApprovalToken,
    ) -> ExecuteResult:
        self.executed_plans.append(plan.plan_id)
        return ExecuteResult(
            executed=True,
            action_id=plan.action.action_id,
            summary="Очищено 1 файл",
            details={"deleted_files": 1},
            audit_entry_hash="a" * 64,
        )


class RecordingTelegramSender:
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


def _make_png_with_text_chunk(text: str) -> bytes:
    """Создаёт минимальный валидный 1x1 PNG со стандартным чанком tEXt."""

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
    text_chunk = chunk(b"tEXt", b"Comment\x00" + text.encode("utf-8"))
    iend = chunk(b"IEND", b"")
    return sig + ihdr + text_chunk + idat + iend


@pytest.mark.asyncio
async def test_mcp_toolset_blocks_unapproved_execution_and_executes_only_after_human_approval(
    tmp_path: Path,
) -> None:
    priv_b64, _ = generate_ed25519_keypair()
    key_path = tmp_path / "op.key"
    save_private_key(key_path, priv_b64)

    cfg = BrainConfig(
        brain=BrainCoreConfig(db_path=tmp_path / "brain.db", runbooks_dir=RUNBOOKS_DIR),
        approval=ApprovalConfig(
            key_id="op-mcp",
            private_key_path=key_path,
            allowed_approvers=["operator:vlad"],
        ),
        hosts=[HostConfig(host_id="srv-mcp-1", transport="stdio")],
    )

    store = SQLiteStore(cfg.brain.db_path)
    fake_client = FakeAgentClient("srv-mcp-1")
    toolset = SysAIMcpToolset(
        config=cfg,
        store=store,
        runbooks=RunbookRegistry.load_dir(RUNBOOKS_DIR),
        llm=ReplayMockProvider(),
        client_factory=lambda _: fake_client,
    )

    assert len(toolset.list_hosts()) == 1
    assert len(toolset.list_runbooks()) >= 5

    # 1. MCP investigate — строго Read-Only
    inv = await toolset.investigate("srv-mcp-1", "No space left on device / disk full")
    assert inv["state"] == "AWAIT_APPROVAL"
    plan_id = inv["proposed_plan"]["plan_id"]
    assert fake_client.executed_plans == []

    # 2. Попытка выполнить НЕПОДТВЕРЖДЁННЫЙ план через MCP -> PermissionError!
    with pytest.raises(PermissionError):
        await toolset.execute_approved_plan(plan_id)

    # 3. Человек подтверждает план через доверенный ApprovalBroker
    broker = ApprovalBroker(
        store=store,
        private_key=load_private_key(key_path),
        key_id="op-mcp",
        allowed_approvers=["operator:vlad"],
    )
    broker.approve_plan(plan_id, "operator:vlad")

    # 4. Теперь MCP может выполнить уже подтверждённый план
    exec_out = await toolset.execute_approved_plan(plan_id)
    assert exec_out["status"] == "VERIFIED"
    assert fake_client.executed_plans == [plan_id]

    # 5. Проверяем, что FastMCP сервер строится без ошибок
    mcp_srv = build_fastmcp_server(cfg)
    assert mcp_srv is not None


@pytest.mark.asyncio
async def test_telegram_hitl_enforces_owner_whitelist_and_inline_approve_flow(
    tmp_path: Path,
) -> None:
    priv_b64, _ = generate_ed25519_keypair()
    key_path = tmp_path / "tg.key"
    save_private_key(key_path, priv_b64)

    owner_uid = 777001
    cfg = BrainConfig(
        brain=BrainCoreConfig(db_path=tmp_path / "tg.db", runbooks_dir=RUNBOOKS_DIR),
        approval=ApprovalConfig(
            key_id="op-tg",
            private_key_path=key_path,
            allowed_approvers=[f"telegram:{owner_uid}"],
        ),
        telegram=TelegramConfig(enabled=True, allowed_user_ids=[owner_uid]),
        hosts=[HostConfig(host_id="office-01", transport="stdio")],
    )
    store = SQLiteStore(cfg.brain.db_path)
    broker = ApprovalBroker(
        store=store,
        private_key=load_private_key(key_path),
        key_id="op-tg",
        allowed_approvers=[f"telegram:{owner_uid}"],
    )
    engine = InvestigationEngine(
        store=store,
        runbooks=RunbookRegistry.load_dir(RUNBOOKS_DIR),
        llm=ReplayMockProvider(),
        approval_broker=broker,
    )
    sender = RecordingTelegramSender()
    fake_client = FakeAgentClient("office-01")
    bot = TelegramHitlBot(
        config=cfg,
        store=store,
        engine=engine,
        broker=broker,
        sender=sender,
        client_factory=lambda _: fake_client,
    )

    # 1. Чужой пользователь получает отказ
    await bot.handle_update(
        {"message": {"from": {"id": 999999}, "chat": {"id": 100}, "text": "/hosts"}}
    )
    assert "Доступ запрещён" in sender.messages[-1][1]

    # 2. Авторизованный владелец запускает /diagnose -> получает карточку плана с inline-кнопками
    await bot.handle_update(
        {
            "message": {
                "from": {"id": owner_uid},
                "chat": {"id": 200},
                "text": "/diagnose office-01 переполнен диск / disk full",
            }
        }
    )
    _, card_text, markup = sender.messages[-1]
    assert "План ремонта" in card_text
    assert markup is not None
    approve_cb = markup["inline_keyboard"][0][0]["callback_data"]
    assert approve_cb.startswith("approve:")
    assert fake_client.executed_plans == []

    # 3. Нажатие inline-кнопки approve -> Ed25519 подпись + выполнение + отчёт
    await bot.handle_update(
        {
            "callback_query": {
                "id": "cq-1",
                "from": {"id": owner_uid},
                "message": {"chat": {"id": 200}},
                "data": approve_cb,
            }
        }
    )
    assert len(fake_client.executed_plans) == 1
    assert "верифицирован" in sender.messages[-1][1].lower()


@pytest.mark.asyncio
async def test_local_ocr_vision_redacts_secrets_and_extracts_errors() -> None:
    png = _make_png_with_text_chunk(
        "Window: 1C Enterprise\n"
        "CRITICAL ERROR 0x80070005: Access Denied\n"
        "Authorization: Bearer top_secret_screen_token_12345\n"
    )
    analyzer = LocalOcrVisionAnalyzer(tesseract_bin="nonexistent-tesseract-for-deterministic-test")
    ev = await analyzer.analyze_png(png, context_hint="office-pc")
    assert ev.privacy_mode == "ocr_only"
    assert ev.redacted is True
    assert len(ev.image_sha256) == 64
    assert "top_secret_screen_token_12345" not in ev.ocr_text
    assert "[REDACTED]" in ev.ocr_text
    assert any("0x80070005" in line for line in ev.detected_errors)
