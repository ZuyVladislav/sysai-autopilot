"""Telegram HITL-бот SysAI v2 с inline-кнопками подтверждения/отклонения планов.

Принципы безопасности:
- Строгий белый список `allowed_user_ids` (чужие user_id всегда получают отказ).
- Обязательное экранирование `html.escape` для всех строк из логов/диагнозов.
- Подпись Ed25519 `ApprovalToken` происходит только при явном нажатии кнопки `approve:<plan_id>`
  авторизованным пользователем.
"""

from __future__ import annotations

import asyncio
import html
from collections.abc import Callable
from typing import Any, Protocol

import httpx

from sysai_brain.approval import ApprovalBroker, ApprovalError
from sysai_brain.config import BrainConfig, HostConfig
from sysai_brain.orchestrator import InvestigationEngine, InvestigationReport
from sysai_brain.protocol.client import AgentClient, AgentRpcError, build_agent_client
from sysai_brain.storage import SQLiteStore, StoredPlan


class TelegramApiSender(Protocol):
    """Абстракция отправки сообщений Telegram (упрощает юнит-тестирование без сети)."""

    async def send_message(
        self,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None: ...

    async def answer_callback(self, callback_query_id: str, text: str = "") -> None: ...


class HttpxTelegramSender:
    """Асинхронный клиент Telegram Bot API поверх `httpx`."""

    def __init__(self, bot_token: str) -> None:
        self._base_url = f"https://api.telegram.org/bot{bot_token}"
        self._client = httpx.AsyncClient(timeout=20.0)

    async def send_message(
        self,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text[:4096],
            "parse_mode": "HTML",
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        await self._client.post(f"{self._base_url}/sendMessage", json=payload)

    async def answer_callback(self, callback_query_id: str, text: str = "") -> None:
        await self._client.post(
            f"{self._base_url}/answerCallbackQuery",
            json={"callback_query_id": callback_query_id, "text": text[:190]},
        )

    async def get_updates(self, offset: int, timeout: int = 15) -> list[dict[str, Any]]:
        resp = await self._client.get(
            f"{self._base_url}/getUpdates",
            params={
                "offset": offset,
                "timeout": timeout,
                "allowed_updates": '["message","callback_query"]',
            },
            timeout=timeout + 10.0,
        )
        data = resp.json()
        if data.get("ok") and isinstance(data.get("result"), list):
            return list(data["result"])
        return []

    async def close(self) -> None:
        await self._client.aclose()


def build_plan_keyboard(plan_id: str, incident_id: str) -> dict[str, Any]:
    """Формирует inline-клавиатуру для Human-in-the-Loop подтверждения плана."""
    return {
        "inline_keyboard": [
            [
                {"text": "✅ Подтвердить и выполнить", "callback_data": f"approve:{plan_id}"},
                {"text": "❌ Отклонить", "callback_data": f"reject:{plan_id}"},
            ],
            [
                {"text": "🔍 Показать доказательства", "callback_data": f"evidence:{incident_id}"},
            ],
        ]
    }


def format_plan_card_html(report: InvestigationReport, stored: StoredPlan) -> str:
    """Формирует безопасную HTML-карточку диагноза и плана ремонта."""
    action_dump = html.escape(stored.plan.action.model_dump_json())
    root_cause = html.escape(report.diagnosis.root_cause)
    blast = html.escape(stored.plan.blast_radius)
    host = html.escape(stored.host_id)
    cited = html.escape(", ".join(stored.plan.cited_evidence_ids))
    return (
        f"🛡 <b>SysAI v2 — План ремонта (ожидает подтверждения)</b>\n"
        f"• Хост: <code>{host}</code>\n"
        f"• Инцидент: <code>{html.escape(report.incident_id)}</code>\n"
        f"• Диагноз: {root_cause}\n"
        f"• Доказательства: <code>{cited}</code>\n"
        f"• Действие: <code>{action_dump}</code>\n"
        f"• Риск / Blast Radius: <b>{html.escape(stored.plan.risk_level.value)}</b> — {blast}\n"
        f"• Plan SHA-256: <code>{stored.plan_hash[:16]}...</code>\n"
        f"• Истекает: <code>{html.escape(stored.expires_at)}</code>"
    )


class TelegramHitlBot:
    """Обработчик команд и HITL callback-кнопок Telegram для SysAI v2."""

    def __init__(
        self,
        *,
        config: BrainConfig,
        store: SQLiteStore,
        engine: InvestigationEngine,
        broker: ApprovalBroker,
        sender: TelegramApiSender,
        client_factory: Callable[[HostConfig], AgentClient] = build_agent_client,
    ) -> None:
        self._config = config
        self._store = store
        self._engine = engine
        self._broker = broker
        self._sender = sender
        self._allowed_users = set(config.telegram.allowed_user_ids)
        self._client_factory = client_factory

    def _is_authorized(self, user_id: int) -> bool:
        return user_id in self._allowed_users

    async def handle_update(self, update: dict[str, Any]) -> None:
        """Маршрутизирует входящий Telegram Update (`message` или `callback_query`)."""
        if "callback_query" in update:
            await self._handle_callback(update["callback_query"])
            return
        if "message" in update and isinstance(update["message"], dict):
            await self._handle_message(update["message"])

    async def _handle_message(self, msg: dict[str, Any]) -> None:
        user_id = int(msg.get("from", {}).get("id", 0))
        chat_id = int(msg.get("chat", {}).get("id", 0))
        text = str(msg.get("text", "")).strip()

        if not self._is_authorized(user_id):
            await self._sender.send_message(chat_id, "⛔ Доступ запрещён.")
            return

        if text in {"/start", "/help"}:
            await self._sender.send_message(
                chat_id,
                "🤖 <b>SysAI v2 (Read-Only First + Policy-Gate)</b>\n"
                "Команды:\n"
                "• <code>/hosts</code> — список узлов\n"
                "• <code>/diagnose &lt;host_id&gt; &lt;симптом&gt;</code> — Read-Only расследование\n"
                "• <code>/plans</code> — последние планы ремонта",
            )
            return

        if text == "/hosts":
            lines = [
                f"• <code>{html.escape(h.host_id)}</code> ({html.escape(h.transport)})"
                for h in self._config.hosts
            ]
            body = "\n".join(lines) if lines else "Нет настроенных хостов."
            await self._sender.send_message(chat_id, f"🖥 <b>Узлы SysAI v2:</b>\n{body}")
            return

        if text == "/plans":
            plans = self._store.list_plans(limit=10)
            lines = [
                f"• <code>{html.escape(p.plan_id)}</code> [{html.escape(p.status)}] "
                f"{html.escape(p.host_id)} → <code>{html.escape(p.plan.action.action_id)}</code>"
                for p in plans
            ]
            body = "\n".join(lines) if lines else "Планов пока нет."
            await self._sender.send_message(chat_id, f"📋 <b>Планы ремонта:</b>\n{body}")
            return

        if text.startswith("/diagnose"):
            parts = text.split(maxsplit=2)
            if len(parts) < 3:
                await self._sender.send_message(
                    chat_id,
                    "Формат: <code>/diagnose &lt;host_id&gt; &lt;описание симптома&gt;</code>",
                )
                return
            host_id, symptom = parts[1], parts[2]
            try:
                host_cfg = self._config.get_host(host_id)
            except KeyError as err:
                await self._sender.send_message(chat_id, f"⚠️ {html.escape(str(err))}")
                return

            async with self._client_factory(host_cfg) as client:
                report = await self._engine.investigate(
                    client=client,
                    host_id=host_id,
                    symptom=symptom,
                )

            if (
                report.proposed_plan is not None
                and report.proposed_plan.status == "PENDING_APPROVAL"
            ):
                card = format_plan_card_html(report, report.proposed_plan)
                kb = build_plan_keyboard(report.proposed_plan.plan_id, report.incident_id)
                await self._sender.send_message(chat_id, card, reply_markup=kb)
            else:
                await self._sender.send_message(
                    chat_id,
                    f"🩺 <b>Диагностика завершена ({html.escape(report.state)})</b>\n"
                    f"• Хост: <code>{html.escape(host_id)}</code>\n"
                    f"• Диагноз: {html.escape(report.diagnosis.root_cause)}\n"
                    f"• Доказательства: <code>{html.escape(', '.join(report.diagnosis.cited_evidence_ids))}</code>",
                )
            return

        await self._sender.send_message(
            chat_id,
            "Используйте <code>/diagnose &lt;host_id&gt; &lt;симптом&gt;</code> или <code>/help</code>.",
        )

    async def _handle_callback(self, cq: dict[str, Any]) -> None:
        cq_id = str(cq.get("id", ""))
        user_id = int(cq.get("from", {}).get("id", 0))
        chat_id = int(cq.get("message", {}).get("chat", {}).get("id", 0))
        data = str(cq.get("data", ""))

        if not self._is_authorized(user_id):
            await self._sender.answer_callback(cq_id, "⛔ Доступ запрещён")
            return

        approver_id = f"telegram:{user_id}"

        if data.startswith("evidence:"):
            incident_id = data.split(":", 1)[1]
            items = self._store.list_evidence(incident_id)
            lines = [
                f"• <code>{html.escape(e.evidence_id)}</code> [{html.escape(e.collector.value)}]: "
                f"{html.escape(e.summary)}"
                for e in items
            ]
            body = "\n".join(lines) if lines else "Доказательства не найдены."
            await self._sender.answer_callback(cq_id, "Показаны доказательства")
            await self._sender.send_message(
                chat_id, f"🔍 <b>Доказательства {html.escape(incident_id)}:</b>\n{body}"
            )
            return

        if data.startswith("reject:"):
            plan_id = data.split(":", 1)[1]
            try:
                updated = self._broker.reject_plan(plan_id, approver_id)
                await self._sender.answer_callback(cq_id, "План отклонён")
                await self._sender.send_message(
                    chat_id,
                    f"❌ План <code>{html.escape(updated.plan_id)}</code> отклонён оператором.",
                )
            except (ApprovalError, KeyError) as err:
                await self._sender.answer_callback(cq_id, "Ошибка")
                await self._sender.send_message(chat_id, f"⚠️ {html.escape(str(err))}")
            return

        if data.startswith("approve:"):
            plan_id = data.split(":", 1)[1]
            try:
                stored = self._store.get_plan(plan_id)
                host_cfg = self._config.get_host(stored.host_id)
                async with self._client_factory(host_cfg) as client:
                    exec_report = await self._engine.approve_and_execute(
                        client=client,
                        plan_id=plan_id,
                        approver_id=approver_id,
                    )
                await self._sender.answer_callback(cq_id, "Выполнено и проверено")
                await self._sender.send_message(
                    chat_id,
                    f"✅ <b>План выполнен и верифицирован ({html.escape(exec_report.status)})</b>\n"
                    f"• Plan ID: <code>{html.escape(exec_report.plan_id)}</code>\n"
                    f"• Итог: {html.escape(exec_report.execution_result.summary)}\n"
                    f"• Audit Hash: <code>{html.escape(exec_report.execution_result.audit_entry_hash[:16])}...</code>\n"
                    f"• Пост-проверок: {len(exec_report.verification_evidence)}",
                )
            except (ApprovalError, AgentRpcError, KeyError) as err:
                await self._sender.answer_callback(cq_id, "Ошибка выполнения")
                await self._sender.send_message(chat_id, f"❌ Ошибка: {html.escape(str(err))}")
            return

        await self._sender.answer_callback(cq_id, "Неизвестная команда")

    async def run_polling(self, httpx_sender: HttpxTelegramSender) -> None:
        """Цикл long-polling Telegram Bot API."""
        offset = 0
        try:
            while True:
                updates = await httpx_sender.get_updates(offset=offset)
                for upd in updates:
                    offset = int(upd["update_id"]) + 1
                    await self.handle_update(upd)
                await asyncio.sleep(0.2)
        finally:
            await httpx_sender.close()
