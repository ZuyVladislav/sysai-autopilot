"""Telegram HITL-бот SysAI v3: Transport A (Rust Agent) + Transport B (Remote GUI с замазанным скриншотом).

Принципы безопасности:
- Строгий белый список `allowed_user_ids` (чужие user_id всегда получают отказ).
- Обязательное экранирование `html.escape` для всех строк из логов/диагнозов/OCR.
- Подпись Ed25519 `ApprovalToken` происходит только при явном нажатии кнопки подтверждения
  авторизованным пользователем.
- Для удалённых GUI-сессий скриншот проходит локальный `VisualPrivacyRedactor` ДО отправки в Telegram,
  а на карточке всегда есть аварийная кнопка `[⏹ Стоп и отключиться]`.
"""

from __future__ import annotations

import asyncio
import html
from collections.abc import Callable
from typing import Any, Protocol, cast

import httpx

from sysai_brain.approval import ApprovalBroker, ApprovalError
from sysai_brain.config import BrainConfig, HostConfig
from sysai_brain.orchestrator import InvestigationEngine, InvestigationReport
from sysai_brain.protocol.client import AgentClient, AgentRpcError, build_agent_client
from sysai_brain.remote_gui import (
    DuplicateConnectError,
    RemoteGuiError,
    RemoteInspectionReport,
    RemotePolicyViolation,
    RemoteProviderId,
    RemoteSessionOrchestrator,
)
from sysai_brain.storage import SQLiteStore, StoredPlan


class TelegramApiSender(Protocol):
    """Абстракция отправки сообщений и фото в Telegram (упрощает юнит-тестирование без сети)."""

    async def send_message(
        self,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None: ...

    async def send_photo(
        self,
        chat_id: int,
        photo_bytes: bytes,
        caption: str = "",
        reply_markup: dict[str, Any] | None = None,
    ) -> None: ...

    async def answer_callback(self, callback_query_id: str, text: str = "") -> None: ...


class HttpxTelegramSender:
    """Асинхронный клиент Telegram Bot API поверх `httpx`."""

    def __init__(self, bot_token: str) -> None:
        self._base_url = f"https://api.telegram.org/bot{bot_token}"
        self._client = httpx.AsyncClient(timeout=25.0)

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

    async def send_photo(
        self,
        chat_id: int,
        photo_bytes: bytes,
        caption: str = "",
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        import json

        data: dict[str, str] = {"chat_id": str(chat_id)}
        if caption:
            data["caption"] = caption[:1024]
            data["parse_mode"] = "HTML"
        if reply_markup is not None:
            data["reply_markup"] = json.dumps(reply_markup, ensure_ascii=False)
        files = {"photo": ("screen_redacted.png", photo_bytes, "image/png")}
        await self._client.post(f"{self._base_url}/sendPhoto", data=data, files=files)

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
    """Формирует inline-клавиатуру для Transport A (Rust Agent) HITL подтверждения."""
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


def build_remote_step_keyboard(
    *,
    session_id: str,
    plan_id: str | None = None,
) -> dict[str, Any]:
    """Формирует inline-клавиатуру Transport B (Remote GUI) с обязательной аварийной кнопкой Стоп."""
    rows: list[list[dict[str, str]]] = []
    if plan_id is not None:
        rows.append(
            [
                {"text": "✅ Разрешить шаг", "callback_data": f"remote_approve:{plan_id}"},
                {"text": "❌ Отмена", "callback_data": f"remote_reject:{plan_id}"},
            ]
        )
    rows.append(
        [
            {"text": "⏹ Стоп и отключиться", "callback_data": f"remote_stop:{session_id}"},
        ]
    )
    return {"inline_keyboard": rows}


def format_plan_card_html(report: InvestigationReport, stored: StoredPlan) -> str:
    """Формирует безопасную HTML-карточку диагноза и плана ремонта (Transport A)."""
    action_dump = html.escape(stored.plan.action.model_dump_json())
    root_cause = html.escape(report.diagnosis.root_cause)
    blast = html.escape(stored.plan.blast_radius)
    host = html.escape(stored.host_id)
    cited = html.escape(", ".join(stored.plan.cited_evidence_ids))
    return (
        f"🛡 <b>SysAI v3 — План ремонта (ожидает подтверждения)</b>\n"
        f"• Хост: <code>{host}</code>\n"
        f"• Инцидент: <code>{html.escape(report.incident_id)}</code>\n"
        f"• Диагноз: {root_cause}\n"
        f"• Доказательства: <code>{cited}</code>\n"
        f"• Действие: <code>{action_dump}</code>\n"
        f"• Риск / Blast Radius: <b>{html.escape(stored.plan.risk_level.value)}</b> — {blast}\n"
        f"• Plan SHA-256: <code>{stored.plan_hash[:16]}...</code>\n"
        f"• Истекает: <code>{html.escape(stored.expires_at)}</code>"
    )


def format_remote_caption_html(report: RemoteInspectionReport) -> str:
    """Формирует компактную HTML-подпись к замазанному скриншоту удалённого ПК (<=1024 симв.)."""
    provider = html.escape(report.session.provider)
    target_masked = html.escape(report.session.target_id_masked)
    root = html.escape(report.diagnosis.root_cause[:260])
    privacy_note = (
        f"замазано зон: {report.redacted_frame.redacted_regions_count}, "
        f"секретов в OCR: {report.redacted_frame.redacted_text_count}"
    )

    if report.state == "HARD_BLOCKED":
        return (
            f"⛔ <b>SysAI v3 — HARD BLOCK ({provider} {target_masked})</b>\n"
            f"• Причина: {root}\n"
            f"• Приватность: {privacy_note}\n"
            f"• Действия заблокированы Policy-Gate."
        )

    if report.proposed_plan is not None:
        plan = report.proposed_plan.plan
        action_txt = html.escape(plan.action.model_dump_json()[:200])
        return (
            f"🖥 <b>SysAI v3 Remote GUI ({provider} {target_masked})</b>\n"
            f"• Статус: <code>{html.escape(report.state)}</code> | Privacy: {privacy_note}\n"
            f"• Диагноз: {root}\n"
            f"• План шага: <code>{action_txt}</code>\n"
            f"• Риск: <b>{html.escape(plan.risk_level.value)}</b> — {html.escape(plan.blast_radius[:120])}\n"
            f"• Plan SHA-256: <code>{report.proposed_plan.plan_hash[:16]}...</code>"
        )

    return (
        f"🩺 <b>SysAI v3 Remote GUI ({provider} {target_masked})</b>\n"
        f"• Статус: <code>{html.escape(report.state)}</code> | Privacy: {privacy_note}\n"
        f"• Диагноз: {root}\n"
        f"• Изменяющие действия не требуются."
    )


def _parse_remote_target_spec(
    raw_token: str,
    default_provider: RemoteProviderId,
) -> tuple[RemoteProviderId, str]:
    if ":" in raw_token:
        prefix, target = raw_token.split(":", 1)
        pref_low = prefix.lower().strip()
        if pref_low in {"rustdesk", "anydesk", "rudesktop"}:
            return cast(RemoteProviderId, pref_low), target.strip()
    return default_provider, raw_token.strip()


class TelegramHitlBot:
    """Обработчик команд и HITL callback-кнопок Telegram для SysAI v3 (Agent + Remote GUI)."""

    def __init__(
        self,
        *,
        config: BrainConfig,
        store: SQLiteStore,
        engine: InvestigationEngine,
        broker: ApprovalBroker,
        sender: TelegramApiSender,
        client_factory: Callable[[HostConfig], AgentClient] = build_agent_client,
        remote_orchestrator: RemoteSessionOrchestrator | None = None,
    ) -> None:
        self._config = config
        self._store = store
        self._engine = engine
        self._broker = broker
        self._sender = sender
        self._allowed_users = set(config.telegram.allowed_user_ids)
        self._client_factory = client_factory
        self._remote = remote_orchestrator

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
                "🤖 <b>SysAI v3 (Гибридный AI-технарь: Read-Only First + Policy-Gate)</b>\n"
                "Команды:\n"
                "• <code>/hosts</code> — список серверов/ПК с Rust-агентом\n"
                "• <code>/diagnose &lt;host_id&gt; &lt;симптом&gt;</code> — Read-Only расследование (Agent)\n"
                "• <code>/remote [rustdesk:|anydesk:|rudesktop:]&lt;ID&gt; &lt;симптом&gt;</code> — помощь по ID (Remote GUI)\n"
                "• <code>/plans</code> — последние планы ремонта",
            )
            return

        if text == "/hosts":
            lines = [
                f"• <code>{html.escape(h.host_id)}</code> ({html.escape(h.transport)})"
                for h in self._config.hosts
            ]
            body = "\n".join(lines) if lines else "Нет настроенных хостов."
            await self._sender.send_message(chat_id, f"🖥 <b>Узлы SysAI v3:</b>\n{body}")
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

        if text.startswith("/remote"):
            await self._handle_remote_command(chat_id, user_id, text)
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
            "Используйте <code>/diagnose &lt;host_id&gt; &lt;симптом&gt;</code>, "
            "<code>/remote &lt;ID&gt; &lt;симптом&gt;</code> или <code>/help</code>.",
        )

    async def _handle_remote_command(self, chat_id: int, user_id: int, text: str) -> None:
        if self._remote is None:
            await self._sender.send_message(
                chat_id,
                "⚠️ Модуль Remote GUI (`remote_gui`) не подключён в конфигурации.",
            )
            return

        parts = text.split(maxsplit=2)
        if len(parts) < 2:
            await self._sender.send_message(
                chat_id,
                "Формат: <code>/remote [rustdesk:|anydesk:|rudesktop:]123456789 нет звука</code>",
            )
            return

        provider, target_id = _parse_remote_target_spec(
            parts[1],
            self._config.remote_gui.default_provider,
        )
        symptom = parts[2] if len(parts) >= 3 else "Первичный Read-Only осмотр экрана"

        try:
            report = await self._remote.connect_and_inspect(
                provider=provider,
                target_id=target_id,
                symptom=symptom,
                actor=f"telegram:{user_id}",
            )
        except (ValueError, DuplicateConnectError, RemoteGuiError, RemotePolicyViolation) as err:
            await self._sender.send_message(chat_id, f"❌ Remote GUI: {html.escape(str(err))}")
            return

        caption = format_remote_caption_html(report)
        kb = build_remote_step_keyboard(
            session_id=report.session.session_id,
            plan_id=report.proposed_plan.plan.plan_id if report.proposed_plan else None,
        )
        await self._sender.send_photo(
            chat_id,
            report.redacted_frame.redacted_png_bytes,
            caption=caption,
            reply_markup=kb,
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

        # --- Transport B (Remote GUI) callbacks ---
        if data.startswith(("remote_approve:", "remote_reject:", "remote_stop:")):
            await self._handle_remote_callback(cq_id, chat_id, approver_id, data)
            return

        # --- Transport A (Rust Agent) callbacks ---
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

    async def _handle_remote_callback(
        self,
        cq_id: str,
        chat_id: int,
        approver_id: str,
        data: str,
    ) -> None:
        if self._remote is None:
            await self._sender.answer_callback(cq_id, "Remote GUI отключён")
            return

        if data.startswith("remote_stop:"):
            session_id = data.split(":", 1)[1]
            try:
                await self._remote.emergency_stop_and_disconnect(
                    session_id=session_id,
                    actor=approver_id,
                )
                await self._sender.answer_callback(cq_id, "Сессия остановлена")
                await self._sender.send_message(
                    chat_id,
                    f"⏹ Сессия <code>{html.escape(session_id)}</code> экстренно остановлена и отключена.",
                )
            except KeyError as err:
                await self._sender.answer_callback(cq_id, "Сессия не найдена")
                await self._sender.send_message(chat_id, f"⚠️ {html.escape(str(err))}")
            return

        if data.startswith("remote_reject:"):
            plan_id = data.split(":", 1)[1]
            try:
                rec = self._remote.reject_step(plan_id=plan_id, approver_id=approver_id)
                await self._sender.answer_callback(cq_id, "Шаг отменён")
                await self._sender.send_message(
                    chat_id,
                    f"❌ Шаг <code>{html.escape(rec.plan.plan_id)}</code> отменён оператором.",
                )
            except (KeyError, RemotePolicyViolation) as err:
                await self._sender.answer_callback(cq_id, "Ошибка")
                await self._sender.send_message(chat_id, f"⚠️ {html.escape(str(err))}")
            return

        if data.startswith("remote_approve:"):
            plan_id = data.split(":", 1)[1]
            try:
                exec_rep = await self._remote.approve_and_execute_step(
                    plan_id=plan_id,
                    approver_id=approver_id,
                )
                await self._sender.answer_callback(cq_id, f"Исход: {exec_rep.step_result.outcome}")
                summary_html = (
                    f"✅ <b>Remote GUI шаг выполнен ({html.escape(exec_rep.step_result.outcome)})</b>\n"
                    f"• Действие: <code>{html.escape(exec_rep.step_result.action_id)}</code>\n"
                    f"• Итог: {html.escape(exec_rep.step_result.summary)}\n"
                    f"• Экран изменился: <b>{'да' if exec_rep.step_result.visual_changed else 'нет'}</b>\n"
                    f"• Audit SHA-256: <code>{html.escape(exec_rep.audit_entry_hash[:16])}...</code>"
                )
                kb = build_remote_step_keyboard(session_id=exec_rep.session_id)
                if exec_rep.after_redacted_frame is not None:
                    await self._sender.send_photo(
                        chat_id,
                        exec_rep.after_redacted_frame.redacted_png_bytes,
                        caption=summary_html,
                        reply_markup=kb,
                    )
                else:
                    await self._sender.send_message(chat_id, summary_html, reply_markup=kb)
            except (KeyError, RemotePolicyViolation, RemoteGuiError) as err:
                await self._sender.answer_callback(cq_id, "Заблокировано Policy-Gate")
                await self._sender.send_message(chat_id, f"⛔ {html.escape(str(err))}")

    async def run_polling(self, httpx_sender: HttpxTelegramSender) -> None:
        """Цикл long-polling Telegram Bot API с авто-проверкой таймаутов удалённых сессий."""
        offset = 0
        try:
            while True:
                updates = await httpx_sender.get_updates(offset=offset)
                for upd in updates:
                    offset = int(upd["update_id"]) + 1
                    await self.handle_update(upd)
                if self._remote is not None:
                    await self._remote.enforce_session_timeouts()
                await asyncio.sleep(0.2)
        finally:
            await httpx_sender.close()
