"""MCP-сервер SysAI v3: безопасный доступ для внешних AI-клиентов и IDE.

Инвариант безопасности: MCP-клиент может запускать Read-Only расследования (Transport A и Transport B)
и просматривать планы, но НЕ МОЖЕТ самостоятельно подписывать `ApprovalToken` и выполнять GUI-мутации.
Вызов `sysai_execute_approved_plan` принимает только план Transport A, заранее утверждённый человеком
через CLI или Telegram.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal, cast

from sysai_brain.config import BrainConfig, HostConfig
from sysai_brain.llm import LLMProvider, build_llm_provider
from sysai_brain.orchestrator import InvestigationEngine
from sysai_brain.protocol import CollectorKind
from sysai_brain.protocol.client import AgentClient, build_agent_client
from sysai_brain.remote_gui import (
    DEFAULT_PROVIDERS,
    RemoteGuiBackend,
    RemotePlatform,
    RemoteProviderId,
    build_remote_orchestrator,
    resolve_provider_executable,
)
from sysai_brain.runbooks import RunbookRegistry
from sysai_brain.storage import SQLiteStore


class SysAIMcpToolset:
    """Набор бизнес-операций MCP-сервера (отделён от транспорта для прямого юнит-тестирования)."""

    def __init__(
        self,
        *,
        config: BrainConfig,
        store: SQLiteStore,
        runbooks: RunbookRegistry,
        llm: LLMProvider,
        client_factory: Callable[[HostConfig], AgentClient] = build_agent_client,
        remote_backend_factory: Callable[[], RemoteGuiBackend] | None = None,
    ) -> None:
        self._config = config
        self._store = store
        self._runbooks = runbooks
        self._engine = InvestigationEngine(
            store=store,
            runbooks=runbooks,
            llm=llm,
            approval_ttl_secs=config.brain.approval_ttl_secs,
            max_collect_steps=config.brain.max_collect_steps,
        )
        self._client_factory = client_factory
        self._remote_backend_factory = remote_backend_factory

    def list_hosts(self) -> list[dict[str, Any]]:
        """Возвращает список настроенных узлов (без раскрытия секретов)."""
        return [
            {
                "host_id": h.host_id,
                "transport": h.transport,
                "endpoint": h.endpoint,
            }
            for h in self._config.hosts
        ]

    def list_runbooks(self) -> list[dict[str, Any]]:
        """Возвращает каталог доступных YAML Runbooks."""
        return [
            {
                "id": rb.id,
                "transport": rb.transport,
                "version": rb.version,
                "title": rb.title,
                "os_targets": rb.os_targets,
                "symptoms": rb.symptoms,
            }
            for rb in self._runbooks.list_all()
        ]

    async def collect_snapshot(
        self,
        host_id: str,
        collector: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Выполняет один Read-Only коллектор на указанном узле."""
        host_cfg = self._config.get_host(host_id)
        kind = CollectorKind(collector)
        async with self._client_factory(host_cfg) as client:
            ev = await client.collect(kind, params or {})
        return ev.model_dump(mode="json")

    async def investigate(
        self,
        host_id: str,
        symptom: str,
        runbook_id: str | None = None,
    ) -> dict[str, Any]:
        """Запускает Read-Only First расследование (никогда не изменяет состояние узла)."""
        host_cfg = self._config.get_host(host_id)
        async with self._client_factory(host_cfg) as client:
            report = await self._engine.investigate(
                client=client,
                host_id=host_id,
                symptom=symptom,
                runbook_id=runbook_id,
            )
        return report.model_dump(mode="json")

    def get_plan_status(self, plan_id: str) -> dict[str, Any]:
        """Возвращает карточку и текущий статус плана ремонта."""
        stored = self._store.get_plan(plan_id)
        return stored.model_dump(mode="json", exclude={"approval_token"})

    async def execute_approved_plan(self, plan_id: str) -> dict[str, Any]:
        """Выполняет ТОЛЬКО план, уже подтверждённый человеком (APPROVED), и запускает Verify."""
        stored = self._store.get_plan(plan_id)
        host_cfg = self._config.get_host(stored.host_id)
        async with self._client_factory(host_cfg) as client:
            report = await self._engine.execute_already_approved(
                client=client,
                plan_id=plan_id,
            )
        return report.model_dump(mode="json")

    def remote_providers(self) -> list[dict[str, Any]]:
        """Read-Only список зарегистрированных Remote GUI провайдеров и их доступность локально."""
        items: list[dict[str, Any]] = []
        for pid, spec in DEFAULT_PROVIDERS.items():
            exe = resolve_provider_executable(spec)
            items.append(
                {
                    "provider_id": pid,
                    "display_name": spec.display_name,
                    "open_source": spec.open_source,
                    "env_exe_var": spec.env_exe_var,
                    "available": exe is not None,
                    "is_default": pid == self._config.remote_gui.default_provider,
                }
            )
        return items

    async def remote_inspect(
        self,
        target_id: str,
        symptom: str,
        provider: str | None = None,
        remote_platform: str = "windows",
        use_mock: bool = False,
    ) -> dict[str, Any]:
        """Строго Read-Only инспекция удалённого экрана (Transport B): без права подписывать/выполнять мутации."""
        if not self._config.remote_gui.enabled:
            raise PermissionError(
                "Remote GUI (Transport B) отключён в конфигурации (`remote_gui.enabled = false`)."
            )
        resolved_provider = cast(
            RemoteProviderId,
            (provider or self._config.remote_gui.default_provider).strip().lower(),
        )
        if resolved_provider not in DEFAULT_PROVIDERS:
            raise ValueError(f"Неизвестный Remote GUI провайдер: '{resolved_provider}'")
        if remote_platform not in {"windows", "macos", "linux"}:
            raise ValueError(f"Неподдерживаемая remote_platform: '{remote_platform}'")
        plat = cast(RemotePlatform, remote_platform)

        backend = self._remote_backend_factory() if self._remote_backend_factory else None
        # Эфемерный ключ + пустой allowed_approvers гарантируют, что MCP физически не может подписать шаг.
        orch = build_remote_orchestrator(
            self._config,
            backend=backend,
            use_mock=use_mock,
            read_only_ephemeral_key=True,
        )
        report = await orch.connect_and_inspect(
            provider=resolved_provider,
            target_id=target_id,
            symptom=symptom,
            remote_platform=plat,
            actor="mcp:read_only",
        )
        try:
            proposed = (
                report.proposed_plan.model_dump(mode="json")
                if report.proposed_plan is not None
                else None
            )
            return {
                "read_only": True,
                "session": report.session.model_dump(mode="json"),
                "capture_id": report.capture_id,
                "runbook_id": report.runbook_id,
                "state": report.state,
                "ui_elements_count": report.ui_elements_count,
                "diagnosis": report.diagnosis.model_dump(mode="json"),
                "privacy": {
                    "redacted_sha256": report.redacted_frame.redacted_sha256,
                    "redacted_regions_count": report.redacted_frame.redacted_regions_count,
                    "redacted_text_count": report.redacted_frame.redacted_text_count,
                    "privacy_flags": report.redacted_frame.privacy_flags,
                    "blocked_app_category": report.redacted_frame.blocked_app_category,
                    "cleaned_ocr_preview": report.redacted_frame.cleaned_ocr_text[:600],
                },
                "proposed_plan": proposed,
                "audit_entry_hash": report.audit_entry_hash,
                "execution_note": (
                    "MCP работает в режиме Read-Only: для выполнения предложенного шага "
                    "требуется подтверждение человека в Telegram HITL."
                ),
            }
        finally:
            await orch.disconnect_session(
                session_id=report.session.session_id,
                actor="mcp:read_only",
            )


def build_fastmcp_server(config: BrainConfig) -> Any:
    """Создаёт экземпляр `MCPServer` (официальный MCP SDK v2) с инструментами SysAI v3."""
    from mcp.server import MCPServer

    store = SQLiteStore(config.brain.db_path)
    runbooks = RunbookRegistry.load_dir(config.brain.runbooks_dir)
    llm = build_llm_provider(config.llm)
    toolset = SysAIMcpToolset(config=config, store=store, runbooks=runbooks, llm=llm)

    mcp = MCPServer("sysai-v3")

    @mcp.tool()
    def sysai_list_hosts() -> list[dict[str, Any]]:
        """Список конечных узлов SysAI v3."""
        return toolset.list_hosts()

    @mcp.tool()
    def sysai_list_runbooks() -> list[dict[str, Any]]:
        """Каталог декларативных YAML Runbooks (Transport A + Transport B)."""
        return toolset.list_runbooks()

    @mcp.tool()
    async def sysai_collect_snapshot(
        host_id: str,
        collector: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Запустить Read-Only коллектор на целевом узле."""
        return await toolset.collect_snapshot(host_id, collector, params)

    @mcp.tool()
    async def sysai_investigate(
        host_id: str,
        symptom: str,
        runbook_id: str | None = None,
    ) -> dict[str, Any]:
        """Провести Read-Only First расследование и подготовить план фикса (без выполнения)."""
        return await toolset.investigate(host_id, symptom, runbook_id)

    @mcp.tool()
    def sysai_get_plan_status(plan_id: str) -> dict[str, Any]:
        """Проверить статус и dry-run превью плана ремонта."""
        return toolset.get_plan_status(plan_id)

    @mcp.tool()
    async def sysai_execute_approved_plan(plan_id: str) -> dict[str, Any]:
        """Выполнить план ремонта, заранее подтверждённый человеком (статус APPROVED)."""
        return await toolset.execute_approved_plan(plan_id)

    if config.remote_gui.enabled:

        @mcp.tool()
        def sysai_remote_providers() -> list[dict[str, Any]]:
            """Read-Only список Remote GUI провайдеров (RustDesk/AnyDesk/RuDesktop) и их статуса."""
            return toolset.remote_providers()

        @mcp.tool()
        async def sysai_remote_inspect(
            target_id: str,
            symptom: str,
            provider: Literal["rustdesk", "anydesk", "rudesktop"] | None = None,
            remote_platform: Literal["windows", "macos", "linux"] = "windows",
        ) -> dict[str, Any]:
            """Read-Only инспекция удалённого экрана (Transport B) с privacy-редакцией и OCR без мутаций."""
            return await toolset.remote_inspect(
                target_id=target_id,
                symptom=symptom,
                provider=provider,
                remote_platform=remote_platform,
            )

    return mcp
