"""MCP-сервер SysAI v2: безопасный доступ для внешних AI-клиентов и IDE.

Инвариант безопасности: MCP-клиент может запускать Read-Only расследования и просматривать планы,
но НЕ МОЖЕТ самостоятельно подписывать `ApprovalToken`. Вызов `sysai_execute_approved_plan`
принимает только план, заранее утверждённый человеком через CLI или Telegram.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sysai_brain.config import BrainConfig, HostConfig
from sysai_brain.llm import LLMProvider, build_llm_provider
from sysai_brain.orchestrator import InvestigationEngine
from sysai_brain.protocol import CollectorKind
from sysai_brain.protocol.client import AgentClient, build_agent_client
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


def build_fastmcp_server(config: BrainConfig) -> Any:
    """Создаёт экземпляр `MCPServer` (официальный MCP SDK v2) с инструментами SysAI v2."""
    from mcp.server import MCPServer

    store = SQLiteStore(config.brain.db_path)
    runbooks = RunbookRegistry.load_dir(config.brain.runbooks_dir)
    llm = build_llm_provider(config.llm)
    toolset = SysAIMcpToolset(config=config, store=store, runbooks=runbooks, llm=llm)

    mcp = MCPServer("sysai-v2")

    @mcp.tool()
    def sysai_list_hosts() -> list[dict[str, Any]]:
        """Список конечных узлов SysAI v2."""
        return toolset.list_hosts()

    @mcp.tool()
    def sysai_list_runbooks() -> list[dict[str, Any]]:
        """Каталог декларативных YAML Runbooks."""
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

    return mcp
