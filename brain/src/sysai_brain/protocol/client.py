"""Асинхронные клиенты `AgentClient` для общения `sysai-brain` с `sysai-agent` (`stdio` и `http`)."""

from __future__ import annotations

import asyncio
import itertools
import json
import os
from abc import ABC, abstractmethod
from typing import Any

import httpx

from sysai_brain.config import HostConfig
from sysai_brain.protocol.models import (
    JSONRPC_VERSION,
    ActionSpec,
    AgentInfo,
    ApprovalToken,
    CollectorKind,
    CollectRequest,
    DryRunRequest,
    DryRunResult,
    EvidenceItem,
    ExecuteRequest,
    ExecuteResult,
    RemediationPlan,
    RpcRequest,
    RpcResponse,
)


class AgentRpcError(RuntimeError):
    """Ошибка протокола JSON-RPC, возвращённая `sysai-agent`."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"Agent RPC error {code}: {message}")
        self.code = code
        self.rpc_message = message
        self.data = data


class AgentClient(ABC):
    """Абстрактный транспортный клиент `sysai-agent`."""

    def __init__(self) -> None:
        self._id_counter = itertools.count(1)

    @abstractmethod
    async def call(self, method: str, params: dict[str, Any]) -> Any:
        """Отправляет JSON-RPC запрос и возвращает `result` или бросает `AgentRpcError`."""

    @abstractmethod
    async def close(self) -> None:
        """Освобождает транспортные ресурсы."""

    async def __aenter__(self) -> AgentClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def get_info(self) -> AgentInfo:
        raw = await self.call("agent.info", {})
        return AgentInfo.model_validate(raw)

    async def collect(
        self,
        collector: CollectorKind,
        params: dict[str, Any] | None = None,
    ) -> EvidenceItem:
        req = CollectRequest(collector=collector, params=params or {})
        raw = await self.call("collect.run", req.model_dump(mode="json"))
        return EvidenceItem.model_validate(raw)

    async def dry_run(self, host_id: str, action: ActionSpec) -> DryRunResult:
        req = DryRunRequest(host_id=host_id, action=action)
        raw = await self.call("action.dry_run", req.model_dump(mode="json"))
        return DryRunResult.model_validate(raw)

    async def execute(
        self,
        plan: RemediationPlan,
        approval_token: ApprovalToken,
    ) -> ExecuteResult:
        req = ExecuteRequest(plan=plan, approval_token=approval_token)
        raw = await self.call("action.execute", req.model_dump(mode="json"))
        return ExecuteResult.model_validate(raw)


class StdioAgentClient(AgentClient):
    """Клиент JSON-RPC 2.0 поверх stdin/stdout локального процесса `sysai-agent`."""

    def __init__(
        self,
        agent_bin: str,
        policy_path: str | None = None,
        extra_env: dict[str, str] | None = None,
        timeout_secs: float = 20.0,
    ) -> None:
        super().__init__()
        self._agent_bin = agent_bin
        self._policy_path = policy_path
        self._extra_env = extra_env or {}
        self._timeout_secs = timeout_secs
        self._proc: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()

    async def _ensure_started(self) -> asyncio.subprocess.Process:
        if self._proc is not None and self._proc.returncode is None:
            return self._proc

        args: list[str] = []
        if self._policy_path:
            args.extend(["--policy", self._policy_path])
        args.append("serve-stdio")

        env = os.environ.copy()
        env.update(self._extra_env)

        self._proc = await asyncio.create_subprocess_exec(
            self._agent_bin,
            *args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        return self._proc

    async def call(self, method: str, params: dict[str, Any]) -> Any:
        async with self._lock:
            proc = await self._ensure_started()
            assert proc.stdin is not None and proc.stdout is not None

            req = RpcRequest(
                jsonrpc=JSONRPC_VERSION,
                id=next(self._id_counter),
                method=method,
                params=params,
            )
            line = (json.dumps(req.model_dump(mode="json"), ensure_ascii=False) + "\n").encode(
                "utf-8"
            )
            proc.stdin.write(line)
            await proc.stdin.drain()

            raw_line = await asyncio.wait_for(
                proc.stdout.readline(),
                timeout=self._timeout_secs,
            )
            if not raw_line:
                stderr_data = b""
                if proc.stderr is not None:
                    stderr_data = await proc.stderr.read()
                raise RuntimeError(
                    f"sysai-agent завершился без ответа: {stderr_data.decode('utf-8', 'replace')}"
                )

            resp = RpcResponse.model_validate_json(raw_line.decode("utf-8-sig"))
            if resp.error is not None:
                raise AgentRpcError(resp.error.code, resp.error.message, resp.error.data)
            return resp.result

    async def close(self) -> None:
        if self._proc is None:
            return
        if self._proc.stdin is not None and not self._proc.stdin.is_closing():
            self._proc.stdin.close()
        try:
            await asyncio.wait_for(self._proc.wait(), timeout=3.0)
        except TimeoutError:
            self._proc.terminate()
            await self._proc.wait()
        self._proc = None


class HttpAgentClient(AgentClient):
    """Клиент JSON-RPC 2.0 поверх HTTP(S) с Bearer-авторизацией."""

    def __init__(
        self,
        endpoint: str,
        bearer_token: str,
        timeout_secs: float = 20.0,
    ) -> None:
        super().__init__()
        self._endpoint = endpoint
        self._client = httpx.AsyncClient(
            timeout=timeout_secs,
            headers={
                "Authorization": f"Bearer {bearer_token}",
                "Content-Type": "application/json",
            },
        )

    async def call(self, method: str, params: dict[str, Any]) -> Any:
        req = RpcRequest(
            jsonrpc=JSONRPC_VERSION,
            id=next(self._id_counter),
            method=method,
            params=params,
        )
        http_resp = await self._client.post(
            self._endpoint,
            json=req.model_dump(mode="json"),
        )
        data = http_resp.json()
        resp = RpcResponse.model_validate(data)
        if resp.error is not None:
            raise AgentRpcError(resp.error.code, resp.error.message, resp.error.data)
        http_resp.raise_for_status()
        return resp.result

    async def close(self) -> None:
        await self._client.aclose()


def build_agent_client(host: HostConfig) -> AgentClient:
    """Фабрика клиента `AgentClient` по описанию хоста из `brain.toml`."""
    if host.transport == "stdio":
        return StdioAgentClient(
            agent_bin=host.agent_bin,
            policy_path=str(host.policy_path) if host.policy_path else None,
            extra_env=host.extra_env,
        )
    if not host.endpoint:
        raise ValueError(f"Для HTTP-хоста '{host.host_id}' не задан endpoint")
    token = os.environ.get(host.bearer_token_env, "").strip()
    if not token:
        raise ValueError(
            f"Для HTTP-хоста '{host.host_id}' не задана переменная окружения "
            f"{host.bearer_token_env}"
        )
    return HttpAgentClient(endpoint=host.endpoint, bearer_token=token)
